import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { planningTestTurnContext } from '../fixtures/telegram-planning-manifest.ts';
import { z } from 'zod';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { snapshotTarget, telegramSnapshotWriter } from '../../src/context/telegram-snapshot.ts';
import { productionPlannerRoute } from '../../src/entry/production-planning.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../src/persistence/brain.ts';
import type { PrincipalBroker } from '../../src/persistence/policy.ts';
import { TelegramPlanningAttempts } from '../../src/persistence/telegram-planning-claim.ts';
import { prepareClaimedSynthesis } from '../../src/reasoning/claimed-evidence.ts';
import { bindClaimedPrompt } from './fixtures/claimed-prompts.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import type { PlanningClaimReceipt, PlanningClaimRef } from '../../src/persistence/telegram-planning-claim.ts';
import { buildClaimedTurn, TelegramPlanningTurns } from '../../src/persistence/telegram-planning-turns.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { provision } from './pg-fixture.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;

// TGP-P1b storage commit 1 (#574, tgp1b-storage.md §3 row 1) against real roles, on a live claimed attempt: the snapshot
// pin (first writer wins, a moved branch never replaces it), the canonical synthesis turn (duplicate prepare converges,
// other bytes roll back), no runtime DML on the 0116 tables, and no plan row. Called from the claim cases while the
// attempt is still live (before the manifest revision moves).
// The commissioned snapshot sealing key of this database's planning Brain, shared by every attempt's writer so the
// worker's collector can open what any of them sealed (slice B evidence probe).
export const telegramSnapshotTestKey = randomBytes(32);

export async function telegramPlanningTurnCases({ admin, goal, receipt, claimRef, claims, worker, workerBroker, binding }: {
  admin: ConnectionPool; goal: GoalPath; receipt: PlanningClaimReceipt; claimRef: PlanningClaimRef; claims: TelegramPlanningClaims;
  worker: TenantContext; workerBroker: PrincipalBroker<unknown>; binding: PlanningClaimsBinding;
}) {
  const scope = scopeKey(goal.scope);
  const brainId = claims.providerGrantPolicy.brainId;
  const owner = worker.principal.subject;
  const keyId = 'telegram-snapshot-key';
  await provision(admin, sql => sql.query(`INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)
    ON CONFLICT (scope_id,brain_id) DO NOTHING`, [scope, brainId, owner.principalId, keyId,
    { version: 1, kind: 'product', scope: goal.scope, brainId, ownerPrincipalId: owner.principalId, keyId }]).then(() => undefined));
  const encryption = new ArtifactEncryption(() => Promise.resolve(telegramSnapshotTestKey));
  const readers = [{ scope: goal.scope, principalId: owner.principalId, actorId: owner.actorId, purpose: 'reason', export: true }];
  const write = telegramSnapshotWriter(admin, encryption, keyId, readers);
  const target = snapshotTarget(claims, binding.route);
  const attempt = { path: goal, attemptId: receipt.attemptId, environmentId: binding.environmentId,
    collectorPrincipalId: 'telegram-snapshot-reader', observedAt: receipt.issuedAt };
  const bytes = (commit: string) => target.paths.map(path => ({ path, bytes: new TextEncoder().encode(`${commit}:${path}`) }));
  const first = 'a'.repeat(40);
  const moved = 'b'.repeat(40);
  const counts = () => withConnection(admin, async sql => z.object({ snapshots: z.int(), turns: z.int(), starts: z.int(), plans: z.int() })
    .parse((await sql.query(`SELECT
      (SELECT count(*)::int FROM v2.telegram_planning_snapshots WHERE scope_id=$1 AND attempt_id=$2) AS snapshots,
      (SELECT count(*)::int FROM v2.telegram_planning_turns WHERE scope_id=$1 AND attempt_id=$2) AS turns,
      (SELECT count(*)::int FROM v2.telegram_planning_starts s JOIN v2.telegram_planning_turns t USING (scope_id, turn_id)
        WHERE s.scope_id=$1 AND t.attempt_id=$2) AS starts,
      (SELECT count(*)::int FROM v2.plan_versions WHERE scope_id=$1 AND goal_id=$3) AS plans`,
    [scope, receipt.attemptId, goal.goalId])).rows[0]));

  // A wrong path order never reaches PostgreSQL; another installation is refused by the pin definer and rolls back.
  await assert.rejects(write(attempt, claims, target, { commit: first, files: bytes(first).reverse() }), /artifact_digest_mismatch/u);
  await assert.rejects(write(attempt, claims, { ...target, installationId: 'other-installation' }, { commit: first, files: bytes(first) }),
    (error: unknown) => sqlState(error) === '42501');
  assert.deepEqual(await counts(), { snapshots: 0, turns: 0, starts: 0, plans: 0 });
  // First writer wins; a writer that read the moved branch gets the stored pin back.
  assert.equal((await write(attempt, claims, target, { commit: first, files: bytes(first) })).commit_id, first);
  assert.equal((await write(attempt, claims, target, { commit: moved, files: bytes(moved) })).commit_id, first);
  assert.equal((await counts()).snapshots, 1);
  // The losing writer wrote no artifact for the moved commit.
  assert.equal((await withConnection(admin, sql => sql.query(`SELECT 1 FROM v2.goal_evidence_bindings
    WHERE scope_id=$1 AND goal_id=$2 AND brain_id=$3 AND origin->>'sourceRevision'=$4`, [scope, goal.goalId, brainId, moved]))).rowCount, 0);

  // The worker may not write the pin, a file origin or any 0116 row itself.
  for (const statement of [
    `SELECT v2.record_telegram_planning_snapshot('${receipt.attemptId}','r','i','main','${first}','[]'::jsonb)`,
    `SELECT v2.record_telegram_planning_file_origin('${receipt.attemptId}','${brainId}','e',1,'${'1'.repeat(64)}')`,
    `INSERT INTO v2.telegram_planning_snapshots (scope_id) VALUES ('${scope}')`, 'DELETE FROM v2.telegram_planning_snapshots',
    'UPDATE v2.telegram_planning_turns SET body = body', 'DELETE FROM v2.telegram_planning_turns',
    `UPDATE v2.telegram_planning_starts SET dispatch_state = 'dispatched'`, `INSERT INTO v2.telegram_planning_handoffs (scope_id) VALUES ('x')`]) {
    await assert.rejects(workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' }, sql => sql.query(statement)),
      (error: unknown) => sqlState(error) === '42501', statement);
  }

  // The canonical synthesis turn: built only from rows the worker reads, stored once, through the claimed path (I2): the
  // exported evidence's manifest digest and the prompt built from it are bound into the turn (TGP-P1b I3 assembles from
  // exactly this export, so the lane's turn carries the real binding, not a stand-in).
  const turns = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  const facts = await turns.facts(claimRef);
  assert.ok(facts);
  assert.equal(facts.snapshot.commit, first);
  const open: ArtifactDecryptor = (id, ciphertext, sealed) => id === keyId ? encryption.open(id, ciphertext, sealed)
    : Promise.reject(new Error('claimed_evidence_key'));
  const ready = await prepareClaimedSynthesis({ broker: workerBroker, worker, binding: () => binding, claims, goal, open, turns,
    planning: new TelegramPlanningAttempts(workerBroker.transactions, worker, () => binding), receipt, route: productionPlannerRoute,
    signal: new AbortController().signal });
  assert.equal(ready.kind, 'ready', JSON.stringify(ready));
  if (ready.kind !== 'ready') throw new Error('unreachable');
  bindClaimedPrompt(ready.turn, ready.prompt);
  const turn = buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
    context: ready.turn.context ?? planningTestTurnContext('missing') });
  assert.equal(canonicalDigest(ready.turn), canonicalDigest(turn));
  const prepared = await turns.prepare(turn);
  assert.equal(prepared.kind, 'prepared');
  assert.equal(prepared.kind === 'prepared' && prepared.turnDigest, canonicalDigest(turn));
  assert.deepEqual(await turns.prepare(turn), prepared);
  assert.notDeepEqual(turn.context, planningTestTurnContext('Plan'));
  // Other bytes for the same slot roll back (the definer's 23505) and park: a restart whose re-export changed the evidence,
  // or bound another prompt, never replaces the stored turn (tgp1b-intake-design.md §1).
  const other = { ...turn, evidence: turn.evidence.map((item, index) => index ? item : { ...item, ref: { ...item.ref, revision: 2 } }) };
  assert.deepEqual(await turns.prepare(other), { kind: 'parked', code: 'turn_context_changed' });
  assert.deepEqual(await turns.prepare({ ...turn, context: planningTestTurnContext('Plan, and more') }),
    { kind: 'parked', code: 'turn_context_changed' });
  assert.deepEqual(await turns.read(claimRef, 'synthesis'), turn);
  // No policy allow for this lease, no reservation: the 0117 start entry refuses and writes nothing (tgp1b-budget.md §1).
  const started = await workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read', recoveryShared: true }, async sql =>
    (await sql.query('SELECT v2.start_claimed_turn($1,$2,$3,$4) AS started',
      [turn.turnId, prepared.kind === 'prepared' ? prepared.turnDigest : '', claimRef.grantSetDigest, 60_000])).rows[0]?.started);
  assert.equal(started, null);
  assert.deepEqual(await counts(), { snapshots: 1, turns: 1, starts: 0, plans: 0 });
  return { turn, prepared };
}
