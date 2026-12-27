import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import { provenanceManifest } from '../../src/context/collection.ts';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import { PlanVersionSchema } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { critiqueObservationTestRing, testCritiqueObservationOpener } from '../fixtures/critique-observation-double.ts';
import { ClaimedCritiqueAttester } from '../../src/planning/claimed-attester.ts';
import type { ClaimedAttestation } from '../../src/planning/claimed-attester.ts';
import { PostgresCritiqueLedger } from '../../src/planning/critique-ledger.ts';
import type { CritiqueEntry } from '../../src/planning/critique-ledger.ts';
import type { ClaimedAttempt } from './fixtures/claimed-attempt.ts';
import { claimedCriticHarness } from './fixtures/claimed-attempt.ts';
import { fixtureBroker } from './pg-fixture.ts';
import { handedOff, twoGoalLane } from './telegram-claimed-races.ts';

const signal = new AbortController().signal;
const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;

// TGP-P1b I6c-2 (#574, tgp1b-i6c2-schedule.md §1; migration 0132) on real roles: the claimed critique schedule derived and
// attested by the attester core on its own NOINHERIT login (v2_app + v2_critique_writer) for the commissioned worker.
// * identity: direct input + two snapshot files (turn order differs from the evidenceId order the critique sorts by, the
//   documents expire at different times): the attested schedule is byte-identical to the one PlanCritic computes on the
//   worker's real export path; the worker's own review over it replays the schedule (no conflict) and reaches ready;
// * changed destination (challenger launcher disabled), changed lineage, expired document, expired export grant and a
//   direct-input revoke committed between the derivation and the write: each parks, zero schedule rows; a valid retry
//   after the restorable cases commits exactly one;
// * a lost ACK: the retry answers the same committed receipt, still one schedule, also after a later revoke;
// * the worker login attesting directly is refused (42501), zero rows.
// NOT here: the IPC transport and peer binding (socket REDs), the worker-UID credential denial (mini host step).
export async function telegramClaimedScheduleCase(t: TestContext, db: { admin: ConnectionPool; app: ConnectionPool;
  attester: ConnectionPool; journal: DenialJournal; owner: TenantContext }) {
  const began = performance.now();
  const { attempt, lane } = await twoGoalLane(db, 'pg-i6c2-schedule');
  const superuser = (statement: string, values: unknown[] = []) => withConnection(db.admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    return (await sql.query(statement, values)).rowCount ?? 0;
  }));
  const rows = async (claimed: ClaimedAttempt) => z.array(z.object({ body: z.unknown() })).parse((await withConnection(db.admin, sql =>
    sql.query(`SELECT body FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $2 AND entry_id = 'schedule' AND attested`,
      [scopeKey(claimed.goal.scope), claimed.goal.goalId]))).rows).map(row => row.body as CritiqueEntry);
  const ledger = new PostgresCritiqueLedger(fixtureBroker(db.attester, db.journal, true), fixtureBroker(db.attester, db.journal, true),
    'v2_critique_writer');
  // The schedule never opens an observation: an opener over an empty test ring.
  const unusedOpener = (claimed: ClaimedAttempt) => testCritiqueObservationOpener(critiqueObservationTestRing({}), claimed.binding.environmentId,
    claimed.claims.scope);
  const attesterOf = (claimed: ClaimedAttempt, afterDerive?: () => Promise<void>) =>
    new ClaimedCritiqueAttester(ledger, () => claimed.binding, unusedOpener(claimed), afterDerive);
  const parked = (outcome: ClaimedAttestation, code: RegExp) => {
    assert.equal(outcome.kind, 'parked', JSON.stringify(outcome));
    if (outcome.kind === 'parked') assert.match(outcome.code, code);
  };

  // The lineage documents expire at different times (the earlier one bounds freshUntil). Set before the synthesis turn
  // is prepared: its export pins the lineage (min freshUntil included), and assembly, the sealed requests and the
  // schedule must all read that same lineage (52089943790, 52095933544).
  const later = new Date(Date.now() + 36 * 3600_000).toISOString();
  const earlier = new Date(Date.now() + 30 * 3600_000).toISOString();
  const expireEvidence = (scopeId: string, evidenceId: string, at: string) => superuser(`UPDATE v2.documents d SET expires_at = $3::timestamptz
    FROM v2.artifact_documents l WHERE (l.scope_id, l.evidence_id) = ($1, $2)
      AND (d.scope_id, d.brain_id, d.document_id) = (l.document_scope_id, l.document_brain_id, l.document_id)`, [scopeId, evidenceId, at]);
  const goal601 = lane.goal(601);
  let seededFiles: string[] = [];
  const first = await attempt(601, undefined, async () => {
    const scopeId = scopeKey(goal601.scope);
    // The Goal's snapshot files by path (the turn's file order).
    seededFiles = z.array(z.object({ evidence_id: z.string() })).parse((await withConnection(db.admin, sql => sql.query(
      `SELECT evidence_id FROM v2.goal_evidence_bindings WHERE scope_id = $1 AND goal_id = $2 AND origin->>'kind' = 'file'
       ORDER BY origin->>'locator'`, [scopeId, goal601.goalId]))).rows).map(row => row.evidence_id);
    assert.equal(seededFiles.length, 2, JSON.stringify(seededFiles));
    assert.ok(await expireEvidence(scopeId, goal601.goalId, later) > 0);
    assert.ok(await expireEvidence(scopeId, seededFiles[0]!, later) > 0);
    assert.ok(await expireEvidence(scopeId, seededFiles[1]!, earlier) > 0);
  });
  const scope = scopeKey(first.goal.scope);
  // Turn order (direct input, then files by path) against the critique's evidenceId order: file IDs are digests, so the
  // fixture decides whether they differ; recorded here, forced both ways by the unit test of readClaimedScheduleEvidence.
  const turnOrder = [first.turn.input, ...first.turn.evidence].map(item => item.ref.evidenceId);
  const turnOrderDiffers = canonicalDigest(turnOrder) !== canonicalDigest([...turnOrder].sort());
  const fileDocument = (index: number) => z.string().parse(index < 0 ? first.turn.input.ref.evidenceId : first.turn.evidence[index]!.ref.evidenceId);
  assert.deepEqual([fileDocument(-1), fileDocument(0), fileDocument(1)], [goal601.goalId, ...seededFiles]);
  const expire = (index: number, at: string) => expireEvidence(scope, fileDocument(index), at);
  const ready = await handedOff(first);
  const fixedAt = new Map([[fileDocument(-1), later], [fileDocument(0), later], [fileDocument(1), earlier]]);
  for (const item of ready.candidate.plan.planning.provenance) {
    const at = fixedAt.get(item.ref.evidenceId);
    if (at) assert.equal(Date.parse(item.freshUntil), Date.parse(at), item.ref.evidenceId);
  }

  // Changed destination: the challenger launcher disabled.
  const launcher = first.claims.providerGrantPolicy.launchers.challenger;
  const enable = (enabled: boolean) => superuser(
    'UPDATE v2.tool_enablement SET enabled = $4 WHERE scope_id = $1 AND manifest_id = $2 AND manifest_version = $3',
    [scope, launcher.manifestId, launcher.manifestVersion, enabled]);
  await enable(false);
  parked(await attesterOf(first).schedule(first.worker, first.claimRef.attemptId), /^claimed_schedule_destination$/u);
  await enable(true);
  assert.deepEqual(await rows(first), []);

  // Changed lineage: the file binding's pinned lineage no longer the artifact's.
  const file = first.turn.evidence[1]!;
  const lineage = await withConnection(db.admin, async sql => (await sql.query(`SELECT lineage FROM v2.goal_evidence_bindings
    WHERE scope_id = $1 AND goal_id = $2 AND evidence_id = $3`, [scope, first.goal.goalId, file.ref.evidenceId])).rows[0]?.lineage);
  assert.ok(lineage);
  await superuser(`UPDATE v2.goal_evidence_bindings SET lineage = '[]'::jsonb WHERE scope_id = $1 AND goal_id = $2 AND evidence_id = $3`,
    [scope, first.goal.goalId, file.ref.evidenceId]);
  parked(await attesterOf(first).schedule(first.worker, first.claimRef.attemptId), /^claimed_schedule_lineage$/u);
  await superuser(`UPDATE v2.goal_evidence_bindings SET lineage = $4::jsonb WHERE scope_id = $1 AND goal_id = $2 AND evidence_id = $3`,
    [scope, first.goal.goalId, file.ref.evidenceId, JSON.stringify(lineage)]);
  assert.deepEqual(await rows(first), []);

  // Expired: a lineage document past its expiry.
  await expire(1, new Date(Date.now() - 1000).toISOString());
  parked(await attesterOf(first).schedule(first.worker, first.claimRef.attemptId), /^claimed_schedule_document$/u);
  await expire(1, earlier);
  assert.deepEqual(await rows(first), []);

  // A sealed candidate not bound to the live plan authority (its config digest is not the one the resolver derives from
  // the binding facts): every earlier fact still agrees, the live check parks, nothing written.
  const handoff = z.object({ candidate: z.unknown(), candidate_digest: z.string() }).parse((await withConnection(db.admin, sql => sql.query(
    'SELECT candidate, candidate_digest FROM v2.telegram_planning_handoffs WHERE scope_id = $1 AND attempt_id = $2',
    [scope, first.claimRef.attemptId]))).rows[0]);
  const drifted = PlanVersionSchema.parse({ ...PlanVersionSchema.parse(handoff.candidate), effectiveConfigDigest: 'f'.repeat(64) });
  const setHandoff = (candidate: unknown, candidateDigest: string) => superuser(`UPDATE v2.telegram_planning_handoffs
    SET candidate = $3::jsonb, candidate_digest = $4 WHERE scope_id = $1 AND attempt_id = $2`,
  [scope, first.claimRef.attemptId, JSON.stringify(candidate), candidateDigest]);
  assert.equal(await setHandoff(drifted, planDigest(drifted)), 1);
  parked(await attesterOf(first).schedule(first.worker, first.claimRef.attemptId), /^stale_plan_binding$/u);
  assert.equal(await setHandoff(handoff.candidate, handoff.candidate_digest), 1);
  assert.deepEqual(await rows(first), []);

  // Expired export grant: parked at the fence or at the export grant, nothing written.
  // The stored expiry is restored from its exact text (microseconds kept: the grant pins digest covers it).
  const exportGrant = z.string().parse((await withConnection(db.admin, sql => sql.query(
    `SELECT grant_id FROM v2.telegram_planning_attempt_grants WHERE scope_id = $1 AND attempt_id = $2 AND binding = 'caller_evidence_export'`,
    [scope, first.claimRef.attemptId]))).rows[0]?.grant_id);
  const tables = ['grants', 'telegram_planning_attempt_grants'] as const;
  const stored = new Map<string, string>();
  for (const table of tables) {
    stored.set(table, z.string().parse((await withConnection(db.admin, sql => sql.query(
      `SELECT expires_at::text AS at FROM v2.${table} WHERE scope_id = $1 AND grant_id = $2`, [scope, exportGrant]))).rows[0]?.at));
  }
  for (const table of tables) {
    await superuser(`UPDATE v2.${table} SET expires_at = issued_at + interval '1 millisecond' WHERE scope_id = $1 AND grant_id = $2`, [scope, exportGrant]);
  }
  parked(await attesterOf(first).schedule(first.worker, first.claimRef.attemptId), /^(planning_grant_expired|claimed_schedule_(fence|export_grant))$/u);
  for (const table of tables) {
    await superuser(`UPDATE v2.${table} SET expires_at = $3::timestamptz WHERE scope_id = $1 AND grant_id = $2`, [scope, exportGrant, stored.get(table)]);
  }
  assert.deepEqual(await rows(first), []);

  // Positive: the valid retry commits exactly one schedule.
  const attested = await attesterOf(first).schedule(first.worker, first.claimRef.attemptId);
  assert.equal(attested.kind, 'attested', JSON.stringify(attested));
  if (attested.kind !== 'attested') throw new Error('unreachable');
  const committed = await rows(first);
  assert.equal(committed.length, 1);
  const schedule = committed[0]!;
  assert.equal(schedule.kind, 'schedule');
  if (schedule.kind !== 'schedule') throw new Error('unreachable');
  assert.deepEqual([attested.entryId, attested.entryDigest], ['schedule', canonicalDigest(schedule)]);
  // Identity with the worker's real export (PlanCritic's sorted inputs, manifest digest and min freshUntil).
  const inputs = [...ready.critique.evidence].sort((a, b) => a.ref.evidenceId < b.ref.evidenceId ? -1 : 1);
  const exported = await ready.challenger.use(first.worker, first.goal, inputs, 'export', signal, items => {
    const manifest = provenanceManifest(items);
    return { manifestDigest: canonicalDigest(manifest), freshUntil: new Date(Math.min(...manifest.map(item => Date.parse(item.freshUntil)))).toISOString() };
  });
  assert.deepEqual({ manifestDigest: schedule.manifestDigest, freshUntil: schedule.freshUntil, evidence: schedule.evidence },
    { ...exported, evidence: inputs });
  assert.equal(Date.parse(schedule.freshUntil), Date.parse(earlier));
  // The schedule binds the sealed requests: the worker's request digests carry the same manifest digest.
  assert.ok(ready.requests.every(request => request.manifestDigest === schedule.manifestDigest));

  // A lost ACK: the retry answers the committed receipt; still one schedule.
  assert.deepEqual(await attesterOf(first).schedule(first.worker, first.claimRef.attemptId), attested);
  assert.equal((await rows(first)).length, 1);

  // The worker's own PlanCritic over its real export replays the attested schedule (identical bytes, else
  // critique_entry_conflict) and reaches ready through the same attester login.
  const directory = mkdtempSync(join(tmpdir(), 'tgp-i6c2-schedule-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { compose } = await claimedCriticHarness(first, { turns: ready.turns, facts: ready.facts, directory,
    attestor: fixtureBroker(db.attester, db.journal, true) });
  const reviewed = await compose(ready.requestDigests, ready.challenger).critic.review(first.worker, ready.candidate, ready.critique, signal);
  assert.deepEqual([reviewed.kind, 'ready' in reviewed && reviewed.ready], ['reviewed', true], JSON.stringify(reviewed));
  assert.deepEqual(await rows(first), committed);

  // Revoked between the derivation and the write (the attester's afterDerive seam, a separate committed transaction):
  // the recheck immediately before the write parks it, zero rows. Both Goals share the route's one direct-input
  // authorization, so the revoke applies to the first attempt as well.
  const revokeDirectInput = (claimed: ClaimedAttempt) => superuser(`UPDATE v2.telegram_planning_input_authorizations SET revoked_at = now()
    WHERE scope_id = $1 AND authorization_id = $2 AND revoked_at IS NULL`, [scopeKey(claimed.goal.scope), claimed.claims.directInputUse?.authorizationId]);
  const second = await attempt(602);
  await handedOff(second);
  // The worker login attesting directly, on an attempt whose derivation inputs are valid (the same setup the first
  // attempt just attested with): the derivation runs and the narrow write itself is refused by PostgreSQL (42501).
  // The outcome is captured so a park before the write fails here with its code instead of passing silently.
  const workerLedger = new PostgresCritiqueLedger(second.workerBroker.transactions, fixtureBroker(db.app, db.journal, true), 'v2_critique_writer');
  const direct = await new ClaimedCritiqueAttester(workerLedger, () => second.binding, unusedOpener(second)).schedule(second.worker, second.claimRef.attemptId)
    .then(outcome => ({ outcome, error: undefined }), (error: unknown) => ({ outcome: undefined, error }));
  assert.equal(sqlState(direct.error), '42501', JSON.stringify(direct.outcome ?? String(direct.error)));
  assert.deepEqual(await rows(second), []);
  // And as raw SQL on the worker login: the narrow writer role cannot be assumed.
  await assert.rejects(withConnection(db.app, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_critique_writer');
  })), (error: unknown) => sqlState(error) === '42501');
  let revoked = 0;
  parked(await attesterOf(second, async () => { revoked += await revokeDirectInput(second); }).schedule(second.worker,
    second.claimRef.attemptId), /^claimed_schedule_direct_input$/u);
  assert.equal(revoked, 1);
  assert.deepEqual(await rows(second), []);
  // Still revoked: the second attempt parks before any write.
  parked(await attesterOf(second).schedule(second.worker, second.claimRef.attemptId), /^claimed_schedule_direct_input$/u);
  assert.deepEqual(await rows(second), []);

  // A revoke after the commit does not turn the first attempt's committed receipt into a park (lost-ACK readback).
  assert.deepEqual(await attesterOf(first).schedule(first.worker, first.claimRef.attemptId), attested);
  assert.deepEqual(await rows(first), committed);
  t.diagnostic(JSON.stringify({ case: 'tgp-i6c2-claimed-schedule', turnOrderDiffers, durationMs: Math.round(performance.now() - began) }));
}
