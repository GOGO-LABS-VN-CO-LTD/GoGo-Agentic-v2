import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import { fileCliJournal } from '../../deploy/g5/host/g5-cli-supervisor.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { productionCriticRoute } from '../../src/entry/production-planning.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../src/persistence/brain.ts';
import { Recovery } from '../../src/persistence/journal.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { claimTelegramPlanning } from '../../src/persistence/telegram-planning-claim.ts';
import { CLAIMED_SYNTHESIS_LEASE_MS, startClaimedPlanningTurn } from '../../src/persistence/telegram-planning-start.ts';
import { ClaimedCliDispatch } from '../../src/persistence/telegram-planning-trusted.ts';
import { buildClaimedTurn, criticSlot, TelegramPlanningTurns } from '../../src/persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import { claimedPublishCommand } from '../../src/reasoning/claimed-critique.ts';
import { claimedSeal, rebuildClaimedAttempt } from '../../src/reasoning/claimed-step.ts';
import { fixtureBroker, provision } from './pg-fixture.ts';
import { critiqueObservationTestRing, testCritiqueObservationSealer } from '../fixtures/critique-observation-double.ts';
import { claimedAttemptPorts, claimedCriticHarness, claimedStepFixture, claimedWorkerCommands, settleClaimedSynthesis }
  from './fixtures/claimed-attempt.ts';
import type { ClaimedAttempt } from './fixtures/claimed-attempt.ts';
import { blockedBy, holderPid, holdInTransaction, pending } from './fixtures/lock-barrier.ts';
import type { Held } from './fixtures/lock-barrier.ts';
import { telegramProductionLaneFixture, telegramText } from './fixtures/telegram-lane.ts';
import { commissionTelegramPlanning, projectGoalCreate } from './fixtures/telegram-planning-lane.ts';
import { prepareClaimedSynthesis } from './telegram-planning-start.ts';
import type { SnapshotCustody } from './telegram-planning-start.ts';
import { telegramSnapshotTestKey } from './telegram-planning-turns.ts';

// TGP-P1b I5 (#574, tgp1b-i5-scope.md): the writers that can take a fresh claimed attempt's authority away, raced against
// its two irreversible steps on real roles. Publish (the worker's Commands, review read on the publish transaction, 0129)
// against a journaled revoke of a cited file's read grant (real Recovery, held after its pending commits and before the
// reopen), against deleting the worker's own document_acl row on a cited lineage document, plus committed negatives for
// the worker's source_acl row and a tombstone. The critic CLI dispatch compare-and-set (0128) against the same journaled
// revoke and against a provisioned grant-epoch bump. Each race runs both orders with two racer connections and the
// one-connection admin observer: before a holder is released, the intended waiter is the one blocked on it
// (pg_blocking_pids, by its login). Two Goals per database, at the commissioned two-planner-turn cap (851_968).
export type RaceDatabase = { admin: ConnectionPool; app: ConnectionPool; runtimeAdmin: ConnectionPool; recovery: ConnectionPool;
  // The critique attester's login (v2_app + v2_critique_writer, NOINHERIT): schedule and verdicts (0131, 0133).
  attester: ConnectionPool;
  journal: DenialJournal; owner: TenantContext; race: ConnectionPool };

const signal = new AbortController().signal;
const one = async (pool: ConnectionPool, statement: string, values: unknown[] = []) =>
  withConnection(pool, async sql => (await sql.query(statement, values)).rows[0]);
const loginOf = async (pool: ConnectionPool) => z.string().parse((await one(pool, 'SELECT session_user AS login'))?.login);

// The holder is released only after its one waiter is observed, and the waiter is the intended backend (its login).
async function waiterOn(db: RaceDatabase, held: Held, holder: number, racers: readonly Promise<unknown>[], step: string, login: string) {
  const pids = await blockedBy(db.admin, held, holder, racers, step);
  assert.equal(pids.length, 1, step);
  assert.notEqual(pids[0], holder, step);
  assert.equal(z.string().parse((await one(db.admin, 'SELECT usename FROM pg_stat_activity WHERE pid = $1', [pids[0]]))?.usename), login, step);
}

// Real Recovery over the case journal whose append parks until released: the pending denial has committed (gate closed)
// and Recovery holds (171,2) exclusive; the reopen has not run. The holder pid is the advisory lock's owner.
function heldRecovery(db: RaceDatabase, label: string) {
  let release!: () => void;
  const released = new Promise<void>(resolve => { release = resolve; });
  let reached!: (pid: number) => void;
  const pid = new Promise<number>(resolve => { reached = resolve; });
  const held: Held = { label, pid, release, hook: () => Promise.resolve() };
  const journal: DenialJournal = { head: () => db.journal.head(), read: () => db.journal.read(),
    append: async (denial, expected, mode) => {
      reached(z.coerce.number().parse((await one(db.admin, `SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND classid = 171
        AND objid = 2 AND objsubid = 2 AND mode = 'ExclusiveLock' AND granted`))?.pid));
      await released;
      return db.journal.append(denial, expected, mode);
    } };
  return { held, recovery: new Recovery(db.recovery, journal) };
}

// One lane, one commission at two planner turns, two Goals (Topics 601 and 602); `attempt` claims one Goal and prepares
// its synthesis turn.
export async function twoGoalLane(db: Pick<RaceDatabase, 'admin' | 'app' | 'journal' | 'owner'>, tag: string) {
  const { admin, app, journal, owner } = db;
  const lane = await telegramProductionLaneFixture(admin, app, journal, owner, tag);
  lane.temporal.down = false;
  await lane.run([telegramText(1, '/goal-new@ProjectBot Thêm validation cho input', 601),
    telegramText(2, '/goal-new@ProjectBot Thêm kiểm tra cho đầu ra', 602)]);
  const commission = await commissionTelegramPlanning(admin, app, journal, owner, lane.route, 851_968);
  const snapshots = new ArtifactEncryption(() => Promise.resolve(telegramSnapshotTestKey));
  const intake = lane.intakeCommission;
  const decrypt: ArtifactDecryptor = (keyId, ciphertext, sealed) => keyId === intake.keyId
    ? intake.encryption.open(keyId, ciphertext, sealed) : snapshots.open(keyId, ciphertext, sealed);
  const claimedTopics = new Map<number, Awaited<ReturnType<typeof claimTelegramPlanning>>>();
  const creates = new Map<number, Awaited<ReturnType<typeof projectGoalCreate>>>();
  // `custody` (I6b): the snapshot reader's keyring over IPC in place of the in-process test key, with the worker's decryptor.
  // `beforePrepare`: after the snapshot is written, before the synthesis turn pins its lineage.
  const attempt = async (topic: number, custody?: { custody: SnapshotCustody; decrypt: ArtifactDecryptor },
    beforePrepare?: () => Promise<void>): Promise<ClaimedAttempt> => {
    const goal = lane.goal(topic);
    const { binding, workerBroker, worker } = commission;
    // A repeated attempt of a topic (I6 whole-attempt retry, restart) keeps its claim: the create is projected once.
    const create = creates.get(topic) ?? await projectGoalCreate(admin, goal);
    creates.set(topic, create);
    const claimed = claimedTopics.get(topic) ?? await claimTelegramPlanning(workerBroker.transactions, worker, create, binding);
    assert.equal(claimed.kind, 'claimed');
    if (claimed.kind !== 'claimed') throw new Error('unreachable');
    claimedTopics.set(topic, claimed);
    const { receipt } = claimed;
    const claims = claimed.manifest.claims;
    const claimRef = { attemptId: receipt.attemptId, planId: receipt.planId, grantId: receipt.grant.grantId, grantSetDigest: receipt.grantSetDigest };
    const prepared = await prepareClaimedSynthesis({ admin, claims, worker, workerBroker, binding, decrypt }, { goal, receipt, claimRef },
      custody?.custody, beforePrepare);
    return { admin, workerBroker, worker, binding, claims, goal, receipt, claimRef, create, decrypt: custody?.decrypt ?? decrypt, ...prepared };
  };
  return { lane, commission, attempt };
}

// Synthesis settled, candidate and critique requests assembled, the handoff sealed.
// I6c-3 step 2: the seal and the rebuild through the production module (claimed-step.ts) on a fresh worker each.
export async function handedOff(attempt: ClaimedAttempt) {
  const { observationKey } = await settleClaimedSynthesis(attempt);
  const sealing = await claimedSeal(claimedStepFixture(attempt, observationKey), attempt.create);
  assert.equal(sealing.kind, 'sealed', JSON.stringify(sealing));
  if (sealing.kind !== 'sealed') throw new Error('unreachable');
  const assembled = await rebuildClaimedAttempt(claimedStepFixture(attempt, observationKey), attempt.create);
  assert.equal(assembled.kind, 'rebuilt', JSON.stringify(assembled));
  if (assembled.kind !== 'rebuilt') throw new Error('unreachable');
  const turns = new TelegramPlanningTurns(attempt.workerBroker.transactions, attempt.worker, () => attempt.binding);
  const facts = await turns.facts(attempt.claimRef);
  assert.ok(facts);
  const { candidate, critique, requests, requestDigests, challenger } = assembled;
  return { candidate, critique, requests, requestDigests, challenger, turns, facts, sealed: sealing.sealed, observationKey };
}

// All four critic slots attested and the publish bound: what remains is the publish itself.
export async function boundForPublish(t: TestContext, db: Pick<RaceDatabase, 'admin' | 'attester' | 'journal'>,
  attempt: ClaimedAttempt) {
  const ready = await handedOff(attempt);
  const directory = mkdtempSync(join(tmpdir(), 'tgp-i5-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { compose } = await claimedCriticHarness(attempt, { turns: ready.turns, facts: ready.facts, directory,
    attestor: fixtureBroker(db.attester, db.journal, true) });
  const reviewed = await compose(ready.requestDigests, ready.challenger).critic.review(attempt.worker, ready.candidate, ready.critique, signal);
  assert.deepEqual([reviewed.kind, 'ready' in reviewed && reviewed.ready], ['reviewed', true], JSON.stringify(reviewed));
  const { command, requestHash } = claimedPublishCommand(attempt.claimRef, ready.candidate);
  assert.deepEqual(await ready.turns.bindPublish(attempt.claimRef, { commandId: command.commandId, requestHash,
    expectedRevision: command.expectedRevision }), { kind: 'bound', commandId: command.commandId, expectedRevision: command.expectedRevision });
  const scope = scopeKey(attempt.goal.scope);
  const state = async () => z.object({ plans: z.int(), inbox: z.int(), revision: z.coerce.number(), plan_id: z.string().nullable(),
    admission_open: z.boolean(), sequence: z.coerce.number() }).parse(await one(db.admin, `SELECT
      (SELECT count(*)::int FROM v2.plan_versions WHERE scope_id = $1 AND goal_id = $2) AS plans,
      (SELECT count(*)::int FROM v2.inbox WHERE scope_id = $1 AND goal_id = $2 AND command_id = $3) AS inbox,
      h.revision, h.plan_id, h.admission_open, h.sequence FROM v2.goal_heads h WHERE h.scope_id = $1 AND h.goal_id = $2`,
  [scope, attempt.goal.goalId, command.commandId]));
  const before = await state();
  assert.deepEqual([before.plans, before.inbox], [0, 0]);
  // The cited snapshot file (the draft's task evidence) and its one lineage document and source (same id, 0129).
  const file = attempt.turn.evidence[0]!;
  return { command, state, before, file, publish: (afterFence?: (sql: Sql) => Promise<void>) =>
    claimedWorkerCommands(attempt, afterFence).execute(attempt.worker, command) };
}

export const published = async (bound: Awaited<ReturnType<typeof boundForPublish>>, attempt: ClaimedAttempt) => {
  const after = await bound.state();
  assert.deepEqual(after, { ...bound.before, plans: 1, inbox: 1, revision: after.revision, plan_id: attempt.claimRef.planId,
    admission_open: false, sequence: bound.before.sequence + 1 });
};

// Critic CLI slots of a handed-off attempt, each prepared and started (pending), and the supervisor the races dispatch
// through on the racer pool.
async function pendingCritics(db: RaceDatabase, attempt: ClaimedAttempt, ready: Awaited<ReturnType<typeof handedOff>>, count: number,
  directory: string) {
  const { planning, policy } = claimedAttemptPorts(attempt);
  const scope = scopeKey(attempt.goal.scope);
  const critics: { turn: ClaimedTurn; leaseId: string }[] = [];
  for (const requestDigest of ready.requestDigests.slice(0, count)) {
    const turn = buildClaimedTurn({ receipt: attempt.receipt, claims: attempt.claims, facts: ready.facts, slot: criticSlot(requestDigest),
      requestDigest, route: productionCriticRoute });
    assert.equal((await ready.turns.prepare(turn)).kind, 'prepared');
    const started = await startClaimedPlanningTurn({ broker: attempt.workerBroker.transactions, policy, context: attempt.worker, planning,
      turn, turnDigest: canonicalDigest(turn), route: productionCriticRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS, signal });
    critics.push({ turn, leaseId: started.leaseId });
  }
  const sessions: string[] = [];
  const journal = await fileCliJournal(join(directory, 'exits'));
  // TEST DOUBLE ONLY: the seal/open port's test box (the libsodium codec lands with its dependency).
  const sealers = [testCritiqueObservationSealer(critiqueObservationTestRing(), 'critique-observation-test-v1', attempt.binding.environmentId,
    attempt.claims.scope)];
  const served = critics[0]!.turn.invocation.requested;
  const spawn = ({ sessionId }: { sessionId: string }) => {
    sessions.push(sessionId);
    return Promise.resolve({ receipt: { raw: { source: 'claude_result' as const, eventId: sessionId, usage: { input_tokens: 4, output_tokens: 2 } },
      served, servedSource: 'provider_reported' as const, providerRequestId: null, completedTurn: true as const }, output: { findings: [] } });
  };
  const supervisor = (afterCas?: (sql: Sql) => Promise<void>) => new ClaimedCliDispatch(db.race, attempt.binding.environmentId,
    critics[0]!.turn.tool.manifestId, spawn, journal, sealers, undefined, undefined, afterCas ? { afterCas } : {});
  const slot = async ({ turn }: { turn: ClaimedTurn }) => z.object({ state: z.string(), sessions: z.int(), launched: z.int() }).parse(await one(db.admin,
    `SELECT s.dispatch_state AS state,
      (SELECT count(*)::int FROM v2.telegram_planning_cli_sessions c WHERE (c.scope_id, c.turn_id) = (s.scope_id, s.turn_id)) AS sessions,
      (SELECT count(*)::int FROM v2.telegram_planning_cli_sessions c WHERE (c.scope_id, c.turn_id) = (s.scope_id, s.turn_id)
        AND c.launched_at IS NOT NULL) AS launched
    FROM v2.telegram_planning_starts s WHERE s.scope_id = $1 AND s.turn_id = $2`, [scope, turn.turnId]));
  return { critics, sessions, supervisor, slot };
}

const denied = (code: string) => (error: unknown) => error instanceof Error && error.message === code;

// Database 1, the policy-change writers (statement trigger guard_policy_change takes recovery_gate FOR UPDATE).
// Goal 601: publish against deleting the worker's document_acl row on the cited lineage document, both orders; the
// worker's source_acl row deleted and committed denies. Goal 602: the critic compare-and-set against a provisioned
// grant-epoch bump, both orders.
export async function telegramPolicyWriterRaces(t: TestContext, db: RaceDatabase) {
  const began = performance.now();
  const { admin, race } = db;
  const { attempt } = await twoGoalLane(db, 'pg-i5-policy');
  const [appLogin, raceLogin] = [await loginOf(db.app), await loginOf(race)];

  // The gate helper the CAS takes: executable by v2_policy (the CAS's owner) only.
  for (const [role, permitted] of [['v2_policy', true], ['v2_app', false], ['v2_provision', false], ['v2_planner_supervisor', false],
    ['v2_planner_adapter', false], ['v2_planner_verifier', false], ['v2_runtime_admin', false]] as const) {
    assert.equal((await one(admin, "SELECT has_function_privilege($1, 'v2.lock_claimed_dispatch_gate()', 'EXECUTE') AS permitted",
      [role]))?.permitted, permitted, role);
  }

  const first = await attempt(601);
  const bound = await boundForPublish(t, db, first);
  const scope = scopeKey(first.goal.scope);
  const { principalId, actorId } = first.worker.principal.subject;
  const aclKey = [scope, bound.file.brain, bound.file.ref.evidenceId, scope, principalId, actorId];
  const deleteAcl = (table: 'document_acl' | 'source_acl') => `DELETE FROM v2.${table}
    WHERE (scope_id, brain_id, ${table === 'document_acl' ? 'document_id' : 'source_id'}, grantee_scope, principal_id, actor_id)
      = ($1, $2, $3, $4, $5, $6) RETURNING *`;
  const restoreAcl = async (table: 'document_acl' | 'source_acl', row: Record<string, unknown>) => {
    const columns = Object.keys(row);
    await withConnection(admin, sql => sql.query(`INSERT INTO v2.${table} (${columns.join(', ')})
      VALUES (${columns.map((_, index) => `$${index + 1}`).join(', ')})`, columns.map(column => row[column])));
  };

  // Committed negative: only the worker's source_acl row on the cited file's source is gone; publish denies, no effect.
  const sourceRows = (await withConnection(race, sql => sql.query(deleteAcl('source_acl'), aclKey))).rows;
  assert.equal(sourceRows.length, 1);
  await assert.rejects(bound.publish(), denied('claimed_review_source_acl'));
  assert.deepEqual(await bound.state(), bound.before);
  await restoreAcl('source_acl', sourceRows[0]!);

  // Writer first: the delete holds recovery_gate FOR UPDATE (statement trigger) and pauses before commit; the publish waits
  // on it, then denies with zero plans, zero receipts and the head unchanged.
  const aclHeld = holdInTransaction('I5 document_acl-first');
  const deleting = pending(withConnection(race, client => transaction(client, async sql => {
    const rows = (await sql.query(deleteAcl('document_acl'), aclKey)).rows;
    await aclHeld.hook(sql);
    return rows;
  })));
  const aclPid = await holderPid(aclHeld, [deleting]);
  const blockedPublish = pending(bound.publish());
  await waiterOn(db, aclHeld, aclPid, [deleting, blockedPublish], 'publish waits on the document_acl delete', appLogin);
  aclHeld.release();
  const documentRows = await deleting;
  assert.equal(documentRows.length, 1);
  await assert.rejects(blockedPublish, denied('claimed_review_document_acl'));
  assert.deepEqual(await bound.state(), bound.before);
  await restoreAcl('document_acl', documentRows[0]!);

  // Publish first: the publish holds its fences and recovery_gate FOR SHARE (paused once the resolver holds them); the delete
  // waits on it. One plan, one receipt, the head advanced once with admission closed; then the delete is durable.
  const publishHeld = holdInTransaction('I5 publish-first document_acl');
  const publishing = pending(bound.publish(publishHeld.hook));
  const publishPid = await holderPid(publishHeld, [publishing]);
  const deleteAfter = pending(withConnection(race, sql => sql.query(deleteAcl('document_acl'), aclKey)));
  await waiterOn(db, publishHeld, publishPid, [publishing, deleteAfter], 'document_acl delete waits on publish', raceLogin);
  publishHeld.release();
  await publishing;
  assert.equal((await deleteAfter).rowCount, 1);
  await published(bound, first);
  assert.equal((await one(admin, `SELECT count(*)::int AS n FROM v2.document_acl WHERE (scope_id, brain_id, document_id, grantee_scope,
    principal_id, actor_id) = ($1, $2, $3, $4, $5, $6)`, aclKey))?.n, 0);

  // Goal 602: three pending critic slots; the bump is the provisioning role's epoch write on the attempt's read grant.
  const second = await attempt(602);
  const ready = await handedOff(second);
  const directory = mkdtempSync(join(tmpdir(), 'tgp-i5-epoch-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { critics, sessions, supervisor, slot } = await pendingCritics(db, second, ready, 3, directory);
  const [casFirst, afterBump, writerFirst] = critics as [typeof critics[0], typeof critics[0], typeof critics[0]];
  const { planning } = claimedAttemptPorts(second);
  const readGrant = await planning.grantOf({ attemptId: second.receipt.attemptId }, 'caller_evidence_read');
  assert.ok(readGrant);
  const secondScope = scopeKey(second.goal.scope);
  const bump = (sql: Sql) => sql.query('UPDATE v2.grant_epochs SET revoke_epoch = revoke_epoch + 1 WHERE scope_id = $1 AND grant_id = $2',
    [secondScope, readGrant.grantId]);

  // CAS first: the winning CAS pauses before commit holding (171,2) and recovery_gate FOR SHARE; the bump waits on it
  // through commit. Exactly one session is bound and launched; a replay adds none; a fresh pending slot then refuses.
  const casHeld = holdInTransaction('I5 CAS-first epoch');
  const dispatching = pending(supervisor(casHeld.hook).dispatch(casFirst.turn, casFirst.leaseId, 'Critique'));
  const casPid = await holderPid(casHeld, [dispatching]);
  const bumping = pending(provision(race, async sql => { await bump(sql); }));
  await waiterOn(db, casHeld, casPid, [dispatching, bumping], 'epoch bump waits on the CAS', raceLogin);
  casHeld.release();
  assert.notEqual((await dispatching).kind, 'refused');
  await bumping;
  assert.equal(sessions.length, 1);
  assert.deepEqual(await slot(casFirst), { state: 'dispatched', sessions: 1, launched: 1 });
  assert.deepEqual(await supervisor().dispatch(casFirst.turn, casFirst.leaseId, 'Critique'), { kind: 'refused' });
  assert.deepEqual(await supervisor().dispatch(afterBump.turn, afterBump.leaseId, 'Critique'), { kind: 'refused' });
  assert.equal(sessions.length, 1);
  assert.deepEqual(await slot(afterBump), { state: 'pending', sessions: 0, launched: 0 });
  // Restore the epoch (superuser, the forward-only trigger bypassed) so the writer-first order starts from a live attempt.
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    await sql.query('UPDATE v2.grant_epochs SET revoke_epoch = revoke_epoch - 1 WHERE scope_id = $1 AND grant_id = $2', [secondScope, readGrant.grantId]);
  }));
  assert.equal(await planning.verify(second.claimRef), true);

  // Writer first: the bump pauses before commit holding recovery_gate FOR UPDATE; the CAS waits on it, then refuses. The
  // start stays pending, nothing launches, no session.
  const bumpHeld = holdInTransaction('I5 epoch-first');
  const bumpingFirst = pending(provision(race, async sql => { await bump(sql); await bumpHeld.hook(sql); }));
  const bumpPid = await holderPid(bumpHeld, [bumpingFirst]);
  const blockedCas = pending(supervisor().dispatch(writerFirst.turn, writerFirst.leaseId, 'Critique'));
  await waiterOn(db, bumpHeld, bumpPid, [bumpingFirst, blockedCas], 'CAS waits on the epoch bump', raceLogin);
  bumpHeld.release();
  await bumpingFirst;
  assert.deepEqual(await blockedCas, { kind: 'refused' });
  assert.equal(sessions.length, 1);
  assert.deepEqual(await slot(writerFirst), { state: 'pending', sessions: 0, launched: 0 });
  t.diagnostic(JSON.stringify({ case: 'tgp-i5-policy', durationMs: Math.round(performance.now() - began) }));
}

// Database 2, the journaled revoke against publish. Goal 601: a committed tombstone of the cited lineage document denies;
// then the read-grant revoke first (publish waits on Recovery, then denies). Goal 602: publish first (Recovery waits on it).
export async function telegramRevokePublishRaces(t: TestContext, db: RaceDatabase) {
  const began = performance.now();
  const { admin } = db;
  const { attempt } = await twoGoalLane(db, 'pg-i5-revoke-publish');
  const [appLogin, recoveryLogin] = [await loginOf(db.app), await loginOf(db.recovery)];
  const readGrantOf = async (target: ClaimedAttempt) => {
    const grant = await claimedAttemptPorts(target).planning.grantOf({ attemptId: target.receipt.attemptId }, 'caller_evidence_read');
    assert.ok(grant);
    return grant;
  };

  const first = await attempt(601);
  const bound = await boundForPublish(t, db, first);
  await new Recovery(db.recovery, db.journal).apply({ kind: 'tombstone_document', scope: first.goal.scope, brainId: bound.file.brain,
    targetId: bound.file.ref.evidenceId, commandId: 'tgp-i5-tombstone' });
  await assert.rejects(bound.publish(), denied('claimed_review_document'));
  assert.deepEqual(await bound.state(), bound.before);

  const firstGrant = await readGrantOf(first);
  const revokeFirst = heldRecovery(db, 'I5 read-grant revoke-first publish');
  const revoking = pending(revokeFirst.recovery.apply({ kind: 'revoke_grant', scope: first.goal.scope, targetId: firstGrant.grantId,
    commandId: 'tgp-i5-revoke-publish-first' }));
  const revokePid = await holderPid(revokeFirst.held, [revoking]);
  const blockedPublish = pending(bound.publish());
  await waiterOn(db, revokeFirst.held, revokePid, [revoking, blockedPublish], 'publish waits on Recovery', appLogin);
  revokeFirst.held.release();
  await revoking;
  await assert.rejects(blockedPublish, denied('planning_grant_revoked'));
  assert.deepEqual(await bound.state(), bound.before);

  const second = await attempt(602);
  const secondBound = await boundForPublish(t, db, second);
  const secondGrant = await readGrantOf(second);
  const publishHeld = holdInTransaction('I5 publish-first read-grant revoke');
  const publishing = pending(secondBound.publish(publishHeld.hook));
  const publishPid = await holderPid(publishHeld, [publishing]);
  const revokeAfter = pending(new Recovery(db.recovery, db.journal).apply({ kind: 'revoke_grant', scope: second.goal.scope,
    targetId: secondGrant.grantId, commandId: 'tgp-i5-revoke-after-publish' }));
  await waiterOn(db, publishHeld, publishPid, [publishing, revokeAfter], 'Recovery waits on publish', recoveryLogin);
  publishHeld.release();
  await publishing;
  await revokeAfter;
  await published(secondBound, second);
  assert.equal((await one(admin, `SELECT count(*)::int AS n FROM v2.denials WHERE scope_id = $1 AND kind = 'revoke_grant' AND target_id = $2`,
    [scopeKey(second.goal.scope), secondGrant.grantId]))?.n, 1);
  t.diagnostic(JSON.stringify({ case: 'tgp-i5-revoke-publish', durationMs: Math.round(performance.now() - began) }));
}

// Database 3, the journaled revoke against the critic compare-and-set. Goal 601: CAS first (Recovery waits through the
// CAS's commit; one launch; replay none; a fresh pending slot refuses). Goal 602: revoke first (the CAS waits, refuses).
export async function telegramRevokeCriticRaces(t: TestContext, db: RaceDatabase) {
  const began = performance.now();
  const { attempt } = await twoGoalLane(db, 'pg-i5-revoke-critic');
  const [raceLogin, recoveryLogin] = [await loginOf(db.race), await loginOf(db.recovery)];
  const directory = mkdtempSync(join(tmpdir(), 'tgp-i5-critic-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const readGrantOf = async (target: ClaimedAttempt) => {
    const grant = await claimedAttemptPorts(target).planning.grantOf({ attemptId: target.receipt.attemptId }, 'caller_evidence_read');
    assert.ok(grant);
    return grant;
  };

  const first = await attempt(601);
  const firstCritics = await pendingCritics(db, first, await handedOff(first), 2, join(directory, 'first'));
  const [casFirst, fresh] = firstCritics.critics as [typeof firstCritics.critics[0], typeof firstCritics.critics[0]];
  const firstGrant = await readGrantOf(first);
  const casHeld = holdInTransaction('I5 CAS-first read-grant revoke');
  const dispatching = pending(firstCritics.supervisor(casHeld.hook).dispatch(casFirst.turn, casFirst.leaseId, 'Critique'));
  const casPid = await holderPid(casHeld, [dispatching]);
  const revokeAfter = pending(new Recovery(db.recovery, db.journal).apply({ kind: 'revoke_grant', scope: first.goal.scope,
    targetId: firstGrant.grantId, commandId: 'tgp-i5-revoke-after-cas' }));
  await waiterOn(db, casHeld, casPid, [dispatching, revokeAfter], 'Recovery waits on the CAS', recoveryLogin);
  casHeld.release();
  assert.notEqual((await dispatching).kind, 'refused');
  await revokeAfter;
  assert.equal(firstCritics.sessions.length, 1);
  assert.deepEqual(await firstCritics.slot(casFirst), { state: 'dispatched', sessions: 1, launched: 1 });
  assert.deepEqual(await firstCritics.supervisor().dispatch(casFirst.turn, casFirst.leaseId, 'Critique'), { kind: 'refused' });
  assert.deepEqual(await firstCritics.supervisor().dispatch(fresh.turn, fresh.leaseId, 'Critique'), { kind: 'refused' });
  assert.equal(firstCritics.sessions.length, 1);
  assert.deepEqual(await firstCritics.slot(fresh), { state: 'pending', sessions: 0, launched: 0 });

  const second = await attempt(602);
  const secondCritics = await pendingCritics(db, second, await handedOff(second), 1, join(directory, 'second'));
  const [writerFirst] = secondCritics.critics as [typeof secondCritics.critics[0]];
  const secondGrant = await readGrantOf(second);
  const revokeFirst = heldRecovery(db, 'I5 read-grant revoke-first CAS');
  const revoking = pending(revokeFirst.recovery.apply({ kind: 'revoke_grant', scope: second.goal.scope, targetId: secondGrant.grantId,
    commandId: 'tgp-i5-revoke-before-cas' }));
  const revokePid = await holderPid(revokeFirst.held, [revoking]);
  const blockedCas = pending(secondCritics.supervisor().dispatch(writerFirst.turn, writerFirst.leaseId, 'Critique'));
  await waiterOn(db, revokeFirst.held, revokePid, [revoking, blockedCas], 'CAS waits on Recovery', raceLogin);
  revokeFirst.held.release();
  await revoking;
  assert.deepEqual(await blockedCas, { kind: 'refused' });
  assert.equal(secondCritics.sessions.length, 0);
  assert.deepEqual(await secondCritics.slot(writerFirst), { state: 'pending', sessions: 0, launched: 0 });
  t.diagnostic(JSON.stringify({ case: 'tgp-i5-revoke-critic', durationMs: Math.round(performance.now() - began) }));
}
