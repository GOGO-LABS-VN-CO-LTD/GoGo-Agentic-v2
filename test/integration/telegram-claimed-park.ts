import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import { launchFailure } from '../../src/contracts/cli-diagnostics.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { PRE_TURN_AUTH_EXIT } from '../../src/launcher/pins.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { ClaimedReconciler } from '../../src/persistence/telegram-planning-trusted.ts';
import type { CliSpawn } from '../../src/persistence/telegram-planning-trusted.ts';
import { claimedPublishCommand } from '../../src/reasoning/claimed-critique.ts';
import { claimedMayProceed, claimedReadbackAsk, readbackClaimedPark, recordClaimedCritique } from '../../src/temporal/workflows/claimed-planning.ts';
import { claimedCritiqueReplySchema, claimedReadbackReplySchema } from '../../src/temporal/workflows/schema.ts';
import type { ClaimedPlanning } from '../../src/temporal/workflows/claimed-planning.ts';
import type { ClaimedAttempt } from './fixtures/claimed-attempt.ts';
import { claimedCriticHarness } from './fixtures/claimed-attempt.ts';
import { fixtureBroker } from './pg-fixture.ts';
import { handedOff, twoGoalLane } from './telegram-claimed-races.ts';

const signal = new AbortController().signal;
type ParkDb = { admin: ConnectionPool; app: ConnectionPool; attester: ConnectionPool; journal: DenialJournal; owner: TenantContext };

// The critic exits on a pre-turn authentication refusal: a terminal receipt that reported nothing (unavailable).
const unavailableRun: CliSpawn = () => Promise.resolve({ receipt: { servedSource: null, served: null, providerRequestId: null,
  raw: { source: 'unavailable' as const, reason: 'not_reported' as const }, preTurnRefusal: 'auth' as const,
  failure: launchFailure(PRE_TURN_AUTH_EXIT, '', 'auth') }, output: null });
// The critic exits with nothing the supervisor accepts: the start's outcome is not known (no receipt, no settlement).
const unreportedRun: CliSpawn = () => Promise.resolve(JSON.parse('{"receipt":{},"output":null}') as Awaited<ReturnType<CliSpawn>>);

// TGP-P1b slice 4 (#574, tgp1b-i6c2-schedule.md §2) on real roles, two separate cases on one lane: Goal 601's first critic
// is unavailable, Goal 602's first critic exits unreported (outcome unknown). Each parks with its own code, the slot and
// the request digest (the durable Temporal state's record); the attester's committed schedule stays; zero deferred and
// zero verdict entries; the next slot never starts; the publish binding parks. A restart (a new composition) and a
// duplicate wake (two more re-runs) answer the same park, start no second CLI session, and leave the rows as they were.
// Before Goal 601's first review, the Owner's direct-input authorization is revoked: the attester denies the schedule, so
// the review parks at stage `schedule` with no slot or digest (tgp1b-park-clear-decision.md), zero rows, zero dispatch.
// I6c-3 step 1 (tgp1b-park-clear-decision.md), on Goal 602's reconciliation park: the trusted readback refuses any other
// park, slot, digest or attempt before reading, and a slot that never started is not started by it; while the start's lease runs, and after it ends but before the reconciler
// closes the session, the readback answers the same park (a reconciler tick alone never advances the slot); once the
// reconciler closed the session as lost, the readback parks `claimed_critic_unavailable` (terminal) with zero new starts
// and zero verdicts, and the guarded transition asks no further readback.
// NOT here: the Goal workflow scheduling the activity under `patched('telegram-claimed-planning-v1')` (I6c-3 step 3).
export async function telegramClaimedParkCases(t: TestContext, db: ParkDb) {
  const { attempt } = await twoGoalLane(db, 'pg-tgp-park');
  await parkCase(t, db, await attempt(601), unavailableRun, 'claimed_critic_unavailable', true);
  await parkCase(t, db, await attempt(602), unreportedRun, 'claimed_planning_reconciliation_required', false);
}

async function parkCase(t: TestContext, db: ParkDb, claimed: ClaimedAttempt, run: CliSpawn, code: string, scheduleFirst: boolean) {
  const ready = await handedOff(claimed);
  const directory = mkdtempSync(join(tmpdir(), 'tgp-park-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { compose, sessions } = await claimedCriticHarness(claimed, { turns: ready.turns, facts: ready.facts, directory,
    attestor: fixtureBroker(db.attester, db.journal, true), run });
  const scope = scopeKey(claimed.goal.scope);
  const [firstRequest] = ready.requests;
  const [firstDigest] = ready.requestDigests;
  assert.ok(firstRequest && firstDigest && ready.requests.length > 1, code);
  const rows = async () => z.object({ schedules: z.int(), verdicts: z.int(), deferred: z.int(), sessions: z.int(), turns: z.int() })
    .parse((await withConnection(db.admin, sql => sql.query(`SELECT
      (SELECT count(*)::int FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $2 AND body->>'kind' = 'schedule') AS schedules,
      (SELECT count(*)::int FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $2 AND body->>'kind' = 'verdict') AS verdicts,
      (SELECT count(*)::int FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $2 AND body->>'kind' = 'deferred') AS deferred,
      (SELECT count(*)::int FROM v2.telegram_planning_cli_sessions c JOIN v2.telegram_planning_turns u USING (scope_id, turn_id)
        WHERE c.scope_id = $1 AND u.attempt_id = $3) AS sessions,
      (SELECT count(*)::int FROM v2.telegram_planning_turns WHERE scope_id = $1 AND attempt_id = $3 AND slot LIKE 'critique-%') AS turns`,
    [scope, claimed.goal.goalId, claimed.claimRef.attemptId]))).rows[0]);
  const review = () => compose(ready.requestDigests, ready.challenger).critic.review(claimed.worker, ready.candidate, ready.critique, signal);
  const expected = { kind: 'parked', stage: 'critic', code, slot: firstRequest.slot, requestDigest: firstDigest };
  const empty = { schedules: 0, verdicts: 0, deferred: 0, sessions: 0, turns: 0 };

  if (scheduleFirst) {
    const authorizationId = claimed.claims.directInputUse?.authorizationId;
    assert.ok(authorizationId);
    const setRevoked = (expression: string) => withConnection(db.admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL session_replication_role = replica');
      return (await sql.query(`UPDATE v2.telegram_planning_input_authorizations SET revoked_at = ${expression}
        WHERE scope_id = $1 AND authorization_id = $2`, [scope, authorizationId])).rowCount;
    }));
    assert.equal(await setRevoked('now()'), 1);
    // The worker's ClaimedCritic over the requests already built: the schedule is the first step and it is denied.
    for (let wake = 0; wake < 2; wake++) {
      const denied = await compose(ready.requestDigests, ready.challenger).claimed.review(claimed.worker, claimed.claimRef.attemptId,
        ready.candidate, ready.requests, signal);
      assert.deepEqual(denied, { kind: 'parked', stage: 'schedule', code: 'claimed_schedule_direct_input' }, JSON.stringify(denied));
      const scheduleState = recordClaimedCritique({ attemptId: claimed.claimRef.attemptId, park: null }, claimedCritiqueReplySchema.parse(denied));
      assert.deepEqual(scheduleState.park, { stage: 'schedule', code: 'claimed_schedule_direct_input' });
      assert.equal(claimedMayProceed(scheduleState), false);
    }
    assert.deepEqual(await rows(), empty);
    assert.equal(sessions.length, 0);
    assert.equal(await setRevoked('NULL'), 1);
  }

  const first = await review();
  assert.deepEqual(first, expected, JSON.stringify(first));
  assert.equal(canonicalDigest(firstRequest), firstDigest);
  const parkedRows = await rows();
  // One schedule (committed before the first dispatch), no verdict, nothing deferred, one CLI session of the first slot.
  assert.deepEqual(parkedRows, { schedules: 1, verdicts: 0, deferred: 0, sessions: 1, turns: 1 }, code);
  assert.equal(sessions.length, 1, code);
  // The durable Temporal state records the park; nothing proceeds.
  const state = recordClaimedCritique({ attemptId: claimed.claimRef.attemptId, park: null }, claimedCritiqueReplySchema.parse(first));
  assert.deepEqual(state, { attemptId: claimed.claimRef.attemptId,
    park: { stage: 'critic', code, slot: firstRequest.slot, requestDigest: firstDigest } });
  assert.equal(claimedMayProceed(state), false);

  // Restart (a new composition) and a duplicate wake: the same park, no second session, the rows unchanged.
  let durable: ClaimedPlanning = state;
  for (let wake = 0; wake < 3; wake++) {
    const again = await review();
    assert.deepEqual(again, expected, `${code} wake ${wake}: ${JSON.stringify(again)}`);
    durable = recordClaimedCritique(durable, claimedCritiqueReplySchema.parse(again));
  }
  assert.equal(durable, state);
  assert.deepEqual(await rows(), parkedRows, code);
  assert.equal(sessions.length, 1, code);
  // The publish binding parks: the critique is not attested.
  const { command, requestHash } = claimedPublishCommand(claimed.claimRef, ready.candidate);
  assert.deepEqual(await ready.turns.bindPublish(claimed.claimRef, { commandId: command.commandId, requestHash,
    expectedRevision: command.expectedRevision }), { kind: 'parked', code: 'critique_unattested' }, code);
  if (code === 'claimed_planning_reconciliation_required') await readbackRows(db, claimed, ready, compose, sessions, rows, parkedRows, durable);
}

async function readbackRows(db: ParkDb, claimed: ClaimedAttempt, ready: Awaited<ReturnType<typeof handedOff>>,
  compose: Awaited<ReturnType<typeof claimedCriticHarness>>['compose'], sessions: readonly string[],
  rows: () => Promise<Record<string, number>>, parkedRows: Record<string, number>, durable: ClaimedPlanning) {
  const attemptId = claimed.claimRef.attemptId;
  const scope = scopeKey(claimed.goal.scope);
  const ask = claimedReadbackAsk(durable);
  assert.ok(ask && durable.park?.stage === 'critic');
  const park = durable.park;
  const readback = (asked = park, attempt = attemptId) => compose(ready.requestDigests, ready.challenger).claimed
    .readback(claimed.worker, attempt, ready.requests, asked, signal);
  const unchanged = async (label: string) => {
    assert.deepEqual(await rows(), parkedRows, label);
    assert.equal(sessions.length, 1, label);
  };
  // Refused before any read: another park, slot, digest or attempt.
  await assert.rejects(readback({ ...park, stage: 'verdict' }), /claimed_readback_park/u);
  await assert.rejects(readback({ ...park, code: 'claimed_critic_unavailable' }), /claimed_readback_park/u);
  await assert.rejects(readback({ ...park, slot: ready.requests[1]!.slot }), /claimed_readback_request/u);
  await assert.rejects(readback({ ...park, requestDigest: ready.requestDigests[1]! }), /claimed_readback_request/u);
  await assert.rejects(readback(park, `tgp-attempt-${'9'.repeat(64)}`), /claimed_critique_binding/u);
  // The next sealed slot never started: its readback reads nothing to settle and starts nothing.
  const next = { ...park, slot: ready.requests[1]!.slot, requestDigest: ready.requestDigests[1]! };
  await assert.rejects(readback(next), /claimed_critique_not_started/u);
  await unchanged('refused readbacks');
  // Pending: the lease still runs. The same park, twice (restart, duplicate wake); the durable state does not move.
  for (let wake = 0; wake < 2; wake++) {
    const pending = claimedReadbackReplySchema.parse(await readback());
    assert.deepEqual(pending, { kind: 'parked', ...park });
    assert.equal(readbackClaimedPark(durable, ask, pending), durable);
  }
  await unchanged('pending readback');
  // The lease ends. Before the reconciler closes the session: still the same park.
  const turnId = z.object({ turn_id: z.string() }).parse((await withConnection(db.admin, sql => sql.query(
    'SELECT turn_id FROM v2.telegram_planning_turns WHERE scope_id = $1 AND attempt_id = $2 AND slot = $3',
    [scope, attemptId, `critique-${park.requestDigest}`]))).rows[0]).turn_id;
  assert.equal(await withConnection(db.admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    return (await sql.query(`UPDATE v2.telegram_planning_starts SET lease_expires_at = clock_timestamp()
      WHERE scope_id = $1 AND turn_id = $2`, [scope, turnId])).rowCount;
  })), 1);
  assert.deepEqual(await readback(), { kind: 'parked', ...park });
  await unchanged('expired, unreconciled');
  // The reconciler closes the session from the supervisor's recorded end. That alone moves nothing in the durable state.
  const reconciler = new ClaimedReconciler(db.admin, claimed.binding.environmentId);
  const queued = (await reconciler.queue(claimed.goal.scope)).filter(row => row.turnId === turnId);
  assert.equal(queued.length, 1, JSON.stringify(queued));
  const [row] = queued;
  assert.ok(row?.route === 'claude_cli');
  assert.equal(await reconciler.closeCliSession(claimed.goal.scope, row), 'reconciled');
  assert.equal(claimedReadbackAsk(durable)?.slot, park.slot);
  // Lost: the readback settles it (lost_response) and parks `claimed_critic_unavailable`: no new start, no verdict.
  const lost = claimedReadbackReplySchema.parse(await readback());
  assert.deepEqual(lost, { kind: 'parked', stage: 'critic', code: 'claimed_critic_unavailable', slot: park.slot, requestDigest: park.requestDigest });
  const after = readbackClaimedPark(durable, ask, lost);
  assert.deepEqual(after.park, { stage: 'critic', code: 'claimed_critic_unavailable', slot: park.slot, requestDigest: park.requestDigest });
  assert.equal(claimedReadbackAsk(after), null);
  assert.equal(claimedMayProceed(after), false);
  // A replayed readback (the stale ask) answers the same; the guarded state ignores it.
  const replay = claimedReadbackReplySchema.parse(await readback());
  assert.deepEqual(replay, lost);
  assert.equal(readbackClaimedPark(after, ask, replay), after);
  await unchanged('lost readback');
}
