import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../src/persistence/brain.ts';
import { Commands } from '../../src/persistence/commands.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { claimTelegramPlanning } from '../../src/persistence/telegram-planning-claim.ts';
import { TelegramPlanningTurns } from '../../src/persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import { claimedPublishCommand, publishClaimedCandidate } from '../../src/reasoning/claimed-critique.ts';
import { fixtureBroker } from './pg-fixture.ts';
import { assembleClaimedAttempt, claimedAttemptPorts, claimedCriticHarness, claimedWorkerCommands, settleClaimedSynthesis }
  from './fixtures/claimed-attempt.ts';
import type { ClaimedAttempt } from './fixtures/claimed-attempt.ts';
import { telegramProductionLaneFixture, telegramText } from './fixtures/telegram-lane.ts';
import { commissionTelegramPlanning, projectGoalCreate } from './fixtures/telegram-planning-lane.ts';
import { prepareClaimedSynthesis } from './telegram-planning-start.ts';
import { revokeTelegramPlanningDirectInput } from '../../src/persistence/telegram-planning-manifest.ts';
import { blockedBy, holderPid, holdInTransaction, pending } from './fixtures/lock-barrier.ts';
import { telegramSnapshotTestKey } from './telegram-planning-turns.ts';

// TGP-P1b I3b (#574, tgp1b-i3a-decisions.md rulings 3 and 5) on its own database, commissioned at the fixture default cap
// (one planner turn): a fresh claimed attempt end to end on real roles. Synthesis through the real provider adapter;
// candidate and the exact critique requests from durable inputs; the four dependencies-profile critic slots as claimed
// Claude CLI turns through the real launcher supervisor and claimedCritiqueDispatch; PlanCritic attesting each verdict
// through PostgresCritiqueLedger; bind at candidate.revision - 1; publish through the worker's Commands with
// claimedCommandAuthority, its review read on the publish transaction (I4, 0129); both orders against the Owner's
// direct-input revoke proven with pg_blocking_pids; an ACK-loss resubmission; a row-5 restart after a blocked slot with
// durable zero-effect counts.
// Test qualification: the attesting writer is the fixture `runtime_admin` login (fixtureBroker, assumeAppRole). It proves
// the flow, not the production critique-writer login of the claimed worker (an I6 composition item).
export async function telegramPublishCase(t: TestContext, { admin, app, attester, journal, owner, race }: {
  admin: ConnectionPool; app: ConnectionPool; attester: ConnectionPool; journal: DenialAuthority; owner: TenantContext;
  race: ConnectionPool }) {
  const began = performance.now();
  const signal = new AbortController().signal;
  const lane = await telegramProductionLaneFixture(admin, app, journal, owner, 'pg-publish');
  lane.temporal.down = false;
  await lane.run([telegramText(1, '/goal-new@ProjectBot Thêm validation cho input', 601)]);
  const goal = lane.goal(601);
  const commission = await commissionTelegramPlanning(admin, app, journal, owner, lane.route);
  const { binding, workerBroker, worker } = commission;
  const claimed = await claimTelegramPlanning(workerBroker.transactions, worker, await projectGoalCreate(admin, goal), binding);
  assert.equal(claimed.kind, 'claimed');
  if (claimed.kind !== 'claimed') throw new Error('unreachable');
  const { receipt } = claimed;
  const claims = claimed.manifest.claims;
  const claimRef = { attemptId: receipt.attemptId, planId: receipt.planId, grantId: receipt.grant.grantId, grantSetDigest: receipt.grantSetDigest };
  const snapshots = new ArtifactEncryption(() => Promise.resolve(telegramSnapshotTestKey));
  const intake = lane.intakeCommission;
  const decrypt: ArtifactDecryptor = (keyId, ciphertext, sealed) => keyId === intake.keyId
    ? intake.encryption.open(keyId, ciphertext, sealed) : snapshots.open(keyId, ciphertext, sealed);
  const prepared = await prepareClaimedSynthesis({ admin, claims, worker, workerBroker, binding, decrypt }, { goal, receipt, claimRef });
  const attempt: ClaimedAttempt = { admin, workerBroker, worker, binding, claims, goal, receipt, claimRef, decrypt, ...prepared };
  const { planning } = claimedAttemptPorts(attempt);
  const scope = scopeKey(goal.scope);
  const environmentId = binding.environmentId;
  const one = async (statement: string, values: unknown[] = []) => withConnection(admin, async sql => (await sql.query(statement, values)).rows[0]);

  // Synthesis, then the candidate and its four requests; the handoff seals them.
  const { store: synthesis } = await settleClaimedSynthesis(attempt);
  const first = await assembleClaimedAttempt(attempt, synthesis);
  assert.deepEqual(first.requests.map(request => [request.profile, request.slot]),
    ['ba', 'architecture', 'qa', 'security'].map(slot => ['dependencies', slot]));
  const turns = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  const handoff = await turns.handoff(claimRef, first.candidate.plan, first.requestDigests);
  assert.deepEqual(handoff, { kind: 'recorded', candidateRevision: first.candidate.plan.revision, candidateDigest: first.candidate.digest });
  const facts = await turns.facts(claimRef);
  assert.ok(facts);

  // The launcher supervisor and a fresh worker composition per call (a restart), from the reusable fixture.
  const directory = mkdtempSync(join(tmpdir(), 'tgp-publish-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { sessions, criticTurn, compose } = await claimedCriticHarness(attempt, { turns, facts, directory,
    attestor: fixtureBroker(attester, journal, true) });
  const criticInvocations = first.requestDigests.map(requestDigest => criticTurn(requestDigest).invocation.invocationId);
  const effects = async () => z.object({ starts: z.int(), sessions: z.int(), verdicts: z.int(), plans: z.int(), inbox: z.int(),
    handoffs: z.int(), bound: z.string().nullable() }).parse(await one(`SELECT
      (SELECT count(*)::int FROM v2.telegram_planning_starts WHERE scope_id = $1 AND invocation_id = ANY($2)) AS starts,
      (SELECT count(*)::int FROM v2.telegram_planning_cli_sessions WHERE scope_id = $1 AND invocation_id = ANY($2)) AS sessions,
      (SELECT count(*)::int FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $3 AND attested AND body->>'kind' = 'verdict') AS verdicts,
      (SELECT count(*)::int FROM v2.plan_versions WHERE scope_id = $1 AND goal_id = $3) AS plans,
      (SELECT count(*)::int FROM v2.inbox WHERE scope_id = $1 AND goal_id = $3 AND command_id = $4) AS inbox,
      (SELECT count(*)::int FROM v2.telegram_planning_handoffs WHERE scope_id = $1 AND attempt_id = $5) AS handoffs,
      (SELECT command_id FROM v2.telegram_planning_handoffs WHERE scope_id = $1 AND attempt_id = $5) AS bound`,
  [scope, criticInvocations, goal.goalId, claimedPublishCommand(claimRef, first.candidate).command.commandId, claimRef.attemptId]));

  // Row 5, slot after blocked: the first slot runs and is attested; the attempt's export grant then expires before the
  // second slot's prepare, which parks. Nothing further starts, no CLI session, no publish.
  const exportGrant = await planning.grantOf({ attemptId: receipt.attemptId }, 'caller_evidence_export');
  assert.ok(exportGrant?.expiresAt);
  const setExportExpiry = (expression: string) => withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    for (const table of ['grants', 'telegram_planning_attempt_grants']) {
      await sql.query(`UPDATE v2.${table} SET expires_at = ${expression} WHERE scope_id = $1 AND grant_id = $2`, [scope, exportGrant.grantId]);
    }
  }));
  const blockSecond = (turn: ClaimedTurn) => turn.requestDigest === first.requestDigests[1] ? setExportExpiry("issued_at + interval '1 millisecond'")
    : Promise.resolve();
  const blocked = compose(first.requestDigests, first.challenger, blockSecond);
  await assert.rejects(blocked.critic.review(worker, first.candidate, first.critique, signal),
    (error: unknown) => error instanceof Error && error.message === 'claimed_critique_grant_expired');
  const afterBlock = { starts: 1, sessions: 1, verdicts: 1, plans: 0, inbox: 0, handoffs: 1, bound: null };
  assert.deepEqual(await effects(), afterBlock);
  // A restart while still blocked: zero additional provider starts, CLI sessions or publishes, later slots included.
  await assert.rejects(compose(first.requestDigests, first.challenger).critic.review(worker, first.candidate, first.critique, signal));
  assert.deepEqual(await effects(), afterBlock);
  assert.equal(sessions.length, 1);
  // The bind refuses while slots are unattested; nothing is bound.
  const publishPorts = (commands: Pick<Commands, 'execute'>) => ({ worker, turns, commands });
  const noSubmit = { execute: () => assert.fail('nothing is submitted before the bind') };
  assert.deepEqual(await publishClaimedCandidate(publishPorts(noSubmit), claimRef, first.candidate), { kind: 'parked', code: 'grant_expired' });
  await setExportExpiry(`'${exportGrant.expiresAt}'::timestamptz`);
  assert.deepEqual(await publishClaimedCandidate(publishPorts(noSubmit), claimRef, first.candidate), { kind: 'parked', code: 'critique_unattested' });
  assert.deepEqual(await effects(), afterBlock);

  // Restart on the same attempt: rebuilt from stored inputs, the same candidate bytes, the same ordered request digests and
  // the one persisted handoff (a replay).
  const again = await assembleClaimedAttempt(attempt, synthesis);
  assert.equal(again.candidate.canonicalBytes, first.candidate.canonicalBytes);
  assert.deepEqual(again.requestDigests, first.requestDigests);
  assert.deepEqual(await turns.handoff(claimRef, again.candidate.plan, again.requestDigests), handoff);
  const resumed = compose(again.requestDigests, again.challenger);
  const reviewed = await resumed.critic.review(worker, again.candidate, again.critique, signal);
  assert.deepEqual([reviewed.kind, 'ready' in reviewed && reviewed.ready], ['reviewed', true], JSON.stringify(reviewed));
  assert.deepEqual(await effects(), { ...afterBlock, starts: 4, sessions: 4, verdicts: 4 });
  // Each attested verdict carries the readback fields of its own slot, derived by the attester from durable rows (its
  // request digest, the CLI session bound to that slot's start, the slot's invocation, the receipt binding of the
  // committed envelope digest). A restart's dispatch settles from storage (no new session) and answers status only.
  const verdicts = (await withConnection(admin, sql => sql.query(`SELECT body FROM v2.plan_critique_entries
    WHERE scope_id = $1 AND goal_id = $2 AND attested AND body->>'kind' = 'verdict'`, [scope, goal.goalId]))).rows
    .map(row => row.body as { slot: string; requestDigest: string; sessionId: string; invocationId: string; receipt: { digest: string } });
  for (const [index, request] of again.requests.entries()) {
    const reply = await compose(again.requestDigests, again.challenger).dispatch.run(worker, request, signal);
    assert.deepEqual(reply, { kind: 'observed' });
    const verdict = verdicts.find(item => item.slot === request.slot);
    assert.ok(verdict);
    const durable = z.object({ session_id: z.string(), envelope_digest: z.string() }).parse(await one(`SELECT c.session_id::text AS session_id,
      r.envelope_digest FROM v2.telegram_planning_cli_sessions c JOIN v2.telegram_planning_receipts r ON (r.scope_id, r.turn_id) = (c.scope_id, c.turn_id)
      WHERE c.scope_id = $1 AND c.turn_id = $2 AND c.launched_at IS NOT NULL`, [scope, criticTurn(again.requestDigests[index]!).turnId]));
    assert.deepEqual([verdict.requestDigest, verdict.sessionId, verdict.invocationId, verdict.receipt.digest],
      [again.requestDigests[index], durable.session_id, criticInvocations[index], durable.envelope_digest]);
  }
  assert.equal(sessions.length, 4);
  assert.equal(new Set(verdicts.map(item => item.sessionId)).size, 4);

  // Bind once at candidate.revision - 1; the identical envelope then goes through the worker's Commands with the claimed
  // resolver wired in (the publish grant is the attempt's). I4 (tgp1b-i3a-decisions.md ruling 4): the publish reads its
  // review evidence on its own transaction (0129), so it needs no other worker connection behind its fences, and both
  // orders against the Owner's direct-input revoke serialize on the route-manifest key.
  const commands = claimedWorkerCommands(attempt);
  const head = async () => z.object({ revision: z.coerce.number(), plan_id: z.string().nullable(), admission_open: z.boolean(), sequence: z.coerce.number() })
    .parse(await one('SELECT revision, plan_id, admission_open, sequence FROM v2.goal_heads WHERE scope_id = $1 AND goal_id = $2', [scope, goal.goalId]));
  const before = await head();
  assert.equal(before.revision, again.candidate.plan.revision - 1);
  const { command, requestHash } = claimedPublishCommand(claimRef, again.candidate);
  assert.deepEqual(await turns.bindPublish(claimRef, { commandId: command.commandId, requestHash, expectedRevision: command.expectedRevision }),
    { kind: 'bound', commandId: command.commandId, expectedRevision: command.expectedRevision });
  const boundEffects = { ...afterBlock, starts: 4, sessions: 4, verdicts: 4, bound: command.commandId };
  assert.deepEqual(await effects(), boundEffects);
  const restoreAuthorization = async () => assert.equal(await withConnection(admin, async sql => (await sql.query(
    `UPDATE v2.telegram_planning_input_authorizations SET revoked_at = NULL WHERE (environment_id, route_id, authorization_id) = ($1,$2,$3)`,
    [environmentId, binding.route.routeId, 'direct-input-1'])).rowCount), 1);
  // Revoke first: the revoke holds the route-manifest key exclusive and is paused before commit; the publish waits on it
  // (pg_blocking_pids), then sees the revoked authorization and denies with zero publish effects.
  const revokeHeld = holdInTransaction('publish revoke-first');
  const revoking = pending(revokeTelegramPlanningDirectInput(race, binding, 'direct-input-1', revokeHeld.hook));
  const revokePid = await holderPid(revokeHeld, [revoking]);
  const blockedPublish = pending(commands.execute(worker, command));
  assert.equal((await blockedBy(admin, revokeHeld, revokePid, [revoking, blockedPublish], 'publish waits on revoke')).length, 1);
  revokeHeld.release();
  assert.equal(await revoking, true);
  await assert.rejects(blockedPublish, (error: unknown) => error instanceof Error && error.message === 'claimed_review_direct_input');
  assert.deepEqual(await head(), before);
  assert.deepEqual(await effects(), boundEffects);
  await restoreAuthorization();
  // Publish first: the publish holds its fences and the Goal head (paused once the resolver holds them); the revoke waits
  // on it, the publish commits once, then the revoke commits.
  const publishHeld = holdInTransaction('publish-first');
  const publishing = pending(claimedWorkerCommands(attempt, publishHeld.hook).execute(worker, command));
  const publishPid = await holderPid(publishHeld, [publishing]);
  const revokeAfter = pending(revokeTelegramPlanningDirectInput(race, binding, 'direct-input-1'));
  assert.equal((await blockedBy(admin, publishHeld, publishPid, [publishing, revokeAfter], 'revoke waits on publish')).length, 1);
  publishHeld.release();
  const event = await publishing;
  assert.equal(await revokeAfter, true);
  const published = { kind: 'published' as const, command, event };
  const after = await head();
  assert.deepEqual([after.plan_id, after.admission_open, after.sequence], [claimRef.planId, false, before.sequence + 1]);
  const publishedEffects = { ...boundEffects, plans: 1, inbox: 1 };
  assert.deepEqual(await effects(), publishedEffects);
  await restoreAuthorization();
  // ACK loss: the same worker rebuilds and resubmits the identical bound envelope; the complete receipt equals the
  // original, and nothing moves.
  const replayed = await publishClaimedCandidate(publishPorts(commands), claimRef, again.candidate);
  assert.deepEqual(replayed, published);
  assert.deepEqual(await head(), after);
  assert.deepEqual(await effects(), publishedEffects);
  assert.equal(sessions.length, 4);
  t.diagnostic(JSON.stringify({ case: 'tgp-publish', durationMs: Math.round(performance.now() - began) }));
}
