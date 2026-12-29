import { MockActivityEnvironment } from '@temporalio/testing';
import { randomBytes } from 'node:crypto';
import type { BrainExecutionResolver } from '../../src/brain/activity.ts';
import type { ContextCollector } from '../../src/context/collection.ts';
import { PostgresBrainAudit } from '../../src/persistence/brain-audit.ts';
import { PostgresBrainSnapshots } from '../../src/persistence/brain-snapshots.ts';
import type { ClaimedDispatch } from '../../src/persistence/telegram-planning-trusted.ts';
import { createProductionBrain } from '../../src/reasoning/root.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { claimedActivities } from '../../src/temporal/activities.ts';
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
import { claimedCritiqueStep, claimedPublishStep, claimedReadbackStep, runClaimedStep, claimedSeal, claimedSynthesisReadback, claimedSynthesize, rebuildClaimedAttempt, verifySealed,
  ClaimedBrainUnavailable, claimedBrainTurn } from '../../src/reasoning/claimed-step.ts';
import { claimedSealedSchema } from '../../src/temporal/workflows/schema.ts';
import type { ClaimedStepPorts } from '../../src/reasoning/claimed-step.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { fixtureBroker } from './pg-fixture.ts';
import { claimedAttemptPorts, claimedCriticHarness, claimedStepFixture, claimedWorkerCommands, settleClaimedSynthesis }
  from './fixtures/claimed-attempt.ts';
import type { ClaimedAttempt } from './fixtures/claimed-attempt.ts';
import { telegramProductionLaneFixture, telegramText } from './fixtures/telegram-lane.ts';
import { commissionTelegramPlanning, projectGoalCreate } from './fixtures/telegram-planning-lane.ts';
import { ageClaimedLease, prepareClaimedSynthesis } from './telegram-planning-start.ts';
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
  const create = await projectGoalCreate(admin, goal);
  const claimed = await claimTelegramPlanning(workerBroker.transactions, worker, create, binding);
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
  const attempt: ClaimedAttempt = { admin, workerBroker, worker, binding, claims, goal, receipt, claimRef, decrypt, create, ...prepared };
  const { planning } = claimedAttemptPorts(attempt);
  const scope = scopeKey(goal.scope);
  const environmentId = binding.environmentId;
  const one = async (statement: string, values: unknown[] = []) => withConnection(admin, async sql => (await sql.query(statement, values)).rows[0]);

  // Synthesis, then (I6c-3 step 2, the production module claimed-step.ts) the seal: the candidate and its four requests
  // rebuilt from durable facts and the handoff recorded; a fresh worker rebuilds the same values.
  // I6c-3 step 4 (tgp1b-step3-gaps-decision.md 5): the production synthesis step run again while the start's lease is live
  // (a timed-out activity, a restart): the live lease is typed before any refusal mapping, unsettled with the exact
  // invocation and its remaining lease, and nothing is started or dispatched (the fixture's dispatch port fails the test).
  const invocation = { ...claimRef, turnId: prepared.turn.turnId, invocationId: prepared.turn.invocation.invocationId };
  const starts = async () => Number((await one('SELECT count(*)::int AS n FROM v2.telegram_planning_starts WHERE scope_id = $1',
    [scope]))?.n);
  // I6d slice 5 (tgp1b-i6d-design.md row 5): the worker's one Brain gate (the production root's createProductionBrain: the
  // real snapshot resolver and durable audit on the worker's membership) on the claimed turns. The turn holds the direct
  // intake input and two snapshot files, every one a `direct` origin (0109, 0116). Every Brain-only port counts its calls
  // and fails: the claimed path never reaches them.
  assert.equal(attempt.turn.evidence.length, 2);
  const brainCalls = { executions: 0, policy: 0, credentials: 0, routes: 0, collector: 0 };
  const never = (port: keyof typeof brainCalls) => () => { brainCalls[port] += 1; return Promise.reject(new Error(`brain_${port}_unused`)); };
  const executions: BrainExecutionResolver = { resolve: never('executions') };
  const collector = { use: never('collector') } as unknown as ContextCollector;
  const gateOf = (audit: ConstructorParameters<typeof PostgresBrainAudit>[0]) => createProductionBrain({ executions, policy: never('policy'),
    snapshots: new PostgresBrainSnapshots(workerBroker.transactions, worker), credentials: never('credentials'), routes: never('routes') },
  collector, new PostgresBrainAudit(audit, worker));
  const gate = gateOf(workerBroker.transactions);
  const downAudit = gateOf({ run: () => Promise.reject(new Error('audit store down')) });
  const activityEnvironment = new MockActivityEnvironment();
  const audits = async () => (await withConnection(admin, sql => sql.query(`SELECT participant_id, outcome, delivery_attempt_id
    FROM v2.brain_turn_records WHERE scope_id = $1 AND goal_id = $2 ORDER BY participant_id`, [scope, goal.goalId]))).rows
    .map(row => z.object({ participant_id: z.string(), outcome: z.string(), delivery_attempt_id: z.string() }).parse(row))
    .map(row => [row.participant_id, row.outcome, row.delivery_attempt_id]);
  // RED: the audit write fails, so the synthesis turn is never started or dispatched; the step fails (a retry), never parks.
  let synthesisDispatches = 0;
  const countingDispatch: ClaimedDispatch = () => { synthesisDispatches += 1; return Promise.reject(new Error('no synthesis dispatch here')); };
  const unstarted = claimedStepFixture(attempt, randomBytes(32));
  await assert.rejects(activityEnvironment.run(() => claimedSynthesize(claimedStepFixture(attempt, randomBytes(32), undefined,
    { brain: downAudit, synthesis: { store: unstarted.synthesis.store, dispatch: countingDispatch } }), attempt.create)),
  (error: unknown) => error instanceof ClaimedBrainUnavailable);
  assert.deepEqual([synthesisDispatches, await starts(), await audits()], [0, 0, []]);
  // The synthesis turn's own refs through the same gate on the worker's audit: one durable `none` row.
  await activityEnvironment.run(() => claimedBrainTurn({ brain: gate }, attempt.create.path, attempt.turn, signal));
  assert.deepEqual(await audits(), [['builder:synthesis', 'none', invocation.invocationId]]);
  assert.deepEqual(brainCalls, { executions: 0, policy: 0, credentials: 0, routes: 0, collector: 0 });
  const { observationKey } = await settleClaimedSynthesis(attempt, async key => {
    assert.equal(await starts(), 1);
    const again = await claimedSynthesize(claimedStepFixture(attempt, key), attempt.create);
    assert.ok(again.kind === 'unsettled' && again.state === 'in_progress', JSON.stringify(again));
    assert.ok(again.retryAfterMs > 0 && again.retryAfterMs <= 180_000, String(again.retryAfterMs));
    assert.deepEqual(again.synthesis, invocation);
    assert.equal(await starts(), 1);
  });
  // The late verified output, read back pre-seal: the attempt advances (the authorship already holds), and still one start.
  assert.deepEqual(await claimedSynthesisReadback(claimedStepFixture(attempt, observationKey), invocation),
    { kind: 'synthesized', attemptId: claimRef.attemptId });
  assert.equal(await starts(), 1);
  const sealing = await claimedSeal(claimedStepFixture(attempt, observationKey), attempt.create);
  assert.equal(sealing.kind, 'sealed', JSON.stringify(sealing));
  if (sealing.kind !== 'sealed') throw new Error('unreachable');
  const { sealed } = sealing;
  const rebuild = async (ports = claimedStepFixture(attempt, observationKey)) => {
    const value = await rebuildClaimedAttempt(ports, attempt.create);
    assert.equal(value.kind, 'rebuilt', JSON.stringify(value));
    if (value.kind !== 'rebuilt') throw new Error('unreachable');
    return value;
  };
  const first = await rebuild();
  assert.deepEqual(first.requests.map(request => [request.profile, request.slot]),
    ['ba', 'architecture', 'qa', 'security'].map(slot => ['dependencies', slot]));
  assert.deepEqual([sealed.candidateDigest, sealed.candidateRevision, sealed.requestDigests, sealed.claim],
    [first.candidate.digest, first.candidate.plan.revision, first.requestDigests, claimRef]);
  assert.deepEqual(claimedSealedSchema.parse(sealed), sealed);
  const turns = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  const handoff = { kind: 'recorded', candidateRevision: first.candidate.plan.revision, candidateDigest: first.candidate.digest };
  const facts = await turns.facts(claimRef);
  assert.ok(facts);
  const synthesisStarts = async () => z.int().parse((await one(`SELECT count(*)::int AS n FROM v2.telegram_planning_starts
    WHERE scope_id = $1 AND turn_id = $2`, [scope, attempt.turn.turnId]))?.n);
  const handoffRows = async () => z.object({ n: z.int(), candidate_digest: z.string(), critique_requests: z.unknown() }).parse(await one(`SELECT
    count(*) OVER ()::int AS n, candidate_digest, critique_requests FROM v2.telegram_planning_handoffs WHERE scope_id = $1 AND attempt_id = $2`,
  [scope, claimRef.attemptId]));
  const sealedRow = await handoffRows();
  assert.equal(sealedRow.n, 1);
  assert.equal(await synthesisStarts(), 1);
  // A duplicate wake of the seal (a fresh worker): the same record, one handoff row, no further synthesis start.
  assert.deepEqual(await claimedSeal(claimedStepFixture(attempt, observationKey), attempt.create), sealing);
  assert.deepEqual([await handoffRows(), await synthesisStarts()], [sealedRow, 1]);

  // The launcher supervisor and a fresh worker composition per call (a restart), from the reusable fixture.
  const directory = mkdtempSync(join(tmpdir(), 'tgp-publish-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  let afterLaunch: (() => Promise<void>) | undefined;
  const harness = await claimedCriticHarness(attempt, { turns, facts, directory, afterLaunch: async () => { await afterLaunch?.(); }, attestor: fixtureBroker(attester, journal, true) });
  const { sessions, criticTurn, compose } = harness;
  const step = (change: Partial<ClaimedStepPorts> = {}) => claimedStepFixture(attempt, observationKey, harness, change);
  // A new projected create enters the installed activity with its own authority. Stop at the missing snapshot after claim.
  await lane.run([telegramText(2, '/goal-new@ProjectBot Kiểm tra yêu cầu mới', 602)]);
  const freshGoal = lane.goal(602);
  const freshCreate = await projectGoalCreate(admin, freshGoal);
  const goalKeys = [scope, freshGoal.goalId];
  const ref = z.object({ goal: z.string(), lineage: z.uuid() }).parse(await one(
    'SELECT workflow_key AS goal, workflow_lineage AS lineage FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2', goalKeys));
  const claimRows = () => one('SELECT count(*)::int AS n FROM v2.telegram_planning_attempts WHERE scope_id=$1 AND goal_id=$2', goalKeys);
  assert.equal((await claimRows())?.n, 0);
  const order = new GoalOrder(workerBroker.transactions, worker, goal.scope, claimedWorkerCommands(attempt));
  const activity = claimedActivities(order, (input, ask, stop) => runClaimedStep(step(), input, ask, stop));
  const result = await new MockActivityEnvironment().run(activity.claimedPlanningStep, ref, { kind: 'synthesize' as const, create: freshCreate.createCursor });
  assert.deepEqual(result, { kind: 'parked', stage: 'handoff', code: 'snapshot_missing' });
  assert.equal((await claimRows())?.n, 1);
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

  // I6c-3 step 2 (tgp1b-step2-decision.md), before any critic work. Without the seal's record a downstream step parks and
  // writes nothing.
  const fresh = { starts: 0, sessions: 0, verdicts: 0, plans: 0, inbox: 0, handoffs: 1, bound: null };
  assert.deepEqual(await effects(), fresh);
  const unsealed = { kind: 'parked', stage: 'handoff', code: 'claimed_handoff_unsealed' };
  assert.deepEqual(await claimedCritiqueStep(step(), attempt.create, undefined), unsealed);
  assert.deepEqual(await claimedPublishStep(step(), attempt.create, undefined), unsealed);
  // A rebuild that differs from the seal's record parks before any write. Equal records replay the stored row (0125): one
  // candidate field changed (its digest recomputed by the definer's wrapper), the requests reordered or one omitted: the
  // named conflict, a durable `handoff` park; the original row stays.
  const reordered = [...first.requestDigests].reverse();
  assert.deepEqual(await verifySealed(step(), first, { ...sealed, requestDigests: reordered }),
    { kind: 'parked', code: 'claimed_handoff_drift' });
  const plan = first.candidate.plan;
  const mutations = [{ ...first, candidate: { ...first.candidate, plan: { ...plan, approvalCapabilityId: `${plan.approvalCapabilityId}-x` } } },
    { ...first, requestDigests: reordered }, { ...first, requestDigests: first.requestDigests.slice(1) }];
  for (const mutated of mutations) {
    assert.deepEqual(await verifySealed(step(), mutated, sealed, undefined, sealed), { kind: 'parked', code: 'claimed_handoff_conflict' });
  }
  assert.deepEqual(await handoffRows(), sealedRow);
  // Pin drift with an equal payload. The live critic model differs from the signed one: the claim replay refuses before
  // any rebuild. The stored synthesis prompt pin differs from the prompt rendered now (a changed renderer): the re-prepared
  // turn conflicts, `turn_context_changed`, before any critic work.
  const changedModel = step({ binding: () => ({ ...binding, critic: { ...binding.critic, model: `${binding.critic.model}-next` } }) });
  assert.deepEqual(await claimedCritiqueStep(changedModel, attempt.create, sealed),
    { kind: 'parked', stage: 'handoff', code: 'planning_manifest_models' });
  const storedTurn = z.object({ body: z.record(z.string(), z.unknown()), turn_digest: z.string() }).parse(await one(
    'SELECT body, turn_digest FROM v2.telegram_planning_turns WHERE scope_id = $1 AND turn_id = $2', [scope, attempt.turn.turnId]));
  const setTurn = (body: unknown, turnDigest: string) => withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    return (await sql.query('UPDATE v2.telegram_planning_turns SET body = $3::jsonb, turn_digest = $4 WHERE scope_id = $1 AND turn_id = $2',
      [scope, attempt.turn.turnId, JSON.stringify(body), turnDigest])).rowCount;
  }));
  const otherPrompt = { ...storedTurn.body, context: { ...(storedTurn.body.context as object), promptDigest: 'f'.repeat(64) } };
  assert.equal(await setTurn(otherPrompt, canonicalDigest(otherPrompt)), 1);
  try {
    assert.deepEqual(await claimedCritiqueStep(step(), attempt.create, sealed), { kind: 'parked', stage: 'handoff', code: 'turn_context_changed' });
  } finally {
    assert.equal(await setTurn(storedTurn.body, storedTurn.turn_digest), 1);
  }
  assert.deepEqual([await effects(), await handoffRows(), await synthesisStarts(), sessions.length], [fresh, sealedRow, 1, 0]);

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
  afterLaunch = async () => {
    afterLaunch = undefined;
    const ask = { attemptId: claimRef.attemptId, slot: first.requests[0]!.slot, requestDigest: first.requestDigests[0]! };
    const parked = { kind: 'parked', stage: 'critic', code: 'claimed_planning_reconciliation_required', slot: ask.slot, requestDigest: ask.requestDigest };
    const turnId = criticTurn(ask.requestDigest).turnId;
    await ageClaimedLease(admin, scope, turnId, 120);
    assert.deepEqual(await claimedCritiqueStep(step(), attempt.create, sealed), parked);
    assert.deepEqual(await claimedReadbackStep(step(), attempt.create, sealed, ask), parked);
    await ageClaimedLease(admin, scope, turnId, 180);
    assert.deepEqual(await claimedReadbackStep(step(), attempt.create, sealed, ask), parked);
    assert.deepEqual(await claimedPublishStep(step(), attempt.create, sealed), { kind: 'parked', stage: 'publish', code: 'critique_unattested' });
    assert.deepEqual(await effects(), { ...fresh, starts: 1, sessions: 1 });
    assert.equal(sessions.length, 1);
  };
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
  // Through the production module (three verdicts missing): the publish parks at stage `publish`, nothing bound or written.
  assert.deepEqual(await claimedPublishStep(step({ commands: noSubmit }), attempt.create, sealed),
    { kind: 'parked', stage: 'publish', code: 'critique_unattested' });
  assert.deepEqual(await effects(), afterBlock);
  // I6c-3 step 3, group 3 (tgp1b-park-clear-decision.md "Owner authority"): Owner commands against the parked draft. The
  // production lane serves only /goal-status: a retry, a finding resolution, a resume and a decision tap (request_changes)
  // are recorded and commit nothing. No event, no inbox row, the Goal head, the handoff and its effects as they were; the
  // publish still parks on the same code.
  const goalHead = () => one('SELECT revision, sequence, plan_id, admission_open FROM v2.goal_heads WHERE scope_id = $1 AND goal_id = $2',
    [scope, goal.goalId]);
  const parkedHead = await goalHead();
  const tap = { update_id: 14, callback_query: { id: 'tgp-cb-14', data: 'request_changes', from: { ...telegramText(14, '', 601).message.from },
    message: { message_id: 14, from: { id: 1, is_bot: true }, chat: telegramText(14, '', 601).message.chat, message_thread_id: 601,
      is_topic_message: true } } };
  const ownerCommands = await lane.run([telegramText(11, '/goal-retry@ProjectBot n1 -- thử lại', 601),
    telegramText(12, `/goal-resolution@ProjectBot n1 F-01 fix ${'a'.repeat(64)} -- sửa`, 601), telegramText(13, '/goal-resume@ProjectBot', 601), tap]);
  // Unbound commands are rejected by the replay's command list (goal-resume is not in the catalog at all); a callback is
  // rejected by the lane before any dispatch.
  assert.deepEqual(ownerCommands.dispositions.map(({ updateId, disposition, eventId }) => [updateId, disposition, eventId]),
    [[11, 'rejected', null], [12, 'rejected', null], [13, 'rejected', null], [14, 'rejected', null]]);
  assert.deepEqual([await goalHead(), await effects(), await handoffRows()], [parkedHead, afterBlock, sealedRow]);
  assert.deepEqual(await claimedPublishStep(step({ commands: noSubmit }), attempt.create, sealed),
    { kind: 'parked', stage: 'publish', code: 'critique_unattested' });

  // Restart on the same attempt: rebuilt from stored inputs, the same candidate bytes, the same ordered request digests and
  // the one persisted handoff (a replay).
  const again = await rebuild();
  assert.equal(again.candidate.canonicalBytes, first.candidate.canonicalBytes);
  assert.deepEqual(again.requestDigests, first.requestDigests);
  assert.deepEqual(await turns.handoff(claimRef, again.candidate.plan, again.requestDigests), handoff);
  // I6d slice 5 RED: the audit write fails before the next critic slot: no critic start, no CLI session; a retry, not a park.
  await assert.rejects(activityEnvironment.run(() => claimedCritiqueStep(step({ brain: downAudit }), attempt.create, sealed)),
    (error: unknown) => error instanceof ClaimedBrainUnavailable);
  assert.deepEqual(await effects(), afterBlock);
  assert.equal(sessions.length, 1);
  // The production module's critique step (a fresh worker) runs the remaining slots: reviewed, status only. I6d slice 5:
  // through the worker's gate, each critic slot it starts is resolved and audited `none` first (the first slot was run
  // before, by the harness); every key the evidence asks for is recorded: the snapshot key only, never the intake key.
  const intakeKey = lane.intakeCommission.keyId;
  const opened: string[] = [];
  const recording = { ...attempt, decrypt: ((keyId, ciphertext, binding) => { opened.push(keyId); return attempt.decrypt(keyId, ciphertext, binding); }) as ArtifactDecryptor };
  const gated = () => claimedStepFixture(recording, observationKey, harness, { brain: gate });
  assert.deepEqual(await activityEnvironment.run(() => claimedCritiqueStep(gated(), attempt.create, sealed)), { kind: 'reviewed' });
  assert.deepEqual(await effects(), { ...afterBlock, starts: 4, sessions: 4, verdicts: 4 });
  const criticAudits = first.requestDigests.slice(1).map(requestDigest => [`critic:${requestDigest}`, 'none', criticTurn(requestDigest).invocation.invocationId]);
  assert.deepEqual(await audits(), [['builder:synthesis', 'none', invocation.invocationId], ...criticAudits]
    .sort((a, b) => a[0]! < b[0]! ? -1 : 1));
  // The claimed readback of a reviewed slot settles from storage: no gate, no new audit row, no intake key.
  const readbackAsk = { attemptId: claimRef.attemptId, slot: first.requests[1]!.slot, requestDigest: first.requestDigests[1]! };
  assert.deepEqual(await activityEnvironment.run(() => claimedReadbackStep(gated(), attempt.create, sealed, readbackAsk)),
    { kind: 'resolved', slot: readbackAsk.slot, requestDigest: readbackAsk.requestDigest });
  assert.equal((await audits()).length, 4);
  assert.ok(opened.length > 0);
  assert.deepEqual(opened.filter(keyId => keyId === intakeKey), []);
  assert.deepEqual(brainCalls, { executions: 0, policy: 0, credentials: 0, routes: 0, collector: 0 });
  assert.deepEqual(await claimedCritiqueStep(step(), attempt.create, sealed), { kind: 'reviewed' });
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
  // I6c-3 step 3 (step-2 gaps), through the production module with every verdict attested. The module's publish binds the
  // exact sealed command first (0126 checks attestation, not the direct input), so each row below leaves it bound and
  // nothing published.
  const reviewedBound = { ...afterBlock, starts: 4, sessions: 4, verdicts: 4, bound: command.commandId };
  const revokeDirect = async () => assert.equal(await revokeTelegramPlanningDirectInput(race, binding, 'direct-input-1'), true);
  const restoreDirect = async () => assert.equal(await withConnection(admin, async sql => (await sql.query(
    `UPDATE v2.telegram_planning_input_authorizations SET revoked_at = NULL WHERE (environment_id, route_id, authorization_id) = ($1,$2,$3)`,
    [environmentId, binding.route.routeId, 'direct-input-1'])).rowCount), 1);
  // A revoke before the rebuild: the synthesis export's direct-input read refuses, a durable `handoff` park.
  await revokeDirect();
  assert.deepEqual(await claimedPublishStep(step({ commands: noSubmit }), attempt.create, sealed),
    { kind: 'parked', stage: 'handoff', code: 'claimed_direct_input_denied' });
  assert.deepEqual([await head(), await effects()], [before, reviewedBound]);
  await restoreDirect();
  // A revoke between the rebuild and the publish (after the rebuild and the bind, before the submission): the publish
  // transaction's review evidence refuses, a durable `publish` park; no plan, no inbox row, the head unchanged.
  const revokingCommands = { execute: async (...args: Parameters<Commands['execute']>) => {
    await revokeDirect();
    return commands.execute(...args);
  } };
  assert.deepEqual(await claimedPublishStep(step({ commands: revokingCommands }), attempt.create, sealed),
    { kind: 'parked', stage: 'publish', code: 'claimed_review_direct_input' });
  assert.deepEqual([await head(), await effects()], [before, reviewedBound]);
  await restoreDirect();
  // A stale head between the rebuild and its use: the Goal head moves after the rebuild read it and before the handoff
  // replay; 0125 refuses the binding, a durable `handoff` park, the original row preserved.
  const moveHead = (by: number) => withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    return (await sql.query('UPDATE v2.goal_heads SET revision = revision + $3 WHERE scope_id = $1 AND goal_id = $2', [scope, goal.goalId, by])).rowCount;
  }));
  const liveTurns = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  const staleTurns = new Proxy(liveTurns, { get: (target, name): unknown => {
    if (name === 'handoff') {
      return async (...args: Parameters<TelegramPlanningTurns['handoff']>) => {
        assert.equal(await moveHead(1), 1);
        try {
          return await target.handoff(...args);
        } finally {
          assert.equal(await moveHead(-1), 1);
        }
      };
    }
    const value: unknown = Reflect.get(target, name);
    return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value;
  } });
  assert.deepEqual(await claimedPublishStep(step({ turns: staleTurns, commands: noSubmit }), attempt.create, sealed),
    { kind: 'parked', stage: 'handoff', code: 'claimed_handoff_conflict' });
  assert.deepEqual([await head(), await effects(), await handoffRows()], [before, reviewedBound, { ...sealedRow }]);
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
  // I6d 5b-2A (tgp1b-i6d5b2-ruling.md Q4): the worker's `plan.publish` caller grant is the live resolver of its own attempts
  // (TelegramPlanningAttempts.grant) over the same TenantContext as its Commands (claimedWorkerCommands composes it so).
  // Exactly the attempt's publish pin for this worker and plan; nothing for another context object, another plan or another
  // operation; with the pin revoked the publish is denied at the gate and nothing moves.
  const { planning: liveGrants } = claimedAttemptPorts(attempt);
  const publishRequest = (planId: string, operation = 'plan.publish') => ({ version: 1, operation, purpose: 'planning',
    resource: { kind: 'plan', scope: goal.scope, resourceId: planId } }) as unknown as Parameters<typeof liveGrants.grant>[1];
  assert.deepEqual(await liveGrants.grant(worker, publishRequest(claimRef.planId)), receipt.grant);
  assert.equal(await liveGrants.grant({ ...worker }, publishRequest(claimRef.planId)), undefined);
  assert.equal(await liveGrants.grant(worker, publishRequest('tgp-plan-' + 'f'.repeat(64))), undefined);
  assert.equal(await liveGrants.grant(worker, publishRequest(claimRef.planId, 'plan.approve')), undefined);
  // The revoke is a policy change (forward-only epoch); the restore bypasses the forward-only trigger as superuser.
  const revokeEpoch = (delta: 1 | -1) => withConnection(admin, client => transaction(client, async sql => {
    if (delta < 0) await sql.query('SET LOCAL session_replication_role = replica');
    const { rowCount } = await sql.query('UPDATE v2.grant_epochs SET revoke_epoch = revoke_epoch + $3 WHERE scope_id = $1 AND grant_id = $2',
      [scope, receipt.grant.grantId, delta]);
    assert.equal(rowCount, 1);
  }));
  // The gate's denial (policy.ts decision): a pinned grant whose revoke epoch moved no longer resolves.
  const grantDenied = (error: unknown) => {
    const { code, message } = (error ?? {}) as { code?: unknown; message?: unknown };
    return message === 'denied' && code === 'grant_invalid_or_expired';
  };
  await revokeEpoch(1);
  try {
    await assert.rejects(claimedWorkerCommands(attempt).execute(worker, command), grantDenied);
  } finally { await revokeEpoch(-1); }
  assert.deepEqual(await head(), before);
  assert.deepEqual(await effects(), boundEffects);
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
  // I6c-3 step 2: the production module's publish step after the commit (the ACK lost): the exact bound command replays
  // before the fence (0126) and the inbox receipt answers, before any reconstruction (the head has moved, so a rebuild
  // would be refused). The same receipt, one plan, admission closed; a second replay the same.
  const expected = { kind: 'published', commandId: command.commandId, eventId: event.eventId, receiptDigest: canonicalDigest(event) };
  assert.deepEqual(await claimedPublishStep(step({ commands: noSubmit }), attempt.create, sealed), expected);
  assert.deepEqual(await claimedPublishStep(step({ commands: noSubmit }), attempt.create, sealed), expected);
  assert.deepEqual(await head(), after);
  assert.equal(after.admission_open, false);
  assert.deepEqual(await effects(), publishedEffects);
  assert.equal(sessions.length, 4);
  t.diagnostic(JSON.stringify({ case: 'tgp-publish', durationMs: Math.round(performance.now() - began) }));
}
