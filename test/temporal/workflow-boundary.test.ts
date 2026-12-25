import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { defaultPayloadConverter, TypedSearchAttributes } from '@temporalio/common';
import temporalProto from '@temporalio/proto';
import type { coresdk } from '@temporalio/proto';
import { createUnsafeRandomSource } from '@temporalio/workflow/internal';
import { bundleWorkflowCode, DefaultLogger } from '@temporalio/worker';
import { parseWorkflowCode } from '@temporalio/worker/lib/worker';
import { VMWorkflowCreator } from '@temporalio/worker/lib/workflow/vm';
import type { TestContext } from 'node:test';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { RETRY_FENCE_SIGNAL, STATE_QUERY, WAKE_SIGNAL, WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import { workflowsPath } from '../../src/temporal/worker.ts';
import { base, recordedIncidentSnapshot } from './fixtures/recorded-incident.ts';

const queue = 'workflow-boundary';
const now = 1_800_000_000_000;
const lineage = '81390427-596c-409a-bc44-1677aa9afaf9';
const block = { id: '01d8b2e5-3ab6-4994-864f-f71852905538', reason: 'GOAL_SCHEMA_MISMATCH' } as const;
const cursor = { sequence: 2, token: base.goal };
const pending = { kind: 'event', sequence: 2, fingerprint: base.goal, control: { kind: 'start_reasoning' } } as const;
const wait = { kind: 'approval', digest: base.goal, epoch: 1, deadlineMs: now - 1 } as const;
const idle = { kind: 'idle' };
const legacyPatches = ['v2-goal-history-limits', 'v2-reasoning-trigger', 'v2-workflow-retry-budget',
  'v2-bounded-fence-write', 'v2-restore-cancellation-via-activity', 'v2-goal-read-exhausted-claim',
  'v2-reasoning-waiter-cleanup', 'v2-bounded-claim-recovery', 'v2-goal-activity-reply-validation',
  'v2-goal-retry-fence-block-id'];
const payload = (value: unknown) => defaultPayloadConverter.toPayload(value);
type Job = coresdk.workflow_activation.IWorkflowActivationJob;
type Command = coresdk.workflow_commands.IWorkflowCommand;

let creator: VMWorkflowCreator;
before(async () => {
  const bundle = await bundleWorkflowCode({ workflowsPath, logger: new DefaultLogger('ERROR') });
  creator = await VMWorkflowCreator.create(parseWorkflowCode(bundle.code), 5000, new Set());
});
after(async () => { await creator?.destroy(); });

// Feed the SDK the same activation jobs that carry decoded history events.
async function start(t: TestContext, legacy: boolean, continuation: Partial<Snapshot> = {}, cancelling = false, replayRecovery = false) {
  const snapshot = { ...base, lineage, reasoningQueue: queue, ...continuation };
  if (legacy) delete snapshot.recovery;
  const replay = legacy || replayRecovery;
  const workflow = await creator.createWorkflow({
    now, randomnessSeed: [1, 2, 3], showStackTraceSources: false,
    info: {
      workflowId: queue, workflowType: WORKFLOW_TYPE, taskQueue: queue, namespace: 'default', runId: lineage,
      firstExecutionRunId: lineage, originalExecutionRunId: lineage, startTime: new Date(now), runStartTime: new Date(now),
      attempt: 1, taskTimeoutMs: 10_000, historyLength: 1, historySize: 1, continueAsNewSuggested: false,
      targetWorkerDeploymentVersionChanged: false, searchAttributes: {}, typedSearchAttributes: new TypedSearchAttributes(),
      unsafe: { now: () => now, isReplaying: replay, isReplayingHistoryEvents: replay, random: createUnsafeRandomSource(Math.random) },
    },
  });
  t.after(() => workflow.dispose());
  const activate = async (...jobs: Job[]): Promise<Command[]> => {
    const result = await workflow.activate(temporalProto.coresdk.workflow_activation.WorkflowActivation.fromObject({
      runId: lineage, isReplaying: replay, timestamp: { seconds: now / 1000 }, jobs,
    }));
    assert.ok(result.successful, JSON.stringify(result.failed));
    return [...result.successful.commands ?? []];
  };
  const markers = replayRecovery ? [...legacyPatches, 'v2-goal-recovery-driver'] : legacy ? legacyPatches : [];
  let commands = await activate(...markers.map(patchId => ({ notifyHasPatch: { patchId } })),
    { initializeWorkflow: { arguments: [payload({ goal: base.goal, reasoningQueue: queue, continuation: snapshot, cancelling })] } });
  const scheduledActivities = new Map<string, number>();
  const rememberActivities = () => {
    for (const { scheduleActivity } of commands) {
      if (scheduleActivity?.activityType && scheduleActivity.seq !== undefined && scheduleActivity.seq !== null) {
        scheduledActivities.set(scheduleActivity.activityType, scheduleActivity.seq);
      }
    }
  };
  rememberActivities();
  const respond = async (activity: string, result: coresdk.activity_result.IActivityResolution) => {
    const seq = scheduledActivities.get(activity);
    assert.notEqual(seq, undefined, `Expected ${activity}, got ${[...scheduledActivities.keys()].join(', ')}`);
    scheduledActivities.delete(activity);
    commands = await activate({ resolveActivity: { seq: seq!, result } });
    rememberActivities();
  };
  const activityNames = () => commands.flatMap(command => command.scheduleActivity?.activityType ?? []);
  return {
    async reply(activity: string, value: unknown) {
      await respond(activity, { completed: { result: payload(value) } });
    },
    async reject(activity: string, nonRetryable: boolean) {
      await respond(activity, { failed: { failure: { message: 'Fixture activity failure',
        applicationFailureInfo: { type: 'GOAL_SCHEMA_MISMATCH', nonRetryable } } } });
    },
    async signal(signalName: string, ...args: unknown[]) {
      commands = await activate({ signalWorkflow: { signalName, input: args.map(payload) } });
      rememberActivities();
    },
    async state(): Promise<Snapshot> {
      const queried = await activate({ queryWorkflow: { queryType: STATE_QUERY, queryId: 'state' } });
      const response = queried.find(command => command.respondToQuery)?.respondToQuery?.succeeded?.response;
      assert.ok(response, JSON.stringify(queried));
      return defaultPayloadConverter.fromPayload<Snapshot>(response);
    },
    activityNames,
  };
}

void test('legacy goalWake rejects malformed and stale sequences', async t => {
  const run = await start(t, true);
  await run.signal(WAKE_SIGNAL, 10);
  assert.equal((await run.state()).wake, 10);
  for (const value of ['11', 11.5, 9]) {
    await run.signal(WAKE_SIGNAL, value);
    assert.equal((await run.state()).wake, 10, JSON.stringify(value));
  }
  await run.signal(WAKE_SIGNAL, 11);
  assert.equal((await run.state()).wake, 11);
});

void test('legacy goalRetryFence without a block cannot wake cancellation restoration', async t => {
  const run = await start(t, true, {}, true);
  await run.reject('restoreCancellation', true);
  assert.deepEqual(run.activityNames(), []);
  assert.equal((await run.state()).blocked, undefined);
  await run.signal(RETRY_FENCE_SIGNAL);
  assert.deepEqual(run.activityNames(), []);
});

void test('legacy goalRetryFence requires the current block ID and redrives a matching block', async t => {
  const run = await start(t, true, { fence: true, blocked: block, blockRecorded: false, blockRetryAt: null });
  for (const args of [[], ['81390427-596c-409a-bc44-1677aa9afaf9']]) {
    await run.signal(RETRY_FENCE_SIGNAL, ...args);
    assert.deepEqual(run.activityNames(), []);
    assert.equal((await run.state()).blockRetryAt, null);
  }
  await run.signal(RETRY_FENCE_SIGNAL, block.id);
  assert.deepEqual(run.activityNames(), ['block']);
  await run.reply('block', 'recorded');
  assert.equal((await run.state()).blockRecorded, true);
});

void test('recovery goalWake rejects malformed and stale sequences', async t => {
  const run = await start(t, false);
  await run.signal(WAKE_SIGNAL, 10);
  assert.equal((await run.state()).wake, 10);
  for (const value of ['11', 11.5, 9]) {
    await run.signal(WAKE_SIGNAL, value);
    assert.equal((await run.state()).wake, 10, JSON.stringify(value));
  }
  await run.signal(WAKE_SIGNAL, 11);
  assert.equal((await run.state()).wake, 11);
});

for (const legacy of [true, false]) {
  void test(`${legacy ? 'legacy' : 'recovery'} commit rejects a valid cursor for a different event`, async t => {
    const run = await start(t, legacy, { pending });
    await run.reply('commit', { kind: 'ok', cursor: base.cursor });
    const state = await run.state();
    assert.equal(state.phase, base.phase);
    assert.deepEqual(state.cursor, base.cursor);
    assert.deepEqual(state.pending, pending);
    assert.equal(state.reasoningTrigger, undefined);
    assert.deepEqual(run.activityNames(), legacy ? ['block'] : ['holdRecovery']);
    assert.equal(legacy ? state.blocked?.reason : state.recovery?.incident?.reason, 'GOAL_SCHEMA_MISMATCH');
  });
}

void test('legacy workflow rejects malformed Activity replies before advancing', async t => {
  const reasoning = { phase: 'reasoning', reasoning: true, reasoningTrigger: base.cursor } as const;
  const cases: { activity: string; snapshot?: Partial<Snapshot>; reply: unknown }[] = [
    { activity: 'poll', reply: { ...pending, control: { kind: 'start_work' } } },
    { activity: 'commit', snapshot: { pending }, reply: { kind: 'unknown', cursor } },
    { activity: 'admit', snapshot: { phase: 'awaiting_approval', admission: true }, reply: { kind: 'ok' } },
    { activity: 'timer', snapshot: { phase: 'waiting_input', wait }, reply: { kind: 'ok' } },
    { activity: 'pauseForReconciliation', snapshot: { reconciliationPending: true }, reply: 'fenced' },
    { activity: 'stall', snapshot: { ...reasoning, stallPending: true }, reply: 'blocked' },
    { activity: 'readReasoningClaim', snapshot: { ...reasoning, reasoningRetry: { failures: 3, retryAt: 0 } }, reply: 'unknown' },
    { activity: 'reason', snapshot: reasoning, reply: { kind: 'complete' } },
    { activity: 'resumeBlocked', snapshot: { fence: true, blocked: block, blockRecorded: true }, reply: '2' },
    { activity: 'cancelWaiter', snapshot: { ...reasoning, pending: { ...pending, control: { kind: 'stop' } } }, reply: 'blocked' },
  ];
  for (const { activity, snapshot, reply } of cases) {
    await t.test(activity, async st => {
      const run = await start(st, true, snapshot);
      if (!['poll', 'commit', 'resumeBlocked', 'cancelWaiter'].includes(activity)) await run.reply('poll', idle);
      if (activity === 'readReasoningClaim') {
        await run.reject('reason', false);
        await run.reply('poll', idle);
      }
      if (activity === 'cancelWaiter') await run.reply('commit', { kind: 'ok', cursor });
      await run.reply(activity, reply);
      if (activity === 'reason') await run.reply('poll', idle);
      const state = await run.state();
      assert.equal(state.cursor.sequence, base.cursor.sequence);
      assert.deepEqual(state.pending, snapshot?.pending ?? null);
      if (activity === 'commit') assert.equal(state.reasoningTrigger, undefined);
      if (activity === 'resumeBlocked') assert.equal(state.blocked?.id, block.id);
      else assert.deepEqual(run.activityNames(), ['block']);
      if (activity !== 'resumeBlocked') assert.equal(state.blocked?.reason, 'GOAL_SCHEMA_MISMATCH');
    });
  }
  await t.test('block', async st => {
    const run = await start(st, true, { fence: true, blocked: block, blockRecorded: false });
    await run.reply('block', 'ok');
    assert.equal((await run.state()).blockRecorded, false);
    assert.equal((await run.state()).blockWriteFailure, 'GOAL_SCHEMA_MISMATCH');
    assert.deepEqual(run.activityNames(), []);
  });
  await t.test('restoreCancellation', async st => {
    const run = await start(st, true, { fence: true, blocked: block, blockRecorded: true }, true);
    await run.reply('restoreCancellation', 'ok');
    await run.signal(RETRY_FENCE_SIGNAL, block.id);
    assert.deepEqual(run.activityNames(), ['restoreCancellation']);
  });
});

void test('recovery workflow rejects malformed Activity replies before advancing', async t => {
  const incidentState = recordedIncidentSnapshot('lookup', queue);
  const incident = incidentState.recovery.incident;
  const turn = incident.turn ?? assert.fail('missing incident turn');
  const active = { kind: 'Active', generation: 1, parkGeneration: 0 } as const;
  const reasoning: Partial<Snapshot> = { phase: 'reasoning', reasoning: true, reasoningTrigger: base.cursor, recovery: { ...active, turn } };
  const cases: { activity: string; snapshot?: Partial<Snapshot>; reply: unknown; next?: string }[] = [
    { activity: 'poll', reply: { ...pending, control: { kind: 'start_work' } }, next: 'holdRecovery' },
    { activity: 'commit', snapshot: { pending }, reply: { kind: 'ok', cursor: { sequence: 2 } }, next: 'holdRecovery' },
    { activity: 'recoveryAdmit', snapshot: { phase: 'awaiting_approval', admission: true }, reply: { kind: 'applied' }, next: 'holdRecovery' },
    { activity: 'recoveryTimer', snapshot: { phase: 'waiting_input', wait }, reply: { kind: 'not_due', eligibleAt: '1800000001000' }, next: 'holdRecovery' },
    { activity: 'inspectTurn', snapshot: { ...reasoning, recovery: { ...active, turn, kind: 'InspectingTurn',
      operation: { kind: 'inspect', anchor: { ref: { goal: base.goal, lineage }, cursor: base.cursor }, turn, seal: true } } },
      reply: { kind: 'completed' }, next: 'holdRecovery' },
    { activity: 'holdRecovery', reply: 'ok' },
    { activity: 'recordRecovery', reply: { kind: 'recorded', eventId: incident.id } },
    { activity: 'lookupRecovery', snapshot: { ...incidentState, pending: null }, reply: '2' },
    { activity: 'runRecoveryTurn', snapshot: reasoning, reply: { kind: 'complete' }, next: 'inspectTurn' },
    { activity: 'cleanupRecovery', snapshot: recordedIncidentSnapshot('cleanup', queue), reply: 'blocked' },
    { activity: 'restoreCancellation', snapshot: { ...incidentState, pending: null, recovery: {
      ...incidentState.recovery, cancelIntent: true, incident: { ...incident, mode: 'cancellation' },
    } }, reply: 'ok' },
  ];
  for (const { activity, snapshot, reply, next } of cases) {
    await t.test(activity, async st => {
      const run = await start(st, false, snapshot);
      if (['recoveryAdmit', 'recoveryTimer', 'runRecoveryTurn'].includes(activity)) await run.reply('poll', idle);
      if (['holdRecovery', 'recordRecovery'].includes(activity)) await run.reply('poll', { kind: 'fenced' });
      if (activity === 'recordRecovery') await run.reply('holdRecovery', 'held');
      await run.reply(activity, reply);
      if (activity === 'runRecoveryTurn') await run.reply('poll', idle);
      assert.deepEqual(run.activityNames(), next ? [next] : []);
      const state = await run.state();
      assert.equal(state.cursor.sequence, base.cursor.sequence);
      assert.deepEqual(state.pending, snapshot?.pending ?? null);
      if (activity === 'commit') assert.equal(state.reasoningTrigger, undefined);
      if (activity === 'holdRecovery') assert.equal(state.recovery?.incident?.hold, false);
      if (activity === 'recordRecovery') assert.equal(state.recovery?.incident?.notice, null);
      if (activity === 'lookupRecovery') assert.equal(state.recovery?.through, undefined);
      if (activity === 'cleanupRecovery') assert.ok(state.recovery?.cleanup);
      if (activity === 'runRecoveryTurn') assert.equal(state.recovery?.inspection?.reason, 'GOAL_SCHEMA_MISMATCH');
      else if (next) assert.equal(state.recovery?.incident?.reason, 'GOAL_SCHEMA_MISMATCH');
      else {
        assert.equal(state.recovery?.kind, 'Parked');
        if (state.recovery?.kind === 'Parked') assert.equal(state.recovery.failure.reason, 'GOAL_SCHEMA_MISMATCH');
      }
    });
  }
});

async function resumeAfterApproval(t: TestContext, replayBeforePatch = false) {
  const run = await start(t, false, {}, false, replayBeforePatch);
  const commit = async (sequence: number, control: NonNullable<Snapshot['pending']>['control']) => {
    await run.reply('poll', { kind: 'event', sequence, fingerprint: base.goal, control });
    await run.reply('commit', { kind: 'ok', cursor: { sequence, token: base.goal } });
  };
  await commit(2, { kind: 'plan' });
  await commit(3, { kind: 'approve' });
  await commit(4, { kind: 'stop' });
  const paused = await run.state();
  assert.equal(paused.phase, 'paused');
  assert.equal(paused.admission, false);
  await commit(5, { kind: 'resume' });
  await run.reply('poll', idle);
  return { run, commit };
}

void test('#377 real Goal workflow requests ordered admission after stop and resume', async t => {
  const { run, commit } = await resumeAfterApproval(t);
  assert.deepEqual(run.activityNames(), ['recoveryAdmit']);
  await run.reply('recoveryAdmit', { kind: 'applied', sequence: 6 });
  await commit(6, { kind: 'admitted' });
  await run.reply('poll', idle);
  assert.deepEqual(run.activityNames(), []);
  assert.equal((await run.state()).phase, 'executing');
});

void test('#377 pre-patch recovery history retains the original command sequence', async t => {
  const { run } = await resumeAfterApproval(t, true);
  assert.deepEqual(run.activityNames(), []);
  const state = await run.state();
  assert.equal(state.phase, 'awaiting_approval');
  assert.equal(state.admission, false);
});

void test('#377 expiry hold yields to a cancel already committed in the outbox', async t => {
  const run = await start(t, false, { cursor, phase: 'awaiting_approval', admission: true });
  await run.reply('poll', idle);
  await run.reply('recoveryAdmit', { kind: 'authorization_expired' });
  assert.deepEqual(run.activityNames(), ['holdRecovery']);
  await run.reply('holdRecovery', { kind: 'advanced', sequence: 3 });
  assert.deepEqual(run.activityNames(), ['poll']);
  const state = await run.state();
  assert.equal(state.recovery?.incident, undefined);
  assert.equal(state.recovery?.through, 3);
  await run.reply('poll', { kind: 'event', sequence: 3, fingerprint: base.goal, control: { kind: 'cancel' } });
  await run.reply('commit', { kind: 'ok', cursor: { sequence: 3, token: base.goal } });
  assert.equal((await run.state()).phase, 'cancelling');
});

void test('#377 readback consumes the durable abandon disposition and finishes', async t => {
  const incident = { id: block.id, reason: 'GOAL_REASONING_RECONCILIATION_REQUIRED', operation: 'reason',
    generation: 1, mode: 'readback', hold: true, notice: 'reconciliation-notice' } as const;
  const run = await start(t, false, { cursor, phase: 'paused',
    recovery: { kind: 'Active', generation: 1, parkGeneration: 0, incident, afterNotice: 2 } });
  assert.deepEqual(run.activityNames(), ['lookupRecovery']);
  await run.reply('lookupRecovery', 3);
  await run.reply('poll', { kind: 'event', sequence: 3, fingerprint: base.goal, control: { kind: 'abandon' } });
  await run.reply('commit', { kind: 'ok', cursor: { sequence: 3, token: base.goal } });
  assert.deepEqual(run.activityNames(), []);
  const state = await run.state();
  assert.equal(state.phase, 'abandoned');
  assert.equal(state.recovery?.incident, undefined);
});

// #246 B1b: an opted-in Goal reserves its Run window through the delegation activity instead of admitting itself.
const reservation = { logicalRunId: 'goal-' + base.goal, generation: 0, envelopeDigest: 'e'.repeat(64), revokeEpoch: 0,
  approvalId: 'approval-1', runVerdict: 'confirm_run', requestDigest: 'f'.repeat(64) } as const;
const delegated = { cursor, phase: 'awaiting_approval', admission: true, delegation: { mode: 'reserve', reservation: null } } as const;

void test('#246/B1b an approved opted-in Goal reserves through the activity and never admits itself', async t => {
  const run = await start(t, false, delegated);
  await run.reply('poll', idle);
  assert.deepEqual(run.activityNames(), ['reserveDelegation']);
  // Duyệt alone under a Run policy: the issuer refuses, nothing is reserved, the Goal waits without a fence.
  await run.reply('reserveDelegation', { status: 'waiting', reason: 'run_unconfirmed' });
  assert.deepEqual(run.activityNames(), []);
  let state = await run.state();
  assert.deepEqual([state.delegation?.reservation, state.recovery?.incident, state.fence], [null, undefined, false]);
  await run.signal(WAKE_SIGNAL, 1);
  await run.reply('poll', idle);
  assert.deepEqual(run.activityNames(), ['reserveDelegation']);
  await run.reply('reserveDelegation', { status: 'awaiting_claim', reservation });
  assert.deepEqual(run.activityNames(), []);
  state = await run.state();
  assert.deepEqual(state.delegation, { mode: 'reserve', reservation });
  assert.equal(state.admission, true);
  // A later wake polls again but neither reserves twice nor admits: B2 owns the claim.
  await run.signal(WAKE_SIGNAL, 2);
  await run.reply('poll', idle);
  assert.deepEqual(run.activityNames(), []);
});

void test('#246/B1b a failed delegation activity waits for the next poll instead of fencing the Goal', async t => {
  const run = await start(t, false, delegated);
  await run.reply('poll', idle);
  await run.reject('reserveDelegation', true);
  assert.deepEqual(run.activityNames(), []);
  const state = await run.state();
  assert.deepEqual([state.delegation?.reservation, state.recovery?.incident, state.fence], [null, undefined, false]);
});

void test('#246/B1b a restart after the reservation keeps awaiting_claim with no claim, admission or second reserve', async t => {
  const run = await start(t, false, { ...delegated, delegation: { mode: 'reserve', reservation } }, false, true);
  await run.reply('poll', idle);
  assert.deepEqual(run.activityNames(), []);
  const state = await run.state();
  assert.deepEqual(state.delegation, { mode: 'reserve', reservation });
});

void test('#246/B1b a Goal without the opt-in still admits through recoveryAdmit', async t => {
  const run = await start(t, false, { cursor, phase: 'awaiting_approval', admission: true });
  await run.reply('poll', idle);
  assert.deepEqual(run.activityNames(), ['recoveryAdmit']);
});

// #246 B1b review F-03: a reservation names one approval. A reject or material replan withdraws it in the reducer, so
// the Goal asks the issuer again after the next approval instead of holding receipt A forever.
void test('#246/B1b F-03 replan after a reservation clears it and the next approval asks the issuer again', async t => {
  const run = await start(t, false, { ...delegated, delegation: { mode: 'reserve', reservation } });
  await run.reply('poll', { kind: 'event', sequence: 3, fingerprint: base.goal, control: { kind: 'material_replan' } });
  await run.reply('commit', { kind: 'ok', cursor: { sequence: 3, token: base.goal } });
  let state = await run.state();
  assert.deepEqual([state.phase, state.admission, state.delegation], ['replanning', false, { mode: 'reserve', reservation: null }]);
  await run.reply('poll', { kind: 'event', sequence: 4, fingerprint: base.goal, control: { kind: 'plan' } });
  await run.reply('commit', { kind: 'ok', cursor: { sequence: 4, token: base.goal } });
  await run.reply('poll', { kind: 'event', sequence: 5, fingerprint: base.goal, control: { kind: 'approve' } });
  await run.reply('commit', { kind: 'ok', cursor: { sequence: 5, token: base.goal } });
  await run.reply('poll', idle);
  assert.deepEqual(run.activityNames(), ['reserveDelegation'], 'approval B goes back to the issuer');
  // B1a keeps the Run's generation-0 reservation for approval A: plan B waits; it never admits itself.
  await run.reply('reserveDelegation', { status: 'waiting', reason: 'conflict' });
  assert.deepEqual(run.activityNames(), []);
  state = await run.state();
  assert.deepEqual([state.admission, state.delegation, state.recovery?.incident, state.fence],
    [true, { mode: 'reserve', reservation: null }, undefined, false]);
});

void test('#246/B1b F-03 reject after a reservation clears it before any later approval', async t => {
  const run = await start(t, false, { ...delegated, delegation: { mode: 'reserve', reservation } });
  await run.reply('poll', { kind: 'event', sequence: 3, fingerprint: base.goal, control: { kind: 'reject' } });
  await run.reply('commit', { kind: 'ok', cursor: { sequence: 3, token: base.goal } });
  const state = await run.state();
  assert.deepEqual([state.admission, state.delegation], [false, { mode: 'reserve', reservation: null }]);
});
