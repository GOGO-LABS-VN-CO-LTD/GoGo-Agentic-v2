import { base, recordedIncidentSnapshot, stop } from './fixtures/recorded-incident.ts';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import proto from '@temporalio/proto';
import { Metadata, status as grpcStatus } from '@grpc/grpc-js';
import { listParkedGoalWorkflows } from '../../src/temporal/ingress.ts';
import { workflowQueues } from '../../src/temporal/wire.ts';
import { gogo } from '../contracts/fixtures.ts';
import { test } from 'node:test';
import { ApplicationFailure, CompleteAsyncError, Context } from '@temporalio/activity';
import type { WorkflowHandle } from '@temporalio/client';
import { claimedActivities, claimedOnlyActivities, restoreCancellation } from '../../src/temporal/activities.ts';
import type { ClaimedStepRunner } from '../../src/temporal/activities.ts';
import type { WorkflowTestTiming } from '../../src/temporal/workflows/timing.ts';
import { REDRIVE_SIGNAL, WAKE_SIGNAL, STATE_QUERY, WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import type { ClaimedActivities, ControlActivities, Incident, Pending, ReasoningActivities, RecoveryActivities, Snapshot, Step } from '../../src/temporal/workflows/protocol.ts';
import { claimedAskKey } from '../../src/temporal/workflows/claimed-planning.ts';
import { CLAIMED_SYNTHESIS_LEASE_MS } from '../../src/persistence/telegram-planning-start.ts';
import { transitionRetry } from '../../src/temporal/workflows/retry.ts';
import { snapshotSchema } from '../../src/temporal/workflows/schema.ts';
import { setTimeout as delay } from 'node:timers/promises';
import { namespace } from '../integration/temporal-fixture.ts';
import { withTopology } from '../integration/temporal-topology.ts';
import { fastControlRetry, fastPollMs, fixtureGate, fixtureGateTimeouts, TEST_GOAL_WORKFLOW_TYPE,
  testWorkflowsPath } from '../fixtures/temporal-timing.ts';

const unusedRecovery = {
  restoreCancellation: () => assert.fail('unexpected cancellation restore'),
  block: () => assert.fail('unexpected workflow block'),
  resumeBlocked: () => assert.fail('unexpected resume check'),
} satisfies Pick<ControlActivities, 'restoreCancellation' | 'block' | 'resumeBlocked'>;
const recoveryReceipts = {
  holdRecovery: () => Promise.resolve('held' as const),
  lookupRecovery: () => Promise.resolve(null),
  cleanupRecovery: () => Promise.resolve(),
} satisfies Partial<RecoveryActivities>;
const record = (incident: Incident, sequence = 2) => ({ kind: 'recorded' as const, eventId: incident.id, sequence });
const unusedReconciliation = {
  pauseForReconciliation: () => assert.fail('unexpected reconciliation pause'),
  readReasoningClaim: () => assert.fail('unexpected reasoning claim read'),
} satisfies Pick<ControlActivities, 'pauseForReconciliation' | 'readReasoningClaim'>;

void test('Workflow behavior on the pinned Temporal server', {
  skip: process.env.V2_TEMPORAL_UNIT !== '1' ? 'Run on the DEV Docker host with npm run test:temporal:unit' : false,
  concurrency: 2, timeout: 480_000,
}, t => withTopology(async ({ first }) => {
  const [{ Client }, { DefaultLogger, NativeConnection, Runtime, Worker }, { workflowsPath }] = await Promise.all([
    import('@temporalio/client'), import('@temporalio/worker'), import('../../src/temporal/worker.ts'),
  ]);
  // Reserve SIGTERM for the Node test runner's file deadline.
  const retryWarnings: string[] = [];
  Runtime.install({ shutdownSignals: [], logger: new DefaultLogger('WARN', entry => {
    if (entry.message === 'Goal transition retry threshold reached') {
      retryWarnings.push(`${String(entry.meta?.workflowId)}/${String(entry.meta?.operation)}`);
    }
  }) });
  const connection = await NativeConnection.connect({ address: first.address });
  try {
    const client = new Client({ connection: first.connection, namespace });
    const workerOptions = {
      connection, namespace, workflowsPath, shutdownForceTime: '30 seconds',
      // Worker.create can fail validation after allocating workflow threads.
      debugMode: true,
    } as const;
    await t.test('V2-R01 transient retries recover', async st => {
      const goal = 'f'.repeat(64);
      const token = 'a'.repeat(64);
      const attempts = new Map<string, number[]>();
      const workflowId = () => Context.current().info.workflowExecution?.workflowId ?? assert.fail('missing Workflow context');
      const starts = (operation: string) => {
        const { attempt } = Context.current().info;
        const key = `${workflowId()}/${operation}`;
        const series = attempts.get(key) ?? [];
        if (attempt === 1) series.push(Date.now());
        attempts.set(key, series);
        return series.length;
      };
      const events: Pending['control'][] = [{ kind: 'cancel' }, { kind: 'finish_cancel' }];
      let repaired = false;
      const activities = {
        ...unusedReconciliation,
        restoreCancellation: unusedRecovery.restoreCancellation,
        poll: ({ cursor }) => {
          const kind = events[cursor.sequence];
          return Promise.resolve(workflowId() === 'retry-cancel' || !kind ? { kind: 'idle' }
            : { kind: 'event', sequence: cursor.sequence + 1, fingerprint: token, control: kind });
        },
        commit: ({ pending }) => {
          const runs = starts('commit');
          if (workflowId() === 'retry-exhausted' || (pending.sequence === 1 && runs <= 2)) {
            throw ApplicationFailure.retryable('fixture temporary outage', 'GOAL_ACTIVITY_UNAVAILABLE');
          }
          return Promise.resolve({ kind: 'ok', cursor: { sequence: pending.sequence, token } });
        },
        admit: () => Promise.resolve('blocked'),
        timer: () => Promise.resolve('blocked'),
        stall: () => Promise.resolve(),
        ...recoveryReceipts,
        block: unusedRecovery.block,
        recordRecovery: (_ref, incident) => {
          starts('record');
          if (workflowId() === 'retry-cancel' && !repaired) {
            throw ApplicationFailure.retryable('fixture fence outage', 'GOAL_ACTIVITY_UNAVAILABLE');
          }
          return Promise.resolve(record(incident));
        },
        resumeBlocked: () => Promise.resolve(null),
      } satisfies ControlActivities & Partial<RecoveryActivities>;
      const taskQueue = 'unit-retry-budget';
      const worker = await Worker.create({ ...workerOptions, workflowsPath: testWorkflowsPath, taskQueue, activities });
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(80_000)]);
      await worker.runUntil(() => first.connection.withAbortSignal(signal, async () => {
        const start = (workflowId: string) => client.workflow.start(TEST_GOAL_WORKFLOW_TYPE, {
          workflowId, taskQueue, args: [{ goal, reasoningQueue: taskQueue, testTiming: fastControlRetry }],
        });
        const [recovered, exhausted, cancelling] = await Promise.all([
          start('retry-recovered'), start('retry-exhausted'), start('retry-cancel'),
        ]);
        const atState = async (run: typeof cancelling, match: (state: Snapshot) => boolean) => {
          for (;;) {
            const state = await run.query<Snapshot>(STATE_QUERY).catch(() => null);
            if (state && match(state)) return state;
            await delay(50, undefined, { signal });
          }
        };
        await atState(cancelling, state => state.lineage !== null);
        await cancelling.cancel();
        await recovered.result();
        assert.equal(attempts.get('retry-recovered/record')?.length ?? 0, 0);
        const blocked = await atState(exhausted, state => !!state.recovery?.incident?.notice);
        assert.equal(blocked.recovery?.incident?.reason, 'GOAL_RETRY_BUDGET_EXHAUSTED');
        assert.equal(blocked.admission, false);
        assert.equal(blocked.pending?.sequence, 1);
        assert.equal(attempts.get('retry-exhausted/commit')?.length, transitionRetry.attempts);
        assert.equal(attempts.get('retry-exhausted/record')?.length, 1);
        const timestamps = attempts.get('retry-recovered/commit') ?? [];
        assert.equal(timestamps.length, 4, 'two failed invocations plus two commits');
        assert.ok((timestamps[1] ?? 0) - (timestamps[0] ?? 0) >= fastControlRetry.invocation.initialDelayMs);
        assert.ok((timestamps[2] ?? 0) - (timestamps[1] ?? 0) >= 2 * fastControlRetry.invocation.initialDelayMs);
        const cancelled = await atState(cancelling, state => state.recovery?.kind === 'Parked'
          && state.recovery.operation.kind === 'record' && state.recovery.probeAt !== undefined
          && state.recovery.incident?.reason === 'GOAL_WORKFLOW_CANCELLED');
        const blockId = cancelled.recovery?.incident?.id ?? assert.fail('missing cancellation fence');
        assert.equal(attempts.get('retry-cancel/record')?.length, transitionRetry.attempts);
        assert.equal((await cancelling.query<Snapshot>(STATE_QUERY)).recovery?.incident?.notice, null);
        for (const warning of ['retry-recovered/commit', 'retry-exhausted/commit', 'retry-cancel/record']) {
          assert.equal(retryWarnings.filter(value => value === warning).length, 1, warning);
        }
        await cancelling.signal(REDRIVE_SIGNAL, { incidentId: 'wrong-incident', parkGeneration: cancelled.recovery?.parkGeneration });
        // A wake sent after the invalid redrive proves the workflow processed both signals.
        await cancelling.signal(WAKE_SIGNAL, cancelled.wake + 1);
        const afterWrongRedrive = await atState(cancelling, state => state.wake > cancelled.wake);
        assert.deepEqual(afterWrongRedrive.recovery, cancelled.recovery);
        assert.equal(attempts.get('retry-cancel/record')?.length, transitionRetry.attempts);
        repaired = true;
        await cancelling.signal(REDRIVE_SIGNAL, { incidentId: blockId, parkGeneration: cancelled.recovery?.parkGeneration });
        await assert.rejects(cancelling.result(), { name: 'WorkflowFailedError' });
        assert.equal((await cancelling.describe()).status.name, 'CANCELLED');
        assert.equal(attempts.get('retry-cancel/record')?.length, transitionRetry.attempts + 1);
        await exhausted.terminate();
      }));
    });

    await t.test('R48-05 and R48-06 park permanent control failures during reconciliation and cancellation', async st => {
      const taskQueue = 'unit-control-recovery';
      const testTiming = { ...fastControlRetry, pollMs: fastPollMs, recoveryProbeMs: 2 * fastPollMs };
      const token = 'f'.repeat(64);
      const cancellation = '0d0291a1-a4db-4568-b201-9d48d1fa309c';
      const probeId = 'b5d94c9d-8b4d-412b-a15c-275b5db8e376';
      const fences: string[] = [];
      const probes: number[] = [];
      let repaired = false;
      let probeRepaired = false;
      const permanent = () => { throw ApplicationFailure.nonRetryable('invalid fixture row', 'GOAL_SCHEMA_MISMATCH'); };
      const activities = {
        ...recoveryReceipts,
        restoreCancellation,
        poll: () => Context.current().info.workflowExecution?.workflowId === 'reconcile-poll'
          ? permanent() : Promise.resolve({ kind: 'idle' as const }),
        commit: permanent,
        recordRecovery: (_ref, incident) => {
          if (incident.id === probeId) {
            probes.push(Context.current().info.attempt);
            if (!probeRepaired) throw ApplicationFailure.retryable('offline');
          }
          if (incident.reason === 'GOAL_WORKFLOW_CANCELLED') {
            fences.push(incident.id);
            if (!repaired) return permanent();
          }
          return Promise.resolve(record(incident));
        },
      } satisfies Partial<ControlActivities & RecoveryActivities>;
      const worker = await Worker.create({ ...workerOptions, workflowsPath: testWorkflowsPath, taskQueue, activities });
      await worker.runUntil(async () => {
        const ref = { goal: token, lineage: 'e417cae6-764c-496f-b0a8-925329c322aa' };
        const pending: Pending = { kind: 'event', sequence: 3, fingerprint: token, control: { kind: 'stop' } };
        const initial: Snapshot = { ...ref, reasoningQueue: taskQueue, phase: 'reasoning', cursor: { sequence: 2, token },
          reasoning: true, admission: false, fence: false, wait: null, pausedFrom: null, wake: 0, pending,
          recovery: { kind: 'CatchingUp', generation: 2, parkGeneration: 0, through: 4,
            readback: { trigger: { sequence: 2, token }, generation: 1, incidentId: cancellation } } };
        const probe: Incident = { mode: 'hard', reason: 'GOAL_RETRY_BUDGET_EXHAUSTED', generation: 3,
          operation: 'poll', hold: true, notice: null, id: probeId };
        const start = (id: string, continuation?: Snapshot, cancelling = false) => client.workflow.start(TEST_GOAL_WORKFLOW_TYPE, {
          workflowId: id, taskQueue, args: [{ goal: token, reasoningQueue: taskQueue, continuation, cancelling, testTiming }],
        });
        const [poll, commit, cancel, delayed] = await Promise.all([
          start('reconcile-poll', { ...initial, pending: null }), start('reconcile-commit', initial), start('denied-cancel'), start('last-fence-probe', {
            ...initial, pending: null, recovery: { kind: 'Parked', generation: 3, parkGeneration: 1, incident: probe,
              operation: { kind: 'record', ref, incident: probe }, action: 'redrive', probeAt: Date.now(),
              failure: { kind: 'transient', reason: 'GOAL_RETRY_BUDGET_EXHAUSTED' } },
          }),
        ]);
        const until = async (handle: typeof cancel, ready: (state: Snapshot) => boolean) => {
          const signal = AbortSignal.any([st.signal, AbortSignal.timeout(20_000)]);
          for (;;) {
            const state = await handle.query<Snapshot>(STATE_QUERY).catch(() => null);
            if (state && ready(state)) return state;
            await delay(100, undefined, { signal });
          }
        };
        const repair = async (run: typeof cancel, state: Snapshot) => {
          const parked = state.recovery;
          assert.equal(parked?.kind, 'Parked');
          await run.signal(REDRIVE_SIGNAL, { incidentId: parked?.incident?.id, parkGeneration: parked?.parkGeneration });
          await assert.rejects(run.result(), { name: 'WorkflowFailedError' });
          assert.equal((await run.describe()).status.name, 'CANCELLED');
        };
        const observeParkedTimers = async (run: typeof cancel) => {
          const lastEvent = (await run.fetchHistory()).events?.at(-1)?.eventId ?? assert.fail('missing workflow history');
          const signal = AbortSignal.any([st.signal, AbortSignal.timeout(20_000)]);
          for (;;) {
            const events = (await run.fetchHistory()).events ?? [];
            const fired = events.filter(event => {
              const started = event.timerFiredEventAttributes?.startedEventId;
              return started != null && Number(started) > Number(lastEvent);
            });
            // Observe a full automatic-probe window after reaching the parked state.
            if (fired.length * testTiming.pollMs >= testTiming.recoveryProbeMs) return;
            await delay(50, undefined, { signal });
          }
        };
        try {
          await cancel.cancel();
          for (const [faulted, expected] of [[poll, null], [commit, pending]] as const) {
            const fault = await until(faulted, s => !!s.recovery?.incident?.notice);
            assert.equal(fault.recovery?.incident?.reason, 'GOAL_SCHEMA_MISMATCH');
            assert.deepEqual(fault.recovery?.readback, initial.recovery?.readback);
            assert.deepEqual(fault.pending, expected);
          }
          const state = await until(cancel, s => s.recovery?.kind === 'Parked');
          assert.equal(state.recovery?.kind === 'Parked' && state.recovery.failure.reason, 'GOAL_SCHEMA_MISMATCH');
          assert.equal(state.recovery?.incident?.notice, null);
          const id = state.recovery?.incident?.id ?? assert.fail('missing cancellation incident');
          const pendingProbe = await until(delayed, s => s.recovery?.kind === 'Parked' && s.recovery.probeAt === undefined);
          await cancel.signal(REDRIVE_SIGNAL, { incidentId: 'wrong-incident', parkGeneration: state.recovery?.parkGeneration });
          await cancel.signal(WAKE_SIGNAL, state.wake + 1);
          await until(cancel, s => s.wake > state.wake);
          await Promise.all([observeParkedTimers(cancel), observeParkedTimers(delayed)]);
          assert.deepEqual(fences, [id], 'permanent write retried without operator redrive');
          assert.deepEqual(probes, [1, 2, 3], 'only one automatic probe, with bounded SDK retries');
          assert.equal(pendingProbe.recovery?.incident?.notice, null);
          probeRepaired = true;
          await delayed.signal(REDRIVE_SIGNAL, { incidentId: probeId, parkGeneration: pendingProbe.recovery?.parkGeneration });
          const recordedProbe = await until(delayed, s => !!s.recovery?.incident?.notice);
          assert.equal(recordedProbe.recovery?.incident?.notice, probeId);
          assert.deepEqual(probes, [1, 2, 3, 1]);
          repaired = true;
          await repair(cancel, state);
          assert.deepEqual(fences, [id, id]);
          const continued = await start('continued-denied-cancel', state, true);
          try {
            const parked = await until(continued, s => s.recovery?.kind === 'Parked' && s.recovery.incident?.id === id);
            assert.deepEqual(fences, [id, id]);
            await repair(continued, parked);
            assert.deepEqual(fences, [id, id, id]);
          } finally {
            if ((await continued.describe()).status.name === 'RUNNING') await continued.terminate();
          }
        } finally {
          for (const run of [poll, commit, cancel, delayed]) {
            if ((await run.describe()).status.name === 'RUNNING') await run.terminate();
          }
        }
      });
    });

    await t.test('workflow owns the wait deadline', { timeout: 120_000 }, async st => {
      const goal = 'a'.repeat(64);
      const events: Pending[] = [];
      let timerObservedAt = 0;
      const token = 'b'.repeat(64);
      const push = (control: Pending['control']) => events.push({ kind: 'event', sequence: events.length + 1, fingerprint: token, control });
      push({ kind: 'start_reasoning' });
      const activities = {
        ...unusedReconciliation,
        poll: ({ cursor }) => Promise.resolve(events[cursor.sequence] ?? { kind: 'idle' }),
        commit: (step: Step) => Promise.resolve({ kind: 'ok', cursor: { sequence: step.pending.sequence, token } }),
        admit: () => Promise.resolve('blocked'),
        timer: () => assert.fail('legacy timer scheduled'),
        recoveryTimer: (_anchor, wait) => {
          timerObservedAt = Date.now();
          push({ kind: 'expire', digest: wait.digest, epoch: wait.epoch });
          push({ kind: 'cancel' });
          push({ kind: 'finish_cancel' });
          return Promise.resolve({ kind: 'applied', sequence: events.length - 2 });
        },
        stall: () => Promise.resolve(),
        ...unusedRecovery,
      } satisfies ControlActivities & Partial<RecoveryActivities>;
      const worker = await Worker.create({
        ...workerOptions, taskQueue: 'unit-control', activities,
      });
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(85_000)]);
      await worker.runUntil(() => first.connection.withAbortSignal(signal, async () => {
        const deadlineMs = Date.now() + 10_000;
        push({ kind: 'reasoned', wait: { kind: 'question', digest: token, epoch: 1, deadlineMs } });
        const run = await client.workflow.start(WORKFLOW_TYPE, {
          workflowId: 'unit-wait', taskQueue: 'unit-control', args: [{ goal, reasoningQueue: 'unit-reasoning' }],
        });
        for (let i = 0; i < 100; i++) {
          const state = await run.query<Snapshot>(STATE_QUERY).catch(() => null);
          if (state?.phase === 'waiting_input') break;
          if (i === 99) assert.fail('workflow did not enter Owner wait');
          await delay(30, undefined, { signal });
        }
        assert.equal(timerObservedAt, 0);
        await run.result();
        assert.equal(events[2]?.control.kind, 'expire');
        assert.ok(timerObservedAt >= deadlineMs, 'timer activity ran before the Owner deadline');
      }));
    });

    await t.test('G2-05 Temporal schedules the approved trigger after a usage projection', async st => {
      const goal = 'e'.repeat(64);
      const token = (sequence: number) => sequence.toString(16).padStart(64, '0');
      const events: Pending['control'][] = [
        { kind: 'plan' }, { kind: 'approve' }, { kind: 'admitted' },
        { kind: 'start_approved_reasoning' }, { kind: 'other' },
      ];
      let observed: Parameters<ReasoningActivities['reason']>[0] | undefined;
      const activities = {
        ...unusedReconciliation,
        recoveryAdmit: () => Promise.resolve({ kind: 'applied', sequence: 3 }),
        poll: ({ cursor }) => {
          const control = events[cursor.sequence];
          return Promise.resolve(control
            ? { kind: 'event', sequence: cursor.sequence + 1, fingerprint: token(cursor.sequence + 1), control }
            : { kind: 'idle' });
        },
        commit: ({ pending }) => Promise.resolve({ kind: 'ok', cursor: { sequence: pending.sequence, token: token(pending.sequence) } }),
        admit: () => Promise.resolve('blocked'),
        timer: () => Promise.resolve('blocked'),
        stall: () => Promise.resolve(),
        ...unusedRecovery,
        cancelWaiter: () => Promise.resolve(),
        reason: () => assert.fail('legacy reasoning scheduled'),
        runRecoveryTurn: (anchor, turn) => {
          observed = { ...anchor, turn, trigger: turn.trigger };
          return Promise.resolve('queued');
        },
      } satisfies ControlActivities & ReasoningActivities & Partial<RecoveryActivities>;
      const taskQueue = 'unit-reasoning-trigger';
      const worker = await Worker.create({ ...workerOptions, taskQueue, activities });
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(25_000)]);
      await worker.runUntil(() => first.connection.withAbortSignal(signal, async () => {
        const run = await client.workflow.start(WORKFLOW_TYPE, {
          workflowId: 'unit-reasoning-trigger', taskQueue, args: [{ goal, reasoningQueue: taskQueue }],
        });
        try {
          while (!observed) await delay(50, undefined, { signal });
          assert.deepEqual(observed.cursor, { sequence: 5, token: token(5) });
          assert.deepEqual(observed.trigger, { sequence: 4, token: token(4) });
        } finally {
          await run.terminate();
        }
      }));
    });

    const waitFor = (run: { query<T>(name: string): Promise<T> }, signal: AbortSignal,
      predicate: (snapshot: Snapshot) => boolean) => first.connection.withAbortSignal(signal, async () => {
      for (;;) {
        signal.throwIfAborted();
        const snapshot = await run.query<Snapshot>(STATE_QUERY).catch(() => null);
        if (snapshot && predicate(snapshot)) return snapshot;
        await delay(40, undefined, { signal });
      }
    });
    const waitForSuccessor = (predecessor: WorkflowHandle, signal: AbortSignal) =>
      first.connection.withAbortSignal(signal, async () => {
        signal.throwIfAborted();
        let previous = await predecessor.describe();
        while (previous.status.name === 'RUNNING') {
          await delay(40, undefined, { signal });
          previous = await predecessor.describe();
        }
        assert.equal(previous.status.name, 'CONTINUED_AS_NEW');
        const latest = client.workflow.getHandle(predecessor.workflowId);
        for (;;) {
          signal.throwIfAborted();
          const { runId } = await latest.describe();
          if (runId !== previous.runId) return { runId, handle: client.workflow.getHandle(predecessor.workflowId, runId) };
          await delay(40, undefined, { signal });
        }
      });
    const parkedFor = (operation: string) => (snapshot: Snapshot) =>
      snapshot.recovery?.kind === 'Parked' && snapshot.recovery.operation.kind === operation;
    const repairArgs = ({ recovery }: Snapshot) => {
      if (recovery?.kind !== 'Parked' || !recovery.incident) assert.fail('expected an incident at a parked step');
      return { incidentId: recovery.incident.id, parkGeneration: recovery.parkGeneration };
    };
    const permissionDenied = () => {
      throw ApplicationFailure.nonRetryable('Goal activity requires operator recovery', 'GOAL_AUTHORITY_REVOKED');
    };
    const operatorEnv = 'test-operator-recovery';
    const operatorQueue = workflowQueues(operatorEnv, gogo).control;
    const startWith = (workflowId: string, continuation: Snapshot, taskQueue = workflowId) =>
      client.workflow.start(WORKFLOW_TYPE, {
        workflowId, taskQueue, args: [{ goal: base.goal, reasoningQueue: continuation.reasoningQueue, continuation }],
      });
    const safeTerminate = async (run: Pick<Awaited<ReturnType<typeof startWith>>, 'describe' | 'terminate'>) => {
      if ((await run.describe()).status.name === 'RUNNING') await run.terminate();
    };

    // I6c-3 step 3, groups 1 and 2 (#574, tgp1b-i6c-design.md §3): the claimed planning steps on the pinned server, with
    // the step activity faked. Group 1: a park at handoff, schedule, verdict and publish holds across duplicate wakes, a
    // continue-as-new and a worker restart; the step is never asked again. Group 2: the readback of a reconciliation park
    // (pending, then observed after a pause and resume; lost; malformed) and a cancel at a park.
    const claimedCreate = { sequence: 1, token: '1'.repeat(64) };
    const claimedSealed = {
      claim: { attemptId: `tgp-attempt-${'c'.repeat(64)}`, planId: `plan-${'2'.repeat(64)}`, grantId: `grant-${'3'.repeat(64)}`,
        grantSetDigest: '4'.repeat(64) },
      candidateDigest: '5'.repeat(64), candidateRevision: 3, requestDigests: ['d'.repeat(64)],
      publish: { commandId: `cmd-${'7'.repeat(64)}`, requestHash: '8'.repeat(64), expectedRevision: 2 },
    };
    const claimedSlot = { slot: 'correctness', requestDigest: 'd'.repeat(64) };
    const claimedToken = (sequence: number) => sequence.toString(16).padStart(64, '0');
    type ClaimedReply = Awaited<ReturnType<ClaimedActivities['claimedPlanningStep']>>;
    type ClaimedAsk = Parameters<ClaimedActivities['claimedPlanningStep']>[1];
    // `step` replaces the scripted fake with another activity (the production claimedActivities in the disabled case).
    const claimedWorker = (id: string, script: (ask: ClaimedAsk) => ClaimedReply | Promise<ClaimedReply>, controls: Pending['control'][],
      step?: ClaimedActivities['claimedPlanningStep']) => {
      const asks: string[] = [];
      const activities = {
        ...recoveryReceipts, ...unusedReconciliation, ...unusedRecovery,
        poll: ({ cursor }) => {
          // A fresh Goal first projects its create at sequence 1.
          const control = cursor.sequence === 0 ? { kind: 'create' } as const : controls[cursor.sequence - 1];
          return Promise.resolve(control
            ? { kind: 'event', sequence: cursor.sequence + 1, fingerprint: claimedToken(cursor.sequence + 1), control }
            : { kind: 'idle' });
        },
        commit: ({ pending }) => Promise.resolve({ kind: 'ok', cursor: { sequence: pending.sequence, token: claimedToken(pending.sequence) } }),
        admit: () => Promise.resolve('blocked'),
        timer: () => Promise.resolve('blocked'),
        stall: () => Promise.resolve(),
        cancelWaiter: () => Promise.resolve(),
        claimedPlanningStep: (ref, ask) => {
          asks.push(ask.kind);
          return step ? step(ref, ask) : Promise.resolve().then(() => script(ask));
        },
      } satisfies Partial<ControlActivities & RecoveryActivities & ReasoningActivities> & ClaimedActivities;
      const create = () => Worker.create({ ...workerOptions, workflowsPath: testWorkflowsPath, taskQueue: id,
        interceptors: { workflowModules: [fileURLToPath(new URL('./force-rollover.ts', import.meta.url))] }, activities });
      return { asks, create };
    };
    // `fresh`: started as the production ingress starts it (`planning` on the start input, no snapshot); otherwise a
    // continuation already at the create's cursor.
    const claimedStart = (id: string, fresh = false, testTiming: WorkflowTestTiming = { ...fastControlRetry, pollMs: fastPollMs }) =>
      client.workflow.start(TEST_GOAL_WORKFLOW_TYPE, { workflowId: id, taskQueue: id, args: [{
      goal: base.goal, reasoningQueue: id, testTiming,
      ...(fresh ? { planning: 'claimed' as const }
        : { continuation: { ...base, reasoningQueue: id, planning: 'claimed', cursor: claimedCreate, wake: 1 } satisfies Snapshot }),
    }] });
    const settle = (signal: AbortSignal) => delay(4 * fastPollMs, undefined, { signal });

    // I6d 5b-2A review F-14/F-15, rulings (a) and (d) (tgp1b-i6d5b2a-review.md): the two production reasoning profiles on
    // their own routes, concurrently, against the pinned server. Control activities are faked on a test control queue;
    // the reasoning queues are the profiles' own (`workflowQueues(...).reasoning` for the ordinary poller,
    // `.claimedReasoning` for the claimed-only poller, which runs the real claimedOnlyActivities). Per trigger
    // (`start_reasoning` in intake, planning and replanning; `start_approved_reasoning` in executing) a claimed Goal records
    // the hard GOAL_REASONING_FENCED incident before any turn exists (holdRecovery: operation `poll`, no turn), keeps it
    // across a worker restart, duplicate wakes and a real continue-as-new (which carries `planning: 'claimed'`), and its
    // history never schedules reason, runRecoveryTurn, cancelWaiter or cleanupRecovery. A turn recorded earlier is fenced
    // by the shared dispatch (holdRecovery: operation `reason`, with that turn). The ordinary Goal's turn arrives on the
    // ordinary poller only. The legacy driver and pre-marker histories are covered by the offline replay in unit-A
    // (a new execution on this server always takes the Recovery driver and records the marker).
    await t.test('#574 I6d 5b-2A claimed Goals fence ordinary triggers on their own route while an ordinary Goal reasons', async st => {
      const environmentId = 'route-5b2a';
      const queues = workflowQueues(environmentId, gogo);
      assert.notEqual(queues.claimedReasoning, queues.reasoning);
      const controlQueue = 'claimed-fence-control';
      const ordinaryNames = ['reason', 'runRecoveryTurn', 'cancelWaiter', 'cleanupRecovery'];
      const workflowId = () => Context.current().info.workflowExecution?.workflowId ?? assert.fail('missing Workflow context');
      const controls = new Map<string, Pending['control']>();
      const holds = new Map<string, Incident[]>();
      const arrivals: [string, string, string][] = [];
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(120_000)]);
      const control = {
        ...unusedReconciliation, ...unusedRecovery,
        poll: ({ cursor }) => {
          const next = cursor.sequence === 1 ? controls.get(workflowId()) : undefined;
          return Promise.resolve(next ? { kind: 'event', sequence: 2, fingerprint: claimedToken(2), control: next } : { kind: 'idle' });
        },
        commit: ({ pending }) => Promise.resolve({ kind: 'ok', cursor: { sequence: pending.sequence, token: claimedToken(pending.sequence) } }),
        admit: () => Promise.resolve('blocked'),
        timer: () => Promise.resolve('blocked'),
        stall: () => Promise.resolve(),
        holdRecovery: (_ref, incident) => {
          holds.set(workflowId(), [...holds.get(workflowId()) ?? [], incident]);
          return Promise.resolve('held' as const);
        },
        lookupRecovery: () => Promise.resolve(null),
        recordRecovery: (_ref, incident) => Promise.resolve(record(incident)),
      } satisfies Partial<ControlActivities & RecoveryActivities>;
      const ordinaryPoller = {
        runRecoveryTurn: () => { arrivals.push([workflowId(), 'ordinary', 'runRecoveryTurn']); return Promise.resolve('queued' as const); },
        cleanupRecovery: () => { arrivals.push([workflowId(), 'ordinary', 'cleanupRecovery']); return Promise.resolve(); },
        claimedPlanningStep: () => { arrivals.push([workflowId(), 'ordinary', 'claimedPlanningStep']); return assert.fail('claimed step on the ordinary route'); },
      };
      const runner: ClaimedStepRunner = () => assert.fail('the fenced Goals never ask a claimed step');
      const claimedPoller = claimedOnlyActivities({ claimedCreate: () => assert.fail('no claimed create here') }, runner);
      const workers = () => Promise.all([
        Worker.create({ ...workerOptions, workflowsPath: testWorkflowsPath, taskQueue: controlQueue, activities: control,
          interceptors: { workflowModules: [fileURLToPath(new URL('./force-rollover.ts', import.meta.url))] } }),
        Worker.create({ connection, namespace, taskQueue: queues.reasoning, activities: ordinaryPoller, shutdownForceTime: '30 seconds' }),
        Worker.create({ connection, namespace, taskQueue: queues.claimedReasoning, activities: claimedPoller, shutdownForceTime: '30 seconds' }),
      ]);
      const runAll = async (work: () => Promise<void>) => {
        const [controlWorker, ordinaryWorker, claimedWorkerOnRoute] = await workers();
        await controlWorker.runUntil(() => ordinaryWorker.runUntil(() => claimedWorkerOnRoute.runUntil(work)));
      };
      const turn = { trigger: { sequence: 1, token: claimedToken(1) }, generation: 1, incidentId: '3f0b9c1e-7d2a-4b8e-9c6f-1a2b3c4d5e6f' };
      const cases = [
        { id: 'fence-intake', phase: 'intake', control: { kind: 'start_reasoning' }, planning: true },
        { id: 'fence-planning', phase: 'planning', control: { kind: 'start_reasoning' }, planning: true },
        { id: 'fence-replanning', phase: 'replanning', control: { kind: 'start_reasoning' }, planning: true },
        { id: 'fence-executing', phase: 'executing', control: { kind: 'start_approved_reasoning' }, planning: true },
        { id: 'fence-recorded-turn', phase: 'reasoning', control: undefined, planning: true, turn },
        { id: 'ordinary-goal', phase: 'intake', control: { kind: 'start_reasoning' }, planning: false },
      ] as const;
      const start = ({ id, phase, control: next, planning, ...rest }: typeof cases[number]) => {
        if (next) controls.set(id, next);
        const recorded = 'turn' in rest ? rest.turn : undefined;
        const continuation: Snapshot = { ...base, reasoningQueue: planning ? queues.claimedReasoning : queues.reasoning, phase,
          cursor: { sequence: 1, token: claimedToken(1) }, wake: 1,
          ...(recorded ? { reasoning: true, reasoningTrigger: recorded.trigger, recovery: { kind: 'Active', generation: 1, parkGeneration: 0,
            turn: recorded } } : {}),
          ...(planning ? { planning: 'claimed' } : {}) };
        return client.workflow.start(TEST_GOAL_WORKFLOW_TYPE, { workflowId: id, taskQueue: controlQueue, args: [{ goal: base.goal,
          reasoningQueue: continuation.reasoningQueue, testTiming: { ...fastControlRetry, pollMs: fastPollMs }, continuation }] });
      };
      const fenced = (snapshot: Snapshot) => snapshot.recovery?.incident?.reason === 'GOAL_REASONING_FENCED' && snapshot.recovery.incident.hold;
      const scheduled = async (handle: WorkflowHandle) => (await handle.fetchHistory()).events?.flatMap(event =>
        event.activityTaskScheduledEventAttributes ? [event.activityTaskScheduledEventAttributes.activityType?.name ?? ''] : []) ?? [];
      const handles = new Map<string, WorkflowHandle>();
      const incidents = new Map<string, string>();
      try {
        await runAll(async () => {
          for (const entry of cases) handles.set(entry.id, await start(entry));
          for (const entry of cases.filter(item => item.planning)) {
            const snapshot = await waitFor(handles.get(entry.id)!, signal, fenced);
            assert.equal(snapshot.planning, 'claimed', entry.id);
            const incident = snapshot.recovery?.incident ?? assert.fail(entry.id);
            incidents.set(entry.id, incident.id);
            const held = holds.get(entry.id)?.[0] ?? assert.fail(`${entry.id}: no holdRecovery`);
            assert.deepEqual([held.mode, held.reason], ['hard', 'GOAL_REASONING_FENCED'], entry.id);
            if ('turn' in entry) {
              // The shared dispatch fences the recorded turn: the incident names it and the dispatch operation.
              assert.equal(held.operation, 'reason', entry.id);
              assert.deepEqual(held.turn, turn, entry.id);
            } else {
              // Ruling (d): fenced before newTurn, so no turn was minted and the operation is the poll.
              assert.equal(held.operation, 'poll', entry.id);
              assert.equal(held.turn, undefined, entry.id);
              assert.equal(snapshot.recovery?.turn, undefined, entry.id);
            }
          }
          // The ordinary Goal reasons on the ordinary route, served by the ordinary poller only.
          await first.connection.withAbortSignal(signal, async () => {
            while (!arrivals.some(([id, poller, name]) => id === 'ordinary-goal' && poller === 'ordinary' && name === 'runRecoveryTurn')) {
              await delay(40, undefined, { signal });
            }
          });
        });
        // Restart every worker, then duplicate wakes and a real continue-as-new: the same incident, still claimed.
        await runAll(async () => {
          for (const [id, incidentId] of incidents) {
            const handle = handles.get(id)!;
            await handle.signal(WAKE_SIGNAL, 2);
            await handle.signal(WAKE_SIGNAL, 2);
            await settle(signal);
            const predecessor = client.workflow.getHandle(id, (await handle.describe()).runId);
            await handle.signal(WAKE_SIGNAL, -1);
            const { handle: successor } = await waitForSuccessor(predecessor, signal);
            const after = await waitFor(successor, signal, fenced);
            assert.equal(after.planning, 'claimed', id);
            assert.equal(after.recovery?.incident?.id, incidentId, id);
            for (const run of [predecessor, successor]) {
              assert.deepEqual((await scheduled(run)).filter(name => ordinaryNames.includes(name)), [], id);
            }
          }
        });
        assert.deepEqual(arrivals.filter(([id]) => id !== 'ordinary-goal'), []);
        assert.ok(arrivals.every(([id, poller, name]) => id === 'ordinary-goal' && poller === 'ordinary' && name === 'runRecoveryTurn'));
      } finally {
        for (const handle of handles.values()) await safeTerminate(client.workflow.getHandle(handle.workflowId));
      }
    });

    const claimedParks: [string, ClaimedReply, (ask: ClaimedAsk) => ClaimedReply | null, string[]][] = [
      ['handoff', { kind: 'parked', stage: 'handoff', code: 'claimed_handoff_conflict' }, () => null, ['synthesize', 'seal']],
      ['schedule', { kind: 'parked', stage: 'schedule', code: 'claimed_schedule_direct_input' }, () => null, ['synthesize', 'seal', 'critique']],
      ['verdict', { kind: 'parked', stage: 'verdict', code: 'claimed_attester_requests', ...claimedSlot }, () => null,
        ['synthesize', 'seal', 'critique']],
      ['publish', { kind: 'parked', stage: 'publish', code: 'claimed_review_direct_input' }, ask => ask.kind === 'critique' ? { kind: 'reviewed' } : null,
        ['synthesize', 'seal', 'critique', 'publish']],
    ];
    for (const [stage, park, extra, expected] of claimedParks) {
      await t.test(`#574 claimed ${stage} park holds across duplicate wakes, continue-as-new and a worker restart`, async st => {
        const id = `claimed-park-${stage}`;
        const parkAt = expected.at(-1);
        const { asks, create } = claimedWorker(id, ask => {
          if (ask.kind === parkAt) return park;
          if (ask.kind === 'synthesize') return { kind: 'synthesized', attemptId: claimedSealed.claim.attemptId };
          if (ask.kind === 'seal') return { kind: 'sealed', sealed: claimedSealed };
          return extra(ask) ?? assert.fail(`unexpected claimed step ${ask.kind}`);
        }, []);
        const signal = AbortSignal.any([st.signal, AbortSignal.timeout(60_000)]);
        const { kind, ...parked } = park;
        assert.equal(kind, 'parked');
        let run: Awaited<ReturnType<typeof claimedStart>> | undefined;
        try {
          await (await create()).runUntil(async () => {
            // The handoff case starts fresh: the create is projected and committed first, and the steps pin its cursor.
            run = await claimedStart(id, stage === 'handoff');
            const snapshot = await waitFor(run, signal, s => s.claimedPlanning?.park !== null && s.claimedPlanning?.park !== undefined);
            assert.deepEqual(snapshot.claimedPlanning?.park, parked);
            assert.equal(snapshot.planning, 'claimed');
            assert.deepEqual(snapshot.claimedPlanning?.create,
              stage === 'handoff' ? { sequence: 1, token: claimedToken(1) } : claimedCreate);
            assert.deepEqual(asks, expected);
            // Duplicate wakes: nothing is asked again.
            await run.signal(WAKE_SIGNAL, 2);
            await run.signal(WAKE_SIGNAL, 2);
            await settle(signal);
            assert.deepEqual(asks, expected);
            // Continue-as-new: the successor carries the park and asks nothing.
            await run.signal(WAKE_SIGNAL, -1);
            const { handle } = await waitForSuccessor(client.workflow.getHandle(id, run.firstExecutionRunId), signal);
            const successor = await waitFor(handle, signal, s => !!s.claimedPlanning);
            assert.deepEqual(successor.claimedPlanning, snapshot.claimedPlanning);
            await settle(signal);
            assert.deepEqual(asks, expected);
          });
          // Restart: a new worker replays the history and asks nothing.
          await (await create()).runUntil(async () => {
            const latest = client.workflow.getHandle(id);
            await latest.signal(WAKE_SIGNAL, 3);
            const restarted = await waitFor(latest, signal, s => s.wake >= 3);
            assert.deepEqual(restarted.claimedPlanning?.park, parked);
            await settle(signal);
            assert.deepEqual(asks, expected);
          });
        } finally {
          if (run) await safeTerminate(client.workflow.getHandle(id));
        }
      });
    }

    await t.test('#574 claimed readback: pending holds, a pause defers it, observed reopens the critique; lost, malformed and cancel stop', async st => {
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(90_000)]);
      const reconcile = { kind: 'parked', stage: 'critic', code: 'claimed_planning_reconciliation_required', ...claimedSlot } as const;
      const published = { kind: 'published', commandId: claimedSealed.publish.commandId, eventId: `event-${'9'.repeat(64)}`,
        receiptDigest: 'a'.repeat(64) } as const;
      // `readback` answers the reconciliation park's readback; until it says otherwise the outcome is still pending.
      const scripted = (readback: () => ClaimedReply) => {
        let reconciled = false;
        return (ask: ClaimedAsk): ClaimedReply => {
          if (ask.kind === 'synthesize') return { kind: 'synthesized', attemptId: claimedSealed.claim.attemptId };
          if (ask.kind === 'seal') return { kind: 'sealed', sealed: claimedSealed };
          if (ask.kind === 'critique') return reconciled ? { kind: 'reviewed' } : reconcile;
          if (ask.kind === 'readback') {
            const reply = readback();
            if (reply.kind === 'resolved') reconciled = true;
            return reply;
          }
          return published;
        };
      };
      // Pending (asked again after the poll interval, never advancing), then a pause while parked: no readback while paused.
      // After resume the readback is observed: the critique reopens (the attested slot is skipped) and the attempt publishes.
      let observed = false;
      const controls: Pending['control'][] = [];
      const readback = claimedWorker('claimed-readback', scripted(() => observed ? { kind: 'resolved', ...claimedSlot } : reconcile), controls);
      await (await readback.create()).runUntil(async () => {
        const run = await claimedStart('claimed-readback');
        try {
          await waitFor(run, signal, () => readback.asks.filter(kind => kind === 'readback').length >= 2);
          // Still pending re-asks once per poll interval, never in a hot loop.
          const pendingAsks = readback.asks.length;
          await settle(signal);
          assert.ok(readback.asks.length - pendingAsks <= 6, `pending readback asked ${readback.asks.length - pendingAsks} times in ${4 * fastPollMs}ms`);
          const pendingState = await run.query<Snapshot>(STATE_QUERY);
          assert.deepEqual(pendingState.claimedPlanning?.park, (({ kind, ...park }) => { void kind; return park; })(reconcile));
          controls.push({ kind: 'stop' });
          await run.signal(WAKE_SIGNAL, 2);
          const paused = await waitFor(run, signal, s => s.phase === 'paused');
          assert.equal(paused.claimedPlanning?.park?.code, reconcile.code);
          await settle(signal);
          const whilePaused = readback.asks.length;
          await settle(signal);
          assert.equal(readback.asks.length, whilePaused);
          observed = true;
          controls.push({ kind: 'resume' });
          await run.signal(WAKE_SIGNAL, 3);
          const done = await waitFor(run, signal, s => !!s.claimedPlanning?.published);
          assert.equal(done.phase, 'intake');
          assert.equal(done.claimedPlanning?.park, null);
          assert.deepEqual(readback.asks.slice(whilePaused), ['readback', 'critique', 'publish']);
          await settle(signal);
          assert.equal(readback.asks.at(-1), 'publish');
        } finally { await safeTerminate(run); }
      });
      // Lost: the unavailable park replaces it and no readback is asked again. Malformed: the attempt ends.
      for (const [id, reply, ended] of [
        ['claimed-readback-lost', { kind: 'parked', stage: 'critic', code: 'claimed_critic_unavailable', ...claimedSlot }, false],
        ['claimed-readback-malformed', { kind: 'invalid_input', code: 'malformed_plan_critique' }, true],
      ] as const) {
        const worker = claimedWorker(id, scripted(() => reply), []);
        await (await worker.create()).runUntil(async () => {
          const run = await claimedStart(id);
          try {
            const snapshot = await waitFor(run, signal, s => ended ? !!s.claimedPlanning?.ended
              : s.claimedPlanning?.park?.code === 'claimed_critic_unavailable');
            if (ended) assert.deepEqual(snapshot.claimedPlanning?.ended, { code: 'malformed_plan_critique' });
            await run.signal(WAKE_SIGNAL, 2);
            await settle(signal);
            assert.deepEqual(worker.asks, ['synthesize', 'seal', 'critique', 'readback']);
          } finally { await safeTerminate(run); }
        });
      }
      // Cancel at a park: the Goal cancels and no claimed step runs after the cancel.
      const cancelControls: Pending['control'][] = [];
      const cancel = claimedWorker('claimed-cancel', scripted(() => reconcile), cancelControls);
      await (await cancel.create()).runUntil(async () => {
        const run = await claimedStart('claimed-cancel');
        try {
          await waitFor(run, signal, s => s.claimedPlanning?.park?.code === reconcile.code);
          cancelControls.push({ kind: 'cancel' }, { kind: 'finish_cancel' });
          await run.signal(WAKE_SIGNAL, 2);
          const cancelled = await waitFor(run, signal, s => s.phase === 'cancelling' || s.phase === 'cancelled');
          assert.equal(cancelled.claimedPlanning?.park?.code, reconcile.code);
          const after = cancel.asks.length;
          await settle(signal);
          assert.equal(cancel.asks.length, after);
        } finally { await safeTerminate(run); }
      });
    });

    const synthesisRef = { ...claimedSealed.claim, turnId: `tgp-turn-${'a'.repeat(64)}`, invocationId: `tgp-invocation-${'b'.repeat(64)}` };
    // Run the real 120 s server timeout and 180 s lease clock alongside the independent replay cases.
    const leaseTimeout = t.test('#574 synthesis times out, restarts inside the lease and reads the unobserved dispatch at expiry', async st => {
      const id = 'claimed-timeout-restart';
      const launched = fixtureGate();
      let token: Uint8Array | undefined;
      let expires = 0;
      let starts = 0;
      const initial = claimedWorker(id, ask => {
        assert.equal(ask.kind, 'synthesize');
        assert.equal(Context.current().info.startToCloseTimeoutMs, 120_000);
        starts++;
        token = Context.current().info.taskToken;
        expires = Date.now() + CLAIMED_SYNTHESIS_LEASE_MS;
        launched.release();
        throw new CompleteAsyncError();
      }, []);
      const run = await claimedStart(id);
      try {
        const stopped = (await initial.create()).runUntil(launched.wait);
        await Promise.race([launched.wait, stopped]);
        assert.ok(token);
        // The provider remains in flight. Heartbeat the deferred task so only start-to-close can expire it.
        for (;;) {
          const pending = (await run.describe()).raw.pendingActivities?.[0];
          if (pending?.lastFailure?.timeoutFailureInfo) {
            assert.equal(pending.lastFailure.timeoutFailureInfo.timeoutType, proto.temporal.api.enums.v1.TimeoutType.TIMEOUT_TYPE_START_TO_CLOSE);
            break;
          }
          // The token can expire between describe and heartbeat. Only the server's timeout evidence ends the loop.
          await client.activity.heartbeat(token).catch((error: unknown) => {
            if (!(error instanceof Error && error.name === 'ActivityNotFoundError')) throw error;
          });
          await delay(1_000, undefined, { signal: st.signal });
        }
        await stopped;
        const restart = claimedWorker(id, ask => {
          if (ask.kind === 'synthesize') {
            const remaining = expires - Date.now();
            assert.ok(remaining > 0 && remaining <= 60_000);
            return { kind: 'unsettled', state: 'in_progress', retryAfterMs: remaining, synthesis: synthesisRef };
          }
          assert.equal(ask.kind, 'synthesis_readback');
          assert.deepEqual(ask.synthesis, synthesisRef);
          assert.ok(Date.now() >= expires);
          return { kind: 'unsettled', state: 'reconciliation', synthesis: synthesisRef };
        }, []);
        await (await restart.create()).runUntil(async () => {
          const parked = await waitFor(run, st.signal, s => !!s.claimedPlanning?.park);
          assert.deepEqual(parked.claimedPlanning?.park, { stage: 'handoff', code: 'claimed_planning_reconciliation_required' });
          assert.deepEqual(parked.claimedPlanning?.synthesis, synthesisRef);
          assert.equal(starts, 1);
          assert.equal(restart.asks.filter(kind => kind === 'synthesize').length, 1);
        });
      } finally { await safeTerminate(run); }
    });

    // I6c-3 step 4 (tgp1b-step3-gaps-decision.md 1): each claimed step's transport failures spend the workflow's four
    // invocations (production delays 1/2/4 s here). Wakes during a backoff ask nothing early and leave the deadline; a
    // continue-as-new and a worker restart after the second failure carry the exact budget; the recorded histories replay.
    // The fourth failure records one terminal park at the step's stage and nothing is asked a fifth time. An exhausted
    // publish parks at `publish` without a receipt (ACK unknown); the commit-before-ACK-loss recovery itself is the publish
    // step's (test/integration/telegram-publish.ts, the bound command replayed from its inbox receipt).
    await t.test('#574 claimed step transport failures: four invocations, durable deadline, one terminal park per step', { timeout: 240_000 }, async st => {
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(220_000)]);
      const transport = () => { throw ApplicationFailure.nonRetryable('fixture transport lost', 'FIXTURE_TRANSPORT'); };
      const rolloverWorkflow = { workflowModules: [fileURLToPath(new URL('./force-rollover.ts', import.meta.url))] };
      // The synthesis runs on the production delays (1/2/4 s); the other steps on scaled delays (the count stays four).
      for (const [failing, stage, unit] of [['synthesize', 'handoff', 1_000], ['seal', 'handoff', 250], ['critique', 'review', 250],
        ['publish', 'publish', 250], ['readback', 'critic', 250], ['synthesis_readback', 'handoff', 250]] as const) {
        const id = `claimed-retry-${failing}`;
        const at: number[] = [];
        const secondFailure = fixtureGate();
        const thirdAsk = fixtureGate();
        const fourthAsk = fixtureGate();
        let key: string | undefined;
        const originalPark = failing === 'readback' ? { stage: 'critic' as const, code: 'claimed_planning_reconciliation_required', ...claimedSlot }
          : { stage: 'handoff' as const, code: 'claimed_planning_reconciliation_required' };
        const { asks, create } = claimedWorker(id, async ask => {
          if (ask.kind === failing) {
            at.push(Date.now());
            key ??= claimedAskKey(ask);
            assert.equal(claimedAskKey(ask), key);
            if (at.length === 2) {
              await client.workflow.getHandle(id).signal(WAKE_SIGNAL, -1);
              secondFailure.release();
            }
            if (at.length >= 3) {
              const activity = Context.current();
              const beat = setInterval(() => activity.heartbeat(), 1_000);
              try { await (at.length === 3 ? thirdAsk : fourthAsk).wait; } finally { clearInterval(beat); }
            }
            return transport();
          }
          if (ask.kind === 'synthesize' && failing === 'synthesis_readback') return { kind: 'unsettled', state: 'reconciliation', synthesis: synthesisRef };
          if (ask.kind === 'critique' && failing === 'readback') return { kind: 'parked', ...originalPark };
          if (ask.kind === 'synthesize') return { kind: 'synthesized', attemptId: claimedSealed.claim.attemptId };
          if (ask.kind === 'seal') return { kind: 'sealed', sealed: claimedSealed };
          if (ask.kind === 'critique') return { kind: 'reviewed' };
          return assert.fail(`unexpected claimed step ${ask.kind}`);
        }, []);
        const failures = () => asks.filter(kind => kind === failing).length;
        const timing: WorkflowTestTiming = { controlRetry: fastControlRetry.controlRetry, pollMs: fastPollMs,
          ...(unit === 1_000 ? {} : { invocation: { initialDelayMs: unit, maxDelayMs: 4 * unit } }) };
        let firstRunId: string | undefined;
        try {
          await (await create()).runUntil(async () => {
            const run = await claimedStart(id, false, timing);
            firstRunId = run.firstExecutionRunId;
            await secondFailure.wait;
          });
          await (await create()).runUntil(async () => {
            const predecessor = client.workflow.getHandle(id, firstRunId);
            const { handle } = await waitForSuccessor(predecessor, signal);
            const before = (await predecessor.query<Snapshot>(STATE_QUERY)).claimedPlanning?.retry;
            assert.ok(before && before.failures === 2 && before.ask === key);
            const history = await handle.fetchHistory();
            const input = history.events?.[0]?.workflowExecutionStartedEventAttributes?.input?.payloads?.[0];
            assert.ok(input?.data);
            const carried = JSON.parse(Buffer.from(input.data).toString()) as { continuation: Snapshot };
            assert.deepEqual(carried.continuation.claimedPlanning?.retry, before);
            // The workflow start validates the continuation with a boolean check (goalStartSchema `z.custom`) and keeps the raw
            // value, so the carried budget is also held to the snapshot schema's own output: it must come back exactly.
            assert.deepEqual(snapshotSchema.parse(carried.continuation).claimedPlanning?.retry, before);
            try {
              const active = await waitFor(handle, signal, s => !!s.claimedPlanning?.retry);
              assert.deepEqual(active.claimedPlanning?.retry, before);
            } finally { thirdAsk.release(); }
            // Wakes inside the last (4-unit) backoff: no early ask, the same deadline.
            const third = await waitFor(handle, signal, s => (s.claimedPlanning?.retry?.failures ?? 0) >= 3);
            try {
              assert.equal(third.claimedPlanning?.retry?.failures, 3);
              for (const wake of [2, 3, 4]) await handle.signal(WAKE_SIGNAL, wake);
              const woken = await handle.query<Snapshot>(STATE_QUERY);
              assert.deepEqual(woken.claimedPlanning?.retry, third.claimedPlanning.retry);
            } finally { fourthAsk.release(); }
            const exhausted = await waitFor(handle, signal, s => !!s.claimedPlanning?.retry?.exhausted);
            const readback = failing === 'synthesis_readback' || failing === 'readback';
            assert.deepEqual(exhausted.claimedPlanning?.park, readback ? originalPark : { stage, code: 'claimed_step_retry_exhausted' });
            assert.equal(exhausted.claimedPlanning?.retry?.incident, readback ? 'claimed_step_retry_exhausted' : undefined);
            if (failing === 'synthesis_readback') assert.deepEqual(exhausted.claimedPlanning?.synthesis, synthesisRef);
            assert.equal(exhausted.claimedPlanning?.retry?.failures, 4);
            await handle.signal(WAKE_SIGNAL, 9);
            await settle(signal);
            // No fifth ask, and each ask waited out its whole backoff (restart and rollover only add to it).
            assert.equal(failures(), 4, failing);
            const predecessors = { synthesize: [], seal: ['synthesize'], critique: ['synthesize', 'seal'], publish: ['synthesize', 'seal', 'critique'],
              readback: ['synthesize', 'seal', 'critique'], synthesis_readback: ['synthesize'] };
            assert.deepEqual(asks.filter(kind => kind !== failing), predecessors[failing]);
            const gaps = at.slice(1).map((time, index) => time - at[index]!);
            [1, 2, 4].forEach((units, index) => assert.ok(gaps[index]! >= units * unit - 50, `${failing} gap ${index}: ${gaps[index]}`));
            const final = await handle.query<Snapshot>(STATE_QUERY);
            assert.equal(final.claimedPlanning?.published, undefined);
            assert.equal(final.claimedPlanning?.ended, undefined);
            // The recorded histories of both runs replay with the current bundle.
            for (const runId of [firstRunId!, (await handle.describe()).runId]) {
              await Worker.runReplayHistory({ workflowsPath: testWorkflowsPath, interceptors: rolloverWorkflow },
                await client.workflow.getHandle(id, runId).fetchHistory());
            }
          });
        } finally {
          if (firstRunId) await safeTerminate(client.workflow.getHandle(id));
        }
      }
    });

    // Publish committed, its ACK lost twice: the third ask answers from the bound command's receipt (the step's recovery);
    // the attempt records the one publication and the budget clears. Nothing is asked after it.
    await t.test('#574 claimed publish ACK lost after commit: the receipt answers within the budget, one publication', async st => {
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(60_000)]);
      const publication = { commandId: claimedSealed.publish.commandId, eventId: `event-${'9'.repeat(64)}`, receiptDigest: 'a'.repeat(64) };
      let lost = 0;
      const id = 'claimed-publish-ack-lost';
      const { asks, create } = claimedWorker(id, ask => {
        if (ask.kind === 'synthesize') return { kind: 'synthesized', attemptId: claimedSealed.claim.attemptId };
        if (ask.kind === 'seal') return { kind: 'sealed', sealed: claimedSealed };
        if (ask.kind === 'critique') return { kind: 'reviewed' };
        if (ask.kind === 'publish' && lost++ < 2) throw ApplicationFailure.nonRetryable('fixture ACK lost', 'FIXTURE_TRANSPORT');
        if (ask.kind === 'publish') return { kind: 'published', ...publication };
        return assert.fail(`unexpected claimed step ${ask.kind}`);
      }, []);
      await (await create()).runUntil(async () => {
        const run = await claimedStart(id, false, { controlRetry: fastControlRetry.controlRetry, pollMs: fastPollMs,
          invocation: { initialDelayMs: 100, maxDelayMs: 400 } });
        try {
          const published = await waitFor(run, signal, s => !!s.claimedPlanning?.published);
          assert.deepEqual(published.claimedPlanning?.published, publication);
          assert.equal(published.claimedPlanning?.retry, undefined);
          assert.equal(published.claimedPlanning?.park, null);
          await run.signal(WAKE_SIGNAL, 5);
          await settle(signal);
          assert.deepEqual(asks, ['synthesize', 'seal', 'critique', 'publish', 'publish', 'publish']);
        } finally { await safeTerminate(run); }
      });
    });

    // I6c-3 step 4 (tgp1b-step3-gaps-decision.md 2): the production activity without the claimed step bundle parks the
    // create at `handoff / claimed_planning_disabled`. Installing the bundle (a worker with a runner), restarting, a pause and
    // resume, and duplicate wakes do not reactivate it: zero runner calls. A fresh claimed create on the installed worker
    // reaches the claim (its synthesize step runs).
    await t.test('#574 claimed planning disabled stays parked after the bundle is installed; a fresh create reaches the claim', async st => {
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(60_000)]);
      const order = { claimedCreate: (ref: { goal: string }, create: { sequence: number; token: string | null }) => Promise.resolve({
        path: { scope: gogo, goalId: 'goal-1' }, logicalRunId: `goal-${ref.goal}`, createCursor: create }) } as never;
      const runnerCalls: string[] = [];
      const runner: ClaimedStepRunner = (_create, ask) => {
        runnerCalls.push(ask.kind);
        if (ask.kind === 'synthesize') return Promise.resolve({ kind: 'synthesized', attemptId: claimedSealed.claim.attemptId });
        return Promise.resolve({ kind: 'parked', stage: 'handoff', code: 'claimed_handoff_conflict' });
      };
      const controls: Pending['control'][] = [];
      const id = 'claimed-disabled';
      const absent = claimedWorker(id, () => assert.fail('the production activity answers'), controls, claimedActivities(order).claimedPlanningStep);
      let run: Awaited<ReturnType<typeof claimedStart>> | undefined;
      try {
        await (await absent.create()).runUntil(async () => {
          run = await claimedStart(id);
          const parked = await waitFor(run, signal, s => !!s.claimedPlanning?.park);
          assert.deepEqual(parked.claimedPlanning, { attemptId: null, park: { stage: 'handoff', code: 'claimed_planning_disabled' }, create: claimedCreate });
        });
        const installed = claimedWorker(id, () => assert.fail('the production activity answers'), controls,
          claimedActivities(order, runner).claimedPlanningStep);
        await (await installed.create()).runUntil(async () => {
          const latest = client.workflow.getHandle(id);
          controls.push({ kind: 'stop' });
          await latest.signal(WAKE_SIGNAL, 2);
          await waitFor(latest, signal, s => s.phase === 'paused');
          controls.push({ kind: 'resume' });
          await latest.signal(WAKE_SIGNAL, 3);
          await latest.signal(WAKE_SIGNAL, 3);
          const resumed = await waitFor(latest, signal, s => s.phase === 'intake' && s.wake >= 3);
          await settle(signal);
          assert.deepEqual(resumed.claimedPlanning?.park, { stage: 'handoff', code: 'claimed_planning_disabled' });
          assert.deepEqual(installed.asks, []);
          assert.deepEqual(runnerCalls, []);
        });
        const freshId = 'claimed-disabled-fresh';
        const fresh = claimedWorker(freshId, () => assert.fail('the production activity answers'), [], claimedActivities(order, runner).claimedPlanningStep);
        await (await fresh.create()).runUntil(async () => {
          const freshRun = await claimedStart(freshId, true);
          try {
            const freshState = await waitFor(freshRun, signal, s => !!s.claimedPlanning?.park);
            assert.equal(freshState.claimedPlanning?.attemptId, claimedSealed.claim.attemptId);
            assert.deepEqual(runnerCalls, ['synthesize', 'seal']);
          } finally { await safeTerminate(freshRun); }
        });
      } finally {
        if (run) await safeTerminate(client.workflow.getHandle(id));
      }
    });

    // I6c-3 step 4 (tgp1b-step3-gaps-decision.md 3, 5): a synthesis whose activity lost its result while the lease is live is
    // never started again. In progress: the readback waits for the lease check; reconciliation: the park holds across a
    // continue-as-new; the verified late output seals; no critique runs before the seal.
    await t.test('#574 claimed synthesis readback: one start, lease check, reconciliation across continue-as-new, then seal', async st => {
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(90_000)]);
      const synthesis = { ...claimedSealed.claim, turnId: `tgp-turn-${'a'.repeat(64)}`, invocationId: `tgp-invocation-${'b'.repeat(64)}` };
      const readbacks: ClaimedReply[] = [
        { kind: 'unsettled', state: 'reconciliation', synthesis },
        { kind: 'unsettled', state: 'reconciliation', synthesis: { ...synthesis, invocationId: `tgp-invocation-${'e'.repeat(64)}` } },
      ];
      let verified = false;
      const asked: { kind: string; at: number }[] = [];
      const id = 'claimed-synthesis-readback';
      const { asks, create } = claimedWorker(id, ask => {
        asked.push({ kind: ask.kind, at: Date.now() });
        if (ask.kind === 'synthesize') return { kind: 'unsettled', state: 'in_progress', retryAfterMs: 1_500, synthesis };
        if (ask.kind === 'synthesis_readback') {
          assert.deepEqual(ask.synthesis, synthesis);
          return readbacks.shift() ?? (verified ? { kind: 'synthesized', attemptId: synthesis.attemptId }
            : { kind: 'unsettled', state: 'reconciliation', synthesis });
        }
        if (ask.kind === 'seal') return { kind: 'parked', stage: 'handoff', code: 'claimed_handoff_conflict' };
        return assert.fail(`unexpected claimed step ${ask.kind}`);
      }, []);
      await (await create()).runUntil(async () => {
        const run = await claimedStart(id);
        try {
          const parked = await waitFor(run, signal, s => s.claimedPlanning?.park?.code === 'claimed_planning_reconciliation_required');
          assert.deepEqual(parked.claimedPlanning?.synthesis, synthesis);
          assert.ok(asked[1]!.at - asked[0]!.at >= 1_400, 'the readback waited for the lease check');
          await waitFor(run, signal, () => asks.filter(kind => kind === 'synthesis_readback').length >= 3);
          await run.signal(WAKE_SIGNAL, -1);
          const { handle } = await waitForSuccessor(client.workflow.getHandle(id, run.firstExecutionRunId), signal);
          const carried = await waitFor(handle, signal, s => !!s.claimedPlanning);
          assert.deepEqual(carried.claimedPlanning?.synthesis, synthesis);
          assert.equal(carried.claimedPlanning?.attemptId, null);
          verified = true;
          const sealedPark = await waitFor(handle, signal, s => s.claimedPlanning?.park?.code === 'claimed_handoff_conflict');
          assert.equal(sealedPark.claimedPlanning?.attemptId, synthesis.attemptId);
          assert.equal(asks.filter(kind => kind === 'synthesize').length, 1);
          assert.ok(!asks.includes('critique'));
          assert.equal(asks.indexOf('seal'), asks.length - 1);
        } finally { await safeTerminate(client.workflow.getHandle(id)); }
      });
    });

    await t.test('Pre-claim reasoning failures spend four immutable logical invocations', async st => {
      const id = 'reasoning-no-claim-retries';
      const trigger = base.cursor;
      const turn = { trigger, generation: 1, incidentId: '2ff7c322-0eb6-470b-b7a3-d62d43626eea' };
      const invocationRunIds: string[] = [];
      const thirdInspection = fixtureGate();
      const reason = st.mock.fn<RecoveryActivities['runRecoveryTurn']>(() => {
        const { attempt, workflowExecution } = Context.current().info;
        if (attempt === 1) invocationRunIds.push(workflowExecution?.runId ?? assert.fail('missing run ID'));
        throw ApplicationFailure.retryable('fixture queue unavailable', 'GOAL_ACTIVITY_UNAVAILABLE');
      });
      const inspect = st.mock.fn<RecoveryActivities['inspectTurn']>(async () => {
        // Request rollover while the third inspection is pending.
        if (invocationRunIds.length === 3) await thirdInspection.wait;
        return { kind: 'unclaimed' };
      });
      const worker = await Worker.create({ ...workerOptions, workflowsPath: testWorkflowsPath, taskQueue: id,
        interceptors: { workflowModules: [fileURLToPath(new URL('./force-rollover.ts', import.meta.url))] }, activities: {
        ...recoveryReceipts, runRecoveryTurn: reason, inspectTurn: inspect,
        poll: () => Promise.resolve({ kind: 'idle' as const }),
        recordRecovery: (_ref: Parameters<RecoveryActivities['recordRecovery']>[0], incident: Incident) =>
          Promise.resolve(record(incident)),
      } });
      await worker.runUntil(async () => {
        const continuation: Snapshot = { ...base, reasoningQueue: id, reasoning: true, reasoningTrigger: trigger,
          phase: 'reasoning', recovery: { kind: 'Active', generation: 1, parkGeneration: 0, turn } };
        const testTiming = {
          ...fastControlRetry, control: fixtureGateTimeouts,
          reasoningRetry: { initialInterval: 200, maximumInterval: 1_000 },
        };
        const run = await client.workflow.start(TEST_GOAL_WORKFLOW_TYPE, {
          workflowId: id, taskQueue: id, args: [{ goal: base.goal, reasoningQueue: id, continuation, testTiming }],
        });
        const signal = AbortSignal.any([st.signal, AbortSignal.timeout(90_000)]);
        try {
          const predecessorId = run.firstExecutionRunId;
          const predecessor = client.workflow.getHandle(id, predecessorId);
          await waitFor(predecessor, signal, s => s.recovery?.kind === 'InspectingTurn'
            && s.recovery.inspection?.retry?.operation.kind === 'reason'
            && s.recovery.inspection.retry.budget.failures === 3);
          await predecessor.signal(WAKE_SIGNAL, -1);
          thirdInspection.release();
          const { runId: successorId, handle: successor } = await waitForSuccessor(predecessor, signal);
          const snapshot = await waitFor(successor, signal, s => !!s.recovery?.incident?.notice);
          assert.deepEqual(invocationRunIds, [predecessorId, predecessorId, predecessorId, successorId]);
          assert.equal(snapshot.recovery?.incident?.reason, 'GOAL_RETRY_BUDGET_EXHAUSTED');
          assert.equal(snapshot.recovery?.incident?.id, turn.incidentId);
          assert.equal(reason.mock.callCount(), transitionRetry.attempts * 3);
          assert.deepEqual(inspect.mock.calls.map(call => call.arguments[2]), [false, false, false, true]);
          const input = reason.mock.calls[0]?.arguments;
          for (const call of reason.mock.calls) assert.deepEqual(call.arguments, input);
          assert.equal(retryWarnings.filter(value => value === `${id}/reason`).length, 1);
        } finally {
          thirdInspection.release();
          await safeTerminate(client.workflow.getHandle(id));
        }
      });
    });

    await t.test('DueTimerMissingSourceParks', async st => {
      const id = 'due-timer-missing-source';
      const deadlineMs = Date.now() - 1000;
      const wait = { kind: 'question', digest: 'b'.repeat(64), epoch: 1, deadlineMs } as const;
      const notices = new Set<string>();
      const timer = st.mock.fn<RecoveryActivities['recoveryTimer']>((_anchor, expected) => {
        assert.deepEqual(expected, wait);
        return Promise.resolve({ kind: 'integrity_failure' });
      });
      const activities = { ...recoveryReceipts, poll: () => Promise.resolve({ kind: 'idle' as const }), recoveryTimer: timer,
        recordRecovery: (_ref, incident) => {
          notices.add(incident.id);
          return Promise.resolve(record(incident));
        },
      } satisfies Partial<ControlActivities & RecoveryActivities>;
      const worker = await Worker.create({ ...workerOptions, taskQueue: id, activities });
      await worker.runUntil(async () => {
        const run = await startWith(id, { ...base, phase: 'waiting_input', wait, reasoningQueue: id });
        try {
          const snapshot = await waitFor(run, AbortSignal.any([st.signal, AbortSignal.timeout(12_000)]), parkedFor('lookup'));
          assert.equal(snapshot.recovery?.incident?.reason, 'GOAL_RESTORE_DIVERGENCE');
          assert.deepEqual(snapshot.wait, wait);
          assert.deepEqual(snapshot.cursor, base.cursor);
          assert.equal(timer.mock.callCount(), 1);
          assert.deepEqual([...notices], [snapshot.recovery?.incident?.id]);
        } finally { await safeTerminate(run); }
      });
    });

    for (const operation of ['lookup', 'cleanup'] as const) {
      await t.test(`RecordedIncidentStillDiscoverableAfterLookupOrCleanupFailure (${operation})`, async st => {
        const id = `recorded-incident-${operation}`;
        const continuation = recordedIncidentSnapshot(operation, operatorQueue);
        const activities = { ...recoveryReceipts,
          lookupRecovery: operation === 'lookup' ? permissionDenied : recoveryReceipts.lookupRecovery,
          cleanupRecovery: operation === 'cleanup' ? permissionDenied : recoveryReceipts.cleanupRecovery,
        } satisfies Partial<RecoveryActivities>;
        const worker = await Worker.create({ ...workerOptions, taskQueue: operatorQueue, activities });
        await worker.runUntil(async () => {
          const run = await startWith(id, continuation, operatorQueue);
          try {
            const snapshot = await waitFor(run, AbortSignal.any([st.signal, AbortSignal.timeout(12_000)]), parkedFor(operation));
            assert.deepEqual(snapshot.pending, stop);
            assert.equal(snapshot.recovery?.incident?.notice, continuation.recovery.incident.notice);
            assert.equal(snapshot.recovery?.kind === 'Parked' && snapshot.recovery.failure.reason, 'GOAL_AUTHORITY_REVOKED');
            assert.equal(snapshot.recovery?.kind === 'Parked' && snapshot.recovery.action, 'redrive');
            const signal = AbortSignal.any([st.signal, AbortSignal.timeout(12_000)]);
            for (;;) {
              signal.throwIfAborted();
              let found = false;
              for await (const entry of listParkedGoalWorkflows(client, operatorEnv, gogo)) {
                if (entry.workflowId !== run.workflowId || entry.kind !== 'parked') continue;
                assert.equal(entry.operation, operation);
                assert.equal(entry.incident?.notice, continuation.recovery.incident.notice);
                assert.equal(entry.pendingSequence, stop.sequence);
                assert.equal(entry.permittedAction, 'redrive');
                found = true;
              }
              if (found) break;
              await delay(40, undefined, { signal });
            }
            const history = await run.fetchHistory();
            await Worker.runReplayHistory({ workflowsPath }, history);
          } finally { await safeTerminate(run); }
        });
      });
    }

    await t.test('DuplicateRedriveAndOldHoldCannotRearmRecovery', async st => {
      const id = 'duplicate-redrive';
      const ref = { goal: base.goal, lineage: 'a1ae82c8-44d8-4a47-9dfe-3f182eba518a' };
      const incident: Incident = { id: ref.lineage, mode: 'hard', operation: 'poll', generation: 1,
        reason: 'GOAL_SCHEMA_MISMATCH', notice: null, hold: true };
      const denied = st.mock.fn(permissionDenied);
      const worker = await Worker.create({ ...workerOptions, taskQueue: id, activities: { recordRecovery: denied } });
      await worker.runUntil(async () => {
        const run = await startWith(id, { ...base, ...ref, reasoningQueue: id,
          recovery: { kind: 'Recording', generation: 1, parkGeneration: 0, incident, operation: { kind: 'record', ref, incident } } });
        const signal = AbortSignal.any([st.signal, AbortSignal.timeout(15_000)]);
        try {
          const first = repairArgs(await waitFor(run, signal, parkedFor('record')));
          await Promise.all([run.signal(REDRIVE_SIGNAL, first), run.signal(REDRIVE_SIGNAL, first)]);
          const second = repairArgs(await waitFor(run, signal, s => parkedFor('record')(s) && s.recovery?.parkGeneration === first.parkGeneration + 1));
          assert.equal(first.incidentId, second.incidentId);
          await run.signal(REDRIVE_SIGNAL, first);
          await run.signal(WAKE_SIGNAL, 20);
          await waitFor(run, signal, s => s.wake === 20);
          assert.equal(denied.mock.callCount(), 2, 'duplicate and stale redrive may not re-invoke the failed write');
        } finally { await safeTerminate(run); }
      });
    });

    await t.test('DivergenceIsDiscoverableAndCancelCannotDiscardIt', async st => {
      const id = 'divergence-with-cancellation';
      const activities = { poll: () => Promise.resolve({ kind: 'fenced' as const }), ...recoveryReceipts,
        recordRecovery: (_ref, incident) => Promise.resolve(record(incident)),
      } satisfies Partial<ControlActivities & RecoveryActivities>;
      const worker = await Worker.create({ ...workerOptions, taskQueue: id, activities });
      await worker.runUntil(async () => {
        const run = await startWith(id, { ...base, reasoningQueue: id });
        const signal = AbortSignal.any([st.signal, AbortSignal.timeout(15_000)]);
        try {
          const quarantined = await waitFor(run, signal, parkedFor('lookup'));
          await run.cancel();
          const closing = await waitFor(run, signal, s => s.recovery?.cancelIntent === true);
          assert.deepEqual(closing.recovery?.incident, quarantined.recovery?.incident);
          assert.equal(closing.recovery?.kind === 'Parked' && closing.recovery.action, 'joint_restore');
          assert.equal((await run.describe()).status.name, 'RUNNING');
          assert.equal(closing.fence, true);
        } finally { await safeTerminate(run); }
      });
    });

    await t.test('CancellationExposesPriorIncidentAndPendingCancelWhileWriteDenied', async st => {
      const id = 'pending-cancel-after-write-denied';
      const notices: Incident[] = [];
      let repaired = false;
      const activities = { ...recoveryReceipts,
        commit: permissionDenied,
        recordRecovery: (_ref, incident) => {
          if (!repaired) return permissionDenied();
          notices.push(incident);
          return Promise.resolve(record(incident, notices.length + 2));
        },
      } satisfies Partial<ControlActivities & RecoveryActivities>;
      const worker = await Worker.create({ ...workerOptions, taskQueue: id, activities });
      await worker.runUntil(async () => {
        const run = await startWith(id, { ...base, reasoningQueue: id, pending: stop });
        const signal = AbortSignal.any([st.signal, AbortSignal.timeout(12_000)]);
        try {
          const first = await waitFor(run, signal, parkedFor('record'));
          await run.cancel();
          const closing = await waitFor(run, signal, s => s.recovery?.cancelIntent === true);
          assert.deepEqual(closing.recovery?.incident, first.recovery?.incident);
          assert.deepEqual(closing.pending, stop);
          assert.equal((await run.describe()).status.name, 'RUNNING');
          assert.equal(notices.length, 0);
          repaired = true;
          await run.signal(REDRIVE_SIGNAL, repairArgs(closing));
          await assert.rejects(run.result(), { name: 'WorkflowFailedError' });
          assert.equal((await run.describe()).status.name, 'CANCELLED');
          assert.equal(notices.length, 2);
          assert.equal(notices[0]?.id, first.recovery?.incident?.id);
          assert.equal(notices[1]?.reason, 'GOAL_WORKFLOW_CANCELLED');
          assert.notEqual(notices[0]?.id, notices[1]?.id);
        } finally { await safeTerminate(run); }
      });
    });

    for (const denied of [false, true]) {
      const name = denied ? 'ActualRolloverRestoreDeniedIsListedAndRedrivable' : 'ActualRolloverEndsSuccessorCancelled';
      await t.test(name, async st => {
        const options = { ...workerOptions, interceptors: {
          workflowModules: [fileURLToPath(new URL('./force-rollover.ts', import.meta.url))],
        } };
        const notices = new Set<string>();
        let allowRecord = false;
        let allowRestore = !denied;
        const rpc = st.mock.fn(async () => {
          if (allowRestore) return restoreCancellation();
          const service = Context.current().client.connection.workflowService;
          const deniedRpc = st.mock.method(service, 'requestCancelWorkflowExecution', () =>
            Promise.reject(Object.assign(new Error('private RPC diagnostic'), {
              code: grpcStatus.PERMISSION_DENIED, details: 'ACL', metadata: new Metadata(),
            })));
          try { await restoreCancellation(); }
          finally { deniedRpc.mock.restore(); }
        });
        const activities = { ...recoveryReceipts, poll: () => Promise.resolve({ kind: 'idle' as const }),
          restoreCancellation: rpc,
          recordRecovery: (_ref, incident) => {
            if (!allowRecord) return permissionDenied();
            notices.add(incident.id);
            return Promise.resolve(record(incident));
          },
        } satisfies Partial<ControlActivities & RecoveryActivities>;
        const worker = await Worker.create({ ...options, taskQueue: operatorQueue, activities });
        await worker.runUntil(async () => {
          const first = await startWith(name, { ...base, reasoningQueue: operatorQueue }, operatorQueue);
          const signal = AbortSignal.any([st.signal, AbortSignal.timeout(25_000)]);
          try {
            const predecessor = client.workflow.getHandle(first.workflowId, first.firstExecutionRunId);
            await waitFor(first, signal, s => s.lineage !== null);
            await predecessor.cancel();
            const initial = await waitFor(first, signal, parkedFor('record'));
            const repair = repairArgs(initial);
            await predecessor.signal(WAKE_SIGNAL, -1);
            const { handle: successor } = await waitForSuccessor(predecessor, signal);
            const parked = await waitFor(successor, signal, parkedFor('record'));
            assert.deepEqual(repairArgs(parked), repair);
            allowRecord = true;
            await successor.signal(REDRIVE_SIGNAL, repair);
            if (denied) {
              const restored = await waitFor(successor, signal, parkedFor('restoreCancellation'));
              await st.test('CancelRpcPermissionDeniedParksOnFirstFailure', () => {
                assert.equal(restored.recovery?.kind === 'Parked' && restored.recovery.failure.reason, 'GOAL_AUTHORITY_REVOKED');
                assert.equal(rpc.mock.callCount(), 1);
              });
              for (;;) {
                signal.throwIfAborted();
                let found = false;
                for await (const entry of listParkedGoalWorkflows(client, operatorEnv, gogo)) {
                  if (entry.workflowId !== successor.workflowId || entry.kind !== 'parked') continue;
                  assert.equal(entry.operation, 'restoreCancellation');
                  assert.equal(entry.permittedAction, 'redrive');
                  assert.equal(entry.cancellationPending, true);
                  found = true;
                }
                if (found) break;
                await delay(40, undefined, { signal });
              }
              assert.equal((await successor.describe()).status.name, 'RUNNING');
              assert.equal(restored.recovery?.incident?.id, repair.incidentId);
              assert.equal(restored.recovery?.kind === 'Parked' && restored.recovery.failure.reason, 'GOAL_AUTHORITY_REVOKED');
              assert.equal(rpc.mock.callCount(), 1, 'permission denial must park on the first RPC failure');
              await successor.signal(REDRIVE_SIGNAL, repair);
              await successor.signal(REDRIVE_SIGNAL, { ...repairArgs(restored), incidentId: 'wrong-incident' });
              await successor.signal(WAKE_SIGNAL, 10);
              await waitFor(successor, signal, s => s.wake === 10);
              assert.equal(rpc.mock.callCount(), 1);
              allowRestore = true;
              await successor.signal(REDRIVE_SIGNAL, repairArgs(restored));
            }
            await assert.rejects(successor.result(), { name: 'WorkflowFailedError' });
            assert.equal((await successor.describe()).status.name, 'CANCELLED');
            assert.deepEqual([...notices], [repair.incidentId]);
            for (const handle of [predecessor, successor]) {
              await Worker.runReplayHistory({ workflowsPath, interceptors: options.interceptors }, await handle.fetchHistory());
            }
          } finally { await safeTerminate(first); }
        });
      });
    }

    await t.test('Compatible unmarked recovery history replays with the marked bundle', async () => {
      const id = 'legacy-compatible-replay';
      const events: Pending['control'][] = [{ kind: 'cancel' }, { kind: 'finish_cancel' }];
      const worker = await Worker.create({ ...workerOptions, taskQueue: id,
        patchActivationCallback: ({ patchId }) => patchId !== 'v2-goal-recovery-driver',
        activities: {
          poll: ({ cursor }: Parameters<ControlActivities['poll']>[0]) => {
            const control = events[cursor.sequence];
            return Promise.resolve(control ? { kind: 'event', sequence: cursor.sequence + 1, fingerprint: base.goal, control } : { kind: 'idle' });
          },
          commit: ({ pending }: Step) => Promise.resolve({ kind: 'ok', cursor: { sequence: pending.sequence, token: base.goal } }),
        },
      });
      await worker.runUntil(async () => {
        const continuation: Snapshot = { ...base, reasoningQueue: id, cursor: { sequence: 0, token: null } };
        delete continuation.recovery;
        const run = await client.workflow.start(WORKFLOW_TYPE, {
          workflowId: id, taskQueue: id, args: [{ goal: continuation.goal, reasoningQueue: id, continuation }],
        });
        await run.result();
        const history = await run.fetchHistory();
        const patches = history.events?.flatMap(event => Object.values(event.markerRecordedEventAttributes?.details ?? {})
          .flatMap(details => details.payloads?.map(payload => Buffer.from(payload.data ?? []).toString('utf8')) ?? [])) ?? [];
        assert.ok(patches.some(payload => payload.includes('v2-workflow-retry-budget')));
        assert.ok(patches.every(payload => !payload.includes('v2-goal-recovery-driver')));
        await Worker.runReplayHistory({ workflowsPath }, history);
      });
    });

    await t.test('continue-as-new carries Owner wait, pending commands and dedupe watermark', {
      timeout: 195_000,
    }, async st => {
      const goal = 'c'.repeat(64);
      const token = 'd'.repeat(64);
      const testTiming = { rolloverEvents: 160 };
      const wait = { kind: 'question', digest: token, epoch: 1, deadlineMs: Date.now() + 60 * 60_000 } as const;
      const controls: Pending['control'][] = [{ kind: 'start_reasoning' }, { kind: 'reasoned', wait }];
      for (let i = 0; i < 32; i++) controls.push({ kind: 'other' });
      const commits = new Set<number>();
      const activities = {
        ...unusedReconciliation,
        poll: ({ cursor }) => {
          const control = controls[cursor.sequence];
          return Promise.resolve(control
            ? { kind: 'event', sequence: cursor.sequence + 1, fingerprint: token, control }
            : { kind: 'idle' });
        },
        commit: (step: Step) => {
          assert.ok(!commits.has(step.pending.sequence));
          commits.add(step.pending.sequence);
          return Promise.resolve({ kind: 'ok', cursor: { sequence: step.pending.sequence, token } });
        },
        admit: () => Promise.resolve('blocked'),
        timer: () => assert.fail('wait expired before history rollover'),
        stall: () => Promise.resolve(),
        ...unusedRecovery,
      } satisfies ControlActivities;
      const worker = await Worker.create({ ...workerOptions, workflowsPath: testWorkflowsPath, taskQueue: 'unit-rollover', activities });
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(155_000)]);
      await worker.runUntil(() => first.connection.withAbortSignal(signal, async () => {
        const firstRun = await client.workflow.start(TEST_GOAL_WORKFLOW_TYPE, {
          workflowId: 'unit-rollover', taskQueue: 'unit-rollover', args: [{ goal, reasoningQueue: 'unit-reasoning', testTiming }],
        });
        const originalRunId = firstRun.firstExecutionRunId;
        const predecessor = client.workflow.getHandle(firstRun.workflowId, originalRunId);
        await waitForSuccessor(predecessor, signal);
        // The small history limit can roll over again before all commands are committed.
        const latest = client.workflow.getHandle(firstRun.workflowId);
        const state = await waitFor(latest, signal, s => s.cursor.sequence === controls.length);
        assert.equal(state.phase, 'waiting_input');
        assert.deepEqual(state.wait, wait);
        assert.equal(state.lineage, originalRunId);
        assert.equal(commits.size, controls.length);
        const originalHistory = await predecessor.fetchHistory();
        assert.ok(originalHistory.events && originalHistory.events.length < 5_000);
        assert.ok(originalHistory.events.length >= testTiming.rolloverEvents);
        await latest.terminate();
      }));
    });
    await leaseTimeout;
  } finally { await connection.close(); }
}));
