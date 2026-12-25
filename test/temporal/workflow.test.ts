import { base, recordedIncidentSnapshot, stop } from './fixtures/recorded-incident.ts';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';
import { Metadata, status as grpcStatus } from '@grpc/grpc-js';
import { listParkedGoalWorkflows } from '../../src/temporal/ingress.ts';
import { workflowQueues } from '../../src/temporal/wire.ts';
import { gogo } from '../contracts/fixtures.ts';
import { test } from 'node:test';
import { ApplicationFailure, Context } from '@temporalio/activity';
import type { WorkflowHandle } from '@temporalio/client';
import { restoreCancellation } from '../../src/temporal/activities.ts';
import { REDRIVE_SIGNAL, WAKE_SIGNAL, STATE_QUERY, WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import type { ControlActivities, DelegationActivities, Incident, Pending, ReasoningActivities, RecoveryActivities, Snapshot, Step } from '../../src/temporal/workflows/protocol.ts';
import { transitionRetry } from '../../src/temporal/workflows/retry.ts';
import { setTimeout as delay } from 'node:timers/promises';
import { namespace } from '../integration/temporal-fixture.ts';
import { withTopology } from '../integration/temporal-topology.ts';
import { fastControlRetry, fastPollMs, fastStickyTimeout, fixtureGate, fixtureGateTimeouts, TEST_GOAL_WORKFLOW_TYPE,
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
  timeout: 480_000,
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

    await t.test('#246/B1b restart between approval and claim replays the reservation and stays awaiting_claim', async st => {
      const goal = 'b'.repeat(64);
      const token = (sequence: number) => sequence.toString(16).padStart(64, '0');
      const events: Pending['control'][] = [{ kind: 'plan' }, { kind: 'approve' }];
      const reservation = { logicalRunId: 'goal-' + goal, generation: 0, envelopeDigest: 'e'.repeat(64), revokeEpoch: 0,
        approvalId: 'approval-1', runVerdict: 'confirm_run', requestDigest: 'f'.repeat(64) } as const;
      const calls = { reserve: 0, admit: 0 };
      const activities = {
        ...unusedReconciliation,
        poll: ({ cursor }) => {
          const control = events[cursor.sequence];
          return Promise.resolve(control
            ? { kind: 'event', sequence: cursor.sequence + 1, fingerprint: token(cursor.sequence + 1), control }
            : { kind: 'idle' });
        },
        commit: ({ pending }) => Promise.resolve({ kind: 'ok', cursor: { sequence: pending.sequence, token: token(pending.sequence) } }),
        admit: () => { calls.admit++; return Promise.resolve('blocked'); },
        recoveryAdmit: () => { calls.admit++; return Promise.resolve({ kind: 'applied', sequence: 3 }); },
        timer: () => Promise.resolve('blocked'),
        stall: () => Promise.resolve(),
        ...unusedRecovery,
        ...recoveryReceipts,
        // Duyệt alone first (Run not yet pressed), then the reservation once the Run response exists.
        reserveDelegation: () => {
          calls.reserve++;
          return Promise.resolve(calls.reserve === 1 ? { status: 'waiting', reason: 'run_unconfirmed' } as const
            : { status: 'awaiting_claim', reservation } as const);
        },
      } satisfies ControlActivities & DelegationActivities & Partial<RecoveryActivities>;
      const taskQueue = 'unit-delegation-restart';
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(60_000)]);
      const run = await client.workflow.start(TEST_GOAL_WORKFLOW_TYPE, {
        workflowId: taskQueue, taskQueue,
        args: [{ goal, reasoningQueue: taskQueue, delegation: 'reserve', testTiming: { pollMs: fastPollMs } }],
      });
      try {
        const before = await Worker.create({ ...workerOptions, ...fastStickyTimeout, workflowsPath: testWorkflowsPath, taskQueue, activities });
        await before.runUntil(async () => {
          const reserved = await waitFor(run, signal, state => state.delegation?.reservation != null);
          assert.deepEqual(reserved.delegation, { mode: 'reserve', reservation });
          assert.equal(reserved.admission, true);
        });
        // Restart: a new worker has no cache and replays the history before it handles the next wake.
        const restarted = await Worker.create({ ...workerOptions, ...fastStickyTimeout, workflowsPath: testWorkflowsPath, taskQueue, activities });
        await restarted.runUntil(async () => {
          await run.signal(WAKE_SIGNAL, 100);
          const after = await waitFor(run, signal, state => state.wake === 100);
          assert.deepEqual(after.delegation, { mode: 'reserve', reservation });
          await delay(3 * fastPollMs, undefined, { signal });
        });
        assert.deepEqual(calls, { reserve: 2, admit: 0 }, 'no second reservation, no admission, no claim');
        await Worker.runReplayHistory({ workflowsPath: testWorkflowsPath }, await run.fetchHistory(), taskQueue);
      } finally {
        if ((await run.describe()).status.name === 'RUNNING') await run.terminate();
      }
    });

    await t.test('#246/B1b F-03 a replan after reservation A clears it and approval B waits on the issuer through replay', async st => {
      const goal = 'c'.repeat(64);
      const token = (sequence: number) => sequence.toString(16).padStart(64, '0');
      const events: Pending['control'][] = [{ kind: 'plan' }, { kind: 'approve' }];
      const reservation = { logicalRunId: 'goal-' + goal, generation: 0, envelopeDigest: 'e'.repeat(64), revokeEpoch: 0,
        approvalId: 'approval-a', runVerdict: 'eligible', requestDigest: 'f'.repeat(64) } as const;
      const calls = { reserve: 0, admit: 0 };
      const activities = {
        ...unusedReconciliation,
        poll: ({ cursor }) => {
          const control = events[cursor.sequence];
          return Promise.resolve(control
            ? { kind: 'event', sequence: cursor.sequence + 1, fingerprint: token(cursor.sequence + 1), control }
            : { kind: 'idle' });
        },
        commit: ({ pending }) => Promise.resolve({ kind: 'ok', cursor: { sequence: pending.sequence, token: token(pending.sequence) } }),
        admit: () => { calls.admit++; return Promise.resolve('blocked'); },
        recoveryAdmit: () => { calls.admit++; return Promise.resolve({ kind: 'applied', sequence: 3 }); },
        timer: () => Promise.resolve('blocked'),
        stall: () => Promise.resolve(),
        ...unusedRecovery,
        ...recoveryReceipts,
        // Approval A reserves; approval B meets B1a's generation-0 reservation for A and waits (conflict).
        reserveDelegation: () => {
          calls.reserve++;
          return Promise.resolve(calls.reserve === 1 ? { status: 'awaiting_claim', reservation } as const
            : { status: 'waiting', reason: 'conflict' } as const);
        },
      } satisfies ControlActivities & DelegationActivities & Partial<RecoveryActivities>;
      const taskQueue = 'unit-delegation-replan';
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(60_000)]);
      const run = await client.workflow.start(TEST_GOAL_WORKFLOW_TYPE, {
        workflowId: taskQueue, taskQueue,
        args: [{ goal, reasoningQueue: taskQueue, delegation: 'reserve', testTiming: { pollMs: fastPollMs } }],
      });
      try {
        const worker = await Worker.create({ ...workerOptions, ...fastStickyTimeout, workflowsPath: testWorkflowsPath, taskQueue, activities });
        await worker.runUntil(async () => {
          await waitFor(run, signal, state => state.delegation?.reservation != null);
          events.push({ kind: 'material_replan' }, { kind: 'plan' }, { kind: 'approve' });
          await run.signal(WAKE_SIGNAL, 100);
          const after = await waitFor(run, signal, state => state.cursor.sequence === 5 && calls.reserve >= 2);
          assert.deepEqual([after.admission, after.delegation], [true, { mode: 'reserve', reservation: null }]);
          await delay(3 * fastPollMs, undefined, { signal });
        });
        assert.equal(calls.admit, 0, 'plan B never admits itself');
        assert.ok(calls.reserve >= 2, 'approval B went back to the issuer');
        await Worker.runReplayHistory({ workflowsPath: testWorkflowsPath }, await run.fetchHistory(), taskQueue);
      } finally {
        if ((await run.describe()).status.name === 'RUNNING') await run.terminate();
      }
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
  } finally { await connection.close(); }
}));
