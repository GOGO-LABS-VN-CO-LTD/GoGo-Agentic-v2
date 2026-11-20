import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ApplicationFailure, Context } from '@temporalio/activity';
import { restoreCancellation } from '../../src/temporal/activities.ts';
import { RETRY_FENCE_SIGNAL, STATE_QUERY, WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import type { ControlActivities, Pending, ReasoningActivities, Snapshot, Step } from '../../src/temporal/workflows/protocol.ts';
import { transitionRetry } from '../../src/temporal/workflows/retry.ts';
import { setTimeout as delay } from 'node:timers/promises';
import { namespace } from '../integration/temporal-fixture.ts';
import { withTopology } from '../integration/temporal-topology.ts';

const unusedRecovery = {
  restoreCancellation: () => assert.fail('unexpected cancellation restore'),
  block: () => assert.fail('unexpected workflow block'),
  resumeBlocked: () => assert.fail('unexpected resume check'),
} satisfies Pick<ControlActivities, 'restoreCancellation' | 'block' | 'resumeBlocked'>;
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
    await t.test('V2-R01 transient retries recover or block and cancellation fencing parks at its budget', async st => {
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
        block: () => {
          starts('fence');
          if (workflowId() === 'retry-cancel' && !repaired) {
            throw ApplicationFailure.retryable('fixture fence outage', 'GOAL_ACTIVITY_UNAVAILABLE');
          }
          return Promise.resolve('recorded');
        },
        resumeBlocked: () => Promise.resolve(null),
      } satisfies ControlActivities;
      const taskQueue = 'unit-retry-budget';
      const worker = await Worker.create({ ...workerOptions, taskQueue, activities });
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(80_000)]);
      await worker.runUntil(() => first.connection.withAbortSignal(signal, async () => {
        const start = (workflowId: string) => client.workflow.start(WORKFLOW_TYPE, {
          workflowId, taskQueue, args: [{ goal, reasoningQueue: taskQueue }],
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
        const blocked = await atState(exhausted, state => state.blockRecorded === true);
        assert.equal(blocked.blocked?.reason, 'GOAL_RETRY_BUDGET_EXHAUSTED');
        assert.equal(blocked.admission, false);
        assert.equal(blocked.pending?.sequence, 1);
        assert.equal(attempts.get('retry-exhausted/commit')?.length, transitionRetry.attempts);
        assert.equal(attempts.get('retry-exhausted/fence')?.length, 1);
        const timestamps = attempts.get('retry-recovered/commit') ?? [];
        assert.equal(timestamps.length, 4, 'two failed invocations plus two commits');
        assert.ok((timestamps[1] ?? 0) - (timestamps[0] ?? 0) >= transitionRetry.initialDelayMs);
        assert.ok((timestamps[2] ?? 0) - (timestamps[1] ?? 0) >= 2 * transitionRetry.initialDelayMs);
        const cancelled = await atState(cancelling, state => state.blocked?.reason === 'GOAL_WORKFLOW_CANCELLED');
        const blockId = cancelled.blocked?.id ?? assert.fail('missing cancellation fence');
        while ((attempts.get('retry-cancel/fence')?.length ?? 0) < transitionRetry.attempts) {
          await delay(50, undefined, { signal });
        }
        // The final invocation still has SDK retries. Wait for the workflow to park.
        await delay(8_000, undefined, { signal });
        assert.equal(attempts.get('retry-cancel/fence')?.length, transitionRetry.attempts);
        assert.equal((await cancelling.query<Snapshot>(STATE_QUERY)).blockRecorded, false);
        for (const warning of ['retry-recovered/commit', 'retry-exhausted/commit', 'retry-cancel/fence']) {
          assert.equal(retryWarnings.filter(value => value === warning).length, 1, warning);
        }
        await cancelling.signal(RETRY_FENCE_SIGNAL, 'wrong-incident');
        await delay(300, undefined, { signal });
        assert.equal(attempts.get('retry-cancel/fence')?.length, transitionRetry.attempts);
        repaired = true;
        await cancelling.signal(RETRY_FENCE_SIGNAL, blockId);
        await assert.rejects(cancelling.result(), { name: 'WorkflowFailedError' });
        assert.equal((await cancelling.describe()).status.name, 'CANCELLED');
        assert.equal(attempts.get('retry-cancel/fence')?.length, transitionRetry.attempts + 1);
        await exhausted.terminate();
      }));
    });

    await t.test('R48-05 and R48-06 park permanent control failures during reconciliation and cancellation', async st => {
      const taskQueue = 'unit-control-recovery';
      const token = 'f'.repeat(64);
      const fences: string[] = [];
      const probes: number[] = [];
      let repaired = false;
      const permanent = () => { throw ApplicationFailure.nonRetryable('invalid fixture row', 'GOAL_SCHEMA_MISMATCH'); };
      const activities = {
        ...unusedReconciliation,
        restoreCancellation,
        poll: () => Context.current().info.workflowExecution?.workflowId === 'denied-cancel'
          ? Promise.resolve({ kind: 'idle' } as const) : permanent(),
        commit: permanent,
        cancelWaiter: () => Promise.resolve(),
        block: (_ref, block) => {
          if (block.id === 'transient-probe') {
            probes.push(Context.current().info.attempt);
            throw ApplicationFailure.retryable('offline');
          }
          if (block.reason === 'GOAL_WORKFLOW_CANCELLED') {
            fences.push(block.id);
            if (!repaired) return permanent();
          }
          return Promise.resolve('recorded');
        },
        resumeBlocked: () => Promise.resolve(null),
      } satisfies Partial<ControlActivities & ReasoningActivities>;
      const worker = await Worker.create({ ...workerOptions, taskQueue, activities });
      await worker.runUntil(async () => {
        const start = (id: string, continuation?: Snapshot) => client.workflow.start(WORKFLOW_TYPE, {
          workflowId: id, taskQueue, args: [{ goal: token, reasoningQueue: taskQueue, continuation }],
        });
        const pending: Pending = { kind: 'event', sequence: 3, fingerprint: token, control: { kind: 'stop' } };
        const initial: Snapshot = { goal: token, reasoningQueue: taskQueue, lineage: null,
          phase: 'reasoning', cursor: { sequence: 2, token }, reconciliationPending: true,
          reasoning: true, admission: false, fence: false, wait: null, pausedFrom: null, wake: 0, pending: null };
        const [poll, commit, cancel, probe] = await Promise.all([
          start('reconcile-poll', { ...initial, reconciliationPending: false,
            reasoningRetry: { failures: transitionRetry.attempts, retryAt: 0, reason: 'GOAL_RETRY_BUDGET_EXHAUSTED' } }),
          start('reconcile-commit', { ...initial, pending }), start('denied-cancel'),
          start('last-fence-probe', { ...initial, fence: true, blocked: { id: 'transient-probe', reason: 'GOAL_SCHEMA_MISMATCH' },
            blockRetryAt: 1, blockRecorded: false }),
        ]);
        try {
          await cancel.cancel();
          const until = async (handle: typeof poll, ready: (state: Snapshot) => boolean) => {
            const signal = AbortSignal.any([st.signal, AbortSignal.timeout(20_000)]);
            for (;;) {
              const state = await handle.query<Snapshot>(STATE_QUERY).catch(() => null);
              if (state && ready(state)) return state;
              await delay(100, undefined, { signal });
            }
          };
          for (const [run, expected] of [[poll, null], [commit, pending]] as const) {
            const state = await until(run, s => s.blockRecorded === true);
            assert.equal(state.blocked?.reason, 'GOAL_SCHEMA_MISMATCH');
            assert.equal(state.reconciliationPending, Boolean(expected));
            if (!expected) assert.equal(state.reasoningRetry?.reason, 'GOAL_RETRY_BUDGET_EXHAUSTED');
            assert.deepEqual(state.pending, expected);
          }
          const state = await until(cancel, s => s.blockRetryAt === null);
          const id = state.blocked?.id ?? assert.fail('missing cancellation block');
          assert.equal(state.blocked?.reason, 'GOAL_WORKFLOW_CANCELLED');
          assert.equal(state.blockWriteFailure, 'GOAL_SCHEMA_MISMATCH');
          assert.equal(state.blockRecorded, false);
          await until(probe, s => s.blockRetryAt === null && s.blockWriteFailure === 'GOAL_RETRY_BUDGET_EXHAUSTED');
          await cancel.signal(RETRY_FENCE_SIGNAL, 'wrong-incident');
          await delay(31_000, undefined, { signal: st.signal });
          assert.deepEqual(fences, [id], 'permanent write retried without operator redrive');
          assert.deepEqual(probes, [1, 2, 3], 'only one automatic probe, with bounded SDK retries');
          repaired = true;
          await cancel.signal(RETRY_FENCE_SIGNAL, id);
          await assert.rejects(cancel.result(), { name: 'WorkflowFailedError' });
          assert.equal((await cancel.describe()).status.name, 'CANCELLED');
          assert.deepEqual(fences, [id, id]);

          // Exercise the new run's normal entry point with the parked cancellation snapshot.
          const continued = await client.workflow.start(WORKFLOW_TYPE, { workflowId: 'continued-denied-cancel', taskQueue,
            args: [{ goal: token, reasoningQueue: taskQueue, continuation: state, cancelling: true }] });
          try {
            await until(continued, s => s.blockRetryAt === null && s.blocked?.id === id);
            assert.deepEqual(fences, [id, id]);
            await continued.signal(RETRY_FENCE_SIGNAL, id);
            await assert.rejects(continued.result(), { name: 'WorkflowFailedError' });
            assert.equal((await continued.describe()).status.name, 'CANCELLED');
            assert.deepEqual(fences, [id, id, id]);
          } finally {
            if ((await continued.describe()).status.name === 'RUNNING') await continued.terminate();
          }
        } finally {
          for (const run of [poll, commit, cancel, probe]) {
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
        timer: (_anchor, wait) => {
          timerObservedAt = Date.now();
          push({ kind: 'expire', digest: wait.digest, epoch: wait.epoch });
          push({ kind: 'cancel' });
          push({ kind: 'finish_cancel' });
          return Promise.resolve('ok');
        },
        stall: () => Promise.resolve(),
        ...unusedRecovery,
      } satisfies ControlActivities;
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
        reason: input => {
          observed = input;
          return Promise.resolve('queued');
        },
      } satisfies ControlActivities & ReasoningActivities;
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

    await t.test('continue-as-new carries Owner wait, pending commands and dedupe watermark', {
      timeout: 195_000,
    }, async st => {
      const goal = 'c'.repeat(64);
      const token = 'd'.repeat(64);
      const wait = { kind: 'question', digest: token, epoch: 1, deadlineMs: Date.now() + 60 * 60_000 } as const;
      const controls: Pending['control'][] = [{ kind: 'start_reasoning' }, { kind: 'reasoned', wait }];
      for (let i = 0; i < 850; i++) controls.push({ kind: 'other' });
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
      const worker = await Worker.create({ ...workerOptions, taskQueue: 'unit-rollover', activities });
      const signal = AbortSignal.any([st.signal, AbortSignal.timeout(155_000)]);
      await worker.runUntil(() => first.connection.withAbortSignal(signal, async () => {
        const firstRun = await client.workflow.start(WORKFLOW_TYPE, {
          workflowId: 'unit-rollover', taskQueue: 'unit-rollover', args: [{ goal, reasoningQueue: 'unit-reasoning' }],
        });
        const latest = client.workflow.getHandle(firstRun.workflowId);
        const originalRunId = (await firstRun.describe()).runId;
        const deadline = Date.now() + 150_000;
        while (Date.now() < deadline) {
          const state = await latest.query<Snapshot>(STATE_QUERY).catch(() => null);
          if (state?.cursor.sequence === controls.length) {
            assert.equal(state.phase, 'waiting_input');
            assert.deepEqual(state.wait, wait);
            assert.equal(state.lineage, originalRunId);
            assert.notEqual((await latest.describe()).runId, originalRunId);
            assert.equal(commits.size, controls.length);
            const originalHistory = await client.workflow.getHandle(firstRun.workflowId, originalRunId).fetchHistory();
            assert.ok(originalHistory.events && originalHistory.events.length < 5_000);
            await latest.terminate();
            return;
          }
          await delay(50, undefined, { signal });
        }
        assert.fail('commands were not carried across continue-as-new');
      }));
    });
  } finally { await connection.close(); }
}));
