import assert from 'node:assert/strict';
import { test } from 'node:test';
import { STATE_QUERY, WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import type { ControlActivities, Pending, ReasoningActivities, Snapshot, Step } from '../../src/temporal/workflows/protocol.ts';
import { setTimeout as delay } from 'node:timers/promises';
import { namespace } from '../integration/temporal-fixture.ts';
import { withTopology } from '../integration/temporal-topology.ts';

void test('Workflow behavior on the pinned Temporal server', {
  skip: process.env.V2_TEMPORAL_UNIT !== '1' ? 'Run on the DEV Docker host with npm run test:temporal:unit' : false,
  timeout: 480_000,
}, t => withTopology(async ({ first }) => {
  const [{ Client }, { NativeConnection, Runtime, Worker }, { workflowsPath }] = await Promise.all([
    import('@temporalio/client'), import('@temporalio/worker'), import('../../src/temporal/worker.ts'),
  ]);
  // Reserve SIGTERM for the Node test runner's file deadline.
  Runtime.install({ shutdownSignals: [] });
  const connection = await NativeConnection.connect({ address: first.address });
  try {
    const client = new Client({ connection: first.connection, namespace });
    const workerOptions = {
      connection, namespace, workflowsPath, shutdownForceTime: '30 seconds',
      // Worker.create can fail validation after allocating workflow threads.
      debugMode: true,
    } as const;
    await t.test('workflow owns the wait deadline', { timeout: 120_000 }, async st => {
      const goal = 'a'.repeat(64);
      const events: Pending[] = [];
      let timerObservedAt = 0;
      const token = 'b'.repeat(64);
      const push = (control: Pending['control']) => events.push({ kind: 'event', sequence: events.length + 1, fingerprint: token, control });
      push({ kind: 'start_reasoning' });
      const activities = {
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
        fence: () => Promise.resolve(),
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
        fence: () => Promise.resolve(),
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
        fence: () => Promise.resolve(),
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
