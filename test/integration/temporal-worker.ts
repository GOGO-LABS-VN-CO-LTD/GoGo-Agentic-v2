import { appendFile, readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { controlDeployment } from './worker-entry.ts';
import { Commands } from '../../src/persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { createGoalWorker } from '../../src/temporal/worker.ts';
import { resolveFixtureIdentity } from './pg-fixture.ts';
import { z } from 'zod';
import { LifecycleRecordSchema } from '../../src/contracts/lifecycle.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { goalKey, workflowKey } from '../../src/persistence/commands.ts';
import { originalOwnerQuestion } from '../../src/reasoning/store.ts';
import { buildReasoningPrompt } from '../../src/reasoning/prompt.ts';
import { once } from 'node:events';
import { setInterval } from 'node:timers';
import { NativeConnection, Worker } from '@temporalio/worker';
import { postgresPool } from '../../src/persistence/postgres.ts';
import { controlActivities, reasoningActivities } from '../../src/temporal/activities.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { runGoalWorkers } from '../../src/temporal/worker.ts';
import { workflowQueues } from '../../src/temporal/wire.ts';
import type { ControlActivities } from '../../src/temporal/workflows/protocol.ts';
import { evidence, gogo } from '../contracts/fixtures.ts';
import { fastProcessHandoff } from '../fixtures/temporal-timing.ts';
import { dependencies, environmentId, markers, namespace, pathFor, question, retryScope, retryWorkerContext,
  testEpoch, workerContext } from './temporal-fixture.ts';

const { FIXTURE_APP_DB, FIXTURE_TEMPORAL, FIXTURE_MODE, FIXTURE_BUILD, FIXTURE_WORKFLOW_BUNDLE } = process.env;
if (!FIXTURE_APP_DB || !FIXTURE_TEMPORAL || !FIXTURE_BUILD) throw new Error('missing Temporal process configuration');
// The file watchdog can terminate the test runner before its child cleanup runs.
const exitOnParentDisconnect = () => { process.exit(1); };
process.once('disconnect', exitOnParentDisconnect);
const pool = postgresPool(FIXTURE_APP_DB, 2);
try {
  const connection = await NativeConnection.connect({ address: FIXTURE_TEMPORAL });
  try { await runFixture(connection, FIXTURE_BUILD); }
  finally { await connection.close(); }
} finally {
  try { await pool.end(); }
  finally {
    process.off('disconnect', exitOnParentDisconnect);
    if (process.connected) process.disconnect?.();
  }
}

async function runFixture(connection: NativeConnection, buildId: string) {
  if (FIXTURE_MODE === 'control-only') {
    const fixtureConfig = process.env.WORKER_ENTRY_CONFIG;
    if (!fixtureConfig) throw new Error('missing control-only configuration');
    const deployment = controlDeployment();
    const principals = new PrincipalBroker(pool, deployment.journal, deployment.policy, deployment.verifyWorker);
    const context = await principals.resolve(deployment.workerCredential, deployment.scope);
    const broker = principals.transactions;
    const commands = new Commands(broker, { gate: new PolicyGate(principals), grant: deployment.grant }, deployment.goalArtifacts, deployment.commands);
    const order = new GoalOrder(broker, context, deployment.scope, commands);
    const control = await createGoalWorker({ connection, namespace, environmentId: principals.environmentId, scope: deployment.scope,
      buildId, identity: process.env.V2_REASONING_IDENTITY, order,
      notifyWorkflow: event => appendFile(join(dirname(fixtureConfig), 'workflow-notices.jsonl'), JSON.stringify(event) + '\n'),
    });
    await runGoalWorkers([control]);
    return;
  }
  const { broker, commands } = dependencies(pool);
  const reasoningOnly = FIXTURE_MODE === 'reasoning-only';
  const scope = reasoningOnly ? retryScope : gogo;
  const context = await resolveFixtureIdentity(pool, reasoningOnly ? retryWorkerContext : workerContext);
  const order = new GoalOrder(broker, context, scope, commands);
  const queues = workflowQueues(environmentId, scope);
  const activities = controlActivities(order);
  const commit: ControlActivities['commit'] = async step => {
    if (FIXTURE_MODE === 'kill-after-commit' && step.ref.goal === workflowKey(environmentId, pathFor('before-commit'))) {
      process.send?.({ event: 'before-commit' });
      await new Promise<void>(() => {});
    }
    const result = await activities.commit(step);
    if (FIXTURE_MODE === 'kill-after-commit' && result.kind === 'ok') {
      process.send?.({ event: 'committed' });
      await new Promise<void>(() => {});
    }
    return result;
  };
  const heartbeatLoss = FIXTURE_MODE === 'heartbeat-loss';
  const handoff = process.argv.includes('--fast-handoff') ? fastProcessHandoff
    : { shutdownGraceTime: '20 seconds', shutdownForceTime: '30 seconds' } as const;
  const common = { connection, namespace, buildId, ...handoff };
  const reasoning = await Worker.create({ ...common, taskQueue: queues.reasoning,
    // Let Temporal dispatch the retry while the original runner is still held.
    maxConcurrentActivityTaskExecutions: heartbeatLoss ? 2 : 1,
    activities: reasoningActivities(order, async input => {
      input.progress();
      process.send?.({ event: 'reasoning' });
      if (reasoningOnly) {
        const heartbeat = setInterval(() => {
          if (!input.signal.aborted) input.progress();
        }, 250);
        try { await once(process, 'message', { signal: input.signal }); }
        finally { clearInterval(heartbeat); }
        throw new Error('fixture reasoning exited without a result');
      }
      if (FIXTURE_MODE === 'resume-question' && input.path.goalId === 'resume-question') {
        const { kind, prompt } = await broker.run(context, { purpose: 'command', action: 'read' }, async sql => {
          const row = (await sql.query(`SELECT workflow_control FROM v2.outbox WHERE (scope_id,goal_id,sequence)=($1,$2,$3)`,
            [...goalKey(input.path), input.expectedRevision])).rows[0];
          const control = LifecycleRecordSchema.parse(row?.workflow_control);
          const question = await originalOwnerQuestion(sql, input.path, control, input.expectedRevision);
          return { kind: control.kind, prompt: buildReasoningPrompt('investigator',
            { objective: 'Review the proof.', ...(question !== undefined && { question }) }, [], null, null) };
        });
        const task = z.object({ ownerTask: z.object({ question: z.string().optional() }) }).parse(JSON.parse(prompt ?? 'null'));
        process.send?.({ event: kind + '/' + canonicalDigest(task.ownerTask.question ?? null) });
        if (kind === 'start_reasoning') return 'queued';
        const checkpoint = { ...question, revision: input.expectedRevision };
        return { kind: 'reasoned', checkpoint, wait: kind === 'resume' ? { kind: 'question', reference: checkpoint,
          epoch: input.expectedRevision, deadline: new Date(Date.now() + 60 * 60_000).toISOString() } : null };
      }
      if (heartbeatLoss) {
        try { await once(process, 'message', { signal: input.signal }); }
        finally { process.send?.({ event: 'reasoning-exit' }); }
        throw new Error('fixture reasoning exited without a result');
      }
      if (FIXTURE_MODE === 'raw-error') throw new Error(markers.join(' '));
      return { kind: 'reasoned', checkpoint: evidence, wait: { kind: 'question', reference: question,
        epoch: testEpoch, deadline: new Date(Date.now() + 60 * 60_000).toISOString() } };
    }) });
  try {
    if (reasoningOnly) {
      const runs = runGoalWorkers([reasoning]);
      process.send?.({ event: 'ready' });
      await runs;
      return;
    }
    if (!FIXTURE_WORKFLOW_BUNDLE) throw new Error('missing Temporal fixture workflow bundle');
    const control = await Worker.create({ ...common, taskQueue: queues.control,
      workflowBundle: { code: await readFile(FIXTURE_WORKFLOW_BUNDLE, 'utf8') },
      activities: { ...activities, commit } });
    const runs = runGoalWorkers([control, reasoning]);
    process.send?.({ event: 'ready' });
    await runs;
  } finally {
    // If control worker creation failed, drain the already-created reasoning worker.
    if (reasoning.getState() === 'INITIALIZED') await reasoning.runUntil(Promise.resolve());
  }
}
