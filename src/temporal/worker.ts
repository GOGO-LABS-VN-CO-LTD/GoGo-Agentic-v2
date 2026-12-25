import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { Worker } from '@temporalio/worker';
import { Client } from '@temporalio/client';
import type { NativeConnection, WorkerOptions } from '@temporalio/worker';
import type { Product } from '../contracts/scope.ts';
import { id } from '../contracts/scope.ts';
import type { GoalOrder, WorkflowNotice } from './store.ts';
import { withTimeout } from '../persistence/postgres.ts';
import { controlActivities, delegationActivities, reasoningActivities } from './activities.ts';
import type { GoalDelegationPort } from './delegation.ts';
import type { RunReasoning } from './activities.ts';
import { workflowQueues } from './wire.ts';
import { workflowDispatchCheck } from './ingress.ts';

export const workflowsPath = fileURLToPath(new URL(import.meta.url.endsWith('.ts') ? './workflows/goal.ts' : './workflows/goal.js',
  import.meta.url));

type WorkerConfig = {
  connection: NativeConnection; namespace: string; environmentId: string; scope: Product; buildId: string; order: GoalOrder; identity?: string | undefined;
  // #246 B1b: the delegation issuer port of an opted-in deployment. Absent, reserveDelegation reserves nothing.
  delegation?: GoalDelegationPort | undefined;
};
// Resolve after the Owner channel has durably accepted this event ID. A retry
// may present the same ID after an ACK timeout or a control-worker restart.
export type OwnerNoticeReceiver = (event: WorkflowNotice) => Promise<void>;
type ControlWorkerConfig = WorkerConfig & { notifyWorkflow: OwnerNoticeReceiver };

export function createGoalWorker(config: ControlWorkerConfig): Promise<Worker>;
export function createGoalWorker(config: WorkerConfig, reasoning: RunReasoning): Promise<Worker>;
export function createGoalWorker(config: WorkerConfig & Partial<ControlWorkerConfig>, reasoning?: RunReasoning): Promise<Worker> {
  return Worker.create(goalWorkerOptions(config, reasoning));
}

export function goalWorkerOptions(config: WorkerConfig & Partial<ControlWorkerConfig>, reasoning?: RunReasoning): WorkerOptions {
  const queues = workflowQueues(config.environmentId, config.scope);
  const common: WorkerOptions = {
    connection: config.connection, namespace: config.namespace, buildId: id.parse(config.buildId),
    taskQueue: reasoning ? queues.reasoning : queues.control,
    ...(config.identity && { identity: config.identity }),
    shutdownGraceTime: '20 seconds', shutdownForceTime: '30 seconds',
  };
  const notify = config.notifyWorkflow;
  if (!reasoning && !notify) throw new Error('workflow_notice_adapter_required');
  const relay = reasoning ? reasoning.relayNotices : notify && (async (environmentId: string, signal: AbortSignal) => {
    let after = '';
    while (!signal.aborted) {
      const paths = await config.order.pendingNoticeGoals(environmentId, after);
      for (const path of paths) {
        if (signal.aborted) return;
        await config.order.deliverNotice(path, event =>
          withTimeout(() => notify(event), 2_000, 'notice_delivery_timeout')).catch(() => {
          process.emitWarning('Goal workflow notice delivery failed');
        });
        after = path.goalId;
      }
      if (paths.length < 32) return;
    }
  });
  return {
    plugins: relay ? [{
      name: reasoning ? 'reasoning-notice-relay' : 'workflow-notice-relay',
      async runWorker(worker, next) {
        const stop = new AbortController();
        const consume = async () => {
          while (!stop.signal.aborted) {
            await relay(config.environmentId, stop.signal).catch(() => process.emitWarning('Goal notice scan failed'));
            await delay(1000, undefined, { signal: stop.signal }).catch(() => undefined);
          }
        };
        const running = consume();
        try { await next(worker); }
        finally { stop.abort(); await running; }
      },
    }] : [],
    ...common,
    ...(reasoning ? { activities: reasoningActivities(config.order, reasoning,
      workflowDispatchCheck(new Client({ connection: config.connection, namespace: config.namespace }))),
      maxConcurrentActivityTaskExecutions: 1 }
      : { workflowsPath, activities: { ...controlActivities(config.order), ...delegationActivities(config.delegation) },
        maxConcurrentActivityTaskExecutions: 4 }),
  };
}

export async function runGoalWorkers(workers: readonly Worker[]): Promise<void> {
  const drain = () => {
    for (const worker of workers) if (worker.getState() === 'RUNNING') worker.shutdown();
  };
  process.once('SIGINT', drain);
  process.once('SIGTERM', drain);
  try {
    const runs = workers.map(async worker => {
      try { await worker.run(); }
      finally { drain(); }
    });
    const outcomes = await Promise.allSettled(runs);
    const failure = outcomes.find(outcome => outcome.status === 'rejected');
    if (failure) throw new Error('goal_worker_failed');
  } finally {
    process.removeListener('SIGINT', drain);
    process.removeListener('SIGTERM', drain);
  }
}
