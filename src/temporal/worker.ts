import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { Worker } from '@temporalio/worker';
import { Client } from '@temporalio/client';
import type { NativeConnection, WorkerOptions } from '@temporalio/worker';
import type { Product } from '../contracts/scope.ts';
import { id } from '../contracts/scope.ts';
import type { GoalOrder, WorkflowNotice } from './store.ts';
import { withTimeout } from '../persistence/postgres.ts';
import { claimedOnlyActivities, controlActivities, reasoningActivities } from './activities.ts';
import type { ClaimedStepRunner, RunReasoning } from './activities.ts';
import { workflowQueues } from './wire.ts';
import { workflowDispatchCheck } from './ingress.ts';

export const workflowsPath = fileURLToPath(new URL(import.meta.url.endsWith('.ts') ? './workflows/goal.ts' : './workflows/goal.js',
  import.meta.url));

type WorkerConfig = {
  connection: NativeConnection; namespace: string; environmentId: string; scope: Product; buildId: string; order: GoalOrder; identity?: string | undefined;
  // I6c-3 step 3: the reasoning worker's claimed planning step runner (absent: the claimed step answers a disabled park).
  claimed?: ClaimedStepRunner | undefined;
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
      workflowDispatchCheck(new Client({ connection: config.connection, namespace: config.namespace })), config.claimed),
      maxConcurrentActivityTaskExecutions: 1 }
      : { workflowsPath, activities: controlActivities(config.order), maxConcurrentActivityTaskExecutions: 4 }),
  };
}

// I6d 5b-2A (tgp1b-i6d5b2a-qab.md Q-B): the production Telegram claimed-only reasoning poller, on the profile's own
// namespace, reasoning queue and reasoning build ID. It registers the real claimed planning step and a non-retryable
// refusal for every ordinary reasoning activity; it constructs no ordinary activity, provider slot or launcher.
export function claimedGoalWorkerOptions(config: Omit<WorkerConfig, 'claimed'> & { claimed: ClaimedStepRunner }): WorkerOptions {
  if (typeof config.claimed !== 'function') throw new Error('claimed_step_port_required:runner');
  const queues = workflowQueues(config.environmentId, config.scope);
  return {
    connection: config.connection, namespace: config.namespace, buildId: id.parse(config.buildId), taskQueue: queues.claimedReasoning,
    ...(config.identity && { identity: config.identity }),
    shutdownGraceTime: '20 seconds', shutdownForceTime: '30 seconds',
    activities: claimedOnlyActivities(config.order, config.claimed), maxConcurrentActivityTaskExecutions: 1,
  };
}

export function createClaimedGoalWorker(config: Parameters<typeof claimedGoalWorkerOptions>[0]): Promise<Worker> {
  return Worker.create(claimedGoalWorkerOptions(config));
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
