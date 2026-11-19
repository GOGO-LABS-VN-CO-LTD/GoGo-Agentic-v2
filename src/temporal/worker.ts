import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { Worker } from '@temporalio/worker';
import type { NativeConnection, WorkerOptions } from '@temporalio/worker';
import type { Product } from '../contracts/scope.ts';
import { id } from '../contracts/scope.ts';
import type { GoalOrder } from './store.ts';
import { controlActivities, reasoningActivities } from './activities.ts';
import type { RunReasoning } from './activities.ts';
import { workflowQueues } from './wire.ts';

export const workflowsPath = fileURLToPath(new URL(import.meta.url.endsWith('.ts') ? './workflows/goal.ts' : './workflows/goal.js',
  import.meta.url));

type WorkerConfig = {
  connection: NativeConnection; namespace: string; environmentId: string; scope: Product; buildId: string; order: GoalOrder;
};

export function createGoalWorker(config: WorkerConfig, reasoning?: RunReasoning): Promise<Worker> {
  const queues = workflowQueues(config.environmentId, config.scope);
  const common: WorkerOptions = {
    connection: config.connection, namespace: config.namespace, buildId: id.parse(config.buildId),
    taskQueue: reasoning ? queues.reasoning : queues.control,
    shutdownGraceTime: '20 seconds', shutdownForceTime: '30 seconds',
  };
  const relay = reasoning?.relayNotices;
  return reasoning ? Worker.create({
    plugins: relay ? [{
      name: 'reasoning-notice-relay',
      async runWorker(worker, next) {
        const stop = new AbortController();
        const consume = async () => {
          while (!stop.signal.aborted) {
            await relay(config.environmentId, stop.signal).catch(() => process.emitWarning('Reasoning notice scan failed'));
            await delay(1000, undefined, { signal: stop.signal }).catch(() => undefined);
          }
        };
        const running = consume();
        try { await next(worker); }
        finally { stop.abort(); await running; }
      },
    }] : [],
    ...common, activities: reasoningActivities(config.order, reasoning),
    maxConcurrentActivityTaskExecutions: 1,
  }) : Worker.create({
    ...common, workflowsPath, activities: controlActivities(config.order),
    maxConcurrentActivityTaskExecutions: 4,
  });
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
