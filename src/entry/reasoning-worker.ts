import { NativeConnection } from '@temporalio/worker';
import { createCogneeBrainRoutes } from '../brain/adapters/cognee.ts';
import { createBrainBrokerClient } from '../brain/broker-ipc-client.ts';
import { createBrainIngressClient } from '../brain/ingress-ipc-client.ts';
import { createBrainCredentialProvider } from '../brain/issuance.ts';
import { id } from '../contracts/scope.ts';
import { postgresPool } from '../persistence/postgres.ts';
import { createClaimedGoalWorker, createGoalWorker, runGoalWorkers } from '../temporal/worker.ts';
import { requireCurrentInventoryPin, verifiedBrainConfig } from './reasoning-worker-brain.ts';
import { reasoningWorkerDeployment } from './reasoning-worker-config.ts';
import type { ReasoningWorkerDeployment } from './reasoning-worker-config.ts';
import { claimedReasoningRuntime, claimedReasoningWorkerPorts, reasoningRuntime, reasoningWorkerPorts } from './reasoning-worker-runtime.ts';
import type { ReasoningBrainPorts } from './reasoning-worker-runtime.ts';

// The standalone reasoning worker entry. It binds the real G8 route factory, so it exports nothing (#576 F-01); the
// composition it shares with the production Telegram entry lives in reasoning-worker-runtime.ts.
function required(name: string): string {
  const value = process.env[name];
  if (!value?.trim()) throw new Error(`reasoning_worker_config_required:${name}`);
  return value;
}

// #576: the real G8 binding of the standalone entry. Every input is checked here, before any pool, environment read or
// Temporal poll.
async function realBrainPorts(deployment: ReasoningWorkerDeployment): Promise<ReasoningBrainPorts & { inventoryDigest: string }> {
  const brain = await verifiedBrainConfig(deployment.brain, deployment.policy.environmentId);
  const credentials = createBrainCredentialProvider(createBrainBrokerClient(brain.broker));
  let routes: ReturnType<typeof createCogneeBrainRoutes>;
  try {
    // The factory parses every pin with its strict probe schema; a malformed pin throws here.
    routes = createCogneeBrainRoutes({ pins: brain.routes.pins as Parameters<typeof createCogneeBrainRoutes>[0]['pins'],
      imageDigest: brain.routes.imageDigest,
      audience: brain.routes.audience, ingress: createBrainIngressClient(brain.ingress) });
  } catch {
    throw new Error('brain_route_pin_invalid');
  }
  return { routes, credentials, inventoryDigest: brain.inventoryDigest };
}

async function run() {
  const deployment = reasoningWorkerDeployment();
  // I6d 5b-2A (Q2b): the Telegram installation's claimed-only profile checks its claimed bundles; the standalone
  // deployment keeps the ordinary checks. Both bind the real G8 Brain ports afterwards, before any pool.
  const claimedPorts = deployment.mode === 'telegram-claimed' ? claimedReasoningWorkerPorts(deployment, undefined) : undefined;
  const ordinaryPorts = deployment.mode === 'telegram-claimed' ? undefined : reasoningWorkerPorts(deployment, undefined);
  const brain = await realBrainPorts(deployment);
  const namespace = required('V2_TEMPORAL_NAMESPACE');
  const address = required('V2_TEMPORAL_ADDRESS');
  const buildId = id.parse(required('V2_REASONING_BUILD_ID'));
  const identity = process.env.V2_REASONING_IDENTITY;
  // I6d 5b-1 F-03: an installation that validated its DSN from protected custody supplies it; only the standalone
  // deployment reads the environment.
  const pool = postgresPool(deployment.database?.dsn ?? required('V2_REASONING_APP_DB'), 4);
  try {
    // I6d slice 5 F-02: the pin must name the current inventory receipt before anything else touches the database.
    await requireCurrentInventoryPin(pool, deployment.policy.environmentId, brain.inventoryDigest);
    // I6d 5b-1: the installation's own readiness (the Telegram profile: worker identity, membership, signed manifest).
    await deployment.readiness?.(pool);
    if (deployment.mode === 'telegram-claimed' && claimedPorts) {
      const { scope, order, environmentId, claimed } = await claimedReasoningRuntime(deployment, { ...claimedPorts, brain }, pool);
      const connection = await NativeConnection.connect({ address });
      try {
        await runGoalWorkers([await createClaimedGoalWorker({ connection, namespace, scope, buildId, order, identity, environmentId, claimed })]);
      } finally { await connection.close(); }
      return;
    }
    if (deployment.mode === 'telegram-claimed' || !ordinaryPorts) throw new Error('reasoning_worker_mode_required');
    const ports = { ...ordinaryPorts, brain };
    const { scope, order, runtime, environmentId, claimed } = await reasoningRuntime(deployment, ports, pool);
    const connection = await NativeConnection.connect({ address });
    try {
      const worker = await createGoalWorker({ connection, namespace, scope, buildId, order, identity, environmentId, claimed }, runtime);
      await runGoalWorkers([worker]);
    } finally { await connection.close(); }
  } finally { await pool.end(); }
}

if (process.connected) process.once('disconnect', () => process.exit(1));
await run();
