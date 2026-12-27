import { NativeConnection } from '@temporalio/worker';
import { createCogneeBrainRoutes } from '../brain/adapters/cognee.ts';
import { createBrainAuthority } from '../brain/authority.ts';
import { createBrainBrokerClient } from '../brain/broker-ipc-client.ts';
import { createBrainExecutions, createWorkerCredentialIssuer, reasoningSegmentOrder } from '../brain/executions.ts';
import { createBrainIngressClient } from '../brain/ingress-ipc-client.ts';
import { createBrainCredentialProvider } from '../brain/issuance.ts';
import { id, ProductSchema, sameScope } from '../contracts/scope.ts';
import { PostgresBrainSnapshots } from '../persistence/brain-snapshots.ts';
import { PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { postgresPool } from '../persistence/postgres.ts';
import { claimedPlanningComposition } from '../reasoning/claimed-evidence.ts';
import type { ConnectionPool } from '../persistence/postgres.ts';
import { createProductionReasoning } from '../reasoning/root.ts';
import { GoalOrder } from '../temporal/store.ts';
import { createGoalWorker, runGoalWorkers } from '../temporal/worker.ts';
import { verifiedBrainConfig } from './reasoning-worker-brain.ts';
import { reasoningWorkerDeployment } from './reasoning-worker-config.ts';
import type { ReasoningWorkerDeployment } from './reasoning-worker-config.ts';
import type { BrainRoutes } from '../brain/activity.ts';
import type { CredentialProvider } from '../brain/adapter.ts';
import type { BrainRegistrations } from '../brain/authority.ts';

function required(name: string): string {
  const value = process.env[name];
  if (!value?.trim()) throw new Error(`reasoning_worker_config_required:${name}`);
  return value;
}

type ReasoningWorkerHost = {
  pool: ConnectionPool; connection: NativeConnection; namespace: string; buildId: string; identity?: string | undefined;
};
// The G8-owned Brain inputs. The pilot entry passes C1 closed ports; a production host passes real ports, and
// `registrations` left out means the database registry (brain/registrations.ts).
export type ReasoningBrainPorts = { routes: BrainRoutes; credentials: CredentialProvider; registrations?: BrainRegistrations };
type ReasoningWorkerPorts = ReturnType<typeof reasoningWorkerPorts>;

// The closed-port window is checked first, before the deployment is even read.
function closedPorts(notAfter: string | undefined) {
  if (notAfter && notAfter > '2026-12-31') throw new Error('closed_ports_window_expired');
  return providerNotBound({ id: 'C1-OD5', notAfter });
}


// Checked before any connection is opened, in the order the entry always reported them.
function reasoningWorkerPorts(deployment: ReasoningWorkerDeployment, brain: ReasoningBrainPorts) {
  const { effectGrant, artifactAccess, ...reasoning } = deployment.reasoning;
  const { assignments, grant, verifyWorker } = deployment;
  if (typeof assignments !== 'function') throw new Error('brain_port_required:assignments');
  if (typeof grant !== 'function') throw new Error('brain_port_required:grant');
  if (typeof reasoning.slots?.enqueue !== 'function') throw new Error('reasoning_worker_port_required:slots');
  const ports = { verifyWorker, receipt: artifactAccess?.receipt, effectGrant,
    resolveEffect: reasoning.resolveEffect, resolvePlanDigests: reasoning.resolvePlanDigests,
    requirements: reasoning.requirements, recipient: reasoning.recipient, v1Permit: reasoning.v1Permit, notify: reasoning.notify };
  for (const [name, port] of Object.entries(ports)) {
    if (typeof port !== 'function') throw new Error(`reasoning_worker_port_required:${name}`);
  }
  const intake = deployment.goalArtifacts;
  if (typeof intake?.resolve !== 'function' || typeof intake.pool?.connect !== 'function' || typeof intake.encryption?.seal !== 'function') {
    throw new Error('goal_artifact_intake_required');
  }
  const recovery = artifactAccess.recovery;
  if (typeof recovery?.origin !== 'function' || typeof recovery.pool?.connect !== 'function') {
    throw new Error('goal_artifact_recovery_required');
  }
  if (typeof brain.routes !== 'function') throw new Error('brain_port_required:routes');
  if (typeof brain.credentials !== 'function') throw new Error('brain_port_required:credentials');
  return { brain, effectGrant, artifactAccess, reasoning, assignments, grant, verifyWorker, intake,
    scope: ProductSchema.parse(deployment.scope) };
}

// The Goal order and reasoning runtime, built from the database before any Temporal connection exists.
async function reasoningRuntime(deployment: ReasoningWorkerDeployment, ports: ReasoningWorkerPorts, pool: ConnectionPool) {
  const { brain, effectGrant, artifactAccess, reasoning, assignments, grant, verifyWorker, intake, scope } = ports;
  const service = new PrincipalBroker(pool, deployment.journal, deployment.policy, verifyWorker);
  const context = await service.resolve(deployment.workerCredential, scope);
  if (context.channel !== 'worker' || context.principal.role !== 'service') throw new Error('reasoning_worker_identity_required');
  const broker = service.transactions;
  const credentials = createWorkerCredentialIssuer();
  const principals = new PrincipalBroker(pool, deployment.journal, deployment.policy, credentials.verify);
  const gate = new PolicyGate(principals);
  const policy = { gate, grant };
  // TGP-P1b I6c (tgp1b-i6c-design.md §2): the claimed evidence factory and the worker Commands share one composition.
  const { commands, evidence: claimedEvidence } = claimedPlanningComposition({ broker: service, worker: context, policy, intake,
    authority: deployment.commands, ports: deployment.claimedPlanning });
  const order = new GoalOrder(broker, context, scope, commands);
  const runtime = await createProductionReasoning({ ...reasoning, broker, context, commands,
    artifactAccess: { ...artifactAccess, policy }, effectPolicy: { gate, grant: effectGrant },
    brainPorts: {
      executions: createBrainExecutions({ principals, credentials, assignments,
        workerContext: callerScope => sameScope(context.principal.scope, callerScope) ? context : undefined,
        order: reasoningSegmentOrder(broker, context) }),
      policy: createBrainAuthority({ ...policy, ...(brain.registrations && { registrations: brain.registrations }) }),
      snapshots: new PostgresBrainSnapshots(broker, context),
      routes: brain.routes, credentials: brain.credentials,
    },
  });
  return { scope, order, runtime, environmentId: service.environmentId, claimedEvidence };
}

// TGP-P1 (#574): the production Telegram entry composes this same long-lived reasoning worker in-process, with
// real Brain ports only. C1 closed ports stay the pilot entry's fail-closed path (Owner OD-5/C1, 2026-11-23).
export async function createReasoningGoalWorker(deployment: ReasoningWorkerDeployment, host: ReasoningWorkerHost,
  brain: ReasoningBrainPorts) {
  const ports = reasoningWorkerPorts(deployment, brain);
  const buildId = id.parse(host.buildId);
  const { scope, order, runtime, environmentId } = await reasoningRuntime(deployment, ports, host.pool);
  return createGoalWorker({ connection: host.connection, namespace: host.namespace, scope, buildId, order,
    identity: host.identity, environmentId }, runtime);
}

async function run() {
  const notAfter = process.env.V2_PILOT_C1_NOT_AFTER;
  const closed = closedPorts(notAfter);
  const deployment = reasoningWorkerDeployment();
  const ports = reasoningWorkerPorts(deployment, closed);
  const namespace = required('V2_TEMPORAL_NAMESPACE');
  const address = required('V2_TEMPORAL_ADDRESS');
  const buildId = id.parse(required('V2_REASONING_BUILD_ID'));
  const identity = process.env.V2_REASONING_IDENTITY;
  const pool = postgresPool(required('V2_REASONING_APP_DB'), 4);
  try {
    const { scope, order, runtime, environmentId } = await reasoningRuntime(deployment, ports, pool);
    const connection = await NativeConnection.connect({ address });
    try {
      const worker = await createGoalWorker({ connection, namespace, scope, buildId, order, identity, environmentId }, runtime);
      await runGoalWorkers([worker]);
    } finally { await connection.close(); }
  } finally { await pool.end(); }
}

if (import.meta.main) {
  if (process.connected) process.once('disconnect', () => process.exit(1));
  await run();
}
