import { NativeConnection } from '@temporalio/worker';
import { createBrainAuthority } from '../brain/authority.ts';
import { providerNotBound } from '../brain/closed-ports.ts';
import { createBrainExecutions, createWorkerCredentialIssuer, reasoningSegmentOrder } from '../brain/executions.ts';
import { id, ProductSchema, sameScope } from '../contracts/scope.ts';
import { PostgresBrainSnapshots } from '../persistence/brain-snapshots.ts';
import { Commands } from '../persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { postgresPool } from '../persistence/postgres.ts';
import { createProductionReasoning } from '../reasoning/root.ts';
import { GoalOrder } from '../temporal/store.ts';
import { createGoalWorker, runGoalWorkers } from '../temporal/worker.ts';
import { reasoningWorkerDeployment } from './reasoning-worker-config.ts';

function required(name: string): string {
  const value = process.env[name];
  if (!value?.trim()) throw new Error(`reasoning_worker_config_required:${name}`);
  return value;
}

async function run() {
  const notAfter = process.env.V2_PILOT_C1_NOT_AFTER;
  if (notAfter && notAfter > '2026-12-31') throw new Error('closed_ports_window_expired');
  const closed = providerNotBound({ id: 'C1-OD5', notAfter });
  const deployment = reasoningWorkerDeployment();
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
  const scope = ProductSchema.parse(deployment.scope);
  const namespace = required('V2_TEMPORAL_NAMESPACE');
  const address = required('V2_TEMPORAL_ADDRESS');
  const buildId = id.parse(required('V2_REASONING_BUILD_ID'));
  const identity = process.env.V2_REASONING_IDENTITY;
  const pool = postgresPool(required('V2_REASONING_APP_DB'), 4);
  try {
    const service = new PrincipalBroker(pool, deployment.journal, deployment.policy, verifyWorker);
    const context = await service.resolve(deployment.workerCredential, scope);
    if (context.channel !== 'worker' || context.principal.role !== 'service') throw new Error('reasoning_worker_identity_required');
    const broker = service.transactions;
    const credentials = createWorkerCredentialIssuer();
    const principals = new PrincipalBroker(pool, deployment.journal, deployment.policy, credentials.verify);
    const gate = new PolicyGate(principals);
    const policy = { gate, grant };
    const commands = new Commands(broker, policy, intake, deployment.commands);
    const order = new GoalOrder(broker, context, scope, commands);
    const runtime = await createProductionReasoning({ ...reasoning, broker, context, commands,
      artifactAccess: { ...artifactAccess, policy }, effectPolicy: { gate, grant: effectGrant },
      brainPorts: {
        executions: createBrainExecutions({ principals, credentials, assignments,
          workerContext: callerScope => sameScope(context.principal.scope, callerScope) ? context : undefined,
          order: reasoningSegmentOrder(broker, context) }),
        policy: createBrainAuthority({ ...policy, registrations: closed.registrations }),
        snapshots: new PostgresBrainSnapshots(broker, context),
        routes: closed.routes, credentials: closed.credentials,
      },
    });
    const connection = await NativeConnection.connect({ address });
    try {
      const worker = await createGoalWorker({ connection, namespace, scope, buildId, order, identity,
        environmentId: service.environmentId }, runtime);
      await runGoalWorkers([worker]);
    } finally { await connection.close(); }
  } finally { await pool.end(); }
}

if (process.connected) process.once('disconnect', () => process.exit(1));
await run();
