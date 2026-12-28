import type { NativeConnection } from '@temporalio/worker';
import { createBrainAuthority } from '../brain/authority.ts';
import { createBrainExecutions, createWorkerCredentialIssuer, reasoningSegmentOrder } from '../brain/executions.ts';
import { id, ProductSchema, sameScope } from '../contracts/scope.ts';
import { PostgresBrainSnapshots } from '../persistence/brain-snapshots.ts';
import { PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { claimedPlanningComposition } from '../reasoning/claimed-evidence.ts';
import { checkClaimedStepDeployment, claimedStepPorts, runClaimedStep } from '../reasoning/claimed-step.ts';
import type { ClaimedStepRunner } from '../temporal/activities.ts';
import type { ConnectionPool } from '../persistence/postgres.ts';
import { createProductionReasoning } from '../reasoning/root.ts';
import { GoalOrder } from '../temporal/store.ts';
import { createGoalWorker } from '../temporal/worker.ts';
import type { ReasoningWorkerDeployment } from './reasoning-worker-config.ts';
import type { BrainRoutes } from '../brain/activity.ts';
import type { CredentialProvider } from '../brain/adapter.ts';
import type { BrainRegistrations } from '../brain/authority.ts';

// The reasoning worker's composition, shared by the standalone entry (reasoning-worker.ts, which binds the real G8 route
// factory and therefore exports nothing, #576 F-01) and the production Telegram entry (TGP-P1, #574).
export type ReasoningWorkerHost = {
  pool: ConnectionPool; connection: NativeConnection; namespace: string; buildId: string; identity?: string | undefined;
};
// The real G8 Brain inputs (#576/#577): routes, credentials and the verified inventory digest a credentialed Brain call
// needs. `registrations` left out means the database registry (brain/registrations.ts).
export type ReasoningBrainPorts = { routes: BrainRoutes; credentials: CredentialProvider; registrations?: BrainRegistrations;
  inventoryDigest?: string };
export type ReasoningWorkerPorts = ReturnType<typeof reasoningWorkerPorts<ReasoningBrainPorts>>;

// Checked before any connection is opened, in the order the entry always reported them.
export function reasoningWorkerPorts<B extends ReasoningBrainPorts | undefined>(deployment: ReasoningWorkerDeployment, brain: B) {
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
  // The standalone entry binds its real Brain ports after these checks (realBrainPorts); a host passes its own.
  if (brain && typeof brain.routes !== 'function') throw new Error('brain_port_required:routes');
  if (brain && typeof brain.credentials !== 'function') throw new Error('brain_port_required:credentials');
  checkClaimedStepDeployment(deployment.claimedSteps, deployment.claimedPlanning);
  return { brain, effectGrant, artifactAccess, reasoning, assignments, grant, verifyWorker, intake,
    scope: ProductSchema.parse(deployment.scope) };
}

// The Goal order and reasoning runtime, built from the database before any Temporal connection exists.
export async function reasoningRuntime(deployment: ReasoningWorkerDeployment, ports: ReasoningWorkerPorts, pool: ConnectionPool) {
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
  // I6c-3 step 2: the claimed step ports over the same composition (absent bundle: no claimed path).
  const claimedSteps = deployment.claimedSteps && claimedEvidence && deployment.claimedPlanning
    ? claimedStepPorts({ broker: service as unknown as PrincipalBroker<unknown>, worker: context, binding: deployment.claimedPlanning.binding, evidence: claimedEvidence,
      commands, steps: deployment.claimedSteps }) : undefined;
  const order = new GoalOrder(broker, context, scope, commands);
  const runtime = await createProductionReasoning({ ...reasoning, broker, context, commands,
    artifactAccess: { ...artifactAccess, policy }, effectPolicy: { gate, grant: effectGrant },
    brainPorts: {
      executions: createBrainExecutions({ principals, credentials, assignments,
        workerContext: callerScope => sameScope(context.principal.scope, callerScope) ? context : undefined,
        order: reasoningSegmentOrder(broker, context) }),
      policy: createBrainAuthority({ ...policy, ...(brain.registrations && { registrations: brain.registrations }),
        ...(brain.inventoryDigest && { inventoryDigest: brain.inventoryDigest }) }),
      snapshots: new PostgresBrainSnapshots(broker, context),
      routes: brain.routes, credentials: brain.credentials,
    },
  });
  // I6c-3 step 3: the claimed planning step activity's runner over these ports (absent bundle: a disabled park).
  const claimed: ClaimedStepRunner | undefined = claimedSteps && ((create, ask, signal) => runClaimedStep(claimedSteps, create, ask, signal));
  return { scope, order, runtime, environmentId: service.environmentId, claimedEvidence, claimedSteps, claimed };
}

// TGP-P1 (#574): the production Telegram entry composes this same long-lived reasoning worker in-process, with
// real Brain ports only (Owner OD-5/C1, 2026-11-23); the standalone entry binds its own real ports (#577).
export async function createReasoningGoalWorker(deployment: ReasoningWorkerDeployment, host: ReasoningWorkerHost,
  brain: ReasoningBrainPorts) {
  const ports = reasoningWorkerPorts(deployment, brain);
  const buildId = id.parse(host.buildId);
  const { scope, order, runtime, environmentId, claimed } = await reasoningRuntime(deployment, ports, host.pool);
  return createGoalWorker({ connection: host.connection, namespace: host.namespace, scope, buildId, order,
    identity: host.identity, environmentId, claimed }, runtime);
}
