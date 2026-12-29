import { createBrainAuthority } from '../brain/authority.ts';
import { createBrainExecutions, createWorkerCredentialIssuer, reasoningSegmentOrder } from '../brain/executions.ts';
import type { BrainAssignments } from '../brain/executions.ts';
import type { DenialReceipt } from '../context/collection.ts';
import { TelegramPlanningAttempts } from '../persistence/telegram-planning-claim.ts';
import { ProductSchema, sameScope } from '../contracts/scope.ts';
import { PostgresBrainSnapshots } from '../persistence/brain-snapshots.ts';
import { PolicyGate, PrincipalBroker } from '../persistence/policy.ts';
import { claimedPlanningComposition } from '../reasoning/claimed-evidence.ts';
import { checkClaimedStepDeployment, claimedStepPorts, runClaimedStep } from '../reasoning/claimed-step.ts';
import type { ClaimedStepRunner } from '../temporal/activities.ts';
import type { ConnectionPool } from '../persistence/postgres.ts';
import { createProductionReasoningRuntime, productionBrainComposition } from '../reasoning/root.ts';
import { GoalOrder } from '../temporal/store.ts';
import type { ClaimedReasoningWorkerDeployment, OrdinaryReasoningWorkerDeployment } from './reasoning-worker-config.ts';
import type { BrainRoutes } from '../brain/activity.ts';
import type { CredentialProvider } from '../brain/adapter.ts';
import type { BrainRegistrations } from '../brain/authority.ts';

// The reasoning worker's composition, used by the standalone entry (reasoning-worker.ts, which binds the real G8 route
// factory and therefore exports nothing, #576 F-01). I6d slice 5: the production Telegram profile runs that same entry as
// its separate reasoning process (telegram-reasoning-preload.ts); no other entry composes a reasoning worker.
// The real G8 Brain inputs (#576/#577): routes, credentials and the verified inventory digest a credentialed Brain call
// needs. `registrations` left out means the database registry (brain/registrations.ts).
export type ReasoningBrainPorts = { routes: BrainRoutes; credentials: CredentialProvider; registrations?: BrainRegistrations;
  inventoryDigest?: string };
export type ReasoningWorkerPorts = ReturnType<typeof reasoningWorkerPorts<ReasoningBrainPorts>>;

// Checked before any connection is opened, in the order the entry always reported them.
export function reasoningWorkerPorts<B extends ReasoningBrainPorts | undefined>(deployment: OrdinaryReasoningWorkerDeployment, brain: B) {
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
export async function reasoningRuntime(deployment: OrdinaryReasoningWorkerDeployment, ports: ReasoningWorkerPorts, pool: ConnectionPool) {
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
  const production = createProductionReasoningRuntime({ ...reasoning, broker, context, commands,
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
  const runtime = await production.run;
  // I6c-3 step 2: the claimed step ports over the same composition (absent bundle: no claimed path). I6d slice 5: their
  // per-turn Brain gate and durable audit are the reasoning Activity's own (production.brain), never a second gate.
  const claimedSteps = deployment.claimedSteps && claimedEvidence && deployment.claimedPlanning
    ? claimedStepPorts({ broker: service as unknown as PrincipalBroker<unknown>, worker: context, binding: deployment.claimedPlanning.binding, evidence: claimedEvidence,
      commands, steps: deployment.claimedSteps, brain: production.brain }) : undefined;
  // I6c-3 step 3: the claimed planning step activity's runner over these ports (absent bundle: a disabled park).
  const claimed: ClaimedStepRunner | undefined = claimedSteps && ((create, ask, signal) => runClaimedStep(claimedSteps, create, ask, signal));
  return { scope, order, runtime, environmentId: service.environmentId, claimedEvidence, claimedSteps, claimed };
}

// I6d 5b-2A (tgp1b-i6d5b2-ruling.md Q2b–Q5): the production Telegram claimed-only profile. Checked before any connection:
// both claimed bundles complete and the Brain gate's collector key. Nothing here constructs an ordinary activity,
// provider slots or a launcher.
export function claimedReasoningWorkerPorts<B extends ReasoningBrainPorts | undefined>(deployment: ClaimedReasoningWorkerDeployment, brain: B) {
  if (deployment.mode !== 'telegram-claimed') throw new Error('reasoning_worker_mode_required');
  if (typeof deployment.verifyWorker !== 'function') throw new Error('reasoning_worker_port_required:verifyWorker');
  if (typeof deployment.collector?.open !== 'function') throw new Error('reasoning_worker_port_required:collector');
  if (deployment.claimedSteps === undefined) throw new Error('claimed_step_port_required:claimedSteps');
  checkClaimedStepDeployment(deployment.claimedSteps, deployment.claimedPlanning);
  const planning = deployment.claimedPlanning as Partial<ClaimedReasoningWorkerDeployment['claimedPlanning']> | undefined;
  if (typeof planning?.binding !== 'function' || typeof planning.open !== 'function') {
    throw new Error('claimed_step_port_required:claimedPlanning');
  }
  if (brain && typeof brain.routes !== 'function') throw new Error('brain_port_required:routes');
  if (brain && typeof brain.credentials !== 'function') throw new Error('brain_port_required:credentials');
  return { brain, scope: ProductSchema.parse(deployment.scope) };
}
export type ClaimedReasoningWorkerPorts = ReturnType<typeof claimedReasoningWorkerPorts<ReasoningBrainPorts>>;

// Ruling Q3/Q5: the claimed-only profile holds no intake or recovery pool and no ordinary port. The worker's `Commands`
// never creates a Goal (control intake does) and claimed evidence never re-binds a file, so these refuse by name.
export const claimedIntakeRefusal = 'telegram_claimed_intake_refused';
export const claimedRecoveryRefusal = 'telegram_claimed_recovery_refused';
const refusingPool = (code: string) => ({ connect: () => Promise.reject(new Error(code)) }) as unknown as ConnectionPool;
const refuseIntake = (): Promise<never> => Promise.reject(new Error(claimedIntakeRefusal));

// The claimed-only runtime, built from the database before any Temporal connection exists: the worker resolved through
// its signed proof (every resolution re-verifies it), the live caller grant of its own claimed attempts given the same
// TenantContext as its `Commands` (Q4), the shared G8 Brain gate with its collector and durable audit, and the claimed
// step runner. Brain-derived execution assignments fail closed (Q5): a claimed turn records its durable `none` first.
export async function claimedReasoningRuntime(deployment: ClaimedReasoningWorkerDeployment, ports: ClaimedReasoningWorkerPorts,
  pool: ConnectionPool) {
  const { brain, scope } = ports;
  const service = new PrincipalBroker(pool, deployment.journal, deployment.policy, deployment.verifyWorker);
  const context = await service.resolve(deployment.workerCredential, scope);
  if (context.channel !== 'worker' || context.principal.role !== 'service') throw new Error('reasoning_worker_identity_required');
  const broker = service.transactions;
  const credentials = createWorkerCredentialIssuer();
  const principals = new PrincipalBroker(pool, deployment.journal, deployment.policy, credentials.verify);
  const gate = new PolicyGate(principals);
  const attempts = new TelegramPlanningAttempts(broker, context, deployment.claimedPlanning.binding);
  const policy = { gate, grant: attempts.grant };
  const intake = { pool: refusingPool(claimedIntakeRefusal), encryption: { seal: refuseIntake }, resolve: refuseIntake };
  const { commands, evidence } = claimedPlanningComposition({ broker: service, worker: context, policy, intake,
    authority: deployment.commands, ports: deployment.claimedPlanning, denials: claimedDenialSink });
  if (!evidence) throw new Error('claimed_step_port_required:claimedPlanning');
  const order = new GoalOrder(broker, context, scope, commands);
  const assignments: BrainAssignments = () => Promise.resolve(undefined);
  const { brain: gateTurns } = productionBrainComposition({ broker, context, open: deployment.collector.open,
    artifactAccess: { purposes: { read: 'reason', export: 'verify' }, receipt: claimedDenialSink, policy,
      recovery: { pool: refusingPool(claimedRecoveryRefusal), origin: () => Promise.resolve(undefined) } },
    brainPorts: {
      executions: createBrainExecutions({ principals, credentials, assignments,
        workerContext: callerScope => sameScope(context.principal.scope, callerScope) ? context : undefined,
        order: reasoningSegmentOrder(broker, context) }),
      policy: createBrainAuthority({ ...policy, ...(brain.registrations && { registrations: brain.registrations }),
        ...(brain.inventoryDigest && { inventoryDigest: brain.inventoryDigest }) }),
      snapshots: new PostgresBrainSnapshots(broker, context),
      routes: brain.routes, credentials: brain.credentials,
    } });
  const claimedSteps = claimedStepPorts({ broker: service as unknown as PrincipalBroker<unknown>, worker: context,
    binding: deployment.claimedPlanning.binding, evidence, commands, steps: deployment.claimedSteps, brain: gateTurns });
  const claimed: ClaimedStepRunner = (create, ask, signal) => runClaimedStep(claimedSteps, create, ask, signal);
  return { scope, order, environmentId: service.environmentId, claimed, grant: attempts.grant, context };
}

// A denial receipt of the claimed evidence reader or the Brain gate's collector: decision codes only, one JSON line on
// stderr (the worker's supervised log). The denial itself is unchanged: the caller still refuses.
function claimedDenialSink(receipt: DenialReceipt) {
  const { stage, code, requestDigest, attempts, disposition } = receipt;
  process.stderr.write(JSON.stringify({ status: 'denied', receipt: { stage, code, requestDigest, attempts, disposition } }) + '\n');
}
