import type { BrainAssignments } from '../brain/executions.ts';
import type { Product } from '../contracts/scope.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { ClaimedPlanPorts } from '../persistence/telegram-planning-authority.ts';
import type { CredentialVerifier } from '../persistence/policy.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy } from '../persistence/postgres.ts';
import type { ClaimedStepDeployment } from '../reasoning/claimed-step.ts';
import type { createProductionReasoning } from '../reasoning/root.ts';
import type { ReasoningWorkerBrain } from './reasoning-worker-brain.ts';

type ReasoningConfig = Parameters<typeof createProductionReasoning>[0];

// A trusted deployment module supplies installation-specific authority, keys, and provider adapters.
export type ReasoningWorkerDeployment = {
  policy: DeploymentPolicy;
  journal: DenialAuthority;
  scope: Product;
  workerCredential: string;
  verifyWorker: CredentialVerifier<string>;
  assignments: BrainAssignments;
  // #576: the real G8 binding (broker and ingress client pins, route pins, inventory pin). Checked at startup.
  brain: ReasoningWorkerBrain;
  grant: IngressPolicy['grant'];
  goalArtifacts: GoalArtifactIntake;
  commands?: CommandAuthority;
  // TGP-P1b slice B §2: the claimed planning ports; present, the worker's Commands resolve claimed plan bindings live.
  claimedPlanning?: ClaimedPlanPorts;
  // I6c-3 step 2 (tgp1b-step2-decision.md): the claimed step bundle. Absent, the claimed path is off; present, it needs
  // `claimedPlanning` and every member, or the worker refuses at startup (checkClaimedStepDeployment). Values are I6d.
  claimedSteps?: ClaimedStepDeployment;
  reasoning: Omit<ReasoningConfig, 'broker' | 'context' | 'commands' | 'brainPorts' | 'artifactAccess' | 'effectPolicy'> & {
    artifactAccess: Omit<ReasoningConfig['artifactAccess'], 'policy'>;
    effectGrant: IngressPolicy['grant'];
  };
  // I6d 5b-1 (tgp1b-i6d5b-shape.md §2, F-03): set only by an installation that read and validated the DSN from its own
  // protected custody (the Telegram reasoning preload). Present, the entry opens its pool from exactly this value and
  // never from its environment.
  database?: Readonly<{ dsn: string }>;
  // I6d 5b-1 (shape §3 step 3): the installation's readiness on the opened pool, after the F-02 inventory pin check and
  // before the worker resolves its runtime, connects to Temporal or polls. Any refusal keeps the worker down.
  readiness?: (pool: ConnectionPool) => Promise<void>;
};

let binding: ReasoningWorkerDeployment | undefined;

// Called by the installation's Node preload before the worker entry evaluates.
export function configureReasoningWorker(deployment: ReasoningWorkerDeployment): void {
  if (binding) throw new Error('reasoning_worker_deployment_already_configured');
  binding = deployment;
}

export function reasoningWorkerDeployment(): ReasoningWorkerDeployment {
  if (!binding) throw new Error('reasoning_worker_config_required:deployment');
  return binding;
}
