import type { BrainAssignments } from '../brain/executions.ts';
import type { Product } from '../contracts/scope.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { ClaimedPlanPorts } from '../persistence/telegram-planning-authority.ts';
import type { CredentialVerifier } from '../persistence/policy.ts';
import type { DenialAuthority, DeploymentPolicy } from '../persistence/postgres.ts';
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
  reasoning: Omit<ReasoningConfig, 'broker' | 'context' | 'commands' | 'brainPorts' | 'artifactAccess' | 'effectPolicy'> & {
    artifactAccess: Omit<ReasoningConfig['artifactAccess'], 'policy'>;
    effectGrant: IngressPolicy['grant'];
  };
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
