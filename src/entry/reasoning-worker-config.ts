import type { BrainAssignments } from '../brain/executions.ts';
import type { Product } from '../contracts/scope.ts';
import type { ArtifactDecryptor } from '../persistence/brain.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { ClaimedPlanPorts } from '../persistence/telegram-planning-authority.ts';
import type { CredentialVerifier } from '../persistence/policy.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy } from '../persistence/postgres.ts';
import type { ClaimedStepDeployment } from '../reasoning/claimed-step.ts';
import type { createProductionReasoning } from '../reasoning/root.ts';
import type { ReasoningWorkerBrain } from './reasoning-worker-brain.ts';

type ReasoningConfig = Parameters<typeof createProductionReasoning>[0];

// What every reasoning worker deployment supplies: its deployment policy, denial journal, Product, worker identity and
// G8 Brain binding, and (from a Telegram installation) the custody DSN and readiness.
type ReasoningWorkerCommon = {
  policy: DeploymentPolicy;
  journal: DenialAuthority;
  scope: Product;
  workerCredential: string;
  verifyWorker: CredentialVerifier<string>;
  // #576: the real G8 binding (broker and ingress client pins, route pins, inventory pin). Checked at startup.
  brain: ReasoningWorkerBrain;
  commands?: CommandAuthority;
  // I6d 5b-1 (tgp1b-i6d5b-shape.md §2, F-03): set only by an installation that read and validated the DSN from its own
  // protected custody (the Telegram reasoning preload). Present, the entry opens its pool from exactly this value and
  // never from its environment.
  database?: Readonly<{ dsn: string }>;
  // I6d 5b-1 (shape §3 step 3): the installation's readiness on the opened pool, after the F-02 inventory pin check and
  // before the worker resolves its runtime, connects to Temporal or polls. Any refusal keeps the worker down.
  readiness?: (pool: ConnectionPool) => Promise<void>;
};

// A trusted deployment module supplies installation-specific authority, keys, and provider adapters.
// The ordinary (standalone) worker: the reasoning Activity with its launcher, slots, store and every ordinary port.
export type OrdinaryReasoningWorkerDeployment = ReasoningWorkerCommon & {
  mode?: undefined;
  assignments: BrainAssignments;
  grant: IngressPolicy['grant'];
  goalArtifacts: GoalArtifactIntake;
  // TGP-P1b slice B §2: the claimed planning ports; present, the worker's Commands resolve claimed plan bindings live.
  claimedPlanning?: ClaimedPlanPorts;
  // I6c-3 step 2 (tgp1b-step2-decision.md): the claimed step bundle. Absent, the claimed path is off; present, it needs
  // `claimedPlanning` and every member, or the worker refuses at startup (checkClaimedStepDeployment). Values are I6d.
  claimedSteps?: ClaimedStepDeployment;
  reasoning: Omit<ReasoningConfig, 'broker' | 'context' | 'commands' | 'brainPorts' | 'artifactAccess' | 'effectPolicy'> & {
    artifactAccess: Omit<ReasoningConfig['artifactAccess'], 'policy'>;
    effectGrant: IngressPolicy['grant'];
  };
};

// I6d 5b-2A (tgp1b-i6d5b2-ruling.md Q2b–Q5): the production Telegram claimed-only profile, set by the Telegram
// installation. It plans only through the claimed steps: the same G8 Brain gate, collector and durable audit, both claimed
// bundles required, and no ordinary activity, slots or launcher. Its caller grant is the live `plan.publish` resolver of
// the worker's own attempts (Q4); it carries no intake or recovery pool (Q3), no generic effect grant and no ordinary port.
// `collector.open` is the reasoning store key's `open`, for the Brain gate's protected collector.
export type ClaimedReasoningWorkerDeployment = ReasoningWorkerCommon & {
  mode: 'telegram-claimed';
  claimedPlanning: ClaimedPlanPorts;
  claimedSteps: ClaimedStepDeployment;
  collector: Readonly<{ open: ArtifactDecryptor }>;
};

export type ReasoningWorkerDeployment = OrdinaryReasoningWorkerDeployment | ClaimedReasoningWorkerDeployment;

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
