import type { z } from 'zod';
import type { PlanTask, PlanVersion } from '../contracts/domain.ts';
import type { Grant } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { ExecutionIsolationSchema, PlanPath, Product } from '../contracts/scope.ts';
import type { ContextCollector } from '../context/collection.ts';
import type { sandboxGitHubReadback } from '../execution/adapter.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { ConnectionBroker, ConnectionPool } from '../persistence/postgres.ts';
import type { CritiqueAuthority, CritiqueDispatch } from '../planning/critique.ts';
import type { OwnerNoticeReceiver } from '../temporal/worker.ts';
import type { G5Manifest, G5WorkerClaims } from './g5-attempt-contracts.ts';

type DirectGrant = Extract<Grant, { kind: 'direct' }>;
type PlanInputs = Pick<PlanVersion, 'planning' | 'evidence' | 'pinnedModels' | 'skillDigests'>;

export type PilotAttemptPorts = {
  provision?: (isolation: z.infer<typeof ExecutionIsolationSchema>) => Promise<void>;
  sign?: (claims: Readonly<G5WorkerClaims>, manifest: G5Manifest) => Promise<string>;
  readRemote?: ReturnType<typeof sandboxGitHubReadback>;
};

type PilotAuthorities = {
  grant: IngressPolicy['grant'];
  intake: GoalArtifactIntake;
  authority: Required<Pick<CommandAuthority, 'resolvePlanDigests' | 'reviewExecution'>> & {
    approvalGrant: (path: PlanPath) => Promise<DirectGrant | undefined>;
  };
  planInputs: (context: TenantContext, task: PlanTask) => Promise<PlanInputs>;
};

export type PilotDispatchPorts = PilotAuthorities & {
  attestPlan: (context: TenantContext, plan: PlanVersion) => Promise<void>;
  notifyWorkflow: OwnerNoticeReceiver;
  attempt?: PilotAttemptPorts;
};

export type PilotPlanningServices = Pick<PilotAuthorities, 'intake' | 'planInputs'> & {
  authority: Omit<PilotAuthorities['authority'], 'approvalGrant'>;
  critique: {
    collector: Pick<ContextCollector, 'use'>;
    dispatch: CritiqueDispatch;
    authority(context: TenantContext, plan: PlanVersion): Promise<CritiqueAuthority>;
  };
};

export type PilotCustodyHost = {
  environmentId: string;
  policyDigest: string;
  repository: string;
  tenantRoot: string;
  worktreeRoot: string;
  plan: PlanPath;
};

export type PilotDispatchHost = PilotCustodyHost & {
  scope: Product;
  observer: ConnectionPool;
  provision(): Promise<ConnectionPool>;
  critiqueLedger(): Promise<{ reader: Pick<ConnectionBroker, 'run'>; writer: Pick<ConnectionBroker, 'run'> }>;
  issuerSignature: NonNullable<PilotAttemptPorts['sign']>;
};

export class PilotBlocked extends Error {}
export function requirePilot(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new PilotBlocked(reason);
}

export async function permitted<T>(reason: string, run: () => Promise<T>): Promise<T> {
  try { return await run(); }
  catch (error) {
    if (error instanceof PilotBlocked) throw error;
    throw new PilotBlocked(reason);
  }
}

export const pilotTarget = {
  repositoryId: 1476144936, installationId: 187497840, owner: 'GOGO-LABS-VN-CO-LTD', repo: 'GoGo-Agentic-v2-sandbox',
} as const;

type Deployment = {
  dispatch(host: PilotDispatchHost): Promise<PilotDispatchPorts>;
  cancelGrant(host: PilotCustodyHost): Promise<IngressPolicy['grant']>;
};
let deployment: PilotDispatchPorts | Deployment | undefined;
let planning: ((host: Pick<PilotDispatchHost, 'scope' | 'environmentId' | 'plan'>) => Promise<PilotPlanningServices>) | undefined;

export function configurePilotDispatch(input: PilotDispatchPorts | Deployment) {
  if (deployment) throw new Error('pilot_dispatch_already_configured');
  deployment = input;
}

export function pilotDispatchBinding() {
  return deployment;
}

export function configurePilotPlanning(input: NonNullable<typeof planning>) {
  if (planning) throw new Error('pilot_planning_already_configured');
  planning = input;
}

export async function pilotPlanningServices({ scope, environmentId, plan }: PilotDispatchHost) {
  requirePilot(planning, 'planning_services');
  return permitted('planning_services', () => planning!({ scope, environmentId, plan }));
}
