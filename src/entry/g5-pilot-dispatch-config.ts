import { canonicalDigest } from '../contracts/digests.ts';
import { id } from '../contracts/scope.ts';
import type { z } from 'zod';
import type { Approval, PlanVersion } from '../contracts/domain.ts';
import type { Grant } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { ExecutionIsolationSchema, PlanPath, Product } from '../contracts/scope.ts';
import type { ContextCollector } from '../context/collection.ts';
import type { sandboxGitHubReadback } from '../execution/adapter.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../persistence/commands.ts';
import { PilotTurnInProgress } from '../persistence/effects.ts';
import type { EffectsPolicy } from '../persistence/effects.ts';
import type { PlanCandidate } from '../planning/candidates.ts';
import type { PilotCriticNotice } from './g5-pilot-critique.ts';
import type { PilotEnvelope } from './g5-pilot-planning.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { ConnectionBroker, ConnectionPool } from '../persistence/postgres.ts';
import type { CritiqueAuthority, CritiqueDispatch } from '../planning/critique.ts';
import type { OwnerNoticeReceiver } from '../temporal/worker.ts';
import type { G5Manifest, G5WorkerClaims } from './g5-attempt-contracts.ts';

type DirectGrant = Extract<Grant, { kind: 'direct' }>;
export type PilotPlanRequest = {
  envelope: PilotEnvelope;
  revision: number;
  signal: AbortSignal;
  workflowFence: (goal: string, lineage: string, sequence: number, token: string) => Promise<boolean>;
  successor?: PlanVersion;
};
export type PilotProfile = 'two-task';

export function pilotTaskGraph(profile?: PilotProfile) {
  const a = { taskId: 'g5-proof', dependencies: [] as string[] };
  return profile === 'two-task' ? [a, { taskId: 'g5-proof-b', dependencies: [a.taskId] }] : [a];
}

export function matchesPilotLeaseEpoch(initial: number, epoch: number, task: { dependencies: readonly string[] }) {
  return task.dependencies.length ? epoch > initial : epoch === initial;
}

export function pilotWriteKey(path: PlanPath, taskId: string) {
  return taskId === 'g5-proof' ? path.goalId : canonicalDigest({ path, taskId });
}

export type PilotBrief = Readonly<{ runId: string; content: string; baseSha: string; repositoryId: string;
  file: 'g5-proof.txt'; profile?: PilotProfile; createdAt: string; expiresAt: string; owner: TenantContext['principal']['subject'] }>;

export type PilotAttemptPorts = {
  provision?: (isolation: z.infer<typeof ExecutionIsolationSchema>) => Promise<void>;
  sign?: (claims: Readonly<G5WorkerClaims>, manifest: G5Manifest) => Promise<string>;
  readRemote?: ReturnType<typeof sandboxGitHubReadback>;
};

type PilotAuthorities = {
  grant: IngressPolicy['grant'];
  intake: GoalArtifactIntake;
  authority: Required<Pick<CommandAuthority, 'resolvePlanDigests' | 'reviewExecution'>>
    & Pick<CommandAuthority, 'reviewExecutionAtDecision' | 'resolveRenewalDigests'> & {
    approvalGrant: (path: PlanPath) => Promise<DirectGrant | undefined>;
  } & Partial<Pick<CommandAuthority, 'resolveReplan' | 'readReplanEvidence' | 'validateReplanEvidence'
    | 'readReplanCompletions' | 'readReplanCompletionProof' | 'reconcileAdmission'>>;
  planCandidate: (context: TenantContext, request: PilotPlanRequest) => Promise<PlanCandidate>;
  validateCandidate: (context: TenantContext, request: PilotPlanRequest, candidate: PlanCandidate) => Promise<void>;
};

export type PilotDispatchPorts = PilotAuthorities & {
  successorPlan?(path: PlanPath): PlanVersion | undefined;
  beforePublish?: (request: PilotPlanRequest) => Promise<void>;
  attestPlan: (context: TenantContext, candidate: PlanCandidate, request: PilotPlanRequest) => Promise<void>;
  notifyWorkflow: OwnerNoticeReceiver;
  attempt?: PilotAttemptPorts;
};

export type PilotPlanningServices = Pick<PilotAuthorities, 'intake' | 'planCandidate' | 'validateCandidate'> & {
  authority: Omit<PilotAuthorities['authority'], 'approvalGrant'>;
  beforePublish?: (request: PilotPlanRequest) => Promise<void>;
  critique?: {
    collector: Pick<ContextCollector, 'use'>;
    dispatch?: CritiqueDispatch;
    authority(context: TenantContext, candidate: PlanCandidate, request: PilotPlanRequest): Promise<CritiqueAuthority>;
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
  planning: Omit<PilotPlanningHost, 'grant' | 'plannerGrants' | 'approvalCurrent' | 'scope' | 'environmentId' | 'plan'> & {
    approvalCurrent(approval: Approval, grant: DirectGrant): Promise<boolean>;
  };
  issuerSignature: NonNullable<PilotAttemptPorts['sign']>;
};

export type PilotExecutionRoute = {
  environmentId: string;
  path: PlanPath;
  planDigest: string;
  scopeEpoch: number;
  taskId: string;
  daemonId: string;
  busy: boolean;
};

export type PilotPlanningHost = Pick<PilotDispatchHost, 'scope' | 'environmentId' | 'plan'> & {
  brief: PilotBrief;
  builderGrants: readonly DirectGrant[];
  plannerGrants: Readonly<Record<'effect.preplan_read' | 'evidence.read' | 'evidence.export', DirectGrant | undefined>>
    & Readonly<{ critic?: DirectGrant | undefined }>;
  custody?: Pick<PilotCustodyHost, 'tenantRoot' | 'worktreeRoot' | 'repository'> & {
    provision(): Promise<ConnectionPool>;
    notify(notice: PilotCriticNotice): Promise<void>;
  };
  briefCurrent(): Promise<boolean>;
  successorCurrent?(plan: PlanVersion): Promise<boolean>;
  successorPlan?(path: PlanPath): PlanVersion | undefined;
  grant: IngressPolicy['grant'];
  approvalCurrent(approval: Approval): Promise<boolean>;
  criticReadback?: () => Promise<Pick<ConnectionBroker, 'run'>>;
  readExecutionRoute?(plan: PlanVersion): Promise<PilotExecutionRoute | undefined>;
  principal(context: TenantContext): { broker: Pick<ConnectionBroker, 'run'>; gate: EffectsPolicy['gate'] & IngressPolicy['gate'] };
};

export class PilotBlocked extends Error {}
export function requirePilot(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new PilotBlocked(reason);
}

// Preserve the deployed host convention. Other valid run IDs use a disjoint, bounded namespace.
export function pilotPlanningWindow(runId: string | undefined, ...assertions: (string | undefined)[]) {
  requirePilot(runId !== undefined && id.safeParse(runId).success, 'pilot_window_binding');
  const window = runId.startsWith('pilot-') ? 'w-' + runId.slice(6) : 'run-' + canonicalDigest(runId);
  requirePilot(assertions.every(value => value === undefined || value === window), 'pilot_window_binding');
  return window;
}

export function assertPilotWindowHint(runId: string | undefined, ...hints: (string | undefined)[]) {
  const root = pilotPlanningWindow(runId);
  requirePilot(hints.every(value => value === undefined || value === root || value === 'g5-pilot'
    || /^bw-[a-f0-9]{64}$/u.test(value)), 'pilot_window_binding');
}

export async function permitted<T>(reason: string, run: () => Promise<T>): Promise<T> {
  try { return await run(); }
  catch (error) {
    if (error instanceof PilotBlocked || error instanceof PilotTurnInProgress) throw error;
    throw new PilotBlocked(reason, { cause: error });
  }
}

export const pilotTarget = {
  repositoryId: 1476144936, installationId: 187497840, owner: 'GOGO-LABS-VN-CO-LTD', repo: 'GoGo-Agentic-v2-sandbox',
} as const;

type Deployment = {
  dispatch(host: PilotDispatchHost): Promise<PilotDispatchPorts>;
  cancelGrant(host: PilotCustodyHost): Promise<IngressPolicy['grant']>;
  relayNotices?: (host: PilotCustodyHost, broker: Pick<ConnectionBroker, 'run'>, context: TenantContext) => Promise<number>;
};
let deployment: PilotDispatchPorts | Deployment | undefined;
let planning: ((host: PilotPlanningHost) => Promise<PilotPlanningServices>) | undefined;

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

export async function pilotPlanningServices(host: PilotPlanningHost) {
  requirePilot(planning, 'planning_services');
  return permitted('planning_services', () => planning!(host));
}
