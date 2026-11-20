import type { EffectAuthority, DecisionAuthority, PlanAuthority } from '../../src/contracts/admission.ts';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import type { ActionIntent, ApprovedAction, Callback, DoD, PlanTask, PlanVersion } from '../../src/contracts/domain.ts';
import type { Capability, Grant, GrantRef, ToolManifest } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { GrantAuthority, VerifiedSession } from '../../src/contracts/identity.ts';
import type { Scope, Subject } from '../../src/contracts/scope.ts';

export const start = '2026-01-01T00:00:00Z';
export const now = '2026-01-02T00:00:00Z';
export const end = '2026-01-03T00:00:00Z';
export const hash = 'a'.repeat(64);
export const organization = { version: 1, kind: 'organization', organizationId: 'gogo-labs' } as const;
export const workspace = { ...organization, workspaceId: 'engineering' };
export const gogo = { ...workspace, productId: 'gogo' };
export const productB = { ...organization, workspaceId: 'workspace-b', productId: 'product-b' };
export const personal = { version: 1, kind: 'personal_domain', personalDomainId: 'owner-private' } as const;
export const owner = { actorId: 'human-1', principalId: 'gogo-owner' };
export const worker = { actorId: 'worker-1', principalId: 'gogo-builder' };
export const reviewer = { actorId: 'worker-2', principalId: 'gogo-reviewer' };
export const model = { provider: 'codex', model: 'astra-fixture', family: 'gpt' };
export const critic = { provider: 'claude', model: 'fable-fixture', family: 'claude' };
export const evidence = { evidenceId: 'evidence-1', revision: 2, digest: hash };
export const planPath = { scope: gogo, goalId: 'goal-1', planId: 'plan-1' };
export const taskPath = { ...planPath, taskId: 'task-1' };
export const run = { ...taskPath, executionRunId: 'run-1' };
export const isolation = {
  version: 1, scope: gogo, queueId: 'gogo-queue', credentialId: 'gogo-credential',
  repositoryId: 'example-repo', worktreeId: 'tree-1', leaseId: 'lease-1',
} as const;
export const epoch = 3;
export const authRevision = 5;
export const args = { path: 'src/a.ts', ref: 'revision-a' };
export const capability: Capability = {
  version: 1, capabilityId: 'tool-review', action: 'read', purpose: 'verify',
  resource: { scope: gogo, kind: 'tool', resourceId: 'check-tool' }, exportAllowed: false,
};
export const ownerCapability = {
  version: 1, capabilityId: 'owner-decide', action: 'approve', purpose: 'owner-review',
  resource: { ...planPath, kind: 'approval', resourceId: planPath.planId, taskId: null }, exportAllowed: false,
} satisfies Capability;
export function session(subject: Subject, scope: Scope, role: VerifiedSession['selectedPrincipal']['role']): VerifiedSession {
  return { version: 1, channel: 'cli', authenticatedActorId: subject.actorId,
    selectedPrincipal: { version: 1, subject, scope, role }, boundScope: scope, scopeEpoch: epoch, sessionId: 'session-1' };
}

const verified = new Map([
  ['owner', session(owner, gogo, 'owner')],
  ['worker', session(worker, gogo, 'service')],
  ['reviewer', session(reviewer, gogo, 'specialist')],
  ['b', session({ ...owner, principalId: 'b-owner' }, productB, 'owner')],
  ['company', session({ ...owner, principalId: 'company-admin' }, organization, 'admin')],
  ['personal', session({ ...owner, principalId: 'personal-owner' }, personal, 'owner')],
]);
export const authenticate = createTrustedAdapter((token: string) => verified.get(token));

export const tool: ToolManifest = {
  version: 1, manifestId: 'check-tool', manifestVersion: 'tool-v1', workspace: gogo, enabled: true, capability,
  destination: 'example-repo', argumentSchemaVersion: 'args-v1', approvalClass: 'owner_approval',
  rateScopeId: 'gogo-rate', budgetScopeId: 'gogo-budget', secretRef: '/fixture/tool',
};

export function grantRef(grantId: string): GrantRef {
  return { grantId, revision: 2, revokeEpoch: 4 };
}

export function grant(grantee: Subject, permitted: Capability, grantId: string, scope: Scope = gogo): Grant {
  return {
    version: 1, kind: 'direct', ...grantRef(grantId), grantor: owner, grantee, granteeScope: scope,
    capability: permitted, issuedAt: start, expiresAt: end, policyVersion: 'policy-1', delegationAllowed: false,
  };
}

export const ownerGrant = grant(owner, ownerCapability, 'owner-grant');
export const workerGrant = { ...grant(worker, capability, 'worker-grant'), delegationAllowed: true };
export function grantAuthority(grants: Grant[] = [ownerGrant, workerGrant]): GrantAuthority {
  return { version: 1, now, policyVersion: 'policy-1', denyWatermark: 4, replayedDenyWatermark: 4, grants, revokedGrantIds: [] };
}

export const approvedAction: ApprovedAction = {
  capability, grant: grantRef(workerGrant.grantId), argumentsDigest: canonicalDigest(args),
  tool: { manifestId: tool.manifestId, manifestVersion: tool.manifestVersion, manifestHash: canonicalDigest(tool),
    destination: tool.destination, argumentSchemaVersion: tool.argumentSchemaVersion },
};
export const dod: DoD = { version: 1, dodId: 'dod-1', assertion: 'Tests pass', verificationCheckId: 'test', evidenceRequired: true };
export const task: PlanTask = {
  version: 1, path: taskPath, title: 'Verify example change', repositoryId: isolation.repositoryId,
  baseRevision: 'revision-a', risk: 'low', dependencies: [], allowedPaths: ['src/'],
  commands: [{ commandId: 'verify', argv: ['npm', 'test'] }], dod: [dod], allowedActions: [approvedAction], evidence: [evidence],
};
export function planningMetadata(plan: Pick<PlanVersion, 'requestedBy' | 'tasks' | 'evidence'>,
  environmentId = 'fixture', servedModel = model): NonNullable<PlanVersion['planning']> {
  return {
    parent: null, author: { subject: plan.requestedBy, servedModel },
    interpretation: 'Verify the planned change', estimate: { minutes: 5, costMicrodollars: 0 }, runtimeDigestVersion: 2,
    assumptions: [], ownerQuestions: [], riskNotes: [],
    provenance: plan.evidence.map(ref => ({ ref, provenanceDigest: canonicalDigest({ source: 'fixture', ref }),
      kind: 'input', collectedAt: start, freshUntil: '2999-01-01T00:00:00Z' })),
    repositories: [...new Set(plan.tasks.map(task => task.repositoryId))].map(repositoryId =>
      ({ repositoryId, installationId: 'fixture-install' })),
    rollback: 'Restore the prior revision',
    checks: plan.tasks.map(task => ({ taskId: task.path.taskId, bindings: task.dod.map(dod => ({
      dodId: dod.dodId, commandId: task.commands[0]!.commandId, owner: plan.requestedBy, environmentId, acceptance: [],
    })) })),
    contracts: [], alternatives: [],
  };
}

export function planAuthority(tasks: PlanTask[] = [task]): PlanAuthority {
  const plan: PlanVersion = {
    version: 1, canonicalizationVersion: 1, path: planPath, revision: 1, scopeEpoch: epoch, requestedBy: owner,
    approvalCapabilityId: ownerCapability.capabilityId, effectiveConfigDigest: hash, grantSnapshotDigest: hash,
    budgetPolicyDigest: hash, risk: 'low', pinnedModels: [model, critic], skillDigests: [hash], tasks, evidence: [evidence],
    planning: planningMetadata({ requestedBy: owner, tasks, evidence: [evidence] }),
  };
  return {
    version: 1, plan, owner, membershipEpoch: epoch, scopeEpoch: epoch, revision: authRevision,
    effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
    budgetPolicyDigest: plan.budgetPolicyDigest,
  };
}
export function callback(live: PlanAuthority, actor: Subject = owner): Callback {
  return { version: 1, callbackId: 'callback-1', path: live.plan.path, taskId: null, executionRunId: null, subject: actor,
    sessionId: 'session-1', expiresAt: end,
    action: 'approve', planDigest: planDigest(live.plan), scopeEpoch: live.scopeEpoch, expectedRevision: live.revision };
}
export function decisionAuthority(live: PlanAuthority, expected = callback(live)): DecisionAuthority {
  return { version: 1, live, expected, grants: grantAuthority(),
    authorization: { capability: ownerCapability, grant: grantRef(ownerGrant.grantId) },
    approvalId: 'approval-1', commandId: 'command-1' };
}
export function effectAuthority(live: PlanAuthority, approval: EffectAuthority['approval']): EffectAuthority {
  const recordedIntent: ActionIntent = {
    version: 1, path: run, logicalActionId: 'action-1', fixRoundId: 'fix-1', subject: worker,
    approvedAction, planDigest: planDigest(live.plan), scopeEpoch: epoch, expectedRevision: authRevision,
    correlationId: 'correlation-1', state: 'recorded', remoteObservation: null,
  };
  return {
    version: 1, live, grants: grantAuthority(), approval, taskApproval: null, currentRisk: 'low', recordedIntent, admissionOpen: true,
    budgetReserved: true, currentRepositoryRevision: task.baseRevision, registeredTool: tool, isolation,
    execution: { version: 1, path: run, agentId: 'agent-1', planDigest: recordedIntent.planDigest,
      scopeEpoch: epoch, leaseEpoch: 2, state: 'running', sessionId: 'session-1', isolation,
      invocationId: 'invocation-1', fixRoundId: 'fix-1', requestedModel: model, servedModel: model },
    lease: { version: 1, path: run, leaseId: isolation.leaseId, holder: worker, worktreeId: isolation.worktreeId,
      epoch: 2, scopeEpoch: epoch, state: 'held', acquiredAt: start, expiresAt: end },
  };
}
export function seeded(seed: number) {
  let current = seed;
  return () => {
    current = (Math.imul(current, 1664525) + 1013904223) >>> 0;
    return current;
  };
}
