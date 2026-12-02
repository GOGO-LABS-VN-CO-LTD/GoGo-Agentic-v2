import { verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { Client, Connection } from '@temporalio/client';
import { z } from 'zod';
import { canonicalDigest, canonicalize, planDigest } from '../src/contracts/digests.ts';
import { PlanVersionSchema } from '../src/contracts/domain.ts';
import type { PlanTask, PlanVersion } from '../src/contracts/domain.ts';
import { sandboxPublishArguments } from '../src/contracts/execution.ts';
import { GrantRefSchema, GrantSchema, matchesApprovalResource } from '../src/contracts/expansion.ts';
import type { Grant, Resource } from '../src/contracts/expansion.ts';
import type { TenantContext } from '../src/contracts/identity.ts';
import { decide, OperationSchema } from '../src/contracts/policy.ts';
import type { OperationId } from '../src/contracts/policy.ts';
import { digest, id, samePlan, sameScope, sameSubject, sameTask, timestamp } from '../src/contracts/scope.ts';
import type { PlanPath } from '../src/contracts/scope.ts';
import { workspaceEntry } from '../src/execution/internal/worktrees.ts';
import { assertControlGrant, Commands, loadPlan, readGoalHead } from '../src/persistence/commands.ts';
import type { CommandAuthority, GoalArtifactIntake } from '../src/persistence/commands.ts';
import { goalResource, ingressRequest, operationRegistry } from '../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../src/persistence/ingress-policy.ts';
import { Recovery } from '../src/persistence/journal.ts';
import type { FileDenialJournal } from '../src/persistence/journal.ts';
import { PolicyAdmin, PolicyGate } from '../src/persistence/policy.ts';
import type { PrincipalBroker } from '../src/persistence/principal-broker.ts';
import { scopeKey, withConnection } from '../src/persistence/postgres.ts';
import type { ConnectionPool } from '../src/persistence/postgres.ts';
import { gogoGoal, OwnerReview } from '../src/planning/review-ingress.ts';
import { isDispatchableGoalHead, Scheduler } from '../src/scheduler/claim.ts';
import { GoalIngress } from '../src/temporal/ingress.ts';
import { GoalOrder } from '../src/temporal/store.ts';
import type { OwnerNoticeReceiver } from '../src/temporal/worker.ts';
import type { PilotConfig } from './g5-pilot.ts';

const maxBuilderGrantLifetimeMs = 24 * 60 * 60_000;
const maxOwnerApprovalLifetimeMs = 15 * 60_000;
const ownerApprovalSchema = z.strictObject({ goalId: id, reviewId: z.uuid(), planDigest: digest, expiresAt: timestamp });
const signatureSchema = z.base64url().length(86);

export const pilotDispatchSchema = z.strictObject({
  runId: id, createdAt: timestamp, grantExpiresAt: timestamp, namespace: id, agentId: id,
  approvalCapabilityId: id, repository: z.string().min(1), tenantRoot: z.string().min(1), worktreeRoot: z.string().min(1),
  credentialRef: id, baseSha: z.string().regex(/^[0-9a-f]{40}$/u),
}).refine(({ createdAt, grantExpiresAt }) => {
  const lifetime = Date.parse(grantExpiresAt) - Date.parse(createdAt);
  return lifetime > 0 && lifetime <= maxBuilderGrantLifetimeMs;
}, { path: ['grantExpiresAt'], message: 'Builder grant lifetime must be positive and at most 24 hours' });
export const pilotTarget = {
  repositoryId: 1476144936, installationId: 187497840, owner: 'GOGO-LABS-VN-CO-LTD', repo: 'GoGo-Agentic-v2-sandbox',
} as const;

type DirectGrant = Extract<Grant, { kind: 'direct' }>;
type PlanInputs = Pick<PlanVersion, 'planning' | 'evidence' | 'pinnedModels' | 'skillDigests'>;
type Deployment = {
  grant: IngressPolicy['grant'];
  intake: GoalArtifactIntake;
  authority: Required<Pick<CommandAuthority, 'resolvePlanDigests' | 'reviewExecution'>> & {
    approvalGrant: (path: PlanPath) => Promise<DirectGrant | undefined>;
  };
  planInputs: (context: TenantContext, task: PlanTask) => Promise<PlanInputs>;
  attestPlan: (context: TenantContext, plan: PlanVersion) => Promise<void>;
  notifyWorkflow: OwnerNoticeReceiver;
};

let deployment: Deployment | undefined;

// The commissioned installation supplies policy, critique and notice adapters in a trusted Node preload.
export function configurePilotDispatch(input: Deployment) {
  if (deployment) throw new Error('pilot_dispatch_already_configured');
  deployment = input;
}

export class PilotBlocked extends Error {}
function requirePilot(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new PilotBlocked(reason);
}

async function permitted<T>(reason: string, run: () => Promise<T>): Promise<T> {
  try { return await run(); }
  catch (error) {
    if (error instanceof PilotBlocked) throw error;
    throw new PilotBlocked(reason);
  }
}

export function pilotPlanPath(config: PilotConfig, runId: string): PlanPath {
  const { scope } = config;
  const goalId = 'g5-' + canonicalDigest({ scope, runId });
  return { scope, goalId, planId: goalId + '-plan' };
}

type Identity = {
  broker: Pick<PrincipalBroker<unknown>, 'transactions' | 'head' | 'authority' | 'join' | 'bind' | 'recordDenial' | 'environmentId' | 'policyDigest'>;
  context: TenantContext;
};
type Host = {
  resolve(role: 'owner' | 'worker'): Promise<Identity>;
  control(): Promise<ConnectionPool>;
  recovery: ConnectionPool;
  journal: FileDenialJournal;
  ownerApprovalKey(): Promise<KeyObject>;
};

const commandRead = { purpose: 'command', action: 'read' } as const;
const dispatchRead = { purpose: 'dispatch', action: 'read' } as const;
const executionRead = { purpose: 'execution', action: 'read' } as const;
const grantRef = (grant: Grant) => GrantRefSchema.parse({
  grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch,
});

export async function runPilotDispatch(config: PilotConfig, host: Host,
  [verb, goalId, reviewId, confirmation, expiresAt, signature]: string[]) {
  const settings = config.dispatch;
  requirePilot(settings, 'dispatch_config');
  const path = pilotPlanPath(config, settings.runId);
  const goalPath = { scope: path.scope, goalId: path.goalId };
  requirePilot(verb === 'prepare' || goalId === path.goalId, 'pilot_goal');
  const signedApproval = verb === 'approve' ? await verifyOwnerApproval() : undefined;
  async function verifyOwnerApproval() {
    const claims = ownerApprovalSchema.safeParse({ goalId, reviewId, planDigest: confirmation, expiresAt }).data;
    const encoded = signatureSchema.safeParse(signature).data;
    requirePilot(claims && encoded, 'owner_approval_signature');
    const remaining = Date.parse(claims.expiresAt) - Date.now();
    requirePilot(remaining > 0 && remaining <= maxOwnerApprovalLifetimeMs, 'owner_approval_expiry');
    const key = await host.ownerApprovalKey();
    requirePilot(verify(null, Buffer.from(canonicalize(1, claims)), key, Buffer.from(encoded, 'base64url')), 'owner_approval_signature');
    return claims;
  }
  const needsWorker = verb === 'prepare' || verb === 'await-claim';
  const owner = verb === 'await-claim' ? undefined : await host.resolve('owner');
  const worker = needsWorker ? await host.resolve('worker') : undefined;
  const principal = (owner ?? worker)!;
  const db = principal.broker.transactions;
  const runtime = deployment;
  const membership = async (identity: Identity, purposes: string[], privileges: string[]) =>
    identity.broker.transactions.run(identity.context, { purpose: 'g5-readiness', action: 'read' }, async sql => {
      const facts = await identity.broker.authority(sql, identity.context, await identity.broker.head());
      const missing = [
        ...purposes.filter(value => !facts.membership.purposes.includes(value)).map(value => 'purpose=' + value),
        ...privileges.filter(value => !facts.membership.privileges.some(privilege => privilege === value))
          .map(value => 'privilege=' + value),
      ];
      requirePilot(facts.membership.active && missing.length === 0, identity.context.principal.role + '_authority:' + missing.join(','));
    });
  if (verb === 'revoke') await membership(owner!, ['access-control'], ['command']);
  else if (owner) await membership(owner, verb === 'prepare' ? ['access-control', 'command', 'planning', 'owner-review']
    : ['command', 'owner-review'], ['command', 'goal_read']);
  if (worker) await membership(worker, ['command', 'execution', 'dispatch', 'jobs', ...(verb === 'prepare' ? ['planning'] : [])],
    ['command', 'dispatch', 'jobs']);
  if (owner && worker) requirePilot(owner.context.scopeEpoch === worker.context.scopeEpoch, 'scope_epoch');
  const makeGrant = (action: string, kind: 'agent' | 'repository', resourceId: string): DirectGrant => ({
    version: 1, kind: 'direct', grantId: canonicalDigest({ path, action, kind }),
    revision: 1, revokeEpoch: 0, policyVersion: config.rolePolicy.policyId, grantor: config.identities.owner.subject,
    grantee: config.identities.worker.subject, granteeScope: config.scope, issuedAt: settings.createdAt,
    expiresAt: settings.grantExpiresAt, delegationAllowed: false,
    capability: { version: 1, capabilityId: 'g5-' + action + '-' + kind, purpose: 'execution', action,
      exportAllowed: false, resource: { kind, scope: config.scope, resourceId } },
  });
  const agentGrant = makeGrant('use', 'agent', settings.agentId);
  async function withPilotMutation<T>(run: (admin: PolicyAdmin) => Promise<T>) {
    const mutation = await host.control();
    return withConnection(mutation, async lock => {
      const result = await lock.query('SELECT pg_try_advisory_lock(hashtextextended($1, 245)) AS locked', [path.goalId]);
      requirePilot(result.rows[0]?.locked === true, 'prepare_in_progress');
      try {
        return await run(new PolicyAdmin(owner!.broker, mutation, new Recovery(host.recovery, host.journal)));
      } finally { await lock.query('SELECT pg_advisory_unlock(hashtextextended($1, 245))', [path.goalId]); }
    });
  }
  if (verb === 'revoke') {
    const grants = [agentGrant, makeGrant('dispatch', 'repository', digest.parse(reviewId))];
    return withPilotMutation(async admin => {
      for (const grant of grants) {
        await admin.revoke(owner!.context, { grant: grantRef(grant), resource: grant.capability.resource },
          canonicalDigest({ action: 'revoke', path, grantId: grant.grantId }));
      }
      return { path, revoked: grants.map(grantRef) };
    });
  }
  requirePilot(runtime, 'deployment_adapters');
  const gate = new PolicyGate(principal.broker);
  const ports = {
    grant_lookup: runtime.grant, plan_inputs: runtime.planInputs, plan_critique: runtime.attestPlan,
    plan_authority: runtime.authority?.resolvePlanDigests, approval_authority: runtime.authority?.approvalGrant,
    execution_route: runtime.authority?.reviewExecution, workflow_notice: runtime.notifyWorkflow,
  };
  for (const [name, port] of Object.entries(ports)) requirePilot(typeof port === 'function', name);
  const policy = { gate, grant: runtime.grant };
  const approvalTarget = { path, taskId: null };
  const approvalResource = { ...path, kind: 'approval', taskId: null, resourceId: path.planId } as const;
  async function ownerGrant() {
    const grant = await runtime!.authority.approvalGrant(path);
    requirePilot(grant && sameSubject(grant.grantee, config.identities.owner.subject)
      && sameScope(grant.granteeScope, config.scope) && matchesApprovalResource(grant.capability.resource, path, null)
      && grant.capability.purpose === 'owner-review' && grant.capability.action === 'approve'
      && grant.capability.capabilityId === settings!.approvalCapabilityId, 'approve/owner-review');
    return grant;
  }
  const authority: CommandAuthority = {
    resolvePlanDigests: runtime.authority.resolvePlanDigests,
    reviewExecution: runtime.authority.reviewExecution,
    resolveDecision: () => Promise.reject(new PilotBlocked('owner_review_required')),
    resolveReplan: () => Promise.reject(new PilotBlocked('pilot_replan_requires_new_run')),
    async authorizeReviewDecision(context, callback) {
      requirePilot(context.channel === 'cli' && context.principal.role === 'owner'
        && callback.action === 'approve' && samePlan(callback.path, path) && callback.taskId === null, 'cli_owner_approval');
      requirePilot(signedApproval && callback.callbackId.startsWith(signedApproval.reviewId + '.')
        && callback.planDigest === signedApproval.planDigest, 'owner_approval_signature');
      requirePilot(Date.parse(signedApproval.expiresAt) > Date.now(), 'owner_approval_expiry');
      const grant = await ownerGrant();
      const head = await principal.broker.head();
      return { grants: { version: 1, now: grant.issuedAt, policyVersion: grant.policyVersion, denyWatermark: head.sequence,
        replayedDenyWatermark: head.sequence, grants: [grant], revokedGrantIds: [] },
      authorization: { capability: grant.capability, grant: grantRef(grant) } };
    },
    authorizeAdmission: ownerGrant,
  };

  const file = 'g5-proof.txt';
  const write = { key: path.goalId, baseSha: settings.baseSha, baseRef: 'refs/heads/main', file };
  const workspace = await permitted('sandbox_workspace', () => Promise.resolve(workspaceEntry({
    scope: config.scope, repository: settings.repository, ref: write.baseRef, tenantRoot: settings.tenantRoot,
    worktreeRoot: settings.worktreeRoot, credentialRef: settings.credentialRef, allowedPaths: [file],
  })));
  requirePilot(workspace.baseOid === write.baseSha, 'sandbox_base_moved');
  const repositoryId = workspace.repositoryId;
  const taskPath = { ...path, taskId: 'g5-proof' };
  const repositoryGrant = makeGrant('dispatch', 'repository', repositoryId);
  const builderGrants = [agentGrant, repositoryGrant];
  const actions = builderGrants.map(grant => ({
    capability: grant.capability, grant: grantRef(grant), tool: null,
    argumentsDigest: grant.capability.action === 'dispatch' ? sandboxPublishArguments(write, pilotTarget.repositoryId)
      : canonicalDigest({ write, agentId: settings.agentId }),
  }));
  const info = { path, taskPath, write, repositoryId, target: pilotTarget, builderGrants: builderGrants.map(grantRef) };
  const fields = (kind: string, expectedRevision: number) => {
    const commandId = canonicalDigest({ path, kind });
    return { path: goalPath, expectedRevision, commandId, eventId: commandId, correlationId: commandId };
  };
  const read = (identity: Identity) => db.run(identity.context, commandRead, async sql => {
    const head = await readGoalHead(sql, goalPath, config.environmentId);
    const state = head.plan_id ? await loadPlan(sql, identity.context, goalPath, head) : null;
    return { head, plan: state?.plan };
  });
  const requirePlan = (plan: PlanVersion | undefined) => {
    const task = plan?.tasks[0];
    requirePilot(plan && task && samePlan(plan.path, path) && plan.tasks.length === 1 && sameTask(task.path, taskPath)
      && plan.risk === 'low' && task.risk === 'low' && task.dependencies.length === 0
      && plan.scopeEpoch === principal.context.scopeEpoch
      && plan.approvalCapabilityId === settings.approvalCapabilityId
      && sameSubject(plan.requestedBy, config.identities.worker.subject)
      && !plan.planning.parent && !plan.planning.replan
      && task.repositoryId === repositoryId && task.baseRevision === write.baseSha
      && task.allowedPaths.length === 1 && task.allowedPaths[0] === file
      && canonicalDigest(task.allowedActions) === canonicalDigest(actions)
      && plan.planning.repositories.length === 1
      && plan.planning.repositories[0]?.installationId === String(pilotTarget.installationId), 'pilot_plan_binding');
    return plan;
  };

  const connection = Connection.lazy({ address: config.temporal.frontendAddress, connectTimeout: '4 seconds' });
  const client = new Client({ connection, namespace: settings.namespace });
  const commands = new Commands(db, policy, runtime.intake, authority);
  const ingress = new GoalIngress(db, commands, client, config.environmentId, policy);
  async function control<T>(run: () => Promise<T>) {
    const [{ NativeConnection }, { createGoalWorker }] = await Promise.all([
      import('@temporalio/worker'), import('../src/temporal/worker.ts'),
    ]);
    const native = await permitted('temporal_control', () => NativeConnection.connect({
      address: config.temporal.frontendAddress,
    }));
    try {
      const order = new GoalOrder(db, worker!.context, config.scope, commands);
      const poller = await createGoalWorker({ connection: native, namespace: settings!.namespace, buildId: 'g5-pilot',
        scope: config.scope, environmentId: config.environmentId, order, notifyWorkflow: runtime!.notifyWorkflow });
      return await poller.runUntil(run);
    } finally { await native.close(); }
  }
  async function waitFor<T>(work: () => Promise<T | null>, reason: string) {
    const deadline = Date.now() + 35_000;
    while (Date.now() < deadline) {
      const value = await work();
      if (value !== null) return value;
      await delay(150);
    }
    throw new PilotBlocked(reason);
  }

  async function prepare(builder: Identity, reviewer: Identity) {
    return withPilotMutation(async admin => {
      const check = async (who: Identity, operation: OperationId, resource: Resource, purpose: string) => {
        const request = await ingressRequest(policy, who.context, operation, resource, purpose);
        await permitted(operation, () => db.run(who.context, { purpose, action: 'read' }, sql =>
          gate.checkIn(sql, who.context, request, { kind: 'explain' }, {
            load: () => Promise.resolve({ goalOwner: reviewer.context.principal.subject }),
          })));
      };
      await check(reviewer, 'goal.create', goalResource(goalPath), 'planning');
      await check(reviewer, 'goal.read', goalResource(goalPath), 'owner-review');
      await check(reviewer, 'owner_review.open', approvalResource, 'owner-review');
      await check(reviewer, 'owner_review.respond', approvalResource, 'owner-review');
      await check(builder, 'plan.publish', { scope: path.scope, kind: 'plan', resourceId: path.planId }, 'planning');
      const admit = await ingressRequest(policy, builder.context, 'plan.admit', approvalResource, executionRead.purpose);
      await db.run(builder.context, executionRead, async sql => {
        const facts = await builder.broker.authority(sql, builder.context, await builder.broker.head(),
          OperationSchema.parse(operationRegistry.get(admit.operation)));
        // The registry and role checks must pass. Approval and workflow order are established later.
        requirePilot(decide(builder.context, admit, facts, { kind: 'explain' }).code === 'current_owner_approval_required',
          'plan.admit');
      });
      const grant = await ownerGrant();
      await permitted('approve/owner-review', () => db.run(reviewer.context, commandRead,
        sql => assertControlGrant(sql, grant, approvalTarget)));
      const existing = await read(builder).catch((error: unknown) => {
        if (!(error instanceof Error) || error.message !== 'goal_unavailable') throw error;
        return undefined;
      });
      if (existing?.plan) requirePlan(existing.plan);
      for (const builderGrant of builderGrants) {
        const current = () => db.run(reviewer.context, commandRead, sql => assertControlGrant(sql, builderGrant));
        try { await current(); }
        catch (error) {
          if (!(error instanceof Error && error.message === 'grant_unavailable')) throw error;
          await permitted('grant.issue_root', () => admin.issueRootGrant(reviewer.context, builderGrant, builderGrant.grantId));
          await current();
        }
        await db.run(builder.context, executionRead, async sql => {
          const { capability, grantId, revision, revokeEpoch } = builderGrant;
          const { resource } = capability;
          const { rows } = await sql.query('SELECT body FROM v2.policy_caller_grants($1,$2,$3,$4,$5,$6,$7)', [
            scopeKey(resource.scope), grantId, revision, revokeEpoch, resource.kind, resource.resourceId,
            resource.kind === 'agent' ? 'agent.use' : 'effect.dispatch',
          ]);
          const stored = GrantSchema.safeParse(rows[0]?.body);
          requirePilot(stored.success && canonicalDigest(stored.data) === canonicalDigest(builderGrant), 'builder_grant_mismatch');
        });
      }

      const created = await ingress.submit(reviewer.context, { ...fields('create', 0), kind: 'create_goal',
        goal: { version: 1, path: goalPath, owner: reviewer.context.principal.subject, environmentId: config.environmentId,
          phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Write one G5 proof file', createdAt: settings!.createdAt } });
      let plan = existing?.plan;
      if (!plan) {
        const task: PlanTask = { version: 1, path: taskPath, title: 'Write g5-proof.txt', repositoryId,
          baseRevision: write.baseSha, risk: 'low', dependencies: [], allowedPaths: [file],
          commands: [{ commandId: 'verify-file', argv: ['test', '-s', file] }], evidence: [], allowedActions: actions,
          dod: [{ version: 1, dodId: 'proof-file', assertion: 'The only change is g5-proof.txt with the run ID',
            verificationCheckId: 'verify-file', evidenceRequired: true }] };
        const inputs = await permitted('plan_inputs', () => runtime!.planInputs(builder.context, task));
        const { effectiveConfigDigest, grantSnapshotDigest, budgetPolicyDigest } = await authority.resolvePlanDigests(builder.context, path);
        plan = requirePlan(PlanVersionSchema.parse({ ...inputs, effectiveConfigDigest, grantSnapshotDigest, budgetPolicyDigest,
          version: 1, canonicalizationVersion: 1, path,
          revision: created.event.sequence + 1, scopeEpoch: builder.context.scopeEpoch, requestedBy: builder.context.principal.subject,
          risk: 'low', approvalCapabilityId: settings!.approvalCapabilityId, tasks: [task] }));
        await permitted('plan_critique', () => runtime!.attestPlan(builder.context, plan!));
        await ingress.submit(builder.context, { ...fields('publish', created.event.sequence), kind: 'publish_plan', plan });
      }
      const candidate = requirePlan(plan);
      const ready = async () => {
        const { head } = await read(builder);
        return head.sequence === head.workflow_sequence && (head.workflow_phase === 'awaiting_approval'
          || head.workflow_phase === 'executing') ? true : null;
      };
      if (!await ready()) await control(() => waitFor(ready, 'review_projection_pending'));
      return { ...info, planDigest: planDigest(candidate), scopeEpoch: candidate.scopeEpoch };
    });
  }
  try {
    await permitted('temporal_frontend', () => connection.ensureConnected());
    if (verb === 'prepare') return await prepare(worker!, owner!);

    const plan = requirePlan((await read(principal)).plan);
    const reviews = new OwnerReview(db, ingress, policy);
    if (verb === 'review') {
      const card = await gogoGoal(reviews, owner!.context, ['review', path.goalId]);
      requirePilot('confirmationDigest' in card && card.confirmationDigest === planDigest(plan), 'pilot_review_binding');
      const buttons = card.buttons.map(({ kind, label, optionId }) => ({ kind, label, ...(optionId && { optionId }) }));
      return { ...card, buttons, ...info, planDigest: card.confirmationDigest, scopeEpoch: plan.scopeEpoch, task: plan.tasks[0] };
    }
    if (verb === 'approve') {
      try {
        return await gogoGoal(reviews, owner!.context, ['approve', path.goalId, reviewId!, confirmation!]);
      } catch (error) {
        if (error instanceof Error && ['grant_unavailable', 'grant_invalid_or_expired'].includes(error.message)) {
          throw new PilotBlocked('approve/owner-review');
        }
        throw error;
      }
    }
    const exactDigest = digest.parse(reviewId);
    requirePilot(exactDigest === planDigest(plan) && String(plan.scopeEpoch) === confirmation, 'pilot_queue_binding');
    const queue = { path, planDigest: exactDigest, scopeEpoch: plan.scopeEpoch };
    const context = worker!.context;
    await ingress.wake(context, goalPath);
    const dispatchable = () => db.run(context, dispatchRead, async sql => {
      const head = await readGoalHead(sql, goalPath, config.environmentId);
      requirePilot(head.plan_id === path.planId && head.scope_epoch === queue.scopeEpoch, 'pilot_queue_binding');
      requirePilot(!head.workflow_fenced && !head.recovery_readback, 'workflow_fenced');
      return isDispatchableGoalHead(head, path.planId, queue.scopeEpoch) ? true : null;
    });
    if (!await dispatchable()) await control(() => waitFor(dispatchable, 'ordered_admission_pending'));
    const scheduler = new Scheduler(db, sql => permitted('dispatch/repository', () => assertControlGrant(sql, repositoryGrant)));
    const requestId = canonicalDigest({ queue, taskPath });
    const claim = await scheduler.claim(context, { queues: [queue] }, requestId);
    requirePilot(claim && sameTask(claim.path, taskPath) && claim.planDigest === exactDigest
      && claim.scopeEpoch === queue.scopeEpoch && claim.requestId === requestId, 'scheduler_claim');
    requirePilot(await scheduler.admit(context, claim), 'scheduler_admit');
    return { ...claim, admitted: true };
  } finally { await connection.close(); }
}
