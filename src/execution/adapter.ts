import { AttemptCancelled, attemptCancellation, schedulerStopAttestor } from './internal/attempt-cancellation.ts';
import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { ApprovalSchema } from '../contracts/domain.ts';
import { ExecutionRequestSchema, sandboxPublishArguments } from '../contracts/execution.ts';
import type { ExecutionRequest, StopResult } from '../contracts/execution.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, id, sameScope, sameSubject, SubjectSchema } from '../contracts/scope.ts';
import { loadPlan, readGoalHead, workflowKey } from '../persistence/commands.ts';
import { PolicyDenied, PolicyGate, PolicyProofDenied, PrincipalBroker } from '../persistence/policy.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy, Sql } from '../persistence/postgres.ts';
import { dockerClient, DockerLauncher } from '../launcher/docker.ts';
import { ProviderSlots } from '../launcher/slots.ts';
import { g5CodexArgs } from '../reasoning/routes.ts';
import { isDispatchableGoalHead, taskReady } from '../scheduler/claim.ts';
import { g5EffectiveBase } from '../persistence/replan.ts';
import type { ExecutionOutcome } from './index.ts';
import { withEntryStage, withEntryStageSync } from './internal/entry-diagnostic.ts';
import { builderUsage, BuilderUsageBindingSchema } from './internal/builder-usage.ts';
import { ExecutionInventory, type BuilderDiagnostic, type InventoryRecord } from './internal/inventory.ts';
import { sandboxGitHub } from './internal/github-publish.ts';
import type { InstallationTokens } from './internal/github-publish.ts';
import { installLegacyObservation, readLegacyProofInput } from './internal/legacy-publish-absence.ts';
import { ProcessLifecycle } from './internal/process-lifecycle.ts';
import type { LifecycleConfig } from './internal/process-lifecycle.ts';
import { approvedPublishInput, SandboxPublisher } from './internal/publisher.ts';
import type { PublishConnection, PublishTarget } from './internal/publisher.ts';
import { InventoryStopAuthority, SavedWorkStore } from './internal/saved-work.ts';
import { WorkspaceLeaseCoordinator } from './internal/workspace-leases.ts';
import { assertCleanWorktree, inspectRepository, TrustedWorkspaceRegistry, WorkspaceBindingSchema, worktreeGitLink } from './internal/worktrees.ts';
import type { WorkspaceManifestEntry } from './internal/worktrees.ts';
import { denyExecutionPolicy, withAdmission, WorkflowProjectionLag } from './policy.ts';
import type { Admission, ExecutionPolicyPort } from './policy.ts';

type Binding = Readonly<{ submitExecution: (input: unknown) => Promise<ExecutionOutcome> }>;

function bindSubmit({ policy, execute }: {
  policy: ExecutionPolicyPort; execute: (admission: Admission) => Promise<ExecutionOutcome>;
}): Binding {
  return Object.freeze({ async submitExecution(input: unknown): Promise<ExecutionOutcome> {
    const parsed = ExecutionRequestSchema.safeParse(input);
    if (!parsed.success) return { status: 'rejected', reason: 'invalid_request' };
    const decision = await policy.authorize(parsed.data, execute);
    if (decision.admitted) return decision.value;
    return decision.reason === 'workflow_projection_lag'
      ? { status: 'blocked', reason: decision.reason }
      : { status: 'denied', reason: decision.reason };
  } });
}

const denied = bindSubmit({ policy: denyExecutionPolicy, execute: () => Promise.reject(new Error('execution_effect_unreachable')) });
let binding = denied;

export function executionBinding(): Binding { return binding; }

export type ExecutionDeployment = {
  pool: ConnectionPool;
  policy: DeploymentPolicy;
  journal: DenialAuthority;
  credentials: { externalId: string; sessionId: string };
  verify: ConstructorParameters<typeof PrincipalBroker<ExecutionDeployment['credentials']>>[3];
  subject: z.infer<typeof SubjectSchema>;
  request: ExecutionRequest;
  workspace: WorkspaceManifestEntry;
  queueId: string;
  agentId: string;
  agentGrant: z.infer<typeof GrantRefSchema>;
  approvalGrantPolicyVersion: string;
  usageBinding?: z.infer<typeof BuilderUsageBindingSchema>;
  prompt: string;
  timeoutMs: number;
  inventoryRoot: string;
  artifactRoot: string;
  ledgerPath: string;
  stopAuthorityKey?: Uint8Array;
  target: PublishTarget;
  connect: PublishConnection;
  createLifecycle(inventory: ExecutionInventory): Pick<ProcessLifecycle, 'start' | 'supervise' | 'reconcileFinished'>
    & Partial<Pick<ProcessLifecycle, 'reconcileCancelled'>>;
};

// The trusted deployment preload calls this with a pinned image, a dedicated daemon and a
// narrowly installed App. No transport or runtime selector is accepted from submitExecution.
export function configureSandboxExecution(deployment: Omit<ExecutionDeployment, 'createLifecycle' | 'connect'> & {
  runtime: Omit<LifecycleConfig, 'workspaceLauncher'>;
  docker: { binary: string; socket: string };
  launcher: ConstructorParameters<typeof DockerLauncher>[1];
  slotPath: string;
  github: InstallationTokens;
}): void {
  const { runtime, github, launcher, ...execution } = deployment;
  const credential = launcher.g5Credential;
  if (!credential || credential.tenant !== canonicalDigest(deployment.request.path.scope)
      || credential.credentialRef !== deployment.workspace.credentialRef || process.getuid?.() !== 502
      || process.platform === 'darwin' && !runtime.processProbe
      || launcher.daemonId !== runtime.daemonId || launcher.image !== runtime.image) {
    throw new Error('execution_runtime_binding_required');
  }
  const docker = dockerClient(deployment.docker.binary, deployment.docker.socket);
  let launcherRuntime: DockerLauncher | undefined;
  const getLauncher = () => launcherRuntime ??= new DockerLauncher(docker, launcher);
  configureExecution({ ...execution, connect: sandboxGitHub(github),
    createLifecycle: inventory => new ProcessLifecycle(docker, new ProviderSlots(deployment.slotPath), inventory, {
      ...runtime, workspaceLauncher: {
        stageG5: async (...args) => getLauncher().stageG5(...args),
        verifyG5Container: async expected => getLauncher().verifyG5Container(expected),
        recoverG5Credentials: async nonce => getLauncher().recoverG5Credentials(nonce),
      },
    }) });
}

export function configureExecution(deployment: ExecutionDeployment): void {
  if (binding !== denied) throw new Error('execution_binding_already_configured');
  binding = createExecutionBinding(deployment);
}

export function createExecutionBinding(deployment: ExecutionDeployment): Binding {
  const expected = ExecutionRequestSchema.parse(deployment.request);
  const write = expected.write;
  const entry = deployment.workspace;
  if (expected.operation !== 'start' || expected.provider !== 'codex' || expected.role !== 'builder' || !write
      || write.baseSha !== entry.baseOid || write.baseRef !== entry.canonicalRef || expected.repositoryId !== entry.repositoryId
      || entry.allowedPaths.length !== 1 || entry.allowedPaths[0] !== write.file
      || entry.allowedPathsDigest !== canonicalDigest([write.file]) || !sameScope(expected.path.scope, entry.scope)
      || expected.worktreeId !== entry.worktreeId) throw new Error('execution_deployment_invalid');
  const target = z.strictObject({ repositoryId: z.int().positive(), installationId: z.int().positive(),
    owner: z.string().regex(/^[A-Za-z0-9-]+$/u), repo: z.string().regex(/^[A-Za-z0-9_.-]+$/u) }).parse(deployment.target);
  const credentials = { ...deployment.credentials };
  const subject = SubjectSchema.parse(deployment.subject);
  const agentGrant = GrantRefSchema.parse(deployment.agentGrant);
  const agentId = id.parse(deployment.agentId);
  const grantPolicyVersion = id.parse(deployment.approvalGrantPolicyVersion);
  const argv = g5CodexArgs(deployment.prompt);
  const requested = { provider: 'codex', model: argv[argv.indexOf('--model') + 1]!, family: 'gpt' } as const;
  const usageBinding = BuilderUsageBindingSchema.optional().parse(deployment.usageBinding);
  const timeoutMs = z.int().min(1_000).max(3_600_000).parse(deployment.timeoutMs);
  const principals = new PrincipalBroker(deployment.pool, deployment.journal, deployment.policy, deployment.verify);
  const gate = new PolicyGate(principals);
  const registry = new TrustedWorkspaceRegistry([entry]);
  const bound = WorkspaceBindingSchema.parse({ version: 1, path: expected.path, repositoryId: entry.repositoryId,
    canonicalRef: entry.canonicalRef, baseOid: entry.baseOid, queueId: deployment.queueId, worktreeId: entry.worktreeId,
    sessionId: expected.sessionId, credentialRef: entry.credentialRef, leaseId: expected.leaseId, leaseEpoch: expected.leaseEpoch,
    allowedPathsDigest: entry.allowedPathsDigest });
  const { path } = expected;
  const scope = scopeKey(path.scope);
  const expectedDigest = canonicalDigest(expected);
  const cancellation = attemptCancellation(expected, target, bound, deployment.stopAuthorityKey
    && schedulerStopAttestor(deployment.policy.environmentId, deployment.stopAuthorityKey));
  const cancelled = { status: 'blocked', reason: 'execution_attempt_cancelled' } as const;
  const assertNotCancelled = async (sql: Sql) => {
    if (await cancellation.blocksMutation(sql)) throw new AttemptCancelled();
  };
  const isCancelled = (context: TenantContext) => principals.transactions.run(context,
    { purpose: 'execution', action: 'read' }, cancellation.blocksMutation);
  const inventory = new ExecutionInventory(deployment.inventoryRoot, deployment.ledgerPath);
  const stops = new InventoryStopAuthority(inventory);
  const store = new SavedWorkStore(deployment.artifactRoot, path.scope, registry, stops);
  const lifecycle = deployment.createLifecycle(inventory);
  const publisher = new SandboxPublisher(deployment.ledgerPath, deployment.connect);
  const contexts = new WeakMap<Admission, TenantContext>();

  const currentApprovalIn = async (sql: Sql, context: TenantContext, mode: 'live' | 'replay' | 'lease' = 'live') => {
    const builder = context.principal.subject;
    const covered = async (root: typeof agentGrant, kind: 'agent' | 'repository', resourceId: string, action: string,
      capability: string | null) => {
      const { rows } = await sql.query(`SELECT v2.covered_builder_grant($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) AS body`,
        [scope, path.goalId, expected.planDigest, expected.approvalId, path.taskId, root.grantId, root.revision,
          root.revokeEpoch, builder.actorId, builder.principalId, kind, resourceId, action, capability]);
      return GrantRefSchema.safeParse(rows[0]?.body).data;
    };
    const { rows: exactAgent } = await sql.query(`SELECT body FROM v2.policy_caller_grants($1,$2,$3,$4,'agent',$5,'agent.use')`,
      [scope, agentGrant.grantId, agentGrant.revision, agentGrant.revokeEpoch, agentId]);
    const liveAgent = exactAgent.length ? agentGrant : await covered(agentGrant, 'agent', agentId, 'use', null);
    const request = { version: 1 as const, operation: 'agent.use' as const, purpose: 'execution',
      resource: { kind: 'agent' as const, resourceId: agentId, scope: path.scope }, grant: liveAgent ?? agentGrant, correlationId: expected.attemptId };
    let projectionLag = false;
    await gate.checkIn(sql, context, request, { kind: 'explain' }, { load: async (_sql, _request, { now }) => {
      if (mode === 'replay') return {};
      const fail = (): never => { throw new PolicyProofDenied('current_owner_approval_required'); };
      const head = await readGoalHead(sql, { scope: path.scope, goalId: path.goalId }, principals.environmentId);
      const lag = head.sequence - head.workflow_sequence;
      if (lag < 0 || head.intake_digest || !isDispatchableGoalHead({ ...head, sequence: head.workflow_sequence },
        path.planId, expected.scopeEpoch)) fail();
      const { plan, owner } = await loadPlan(sql, context, path, head);
      const task = plan.tasks.find(item => item.path.taskId === path.taskId);
      if (!task) return fail();
      const base = await g5EffectiveBase(sql, task);
      if (base !== bound.baseOid || mode === 'lease' && withEntryStageSync('lease.worktree', () =>
        inspectRepository(registry.authorizeFor(path.scope, bound).worktreeRoot, bound.canonicalRef).baseOid !== base)) {
        throw new PolicyProofDenied('g5_unverified_base_refresh');
      }
      const approvedWrite = { ...write, baseSha: task.baseRevision };
      if (['high', 'critical'].some(risk => plan.risk === risk || task.risk === risk)
          || task.repositoryId !== bound.repositoryId
          || canonicalDigest(task.allowedPaths) !== bound.allowedPathsDigest || planDigest(plan) !== expected.planDigest
          || plan.scopeEpoch !== expected.scopeEpoch
          || !plan.planning?.repositories.some(repo => repo.repositoryId === bound.repositoryId
            && repo.installationId === String(target.installationId))
          || (await sql.query('SELECT 1 FROM v2.task_fences WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)',
            [scope, path.goalId, path.planId, path.taskId])).rowCount) fail();
      const publishAction = task.allowedActions.find(action => action.argumentsDigest === sandboxPublishArguments(approvedWrite, target.repositoryId)
        && action.capability.action === 'dispatch' && action.capability.purpose === 'execution'
        && action.capability.resource.kind === 'repository' && action.capability.resource.resourceId === bound.repositoryId
        && sameScope(action.capability.resource.scope, path.scope) && !action.capability.exportAllowed);
      if (!publishAction) return fail();
      const repositoryGrant = publishAction.grant;
      const repositoryAllowed = await sql.query(`SELECT v2.control_grant($1,$2,$3,$4,$5,$6,'repository',$7,
        'dispatch','execution',$8,NULL,NULL,NULL,NULL) AS allowed`, [scope, repositoryGrant.grantId,
        repositoryGrant.revision, repositoryGrant.revokeEpoch, builder.actorId, builder.principalId, bound.repositoryId,
        publishAction.capability.capabilityId]);
      if (repositoryAllowed.rows[0]?.allowed !== true
          && !await covered(repositoryGrant, 'repository', bound.repositoryId, 'dispatch', publishAction.capability.capabilityId)) fail();
      const approvals = (await sql.query(`SELECT DISTINCT ON (task_id) body FROM v2.approvals
        WHERE (scope_id,goal_id,plan_id)=($1,$2,$3) AND (task_id IS NULL OR task_id=$4)
          AND body->>'decision' IN ('approve','reject') ORDER BY task_id, decision_sequence DESC`,
      [scope, path.goalId, path.planId, path.taskId])).rows.map(row => ApprovalSchema.parse(row.body));
      const approval = approvals.find(row => row.taskId === null);
      const taskApproval = approvals.find(row => row.taskId === path.taskId);
      if (!approval || approval.approvalId !== expected.approvalId || approval.decision !== 'approve'
          || taskApproval?.decision === 'reject' || !sameSubject(approval.owner, owner)
          || approval.planDigest !== expected.planDigest || approval.scopeEpoch !== expected.scopeEpoch
          || approval.effectiveConfigDigest !== plan.effectiveConfigDigest || approval.grantSnapshotDigest !== plan.grantSnapshotDigest
          || approval.planRevision !== plan.revision || Date.parse(approval.decidedAt) > Date.parse(now)) return fail();
      const grant = approval.authorization;
      const live = await sql.query(`SELECT v2.control_grant($1,$2,$3,$4,$5,$6,'approval',$7,'approve','owner-review',$8,$9,$10,$7,NULL)
        AS allowed`, [scope, grant.grantId, grant.revision, grant.revokeEpoch, owner.actorId, owner.principalId, path.planId,
        plan.approvalCapabilityId, grantPolicyVersion, path.goalId]);
      if (live.rows[0]?.allowed !== true) {
        const coverage = await sql.query('SELECT v2.covered_approval_grant($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) AS allowed',
          [scope, path.goalId, approval.planDigest, approval.approvalId, grant.grantId, grant.revision, grant.revokeEpoch,
            owner.actorId, owner.principalId, path.planId, plan.approvalCapabilityId, grantPolicyVersion]);
        if (coverage.rows[0]?.allowed !== true) fail();
      }
      if (mode === 'lease') {
        const { planDigest, scopeEpoch, approvalId, claimRequestId } = expected;
        const claim = await sql.query(`SELECT 1 FROM v2.scheduler_claims
          WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)
            AND (plan_digest,scope_epoch,approval_id,request_id)=($5,$6,$7,$8)
            AND disposition='active' AND expires_at > clock_timestamp()`,
        [scope, path.goalId, path.planId, path.taskId, planDigest, scopeEpoch, approvalId, claimRequestId]);
        if (claim.rowCount !== 1 || !await taskReady(sql, plan, planDigest, path.taskId)) fail();
      }
      if (lag > 0) {
        // An unapplied control such as verify can invalidate the projected phase.
        // Require a complete range of no-op projection events under the worker's existing RLS.
        const { rows: [pending] } = await sql.query(`SELECT count(*)::text AS count FROM v2.outbox
          WHERE (scope_id,goal_id)=($1,$2) AND sequence > $3 AND sequence <= $4
            AND (workflow_control IS NULL OR workflow_control = '{"kind":"other"}'::jsonb)`,
        [scope, path.goalId, head.workflow_sequence, head.sequence]);
        if (Number(pending?.count) !== lag) fail();
        projectionLag = true;
      }
      return {};
    } });
    if (projectionLag) throw new WorkflowProjectionLag();
  };
  const currentApproval = (context: TenantContext, replay = false) =>
    principals.transactions.run(context, { purpose: 'execution', action: 'read' },
      sql => currentApprovalIn(sql, context, replay ? 'replay' : 'live'));

  const recordedAttempt = () => inventory.list().find(record => record.attemptId === expected.attemptId
    && record.sessionId === expected.sessionId && canonicalDigest(record.path) === canonicalDigest(path));

  return bindSubmit({
    policy: { async authorize(request, effect) {
      if (canonicalDigest(request) !== expectedDigest) return { admitted: false, reason: 'approval_required' };
      try {
        const context = await withEntryStage('authorize.resolve', () => principals.resolve(credentials, path.scope));
        if (context.channel !== 'worker' || context.principal.role !== 'service' || context.sessionId !== expected.sessionId
            || !sameSubject(context.principal.subject, subject)) return { admitted: false, reason: 'approval_required' };
        const prior = recordedAttempt();
        const leases = new WorkspaceLeaseCoordinator(principals.transactions, context, stops, store);
        // The bound worker can reconcile a dispatched effect after revocation.
        // Publisher dispatch and workload launch still check live approval.
        if (!publisher.hasDispatchEvidence(write, target, bound, expected.attemptId)) {
          await currentApproval(context, await isCancelled(context)
            || store.readDiffDenial(bound, expected.attemptId) !== undefined
            || prior?.phase === 'stopped' || prior?.phase === 'exited'
            || prior?.stop?.outcome === 'verified_stopped'
            || (prior?.phase === 'released' && prior.stop?.outcome === 'never_started')
            || await leases.canRecoverUnstarted(bound, expected.attemptId));
        }
        return { admitted: true, value: await withAdmission(request, admission => {
          contexts.set(admission, context);
          return effect(admission);
        }, () => currentApproval(context)) };
      } catch (error) {
        if (error instanceof PolicyDenied) return { admitted: false, reason: error.code === 'g5_unverified_base_refresh'
          ? error.code : 'approval_required' };
        if (error instanceof WorkflowProjectionLag) return { admitted: false, reason: 'workflow_projection_lag' };
        throw error;
      }
    } },
    async execute(admission): Promise<ExecutionOutcome> {
      const context = contexts.get(admission)!;
      const usage = builderUsage(principals, gate, context, expected, requested, usageBinding);
      let launchProjectionLag = false;
      const assertApproval = async () => {
        try { await admission.check!(); } catch (error) {
          launchProjectionLag = error instanceof WorkflowProjectionLag;
          throw error;
        }
      };
      const leases = new WorkspaceLeaseCoordinator(principals.transactions, context, stops, store, [], {
        ...cancellation,
        async bindClaim(sql) {
          if (!await cancellation.bindClaim(sql)) throw new PolicyProofDenied('current_owner_approval_required');
        },
      });
      const approvedInputDigest = await principals.transactions.run(context, { purpose: 'execution', action: 'read' },
        sql => approvedPublishInput(sql, expected, target.repositoryId));
      const publish = { write, target, binding: bound,
        logical: { runId: 'goal-' + workflowKey(principals.environmentId, path), request: expected,
          approvedInputDigest, approvalPolicyVersion: grantPolicyVersion,
          deployment: { environmentId: principals.environmentId, policyDigest: principals.policyDigest } },
        attemptId: expected.attemptId, leases, store,
        cancellation, assertApproval: (sql: Sql) => currentApprovalIn(sql, context),
        runSql: <T>(work: (sql: Sql) => Promise<T>) => principals.transactions.run(context, { purpose: 'execution', action: 'read' }, work) };
      const root = registry.authorizeFor(path.scope, bound).worktreeRoot;
      let prior = recordedAttempt();
      if (prior?.phase === 'released') {
        await publish.runSql(async sql => {
          if ((await cancellation.lockGoal(sql)).rowCount !== 1) return deny('goal_unavailable');
          await cancellation.reconcileClaim(sql);
        });
      }
      if (prior?.phase === 'running' && await isCancelled(context)) {
        await lifecycle.reconcileCancelled?.(prior.slotNonce);
        prior = inventory.read(prior.slotNonce) ?? undefined;
      }
      if (prior?.phase === 'stopped' || prior?.phase === 'exited') {
        await lifecycle.reconcileFinished(prior.slotNonce);
        prior = inventory.read(prior.slotNonce) ?? undefined;
      }
      const recordLocalStop = (receipt: StopResult, link: string | undefined, diagnostic?: BuilderDiagnostic) => leases.recordStop(bound, receipt,
        receipt.outcome === 'verified_stopped' ? () => {
          let observed: string | undefined;
          try { observed = worktreeGitLink(root); } catch { /* An unreadable link cannot prove identity. */ }
          if (!observed || link !== observed) {
            return store.recordExecutionDenial(bound, expected.attemptId, receipt, 'worktree_identity_changed', undefined, diagnostic).evidenceRef;
          }
          return store.captureForExecution(bound, expected.attemptId, receipt, true, diagnostic).evidenceRef;
        } : undefined);
      // A supervisor stopped before gate release has no result to publish. Replay only closes its lease.
      if (prior?.gateProjectionLag && prior.phase === 'released' && prior.stop) {
        await recordLocalStop(prior.stop, prior.worktreeGitLink, prior.exitObserved?.diagnostic);
        await usage.settle(prior);
        return { status: 'blocked', reason: 'execution_attempt_finished' };
      }
      // A refused launch can close its lease even when metering was denied.
      if (prior?.phase === 'released' && prior.stop?.outcome === 'never_started') {
        await leases.recordStop(bound, prior.stop);
        await usage.settle(prior);
        return await isCancelled(context) ? cancelled : { status: 'blocked', reason: 'execution_attempt_finished' };
      }
      const settleBeforePublish = async (record: InventoryRecord | undefined) => {
        try {
          await usage.settle(record);
        } catch (error) {
          if (error instanceof PolicyDenied && record?.phase === 'released' && record.stop?.outcome === 'verified_stopped') {
            await recordLocalStop(record.stop, record.worktreeGitLink, record.exitObserved?.diagnostic);
          }
          throw error;
        }
      };
      await settleBeforePublish(prior);
      const priorDiagnostic = prior?.exitObserved?.diagnostic;
      const existing = await withEntryStage('publish.reconcile', () => publisher.publish(prior?.phase === 'released' && prior.stop?.outcome === 'verified_stopped'
        ? { ...publish, stopped: { root, receipt: prior.stop, gitLink: prior.worktreeGitLink ?? '', publishReady: prior.publishReady === true,
          ...(priorDiagnostic && { diagnostic: priorDiagnostic }) } }
        : publish, 'reconcile'));
      if (existing) return existing;
      if (await isCancelled(context)) {
        if (prior?.stop?.outcome === 'stop_unconfirmed') {
          await leases.recordStop(bound, prior.stop);
          return { status: 'blocked', reason: 'stop_unconfirmed' };
        }
        if (!prior) await leases.releaseExpiredUnstarted(bound, expected.attemptId);
        return cancelled;
      }
      let gitLink!: string;
      const now = Date.now();
      const claim = await leases.claim({ binding: bound,
        execution: { version: 1, path, agentId, planDigest: expected.planDigest, scopeEpoch: expected.scopeEpoch,
          leaseEpoch: bound.leaseEpoch, state: 'running', sessionId: bound.sessionId, invocationId: expected.invocationId,
          fixRoundId: null, requestedModel: requested,
          servedModel: null, isolation: { version: 1, scope: path.scope, queueId: bound.queueId,
            credentialId: bound.credentialRef, repositoryId: bound.repositoryId, worktreeId: bound.worktreeId, leaseId: bound.leaseId } },
        lease: { version: 1, path, leaseId: bound.leaseId, holder: context.principal.subject, worktreeId: bound.worktreeId,
          epoch: bound.leaseEpoch, scopeEpoch: expected.scopeEpoch, state: 'held', acquiredAt: new Date(now).toISOString(),
          expiresAt: new Date(now + timeoutMs).toISOString() } }, async sql => {
        await assertNotCancelled(sql);
        await currentApprovalIn(sql, context, 'lease');
        withEntryStageSync('lease.worktree', () => {
          registry.bindingFor(path.scope, bound);
          gitLink = worktreeGitLink(root);
          assertCleanWorktree(root, write.baseSha);
        });
      }, expected.attemptId).catch((error: unknown) => {
        if (error instanceof AttemptCancelled) return { kind: 'cancelled' } as const;
        throw error;
      });
      if (claim.kind === 'cancelled') return cancelled;
      if (claim.kind === 'never_started') return { status: 'blocked', reason: 'never_started' };
      if (claim.kind === 'busy') return { status: 'busy', holder: claim.holder, epoch: claim.epoch };

      let receipt: StopResult;
      let completed = false;
      const started = await withEntryStage('launch.start', () => lifecycle.start(admission, { tenant: canonicalDigest(path.scope), argv, workspace: { root,
        credentialRef: bound.credentialRef, worktreeGitLink: gitLink,
        beginLaunch: async () => {
          if (await isCancelled(context)) throw new AttemptCancelled();
          await assertApproval();
          await leases.beginLaunch(bound, expected.attemptId);
          await usage.reserve();
        },
        assertHeld: async () => {
          if (await isCancelled(context)) throw new AttemptCancelled();
          await assertApproval();
          await leases.requireMutation(bound);
        },
        withLaunch: dispatch => leases.withMutation(bound, async (_guard, sql) => {
          await assertNotCancelled(sql);
          return dispatch();
        }, undefined, { lockGoal: cancellation.lockGoal }),
        withHeld: dispatch => leases.withMutation(bound, async (guard, sql) => {
          await assertNotCancelled(sql);
          await currentApprovalIn(sql, context);
          await guard.assertHeld();
          return dispatch();
        }, undefined, { lockGoal: async sql => {
          const goal = await sql.query('SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR SHARE',
            [scope, path.goalId]);
          if (goal.rowCount !== 1) throw new Error('goal_unavailable');
        } }) } }));
      if (started.kind === 'busy') return { status: 'blocked', reason: 'provider_busy' };
      if (started.kind === 'ended') {
        receipt = started.result;
        if (receipt.outcome !== 'stop_unconfirmed' && (launchProjectionLag || recordedAttempt()?.gateProjectionLag)) {
          await recordLocalStop(receipt, gitLink);
          return { status: 'blocked', reason: 'workflow_projection_lag' };
        }
      } else {
        const stopped = await lifecycle.supervise(started.process, undefined, () => isCancelled(context),
          recordCompletion => publish.runSql(async sql => {
            // Fence the durable exit observation against Owner cancellation on the same Goal row.
            if ((await cancellation.lockGoal(sql)).rowCount !== 1) throw new Error('goal_unavailable');
            await assertNotCancelled(sql);
            recordCompletion();
          }));
        receipt = stopped.result;
        completed = !('trigger' in stopped) && receipt.outcome === 'verified_stopped' && receipt.requestedSignal === 'none';
      }
      if (receipt.outcome !== 'verified_stopped') {
        await leases.recordStop(bound, receipt);
        await usage.settle(recordedAttempt());
        return receipt.outcome === 'never_started' && await isCancelled(context)
          ? cancelled : { status: 'blocked', reason: receipt.outcome };
      }
      const recorded = recordedAttempt();
      await settleBeforePublish(recorded);
      const diagnostic = recorded?.exitObserved?.diagnostic;
      const stopped = { root, receipt, gitLink, publishReady: completed, ...(diagnostic && { diagnostic }) };
      const published = await withEntryStage('publish.reconcile', () => publisher.publish({ ...publish, stopped }, 'reconcile'));
      if (!published) throw new Error('publish_missing');
      return published;
    },
  });
}

export { verifyG5Installation } from './internal/github-publish.ts';
export { WorkspaceManifestEntrySchema } from './internal/worktrees.ts';
export { g5GuestProbe } from './internal/host-processes.ts';

export async function matchesExecutionDaemon(binary: string, socket: string, daemonId: string): Promise<boolean> {
  const info = await dockerClient(binary, socket)(['info', '--format', '{{.ID}}']);
  return !info.interrupted && info.code === 0 && info.output.trim() === daemonId;
}

export { sandboxGitHubReadback } from './internal/github-publish.ts';

export { builderUsageResource, BuilderUsageBindingSchema } from './internal/builder-usage.ts';
export { executionEntryDiagnostic, type EntryFallback } from './internal/entry-diagnostic.ts';

export function installLegacyPublishProof(ledger: string, observation: string, proofDigest: string, sourceFd: number) {
  return installLegacyObservation(ledger, observation, proofDigest, readLegacyProofInput(sourceFd));
}
