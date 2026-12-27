import { runRenewalBytes } from '../src/contracts/run-renewal.ts';
import { readFile } from 'node:fs/promises';
import { isAbsolute, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { Client, Connection, WorkflowFailedError, WorkflowNotFoundError } from '@temporalio/client';
import { z } from 'zod';
import { canonicalDigest, canonicalize, planBytes, planDigest } from '../src/contracts/digests.ts';
import { SignedPilotOwnerRecovery, StoppedClaimReleaseReceipt, verifyPilotOwnerRecovery } from '../src/contracts/pilot-owner-recovery.ts';
import type { PilotOwnerRecoveryClaims } from '../src/contracts/pilot-owner-recovery.ts';
import { GoalStateSchema } from '../src/contracts/domain.ts';
import type { Approval, PlanTask, PlanVersion } from '../src/contracts/domain.ts';
import { daemonIdSchema, sandboxPublishArguments } from '../src/contracts/execution.ts';
import { GrantRefSchema, GrantSchema, matchesApprovalResource } from '../src/contracts/expansion.ts';
import type { Grant, Resource } from '../src/contracts/expansion.ts';
import type { TenantContext } from '../src/contracts/identity.ts';
import { decide, OperationSchema } from '../src/contracts/policy.ts';
import type { OperationId } from '../src/contracts/policy.ts';
import { digest, DomainDenial, EvidenceRefSchema, id, revision, sameGoal, samePlan, sameScope, sameSubject, sameTask, timestamp } from '../src/contracts/scope.ts';
import type { PlanPath } from '../src/contracts/scope.ts';
import { listOpenQuarantines, rejectedPublishDelivery, QuarantineProofSchema, QuarantineResolutionDenied, readQuarantineResolution, resolvePublishQuarantine } from '../src/execution/internal/publish-quarantine.ts';
import type { QuarantineCommand } from '../src/execution/internal/publish-quarantine.ts';
import { inspectRepository, workspaceEntry } from '../src/execution/internal/worktrees.ts';
import { assertControlGrant, controlGrantCurrent, CommandSchema, Commands, databaseTime, goalKey, latestPlanDecision, loadPlan, lockGoal, pilotRequestNamespace, readGoalHead, readGoalOwner, runConfirmation, workflowKey } from '../src/persistence/commands.ts';
import { pilotGrantExpiry, signedPilotGrant, verifyPilotGrant } from './g5-pilot-grant.ts';
import type { CommandAuthority } from '../src/persistence/commands.ts';
import { PilotTurnInProgress } from '../src/persistence/effects.ts';
import { ingestPilotVerification } from '../src/persistence/g5-verification.ts';
import { g5OwnerSpkiDigest, readG5OwnerKey, verifyG5OwnerApproval } from '../src/persistence/g5-owner-key.ts';
import { goalResource, ingressRequest, operationRegistry } from '../src/persistence/ingress-policy.ts';
import { Recovery } from '../src/persistence/journal.ts';
import type { FileDenialJournal } from '../src/persistence/journal.ts';
import { verifyPilotPlanningCheckpoint } from '../src/persistence/run-checkpoint.ts';
import { PolicyAdmin, PolicyDenied, PolicyGate } from '../src/persistence/policy.ts';
import type { PrincipalBroker } from '../src/persistence/principal-broker.ts';
import { ConnectionBroker, scopeKey, transaction, withConnection } from '../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../src/persistence/postgres.ts';
import { readLegacyProofBytes } from '../src/execution/internal/legacy-publish-absence.ts';
import { commitRunCheckpoint, readRunCheckpoint } from '../src/persistence/run-checkpoint.ts';
import { g5EffectiveBase, requireReplanReconciliation } from '../src/persistence/replan.ts';
import { gogoGoal, OwnerReview } from '../src/planning/review-ingress.ts';
import { completedTasks, isDispatchableGoalHead, readClaimSuccession, readSchedulerClaim, ResumeClaimSchema, Scheduler } from '../src/scheduler/claim.ts';
import type { ResumeClassification } from '../src/scheduler/claim.ts';
import type { PilotFenceResult } from '../src/temporal/ingress.ts';
import { describePreplanExecution, GoalIngress, pilotPlanningFence, pilotReplanFence } from '../src/temporal/ingress.ts';
import { opaqueWorkflowId, workflowQueues } from '../src/temporal/wire.ts';
import { GoalOrder } from '../src/temporal/store.ts';
import { goalEdges } from '../src/temporal/workflows/goal-edges.ts';
import { WORKFLOW_TYPE } from '../src/temporal/workflows/protocol.ts';
import type { PilotConfig } from './g5-pilot.ts';
import type { ControlReadback } from './g5-pilot-attempt.ts';
import { pilotTelegramRoute } from '../src/entry/g5-pilot-custody.ts';
import { pilotBriefEvidence, pilotProofAcceptance, pilotProofArgv, pilotProofAssertion, readPilotBudgetWindows,
  requirePilotCandidate } from '../src/entry/g5-pilot-planning.ts';
import type { PilotBrief, PilotPlanRequest } from '../src/entry/g5-pilot-dispatch-config.ts';
import { pilotBudgetDigest, PilotBudgetWindowSchema } from '../src/reasoning/routes.ts';
import { permitted, PilotBlocked, pilotDispatchBinding, assertPilotWindowHint, pilotPlanningWindow, pilotTarget, requirePilot } from '../src/entry/g5-pilot-dispatch-config.ts';
export { configurePilotDispatch, permitted, PilotBlocked, pilotTarget, requirePilot } from '../src/entry/g5-pilot-dispatch-config.ts';

const projectionWaitMs = 35_000;

async function waitFor<T>(work: (deadline: number) => Promise<T | null>, reason: string, deadline = Date.now() + projectionWaitMs) {
  while (Date.now() < deadline) {
    const value = await work(deadline);
    if (value !== null) return value;
    await delay(150);
  }
  throw new PilotBlocked(reason);
}

export function waitForPilotProjection(work: (deadline: number) => Promise<PilotFenceResult | null>,
  reason: string, deadline: number) {
  return waitFor(async end => {
    const fence = await work(end);
    return fence === 'match' ? true : null;
  }, reason, deadline);
}

const pilotAttemptSchema = z.strictObject({
  queueId: id, leaseEpoch: revision.min(1),
  workerProofPublicKey: z.string().refine(isAbsolute),
  inventoryRoot: z.string().refine(isAbsolute), artifactRoot: z.string().refine(isAbsolute).optional(), ledgerPath: z.string().refine(isAbsolute),
  hostId: id, bootId: z.uuid(), daemonId: daemonIdSchema,
});

const maxBuilderGrantLifetimeMs = 24 * 60 * 60_000;
export const pilotDispatchSchema = z.strictObject({
  runId: id, createdAt: timestamp, grantExpiresAt: timestamp, namespace: id, agentId: id,
  approvalCapabilityId: id, repository: z.string().min(1), tenantRoot: z.string().min(1), worktreeRoot: z.string().min(1),
  credentialRef: id, baseSha: z.string().regex(/^[0-9a-f]{40}$/u), attempt: pilotAttemptSchema.optional(),
  telegram: pilotTelegramRoute.optional(),
}).refine(({ createdAt, grantExpiresAt }) => {
  const lifetime = Date.parse(grantExpiresAt) - Date.parse(createdAt);
  return lifetime > 0 && lifetime <= maxBuilderGrantLifetimeMs;
}, { path: ['grantExpiresAt'], message: 'Builder grant lifetime must be positive and at most 24 hours' });
type DirectGrant = Extract<Grant, { kind: 'direct' }>;

export async function assertPilotBuilderBudget(sql: Sql, path: PlanPath, rootWindow: string, costCenterId: string) {
  const billingAccountId = 'pilot';
  const rows = await readPilotBudgetWindows(sql, path, rootWindow, billingAccountId);
  const [latest] = rows;
  const approved = latest?.historical_digest;
  const matches = rows.filter(row => pilotBudgetDigest(PilotBudgetWindowSchema.parse(row), billingAccountId, costCenterId) === approved);
  const [original] = matches;
  requirePilot(approved && original && matches.length === 1, 'pilot_grant_cost_center');
  requirePilot(original.account_id == null || (original.account_id === billingAccountId
    && original.cost_center_id === costCenterId), 'pilot_grant_cost_center');
  if (latest.generation != null) {
    requirePilot(latest.account_id === billingAccountId && latest.cost_center_id === costCenterId
      && latest.authorized_cap_ref === approved
      && (latest.window_id === original.window_id || Number(latest.generation) > 0), 'pilot_grant_cost_center');
  }
}

function proofFilePrompt(runId: string) {
  const literal = "'" + runId.replaceAll("'", "'\\''") + "'";
  return [
    'Run these commands in the workspace:',
    `printf '%s\\n' ${literal} > g5-proof.txt`,
    `printf '%s\\n' ${literal} | cmp -s - g5-proof.txt`,
    'Only modify g5-proof.txt. Leave the file uncommitted. Do not run git add or git commit.',
  ].join('\n');
}

export function pilotPlanPath(config: Pick<PilotConfig, 'scope'>, runId: string): PlanPath {
  const { scope } = config;
  const goalId = 'g5-' + canonicalDigest({ scope, runId });
  return { scope, goalId, planId: goalId + '-plan' };
}

export type PilotIdentity = {
  broker: Pick<PrincipalBroker<unknown>, 'transactions' | 'head' | 'authority' | 'join' | 'bind' | 'recordDenial' | 'environmentId' | 'policyDigest'>;
  context: TenantContext;
};
type Identity = PilotIdentity;
export type Host = {
  resolve(role: 'owner' | 'worker', options?: { readOnly?: true }): Promise<Identity>;
  control(): Promise<ConnectionPool>;
  readRemote?: ControlReadback;
  recovery(): Promise<ConnectionPool>;
  journal: FileDenialJournal;
  observer: ConnectionPool;
  provision?(this: void): Promise<ConnectionPool>;
  verification?(): Promise<ConnectionPool>;
};

const commandRead = { purpose: 'command', action: 'read' } as const;
const dispatchRead = { purpose: 'dispatch', action: 'read' } as const;
const executionRead = { purpose: 'execution', action: 'read' } as const;
const grantRef = (grant: Grant) => GrantRefSchema.parse({
  grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch,
});

class GrantUnavailable extends Error {}

function requireClaimGrant(reason: string, check: () => Promise<void>) {
  return permitted(reason, async () => {
    try { await check(); }
    catch (error) {
      if (error instanceof GrantUnavailable) throw new PilotBlocked(reason, { cause: error });
      throw error;
    }
  });
}

function waitForTerminalRun(client: Client, workflowId: string, runId: string, deadline: number) {
  return permitted('terminal_workflow_pending', () => client.connection.withDeadline(deadline,
    () => client.workflow.getHandle(workflowId, runId).result())).catch((error: unknown) => {
    if (error instanceof PilotBlocked && error.cause instanceof WorkflowFailedError) throw new PilotBlocked('terminal_workflow_abnormal');
    throw error;
  });
}

export async function runPilotOwnerRecovery(config: PilotConfig, host: Host, action: PilotOwnerRecoveryClaims['action'],
  goalId: string, input: unknown) {
  const proof = SignedPilotOwnerRecovery.safeParse(input).data;
  const settings = config.dispatch;
  requirePilot(settings, 'dispatch_config');
  assertPilotWindowHint(settings.runId, process.env.G5_PILOT_WINDOW);
  const plan = pilotPlanPath(config, settings.runId);
  const path = { scope: plan.scope, goalId };
  requirePilot(proof && proof.claims.action === action && goalId === plan.goalId && sameGoal(proof.claims.path, path)
    && proof.claims.environmentId === config.environmentId && proof.claims.policyDigest === config.policyDigest
    && sameSubject(proof.claims.owner, config.identities.owner.subject), 'owner_recovery_binding');
  const { claims } = proof;
  const key = await withConnection(host.observer, sql => readG5OwnerKey(sql, config.environmentId));
  requirePilot(verifyPilotOwnerRecovery(proof, key), 'owner_recovery_signature');
  const owner = await host.resolve('owner');
  requirePilot(owner.context.channel === 'cli' && owner.context.principal.role === 'owner'
    && sameScope(owner.context.principal.scope, path.scope)
    && sameSubject(owner.context.principal.subject, claims.owner)
    && owner.context.scopeEpoch === claims.scopeEpoch, 'owner_recovery_session');

  const proofDigest = canonicalDigest(proof);
  const boundOwner = { ownerSession: owner.context.sessionId, ownerKeyDigest: g5OwnerSpkiDigest(key) };
  const commandDb = new ConnectionBroker(await host.control(), host.journal, true, config);
  async function attest(payload: unknown) {
    requirePilot(host.provision, 'owner_recovery_provision');
    return withConnection(await host.provision(), conn => transaction(conn, async sql => {
      await sql.query('SET LOCAL ROLE v2_provision');
      const { rows } = await sql.query('SELECT v2.preplan_close_attestation($1,$2) AS tag', [payload, proofDigest]);
      return digest.parse(rows[0]?.tag);
    }));
  }
  if (claims.action === 'release-stopped-claim') {
    const bound = { claims, ...boundOwner };
    const release = (payload: typeof bound, tag: string | null) => commandDb.run(owner.context, executionRead, async sql => {
      const { rows } = await sql.query('SELECT v2.release_stopped_claim($1,$2,$3,$4) AS receipt',
        [scopeKey(path.scope), payload, proofDigest, tag]);
      const receipt: unknown = rows[0]?.receipt;
      requirePilot(receipt !== 'conflict', 'release_stopped_conflict');
      return receipt == null ? undefined : StoppedClaimReleaseReceipt.parse(receipt);
    });
    const saved = await release(bound, null);
    if (saved) return saved;
    const { readStoppedClaim } = await import('./g5-pilot-attempt.ts');
    let facts: Awaited<ReturnType<typeof readStoppedClaim>>;
    try {
      facts = await permitted('release_stopped_custody', () => readStoppedClaim(config, settings, claims));
    } catch (error) {
      // A concurrent release can commit before its caller retires the snapshot.
      const committed = await release(bound, null);
      if (committed) return committed;
      throw error;
    }
    const payload = { ...bound, ...facts };
    const receipt = await release(payload, await attest(payload));
    requirePilot(receipt, 'release_stopped_ineligible');
    return receipt;
  }
  const payload = { claims, ...boundOwner, policyId: config.rolePolicy.policyId };
  return closeUnadmittedGoal(claims, proofDigest, config, owner, commandDb, payload, () => attest(payload));
}

async function closeUnadmittedGoal(claims: Extract<PilotOwnerRecoveryClaims, { action: 'close-unadmitted-goal' }>,
  proofDigest: string, config: PilotConfig, owner: Identity, commandDb: ConnectionBroker,
  payload: { claims: typeof claims; ownerSession: string; ownerKeyDigest: string; policyId: string }, attest: () => Promise<string>) {
  const { path } = claims;
  const settings = config.dispatch!;
  requirePilot(claims.workflowKey === workflowKey(config.environmentId, path)
    && claims.revision === claims.cursor.sequence, 'close_unadmitted_binding');
  const noIntake = () => Promise.reject(new Error('close_unadmitted_control_only'));
  // The proof supplies authority for exactly these two commands. No caller grant lookup is needed.
  const policy = { gate: new PolicyGate(owner.broker), grant: () => Promise.resolve(undefined) };
  const command = (control: { kind: 'cancel'; confirmed: true; reason: typeof claims.reason }
    | { kind: 'finish_cancel'; evidence: typeof claims.evidence }, expectedRevision: number) => {
    const commandId = canonicalDigest({ proofDigest, operation: control.kind });
    return CommandSchema.parse({ kind: 'goal_control', control, path, commandId, eventId: commandId,
      correlationId: proofDigest, expectedRevision });
  };
  const cancel = command({ kind: 'cancel', confirmed: true, reason: claims.reason }, claims.revision);
  const finish = command({ kind: 'finish_cancel', evidence: claims.evidence }, claims.revision + 1);
  const cancelHash = canonicalDigest(cancel);
  const finishHash = canonicalDigest(finish);
  const db = owner.broker.transactions;
  const connection = Connection.lazy({ address: config.temporal.frontendAddress, connectTimeout: '4 seconds' });
  const client = new Client({ connection, namespace: settings.namespace });
  const describe = () => permitted('close_unadmitted_lineage',
    () => describePreplanExecution(client, config.environmentId, path, claims.lineage));
  const authority = {
    resolvePlanDigests: noIntake, resolveDecision: noIntake, resolveReplan: noIntake,
    authorizePreplanCancel: () => Promise.resolve(false),
    reconcileLifecycle: (context, target, control, { commandId }) => Promise.resolve(context === owner.context
      && sameGoal(target, path) && commandId === finish.commandId && control.kind === 'finish_cancel'),
    async resolvePreplanCloseGrant(context, candidate, { sql }) {
      if (context !== owner.context) return;
      const hash = canonicalDigest(candidate);
      requirePilot(hash === cancelHash || hash === finishHash, 'close_unadmitted_command');
      const { rows } = await sql.query('SELECT v2.authorize_unadmitted_close($1,$2,$3,$4,$5) AS grant',
        [scopeKey(path.scope), payload, proofDigest, await attest(), hash === cancelHash]);
      const grant = GrantRefSchema.safeParse(rows[0]?.grant).data;
      requirePilot(grant, 'close_unadmitted_ineligible');
      return { grant, ...(hash === cancelHash && { cancelGuardDone: true as const }) };
    },
  } satisfies CommandAuthority;
  const commands = new Commands(commandDb, policy, undefined, authority);
  const ingress = new GoalIngress(db, commands, client, config.environmentId, policy);
  const observe = () => db.run(owner.context, commandRead, async sql => {
    const head = await readGoalHead(sql, path, config.environmentId);
    requirePilot(head.workflow_lineage === claims.lineage && head.recovery_generation === claims.generation,
      'close_unadmitted_lineage');
    requirePilot(!head.preplan_close_digest || head.preplan_close_digest === proofDigest, 'close_unadmitted_conflict');
    return head;
  });
  const terminal = (head: Awaited<ReturnType<typeof observe>>) =>
    head.preplan_close_digest === proofDigest && head.workflow_phase === 'cancelled'
      && head.workflow_sequence === claims.cursor.sequence + 2 && head.sequence === head.workflow_sequence
      ? { status: 'cancelled' as const, sequence: head.sequence, lineage: claims.lineage } : undefined;
  try {
    const initial = await observe();
    if ((await describe()).status.name === 'COMPLETED') {
      const closed = terminal(await observe());
      requirePilot(closed, 'close_unadmitted_lineage');
      return closed;
    }
    if (!initial.preplan_close_digest) await permitted('close_unadmitted_cancel', () => ingress.submit(owner.context, cancel));
    // The deployment's control worker owns the shared queue. This command only
    // submits the signed events and waits for their durable projection.
    const deadline = Date.now() + 35_000;
    while (Date.now() < deadline) {
      const head = await observe();
      if (head.preplan_close_digest === proofDigest && head.workflow_phase === 'cancelling'
          && head.sequence === claims.revision + 1 && head.workflow_sequence === head.sequence) {
        await permitted('close_unadmitted_finish', () => ingress.submit(owner.context, finish));
      } else {
        const result = terminal(head);
        if (result) {
          const run = await describe();
          if (run.status.name === 'RUNNING') {
            await ingress.wake(owner.context, path);
            await waitForTerminalRun(client, run.workflowId, run.runId, deadline);
            requirePilot((await describe()).status.name === 'COMPLETED', 'terminal_workflow_pending');
          }
          return result;
        }
        if (head.workflow_sequence < head.sequence) await ingress.wake(owner.context, path);
      }
      await delay(150);
    }
    throw new PilotBlocked('terminal_workflow_pending');
  } finally { await connection.close(); }
}

export function runPilotDispatch(config: PilotConfig, host: Host, args: string[]) {
  return dispatchPilot(config, host, args);
}

async function dispatchPilot(config: PilotConfig, host: Host, args: string[], legacy?: {
  bytes: Buffer; checkpointDigest: string; generation: number; verifyCheckpoint: () => Promise<boolean>;
}) {
  const [verb, goalId, reviewId, confirmation] = args;
  const settings = config.dispatch;
  requirePilot(settings, 'dispatch_config');
  assertPilotWindowHint(settings.runId, process.env.G5_PILOT_WINDOW);
  const rootPath = pilotPlanPath(config, settings.runId);
  let path = rootPath;
  const goalPath = { scope: path.scope, goalId: path.goalId };
  const deployment = pilotDispatchBinding();
  const custody = { environmentId: config.environmentId, policyDigest: config.policyDigest, plan: path,
    repository: settings.repository, tenantRoot: settings.tenantRoot, worktreeRoot: settings.worktreeRoot };
  if (verb === 'cancel-attempt') {
    const { cancelAttempt } = await import('./g5-pilot-attempt.ts');
    const resolveGrant = async () => deployment && ('cancelGrant' in deployment ? deployment.cancelGrant(custody) : deployment.grant);
    return cancelAttempt(config, settings, path, role => host.resolve(role), resolveGrant, host.journal,
      { goalId, attemptId: reviewId, requestDigest: confirmation, correlationId: args[4] });
  }
  if (verb === 'relay-notices') {
    const relay = deployment && 'dispatch' in deployment ? deployment.relayNotices : undefined;
    requirePilot(relay, 'deployment_adapters');
    const worker = await host.resolve('worker');
    const delivered = await permitted('pilot_critique_notice_relay', () =>
      relay(custody, worker.broker.transactions, worker.context));
    return { path, delivered };
  }
  requirePilot(verb === 'prepare' || goalId === path.goalId, 'pilot_goal');
  if (verb === 'record-verification') {
    const verifier = await host.resolve('owner');
    const reader = await host.resolve('worker');
    requirePilot(host.verification && reviewId, 'verification_input');
    const input: unknown = JSON.parse(await readFile(reviewId, 'utf8'));
    const broker = new ConnectionBroker(await host.verification(), host.journal, false, config);
    return broker.run(reader.context, executionRead, async sql => {
      const key = await readG5OwnerKey(sql, config.environmentId);
      return ingestPilotVerification(input, config.environmentId, config.policyDigest, goalPath,
        verifier.context.principal.subject, key, sql);
    }).catch((error: unknown) => {
      if (error instanceof Error && 'code' in error && error.code === '23505' && error.message === 'verification_conflict') {
        throw new PilotBlocked(error.message, { cause: error });
      }
      throw error;
    });
  }
  let signedApproval: { reviewId: string; planDigest: string; expiresAt: string } | undefined;
  // The internal adoption reader persists remote evidence before the Owner makes a decision.
  const readback = verb === 'receipt' || verb === 'reconcile' || verb === 'adopt-readback';
  const replan = verb === 'replan' || verb === 'prepare-replan' || verb === 'replan-owner-evidence';
  const handover = verb === 'handover' || verb === 'status';
  const attemptVerb = ['export', 'attest', 'attest-export', 'attest-import'].includes(verb ?? '') || readback || handover;
  const workerOnly = attemptVerb || verb === 'await-claim' || verb === 'resume-claim' || verb === 'resume-probe' || (replan && verb !== 'replan-owner-evidence');
  // For resume, this identifies the predecessor. The scheduler picks the successor.
  const claimRequestId = workerOnly && !replan ? id.parse(args[4]) : undefined;
  // The renewal and resume probes resolve and check their principals in read-only snapshots, without lock_open_gate.
  const readOnly = verb === 'renew-probe' || verb === 'resume-probe' ? { readOnly: true } as const : undefined;
  const owner = workerOnly ? undefined : await host.resolve('owner', readOnly);
  const finalize = verb === 'finalize' || verb === 'abandon';
  const quarantineVerb = verb === 'quarantines' || verb === 'quarantine-reject' || verb === 'quarantine-adopt';
  const reason = verb === 'abandon' ? z.string().trim().min(1).max(512).parse(args[4]) : undefined;
  let worker = workerOnly || verb === 'prepare' || verb === 'renew' || verb === 'renew-probe' || finalize
    ? await host.resolve('worker', readOnly) : undefined;
  const principal = (owner ?? worker)!;
  const db = principal.broker.transactions;
  let controlTransactions: Promise<ConnectionBroker> | undefined;
  const controlBroker = () => controlTransactions ??= host.control()
    .then(pool => new ConnectionBroker(pool, host.journal, true, config));
  const membership = async (identity: Identity, purposes: string[], privileges: string[]) =>
    identity.broker.transactions.run(identity.context, readOnly ? { purpose: 'command', action: 'read', readOnly: true }
      : { purpose: 'g5-readiness', action: 'read' }, async sql => {
      const facts = await identity.broker.authority(sql, identity.context, await identity.broker.head());
      const missing = [
        ...purposes.filter(value => !facts.membership.purposes.includes(value)).map(value => 'purpose=' + value),
        ...privileges.filter(value => !facts.membership.privileges.some(privilege => privilege === value))
          .map(value => 'privilege=' + value),
      ];
      requirePilot(facts.membership.active && missing.length === 0, identity.context.principal.role + '_authority:' + missing.join(','));
    });
  if (verb === 'revoke' || verb === 'issue-grant') await membership(owner!, ['access-control'], ['command']);
  else if (verb === 'replan-owner-evidence') await membership(owner!, ['command', 'planning'], ['command', 'goal_read']);
  else if (owner) await membership(owner, verb === 'prepare' ? ['access-control', 'command', 'planning', 'owner-review']
    : ['command', 'owner-review'], ['command', 'goal_read']);
  if (worker) await membership(worker, ['command', 'execution', 'dispatch', 'jobs', ...(verb === 'prepare' || replan ? ['planning'] : [])],
    ['command', 'dispatch', 'jobs']);
  if (owner && worker) requirePilot(owner.context.scopeEpoch === worker.context.scopeEpoch, 'scope_epoch');
  // The configured run ID is the only source of a pre-migration alias.
  if (verb === 'prepare') await db.run(owner!.context, commandRead, async sql => {
    const { rows } = await sql.query(`SELECT g.body, b.request_id, b.request_namespace FROM v2.goals g
      LEFT JOIN v2.request_bindings b USING (scope_id,goal_id) WHERE (g.scope_id,g.goal_id)=($1,$2)`, [...goalKey(goalPath)]);
    if (rows.length) {
      const goal = await readGoalOwner(sql, goalPath);
      requirePilot(goal.environmentId === config.environmentId && sameSubject(goal.owner, owner!.context.principal.subject)
        && (rows[0]?.request_namespace === null || (rows[0]?.request_namespace === pilotRequestNamespace
          && rows[0]?.request_id === settings.runId)), 'pilot_goal_binding');
    }
  });
  const makeGrant = (action: string, kind: 'agent' | 'repository', resourceId: string): DirectGrant => ({
    version: 1, kind: 'direct', grantId: canonicalDigest({ path, action, kind }),
    revision: 1, revokeEpoch: 0, policyVersion: config.rolePolicy.policyId, grantor: config.identities.owner.subject,
    grantee: config.identities.worker.subject, granteeScope: config.scope, issuedAt: settings.createdAt,
    expiresAt: settings.grantExpiresAt, delegationAllowed: false,
    capability: { version: 1, capabilityId: 'g5-' + action + '-' + kind, purpose: 'execution', action,
      exportAllowed: false, resource: { kind, scope: config.scope, resourceId } },
  });
  const agentGrant = makeGrant('use', 'agent', settings.agentId);
  // Serialize grant mutations with revoke and renewal.
  async function withGoalMutationLock<T>(run: (mutation: ConnectionPool) => Promise<T>) {
    const mutation = await host.control();
    return withConnection(mutation, async lock => {
      const result = await lock.query('SELECT pg_try_advisory_lock(hashtextextended($1, 245)) AS locked', [path.goalId]);
      requirePilot(result.rows[0]?.locked === true, 'prepare_in_progress');
      try {
        return await run(mutation);
      } finally { await lock.query('SELECT pg_advisory_unlock(hashtextextended($1, 245))', [path.goalId]); }
    });
  }
  const withPilotMutation = <T>(run: (admin: PolicyAdmin) => Promise<T>) => withGoalMutationLock(async mutation =>
    run(new PolicyAdmin(owner!.broker, mutation, new Recovery(await host.recovery(), host.journal))));
  if (verb === 'issue-grant') {
    requirePilot(reviewId, 'pilot_grant_input');
    const proof = signedPilotGrant.safeParse(JSON.parse(await readFile(reviewId, 'utf8')));
    requirePilot(proof.success, 'pilot_grant_claims');
    const { claims } = proof.data;
    const issuer = owner!;
    const grantee = claims.kind === 'builder-usage' ? config.identities.worker.subject : config.identities.owner.subject;
    requirePilot(claims.environmentId === config.environmentId && claims.policyDigest === config.policyDigest
      && sameGoal(claims.path, goalPath) && sameSubject(claims.grantee, grantee)
      && sameSubject(issuer.context.principal.subject, config.identities.owner.subject), 'pilot_grant_binding');
    const key = await withConnection(await host.control(), sql => readG5OwnerKey(sql, config.environmentId));
    requirePilot(verifyPilotGrant(proof.data, key), 'pilot_grant_signature');
    if (claims.kind === 'builder-usage') await membership(await host.resolve('worker'), ['metering'], ['finance']);

    return withPilotMutation(async admin => {
      const expiresAt = pilotGrantExpiry(claims);
      const target = await db.run(issuer.context, commandRead, async sql => {
        const now = Date.parse(await databaseTime(sql));
        requirePilot(Date.parse(claims.issuedAt) <= now && Date.parse(expiresAt) > now, 'pilot_grant_time');
        const goal = await readGoalOwner(sql, goalPath);
        requirePilot(goal.environmentId === config.environmentId && sameGoal(goal.path, goalPath)
          && sameSubject(goal.owner, issuer.context.principal.subject), 'pilot_grant_goal');
        const head = await readGoalHead(sql, goalPath, config.environmentId);
        const { plan } = await loadPlan(sql, issuer.context, goalPath, head);
        if (claims.kind === 'builder-usage') {
          await assertPilotBuilderBudget(sql, plan.path, pilotPlanningWindow(settings.runId), claims.costCenterId);
          const { builderUsageResource } = await import('../src/execution/adapter.ts');
          return { purpose: 'metering', action: 'append',
            resource: builderUsageResource(goalPath, 'pilot', claims.costCenterId) };
        }
        requirePilot(plan.path.planId === claims.planId && plan.tasks.some(task => task.path.taskId === claims.taskId),
          'pilot_grant_task');
        return { purpose: 'verify', action: 'verify', resource: { kind: 'task' as const, scope: path.scope, resourceId: claims.taskId } };
      });
      const grant: DirectGrant = {
        version: 1, kind: 'direct', grantId: claims.grantId, revision: 1, revokeEpoch: 0,
        policyVersion: config.rolePolicy.policyId, grantor: issuer.context.principal.subject,
        grantee, granteeScope: path.scope, issuedAt: claims.issuedAt, expiresAt, delegationAllowed: false,
        capability: { version: 1, capabilityId: 'g5-pilot-' + canonicalDigest(claims), exportAllowed: false, ...target },
      };
      await permitted('grant.issue_root', () => admin.issueRootGrant(issuer.context, grant, grant.grantId));
      const ref = grantRef(grant);
      return { grant, ref, ...(claims.kind === 'builder-usage' && {
        usageBinding: { path: goalPath, billingAccountId: 'pilot', costCenterId: claims.costCenterId, grant: ref },
      }) };
    });
  }
  if (verb === 'revoke') {
    const grants = [agentGrant, makeGrant('dispatch', 'repository', digest.parse(reviewId))];
    type Target = { ref: z.infer<typeof GrantRefSchema>; resource: Resource };
    const readSuccessors = () => db.run(owner!.context, { purpose: 'access-control', action: 'read' }, async sql => {
      const found: Target[] = [];
      for (const grant of grants) {
        const { rows } = await sql.query('SELECT v2.run_renewal_successors($1,$2,$3) AS ref', [...goalKey(goalPath), grant.grantId]);
        for (const row of rows) found.push({ ref: GrantRefSchema.parse(row.ref), resource: grant.capability.resource });
      }
      return found;
    });
    return withPilotMutation(async admin => {
      const revoked: Target[] = [];
      const revoke = async (target: Target) => {
        await admin.revoke(owner!.context, { grant: target.ref, resource: target.resource },
          canonicalDigest({ action: 'revoke', path, grantId: target.ref.grantId }));
        revoked.push(target);
      };
      // Roots first. A renewal resolves its predecessor through the unrevoked root, and this CLI's renew takes the
      // same Goal lock, so a revoked root yields no further edge. A successor stays live by its own ref: read the
      // edges only after the roots are revoked, and read again until a pass finds nothing new.
      for (const grant of grants) await revoke({ ref: grantRef(grant), resource: grant.capability.resource });
      for (;;) {
        const pending = (await readSuccessors()).filter(target =>
          !revoked.some(done => canonicalDigest(done.ref) === canonicalDigest(target.ref)));
        if (!pending.length) break;
        for (const target of pending) await revoke(target);
      }
      return { path, revoked: revoked.map(target => target.ref) };
    });
  }
  requirePilot(deployment, 'deployment_adapters');
  const usesDeployment = 'dispatch' in deployment;
  const brief: PilotBrief | undefined = usesDeployment ? Object.freeze({
    runId: settings.runId, content: settings.runId + '\n', file: 'g5-proof.txt',
    baseSha: settings.baseSha, createdAt: settings.createdAt, expiresAt: settings.grantExpiresAt,
    owner: Object.freeze({ ...config.identities.owner.subject }),
    repositoryId: (await permitted('sandbox_workspace', () =>
      Promise.resolve(inspectRepository(settings.repository, 'refs/heads/main')))).repositoryId,
  }) : undefined;
  const runtime = usesDeployment ? await deployment.dispatch({
    ...custody, scope: path.scope, observer: host.observer,
    provision: () => {
      requirePilot(host.provision, 'execution_provision_unavailable');
      return host.provision();
    },
    async critiqueLedger() {
      return {
        reader: (await host.resolve('worker')).broker.transactions,
        writer: new ConnectionBroker(await host.control(), host.journal, true, config),
      };
    },
    planning: {
      brief: brief!,
      builderGrants: [agentGrant, makeGrant('dispatch', 'repository', brief!.repositoryId)],
      readExecutionRoute,
      criticReadback: controlBroker,
      briefCurrent: () => {
        const current = inspectRepository(settings.repository, 'refs/heads/main');
        return Promise.resolve(current.repositoryId === brief!.repositoryId && current.baseOid === brief!.baseSha);
      },
      successorCurrent(plan) {
        const current = inspectRepository(settings.repository, 'refs/heads/main');
        const carried = new Set(plan.planning.replan?.carried.map(proof => proof.path.taskId));
        return Promise.resolve(current.repositoryId === brief!.repositoryId
          && plan.tasks.every(task => carried.has(task.path.taskId) || task.baseRevision === current.baseOid));
      },
      async approvalCurrent(approval, grant) {
        return db.run(principal.context, commandRead, async sql => {
          const head = await readGoalHead(sql, goalPath, config.environmentId);
          if (head.plan_id !== approval.path.planId || head.scope_epoch !== approval.scopeEpoch || head.workflow_fenced
              || head.recovery_readback || head.workflow_terminal_pending) return false;
          const current = await latestPlanDecision(sql, approval.path);
          if (!current || canonicalDigest(approval) !== canonicalDigest(current)) return false;
          if (isDispatchableGoalHead(head, approval.path.planId, approval.scopeEpoch)) {
            await checkCoveredGrant(sql, approval, grant);
          } else {
            if (canonicalDigest(grantRef(grant)) !== canonicalDigest(approval.authorization)) return false;
            await assertControlGrant(sql, grant, { path: approval.path, taskId: null });
          }
          return true;
        }).catch(() => false);
      },
      principal(context) {
        const identity = [owner, worker].find(value => value?.context === context);
        requirePilot(identity, 'pilot_planning_principal');
        return { broker: identity.broker.transactions, gate: new PolicyGate(identity.broker) };
      },
    },
    async issuerSignature(claims, manifest) {
      const { readAttestationSignature } = await import('./g5-pilot-attempt.ts');
      return readAttestationSignature(settings, claims, manifest);
    },
  }) : deployment;
  const gate = new PolicyGate(principal.broker);
  const ports = {
    grant_lookup: runtime.grant, artifact_intake: runtime.intake?.resolve?.bind(runtime.intake), plan_candidate: runtime.planCandidate, candidate_author: runtime.validateCandidate, plan_critique: runtime.attestPlan,
    plan_authority: runtime.authority?.resolvePlanDigests, approval_authority: runtime.authority?.approvalGrant,
    execution_route: runtime.authority?.reviewExecution, workflow_notice: runtime.notifyWorkflow,
  };
  for (const [name, port] of Object.entries(ports)) requirePilot(typeof port === 'function', name);
  const policy = { gate, grant: runtime.grant };
  if (verb === 'resume-checkpoint') {
    const receipt = await readRunCheckpoint(db, policy, principal.context, config.environmentId, settings.runId, 'owner-review');
    const { manifest, digest: checkpointDigest } = receipt;
    await commitRunCheckpoint(db, policy, principal.context, config.environmentId, settings.runId,
      { manifest, digest: checkpointDigest }, 'owner-review');
    return receipt;
  }
  const approvalTarget = { path, taskId: null };
  const approvalResource = { ...path, kind: 'approval', taskId: null, resourceId: path.planId } as const;
  async function ownerGrant(target = path) {
    const grant = await runtime.authority.approvalGrant(target);
    requirePilot(grant && sameSubject(grant.grantee, config.identities.owner.subject)
      && sameScope(grant.granteeScope, config.scope) && matchesApprovalResource(grant.capability.resource, target, null)
      && grant.capability.purpose === 'owner-review' && grant.capability.action === 'approve'
      && grant.capability.capabilityId === settings!.approvalCapabilityId, 'approve/owner-review');
    return grant;
  }
  async function checkCoveredGrant(sql: Sql, approval: Approval, grant: Grant) {
    const root = approval.authorization;
    const exact = canonicalDigest(grantRef(grant)) === canonicalDigest(root);
    if (exact && await controlGrantCurrent(sql, grant, { path: approval.path, taskId: null })) return;
    const { rows } = await sql.query('SELECT v2.covered_approval_grant($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) AS allowed',
      [...goalKey(path), approval.planDigest, approval.approvalId, root.grantId, root.revision, root.revokeEpoch,
        approval.owner.actorId, approval.owner.principalId, approval.path.planId, settings!.approvalCapabilityId,
        config.rolePolicy.policyId, exact ? null : grantRef(grant)]);
    if (rows[0]?.allowed !== true) throw new GrantUnavailable('grant_unavailable');
  }
  async function checkBuilderGrant(sql: Sql, approval: Approval, grant: Grant) {
    if (await controlGrantCurrent(sql, grant)) return;
    const { capability, grantee } = grant;
    const { rows } = await sql.query(`SELECT v2.covered_builder_grant($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) AS body`,
      [...goalKey(path), approval.planDigest, approval.approvalId, taskPath.taskId, grant.grantId, grant.revision,
        grant.revokeEpoch, grantee.actorId, grantee.principalId, capability.resource.kind, capability.resource.resourceId,
        capability.action, capability.capabilityId, grant.policyVersion]);
    if (!GrantRefSchema.safeParse(rows[0]?.body).success) throw new GrantUnavailable('grant_unavailable');
  }

  // The Owner authorizes the lifecycle command. A bound worker reads the
  // scoped 0060 and finance proofs independently of the Owner's command payload.
  async function lifecycleEvidence(disposition: 'complete' | 'abandon' | 'finish_cancel' = 'complete') {
    requirePilot(worker, 'completion_worker_unavailable');
    const context = worker.context;
    const broker = await controlBroker();
    return broker.run(context, { ...executionRead, snapshot: true }, async sql => {
      const head = await readGoalHead(sql, goalPath, config.environmentId);
      const phase = GoalStateSchema.safeParse(head.workflow_phase).data;
      if (!phase || head.sequence !== head.workflow_sequence || head.intake_digest
          || head.plan_id !== path.planId
          || head.workflow_fenced || head.workflow_terminal_pending || head.recovery_readback) return;
      const eligible = disposition === 'complete' ? ['executing', 'verifying'].includes(phase) && !head.workflow_needs_reconciliation
        : disposition === 'finish_cancel' ? phase === 'cancelling' : goalEdges[phase].includes('abandoned');
      if (!eligible) return;
      const { plan } = await loadPlan(sql, context, goalPath, head);
      if (plan.scopeEpoch !== head.scope_epoch) return;
      const approvedDigest = planDigest(plan);
      const approval = await latestPlanDecision(sql, path);
      if (disposition === 'complete') {
        if (approval?.decision !== 'approve' || approval.planDigest !== approvedDigest || approval.scopeEpoch !== head.scope_epoch) return;
        const completed = await completedTasks(sql, plan, approvedDigest);
        if (plan.tasks.some(({ path }) => !completed.has(path.taskId))) return;
      }
      const keys = [...goalKey(path)];
      const { rows: [proof] } = await sql.query(`SELECT v2.binding('dispatch') AS authorized,
        EXISTS (SELECT 1 FROM v2.leases WHERE (scope_id,goal_id)=($1,$2) AND state<>'released')
          OR EXISTS (SELECT 1 FROM v2.scheduler_claims WHERE (scope_id,goal_id)=($1,$2)
            AND ($6 AND disposition IN ('active','leased') OR disposition='leased' AND verified_stop_digest IS NULL))
          OR EXISTS (SELECT 1 FROM v2.reasoning_segments WHERE (scope_id,goal_id)=($1,$2)
            AND status NOT IN ('complete','reconciled'))
          OR EXISTS (SELECT 1 FROM v2.pilot_critic_turns WHERE (scope_id,goal_id)=($1,$2) AND NOT lease_closed)
          OR EXISTS (SELECT 1 FROM v2.delivery_attempts d LEFT JOIN LATERAL (
            SELECT status,evidence_digest FROM v2.effect_receipts r WHERE
              (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
              (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
            ORDER BY sequence DESC LIMIT 1
          ) latest ON true WHERE (d.scope_id,d.goal_id)=($1,$2)
            AND latest.status IS DISTINCT FROM 'confirmed' AND latest.status IS DISTINCT FROM 'absent'
            AND NOT ${rejectedPublishDelivery}
            AND NOT (COALESCE(latest.status,'unknown')='unknown' AND EXISTS (
              SELECT 1 FROM v2.g5_publish_pull_successors p JOIN v2.scheduler_claims c
                USING (scope_id,goal_id,plan_id,task_id,request_id,request_digest,run_id,attempt_id)
              WHERE (p.scope_id,p.goal_id,p.plan_id,p.task_id,p.run_id,p.action_id,p.attempt_id)=
                (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
                AND c.disposition='stopped_for_successor')))
          OR EXISTS (SELECT 1 FROM v2.g5_publish_quarantines q WHERE (q.scope_id,q.goal_id)=($1,$2) AND v2.g5_quarantine_fenced(q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest))
          OR ($6 AND (EXISTS (
            SELECT 1 FROM v2.scheduler_claims c LEFT JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
            WHERE (c.scope_id,c.goal_id,c.plan_id,c.plan_digest,c.approval_id)=($1,$2,$3,$4,$5)
              AND c.disposition='succeeded' AND NOT EXISTS (
                SELECT 1 FROM v2.usage_reservations u JOIN v2.usage_ledger l
                  ON (l.scope_id,l.invocation_id,l.account_id,l.kind)=(u.scope_id,u.invocation_id,u.account_id,'settlement')
                WHERE (u.scope_id,u.goal_id,u.plan_id,u.task_id,u.run_id,u.invocation_id)=
                  (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,e.body->>'invocationId')
                  AND l.body->>'outcome' IN ('succeeded','failed') AND l.body#>>'{cost,kind}' IS DISTINCT FROM 'unknown'))))
          OR EXISTS (SELECT 1 FROM v2.usage_reservations u WHERE (u.scope_id,u.goal_id)=($1,$2) AND NOT EXISTS (
            SELECT 1 FROM v2.usage_ledger l WHERE (l.scope_id,l.invocation_id,l.account_id,l.kind)=
              (u.scope_id,u.invocation_id,u.account_id,'settlement') AND l.body->>'outcome' IN ('succeeded','failed')
              AND l.body#>>'{cost,kind}' IS DISTINCT FROM 'unknown')) AS outstanding,
        (SELECT jsonb_agg(c.completion ORDER BY c.task_id,c.request_id) FROM v2.scheduler_claims c
          WHERE (c.scope_id,c.goal_id,c.plan_id,c.plan_digest,c.approval_id)=($1,$2,$3,$4,$5)
            AND c.disposition='succeeded') AS completions,
        (SELECT jsonb_agg(l.body ORDER BY u.invocation_id) FROM v2.usage_reservations u JOIN v2.usage_ledger l
          ON (l.scope_id,l.invocation_id,l.account_id,l.kind)=(u.scope_id,u.invocation_id,u.account_id,'settlement')
          WHERE (u.scope_id,u.goal_id)=($1,$2)) AS settlements`, [...keys, path.planId, approvedDigest, approval?.approvalId ?? null, disposition === 'complete']);
      const carried = plan.planning.replan?.carried ?? [];
      if (proof?.authorized !== true || proof.outstanding !== false || disposition === 'complete'
          && ((Array.isArray(proof.completions) ? proof.completions.length : 0) + carried.length !== plan.tasks.length)) return;
      return { planDigest: approvedDigest, scopeEpoch: plan.scopeEpoch, reference: EvidenceRefSchema.parse({
        evidenceId: canonicalDigest({ path, disposition }),
        revision: plan.revision, digest: canonicalDigest({ approvedDigest, approvalId: approval?.approvalId ?? null,
          disposition, completions: proof.completions ?? [], ...(carried.length > 0 && { carried }), settlements: proof.settlements ?? [] }),
      }) };
    });
  }

  let runReview: { approvalId: string; planDigest: string; readiness?: 'eligible' | 'queued' | 'confirm_run' | 'blocked' } | undefined;
  const authority: CommandAuthority = {
    ...runtime.authority,
    resolvePlanDigests: runtime.authority.resolvePlanDigests,
    ...(runtime.authority.resolveRenewalDigests && { resolveRenewalDigests: runtime.authority.resolveRenewalDigests }),
    reviewExecution: verb !== 'run-card' ? runtime.authority.reviewExecution : async (goal, plan, approval) => {
      const review = runReview;
      if (!review) return runtime.authority.reviewExecution(goal, plan, approval);
      requirePilot(approval.approvalId === review.approvalId && planDigest(plan) === review.planDigest
        && approval.planDigest === review.planDigest && approval.scopeEpoch === plan.scopeEpoch, 'pilot_run_approval_binding');
      // Report the authority result used to issue this review.
      const readiness = await runtime.authority.reviewExecution(goal, plan, approval);
      review.readiness = readiness;
      return readiness;
    },
    ...(runtime.authority.reviewExecutionAtDecision && {
      reviewExecutionAtDecision: runtime.authority.reviewExecutionAtDecision,
    }),
    resolveDecision: () => Promise.reject(new PilotBlocked('owner_review_required')),
    resolveReplan: runtime.authority.resolveReplan ?? (() => Promise.reject(new PilotBlocked('replan_authority_unavailable'))),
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
    authorizeAdmission: (_context, _approvalId, live) => ownerGrant(live.plan.path),
    ...(finalize && {
      verifyLifecycleCompletion: async (context, target) => context === owner?.context && target.goalId === path.goalId
        && sameScope(target.scope, path.scope) && Boolean(await lifecycleEvidence()),
      async reconcileLifecycle(context, target, control, { sql, commandId }) {
        if (context !== owner?.context || target.goalId !== path.goalId || !sameScope(target.scope, path.scope)) return false;
        if (control.kind !== 'complete' && control.kind !== 'abandon' && control.kind !== 'finish_cancel') return false;
        const observed = await lifecycleEvidence(control.kind);
        if (!observed || canonicalDigest(observed.reference) !== canonicalDigest(control.evidence)) return false;
        if (control.kind !== 'complete') {
          const { rows: [result] } = await sql.query('SELECT v2.dispose_g5_terminal_claims($1,$2,$3) AS disposed',
            [...goalKey(path), control.kind]);
          if (result?.disposed !== true) return false;
        }
        if (control.kind === 'abandon') {
          if (!reason || control.reason.evidenceId !== commandId || control.reason.digest !== canonicalDigest(reason)
              || control.reason.revision !== 1) return false;
          const request = await ingressRequest({ grant: runtime.grant }, context, 'goal.control.owner',
            goalResource(target), executionRead.purpose, { correlationId: commandId });
          if (!request.grant) return false;
          const { grantId, revision, revokeEpoch } = request.grant;
          await sql.query('SELECT v2.record_g5_abandon($1,$2,$3,$4,$5,$6,$7,$8)',
            [...goalKey(path), commandId, reason, control.reason.digest, grantId, revision, revokeEpoch]);
        }
        return true;
      },
    }),
  };

  const file = 'g5-proof.txt';
  const defaultWrite = { key: path.goalId, baseSha: settings.baseSha, baseRef: 'refs/heads/main', file };
  let write = defaultWrite;
  let workspace = await permitted('sandbox_workspace', () => Promise.resolve(workspaceEntry({
    scope: config.scope, repository: settings.repository, ref: write.baseRef, tenantRoot: settings.tenantRoot,
    worktreeRoot: settings.worktreeRoot, credentialRef: settings.credentialRef, allowedPaths: [file],
  })));
  const repositoryId = workspace.repositoryId;
  let taskPath = { ...path, taskId: 'g5-proof' };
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
    if (plan?.planning.parent && plan.planning.replan) {
      const pin = runtime.successorPlan?.(plan.path);
      const planning = { ...plan.planning };
      delete planning.replan;
      requirePilot(pin && plan.path.goalId === rootPath.goalId && sameScope(plan.path.scope, rootPath.scope)
        && planDigest(pin) === planDigest({ ...plan, planning }) && plan.risk === 'low'
        && plan.approvalCapabilityId === settings.approvalCapabilityId && sameSubject(plan.requestedBy, config.identities.worker.subject)
        && plan.planning.repositories.length === 1 && plan.planning.repositories[0]?.repositoryId === repositoryId
        && plan.planning.repositories[0].installationId === String(pilotTarget.installationId)
        && plan.tasks.every(task => task.risk === 'low' && task.repositoryId === repositoryId
          && task.allowedPaths.length === 1 && /^g5-proof(?:-[a-z0-9-]+)?\.txt$/u.test(task.allowedPaths[0]!)
          && task.commands.length === 1
          && canonicalDigest(task.commands[0]?.argv) === canonicalDigest(pilotProofArgv(task.allowedPaths[0]!, settings.runId))
          && task.allowedActions.length === builderGrants.length && builderGrants.every(grant => task.allowedActions.some(action =>
            canonicalDigest(action.capability) === canonicalDigest(grant.capability)
              && canonicalDigest(action.grant) === canonicalDigest(grantRef(grant)) && action.tool === null
              && action.argumentsDigest === (grant.capability.action === 'dispatch'
                ? sandboxPublishArguments(taskWrite(task), pilotTarget.repositoryId)
                : canonicalDigest({ write: taskWrite(task), agentId: settings.agentId }))))),
      'pilot_successor_envelope');
      return plan;
    }
    const task = plan?.tasks[0];
    requirePilot(plan && task && samePlan(plan.path, path) && plan.tasks.length === 1 && sameTask(task.path, taskPath)
      && plan.risk === 'low' && task.risk === 'low' && task.dependencies.length === 0
      && plan.scopeEpoch === principal.context.scopeEpoch
      && plan.approvalCapabilityId === settings.approvalCapabilityId
      && sameSubject(plan.requestedBy, config.identities.worker.subject)
      && !plan.planning.parent && !plan.planning.replan
      && task.repositoryId === repositoryId && task.baseRevision === defaultWrite.baseSha
      && task.allowedPaths.length === 1 && task.allowedPaths[0] === file
      && task.commands.length === 1
      && canonicalDigest(task.commands[0]?.argv) === canonicalDigest(pilotProofArgv(file, settings.runId))
      && canonicalDigest(task.allowedActions.map(canonicalDigest).sort()) === canonicalDigest(actions.map(canonicalDigest).sort())
      && plan.planning.repositories.length === 1
      && plan.planning.repositories[0]?.installationId === String(pilotTarget.installationId)
      && (!(attemptVerb || usesDeployment) || plan.planning.repositories[0].repositoryId === repositoryId),
    'pilot_plan_binding');
    return plan;
  };

  async function requireCurrentBase(plan: PlanVersion) {
    const carried = new Set(plan.planning.replan?.carried.map(proof => proof.path.taskId));
    await db.run(principal.context, commandRead, async sql => {
      for (const task of plan.tasks) {
        if (!carried.has(task.path.taskId)) {
          requirePilot(await g5EffectiveBase(sql, task) === workspace.baseOid, 'g5_unverified_base_refresh');
        }
      }
    });
  }

  // The command names the epoch of the plan it acts on. A material successor advances the plan epoch while the
  // membership epoch stays, so only a plan without a successor report must also match the caller's membership epoch.
  // Membership itself is proven separately by the readiness check and by every tenant-bound transaction.
  const commandEpochCurrent = (plan: PlanVersion, context: TenantContext) => String(plan.scopeEpoch) === confirmation
    && (Boolean(plan.planning.replan) || plan.scopeEpoch === context.scopeEpoch);

  function taskWrite(task: PlanTask) {
    const file = task.allowedPaths[0]!;
    const key = file === defaultWrite.file && task.path.taskId === 'g5-proof' ? defaultWrite.key
      : canonicalDigest({ goal: goalPath, taskId: task.path.taskId, file });
    return { ...defaultWrite, key, baseSha: task.baseRevision, file };
  }

  if (quarantineVerb) {
    // Owner-only. The Goal lock, the control grant and the resolution row are checked in one transaction.
    const actor = owner!;
    const current = await read(actor);
    requirePilot(current.plan && planDigest(current.plan) === digest.parse(reviewId)
      && commandEpochCurrent(current.plan, actor.context), 'pilot_queue_binding');
    const goal = [scopeKey(path.scope), path.goalId] as const;
    const ownerRun = async <T>(work: (sql: Sql) => Promise<T>) => {
      try { return await (await controlBroker()).run(actor.context, executionRead, work); }
      catch (error) {
        if (error instanceof QuarantineResolutionDenied) throw new PilotBlocked(error.reason, { cause: error });
        if (error instanceof PolicyDenied) throw new PilotBlocked('quarantine_owner_denied', { cause: error });
        throw error;
      }
    };
    if (verb === 'quarantines') return { path, open: await ownerRun(sql => listOpenQuarantines(sql, actor.context, goal)) };
    const adopt = verb === 'quarantine-adopt';
    const command: QuarantineCommand = { goal, evidenceDigest: digest.parse(args[4]), disposition: adopt ? 'adopt' : 'reject',
      commandId: id.parse(args[5]), reason: z.string().trim().min(1).max(512).parse(args[6]) };
    const attempt = (step: 'adopt-readback' | 'reconcile'): Promise<unknown> =>
      runPilotDispatch(config, host, [step, path.goalId, reviewId!, confirmation!, id.parse(args[7])]);
    // A crash after the resolution commits leaves the delivery quarantined. The resubmitted command finishes it.
    const confirmAdoption = async () => { if (adopt) await attempt('reconcile'); };
    const request = await ingressRequest({ grant: runtime.grant }, actor.context, 'goal.control.owner', goalResource(path),
      'execution', { correlationId: command.commandId });
    requirePilot(request.grant, 'quarantine_control_grant');
    const grant = request.grant;
    const ownerGate = new PolicyGate(actor.broker, () => { throw new PilotBlocked('policy_receipt_unavailable'); });
    const authorized = <T>(work: (sql: Sql) => Promise<T>) => ownerRun(async sql => {
      await ownerGate.checkIn(sql, actor.context, request, { kind: 'explain' }, {
        load: async () => ({ goalOwner: (await readGoalOwner(sql, path)).owner }),
      });
      return work(sql);
    });
    const replayed = await authorized(sql => readQuarantineResolution(sql, actor.context, command));
    if (replayed) {
      await confirmAdoption();
      return replayed;
    }
    // Adoption reads the remote through the attempt's own custody before the Owner transaction opens.
    const proof = adopt ? await attempt('adopt-readback').catch((error: unknown) => {
      if (error instanceof PilotBlocked) throw new PilotBlocked('quarantine_adopt_unproven', { cause: error });
      throw error;
    }) : undefined;
    const proven = QuarantineProofSchema.safeParse(proof).data;
    requirePilot(!adopt || proven, 'quarantine_adopt_unproven');
    const resolved = await authorized(sql => resolvePublishQuarantine(sql, actor.context, command, grant, proven));
    await confirmAdoption();
    return resolved;
  }

  if (attemptVerb) {
    const attempt = settings.attempt;
    requirePilot(attempt, 'attempt_config');
    const [{ attemptIds, attestAttempt, checkExecutionBinding, exportAttempt, exportAttestation, importAttestation,
      isolationFor, observeAdoption, readAttempt, readPublishEvidence, readReceipt, reconcileAttempt, reconcilePublishAbsence, receiveClaimHandover, verifyRemoteReceipt },
      { G5ManifestSchema, G5WorkerProofSchema }] = await Promise.all([
      import('./g5-pilot-attempt.ts'), import('../src/entry/g5-attempt-contracts.ts'),
    ]);
    const context = principal.context;
    const requestId = claimRequestId!;
    const exactDigest = digest.parse(reviewId);
    const assertedEpoch = revision.parse(Number(confirmation));
    requirePilot(String(assertedEpoch) === confirmation, 'pilot_queue_binding');
    // A claim chooses the task. Export and proof issuance must use that exact task.
    if ((!readback && !handover) || assertedEpoch !== context.scopeEpoch) {
      const historical = readback || handover;
      const current = historical ? await db.run(context, dispatchRead, async sql => {
        const { rows: [claim] } = await sql.query(`SELECT plan_id FROM v2.scheduler_claims
          WHERE (scope_id,goal_id,request_id,plan_digest,scope_epoch)=($1,$2,$3,$4,$5)`,
        [...goalKey(goalPath), requestId, exactDigest, assertedEpoch]);
        requirePilot(claim, 'scheduler_claim');
        const head = await readGoalHead(sql, goalPath, config.environmentId);
        return (await loadPlan(sql, context, goalPath, head, id.parse(claim.plan_id))).plan;
      }) : (await read(principal)).plan;
      if (current?.planning.replan) {
        const selected = requirePlan(current);
        requirePilot(planDigest(selected) === exactDigest && selected.scopeEpoch === assertedEpoch, 'pilot_queue_binding');
        if (!historical) await requireCurrentBase(selected);
        const { rows: [claim] } = await db.run(context, dispatchRead, sql => sql.query(`SELECT task_id FROM v2.scheduler_claims
          WHERE (scope_id,goal_id,plan_id,request_id,plan_digest,scope_epoch)=($1,$2,$3,$4,$5,$6)`,
        [...goalKey(selected.path), selected.path.planId, requestId, exactDigest, assertedEpoch]));
        const task = selected.tasks.find(candidate => candidate.path.taskId === claim?.task_id);
        requirePilot(task && !selected.planning.replan?.carried.some(proof => proof.path.taskId === task.path.taskId), 'scheduler_claim');
        path = selected.path;
        taskPath = task.path;
        write = taskWrite(task);
        if (!historical) write = { ...write, baseSha: workspace.baseOid };
        workspace = workspaceEntry({ ...settings, scope: path.scope, ref: write.baseRef, allowedPaths: [write.file] });
      } else {
        requirePilot(assertedEpoch === context.scopeEpoch, 'pilot_queue_binding');
        if (!historical && current && workspace.baseOid !== defaultWrite.baseSha) {
          await requireCurrentBase(requirePlan(current));
          write = { ...defaultWrite, baseSha: workspace.baseOid };
        }
      }
    }
    const queue = { path, planDigest: exactDigest, scopeEpoch: assertedEpoch };
    const legacyReceiptGoalId = readback && requestId === canonicalDigest({ queue, taskPath }) ? path.goalId : undefined;
    const succession = await db.run(context, dispatchRead, sql => readClaimSuccession(sql, taskPath, requestId, 'successor'));
    const buildManifest = (approvalId: string, approvalGrantPolicyVersion: string, legacy = false) => {
      const { executionRunId, ...identifiers } = attemptIds(legacy ? { task: taskPath } : { scope: path.scope, requestId });
      return G5ManifestSchema.parse({
        request: { version: 2, path: { ...taskPath, executionRunId }, ...identifiers, provider: 'codex', role: 'builder',
          operation: 'start', planDigest: exactDigest, scopeEpoch: assertedEpoch, approvalId, claimRequestId: requestId,
          sessionId: context.sessionId,
          repositoryId, worktreeId: workspace.worktreeId, leaseEpoch: succession?.leaseEpoch ?? attempt.leaseEpoch, write },
        workspace: { ...workspace, baseOid: write.baseSha },
        subject: context.principal.subject, agentId: settings.agentId, agentGrant: info.builderGrants[0],
        queueId: attempt.queueId, approvalGrantPolicyVersion, timeoutMs: 60_000,
        prompt: proofFilePrompt(settings.runId),
      });
    };
    if (handover) {
      return permitted('claim_handover', () => db.run(context, dispatchRead, async sql => {
        requirePilot(succession, 'claim_successor_receipt');
        const { rows: [claim] } = await sql.query(`SELECT approval_id FROM v2.scheduler_claims
          WHERE (scope_id,goal_id,plan_id,task_id,request_id,plan_digest,scope_epoch)=($1,$2,$3,$4,$5,$6,$7)`,
        [...goalKey(taskPath), taskPath.planId, taskPath.taskId, requestId, exactDigest, queue.scopeEpoch]);
        requirePilot(claim, 'scheduler_claim');
        let source;
        if (verb === 'handover') {
          requirePilot(args[5] && isAbsolute(args[5]), 'claim_handover_source');
          const approval = await latestPlanDecision(sql, path);
          requirePilot(approval?.decision === 'approve' && approval.approvalId === claim.approval_id
            && approval.planDigest === exactDigest && approval.scopeEpoch === queue.scopeEpoch, 'owner_approval_binding');
          await checkCoveredGrant(sql, approval, await ownerGrant());
          for (const grant of builderGrants) await checkBuilderGrant(sql, approval, grant);
          source = { directory: args[5], async checkCurrent() {
            const head = await lockGoal(sql, taskPath);
            requirePilot(isDispatchableGoalHead(head, taskPath.planId, queue.scopeEpoch), 'claim_handover_inactive');
            const { rows } = await sql.query(`SELECT 1 FROM v2.scheduler_claims
              WHERE (scope_id,request_id)=($1,$2) AND disposition='active' AND expires_at > clock_timestamp()`,
            [scopeKey(taskPath.scope), requestId]);
            requirePilot(rows.length === 1, 'claim_handover_inactive');
          } };
        }
        return receiveClaimHandover(settings, buildManifest(id.parse(claim.approval_id), config.rolePolicy.policyId),
          succession.checkpointDigest, sql, host.journal, source);
      }));
    }
    const stored = verb === 'export' ? undefined : await permitted('attempt_export_required',
      () => readAttempt(settings, path.scope, requestId, legacyReceiptGoalId));
    const previous = stored?.manifest;
    if (previous) {
      if (readback && previous.request.write) write = { ...write, baseSha: previous.request.write.baseSha };
      const expected = buildManifest(previous.request.approvalId, config.rolePolicy.policyId, stored.legacy);
      // Readback can reconcile an attempt exported before the proof-file prompt changed.
      if (readback) {
        const priorPrompt = 'Write exactly ' + JSON.stringify(settings.runId) + ' followed by a newline to '
          + write.file + '. Do not modify other files.';
        if (previous.prompt === priorPrompt) expected.prompt = priorPrompt;
      }
      requirePilot(canonicalDigest(previous) === canonicalDigest(expected), 'attempt_manifest_binding');
      if (readback) {
        const boundReadback = <T>(read: (sql: Sql) => Promise<T>) => permitted('attempt_receipt', () =>
          db.run(context, executionRead, async sql => {
          const { rowCount } = await sql.query(`SELECT 1 FROM v2.scheduler_claims WHERE
            (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,request_id)=($1,$2,$3,$4,$5,$6,$7,$8)`,
          [scopeKey(path.scope), path.goalId, path.planId, taskPath.taskId, exactDigest, assertedEpoch,
            previous.request.approvalId, previous.request.claimRequestId]);
          requirePilot(rowCount === 1, 'receipt_scheduler_claim');
          return read(sql);
        }));
        const localReceipt = (sql: Sql) => readReceipt(settings, previous, pilotTarget, sql);
        if (verb === 'receipt') return boundReadback(localReceipt);
        const terminal = !stored.legacy && await boundReadback(async sql => {
          const head = await readGoalHead(sql, goalPath, config.environmentId);
          const state = GoalStateSchema.safeParse(head.workflow_phase).data;
          if (state && ['completed', 'cancelled', 'abandoned'].includes(state)) {
            return { status: state, sequence: head.workflow_sequence };
          }
        });
        if (terminal) return terminal;
        // Commissioned deployments keep their signed token authority.
        const readRemote = usesDeployment ? runtime.attempt?.readRemote : host.readRemote ?? runtime.attempt?.readRemote;
        requirePilot(readRemote, 'remote_readback_unavailable');
        if (stored.legacy) {
          const receipt = await boundReadback(localReceipt);
          const { ref } = await permitted('remote_readback', () => verifyRemoteReceipt(settings, previous, pilotTarget, receipt, readRemote));
          return { ...receipt, ref };
        }
        const recordObservation = async (work: (sql: Sql) => Promise<void>) =>
          (await controlBroker()).run(context, executionRead, work);
        if (verb === 'adopt-readback') {
          const quarantined = await boundReadback(sql => readPublishEvidence(settings, previous, pilotTarget, sql, true, true));
          return permitted('remote_readback', () => observeAdoption(settings, previous, pilotTarget, quarantined, readRemote, recordObservation));
        }
        const evidence = await boundReadback(sql => readPublishEvidence(settings, previous, pilotTarget, sql, true, false, verb === 'reconcile'))
          .catch((error: unknown) => {
            if (error instanceof PilotBlocked && error.message === 'publish_ledger_receipt') return undefined;
            throw error;
          });
        if (!evidence) return permitted('remote_readback', () =>
          reconcilePublishAbsence(settings, previous, pilotTarget, readRemote, recordObservation,
            legacy && { ...legacy, environmentId: config.environmentId, policyDigest: config.policyDigest,
              logicalRunId: 'goal-' + workflowKey(config.environmentId, previous.request.path),
              deploymentReceipt: config.legacyDeploymentReceiptDigest ? {
                path: join(config.custody.directory, 'legacy-deployment-' + previous.request.attemptId + '.json'),
                digest: config.legacyDeploymentReceiptDigest,
              } : undefined,
              ownerKeyDigest: async () => g5OwnerSpkiDigest(await withConnection(await host.control(),
                sql => readG5OwnerKey(sql, config.environmentId))),
              readManifest: async () => (await readAttempt(settings, path.scope, requestId)).manifest }));
        return permitted('remote_readback', () =>
          reconcileAttempt(settings, previous, pilotTarget, evidence, readRemote, config.environmentId, recordObservation));
      }
    }

    const plan = requirePlan((await read(principal)).plan);
    requirePilot(planDigest(plan) === exactDigest, 'pilot_queue_binding');
    await requireCurrentBase(plan);
    const approval = await db.run(context, dispatchRead, sql => latestPlanDecision(sql, path));
    requirePilot(approval?.decision === 'approve', 'owner_approval');
    const grant = await ownerGrant();
    requirePilot(grant.policyVersion === config.rolePolicy.policyId, 'owner_approval_binding');
    const checkAttemptGrants = (sql: Sql) => permitted('attempt_live_grants', async () => {
      await checkCoveredGrant(sql, approval, grant);
      for (const builderGrant of builderGrants) await checkBuilderGrant(sql, approval, builderGrant);
      const { rowCount } = await sql.query('SELECT 1 FROM v2.task_fences WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)',
        [scopeKey(path.scope), path.goalId, path.planId, taskPath.taskId]);
      requirePilot(rowCount === 0, 'attempt_task_fenced');
    });
    const scheduler = new Scheduler(db, checkAttemptGrants);
    const admit = () => scheduler.admit(context, { ...queue, path: taskPath, approvalId: approval.approvalId,
      requestId });
    if (!await admit()) {
      // A bound or expired claim may fail before the scheduler reaches its grant callback.
      await db.run(context, dispatchRead, checkAttemptGrants);
      throw new PilotBlocked('scheduler_admit');
    }
    const manifest = buildManifest(approval.approvalId, grant.policyVersion);
    const bound = () => db.run(context, dispatchRead, sql => checkExecutionBinding(sql, manifest));
    if (verb === 'export') return permitted('attempt_export', () => exportAttempt(settings, manifest, async () => {
      if (!await bound() && runtime.attempt?.provision) await runtime.attempt.provision(isolationFor(manifest));
      requirePilot(await bound(), 'execution_binding');
      requirePilot(await admit(), 'scheduler_admit');
    }));
    requirePilot(canonicalDigest(previous) === canonicalDigest(manifest) && await bound(), 'attempt_manifest_binding');
    if (verb === 'attest-import') {
      requirePilot(args[5] === '--in' && args[6], 'attempt_attest_usage');
      const input = args[6];
      return permitted('worker_attestation_import', () => importAttestation(config, settings, context, manifest, input, host.observer));
    }
    const expiry = G5WorkerProofSchema.shape.claims.shape.expiresAt.safeParse(args[5]);
    requirePilot(expiry.success, 'worker_proof_expiry');
    if (verb === 'attest-export') {
      requirePilot(args[6] === '--out' && args[7], 'attempt_attest_usage');
      const output = args[7];
      return permitted('worker_attestation_export', () =>
        exportAttestation(config, settings, context, manifest, expiry.data, output, host.observer));
    }
    requirePilot(runtime.attempt?.sign, 'worker_issuer_unavailable');
    return permitted('worker_attestation', () =>
      attestAttempt(config, settings, context, manifest, expiry.data, runtime.attempt!.sign!, host.observer));
  }

  const connection = Connection.lazy({ address: config.temporal.frontendAddress, connectTimeout: '4 seconds' });
  const client = new Client({ connection, namespace: settings.namespace });
  async function executionRouteBusy(sql: Sql, goal: PlanPath) {
    // A leased claim occupies the product's route until reconciliation, even after its pre-lease deadline.
    const { rows: [state] } = await sql.query(`SELECT EXISTS (
      SELECT 1 FROM v2.scheduler_claims c JOIN v2.goals g USING (scope_id, goal_id)
      WHERE c.scope_id=$1 AND c.goal_id<>$2 AND g.body->>'environmentId'=$3
        AND (c.disposition='leased' OR
          (c.disposition='active' AND c.expires_at > clock_timestamp()))
    ) AS busy WHERE v2.binding('dispatch')`, [...goalKey(goal), config.environmentId]);
    return typeof state?.busy === 'boolean' ? state.busy : undefined;
  }
  const schedulerFor = (queue: { planDigest: string; scopeEpoch: number }, broker = db) => {
    const checkClaimGrants = async (sql: Sql) => {
      const approval = await latestPlanDecision(sql, path);
      const approvalGrant = await ownerGrant();
      requirePilot(approval?.decision === 'approve' && approval.planDigest === queue.planDigest
        && approval.scopeEpoch === queue.scopeEpoch && approvalGrant.policyVersion === config.rolePolicy.policyId, 'owner_approval_binding');
      await requireClaimGrant('approve/owner-review', () => checkCoveredGrant(sql, approval, approvalGrant));
      await requireClaimGrant('dispatch/repository', () => checkBuilderGrant(sql, approval, repositoryGrant));
      await requireClaimGrant('use/agent', () => checkBuilderGrant(sql, approval, agentGrant));
    };
    const scheduler = new Scheduler(broker, checkClaimGrants,
      async (sql, goal) => await executionRouteBusy(sql, goal) === false);
    return { scheduler, checkClaimGrants };
  };
  let routeIdentity: Promise<Identity> | undefined;
  async function readExecutionRoute(expected: PlanVersion) {
    const attempt = settings?.attempt;
    if (!attempt) return;
    const identity = worker ?? await (routeIdentity ??= host.resolve('worker'));
    if (identity.context.channel !== 'worker' || identity.context.principal.role !== 'service') return;
    const route = await identity.broker.transactions.run(identity.context, dispatchRead, async sql => {
      const head = await readGoalHead(sql, goalPath, config.environmentId);
      if (!head.workflow_key || !head.workflow_lineage || head.plan_id !== expected.path.planId || head.scope_epoch !== expected.scopeEpoch
          || head.workflow_fenced || (head.workflow_needs_reconciliation && !expected.planning.replan) || head.workflow_terminal_pending
          || head.recovery_readback || !['awaiting_approval', 'executing', 'replanning'].includes(head.workflow_phase ?? '')) return;
      const { plan } = await loadPlan(sql, identity.context, goalPath, head);
      requirePlan(plan);
      const task = plan.tasks.find(task => !plan.planning.replan?.carried.some(proof => proof.path.taskId === task.path.taskId));
      if (!task) return;
      const exactDigest = planDigest(plan);
      if (exactDigest !== planDigest(expected)) return;
      if (isDispatchableGoalHead(head, plan.path.planId, plan.scopeEpoch)) {
        const approval = await latestPlanDecision(sql, plan.path);
        if (approval?.decision !== 'approve' || approval.planDigest !== exactDigest || approval.scopeEpoch !== plan.scopeEpoch) return;
        await checkCoveredGrant(sql, approval, await ownerGrant(plan.path));
        for (const builderGrant of builderGrants) await checkBuilderGrant(sql, approval, builderGrant);
      } else {
        for (const builderGrant of builderGrants) await assertControlGrant(sql, builderGrant);
      }
      const busy = await executionRouteBusy(sql, path);
      if (busy === undefined) return;
      return { workflowKey: head.workflow_key, environmentId: config.environmentId, path: plan.path, planDigest: exactDigest,
        scopeEpoch: plan.scopeEpoch, taskId: task.path.taskId, daemonId: attempt.daemonId, busy };
    });
    if (!route) return;
    const workflow = await connection.withDeadline(Date.now() + 2_000,
      () => client.workflow.getHandle(opaqueWorkflowId(route.workflowKey)).describe());
    if (workflow.status.name !== 'RUNNING' || workflow.type !== WORKFLOW_TYPE
        || workflow.taskQueue !== workflowQueues(config.environmentId, path.scope).control) return;
    return route;
  }

  // A replan decision can move the publish base. Only the control session records one, so the database
  // can tell a decision this command verified from a row the execution login wrote for itself.
  const commandDb = verb === 'renew' || verb === 'renew-probe' || finalize || verb === 'replan' ? await controlBroker() : db;
  const commands = new Commands(commandDb, policy, runtime.intake, authority);
  async function renewalResult<T>(run: () => Promise<T>) {
    try { return await run(); }
    catch (error) {
      if (error instanceof DomainDenial) throw new PilotBlocked(error.message);
      const failure = z.object({ code: z.string(), constraint: z.string().optional() }).safeParse(error).data;
      if (failure?.code === '23505' && failure.constraint === 'run_renewals_environment_id_nonce_key') {
        throw new PilotBlocked('renewal_nonce_reused');
      }
      if (error instanceof Error && ['renewal_authority_denied', 'g5_owner_renewal_environment',
        'g5_owner_renewal_signature'].includes(error.message)) throw new PilotBlocked(error.message);
      throw error;
    }
  }
  const ingress = new GoalIngress(db, commands, client, config.environmentId, policy);
  async function control<T>(run: () => Promise<T>, connectFailure = 'temporal_control') {
    const [{ NativeConnection }, { createGoalWorker }] = await Promise.all([
      import('@temporalio/worker'), import('../src/temporal/worker.ts'),
    ]);
    const native = await permitted(connectFailure, () => NativeConnection.connect({
      address: config.temporal.frontendAddress,
    }));
    try {
      const order = new GoalOrder(db, worker!.context, config.scope, commands);
      const poller = await createGoalWorker({ connection: native, namespace: settings!.namespace, buildId: 'g5-pilot',
        scope: config.scope, environmentId: config.environmentId, order, notifyWorkflow: runtime.notifyWorkflow });
      return await poller.runUntil(run);
    } finally { await native.close(); }
  }
  async function prepare(builder: Identity, reviewer: Identity) {
    const signal = new AbortController().signal;
    requirePilot(workspace.baseOid === defaultWrite.baseSha, 'sandbox_base_moved');
    if (usesDeployment) requirePilot(brief && sameSubject(brief.owner, reviewer.context.principal.subject)
      && brief.baseSha === write.baseSha && brief.repositoryId === repositoryId && brief.file === file, 'pilot_brief');
    const acceptance = brief ? [{ assertionId: pilotProofAcceptance, evidence: pilotBriefEvidence(path, brief).evidence.ref }] : [];
    const commandId = 'verify-file';
    const dodId = 'proof-file';
    const checks = [{ taskId: taskPath.taskId, bindings: [{
      dodId, commandId, owner: brief?.owner ?? builder.context.principal.subject, environmentId: config.environmentId, acceptance,
    }] }];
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
    const requirePreparePlan = (plan: PlanVersion) => {
      requirePlan(plan);
      if (!brief) return;
      const task = plan.tasks[0]!;
      requirePilot(canonicalDigest(plan.planning.checks) === canonicalDigest(checks)
        && acceptance.every(({ evidence }) => plan.evidence.some(ref => canonicalDigest(ref) === canonicalDigest(evidence)))
        && task.dod.length === 1, 'pilot_plan_binding');
    };
    if (existing?.plan) requirePreparePlan(existing.plan);
    for (const builderGrant of builderGrants) {
      const current = () => db.run(reviewer.context, commandRead, sql => assertControlGrant(sql, builderGrant));
      try { await current(); }
      catch (error) {
        if (!(error instanceof Error && error.message === 'grant_unavailable')) throw error;
        await waitFor(async () => {
          try {
            await withPilotMutation(async admin => {
              try { await current(); }
              catch (again) {
                if (!(again instanceof Error && again.message === 'grant_unavailable')) throw again;
                await permitted('grant.issue_root', () => admin.issueRootGrant(reviewer.context, builderGrant, builderGrant.grantId));
              }
            });
            return true;
          } catch (error) {
            if (error instanceof PilotBlocked && error.message === 'prepare_in_progress') return null;
            throw error;
          }
        }, 'prepare_in_progress');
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

    const created = existing
      ? await commands.bindLegacyPilotRequest(reviewer.context, goalPath, config.environmentId, settings!.runId)
      : (await ingress.submit(reviewer.context, { ...fields('create', 0), kind: 'create_goal',
        request: { requestNamespace: pilotRequestNamespace, requestId: settings!.runId, requestRevision: 1 },
        goal: { version: 1, path: goalPath, owner: brief?.owner ?? reviewer.context.principal.subject, environmentId: config.environmentId,
          phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Write one G5 proof file', createdAt: settings!.createdAt } })).event;
    if (existing) await ingress.wake(reviewer.context, created.path, true);
    let plan = existing?.plan;
    if (!plan) {
      const task: PlanTask = { version: 1, path: taskPath, title: 'Write g5-proof.txt', repositoryId,
        baseRevision: write.baseSha, risk: 'low', dependencies: [], allowedPaths: [file],
        commands: [{ commandId, argv: pilotProofArgv(file, settings!.runId) }], evidence: [], allowedActions: actions,
        dod: [{ version: 1, dodId, assertion: pilotProofAssertion(brief?.content ?? settings!.runId + '\n'),
          verificationCheckId: commandId, evidenceRequired: true }] };
      const digests = await permitted('plan_authority', () => authority.resolvePlanDigests(builder.context, path));
      const { review, ...planDigests } = digests;
      if (brief) requirePilot(review?.requirements?.acceptance?.includes(pilotProofAcceptance)
        && typeof review.readEvidence === 'function', 'pilot_brief_acceptance');
      const revision = created.sequence;
      const request: PilotPlanRequest = {
        revision, signal,
        workflowFence: pilotPlanningFence(client, created, config.environmentId),
        envelope: {
          task, installationId: String(pilotTarget.installationId),
          plan: { ...planDigests, path, revision: revision + 1, scopeEpoch: builder.context.scopeEpoch,
            requestedBy: builder.context.principal.subject, risk: 'low', approvalCapabilityId: settings!.approvalCapabilityId },
          checks: structuredClone(checks),
        },
      };
      const expectedEnvelope = structuredClone(request.envelope);
      const acceptPublished = (plan: PlanVersion) => {
        requirePreparePlan(plan);
        requirePilotCandidate({ plan, canonicalBytes: planBytes(plan), digest: planDigest(plan) }, expectedEnvelope);
        return plan;
      };
      const validate = async (candidate: Awaited<ReturnType<typeof runtime.planCandidate>>) => {
        requirePilotCandidate(candidate, expectedEnvelope);
        requirePreparePlan(candidate.plan);
        await runtime.validateCandidate(builder.context, request, candidate);
        return requirePilotCandidate(candidate, expectedEnvelope);
      };
      const build = () => permitted('plan_candidate', async () => validate(await runtime.planCandidate(builder.context, request)));
      const publish = async (candidate: Awaited<ReturnType<typeof runtime.planCandidate>>) => {
        requirePilotCandidate(candidate, expectedEnvelope);
        await ingress.submit(builder.context, { ...fields('publish', revision), kind: 'publish_plan', plan: candidate.plan });
      };
      plan = usesDeployment
        ? await permitted('plan_candidate_custody', async () => control(async () => {
          const projectionEnd = Date.now() + projectionWaitMs;
          request.projectionDeadline = performance.now() + (projectionEnd - Date.now());
          await waitForPilotProjection(async deadline => {
            const { head, plan } = await read(builder);
            if (plan) return 'match';
            if (head.workflow_sequence !== revision || head.workflow_phase !== 'intake' || !head.workflow_key
                || !head.workflow_lineage || !head.workflow_token) return null;
            return request.workflowFence(head.workflow_key, head.workflow_lineage, revision, head.workflow_token,
              { signal: request.signal, deadline: performance.now() + (deadline - Date.now()) });
          }, 'planning_projection_pending', projectionEnd);
          const { preparedPilotCandidate } = await import('./g5-pilot-attempt.ts');
          while (true) {
            const winner = (await read(builder)).plan;
            if (winner) return acceptPublished(winner);
            try {
              await permitted('run_checkpoint_source_mismatch', () => verifyPilotPlanningCheckpoint(
                reviewer.broker.transactions, reviewer.context, config.environmentId, settings!.runId));
              const candidate = await preparedPilotCandidate(settings!, path.goalId, build, validate);
              await permitted('plan_critique', () => runtime.attestPlan(builder.context, candidate, request));
              if (runtime.beforePublish) {
                await validate(candidate);
                await runtime.beforePublish(request);
              }
              await publish(candidate);
              return candidate.plan;
            } catch (error) {
              const winner = (await read(builder)).plan;
              if (winner) return acceptPublished(winner);
              if (!(error instanceof PilotTurnInProgress)) throw error;
              await delay(error.retryAfterMs > 0 ? Math.min(150, error.retryAfterMs) : 0, undefined, { signal });
            }
          }
        }))
        : await (async () => {
        const candidate = await build();
        await permitted('plan_critique', () => runtime.attestPlan(builder.context, candidate, request));
        await publish(candidate);
        return candidate.plan;
      })();
    }
    requirePreparePlan(plan);
    const candidate = plan;
    const ready = async () => {
      const { head } = await read(builder);
      return head.sequence === head.workflow_sequence && (head.workflow_phase === 'awaiting_approval'
        || head.workflow_phase === 'executing') ? true : null;
    };
    if (!await ready()) await control(() => waitFor(ready, 'review_projection_pending'));
    return { ...info, goalId: created.path.goalId, logicalRunId: opaqueWorkflowId(workflowKey(config.environmentId, created.path)),
      legacyPilotRunId: settings!.runId, createReceipt: created, planDigest: planDigest(candidate), scopeEpoch: candidate.scopeEpoch };
  }
  try {
    if (replan) {
      const command = CommandSchema.parse(JSON.parse(await readFile(z.string().min(1).parse(reviewId), 'utf8')));
      requirePilot(command.path.goalId === goalPath.goalId && sameScope(command.path.scope, goalPath.scope)
        && (command.kind === 'record_replan_evidence' || (verb !== 'replan-owner-evidence' && command.kind === 'apply_replan')),
      'pilot_replan_command');
      if (verb === 'prepare-replan') {
        requirePilot(command.kind === 'apply_replan' && command.decision.impact === 'material', 'material_replan_required');
        await db.run(principal.context, dispatchRead, sql => requireReplanReconciliation(sql, goalPath));
        const replacement = requirePlan(await commands.prepareReplan(principal.context, command));
        const { tasks, planning } = replacement;
        const task = tasks.find(task => planning.replan?.affected.includes(task.path.taskId)) ?? tasks[0]!;
        const request: PilotPlanRequest = { successor: replacement, revision: command.expectedRevision,
          signal: new AbortController().signal, workflowFence: pilotReplanFence(client, workflowKey(config.environmentId, goalPath)),
          envelope: { plan: replacement, task, checks: planning.checks, installationId: String(pilotTarget.installationId) } };
        await ingress.wake(principal.context, goalPath);
        await control(async () => {
          const projectionEnd = Date.now() + projectionWaitMs;
          request.projectionDeadline = performance.now() + (projectionEnd - Date.now());
          await waitForPilotProjection(async deadline => {
            const { head } = await read(principal);
            if (head.revision !== command.expectedRevision) throw new PilotBlocked('revision_conflict');
            if (head.workflow_sequence !== command.expectedRevision || head.workflow_phase !== 'replanning'
                || !head.workflow_key || !head.workflow_lineage || !head.workflow_token) return null;
            return request.workflowFence(head.workflow_key, head.workflow_lineage, head.workflow_sequence, head.workflow_token,
              { signal: request.signal, deadline: performance.now() + (deadline - Date.now()) });
          }, 'replan_projection_pending', projectionEnd);
          const candidate = requirePilotCandidate(await runtime.planCandidate(principal.context, request), request.envelope, replacement);
          await runtime.attestPlan(principal.context, candidate, request);
          await runtime.beforePublish?.(request);
        });
        return { ...command, replacement };
      }
      if (command.kind === 'apply_replan' && command.replacement) requirePlan(command.replacement);
      const receipt = await ingress.submit(principal.context, command);
      if (command.kind === 'apply_replan' && command.decision.impact === 'material') {
        const projected = async () => (await read(principal)).head.workflow_sequence >= receipt.event.sequence ? true : null;
        if (!await projected()) await control(() => waitFor(projected, 'replan_projection_pending'));
      }
      return receipt;
    }
    if (verb === 'resume-claim') {
      const context = worker!.context;
      const { head, plan: current } = await read(principal);
      const plan = requirePlan(current);
      requirePilot(planDigest(plan) === reviewId && String(plan.scopeEpoch) === confirmation
        && head.plan_id === plan.path.planId && head.scope_epoch === plan.scopeEpoch, 'pilot_queue_binding');
      const predecessor = await db.run(context, dispatchRead, sql => readSchedulerClaim(sql, path.scope, claimRequestId!));
      const claim = predecessor?.claim;
      const task = claim && plan.tasks.find(task => sameTask(task.path, claim.path));
      if (!task || !claim || claim.planDigest !== reviewId || claim.scopeEpoch !== head.scope_epoch) return { status: 'stale_checkpoint' };
      path = plan.path;
      taskPath = task.path;
      write = taskWrite(task);
      const request = ResumeClaimSchema.parse({ path: taskPath, planDigest: claim.planDigest, scopeEpoch: claim.scopeEpoch,
        predecessorRequestId: claim.requestId, checkpointDigest: args[5],
        expectedGeneration: z.string().regex(/^(0|[1-9][0-9]*)$/u).transform(Number).parse(args[6]), commandId: args[7] });
      const { noPriorPublication, validateResumeObservation } = await import('./g5-pilot-attempt.ts');
      requirePilot(args.length === 8 || args.length === 10 && args[8] === '--legacy-proof' && args[9], 'resume_claim_usage');
      const ownerProof = args[9];
      const attempt = settings.attempt;
      requirePilot(attempt, 'attempt_config');
      const { scheduler, checkClaimGrants } = schedulerFor(request);
      let result = await scheduler.resume(context, request, () => noPriorPublication(attempt.ledgerPath, write, pilotTarget));
      if (result.status === 'reconcile_required') {
        const observedSuccessorProof = () => db.run(context, dispatchRead, async sql => (await sql.query(`SELECT 1
          FROM v2.g5_publish_absences WHERE (scope_id,goal_id,plan_id,task_id,request_id)=($1,$2,$3,$4,$5)
          UNION SELECT 1 FROM v2.g5_publish_pull_successors WHERE (scope_id,goal_id,plan_id,task_id,request_id)=($1,$2,$3,$4,$5)`,
        [...goalKey(taskPath), taskPath.planId, taskPath.taskId, request.predecessorRequestId])).rowCount === 1);
        if (!await observedSuccessorProof()) {
          // Reuse the predecessor's request and host custody before considering a new writer.
          if (ownerProof) await db.run(context, dispatchRead, checkClaimGrants);
          const reconcile = async () => {
            const legacyProof = ownerProof ? {
              bytes: await permitted('publish_absence_unproven', () => Promise.resolve(readLegacyProofBytes(ownerProof))),
              checkpointDigest: request.checkpointDigest, generation: request.expectedGeneration,
              // #587 F-01: the same continuity-aware CP2 check as resume, read while the absence writer holds the Goal row lock.
              verifyCheckpoint: () => scheduler.verifyResumeCheckpoint(context, request),
            } : undefined;
            return dispatchPilot(config, host, [
              'reconcile', path.goalId, request.planDigest, String(request.scopeEpoch), request.predecessorRequestId,
            ], legacyProof);
          };
          const reconciled: unknown = await reconcile().catch((error: unknown) => {
            if (!(error instanceof PilotBlocked)) throw error;
            return undefined;
          });
          if (reconciled !== undefined && !z.object({ status: z.literal('absent') }).safeParse(reconciled).success) {
            const pending = z.object({ status: z.literal('pull_pending'), successorRequired: z.boolean().optional() }).safeParse(reconciled);
            if (!pending.success || !pending.data.successorRequired) {
              return { status: pending.success ? 'pull_pending' : 'reconciled', requestId: request.predecessorRequestId, receipt: reconciled };
            }
          }
        }
        if (await observedSuccessorProof()) {
          result = await schedulerFor(request, await controlBroker()).scheduler.resume(context, request, undefined, true,
            (sql, logicalRunId) => validateResumeObservation(sql, request, attempt.ledgerPath, write, pilotTarget, {
              environmentId: config.environmentId, policyDigest: config.policyDigest, logicalRunId,
            }));
        } else {
          // Another caller may have committed the succession while readback was in flight.
          result = await scheduler.resume(context, request);
        }
      }
      if (result.status !== 'resumed') return result;
      const admitted = await scheduler.admit(context, result.claim).catch((error: unknown) => {
        // The succession is already durable even if its grant is no longer current.
        if (error instanceof PilotBlocked && error.cause instanceof GrantUnavailable) return false;
        throw error;
      });
      return { ...result, admitted };
    }
    if (verb === 'resume-probe') {
      // Read-only (#587), same arguments as resume-claim: the worker's own claim-successor checks, in READ ONLY snapshots
      // with no turn or Goal lock, no write, no Temporal and no model start. `drift` exits 1.
      const context = worker!.context;
      const readClaim = { ...dispatchRead, readOnly: true } as const;
      const counter = z.string().regex(/^(0|[1-9][0-9]*)$/u).transform(Number);
      const tuple = { planDigest: digest.parse(reviewId), scopeEpoch: counter.parse(confirmation),
        predecessorRequestId: claimRequestId!, checkpointDigest: digest.parse(args[5]), expectedGeneration: counter.parse(args[6]),
        commandId: id.parse(args[7]) };
      const print = (task: { planId: string | null; taskId: string | null }, classified: ResumeClassification) => {
        const record = { probe: 'resume-classification', goalId: goalPath.goalId, ...task, ...tuple, ...classified };
        return JSON.parse(canonicalize(1, record)) as typeof record;
      };
      // Bound to the command's own Goal, as resume-claim is: a missing predecessor, or one of another Goal in the
      // same scope, is drift on this tuple, never a classification of the other Goal.
      const predecessor = await db.run(context, readClaim, sql => readSchedulerClaim(sql, path.scope, claimRequestId!));
      if (!predecessor || !sameGoal(predecessor.claim.path, goalPath)) {
        const observedAt = await db.run(context, readClaim, async sql =>
          z.date().parse((await sql.query('SELECT clock_timestamp() AS now')).rows[0]?.now).toISOString());
        return print({ planId: null, taskId: null }, { status: 'drift', reasons: ['predecessor_claim'], checkpoint: null,
          renewalSteps: 0, successor: null, renewals: [], observedAt });
      }
      const request = ResumeClaimSchema.parse({ path: { ...predecessor.claim.path, scope: goalPath.scope, goalId: goalPath.goalId },
        ...tuple });
      const classified = await schedulerFor(request).scheduler.classifyResume(context, request);
      return print({ planId: request.path.planId, taskId: request.path.taskId }, classified);
    }
    if (verb === 'renew-export') {
      const [, , kind, successorId, commandId, nonce, ttlSeconds] = args;
      const claims = await renewalResult(() => commands.exportRunRenewal(owner!.context, goalPath, config.environmentId, {
        kind: z.enum(['approval', 'agent', 'repository']).parse(kind), successorId: id.parse(successorId),
        commandId: id.parse(commandId), nonce: id.parse(nonce), ttlSeconds: z.coerce.number().int().min(1).max(86_400).parse(ttlSeconds),
      }));
      return { claims, signingBytesBase64: runRenewalBytes(claims).toString('base64') };
    }
    if (verb === 'renew-probe') {
      // Read-only: the logins, runtime and renewal resolver `renew` uses, plus the planning service's own gate reader.
      // No Goal lock, no row lock, no write, no Temporal and no model start. Every database read is one read-only
      // snapshot. The gate is read before and after it and must be the same closed file both times.
      const readGate = runtime.authority.planningGate;
      requirePilot(readGate, 'planning_gate_reader');
      const before = await permitted('planning_gate_reader', () => readGate());
      const observed = await renewalResult(() => commands.probeRunRenewal(owner!.context, goalPath, config.environmentId));
      const after = await permitted('planning_gate_reader', () => readGate());
      const gateClosed = before.closed && after.closed;
      const reasons = [...observed.stale.map(key => 'stale_plan_binding:' + key), ...gateClosed ? [] : ['planning_gate_not_closed'],
        ...before.identity === after.identity ? [] : ['planning_gate_changed']];
      const record = { probe: 'renewal-resolver', ...observed, gateClosed, gate: { before, after },
        status: reasons.length ? 'denied' : 'ok', reasons };
      // Same values, keys sorted at every level, so the printed record is canonical JSON.
      return JSON.parse(canonicalize(1, record)) as typeof record;
    }
    if (finalize) {
      const expectedDigest = digest.parse(reviewId);
      const readHead = async () => {
        const { head, plan } = await read(principal);
        requirePilot(plan && planDigest(plan) === expectedDigest, 'pilot_queue_binding');
        return head;
      };
      const terminalResult = (head: Awaited<ReturnType<typeof readHead>>) =>
        ['completed', 'cancelled', 'abandoned'].includes(head.workflow_phase ?? '')
          ? { status: head.workflow_phase, sequence: head.workflow_sequence, lineage: head.workflow_lineage } : null;
      // PostgreSQL projects the terminal step before Temporal records that activity result, and only a
      // control poller of this CLI can deliver it. A finalizer that stops at the projection strands the run.
      const closeProjectedRun = async (projected: NonNullable<ReturnType<typeof terminalResult>>
        | { status: 'reconciliation_required' }, deadline: number, polling: boolean) => {
        if (!('lineage' in projected)) return projected;
        const { lineage, ...result } = projected;
        const workflowId = opaqueWorkflowId(workflowKey(config.environmentId, goalPath));
        const beforeDeadline = <R>(work: () => Promise<R>) => permitted('terminal_workflow_pending',
          () => connection.withDeadline(deadline, work));
        const workflow = await beforeDeadline(() => client.workflow.getHandle(workflowId).describe()).catch((error: unknown) => {
          // Retention deletes closed runs only, so a projected Goal without history has nothing left to close.
          if (error instanceof PilotBlocked && error.cause instanceof WorkflowNotFoundError) return undefined;
          throw error;
        });
        if (!workflow || workflow.status.name === 'COMPLETED') return result;
        // Completed, cancelled and abandoned Goals all end by returning from the workflow. Any other close is abnormal.
        requirePilot(workflow.status.name === 'RUNNING', 'terminal_workflow_abnormal');
        // Resume the run that wrote this projection. A different open run is never adopted.
        const runId = z.uuid().parse(workflow.runId);
        const firstRunId = runId === lineage ? runId
          : workflow.raw.workflowExecutionInfo?.firstRunId || (await beforeDeadline(() =>
            connection.workflowService.getWorkflowExecutionHistory({
              namespace: settings.namespace, execution: { workflowId, runId }, maximumPageSize: 1,
            }))).history?.events?.[0]?.workflowExecutionStartedEventAttributes?.firstExecutionRunId;
        requirePilot(lineage && firstRunId === lineage, 'terminal_workflow_pending');
        const close = () => waitForTerminalRun(client, workflowId, runId, deadline);
        await (polling ? close() : control(close, 'terminal_workflow_pending'));
        return result;
      };
      // A concurrent caller can commit or project the terminal command between the Owner and worker reads.
      const afterMissingProof = async (sequence: number) => {
        const current = await readHead();
        const projected = terminalResult(current);
        if (projected) return projected;
        if (current.sequence !== sequence || current.sequence !== current.workflow_sequence || current.workflow_terminal_pending) return null;
        return { status: 'reconciliation_required' } as const;
      };
      const { head: initial, plan: currentPlan } = await read(principal);
      const plan = requirePlan(currentPlan);
      requirePilot(planDigest(plan) === expectedDigest && commandEpochCurrent(plan, principal.context), 'pilot_queue_binding');
      path = plan.path;
      const projected = terminalResult(initial);
      if (projected) return await closeProjectedRun(projected, Date.now() + 35_000, false);
      const disposition = (phase: string | null | undefined) => phase === 'cancelling' ? 'finish_cancel'
        : verb === 'abandon' ? 'abandon' : 'complete';
      if (!initial.workflow_terminal_pending && initial.sequence === initial.workflow_sequence
          && !await lifecycleEvidence(disposition(initial.workflow_phase))) {
        const result = await afterMissingProof(initial.sequence);
        if (result) return await closeProjectedRun(result, Date.now() + 35_000, false);
      }
      await permitted('temporal_frontend', () => connection.ensureConnected());
      const advance = async () => {
        const head = await readHead();
        const projected = terminalResult(head);
        if (projected) return projected;
        if (head.sequence !== head.workflow_sequence || head.workflow_terminal_pending) {
          await ingress.wake(principal.context, goalPath);
          return null;
        }
        const terminal = disposition(head.workflow_phase);
        const proof = await lifecycleEvidence(terminal);
        if (!proof || proof.planDigest !== expectedDigest || proof.scopeEpoch !== head.scope_epoch) {
          return afterMissingProof(head.sequence);
        }
        const kind = terminal === 'complete' && head.workflow_phase === 'executing' ? 'verify' : terminal;
        const commandFields = fields('pilot-' + kind, head.revision);
        const control = { kind, ...(kind !== 'verify' && { evidence: proof.reference }),
          ...(kind === 'abandon' && { reason: { evidenceId: commandFields.commandId, revision: 1, digest: canonicalDigest(reason) } }) };
        try {
          await ingress.submit(principal.context, { ...commandFields, kind: 'goal_control', control });
        } catch (error) {
          if (!(error instanceof DomainDenial)) throw error;
          if (error.message === 'reconciliation_required') return afterMissingProof(head.sequence);
          if (!['revision_conflict', 'goal_terminal', 'command_id_conflict'].includes(error.message)) throw error;
        }
        return null;
      };
      return await control(async () => {
        const deadline = Date.now() + 35_000;
        const result = await waitFor(advance, 'terminal_projection_pending', deadline);
        return closeProjectedRun(result, deadline, true);
      });
    }
    await permitted('temporal_frontend', () => connection.ensureConnected());
    if (verb === 'renew') {
      const proof: unknown = JSON.parse(await readFile(z.string().min(1).parse(reviewId), 'utf8'));
      // Serialize with prepare and revoke for this Goal. A retry with the same proof returns the same receipt.
      const context = owner!.context;
      const receipt = await withGoalMutationLock(() => renewalResult(() => ingress.renewRunAuthorization(context, goalPath, proof)));
      const projected = () => db.run(context, commandRead, async sql => {
        const head = await readGoalHead(sql, goalPath, config.environmentId);
        return head.sequence === head.workflow_sequence && head.workflow_sequence >= receipt.event.sequence ? true : null;
      });
      if (!await projected()) await control(() => waitFor(projected, 'renewal_projection_pending'));
      return receipt;
    }
    if (verb === 'prepare' && goalId === '--bind-legacy') {
      const { head, plan: existing } = await read(owner!);
      requirePilot(!head.intake_digest, 'incomplete_goal_intake');
      const plan = requirePlan(existing);
      const createReceipt = await commands.bindLegacyPilotRequest(owner!.context, goalPath, config.environmentId, settings.runId)
        .catch((error: unknown) => {
          if (error instanceof PolicyDenied && error.code === 'grant_invalid_or_expired') {
            throw new PilotBlocked('bind_legacy_goal_create grant_invalid_or_expired decision=' + error.decisionId, { cause: error });
          }
          throw error;
        });
      return { ...info, goalId: path.goalId, logicalRunId: opaqueWorkflowId(workflowKey(config.environmentId, goalPath)),
        legacyPilotRunId: settings.runId, createReceipt, planDigest: planDigest(plan), scopeEpoch: plan.scopeEpoch };
    }
    if (verb === 'prepare') return await prepare(worker!, owner!);

    const plan = requirePlan((await read(principal)).plan);
    path = plan.path;
    await requireCurrentBase(plan);
    const reviews = new OwnerReview(db, ingress, policy);
    if (verb === 'run-card') {
      const approvalId = id.parse(reviewId);
      const expectedDigest = planDigest(plan);
      const run = await db.run(owner!.context, commandRead, async sql => {
        const approval = await latestPlanDecision(sql, path);
        requirePilot(approval?.decision === 'approve' && approval.approvalId === approvalId
          && approval.planDigest === expectedDigest && approval.scopeEpoch === plan.scopeEpoch, 'pilot_run_approval_binding');
        return runConfirmation(sql, approval);
      });
      if (!run.required || run.confirmed) return { status: run.confirmed ? 'confirmed' : 'not_required', approvalId };
      worker = await host.resolve('worker');
      await membership(worker, ['command', 'execution', 'dispatch', 'jobs'], ['command', 'dispatch', 'jobs']);
      const context = worker.context;
      requirePilot(owner!.context.scopeEpoch === context.scopeEpoch, 'scope_epoch');
      await ingress.wake(context, goalPath);
      const projected = () => db.run(context, commandRead, async sql => {
        const head = await readGoalHead(sql, goalPath, config.environmentId);
        return head.sequence === head.workflow_sequence ? true : null;
      });
      if (!await projected()) await control(() => waitFor(projected, 'run_card_projection_pending'));
      runReview = { approvalId, planDigest: expectedDigest };
    }
    if (verb === 'review' || verb === 'run-card') {
      const card = await gogoGoal(reviews, owner!.context, ['review', path.goalId]);
      requirePilot('confirmationDigest' in card && card.confirmationDigest === planDigest(plan), 'pilot_review_binding');
      const buttons = card.buttons.map(({ kind, label, optionId }) => ({ kind, label, ...(optionId && { optionId }) }));
      const review = { ...card, buttons, ...info, path, taskPath: plan.tasks[0]!.path, planDigest: card.confirmationDigest,
        scopeEpoch: plan.scopeEpoch, task: plan.tasks[0], ...(plan.planning.replan && { tasks: plan.tasks }) };
      if (!runReview) return review;
      const { approvalId, planDigest: expectedDigest, readiness } = runReview;
      if (buttons.some(({ kind }) => kind === 'run')) return { status: 'signature_required', approvalId, card: review };
      if (readiness === 'queued') return { status: 'queued', reason: 'route_busy', approvalId, planDigest: expectedDigest };
      const reason = readiness === 'blocked' ? 'execution_readiness_blocked' : 'pilot_run_card_unavailable';
      return { status: 'blocked', reason, approvalId, planDigest: expectedDigest };
    }
    if (verb === 'approve' || verb === 'run') {
      const [, , , , expiresAt, signature] = args;
      try {
        requirePilot(owner!.context.channel === 'cli', 'cli_owner_approval');
        const claims = { goalId, reviewId, planDigest: confirmation, expiresAt, ...(verb === 'run' && { action: 'run' }) };
        return await reviews.respond(owner!.context, goalPath, z.uuid().parse(reviewId), { kind: verb }, {
          kind: 'cli', digest: digest.parse(confirmation), task: false,
          async verify(currentReviewId) {
            const expected = { goalId: path.goalId, reviewId: currentReviewId, planDigest: planDigest(plan) };
            const control = await host.control();
            await permitted('owner_approval_signature', () => withConnection(control, async sql => {
              const key = await readG5OwnerKey(sql, config.environmentId);
              await verifyG5OwnerApproval(sql, config.environmentId, key, expected, { claims, signature }, verb);
            }));
            if (verb === 'approve') signedApproval = { ...expected, expiresAt: expiresAt! };
          },
        });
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
    const { scheduler, checkClaimGrants } = schedulerFor(queue);
    await ingress.wake(context, goalPath);
    const dispatchable = () => db.run(context, dispatchRead, async sql => {
      const head = await readGoalHead(sql, goalPath, config.environmentId);
      requirePilot(head.plan_id === path.planId && head.scope_epoch === queue.scopeEpoch, 'pilot_queue_binding');
      requirePilot(!head.workflow_fenced && !head.recovery_readback, 'workflow_fenced');
      // A terminal Goal never reopens admission. Refuse before starting a worker or waiting.
      requirePilot(!['completed', 'cancelled', 'abandoned'].includes(head.workflow_phase ?? ''), 'goal_terminal');
      if (!isDispatchableGoalHead(head, path.planId, queue.scopeEpoch)) return null;
      await checkClaimGrants(sql);
      return true;
    });
    if (!await dispatchable()) await control(() => waitFor(dispatchable, 'ordered_admission_pending'));
    const { rememberClaimRequest } = await import('./g5-pilot-attempt.ts');
    const requestId = await permitted('claim_request_custody', () => rememberClaimRequest(settings, queue, claimRequestId!));
    const claim = await scheduler.claim(context, { queues: [queue] }, requestId, { allowReassignment: false });
    requirePilot(claim && plan.tasks.some(task => sameTask(claim.path, task.path)) && claim.planDigest === exactDigest
      && claim.scopeEpoch === queue.scopeEpoch && claim.requestId === requestId, 'scheduler_claim');
    requirePilot(await scheduler.admit(context, claim), 'scheduler_admit');
    return { ...claim, admitted: true };
  } catch (error) {
    if (replan && error instanceof DomainDenial) throw new PilotBlocked(error.message, { cause: error });
    // #587: a resume with another command ID than the committed succession is refused as BLOCKED, like any other gate.
    if (verb === 'resume-claim' && error instanceof DomainDenial && error.message === 'command_id_conflict') {
      throw new PilotBlocked(error.message, { cause: error });
    }
    throw error;
  } finally { await connection.close(); }
}
