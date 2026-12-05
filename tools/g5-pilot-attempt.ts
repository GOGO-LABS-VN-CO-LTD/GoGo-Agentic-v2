import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, mkdir, open, readdir, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import type { PlanCandidate } from '../src/planning/candidates.ts';
import { canonicalDigest, sha256 } from '../src/contracts/digests.ts';
import { AgentExecutionSchema, LeaseSchema, PlanVersionSchema } from '../src/contracts/domain.ts';
import { ExecutionRequestSchema } from '../src/contracts/execution.ts';
import { digest, id, ExecutionIsolationSchema, samePlan, sameRun, sameSubject } from '../src/contracts/scope.ts';
import type { PlanPath, Scope, TaskPath } from '../src/contracts/scope.ts';
import type { SchedulerRequest } from '../src/scheduler/claim.ts';
import type { TenantContext } from '../src/contracts/identity.ts';
import type { PolicyDecision } from '../src/contracts/policy.ts';
import { G5AttemptReviewSchema, G5ManifestSchema, G5WorkerProofSchema, verifyG5WorkerSignature,
  workerProofMaxTtlMs } from '../src/entry/g5-attempt-contracts.ts';
import type { G5Manifest, G5WorkerClaims, G5WorkerProof } from '../src/entry/g5-attempt-contracts.ts';
import { attemptCancellation } from '../src/execution/internal/attempt-cancellation.ts';
import { readGoalOwner } from '../src/persistence/commands.ts';
import { goalResource, ingressRequest } from '../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../src/persistence/ingress-policy.ts';
import type { FileDenialJournal } from '../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate } from '../src/persistence/policy.ts';
import { InventoryRecordSchema } from '../src/execution/internal/inventory.ts';
import { PreparedPublishSchema, PublishReceiptSchema, type PublishTarget } from '../src/execution/internal/publisher.ts';
import { ensureLinkedWorktree, TrustedWorkspaceRegistry, WorkspaceBindingSchema } from '../src/execution/internal/worktrees.ts';
import { parseG5WorkerPublicKey, requireG5WorkerKeyPin } from '../src/persistence/g5-owner-key.ts';
import { scopeKey, withConnection } from '../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../src/persistence/postgres.ts';
import type { PilotConfig } from './g5-pilot.ts';
import type { PilotIdentity } from './g5-pilot-dispatch.ts';
import { permitted, PilotBlocked, pilotTarget, requirePilot } from './g5-pilot-dispatch.ts';

export type { PilotAttemptPorts } from '../src/entry/g5-pilot-dispatch-config.ts';
import { matchesPilotLeaseEpoch, pilotTaskGraph, pilotWriteKey } from '../src/entry/g5-pilot-dispatch-config.ts';
import type { PilotAttemptPorts } from '../src/entry/g5-pilot-dispatch-config.ts';
export type ControlReadback = NonNullable<PilotAttemptPorts['readRemote']>;

type Settings = NonNullable<PilotConfig['dispatch']>;
// The original v1 bytes are accepted only for receipt/reconcile readback.
const legacyRequestSchema = ExecutionRequestSchema.omit({ claimRequestId: true }).extend({ version: z.literal(1) });
const legacyManifestSchema = G5ManifestSchema.extend({ request: legacyRequestSchema });

export function attemptIds(binding: { scope: Scope; requestId: string } | { task: TaskPath }) {
  return {
    executionRunId: canonicalDigest({ ...binding, kind: 'g5-pilot-run' }),
    invocationId: canonicalDigest({ ...binding, kind: 'g5-pilot-invocation' }),
    attemptId: canonicalDigest({ ...binding, kind: 'g5-pilot-attempt' }),
    reservationId: canonicalDigest({ ...binding, kind: 'g5-pilot-reservation' }),
    leaseId: canonicalDigest({ ...binding, kind: 'g5-pilot-lease' }),
  };
}

function paths(settings: Settings, scope: Scope, requestId: string) {
  const directory = join(settings.tenantRoot, 'g5-attempts', attemptIds({ scope, requestId }).attemptId);
  return { directory, manifestFile: join(directory, 'manifest.json'), requestFile: join(directory, 'request.json'),
    proofFile: join(directory, 'worker.json'), reviewFile: join(directory, 'issuer-review.json'),
    responseFile: join(directory, 'issuer-response.json') };
}

function privateFile(stat: Awaited<ReturnType<typeof lstat>>) {
  return stat.isFile() && stat.uid === process.getuid?.() && (Number(stat.mode) & 0o7777) === 0o600 && stat.nlink === 1;
}

async function readPrivateFile(path: string) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    requirePilot(privateFile(stat) && stat.size <= 256 * 1024, 'attempt_file_custody');
    return file.readFile();
  } finally { await file.close(); }
}

async function readJson(path: string): Promise<unknown> {
  return JSON.parse((await readPrivateFile(path)).toString('utf8'));
}

async function checkDirectory(path: string) {
  const stat = await lstat(path);
  requirePilot(stat.isDirectory() && await realpath(path) === path && stat.uid === process.getuid?.()
    && (stat.mode & 0o7777) === 0o700, 'attempt_directory_custody');
}

function inside(root: string, candidate: string) {
  const delta = relative(root, candidate);
  return delta !== '..' && !delta.startsWith('../') && !isAbsolute(delta);
}

async function checkPaths(settings: Settings, directory: string, create: boolean) {
  requirePilot(await realpath(settings.tenantRoot) === settings.tenantRoot, 'attempt_directory_custody');
  const top = join(settings.tenantRoot, 'g5-attempts');
  requirePilot(!inside(settings.worktreeRoot, top) && !inside(top, settings.worktreeRoot), 'attempt_directory_custody');
  for (const path of [top, directory]) {
    if (create) {
      await mkdir(path, { mode: 0o700 }).catch((error: NodeJS.ErrnoException) => {
        if (error.code !== 'EEXIST') throw error;
      });
      const parent = await open(dirname(path), constants.O_RDONLY | constants.O_NOFOLLOW);
      try { await parent.sync(); } finally { await parent.close(); }
    }
    await checkDirectory(path);
  }
}

// A crashed process releases the lock. Artifacts already published remain immutable on retry.
async function withAttemptLock<T>(directory: string, work: () => Promise<T>) {
  const lock = new DatabaseSync(join(directory, 'export-lock.sqlite'), { timeout: 0 });
  try {
    try { lock.exec('BEGIN EXCLUSIVE'); }
    catch (error) {
      if ((error as { errcode?: number }).errcode === 5) throw new PilotBlocked('attempt_in_progress');
      throw error;
    }
    return await work();
  } finally { lock.close(); }
}

async function writeOnce(directory: string, path: string, value: unknown, serialize = (input: unknown) => JSON.stringify(input) + '\n') {
  try { await lstat(path); return; }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  const temporary = path + '.' + randomUUID();
  try {
    await writeFile(temporary, serialize(value), { flag: 'wx', mode: 0o600, flush: true });
    await rename(temporary, path);
    const parent = await open(directory, constants.O_RDONLY);
    try { await parent.sync(); } finally { await parent.close(); }
  } finally { await rm(temporary, { force: true }); }
}

export async function rememberClaimRequest(settings: Settings, queue: SchedulerRequest['queues'][number], requestId: string) {
  const { directory } = paths(settings, queue.path.scope, requestId);
  await checkPaths(settings, directory, true);
  return withAttemptLock(directory, async () => {
    const file = join(directory, 'claim.json');
    const expected = { queue, requestId };
    await writeOnce(directory, file, expected);
    requirePilot(canonicalDigest(await readJson(file)) === canonicalDigest(expected), 'claim_request_binding');
    return requestId;
  });
}

const releasedPredecessor = z.object({
  requestId: id, requestDigest: digest, attemptId: id, leaseId: id, leaseEpoch: z.string(), receiptDigest: digest,
});
type ReleasedPredecessor = z.infer<typeof releasedPredecessor>;

export async function readReleasedPilotPredecessor(sql: Sql, queue: SchedulerRequest['queues'][number]) {
  const { path, planDigest, scopeEpoch } = queue;
  const taskA = pilotTaskGraph('two-task')[0]!.taskId;
  const actionId = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: pilotWriteKey(path, taskA) });
  const { rows } = await sql.query(`SELECT c.request_id AS "requestId", c.request_digest AS "requestDigest",
    c.attempt_id AS "attemptId", l.lease_id AS "leaseId", l.epoch::text AS "leaseEpoch", r.evidence_digest AS "receiptDigest"
    FROM v2.scheduler_claims c JOIN v2.leases l ON
      (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.launch_intent,l.epoch,l.scope_epoch,l.worktree_id)=
      (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.lease_id,c.attempt_id,c.lease_epoch,c.scope_epoch,c.worktree_id)
    JOIN v2.delivery_attempts d ON (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.lease_id,d.lease_epoch,d.attempt_id)=
      (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.epoch,l.launch_intent)
    JOIN LATERAL (
      SELECT status,evidence_digest FROM v2.effect_receipts r
      WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
        (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
      ORDER BY r.sequence DESC LIMIT 1
    ) r ON r.status='confirmed'
    WHERE (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.plan_digest,c.scope_epoch)=($1,$2,$3,$4,$5,$6)
      AND c.disposition='leased' AND l.state='released' AND l.launch_started
      AND d.action_id=$7 AND d.body->>'kind'='g5_publish'`,
  [scopeKey(path.scope), path.goalId, path.planId, taskA, planDigest, scopeEpoch, actionId]);
  return rows.length === 1 ? releasedPredecessor.parse(rows[0]) : undefined;
}

const blockedAfterReleaseFile = 'scheduler-blocked-after-release.json';
function blockedAfterRelease(queue: SchedulerRequest['queues'][number], requestId: string, predecessor: ReleasedPredecessor) {
  return { queue, requestId, outcome: 'BLOCKED scheduler_claim' as const, predecessor };
}

export async function rememberBlockedPilotClaim(settings: Settings, queue: SchedulerRequest['queues'][number], requestId: string,
  predecessor: ReleasedPredecessor) {
  const { directory } = paths(settings, queue.path.scope, requestId);
  await checkPaths(settings, directory, false);
  await withAttemptLock(directory, async () => {
    const file = join(directory, blockedAfterReleaseFile);
    const evidence = blockedAfterRelease(queue, requestId, predecessor);
    await writeOnce(directory, file, evidence);
    requirePilot(canonicalDigest(await readJson(file)) === canonicalDigest(evidence), 'claim_request_binding');
  });
}

export function isolationFor({ request, workspace, queueId }: G5Manifest) {
  return ExecutionIsolationSchema.parse({
    version: 1, scope: request.path.scope, queueId, credentialId: workspace.credentialRef,
    repositoryId: request.repositoryId, worktreeId: request.worktreeId, leaseId: request.leaseId,
  });
}

function bindingFor(manifest: G5Manifest) {
  const { request, workspace, queueId } = manifest;
  return WorkspaceBindingSchema.parse({
    version: 1, path: request.path, repositoryId: request.repositoryId, canonicalRef: workspace.canonicalRef,
    baseOid: workspace.baseOid, queueId, worktreeId: request.worktreeId, sessionId: request.sessionId,
    credentialRef: workspace.credentialRef, leaseId: request.leaseId, leaseEpoch: request.leaseEpoch,
    allowedPathsDigest: workspace.allowedPathsDigest,
  });
}

export async function exportAttempt(settings: Settings, scope: Scope, requestId: string,
  buildManifest: (stored: G5Manifest | undefined) => Promise<G5Manifest>, ensureBinding: (manifest: G5Manifest) => Promise<void>) {
  const { directory, manifestFile, requestFile } = paths(settings, scope, requestId);
  await checkPaths(settings, directory, true);
  return withAttemptLock(directory, async () => {
    const raw = await readOptionalJson(manifestFile);
    const stored = raw === undefined ? undefined : G5ManifestSchema.parse(raw);
    const manifest = await buildManifest(stored);
    await writeOnce(directory, manifestFile, manifest);
    requirePilot(canonicalDigest(G5ManifestSchema.parse(await readJson(manifestFile))) === canonicalDigest(manifest), 'attempt_manifest_binding');
    await ensureBinding(manifest);
    const worktree = ensureLinkedWorktree(settings.repository, manifest.workspace, bindingFor(manifest));
    await writeOnce(directory, requestFile, manifest.request);
    requirePilot(canonicalDigest(ExecutionRequestSchema.parse(await readJson(requestFile))) === canonicalDigest(manifest.request),
      'attempt_request_binding');
    return { requestFile, manifestFile, worktree };
  });
}

async function readManifest(directory: string, rawManifest?: unknown) {
  const manifest = G5ManifestSchema.parse(rawManifest ?? await readJson(join(directory, 'manifest.json')));
  requirePilot(canonicalDigest(ExecutionRequestSchema.parse(await readJson(join(directory, 'request.json')))) === canonicalDigest(manifest.request),
    'attempt_request_binding');
  return manifest;
}

export async function readAttempt(settings: Settings, scope: Scope, requestId: string, legacyReceiptGoalId?: string) {
  const { directory, manifestFile } = paths(settings, scope, requestId);
  let rawManifest: unknown;
  try {
    await checkPaths(settings, directory, false);
    rawManifest = await readJson(manifestFile);
  } catch (error) {
    if (!legacyReceiptGoalId || (error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    const legacyDirectory = join(settings.tenantRoot, 'g5-attempts', legacyReceiptGoalId);
    await checkPaths(settings, legacyDirectory, false);
    const legacy = legacyManifestSchema.parse(await readJson(join(legacyDirectory, 'manifest.json')));
    const request = legacyRequestSchema.parse(await readJson(join(legacyDirectory, 'request.json')));
    requirePilot(canonicalDigest(request) === canonicalDigest(legacy.request), 'attempt_request_binding');
    return { manifest: G5ManifestSchema.parse({ ...legacy, request: { ...request, version: 2, claimRequestId: requestId } }), legacy: true };
  }
  return { manifest: await readManifest(directory, rawManifest), legacy: false };
}

export async function cancelAttempt(config: PilotConfig, settings: Settings, path: PlanPath,
  resolve: (role: 'owner') => Promise<PilotIdentity>, resolveGrant: () => Promise<IngressPolicy['grant'] | undefined>,
  journal: Pick<FileDenialJournal, 'recordCancelDenial'>,
  input: { goalId: string | undefined; attemptId: string | undefined; requestDigest: string | undefined;
    correlationId: string | undefined }) {
  const correlation = id.safeParse(input.correlationId);
  const correlationId = correlation.data ?? randomUUID();
  const denied = (reason: string, decisionId: string) =>
    ({ status: 'denied' as const, reason, decisionId, correlationId });
  const identity = await resolve('owner').catch(() => undefined);
  const scoped = identity && scopeKey(identity.context.principal.scope) === scopeKey(path.scope) ? identity : undefined;
  const receiptUnavailable = () => { throw new PilotBlocked('policy_receipt_unavailable'); };
  const recordDenial = async (code: string) => {
    const operation = 'goal.control.owner';
    const requestDigest = canonicalDigest({ operation, goalId: input.goalId ?? null, attemptId: input.attemptId ?? null,
      requestDigest: input.requestDigest ?? null, correlationId });
    const targetDigest = canonicalDigest(goalResource(path));
    const subject = scoped?.context.principal.subject ?? null;
    const decisionId = canonicalDigest({ environmentId: config.environmentId, requestDigest, targetDigest,
      subject, sessionId: scoped?.context.sessionId ?? null, code });
    if (scoped) {
      const { broker, context } = scoped;
      const decision: PolicyDecision = { version: 1, outcome: 'deny', decisionId, operation, code, subject,
        scope: path.scope, role: context.principal.role, channel: context.channel, environmentId: broker.environmentId,
        policyDigest: broker.policyDigest, requestDigest, targetDigest, grant: null, epoch: null, decidedAt: null, binding: null };
      await permitted('policy_receipt_unavailable', async () =>
        broker.recordDenial(context, await broker.head(), decision, correlationId, receiptUnavailable));
    } else {
      await permitted('policy_receipt_unavailable', () => journal.recordCancelDenial({ decisionId, requestDigest, targetDigest, code }));
    }
    return denied(code, decisionId);
  };
  if (!correlation.success || input.goalId !== path.goalId) return recordDenial('cancel_scope_binding');
  if (!scoped || scoped.context.channel !== 'cli' || scoped.context.principal.role !== 'owner') {
    return recordDenial('cancel_owner_required');
  }
  const { context, broker } = scoped;
  const lookupGrant = await resolveGrant();
  const attempt = settings.attempt;
  requirePilot(attempt && lookupGrant, 'attempt_config');
  try {
    const parsedId = digest.safeParse(input.attemptId);
    requirePilot(parsedId.success, 'cancel_attempt_binding');
    const directory = join(settings.tenantRoot, 'g5-attempts', parsedId.data);
    const manifest = await permitted('attempt_export_required', async () => {
      await checkPaths(settings, directory, false);
      return readManifest(directory);
    });
    const request = manifest.request;
    const { taskId } = request.path;
    const task = pilotTaskGraph(settings.profile).find(task => task.taskId === taskId);
    const taskPath = { ...path, taskId };
    const ids = attemptIds({ scope: path.scope, requestId: request.claimRequestId });
    const requestDigest = canonicalDigest(request);
    requirePilot(id.safeParse(input.attemptId).success && digest.safeParse(input.requestDigest).success
      && input.attemptId === ids.attemptId && input.requestDigest === requestDigest
      && task
      && request.write?.key === pilotWriteKey(path, taskId)
      && sameRun(request.path, { ...taskPath, executionRunId: ids.executionRunId })
      && request.attemptId === ids.attemptId && request.leaseId === ids.leaseId
      && request.invocationId === ids.invocationId && request.reservationId === ids.reservationId
      && matchesPilotLeaseEpoch(attempt.leaseEpoch, request.leaseEpoch, task)
      && manifest.queueId === attempt.queueId && sameSubject(manifest.subject, config.identities.worker.subject),
    'cancel_attempt_binding');

    const cancellation = attemptCancellation(request, pilotTarget, bindingFor(manifest));
    const claimRequestId = request.claimRequestId;
    const policy = await ingressRequest({ grant: lookupGrant }, context, 'goal.control.owner', goalResource(path),
      'execution', { correlationId });
    const gate = new PolicyGate(broker, receiptUnavailable);
    return await broker.transactions.run(context, { purpose: 'execution', action: 'read' }, async sql => {
      await gate.checkIn(sql, context, policy, { kind: 'explain' }, {
        load: async () => ({ goalOwner: (await readGoalOwner(sql, path)).owner }),
      });
      requirePilot(policy.grant, 'cancel_control_grant');
      requirePilot((await cancellation.lockGoal(sql, true)).rowCount === 1, 'cancel_goal_binding');
      const dependent = task.dependencies.length > 0;
      const claim = await sql.query(`SELECT 1 FROM v2.scheduler_claims WHERE
        (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,request_id)=($1,$2,$3,$4,$5,$6,$7,$8)`
        + (dependent ? ' AND (lease_epoch IS NULL OR (lease_epoch,request_digest)=($9,$10))' : ''),
      [scopeKey(path.scope), path.goalId, path.planId, taskPath.taskId, request.planDigest, request.scopeEpoch,
        request.approvalId, claimRequestId, ...(dependent ? [request.leaseEpoch, requestDigest] : [])]);
      requirePilot(claim.rowCount === 1 && await checkExecutionBinding(sql, manifest), 'cancel_claim_binding');
      return cancellation.record(sql, claimRequestId, correlationId, policy.grant);
    });
  } catch (error) {
    if (error instanceof PolicyDenied) return denied(error.code ?? 'cancel_denied', error.decisionId);
    if (error instanceof PilotBlocked && error.message !== 'policy_receipt_unavailable') return recordDenial(error.message);
    throw error;
  }
}

function workerClaims(config: PilotConfig, context: TenantContext, manifest: G5Manifest, expiresAt: string): G5WorkerClaims {
  const { externalId } = config.identities.worker;
  requirePilot(context.channel === 'worker' && context.principal.role === 'service'
    && context.sessionId === manifest.request.sessionId && sameSubject(context.principal.subject, manifest.subject)
    && sameSubject(manifest.subject, config.identities.worker.subject), 'attempt_worker_binding');
  requirePilot(Date.parse(expiresAt) <= Date.now() + workerProofMaxTtlMs, 'worker_proof_expiry');
  requirePilot(Date.parse(expiresAt) > Date.now(), 'worker_proof_key');
  return Object.freeze({ channel: 'worker', externalId, sessionId: context.sessionId,
    subject: Object.freeze({ ...manifest.subject }), requestDigest: canonicalDigest(manifest.request), expiresAt });
}

function pinnedWorkerKey(config: PilotConfig, settings: Settings, observer: ConnectionPool) {
  return permitted('policy_unavailable', async () => {
    const key = parseG5WorkerPublicKey(await readFile(settings.attempt!.workerProofPublicKey));
    await withConnection(observer, sql => requireG5WorkerKeyPin(sql, config.environmentId, key));
    return key;
  });
}

function attemptReview(config: PilotConfig, context: TenantContext, manifest: G5Manifest, expiresAt: string) {
  const request = manifest.request;
  return G5AttemptReviewSchema.parse({
    claims: workerClaims(config, context, manifest, expiresAt), request, attemptId: request.attemptId,
    scope: request.path.scope, environmentId: config.environmentId, policyDigest: config.policyDigest,
    isolationDigest: canonicalDigest(isolationFor(manifest)),
  });
}

async function readOptionalJson(path: string) {
  return readJson(path).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
    return undefined;
  });
}

async function checkHandoffDirectory(settings: Settings, file: string) {
  const path = resolve(file);
  const directory = dirname(path);
  requirePilot(directory === join(settings.tenantRoot, 'g5-attestation-handoff')
    && !inside(settings.worktreeRoot, directory) && !inside(directory, settings.worktreeRoot), 'attempt_handoff_custody');
  await checkDirectory(directory);
  return path;
}

// The caller holds the per-Goal advisory lock across prepare and publish.
export async function preparedPilotCandidate(settings: Settings, goalId: string, build: () => Promise<PlanCandidate>,
  validate: (candidate: PlanCandidate) => Promise<PlanCandidate>) {
  const directory = join(settings.tenantRoot, 'g5-attempts', 'plan-' + canonicalDigest(goalId));
  await checkPaths(settings, directory, true);
  const path = join(directory, 'candidate.json');
  const read = async () => {
    const bytes = await privateCandidateBytes(path);
    if (bytes === undefined) return undefined;
    const plan = PlanVersionSchema.parse(JSON.parse(bytes));
    return validate({ plan, canonicalBytes: bytes, digest: sha256(bytes) });
  };
  const saved = await read();
  if (saved) return saved;
  const candidate = await build();
  await writeOnce(directory, path, candidate.canonicalBytes, bytes => String(bytes));
  const recorded = await read();
  requirePilot(recorded?.digest === candidate.digest, 'plan_candidate_custody');
  return recorded;
}

async function privateCandidateBytes(path: string) {
  return readPrivateFile(path).then(bytes => bytes.toString('utf8')).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
    return undefined;
  });
}

export async function exportAttestation(config: PilotConfig, settings: Settings, context: TenantContext,
  manifest: G5Manifest, expiresAt: string, destination: string, observer: ConnectionPool) {
  const { path, claimRequestId } = manifest.request;
  const { directory, reviewFile } = paths(settings, path.scope, claimRequestId);
  const review = attemptReview(config, context, manifest, expiresAt);
  const output = await checkHandoffDirectory(settings, destination);
  await pinnedWorkerKey(config, settings, observer);
  return withAttemptLock(directory, async () => {
    requirePilot(Date.parse(expiresAt) > Date.now(), 'worker_proof_key');
    await writeOnce(directory, reviewFile, review);
    requirePilot(canonicalDigest(await readJson(reviewFile)) === canonicalDigest(review), 'worker_review_conflict');
    // Keep the attempt copy immutable and hand off a separate private file.
    const temporary = output + '.' + randomUUID();
    try {
      await writeFile(temporary, JSON.stringify(review) + '\n', { flag: 'wx', mode: 0o600, flush: true });
      try { await link(temporary, output); }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
        requirePilot(canonicalDigest(await readJson(output)) === canonicalDigest(review), 'worker_review_conflict');
      }
    } finally { await rm(temporary, { force: true }); }
    const parent = await open(dirname(output), constants.O_RDONLY);
    try { await parent.sync(); } finally { await parent.close(); }
    return { reviewFile: output };
  });
}

export async function importAttestation(config: PilotConfig, settings: Settings, context: TenantContext,
  manifest: G5Manifest, input: string, observer: ConnectionPool) {
  const { path, claimRequestId } = manifest.request;
  const { directory, responseFile, reviewFile } = paths(settings, path.scope, claimRequestId);
  const artifact = await checkHandoffDirectory(settings, input);
  const proof = G5WorkerProofSchema.parse(await readJson(artifact));
  return withAttemptLock(directory, async () => {
    const exported = G5AttemptReviewSchema.parse(await readOptionalJson(reviewFile));
    const expected = attemptReview(config, context, manifest, exported.claims.expiresAt);
    requirePilot(canonicalDigest(exported) === canonicalDigest(expected)
      && canonicalDigest(proof.claims) === canonicalDigest(expected.claims), 'worker_review_binding');
    const publicKey = await pinnedWorkerKey(config, settings, observer);
    requirePilot(verifyG5WorkerSignature(proof, publicKey), 'worker_proof_signature');
    await writeOnce(directory, responseFile, proof);
    requirePilot(canonicalDigest(await readJson(responseFile)) === canonicalDigest(proof), 'worker_response_conflict');
    return { responseFile };
  });
}

export async function readAttestationSignature(settings: Settings, claims: Readonly<G5WorkerClaims>, manifest: G5Manifest) {
  const { path, claimRequestId } = manifest.request;
  const { responseFile } = paths(settings, path.scope, claimRequestId);
  const raw = await readOptionalJson(responseFile);
  requirePilot(raw !== undefined, 'worker_issuer_response_required');
  const proof = G5WorkerProofSchema.parse(raw);
  requirePilot(canonicalDigest(proof.claims) === canonicalDigest(claims), 'worker_review_binding');
  return proof.signature;
}

export async function attestAttempt(config: PilotConfig, settings: Settings, context: TenantContext, manifest: G5Manifest,
  expiresAt: string, signer: NonNullable<PilotAttemptPorts['sign']>, observer: ConnectionPool) {
  const { path, claimRequestId } = manifest.request;
  const { directory, proofFile } = paths(settings, path.scope, claimRequestId);
  const claims = workerClaims(config, context, manifest, expiresAt);
  const publicKey = await pinnedWorkerKey(config, settings, observer);
  const authentic = (proof: G5WorkerProof) =>
    canonicalDigest(proof.claims) === canonicalDigest(claims) && verifyG5WorkerSignature(proof, publicKey);
  return withAttemptLock(directory, async () => {
    const prior = await readOptionalJson(proofFile);
    if (prior === undefined) {
      const proof = G5WorkerProofSchema.parse({ claims, signature: await signer(claims, manifest) });
      requirePilot(authentic(proof), 'worker_proof_signature');
      await writeOnce(directory, proofFile, proof);
    }
    requirePilot(authentic(G5WorkerProofSchema.parse(await readJson(proofFile))), 'worker_proof_signature');
    return { proofFile };
  });
}

export async function checkExecutionBinding(sql: Sql, manifest: G5Manifest) {
  const expected = isolationFor(manifest);
  const { rows } = await sql.query(`SELECT body FROM v2.execution_bindings
    WHERE (scope_id,worktree_id,lease_id,repository_id,queue_id,credential_id)=($1,$2,$3,$4,$5,$6)`,
  [scopeKey(expected.scope), expected.worktreeId, expected.leaseId, expected.repositoryId, expected.queueId, expected.credentialId]);
  return rows.length === 1 && canonicalDigest(ExecutionIsolationSchema.parse(rows[0]?.body)) === canonicalDigest(expected);
}

type ReceiptSettings = Pick<NonNullable<Settings['attempt']>, 'inventoryRoot' | 'ledgerPath' | 'hostId' | 'bootId' | 'daemonId'>;

export async function readReceipt(settings: { attempt?: ReceiptSettings | undefined },
  manifest: G5Manifest, target: PublishTarget, sql: Sql) {
  const attempt = settings.attempt;
  requirePilot(attempt, 'attempt_config');
  const { request, subject, agentId } = manifest;
  const { path, sessionId, invocationId, attemptId, leaseId, leaseEpoch, write } = request;
  requirePilot(write, 'receipt_write_binding');
  const key = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
  const binding = bindingFor(manifest);
  const intent = canonicalDigest({ write, target, binding, attemptId });
  const root = new TrustedWorkspaceRegistry([manifest.workspace]).authorizeFor(path.scope, binding).worktreeRoot;
  await checkDirectory(attempt.inventoryRoot);
  const records = (await Promise.all((await readdir(attempt.inventoryRoot)).filter(name => name.endsWith('.json')
    && z.uuid().safeParse(name.slice(0, -5)).success).map(async name => {
    const record = InventoryRecordSchema.parse(await readJson(join(attempt.inventoryRoot, name)));
    requirePilot(name === record.slotNonce + '.json', 'inventory_slot_binding');
    return record;
  }))).filter(record => sameRun(record.path, path));
  const [record] = records;
  requirePilot(records.length === 1 && record?.phase === 'released' && record.attemptId === attemptId
    && record.invocationId === invocationId && record.sessionId === sessionId && record.request === invocationId
    && record.provider === request.provider && record.tenant === canonicalDigest(path.scope)
    && record.stop?.outcome === 'verified_stopped' && record.identity
    && canonicalDigest(record.stop.identity) === canonicalDigest(record.identity)
    && record.stop.observation.hostProcesses === 0, 'inventory_stop_receipt');
  const { stop, identity } = record;
  requirePilot(sameRun(identity.path, path) && identity.attemptId === attemptId && identity.sessionId === sessionId
    && identity.invocationId === invocationId && identity.slotNonce === record.slotNonce
    && identity.containerId === record.containerId && identity.hostId === record.hostId
    && identity.bootId === record.bootId && identity.daemonId === record.daemonId
    && record.hostId === attempt.hostId && record.bootId === attempt.bootId && record.daemonId === attempt.daemonId,
  'inventory_host_binding');

  const ledgerStat = await lstat(attempt.ledgerPath);
  requirePilot(ledgerStat.isFile() && ledgerStat.uid === process.getuid?.() && (ledgerStat.mode & 0o022) === 0
    && ledgerStat.nlink === 1 && await realpath(attempt.ledgerPath) === attempt.ledgerPath, 'receipt_ledger');
  const ledger = new DatabaseSync(attempt.ledgerPath, { readOnly: true });
  let row;
  try { row = ledger.prepare('SELECT prepared, receipt FROM g5_publish WHERE key = ?').get(key); }
  finally { ledger.close(); }
  requirePilot(row?.prepared && row.receipt, 'publish_ledger_receipt');
  const prepared = PreparedPublishSchema.parse(JSON.parse(String(row.prepared)));
  const published = PublishReceiptSchema.parse(JSON.parse(String(row.receipt)));
  requirePilot(prepared.intent === intent && prepared.root === root && prepared.sha === published.sha
    && canonicalDigest(prepared.stop) === canonicalDigest(stop), 'publish_receipt_binding');

  const runKey = [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId];
  const execution = await sql.query('SELECT body FROM v2.executions WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5)', runKey);
  const leases = await sql.query(`SELECT state, body, launch_intent, launch_started FROM v2.leases
    WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5)`, runKey);
  const deliveries = await sql.query(`SELECT d.lease_id, d.lease_epoch, d.action_id, d.attempt_id, d.body, r.status, r.evidence_digest
    FROM v2.delivery_attempts d LEFT JOIN LATERAL (
      SELECT status,evidence_digest FROM v2.effect_receipts r
      WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
          = (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)
      ORDER BY r.sequence DESC LIMIT 1) r ON true
    WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id)=($1,$2,$3,$4,$5)`, runKey);
  requirePilot(execution.rows.length === 1 && leases.rows.length === 1 && deliveries.rows.length === 1, 'receipt_row_count');
  const run = AgentExecutionSchema.parse(execution.rows[0]?.body);
  const leaseRow = leases.rows[0]!;
  const lease = LeaseSchema.parse(leaseRow.body);
  const delivery = deliveries.rows[0]!;
  requirePilot(sameRun(run.path, path) && run.sessionId === sessionId && run.invocationId === invocationId
    && run.agentId === agentId && run.planDigest === request.planDigest && run.scopeEpoch === request.scopeEpoch
    && run.leaseEpoch === leaseEpoch && canonicalDigest(run.isolation) === canonicalDigest(isolationFor(manifest))
    && sameRun(lease.path, path) && lease.leaseId === leaseId && lease.epoch === leaseEpoch && lease.scopeEpoch === request.scopeEpoch
    && lease.worktreeId === request.worktreeId && sameSubject(lease.holder, subject) && lease.state === 'released'
    && leaseRow.state === 'released' && leaseRow.launch_intent === attemptId && leaseRow.launch_started === true
    && delivery.lease_id === leaseId && Number(delivery.lease_epoch) === leaseEpoch && delivery.action_id === key
    && delivery.attempt_id === attemptId && delivery.status === 'confirmed' && delivery.evidence_digest === canonicalDigest(published)
    && canonicalDigest(delivery.body) === canonicalDigest({
      version: 1, kind: 'g5_publish', intent, sha: prepared.sha,
    }), 'delivery_receipt_binding');

  return { attemptId, leaseId, leaseEpoch, writeKey: write.key, invocationId, sessionId, path,
    containerId: identity.containerId, imageId: identity.imageId, hostId: record.hostId, daemonId: identity.daemonId, bootId: identity.bootId,
    stop: stop.outcome, hostProcesses: stop.observation.hostProcesses, preparedSha: prepared.sha, published };
}

export async function verifyRemoteReceipt(settings: Pick<Settings, 'runId'>, manifest: G5Manifest, target: PublishTarget,
  receipt: Awaited<ReturnType<typeof readReceipt>>, readRemote: ControlReadback) {
  const write = manifest.request.write!;
  const key = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
  const ref = 'refs/heads/g5/' + key;
  const remote = await readRemote(target, ref, write.file, receipt.preparedSha, write.baseRef.slice('refs/heads/'.length));
  requirePilot(remote.refSha === receipt.preparedSha && remote.pulls.length === 1
    && canonicalDigest(remote.pulls[0]) === canonicalDigest({
      sha: receipt.preparedSha, number: receipt.published.number, url: receipt.published.url,
    }) && remote.parents.length === 1 && remote.parents[0] === write.baseSha
    && (remote.content === settings.runId || remote.content === settings.runId + '\n'), 'remote_receipt_binding');
  return { ref, key, readbackDigest: canonicalDigest({ target, ref, file: write.file, baseRef: write.baseRef, remote }) };
}

export async function reconcileAttempt(settings: Pick<Settings, 'runId'>, manifest: G5Manifest, target: PublishTarget,
  receipt: Awaited<ReturnType<typeof readReceipt>>, readRemote: ControlReadback, environmentId: string,
  writer: (work: (sql: Sql) => Promise<void>) => Promise<void>) {
  const { ref, key, readbackDigest } = await verifyRemoteReceipt(settings, manifest, target, receipt, readRemote);
  const { request } = manifest;
  await writer(async sql => {
    const { rows } = await sql.query('SELECT v2.attest_g5_readback($1,$2,$3,$4,$5,$6,$7,$8) AS completed',
      [1, environmentId, request, canonicalDigest(request), key, canonicalDigest(receipt.published),
        readbackDigest, manifest.approvalGrantPolicyVersion]);
    requirePilot(rows[0]?.completed === true, 'claim_completion_denied');
  });
  return { ...receipt, ref };
}

export async function witnessPilot(settings: Settings, environmentId: string, queue: SchedulerRequest['queues'][number],
  reqA: string, reqB: string, observe: <T>(work: (sql: Sql) => Promise<T>) => Promise<T>, readRemote: ControlReadback | undefined) {
  const { path, planDigest, scopeEpoch } = queue;
  const graph = pilotTaskGraph('two-task');
  const taskA = graph[0]!.taskId;
  const taskB = graph[1]!.taskId;
  const keys = [scopeKey(path.scope), path.goalId, path.planId];
  const directory = join(settings.tenantRoot, 'g5-attempts', 'plan-' + canonicalDigest(path.goalId));
  const beforeFile = join(directory, 'witness-before-v2.json');
  const checkpointFile = join(directory, 'pilot-completed.json');
  requirePilot(reqA !== reqB, 'witness_requests');

  const read = async (requestId: string, taskId: string) => {
    const { manifest } = await readAttempt(settings, path.scope, requestId);
    const { request } = manifest;
    requirePilot(samePlan(request.path, path) && request.path.taskId === taskId && request.claimRequestId === requestId
      && request.planDigest === planDigest && request.scopeEpoch === scopeEpoch, 'witness_request_binding');
    return manifest;
  };
  const manifestA = await read(reqA, taskA);
  const requestA = manifestA.request;
  const readback = await observe(async sql => {
    const receipt = await readReceipt(settings, manifestA, pilotTarget, sql);
    const { rows: claims } = await sql.query(`SELECT c.disposition, c.completion, c.request_digest, c.attempt_id,
      c.plan_digest, c.scope_epoch::text, c.approval_id, e.body->>'state' AS execution_state,
      e.exit_receipt->>'digest' AS exit_digest, a.proof_version, a.request_digest AS attested_request,
      a.attempt_id AS attested_attempt, a.action_id, a.receipt_digest, a.readback_digest
      FROM v2.scheduler_claims c JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
      LEFT JOIN v2.g5_readback_attestations a ON (a.scope_id,a.request_id,a.environment_id)=(c.scope_id,c.request_id,$7)
      WHERE (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.request_id,c.run_id)=($1,$2,$3,$4,$5,$6)`,
    [...keys, taskA, reqA, requestA.path.executionRunId, environmentId]);
    const claim = claims[0];
    const requestDigest = canonicalDigest(requestA);
    requirePilot(claim && claim.request_digest === requestDigest && claim.attempt_id === requestA.attemptId
      && claim.plan_digest === planDigest && claim.scope_epoch === String(scopeEpoch)
      && claim.approval_id === requestA.approvalId, 'witness_claim_a');

    const { rows: leasesB } = await sql.query(`SELECT l.run_id,l.lease_id,l.launch_intent,l.epoch::text,l.worktree_id,l.state,
      c.request_id,c.request_digest,c.approval_id,c.plan_digest,c.scope_epoch::text,c.disposition
      FROM v2.leases l LEFT JOIN v2.scheduler_claims c
        ON (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.run_id,c.lease_id,c.attempt_id,c.lease_epoch,c.scope_epoch,c.worktree_id)=
           (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.launch_intent,l.epoch,l.scope_epoch,l.worktree_id)
      WHERE (l.scope_id,l.goal_id,l.plan_id,l.task_id)=($1,$2,$3,$4)`, [...keys, taskB]);
    if (claim.proof_version === null) {
      const { rows: [counts] } = await sql.query(`SELECT count(*)::int AS claims FROM v2.scheduler_claims
        WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)`, [...keys, taskB]);
      requirePilot(claim.disposition === 'leased' && claim.execution_state === 'running'
        && counts?.claims === 0 && leasesB.length === 0, 'witness_before_commit');
    }
    return { receipt, claim, leasesB };
  });
  const { claim, receipt, leasesB } = readback;
  const receiptDigest = canonicalDigest(receipt.published);
  const predecessor = { requestId: reqA, requestDigest: canonicalDigest(requestA), attemptId: requestA.attemptId,
    leaseId: requestA.leaseId, leaseEpoch: String(requestA.leaseEpoch), receiptDigest };
  const blockedEvidence = blockedAfterRelease(queue, reqB, predecessor);
  const before = {
    environmentId, runId: settings.runId, path, planDigest, scopeEpoch,
    a: { ...predecessor, receipt: 'published', lease: 'released' },
    b: { requestId: reqB, outcome: blockedEvidence.outcome },
    attestationCountA: 0, claimCountB: 0, leaseCountB: 0,
  };
  const uncommitted = claim.proof_version === null;
  await checkPaths(settings, directory, uncommitted);
  if (uncommitted) {
    const claimDirectory = paths(settings, path.scope, reqB).directory;
    await checkPaths(settings, claimDirectory, false);
    const blocked = await readOptionalJson(join(claimDirectory, blockedAfterReleaseFile));
    requirePilot(blocked && canonicalDigest(blocked) === canonicalDigest(blockedEvidence),
      'witness_scheduler_blocked');
    await withAttemptLock(directory, () => writeOnce(directory, beforeFile, before));
  }
  const stored = await readOptionalJson(beforeFile);
  requirePilot(stored && canonicalDigest(stored) === canonicalDigest(before), 'witness_snapshot');
  if (uncommitted) return { status: 'before_commit', ...before };

  requirePilot(claim.proof_version === 1 && claim.disposition === 'succeeded'
    && claim.execution_state === 'succeeded' && claim.exit_digest === receiptDigest
    && claim.attested_request === before.a.requestDigest && claim.attested_attempt === requestA.attemptId
    && claim.receipt_digest === receiptDigest, 'witness_readback_a');
  requirePilot(readRemote, 'remote_readback_unavailable');
  const remote = await permitted('remote_readback', () => verifyRemoteReceipt(settings, manifestA, pilotTarget, receipt, readRemote));
  requirePilot(claim.action_id === remote.key && claim.readback_digest === remote.readbackDigest
    && canonicalDigest(claim.completion) === canonicalDigest({
      environment: environmentId, request: before.a.requestDigest, attempt: requestA.attemptId,
      action: remote.key, receipt: receiptDigest, readback: remote.readbackDigest,
    }), 'witness_readback_a');
  const aReadback = { taskId: taskA, requestId: reqA, requestDigest: before.a.requestDigest, attemptId: requestA.attemptId,
    receiptDigest, readbackDigest: remote.readbackDigest, repository: pilotTarget,
    ref: remote.ref, sha: receipt.published.sha, number: receipt.published.number, url: receipt.published.url };
  if (leasesB.length === 0) return { status: 'awaiting_b_lease', runId: settings.runId, planDigest, aReadback };

  requirePilot(leasesB.length === 1, 'witness_lease_count_b');
  const [lease] = leasesB;
  const { request: requestB } = await read(reqB, taskB);
  requirePilot(lease && lease.request_id === reqB && lease.request_digest === canonicalDigest(requestB)
    && lease.approval_id === requestB.approvalId && requestB.approvalId === requestA.approvalId
    && lease.plan_digest === planDigest && lease.scope_epoch === String(scopeEpoch)
    && lease.run_id === requestB.path.executionRunId && lease.lease_id === requestB.leaseId
    && lease.launch_intent === requestB.attemptId && lease.epoch === String(requestB.leaseEpoch)
    && lease.worktree_id === requestB.worktreeId, 'witness_lease_binding_b');
  const checkpoint = { kind: 'pilot_completed', runId: settings.runId, planDigest, aReadback,
    bLeaseObserved: { taskId: taskB, requestId: reqB, attemptId: requestB.attemptId,
      leaseId: requestB.leaseId, leaseEpoch: requestB.leaseEpoch, executionRunId: requestB.path.executionRunId } };
  return withAttemptLock(directory, async () => {
    const saved = await readOptionalJson(checkpointFile);
    if (saved !== undefined) {
      requirePilot(canonicalDigest(saved) === canonicalDigest(checkpoint), 'witness_checkpoint_binding');
    } else {
      requirePilot(lease.state === 'released' || (lease.state === 'held' && lease.disposition === 'leased'), 'witness_lease_state_b');
      await writeOnce(directory, checkpointFile, checkpoint);
    }
    return checkpoint;
  });
}
