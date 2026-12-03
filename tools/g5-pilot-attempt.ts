import { randomUUID, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdir, open, readdir, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { canonicalDigest } from '../src/contracts/digests.ts';
import { AgentExecutionSchema, LeaseSchema } from '../src/contracts/domain.ts';
import { ExecutionRequestSchema, StopResultSchema } from '../src/contracts/execution.ts';
import { digest, id, ExecutionIsolationSchema, sameRun, sameSubject } from '../src/contracts/scope.ts';
import type { PlanPath, Scope, TaskPath } from '../src/contracts/scope.ts';
import type { SchedulerRequest } from '../src/scheduler/claim.ts';
import type { TenantContext } from '../src/contracts/identity.ts';
import type { PolicyDecision } from '../src/contracts/policy.ts';
import { G5ManifestSchema, G5WorkerProofSchema } from '../src/entry/g5-attempt-contracts.ts';
import type { G5Manifest, G5WorkerClaims } from '../src/entry/g5-attempt-contracts.ts';
import { attemptCancellation } from '../src/execution/internal/attempt-cancellation.ts';
import { readGoalOwner } from '../src/persistence/commands.ts';
import { goalResource, ingressRequest } from '../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../src/persistence/ingress-policy.ts';
import type { FileDenialJournal } from '../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate } from '../src/persistence/policy.ts';
import { InventoryRecordSchema } from '../src/execution/internal/inventory.ts';
import type { PublishTarget, Pull } from '../src/execution/internal/publisher.ts';
import { ensureLinkedWorktree, TrustedWorkspaceRegistry, WorkspaceBindingSchema } from '../src/execution/internal/worktrees.ts';
import { parseG5WorkerPublicKey, requireG5WorkerKeyPin } from '../src/persistence/g5-owner-key.ts';
import { scopeKey, withConnection } from '../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../src/persistence/postgres.ts';
import type { PilotConfig } from './g5-pilot.ts';
import type { PilotIdentity } from './g5-pilot-dispatch.ts';
import { permitted, PilotBlocked, pilotTarget, requirePilot } from './g5-pilot-dispatch.ts';

export type PilotAttemptPorts = {
  provision?: (isolation: z.infer<typeof ExecutionIsolationSchema>) => Promise<void>;
  sign?: (claims: Readonly<G5WorkerClaims>) => Promise<string>;
  readRemote?: (target: PublishTarget, ref: string, file: string, sha: string, base: string) => Promise<{
    refSha: string | null; pulls: Pull[]; parents: string[]; content: string;
  }>;
};

type Settings = NonNullable<PilotConfig['dispatch']>;
const sha = z.string().regex(/^[a-f0-9]{40}$/u);
const publishedSchema = z.strictObject({ status: z.literal('published'), number: z.int().positive(), url: z.url(), sha });
const workerProofMaxTtlMs = 10 * 60_000;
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
    proofFile: join(directory, 'worker.json') };
}

function privateFile(stat: Awaited<ReturnType<typeof lstat>>) {
  return stat.isFile() && stat.uid === process.getuid?.() && (Number(stat.mode) & 0o7777) === 0o600 && stat.nlink === 1;
}

async function readJson(path: string): Promise<unknown> {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    requirePilot(privateFile(stat) && stat.size <= 256 * 1024, 'attempt_file_custody');
    return JSON.parse(await file.readFile('utf8'));
  } finally { await file.close(); }
}

async function checkDirectory(path: string) {
  const stat = await lstat(path);
  requirePilot(stat.isDirectory() && await realpath(path) === path && stat.uid === process.getuid?.()
    && (stat.mode & 0o7777) === 0o700, 'attempt_directory_custody');
}

async function checkPaths(settings: Settings, directory: string, create: boolean) {
  requirePilot(await realpath(settings.tenantRoot) === settings.tenantRoot, 'attempt_directory_custody');
  const top = join(settings.tenantRoot, 'g5-attempts');
  const inside = (root: string, candidate: string) => {
    const delta = relative(root, candidate);
    return delta !== '..' && !delta.startsWith('../') && !isAbsolute(delta);
  };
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

async function writeOnce(directory: string, path: string, value: unknown) {
  try { await lstat(path); return; }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error; }
  const temporary = path + '.' + randomUUID();
  try {
    await writeFile(temporary, JSON.stringify(value) + '\n', { flag: 'wx', mode: 0o600, flush: true });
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

export async function exportAttempt(settings: Settings, manifest: G5Manifest, ensureBinding: () => Promise<void>) {
  const { path, claimRequestId } = manifest.request;
  const { directory, manifestFile, requestFile } = paths(settings, path.scope, claimRequestId);
  await checkPaths(settings, directory, true);
  return withAttemptLock(directory, async () => {
    await writeOnce(directory, manifestFile, manifest);
    requirePilot(canonicalDigest(G5ManifestSchema.parse(await readJson(manifestFile))) === canonicalDigest(manifest), 'attempt_manifest_binding');
    await ensureBinding();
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
  resolve: (role: 'owner') => Promise<PilotIdentity>, lookupGrant: IngressPolicy['grant'] | undefined,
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
  const attempt = settings.attempt;
  requirePilot(attempt && lookupGrant, 'attempt_config');
  const taskPath = { ...path, taskId: 'g5-proof' };
  try {
    const parsedId = digest.safeParse(input.attemptId);
    requirePilot(parsedId.success, 'cancel_attempt_binding');
    const directory = join(settings.tenantRoot, 'g5-attempts', parsedId.data);
    const manifest = await permitted('attempt_export_required', async () => {
      await checkPaths(settings, directory, false);
      return readManifest(directory);
    });
    const request = manifest.request;
    const ids = attemptIds({ scope: path.scope, requestId: request.claimRequestId });
    const requestDigest = canonicalDigest(request);
    requirePilot(id.safeParse(input.attemptId).success && digest.safeParse(input.requestDigest).success
      && input.attemptId === ids.attemptId && input.requestDigest === requestDigest
      && sameRun(request.path, { ...taskPath, executionRunId: ids.executionRunId })
      && request.attemptId === ids.attemptId && request.leaseId === ids.leaseId
      && request.invocationId === ids.invocationId && request.reservationId === ids.reservationId
      && request.leaseEpoch === attempt.leaseEpoch
      && manifest.queueId === attempt.queueId && sameSubject(manifest.subject, config.identities.worker.subject),
    'cancel_attempt_binding');

    const cancellation = attemptCancellation(request);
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
      const claim = await sql.query(`SELECT 1 FROM v2.scheduler_claims WHERE
        (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,request_id)=($1,$2,$3,$4,$5,$6,$7,$8)`,
      [scopeKey(path.scope), path.goalId, path.planId, taskPath.taskId, request.planDigest, request.scopeEpoch,
        request.approvalId, claimRequestId]);
      requirePilot(claim.rowCount === 1 && await checkExecutionBinding(sql, manifest), 'cancel_claim_binding');
      return cancellation.record(sql, claimRequestId, correlationId, policy.grant,
        () => observeAttemptPublish(sql, manifest));
    });
  } catch (error) {
    if (error instanceof PolicyDenied) return denied(error.code ?? 'cancel_denied', error.decisionId);
    if (error instanceof PilotBlocked && error.message !== 'policy_receipt_unavailable') return recordDenial(error.message);
    throw error;
  }
}

async function observeAttemptPublish(sql: Sql, manifest: G5Manifest) {
  const { path, attemptId, write, leaseId, leaseEpoch } = manifest.request;
  requirePilot(write, 'cancel_attempt_binding');
  const key = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: write.key });
  const { rows: [row] } = await sql.query(`SELECT r.status, a.g5_publish_fenced, d.attempt_id IS NOT NULL AS dispatched
    FROM v2.delivery_attempts a
    LEFT JOIN v2.g5_publish_dispatches d USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
    LEFT JOIN v2.effect_receipts r ON
      (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
      (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id) AND r.status IN ('confirmed','absent')
    WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id,a.lease_id,a.lease_epoch)=
      ($1,$2,$3,$4,$5,$6,$7,$8,$9) AND a.body->>'kind'='g5_publish'`,
  [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId, key, attemptId, leaseId, leaseEpoch]);
  if (row?.status === 'confirmed') return 'published';
  if (row && row.status !== 'absent' && (row.dispatched === true || row.g5_publish_fenced !== true)) {
    return 'publish_recovery_required';
  }
  return 'cancelled';
}

export async function attestAttempt(config: PilotConfig, settings: Settings, context: TenantContext, manifest: G5Manifest,
  expiresAt: string, signer: NonNullable<PilotAttemptPorts['sign']>, observer: ConnectionPool) {
  const { path, claimRequestId } = manifest.request;
  const { directory, proofFile } = paths(settings, path.scope, claimRequestId);
  const { externalId } = config.identities.worker;
  requirePilot(context.sessionId === manifest.request.sessionId && sameSubject(context.principal.subject, manifest.subject),
    'attempt_worker_binding');
  requirePilot(Date.parse(expiresAt) <= Date.now() + workerProofMaxTtlMs, 'worker_proof_expiry');
  requirePilot(Date.parse(expiresAt) > Date.now(), 'worker_proof_key');
  const publicKey = await permitted('policy_unavailable', async () => {
    const key = parseG5WorkerPublicKey(await readFile(settings.attempt!.workerProofPublicKey));
    await withConnection(observer, sql => requireG5WorkerKeyPin(sql, config.environmentId, key));
    return key;
  });
  const claims = Object.freeze({ channel: 'worker' as const, externalId, sessionId: context.sessionId,
    subject: Object.freeze({ ...manifest.subject }), requestDigest: canonicalDigest(manifest.request), expiresAt });
  const authentic = (proof: z.infer<typeof G5WorkerProofSchema>) =>
    canonicalDigest(proof.claims) === canonicalDigest(claims)
    && verify(null, Buffer.from(canonicalDigest(proof.claims), 'ascii'), publicKey, Buffer.from(proof.signature, 'base64url'));
  return withAttemptLock(directory, async () => {
    const prior = await readJson(proofFile).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'ENOENT') throw error;
      return undefined;
    });
    if (prior === undefined) {
      const proof = G5WorkerProofSchema.parse({ claims, signature: await signer(claims) });
      requirePilot(authentic(proof) && Date.parse(expiresAt) > Date.now(), 'worker_proof_signature');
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

export async function readReceipt(settings: Settings, manifest: G5Manifest, target: PublishTarget, sql: Sql) {
  const attempt = settings.attempt!;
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
  const prepared = z.strictObject({ intent: z.literal(intent), root: z.literal(root), sha, stop: StopResultSchema })
    .parse(JSON.parse(String(row.prepared)));
  const published = publishedSchema.parse(JSON.parse(String(row.receipt)));
  requirePilot(prepared.sha === published.sha && canonicalDigest(prepared.stop) === canonicalDigest(stop), 'publish_receipt_binding');

  const runKey = [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId];
  const execution = await sql.query('SELECT body FROM v2.executions WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5)', runKey);
  const leases = await sql.query(`SELECT state, body, launch_intent, launch_started FROM v2.leases
    WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5)`, runKey);
  const deliveries = await sql.query(`SELECT d.lease_id, d.lease_epoch, d.action_id, d.attempt_id, d.body, r.status, r.evidence_digest
    FROM v2.delivery_attempts d LEFT JOIN v2.effect_receipts r
      ON (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
       = (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id) AND r.status IN ('confirmed','absent')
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

export async function reconcileAttempt(settings: Settings, manifest: G5Manifest, target: PublishTarget,
  receipt: Awaited<ReturnType<typeof readReceipt>>, readRemote: NonNullable<PilotAttemptPorts['readRemote']>) {
  const write = manifest.request.write!;
  const key = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
  const ref = 'refs/heads/g5/' + key;
  const remote = await readRemote(target, ref, write.file, receipt.preparedSha, write.baseRef.slice('refs/heads/'.length));
  requirePilot(remote.refSha === receipt.preparedSha && remote.pulls.length === 1
    && canonicalDigest(remote.pulls[0]) === canonicalDigest({
      sha: receipt.preparedSha, number: receipt.published.number, url: receipt.published.url,
    }) && remote.parents.length === 1 && remote.parents[0] === write.baseSha
    && (remote.content === settings.runId || remote.content === settings.runId + '\n'), 'remote_receipt_binding');
  return { ...receipt, ref };
}
