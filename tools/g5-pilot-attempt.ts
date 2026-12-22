import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { link, lstat, mkdir, mkdtemp, open, readdir, readFile, realpath, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import type { PlanCandidate } from '../src/planning/candidates.ts';
import { canonicalDigest, sha256 } from '../src/contracts/digests.ts';
import { AgentExecutionSchema, LeaseSchema, PlanVersionSchema } from '../src/contracts/domain.ts';
import { ExecutionRequestSchema } from '../src/contracts/execution.ts';
import type { ExecutionWrite } from '../src/contracts/execution.ts';
import { digest, id, ExecutionIsolationSchema, sameGoal, samePlan, sameRun, sameScope, sameSubject } from '../src/contracts/scope.ts';
import type { ReleaseStoppedClaimClaims } from '../src/contracts/pilot-owner-recovery.ts';
import type { PlanPath, Scope, TaskPath } from '../src/contracts/scope.ts';
import type { SchedulerRequest } from '../src/scheduler/claim.ts';
import type { TenantContext } from '../src/contracts/identity.ts';
import type { PolicyDecision } from '../src/contracts/policy.ts';
import { G5AttemptReviewSchema, G5ManifestSchema, G5WorkerProofSchema, verifyG5WorkerSignature,
  workerProofMaxTtlMs } from '../src/entry/g5-attempt-contracts.ts';
import type { G5Manifest, G5WorkerClaims, G5WorkerProof } from '../src/entry/g5-attempt-contracts.ts';
import { attemptCancellation } from '../src/execution/internal/attempt-cancellation.ts';
import { PilotTurnInProgress } from '../src/persistence/effects.ts';
import { readGoalOwner } from '../src/persistence/commands.ts';
import { goalResource, ingressRequest } from '../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../src/persistence/ingress-policy.ts';
import { genesis } from '../src/persistence/journal.ts';
import type { FileDenialJournal } from '../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate } from '../src/persistence/policy.ts';
import { diffDenialFile, InventoryStopAuthority, parseDiffDenial } from '../src/execution/internal/saved-work.ts';
import { ExecutionInventory, InventoryRecordSchema } from '../src/execution/internal/inventory.ts';
import { DiscardedPublishSchema, PreparedPublishSchema, PublishReceiptSchema, approvedPublishInput, hasLocalPublishConflict, publishDeliveryKey, prePublishAbsenceDigest, publishIntentDigest, publishQuarantined, type PublishTarget } from '../src/execution/internal/publisher.ts';
import { verifyPublishLedger } from '../src/execution/internal/publish-ledger-lifecycle.ts';
import { publishAdopted, publishAdoptionPending } from '../src/execution/internal/publish-quarantine.ts';
import { ensureLinkedWorktree, TrustedWorkspaceRegistry, WorkspaceBindingSchema } from '../src/execution/internal/worktrees.ts';
import { assertLegacyDeploymentReceipt, assertLegacyState, legacyObservation, persistLegacyObservation, readControlLegacyObservation,
  verifyLegacyProof } from '../src/execution/internal/legacy-publish-absence.ts';
import type { ResumeClaim } from '../src/scheduler/claim.ts';
import { parseG5WorkerPublicKey, requireG5WorkerKeyPin } from '../src/persistence/g5-owner-key.ts';
import { JournalHeadSchema, scopeKey, withConnection } from '../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../src/persistence/postgres.ts';
import type { PilotConfig } from './g5-pilot.ts';
import type { PilotIdentity } from './g5-pilot-dispatch.ts';
import { permitted, PilotBlocked, pilotTarget, requirePilot } from './g5-pilot-dispatch.ts';

export type { PilotAttemptPorts } from '../src/entry/g5-pilot-dispatch-config.ts';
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

async function writeOnce<T>(directory: string, path: string, value: T, serialize = (input: T) => JSON.stringify(input) + '\n') {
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

// Preparation itself keeps the publication fence, including a discarded record.
export async function noPriorPublication(ledgerPath: string, write: ExecutionWrite, target: PublishTarget) {
  try {
    const stat = await lstat(ledgerPath);
    if (!stat.isFile() || stat.uid !== process.getuid?.() || (stat.mode & 0o022) !== 0
      || stat.nlink !== 1 || await realpath(ledgerPath) !== ledgerPath) return false;
    const ledger = new DatabaseSync(ledgerPath, { readOnly: true });
    try {
      return !ledger.prepare('SELECT 1 FROM g5_publish WHERE key=?')
        .get(canonicalDigest({ repositoryId: target.repositoryId, key: write.key }));
    } finally { ledger.close(); }
  } catch { return false; }
}

function verifyUnpreparedPublication(ledgerPath: string, action: string, attemptId: string, stateDigest: string | undefined) {
  return verifyPublishLedger(ledgerPath, stateDigest, () => {
    const ledger = new DatabaseSync(ledgerPath, { readOnly: true });
    try {
      ledger.exec('BEGIN');
      return !ledger.prepare('SELECT 1 FROM g5_publish WHERE key IN (?,?)')
        .get(action, publishDeliveryKey(action, attemptId)) && !hasLocalPublishConflict(ledger, action);
    } finally { ledger.close(); }
  });
}

const stoppedPublicationFile = 'pre-publish.json';

const handoverReceipt = z.strictObject({
  version: z.literal(1), checkpointDigest: digest, requestId: id, attemptId: id,
  manifestBytesDigest: digest, requestBytesDigest: digest, requestDigest: digest, journalHead: JournalHeadSchema,
});

export async function receiveClaimHandover(settings: Settings, expected: G5Manifest, checkpointDigest: string,
  sql: Sql, journal: Pick<FileDenialJournal, 'read'>, source?: { directory: string; checkCurrent(): Promise<void> }) {
  const { request } = expected;
  const { directory } = paths(settings, request.path.scope, request.claimRequestId);
  await checkPaths(settings, directory, source !== undefined);
  return withAttemptLock(directory, async () => {
    const receiver = join(directory, 'received');
    if (source) await mkdir(receiver, { mode: 0o700 }).catch((error: NodeJS.ErrnoException) => {
      if (error.code !== 'EEXIST') throw error;
    });
    await checkDirectory(receiver);
    const manifestFile = join(receiver, 'manifest.json');
    const requestFile = join(receiver, 'request.json');
    const readArtifacts = async (manifestPath: string, requestPath: string) => {
      const [manifestBytes, requestBytes] = await Promise.all([readPrivateFile(manifestPath), readPrivateFile(requestPath)]);
      requirePilot(canonicalDigest(G5ManifestSchema.parse(JSON.parse(manifestBytes.toString()))) === canonicalDigest(expected)
        && canonicalDigest(ExecutionRequestSchema.parse(JSON.parse(requestBytes.toString()))) === canonicalDigest(request),
      'claim_handover_binding');
      return { manifestBytes, requestBytes, digests: {
        manifestBytesDigest: sha256(manifestBytes), requestBytesDigest: sha256(requestBytes),
      } };
    };
    const receiptFile = join(receiver, 'receipt.json');
    const saved = await readOptionalJson(receiptFile);
    let received;
    if (source) {
      requirePilot(source.directory !== receiver && inside(settings.tenantRoot, source.directory)
        && !inside(settings.worktreeRoot, source.directory), 'claim_handover_source');
      await checkDirectory(source.directory);
      const sourceManifest = join(source.directory, 'manifest.json');
      const sourceRequest = join(source.directory, 'request.json');
      const before = await readArtifacts(sourceManifest, sourceRequest);
      await writeOnce(receiver, manifestFile, before.manifestBytes.toString(), String);
      await writeOnce(receiver, requestFile, before.requestBytes.toString(), String);
      received = await readArtifacts(manifestFile, requestFile);
      const after = await readArtifacts(sourceManifest, sourceRequest);
      requirePilot(canonicalDigest(before.digests) === canonicalDigest(received.digests)
        && canonicalDigest(before.digests) === canonicalDigest(after.digests), 'claim_handover_digest');
    } else {
      requirePilot(saved, 'claim_handover_receipt');
      received = await readArtifacts(manifestFile, requestFile);
    }

    // The broker holds the open gate against this signed denial head during receipt publication.
    const { head, entries } = await journal.read();
    const { rows: [bound] } = await sql.query("SELECT v2.setting('watermark') AS watermark, v2.setting('head') AS hash");
    requirePilot(bound?.watermark === String(head.sequence) && bound.hash === head.hash, 'claim_handover_watermark');
    const body = { version: 1 as const, checkpointDigest, requestId: request.claimRequestId,
      attemptId: request.attemptId, requestDigest: canonicalDigest(request), ...received.digests };
    if (saved !== undefined) {
      const receipt = handoverReceipt.parse(saved);
      const { journalHead, ...binding } = receipt;
      const hash = journalHead.sequence === 0 ? genesis.hash : entries[journalHead.sequence - 1]?.hash;
      requirePilot(canonicalDigest(binding) === canonicalDigest(body) && hash === journalHead.hash, 'claim_handover_receipt');
      return receipt;
    }
    requirePilot(source, 'claim_handover_receipt');
    await source.checkCurrent();
    const receipt = { ...body, journalHead: head };
    await writeOnce(receiver, receiptFile, receipt);
    const parent = await open(directory, constants.O_RDONLY | constants.O_NOFOLLOW);
    try { await parent.sync(); } finally { await parent.close(); }
    requirePilot(canonicalDigest(handoverReceipt.parse(await readJson(receiptFile))) === canonicalDigest(receipt),
      'claim_handover_receipt');
    return receipt;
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

export async function readStoppedClaim(config: PilotConfig, settings: Settings, claims: z.infer<typeof ReleaseStoppedClaimClaims>) {
  const attempt = settings.attempt;
  requirePilot(attempt, 'attempt_config');
  const ids = attemptIds({ scope: claims.path.scope, requestId: claims.requestId });
  const { directory } = paths(settings, claims.path.scope, claims.requestId);
  await checkPaths(settings, directory, false);
  const manifest = await readManifest(directory);
  const { request } = manifest;
  requirePilot(claims.attemptId === ids.attemptId && request.attemptId === ids.attemptId
    && request.claimRequestId === claims.requestId && canonicalDigest(request) === claims.requestDigest
    && sameRun(request.path, claims.path) && request.path.executionRunId === ids.executionRunId
    && request.leaseId === claims.leaseId && request.leaseId === ids.leaseId && request.leaseEpoch === claims.leaseEpoch
    && request.scopeEpoch === claims.scopeEpoch && manifest.queueId === attempt.queueId
    && sameSubject(manifest.subject, config.identities.worker.subject), 'release_stopped_binding');
  const artifactRoot = attempt.artifactRoot ?? join(dirname(attempt.inventoryRoot), 'artifacts');
  const { evidenceDigest, publication } = await stoppedDenialEvidence(manifest, attempt.inventoryRoot, artifactRoot);
  requirePilot(claims.evidenceDigest === evidenceDigest, 'release_stopped_evidence');
  if (publication) {
    const received = await readOptionalJson(join(artifactRoot, stoppedPublicationFile));
    requirePilot(received !== undefined && canonicalDigest(received) === canonicalDigest(publication)
      && claims.publicationProofDigest === canonicalDigest(publication), 'release_stopped_publication');
  } else requirePilot(claims.publicationProofDigest === undefined, 'release_stopped_publication');
  return { holder: manifest.subject, workerSession: request.sessionId, worktreeId: request.worktreeId,
    approvalId: request.approvalId, planDigest: request.planDigest,
    ...(publication && { prePublishAction: publication.action }) };
}

async function stoppedDenialEvidence(manifest: G5Manifest, inventoryRoot: string, artifactRoot: string) {
  await checkDirectory(artifactRoot);
  const binding = bindingFor(manifest);
  const { workspace } = manifest;
  requirePilot(sameScope(workspace.scope, binding.path.scope) && workspace.repositoryId === binding.repositoryId
    && workspace.worktreeId === binding.worktreeId, 'release_stopped_binding');
  const { record, stop } = await readStoppedInventory(inventoryRoot, manifest);
  new InventoryStopAuthority(new ExecutionInventory(inventoryRoot)).assertCurrent(binding, stop);
  const { attemptId } = manifest.request;
  const name = diffDenialFile(binding, attemptId);
  const input = await readOptionalJson(join(artifactRoot, name));
  const denial = input === undefined ? undefined : parseDiffDenial(binding, attemptId, input);
  requirePilot(denial && denial.stopDigest === canonicalDigest(stop) && !denial.disposition, 'release_stopped_evidence');
  const evidenceDigest = canonicalDigest({ receipt: stop, evidence: denial.evidenceRef });
  if (denial.status === 'blocked' && denial.reason === 'execution_failed') return { name, input, record, evidenceDigest };
  const { request } = manifest;
  requirePilot((denial.status === 'blocked' && denial.reason === 'publish_diff_denied'
    || denial.status === 'denied' && denial.reason === 'workspace_path_denied')
    && denial.publishObservation !== 'branch_present' && request.write, 'release_stopped_evidence');
  const action = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: request.write.key });
  const publication = { version: 1, outcome: 'unprepared', action, attemptId, evidenceDigest,
    requestDigest: canonicalDigest(request) };
  return { name, input, record, evidenceDigest, publication, denial };
}

export async function snapshotStoppedClaim(manifestDirectory: string, inventoryRoot: string, artifactRoot: string, ledgerPath?: string) {
  // The execution kit keeps these three stores under the same private state directory.
  const state = dirname(inventoryRoot);
  const stateLedger = dirname(artifactRoot) === state && ledgerPath === join(state, 'publish.sqlite');
  const readSource = async () => {
    await checkDirectory(manifestDirectory);
    const manifest = await readManifest(manifestDirectory);
    return { ...await stoppedDenialEvidence(manifest, inventoryRoot, artifactRoot), requestDigest: canonicalDigest(manifest.request) };
  };
  const { name, input, record, evidenceDigest, publication, requestDigest } = await readSource().catch(async (error: unknown) => {
    if (stateLedger) {
      await checkDirectory(state).catch((cause: unknown) => {
        throw new PilotBlocked('release_stopped_publication', { cause });
      });
    }
    throw error;
  });
  if (publication) {
    requirePilot(stateLedger && verifyUnpreparedPublication(ledgerPath, publication.action, publication.attemptId,
      record.publishStateDigest), 'release_stopped_publication');
  }
  const directory = await mkdtemp(join(await realpath(tmpdir()), 'g5-stopped-'));
  try {
    const inventory = join(directory, 'inventory');
    const artifacts = join(directory, 'artifacts');
    await mkdir(inventory, { mode: 0o700 });
    await mkdir(artifacts, { mode: 0o700 });
    await writeOnce(inventory, join(inventory, record.slotNonce + '.json'), record);
    await writeOnce(artifacts, join(artifacts, name), input);
    if (publication) await writeOnce(artifacts, join(artifacts, stoppedPublicationFile), publication);
    return { directory, requestDigest, evidenceDigest,
      ...(publication && { publicationProofDigest: canonicalDigest(publication) }) };
  } catch (error) {
    await rm(directory, { recursive: true, force: true });
    throw error;
  }
}

export async function readAttempt(settings: Settings, scope: Scope, requestId: string, legacyReceiptGoalId?: string) {
  const { directory, manifestFile } = paths(settings, scope, requestId);
  let rawManifest: unknown;
  try {
    await checkPaths(settings, directory, false);
    const receiver = join(directory, 'received');
    const receipt = await readOptionalJson(join(receiver, 'receipt.json'));
    if (receipt !== undefined) {
      await checkDirectory(receiver);
      const saved = handoverReceipt.parse(receipt);
      const [manifestBytes, requestBytes] = await Promise.all([
        readPrivateFile(join(receiver, 'manifest.json')), readPrivateFile(join(receiver, 'request.json')),
      ]);
      const manifest = G5ManifestSchema.parse(JSON.parse(manifestBytes.toString()));
      const request = ExecutionRequestSchema.parse(JSON.parse(requestBytes.toString()));
      requirePilot(saved.requestId === requestId && sha256(manifestBytes) === saved.manifestBytesDigest
        && sha256(requestBytes) === saved.requestBytesDigest && canonicalDigest(request) === saved.requestDigest
        && canonicalDigest(manifest.request) === saved.requestDigest, 'claim_handover_receipt');
      return { manifest, legacy: false };
    }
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
    const ids = attemptIds({ scope: path.scope, requestId: request.claimRequestId });
    const requestDigest = canonicalDigest(request);
    requirePilot(id.safeParse(input.attemptId).success && digest.safeParse(input.requestDigest).success
      && input.attemptId === ids.attemptId && input.requestDigest === requestDigest
      && sameGoal(request.path, path) && request.path.executionRunId === ids.executionRunId
      && (!samePlan(request.path, path) || request.path.taskId === 'g5-proof')
      && request.attemptId === ids.attemptId && request.leaseId === ids.leaseId
      && request.invocationId === ids.invocationId && request.reservationId === ids.reservationId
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
      const claim = await sql.query(`SELECT to_jsonb(s)->>'successor_lease_epoch' AS successor_lease_epoch
        FROM v2.scheduler_claims c LEFT JOIN v2.scheduler_claim_successions s
          ON (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.request_id)=
            (s.scope_id,s.goal_id,s.plan_id,s.task_id,s.successor_request_id)
        WHERE (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.plan_digest,c.scope_epoch,c.approval_id,c.request_id)=($1,$2,$3,$4,$5,$6,$7,$8)`,
      [scopeKey(path.scope), path.goalId, request.path.planId, request.path.taskId, request.planDigest, request.scopeEpoch,
        request.approvalId, claimRequestId]);
      requirePilot(claim.rowCount === 1 && request.leaseEpoch === Number(claim.rows[0]?.successor_lease_epoch ?? attempt.leaseEpoch)
        && await checkExecutionBinding(sql, manifest), 'cancel_claim_binding');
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

// Concurrent callers can assemble the same candidate. Link it atomically after validation.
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
  // Hold custody only for the atomic file publication. Provider work and validation run outside the lock.
  try {
    await withAttemptLock(directory, () => writeOnce(directory, path, candidate.canonicalBytes, bytes => bytes));
  } catch (error) {
    if (error instanceof PilotBlocked && error.message === 'attempt_in_progress') throw new PilotTurnInProgress(150);
    throw error;
  }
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

type ReceiptSettings = Pick<NonNullable<Settings['attempt']>, 'inventoryRoot' | 'artifactRoot' | 'ledgerPath' | 'hostId' | 'bootId' | 'daemonId'>;

export async function readReceipt(settings: { attempt?: ReceiptSettings | undefined },
  manifest: G5Manifest, target: PublishTarget, sql: Sql) {
  const { receipt, published, released, status, evidenceDigest } = await readPublishEvidence(settings, manifest, target, sql, false);
  requirePilot(published && released && status === 'confirmed' && evidenceDigest === canonicalDigest(published), 'delivery_receipt_binding');
  return { ...receipt, published };
}

async function readStoppedInventory(inventoryRoot: string, { request }: G5Manifest) {
  const { path, sessionId, invocationId, attemptId } = request;
  await checkDirectory(inventoryRoot);
  const records = (await Promise.all((await readdir(inventoryRoot)).filter(name => name.endsWith('.json')
    && z.uuid().safeParse(name.slice(0, -5)).success).map(async name => {
    const record = InventoryRecordSchema.parse(await readJson(join(inventoryRoot, name)));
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
    && identity.bootId === record.bootId && identity.daemonId === record.daemonId,
  'inventory_host_binding');

  return { record, stop, identity };
}

async function readHostPublication(settings: { attempt?: ReceiptSettings | undefined }, manifest: G5Manifest, target: PublishTarget, reconcile = false) {
  const attempt = settings.attempt;
  requirePilot(attempt, 'attempt_config');
  const { request } = manifest;
  const { path, attemptId, write } = request;
  requirePilot(write, 'receipt_write_binding');
  const key = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
  const binding = bindingFor(manifest);
  const intent = canonicalDigest({ write, target, binding, attemptId });
  const root = new TrustedWorkspaceRegistry([manifest.workspace]).authorizeFor(path.scope, binding).worktreeRoot;
  const { record, stop, identity } = await readStoppedInventory(attempt.inventoryRoot, manifest);
  requirePilot(record.hostId === attempt.hostId && record.bootId === attempt.bootId && record.daemonId === attempt.daemonId,
    'inventory_host_binding');

  const ledgerStat = await lstat(attempt.ledgerPath).catch(async (error: NodeJS.ErrnoException) => {
    if (!reconcile || error.code !== 'ENOENT' || await realpath(dirname(attempt.ledgerPath)) !== dirname(attempt.ledgerPath)) throw error;
    return undefined;
  });
  if (!ledgerStat) return { key, intent, root, stop, identity, record, row: undefined };
  requirePilot(ledgerStat.isFile() && ledgerStat.uid === process.getuid?.() && (ledgerStat.mode & 0o022) === 0
    && ledgerStat.nlink === 1 && await realpath(attempt.ledgerPath) === attempt.ledgerPath, 'receipt_ledger');
  const ledger = new DatabaseSync(attempt.ledgerPath, { readOnly: true });
  let row;
  try {
    if (reconcile) ledger.exec('BEGIN');
    requirePilot(!hasLocalPublishConflict(ledger, key), 'publish_readback_conflict');
    const lookup = ledger.prepare('SELECT * FROM g5_publish WHERE key = ?');
    row = lookup.get(publishDeliveryKey(key, attemptId)) ?? lookup.get(key);
    if (reconcile) {
      if (row) {
        requirePilot(typeof row.prepared === 'string' && (row.receipt === null || typeof row.receipt === 'string')
          && (row.push_dispatched === 0 || row.push_dispatched === 1)
          && (row.pull_dispatched === 0 || row.pull_dispatched === 1), 'publish_ledger_receipt_invalid');
      } else {
        // An unrelated or incomplete SQLite schema cannot stand in for an empty ledger.
        ledger.prepare('SELECT prepared, receipt, push_dispatched, pull_dispatched FROM g5_publish LIMIT 0');
      }
    }
  }
  finally { ledger.close(); }
  return { key, intent, root, stop, identity, record, row };
}

export async function readPublishEvidence(settings: { attempt?: ReceiptSettings | undefined },
  manifest: G5Manifest, target: PublishTarget, sql: Sql, allowRecovery: boolean, adopting = false, reconcile = false) {
  const { request, subject, agentId } = manifest;
  const { path, sessionId, invocationId, attemptId, leaseId, leaseEpoch, write } = request;
  requirePilot(write, 'receipt_write_binding');
  const { key, intent, root, stop, identity, record, row } = await readHostPublication(settings, manifest, target, reconcile);
  requirePilot(row?.prepared && (row.receipt || row.push_dispatched === 1 || row.pull_dispatched === 1), 'publish_ledger_receipt');
  const prepared = PreparedPublishSchema.parse(JSON.parse(String(row.prepared)));
  let published = row.receipt ? PublishReceiptSchema.parse(JSON.parse(String(row.receipt))) : undefined;
  requirePilot(prepared.intent === intent && prepared.root === root && (!published || prepared.sha === published.sha)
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
    && lease.worktreeId === request.worktreeId && sameSubject(lease.holder, subject)
    && leaseRow.state === lease.state && leaseRow.launch_intent === attemptId && leaseRow.launch_started === true
    && delivery.lease_id === leaseId && Number(delivery.lease_epoch) === leaseEpoch && delivery.action_id === key
    && delivery.attempt_id === attemptId
    && canonicalDigest(delivery.body) === canonicalDigest({
      version: 1, kind: 'g5_publish', intent, sha: prepared.sha,
    }), 'delivery_receipt_binding');

  if (!published && delivery.status === 'confirmed') {
    const { rows: [adopted] } = await sql.query(`SELECT receipt FROM v2.g5_publish_adopted_receipts
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,receipt_digest)=($1,$2,$3,$4,$5,$6,$7,$8)`,
    [...runKey, key, attemptId, delivery.evidence_digest]);
    if (adopted) {
      published = PublishReceiptSchema.parse(adopted.receipt);
      requirePilot(published.sha === prepared.sha && canonicalDigest(published) === delivery.evidence_digest, 'delivery_receipt_binding');
    }
  }
  requirePilot(published || allowRecovery, 'publish_ledger_receipt');
  if (!published && delivery.status !== 'confirmed') {
    const marker = await sql.query(`SELECT 1 FROM v2.g5_publish_dispatches
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)=($1,$2,$3,$4,$5,$6,$7)`,
    [...runKey, key, attemptId]);
    // A quarantined delivery is readable only for the Owner's adoption readback, or after the Owner adopted it.
    const adoptable = delivery.status === 'quarantined' && (adopting || await publishAdoptionPending(sql, runKey, key, delivery.evidence_digest));
    requirePilot(marker.rowCount === 1 && (delivery.status == null || delivery.status === 'unknown' || adoptable), 'publish_dispatch_binding');
  }
  return {
    receipt: { attemptId, leaseId, leaseEpoch, writeKey: write.key, invocationId, sessionId, path,
      containerId: identity.containerId, imageId: identity.imageId, hostId: record.hostId, daemonId: identity.daemonId, bootId: identity.bootId,
      stop: stop.outcome, hostProcesses: stop.observation.hostProcesses, preparedSha: prepared.sha },
    published, released: lease.state === 'released', status: delivery.status, evidenceDigest: delivery.evidence_digest,
    prepared, key, runKey, pullDispatched: row.pull_dispatched === 1,
  };
}

type Receipt = Awaited<ReturnType<typeof readReceipt>>;
type PublishEvidence = Awaited<ReturnType<typeof readPublishEvidence>>;

class RemoteReceiptConflict extends PilotBlocked {
  constructor() { super('remote_receipt_binding'); }
}

export async function verifyRemoteReceipt(settings: Pick<Settings, 'runId'>, manifest: G5Manifest, target: PublishTarget,
  receipt: Omit<Receipt, 'published'> & { published?: Receipt['published'] | undefined }, readRemote: ControlReadback) {
  const observed = await observePreparedPublish(settings, manifest, target, receipt, readRemote);
  requirePilot(observed.published, 'remote_receipt_binding');
  return { ...observed, published: observed.published };
}

type ObservationWriter = (work: (sql: Sql) => Promise<void>) => Promise<void>;

async function recordPublishEvidence(sql: Sql, manifest: G5Manifest,
  kind: 'absence' | 'quarantine' | 'successor' | 'push' | 'pull' | 'adopted',
  actionId: string, intent: string, sha: string | undefined, fields: Record<string, unknown>, quarantine?: string) {
  const { request } = manifest;
  const { path } = request;
  const scope = scopeKey(path.scope);
  await sql.query('SELECT v2.append_g5_publish_evidence($1,$2,$3,$4,$5,$6,$7,$8,$9)',
    [kind, { scope_id: scope, goal_id: path.goalId, task_id: path.taskId, action_id: actionId, ...fields },
      path.planId, request.claimRequestId, canonicalDigest(request), request.attemptId, intent, sha ?? null, quarantine ?? null]);
}

function deliveryEvidence(manifest: G5Manifest) {
  const { request } = manifest;
  return { plan_id: request.path.planId, run_id: request.path.executionRunId, attempt_id: request.attemptId };
}

function claimEvidence(manifest: G5Manifest) {
  return { request_id: manifest.request.claimRequestId, request_digest: canonicalDigest(manifest.request) };
}

// Record the proof before opening the Owner transaction. Only this reader can attest the remote observation.
export async function observeAdoption(settings: Pick<Settings, 'runId'>, manifest: G5Manifest, target: PublishTarget,
  evidence: PublishEvidence, readRemote: ControlReadback, writer: ObservationWriter) {
  // Reconciliation confirms only a pull this attempt dispatched. Refuse here, before the Owner's decision commits.
  requirePilot(evidence.published || evidence.pullDispatched, 'publish_dispatch_binding');
  const observed = await verifyRemoteReceipt(settings, manifest, target,
    { ...evidence.receipt, published: evidence.published }, readRemote);
  const quarantine = digest.safeParse(evidence.evidenceDigest).data;
  requirePilot(evidence.status === 'quarantined' && quarantine, 'quarantine_adopt_unproven');
  const receiptDigest = canonicalDigest(observed.published);
  await writer(sql => recordPublishEvidence(sql, manifest, 'pull', observed.key, evidence.prepared.intent, evidence.prepared.sha,
    { ...deliveryEvidence(manifest), receipt_digest: receiptDigest, readback_digest: observed.readbackDigest }, quarantine));
  return { taskId: manifest.request.path.taskId, actionId: observed.key, readbackDigest: observed.readbackDigest, receiptDigest };
}

function remoteConflict(error: unknown) {
  const cause = error instanceof PilotBlocked && error.cause instanceof Error ? error.cause : error;
  if (cause instanceof RemoteReceiptConflict || cause instanceof Error && [
    'github_pr_binding_mismatch', 'github_commit_files_mismatch', 'github_content_binding_mismatch',
  ].includes(cause.message)) return cause.message;
}

async function observePreparedPublish(settings: Pick<Settings, 'runId'>, manifest: G5Manifest, target: PublishTarget,
  receipt: Omit<Receipt, 'published'> & { published?: Receipt['published'] | undefined }, readRemote: ControlReadback) {
  const write = manifest.request.write!;
  const key = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
  const ref = 'refs/heads/g5/' + key;
  const remote = await readRemote(target, ref, write.file, receipt.preparedSha, write.baseRef.slice('refs/heads/'.length));
  const observed = remote.pulls[0];
  const conflict = remote.refSha !== null && remote.refSha !== receipt.preparedSha
    || remote.pulls.length > 1 || observed && observed.sha !== receipt.preparedSha
    || remote.refSha === receipt.preparedSha && (remote.parents.length !== 1 || remote.parents[0] !== write.baseSha
      || (remote.content !== settings.runId && remote.content !== settings.runId + '\n'));
  if (conflict) throw new RemoteReceiptConflict();
  requirePilot(remote.refSha === receipt.preparedSha, 'remote_receipt_binding');
  const published = observed && PublishReceiptSchema.parse({ status: 'published', ...observed });
  if (receipt.published && !published) throw new PilotBlocked('remote_receipt_binding');
  if (receipt.published && canonicalDigest(receipt.published) !== canonicalDigest(published)) throw new RemoteReceiptConflict();
  return { ref, key, published, readbackDigest: canonicalDigest({ target, ref, file: write.file, baseRef: write.baseRef, remote }) };
}

export async function reconcileAttempt(settings: Pick<Settings, 'runId' | 'attempt'>, manifest: G5Manifest, target: PublishTarget,
  evidence: Receipt | PublishEvidence, readRemote: ControlReadback, environmentId: string,
  writer: ObservationWriter) {
  const receipt = 'receipt' in evidence ? { ...evidence.receipt, published: evidence.published } : evidence;
  const { ref, key, published, readbackDigest } = await observePreparedPublish(settings, manifest, target, receipt, readRemote)
    .catch(async (error: unknown) => {
      const conflict = remoteConflict(error);
      if ('receipt' in evidence && conflict) {
        await writer(async sql => {
          const { delivery, latest } = await lockPublishDelivery(sql, manifest, evidence, evidence.pullDispatched ? 'pull' : 'push');
          const observation = canonicalDigest({ binding: evidence.prepared.intent, sha: evidence.prepared.sha, conflict });
          await recordPublishEvidence(sql, manifest, 'quarantine', evidence.key, evidence.prepared.intent,
            evidence.prepared.sha, { evidence_digest: observation });
          // The latest receipt always names the quarantine that currently holds this delivery.
          if (!latest || ['unknown', 'confirmed'].includes(String(latest.status))
              || latest.status === 'quarantined' && latest.evidence_digest !== observation) {
            await appendPublishObservation(sql, delivery, 'quarantined', observation);
          }
        });
      }
      throw error;
    });
  if (!published) {
    requirePilot('receipt' in evidence && !evidence.pullDispatched, 'remote_receipt_binding');
    let successorRequired = false;
    await writer(async sql => {
      const { delivery, lease, latest } = await lockPublishDelivery(sql, manifest, evidence, 'push');
      requirePilot(!latest || latest.status === 'unknown', 'publish_dispatch_binding');
      const current = await readHostPublication(settings, manifest, target);
      requirePilot(current.row?.push_dispatched === 1 && current.row.pull_dispatched === 0
        && current.row.receipt === null && canonicalDigest(PreparedPublishSchema.parse(JSON.parse(String(current.row.prepared)))) === canonicalDigest(evidence.prepared), 'publish_dispatch_binding');
      // A PostgreSQL-only pull marker is also an uncertain POST.
      const pull = await sql.query(`SELECT 1 FROM v2.g5_publish_effect_dispatches WHERE
        (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)=($1,$2,$3,$4,$5,$6,$7) AND effect_kind='pull'`, delivery);
      requirePilot(pull.rowCount === 0, 'publish_dispatch_binding');
      await recordPublishEvidence(sql, manifest, 'push', key, evidence.prepared.intent, evidence.prepared.sha,
        { ...deliveryEvidence(manifest), head_sha: evidence.prepared.sha, readback_digest: readbackDigest });
      successorRequired = lease.state === 'released' || lease.expired === true;
      if (!successorRequired) return;

      const { request } = manifest;
      const write = request.write!;
      const logicalIntent = publishIntentDigest(write, target, request.planDigest,
        await approvedPublishInput(sql, request, target.repositoryId));
      if (lease.state === 'held') await releaseForReadback(sql, manifest, evidence.runKey, evidence.prepared.stopProof, current.stop);
      await recordPublishEvidence(sql, manifest, 'successor', key, evidence.prepared.intent, evidence.prepared.sha, {
        ...deliveryEvidence(manifest), ...claimEvidence(manifest), logical_intent: logicalIntent, head_sha: evidence.prepared.sha,
      });
    });
    return { status: 'pull_pending' as const, attemptId: receipt.attemptId, ref, preparedSha: receipt.preparedSha,
      ...(successorRequired ? { successorRequired: true } : {}) };
  }
  if ('receipt' in evidence) requirePilot(evidence.published || evidence.pullDispatched, 'publish_dispatch_binding');
  const receiptDigest = canonicalDigest(published);
  const { request } = manifest;
  if ('receipt' in evidence && evidence.status === 'confirmed') {
    requirePilot(evidence.evidenceDigest === receiptDigest, 'delivery_receipt_binding');
  }
  const pending = 'receipt' in evidence && (!evidence.released || evidence.status !== 'confirmed') ? evidence : undefined;
  const observation = pending ?? ('receipt' in evidence && !evidence.published ? evidence : undefined);
  if (observation) await writer(async sql => {
    const { latest } = await lockPublishDelivery(sql, manifest, observation);
    requirePilot(!latest || latest.status === 'unknown' || latest.status === 'confirmed' && latest.evidence_digest === receiptDigest
      || latest.status === 'quarantined' && await publishAdopted(sql, observation.runKey, observation.key, latest.evidence_digest, receiptDigest, readbackDigest),
    'delivery_receipt_binding');
    await recordPublishEvidence(sql, manifest, 'pull', key, observation.prepared.intent, observation.prepared.sha,
      { ...deliveryEvidence(manifest), receipt_digest: receiptDigest, readback_digest: readbackDigest });
  });
  await writer(async sql => {
    if ('receipt' in evidence && !evidence.published) {
      await lockPublishDelivery(sql, manifest, evidence);
      await recordPublishEvidence(sql, manifest, 'adopted', key, evidence.prepared.intent, evidence.prepared.sha,
        { ...deliveryEvidence(manifest), receipt_digest: receiptDigest, receipt: published });
    }
    if (pending) await recoverPublishReceipt(sql, manifest, pending, receiptDigest, readbackDigest);
    const { rows } = await sql.query('SELECT v2.attest_g5_readback($1,$2,$3,$4,$5,$6,$7,$8) AS completed',
      [1, environmentId, request, canonicalDigest(request), key, receiptDigest,
        readbackDigest, manifest.approvalGrantPolicyVersion]);
    requirePilot(rows[0]?.completed === true, 'claim_completion_denied');
  });
  return { ...receipt, published, ref };
}

async function recoverPublishReceipt(sql: Sql, manifest: G5Manifest, evidence: PublishEvidence, receiptDigest: string, readbackDigest: string) {
  const { runKey, prepared } = evidence;
  const { delivery, lease, latest } = await lockPublishDelivery(sql, manifest, evidence);
  requirePilot(!latest || latest.status === 'unknown' || latest.status === 'confirmed' && latest.evidence_digest === receiptDigest
    || latest.status === 'quarantined' && await publishAdopted(sql, runKey, evidence.key, latest.evidence_digest, receiptDigest, readbackDigest),
  'delivery_receipt_binding');
  if (lease.state !== 'released') await releaseForReadback(sql, manifest, runKey, prepared.stopProof, prepared.stop);
  // Lease release may have appended an unknown receipt under this lock.
  if (latest?.status !== 'confirmed') await appendPublishObservation(sql, delivery, 'confirmed', receiptDigest);
}

async function releaseForReadback(sql: Sql, manifest: G5Manifest, runKey: readonly unknown[],
  stopProof: z.infer<typeof PreparedPublishSchema>['stopProof'], stop: unknown) {
  const { request } = manifest;
  const updated = await sql.query(`UPDATE v2.leases SET state='released',body=jsonb_set(body,'{state}','"released"')
    WHERE (scope_id,goal_id,plan_id,task_id,run_id,lease_id,epoch)=($1,$2,$3,$4,$5,$6,$7) AND state='held'`,
  [...runKey, request.leaseId, request.leaseEpoch]);
  requirePilot(updated.rowCount === 1, 'scheduler_stop_evidence_denied');
  const requestDigest = canonicalDigest(request);
  if (!stopProof) {
    const stopDigest = canonicalDigest({ stop, binding: bindingFor(manifest) });
    const { rows: [signed] } = await sql.query('SELECT v2.attest_g5_inventory_stop($1,$2,$3,$4,$5) AS attestation',
      [...runKey.slice(0, 2), request.claimRequestId, requestDigest, stopDigest]);
    const attestation = digest.safeParse(signed?.attestation).data;
    requirePilot(attestation, 'scheduler_stop_evidence_denied');
    stopProof = { digest: stopDigest, attestation };
  }
  const { rows: [proof] } = await sql.query(
    'SELECT v2.reconcile_scheduler_claim($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) AS reconciled',
    [...runKey.slice(0, 4), request.claimRequestId, requestDigest, request.path.executionRunId,
      request.attemptId, request.leaseId, request.leaseEpoch, request.worktreeId, stopProof.digest, stopProof.attestation]);
  requirePilot(proof?.reconciled === true, 'scheduler_stop_evidence_denied');
}

async function reconcilePrePublishDenial(settings: { attempt?: ReceiptSettings | undefined }, manifest: G5Manifest,
  target: PublishTarget, local: Awaited<ReturnType<typeof readHostPublication>>, readRemote: ControlReadback,
  writer: ObservationWriter, legacy?: LegacyResumeProof) {
  const attempt = settings.attempt!;
  const { request } = manifest;
  const { path, write } = request;
  requirePilot(write, 'receipt_write_binding');
  const { key, intent } = local;
  const artifactRoot = attempt.artifactRoot ?? join(dirname(attempt.inventoryRoot), 'artifacts');
  const state = dirname(attempt.inventoryRoot);
  requirePilot(dirname(artifactRoot) === state && attempt.ledgerPath === join(state, 'publish.sqlite'), 'publish_absence_unproven');
  const denial = async () => {
    const evidence = await stoppedDenialEvidence(manifest, attempt.inventoryRoot, artifactRoot);
    requirePilot(evidence.denial?.status === 'blocked' && evidence.denial.reason === 'publish_diff_denied'
      && evidence.publication?.action === key && evidence.record.hostId === attempt.hostId
      && evidence.record.bootId === attempt.bootId && evidence.record.daemonId === attempt.daemonId, 'release_stopped_evidence');
    return evidence;
  };
  const original = await denial();
  const { evidenceDigest: verifiedStopDigest } = original;
  const legacyInventory = !Object.hasOwn(original.record, 'publishStateDigest');
  const legacyProof = legacyInventory && legacy ? await permitted('publish_absence_unproven', async () => {
    const proof = verifyLegacyProof(legacy.bytes);
    requirePilot(proof.keyDigest === await legacy.ownerKeyDigest(), 'publish_absence_unproven');
    return proof;
  }) : undefined;
  if (legacyInventory) requirePilot(legacyProof, 'publish_absence_unproven');
  const requestDigest = canonicalDigest(request);
  const ref = 'refs/heads/g5/' + key;
  const remote = await readRemote(target, ref, write.file, write.baseSha,
    write.baseRef.slice('refs/heads/'.length)).catch((error: unknown) => {
      const conflict = remoteConflict(error);
      if (!conflict) throw error;
      return { conflict };
    });
  const absent = 'refSha' in remote && remote.refSha === null && remote.pulls.length === 0;
  const taskKey = [scopeKey(path.scope), path.goalId, path.planId, path.taskId];
  const runKey = [...taskKey, path.executionRunId];
  let observation: string | undefined;
  await writer(async sql => {
    const goal = await sql.query('SELECT recovery_generation FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE', taskKey.slice(0, 2));
    requirePilot(goal.rowCount === 1, 'receipt_scheduler_claim');
    const latest = await readHostPublication(settings, manifest, target, true);
    const evidence = await denial();
    // Competing resume callers must serialize the nonblocking ledger check.
    requirePilot(!latest.row && evidence.evidenceDigest === verifiedStopDigest, 'publish_absence_unproven');
    if (legacy && legacyProof) await permitted('publish_absence_unproven', async () => {
      const { claims, snapshot } = legacyProof;
      requirePilot(!Object.hasOwn(evidence.record, 'publishStateDigest')
        && claims.environmentId === legacy.environmentId && claims.policyDigest === legacy.policyDigest
        && claims.goalId === path.goalId && claims.logicalRunId === legacy.logicalRunId
        && claims.predecessorRequestId === request.claimRequestId && claims.requestDigest === requestDigest
        && claims.attemptId === request.attemptId && claims.verifiedStopDigest === verifiedStopDigest
        && claims.checkpointDigest === legacy.checkpointDigest && claims.generation === legacy.generation
        && String(claims.generation) === String(goal.rows[0]?.recovery_generation)
        && snapshot.inventoryDigest === canonicalDigest(evidence.record)
        && snapshot.denialDigest === canonicalDigest(evidence.input)
        && snapshot.manifestDigest === canonicalDigest(manifest), 'publish_absence_unproven');
      assertLegacyState(attempt.ledgerPath, snapshot.stateDigest);
      requirePilot(snapshot.manifestDigest === canonicalDigest(await legacy.readManifest())
        && await legacy.verifyCheckpoint(), 'publish_absence_unproven');
      requirePilot(legacy.deploymentReceipt, 'publish_absence_unproven');
      assertLegacyDeploymentReceipt(legacy.deploymentReceipt.path, legacy.deploymentReceipt.digest, legacyProof);
    });
    else requirePilot(verifyUnpreparedPublication(attempt.ledgerPath, key, request.attemptId, evidence.record.publishStateDigest),
      'publish_absence_unproven');
    const { rows: [claim] } = await sql.query(`SELECT disposition,verified_stop_digest FROM v2.scheduler_claims
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,request_id,request_digest,attempt_id,session_id,worktree_id,lease_id,lease_epoch,approval_id,scope_epoch)=
        ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
        AND session_id=v2.setting('session') AND disposition IN ('leased','stopped_for_successor')`,
    [...runKey, request.claimRequestId, requestDigest, request.attemptId, request.sessionId, request.worktreeId,
      request.leaseId, request.leaseEpoch, request.approvalId, request.scopeEpoch]);
    requirePilot(claim?.verified_stop_digest === verifiedStopDigest, 'scheduler_stop_evidence_denied');
    const logicalIntent = publishIntentDigest(write, target, request.planDigest, await approvedPublishInput(sql, request, target.repositoryId));
    observation = prePublishAbsenceDigest({ requestDigest, attemptId: request.attemptId, verifiedStopDigest,
      localIntent: intent, logicalIntent, target, ref });
    if (legacyProof) observation = legacyObservation(observation, legacyProof);
    // A stopped predecessor may replay its proof while the successor owns the shared ref.
    if (claim.disposition === 'stopped_for_successor') {
      const replay = await sql.query(`SELECT 1 FROM v2.g5_publish_absences
        WHERE (scope_id,goal_id,plan_id,task_id,request_id,observation_digest)=($1,$2,$3,$4,$5,$6)`,
      [...taskKey, request.claimRequestId, observation]);
      requirePilot(replay.rowCount === 1, 'publish_absence_unproven');
      return;
    }
    if (!absent) {
      await recordPublishEvidence(sql, manifest, 'quarantine', key, intent, undefined,
        { evidence_digest: canonicalDigest({ logicalIntent, requestDigest, remote }) });
      return;
    }
    const { rows: [lease] } = await sql.query(`SELECT state FROM v2.leases
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,lease_id,epoch,launch_intent,worktree_id,scope_epoch)=
        ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AND launch_started
        AND EXISTS (SELECT 1 FROM v2.executions e WHERE
          (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id)=($1,$2,$3,$4,$5)
          AND e.body->>'state'='running' AND e.exit_receipt IS NULL)
        AND NOT EXISTS (SELECT 1 FROM v2.task_fences f WHERE (f.scope_id,f.goal_id,f.plan_id,f.task_id)=($1,$2,$3,$4))
        AND NOT EXISTS (SELECT 1 FROM v2.g5_attempt_cancellations x WHERE
          (x.scope_id,x.goal_id,x.plan_id,x.task_id,x.attempt_id)=($1,$2,$3,$4,$8))
        AND NOT EXISTS (SELECT 1 FROM v2.leases l WHERE
          (l.scope_id,l.goal_id,l.plan_id,l.task_id)=($1,$2,$3,$4) AND l.state<>'released')
      FOR UPDATE`, [...runKey, request.leaseId, request.leaseEpoch, request.attemptId, request.worktreeId, request.scopeEpoch]);
    requirePilot(lease?.state === 'released', 'scheduler_stop_evidence_denied');
    // Use the control reader's execution binding, which exposes all seven effect relations under RLS.
    const { rows: [durable] } = await sql.query(`SELECT NOT (
      EXISTS (SELECT 1 FROM v2.action_intents WHERE (scope_id,goal_id,task_id,action_id)=($1,$2,$3,$4))
      OR EXISTS (SELECT 1 FROM v2.delivery_attempts WHERE (scope_id,goal_id,task_id,action_id)=($1,$2,$3,$4))
      OR EXISTS (SELECT 1 FROM v2.effect_receipts WHERE (scope_id,goal_id,task_id,action_id)=($1,$2,$3,$4))
      OR EXISTS (SELECT 1 FROM v2.g5_publish_dispatches WHERE (scope_id,goal_id,task_id,action_id)=($1,$2,$3,$4))
      OR EXISTS (SELECT 1 FROM v2.g5_publish_effect_deliveries WHERE (scope_id,goal_id,task_id,action_id)=($1,$2,$3,$4))
      OR EXISTS (SELECT 1 FROM v2.g5_publish_effect_dispatches WHERE (scope_id,goal_id,task_id,action_id)=($1,$2,$3,$4))
      OR EXISTS (SELECT 1 FROM v2.g5_publish_quarantines WHERE (scope_id,goal_id,task_id,action_id)=($1,$2,$3,$4))
    ) AS absent`, [taskKey[0], path.goalId, path.taskId, key]);
    requirePilot(durable?.absent === true, 'publish_absence_unproven');
    if (legacy && legacyProof) await permitted('publish_absence_unproven', () => Promise.resolve(
      persistLegacyObservation(attempt.ledgerPath, observation!, legacyProof.snapshot.stateDigest, legacy.bytes)));
    await recordPublishEvidence(sql, manifest, 'absence', key, intent, undefined, {
      plan_id: path.planId, ...claimEvidence(manifest), attempt_id: request.attemptId, local_intent: intent,
      logical_intent: logicalIntent, observation_digest: observation,
    });
  });
  requirePilot(absent && observation, 'publish_absence_unproven');
  return { status: 'absent' as const, requestId: request.claimRequestId, ref, observation };
}

type LegacyResumeProof = {
  bytes: Buffer; environmentId: string; policyDigest: string; logicalRunId: string; checkpointDigest: string; generation: number;
  deploymentReceipt: { path: string; digest: string } | undefined;
  ownerKeyDigest: () => Promise<string>; verifyCheckpoint: () => Promise<boolean>; readManifest: () => Promise<G5Manifest>;
};

export async function validateResumeObservation(sql: Sql, resume: ResumeClaim, ledger: string, write: G5Manifest['request']['write'],
  target: PublishTarget, deployment: { environmentId: string; policyDigest: string; logicalRunId: string }) {
  const { path, predecessorRequestId, checkpointDigest, expectedGeneration } = resume;
  if (!write) return false;
  const { rows: [row] } = await sql.query(`SELECT a.observation_digest,a.request_digest,a.attempt_id,a.local_intent,a.logical_intent,
      c.verified_stop_digest FROM v2.g5_publish_absences a LEFT JOIN v2.scheduler_claims c
      USING (scope_id,goal_id,plan_id,task_id,request_id,request_digest,attempt_id)
    WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.request_id)=($1,$2,$3,$4,$5)`,
  [scopeKey(path.scope), path.goalId, path.planId, path.taskId, predecessorRequestId]);
  if (!row) return true; // A PR-only succession has its own database proof.
  const ref = 'refs/heads/g5/' + canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
  const proof = z.object({ observation_digest: digest, request_digest: digest, attempt_id: digest, local_intent: digest,
    logical_intent: digest, verified_stop_digest: digest }).safeParse(row).data;
  if (!proof) return false;
  const { request_digest: requestDigest, attempt_id: attemptId, verified_stop_digest: verifiedStopDigest,
    local_intent: localIntent, logical_intent: logicalIntent, observation_digest: observation } = proof;
  const absence = prePublishAbsenceDigest({ requestDigest, attemptId, verifiedStopDigest, localIntent, logicalIntent, target, ref });
  if (observation === absence || observation === canonicalDigest({ intent: localIntent, requestDigest, target, ref, observation: 'absent' })) return true;
  try {
    const { claims, snapshot } = readControlLegacyObservation(ledger, observation, absence);
    assertLegacyState(ledger, snapshot.stateDigest);
    return claims.goalId === path.goalId && claims.predecessorRequestId === predecessorRequestId
      && claims.requestDigest === requestDigest && claims.attemptId === attemptId && claims.verifiedStopDigest === verifiedStopDigest
      && claims.checkpointDigest === checkpointDigest && claims.generation === expectedGeneration
      && claims.environmentId === deployment.environmentId && claims.policyDigest === deployment.policyDigest
      && claims.logicalRunId === deployment.logicalRunId;
  } catch { return false; }
}

export async function reconcilePublishAbsence(settings: { attempt?: ReceiptSettings | undefined }, manifest: G5Manifest,
  target: PublishTarget, readRemote: ControlReadback, writer: ObservationWriter, legacy?: LegacyResumeProof) {
  const local = await readHostPublication(settings, manifest, target, true);
  if (!local.row) return reconcilePrePublishDenial(settings, manifest, target, local, readRemote, writer, legacy);
  const { row, key, intent } = local;
  requirePilot(row?.prepared && row.receipt === null && row.push_dispatched === 0 && row.pull_dispatched === 0,
    'publish_ledger_receipt');
  const prepared = z.union([PreparedPublishSchema, DiscardedPublishSchema]).parse(JSON.parse(String(row.prepared)));
  requirePilot(prepared.intent === intent && ('status' in prepared || prepared.root === local.root
    && canonicalDigest(prepared.stop) === canonicalDigest(local.stop)), 'publish_receipt_binding');

  const { request } = manifest;
  const { path, write } = request;
  requirePilot(write, 'receipt_write_binding');
  const ref = 'refs/heads/g5/' + key;
  const expectedSha = 'sha' in prepared ? prepared.sha : undefined;
  const remote = await readRemote(target, ref, write.file, expectedSha ?? write.baseSha,
    write.baseRef.slice('refs/heads/'.length)).catch((error: unknown) => {
      const conflict = remoteConflict(error);
      if (!conflict) throw error;
      return { conflict };
    });
  const absent = 'refSha' in remote && remote.refSha === null && remote.pulls.length === 0;
  const conflict = 'conflict' in remote || remote.refSha !== null && remote.refSha !== expectedSha
    || remote.pulls.length > 1 || remote.pulls.some(pull => pull.sha !== expectedSha);
  requirePilot(absent || conflict, 'publish_absence_unproven');
  const requestDigest = canonicalDigest(request);
  const observation = canonicalDigest({ intent, requestDigest, target, ref, observation: 'absent' });
  const taskKey = [scopeKey(path.scope), path.goalId, path.planId, path.taskId];
  const runKey = [...taskKey, path.executionRunId];
  await writer(async sql => {
    const goal = await sql.query('SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE', taskKey.slice(0, 2));
    requirePilot(goal.rowCount === 1, 'receipt_scheduler_claim');
    const logicalIntent = publishIntentDigest(write, target, request.planDigest,
      await approvedPublishInput(sql, request, target.repositoryId));
    const { rows: [claim] } = await sql.query(`SELECT disposition,verified_stop_digest FROM v2.scheduler_claims
      WHERE (scope_id,goal_id,plan_id,task_id,request_id,request_digest,attempt_id,session_id,lease_id,lease_epoch)=
        ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AND disposition IN ('leased','stopped_for_successor')`,
    [...taskKey, request.claimRequestId, requestDigest, request.attemptId, request.sessionId, request.leaseId, request.leaseEpoch]);
    requirePilot(claim, 'receipt_scheduler_claim');
    if (!absent) {
      await recordPublishEvidence(sql, manifest, 'quarantine', key, intent, expectedSha,
        { evidence_digest: canonicalDigest({ logicalIntent, requestDigest, remote }) });
      return;
    }
    requirePilot(!await publishQuarantined(sql, taskKey, key), 'publish_readback_conflict');
    if (claim.disposition === 'stopped_for_successor') {
      const replay = await sql.query(`SELECT 1 FROM v2.g5_publish_absences
        WHERE (scope_id,goal_id,plan_id,task_id,request_id,observation_digest)=($1,$2,$3,$4,$5,$6)`,
      [...taskKey, request.claimRequestId, observation]);
      requirePilot(replay.rowCount === 1, 'publish_absence_unproven');
      return;
    }

    const { rows: [lease] } = await sql.query(`SELECT state FROM v2.leases
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,lease_id,epoch,launch_intent)=($1,$2,$3,$4,$5,$6,$7,$8)
        AND launch_started FOR UPDATE`, [...runKey, request.leaseId, request.leaseEpoch, request.attemptId]);
    requirePilot(lease?.state === 'released' && claim.verified_stop_digest
      || lease?.state === 'held' && !('status' in prepared), 'scheduler_stop_evidence_denied');
    const latest = await readHostPublication(settings, manifest, target);
    requirePilot(canonicalDigest(latest.row) === canonicalDigest(row), 'publish_absence_unproven');
    const { rows: deliveries } = await sql.query(`SELECT d.action_id,d.attempt_id,d.body,d.g5_publish_fenced,
      m.attempt_id IS NOT NULL AS dispatched, latest.status FROM v2.delivery_attempts d
      LEFT JOIN v2.g5_publish_dispatches m USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
      LEFT JOIN LATERAL (
        SELECT status FROM v2.effect_receipts r
        WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
          (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)
        ORDER BY sequence DESC LIMIT 1
      ) latest ON true WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id)=($1,$2,$3,$4,$5)
      FOR UPDATE OF d`, runKey);
    const [delivery] = deliveries;
    requirePilot(deliveries.length <= 1 && (!delivery || delivery.action_id === key && delivery.attempt_id === request.attemptId
      && z.object({ intent: digest }).safeParse(delivery.body).data?.intent === intent && delivery.g5_publish_fenced === true && delivery.dispatched === false
      && (delivery.status == null || delivery.status === 'unknown' || delivery.status === 'absent')), 'publish_absence_unproven');
    if (lease.state === 'held') await releaseForReadback(sql, manifest, runKey,
      'stopProof' in prepared ? prepared.stopProof : undefined, latest.stop);
    if (delivery && delivery.status !== 'absent') {
      await appendPublishObservation(sql, [...runKey, key, request.attemptId], 'absent', observation);
    }
    await recordPublishEvidence(sql, manifest, 'absence', key, intent, expectedSha, {
      plan_id: path.planId, ...claimEvidence(manifest), attempt_id: request.attemptId, local_intent: intent,
      logical_intent: logicalIntent, observation_digest: observation,
    });
  });
  requirePilot(absent, 'publish_absence_unproven');
  return { status: 'absent' as const, requestId: request.claimRequestId, ref, observation };
}

async function lockPublishDelivery(sql: Sql, manifest: G5Manifest, evidence: PublishEvidence, kind: 'push' | 'pull' = 'pull') {
  const { request } = manifest;
  const { runKey, key, prepared } = evidence;
  const delivery = [...runKey, key, request.attemptId];
  const { rowCount: locked } = await sql.query('SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE',
    runKey.slice(0, 2));
  requirePilot(locked === 1, 'claim_completion_denied');
  const adoption = kind === 'pull' && evidence.status === 'quarantined'
    && await publishAdoptionPending(sql, runKey, key, evidence.evidenceDigest) ? evidence.evidenceDigest : undefined;
  requirePilot(!await publishQuarantined(sql, runKey, key, adoption), 'publish_readback_conflict');
  const { rows: [lease] } = await sql.query(`SELECT state,body,expires_at <= clock_timestamp() AS expired FROM v2.leases
    WHERE (scope_id,goal_id,plan_id,task_id,run_id,lease_id,epoch,launch_intent)=($1,$2,$3,$4,$5,$6,$7,$8)
      AND launch_started FOR UPDATE`, [...runKey, request.leaseId, request.leaseEpoch, request.attemptId]);
  requirePilot(lease?.state === 'held' || lease?.state === 'released', 'delivery_receipt_binding');

  // Under the lease lock, recheck the committed delivery and its marker before writing an observation.
  const { rowCount: dispatched } = await sql.query(`SELECT 1 FROM v2.delivery_attempts d
    JOIN v2.g5_publish_dispatches m USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
    WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.action_id,d.attempt_id)=($1,$2,$3,$4,$5,$6,$7)
      AND (d.lease_id,d.lease_epoch)=($8,$9) AND d.g5_publish_fenced
      AND d.body->>'kind'='g5_publish' AND d.body->>'intent'=$10 AND d.body->>'sha'=$11
      AND (NOT EXISTS (SELECT 1 FROM v2.g5_publish_effect_deliveries f
        WHERE (f.scope_id,f.goal_id,f.plan_id,f.task_id,f.run_id,f.action_id,f.attempt_id)=($1,$2,$3,$4,$5,$6,$7))
        OR EXISTS (SELECT 1 FROM v2.g5_publish_effect_dispatches f
          WHERE (f.scope_id,f.goal_id,f.plan_id,f.task_id,f.run_id,f.action_id,f.attempt_id,f.effect_kind)=
            ($1,$2,$3,$4,$5,$6,$7,$12)))`,
  [...delivery, request.leaseId, request.leaseEpoch, prepared.intent, prepared.sha, kind]);
  requirePilot(dispatched === 1, 'publish_dispatch_binding');

  const { rows: [latest] } = await sql.query(`SELECT sequence,status,evidence_digest FROM v2.effect_receipts
    WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)=($1,$2,$3,$4,$5,$6,$7)
    ORDER BY sequence DESC LIMIT 1`, delivery);
  return { delivery, lease, latest };
}

async function appendPublishObservation(sql: Sql, delivery: readonly unknown[], status: 'confirmed' | 'quarantined' | 'absent', evidenceDigest: string) {
  await sql.query(`INSERT INTO v2.effect_receipts
    (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_id,evidence_revision,evidence_digest)
    SELECT $1::text,$2::v2.id,$3::v2.id,$4::v2.id,$5::v2.id,$6::v2.id,$7::v2.id,
      COALESCE(MAX(sequence),0)+1,$9::text,$7::v2.id,1,$8::v2.digest FROM v2.effect_receipts
    WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)=($1,$2,$3,$4,$5,$6,$7)`,
  [...delivery, evidenceDigest, status]);
}
