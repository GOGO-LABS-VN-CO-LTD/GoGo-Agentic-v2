import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync, closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readSync,
  readdirSync, realpathSync, renameSync, rmSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import { StopResultSchema } from '../../contracts/execution.ts';
import type { StopResult } from '../../contracts/execution.ts';
import { EvidenceRefSchema, digest, id, version } from '../../contracts/scope.ts';
import type { EvidenceRef, Scope } from '../../contracts/scope.ts';
import { BuilderDiagnosticSchema } from './process-lifecycle.ts';
import type { BuilderDiagnostic } from './process-lifecycle.ts';
import type { ExecutionInventory } from './inventory.ts';
import { TrustedWorkspaceRegistry, WorkspaceBindingSchema, trustedIndexPath } from './worktrees.ts';
import type { WorkspaceBinding, WorkspaceManifestEntry } from './worktrees.ts';

const fileMode = z.enum(['100644', '100755']);
const oid = z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/);
const item = z.strictObject({ path: z.string().min(1).max(512), kind: z.enum(['tracked', 'untracked', 'deleted']),
  mode: fileMode.nullable(), digest: digest.nullable(), bytes: z.string().nullable() });
const indexEntry = z.strictObject({ path: z.string().min(1).max(512), mode: z.string().regex(/^100(?:644|755)$/),
  stage: z.int().min(0).max(3), oid, digest, bytes: z.string() });

export const SavedWorkManifestSchema = z.strictObject({
  version, artifactId: id, binding: WorkspaceBindingSchema, baseOid: oid, headOid: oid,
  indexDigest: digest, treeDigest: digest, statusDigest: digest, artifactDigest: digest, evidenceRef: EvidenceRefSchema,
  files: z.array(item).max(20_000), indexBytes: z.string(), indexEntries: z.array(indexEntry).max(20_000),
  // The pack of commits after base is a sidecar file next to the manifest, never bytes in this JSON.
  objectPackDigest: digest, objectPackSize: z.int().min(0),
  // The verified stop receipt this capture ran under. It binds the artifact to one attempt and slot nonce.
  stop: StopResultSchema.refine(stop => stop.outcome === 'verified_stopped', 'verified_stop_required'),
});
export type SavedWorkManifest = z.infer<typeof SavedWorkManifestSchema>;

const stoppedDenialReason = z.enum(['workspace_path_denied', 'workspace_symlink_denied', 'saved_work_symlink_denied',
  'saved_work_non_file', 'saved_work_base_changed', 'saved_work_index_entry_invalid', 'publish_diff_denied',
  'worktree_identity_changed', 'lease_expired', 'execution_failed', 'approval_required', 'publish_base_changed',
  'execution_attempt_finished']);
export type StoppedDenialReason = z.infer<typeof stoppedDenialReason>;
const diffDenialSchema = z.strictObject({ version, status: z.enum(['denied', 'blocked']),
  reason: stoppedDenialReason, bindingDigest: digest, stopDigest: digest,
  diagnostic: BuilderDiagnosticSchema.optional(),
  disposition: z.literal('quarantined').optional(), publishObservation: z.enum(['no_dispatch', 'branch_present']).optional() });
type DiffDenial = z.infer<typeof diffDenialSchema> & { evidenceRef: EvidenceRef };

function savedWorkKey(binding: WorkspaceBinding, artifactId: string): string {
  return sha(Buffer.from(canonicalDigest({ path: binding.path, artifactId: id.parse(artifactId) }), 'utf8'));
}

export function diffDenialFile(binding: WorkspaceBinding, attemptId: string): string {
  return `${savedWorkKey(binding, attemptId)}.denied.json`;
}

export function parseDiffDenial(binding: WorkspaceBinding, attemptId: string, input: unknown): DiffDenial {
  const denial = diffDenialSchema.parse(input);
  if (denial.bindingDigest !== canonicalDigest(binding)) throw new Error('foreign_saved_work_evidence');
  const key = savedWorkKey(binding, attemptId);
  return { ...denial, evidenceRef: { evidenceId: `denied-diff:${key}`, revision: 0, digest: canonicalDigest(denial) } };
}

// Re-reads the authoritative holder, state and database-clock expiry on the transaction that holds the fence.
export interface MutationGuard {
  assertHeld(): Promise<void>;
}

export type WorkspaceHandoff = { source: WorkspaceBinding; target: WorkspaceBinding; evidence: EvidenceRef };

export interface WorkspaceMutationFence {
  withMutation<T>(binding: WorkspaceBinding, work: (guard: MutationGuard) => Promise<T> | T,
    handoff?: WorkspaceHandoff): Promise<T>;
}

export interface StopReceiptAuthority {
  assertCurrent(binding: WorkspaceBinding, receipt: StopResult): void;
}

// Blob and listing output is bounded by this cap, not by the 1 MiB default. Packs never pass through a buffer.
const gitOutputCap = 1024 * 1024 * 1024;

function gitBuffer(cwd: string, argv: string[], input?: Buffer, environment?: NodeJS.ProcessEnv): Buffer {
  return execFileSync('git', ['--no-optional-locks', '-C', cwd, ...argv], {
    input, env: environment ? { ...process.env, ...environment } : process.env, stdio: ['pipe', 'pipe', 'pipe'],
    maxBuffer: gitOutputCap,
  });
}

// Runs git with a file descriptor as stdin or stdout, so the pack is streamed and never buffered.
function gitStream(cwd: string, argv: string[], stream: { stdin?: number; stdout?: number; input?: string }): void {
  const result = spawnSync('git', ['--no-optional-locks', '-C', cwd, ...argv], {
    ...(stream.input !== undefined && { input: stream.input }),
    stdio: [stream.stdin ?? 'pipe', stream.stdout ?? 'ignore', 'pipe'],
  });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`saved_work_git_failed: ${argv[0]}: ${result.stderr.toString('utf8').trim()}`);
}

function hashFile(path: string): { digest: string; size: number } {
  const hash = createHash('sha256');
  const chunk = Buffer.allocUnsafe(1024 * 1024);
  const fd = openSync(path, 'r');
  let size = 0;
  try {
    for (let read = readSync(fd, chunk); read > 0; read = readSync(fd, chunk)) {
      hash.update(chunk.subarray(0, read));
      size += read;
    }
  } finally {
    closeSync(fd);
  }
  return { digest: hash.digest('hex'), size };
}

function git(cwd: string, ...argv: string[]): string {
  return gitBuffer(cwd, argv).toString('utf8');
}

function sha(bytes: Buffer): string { return createHash('sha256').update(bytes).digest('hex'); }

function splitZero(value: string): string[] { return value.split('\0').filter(Boolean); }

function within(root: string, target: string): boolean {
  const path = relative(root, target);
  return path === '' || (!path.startsWith('..' + sep) && path !== '..' && !isAbsolute(path));
}

function assertRegular(root: string, target: string): { bytes: Buffer; mode: '100644' | '100755' } {
  if (!within(root, target)) throw new Error('saved_work_path_escape');
  let cursor = target;
  while (cursor !== root) {
    const stat = lstatSync(cursor);
    if (stat.isSymbolicLink()) throw new Error('saved_work_symlink_denied');
    cursor = dirname(cursor);
  }
  const stat = lstatSync(target);
  if (!stat.isFile()) throw new Error('saved_work_non_file');
  return { bytes: readFileSync(target), mode: stat.mode & 0o111 ? '100755' : '100644' };
}

function syncDirectory(directoryPath: string): void {
  const directory = openSync(directoryPath, 'r');
  try { fsyncSync(directory); } finally { closeSync(directory); }
}

function writeAtomic(path: string, bytes: Buffer): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = `${path}.${randomUUID()}.tmp`;
  const fd = openSync(temporary, 'wx', 0o600);
  try {
    writeFileSync(fd, bytes);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(temporary, path);
  syncDirectory(dirname(path));
}

function changedPaths(root: string): string[] {
  return [...new Set([
    ...splitZero(git(root, 'diff', '--cached', '--name-only', '--no-renames', '-z', 'HEAD', '--')),
    ...splitZero(git(root, 'diff', '--name-only', '--no-renames', '-z', '--')),
    ...splitZero(git(root, 'ls-files', '--others', '--exclude-standard', '-z')),
  ])].sort();
}

// Paths changed by commits after base. Restore checks these out, so they obey the allowlist like dirty paths.
function assertCommittedPaths(root: string, scope: Scope, registry: TrustedWorkspaceRegistry, binding: WorkspaceBinding,
  baseOid: string, headOid: string): void {
  if (baseOid === headOid) return;
  const commits = git(root, 'rev-list', headOid, '^' + baseOid).trim().split('\n');
  const changes = gitBuffer(root, ['diff-tree', '--stdin', '--root', '-m', '-r', '--no-commit-id', '--name-only',
    '--no-renames', '-z'], Buffer.from(commits.join('\n') + '\n'));
  for (const path of new Set(splitZero(changes.toString('utf8')))) {
    registry.assertPath(scope, binding, path);
  }
}

function fileState(root: string, scope: Scope, registry: TrustedWorkspaceRegistry, binding: WorkspaceBinding) {
  const tracked = new Set(splitZero(git(root, 'ls-files', '-z')));
  const files: z.infer<typeof item>[] = [];
  for (const path of changedPaths(root)) {
    const target = registry.assertPath(scope, binding, path);
    if (!existsSync(target)) {
      files.push({ path, kind: 'deleted', mode: null, digest: null, bytes: null });
      continue;
    }
    const file = assertRegular(root, target);
    files.push({ path, kind: tracked.has(path) ? 'tracked' : 'untracked', mode: file.mode,
      digest: sha(file.bytes), bytes: file.bytes.toString('base64') });
  }
  return files.sort((left, right) => left.path.localeCompare(right.path) || left.kind.localeCompare(right.kind));
}

function retainedIndexEntries(root: string): z.infer<typeof indexEntry>[] {
  const entries: z.infer<typeof indexEntry>[] = [];
  for (const line of splitZero(git(root, 'ls-files', '--stage', '-z'))) {
    const match = /^(100(?:644|755)) ([0-9a-f]{40}|[0-9a-f]{64}) ([0-3])\t(.+)$/u.exec(line);
    if (!match) throw new Error('saved_work_index_entry_invalid');
    const mode = match[1]!;
    const objectId = match[2]!;
    const stage = Number(match[3]!);
    const path = match[4]!;
    let headObject = '';
    if (stage === 0) {
      const found = spawnSync('git', ['-C', root, 'rev-parse', `HEAD:${path}`], { encoding: 'utf8' });
      if (found.status === 0) headObject = found.stdout.trim();
    }
    if (stage === 0 && objectId === headObject) continue;
    const bytes = gitBuffer(root, ['cat-file', 'blob', objectId]);
    entries.push(indexEntry.parse({ path, mode, stage, oid: objectId, digest: sha(bytes), bytes: bytes.toString('base64') }));
  }
  return entries;
}

function metadata(file: z.infer<typeof item>) {
  return { path: file.path, kind: file.kind, mode: file.mode, digest: file.digest };
}

function indexMetadata(entry: z.infer<typeof indexEntry>) {
  return { path: entry.path, mode: entry.mode, stage: entry.stage, oid: entry.oid, digest: entry.digest };
}

function evidence(artifactKey: string, artifactDigest: string): EvidenceRef {
  return EvidenceRefSchema.parse({ evidenceId: `saved-work:${artifactKey}`, revision: 0, digest: artifactDigest });
}

function receiptNonce(receipt: StopResult): string {
  return receipt.outcome === 'verified_stopped' ? receipt.identity.slotNonce : receipt.slotNonce;
}

function receiptAttempt(receipt: StopResult): string {
  return receipt.outcome === 'verified_stopped' ? receipt.identity.attemptId : receipt.attemptId;
}

function receiptPath(receipt: StopResult) {
  return receipt.outcome === 'verified_stopped' ? receipt.identity.path : receipt.path;
}

// One digest over everything that identifies the artifact, shared by capture and read.
function artifactDigestOf(manifest: Pick<SavedWorkManifest, 'binding' | 'baseOid' | 'headOid' | 'indexDigest' | 'statusDigest'
  | 'indexEntries' | 'objectPackDigest' | 'objectPackSize' | 'stop'>, treeDigest: string): string {
  return canonicalDigest({ binding: manifest.binding, baseOid: manifest.baseOid, headOid: manifest.headOid,
    indexDigest: manifest.indexDigest, treeDigest, statusDigest: manifest.statusDigest,
    indexEntries: manifest.indexEntries.map(indexMetadata), objectPackDigest: manifest.objectPackDigest,
    objectPackSize: manifest.objectPackSize, attemptId: receiptAttempt(manifest.stop),
    slotNonce: receiptNonce(manifest.stop), stopDigest: canonicalDigest(manifest.stop) });
}

export class InventoryStopAuthority implements StopReceiptAuthority {
  constructor(private readonly inventory: ExecutionInventory) {}

  // The current attempt of a run is the one issued last. `issue` is minted once inside the serialized slot
  // claim and never rewritten, unlike `updatedAt`, which a release of an earlier attempt refreshes.
  assertCurrent(bindingInput: WorkspaceBinding, receiptInput: StopResult): void {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    const receipt = StopResultSchema.parse(receiptInput);
    const run = canonicalDigest(binding.path);
    const attempts = this.inventory.list().filter(record => canonicalDigest(record.path) === run);
    const issues = attempts.map(record => record.issue);
    // A record without an order, or two records sharing one, cannot name the current attempt.
    if (issues.some(issue => issue === undefined) || new Set(issues).size !== issues.length) {
      throw new Error('attempt_order_unavailable');
    }
    const current = attempts.reduce<typeof attempts[number] | undefined>(
      (latest, record) => !latest || record.issue! > latest.issue! ? record : latest, undefined);
    if (!current || current.slotNonce !== receiptNonce(receipt) || current.attemptId !== receiptAttempt(receipt)
        || current.sessionId !== binding.sessionId
        || !current.stop || canonicalDigest(current.stop) !== canonicalDigest(receipt)) {
      throw new Error('foreign_stop_receipt');
    }
  }
}

const publishState = z.strictObject({ phase: z.enum(['prepared', 'published']), target: z.string(),
  staging: z.string(), stagedGitDir: z.string(), originalGitDir: z.string(), artifactDigest: digest });
type PublishState = z.infer<typeof publishState>;
type PublishCheckpoint = (phase: PublishState['phase'] | 'tree_published' | 'backup_removed') => void;

// Node's rename cannot exchange two populated directories. Both supported hosts expose a kernel
// operation with that guarantee. An unsupported filesystem rejects the swap with both trees intact.
const exchangeDirectories = `
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
left, right = map(os.fsencode, sys.argv[1:])
if sys.platform == 'darwin':
    result = libc.renamex_np(left, right, 2)  # RENAME_SWAP
elif sys.platform.startswith('linux'):
    result = libc.renameat2(-100, left, -100, right, 2)  # AT_FDCWD, RENAME_EXCHANGE
else:
    raise OSError('atomic directory exchange unavailable')
if result != 0:
    error = ctypes.get_errno()
    raise OSError(error, os.strerror(error))
`;

export class SavedWorkStore {
  constructor(private readonly artifactRoot: string, private readonly scope: Scope, private readonly registry: TrustedWorkspaceRegistry,
    private readonly stops: StopReceiptAuthority, private readonly checkpoint: PublishCheckpoint = () => undefined,
    private readonly afterStaging: () => Promise<void> = () => Promise.resolve()) {
    mkdirSync(artifactRoot, { recursive: true, mode: 0o700 });
  }

  #entry(binding: WorkspaceBinding, requireRoot = true) {
    const entry = this.registry.authorizeFor(this.scope, binding);
    if (requireRoot) this.registry.assertRoot(entry);
    const tenantReal = realpathSync(entry.tenantRoot);
    const artifactReal = realpathSync(this.artifactRoot);
    if (!within(tenantReal, artifactReal) || lstatSync(this.artifactRoot).isSymbolicLink()) {
      throw new Error('saved_work_artifact_root_denied');
    }
    return entry;
  }

  #artifactKey(binding: WorkspaceBinding, artifactId: string): string {
    return savedWorkKey(binding, artifactId);
  }

  #contained(name: string): string {
    const file = resolve(this.artifactRoot, name);
    if (!within(resolve(this.artifactRoot), file)) throw new Error('saved_work_artifact_path_denied');
    return file;
  }

  #artifactFile(binding: WorkspaceBinding, artifactId: string): string {
    return this.#contained(`${this.#artifactKey(binding, artifactId)}.json`);
  }

  // Content-addressed, so a manifest never points at a pack written by another capture of the same ID.
  #packFile(artifactKey: string, packDigest: string): string {
    return this.#contained(`${artifactKey}.${digest.parse(packDigest)}.pack`);
  }

  #packFiles(artifactKey: string): string[] {
    return readdirSync(this.artifactRoot).filter(name => name.startsWith(`${artifactKey}.`) && name.endsWith('.pack'))
      .map(name => this.#contained(name));
  }

  #markerFile(target: WorkspaceBinding): string {
    const key = sha(Buffer.from(canonicalDigest(target.path), 'utf8'));
    return resolve(this.artifactRoot, `${key}.restore.json`);
  }

  // Streams the commits made after base into a pack file. The target already holds base.
  #writePack(root: string, artifactKey: string, baseOid: string, headOid: string): { digest: string; size: number } {
    const temporary = this.#contained(`.${randomUUID()}.pack.tmp`);
    try {
      const fd = openSync(temporary, 'wx', 0o600);
      try {
        gitStream(root, ['pack-objects', '-q', '--stdout', '--revs'], { stdout: fd, input: `${headOid}\n^${baseOid}\n` });
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      const pack = hashFile(temporary);
      renameSync(temporary, this.#packFile(artifactKey, pack.digest));
      syncDirectory(this.artifactRoot);
      return pack;
    } catch (error) {
      rmSync(temporary, { force: true });
      throw error;
    }
  }

  capture(bindingInput: WorkspaceBinding, artifactId: string, stopInput: StopResult): SavedWorkManifest {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    const safeArtifactId = id.parse(artifactId);
    const stop = StopResultSchema.parse(stopInput);
    if (stop.outcome !== 'verified_stopped') throw new Error('saved_work_verified_stop_required');
    if (stop.identity.sessionId !== binding.sessionId || canonicalDigest(receiptPath(stop)) !== canonicalDigest(binding.path)) {
      throw new Error('saved_work_foreign_stop_receipt');
    }
    this.stops.assertCurrent(binding, stop);
    const entry = this.#entry(binding);
    const root = this.registry.assertRoot(entry);
    const baseOid = binding.baseOid;
    const headOid = git(root, 'rev-parse', 'HEAD').trim();
    const ancestor = spawnSync('git', ['-C', root, 'merge-base', '--is-ancestor', baseOid, headOid]);
    if (ancestor.status !== 0) throw new Error('saved_work_base_changed');
    assertCommittedPaths(root, this.scope, this.registry, binding, baseOid, headOid);
    const indexBytes = readFileSync(trustedIndexPath(root));
    const files = fileState(root, this.scope, this.registry, binding);
    const indexEntries = retainedIndexEntries(root);
    const indexDigest = sha(indexBytes);
    const treeDigest = canonicalDigest(files.map(metadata));
    const statusDigest = sha(Buffer.from(git(root, 'status', '--porcelain=v1', '-z'), 'utf8'));
    const artifactKey = this.#artifactKey(binding, safeArtifactId);
    const pack = this.#writePack(root, artifactKey, baseOid, headOid);
    this.stops.assertCurrent(binding, stop);
    const identity = { binding, baseOid, headOid, indexDigest, statusDigest, indexEntries, objectPackDigest: pack.digest,
      objectPackSize: pack.size, stop };
    const artifactDigest = artifactDigestOf(identity, treeDigest);
    const manifest = SavedWorkManifestSchema.parse({ version: 1, artifactId: safeArtifactId, ...identity, treeDigest,
      artifactDigest, evidenceRef: evidence(artifactKey, artifactDigest), files, indexBytes: indexBytes.toString('base64') });
    writeAtomic(this.#artifactFile(binding, safeArtifactId), Buffer.from(JSON.stringify(manifest), 'utf8'));
    // Readers may still hold an older manifest. All versions of its pack are reclaimed by remove().
    return manifest;
  }

  readDiffDenial(binding: WorkspaceBinding, attemptId: string): DiffDenial | undefined {
    const file = this.#contained(diffDenialFile(binding, attemptId));
    if (!existsSync(file)) return undefined;
    this.#entry(binding, false);
    return parseDiffDenial(binding, attemptId, JSON.parse(readFileSync(file, 'utf8')));
  }

  recordExecutionDenial(binding: WorkspaceBinding, attemptId: string, stop: StopResult, reason: StoppedDenialReason,
    publishObservation?: DiffDenial['publishObservation'], diagnostic?: BuilderDiagnostic): DiffDenial {
    if (stop.outcome !== 'verified_stopped' || stop.identity.attemptId !== attemptId) {
      throw new Error('saved_work_foreign_stop_receipt');
    }
    this.stops.assertCurrent(binding, stop);
    const prior = this.readDiffDenial(binding, attemptId);
    if (prior) {
      this.assertEvidence(binding, prior.evidenceRef, stop);
      if (prior.reason !== reason || (publishObservation !== undefined && prior.publishObservation !== publishObservation)) {
        throw new Error('execution_denial_conflict');
      }
      return prior;
    }
    this.#entry(binding, false);
    const denial = diffDenialSchema.parse({ version: 1, status: reason === 'workspace_path_denied' ? 'denied' : 'blocked', reason,
      bindingDigest: canonicalDigest(binding), stopDigest: canonicalDigest(stop),
      ...(reason === 'worktree_identity_changed' && { disposition: 'quarantined' }),
      ...(publishObservation && { publishObservation }), ...(diagnostic && { diagnostic }) });
    writeAtomic(this.#contained(diffDenialFile(binding, attemptId)), Buffer.from(JSON.stringify(denial), 'utf8'));
    return this.readDiffDenial(binding, attemptId)!;
  }

  captureForExecution(binding: WorkspaceBinding, attemptId: string, stop: StopResult, reuseSaved = false, diagnostic?: BuilderDiagnostic): SavedWorkManifest | DiffDenial {
    if (stop.outcome !== 'verified_stopped' || stop.identity.attemptId !== attemptId) {
      throw new Error('saved_work_foreign_stop_receipt');
    }
    const prior = this.readDiffDenial(binding, attemptId);
    if (prior) {
      this.assertEvidence(binding, prior.evidenceRef, stop);
      return prior;
    }
    // Stop cleanup can replay after publish preparation has already captured this attempt.
    if (reuseSaved && existsSync(this.#artifactFile(binding, attemptId))) {
      const saved = this.read(binding, attemptId);
      if (canonicalDigest(saved.stop) !== canonicalDigest(stop)) throw new Error('foreign_saved_work_evidence');
      return saved;
    }
    try {
      return this.capture(binding, attemptId, stop);
    } catch (error) {
      const reason = error instanceof Error ? error.message : '';
      if (reason !== 'workspace_path_denied' && reason !== 'workspace_symlink_denied' && reason !== 'saved_work_symlink_denied'
          && reason !== 'saved_work_non_file' && reason !== 'saved_work_base_changed' && reason !== 'saved_work_index_entry_invalid') {
        throw error;
      }
      return this.recordExecutionDenial(binding, attemptId, stop, reason, undefined, diagnostic);
    }
  }

  read(bindingInput: WorkspaceBinding, artifactId: string): SavedWorkManifest {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    const safeArtifactId = id.parse(artifactId);
    this.#entry(binding, false);
    const manifest = this.#readByKey(binding, this.#artifactKey(binding, safeArtifactId));
    if (manifest.artifactId !== safeArtifactId) throw new Error('saved_work_binding_mismatch');
    return manifest;
  }

  #readByKey(binding: WorkspaceBinding, key: string): SavedWorkManifest {
    if (!/^[0-9a-f]{64}$/u.test(key)) throw new Error('invalid_saved_work_evidence');
    const manifest = SavedWorkManifestSchema.parse(JSON.parse(readFileSync(this.#contained(`${key}.json`), 'utf8')));
    if (canonicalDigest(manifest.binding) !== canonicalDigest(binding) || this.#artifactKey(binding, manifest.artifactId) !== key) {
      throw new Error('saved_work_binding_mismatch');
    }
    const indexBytes = Buffer.from(manifest.indexBytes, 'base64');
    if (sha(indexBytes) !== manifest.indexDigest) throw new Error('saved_work_index_digest_mismatch');
    for (const file of manifest.files) {
      if (file.bytes !== null && sha(Buffer.from(file.bytes, 'base64')) !== file.digest) throw new Error('saved_work_file_digest_mismatch');
    }
    for (const entry of manifest.indexEntries) {
      if (sha(Buffer.from(entry.bytes, 'base64')) !== entry.digest) throw new Error('saved_work_object_digest_mismatch');
    }
    const artifactKey = this.#artifactKey(binding, manifest.artifactId);
    const pack = hashFile(this.#packFile(artifactKey, manifest.objectPackDigest));
    if (pack.digest !== manifest.objectPackDigest || pack.size !== manifest.objectPackSize) {
      throw new Error('saved_work_pack_digest_mismatch');
    }
    const treeDigest = canonicalDigest(manifest.files.map(metadata));
    const artifactDigest = artifactDigestOf(manifest, treeDigest);
    if (treeDigest !== manifest.treeDigest || artifactDigest !== manifest.artifactDigest
        || canonicalDigest(evidence(artifactKey, artifactDigest)) !== canonicalDigest(manifest.evidenceRef)) {
      throw new Error('saved_work_manifest_digest_mismatch');
    }
    return manifest;
  }

  // Evidence must bind the capture outcome to this exact stop receipt.
  assertEvidence(binding: WorkspaceBinding, savedWork: EvidenceRef, receipt: StopResult): 'quarantined' | undefined {
    if (savedWork.evidenceId.startsWith('denied-diff:')) {
      const denial = this.readDiffDenial(binding, receiptAttempt(receipt));
      if (!denial || denial.stopDigest !== canonicalDigest(StopResultSchema.parse(receipt))
          || canonicalDigest(denial.evidenceRef) !== canonicalDigest(savedWork)) throw new Error('foreign_saved_work_evidence');
      return denial.disposition;
    }
    const prefix = 'saved-work:';
    if (!savedWork.evidenceId.startsWith(prefix)) throw new Error('invalid_saved_work_evidence');
    this.#entry(binding, false);
    const manifest = this.#readByKey(binding, savedWork.evidenceId.slice(prefix.length));
    if (canonicalDigest(manifest.evidenceRef) !== canonicalDigest(savedWork)
        || canonicalDigest(manifest.stop) !== canonicalDigest(StopResultSchema.parse(receipt))) {
      throw new Error('foreign_saved_work_evidence');
    }
  }

  // Static half of the handoff check. The fence proves the released-predecessor half against the database.
  #assertHandoff(source: WorkspaceBinding, target: WorkspaceBinding): void {
    const stable = (binding: WorkspaceBinding) => ({ scope: binding.path.scope, repositoryId: binding.repositoryId,
      canonicalRef: binding.canonicalRef, baseOid: binding.baseOid, worktreeId: binding.worktreeId,
      credentialRef: binding.credentialRef, allowedPathsDigest: binding.allowedPathsDigest });
    if (canonicalDigest(stable(source)) !== canonicalDigest(stable(target))) throw new Error('saved_work_handoff_denied');
  }

  #verifyStaging(root: string, finalIndex: string, manifest: SavedWorkManifest, gitDir: string): void {
    if (git(root, 'rev-parse', 'HEAD').trim() !== manifest.headOid) throw new Error('saved_work_restore_base_mismatch');
    if (sha(readFileSync(finalIndex)) !== manifest.indexDigest) throw new Error('saved_work_restore_verification_failed');
    for (const file of manifest.files) {
      const target = resolve(root, file.path);
      if (!within(root, target)) throw new Error('saved_work_path_escape');
      if (file.kind === 'deleted') {
        if (existsSync(target)) throw new Error('saved_work_restore_verification_failed');
      } else {
        const observed = assertRegular(root, target);
        if (sha(observed.bytes) !== file.digest || observed.mode !== file.mode) throw new Error('saved_work_restore_verification_failed');
      }
    }
    for (const entry of manifest.indexEntries) {
      const spec = entry.stage === 0 ? `:${entry.path}` : `:${entry.stage}:${entry.path}`;
      const bytes = gitBuffer(root, ['--git-dir', gitDir, 'show', spec], undefined, { GIT_INDEX_FILE: finalIndex });
      if (sha(bytes) !== entry.digest) throw new Error('saved_work_staged_bytes_mismatch');
    }
  }

  // True when the bound tree already holds this saved work. Git rewrites index stat data on its own, so this
  // compares index content (HEAD, status and every retained entry), not the raw index bytes.
  #restored(root: string, binding: WorkspaceBinding, manifest: SavedWorkManifest): boolean {
    try {
      this.registry.bindingFor(this.scope, binding);
      const observed = fileState(root, this.scope, this.registry, binding);
      const statusDigest = sha(Buffer.from(git(root, 'status', '--porcelain=v1', '-z'), 'utf8'));
      return git(root, 'rev-parse', 'HEAD').trim() === manifest.headOid && statusDigest === manifest.statusDigest
        && canonicalDigest(observed.map(metadata)) === manifest.treeDigest
        && canonicalDigest(retainedIndexEntries(root).map(indexMetadata)) === canonicalDigest(manifest.indexEntries.map(indexMetadata));
    } catch {
      return false;
    }
  }

  #assertTarget(root: string, entry: WorkspaceManifestEntry, target: WorkspaceBinding, manifest: SavedWorkManifest): void {
    if (this.registry.assertRoot(entry) !== root) throw new Error('saved_work_publish_path_denied');
    const current = git(root, 'rev-parse', 'HEAD').trim();
    if (current !== target.baseOid && current !== manifest.headOid) throw new Error('saved_work_restore_base_mismatch');
    if (git(root, 'status', '--porcelain=v1', '-z') !== '') throw new Error('saved_work_restore_target_dirty');
  }

  // Build the linked tree outside the transaction. Its files, HEAD and index stay private until the exchange.
  #stage(root: string, entry: WorkspaceManifestEntry, source: WorkspaceBinding, target: WorkspaceBinding,
    manifest: SavedWorkManifest): Pick<PublishState, 'staging' | 'stagedGitDir' | 'originalGitDir'> {
    this.#assertTarget(root, entry, target, manifest);
    if (manifest.headOid !== manifest.baseOid) {
      const pack = openSync(this.#packFile(this.#artifactKey(source, manifest.artifactId), manifest.objectPackDigest), 'r');
      try { gitStream(root, ['index-pack', '--stdin'], { stdin: pack }); } finally { closeSync(pack); }
      assertCommittedPaths(root, this.scope, this.registry, target, manifest.baseOid, manifest.headOid);
    }
    for (const entryObject of manifest.indexEntries) {
      const bytes = Buffer.from(entryObject.bytes, 'base64');
      let restored: string;
      if (bytes.length > 1024 * 1024) {
        // Send large blobs through a file instead of the synchronous stdin pipe.
        const temporary = this.#contained(`.${randomUUID()}.blob.tmp`);
        const fd = openSync(temporary, 'wx', 0o600);
        try {
          try {
            writeFileSync(fd, bytes);
          } finally {
            closeSync(fd);
          }
          restored = git(root, 'hash-object', '-w', '--no-filters', '--', temporary);
        } finally {
          unlinkSync(temporary);
        }
      } else {
        restored = gitBuffer(root, ['hash-object', '-w', '--stdin'], bytes).toString('utf8');
      }
      if (restored.trim() !== entryObject.oid) throw new Error('saved_work_object_oid_mismatch');
    }
    const originalGitDir = git(root, 'rev-parse', '--absolute-git-dir').trim();
    const suffix = randomUUID();
    const staging = resolve(dirname(root), `.restore-${suffix}`);
    // HEAD and index are private to this linked worktree. Moving it publishes all three together.
    git(root, 'worktree', 'add', '--detach', staging, manifest.headOid);
    try {
      const gitDir = git(staging, 'rev-parse', '--absolute-git-dir').trim();
      const finalIndex = trustedIndexPath(staging);
      for (const file of manifest.files) {
        const destination = resolve(staging, file.path);
        if (!within(staging, destination)) throw new Error('saved_work_path_escape');
        for (let cursor = destination; cursor !== staging; cursor = dirname(cursor)) {
          if (lstatSync(cursor, { throwIfNoEntry: false })?.isSymbolicLink()) throw new Error('saved_work_symlink_denied');
        }
        if (file.kind === 'deleted') {
          if (existsSync(destination)) unlinkSync(destination);
          continue;
        }
        mkdirSync(dirname(destination), { recursive: true, mode: 0o700 });
        writeAtomic(destination, Buffer.from(file.bytes ?? '', 'base64'));
        chmodSync(destination, file.mode === '100755' ? 0o755 : 0o644);
      }
      writeAtomic(finalIndex, Buffer.from(manifest.indexBytes, 'base64'));
      this.#verifyStaging(staging, finalIndex, manifest, gitDir);
      return { staging, stagedGitDir: gitDir, originalGitDir };
    } catch (error) {
      git(root, 'worktree', 'remove', '--force', staging);
      throw error;
    }
  }

  // The committed point is the kernel exchange. A crash before the next marker write is
  // distinguishable by the unique administrative directory of the staged linked worktree.
  async #publish(state: PublishState, marker: string, guard: MutationGuard): Promise<void> {
    const { target, staging, stagedGitDir } = state;
    const suffix = basename(staging).slice('.restore-'.length);
    if (!z.uuid().safeParse(suffix).success || staging !== join(dirname(target), '.restore-' + suffix)) {
      throw new Error('saved_work_publish_path_denied');
    }
    const admin = (tree: string) => git(tree, 'rev-parse', '--absolute-git-dir').trim();
    const current = admin(target);
    if (current !== stagedGitDir) {
      if (state.phase !== 'prepared' || current !== state.originalGitDir || admin(staging) !== stagedGitDir) throw new Error('saved_work_publish_state_mismatch');
      await guard.assertHeld();
      execFileSync('python3', ['-I', '-c', exchangeDirectories, target, staging], { stdio: ['ignore', 'ignore', 'pipe'] });
      syncDirectory(dirname(target));
      this.checkpoint('tree_published');
    }
    if (state.phase === 'prepared') {
      // Repair Git's reverse links before cleanup. Forward .git links moved with both directories.
      git(target, 'worktree', 'repair', target, staging);
      writeAtomic(marker, Buffer.from(JSON.stringify({ ...state, phase: 'published' })));
      this.checkpoint('published');
    }
  }

  async restore(sourceInput: WorkspaceBinding, targetInput: WorkspaceBinding, artifactId: string,
    fence: WorkspaceMutationFence): Promise<SavedWorkManifest> {
    const source = WorkspaceBindingSchema.parse(sourceInput);
    const target = WorkspaceBindingSchema.parse(targetInput);
    this.#assertHandoff(source, target);
    const manifest = this.read(source, artifactId);
    // The artifact must come from the attempt whose stop receipt is current for the source run.
    this.stops.assertCurrent(source, manifest.stop);
    const handoff = canonicalDigest(source) === canonicalDigest(target) ? undefined
      : { source, target, evidence: manifest.evidenceRef };
    const entry = this.#entry(target, false);
    const root = join(realpathSync(dirname(entry.worktreeRoot)), basename(entry.worktreeRoot));
    const marker = this.#markerFile(target);
    const recover = (): PublishState => {
      const state = publishState.parse(JSON.parse(readFileSync(marker, 'utf8')));
      if (state.artifactDigest !== manifest.artifactDigest || state.target !== root) throw new Error('saved_work_publish_state_mismatch');
      return state;
    };
    // The marker is inspected under the same lock as the directory moves.
    const pending = await fence.withMutation(target, () => existsSync(marker), handoff);
    let staged: Pick<PublishState, 'staging' | 'stagedGitDir' | 'originalGitDir'> | undefined;
    let ownedByMarker = false;
    try {
      if (!pending) {
        if (this.#restored(root, target, manifest)) return manifest;
        staged = this.#stage(root, entry, source, target, manifest);
        await this.afterStaging();
      }
      const published = await fence.withMutation(target, async guard => {
        let state: PublishState;
        if (existsSync(marker)) {
          state = recover();
          this.registry.assertRoot(entry);
          if (state.phase === 'prepared' && git(root, 'rev-parse', '--absolute-git-dir').trim() === state.originalGitDir) {
            this.#assertTarget(root, entry, target, manifest);
          }
        } else {
          // A simultaneous restore can finish, including cleanup, while this tree is staged.
          // Verify its result outside the transaction before returning.
          if (!staged || git(root, 'rev-parse', '--absolute-git-dir').trim() !== staged.originalGitDir) return;
          this.#assertTarget(root, entry, target, manifest);
          state = { phase: 'prepared', target: root, ...staged, artifactDigest: manifest.artifactDigest };
        }
        this.stops.assertCurrent(source, manifest.stop);
        await guard.assertHeld();
        if (!existsSync(marker)) {
          writeAtomic(marker, Buffer.from(JSON.stringify(state)));
          ownedByMarker = true;
          this.checkpoint('prepared');
        }
        await this.#publish(state, marker, guard);
        return state;
      }, handoff);
      if (!this.#restored(root, target, manifest)) throw new Error('saved_work_restore_readback_failed');
      if (published) {
        // Readback and recursive removal may be slow. Neither needs to hold a database transaction open.
        if (existsSync(published.staging)) {
          try { git(root, 'worktree', 'remove', '--force', published.staging); }
          catch (error) { if (existsSync(published.staging)) throw error; }
        }
        this.checkpoint('backup_removed');
        await fence.withMutation(target, () => {
          if (existsSync(marker) && recover().staging === published.staging) {
            rmSync(marker);
            syncDirectory(this.artifactRoot);
          }
        }, handoff);
      }
    } finally {
      if (staged && !ownedByMarker && existsSync(staged.staging)) git(staged.staging, 'worktree', 'remove', '--force', staged.staging);
    }
    return manifest;
  }

  // Only the exact binding that captured the artifact may remove it.
  remove(bindingInput: WorkspaceBinding, artifactId: string): void {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    const safeArtifactId = id.parse(artifactId);
    this.#entry(binding, false);
    const file = this.#artifactFile(binding, safeArtifactId);
    if (!existsSync(file)) return;
    const stored = z.object({ binding: WorkspaceBindingSchema }).safeParse(JSON.parse(readFileSync(file, 'utf8')));
    if (!stored.success || canonicalDigest(stored.data.binding) !== canonicalDigest(binding)) {
      throw new Error('saved_work_binding_mismatch');
    }
    for (const pack of this.#packFiles(this.#artifactKey(binding, safeArtifactId))) rmSync(pack, { force: true });
    rmSync(file, { force: true });
    syncDirectory(this.artifactRoot);
  }
}
