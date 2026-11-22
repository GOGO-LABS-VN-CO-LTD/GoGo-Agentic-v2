import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync, closeSync, copyFileSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync,
  renameSync, rmSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import { StopResultSchema } from '../../contracts/execution.ts';
import type { StopResult } from '../../contracts/execution.ts';
import { EvidenceRefSchema, digest, id, version } from '../../contracts/scope.ts';
import type { EvidenceRef, Scope } from '../../contracts/scope.ts';
import type { ExecutionInventory } from './inventory.ts';
import { TrustedWorkspaceRegistry, WorkspaceBindingSchema, trustedIndexPath } from './worktrees.ts';
import type { WorkspaceBinding } from './worktrees.ts';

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
  objectPackDigest: digest, objectPackBytes: z.string(),
});
export type SavedWorkManifest = z.infer<typeof SavedWorkManifestSchema>;

export interface WorkspaceMutationFence {
  withMutation<T>(binding: WorkspaceBinding, work: () => Promise<T> | T): Promise<T>;
}

export interface StopReceiptAuthority {
  assertCurrent(binding: WorkspaceBinding, receipt: StopResult): void;
}

function gitBuffer(cwd: string, argv: string[], input?: Buffer, environment?: NodeJS.ProcessEnv): Buffer {
  return execFileSync('git', ['-C', cwd, ...argv], {
    input, env: environment ? { ...process.env, ...environment } : process.env, stdio: ['pipe', 'pipe', 'pipe'],
  });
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
    ...splitZero(git(root, 'diff', '--name-only', '--no-renames', '-z', 'HEAD', '--')),
    ...splitZero(git(root, 'ls-files', '--others', '--exclude-standard', '-z')),
  ])].sort();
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

export class InventoryStopAuthority implements StopReceiptAuthority {
  constructor(private readonly inventory: ExecutionInventory) {}

  assertCurrent(bindingInput: WorkspaceBinding, receiptInput: StopResult): void {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    const receipt = StopResultSchema.parse(receiptInput);
    const candidates = this.inventory.list().filter(record => canonicalDigest(record.path) === canonicalDigest(binding.path)
      && record.sessionId === binding.sessionId).sort((left, right) => left.updatedAt.localeCompare(right.updatedAt)
        || left.slotNonce.localeCompare(right.slotNonce));
    const current = candidates.at(-1);
    const recorded = this.inventory.read(receiptNonce(receipt));
    if (!current || !recorded || current.slotNonce !== receiptNonce(receipt)
        || recorded.attemptId !== receiptAttempt(receipt) || recorded.sessionId !== binding.sessionId
        || canonicalDigest(recorded.path) !== canonicalDigest(binding.path)
        || !recorded.stop || canonicalDigest(recorded.stop) !== canonicalDigest(receipt)) {
      throw new Error('foreign_stop_receipt');
    }
  }
}

const publishState = z.strictObject({ phase: z.enum(['prepared', 'target_moved', 'tree_published']), target: z.string(),
  staging: z.string(), backup: z.string(), finalIndex: z.string(), artifactDigest: digest });
type PublishCheckpoint = (phase: z.infer<typeof publishState>['phase']) => void;

export class SavedWorkStore {
  constructor(private readonly artifactRoot: string, private readonly scope: Scope, private readonly registry: TrustedWorkspaceRegistry,
    private readonly stops: StopReceiptAuthority, private readonly checkpoint: PublishCheckpoint = () => undefined) {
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
    return sha(Buffer.from(canonicalDigest({ path: binding.path, artifactId: id.parse(artifactId) }), 'utf8'));
  }

  #artifactFile(binding: WorkspaceBinding, artifactId: string): string {
    const file = resolve(this.artifactRoot, `${this.#artifactKey(binding, artifactId)}.json`);
    if (!within(resolve(this.artifactRoot), file)) throw new Error('saved_work_artifact_path_denied');
    return file;
  }

  #markerFile(target: WorkspaceBinding, artifactDigest: string): string {
    const key = sha(Buffer.from(canonicalDigest({ path: target.path, artifactDigest }), 'utf8'));
    return resolve(this.artifactRoot, `${key}.restore.json`);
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
    const indexBytes = readFileSync(trustedIndexPath(root));
    const files = fileState(root, this.scope, this.registry, binding);
    const indexEntries = retainedIndexEntries(root);
    const objectPack = gitBuffer(root, ['pack-objects', '--stdout', '--revs'], Buffer.from(`${headOid}\n`, 'utf8'));
    const indexDigest = sha(indexBytes);
    const treeDigest = canonicalDigest(files.map(metadata));
    const statusDigest = sha(Buffer.from(git(root, 'status', '--porcelain=v1', '-z'), 'utf8'));
    const objectPackDigest = sha(objectPack);
    const artifactDigest = canonicalDigest({ binding, baseOid, headOid, indexDigest, treeDigest, statusDigest,
      indexEntries: indexEntries.map(indexMetadata), objectPackDigest });
    const artifactKey = this.#artifactKey(binding, safeArtifactId);
    const manifest = SavedWorkManifestSchema.parse({ version: 1, artifactId: safeArtifactId, binding, baseOid, headOid,
      indexDigest, treeDigest, statusDigest, artifactDigest, evidenceRef: evidence(artifactKey, artifactDigest), files,
      indexBytes: indexBytes.toString('base64'), indexEntries, objectPackDigest, objectPackBytes: objectPack.toString('base64') });
    writeAtomic(this.#artifactFile(binding, safeArtifactId), Buffer.from(JSON.stringify(manifest), 'utf8'));
    return manifest;
  }

  read(bindingInput: WorkspaceBinding, artifactId: string): SavedWorkManifest {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    const safeArtifactId = id.parse(artifactId);
    this.#entry(binding, false);
    const manifest = SavedWorkManifestSchema.parse(JSON.parse(readFileSync(this.#artifactFile(binding, safeArtifactId), 'utf8')));
    if (canonicalDigest(manifest.binding) !== canonicalDigest(binding)) throw new Error('saved_work_binding_mismatch');
    const indexBytes = Buffer.from(manifest.indexBytes, 'base64');
    if (sha(indexBytes) !== manifest.indexDigest) throw new Error('saved_work_index_digest_mismatch');
    for (const file of manifest.files) {
      if (file.bytes !== null && sha(Buffer.from(file.bytes, 'base64')) !== file.digest) throw new Error('saved_work_file_digest_mismatch');
    }
    for (const entry of manifest.indexEntries) {
      if (sha(Buffer.from(entry.bytes, 'base64')) !== entry.digest) throw new Error('saved_work_object_digest_mismatch');
    }
    const objectPack = Buffer.from(manifest.objectPackBytes, 'base64');
    if (sha(objectPack) !== manifest.objectPackDigest) throw new Error('saved_work_pack_digest_mismatch');
    const treeDigest = canonicalDigest(manifest.files.map(metadata));
    const artifactDigest = canonicalDigest({ binding: manifest.binding, baseOid: manifest.baseOid, headOid: manifest.headOid,
      indexDigest: manifest.indexDigest, treeDigest, statusDigest: manifest.statusDigest,
      indexEntries: manifest.indexEntries.map(indexMetadata), objectPackDigest: manifest.objectPackDigest });
    const artifactKey = this.#artifactKey(binding, manifest.artifactId);
    if (treeDigest !== manifest.treeDigest || artifactDigest !== manifest.artifactDigest
        || canonicalDigest(evidence(artifactKey, artifactDigest)) !== canonicalDigest(manifest.evidenceRef)) {
      throw new Error('saved_work_manifest_digest_mismatch');
    }
    return manifest;
  }

  assertEvidence(binding: WorkspaceBinding, savedWork: EvidenceRef): void {
    const prefix = 'saved-work:';
    if (!savedWork.evidenceId.startsWith(prefix)) throw new Error('invalid_saved_work_evidence');
    const manifest = this.readByKey(binding, savedWork.evidenceId.slice(prefix.length));
    if (canonicalDigest(manifest.evidenceRef) !== canonicalDigest(savedWork)) throw new Error('foreign_saved_work_evidence');
    this.read(binding, manifest.artifactId);
  }

  private readByKey(binding: WorkspaceBinding, key: string): SavedWorkManifest {
    if (!/^[0-9a-f]{64}$/u.test(key)) throw new Error('invalid_saved_work_evidence');
    const file = resolve(this.artifactRoot, `${key}.json`);
    if (!within(resolve(this.artifactRoot), file)) throw new Error('saved_work_artifact_path_denied');
    const manifest = SavedWorkManifestSchema.parse(JSON.parse(readFileSync(file, 'utf8')));
    if (canonicalDigest(manifest.binding) !== canonicalDigest(binding)) throw new Error('saved_work_binding_mismatch');
    return manifest;
  }

  #assertHandoff(source: WorkspaceBinding, target: WorkspaceBinding): void {
    const stable = (binding: WorkspaceBinding) => ({ scope: binding.path.scope, repositoryId: binding.repositoryId,
      canonicalRef: binding.canonicalRef, baseOid: binding.baseOid, worktreeId: binding.worktreeId,
      credentialRef: binding.credentialRef, allowedPathsDigest: binding.allowedPathsDigest });
    if (canonicalDigest(stable(source)) !== canonicalDigest(stable(target))) throw new Error('saved_work_handoff_denied');
  }

  #verifyStaging(root: string, finalIndex: string, manifest: SavedWorkManifest, gitDir: string): void {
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

  #readback(root: string, binding: WorkspaceBinding, manifest: SavedWorkManifest): void {
    if (sha(readFileSync(trustedIndexPath(root))) !== manifest.indexDigest) {
      throw new Error('saved_work_restore_index_readback_failed');
    }
    const observed = fileState(root, this.scope, this.registry, binding);
    const statusDigest = sha(Buffer.from(git(root, 'status', '--porcelain=v1', '-z'), 'utf8'));
    if (canonicalDigest(observed.map(metadata)) !== manifest.treeDigest || statusDigest !== manifest.statusDigest
        || git(root, 'rev-parse', 'HEAD').trim() !== manifest.headOid) {
      throw new Error('saved_work_restore_readback_failed');
    }
  }

  #finishPublish(state: z.infer<typeof publishState>, binding: WorkspaceBinding, manifest: SavedWorkManifest,
    marker: string): void {
    const parent = dirname(state.target);
    for (const path of [state.target, state.staging, state.backup]) {
      if (!within(parent, path)) throw new Error('saved_work_publish_path_denied');
    }
    let current = state;
    if (current.phase === 'prepared') {
      if (existsSync(current.target) && !existsSync(current.backup)) renameSync(current.target, current.backup);
      else if (existsSync(current.target) || !existsSync(current.backup)) throw new Error('saved_work_publish_state_mismatch');
      syncDirectory(parent);
      current = { ...current, phase: 'target_moved' };
      writeAtomic(marker, Buffer.from(JSON.stringify(current), 'utf8'));
      this.checkpoint(current.phase);
    }
    if (current.phase === 'target_moved') {
      if (existsSync(current.staging) && !existsSync(current.target)) renameSync(current.staging, current.target);
      else if (existsSync(current.staging) || !existsSync(current.target)) throw new Error('saved_work_publish_state_mismatch');
      syncDirectory(parent);
      current = { ...current, phase: 'tree_published' };
      writeAtomic(marker, Buffer.from(JSON.stringify(current), 'utf8'));
      this.checkpoint(current.phase);
    }
    writeAtomic(trustedIndexPath(current.target), readFileSync(current.finalIndex));
    this.#readback(current.target, binding, manifest);
    rmSync(current.backup, { recursive: true, force: true });
    rmSync(current.finalIndex, { force: true });
    rmSync(marker, { force: true });
    syncDirectory(parent);
  }

  async restore(sourceInput: WorkspaceBinding, targetInput: WorkspaceBinding, artifactId: string,
    fence: WorkspaceMutationFence): Promise<SavedWorkManifest> {
    const source = WorkspaceBindingSchema.parse(sourceInput);
    const target = WorkspaceBindingSchema.parse(targetInput);
    this.#assertHandoff(source, target);
    const manifest = this.read(source, artifactId);
    return fence.withMutation(target, () => {
      const entry = this.#entry(target, false);
      const root = join(realpathSync(dirname(entry.worktreeRoot)), basename(entry.worktreeRoot));
      const marker = this.#markerFile(target, manifest.artifactDigest);
      if (existsSync(marker)) {
        const state = publishState.parse(JSON.parse(readFileSync(marker, 'utf8')));
        if (state.artifactDigest !== manifest.artifactDigest || state.target !== root) throw new Error('saved_work_publish_state_mismatch');
        this.#finishPublish(state, target, manifest, marker);
        return manifest;
      }
      if (this.registry.assertRoot(entry) !== root) throw new Error('saved_work_publish_path_denied');
      const current = git(root, 'rev-parse', 'HEAD').trim();
      if (current !== target.baseOid && current !== manifest.headOid) throw new Error('saved_work_restore_base_mismatch');
      if (git(root, 'status', '--porcelain=v1', '-z') !== '') throw new Error('saved_work_restore_target_dirty');
      const objectPack = Buffer.from(manifest.objectPackBytes, 'base64');
      gitBuffer(root, ['index-pack', '--stdin'], objectPack);
      for (const entryObject of manifest.indexEntries) {
        const bytes = Buffer.from(entryObject.bytes, 'base64');
        const restored = gitBuffer(root, ['hash-object', '-w', '--stdin'], bytes).toString('utf8').trim();
        if (restored !== entryObject.oid) throw new Error('saved_work_object_oid_mismatch');
      }
      const suffix = randomUUID();
      const staging = resolve(dirname(root), `.restore-${suffix}`);
      const backup = resolve(dirname(root), `.backup-${suffix}`);
      const baseIndex = resolve(this.artifactRoot, `.${suffix}.base-index`);
      const finalIndex = resolve(this.artifactRoot, `.${suffix}.final-index`);
      if (!within(dirname(root), staging) || !within(dirname(root), backup)) throw new Error('saved_work_publish_path_denied');
      mkdirSync(staging, { mode: 0o700 });
      const gitDir = git(root, 'rev-parse', '--absolute-git-dir').trim();
      gitBuffer(root, ['--git-dir', gitDir, 'read-tree', manifest.headOid], undefined, { GIT_INDEX_FILE: baseIndex });
      gitBuffer(root, ['--git-dir', gitDir, '--work-tree', staging, 'checkout-index', '-a', '-f'], undefined,
        { GIT_INDEX_FILE: baseIndex });
      for (const file of manifest.files) {
        const destination = resolve(staging, file.path);
        if (!within(staging, destination)) throw new Error('saved_work_path_escape');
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
      copyFileSync(join(root, '.git'), join(staging, '.git'));
      rmSync(baseIndex, { force: true });
      const state = publishState.parse({ phase: 'prepared', target: root, staging, backup, finalIndex,
        artifactDigest: manifest.artifactDigest });
      writeAtomic(marker, Buffer.from(JSON.stringify(state), 'utf8'));
      this.checkpoint(state.phase);
      this.#finishPublish(state, target, manifest, marker);
      return manifest;
    });
  }

  remove(bindingInput: WorkspaceBinding, artifactId: string): void {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    this.#entry(binding, false);
    rmSync(this.#artifactFile(binding, id.parse(artifactId)), { force: true });
  }
}
