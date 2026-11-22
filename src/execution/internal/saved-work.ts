import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync, closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, rmSync,
  unlinkSync, writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, sep } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import { LeaseSchema } from '../../contracts/domain.ts';
import type { Lease } from '../../contracts/domain.ts';
import { StopResultSchema } from '../../contracts/execution.ts';
import type { StopResult } from '../../contracts/execution.ts';
import { EvidenceRefSchema, digest, id, version } from '../../contracts/scope.ts';
import type { EvidenceRef, Scope } from '../../contracts/scope.ts';
import { TrustedWorkspaceRegistry, WorkspaceBindingSchema, trustedIndexPath } from './worktrees.ts';
import type { WorkspaceBinding } from './worktrees.ts';

const fileMode = z.enum(['100644', '100755']);
const item = z.strictObject({ path: z.string().min(1).max(512), kind: z.enum(['tracked', 'untracked', 'deleted']),
  mode: fileMode.nullable(), digest: digest.nullable(), bytes: z.string().nullable() });

export const SavedWorkManifestSchema = z.strictObject({
  version, artifactId: id, binding: WorkspaceBindingSchema, baseOid: z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/),
  headOid: z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/),
  indexDigest: digest, treeDigest: digest, artifactDigest: digest, evidenceRef: EvidenceRefSchema,
  files: z.array(item).max(20_000), indexBytes: z.string(),
});
export type SavedWorkManifest = z.infer<typeof SavedWorkManifestSchema>;

function git(cwd: string, ...argv: string[]): string {
  return execFileSync('git', ['-C', cwd, ...argv], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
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
  const directory = openSync(dirname(path), 'r');
  try { fsyncSync(directory); } finally { closeSync(directory); }
}

function fileState(root: string, registry: TrustedWorkspaceRegistry, binding: WorkspaceBinding) {
  const tracked = [...new Set([
    ...splitZero(git(root, 'ls-tree', '-r', '--name-only', '-z', binding.baseOid)),
    ...splitZero(git(root, 'ls-files', '-z')),
  ])].sort();
  const untracked = splitZero(git(root, 'ls-files', '--others', '--exclude-standard', '-z'));
  const files: z.infer<typeof item>[] = [];
  for (const path of tracked) {
    const target = registry.assertPath(binding, path);
    if (!existsSync(target)) {
      files.push({ path, kind: 'deleted', mode: null, digest: null, bytes: null });
      continue;
    }
    const file = assertRegular(root, target);
    files.push({ path, kind: 'tracked', mode: file.mode, digest: sha(file.bytes), bytes: file.bytes.toString('base64') });
  }
  for (const path of untracked) {
    const target = registry.assertPath(binding, path);
    const file = assertRegular(root, target);
    files.push({ path, kind: 'untracked', mode: file.mode, digest: sha(file.bytes), bytes: file.bytes.toString('base64') });
  }
  return files.sort((left, right) => left.path.localeCompare(right.path) || left.kind.localeCompare(right.kind));
}

function evidence(artifactId: string, artifactDigest: string): EvidenceRef {
  return EvidenceRefSchema.parse({ evidenceId: `saved-work:${artifactId}`, revision: 0, digest: artifactDigest });
}

function requireLease(binding: WorkspaceBinding, leaseInput: Lease): Lease {
  const lease = LeaseSchema.parse(leaseInput);
  if (lease.state !== 'held' || lease.leaseId !== binding.leaseId || lease.epoch !== binding.leaseEpoch
      || lease.worktreeId !== binding.worktreeId || canonicalDigest(lease.path) !== canonicalDigest(binding.path)
      || Date.parse(lease.expiresAt) <= Date.now()) throw new Error('saved_work_lease_denied');
  return lease;
}

function metadata(file: z.infer<typeof item>) {
  return { path: file.path, kind: file.kind, mode: file.mode, digest: file.digest };
}

export class SavedWorkStore {
  constructor(private readonly artifactRoot: string, private readonly scope: Scope, private readonly registry: TrustedWorkspaceRegistry) {
    mkdirSync(artifactRoot, { recursive: true, mode: 0o700 });
  }

  #entry(binding: WorkspaceBinding) {
    const entry = this.registry.bindingFor(this.scope, binding);
    this.registry.assertRoot(entry);
    const tenantReal = realpathSync(entry.tenantRoot);
    const artifactReal = realpathSync(this.artifactRoot);
    if (!within(tenantReal, artifactReal) || lstatSync(this.artifactRoot).isSymbolicLink()) {
      throw new Error('saved_work_artifact_root_denied');
    }
    return entry;
  }

  capture(bindingInput: WorkspaceBinding, artifactId: string, leaseInput: Lease,
    attemptId: string, stopInput: StopResult): SavedWorkManifest {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    const safeArtifactId = id.parse(artifactId);
    requireLease(binding, leaseInput);
    const stop = StopResultSchema.parse(stopInput);
    if (stop.outcome !== 'verified_stopped') throw new Error('saved_work_verified_stop_required');
    const stoppedAttempt = stop.identity.attemptId;
    const stoppedPath = stop.identity.path;
    if (stoppedAttempt !== attemptId || stop.identity.sessionId !== binding.sessionId
        || canonicalDigest(stoppedPath) !== canonicalDigest(binding.path)) {
      throw new Error('saved_work_foreign_stop_receipt');
    }
    const entry = this.#entry(binding);
    const root = this.registry.assertRoot(entry);
    const baseOid = binding.baseOid;
    const headOid = git(root, 'rev-parse', 'HEAD').trim();
    const ancestor = spawnSync('git', ['-C', root, 'merge-base', '--is-ancestor', baseOid, headOid]);
    if (ancestor.status !== 0) throw new Error('saved_work_base_changed');
    const indexBytes = readFileSync(trustedIndexPath(root));
    const files = fileState(root, this.registry, binding);
    const indexDigest = sha(indexBytes);
    const treeDigest = canonicalDigest(files.map(metadata));
    const artifactDigest = canonicalDigest({ binding, baseOid, headOid, indexDigest, treeDigest,
      files: files.map(metadata) });
    const manifest = SavedWorkManifestSchema.parse({ version: 1, artifactId: safeArtifactId, binding, baseOid, headOid,
      indexDigest, treeDigest, artifactDigest, evidenceRef: evidence(safeArtifactId, artifactDigest), files,
      indexBytes: indexBytes.toString('base64') });
    writeAtomic(join(this.artifactRoot, `${safeArtifactId}.json`), Buffer.from(JSON.stringify(manifest), 'utf8'));
    return manifest;
  }

  read(bindingInput: WorkspaceBinding, artifactId: string): SavedWorkManifest {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    const safeArtifactId = id.parse(artifactId);
    this.#entry(binding);
    const manifest = SavedWorkManifestSchema.parse(JSON.parse(readFileSync(join(this.artifactRoot, `${safeArtifactId}.json`), 'utf8')));
    if (canonicalDigest(manifest.binding) !== canonicalDigest(binding)) throw new Error('saved_work_binding_mismatch');
    const indexBytes = Buffer.from(manifest.indexBytes, 'base64');
    if (sha(indexBytes) !== manifest.indexDigest) throw new Error('saved_work_index_digest_mismatch');
    for (const file of manifest.files) {
      if (file.bytes !== null && sha(Buffer.from(file.bytes, 'base64')) !== file.digest) throw new Error('saved_work_file_digest_mismatch');
    }
    const treeDigest = canonicalDigest(manifest.files.map(metadata));
    const artifactDigest = canonicalDigest({ binding: manifest.binding, baseOid: manifest.baseOid, headOid: manifest.headOid,
      indexDigest: manifest.indexDigest, treeDigest, files: manifest.files.map(metadata) });
    if (treeDigest !== manifest.treeDigest || artifactDigest !== manifest.artifactDigest
        || evidence(manifest.artifactId, artifactDigest).digest !== manifest.evidenceRef.digest) {
      throw new Error('saved_work_manifest_digest_mismatch');
    }
    return manifest;
  }

  restore(bindingInput: WorkspaceBinding, artifactId: string, leaseInput: Lease): SavedWorkManifest {
    const binding = WorkspaceBindingSchema.parse(bindingInput);
    requireLease(binding, leaseInput);
    const manifest = this.read(binding, artifactId);
    const entry = this.#entry(binding);
    const root = this.registry.assertRoot(entry);
    const current = git(root, 'rev-parse', 'HEAD').trim();
    if (current !== manifest.baseOid && current !== manifest.headOid) throw new Error('saved_work_restore_base_mismatch');
    if (git(root, 'status', '--porcelain=v1', '-z') !== '') throw new Error('saved_work_restore_target_dirty');
    if (current !== manifest.headOid) git(root, 'checkout', '--detach', manifest.headOid);
    writeAtomic(trustedIndexPath(root), Buffer.from(manifest.indexBytes, 'base64'));
    git(root, 'checkout-index', '-a', '-f');
    for (const file of manifest.files) {
      const target = this.registry.assertPath(binding, file.path);
      if (file.kind === 'deleted') {
        if (existsSync(target)) unlinkSync(target);
        continue;
      }
      const bytes = Buffer.from(file.bytes ?? '', 'base64');
      mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
      writeAtomic(target, bytes);
      chmodSync(target, file.mode === '100755' ? 0o755 : 0o644);
    }
    const observed = fileState(root, this.registry, binding);
    const observedTree = canonicalDigest(observed.map(metadata));
    if (observedTree !== manifest.treeDigest || sha(readFileSync(trustedIndexPath(root))) !== manifest.indexDigest) {
      throw new Error('saved_work_restore_verification_failed');
    }
    return manifest;
  }

  remove(artifactId: string): void {
    rmSync(join(this.artifactRoot, `${id.parse(artifactId)}.json`), { force: true });
  }
}
