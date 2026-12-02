import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import { RunPathSchema, digest, id, revision, ScopeSchema, version } from '../../contracts/scope.ts';
import type { Scope } from '../../contracts/scope.ts';

const oid = z.string().regex(/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/);
const fullRef = z.string().regex(/^refs\/(?:heads|tags)\/[A-Za-z0-9][A-Za-z0-9._/-]*$/);
const unmergedIndexRow = z.string()
  .regex(/^(?:100644|100755|120000|160000) (?:[0-9a-f]{40}|[0-9a-f]{64}) [123]\t[^\0]+$/u)
  .transform(row => row.slice(row.indexOf('\t') + 1));
const absolutePath = z.string().refine(isAbsolute, 'absolute_path_required');
const relativePath = z.string().min(1).max(512).refine(value => !isAbsolute(value)
  && !value.split(/[\\/]/u).some(part => part === '' || part === '.' || part === '..'), 'safe_relative_path_required');

export const WorkspaceBindingSchema = z.strictObject({
  version, path: RunPathSchema, repositoryId: digest, canonicalRef: fullRef, baseOid: oid,
  queueId: id, worktreeId: id, sessionId: id, credentialRef: id, leaseId: id, leaseEpoch: revision,
  allowedPathsDigest: digest,
});
export type WorkspaceBinding = z.infer<typeof WorkspaceBindingSchema>;

export const WorkspaceManifestEntrySchema = z.strictObject({
  version, scope: ScopeSchema, repositoryId: digest, canonicalRef: fullRef, baseOid: oid,
  worktreeId: id, tenantRoot: absolutePath, worktreeRoot: absolutePath, credentialRef: id,
  allowedPaths: z.array(relativePath).min(1).max(128), allowedPathsDigest: digest,
});
export type WorkspaceManifestEntry = z.infer<typeof WorkspaceManifestEntrySchema>;

function git(cwd: string, ...argv: string[]): string {
  const directory = cwd.startsWith('file:') ? fileURLToPath(cwd) : cwd;
  return execFileSync('git', ['-C', directory, ...argv], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function within(root: string, target: string): boolean {
  const path = relative(root, target);
  return path === '' || (!path.startsWith('..' + sep) && path !== '..' && !isAbsolute(path));
}

function realDirectory(path: string): string {
  const real = realpathSync(path);
  if (!lstatSync(real).isDirectory()) throw new Error('workspace_root_not_directory');
  return real;
}

function repositoryIdentity(repository: string): string {
  const common = git(repository, 'rev-parse', '--path-format=absolute', '--git-common-dir');
  return createHash('sha256').update(realpathSync(common)).digest('hex');
}

function runDirectory(entry: WorkspaceManifestEntry, binding: WorkspaceBinding): string {
  const run = canonicalDigest(binding.path);
  const root = resolve(entry.worktreeRoot);
  const target = resolve(root, `run-${run}`);
  if (!within(root, target)) throw new Error('worktree_run_root_denied');
  return target;
}

export function inspectRepository(repository: string, ref: string): Pick<WorkspaceManifestEntry,
  'repositoryId' | 'canonicalRef' | 'baseOid' | 'worktreeId'> {
  const canonicalRef = fullRef.parse(git(repository, 'rev-parse', '--symbolic-full-name', ref));
  const baseOid = oid.parse(git(repository, 'rev-parse', `${canonicalRef}^{commit}`));
  const repositoryId = repositoryIdentity(repository);
  const tuple = Buffer.concat([
    Buffer.from(String(repositoryId.length) + ':', 'utf8'), Buffer.from(repositoryId, 'utf8'),
    Buffer.from(String(canonicalRef.length) + ':', 'utf8'), Buffer.from(canonicalRef, 'utf8'),
  ]);
  return { repositoryId, canonicalRef, baseOid,
    worktreeId: id.parse('ref-' + createHash('sha256').update(tuple).digest('hex')) };
}

export function workspaceEntry(input: {
  scope: Scope; repository: string; ref: string; tenantRoot: string; worktreeRoot: string;
  credentialRef: string; allowedPaths: string[];
}): WorkspaceManifestEntry {
  const inspected = inspectRepository(input.repository, input.ref);
  const allowedPaths = [...new Set(input.allowedPaths.map(path => relativePath.parse(path)))].sort();
  return WorkspaceManifestEntrySchema.parse({
    version: 1, scope: input.scope, ...inspected, tenantRoot: resolve(input.tenantRoot),
    worktreeRoot: resolve(input.worktreeRoot), credentialRef: input.credentialRef, allowedPaths,
    allowedPathsDigest: canonicalDigest(allowedPaths),
  });
}

export class TrustedWorkspaceRegistry {
  readonly #entries: readonly WorkspaceManifestEntry[];

  constructor(entries: readonly WorkspaceManifestEntry[]) {
    this.#entries = entries.map(entry => WorkspaceManifestEntrySchema.parse(entry));
    const roots = new Set<string>();
    const refs = new Set<string>();
    for (const entry of this.#entries) {
      const tenant = realDirectory(entry.tenantRoot);
      const parent = realDirectory(dirname(entry.worktreeRoot));
      if (!within(tenant, parent)) throw new Error('worktree_outside_tenant_root');
      const normalized = resolve(entry.worktreeRoot);
      if (roots.has(normalized)) throw new Error('duplicate_worktree_root');
      roots.add(normalized);
      const key = `${canonicalDigest(entry.scope)}\0${entry.repositoryId}\0${entry.canonicalRef}`;
      if (refs.has(key)) throw new Error('duplicate_ref_binding');
      refs.add(key);
    }
  }

  list(scope: Scope): readonly WorkspaceManifestEntry[] {
    const tenant = canonicalDigest(ScopeSchema.parse(scope));
    return this.#entries.filter(entry => canonicalDigest(entry.scope) === tenant);
  }

  bindingFor(scope: Scope, binding: WorkspaceBinding): WorkspaceManifestEntry {
    const bound = this.authorizeFor(scope, binding);
    this.assertRoot(bound);
    return bound;
  }

  authorizeFor(scope: Scope, binding: WorkspaceBinding): WorkspaceManifestEntry {
    const parsed = WorkspaceBindingSchema.parse(binding);
    const tenant = canonicalDigest(ScopeSchema.parse(scope));
    if (canonicalDigest(parsed.path.scope) !== tenant) throw new Error('workspace_tenant_denied');
    const entry = this.#entries.find(candidate => canonicalDigest(candidate.scope) === tenant
      && candidate.repositoryId === parsed.repositoryId && candidate.canonicalRef === parsed.canonicalRef
      && candidate.worktreeId === parsed.worktreeId);
    if (!entry || entry.baseOid !== parsed.baseOid || entry.credentialRef !== parsed.credentialRef
        || entry.allowedPathsDigest !== parsed.allowedPathsDigest) throw new Error('workspace_binding_denied');
    return { ...entry, worktreeRoot: runDirectory(entry, parsed) };
  }

  assertRoot(entry: WorkspaceManifestEntry): string {
    if (lstatSync(entry.worktreeRoot).isSymbolicLink()) throw new Error('workspace_mount_changed');
    const tenant = realDirectory(entry.tenantRoot);
    const root = realDirectory(entry.worktreeRoot);
    if (!within(tenant, root)) throw new Error('workspace_mount_changed');
    const observed = inspectRepository(root, entry.canonicalRef);
    if (observed.repositoryId !== entry.repositoryId || observed.worktreeId !== entry.worktreeId
        || observed.baseOid !== entry.baseOid) throw new Error('workspace_mount_changed');
    return root;
  }

  assertPath(scope: Scope, binding: WorkspaceBinding, path: string): string {
    const entry = this.bindingFor(scope, binding);
    const normalized = relativePath.parse(path);
    if (!entry.allowedPaths.some(prefix => normalized === prefix || normalized.startsWith(prefix + '/'))) {
      throw new Error('workspace_path_denied');
    }
    const root = this.assertRoot(entry);
    const target = resolve(root, normalized);
    if (!within(root, target)) throw new Error('workspace_path_escape');
    let cursor = target;
    while (cursor !== root) {
      try {
        if (lstatSync(cursor).isSymbolicLink()) throw new Error('workspace_symlink_denied');
      } catch (error) {
        if (error instanceof Error && 'code' in error && error.code === 'ENOENT') {
          cursor = dirname(cursor);
          continue;
        }
        throw error;
      }
      cursor = dirname(cursor);
    }
    return target;
  }
}

export function createLinkedWorktree(repository: string, entry: WorkspaceManifestEntry, binding: WorkspaceBinding): string {
  const parsed = WorkspaceManifestEntrySchema.parse(entry);
  const bound = WorkspaceBindingSchema.parse(binding);
  const inspected = inspectRepository(repository, parsed.canonicalRef);
  if (inspected.repositoryId !== parsed.repositoryId || inspected.baseOid !== parsed.baseOid
      || inspected.worktreeId !== parsed.worktreeId || bound.repositoryId !== parsed.repositoryId
      || bound.canonicalRef !== parsed.canonicalRef || bound.baseOid !== parsed.baseOid
      || bound.worktreeId !== parsed.worktreeId || canonicalDigest(bound.path.scope) !== canonicalDigest(parsed.scope)) {
    throw new Error('repository_alias_mismatch');
  }
  mkdirSync(parsed.worktreeRoot, { recursive: true, mode: 0o700 });
  const tenant = realDirectory(parsed.tenantRoot);
  const root = runDirectory(parsed, bound);
  const parent = realDirectory(dirname(root));
  if (!within(tenant, parent) || existsSync(root)) throw new Error('worktree_root_denied');
  git(repository, 'worktree', 'add', '--detach', root, parsed.baseOid);
  return root;
}

export function ensureLinkedWorktree(repository: string, entry: WorkspaceManifestEntry, binding: WorkspaceBinding): string {
  const registry = new TrustedWorkspaceRegistry([entry]);
  const root = registry.authorizeFor(entry.scope, binding).worktreeRoot;
  if (!existsSync(root)) {
    try { return createLinkedWorktree(repository, entry, binding); }
    catch (error) { if (!existsSync(root)) throw error; }
  }
  const existing = registry.bindingFor(entry.scope, binding).worktreeRoot;
  worktreeGitLink(existing);
  const registration = git(repository, 'worktree', 'list', '--porcelain', '-z').split('\0\0');
  if (!registration.some(record => {
    const fields = record.split('\0');
    return fields[0] === 'worktree ' + realDirectory(existing) && fields[1] === 'HEAD ' + binding.baseOid
      && fields.includes('detached');
  })) throw new Error('worktree_registration_mismatch');
  return existing;
}

export function worktreeGitLink(root: string): string {
  const link = join(root, '.git');
  const stat = lstatSync(link);
  if (!stat.isFile() || stat.size > 4096) throw new Error('execution_worktree_git_link_invalid');
  return canonicalDigest({ bytes: readFileSync(link, 'utf8'), device: stat.dev, inode: stat.ino });
}

export function assertCleanWorktree(root: string, baseOid: string): void {
  if (git(root, 'rev-parse', 'HEAD') !== baseOid
      || git(root, '--no-optional-locks', 'status', '--porcelain=v1', '--untracked-files=all', '--ignored=matching') !== '') {
    throw new Error('execution_worktree_not_at_clean_base');
  }
}

export function trustedIndexPath(worktreeRoot: string): string {
  const resolved = git(worktreeRoot, 'rev-parse', '--path-format=absolute', '--git-path', 'index');
  return realpathSync(resolved);
}

export function trustedConflictPaths(worktreeRoot: string): string[] {
  const output = execFileSync('git', ['-C', worktreeRoot, 'ls-files', '-u', '-z'], { encoding: 'utf8' });
  const rows = output.split('\0');
  if (rows.pop() !== '') throw new Error('invalid_git_unmerged_index');
  const paths = new Set<string>();
  for (const row of rows) {
    const parsed = unmergedIndexRow.safeParse(row);
    if (!parsed.success) throw new Error('invalid_git_unmerged_index');
    paths.add(parsed.data);
  }
  return [...paths].sort();
}
