import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { SavedWorkStore } from '../../src/execution/internal/saved-work.ts';
import { stopEvidence } from '../../src/contracts/execution.ts';
import type { Lease } from '../../src/contracts/domain.ts';
import {
  TrustedWorkspaceRegistry, createLinkedWorktree, inspectRepository, trustedConflictPaths, trustedIndexPath, workspaceEntry,
} from '../../src/execution/internal/worktrees.ts';
import type { WorkspaceBinding, WorkspaceManifestEntry } from '../../src/execution/internal/worktrees.ts';
import { gogo, productB, run as fixtureRun } from '../contracts/fixtures.ts';

function git(cwd: string, ...argv: string[]): string {
  return execFileSync('git', argv, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function repository(parent: string, name: string): string {
  const root = join(parent, name);
  mkdirSync(root, { recursive: true });
  git(root, 'init', '--quiet', '--initial-branch=main', '--template=');
  git(root, 'config', 'user.name', 'G5 Fixture');
  git(root, 'config', 'user.email', 'g5@example.test');
  for (const [path, content] of [['staged.txt', 'base staged\n'], ['mode.txt', 'mode\n'],
    ['delete.txt', 'delete\n'], ['unstaged-delete.txt', 'unstaged delete\n'],
    ['conflict.txt', 'base\n']] as const) writeFileSync(join(root, path), content);
  git(root, 'add', '.');
  git(root, 'commit', '--quiet', '-m', 'fixture');
  return root;
}

function entry(scope: typeof gogo, repo: string, tenantRoot: string, worktreeRoot: string, credentialRef: string) {
  return workspaceEntry({ scope, repository: repo, ref: 'main', tenantRoot, worktreeRoot, credentialRef,
    allowedPaths: ['staged.txt', 'mode.txt', 'delete.txt', 'renamed.txt', 'unstaged-delete.txt',
      'conflict.txt', 'untracked.bin', 'escape.txt'] });
}

function binding(manifest: WorkspaceManifestEntry, scope: typeof gogo = gogo): WorkspaceBinding {
  return { version: 1, path: { ...fixtureRun, scope, executionRunId: `${scope.productId}-run` },
    repositoryId: manifest.repositoryId, canonicalRef: manifest.canonicalRef, baseOid: manifest.baseOid,
    queueId: `${scope.productId}-queue`, worktreeId: manifest.worktreeId, sessionId: `${scope.productId}-session`, credentialRef: manifest.credentialRef,
    leaseId: `${scope.productId}-lease`, leaseEpoch: 1, allowedPathsDigest: manifest.allowedPathsDigest };
}

function stopped(bound: WorkspaceBinding, attemptId: string) {
  const slotNonce = '7f9c2b1e-4d3a-4b5c-8e6f-0a1b2c3d4e5f';
  const containerId = 'c'.repeat(64);
  const observation = { attemptId, slotNonce, daemonId: 'fixture-daemon', containerId, exited: true,
    removed: true, everStarted: true, exitCode: 0, hostProcesses: 0 } as const;
  const identity = { version: 1 as const, path: bound.path, provider: 'codex' as const, slotNonce, invocationId: 'invocation-1',
    attemptId, sessionId: bound.sessionId, hostId: 'fixture-host', bootId: '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e',
    daemonId: 'fixture-daemon', containerId, imageId: `sha256:${'d'.repeat(64)}`, startedAt: new Date().toISOString(),
    pid: 7, pgid: 7, processStart: '123' };
  return { version: 1 as const, outcome: 'verified_stopped' as const, identity, requestedSignal: 'TERM' as const,
    signalDelivery: 'confirmed' as const, killed: false, observation, evidence: stopEvidence(observation), recordedAt: new Date().toISOString() };
}

function held(bound: WorkspaceBinding): Lease {
  return { version: 1, path: bound.path, leaseId: bound.leaseId, holder: { actorId: 'worker', principalId: 'builder' },
    worktreeId: bound.worktreeId, epoch: bound.leaseEpoch, scopeEpoch: 3, state: 'held',
    acquiredAt: new Date(Date.now() - 1_000).toISOString(), expiresAt: new Date(Date.now() + 60_000).toISOString() };
}

function neverStarted(bound: WorkspaceBinding, attemptId: string) {
  const slotNonce = '9f9c2b1e-4d3a-4b5c-8e6f-0a1b2c3d4e5f';
  const observation = { attemptId, slotNonce, daemonId: 'fixture-daemon', containerId: null, exited: false,
    removed: true, everStarted: false, exitCode: null, hostProcesses: null } as const;
  return { version: 1 as const, outcome: 'never_started' as const, path: bound.path, attemptId, slotNonce, observation,
    evidence: stopEvidence(observation), recordedAt: new Date().toISOString() };
}

void test('G5 workspace: aliases resolve to one immutable repo/ref and tenant roots stay private', () => {
  const temporary = mkdtempSync(join(tmpdir(), 'g5-worktree-unit-'));
  try {
    const gogoRepo = repository(temporary, 'gogo-repo');
    const gogoRoot = join(temporary, 'gogo', 'trees', 'shared');
    mkdirSync(dirname(gogoRoot), { recursive: true });
    const gogoEntry = entry(gogo, gogoRepo, join(temporary, 'gogo'), gogoRoot, 'gogo-credential');
    assert.deepEqual(inspectRepository(gogoRepo, 'main'), inspectRepository('file://' + gogoRepo, 'refs/heads/main'));
    createLinkedWorktree('file://' + gogoRepo, gogoEntry);

    const bRepo = repository(temporary, 'b-repo');
    const bRoot = join(temporary, 'b', 'trees', 'shared');
    mkdirSync(dirname(bRoot), { recursive: true });
    const bEntry = entry(productB, bRepo, join(temporary, 'b'), bRoot, 'b-credential');
    createLinkedWorktree(bRepo, bEntry);
    const registry = new TrustedWorkspaceRegistry([gogoEntry, bEntry]);
    const gogoBinding = binding(gogoEntry);
    const bBinding = binding(bEntry, productB);
    assert.deepEqual(registry.list(productB).map(item => item.credentialRef), ['b-credential']);
    assert.throws(() => registry.bindingFor(productB, gogoBinding), /workspace_tenant_denied/);
    assert.equal(registry.bindingFor(productB, bBinding).worktreeRoot, bRoot);
    const outside = join(temporary, 'outside.txt');
    writeFileSync(outside, 'secret');
    symlinkSync(outside, join(bRoot, 'escape.txt'));
    assert.throws(() => registry.assertPath(bBinding, 'escape.txt'), /workspace_symlink_denied/);
    renameSync(bRoot, bRoot + '-moved');
    symlinkSync(bRoot + '-moved', bRoot);
    assert.throws(() => registry.bindingFor(productB, bBinding), /workspace_mount_changed/);
    assert.throws(() => new TrustedWorkspaceRegistry([gogoEntry, { ...gogoEntry, scope: productB,
      tenantRoot: bEntry.tenantRoot, worktreeRoot: join(bEntry.tenantRoot, 'trees', 'alias') }]), /duplicate_ref_binding/);
  } finally { rmSync(temporary, { recursive: true, force: true }); }
});

void test('G5 workspace: staged, unstaged, untracked, deletion, mode and binary state round-trip', () => {
  const temporary = mkdtempSync(join(tmpdir(), 'g5-saved-work-unit-'));
  try {
    const repo = repository(temporary, 'repo');
    const root = join(temporary, 'tenant', 'trees', 'saved');
    mkdirSync(dirname(root), { recursive: true });
    const manifest = entry(gogo, repo, join(temporary, 'tenant'), root, 'credential');
    createLinkedWorktree(repo, manifest);
    const registry = new TrustedWorkspaceRegistry([manifest]);
    const bound = binding(manifest);
    writeFileSync(join(root, 'staged.txt'), 'staged version\n');
    git(root, 'add', 'staged.txt');
    writeFileSync(join(root, 'staged.txt'), 'staged plus unstaged\n');
    chmodSync(join(root, 'mode.txt'), 0o755);
    git(root, 'mv', 'delete.txt', 'renamed.txt');
    rmSync(join(root, 'unstaged-delete.txt'));
    writeFileSync(join(root, 'untracked.bin'), Buffer.from([0, 1, 2, 255]));
    const expected = git(root, 'status', '--porcelain=v1');
    const store = new SavedWorkStore(join(temporary, 'tenant', 'artifacts'), gogo, registry);
    const receipt = stopped(bound, 'attempt-1');
    assert.throws(() => store.capture(bound, 'blocked', held(bound), 'attempt-2', receipt), /saved_work_foreign_stop_receipt/);
    assert.throws(() => store.capture(bound, '../escape', held(bound), 'attempt-1', receipt));
    assert.throws(() => store.capture(bound, 'never-started', held(bound), 'attempt-1', neverStarted(bound, 'attempt-1')),
      /saved_work_verified_stop_required/);
    const saved = store.capture(bound, 'dirty', held(bound), 'attempt-1', receipt);
    assert.ok(saved.files.some(file => file.kind === 'untracked'));
    const bStore = new SavedWorkStore(join(temporary, 'tenant', 'artifacts'), productB, registry);
    assert.throws(() => bStore.read(bound, 'dirty'), /workspace_tenant_denied/,
      'Product B cannot read a GoGo saved-work artifact');
    assert.throws(() => readFileSync(join(root, '.git', 'index')), /ENOTDIR/);
    assert.ok(trustedIndexPath(root).includes('/worktrees/'));
    git(root, 'reset', '--hard', 'HEAD');
    git(root, 'clean', '-fd');
    store.restore(bound, 'dirty', held(bound));
    assert.equal(git(root, 'status', '--porcelain=v1'), expected);
    assert.equal(readFileSync(join(root, 'staged.txt'), 'utf8'), 'staged plus unstaged\n');
    assert.deepEqual(readFileSync(join(root, 'untracked.bin')), Buffer.from([0, 1, 2, 255]));
    assert.equal(readFileSync(join(root, 'renamed.txt'), 'utf8'), 'delete\n');
    git(root, 'add', '-A');
    git(root, 'commit', '--quiet', '-m', 'fixture work');
    const committedHead = git(root, 'rev-parse', 'HEAD');
    const committed = store.capture(bound, 'committed', held(bound), 'attempt-2', stopped(bound, 'attempt-2'));
    assert.equal(committed.headOid, committedHead, 'crash-after-commit records the new OID');
    git(root, 'reset', '--hard', bound.baseOid);
    git(root, 'clean', '-fd');
    store.restore(bound, 'committed', held(bound));
    assert.equal(git(root, 'rev-parse', 'HEAD'), committedHead);
    assert.equal(git(root, 'status', '--porcelain=v1'), '');
  } finally { rmSync(temporary, { recursive: true, force: true }); }
});

void test('G5 workspace: trusted helper reads linked-index conflict stages', () => {
  const temporary = mkdtempSync(join(tmpdir(), 'g5-conflict-unit-'));
  try {
    const repo = repository(temporary, 'repo');
    git(repo, 'checkout', '-q', '-b', 'side');
    writeFileSync(join(repo, 'conflict.txt'), 'side\n');
    git(repo, 'commit', '-qam', 'side');
    git(repo, 'checkout', '-q', 'main');
    writeFileSync(join(repo, 'conflict.txt'), 'main\n');
    git(repo, 'commit', '-qam', 'main');
    assert.notEqual(spawnSync('git', ['merge', 'side'], { cwd: repo }).status, 0);
    assert.deepEqual(trustedConflictPaths(repo), ['conflict.txt']);
  } finally { rmSync(temporary, { recursive: true, force: true }); }
});
