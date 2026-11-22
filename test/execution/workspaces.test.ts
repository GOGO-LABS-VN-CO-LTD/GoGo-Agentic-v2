import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { ExecutionInventory } from '../../src/execution/internal/inventory.ts';
import { InventoryStopAuthority, SavedWorkStore } from '../../src/execution/internal/saved-work.ts';
import { stopEvidence } from '../../src/contracts/execution.ts';
import type { StopResult } from '../../src/contracts/execution.ts';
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
  for (const [path, content] of [['README.md', 'clean outside allowlist\n'], ['staged.txt', 'base staged\n'],
    ['mode.txt', 'mode\n'], ['delete.txt', 'delete\n'], ['unstaged-delete.txt', 'unstaged delete\n'],
    ['conflict.txt', 'base\n']] as const) writeFileSync(join(root, path), content);
  git(root, 'add', '.');
  git(root, 'commit', '--quiet', '-m', 'fixture');
  return root;
}

function entry(scope: typeof gogo, repo: string, tenantRoot: string, allocationRoot: string, credentialRef: string) {
  return workspaceEntry({ scope, repository: repo, ref: 'main', tenantRoot, worktreeRoot: allocationRoot, credentialRef,
    allowedPaths: ['staged.txt', 'mode.txt', 'delete.txt', 'renamed.txt', 'unstaged-delete.txt',
      'conflict.txt', 'untracked.bin', 'escape.txt'] });
}

function binding(manifest: WorkspaceManifestEntry, scope: typeof gogo = gogo, runId = `${scope.productId}-run`,
  goalId = fixtureRun.goalId, leaseEpoch = 1): WorkspaceBinding {
  return { version: 1, path: { ...fixtureRun, scope, goalId, executionRunId: runId },
    repositoryId: manifest.repositoryId, canonicalRef: manifest.canonicalRef, baseOid: manifest.baseOid,
    queueId: `${scope.productId}-queue`, worktreeId: manifest.worktreeId, sessionId: `${runId}-session`,
    credentialRef: manifest.credentialRef, leaseId: `${runId}-lease`, leaseEpoch,
    allowedPathsDigest: manifest.allowedPathsDigest };
}

function stopped(bound: WorkspaceBinding, attemptId: string): Extract<StopResult, { outcome: 'verified_stopped' }> {
  const slotNonce = randomUUID();
  const containerId = 'c'.repeat(64);
  const observation = { attemptId, slotNonce, daemonId: 'fixture-daemon', containerId, exited: true,
    removed: true, everStarted: true, exitCode: 0, hostProcesses: 0 } as const;
  const identity = { version: 1 as const, path: bound.path, provider: 'codex' as const, slotNonce, invocationId: 'invocation-1',
    attemptId, sessionId: bound.sessionId, hostId: 'fixture-host', bootId: '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e',
    daemonId: 'fixture-daemon', containerId, imageId: `sha256:${'d'.repeat(64)}`, startedAt: new Date().toISOString(),
    pid: 7, pgid: 7, processStart: '123' };
  return { version: 1, outcome: 'verified_stopped', identity, requestedSignal: 'TERM', signalDelivery: 'confirmed',
    killed: false, observation, evidence: stopEvidence(observation), recordedAt: new Date().toISOString() };
}

function recordStopped(inventory: ExecutionInventory, bound: WorkspaceBinding,
  receipt: Extract<StopResult, { outcome: 'verified_stopped' }>): void {
  inventory.write({ version: 1, slotNonce: receipt.identity.slotNonce, phase: 'stopped', path: bound.path, provider: 'codex',
    tenant: 'a'.repeat(64), request: receipt.identity.invocationId, attemptId: receipt.identity.attemptId,
    invocationId: receipt.identity.invocationId, sessionId: bound.sessionId, hostId: receipt.identity.hostId,
    bootId: receipt.identity.bootId, daemonId: receipt.identity.daemonId,
    containerName: `g5-${receipt.identity.slotNonce}`, containerId: receipt.identity.containerId,
    identity: receipt.identity, stop: receipt, updatedAt: new Date().toISOString(),
    exitObserved: { containerId: receipt.identity.containerId, exitCode: 0,
      signals: { requestedSignal: 'TERM', signalDelivery: 'confirmed', killed: false } },
    startDispatched: true, procView: 'b'.repeat(64) });
}

const allowMutation = { withMutation: <T>(_binding: WorkspaceBinding, work: () => Promise<T> | T) => Promise.resolve(work()) };

void test('G5 workspace: physical trees are run-bound and caller scope fences every path', () => {
  const temporary = mkdtempSync(join(tmpdir(), 'g5-worktree-unit-'));
  try {
    const gogoRepo = repository(temporary, 'gogo-repo');
    const gogoAllocation = join(temporary, 'gogo', 'trees');
    mkdirSync(dirname(gogoAllocation), { recursive: true });
    const gogoEntry = entry(gogo, gogoRepo, join(temporary, 'gogo'), gogoAllocation, 'gogo-credential');
    const first = binding(gogoEntry, gogo, 'run-1', 'goal-1');
    const second = binding(gogoEntry, gogo, 'run-2', 'goal-2', 2);
    assert.deepEqual(inspectRepository(gogoRepo, 'main'), inspectRepository('file://' + gogoRepo, 'refs/heads/main'));
    const firstRoot = createLinkedWorktree('file://' + gogoRepo, gogoEntry, first);
    const secondRoot = createLinkedWorktree(gogoRepo, gogoEntry, second);
    assert.notEqual(firstRoot, secondRoot, 'different Goals receive different physical trees');
    assert.equal(new TrustedWorkspaceRegistry([gogoEntry]).bindingFor(gogo, first).worktreeRoot, firstRoot,
      'the same run deterministically resumes its original tree');
    writeFileSync(join(firstRoot, 'staged.txt'), 'goal one dirty\n');
    assert.equal(readFileSync(join(secondRoot, 'staged.txt'), 'utf8'), 'base staged\n');

    const bRepo = repository(temporary, 'b-repo');
    const bAllocation = join(temporary, 'b', 'trees');
    mkdirSync(dirname(bAllocation), { recursive: true });
    const bEntry = entry(productB, bRepo, join(temporary, 'b'), bAllocation, 'b-credential');
    const bBinding = binding(bEntry, productB);
    const bRoot = createLinkedWorktree(bRepo, bEntry, bBinding);
    const registry = new TrustedWorkspaceRegistry([gogoEntry, bEntry]);
    assert.deepEqual(registry.list(productB).map(item => item.credentialRef), ['b-credential']);
    assert.throws(() => registry.bindingFor(productB, first), /workspace_tenant_denied/);
    assert.throws(() => registry.assertPath(productB, first, 'staged.txt'), /workspace_tenant_denied/,
      'assertPath uses the authenticated caller scope');
    assert.equal(registry.bindingFor(productB, bBinding).worktreeRoot, bRoot);
    const outside = join(temporary, 'outside.txt');
    writeFileSync(outside, 'secret');
    symlinkSync(outside, join(bRoot, 'escape.txt'));
    assert.throws(() => registry.assertPath(productB, bBinding, 'escape.txt'), /workspace_symlink_denied/);
    renameSync(bRoot, bRoot + '-moved');
    symlinkSync(bRoot + '-moved', bRoot);
    assert.throws(() => registry.bindingFor(productB, bBinding), /workspace_mount_changed/);
    assert.throws(() => new TrustedWorkspaceRegistry([gogoEntry, { ...gogoEntry,
      worktreeRoot: join(gogoEntry.tenantRoot, 'other-trees') }]), /duplicate_ref_binding/);
  } finally { rmSync(temporary, { recursive: true, force: true }); }
});

void test('G5 workspace: saved work is run-namespaced, object-complete and crash-recoverable after re-grant', async () => {
  const temporary = mkdtempSync(join(tmpdir(), 'g5-saved-work-unit-'));
  try {
    const repo = repository(temporary, 'repo');
    const allocation = join(temporary, 'tenant', 'trees');
    mkdirSync(dirname(allocation), { recursive: true });
    const manifest = entry(gogo, repo, join(temporary, 'tenant'), allocation, 'credential');
    const source = binding(manifest, gogo, 'source-run', 'goal-1', 1);
    const target = binding(manifest, gogo, 'target-run', 'goal-2', 2);
    const sourceRoot = createLinkedWorktree(repo, manifest, source);
    const targetRoot = createLinkedWorktree(repo, manifest, target);
    const registry = new TrustedWorkspaceRegistry([manifest]);
    writeFileSync(join(sourceRoot, 'staged.txt'), 'staged version\n');
    git(sourceRoot, 'add', 'staged.txt');
    writeFileSync(join(sourceRoot, 'staged.txt'), 'staged plus unstaged\n');
    chmodSync(join(sourceRoot, 'mode.txt'), 0o755);
    git(sourceRoot, 'mv', 'delete.txt', 'renamed.txt');
    rmSync(join(sourceRoot, 'unstaged-delete.txt'));
    writeFileSync(join(sourceRoot, 'untracked.bin'), Buffer.from([0, 1, 2, 255]));
    const expected = git(sourceRoot, 'status', '--porcelain=v1');
    const inventory = new ExecutionInventory(join(temporary, 'inventory'));
    const authority = new InventoryStopAuthority(inventory);
    const receipt = stopped(source, 'attempt-1');
    recordStopped(inventory, source, receipt);
    const artifacts = join(temporary, 'tenant', 'artifacts');
    let crash = true;
    const store = new SavedWorkStore(artifacts, gogo, registry, authority, phase => {
      if (phase === 'tree_published' && crash) { crash = false; throw new Error('simulated_publish_crash'); }
    });
    const neverNonce = randomUUID();
    const neverObservation = { attemptId: 'attempt-1', slotNonce: neverNonce, daemonId: 'fixture-daemon', containerId: null,
      exited: false, removed: true, everStarted: false, exitCode: null, hostProcesses: null } as const;
    assert.throws(() => store.capture(source, 'never-started', {
      version: 1, outcome: 'never_started', path: source.path, attemptId: 'attempt-1', slotNonce: neverNonce,
      observation: neverObservation, evidence: stopEvidence(neverObservation), recordedAt: new Date().toISOString(),
    }), /saved_work_verified_stop_required/);
    const saved = store.capture(source, 'nested/id', receipt);
    assert.ok(saved.files.some(file => file.kind === 'untracked'));
    assert.ok(saved.indexEntries.some(entry => entry.path === 'staged.txt'), 'staged blob bytes are retained');
    assert.ok(!saved.files.some(file => file.path === 'README.md'), 'clean files outside the allowlist are ignored');
    assert.throws(() => readFileSync(join(sourceRoot, '.git', 'index')), /ENOTDIR/);
    assert.ok(trustedIndexPath(sourceRoot).includes('/worktrees/'));

    const other = binding(manifest, gogo, 'other-run', 'goal-3', 3);
    createLinkedWorktree(repo, manifest, other);
    const otherReceipt = stopped(other, 'attempt-other');
    recordStopped(inventory, other, otherReceipt);
    const otherSaved = store.capture(other, 'nested/id', otherReceipt);
    assert.notEqual(saved.evidenceRef.evidenceId, otherSaved.evidenceRef.evidenceId,
      'the same artifact ID in two runs cannot collide');
    assert.throws(() => store.remove(other, '../nested/id'));

    await assert.rejects(store.restore(source, target, 'nested/id', allowMutation), /simulated_publish_crash/);
    const restarted = new SavedWorkStore(artifacts, gogo, registry, authority);
    await restarted.restore(source, target, 'nested/id', allowMutation);
    assert.equal(git(targetRoot, 'status', '--porcelain=v1'), expected);
    assert.equal(readFileSync(join(targetRoot, 'staged.txt'), 'utf8'), 'staged plus unstaged\n');
    assert.deepEqual(readFileSync(join(targetRoot, 'untracked.bin')), Buffer.from([0, 1, 2, 255]));
    assert.equal(readFileSync(join(targetRoot, 'renamed.txt'), 'utf8'), 'delete\n');
    assert.equal(readFileSync(join(sourceRoot, 'staged.txt'), 'utf8'), 'staged plus unstaged\n',
      'recovery publishes only to the re-granted physical tree');

    const stagedObject = saved.indexEntries.find(entry => entry.path === 'staged.txt');
    assert.ok(stagedObject);
    git(targetRoot, 'reset', '--hard', 'HEAD');
    git(targetRoot, 'clean', '-fd');
    const objectPath = join(repo, '.git', 'objects', stagedObject.oid.slice(0, 2), stagedObject.oid.slice(2));
    rmSync(objectPath, { force: true });
    await restarted.restore(source, target, 'nested/id', allowMutation);
    assert.equal(git(targetRoot, 'show', ':staged.txt'), 'staged version', 'staged bytes survive loss of the source object');
  } finally { rmSync(temporary, { recursive: true, force: true }); }
});

void test('G5 workspace: trusted helper reads conflict stages from a linked worktree', () => {
  const temporary = mkdtempSync(join(tmpdir(), 'g5-conflict-unit-'));
  try {
    const repo = repository(temporary, 'repo');
    git(repo, 'checkout', '-q', '-b', 'side');
    writeFileSync(join(repo, 'conflict.txt'), 'side\n');
    git(repo, 'commit', '-qam', 'side');
    git(repo, 'checkout', '-q', 'main');
    writeFileSync(join(repo, 'conflict.txt'), 'main\n');
    git(repo, 'commit', '-qam', 'main');
    const allocation = join(temporary, 'tenant', 'trees');
    mkdirSync(dirname(allocation), { recursive: true });
    const manifest = entry(gogo, repo, join(temporary, 'tenant'), allocation, 'credential');
    const bound = binding(manifest);
    const root = createLinkedWorktree(repo, manifest, bound);
    assert.notEqual(spawnSync('git', ['merge', 'side'], { cwd: root }).status, 0);
    assert.deepEqual(trustedConflictPaths(root), ['conflict.txt']);
    assert.ok(trustedIndexPath(root).includes('/worktrees/'));
  } finally { rmSync(temporary, { recursive: true, force: true }); }
});
