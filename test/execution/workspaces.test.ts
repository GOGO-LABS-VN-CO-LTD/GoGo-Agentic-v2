import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import {
  chmodSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { ZodError } from 'zod';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { attemptCancellation } from '../../src/execution/internal/attempt-cancellation.ts';
import { ExecutionInventory } from '../../src/execution/internal/inventory.ts';
import { SandboxPublisher } from '../../src/execution/internal/publisher.ts';
import { InventoryStopAuthority, SavedWorkStore } from '../../src/execution/internal/saved-work.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import type { MutationGuard, WorkspaceMutationFence } from '../../src/execution/internal/saved-work.ts';
import { stopEvidence } from '../../src/contracts/execution.ts';
import type { StopResult } from '../../src/contracts/execution.ts';
import { WorkspaceLeaseCoordinator } from '../../src/execution/internal/workspace-leases.ts';
import type { LeaseClaim } from '../../src/execution/internal/workspace-leases.ts';
import { PolicyDenied } from '../../src/persistence/policy.ts';
import { scopeKey, type Sql } from '../../src/persistence/postgres.ts';
import {
  TrustedWorkspaceRegistry, assertCleanWorktree, createLinkedWorktree, inspectRepository, trustedConflictPaths, trustedIndexPath, workspaceEntry, worktreeGitLink,
} from '../../src/execution/internal/worktrees.ts';
import type { WorkspaceBinding, WorkspaceManifestEntry } from '../../src/execution/internal/worktrees.ts';
import { gogo, productB, run as fixtureRun, worker } from '../contracts/fixtures.ts';
import {
  assertPhaseEvidence, assertQualificationDenials, assertQualificationHandoff, phasePins, qualificationEvidenceFiles,
  writeQualificationHandoff,
} from '../integration/qualification-evidence.ts';
import { executionRequest } from './fixtures.ts';

function git(cwd: string, ...argv: string[]): string {
  return execFileSync('git', argv, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function stubGitStdout(t: TestContext, stdout: { ref?: string; oid?: string; index?: string }): string {
  const root = mkdtempSync(join(tmpdir(), 'g5-git-stdout-'));
  const previousPath = process.env.PATH;
  t.after(() => {
    if (previousPath === undefined) delete process.env.PATH;
    else process.env.PATH = previousPath;
    rmSync(root, { recursive: true, force: true });
  });
  writeFileSync(join(root, 'ref'), stdout.ref ?? 'refs/heads/main\n');
  writeFileSync(join(root, 'oid'), stdout.oid ?? `${'a'.repeat(40)}\n`);
  writeFileSync(join(root, 'index'), stdout.index ?? '');
  writeFileSync(join(root, 'git'), `#!/bin/sh
[ "$1" = '-C' ] || exit 2
case "$3 $4" in
  'rev-parse --symbolic-full-name') /bin/cat "$2/ref" ;;
  'rev-parse --path-format=absolute') echo "$2" ;;
  'rev-parse '*) /bin/cat "$2/oid" ;;
  'ls-files -u') [ "$5" = '-z' ] && /bin/cat "$2/index" ;;
  *) exit 2 ;;
esac
`, { mode: 0o700 });
  process.env.PATH = `${root}${delimiter}${previousPath ?? ''}`;
  return root;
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

// Mirrors the slot claim: the issue order is minted once per slot nonce and survives every later write.
let issued = 0;
function recordStopped(inventory: ExecutionInventory, bound: WorkspaceBinding,
  receipt: Extract<StopResult, { outcome: 'verified_stopped' }>, updatedAt = new Date().toISOString()): void {
  inventory.write({ version: 1, slotNonce: receipt.identity.slotNonce, phase: 'stopped', path: bound.path, provider: 'codex',
    tenant: 'a'.repeat(64), request: receipt.identity.invocationId, attemptId: receipt.identity.attemptId,
    invocationId: receipt.identity.invocationId, sessionId: bound.sessionId, hostId: receipt.identity.hostId,
    bootId: receipt.identity.bootId, daemonId: receipt.identity.daemonId,
    containerName: `g5-${receipt.identity.slotNonce}`, containerId: receipt.identity.containerId,
    identity: receipt.identity, stop: receipt, updatedAt,
    exitObserved: { containerId: receipt.identity.containerId, exitCode: 0,
      signals: { requestedSignal: 'TERM', signalDelivery: 'confirmed', killed: false } },
    startDispatched: true, procView: 'b'.repeat(64),
    issue: inventory.read(receipt.identity.slotNonce)?.issue ?? ++issued });
}

const held: MutationGuard = { assertHeld: () => Promise.resolve() };
const allowMutation: WorkspaceMutationFence = { withMutation: (_binding, work) => Promise.resolve(work(held)) };

function workspace(prefix: string) {
  const temporary = mkdtempSync(join(tmpdir(), prefix));
  const repo = repository(temporary, 'repo');
  const allocation = join(temporary, 'tenant', 'trees');
  mkdirSync(dirname(allocation), { recursive: true });
  const manifest = entry(gogo, repo, join(temporary, 'tenant'), allocation, 'credential');
  const registry = new TrustedWorkspaceRegistry([manifest]);
  const inventory = new ExecutionInventory(join(temporary, 'inventory'));
  const authority = new InventoryStopAuthority(inventory);
  const artifacts = join(temporary, 'tenant', 'artifacts');
  const tree = (runId: string, goalId: string, epoch: number) => {
    const bound = binding(manifest, gogo, runId, goalId, epoch);
    return { bound, root: createLinkedWorktree(repo, manifest, bound) };
  };
  const stop = (bound: WorkspaceBinding, attemptId: string) => {
    const receipt = stopped(bound, attemptId);
    recordStopped(inventory, bound, receipt);
    return receipt;
  };
  const leftovers = () => [...readdirSync(allocation).filter(name => name.startsWith('.restore-') || name.startsWith('.backup-')),
    ...readdirSync(artifacts).filter(name => !name.endsWith('.json') || name.endsWith('.restore.json'))
      .filter(name => !name.endsWith('.pack'))];
  return { temporary, repo, manifest, registry, inventory, authority, artifacts, tree, stop, leftovers,
    remove: () => rmSync(temporary, { recursive: true, force: true }) };
}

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

void test('G5 workspace: removal needs the full binding and committed work stays inside the allowlist', () => {
  const fixture = workspace('g5-saved-scope-unit-');
  try {
    const { bound, root } = fixture.tree('source-run', 'goal-1', 1);
    const store = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
    writeFileSync(join(root, 'staged.txt'), 'dirty\n');
    store.capture(bound, 'kept', fixture.stop(bound, 'attempt-1'));
    // G5S2-F-05: the same run with another session or lease epoch does not own the artifact.
    assert.throws(() => store.remove({ ...bound, sessionId: 'other-session' }, 'kept'), /saved_work_binding_mismatch/);
    assert.throws(() => store.remove({ ...bound, leaseEpoch: 9 }, 'kept'), /saved_work_binding_mismatch/);
    assert.equal(store.read(bound, 'kept').artifactId, 'kept', 'a foreign binding removes nothing');
    store.remove(bound, 'kept');
    assert.throws(() => store.read(bound, 'kept'), /ENOENT/);
    assert.deepEqual(readdirSync(fixture.artifacts), [], 'removal leaves no manifest or pack behind');

    // G5S2-F-09: a commit made after base is restored by checkout, so its paths obey the allowlist too.
    git(root, 'checkout', '-q', '--', 'staged.txt');
    writeFileSync(join(root, 'README.md'), 'committed outside the allowlist\n');
    git(root, 'add', 'README.md');
    writeFileSync(join(root, 'README.md'), 'clean outside allowlist\n');
    assert.throws(() => store.capture(bound, 'staged-only', fixture.stop(bound, 'attempt-staged')), /workspace_path_denied/);
    git(root, 'restore', '--worktree', 'README.md');
    git(root, 'commit', '-qam', 'outside');
    assert.throws(() => store.capture(bound, 'outside', fixture.stop(bound, 'attempt-2')), /workspace_path_denied/);
    git(root, 'revert', '--no-edit', 'HEAD');
    assert.throws(() => store.capture(bound, 'reverted', fixture.stop(bound, 'attempt-3')), /workspace_path_denied/,
      'the pack still contains a reverted out-of-scope commit');
    assert.deepEqual(readdirSync(fixture.artifacts), [], 'a denied capture stores nothing');
  } finally { fixture.remove(); }
});

void test('G5 workspace: restore publishes HEAD after a source commit and carries packs and blobs over 1 MiB', async () => {
  const fixture = workspace('g5-saved-head-unit-');
  try {
    const source = fixture.tree('source-run', 'goal-1', 1);
    const target = fixture.tree('target-run', 'goal-2', 2);
    const large = fixture.tree('large-run', 'goal-3', 3);
    const store = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
    // G5S2-F-17 / F-07: the writer committed inside the allowlist before it was stopped, then kept editing.
    writeFileSync(join(source.root, 'mode.txt'), 'committed after base\n');
    git(source.root, 'commit', '-qam', 'work');
    writeFileSync(join(source.root, 'staged.txt'), 'dirty after commit\n');
    const head = git(source.root, 'rev-parse', 'HEAD');
    assert.notEqual(head, source.bound.baseOid);
    const expected = git(source.root, 'status', '--porcelain=v1');
    store.capture(source.bound, 'committed', fixture.stop(source.bound, 'attempt-1'));
    const interrupted = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority, phase => {
      if (phase === 'tree_published') throw new Error('crash_after_move');
    });
    await assert.rejects(interrupted.restore(source.bound, target.bound, 'committed', allowMutation), /crash_after_move/);
    assert.equal(git(target.root, 'rev-parse', 'HEAD'), head, 'published tree already has its own HEAD before retry');
    assert.equal(git(target.root, 'show', ':mode.txt'), 'committed after base');
    await store.restore(source.bound, target.bound, 'committed', allowMutation);
    assert.equal(git(target.root, 'rev-parse', 'HEAD'), head, 'the detached HEAD of the target is published');
    assert.equal(git(target.root, 'status', '--porcelain=v1'), expected);
    assert.equal(readFileSync(join(target.root, 'mode.txt'), 'utf8'), 'committed after base\n');
    assert.equal(readFileSync(join(target.root, 'staged.txt'), 'utf8'), 'dirty after commit\n');
    await store.restore(source.bound, target.bound, 'committed', allowMutation);
    assert.equal(git(target.root, 'status', '--porcelain=v1'), expected, 'a repeated restore is idempotent');

    // G5S2-F-19: neither the object pack nor a staged blob may be limited by a child-process buffer.
    const committed = randomBytes(2 * 1024 * 1024);
    const staged = randomBytes(1024 * 1024 + 4096);
    writeFileSync(join(large.root, 'untracked.bin'), committed);
    git(large.root, 'add', 'untracked.bin');
    git(large.root, 'commit', '-qm', 'large');
    writeFileSync(join(large.root, 'escape.txt'), staged);
    git(large.root, 'add', 'escape.txt');
    const saved = store.capture(large.bound, 'large', fixture.stop(large.bound, 'attempt-large'));
    assert.ok(saved.objectPackSize > 1024 * 1024, 'the pack is larger than the default exec buffer');
    const receiver = fixture.tree('receiver-run', 'goal-4', 4);
    const largeHead = git(large.root, 'rev-parse', 'HEAD');
    const stagedOid = git(large.root, 'rev-parse', ':escape.txt');
    const missing = [largeHead, git(large.root, 'rev-parse', 'HEAD:untracked.bin'), stagedOid];
    git(large.root, 'reset', '--hard', large.bound.baseOid);
    for (const object of missing) {
      rmSync(join(fixture.repo, '.git', 'objects', object.slice(0, 2), object.slice(2)));
      assert.notEqual(spawnSync('git', ['cat-file', '-e', object], { cwd: receiver.root }).status, 0);
    }
    const artifactsBefore = readdirSync(fixture.artifacts).sort();
    await store.restore(large.bound, receiver.bound, 'large', allowMutation);
    assert.deepEqual(readFileSync(join(receiver.root, 'untracked.bin')), committed);
    assert.equal(git(receiver.root, 'rev-parse', ':escape.txt'), stagedOid);
    assert.deepEqual(execFileSync('git', ['show', ':escape.txt'], { cwd: receiver.root, maxBuffer: 8 * 1024 * 1024 }), staged);
    assert.equal(git(receiver.root, 'rev-parse', 'HEAD'), largeHead);
    assert.deepEqual(readdirSync(fixture.artifacts).sort(), artifactsBefore);
  } finally { fixture.remove(); }
});

void test('G5 workspace: restore streams a missing large staged blob under a Git allocation limit', async () => {
  const fixture = workspace('g5-saved-blob-unit-');
  try {
    const source = fixture.tree('source-run', 'goal-1', 1);
    const receiver = fixture.tree('receiver-run', 'goal-2', 2);
    const store = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
    const staged = randomBytes(1024 * 1024 + 4096);
    writeFileSync(join(source.root, 'staged.txt'), staged);
    git(source.root, 'add', 'staged.txt');
    const oid = git(source.root, 'rev-parse', ':staged.txt');
    store.capture(source.bound, 'large', fixture.stop(source.bound, 'attempt-large'));
    rmSync(join(fixture.repo, '.git', 'objects', oid.slice(0, 2), oid.slice(2)));
    assert.equal(spawnSync('git', ['cat-file', '-e', oid], { cwd: receiver.root }).status, 1);
    const artifactsBefore = readdirSync(fixture.artifacts).sort();

    // Permit a blob-sized readback but cap the extra buffer growth of hash-object --stdin.
    git(fixture.repo, 'config', 'core.bigFileThreshold', '1m');
    const previousLimit = process.env.GIT_ALLOC_LIMIT;
    process.env.GIT_ALLOC_LIMIT = '1100000';
    try {
      await store.restore(source.bound, receiver.bound, 'large', allowMutation);
    } finally {
      if (previousLimit === undefined) delete process.env.GIT_ALLOC_LIMIT;
      else process.env.GIT_ALLOC_LIMIT = previousLimit;
    }
    assert.equal(git(receiver.root, 'rev-parse', ':staged.txt'), oid);
    assert.deepEqual(execFileSync('git', ['show', ':staged.txt'], { cwd: receiver.root, maxBuffer: 2 * 1024 * 1024 }), staged);
    assert.deepEqual(readdirSync(fixture.artifacts).sort(), artifactsBefore);
  } finally { fixture.remove(); }
});

void test('G5 workspace: publish re-takes the fence and survives a crash during checkpoint cleanup', async () => {
  const fixture = workspace('g5-saved-fence-unit-');
  try {
    const source = fixture.tree('source-run', 'goal-1', 1);
    const target = fixture.tree('target-run', 'goal-2', 2);
    writeFileSync(join(source.root, 'staged.txt'), 'saved bytes\n');
    git(source.root, 'add', 'staged.txt');
    const expected = git(source.root, 'status', '--porcelain=v1');
    const receipt = fixture.stop(source.bound, 'attempt-1');
    const markers = () => readdirSync(fixture.artifacts).filter(name => name.endsWith('.restore.json'));
    // G5S2-F-15 / F-01: the lease lapses after staging was built. Nothing may reach the target.
    {
      let lost = false;
      const guard: MutationGuard = { assertHeld: () => lost ? Promise.reject(new Error('lease_expired')) : Promise.resolve() };
      const fence: WorkspaceMutationFence = { withMutation: (_binding, work) => Promise.resolve(work(guard)) };
      const store = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority,
        undefined, () => { lost = true; return Promise.resolve(); });
      store.capture(source.bound, 'fenced', receipt);
      const beforeBytes = readFileSync(join(target.root, 'staged.txt'));
      const beforeIndex = readFileSync(trustedIndexPath(target.root));
      await assert.rejects(store.restore(source.bound, target.bound, 'fenced', fence), /lease_expired/);
      assert.deepEqual(readFileSync(join(target.root, 'staged.txt')), beforeBytes, 'target bytes are the original');
      assert.deepEqual(readFileSync(trustedIndexPath(target.root)), beforeIndex, 'target index is the original');
      assert.equal(git(target.root, 'status', '--porcelain=v1'), '');
      assert.deepEqual(fixture.leftovers(), [], 'staging leaves no backup or marker');
    }

    // G5S2-F-18 / F-07: the process dies while cleaning up after a verified publish.
    const recording = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority, phase => {
      if (phase === 'backup_removed') throw new Error('cleanup_interrupted');
    });
    await assert.rejects(recording.restore(source.bound, target.bound, 'fenced', allowMutation), /cleanup_interrupted/);
    assert.equal(git(target.root, 'status', '--porcelain=v1'), expected);
    assert.equal(markers().length, 1, 'the durable completion record survives cleanup interruption');
    const restarted = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
    await restarted.restore(source.bound, target.bound, 'fenced', allowMutation);
    assert.equal(git(target.root, 'status', '--porcelain=v1'), expected);
    assert.equal(git(target.root, 'show', ':staged.txt'), 'saved bytes');
    assert.deepEqual(fixture.leftovers(), [], 'the retry finishes cleanup');
  } finally { fixture.remove(); }
});

for (const record of ['manifest', 'publication marker'] as const) {
  void test(`GAP 199: restore rejects a malformed ${record} before publishing the target`, async () => {
    const fixture = workspace('g5-saved-malformed-');
    try {
      const source = fixture.tree('source-run', 'goal-1', 1);
      const target = fixture.tree('target-run', 'goal-2', 2);
      writeFileSync(join(source.root, 'staged.txt'), 'saved bytes\n');
      git(source.root, 'add', 'staged.txt');
      const store = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority, phase => {
        if (phase === 'prepared') throw new Error('publish_interrupted');
      });
      store.capture(source.bound, 'saved', fixture.stop(source.bound, 'attempt-1'));
      const indexBefore = readFileSync(trustedIndexPath(target.root));
      const bytesBefore = readFileSync(join(target.root, 'staged.txt'));
      if (record === 'publication marker') {
        await assert.rejects(store.restore(source.bound, target.bound, 'saved', allowMutation), /publish_interrupted/);
      }
      const files = readdirSync(fixture.artifacts).filter(name => name.endsWith('.json')
        && name.endsWith('.restore.json') === (record === 'publication marker'));
      assert.equal(files.length, 1);
      const filename = join(fixture.artifacts, files[0]!);
      const original = readFileSync(filename, 'utf8');
      writeFileSync(filename, JSON.stringify({ ...(JSON.parse(original) as Record<string, unknown>), version: 2 }));

      const restarted = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
      await assert.rejects(restarted.restore(source.bound, target.bound, 'saved', allowMutation), ZodError);
      assert.deepEqual(readFileSync(join(target.root, 'staged.txt')), bytesBefore);
      assert.deepEqual(readFileSync(trustedIndexPath(target.root)), indexBefore);
      assert.equal(git(target.root, 'status', '--porcelain=v1'), '');

      writeFileSync(filename, original);
      await restarted.restore(source.bound, target.bound, 'saved', allowMutation);
      assert.equal(git(target.root, 'show', ':staged.txt'), 'saved bytes');
      assert.deepEqual(fixture.leftovers(), []);
    } finally { fixture.remove(); }
  });
}

void test('G5 workspace: the attempt issued last is current and an artifact is bound to its receipt', async () => {
  const fixture = workspace('g5-saved-attempt-unit-');
  try {
    const source = fixture.tree('source-run', 'goal-1', 1);
    const target = fixture.tree('target-run', 'goal-2', 2);
    const store = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
    writeFileSync(join(source.root, 'staged.txt'), 'attempt a\n');
    const a = fixture.stop(source.bound, 'attempt-a');
    const saved = store.capture(source.bound, 'work', a);
    assert.equal(saved.stop.outcome === 'verified_stopped' && saved.stop.identity.slotNonce, a.identity.slotNonce);
    store.assertEvidence(source.bound, saved.evidenceRef, a);
    // G5S2-F-16: B is issued, then the lifecycle rewrites A's record when it marks the released slot.
    const b = fixture.stop(source.bound, 'attempt-b');
    recordStopped(fixture.inventory, source.bound, a, new Date(Date.now() + 60_000).toISOString());
    assert.throws(() => fixture.authority.assertCurrent(source.bound, a), /foreign_stop_receipt/, 'late receipt A');
    fixture.authority.assertCurrent(source.bound, b);
    assert.throws(() => store.capture(source.bound, 'late', a), /foreign_stop_receipt/);
    assert.throws(() => store.assertEvidence(source.bound, saved.evidenceRef, b), /foreign_saved_work_evidence/,
      'receipt B does not vouch for the artifact captured under receipt A');
    await assert.rejects(store.restore(source.bound, target.bound, 'work', allowMutation), /foreign_stop_receipt/,
      'an artifact of a superseded attempt is not restored');
    const current = store.capture(source.bound, 'work', b);
    assert.notEqual(current.artifactDigest, saved.artifactDigest, 'the receipt is part of the artifact identity');
    store.assertEvidence(source.bound, current.evidenceRef, b);
    await store.restore(source.bound, target.bound, 'work', allowMutation);
    assert.equal(readFileSync(join(target.root, 'staged.txt'), 'utf8'), 'attempt a\n');

    // A record that carries no issue order cannot name the current attempt: fail closed.
    const legacy = stopped(source.bound, 'attempt-legacy');
    const unordered = fixture.inventory.read(b.identity.slotNonce)!;
    assert.throws(() => fixture.inventory.write({ ...unordered, issue: unordered.issue! + 100 }), /attempt_issue_immutable/);
    delete unordered.issue;
    fixture.inventory.write({ ...unordered, slotNonce: legacy.identity.slotNonce, attemptId: 'attempt-legacy',
      containerName: `g5-${legacy.identity.slotNonce}`, identity: legacy.identity, stop: legacy });
    assert.throws(() => fixture.authority.assertCurrent(source.bound, b), /attempt_order_unavailable/);
  } finally { fixture.remove(); }
});

void test('G5 denied diff leaves only replayable stop evidence', t => {
  const fixture = workspace('g5-denied-diff-');
  t.after(fixture.remove);
  const { bound, root } = fixture.tree('source-run', 'goal-1', 1);
  const stop = fixture.stop(bound, 'attempt-denied');
  writeFileSync(join(root, 'README.md'), 'out-of-grant bytes');
  const store = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
  const denied = store.captureForExecution(bound, stop.identity.attemptId, stop);
  assert.ok('status' in denied);
  assert.deepEqual({ status: denied.status, reason: denied.reason }, { status: 'denied', reason: 'workspace_path_denied' });
  store.assertEvidence(bound, denied.evidenceRef, stop);
  assert.throws(() => store.read(bound, stop.identity.attemptId), /ENOENT/);
  const [filename] = readdirSync(fixture.artifacts);
  assert.equal(readdirSync(fixture.artifacts).length, 1);
  assert.doesNotMatch(readFileSync(join(fixture.artifacts, filename!), 'utf8'), /README\.md|out-of-grant bytes/);
  git(root, 'restore', 'README.md');
  const restarted = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
  assert.deepEqual(restarted.captureForExecution(bound, stop.identity.attemptId, stop), denied);
  assert.throws(() => restarted.assertEvidence(bound, denied.evidenceRef, fixture.stop(bound, 'different-attempt')),
    /foreign_saved_work_evidence/);
});

void test('G5 prepared-only publish recovers after rollback and expiry', async t => {
  const fixture = workspace('g5-prepared-only-');
  t.after(fixture.remove);
  const { bound, root } = fixture.tree('source-run', 'goal-1', 1);
  const stop = fixture.stop(bound, 'attempt-prepared');
  writeFileSync(join(root, 'staged.txt'), 'approved bytes');
  const store = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
  store.capture(bound, stop.identity.attemptId, stop);
  const ledgerPath = join(fixture.temporary, 'publish.sqlite');
  let expired = false;
  let released = false;
  let readbackAvailable = false;
  let loseReleaseResponse = true;
  const readback: string[] = [];
  const connect = () => Promise.resolve({
    readRef: () => { readback.push('ref'); return Promise.resolve(null); },
    findPulls: () => {
      readback.push('pull');
      return readbackAvailable ? Promise.resolve([]) : Promise.reject(new Error('readback_unavailable'));
    },
    push: () => assert.fail('unexpected push'),
    createPull: () => assert.fail('unexpected PR'),
  });
  const sql: Sql = { query: statement => {
    if (statement.includes('FROM v2.goal_heads')) return Promise.resolve({ rowCount: 1, rows: [] });
    if (statement.includes('FOR UPDATE')) return Promise.resolve({ rowCount: Number(expired || released), rows: [] });
    if (statement.includes('SELECT body, lease_id')) return Promise.resolve({ rowCount: 0, rows: [] });
    if (statement.includes('INSERT INTO v2.action_intents')) return Promise.resolve({ rowCount: 1, rows: [] });
    if (statement.includes('INSERT INTO v2.delivery_attempts')) return Promise.reject(new Error('delivery_transaction_rolled_back'));
    return assert.fail(statement);
  } };
  const input = {
    binding: bound, store, attemptId: stop.identity.attemptId,
    write: { key: 'change-1', file: 'staged.txt', baseSha: bound.baseOid, baseRef: bound.canonicalRef },
    target: { repositoryId: 1, installationId: 1, owner: 'fixture', repo: 'sandbox' },
    assertApproval: () => Promise.resolve(),
    runSql: <T>(work: (sql: Sql) => Promise<T>) => work(sql),
    leases: {
      withMutation: async <T>(_binding: WorkspaceBinding, work: (guard: MutationGuard, transaction: Sql) => T | Promise<T>) => {
        if (expired) throw new Error('lease_expired');
        return work(held, sql);
      },
      recordStop: (_binding: WorkspaceBinding, evidence: StopResult, ref?: ReturnType<SavedWorkStore['capture']>['evidenceRef'] | (() => ReturnType<SavedWorkStore['capture']>['evidenceRef'])) => {
        assert.deepEqual(readback.slice(-2), ['ref', 'pull']);
        assert.deepEqual(evidence, stop);
        assert.ok(typeof ref === 'function');
        const denialEvidence = ref();
        assert.equal(store.readDiffDenial(bound, stop.identity.attemptId)?.reason, 'execution_attempt_finished');
        store.assertEvidence(bound, denialEvidence, stop);
        released = true;
        if (loseReleaseResponse) {
          loseReleaseResponse = false;
          return Promise.reject(new Error('release_response_lost'));
        }
        return Promise.resolve('released' as const);
      },
    },
  };
  const publisher = new SandboxPublisher(ledgerPath, connect);
  await assert.rejects(publisher.publish({ ...input, stopped: { root, receipt: stop } }), /delivery_transaction_rolled_back/);
  assert.equal(publisher.hasDispatchEvidence(input.write, input.target, bound, input.attemptId), false);
  expired = true;
  await assert.rejects(publisher.publish(input), /readback_unavailable/);
  assert.equal(released, false);
  readbackAvailable = true;
  await assert.rejects(publisher.publish(input), /release_response_lost/);
  const finished = { status: 'blocked', reason: 'execution_attempt_finished' };
  assert.deepEqual(await publisher.publish(input), finished);
  assert.equal(released, true);
  const restarted = new SandboxPublisher(ledgerPath, () => assert.fail('terminal retry read remote'));
  assert.deepEqual(await restarted.publish(input), finished);
});

function publishReplayFixture(t: TestContext, logicalPublish = false, epoch = 1) {
  const fixture = workspace('g5-publish-replay-');
  t.after(fixture.remove);
  const { bound, root } = fixture.tree('source-run', 'goal-1', epoch);
  const stop = fixture.stop(bound, epoch === 1 ? 'attempt-publish' : `attempt-publish-${epoch}`);
  writeFileSync(join(root, 'staged.txt'), 'approved bytes');
  const store = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
  const ledger = join(fixture.temporary, 'publish.sqlite');
  const write = { key: 'change-1', file: 'staged.txt', baseSha: bound.baseOid, baseRef: bound.canonicalRef };
  const target = { repositoryId: 1, installationId: 1, owner: 'fixture', repo: 'sandbox' };
  const attemptId = stop.identity.attemptId;
  const request = executionRequest({ path: bound.path, write, attemptId,
    sessionId: bound.sessionId, leaseId: bound.leaseId, leaseEpoch: bound.leaseEpoch });
  const cancellation = attemptCancellation(request, target, bound);
  const verificationKeys = new Set<string>();
  const state = { expired: false, confirmed: undefined as string | undefined,
    pushes: 0, pulls: 0, fenceEntries: 0, pushReadback: false, verificationExpiredAtDispatch: undefined as 'push' | 'pull' | undefined };
  let delivery: Record<string, unknown> | undefined;
  let cancellationRow: Record<string, unknown> | undefined;
  let dispatched = false;
  const sql: Sql = { query(statement, args) {
    const result = (rows: Record<string, unknown>[] = [], rowCount = rows.length) => Promise.resolve({ rows, rowCount });
    if (statement.includes("to_regclass('v2.g5_logical_publish_effects')")) return result([{ ready: true }]);
    if (statement.includes('FROM v2.scheduler_claim_successions') || statement.includes('FROM v2.g5_publish_quarantines')) return result();
    if (statement.includes('v2.write_g5_publish_effect')) {
      if (args?.[18] === true && state.verificationExpiredAtDispatch === args[13]) {
        return Promise.reject(Object.assign(new Error('g5_publish_verification_required'), { code: '42501' }));
      }
      if (args?.[18] === true) dispatched = true;
      return result([{ written: true }]);
    }
    if (statement.includes('FROM v2.g5_publish_push_readbacks')) return result([], Number(state.pushReadback));
    if (statement.includes('v2.g5_publish_verified')) {
      return result([{ verified: verificationKeys.has(JSON.stringify(args)) }]);
    }
    if (statement.includes('FROM v2.g5_attempt_cancellations')) {
      return result(cancellationRow ? [cancellationRow] : []);
    }
    if (statement.includes('INSERT INTO v2.g5_attempt_cancellations')) {
      cancellationRow = { disposition: args?.[12], command_id: args?.[11], claim_request_id: args?.[10] };
      return result([cancellationRow]);
    }
    if (statement.includes('SELECT r.status, a.g5_publish_fenced')) {
      assert.equal(args?.[9], canonicalDigest({ write, target, binding: bound, attemptId }));
      return result(delivery ? [{ status: state.confirmed ? 'confirmed' : null, g5_publish_fenced: true, dispatched }] : []);
    }
    if (statement.includes('SELECT body, lease_id')) return result(delivery ? [delivery] : []);
    if (statement.includes('INSERT INTO v2.delivery_attempts')) {
      delivery = { body: args?.[7], lease_id: args?.[8], lease_epoch: args?.[9], g5_publish_fenced: args?.[10] };
      return result([], 1);
    }
    if (statement.includes('INSERT INTO v2.effect_receipts')) {
      assert.equal(args?.[8], 'confirmed');
      state.confirmed ??= String(args?.[7]);
      return result([], 1);
    }
    if (statement.includes('SELECT evidence_digest FROM v2.effect_receipts')) {
      assert.equal(args?.[7], 'confirmed');
      return result(state.confirmed ? [{ evidence_digest: state.confirmed }] : []);
    }
    if (statement.includes('INSERT INTO v2.g5_publish_dispatches')) {
      if (dispatched) return result();
      dispatched = true;
      return result([], 1);
    }
    if (statement.includes('FROM v2.g5_publish_dispatches')) return result([], Number(dispatched));
    if (statement.includes("state='released' OR expires_at")) return result([], Number(state.expired));
    if (statement.includes('FROM v2.goal_heads') || statement.includes('FROM v2.leases')
        || statement.includes('INSERT INTO v2.action_intents')) {
      return result([], 1);
    }
    return assert.fail(statement);
  } };
  const input = {
    write, target, binding: bound, attemptId, store, cancellation,
    ...(logicalPublish && { logical: { request, runId: 'goal-workspace', approvedInputDigest: request.planDigest,
      approvalPolicyVersion: 'fixture-policy' } }),
    runSql: <T>(work: (connection: Sql) => Promise<T>) => work(sql),
    assertApproval: () => Promise.resolve(),
    leases: {
      withMutation: async <T>(_binding: WorkspaceBinding, work: (guard: MutationGuard, transaction: Sql) => T | Promise<T>) => {
        state.fenceEntries++;
        if (state.expired) throw new Error('lease_expired');
        return work(held, sql);
      },
      recordStop: () => Promise.resolve('released' as const),
    },
  };
  return { ledger, state, input, artifacts: fixture.artifacts, initial: { ...input, stopped: { root, receipt: stop } },
    hasDispatch: () => dispatched, verificationKeys, request, root };
}

void test('#504 offline qualification reads the real publisher preparation', async t => {
  const previous = publishReplayFixture(t, true);
  const { ledger, input, initial, root, artifacts } = publishReplayFixture(t, true, 2);
  const publisher = new SandboxPublisher(ledger, () => Promise.resolve({
    readRef: ref => Promise.resolve(ref === input.write.baseRef ? input.write.baseSha : null),
    findPulls: () => Promise.resolve([]),
    push: () => assert.fail('unexpected push'),
    createPull: () => assert.fail('unexpected PR'),
  }));
  const logicalRunId = input.logical!.runId;
  const bytes = Buffer.from(logicalRunId + '\n');
  assert.equal(previous.input.logical!.runId, logicalRunId);
  writeFileSync(join(previous.root, previous.input.write.file), bytes);
  const previousManifest = previous.input.store.captureForExecution(previous.input.binding, previous.input.attemptId,
    previous.initial.stopped.receipt);
  assert.ok('files' in previousManifest);
  const previousFile = join(previous.artifacts, previousManifest.evidenceRef.evidenceId.slice('saved-work:'.length) + '.json');
  writeFileSync(join(root, input.write.file), bytes);
  assert.deepEqual(await publisher.publish(initial), { status: 'blocked', reason: 'g5_publish_verification_required' });
  const db = new DatabaseSync(ledger, { readOnly: true });
  let sha: string;
  try {
    sha = String(db.prepare("SELECT json_extract(prepared,'$.sha') AS sha FROM g5_publish").get()?.sha);
  } finally { db.close(); }
  assert.equal(git(root, 'show', '-s', '--format=%P', sha), input.write.baseSha);
  assert.deepEqual(execFileSync('git', ['-C', root, 'cat-file', 'blob', `${sha}:${input.write.file}`]), bytes);
  const directory = dirname(ledger);
  const sourceSha = git(process.cwd(), 'rev-parse', 'HEAD');
  const expected = phasePins({ sourceSha, release: 'gogo-agentic-v2:' + sourceSha, scenarioId: 'g5-p06-p07',
    qualificationRunId: randomUUID(), logicalRunId, scopeDigest: canonicalDigest(gogo), environment: 'offline', schemaVersion: 1, contractVersion: 1,
    fixtureProvenance: 'g5-workspace-fixture', evidenceClass: 'synthetic' }, input.write.file);
  const manifest = input.store.read(input.binding, input.attemptId);
  input.store.assertEvidence(input.binding, manifest.evidenceRef, initial.stopped.receipt);
  const manifestFile = join(artifacts, manifest.evidenceRef.evidenceId.slice('saved-work:'.length) + '.json');
  writeQualificationHandoff(directory, expected, { root, commit: sha, manifestFile, approved: input.write, expectedBytes: bytes });
  const { saved, prepared } = assertQualificationHandoff(directory, expected);
  assertQualificationDenials(directory, expected);
  assert.deepEqual(previousManifest.files, manifest.files);
  assert.notDeepEqual(previousManifest.binding, manifest.binding);
  assert.notEqual(previousManifest.stop.identity.attemptId, manifest.stop.identity.attemptId);
  const savedManifest = join(directory, 'saved-manifest.json');
  const savedManifestBytes = readFileSync(savedManifest);
  try {
    writeFileSync(savedManifest, readFileSync(previousFile));
    assert.throws(() => assertQualificationHandoff(directory, expected), /qualification saved manifest digest mismatch/u);
  } finally { writeFileSync(savedManifest, savedManifestBytes); }
  assert.deepEqual(assertQualificationHandoff(directory, expected), { saved, prepared });
  const missingDigest: Partial<typeof saved> = { ...saved };
  delete missingDigest.outputDigest;
  const missingManifestDigest = { ...saved, savedManifestDigest: undefined };
  for (const invalid of [missingDigest, missingManifestDigest, { ...saved, extra: true }, { ...saved, evidenceClass: 'live' },
    { ...saved, sourceSha: '0'.repeat(40) }, { ...saved, release: 'previous' }, { ...saved, contractVersion: 2 },
    { ...saved, environment: 'other' }, { ...saved, logicalRunId: 'other' }, { ...saved, scenarioId: 'other' },
    { ...saved, scopeDigest: '0'.repeat(64) }, { ...saved, fixtureProvenance: 'g5-builder-github-fixtures' },
    { ...saved, phaseId: 'P07' }]) {
    assert.throws(() => assertPhaseEvidence(invalid, expected.P06, directory));
  }
  const blob = join(directory, 'prepared-blob');
  const missing = join(directory, 'missing-blob');
  renameSync(blob, missing);
  try {
    assert.throws(() => assertPhaseEvidence(prepared, expected.P07, directory), { code: 'ENOENT' });
  } finally { renameSync(missing, blob); }
  t.diagnostic(JSON.stringify({ commit: sha, baseSha: input.write.baseSha, records: { saved, prepared },
    artifactsBase64: qualificationEvidenceFiles(directory) }));
});

void test('#383 G5 publisher waits for receipts for the prepared head and bound execution', async t => {
  const { ledger, state, input, initial, verificationKeys, request, root } = publishReplayFixture(t, true);
  let branch: string | null = null;
  const publisher = new SandboxPublisher(ledger, () => Promise.resolve({
    readRef: ref => Promise.resolve(ref === input.write.baseRef ? input.write.baseSha : branch),
    findPulls: () => Promise.resolve(state.pulls ? [{ number: 1, url: 'https://example.invalid/pull/1', sha: branch! }] : []),
    push: (_root, _ref, _old, sha) => { state.pushes++; branch = sha; return Promise.resolve(); },
    createPull: () => { state.pulls++; return Promise.resolve(); },
  }));
  const blocked = { status: 'blocked', reason: 'g5_publish_verification_required' };
  assert.deepEqual(await publisher.publish(initial), blocked, JSON.stringify({ pushes: state.pushes, pulls: state.pulls }));
  const db = new DatabaseSync(ledger, { readOnly: true });
  const sha = String(db.prepare("SELECT json_extract(prepared,'$.sha') AS sha FROM g5_publish").get()?.sha);
  db.close();
  assert.equal(git(root, 'show', '-s', '--format=%P', sha), input.write.baseSha);
  const { scope, goalId, planId, taskId, executionRunId } = input.binding.path;
  const verify = (runId: string, revision: string) => {
    verificationKeys.add(JSON.stringify([scopeKey(scope), goalId, planId, taskId, runId, request.planDigest, revision]));
  };
  verify('other-execution', sha);
  assert.deepEqual(await publisher.publish(input), blocked);
  verify(executionRunId, input.write.baseSha);
  assert.deepEqual(await publisher.publish(input), blocked);
  assert.deepEqual([state.pushes, state.pulls], [0, 0]);
  verify(executionRunId, sha);
  state.verificationExpiredAtDispatch = 'push';
  assert.deepEqual(await publisher.publish(input), blocked);
  assert.deepEqual([state.pushes, state.pulls], [0, 0]);
  state.verificationExpiredAtDispatch = 'pull';
  assert.deepEqual(await publisher.publish(input), blocked);
  assert.deepEqual([state.pushes, state.pulls], [1, 0]);
  state.verificationExpiredAtDispatch = undefined;
  state.pushReadback = true;
  assert.partialDeepStrictEqual(await publisher.publish(input), { status: 'published', sha });
  assert.deepEqual([state.pushes, state.pulls], [1, 1]);
});

void test('#415 G5 conflicting intent on a prepared logical key leaves dispatch and I/O untouched', async t => {
  const { ledger, state, input, initial, hasDispatch } = publishReplayFixture(t);
  const readLocal = () => {
    const db = new DatabaseSync(ledger, { readOnly: true });
    try {
      return db.prepare('SELECT * FROM g5_publish').all();
    } finally { db.close(); }
  };
  let connections = 0;
  const publisher = new SandboxPublisher(ledger, () => {
    connections++;
    return Promise.reject(new Error('fixture_remote_unavailable'));
  });

  await assert.rejects(publisher.publish(initial), /fixture_remote_unavailable/u);
  const prepared = readLocal();
  assert.equal(prepared.length, 1);
  assert.partialDeepStrictEqual({ ...prepared[0] }, { push_dispatched: 0, pull_dispatched: 0, receipt: null });
  await assert.rejects(publisher.publish({ ...input, write: { ...input.write, file: 'different.txt' } }),
    /publish_key_conflict/u);
  assert.deepEqual(readLocal(), prepared);
  assert.equal(hasDispatch(), false);
  assert.deepEqual([connections, state.pushes, state.pulls], [1, 0, 0]);
});

void test('G5 F-01 replay of an unobserved push skips the expired mutation fence', async t => {
  const { ledger, state, input, initial } = publishReplayFixture(t);
  const connect = () => Promise.resolve({
    readRef: (ref: string) => Promise.resolve(ref === input.write.baseRef ? input.write.baseSha : null),
    findPulls: () => Promise.resolve([]),
    push: () => { state.pushes++; return Promise.reject(new Error('push_response_lost')); },
    createPull: () => assert.fail('PR without an observed branch'),
  });
  const recovery = { status: 'blocked', reason: 'publish_recovery_required' };
  assert.deepEqual(await new SandboxPublisher(ledger, connect).publish(initial), recovery);
  state.expired = true;
  const fenceEntries = state.fenceEntries;
  assert.deepEqual(await new SandboxPublisher(ledger, connect).publish(input), recovery);
  assert.equal(state.fenceEntries, fenceEntries);
  assert.equal(state.pushes, 1);
  assert.equal(state.confirmed, undefined);
});

void test('G5 replay of a missing previously observed branch retains pull lease expiry', async t => {
  const { ledger, state, input, initial } = publishReplayFixture(t);
  let branch: string | null = null;
  const connect = () => Promise.resolve({
    readRef: (ref: string) => Promise.resolve(ref === input.write.baseRef ? input.write.baseSha : branch),
    findPulls: () => Promise.resolve([]),
    push: (_root: string, _ref: string, _old: null, sha: string) => {
      state.pushes++;
      branch = sha;
      state.expired = true;
      return Promise.resolve();
    },
    createPull: () => assert.fail('pull after expiry'),
  });
  await assert.rejects(new SandboxPublisher(ledger, connect).publish(initial), /lease_expired/);
  branch = null;
  await assert.rejects(new SandboxPublisher(ledger, connect).publish(input), /lease_expired/);
  assert.equal(state.pushes, 1);
  assert.equal(state.confirmed, undefined);
});

for (const expiry of ['lease', 'approval'] as const) {
  void test(`G5 rechecks ${expiry} after pull readback before confirming live dispatch`, async t => {
    const { ledger, state, input, initial } = publishReplayFixture(t);
    let branch: string | null = null;
    const pull = { number: 1, url: 'https://github.com/fixture/sandbox/pull/1' };
    const connect = () => Promise.resolve({
      readRef: (ref: string) => Promise.resolve(ref === input.write.baseRef ? input.write.baseSha : branch),
      findPulls: () => Promise.resolve(branch && state.pulls ? [{ ...pull, sha: branch }] : []),
      push: (_root: string, _ref: string, _old: null, sha: string) => {
        state.pushes++;
        branch = sha;
        return Promise.resolve();
      },
      createPull: () => { state.pulls++; state.expired = expiry === 'lease'; return Promise.resolve(); },
    });
    const assertApproval = () => expiry === 'approval' && state.pulls
      ? Promise.reject(new PolicyDenied('fixture-denial')) : Promise.resolve();
    await assert.rejects(new SandboxPublisher(ledger, connect).publish({ ...initial, assertApproval }),
      expiry === 'lease' ? /lease_expired/ : PolicyDenied);
    assert.equal(state.confirmed, undefined);
    assert.deepEqual(await new SandboxPublisher(ledger, connect).publish({ ...input, assertApproval }), {
      status: 'published', ...pull, sha: branch,
    });
    assert.deepEqual([state.pushes, state.pulls], [1, 1]);
  });
}

for (const visible of [true, false]) {
  void test(`G5 worker reconciles revoke during pull with PR visible=${visible}`, async t => {
    const { ledger, state, initial } = publishReplayFixture(t);
    let branch: string | null = null;
    let revoked = false;
    let reconciliationReads = 0;
    const pull = { number: 1, url: 'https://github.com/fixture/sandbox/pull/1' };
    const publisher = new SandboxPublisher(ledger, () => Promise.resolve({
      readRef: (ref: string) => Promise.resolve(ref === initial.write.baseRef ? initial.write.baseSha : branch),
      findPulls: () => {
        if (revoked) reconciliationReads++;
        return Promise.resolve(state.pulls && branch && (!revoked || visible) ? [{ ...pull, sha: branch }] : []);
      },
      push: (_root, _ref, _old, sha) => { state.pushes++; branch = sha; return Promise.resolve(); },
      createPull: () => { state.pulls++; return Promise.resolve(); },
    }));
    const assertApproval = () => {
      if (!state.pulls) return Promise.resolve();
      revoked = true;
      return Promise.reject(new PolicyDenied('fixture-denial'));
    };
    const result = await publisher.publish({ ...initial, assertApproval }, 'reconcile');
    assert.deepEqual(result, visible ? { status: 'published', ...pull, sha: branch }
      : { status: 'blocked', reason: 'publish_recovery_required' });
    assert.equal(state.confirmed, visible ? canonicalDigest(result) : undefined);
    assert.deepEqual([state.pushes, state.pulls, reconciliationReads], [1, 1, 1]);
  });
}

void test('G5 F-02 Owner and worker replay a confirmed cancelled publish with GitHub offline', async t => {
  const { ledger, state, input, initial } = publishReplayFixture(t);
  let branch: string | null = null;
  const pull = { number: 1, url: 'https://github.com/fixture/sandbox/pull/1' };
  const cancel = () => input.runSql(sql => input.cancellation.record(sql, 'claim-1', 'cancel-1',
    { grantId: 'grant-1', revision: 1, revokeEpoch: 0 }));
  let initialDisposition: string | undefined;
  const connect = () => Promise.resolve({
    readRef: (ref: string) => Promise.resolve(ref === input.write.baseRef ? input.write.baseSha : branch),
    findPulls: () => Promise.resolve(branch && state.pulls ? [{ ...pull, sha: branch }] : []),
    push: (_root: string, _ref: string, _old: null, sha: string) => {
      state.pushes++;
      branch = sha;
      return Promise.resolve();
    },
    createPull: async () => { state.pulls++; initialDisposition = (await cancel()).status; },
  });
  const result = await new SandboxPublisher(ledger, connect).publish(initial);
  assert.equal(initialDisposition, 'publish_recovery_required');
  assert.ok(branch);
  assert.deepEqual(result, { status: 'published', ...pull, sha: branch });
  assert.equal(state.confirmed, canonicalDigest(result));

  let remoteCalls = 0;
  const restarted = new SandboxPublisher(ledger, () => {
    remoteCalls++;
    return Promise.reject(new Error('github_publish_timeout'));
  });
  state.expired = true;
  assert.equal((await cancel()).status, 'published');
  assert.deepEqual(await restarted.publish(input), result);
  assert.equal(remoteCalls, 0);
  assert.deepEqual([state.pushes, state.pulls], [1, 1]);

  state.confirmed = canonicalDigest({ different: 'receipt' });
  await assert.rejects(restarted.publish(input), /publish_readback_conflict/);
  await assert.rejects(restarted.publish({ ...input, binding: { ...input.binding, leaseEpoch: 2 } }), /publish_key_conflict/);
  assert.equal(remoteCalls, 0);
});

void test('G5 workspace: the slot claim mints an immutable issue order for each attempt', () => {
  const temporary = mkdtempSync(join(tmpdir(), 'g5-issue-unit-'));
  try {
    const slots = new ProviderSlots(join(temporary, 'slots.sqlite'));
    const tenant = 'a'.repeat(64);
    const issues: number[] = [];
    for (const [index, provider] of (['codex', 'claude'] as const).entries()) {
      assert.ok(slots.claim(provider, tenant, `request-${index}`, randomUUID(),
        { scopeId: 'scope', attemptId: `attempt-${index}`, writeIntent: issue => { issues.push(issue); } }));
    }
    slots.close();
    assert.equal(issues.length, 2);
    assert.ok(Number.isSafeInteger(issues[0]) && issues[0]! >= 1 && issues[1]! > issues[0]!, 'issue order strictly increases');
  } finally { rmSync(temporary, { recursive: true, force: true }); }
});

void test('G5 workspace: inspectRepository rejects malformed Git ref stdout', t => {
  const root = stubGitStdout(t, { ref: 'main\n' });
  assert.throws(() => inspectRepository(root, 'main'), ZodError);
});

void test('G5 workspace: inspectRepository rejects malformed Git OID stdout', t => {
  const root = stubGitStdout(t, { oid: 'not-an-oid\n' });
  assert.throws(() => inspectRepository(root, 'main'), ZodError);
});

const conflictIndexRow = `100644 ${'a'.repeat(40)} 1\tconflict.txt\0`;
for (const [name, row] of [
  ['missing TAB', `100644 ${'a'.repeat(40)} 2 conflict.txt\0`],
  ['invalid mode', `100600 ${'a'.repeat(40)} 2\tconflict.txt\0`],
  ['invalid OID', '100644 bad-oid 2\tconflict.txt\0'],
  ['invalid stage', `100644 ${'a'.repeat(40)} 0\tconflict.txt\0`],
  ['empty path', `100644 ${'a'.repeat(40)} 2\t\0`],
  ['missing final NUL', conflictIndexRow.slice(0, -1)],
  ['empty record', '\0'],
] as const) {
  void test(`G5 workspace: trustedConflictPaths rejects an index record with ${name}`, t => {
    const root = stubGitStdout(t, { index: conflictIndexRow + row });
    assert.throws(() => trustedConflictPaths(root), /invalid_git_unmerged_index/);
  });
}

void test('G5 workspace: trustedConflictPaths preserves tabs and deduplicates stages', t => {
  const path = 'a\tname\twith\nwhitespace ';
  const root = stubGitStdout(t, { index: `${conflictIndexRow}100755 ${'b'.repeat(64)} 2\t${path}\0`
    + `100755 ${'c'.repeat(64)} 3\t${path}\0` });
  assert.deepEqual(trustedConflictPaths(root), [path, 'conflict.txt']);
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

for (const [scenario, reason, state] of [
  ['no_change', 'publish_diff_denied', 'released'],
  ['outside_grant', 'workspace_path_denied', 'released'],
  ['symlink_at_grant', 'workspace_symlink_denied', 'released'],
  ['dir_at_grant', 'saved_work_non_file', 'released'],
  ['identity_changed', 'worktree_identity_changed', 'stop_unconfirmed'],
  ['ttl_exceeded', 'lease_expired', 'released'],
  ['execution_failed', 'execution_failed', 'released'],
  ['approval_revoked', 'approval_required', 'released'],
  ['base_changed', 'publish_base_changed', 'released'],
  ['approval_revoked_after_push', 'approval_required', 'released'],
] as const) {
  void test('G5 verified stop: ' + scenario, async t => {
    const fixture = workspace('g5-denial-');
    t.after(fixture.remove);
    const { bound, root } = fixture.tree('source-run', 'goal-1', 1);
    const stop = fixture.stop(bound, 'attempt-denied');
    const gitLink = worktreeGitLink(root);
    const file = join(root, 'staged.txt');
    const store = new SavedWorkStore(fixture.artifacts, gogo, fixture.registry, fixture.authority);
    if (scenario === 'symlink_at_grant' || scenario === 'dir_at_grant') rmSync(file);
    if (scenario === 'symlink_at_grant') symlinkSync(join(root, 'README.md'), file);
    else if (scenario === 'dir_at_grant') {
      mkdirSync(file);
      writeFileSync(join(file, 'nested'), 'outside the file grant');
    } else if (scenario === 'identity_changed') {
      renameSync(join(root, '.git'), join(root, '.git.moved'));
    } else if (scenario === 'outside_grant') writeFileSync(join(root, 'outside.txt'), 'outside the file grant');
    else if (scenario !== 'no_change') writeFileSync(file, 'approved bytes');

    // Model the SQL lease row and clock while running the real claim, mutation and stop code.
    const claim = (binding: WorkspaceBinding): LeaseClaim => ({
      binding,
      execution: { version: 1, path: binding.path, agentId: 'builder', planDigest: 'a'.repeat(64), scopeEpoch: 1,
        leaseEpoch: binding.leaseEpoch, state: 'running', sessionId: binding.sessionId, invocationId: 'invocation-1',
        fixRoundId: null, requestedModel: { provider: 'codex', model: 'fixture', family: 'gpt' }, servedModel: null,
        isolation: { version: 1, scope: gogo, queueId: binding.queueId, credentialId: binding.credentialRef,
          repositoryId: binding.repositoryId, worktreeId: binding.worktreeId, leaseId: binding.leaseId } },
      lease: { version: 1, path: binding.path, leaseId: binding.leaseId, holder: worker, worktreeId: binding.worktreeId,
        epoch: binding.leaseEpoch, scopeEpoch: 1, state: 'held', acquiredAt: '2026-01-01T00:00:00.000Z',
        expiresAt: '2026-01-01T00:01:00.000Z' },
    });
    const first = claim(bound);
    const successor = fixture.tree('successor-run', 'goal-2', 2);
    const next = claim(successor.bound);
    let lease = first.lease;
    let delivery: Record<string, unknown> | undefined;
    let effectReceipt: { status: string; evidence_digest: unknown } | undefined;
    let expired = scenario === 'ttl_exceeded';
    const row = (body: Record<string, unknown>) => ({ rowCount: 1, rows: [body] });
    const sql: Sql = { query: (statement, args) => {
      if (statement.includes('pg_advisory_xact_lock') || statement.includes('v2.goal_heads')) return Promise.resolve(row({}));
      if (statement.includes('SELECT clock_timestamp')) return Promise.resolve(row({ now: lease.acquiredAt }));
      if (statement.includes('FROM v2.execution_bindings')) return Promise.resolve(row({ body: next.execution.isolation }));
      if (statement.includes('SELECT 1 FROM v2.leases') && statement.includes('FOR UPDATE')) {
        const inactive = expired || lease.state === 'released';
        return Promise.resolve({ rowCount: Number(!statement.includes("state='released'") || inactive), rows: [] });
      }
      if (statement.includes('FROM v2.leases') && statement.includes("AND state <> 'released'") && lease.state === 'released') {
        return Promise.resolve({ rowCount: 0, rows: [] });
      }
      if (statement.includes('MAX(epoch)')) return Promise.resolve(row({ epoch: lease.epoch }));
      if (statement.includes('FROM v2.leases')) {
        return Promise.resolve(row({ body: lease, state: lease.state, launch_started: true, expired }));
      }
      if (statement.includes('FROM v2.executions')) return Promise.resolve(row({ body: first.execution }));
      if (statement.includes('FROM v2.delivery_attempts')) {
        return Promise.resolve(delivery ? row(delivery) : { rowCount: 0, rows: [] });
      }
      if (statement.includes('INSERT INTO v2.action_intents')) return Promise.resolve(row({}));
      if (statement.includes('INSERT INTO v2.delivery_attempts')) {
        delivery = { body: args?.[7], lease_id: args?.[8], lease_epoch: args?.[9] };
        return Promise.resolve(row({}));
      }
      if (statement.includes('INSERT INTO v2.effect_receipts')) {
        effectReceipt ??= { status: String(args?.[8]), evidence_digest: args?.[7] };
        return Promise.resolve(row({}));
      }
      if (statement.includes('SELECT evidence_digest FROM v2.effect_receipts')) {
        return Promise.resolve(effectReceipt?.status === args?.[7] ? row(effectReceipt!) : { rowCount: 0, rows: [] });
      }
      if (statement.includes('UPDATE v2.leases SET state=$5')) {
        lease = args?.[5] as LeaseClaim['lease'];
        if (lease.state === 'released' && delivery) effectReceipt ??= { status: 'unknown', evidence_digest: null };
        expired = false;
        return Promise.resolve(row({}));
      }
      if (statement.includes('INSERT INTO v2.executions') || statement.includes('INSERT INTO v2.leases')) return Promise.resolve(row({}));
      return assert.fail(statement);
    } };
    const runSql = <T>(work: (connection: Sql) => Promise<T>) => work(sql);
    const leases = new WorkspaceLeaseCoordinator({ run: (_context, _request, work) => runSql(work) },
      { principal: { scope: gogo } } as ConstructorParameters<typeof WorkspaceLeaseCoordinator>[1], fixture.authority, store);
    let approvals = 0;
    const diagnostic = { finalAssistantMessage: 'Builder done', lastFailedToolError: 'Permission denied' };
    const input = {
      binding: bound, store, attemptId: stop.identity.attemptId, leases,
      write: { key: 'change-1', file: 'staged.txt', baseSha: bound.baseOid, baseRef: bound.canonicalRef },
      target: { repositoryId: 1, installationId: 1, owner: 'fixture', repo: 'sandbox' },
      assertApproval: () => {
        approvals++;
        return scenario === 'approval_revoked' || (scenario === 'approval_revoked_after_push' && approvals === 3)
          ? Promise.reject(new PolicyDenied('fixture-denial')) : Promise.resolve();
      },
      runSql, stopped: { root, receipt: stop, gitLink, publishReady: scenario !== 'execution_failed', diagnostic },
    };
    const ledger = join(fixture.temporary, 'publish.sqlite');
    let branch: string | null = null;
    let pushes = 0;
    const connect = () => {
      assert.ok(scenario === 'base_changed' || scenario === 'approval_revoked_after_push', 'unexpected GitHub access');
      return Promise.resolve({
        readRef: (ref: string) => Promise.resolve(ref === bound.canonicalRef
          ? scenario === 'base_changed' ? 'b'.repeat(40) : bound.baseOid : branch),
        findPulls: () => Promise.resolve([]),
        push: (_root: string, _ref: string, _old: null, sha: string) => {
          pushes++;
          branch = sha;
          return Promise.resolve();
        },
        createPull: () => assert.fail('unexpected PR'),
      });
    };
    const result = { status: scenario === 'outside_grant' ? 'denied' : 'blocked', reason };
    assert.deepEqual(await new SandboxPublisher(ledger, connect).publish(input), result);
    assert.equal(lease.state, state);
    const evidence = store.readDiffDenial(bound, input.attemptId);
    assert.ok(evidence);
    assert.equal(evidence.disposition, state === 'released' ? undefined : 'quarantined');
    assert.deepEqual(Object.getOwnPropertyDescriptor(evidence, 'diagnostic')?.value, diagnostic);
    store.assertEvidence(bound, evidence.evidenceRef, stop);
    assert.throws(() => store.assertEvidence(bound, evidence.evidenceRef, stopped(bound, input.attemptId)),
      /foreign_saved_work_evidence/);
    const stoppedReplay = { root, receipt: stop, gitLink, publishReady: input.stopped.publishReady };
    assert.deepEqual(await new SandboxPublisher(ledger, () => assert.fail('terminal retry read remote')).publish({ ...input, stopped: stoppedReplay }), result);
    assert.deepEqual(store.readDiffDenial(bound, input.attemptId)?.evidenceRef, evidence.evidenceRef);
    assert.equal(pushes, scenario === 'approval_revoked_after_push' ? 1 : 0);
    assert.equal(effectReceipt?.status, scenario === 'approval_revoked_after_push' ? 'unknown'
      : scenario === 'base_changed' ? 'absent' : undefined);
    assert.deepEqual(await leases.claim(next, () => assertCleanWorktree(successor.root, bound.baseOid)),
      state === 'released' ? { kind: 'claimed', epoch: 2 } : { kind: 'busy', holder: bound.path.executionRunId, epoch: 1 });
  });
}

void test('G5 clean base rejects ignored files before admitting a writer', t => {
  const fixture = workspace('g5-ignored-');
  t.after(fixture.remove);
  const { bound, root } = fixture.tree('source-run', 'goal-1', 1);
  mkdirSync(join(fixture.repo, '.git', 'info'), { recursive: true });
  writeFileSync(join(fixture.repo, '.git', 'info', 'exclude'), '*.ignored\n');
  writeFileSync(join(root, 'previous-writer.ignored'), 'leftover');
  assert.throws(() => assertCleanWorktree(root, bound.baseOid), /execution_worktree_not_at_clean_base/);
  rmSync(join(root, 'previous-writer.ignored'));
  assert.doesNotThrow(() => assertCleanWorktree(root, bound.baseOid));
});
