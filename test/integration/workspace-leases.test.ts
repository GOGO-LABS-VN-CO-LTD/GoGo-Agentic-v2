import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, readdirSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import type { AgentExecution, Lease } from '../../src/contracts/domain.ts';
import { stopEvidence } from '../../src/contracts/execution.ts';
import type { StopResult } from '../../src/contracts/execution.ts';
import type { Product, RunPath, Scope } from '../../src/contracts/scope.ts';
import { submitExecution } from '../../src/execution/index.ts';
import { SavedWorkStore } from '../../src/execution/internal/saved-work.ts';
import { WorkspaceLeaseCoordinator } from '../../src/execution/internal/workspace-leases.ts';
import {
  TrustedWorkspaceRegistry, createLinkedWorktree, inspectRepository, trustedConflictPaths, trustedIndexPath, workspaceEntry,
} from '../../src/execution/internal/worktrees.ts';
import type { WorkspaceBinding, WorkspaceManifestEntry } from '../../src/execution/internal/worktrees.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { executionRequest, operations } from '../execution/fixtures.ts';
import { gogo, productB, worker } from '../contracts/fixtures.ts';

const optedIn = process.env.V2_G5_WORKSPACE_IT === '1';
const future = () => new Date(Date.now() + 120_000).toISOString();

function run(command: string, argv: string[], cwd?: string): string {
  return execFileSync(command, argv, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function git(cwd: string, ...argv: string[]): string { return run('git', argv, cwd); }

function initializeRepository(root: string, name: string): string {
  const repository = join(root, name);
  mkdirSync(repository, { recursive: true });
  git(repository, 'init', '--quiet', '--initial-branch=main', '--template=');
  git(repository, 'config', 'user.name', 'G5 Fixture');
  git(repository, 'config', 'user.email', 'g5@example.test');
  writeFileSync(join(repository, 'staged.txt'), 'base staged\n');
  writeFileSync(join(repository, 'mode.txt'), 'mode\n');
  writeFileSync(join(repository, 'delete.txt'), 'delete\n');
  writeFileSync(join(repository, 'conflict.txt'), 'base\n');
  git(repository, 'add', '.');
  git(repository, 'commit', '--quiet', '-m', 'fixture');
  return repository;
}

function manifest(scope: Scope, repository: string, tenantRoot: string, root: string, credentialRef: string): WorkspaceManifestEntry {
  return workspaceEntry({ scope, repository, ref: 'main', tenantRoot, worktreeRoot: root, credentialRef,
    allowedPaths: ['staged.txt', 'mode.txt', 'delete.txt', 'conflict.txt', 'untracked.bin', 'escape.txt'] });
}

function path(scope: Product, runId: string, goalId = 'goal-1'): RunPath {
  return { scope, goalId, planId: 'plan-1', taskId: 'task-1', executionRunId: runId };
}

function binding(entry: WorkspaceManifestEntry, runPath: RunPath, leaseId: string, epoch: number, sessionId = 'session-1'): WorkspaceBinding {
  return { version: 1, path: runPath, repositoryId: entry.repositoryId, canonicalRef: entry.canonicalRef,
    baseOid: entry.baseOid, queueId: 'queue-1', worktreeId: entry.worktreeId, sessionId, credentialRef: entry.credentialRef,
    leaseId, leaseEpoch: epoch, allowedPathsDigest: entry.allowedPathsDigest };
}

function claimFixture(bound: WorkspaceBinding, expiresAt = future()): { binding: WorkspaceBinding; execution: AgentExecution; lease: Lease } {
  const execution: AgentExecution = {
    version: 1, path: bound.path, agentId: 'agent-1', planDigest: 'a'.repeat(64), scopeEpoch: 3,
    leaseEpoch: bound.leaseEpoch, state: 'running', sessionId: bound.sessionId,
    isolation: { version: 1, scope: bound.path.scope, queueId: 'queue-1', credentialId: bound.credentialRef,
      repositoryId: bound.repositoryId, worktreeId: bound.worktreeId, leaseId: bound.leaseId },
    invocationId: 'invocation-1', fixRoundId: null, requestedModel: { provider: 'codex', model: 'sol-fixture', family: 'gpt' },
    servedModel: null,
  };
  const lease: Lease = { version: 1, path: bound.path, leaseId: bound.leaseId, holder: worker,
    worktreeId: bound.worktreeId, epoch: bound.leaseEpoch, scopeEpoch: 3, state: 'held',
    acquiredAt: new Date(Date.now() - 1_000).toISOString(), expiresAt };
  return { binding: bound, execution, lease };
}

function stopReceipt(bound: WorkspaceBinding, attemptId: string, outcome: 'never_started' | 'stop_unconfirmed'): StopResult {
  const slotNonce = randomUUID();
  if (outcome === 'stop_unconfirmed') return {
    version: 1, outcome, path: bound.path, attemptId, slotNonce, reason: 'removal_unconfirmed', identity: null,
    inventory: { containerId: null, containerState: 'unknown', processes: [] }, recordedAt: new Date().toISOString(),
  };
  const observation = { attemptId, slotNonce, daemonId: 'fixture-daemon', containerId: null, exited: false,
    removed: true, everStarted: false, exitCode: null, hostProcesses: null } as const;
  return { version: 1, outcome, path: bound.path, attemptId, slotNonce, observation,
    evidence: stopEvidence(observation), recordedAt: new Date().toISOString() };
}

async function provision(pool: ConnectionPool, bound: WorkspaceBinding): Promise<void> {
  const isolation = { version: 1, scope: bound.path.scope, queueId: bound.queueId, credentialId: bound.credentialRef,
    repositoryId: bound.repositoryId, worktreeId: bound.worktreeId, leaseId: bound.leaseId };
  await withConnection(pool, sql => sql.query(`INSERT INTO v2.execution_bindings
    (scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
  [scopeKey(bound.path.scope), bound.queueId, bound.credentialRef, bound.repositoryId, bound.worktreeId, bound.leaseId, isolation]));
}

async function count(pool: ConnectionPool, table: string): Promise<number> {
  return withConnection(pool, async sql => Number((await sql.query(`SELECT count(*)::text AS count FROM v2.${table}`)).rows[0]?.count));
}

async function database(root: string): Promise<{ pool: ConnectionPool; stop(): Promise<void> }> {
  const data = join(root, 'pg-data');
  const socket = join(root, 'pg-socket');
  const log = join(root, 'postgres.log');
  mkdirSync(socket, { recursive: true, mode: 0o700 });
  const discoveredInitdb = realpathSync(run('which', ['initdb']));
  const postgres = process.env.V2_G5_POSTGRES_BIN
    ? realpathSync(process.env.V2_G5_POSTGRES_BIN) : join(dirname(discoveredInitdb), 'postgres');
  if (!existsSync(postgres)) throw new Error(`BLOCKED: local PostgreSQL server binary unavailable (${postgres})`);
  const initdb = join(dirname(postgres), 'initdb');
  const pgCtl = join(dirname(postgres), 'pg_ctl');
  run(initdb, ['--auth=trust', '--username=postgres', '--no-locale', '--encoding=UTF8', '--pgdata', data]);
  run(pgCtl, ['-D', data, '-l', log, '-o', `-F -k ${socket} -h ''`, '-w', 'start']);
  const url = `postgresql://postgres@localhost/postgres?host=${encodeURIComponent(socket)}`;
  const pool = postgresPool(url, 4);
  await withConnection(pool, sql => sql.query(`
    CREATE SCHEMA v2;
    CREATE TABLE v2.execution_bindings (
      scope_id text NOT NULL, queue_id text NOT NULL, credential_id text NOT NULL, repository_id text NOT NULL,
      worktree_id text NOT NULL, lease_id text NOT NULL, body jsonb NOT NULL,
      PRIMARY KEY(scope_id,worktree_id,lease_id));
    CREATE TABLE v2.executions (
      scope_id text NOT NULL, goal_id text NOT NULL, plan_id text NOT NULL, task_id text NOT NULL, run_id text NOT NULL,
      body jsonb NOT NULL, PRIMARY KEY(scope_id,goal_id,plan_id,task_id,run_id));
    CREATE TABLE v2.leases (
      scope_id text NOT NULL, goal_id text NOT NULL, plan_id text NOT NULL, task_id text NOT NULL, run_id text NOT NULL,
      worktree_id text NOT NULL, lease_id text NOT NULL, epoch bigint NOT NULL, scope_epoch bigint NOT NULL,
      state text NOT NULL CHECK(state IN ('held','stop_unconfirmed','released')), expires_at timestamptz NOT NULL, body jsonb NOT NULL,
      PRIMARY KEY(scope_id,lease_id));
    CREATE UNIQUE INDEX lease_active_worktree ON v2.leases(scope_id,worktree_id) WHERE state <> 'released';
  `));
  return { pool, stop: async () => {
    await pool.end();
    const result = spawnSync(pgCtl, ['-D', data, '-m', 'fast', '-w', 'stop'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
  } };
}

void test('G5 workspace ownership', { skip: optedIn ? false : 'Set V2_G5_WORKSPACE_IT=1', timeout: 180_000 }, async t => {
  const temporary = mkdtempSync(join(tmpdir(), 'g5-workspace-'));
  t.after(() => rmSync(temporary, { recursive: true, force: true }));
  const db = await database(temporary);
  t.after(() => db.stop());
  const repository = initializeRepository(temporary, 'origin');
  const tenantRoot = join(temporary, 'tenants', 'gogo');
  const treeRoot = join(tenantRoot, 'trees', 'shared');
  mkdirSync(dirname(treeRoot), { recursive: true });
  const gogoEntry = manifest(gogo, repository, tenantRoot, treeRoot, 'gogo-credential');
  createLinkedWorktree('file://' + repository, gogoEntry);
  const registry = new TrustedWorkspaceRegistry([gogoEntry]);
  const leases = new WorkspaceLeaseCoordinator(db.pool);
  let currentBinding: WorkspaceBinding | undefined;

  await t.test('WriterContentionAliasAndCrossGoal', async () => {
    assert.deepEqual(inspectRepository(repository, 'main'), inspectRepository('file://' + repository, 'refs/heads/main'));
    const first = binding(gogoEntry, path(gogo, 'run-1'), 'lease-1', 1);
    const second = binding(gogoEntry, path(gogo, 'run-2', 'goal-2'), 'lease-2', 2, 'session-2');
    await Promise.all([provision(db.pool, first), provision(db.pool, second)]);
    const results = await Promise.all([leases.claim(claimFixture(first)), leases.claim(claimFixture(second))]);
    assert.equal(results.filter(result => result.kind === 'claimed').length, 1);
    assert.equal(results.filter(result => result.kind === 'busy').length, 1);
    const winner = results[0]?.kind === 'claimed' ? first : second;
    assert.equal(await count(db.pool, 'leases'), 1, 'claim and execution commit atomically');
    assert.equal(await leases.recordStop(winner, 'attempt-1', stopReceipt(winner, 'attempt-1', 'never_started')), 'released');
    const nextEpoch = winner.leaseEpoch + 1;
    const replacement = binding(gogoEntry, path(gogo, 'run-replacement', 'goal-2'), 'lease-replacement', nextEpoch, 'session-2');
    await provision(db.pool, replacement);
    assert.deepEqual(await leases.claim(claimFixture(replacement)), { kind: 'claimed', epoch: nextEpoch });
    await assert.rejects(leases.requireMutation({ ...replacement, leaseEpoch: nextEpoch - 1 }), /stale_lease_epoch/);
    currentBinding = replacement;
  });

  await t.test('FixRoundResumesSameSessionAndTree', async () => {
    const active = currentBinding;
    assert.ok(active);
    const restarted = new WorkspaceLeaseCoordinator(db.pool);
    const resumed = await restarted.requireMutation(active);
    assert.equal(resumed.path.executionRunId, active.path.executionRunId);
    assert.equal(registry.binding(active).worktreeRoot, treeRoot);
    const execution = (await withConnection(db.pool, sql => sql.query(
      'SELECT body FROM v2.executions WHERE run_id=$1', [active.path.executionRunId]))).rows[0]?.body as AgentExecution;
    assert.equal(active.sessionId, execution.sessionId);
  });

  await t.test('RetryBlockedWhilePriorProcessUnconfirmedAndExpired', async () => {
    const active = currentBinding;
    assert.ok(active);
    await withConnection(db.pool, sql => sql.query('UPDATE v2.leases SET expires_at=clock_timestamp()-interval \'1 second\', body=jsonb_set(body,\'{expiresAt}\',to_jsonb((clock_timestamp()-interval \'1 second\')::text)) WHERE lease_id=$1', [active.leaseId]));
    await assert.rejects(leases.requireMutation(active), /lease_expired/);
    const next = binding(gogoEntry, path(gogo, 'run-3'), 'lease-3', active.leaseEpoch + 1, 'session-3');
    await provision(db.pool, next);
    assert.equal((await leases.claim(claimFixture(next))).kind, 'busy', 'TTL never releases a live writer');
    assert.equal(await leases.recordStop(active, 'attempt-2', stopReceipt(active, 'attempt-2', 'stop_unconfirmed')), 'blocked');
    assert.equal((await leases.claim(claimFixture(next))).kind, 'busy');
  });

  await t.test('SavedWorkRoundTripAndTrustedLinkedIndex', () => {
    writeFileSync(join(treeRoot, 'staged.txt'), 'staged version\n');
    git(treeRoot, 'add', 'staged.txt');
    writeFileSync(join(treeRoot, 'staged.txt'), 'staged plus unstaged\n');
    chmodSync(join(treeRoot, 'mode.txt'), 0o755);
    rmSync(join(treeRoot, 'delete.txt'));
    writeFileSync(join(treeRoot, 'untracked.bin'), Buffer.from([0, 1, 2, 255]));
    const expected = git(treeRoot, 'status', '--porcelain=v1');
    const artifacts = join(tenantRoot, 'artifacts');
    const store = new SavedWorkStore(artifacts, gogo, registry);
    const active = binding(gogoEntry, path(gogo, 'saved-run'), 'saved-lease', 7, 'saved-session');
    const slotNonce = randomUUID();
    const containerId = 'c'.repeat(64);
    const observation = { attemptId: 'saved-attempt', slotNonce, daemonId: 'fixture-daemon', containerId,
      exited: true, removed: true, everStarted: true, exitCode: 0, hostProcesses: 0 } as const;
    const verified: StopResult = { version: 1, outcome: 'verified_stopped', identity: { version: 1, path: active.path,
      provider: 'codex', slotNonce, invocationId: 'saved-invocation', attemptId: 'saved-attempt', sessionId: active.sessionId,
      hostId: 'fixture-host', bootId: '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e', daemonId: 'fixture-daemon', containerId,
      imageId: `sha256:${'d'.repeat(64)}`, startedAt: new Date().toISOString(), pid: 7, pgid: 7, processStart: '123' },
      requestedSignal: 'TERM', signalDelivery: 'confirmed', killed: false, observation,
      evidence: stopEvidence(observation), recordedAt: new Date().toISOString() };
    const restoreLease = claimFixture(active).lease;
    const saved = store.capture(active, 'dirty-1', restoreLease, 'saved-attempt', verified);
    assert.ok(saved.files.some(file => file.kind === 'untracked'));
    assert.throws(() => readFileSync(join(treeRoot, '.git', 'index')), /ENOTDIR/,
      'negative control: linked worktree .git is a file');
    assert.ok(trustedIndexPath(treeRoot).includes('/worktrees/'));
    git(treeRoot, 'reset', '--hard', 'HEAD');
    git(treeRoot, 'clean', '-fd');
    store.restore(active, 'dirty-1', restoreLease);
    assert.equal(git(treeRoot, 'status', '--porcelain=v1'), expected);
    assert.equal(readFileSync(join(treeRoot, 'staged.txt'), 'utf8'), 'staged plus unstaged\n');
    assert.deepEqual(readFileSync(join(treeRoot, 'untracked.bin')), Buffer.from([0, 1, 2, 255]));
  });

  await t.test('TrustedHelperReadsConflictStages', () => {
    const conflictRepo = initializeRepository(temporary, 'conflict-origin');
    git(conflictRepo, 'checkout', '-q', '-b', 'side');
    writeFileSync(join(conflictRepo, 'conflict.txt'), 'side\n');
    git(conflictRepo, 'commit', '-qam', 'side');
    git(conflictRepo, 'checkout', '-q', 'main');
    writeFileSync(join(conflictRepo, 'conflict.txt'), 'main\n');
    git(conflictRepo, 'commit', '-qam', 'main');
    const merge = spawnSync('git', ['merge', 'side'], { cwd: conflictRepo, encoding: 'utf8' });
    assert.notEqual(merge.status, 0);
    assert.deepEqual(trustedConflictPaths(conflictRepo), ['conflict.txt']);
  });

  await t.test('TenantRootsCredentialsAndSymlinksAreIsolated', () => {
    const bRepo = initializeRepository(temporary, 'b-origin');
    const bRoot = join(temporary, 'tenants', 'b', 'trees', 'b');
    mkdirSync(dirname(bRoot), { recursive: true });
    const bEntry = manifest(productB, bRepo, join(temporary, 'tenants', 'b'), bRoot, 'b-credential');
    createLinkedWorktree(bRepo, bEntry);
    const tenants = new TrustedWorkspaceRegistry([gogoEntry, bEntry]);
    const goBinding = binding(gogoEntry, path(gogo, 'tenant-run'), 'tenant-lease', 1);
    const bBinding = binding(bEntry, path(productB, 'b-run'), 'b-lease', 1, 'b-session');
    assert.deepEqual(tenants.list(productB).map(entry => entry.credentialRef), ['b-credential']);
    assert.throws(() => tenants.bindingFor(productB, goBinding), /workspace_tenant_denied/);
    assert.equal(tenants.bindingFor(productB, bBinding).worktreeRoot, bRoot, 'positive control for B root');
    const outside = join(temporary, 'outside.txt');
    writeFileSync(outside, 'secret');
    symlinkSync(outside, join(bRoot, 'escape.txt'));
    assert.throws(() => tenants.assertPath(bBinding, 'escape.txt'), /workspace_symlink_denied/);
    const moved = bRoot + '-moved';
    renameSync(bRoot, moved);
    symlinkSync(moved, bRoot);
    assert.throws(() => tenants.bindingFor(productB, bBinding), /workspace_mount_changed/);
    assert.throws(() => new TrustedWorkspaceRegistry([gogoEntry, { ...gogoEntry, scope: productB,
      tenantRoot: bEntry.tenantRoot, worktreeRoot: join(bEntry.tenantRoot, 'trees', 'alias') }]), /duplicate_ref_binding/);
  });

  await t.test('ProductionDenyHasZeroWorkspaceEffects', async () => {
    const before = { bindings: await count(db.pool, 'execution_bindings'), leases: await count(db.pool, 'leases'),
      executions: await count(db.pool, 'executions') };
    const parent = join(temporary, 'production-deny');
    mkdirSync(parent);
    for (const operation of operations) assert.deepEqual(await submitExecution(executionRequest({ operation })),
      { status: 'denied', reason: 'policy_unavailable' });
    assert.deepEqual({ bindings: await count(db.pool, 'execution_bindings'), leases: await count(db.pool, 'leases'),
      executions: await count(db.pool, 'executions') }, before);
    assert.deepEqual(readdirSync(parent), []);
  });
});
