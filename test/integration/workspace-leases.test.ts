// G5 #19 slice 2: full-migration PostgreSQL lease/RLS gate plus real linked-worktree recovery.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import type { AgentExecution, Lease } from '../../src/contracts/domain.ts';
import { stopEvidence } from '../../src/contracts/execution.ts';
import type { StopResult } from '../../src/contracts/execution.ts';
import type { Product, RunPath, Scope } from '../../src/contracts/scope.ts';
import { ExecutionInventory } from '../../src/execution/internal/inventory.ts';
import { InventoryStopAuthority, SavedWorkStore } from '../../src/execution/internal/saved-work.ts';
import { WorkspaceLeaseCoordinator } from '../../src/execution/internal/workspace-leases.ts';
import {
  TrustedWorkspaceRegistry, createLinkedWorktree, inspectRepository, workspaceEntry,
  trustedIndexPath,
} from '../../src/execution/internal/worktrees.ts';
import type { WorkspaceBinding, WorkspaceManifestEntry } from '../../src/execution/internal/worktrees.ts';
import { genesis } from '../../src/persistence/journal.ts';
import {
  ConnectionBroker, postgresPool, scopeKey, scopeParts, transaction, withConnection,
} from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { submitExecution } from '../../src/execution/index.ts';
import { executionRequest, operations } from '../execution/fixtures.ts';
import { authenticate, gogo, organization, productB, worker, workspace } from '../contracts/fixtures.ts';
import {
  startPostgres, bootstrap, fixtureDeployment, provision as provisionAs, resolveFixtureIdentity,
  seedFixtureIdentity,
} from './pg-fixture.ts';

const optedIn = process.env.V2_G5_WORKSPACE_IT === '1';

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
  for (const [path, content] of [['README.md', 'clean outside allowlist\n'], ['staged.txt', 'base staged\n'],
    ['mode.txt', 'mode\n'], ['delete.txt', 'delete\n'], ['conflict.txt', 'base\n']] as const) {
    writeFileSync(join(repository, path), content);
  }
  git(repository, 'add', '.');
  git(repository, 'commit', '--quiet', '-m', 'fixture');
  return repository;
}

function manifest(scope: Scope, repository: string, tenantRoot: string, allocationRoot: string,
  credentialRef: string): WorkspaceManifestEntry {
  return workspaceEntry({ scope, repository, ref: 'main', tenantRoot, worktreeRoot: allocationRoot, credentialRef,
    allowedPaths: ['staged.txt', 'mode.txt', 'delete.txt', 'conflict.txt', 'untracked.bin', 'escape.txt'] });
}

function path(scope: Product, runId: string, goalId = 'goal-1'): RunPath {
  return { scope, goalId, planId: 'plan-1', taskId: 'task-1', executionRunId: runId };
}

function binding(entry: WorkspaceManifestEntry, runPath: RunPath, leaseId: string, epoch: number,
  sessionId = `${runPath.executionRunId}-session`): WorkspaceBinding {
  return { version: 1, path: runPath, repositoryId: entry.repositoryId, canonicalRef: entry.canonicalRef,
    baseOid: entry.baseOid, queueId: 'queue-1', worktreeId: entry.worktreeId, sessionId,
    credentialRef: entry.credentialRef, leaseId, leaseEpoch: epoch, allowedPathsDigest: entry.allowedPathsDigest };
}

function claimFixture(bound: WorkspaceBinding, expiresAt = new Date(Date.now() + 120_000).toISOString()): {
  binding: WorkspaceBinding; execution: AgentExecution; lease: Lease;
} {
  const execution: AgentExecution = {
    version: 1, path: bound.path, agentId: 'agent-1', planDigest: 'a'.repeat(64), scopeEpoch: 3,
    leaseEpoch: bound.leaseEpoch, state: 'running', sessionId: bound.sessionId,
    isolation: { version: 1, scope: bound.path.scope, queueId: bound.queueId, credentialId: bound.credentialRef,
      repositoryId: bound.repositoryId, worktreeId: bound.worktreeId, leaseId: bound.leaseId },
    invocationId: `${bound.path.executionRunId}-invocation`, fixRoundId: null,
    requestedModel: { provider: 'codex', model: 'sol-fixture', family: 'gpt' }, servedModel: null,
  };
  const lease: Lease = { version: 1, path: bound.path, leaseId: bound.leaseId, holder: worker,
    worktreeId: bound.worktreeId, epoch: bound.leaseEpoch, scopeEpoch: 3, state: 'held',
    acquiredAt: new Date(Date.now() - 1_000).toISOString(), expiresAt };
  return { binding: bound, execution, lease };
}

function verifiedStop(bound: WorkspaceBinding, attemptId: string, slotNonce: string = randomUUID()): Extract<StopResult, { outcome: 'verified_stopped' }> {
  const containerId = 'c'.repeat(64);
  const observation = { attemptId, slotNonce, daemonId: 'fixture-daemon', containerId,
    exited: true, removed: true, everStarted: true, exitCode: 0, hostProcesses: 0 } as const;
  return { version: 1, outcome: 'verified_stopped', identity: { version: 1, path: bound.path, provider: 'codex',
    slotNonce, invocationId: `${bound.path.executionRunId}-invocation`, attemptId, sessionId: bound.sessionId,
    hostId: 'fixture-host', bootId: '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e', daemonId: 'fixture-daemon', containerId,
    imageId: `sha256:${'d'.repeat(64)}`, startedAt: new Date().toISOString(), pid: 7, pgid: 7, processStart: '123' },
    requestedSignal: 'TERM', signalDelivery: 'confirmed', killed: false, observation,
    evidence: stopEvidence(observation), recordedAt: new Date().toISOString() };
}

function unconfirmedStop(bound: WorkspaceBinding, attemptId: string, slotNonce = randomUUID()): Extract<StopResult, { outcome: 'stop_unconfirmed' }> {
  return { version: 1, outcome: 'stop_unconfirmed', path: bound.path, attemptId, slotNonce,
    reason: 'removal_unconfirmed', identity: null, inventory: { containerId: null, containerState: 'unknown', processes: [] },
    recordedAt: new Date().toISOString() };
}

// Mirrors the slot claim: the issue order is minted once per slot nonce and survives every later write.
let issued = 0;
function recordInventory(inventory: ExecutionInventory, bound: WorkspaceBinding, receipt: StopResult,
  updatedAt: string): void {
  const identity = receipt.outcome === 'verified_stopped' ? receipt.identity : null;
  const slotNonce = receipt.outcome === 'verified_stopped' ? receipt.identity.slotNonce : receipt.slotNonce;
  const attemptId = receipt.outcome === 'verified_stopped' ? receipt.identity.attemptId : receipt.attemptId;
  inventory.write({ version: 1, slotNonce, phase: receipt.outcome === 'stop_unconfirmed' ? 'quarantined' : 'stopped',
    path: bound.path, provider: 'codex', tenant: 'a'.repeat(64), request: `${bound.path.executionRunId}-invocation`,
    attemptId, invocationId: `${bound.path.executionRunId}-invocation`, sessionId: bound.sessionId,
    hostId: identity?.hostId ?? 'fixture-host', bootId: identity?.bootId ?? '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e',
    daemonId: identity?.daemonId ?? 'fixture-daemon', containerName: `g5-${slotNonce}`,
    containerId: identity?.containerId ?? null, identity, stop: receipt, updatedAt,
    exitObserved: identity ? { containerId: identity.containerId, exitCode: 0,
      signals: { requestedSignal: 'TERM', signalDelivery: 'confirmed', killed: false } } : null,
    startDispatched: true, procView: 'b'.repeat(64), issue: inventory.read(slotNonce)?.issue ?? ++issued });
}

async function provision(pool: ConnectionPool, bound: WorkspaceBinding): Promise<void> {
  const isolation = { version: 1, scope: bound.path.scope, queueId: bound.queueId, credentialId: bound.credentialRef,
    repositoryId: bound.repositoryId, worktreeId: bound.worktreeId, leaseId: bound.leaseId };
  await withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    await sql.query(`INSERT INTO v2.execution_bindings
      (scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
    [scopeKey(bound.path.scope), bound.queueId, bound.credentialRef, bound.repositoryId, bound.worktreeId, bound.leaseId, isolation]);
  }));
}

async function seedGraph(pool: ConnectionPool, bound: WorkspaceBinding): Promise<void> {
  const { path: runPath } = bound;
  await withConnection(pool, async sql => {
    await sql.query(`INSERT INTO v2.goals(scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)
      ON CONFLICT DO NOTHING`, [scopeKey(runPath.scope), runPath.goalId, worker.principalId, worker.actorId,
      { path: { scope: runPath.scope, goalId: runPath.goalId }, owner: worker }]);
    await sql.query(`INSERT INTO v2.plan_versions(scope_id,goal_id,plan_id,revision,digest,body)
      VALUES ($1,$2,$3,1,$4,$5) ON CONFLICT DO NOTHING`, [scopeKey(runPath.scope), runPath.goalId, runPath.planId,
      'a'.repeat(64), { path: { scope: runPath.scope, goalId: runPath.goalId, planId: runPath.planId }, revision: 1 }]);
    await sql.query(`INSERT INTO v2.plan_tasks(scope_id,goal_id,plan_id,task_id) VALUES ($1,$2,$3,$4)
      ON CONFLICT DO NOTHING`, [scopeKey(runPath.scope), runPath.goalId, runPath.planId, runPath.taskId]);
  });
}

async function count(pool: ConnectionPool, table: string): Promise<number> {
  return withConnection(pool, async sql => Number((await sql.query(`SELECT count(*)::text AS count FROM v2.${table}`)).rows[0]?.count));
}

async function untilExpired(pool: ConnectionPool, leaseId: string): Promise<void> {
  for (;;) {
    const expired = await withConnection(pool, async sql => (await sql.query(
      'SELECT expires_at <= clock_timestamp() AS expired FROM v2.leases WHERE lease_id=$1', [leaseId])).rows[0]?.expired === true);
    if (expired) return;
    await delay(25);
  }
}

// Same pinned pgvector container, quota and role bootstrap as the integration-postgres shard.
async function database(): Promise<{ pool: ConnectionPool; uri: string; stop(): Promise<void> }> {
  const container = await startPostgres();
  const pool = postgresPool(container.getConnectionUri(), 4);
  const stop = async () => {
    try { await pool.end(); } finally { await container.stop(); }
  };
  try {
    await bootstrap(pool);
    return { pool, uri: container.getConnectionUri(), stop };
  } catch (error) {
    await stop().catch(() => undefined);
    throw error;
  }
}

async function seedAuthority(pool: ConnectionPool) {
  const seedContext = authenticate('worker');
  await withConnection(pool, async sql => {
    for (const scope of [organization, workspace, gogo]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(scope));
    }
    await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$3,'service',3,ARRAY['command']::v2.id[],ARRAY['command','dispatch'])`,
    [scopeKey(gogo), worker.principalId, worker.actorId]);
    await sql.query('UPDATE v2.recovery_gate SET is_open=true, watermark=$1, head=$2', [genesis.sequence, genesis.hash]);
  });
  await provisionAs(pool, sql => seedFixtureIdentity(sql, seedContext));
  return resolveFixtureIdentity(pool, seedContext);
}

void test('G5 workspace ownership', { skip: optedIn ? false : 'Set V2_G5_WORKSPACE_IT=1', timeout: 420_000 }, async t => {
  const temporary = mkdtempSync(join(tmpdir(), 'g5-workspace-'));
  let db: Awaited<ReturnType<typeof database>> | undefined;
  try {
    db = await database();
    const context = await seedAuthority(db.pool);
    const repository = initializeRepository(temporary, 'origin');
    const tenantRoot = join(temporary, 'tenants', 'gogo');
    const allocation = join(tenantRoot, 'trees');
    mkdirSync(dirname(allocation), { recursive: true });
    const gogoEntry = manifest(gogo, repository, tenantRoot, allocation, 'gogo-credential');
    const registry = new TrustedWorkspaceRegistry([gogoEntry]);
    const inventory = new ExecutionInventory(join(tenantRoot, 'inventory'));
    const stopAuthority = new InventoryStopAuthority(inventory);
    const store = new SavedWorkStore(join(tenantRoot, 'artifacts'), gogo, registry, stopAuthority);
    const broker = new ConnectionBroker(db.pool, { head: () => Promise.resolve(genesis) }, true, fixtureDeployment);
    const leases = new WorkspaceLeaseCoordinator(broker, context, stopAuthority, store);
    const grant = (source: WorkspaceBinding, target: WorkspaceBinding, artifactId: string) =>
      new WorkspaceLeaseCoordinator(broker, context, stopAuthority, store,
        [{ source, target, evidence: store.read(source, artifactId).evidenceRef }]);
    let replacement: WorkspaceBinding | undefined;
    let replacementRoot: string | undefined;
    let winner: WorkspaceBinding | undefined;
    let expired: WorkspaceBinding | undefined;
    let next: WorkspaceBinding | undefined;
    let short: WorkspaceBinding | undefined;
    let later: WorkspaceBinding | undefined;
    const release = async (bound: WorkspaceBinding, artifactId: string, content: string) => {
      writeFileSync(join(registry.bindingFor(gogo, bound).worktreeRoot, 'staged.txt'), content);
      const stopped = verifiedStop(bound, `${bound.path.executionRunId}-stop`);
      recordInventory(inventory, bound, stopped, new Date().toISOString());
      const saved = store.capture(bound, artifactId, stopped);
      assert.equal(await leases.recordStop(bound, stopped, saved.evidenceRef), 'released');
    };
    const successor = async (previous: WorkspaceBinding, runId: string, goalId: string, expiresAt?: string) => {
      const bound = binding(gogoEntry, path(gogo, runId, goalId), `lease-${runId}`, previous.leaseEpoch + 1);
      const root = createLinkedWorktree(repository, gogoEntry, bound);
      await seedGraph(db!.pool, bound);
      await provision(db!.pool, bound);
      assert.deepEqual(await leases.claim(claimFixture(bound, expiresAt)), { kind: 'claimed', epoch: bound.leaseEpoch });
      return { bound, root };
    };

    await t.test('WriterContentionAliasAndCrossGoal', async () => {
      assert.deepEqual(inspectRepository(repository, 'main'), inspectRepository('file://' + repository, 'refs/heads/main'));
      const first = binding(gogoEntry, path(gogo, 'run-1'), 'lease-1', 1);
      const second = binding(gogoEntry, path(gogo, 'run-2', 'goal-2'), 'lease-2', 2);
      const firstRoot = createLinkedWorktree('file://' + repository, gogoEntry, first);
      const secondRoot = createLinkedWorktree(repository, gogoEntry, second);
      assert.notEqual(firstRoot, secondRoot);
      for (const bound of [first, second]) { await seedGraph(db!.pool, bound); await provision(db!.pool, bound); }
      const results = await Promise.all([leases.claim(claimFixture(first)), leases.claim(claimFixture(second))]);
      assert.equal(results.filter(result => result.kind === 'claimed').length, 1);
      assert.equal(results.filter(result => result.kind === 'busy').length, 1);
      winner = results[0]?.kind === 'claimed' ? first : second;
      assert.equal(await count(db!.pool, 'leases'), 1, 'claim and execution commit atomically');
      const winnerRoot = registry.bindingFor(gogo, winner).worktreeRoot;
      writeFileSync(join(winnerRoot, 'staged.txt'), 'old holder bytes\n');
      git(winnerRoot, 'add', 'staged.txt');
      const stopped = verifiedStop(winner, 'attempt-1');
      recordInventory(inventory, winner, stopped, '2026-01-01T00:00:00.000Z');
      const saved = store.capture(winner, 'winner-dirty', stopped);
      assert.equal(await leases.recordStop(winner, stopped, saved.evidenceRef), 'released');
      replacement = binding(gogoEntry, path(gogo, 'run-replacement', 'goal-3'), 'lease-replacement', winner.leaseEpoch + 1);
      replacementRoot = createLinkedWorktree(repository, gogoEntry, replacement);
      await seedGraph(db!.pool, replacement);
      await provision(db!.pool, replacement);
      assert.deepEqual(await leases.claim(claimFixture(replacement)), { kind: 'claimed', epoch: replacement.leaseEpoch });
      const beforeBytes = readFileSync(join(replacementRoot, 'staged.txt'));
      const beforeIndex = readFileSync(trustedIndexPath(replacementRoot));
      await assert.rejects(store.restore(winner, winner, 'winner-dirty', leases), /lease_not_held/);
      assert.deepEqual(readFileSync(join(replacementRoot, 'staged.txt')), beforeBytes,
        'the old holder cannot publish after re-grant');
      assert.deepEqual(readFileSync(trustedIndexPath(replacementRoot)), beforeIndex);
    });

    await t.test('FixRoundResumesSameSessionAndTree', async () => {
      assert.ok(replacement && replacementRoot);
      const restarted = new WorkspaceLeaseCoordinator(broker, context, stopAuthority, store);
      const resumed = await restarted.requireMutation(replacement);
      assert.equal(resumed.path.executionRunId, replacement.path.executionRunId);
      assert.equal(registry.bindingFor(gogo, replacement).worktreeRoot, replacementRoot);
      const execution = (await withConnection(db!.pool, sql => sql.query(
        'SELECT body FROM v2.executions WHERE run_id=$1', [replacement!.path.executionRunId]))).rows[0]?.body as AgentExecution;
      assert.equal(replacement.sessionId, execution.sessionId);
    });

    await t.test('MutationCallbackHoldsBothPostgresLocks', async () => {
      assert.ok(replacement);
      let active: Sql | undefined;
      const observed: Pick<ConnectionBroker, 'run'> = {
        run: (caller, request, work) => broker.run(caller, request, async sql => {
          active = sql;
          try { return await work(sql); } finally { active = undefined; }
        }),
      };
      const coordinator = new WorkspaceLeaseCoordinator(observed, context, stopAuthority, store);
      await coordinator.withMutation(replacement, async guard => {
        await guard.assertHeld();
        assert.ok(active, 'publication must be inside the same open transaction');
        const { rows } = await active.query(`SELECT current_user AS role, count(*)::int AS held FROM pg_locks
          WHERE pid=pg_backend_pid() AND locktype='advisory' AND mode='ExclusiveLock' AND granted`);
        assert.deepEqual(rows, [{ role: 'v2_app', held: 2 }]);
      });
    });

    await t.test('RetryBlockedWhilePriorProcessUnconfirmedAndExpired', async () => {
      assert.ok(replacement);
      const replacementStop = verifiedStop(replacement, 'replacement-stop');
      recordInventory(inventory, replacement, replacementStop, '2026-01-01T00:00:01.000Z');
      writeFileSync(join(registry.bindingFor(gogo, replacement).worktreeRoot, 'staged.txt'), 'replacement saved\n');
      const releasedWork = store.capture(replacement, 'replacement-dirty', replacementStop);
      assert.equal(await leases.recordStop(replacement, replacementStop, releasedWork.evidenceRef), 'released');

      const expiring = expired = binding(gogoEntry, path(gogo, 'run-expiring', 'goal-4'), 'lease-expiring', replacement.leaseEpoch + 1);
      const expiringRoot = createLinkedWorktree(repository, gogoEntry, expiring);
      await seedGraph(db!.pool, expiring);
      await provision(db!.pool, expiring);
      assert.equal((await leases.claim(claimFixture(expiring, new Date(Date.now() + 1_000).toISOString()))).kind, 'claimed');
      const dirtyPath = join(expiringRoot, 'staged.txt');
      writeFileSync(dirtyPath, 'captured after ttl\n');
      git(expiringRoot, 'add', 'staged.txt');
      const otherSession = { ...expiring, sessionId: 'unbound-session' };
      const foreign = unconfirmedStop(otherSession, 'unbound-attempt');
      recordInventory(inventory, otherSession, foreign, '2026-01-01T00:00:01.000Z');
      await assert.rejects(leases.recordStop(otherSession, foreign), /lease_session_mismatch/);
      const old = unconfirmedStop(expiring, 'old-attempt');
      const current = unconfirmedStop(expiring, 'current-attempt');
      // The earlier attempt is rewritten last, as the lifecycle does when it marks a released slot.
      recordInventory(inventory, expiring, old, '2026-01-01T00:00:02.000Z');
      recordInventory(inventory, expiring, current, '2026-01-01T00:00:03.000Z');
      recordInventory(inventory, expiring, old, '2026-01-01T00:00:09.000Z');
      await assert.rejects(leases.recordStop(expiring, old), /foreign_stop_receipt/,
        'the attempt issued last is current, whatever was updated last');
      await untilExpired(db!.pool, expiring.leaseId);
      await assert.rejects(leases.requireMutation(expiring), /lease_expired/);
      const following = next = binding(gogoEntry, path(gogo, 'run-next', 'goal-5'), 'lease-next', expiring.leaseEpoch + 1);
      const nextRoot = createLinkedWorktree(repository, gogoEntry, following);
      await seedGraph(db!.pool, following);
      await provision(db!.pool, following);
      assert.equal((await leases.claim(claimFixture(following))).kind, 'busy', 'TTL never releases a live writer');
      assert.equal(await leases.recordStop(expiring, current), 'blocked');
      const beforeBytes = readFileSync(dirtyPath);
      const indexPath = trustedIndexPath(expiringRoot);
      const beforeIndex = readFileSync(indexPath);
      const restarted = new WorkspaceLeaseCoordinator(broker, context, stopAuthority, store);
      assert.deepEqual(await restarted.claim(claimFixture(following)), {
        kind: 'busy', holder: expiring.path.executionRunId, epoch: expiring.leaseEpoch,
      });

      const successorKey = [scopeKey(following.path.scope), following.path.goalId, following.path.planId,
        following.path.taskId, following.path.executionRunId];
      const { rows } = await withConnection(db!.pool, sql => sql.query(`SELECT
        (SELECT state FROM v2.leases WHERE scope_id=$1 AND lease_id=$6) AS predecessor_state,
        (SELECT count(*)::int FROM v2.executions WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5))
          AS successor_executions,
        (SELECT count(*)::int FROM v2.leases WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5))
          AS successor_leases`, [...successorKey, expiring.leaseId]));
      assert.deepEqual(rows, [{ predecessor_state: 'stop_unconfirmed', successor_executions: 0, successor_leases: 0 }]);
      assert.deepEqual(readFileSync(dirtyPath), beforeBytes);
      assert.deepEqual(readFileSync(indexPath), beforeIndex);

      const stopped = verifiedStop(expiring, current.attemptId, current.slotNonce);
      recordInventory(inventory, expiring, stopped, '2026-01-01T00:00:04.000Z');
      const saved = store.capture(expiring, 'expired-dirty', stopped);
      await assert.rejects(leases.recordStop(expiring, stopped, releasedWork.evidenceRef), /saved_work_binding_mismatch/,
        'saved work from another run cannot release this lease');
      // A transport retry issues a new attempt. Neither the late receipt nor the earlier artifact may release.
      const retry = verifiedStop(expiring, 'retry-attempt');
      recordInventory(inventory, expiring, retry, '2026-01-01T00:00:05.000Z');
      await assert.rejects(leases.recordStop(expiring, stopped, saved.evidenceRef), /foreign_stop_receipt/);
      await assert.rejects(leases.recordStop(expiring, retry, saved.evidenceRef), /foreign_saved_work_evidence/,
        'an artifact captured under another receipt of the same run cannot release');
      assert.equal((await leases.claim(claimFixture(following))).kind, 'busy');
      const retried = store.capture(expiring, 'expired-dirty', retry);
      assert.equal(await leases.recordStop(expiring, retry, retried.evidenceRef), 'released');
      assert.equal(await leases.recordStop(expiring, current), 'released', 'released is terminal for late stop_unconfirmed');
      assert.deepEqual(await leases.claim(claimFixture(following)), { kind: 'claimed', epoch: following.leaseEpoch });
      await assert.rejects(store.restore(expiring, following, 'expired-dirty', leases), /saved_work_handoff_denied/);
      const authorized = grant(expiring, following, 'expired-dirty');
      store.capture(expiring, 'ungranted-copy', retry);
      await assert.rejects(store.restore(expiring, following, 'ungranted-copy', authorized), /saved_work_handoff_denied/);
      await store.restore(expiring, following, 'expired-dirty', authorized);
      assert.equal(readFileSync(join(nextRoot, 'staged.txt'), 'utf8'), 'captured after ttl\n');
      assert.equal(git(nextRoot, 'show', ':staged.txt'), 'captured after ttl');
    });

    await t.test('PublishRetakesFenceAfterStaging', async () => {
      assert.ok(next);
      await release(next, 'next-dirty', 'next saved\n');
      const claimed = await successor(next, 'run-short', 'goal-6', new Date(Date.now() + 6_000).toISOString());
      short = claimed.bound;
      let staged = false;
      const slow = new SavedWorkStore(join(tenantRoot, 'artifacts'), gogo, registry, stopAuthority, undefined, async () => {
        staged = true;
        const locks = await withConnection(db!.pool, sql => sql.query(
          "SELECT count(*)::int AS held FROM pg_locks WHERE locktype='advisory' AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())"));
        assert.equal(locks.rows[0]?.held, 0, 'staging must not pin the publish transaction');
        await untilExpired(db!.pool, claimed.bound.leaseId);
      });
      const beforeBytes = readFileSync(join(claimed.root, 'staged.txt'));
      const beforeIndex = readFileSync(trustedIndexPath(claimed.root));
      await assert.rejects(slow.restore(next, short, 'next-dirty', grant(next, short, 'next-dirty')), /lease_expired/);
      assert.equal(staged, true, 'the lease lapsed after staging was built, not before');
      assert.deepEqual(readFileSync(join(claimed.root, 'staged.txt')), beforeBytes, 'TTL lapse during staging publishes nothing');
      assert.deepEqual(readFileSync(trustedIndexPath(claimed.root)), beforeIndex);
      assert.equal(git(claimed.root, 'status', '--porcelain=v1'), '');
    });

    await t.test('HandoffOnlyFromImmediatePredecessor', async () => {
      assert.ok(expired && next && short);
      await release(short, 'short-dirty', 'short saved\n');
      const claimed = await successor(short, 'run-later', 'goal-7');
      later = claimed.bound;
      const beforeIndex = readFileSync(trustedIndexPath(claimed.root));
      for (const [source, artifact] of [[expired, 'expired-dirty'], [next, 'next-dirty']] as const) {
        await assert.rejects(store.restore(source, later, artifact, grant(source, later, artifact)), /saved_work_handoff_denied/,
          'an earlier Goal on the same tenant and ref is not the handoff source');
      }
      assert.equal(readFileSync(join(claimed.root, 'staged.txt'), 'utf8'), 'base staged\n');
      assert.deepEqual(readFileSync(trustedIndexPath(claimed.root)), beforeIndex);
      await store.restore(short, later, 'short-dirty', grant(short, later, 'short-dirty'));
      assert.equal(readFileSync(join(claimed.root, 'staged.txt'), 'utf8'), 'short saved\n');
    });

    await t.test('FullMigrationRegistryAndReleaseFenceArePresent', async () => {
      assert.ok(later);
      const row = (await withConnection(db!.pool, sql => sql.query(`SELECT
        (SELECT count(*)::int FROM public.v2_migration_history) AS applied,
        (SELECT count(*)::int FROM pg_trigger WHERE tgname='fence_released_lease_attempts' AND NOT tgisinternal) AS fence`))).rows[0];
      assert.ok(Number(row?.applied) >= 29, 'the complete registered migration history is applied');
      assert.equal(row?.fence, 1, '0005 release fence is installed');
      // The fence must act: releasing the lease writes `unknown` for its delivery attempt without a receipt.
      const { path: runPath } = later;
      const key = [scopeKey(runPath.scope), runPath.goalId, runPath.planId, runPath.taskId, runPath.executionRunId];
      const receipts = () => withConnection(db!.pool, async sql => (await sql.query(`SELECT attempt_id, sequence::int AS sequence, status
        FROM v2.effect_receipts WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5)`, key)).rows);
      await withConnection(db!.pool, async sql => {
        await sql.query(`INSERT INTO v2.usage_reservations(scope_id,goal_id,plan_id,task_id,run_id,invocation_id,account_id,body)
          VALUES ($1,$2,$3,$4,$5,'fence-invocation','fence-account',$6)`, [...key,
          { scope: runPath.scope, invocationId: 'fence-invocation', billingAccountId: 'fence-account' }]);
        await sql.query('INSERT INTO v2.action_intents VALUES ($1,$2,$3,$4,$5,$6,$7,$8)', [...key, 'fence-action', 'fence-invocation',
          { path: runPath, logicalActionId: 'fence-action', state: 'recorded' }]);
        await sql.query(`INSERT INTO v2.delivery_attempts
          (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,invocation_id,body,lease_id,lease_epoch)
          VALUES ($1,$2,$3,$4,$5,'fence-action','fence-attempt',1,'fence-invocation',$6,$7,$8)`,
        [...key, { deliveryAttemptId: 'fence-attempt' }, later!.leaseId, later!.leaseEpoch]);
      });
      assert.deepEqual(await receipts(), [], 'a held lease leaves the attempt without a receipt');
      await release(later, 'later-dirty', 'later saved\n');
      assert.deepEqual(await receipts(), [{ attempt_id: 'fence-attempt', sequence: 1, status: 'unknown' }],
        'release fences the attempt of exactly this lease and epoch');
    });

    await t.test('RegrantDuringStagingFencesOldPublisher', async () => {
      assert.ok(later);
      const previous = await successor(later, 'run-staging', 'goal-8');
      const authorized = grant(later, previous.bound, 'later-dirty');
      const beforeIndex = readFileSync(trustedIndexPath(previous.root));
      let replacementTree: string | undefined;
      const interrupted = new SavedWorkStore(join(tenantRoot, 'artifacts'), gogo, registry, stopAuthority, undefined,
        async () => {
          const stopped = verifiedStop(previous.bound, 'staging-stop');
          recordInventory(inventory, previous.bound, stopped, new Date().toISOString());
          const evidence = store.capture(previous.bound, 'before-publish', stopped);
          assert.equal(await leases.recordStop(previous.bound, stopped, evidence.evidenceRef), 'released');
          const current = await successor(previous.bound, 'run-new-holder', 'goal-9');
          replacementTree = current.root;
          writeFileSync(join(current.root, 'staged.txt'), 'new holder bytes\n');
          git(current.root, 'add', 'staged.txt');
        });
      await assert.rejects(interrupted.restore(later, previous.bound, 'later-dirty', authorized), /lease_not_held/);
      assert.ok(replacementTree);
      assert.equal(readFileSync(join(previous.root, 'staged.txt'), 'utf8'), 'base staged\n');
      assert.deepEqual(readFileSync(trustedIndexPath(previous.root)), beforeIndex);
      assert.equal(readFileSync(join(replacementTree, 'staged.txt'), 'utf8'), 'new holder bytes\n');
      assert.equal(git(replacementTree, 'show', ':staged.txt'), 'new holder bytes');
    });

    await t.test('TenantRootsRemainPrivate', () => {
      const bRepo = initializeRepository(temporary, 'b-origin');
      const bRoot = join(temporary, 'tenants', 'b');
      const bEntry = manifest(productB, bRepo, bRoot, join(bRoot, 'trees'), 'b-credential');
      const bBinding = binding(bEntry, path(productB, 'b-run'), 'b-lease', 1);
      createLinkedWorktree(bRepo, bEntry, bBinding);
      const tenants = new TrustedWorkspaceRegistry([gogoEntry, bEntry]);
      assert.throws(() => tenants.assertPath(productB, replacement!, 'staged.txt'), /workspace_tenant_denied/);
      assert.equal(tenants.bindingFor(productB, bBinding).credentialRef, 'b-credential');
    });

    await t.test('ProductionDenyHasZeroWorkspaceEffects', async () => {
      const before = { bindings: await count(db!.pool, 'execution_bindings'), leases: await count(db!.pool, 'leases'),
        executions: await count(db!.pool, 'executions') };
      for (const operation of operations) assert.deepEqual(await submitExecution(executionRequest({ operation })),
        { status: 'denied', reason: 'policy_unavailable' });
      assert.deepEqual({ bindings: await count(db!.pool, 'execution_bindings'), leases: await count(db!.pool, 'leases'),
        executions: await count(db!.pool, 'executions') }, before);
    });
    const { pool, uri } = db;
    await t.test('G4 #272 Telegram catalog poll and publication replay', { timeout: 60_000 }, async suite => {
      const catalog = await import('./telegram-catalog-replay.ts');
      await catalog.withCatalogDatabase(pool, uri, temporary, catalogDb => catalog.telegramCatalogPollCases(suite, catalogDb, repository));
    });
  } finally {
    if (db) await db.stop();
    rmSync(temporary, { recursive: true, force: true });
  }
});
