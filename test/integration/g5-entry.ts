import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import { sandboxPublishArguments } from '../../src/contracts/execution.ts';
import { ApprovalSchema, EventSchema } from '../../src/contracts/domain.ts';
import { configureExecution } from '../../src/execution/adapter.ts';
import { submitExecution } from '../../src/execution/index.ts';
import { ProcessLifecycle } from '../../src/execution/internal/process-lifecycle.ts';
import type { Pull } from '../../src/execution/internal/publisher.ts';
import { createLinkedWorktree, workspaceEntry } from '../../src/execution/internal/worktrees.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { authenticate, gogo, grant, hash, organization, owner, ownerGrant, planAuthority, productB, run, start, task, worker, workspace } from '../contracts/fixtures.ts';
import { bootId, daemon, image, limits } from '../execution/fake-daemon.ts';
import { executionRequest } from '../execution/fixtures.ts';
import { fixtureDeployment, provision, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';

export async function g5EntryCase(t: TestContext, admin: ConnectionPool, app: ConnectionPool,
  variant: 'publish' | 'revoked' | 'unsafe_diff' | 'unconfirmed_stop' | 'credential_cleanup' | 'provider_busy' | 'moved_head' | 'interrupted_cleanup' = 'publish') {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'g5-entry-fixture-')));
  const slots = new ProviderSlots(join(root, 'slots.sqlite'));
  t.after(() => { slots.close(); rmSync(root, { recursive: true, force: true }); });
  const repository = join(root, 'repo');
  execFileSync('git', ['clone', '--quiet', '--local', '--no-hardlinks', '--no-checkout', process.cwd(), repository]);
  execFileSync('git', ['-C', repository, 'branch', 'sandbox-base', 'HEAD']);
  const tenantRoot = join(root, 'tenant');
  mkdirSync(tenantRoot);
  const file = 'README.md';
  const workspaceSpec = workspaceEntry({ scope: gogo, repository, ref: 'sandbox-base', tenantRoot,
    worktreeRoot: join(tenantRoot, 'trees'), credentialRef: 'gogo-credential', allowedPaths: [file] });
  const { repositoryId, baseOid: baseSha, canonicalRef: baseRef, worktreeId } = workspaceSpec;
  const write = { key: 'update-readme', baseSha, baseRef, file };
  const target = { repositoryId: 123, installationId: 42, owner: 'gogo-fixture', repo: 'sandbox' };
  const publishGrant = grant(worker, { version: 1, capabilityId: 'g5-publish', purpose: 'execution', action: 'dispatch',
    exportAllowed: false, resource: { scope: gogo, kind: 'repository', resourceId: repositoryId } }, 'g5-repository-grant');
  const publishAction = { capability: publishGrant.capability, argumentsDigest: sandboxPublishArguments(write, target.repositoryId),
    grant: { grantId: publishGrant.grantId, revision: publishGrant.revision, revokeEpoch: publishGrant.revokeEpoch }, tool: null };
  const plan = planAuthority([{ ...task, repositoryId, baseRevision: baseSha, allowedPaths: [file],
    allowedActions: [publishAction] }]).plan;
  plan.planning.repositories[0]!.installationId = '42';
  const digest = planDigest(plan);
  const approval = ApprovalSchema.parse({ version: 1, canonicalizationVersion: 1, approvalId: 'approval-1',
    path: plan.path, taskId: null, owner, authorization: { grantId: ownerGrant.grantId, revision: ownerGrant.revision, revokeEpoch: ownerGrant.revokeEpoch },
    decision: 'approve', planDigest: digest, effectiveConfigDigest: hash, grantSnapshotDigest: hash,
    scopeEpoch: 3, planRevision: 1, decidedAt: start, commandId: 'approve-g5' });
  const event = EventSchema.parse({ version: 1, path: { scope: gogo, goalId: run.goalId }, kind: 'approval',
    eventId: approval.commandId, commandId: approval.commandId, correlationId: approval.commandId, sequence: 1,
    scopeEpoch: 3, occurredAt: start, reference: { evidenceId: approval.approvalId, revision: 1, digest: canonicalDigest(approval) } });
  const request = executionRequest({ planDigest: digest, repositoryId, worktreeId, write });
  const agentGrant = grant(worker, { version: 1, capabilityId: 'g5-codex', purpose: 'execution', action: 'use', exportAllowed: false,
    resource: { scope: gogo, kind: 'agent', resourceId: 'g5-codex' } }, 'g5-codex-grant');
  const seedWorker = authenticate('worker');
  const seedOwner = authenticate('owner');
  const scope = scopeKey(gogo);
  const keys = [scope, run.goalId, run.planId];
  const lineage = 'e4afe06a-cc55-4edb-9a74-908bf1eab890';
  const order = { lineage, sequence: 1, token: canonicalDigest('g5-executing') };
  const journal = { head: () => Promise.resolve(genesis) };
  const verify = ({ externalId, sessionId }: { externalId: string; sessionId: string }) =>
    Promise.resolve({ externalId, channel: 'worker' as const, sessionId });
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, verify);
  const binding = { version: 1, scope: gogo, queueId: 'queue-1', credentialId: 'gogo-credential',
    repositoryId, worktreeId: request.worktreeId, leaseId: request.leaseId };
  await withConnection(admin, client => transaction(client, async sql => {
    for (const parent of [organization, workspace, gogo]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(parent));
    }
    for (const [subject, role, purposes] of [[owner, 'owner', ['owner-review']], [worker, 'service', ['command', 'execution']]] as const) {
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,$4,3,$5,ARRAY['command','dispatch'])`, [scope, subject.principalId, subject.actorId, role, purposes]);
    }
    await sql.query('UPDATE v2.recovery_gate SET is_open=true, watermark=$1, head=$2', [genesis.sequence, genesis.hash]);
    await sql.query('INSERT INTO v2.goals(scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)',
      [scope, run.goalId, owner.principalId, owner.actorId, { version: 1, path: { scope: gogo, goalId: run.goalId },
        owner, environmentId: fixtureDeployment.environmentId, phase: 'executing', workflowSequence: 1,
        projectionLag: 0, objective: 'Edit the approved file', createdAt: start }]);
    await sql.query(`INSERT INTO v2.plan_versions(scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
      VALUES ($1,$2,$3,1,$4,$5,$6)`, [...keys, digest, plan, planBytes(plan)]);
    await sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', [...keys, run.taskId]);
    await sql.query(`INSERT INTO v2.goal_heads(scope_id,goal_id,plan_id,scope_epoch,revision,sequence,workflow_key,
      workflow_lineage,workflow_sequence,workflow_token,workflow_phase,workflow_approval_requested)
      VALUES ($1,$2,$3,3,1,1,$4,$5,1,$6,'executing',true)`,
    [...keys, workflowKey(fixtureDeployment.environmentId, event.path), order.lineage, order.token]);
    await sql.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
      [scope, run.goalId, approval.commandId, owner.actorId, owner.principalId, canonicalDigest(approval), event]);
    await sql.query('INSERT INTO v2.outbox(scope_id,goal_id,sequence,command_id,event_id,body) VALUES ($1,$2,1,$3,$3,$4)',
      [scope, run.goalId, approval.commandId, event]);
    await sql.query(`INSERT INTO v2.approvals
      (scope_id,goal_id,plan_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
      VALUES ($1,$2,$3,$4,$4,$5,$6,1,$7)`, [...keys, approval.approvalId, approval.commandId, digest, approval]);
  }));
  await provision(admin, async sql => {
    await seedFixtureIdentity(sql, { ...seedWorker, channel: 'worker' });
    await seedFixtureIdentity(sql, seedOwner);
    await storeGrant(sql, { ...ownerGrant, issuedAt: start, expiresAt: '2999-01-01T00:00:00Z' } as Extract<typeof ownerGrant, { kind: 'direct' }>,
      seedOwner);
    assert.ok(publishGrant.kind === 'direct');
    await storeGrant(sql, { ...publishGrant, issuedAt: start, expiresAt: '2999-01-01T00:00:00Z' }, seedOwner);
    assert.ok(agentGrant.kind === 'direct');
    await storeGrant(sql, { ...agentGrant, issuedAt: start, expiresAt: '2999-01-01T00:00:00Z' }, seedOwner);
    await sql.query(`INSERT INTO v2.execution_bindings(scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body)
      VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scope, binding.queueId, binding.credentialId, repositoryId, request.worktreeId, request.leaseId, binding]);
  });
  const credentials = { externalId: worker.principalId, sessionId: request.sessionId };
  const context = await principals.resolve(credentials, gogo);
  assert.deepEqual(context.principal.subject, worker);
  const persisted = await withConnection(admin, sql => sql.query('SELECT body FROM v2.approvals WHERE approval_id=$1', [request.approvalId]));
  assert.deepEqual(persisted.rows[0]?.body, approval);
  await principals.transactions.run(context, { purpose: 'command', action: 'read', order }, async sql => {
    assert.equal((await sql.query('UPDATE v2.goal_heads SET admission_open=true WHERE scope_id=$1 AND goal_id=$2', keys.slice(0, 2))).rowCount, 1);
  });

  const tree = createLinkedWorktree(repository, workspaceSpec, { version: 1, path: run, repositoryId,
    canonicalRef: baseRef, baseOid: baseSha, queueId: binding.queueId, credentialRef: binding.credentialId,
    worktreeId, sessionId: request.sessionId, leaseId: request.leaseId, leaseEpoch: request.leaseEpoch,
    allowedPathsDigest: workspaceSpec.allowedPathsDigest });
  let entered!: () => void;
  const stageEntered = new Promise<void>(resolve => { entered = resolve; });
  let resume!: () => void;
  const freeStage = new Promise<void>(resolve => { resume = resolve; });
  let removeEntered!: () => void;
  const removePending = new Promise<void>(resolve => { removeEntered = resolve; });
  let resumeRemove!: () => void;
  const freeRemove = new Promise<void>(resolve => { resumeRemove = resolve; });
  let removeCalls = 0;
  const fake = daemon({ exitAfterRelease: 0, onRelease: () => {
    writeFileSync(join(tree, file), 'Approved README change\n');
    if (variant === 'unsafe_diff') writeFileSync(join(tree, 'package.json'), '{}\n');
  }, ...(['publish', 'interrupted_cleanup'].includes(variant) && { beforeRemove: async () => {
    if (++removeCalls !== 1) return;
    if (variant === 'interrupted_cleanup') throw new Error('caller_interrupted_before_rm');
    removeEntered();
    await freeRemove;
  } }) });
  let delivered = 0;
  let pushes = 0;
  let creates = 0;
  let branch: string | null = null;
  let pull: Pull | undefined;
  let readbackUnavailable = false;
  let headReadsAfterPush = 0;
  configureExecution({ pool: app, policy: fixtureDeployment, journal, credentials, verify, subject: worker,
    request, workspace: workspaceSpec, queueId: binding.queueId, agentId: 'g5-codex', agentGrant: {
      grantId: agentGrant.grantId, revision: agentGrant.revision, revokeEpoch: agentGrant.revokeEpoch },
    approvalGrantPolicyVersion: ownerGrant.policyVersion, prompt: 'Update the approved README.md', timeoutMs: 60_000,
    inventoryRoot: join(tenantRoot, 'inventory'), artifactRoot: join(tenantRoot, 'artifacts'),
    ledgerPath: join(tenantRoot, 'publish.sqlite'), target,
    createLifecycle: inventory => new ProcessLifecycle(fake.client, slots, inventory, { image, hostId: 'g5-fixture', bootId,
      daemonId: 'daemon-1', limits, processProbe: () => variant === 'unconfirmed_stop' ? 1 : 0, workspaceLauncher: {
        stageG5: async () => {
          delivered++;
          entered();
          await freeStage;
          return { args: [], mounts: [], cleanup: () => Promise.resolve(variant !== 'credential_cleanup') };
        },
        recoverG5Credentials: () => Promise.resolve(true),
        verifyG5Container: expected => Promise.resolve(expected.workdir === '/repo'
          && expected.mounts.some(mount => mount.type === 'bind' && mount.rw && mount.source === tree)),
      } }),
    connect: connection => {
      assert.deepEqual(connection, target);
      return Promise.resolve({
        readRef: ref => {
          if (ref === baseRef) return Promise.resolve(baseSha);
          if (branch && variant === 'moved_head' && ++headReadsAfterPush > 1) return Promise.resolve('e'.repeat(40));
          return Promise.resolve(branch);
        },
        findPulls: () => {
          if (readbackUnavailable) {
            readbackUnavailable = false;
            return Promise.reject(new Error('readback_unavailable'));
          }
          return Promise.resolve(pull ? [pull] : []);
        },
        push: (root, ref, expectedOld, sha) => {
          assert.equal(root, tree);
          assert.match(ref, /^refs\/heads\/g5\/[a-f0-9]{64}$/u);
          assert.equal(expectedOld, null);
          assert.equal(branch, null);
          branches(root, sha);
          pushes++;
          branch = sha;
          return Promise.reject(new Error('push_response_lost'));
        },
        createPull: (head, base) => {
          assert.ok(branch);
          assert.match(head, /^g5\/[a-f0-9]{64}$/u);
          assert.equal(base, 'sandbox-base');
          creates++;
          readbackUnavailable = true;
          pull = { number: 7, url: 'https://github.com/gogo-fixture/sandbox/pull/7', sha: branch };
          return Promise.reject(new Error('pull_response_lost'));
        },
      });
    },
  });
  const branches = (root: string, sha: string) => {
    const diff = execFileSync('git', ['-C', root, 'diff-tree', '--no-commit-id', '-r', '--name-only', sha], { encoding: 'utf8' });
    assert.equal(diff, file + '\n');
    assert.equal(execFileSync('git', ['-C', root, 'rev-parse', sha + '^'], { encoding: 'utf8' }).trim(), baseSha);
  };
  for (const invalid of [{ ...request, path: { ...request.path, scope: productB } }, { ...request, scopeEpoch: 2 }, { ...request, planDigest: hash },
    { ...request, repositoryId: 'different-repository' }, { ...request, write: { ...request.write!, baseSha: 'b'.repeat(40) } }]) {
    assert.deepEqual(await submitExecution(invalid), { status: 'denied', reason: 'approval_required' });
  }
  assert.equal(delivered, 0);
  assert.equal(fake.calls.length, 0);
  if (variant === 'revoked') {
    await withConnection(admin, sql => sql.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
      [scope, ownerGrant.grantId]));
    assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
    assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.leases'))).rowCount, 0);
    assert.equal(fake.calls.length, 0);
    assert.deepEqual({ delivered, pushes, creates }, { delivered: 0, pushes: 0, creates: 0 });
    return;
  }
  assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.leases'))).rowCount, 0);
  if (variant === 'provider_busy') {
    const other = slots.claim('codex', canonicalDigest(gogo), 'other-invocation', randomUUID());
    assert.ok(other);
    assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'never_started' });
    assert.equal(slots.read('codex')?.nonce, other.nonce);
    const leases = await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases WHERE lease_id=$1', [request.leaseId]));
    assert.deepEqual(leases.rows, [{ state: 'released' }]);
    assert.equal(fake.calls.length, 0);
    return;
  }
  const first = submitExecution(request);
  await Promise.race([stageEntered, first.then(() => assert.fail('caller finished before staging'))]);
  try {
    assert.deepEqual(await submitExecution(request), { status: 'busy', holder: run.executionRunId, epoch: request.leaseEpoch });
    assert.equal(delivered, 1);
    assert.equal(fake.calls.filter(call => call[0] === 'create').length, 0);
  } finally { resume(); }
  if (variant === 'unsafe_diff') {
    await assert.rejects(first, /workspace_path_denied/);
    assert.deepEqual({ delivered, pushes, creates }, { delivered: 1, pushes: 0, creates: 0 });
    return;
  }
  if (variant === 'unconfirmed_stop' || variant === 'credential_cleanup') {
    assert.deepEqual(await first, { status: 'blocked', reason: 'stop_unconfirmed' });
    assert.deepEqual(await submitExecution(request), { status: 'busy', holder: run.executionRunId, epoch: request.leaseEpoch });
    const held = await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases WHERE lease_id=$1', [request.leaseId]));
    assert.deepEqual(held.rows, [{ state: 'stop_unconfirmed' }]);
    assert.deepEqual({ delivered, pushes, creates }, { delivered: 1, pushes: 0, creates: 0 });
    return;
  }
  if (variant === 'moved_head') {
    await assert.rejects(first, /publish_readback_conflict/);
    assert.deepEqual({ delivered, pushes, creates }, { delivered: 1, pushes: 1, creates: 0 });
    return;
  }
  if (variant === 'interrupted_cleanup') {
    await assert.rejects(first, /caller_interrupted_before_rm/);
    await assert.rejects(submitExecution(request), /readback_unavailable/);
  } else {
    await Promise.race([removePending, first.then(() => assert.fail('caller finished before removal'))]);
    try {
      assert.deepEqual(await submitExecution(request), { status: 'busy', holder: run.executionRunId, epoch: request.leaseEpoch });
      assert.equal(removeCalls, 1);
    } finally { resumeRemove(); }
    await assert.rejects(first, /readback_unavailable/);
  }

  const result = await submitExecution(request);
  t.diagnostic(JSON.stringify(result));
  assert.equal(result.status, 'published');
  assert.deepEqual(await submitExecution(request), result);
  const realHead = branch;
  branch = 'e'.repeat(40);
  await assert.rejects(submitExecution(request), /publish_readback_conflict/);
  branch = realHead;
  assert.deepEqual({ delivered, pushes, creates }, { delivered: 1, pushes: 1, creates: 1 });
  assert.ok(fake.calls.some(call => call[0] === 'create' && call.includes('workspace-write') && call.includes('--read-only')
    && call.includes(`type=bind,src=${tree},dst=/repo`)));
  const state = await withConnection(admin, sql => sql.query('SELECT state,epoch::text FROM v2.leases WHERE lease_id=$1', [request.leaseId]));
  assert.deepEqual(state.rows, [{ state: 'released', epoch: String(request.leaseEpoch) }]);
}
