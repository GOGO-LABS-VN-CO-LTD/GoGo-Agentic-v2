import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import { sandboxPublishArguments } from '../../src/contracts/execution.ts';
import { AgentExecutionSchema, ApprovalSchema, EventSchema, LeaseSchema } from '../../src/contracts/domain.ts';
import { configureExecution } from '../../src/execution/adapter.ts';
import { submitExecution } from '../../src/execution/index.ts';
import { ProcessLifecycle } from '../../src/execution/internal/process-lifecycle.ts';
import type { Pull } from '../../src/execution/internal/publisher.ts';
import { createLinkedWorktree, workspaceEntry } from '../../src/execution/internal/worktrees.ts';
import { WorkspaceLeaseCoordinator } from '../../src/execution/internal/workspace-leases.ts';
import { ExecutionInventory } from '../../src/execution/internal/inventory.ts';
import { InventoryStopAuthority } from '../../src/execution/internal/saved-work.ts';
import { DockerLauncher } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { requireReplanReconciliation } from '../../src/persistence/replan.ts';
import { FileDenialJournal, genesis } from '../../src/persistence/journal.ts';
import { PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { authenticate, gogo, grant, hash, organization, owner, ownerGrant, planAuthority, productB, run, start, task, worker, workspace } from '../contracts/fixtures.ts';
import { bootId, daemon, image, limits } from '../execution/fake-daemon.ts';
import { executionRequest } from '../execution/fixtures.ts';
import { fixtureDeployment, provision, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';

export const g5EntryVariants = ['host_preload', 'host_preload_unsafe_diff', 'host_preload_probe_lost', 'host_preload_descendant', 'publish', 'revoked', 'unsafe_diff', 'unconfirmed_stop', 'credential_cleanup',
  'provider_busy', 'moved_head', 'interrupted_cleanup', 'revoked_at_claim', 'expired_publish', 'interrupted_claim',
  'bad_mount', 'bad_identity', 'expired_before_push', 'expired_before_pull', 'interrupted_claim_successor', 'prepared_only'] as const;
export type G5EntryVariant = typeof g5EntryVariants[number];

export async function g5EntryCase(t: TestContext, admin: ConnectionPool, app: ConnectionPool,
  variant: G5EntryVariant = 'publish', appUri?: string) {
  const subprocess = variant.startsWith('host_preload');
  const interruptedClaim = variant === 'interrupted_claim' || variant === 'interrupted_claim_successor';
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'g5-entry-fixture-')));
  const slots = new ProviderSlots(join(root, 'slots.sqlite'));
  t.after(() => { slots.close(); rmSync(root, { recursive: true, force: true }); });
  const repository = join(root, 'repo');
  const file = subprocess ? 'g5-proof.txt' : 'README.md';
  execFileSync('git', ['init', '--quiet', '-b', 'sandbox-base', '--template=', repository]);
  execFileSync('git', ['-C', repository, 'config', 'user.name', 'G5 Fixture']);
  execFileSync('git', ['-C', repository, 'config', 'user.email', 'g5@example.test']);
  writeFileSync(join(repository, file), 'G5 fixture baseline\n');
  writeFileSync(join(repository, 'package.json'), '{"name":"g5-entry-fixture","private":true}\n');
  execFileSync('git', ['-C', repository, 'add', '--', file, 'package.json']);
  execFileSync('git', ['-C', repository, 'commit', '--quiet', '-m', 'fixture']);
  const tenantRoot = subprocess ? root : join(root, 'tenant');
  const treeParent = subprocess ? join(root, 'work', 'tenant') : tenantRoot;
  mkdirSync(treeParent, { recursive: true });
  const workspaceSpec = workspaceEntry({ scope: gogo, repository, ref: 'sandbox-base', tenantRoot,
    worktreeRoot: join(treeParent, 'trees'), credentialRef: 'gogo-credential', allowedPaths: [file] });
  const { repositoryId, baseOid: baseSha, canonicalRef: baseRef, worktreeId } = workspaceSpec;
  const write = { key: 'update-readme', baseSha, baseRef, file };
  const target = subprocess
    ? { repositoryId: 1476144936, installationId: 187497840, owner: 'GOGO-LABS-VN-CO-LTD', repo: 'GoGo-Agentic-v2-sandbox' }
    : { repositoryId: 123, installationId: 42, owner: 'gogo-fixture', repo: 'sandbox' };
  const publishGrant = grant(worker, { version: 1, capabilityId: 'g5-publish', purpose: 'execution', action: 'dispatch',
    exportAllowed: false, resource: { scope: gogo, kind: 'repository', resourceId: repositoryId } }, 'g5-repository-grant');
  const publishAction = { capability: publishGrant.capability, argumentsDigest: sandboxPublishArguments(write, target.repositoryId),
    grant: { grantId: publishGrant.grantId, revision: publishGrant.revision, revokeEpoch: publishGrant.revokeEpoch }, tool: null };
  const plan = planAuthority([{ ...task, repositoryId, baseRevision: baseSha, allowedPaths: [file],
    allowedActions: [publishAction] }]).plan;
  plan.planning.repositories[0]!.installationId = String(target.installationId);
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
  if (subprocess) {
    assert.ok(appUri);
    const state = join(root, 'private');
    const save = (name: string, data: string | Buffer) => {
      const path = join(state, name);
      writeFileSync(path, data, { mode: 0o600 });
      return path;
    };
    const folder = (path: string) => {
      mkdirSync(path, { recursive: true, mode: 0o700 });
      return path;
    };
    folder(state);
    folder(join(root, '.codex'));
    writeFileSync(join(root, '.codex', 'auth.json'), '{"fixture":"codex-auth"}', { mode: 0o600 });
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const { privateKey: signingKey, publicKey } = generateKeyPairSync('ed25519');
    const key = save('app.pem', privateKey.export({ format: 'pem', type: 'pkcs8' }));
    const input = save('request.json', JSON.stringify(request));
    const effects = join(root, 'effects.json');
    const manifest = { request, workspace: workspaceSpec, subject: worker,
      agentId: 'g5-codex', queueId: binding.queueId, agentGrant: { grantId: agentGrant.grantId, revision: agentGrant.revision,
        revokeEpoch: agentGrant.revokeEpoch }, approvalGrantPolicyVersion: ownerGrant.policyVersion,
      prompt: 'Write the approved run ID to g5-proof.txt.', timeoutMs: 60_000 };
    const claims = { channel: 'worker', ...credentials, subject: worker, requestDigest: canonicalDigest(request),
      expiresAt: new Date(Date.now() + 10 * 60_000).toISOString() };
    const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), signingKey).toString('base64url');
    const journalKey = randomBytes(32);
    const journalRoot = folder(join(state, 'journal'));
    const journalWitness = join(folder(join(state, 'witness')), 'head.json');
    await new FileDenialJournal(journalRoot, journalWitness, journalKey).initialize();
    const ledgerPath = join(state, 'publish.sqlite');
    const inventoryRoot = folder(join(state, 'inventory'));
    const env = { G5_TEST_ROOT: root, G5_TEST_TREE: tree, G5_TEST_EFFECTS: effects, G5_TEST_REQUEST: input,
      G5_TEST_UNSAFE_DIFF: variant === 'host_preload_unsafe_diff' ? '1' : '',
      G5_TEST_PROBE_UNAVAILABLE: '',
      G5_TEST_PROBE_LOST: variant === 'host_preload_probe_lost' ? '1' : '',
      G5_TEST_DESCENDANT: variant === 'host_preload_descendant' ? '1' : '',
      G5_MANIFEST_PATH: save('approved.json', JSON.stringify(manifest)),
      G5_POLICY_PATH: save('policy.json', JSON.stringify(fixtureDeployment)),
      G5_PG_CONFIG_PATH: save('pg.json', JSON.stringify({ url: appUri })),
      G5_JOURNAL_ROOT: journalRoot, G5_JOURNAL_WITNESS: journalWitness, G5_JOURNAL_KEY: save('journal.key', journalKey),
      G5_WORKER_PROOF: save('worker.json', JSON.stringify({ claims, signature })),
      G5_WORKER_PUBLIC_KEY: save('worker.pub', publicKey.export({ format: 'pem', type: 'spki' })),
      G5_INVENTORY_ROOT: inventoryRoot, G5_ARTIFACT_ROOT: folder(join(state, 'artifacts')),
      G5_SLOT_PATH: join(state, 'slots.sqlite'), G5_LEDGER_PATH: ledgerPath,
      G5_CREDENTIAL_STATE: folder(join(state, 'credentials')), G5_CREDENTIAL_REF: binding.credentialId,
      G5_CREDENTIAL_TENANT: canonicalDigest(request.path.scope),
      G5_DOCKER_BINARY: join(root, 'fixture-docker'), G5_COLIMA_BINARY: join(root, 'fixture-colima'),
      G5_DAEMON_ID: 'daemon-1', G5_BOOT_ID: bootId, G5_HOST_ID: 'g5-fixture', G5_EGRESS_PREFIX: 'g5-fixture',
      G5_WORKLOAD_IMAGE: image, G5_EGRESS_IMAGE: `sha256:${'b'.repeat(64)}`,
      G5_GITHUB_PRIVATE_KEY_PATH: key, G5_GITHUB_APP_ID: '5992876', G5_GITHUB_INSTALLATION_ID: '187497840',
      G5_GITHUB_REPOSITORY_ID: '1476144936', G5_DOCKER_SOCKET: 'unix:///Users/gogo-exec/.colima/g5/docker.sock',
    };
    const preload = './src/entry/g5-host-preload.ts';
    const invoke = (overrides: Record<string, string> = {}, requestPath = input) => {
      const argv = ['--import', 'tsx', '--import', './test/integration/fixtures/g5-preload-driver.ts',
        ...(existsSync(preload) ? ['--import', preload] : []), 'src/entry/execution.ts', requestPath];
      const childEnv = { PATH: process.env.PATH, NODE_OPTIONS: process.env.NODE_OPTIONS, ...env, ...overrides };
      const secret = /PRIVATE KEY|fixture-installation-token|codex-auth/u;
      assert.doesNotMatch(JSON.stringify([argv, childEnv]), secret);
      const child = spawnSync(process.execPath, argv, { encoding: 'utf8', timeout: 25_000, env: childEnv });
      assert.ifError(child.error);
      assert.doesNotMatch(child.stdout + child.stderr, secret);
      const recorded = readFileSync(effects, 'utf8');
      assert.doesNotMatch(recorded, secret);
      const { launches, pushes, pulls, sha, probeCounts, workload, workloadMounts } = JSON.parse(recorded) as {
        launches: number; pushes: number; pulls: number; sha: string; probeCounts: number;
        workload: string[]; workloadMounts: { Type: string; Source: string; Destination: string; RW: boolean }[];
      };
      assert.ok(child.stdout, JSON.stringify({ status: child.status, stderr: child.stderr, recorded }));
      const receipt = JSON.parse(child.stdout) as { status: string; reason?: string; sha?: string };
      return { status: child.status, receipt, launches, pushes, pulls, sha, probeCounts, workload, workloadMounts };
    };
    const expectedDenial = (result: ReturnType<typeof invoke>, reason: string) => {
      assert.deepEqual(result.receipt, { status: 'denied', reason });
      assert.deepEqual([result.status, result.launches, result.pushes, result.pulls], [1, 0, 0, 0]);
    };
    if (variant === 'host_preload' && existsSync(preload)) {
      await withConnection(admin, async sql => {
        assert.equal((await sql.query('DELETE FROM v2.approvals WHERE approval_id=$1', [request.approvalId])).rowCount, 1);
      });
      try { expectedDenial(invoke(), 'approval_required'); }
      finally {
        await withConnection(admin, sql => sql.query(`INSERT INTO v2.approvals
          (scope_id,goal_id,plan_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
          VALUES ($1,$2,$3,$4,$4,$5,$6,1,$7)`, [...keys, approval.approvalId, approval.commandId, digest, approval]));
      }
      const staleApproval = { ...approval, scopeEpoch: request.scopeEpoch - 1 };
      const update = (body: unknown) => withConnection(admin, sql => sql.query(
        'UPDATE v2.approvals SET body=$2 WHERE approval_id=$1', [request.approvalId, body]));
      await update(staleApproval);
      try { expectedDenial(invoke(), 'approval_required'); }
      finally { await update(approval); }
      const otherRequest = save('other.json', JSON.stringify({ ...request, repositoryId: 'f'.repeat(64) }));
      expectedDenial(invoke({}, otherRequest), 'approval_required');
      const tampered = save('tampered.json', JSON.stringify({ ...manifest, request: { ...request, sessionId: 'other-session' } }));
      expectedDenial(invoke({ G5_MANIFEST_PATH: tampered }), 'policy_unavailable');
      for (const name of Object.keys(env).filter(name => /^G5_(?!TEST_)/u.test(name))) {
        const result = invoke({ [name]: '' });
        assert.equal(result.receipt.reason, 'policy_unavailable', name);
        expectedDenial(result, 'policy_unavailable');
      }
      for (const [name, value] of Object.entries({ G5_GITHUB_APP_ID: '5992877', G5_GITHUB_INSTALLATION_ID: '187497841',
        G5_GITHUB_REPOSITORY_ID: '1476144937', G5_WORKLOAD_IMAGE: 'g5:latest', G5_EGRESS_IMAGE: 'g5-egress:latest',
        G5_DAEMON_ID: 'daemon-other', G5_DOCKER_SOCKET: 'unix:///fixture/docker.sock', G5_CREDENTIAL_REF: 'other',
        G5_CREDENTIAL_TENANT: canonicalDigest(productB),
        G5_PG_CONFIG_PATH: save('bad-pg.json', JSON.stringify({ url: appUri.replace('v2_app_fixture', 'v2_provision') })),
        G5_GITHUB_PRIVATE_KEY_PATH: save('bad.pem', 'invalid pem'), G5_TEST_PROBE_UNAVAILABLE: '1', G5_TEST_SHARE_HOME: '1',
        G5_POLICY_PATH: save('wrong-policy.json', JSON.stringify({ ...fixtureDeployment, environmentId: 'other-environment' })) })) {
        expectedDenial(invoke({ [name]: value }), 'policy_unavailable');
      }
      t.diagnostic('configuration matrix, missing/stale approval and different repository: zero launch/push/PR');
    }
    const result = invoke();
    t.diagnostic(JSON.stringify({ status: result.status, receipt: result.receipt, launches: result.launches,
      pushes: result.pushes, pulls: result.pulls, probeCounts: result.probeCounts }));
    assert.equal(result.launches, 1, 'production execution entry must launch once');
    assert.ok(result.workload.includes(image));
    assert.deepEqual(result.workloadMounts.filter(mount => mount.Type === 'bind'),
      [{ Type: 'bind', Source: tree, Destination: '/repo', RW: true, Propagation: 'rprivate' }]);
    assert.deepEqual(result.workloadMounts.filter(mount => mount.Type === 'volume').map(mount => mount.Destination),
      ['/run/egress', '/run/turn-login']);
    for (const mount of result.workloadMounts) assert.doesNotMatch(mount.Source + mount.Destination, /docker\.sock|app\.pem/u);
    if (variant !== 'host_preload') {
      assert.deepEqual(result.receipt, variant === 'host_preload_unsafe_diff' ? { status: 'denied', reason: 'workspace_path_denied' }
        : { status: 'blocked', reason: 'stop_unconfirmed' });
      assert.deepEqual([result.status, result.pushes, result.pulls], [1, 0, 0]);
      const leases = await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases'));
      assert.deepEqual(leases.rows, [{ state: variant === 'host_preload_unsafe_diff' ? 'released' : 'stop_unconfirmed' }]);
      if (variant === 'host_preload_descendant') {
        assert.equal(result.probeCounts, 1);
        const [record] = new ExecutionInventory(inventoryRoot).list();
        assert.equal(record?.phase, 'quarantined');
        assert.ok(record.stop?.outcome === 'stop_unconfirmed' && record.stop.reason === 'descendants_remaining');
        const providerSlots = new ProviderSlots(env.G5_SLOT_PATH);
        try { assert.equal(providerSlots.read('codex')?.state, 'quarantined'); }
        finally { providerSlots.close(); }
      }
      return;
    }
    assert.deepEqual([result.status, result.pushes, result.pulls, result.probeCounts], [0, 1, 1, 1]);
    assert.equal(result.receipt.status, 'published');
    const inventory = new ExecutionInventory(inventoryRoot).list();
    assert.equal(inventory.length, 1);
    assert.equal(inventory[0]?.stop?.outcome, 'verified_stopped');
    assert.equal(inventory[0]?.stop?.observation.hostProcesses, 0);
    const db = new DatabaseSync(ledgerPath, { readOnly: true });
    try {
      const stored = db.prepare('SELECT prepared FROM g5_publish').get();
      const prepared: unknown = JSON.parse(String(stored?.prepared));
      assert.ok(prepared && typeof prepared === 'object' && 'sha' in prepared);
      assert.equal(prepared.sha, result.sha);
      assert.equal(result.receipt.sha, result.sha);
    } finally { db.close(); }
    assert.equal(execFileSync('git', ['-C', tree, 'diff-tree', '--no-commit-id', '-r', '--name-only', result.sha], { encoding: 'utf8' }), file + '\n');
    const replay = invoke();
    assert.deepEqual(replay.receipt, result.receipt);
    assert.deepEqual([replay.status, replay.launches, replay.pushes, replay.pulls], [0, 1, 1, 1]);
    t.diagnostic('new subprocess replay: same PR/SHA, cumulative launch/push/PR 1/1/1');
    return;
  }
  let entered!: () => void;
  const stageEntered = new Promise<void>(resolve => { entered = resolve; });
  let resume!: () => void;
  const freeStage = new Promise<void>(resolve => { resume = resolve; });
  let removeEntered!: () => void;
  const removePending = new Promise<void>(resolve => { removeEntered = resolve; });
  let resumeRemove!: () => void;
  const freeRemove = new Promise<void>(resolve => { resumeRemove = resolve; });
  let removeCalls = 0;
  const inventoryRoot = join(tenantRoot, 'inventory');
  const expire = (at = new Date(Date.now() - 1000).toISOString()) => withConnection(admin,
    sql => sql.query(`UPDATE v2.leases SET expires_at=$2::text::timestamptz,
      body=jsonb_set(jsonb_set(body,'{expiresAt}',to_jsonb($2::text)), '{acquiredAt}', to_jsonb($3::text))
      WHERE lease_id=$1`, [request.leaseId, at, new Date(Date.parse(at) - 60_000).toISOString()]));
  let leaseExpiredAtWrite = false;
  const fake = daemon({
    ...(variant === 'bad_mount' && { inspectFault: 'mount' as const }),
    ...(variant === 'bad_identity' && { inspectFault: 'identity' as const }),
    exitAfterRelease: 0,
    onRelease: () => {
      writeFileSync(join(tree, file), 'Approved README change\n');
      if (variant === 'unsafe_diff') writeFileSync(join(tree, 'package.json'), '{}\n');
    },
    ...(['publish', 'interrupted_cleanup', 'expired_publish'].includes(variant) && { beforeRemove: async () => {
      if (++removeCalls !== 1) return;
      if (variant === 'interrupted_cleanup') throw new Error('caller_interrupted_before_rm');
      removeEntered();
      await freeRemove;
    } }),
  });
  const verifier = new DockerLauncher(fake.client, { image, daemonId: 'daemon-1', egressImage: image,
    credentialState: join(root, 'credentials'), operatorHome: root, egressPrefix: 'fixture' });
  let delivered = 0;
  let connections = 0;
  let pushes = 0;
  let creates = 0;
  let branch: string | null = null;
  let pull: Pull | undefined;
  let readbackUnavailable = false;
  let headReadsAfterPush = 0;
  const revoke = () => withConnection(admin, sql => sql.query(
    'UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
    [scope, ownerGrant.grantId]));
  let revokedAfterAdmission = false;
  const executionPool = {
    end: () => app.end(),
    connect: async () => {
      const client = await app.connect();
      let checkedOwnerApproval = false;
      let preparedDelivery = false;
      const query: typeof client.query = async (statement, params) => {
        if (variant === 'prepared_only') {
          if (preparedDelivery && statement === 'COMMIT') throw new Error('caller_interrupted_before_delivery_commit');
          const result = await client.query(statement, params);
          if (statement.includes('INSERT INTO v2.delivery_attempts')) preparedDelivery = true;
          return result;
        }
        if (variant === 'revoked_at_claim' && !revokedAfterAdmission) {
          const result = await client.query(statement, params);
          if (statement.includes('v2.control_grant') && params?.[1] === ownerGrant.grantId) {
            checkedOwnerApproval = result.rows[0]?.allowed === true;
          }
          if (checkedOwnerApproval && statement === 'COMMIT') {
            // Revoke between admission and claim, after admission releases the shared policy gate.
            await revoke();
            revokedAfterAdmission = true;
          }
          return result;
        }
        return client.query(leaseExpiredAtWrite
          ? statement.replace('expires_at <= clock_timestamp() AS expired', "expires_at <= 'infinity'::timestamptz AS expired")
          : statement, params);
      };
      return { query, release: () => client.release() };
    },
  };
  configureExecution({ pool: executionPool, policy: fixtureDeployment, journal, credentials, verify, subject: worker,
    request, workspace: workspaceSpec, queueId: binding.queueId, agentId: 'g5-codex', agentGrant: {
      grantId: agentGrant.grantId, revision: agentGrant.revision, revokeEpoch: agentGrant.revokeEpoch },
    approvalGrantPolicyVersion: ownerGrant.policyVersion, prompt: 'Update the approved README.md', timeoutMs: 60_000,
    inventoryRoot, artifactRoot: join(tenantRoot, 'artifacts'),
    ledgerPath: join(tenantRoot, 'publish.sqlite'), target,
    createLifecycle: inventory => {
      const lifecycle = new ProcessLifecycle(fake.client, slots, inventory, { image, hostId: 'g5-fixture', bootId,
      daemonId: 'daemon-1', limits, processProbe: () => variant === 'unconfirmed_stop' ? 1 : 0, workspaceLauncher: {
        stageG5: async () => {
          delivered++;
          entered();
          if (variant !== 'revoked_at_claim') await freeStage;
          return { args: [], mounts: [], cleanup: () => Promise.resolve(variant !== 'credential_cleanup') };
        },
        recoverG5Credentials: () => Promise.resolve(true),
        verifyG5Container: verifier.verifyG5Container.bind(verifier),
      } });
      if (!interruptedClaim) return lifecycle;
      return { start: () => Promise.reject(new Error('caller_interrupted_after_claim')),
        supervise: lifecycle.supervise.bind(lifecycle), reconcileFinished: lifecycle.reconcileFinished.bind(lifecycle) };
    },
    connect: connection => {
      assert.deepEqual(connection, target);
      connections++;
      return Promise.resolve({
        readRef: ref => {
          if (ref === baseRef) {
            if (variant === 'expired_before_push' || variant === 'expired_before_pull' && pushes === 1) {
              leaseExpiredAtWrite = true;
            }
            return Promise.resolve(baseSha);
          }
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
  if (variant === 'publish') {
    const setIntakeDigest = (digest: string | null) => withConnection(admin, sql => sql.query(
      'UPDATE v2.goal_heads SET intake_digest=$3 WHERE scope_id=$1 AND goal_id=$2', [...keys.slice(0, 2), digest]));
    await setIntakeDigest(canonicalDigest('g5-pending-intake'));
    assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
    assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.leases'))).rowCount, 0);
    assert.equal(delivered, 0);
    assert.deepEqual(fake.calls, []);
    await setIntakeDigest(null);
  }
  if (variant === 'revoked' || variant === 'revoked_at_claim') {
    if (variant === 'revoked') await revoke();
    assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
    if (variant === 'revoked_at_claim') assert.equal(revokedAfterAdmission, true);
    assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.leases'))).rowCount, 0);
    assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.executions'))).rowCount, 0);
    assert.equal(fake.calls.length, 0);
    assert.deepEqual({ delivered, pushes, creates }, { delivered: 0, pushes: 0, creates: 0 });
    return;
  }
  assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.leases'))).rowCount, 0);
  if (interruptedClaim) {
    await assert.rejects(submitExecution(request), /caller_interrupted_after_claim/);
    const inventory = new ExecutionInventory(inventoryRoot);
    assert.deepEqual(inventory.list(), []);
    assert.deepEqual(fake.calls, []);
    assert.deepEqual(await submitExecution(request), { status: 'busy', holder: run.executionRunId, epoch: request.leaseEpoch });
    await expire();
    if (variant === 'interrupted_claim') {
      assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'never_started' });
      assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'never_started' });
    }
    assert.deepEqual(fake.calls, []);

    const { rows: [previous] } = await withConnection(admin, sql => sql.query(
      'SELECT e.body AS execution,l.body AS lease FROM v2.executions e JOIN v2.leases l USING (scope_id,goal_id,plan_id,task_id,run_id)'));
    const leaseId = 'g5-next-lease';
    const execution = AgentExecutionSchema.parse(previous?.execution);
    const successor = { ...run, executionRunId: 'g5-next-run' };
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.execution_bindings(scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scope, binding.queueId, binding.credentialId, repositoryId, worktreeId, leaseId, { ...binding, leaseId }]);
    });
    const leases = new WorkspaceLeaseCoordinator(principals.transactions, context, new InventoryStopAuthority(inventory),
      { assertEvidence: () => assert.fail('never_started requires no saved work') });
    assert.deepEqual(await leases.claim({
      binding: { version: 1, path: successor, worktreeId, repositoryId, canonicalRef: baseRef, baseOid: baseSha,
        allowedPathsDigest: workspaceSpec.allowedPathsDigest, credentialRef: binding.credentialId,
        queueId: binding.queueId, sessionId: request.sessionId,
        leaseId, leaseEpoch: request.leaseEpoch + 1 },
      execution: { ...execution, path: successor, leaseEpoch: request.leaseEpoch + 1,
        invocationId: 'g5-next-invocation', isolation: { ...execution.isolation, leaseId } },
      lease: { ...LeaseSchema.parse(previous?.lease), path: successor, leaseId, epoch: request.leaseEpoch + 1,
        state: 'held', expiresAt: new Date(Date.now() + 60_000).toISOString() },
    }), { kind: 'claimed', epoch: request.leaseEpoch + 1 });
    assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'never_started' });
    assert.deepEqual(fake.calls, []);
    const states = await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases ORDER BY epoch'));
    assert.deepEqual(states.rows, [{ state: 'released' }, { state: 'held' }]);
    return;
  }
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
  await Promise.race([stageEntered, first.then(result => assert.fail('caller finished before staging: ' + JSON.stringify(result)))]);
  try {
    assert.deepEqual(await submitExecution(request), { status: 'busy', holder: run.executionRunId, epoch: request.leaseEpoch });
    assert.equal(delivered, 1);
    assert.equal(fake.calls.filter(call => call[0] === 'create').length, 0);
  } finally { resume(); }
  if (variant === 'bad_mount' || variant === 'bad_identity') {
    const outcome = await first.catch(error => error as unknown);
    assert.equal(fake.calls.filter(call => call[0] === 'exec' && call.includes('release')).length, 0);
    assert.deepEqual(outcome, { status: 'blocked',
      reason: variant === 'bad_mount' ? 'execution_failed' : 'stop_unconfirmed' });
    assert.deepEqual({ pushes, creates }, { pushes: 0, creates: 0 });
    return;
  }
  if (variant === 'expired_before_push' || variant === 'expired_before_pull') {
    await assert.rejects(first, /lease_expired/);
    await expire();
    if (variant === 'expired_before_push') {
      for (let retry = 0; retry < 2; retry++) {
        assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'execution_attempt_finished' });
      }
      await withConnection(admin, sql => requireReplanReconciliation(sql, run));
    } else {
      branch = null; // Missing remote state cannot disprove a dispatched push.
      await assert.rejects(submitExecution(request), /lease_expired/);
    }
    const receipts = await withConnection(admin, sql => sql.query('SELECT status FROM v2.effect_receipts'));
    assert.deepEqual(receipts.rows, variant === 'expired_before_push' ? [{ status: 'absent' }] : []);
    assert.deepEqual({ pushes, creates }, { pushes: variant === 'expired_before_push' ? 0 : 1, creates: 0 });
    return;
  }
  if (variant === 'unsafe_diff') {
    const denied = { status: 'denied', reason: 'workspace_path_denied' };
    assert.deepEqual(await first, denied);
    execFileSync('git', ['-C', tree, 'restore', 'package.json']);
    assert.deepEqual(await submitExecution(request), denied);
    const state = await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases WHERE lease_id=$1', [request.leaseId]));
    assert.deepEqual(state.rows, [{ state: 'released' }]);
    await withConnection(admin, sql => requireReplanReconciliation(sql, run));
    assert.deepEqual({ delivered, connections, pushes, creates }, { delivered: 1, connections: 0, pushes: 0, creates: 0 });
    return;
  }
  if (variant === 'prepared_only') {
    await assert.rejects(first, /caller_interrupted_before_delivery_commit/);
    await expire();
    const finished = { status: 'blocked', reason: 'execution_attempt_finished' };
    assert.deepEqual(await submitExecution(request), finished);
    assert.deepEqual(await submitExecution(request), finished);
    const state = await withConnection(admin, sql => sql.query(`SELECT state,
      (SELECT count(*)::int FROM v2.delivery_attempts) AS deliveries,
      (SELECT count(*)::int FROM v2.effect_receipts) AS receipts FROM v2.leases WHERE lease_id=$1`, [request.leaseId]));
    assert.deepEqual(state.rows, [{ state: 'released', deliveries: 0, receipts: 0 }]);
    await withConnection(admin, sql => requireReplanReconciliation(sql, run));
    assert.deepEqual({ delivered, connections, pushes, creates }, { delivered: 1, connections: 1, pushes: 0, creates: 0 });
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

  if (variant === 'expired_publish') await expire();
  const result = await submitExecution(request);
  if (variant === 'expired_publish') {
    assert.deepEqual(result, { status: 'published', ...pull });
    const deliveries = await withConnection(admin, sql => sql.query(`SELECT a.body->>'sha' AS sha, r.status
      FROM v2.delivery_attempts a JOIN v2.effect_receipts r USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
      WHERE a.lease_id=$1 AND a.attempt_id=$2`, [request.leaseId, request.attemptId]));
    assert.deepEqual(deliveries.rows, [{ sha: pull?.sha, status: 'confirmed' }]);
  }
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
