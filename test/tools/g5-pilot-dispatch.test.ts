import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, test } from 'node:test';
import type { TestContext } from 'node:test';
import { Connection } from '@temporalio/client';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { ExecutionRequestSchema, sandboxPublishArguments, stopEvidence } from '../../src/contracts/execution.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import { OPERATION_REGISTRY, rolePolicyDigest, RolePolicySchema } from '../../src/contracts/policy.ts';
import type { PolicyAuthority } from '../../src/contracts/policy.ts';
import type { ExecutionIsolation } from '../../src/contracts/scope.ts';
import { G5ManifestSchema } from '../../src/entry/g5-attempt-contracts.ts';
import { TrustedWorkspaceRegistry, workspaceEntry } from '../../src/execution/internal/worktrees.ts';
import { FileDenialJournal, genesis } from '../../src/persistence/journal.ts';
import { PolicyAdmin, PolicyGate } from '../../src/persistence/policy.ts';
import { ConnectionBroker, scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { OwnerReview } from '../../src/planning/review-ingress.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { Scheduler } from '../../src/scheduler/claim.ts';
import { configurePilotDispatch, pilotDispatchSchema, pilotPlanPath, pilotTarget, PilotBlocked, runPilotDispatch } from '../../tools/g5-pilot-dispatch.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { epoch, gogo, model, now, owner, planAuthority, planningMetadata, start, task, worker } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { ownerContext, workerContext } from '../integration/temporal-fixture.ts';

const root = realpathSync(mkdtempSync(join(tmpdir(), 'g5-dispatch-')));
after(() => rmSync(root, { recursive: true, force: true }));
const repository = join(root, 'repo');
execFileSync('git', ['init', '--quiet', '--initial-branch=main', '--object-format=sha1', repository]);
execFileSync('git', ['-C', repository, '-c', 'user.name=Pilot fixture', '-c', 'user.email=fixture@example.invalid',
  'commit', '--quiet', '--allow-empty', '--no-gpg-sign', '-m', 'Fixture sandbox base']);
const baseSha = execFileSync('git', ['-C', repository, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();

function identity(subject: typeof owner) {
  return { subject, externalId: subject.actorId, epoch, proofFile: 'unused', publicKeyFile: 'unused' };
}
const dispatch = { runId: 'pilot-fixture', createdAt: start, grantExpiresAt: now, namespace: 'pilot',
  agentId: 'pilot-agent', approvalCapabilityId: 'pilot-approval', repository, tenantRoot: root,
  worktreeRoot: join(root, 'worktrees'), credentialRef: 'pilot-credential', baseSha };
const rolePolicy = RolePolicySchema.parse({ version: 1, policyId: 'pilot-policy', operations: OPERATION_REGISTRY });
const store = { version: '1.0', passwordFile: 'unused' };
const config: PilotConfig = {
  environmentId: 'pilot-fixture', scope: gogo, rolePolicy, policyDigest: rolePolicyDigest(rolePolicy),
  identities: { owner: identity(owner), worker: identity(worker) }, database: { app: 'unused', doctor: 'unused', recovery: 'unused' },
  custody: { directory: root, witness: 'unused', keyFile: 'unused' }, inventory: { artifact: 'unused', signature: 'unused' },
  temporal: { frontendAddress: '127.0.0.1:7233', configFile: 'unused', serverDbHost: 'pg', serverDbPort: 5432,
    probeDbHost: '127.0.0.1', probeDbPort: 5432, persistence: store, visibility: store },
  dispatch,
};
const path = pilotPlanPath(config, dispatch.runId);
const taskPath = { ...path, taskId: 'g5-proof' };
const write = { key: path.goalId, baseSha, baseRef: 'refs/heads/main', file: 'g5-proof.txt' };
const { repositoryId } = workspaceEntry({ ...dispatch, scope: gogo, ref: write.baseRef, allowedPaths: [write.file] });
function direct(action: string, kind: 'repository' | 'agent', resourceId: string): Extract<Grant, { kind: 'direct' }> {
  return { version: 1, kind: 'direct', grantId: canonicalDigest({ path, action, kind }), revision: 1, revokeEpoch: 0,
    policyVersion: rolePolicy.policyId, grantor: owner, grantee: worker, granteeScope: gogo, issuedAt: start,
    expiresAt: dispatch.grantExpiresAt, delegationAllowed: false,
    capability: { version: 1, capabilityId: 'g5-' + action + '-' + kind, purpose: 'execution', action,
      exportAllowed: false, resource: { scope: gogo, kind, resourceId } } };
}
const agent = direct('use', 'agent', dispatch.agentId);
const repo = direct('dispatch', 'repository', repositoryId);
const approvalGrant = { ...repo, grantId: 'pilot-approval-grant', grantee: owner,
  capability: { ...repo.capability, capabilityId: dispatch.approvalCapabilityId, action: 'approve', purpose: 'owner-review',
    resource: { ...path, kind: 'approval' as const, taskId: null, resourceId: path.planId } } };
const ref = ({ grantId, revision, revokeEpoch }: Grant) => ({ grantId, revision, revokeEpoch });
const proofTask = { ...task, path: taskPath, baseRevision: baseSha, repositoryId, allowedPaths: [write.file],
  allowedActions: [agent, repo].map(grant => ({ capability: grant.capability, grant: ref(grant), tool: null,
    argumentsDigest: grant === repo ? sandboxPublishArguments(write, pilotTarget.repositoryId)
      : canonicalDigest({ write, agentId: dispatch.agentId }) })) };
const basePlan = { ...planAuthority().plan, path, requestedBy: worker, tasks: [proofTask],
  approvalCapabilityId: dispatch.approvalCapabilityId };
const plan = { ...basePlan, planning: { ...planningMetadata(basePlan),
  repositories: [{ repositoryId, installationId: String(pilotTarget.installationId) }] } };
const goal = { version: 1, path: { scope: gogo, goalId: path.goalId }, owner, environmentId: config.environmentId,
  phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Write one G5 proof file', createdAt: start };
const approval = { version: 1, canonicalizationVersion: 1, path, taskId: null, approvalId: 'pilot-approved',
  commandId: 'pilot-approve', decidedAt: now, authorization: ref(approvalGrant), owner, decision: 'approve',
  planDigest: planDigest(plan), planRevision: plan.revision, scopeEpoch: epoch,
  effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest };
const queue = { path, planDigest: approval.planDigest, scopeEpoch: epoch };
const legacyRequestId = canonicalDigest({ queue, taskPath });
const issuer = generateKeyPairSync('ed25519');
const workerProofPublicKey = join(root, 'worker.pub');
writeFileSync(workerProofPublicKey, issuer.publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });
const attempt = { queueId: 'pilot-execution', leaseEpoch: 1, workerProofPublicKey,
  inventoryRoot: join(root, 'inventory'), ledgerPath: join(root, 'publish.sqlite'),
  hostId: 'pilot-host', bootId: '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e', daemonId: 'daemon-1' };
let isolation: ExecutionIsolation | undefined;
let signatures = 0;
const ownerKey = generateKeyPairSync('ed25519');
const reviewId = randomUUID();
const button = { kind: 'approve' as const, token: 'a'.repeat(22) };
const decision = { goalId: path.goalId, reviewId, planDigest: approval.planDigest,
  expiresAt: new Date(Date.now() + 60_000).toISOString() };
const ticket = { reviewId, owner, sessionId: ownerContext.sessionId, membershipEpoch: epoch,
  scopeEpoch: epoch, commandRevision: 3, telegram: null, expiresAt: decision.expiresAt, question: null, runApprovalId: null,
  plan: { path, digest: approval.planDigest, confirmationDigest: approval.planDigest, taskId: null,
    manifestDigest: canonicalDigest('manifest'), revision: plan.revision }, buttons: [button] };
const signed = (claims = decision, key = ownerKey.privateKey) =>
  sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), key).toString('base64url');

configurePilotDispatch({
  grant: () => Promise.resolve(undefined), intake: emptyGoalIntake,
  authority: { approvalGrant: () => Promise.resolve(approvalGrant), reviewExecution: () => Promise.resolve('eligible'),
    resolvePlanDigests: () => assert.fail('unexpected plan construction') },
  planInputs: () => assert.fail('unexpected plan construction'), attestPlan: () => assert.fail('unexpected plan write'),
  notifyWorkflow: () => assert.fail('unexpected workflow notification'),
  attempt: {
    provision: (binding: ExecutionIsolation) => { isolation = binding; return Promise.resolve(); },
    sign: (claims: unknown) => {
      signatures++;
      return Promise.resolve(sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), issuer.privateKey).toString('base64url'));
    },
    readRemote: (_target, _ref, _file, sha) => Promise.resolve({
      refSha: sha, pulls: [{ number: 1, url: 'https://example.invalid/pull/1', sha }],
      parents: [baseSha], content: dispatch.runId + '\n',
    }),
  },
});

function fixture(t: TestContext, setup: 'ordered' | 'retry' | 'empty' | 'review', policy = rolePolicy, pinKey = ownerKey.publicKey) {
  let revoked = false;
  let revokeAfterClaim = false;
  let goals = setup === 'empty' ? 0 : 1;
  let saved: Record<string, unknown> | undefined;
  const receiptRows = new Map<string, Record<string, unknown>>();
  let workerSession = workerContext;
  let responses = 0;
  const create = new Error('Goal creation reached');
  const sql: Sql = {
    query(statement, parameters) {
      const rows = (): Record<string, unknown>[] => {
        if (statement.includes('v2.g5_owner_key_pin')) {
          assert.deepEqual(parameters, [config.environmentId]);
          const spki = pinKey.export({ format: 'der', type: 'spki' });
          return [{ spki, spki_digest: sha256(spki) }];
        }
        if (statement.includes('v2.g5_worker_key_pin')) {
          assert.deepEqual(parameters, [config.environmentId]);
          return [{ spki_digest: sha256(issuer.publicKey.export({ format: 'der', type: 'spki' })) }];
        }
        if (statement.includes('pg_try_advisory_lock')) return [{ locked: true }];
        if (statement.includes('pg_advisory_unlock')) return [];
        if (statement.includes('v2.control_grant')) return [{ allowed: !revoked || parameters?.[1] !== repo.grantId }];
        if (statement.includes('v2.policy_caller_grants')) {
          const grant = [agent, repo].find(grant => grant.grantId === parameters?.[1]);
          return grant && !(revoked && grant === repo) ? [{ body: grant }] : [];
        }
        if (statement.includes('v2.owner_reviews')) return parameters?.[2] === reviewId
          ? [{ body: ticket, consumed: responses > 0 ? reviewId : null }] : [];
        if (statement.includes('v2.goal_heads')) return setup === 'empty' ? [] : [{ revision: 3, sequence: 3,
          scope_epoch: epoch, plan_id: path.planId, admission_open: setup === 'ordered', workflow_sequence: 3,
          workflow_phase: setup === 'ordered' ? 'executing' : 'awaiting_approval' }];
        if (statement.includes('v2.plan_versions')) return [{ plan, goal, digest: planDigest(plan), canonical_bytes: planBytes(plan) }];
        if (statement.includes('FROM v2.approvals')) return [{ body: approval }];
        if (statement.includes('INSERT INTO v2.scheduler_claims')) {
          const [, goal_id, plan_id, task_id, plan_digest, scope_epoch, approval_id, request_id] = parameters!;
          saved = { goal_id, plan_id, task_id, plan_digest, scope_epoch, approval_id, request_id, disposition: 'active', unexpired: true };
          return [];
        }
        if (statement.includes('SELECT 1 FROM v2.scheduler_claims')) {
          assert.deepEqual(parameters, [scopeKey(gogo), path.goalId, path.planId, taskPath.taskId,
            approval.planDigest, epoch, approval.approvalId, saved?.request_id]);
          return saved ? [saved] : [];
        }
        if (statement.includes('FROM v2.scheduler_claims')) return saved?.request_id === parameters?.[1] && saved ? [saved] : [];
        if (statement.includes('FROM v2.task_fences')) return [];
        if (statement.includes('FROM v2.execution_bindings')) return isolation?.leaseId === parameters?.[2] ? [{ body: isolation }] : [];
        if (statement.includes('SELECT last_goal_id')) return [{ last_goal_id: null }];
        for (const [table, row] of receiptRows) if (statement.includes('FROM v2.' + table)) return [row];
        if (statement.includes('v2.scheduler_turns') || statement.includes('FROM v2.executions')) return [];
        return assert.fail('Unexpected SQL: ' + statement);
      };
      const result = rows();
      return Promise.resolve({ rows: result, rowCount: result.length });
    },
  };
  const pool: ConnectionPool = { connect: () => Promise.resolve({ ...sql, release() {} }), end: () => Promise.resolve() };
  const head = genesis;
  const journal = new FileDenialJournal(root, 'unused', Buffer.alloc(32));
  const transactions = new ConnectionBroker(pool, { head: () => Promise.resolve(head) });
  t.mock.method(transactions, 'run', async (_context: unknown, _request: unknown, work: (sql: Sql) => Promise<unknown>) => {
    const prior = saved;
    const result = await work(sql);
    if (revokeAfterClaim && !prior && saved) revoked = true;
    return result;
  });
  t.mock.method(Connection.prototype, 'ensureConnected', () => Promise.resolve());
  t.mock.method(GoalIngress.prototype, 'wake', () => Promise.resolve('sent'));
  t.mock.method(GoalIngress.prototype, 'submit', (_context: unknown, command: unknown) => {
    if (setup === 'review') {
      assert.ok(command && typeof command === 'object');
      assert.partialDeepStrictEqual(command, { kind: 'respond_owner_review', reviewId,
        planDigest: approval.planDigest, response: { kind: 'approve' } });
      responses++;
      return Promise.resolve({ event: { kind: 'approval' } });
    }
    goals++;
    throw create;
  });
  t.mock.method(PolicyGate.prototype, 'checkIn', () => Promise.resolve());
  t.mock.method(PolicyGate.prototype, 'authorizeIn', () => Promise.resolve());
  const deployment = { ...config, rolePolicy: policy, policyDigest: rolePolicyDigest(policy) };
  const host: Parameters<typeof runPilotDispatch>[1] = {
    recovery: () => Promise.resolve(pool), journal, observer: pool, control: () => Promise.resolve(pool),
    resolve(role) {
      const context = role === 'owner' ? ownerContext : workerSession;
      return Promise.resolve({ context, broker: { transactions, environmentId: config.environmentId, policyDigest: deployment.policyDigest,
        head: () => Promise.resolve(head), join: () => assert.fail('unexpected policy transaction'),
        bind: () => assert.fail('unexpected settings bind'), recordDenial: () => assert.fail('unexpected policy receipt'),
        authority(_sql, _context, _head, registryRow): Promise<PolicyAuthority> {
          return Promise.resolve({ version: 1, now, channel: context.channel, environmentId: config.environmentId,
            epoch: { version: 1, scopeEpoch: epoch, denyWatermark: 0, denyHead: head.hash,
              environmentId: config.environmentId, rolePolicyDigest: deployment.policyDigest },
            membership: { principal: context.principal, active: true, scopeEpoch: epoch, purposes: [
              'access-control', 'command', 'planning', 'owner-review', 'execution', 'dispatch', 'jobs',
            ], privileges: ['command', 'goal_read', 'dispatch', 'jobs'] },
            rolePolicy: policy, registryRow, grants: { version: 1, now, policyVersion: policy.policyId, denyWatermark: 0,
              replayedDenyWatermark: 0, grants: [], revokedGrantIds: [] } });
        } } });
    },
  };
  const attemptFor = (requestId: string, verb: string, ...args: string[]) =>
    runPilotDispatch({ ...deployment, dispatch: { ...dispatch, attempt } }, host,
      [verb, path.goalId, approval.planDigest, String(epoch), requestId, ...args]);
  return {
    prepare: (settings = dispatch) => runPilotDispatch({ ...deployment, dispatch: settings }, host, ['prepare']),
    claim: () => runPilotDispatch(deployment, host, ['await-claim', path.goalId, approval.planDigest, String(epoch), 'pilot-dispatch-attempt']),
    attempt: (verb: string, ...args: string[]) => attemptFor('pilot-dispatch-attempt', verb, ...args),
    attemptFor, scheduler: new Scheduler(transactions), receiptRows,
    expireClaim: () => { saved!.unexpired = false; },
    restoreLegacyClaim: () => {
      saved = { goal_id: path.goalId, plan_id: path.planId, task_id: taskPath.taskId, plan_digest: approval.planDigest,
        scope_epoch: epoch, approval_id: approval.approvalId, request_id: legacyRequestId, disposition: 'active', unexpired: false };
    },
    changeSession: () => { workerSession = { ...workerContext, sessionId: 'different-worker-session' }; },
    review: () => runPilotDispatch(deployment, host, ['review', path.goalId]),
    approve: (claims = decision, signature?: string) => runPilotDispatch(deployment, host,
      ['approve', claims.goalId, claims.reviewId, claims.planDigest, claims.expiresAt, ...(signature === undefined ? [] : [signature])]),
    endPilot: () => runPilotDispatch(deployment, host, ['revoke', path.goalId, repositoryId]),
    revoke: () => { revoked = true; }, revokeOnClaim: () => { revokeAfterClaim = true; },
    goals: () => goals, claimCount: () => Number(Boolean(saved)), responses: () => responses, create,
  };
}

void test('F-01 exports only a durable claim and reuses the same request and worktree', async t => {
  const pilot = fixture(t, 'ordered');
  await assert.rejects(pilot.attempt('export'), blocked('scheduler_admit'));
  assert.equal(pilot.claimCount(), 0);
  const { approvalId } = await pilot.claim() as { approvalId: string };
  const exported = await pilot.attempt('export') as { manifestFile: string; requestFile: string; worktree: string };
  assert.deepEqual(await pilot.attempt('export'), exported);
  const request = JSON.parse(readFileSync(exported.requestFile, 'utf8')) as Record<string, unknown>;
  assert.partialDeepStrictEqual(request, { approvalId, sessionId: workerContext.sessionId, write, repositoryId });
  assert.equal(execFileSync('git', ['-C', exported.worktree, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(), baseSha);
  pilot.revoke();
  await assert.rejects(pilot.attempt('export'), blocked('attempt_live_grants'));
  assert.equal(pilot.claimCount(), 1);
});

void test('receipt and reconcile still check stored evidence after main advances', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  await pilot.attempt('export');
  const git = (...args: string[]) => execFileSync('git', ['-C', repository, '-c', 'user.name=Fixture',
    '-c', 'user.email=fixture@example.invalid', ...args], { encoding: 'utf8' }).trim();
  const next = git('commit-tree', baseSha + '^{tree}', '-p', baseSha, '-m', 'Advance fixture main');
  git('update-ref', write.baseRef, next, baseSha);
  t.after(() => { git('update-ref', write.baseRef, baseSha, next); });
  mkdirSync(attempt.inventoryRoot, { recursive: true, mode: 0o700 });
  for (const verb of ['receipt', 'reconcile']) {
    await assert.rejects(pilot.attempt(verb), blocked('inventory_stop_receipt'));
  }
  for (const verb of ['export', 'attest']) {
    await assert.rejects(pilot.attempt(verb), blocked('sandbox_base_moved'));
  }
});

void test('0055 reads back an attempt published under 0054 using the original claim', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { manifestFile } = await pilot.attempt('export') as { manifestFile: string };
  const manifest = G5ManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  const legacyId = (kind: string) => canonicalDigest({ task: taskPath, kind: 'g5-pilot-' + kind });
  const { claimRequestId, ...fields } = manifest.request;
  assert.ok(claimRequestId);
  const request = { ...fields, version: 1, path: { ...taskPath, executionRunId: legacyId('run') }, invocationId: legacyId('invocation'),
    attemptId: legacyId('attempt'), reservationId: legacyId('reservation'), leaseId: legacyId('lease') };
  const legacyDir = join(root, 'g5-attempts', path.goalId);
  mkdirSync(legacyDir, { mode: 0o700 });
  t.after(() => rmSync(legacyDir, { recursive: true, force: true }));
  writeFileSync(join(legacyDir, 'manifest.json'), JSON.stringify({ ...manifest, request }), { mode: 0o600 });
  writeFileSync(join(legacyDir, 'request.json'), JSON.stringify(request), { mode: 0o600 });
  assert.equal(ExecutionRequestSchema.safeParse(request).success, false);
  pilot.restoreLegacyClaim();

  const { invocationId, attemptId, sessionId, leaseId, leaseEpoch, worktreeId, provider } = request;
  const { credentialRef, canonicalRef, baseOid, allowedPathsDigest } = manifest.workspace;
  const { queueId, hostId, bootId, daemonId } = attempt;
  const slotNonce = randomUUID();
  const containerId = 'c'.repeat(64);
  const identity = { version: 1, path: request.path, provider, slotNonce, invocationId, attemptId, sessionId, hostId,
    bootId, daemonId, containerId, imageId: 'sha256:' + 'a'.repeat(64), startedAt: start, pid: 1, pgid: 1, processStart: '1' };
  const observation = { attemptId, slotNonce, daemonId, containerId, exited: true, removed: true, everStarted: true,
    exitCode: 0, hostProcesses: 0 };
  const stop = { version: 1, outcome: 'verified_stopped', identity, requestedSignal: 'none', signalDelivery: 'not_requested',
    killed: false, observation, evidence: stopEvidence(observation), recordedAt: now };
  mkdirSync(attempt.inventoryRoot, { recursive: true, mode: 0o700 });
  const record = join(attempt.inventoryRoot, slotNonce + '.json');
  t.after(() => rmSync(record, { force: true }));
  writeFileSync(record, JSON.stringify({ version: 1, slotNonce, phase: 'released', path: request.path, provider,
    tenant: canonicalDigest(gogo), request: invocationId, attemptId, invocationId, sessionId, hostId, bootId, daemonId,
    containerName: 'g5-' + slotNonce, containerId, identity, stop, updatedAt: now, exitObserved: null, startDispatched: true }),
  { mode: 0o600 });

  const sha = 'b'.repeat(40);
  const binding = { version: 1 as const, path: request.path, repositoryId, canonicalRef, baseOid, queueId, worktreeId, sessionId,
    credentialRef, leaseId, leaseEpoch, allowedPathsDigest };
  const worktreeRoot = new TrustedWorkspaceRegistry([manifest.workspace]).authorizeFor(gogo, binding).worktreeRoot;
  const intent = canonicalDigest({ write, target: pilotTarget, binding, attemptId });
  const publishKey = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: write.key });
  const published = { status: 'published', number: 1, url: 'https://example.invalid/pull/1', sha };
  const ledger = new DatabaseSync(attempt.ledgerPath);
  try {
    ledger.exec('CREATE TABLE g5_publish (key TEXT PRIMARY KEY, prepared TEXT, receipt TEXT)');
    ledger.prepare('INSERT INTO g5_publish VALUES (?, ?, ?)').run(publishKey,
      JSON.stringify({ intent, root: worktreeRoot, sha, stop }), JSON.stringify(published));
  } finally { ledger.close(); }
  t.after(() => rmSync(attempt.ledgerPath, { force: true }));

  pilot.receiptRows.set('executions', { body: { version: 1, path: request.path, agentId: manifest.agentId,
    planDigest: request.planDigest, scopeEpoch: epoch, leaseEpoch, state: 'succeeded', sessionId,
    isolation: { version: 1, scope: gogo, queueId, credentialId: credentialRef, repositoryId, worktreeId, leaseId },
    invocationId, fixRoundId: null, requestedModel: model, servedModel: model } });
  pilot.receiptRows.set('leases', { state: 'released', launch_intent: attemptId, launch_started: true,
    body: { version: 1, path: request.path, leaseId, holder: worker, worktreeId, epoch: leaseEpoch, scopeEpoch: epoch,
      state: 'released', acquiredAt: start, expiresAt: now } });
  pilot.receiptRows.set('delivery_attempts', { lease_id: leaseId, lease_epoch: leaseEpoch, action_id: publishKey,
    attempt_id: attemptId, status: 'confirmed', evidence_digest: canonicalDigest(published),
    body: { version: 1, kind: 'g5_publish', intent, sha } });

  const receipt = await pilot.attemptFor(legacyRequestId, 'receipt') as Record<string, unknown>;
  assert.partialDeepStrictEqual(receipt, { path: request.path, attemptId, leaseId, preparedSha: sha, published });
  assert.deepEqual(await pilot.attemptFor(legacyRequestId, 'reconcile'), { ...receipt, ref: 'refs/heads/g5/' + publishKey });
  await assert.rejects(pilot.attemptFor('wrong-claim-id', 'receipt'), blocked('attempt_export_required'));
  await assert.rejects(pilot.attemptFor(legacyRequestId, 'attest', now), blocked('attempt_export_required'));
});

void test('an expired active claim cannot replay before reassignment', async t => {
  const pilot = fixture(t, 'ordered');
  const claim = await pilot.scheduler.claim(workerContext, { queues: [queue] }, 'worker-a');
  assert.ok(claim);
  pilot.expireClaim();
  assert.equal(await pilot.scheduler.admit(workerContext, claim), false);
  assert.equal(await pilot.scheduler.claim(workerContext, { queues: [queue] }, claim.requestId), null);
});

void test('F-05 attest rejects an overlong worker proof before invoking the issuer', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  await pilot.attempt('export');
  const before = signatures;
  const expiry = new Date(Date.now() + 11 * 60_000).toISOString();
  await assert.rejects(pilot.attempt('attest', expiry), blocked('worker_proof_expiry'));
  assert.equal(signatures, before);
});

void test('F-06 the exported manifest enforces workspace_path_denied', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { manifestFile, worktree } = await pilot.attempt('export') as { manifestFile: string; worktree: string };
  const { request, workspace, queueId } = G5ManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  const { path, repositoryId, worktreeId, sessionId, leaseId, leaseEpoch } = request;
  const { canonicalRef, baseOid, credentialRef, allowedPathsDigest } = workspace;
  const binding = { version: 1 as const, path, repositoryId, worktreeId, sessionId, leaseId, leaseEpoch,
    canonicalRef, baseOid, credentialRef, allowedPathsDigest, queueId };
  const registry = new TrustedWorkspaceRegistry([workspace]);
  assert.equal(registry.assertPath(path.scope, binding, write.file), join(worktree, write.file));
  assert.throws(() => registry.assertPath(path.scope, binding, 'package.json'), /workspace_path_denied/u);
});

void test('F-02 attests the exported manifest, reaches the entry broker, and binds the worker session', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { manifestFile, requestFile, worktree } = await pilot.attempt('export') as {
    manifestFile: string; requestFile: string; worktree: string;
  };
  const manifest = JSON.parse(readFileSync(manifestFile, 'utf8')) as { subject: typeof worker; request: unknown };
  assert.deepEqual(manifest.subject, worker);
  const expiry = new Date(Date.now() + 60_000).toISOString();
  const before = signatures;
  const proof = await pilot.attempt('attest', expiry) as { proofFile: string };
  assert.deepEqual(await pilot.attempt('attest', expiry), proof);
  assert.partialDeepStrictEqual(JSON.parse(readFileSync(proof.proofFile, 'utf8')), {
    claims: { channel: 'worker', subject: worker, sessionId: workerContext.sessionId,
      requestDigest: canonicalDigest(manifest.request), expiresAt: expiry },
  });
  const save = (name: string, value: unknown) => {
    const file = join(root, name);
    writeFileSync(file, Buffer.isBuffer(value) ? value : JSON.stringify(value), { mode: 0o600 });
    return file;
  };
  const journal = join(root, 'journal');
  mkdirSync(journal, { mode: 0o700 });
  const witness = join(root, 'witness');
  const journalKey = Buffer.alloc(32);
  await new FileDenialJournal(journal, witness, journalKey).initialize();
  const effects = join(root, 'effects.json');
  const host = { G5_TEST_ROOT: root, G5_TEST_TREE: worktree, G5_TEST_EFFECTS: effects, G5_TEST_REQUEST: requestFile,
    G5_TEST_OFFLINE_POSTGRES: '1', G5_WORKER_PROOF: proof.proofFile, G5_WORKER_PUBLIC_KEY: workerProofPublicKey,
    G5_POLICY_PATH: save('entry-policy.json', { environmentId: config.environmentId, rolePolicy }),
    G5_PG_CONFIG_PATH: save('entry-pg.json', { url: 'postgresql://fixture.invalid/g5' }),
    G5_JOURNAL_ROOT: journal, G5_JOURNAL_WITNESS: witness, G5_JOURNAL_KEY: save('journal.key', journalKey),
    G5_INVENTORY_ROOT: attempt.inventoryRoot, G5_ARTIFACT_ROOT: join(root, 'artifacts'), G5_SLOT_PATH: join(root, 'slots.sqlite'),
    G5_LEDGER_PATH: attempt.ledgerPath, G5_CREDENTIAL_STATE: join(root, 'credentials'),
    G5_CREDENTIAL_REF: dispatch.credentialRef, G5_CREDENTIAL_TENANT: canonicalDigest(config.scope),
    G5_DOCKER_BINARY: join(root, 'fixture-docker'), G5_COLIMA_BINARY: join(root, 'fixture-colima'),
    G5_DAEMON_ID: attempt.daemonId, G5_HOST_ID: attempt.hostId, G5_BOOT_ID: attempt.bootId, G5_EGRESS_PREFIX: 'g5-fixture',
    G5_WORKLOAD_IMAGE: `sha256:${'a'.repeat(64)}`, G5_EGRESS_IMAGE: `sha256:${'b'.repeat(64)}` };
  const invoke = (file: string) => {
    rmSync(effects, { force: true });
    const child = spawnSync(process.execPath, ['--import', 'tsx', '--import', './test/integration/fixtures/g5-preload-driver.ts',
      '--import', './src/entry/g5-host-preload.ts', 'src/entry/execution.ts', requestFile], {
      encoding: 'utf8', timeout: 10_000, env: { ...process.env, ...host, G5_MANIFEST_PATH: file },
    });
    assert.ifError(child.error);
    assert.equal(child.status, 1, child.stderr);
    assert.deepEqual(JSON.parse(child.stdout), { status: 'denied', reason: 'policy_unavailable' });
    return JSON.parse(readFileSync(effects, 'utf8')) as Record<string, unknown>;
  };
  assert.partialDeepStrictEqual(invoke(manifestFile), { postgresConnections: 1, launches: 0, pulls: 0 });
  assert.partialDeepStrictEqual(invoke(save('missing-subject.json', { ...manifest, subject: undefined })), {
    postgresConnections: 0, launches: 0, pulls: 0,
  });
  pilot.changeSession();
  await assert.rejects(pilot.attempt('attest', expiry), blocked('attempt_manifest_binding'));
  assert.equal(signatures, before + 1);
});

function blocked(reason: string) {
  return (error: unknown) => error instanceof PilotBlocked && error.message === reason;
}

void test('F-01 blocks the first claim when repository dispatch is revoked after ordered admission', async t => {
  const pilot = fixture(t, 'ordered');
  pilot.revoke();
  await assert.rejects(pilot.claim(), blocked('dispatch/repository'));
  assert.equal(pilot.claimCount(), 0);
});

void test('F-01 blocks replay when repository dispatch is revoked after a claim', async t => {
  const pilot = fixture(t, 'ordered');
  const receipt = await pilot.claim();
  assert.partialDeepStrictEqual(receipt, { admitted: true });
  assert.deepEqual(await pilot.claim(), receipt);
  pilot.revoke();
  await assert.rejects(pilot.claim(), blocked('dispatch/repository'));
  assert.equal(pilot.claimCount(), 1);
});

void test('F-01 blocks admission when repository dispatch is revoked between claim and admit', async t => {
  const pilot = fixture(t, 'ordered');
  pilot.revokeOnClaim();
  await assert.rejects(pilot.claim(), blocked('dispatch/repository'));
  assert.equal(pilot.claimCount(), 1);
});

void test('F-02 prepare blocks missing plan.admit with zero Goals', async t => {
  const pilot = fixture(t, 'empty', { ...rolePolicy, operations: rolePolicy.operations.filter(row => row.operationId !== 'plan.admit') });
  const result = await pilot.prepare().catch((error: unknown) => error);
  assert.equal(pilot.goals(), 0);
  assert.ok(result instanceof PilotBlocked);
  assert.equal(result.message, 'plan.admit');
});

void test('F-03 prepare refuses a shorter configured expiry for the same run', async t => {
  const pilot = fixture(t, 'retry');
  await assert.rejects(pilot.prepare(), pilot.create);
  await assert.rejects(pilot.prepare({ ...dispatch, grantExpiresAt: '2026-01-01T12:00:00Z' }), blocked('builder_grant_mismatch'));
});

void test('Fable F-01 requires an Owner signature bound to the goal, review, digest and expiry', async t => {
  const pilot = fixture(t, 'review');
  await assert.rejects(pilot.approve(), blocked('owner_approval_signature'));
  await assert.rejects(pilot.approve(decision, signed(decision, issuer.privateKey)),
    blocked('owner_approval_signature'));
  for (const claims of [
    { ...decision, goalId: 'other-goal' },
    { ...decision, reviewId: randomUUID() },
    { ...decision, planDigest: canonicalDigest('different-plan') },
    { ...decision, expiresAt: new Date(Date.now() + 120_000).toISOString() },
  ]) {
    await assert.rejects(pilot.approve(decision, signed(claims)), blocked('owner_approval_signature'));
  }
  assert.equal(pilot.responses(), 0);
});

void test('Fable F-01 rejects expired and overlong signed approvals', async t => {
  const pilot = fixture(t, 'review');
  for (const timestamp of [Date.now() - 1_000, Date.now() + 6 * 60_000]) {
    const claims = { ...decision, expiresAt: new Date(timestamp).toISOString() };
    await assert.rejects(pilot.approve(claims, signed(claims)), blocked('owner_approval_signature'));
  }
  assert.equal(pilot.responses(), 0);
});

void test('approve reads the commission pin through the control connection', async t => {
  const replacement = generateKeyPairSync('ed25519');
  const pilot = fixture(t, 'review', rolePolicy, replacement.publicKey);
  await assert.rejects(pilot.approve(decision, signed()), blocked('owner_approval_signature'));
  await pilot.approve(decision, signed(decision, replacement.privateKey));
  assert.equal(pilot.responses(), 1);
});

void test('Fable F-01 consumes a signed review only once', async t => {
  const pilot = fixture(t, 'review');
  const signature = signed();
  await pilot.approve(decision, signature);
  await assert.rejects(pilot.approve(decision, signature), { message: 'owner_review_unavailable_or_consumed' });
  assert.equal(pilot.responses(), 1);
});

void test('Fable F-02 accepts up to 24 hours and rejects inverted, zero and longer grant lifetimes', () => {
  assert.equal(pilotDispatchSchema.safeParse(dispatch).success, true);
  for (const grantExpiresAt of ['2025-12-31T23:59:59Z', start, '2026-01-02T00:00:00.001Z', '2999-01-01T00:00:00Z']) {
    assert.equal(pilotDispatchSchema.safeParse({ ...dispatch, grantExpiresAt }).success, false, grantExpiresAt);
  }
});

void test('Fable F-02 revokes the two run-bound builder grants via PolicyAdmin', async t => {
  const pilot = fixture(t, 'review');
  const revoke = t.mock.method(PolicyAdmin.prototype, 'revoke', () => Promise.resolve());
  assert.deepEqual(await pilot.endPilot(), { path, revoked: [ref(agent), ref(repo)] });
  assert.deepEqual(revoke.mock.calls.map(call => call.arguments.slice(0, 2)),
    [agent, repo].map(grant => [ownerContext, { grant: ref(grant), resource: grant.capability.resource }]));
});

void test('Fable F-03 review output strips callback data', async t => {
  const pilot = fixture(t, 'review');
  t.mock.method(OwnerReview.prototype, 'open', () => Promise.resolve({
    reviewId, confirmationDigest: approval.planDigest,
    buttons: [{ kind: 'approve', label: 'Approve', callbackData: reviewId + '.' + button.token }],
  }));
  const card = await pilot.review();
  assert.partialDeepStrictEqual(card, {
    reviewId, planDigest: approval.planDigest,
  });
  assert.deepEqual((card as { buttons: unknown }).buttons, [{ kind: 'approve', label: 'Approve' }]);
});
