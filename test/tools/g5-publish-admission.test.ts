import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { stopEvidence } from '../../src/contracts/execution.ts';
import type { StopResult } from '../../src/contracts/execution.ts';
import type { PolicyAuthority, PolicyDecision } from '../../src/contracts/policy.ts';
import { G5ManifestSchema } from '../../src/entry/g5-attempt-contracts.ts';
import { configureExecution } from '../../src/execution/adapter.ts';
import { submitExecution } from '../../src/execution/index.ts';
import { SavedWorkStore } from '../../src/execution/internal/saved-work.ts';
import { WorkspaceLeaseCoordinator } from '../../src/execution/internal/workspace-leases.ts';
import { WorkspaceBindingSchema } from '../../src/execution/internal/worktrees.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { ConnectionBroker, transaction } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { PrincipalBroker } from '../../src/persistence/principal-broker.ts';
import { pilotTarget } from '../../tools/g5-pilot-dispatch.ts';
import { evidence, now, worker } from '../contracts/fixtures.ts';
import { workerContext } from '../integration/temporal-fixture.ts';
import { agent, attempt, config, fixture, rolePolicy, root } from './g5-pilot-dispatch-fixture.ts';

void test('#299 F-01 worker replay after Owner revokes the grants', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { manifestFile, worktree } = await pilot.attempt('export') as { manifestFile: string; worktree: string };
  t.mock.restoreAll();
  const manifest = G5ManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  const { request, workspace, queueId } = manifest;
  const { attemptId, write, path, repositoryId, worktreeId, sessionId, leaseId, leaseEpoch } = request;
  assert.ok(write);
  const { canonicalRef, baseOid, credentialRef, allowedPathsDigest } = workspace;
  const binding = WorkspaceBindingSchema.parse({ version: 1, path, repositoryId, worktreeId, sessionId, leaseId, leaseEpoch,
    canonicalRef, baseOid, credentialRef, allowedPathsDigest, queueId });
  const intent = canonicalDigest({ write, target: pilotTarget, binding, attemptId });
  const key = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: write.key });
  const sha = 'b'.repeat(40);
  const slotNonce = randomUUID();
  const containerId = 'c'.repeat(64);
  const observation = { attemptId, slotNonce, daemonId: attempt.daemonId, containerId,
    exited: true, removed: true, everStarted: true, exitCode: 0, hostProcesses: 0 } as const;
  const stop: StopResult = { version: 1, outcome: 'verified_stopped', identity: { version: 1, path, provider: 'codex',
    slotNonce, invocationId: request.invocationId, attemptId, sessionId, hostId: attempt.hostId, bootId: attempt.bootId,
    daemonId: attempt.daemonId, containerId, imageId: `sha256:${'d'.repeat(64)}`, startedAt: now, pid: 7, pgid: 7, processStart: '123' },
  requestedSignal: 'none', signalDelivery: 'not_requested', killed: false, observation, evidence: stopEvidence(observation), recordedAt: now };
  const db = new DatabaseSync(attempt.ledgerPath);
  t.after(() => db.close());
  db.exec(`CREATE TABLE g5_publish (key TEXT PRIMARY KEY, prepared TEXT NOT NULL, receipt TEXT,
    push_dispatched INTEGER NOT NULL DEFAULT 0, pull_dispatched INTEGER NOT NULL DEFAULT 0)`);
  const seed = (prepared: object, pullDispatched = 0) => db.prepare(
    'INSERT OR REPLACE INTO g5_publish(key,prepared,pull_dispatched) VALUES (?,?,?)').run(key, JSON.stringify(prepared), pullDispatched);
  const prepared = { intent, root: worktree, sha, stop };
  const pull = { number: 1, url: 'https://github.com/example/sandbox/pull/1', sha };
  const published = { status: 'published', ...pull };
  let revoked = false;
  let confirmed: unknown;
  let logicalSchema = true;
  let logicalPull = false;
  let adopted: typeof published | undefined;
  const sql: Sql = { query(statement, args) {
    const result = (rows: Record<string, unknown>[] = []) => Promise.resolve({ rows, rowCount: rows.length });
    if (statement.includes("to_regclass('v2.g5_logical_publish_effects')")) return result([{ ready: logicalSchema }]);
    if (!logicalSchema) assert.doesNotMatch(statement, /v2\.(?:scheduler_claim_successions|g5_logical_publish_effects|g5_publish_effect_deliveries|g5_publish_quarantines)/u);
    if (['BEGIN', 'COMMIT', 'ROLLBACK'].includes(statement)) return result();
    if (statement.includes('v2.policy_caller_grants')) {
      assert.equal(args?.[1], agent.grantId);
      return result(revoked ? [] : [{ body: agent }]);
    }
    if (statement.includes('SELECT body, lease_id')) return result([{ body: { version: 1, kind: 'g5_publish', intent, sha },
      lease_id: leaseId, lease_epoch: String(leaseEpoch), g5_publish_fenced: true, logical_pull: logicalPull }]);
    if (statement.includes('FROM v2.g5_publish_adopted_receipts')) {
      return result(adopted ? [{ receipt: adopted, receipt_digest: canonicalDigest(adopted),
        status: confirmed ? 'confirmed' : 'unknown', evidence_digest: confirmed }] : []);
    }
    if (statement.includes('SELECT 1 FROM v2.leases') || statement.includes('FROM v2.g5_publish_dispatches')) return result([{}]);
    if (statement.includes('INSERT INTO v2.effect_receipts')) {
      assert.equal(args?.[8], 'confirmed');
      confirmed = args?.[7];
      return result();
    }
    if (statement.includes('FROM v2.effect_receipts')) return result(confirmed ? [{ evidence_digest: confirmed }] : []);
    return pilot.sql.query(statement, args);
  } };
  t.mock.method(ConnectionBroker.prototype, 'run',
    (_context: unknown, _operation: unknown, work: (sql: Sql) => Promise<unknown>) => transaction({ ...sql, release() {} }, work));
  t.mock.method(PrincipalBroker.prototype, 'resolve', () => Promise.resolve(workerContext));
  t.mock.method(PrincipalBroker.prototype, 'join', () => Promise.resolve(genesis));
  t.mock.method(PrincipalBroker.prototype, 'authority', (...[, context, , registryRow]: Parameters<PrincipalBroker<unknown>['authority']>): Promise<PolicyAuthority> =>
    Promise.resolve({ version: 1, now, channel: context.channel, environmentId: config.environmentId,
      epoch: { version: 1, scopeEpoch: context.scopeEpoch, denyWatermark: 0, denyHead: genesis.hash,
        environmentId: config.environmentId, rolePolicyDigest: config.policyDigest },
      membership: { principal: context.principal, active: true, scopeEpoch: context.scopeEpoch,
        purposes: ['execution'], privileges: ['dispatch'] }, rolePolicy, registryRow,
      grants: { version: 1, now, policyVersion: rolePolicy.policyId, denyWatermark: 0, replayedDenyWatermark: 0,
        grants: [], revokedGrantIds: revoked ? [agent.grantId] : [] } }));
  const denials: { decision: PolicyDecision; correlationId: string }[] = [];
  t.mock.method(PrincipalBroker.prototype, 'recordDenial', (...[, , decision, correlationId]: Parameters<PrincipalBroker<unknown>['recordDenial']>) => {
    denials.push({ decision, correlationId });
    return Promise.resolve();
  });
  t.mock.method(SavedWorkStore.prototype, 'read', () => ({ evidenceRef: evidence }));
  const release = t.mock.method(WorkspaceLeaseCoordinator.prototype, 'recordStop', () => Promise.resolve('released' as const));
  const unexpected = () => assert.fail('replay must not launch or mutate GitHub');
  const readRef = t.mock.fn(() => Promise.resolve(sha));
  const findPulls = t.mock.fn(() => Promise.resolve([pull]));
  const connect = t.mock.fn(() => Promise.resolve({ readRef, findPulls, push: unexpected, createPull: unexpected }));
  configureExecution({ pool: pilot.pool, journal: pilot.journal, policy: config,
    credentials: { externalId: worker.actorId, sessionId }, verify: unexpected, subject: worker, request, workspace,
    queueId, agentId: manifest.agentId, agentGrant: manifest.agentGrant, approvalGrantPolicyVersion: manifest.approvalGrantPolicyVersion,
    prompt: manifest.prompt, timeoutMs: manifest.timeoutMs, target: pilotTarget,
    inventoryRoot: attempt.inventoryRoot, artifactRoot: join(root, 'artifacts'), ledgerPath: attempt.ledgerPath,
    createLifecycle: () => ({ start: unexpected, supervise: unexpected, reconcileFinished: unexpected }), connect });
  pilot.revoke();
  revoked = true;

  for (const [label, row, marker] of [
    ['prepared only', prepared, 0], ['discarded', { intent, status: 'discarded' }, 0],
    ['other intent with dispatch marker', { ...prepared, intent: canonicalDigest('another attempt') }, 1],
  ] as const) {
    await t.test(label, async () => {
      seed(row, marker);
      const priorDenials = denials.length;
      assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
      assert.equal(denials.length, priorDenials + 1);
      assert.partialDeepStrictEqual(denials.at(-1), { correlationId: attemptId,
        decision: { operation: 'agent.use', outcome: 'deny', code: 'grant_invalid_or_expired' } });
      assert.equal(connect.mock.callCount(), 0, 'no installation token requested');
      assert.equal(readRef.mock.callCount() + findPulls.mock.callCount(), 0, 'no remote readback');
    });
  }
  await t.test('a pre-0069 pull marker reconciles without successor or logical effect tables', async () => {
    logicalSchema = false;
    seed(prepared, 1);
    try {
      assert.deepEqual(await submitExecution(request), published);
      assert.equal(confirmed, canonicalDigest(published));
    } finally {
      logicalSchema = true;
      confirmed = undefined;
    }
  });
  await t.test('a logical pull with a lost acknowledgement waits for independent readback', async () => {
    logicalPull = true;
    seed(prepared, 1);
    const before = connect.mock.callCount();
    try {
      assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'publish_recovery_required' });
      assert.equal(confirmed, undefined);
      assert.equal(connect.mock.callCount(), before);
      adopted = published;
      assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'publish_recovery_required' });
      confirmed = canonicalDigest('different receipt');
      await assert.rejects(submitExecution(request), /publish_readback_conflict/);
      confirmed = canonicalDigest(published);
      assert.deepEqual(await submitExecution(request), published);
    } finally { logicalPull = false; adopted = undefined; confirmed = undefined; }
  });
  await t.test('matching dispatch marker permits reconciliation and the receipt permits replay', async () => {
    seed(prepared, 1);
    const priorDenials = denials.length;
    const priorConnections = connect.mock.callCount();
    assert.deepEqual(await submitExecution(request), published);
    assert.equal(confirmed, canonicalDigest(published));
    assert.equal(connect.mock.callCount(), priorConnections + 1);
    assert.equal(denials.length, priorDenials);
    assert.deepEqual(release.mock.calls.at(-1)?.arguments, [binding, stop, evidence]);
    db.prepare('UPDATE g5_publish SET pull_dispatched=0 WHERE key=?').run(key);
    assert.deepEqual(await submitExecution(request), published);
    assert.equal(denials.length, priorDenials);
  });
});
