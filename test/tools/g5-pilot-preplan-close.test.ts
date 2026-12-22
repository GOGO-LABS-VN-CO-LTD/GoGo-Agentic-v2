import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { mkdtemp, rm, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { Metadata, status as grpcStatus } from '@grpc/grpc-js';
import { Connection, QueryRejectedError, ServiceError, WorkflowClient } from '@temporalio/client';
import proto from '@temporalio/proto';
import { NativeConnection, Worker } from '@temporalio/worker';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { preplanGoalCloseBytes, SignedPreplanGoalCloseSchema } from '../../src/contracts/preplan-goal-close.ts';
import { CommandSchema, workflowKey } from '../../src/persistence/commands.ts';
import { g5OwnerSpkiDigest } from '../../src/persistence/g5-owner-key.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { PrincipalBroker } from '../../src/persistence/principal-broker.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { opaqueWorkflowId, project, workflowQueues } from '../../src/temporal/wire.ts';
import { STATE_QUERY, WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import { pilotPlanPath } from '../../tools/g5-pilot-dispatch.ts';
import { closePreplanGoal } from '../../tools/g5-pilot-preplan-close.ts';
import { evidence } from '../contracts/fixtures.ts';
import { closeExitProbe } from '../integration/fixtures/g5-close-exit-probe.ts';
import { assertCrashSignal, interruptAtCloseMarker } from '../integration/g5-preplan-close.ts';
import { goalFor, ownerContext, workerContext } from '../integration/temporal-fixture.ts';
import { config, root } from './g5-pilot-dispatch-fixture.ts';

void test('#450 crash barrier checks the actual execFile termination signal', async () => {
  for (const signal of ['SIGKILL', 'SIGTERM'] as const) {
    const child = promisify(execFile)(process.execPath, ['-e', 'setInterval(() => {}, 1000)']);
    assert.ok(child.child.kill(signal));
    await assert.rejects(child, (error: unknown) => {
      if (signal === 'SIGKILL') assertCrashSignal(error);
      else assert.throws(() => assertCrashSignal(error));
      return true;
    });
  }
});

void test('#509/450 interrupt preserves a child exit before the close marker', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'g5-close-exit-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const fault = closeExitProbe(t, 71, 'S509_PREMARKER');
  const child = promisify(execFile)(process.execPath, ['--import', 'tsx', ...fault.preload,
    'test/integration/g5-pilot-cli.ts', 'fixture-pin', 'close-preplan-goal', '/dev/null', 'pilot-goal', '/dev/null'],
  { signal: t.signal });
  fault.observe(child.child);
  await fault.rejects(interruptAtCloseMarker(t.signal, join(directory, 'reached'), child,
    () => assert.fail('verify ran before the marker')));
});

void test('#450 close-preplan-goal reaches pilot config validation', () => {
  const result = spawnSync(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
    'fixture-pin', 'close-preplan-goal', '/dev/null', 'pilot-goal', '/dev/null'], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.equal(result.stderr.trim(), 'config');
});

void test('#450 Owner signer binds the full Goal, create cursor, reason and evidence', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-preplan-proof-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const privatePath = join(root, 'owner.key');
  const publicPath = join(root, 'owner.pub');
  const claimsPath = join(root, 'claims.json');
  const proofPath = join(root, 'proof.json');
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const claims = {
    version: 1, action: 'close-preplan-goal', environmentId: 'pilot-fixture',
    path: { scope: { version: 1, kind: 'organization', organizationId: 'gogo', workspaceId: 'pilot', productId: 'product' },
      goalId: 'g5-' + 'a'.repeat(64) },
    owner: { actorId: 'owner-actor', principalId: 'owner-principal' },
    fromPolicyDigest: 'f'.repeat(64), expiresAt: '2030-01-01T00:00:00.000Z',
    workflowKey: 'b'.repeat(64), lineage: '88dddb88-342f-4670-a4e3-1265c66ccdb4', generation: 0,
    createCursor: { sequence: 1, token: 'c'.repeat(64) },
    reason: { evidenceId: 'close-reason', revision: 1, digest: 'd'.repeat(64) },
    evidence: { evidenceId: 'close-evidence', revision: 1, digest: 'e'.repeat(64) },
  };
  await writeFile(privatePath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  await writeFile(publicPath, publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });
  await writeFile(claimsPath, JSON.stringify(claims), { mode: 0o600 });
  const signer = spawnSync(process.execPath, ['--import', 'tsx', 'tools/g5-owner-sign.ts', 'close-preplan-goal',
    privatePath, publicPath, claimsPath, proofPath], { encoding: 'utf8' });
  assert.equal(signer.status, 0, signer.stderr);
  const proof = SignedPreplanGoalCloseSchema.parse(JSON.parse(await readFile(proofPath, 'utf8')));
  assert.deepEqual(proof.claims, claims);
  const signature = Buffer.from(proof.signature, 'base64url');
  assert.equal(verify(null, preplanGoalCloseBytes(proof.claims), publicKey, signature), true);
  assert.equal(verify(null, preplanGoalCloseBytes({ ...proof.claims, fromPolicyDigest: 'a'.repeat(64) }), publicKey, signature), false);
  assert.equal(verify(null, preplanGoalCloseBytes({ ...proof.claims, expiresAt: '2030-01-01T00:05:00.000Z' }), publicKey, signature), false);
  const { reason, evidence } = proof.claims;
  assert.equal(verify(null, preplanGoalCloseBytes({ ...proof.claims, reason: evidence }), publicKey, signature), false);
  assert.equal(verify(null, preplanGoalCloseBytes({ ...proof.claims, evidence: reason }), publicKey, signature), false);
});

void test('#450 close caller waits for its worker and reads the committed terminal projection', async t => {
  const unavailable = () => Promise.reject(new Error('unexpected fixture call'));
  const { scope, goalId } = pilotPlanPath(config, config.dispatch!.runId);
  const path = { scope, goalId };
  const goal = { ...goalFor(path), owner: config.identities.owner.subject, environmentId: config.environmentId };
  const key = workflowKey(config.environmentId, path);
  const lineage = '88dddb88-342f-4670-a4e3-1265c66ccdb4';
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const controls = [{ kind: 'create' }, { kind: 'cancel', confirmed: true, reason: evidence },
    { kind: 'finish_cancel', evidence }] as const;
  const phases = ['intake', 'cancelling', 'cancelled'] as const;
  function step(index: number, before: { sequence: number; token: string | null }, correlationId: string) {
    const control = controls[index]!;
    const sequence = index + 1;
    const commandId = canonicalDigest({ proofDigest: correlationId, operation: control.kind });
    const event = { version: 1, path, sequence, commandId, eventId: commandId, correlationId,
      kind: 'goal_phase', scopeEpoch: 1, occurredAt: goal.createdAt,
      reference: { evidenceId: goalId, revision: 1, digest: canonicalDigest(goal) } } as const;
    const pending = project(event, control);
    const phase = phases[index]!;
    const token = canonicalDigest({ ref: { goal: key, lineage }, before, pending, phase, wait: null, admission: false });
    return { body: event, workflow_control: control, phase, token, lineage,
      fingerprint: pending.fingerprint, wait: null, approval_requested: false };
  }
  const created = step(0, { sequence: 0, token: null }, 'create');
  const claims = { version: 1, action: 'close-preplan-goal', path, owner: goal.owner, environmentId: config.environmentId,
    workflowKey: key, lineage, generation: 0, createCursor: { sequence: 1, token: created.token },
    reason: evidence, evidence } as const;
  for (const completion of ['startup', 'poll', 'concurrent completion', 'completion without projection',
    'slow cancel', 'restart before projection', 'pending wake', 'pending finish wake', 'slow restart', 'no query reply',
    'no matching poller', 'query denied', 'query cancelled after deadline', 'query cancelled before deadline'] as const) {
    await t.test(completion, async t => {
      const beforeProjection = completion === 'restart before projection' || completion === 'pending wake';
      const pendingFinish = completion === 'pending finish wake';
      const closeClaims = beforeProjection || pendingFinish ? { ...claims, fromPolicyDigest: config.policyDigest,
        expiresAt: '2030-01-01T00:00:00.000Z' } : claims;
      const proof = { claims: closeClaims, signature: sign(null, preplanGoalCloseBytes(closeClaims), privateKey).toString('base64url') };
      const proofDigest = canonicalDigest(proof);
      const cancelled = step(1, { sequence: 1, token: created.token }, proofDigest);
      const finished = step(2, { sequence: 2, token: cancelled.token }, proofDigest);
      const noReply = completion === 'no query reply' || completion === 'no matching poller';
      const cancelledAfterDeadline = completion === 'query cancelled after deadline';
      const cancelledBeforeDeadline = completion === 'query cancelled before deadline';
      const rpcCancelled = cancelledAfterDeadline || cancelledBeforeDeadline;
      const initialQuery = completion === 'slow cancel' || completion === 'query denied' || noReply || rpcCancelled;
      const concurrent = completion === 'concurrent completion' || completion === 'completion without projection';
      const slow = completion.startsWith('slow') || initialQuery || concurrent || beforeProjection;
      const sequence = initialQuery ? 1 : slow ? 2 : 3;
      const current = [created, cancelled, finished][sequence - 1]!;
      let cancelProjected = !beforeProjection;
      let projected = false;
      let terminal = !slow;
      let wakes = 0;
      let describes = 0;
      let queries = 0;
      let firstQueryDescribe = 0;
      let queueReads = 0;
      const startedAt = Date.now();
      const readinessDeadline = startedAt + 30_000;
      let now = startedAt;
      let workerIdentity: string;
      const connection = Connection.lazy();
      t.mock.method(Connection, 'lazy', () => connection);
      t.mock.method(connection.workflowService, 'describeTaskQueue', (request: { namespace: string; taskQueue: { name: string } }) => {
        assert.ok(workerIdentity);
        assert.equal(request.namespace, config.dispatch!.namespace);
        queueReads++;
        assert.equal(request.taskQueue.name, workflowQueues(config.environmentId, scope).control);
        if (rpcCancelled) {
          now = Math.min(now + 2_000, readinessDeadline);
          return Promise.resolve({ pollers: [{ identity: 'previous-worker' }] });
        }
        if (completion === 'no matching poller') {
          now += queueReads === 1 ? 20_000 : 10_000;
          return Promise.resolve({ pollers: [{ identity: 'previous-worker' }] });
        }
        if (completion === 'slow restart' && queueReads === 1) return Promise.resolve({ pollers: [] });
        return Promise.resolve({ pollers: [{ identity: workerIdentity }] });
      });
      if (noReply || beforeProjection || pendingFinish || rpcCancelled) t.mock.method(Date, 'now', () => now);
      const sql: Sql = { query: statement => {
        if (statement.includes('v2.policy_facts()')) return Promise.resolve({ rowCount: 1,
          rows: [{ environment_id: config.environmentId, policy_digest: config.policyDigest }] });
        if (statement.includes('FROM v2.g5_owner_key_pin')) return Promise.resolve({ rowCount: 1,
          rows: [{ spki: publicKey.export({ format: 'der', type: 'spki' }), spki_digest: g5OwnerSpkiDigest(publicKey) }] });
        if (statement.includes('FROM v2.goal_heads')) {
          const cursor = projected ? finished : terminal ? cancelled : cancelProjected ? current : created;
          return Promise.resolve({ rowCount: 1, rows: [{
            revision: terminal ? 3 : sequence, sequence: terminal ? 3 : sequence, scope_epoch: 1, plan_id: null, admission_open: false,
            workflow_key: key, workflow_lineage: lineage, workflow_sequence: cursor.body.sequence,
            workflow_phase: cursor.phase, workflow_token: cursor.token, workflow_wake_sequence: cursor.body.sequence,
            workflow_terminal_pending: terminal && !projected,
            workflow_needs_reconciliation: !projected && (terminal || sequence === 2),
            preplan_close_digest: !terminal && sequence === 1 ? null : proofDigest,
          }] });
        }
        if (statement.includes('FROM v2.goals')) return Promise.resolve({ rowCount: 1, rows: [{ body: goal }] });
        assert.match(statement, /FROM v2.outbox/u);
        const rows = [created, cancelled, finished].slice(0, terminal ? 3 : sequence);
        return Promise.resolve({ rowCount: rows.length, rows });
      } };
      const pool = { connect: () => Promise.resolve({ ...sql, release() {} }), end: () => Promise.resolve() };
      const journal = new FileDenialJournal(root, 'unused', Buffer.alloc(32));
      const broker = new PrincipalBroker(pool, journal, config, unavailable);
      t.mock.method(broker.transactions, 'run', (_context: unknown, _options: unknown, work: (sql: Sql) => Promise<unknown>) => work(sql));
      const host = { resolve: (role: 'owner' | 'worker') =>
        Promise.resolve({ context: role === 'owner' ? ownerContext : workerContext, broker }),
        control: () => Promise.resolve(pool), observer: pool, recovery: unavailable, journal };
      const queryHandle = new WorkflowClient({ connection, namespace: config.dispatch!.namespace, queryRejectCondition: 'NOT_OPEN' })
        .getHandle(opaqueWorkflowId(key), lineage);
      const cancellation = Object.assign(new Error('Call cancelled'), {
        code: grpcStatus.CANCELLED, details: 'Call cancelled', metadata: new Metadata(),
      });
      if (rpcCancelled) {
        t.mock.method(connection.workflowService, 'queryWorkflow', () => {
          now += cancelledAfterDeadline ? 2_001 : 1_999;
          return Promise.reject(cancellation);
        });
      } else if (completion === 'no matching poller' || completion === 'query denied') {
        const denied = completion === 'query denied';
        const details = denied ? 'permission denied' : 'no poller seen for task queue recently, worker may be down';
        t.mock.method(connection.workflowService, 'queryWorkflow', () => Promise.reject(Object.assign(new Error(details), {
          code: denied ? grpcStatus.PERMISSION_DENIED : grpcStatus.FAILED_PRECONDITION, details, metadata: new Metadata(),
        })));
      }
      t.mock.method(WorkflowClient.prototype, 'getHandle', function (this: WorkflowClient, workflowId: string, runId?: string) {
        return {
          describe: () => {
            describes++;
            if (!cancelProjected && completion === 'pending wake') now += 10_000;
            if (!cancelProjected && completion === 'restart before projection' && describes === 2) now += 35_001;
            if (pendingFinish && wakes < 2) now += 10_000;
            const completed = terminal && (!pendingFinish || wakes === 2) && describes >= (completion === 'startup' ? 1 : 2);
            projected = completed && completion !== 'completion without projection';
            return Promise.resolve({ workflowId: opaqueWorkflowId(key), runId: lineage, type: WORKFLOW_TYPE,
              taskQueue: workflowQueues(config.environmentId, scope).control, status: { name: completed ? 'COMPLETED' : 'RUNNING' } });
          },
          query: (name: string) => {
            assert.equal(name, STATE_QUERY);
            assert.equal(workflowId, opaqueWorkflowId(key));
            assert.equal(runId, lineage);
            assert.equal(this.options.queryRejectCondition, 'NOT_OPEN');
            queries++;
            if (concurrent) {
              assert.equal(queries, 1);
              terminal = true;
              return Promise.reject(new QueryRejectedError(
                proto.temporal.api.enums.v1.WorkflowExecutionStatus.WORKFLOW_EXECUTION_STATUS_COMPLETED));
            }
            if (completion === 'no matching poller' || completion === 'query denied' || rpcCancelled) {
              assert.equal(queries, 1);
              return queryHandle.query(name);
            }
            if (queries === 1 || noReply) {
              firstQueryDescribe = describes;
              if (completion === 'no query reply') now += [5_001, 24_899, 101][queries - 1] ?? assert.fail('query retried after its deadline');
              const cause = Object.assign(new Error('workflow task outstanding'), {
                code: completion === 'slow restart' ? grpcStatus.CANCELLED : grpcStatus.DEADLINE_EXCEEDED,
                details: completion === 'slow restart' ? 'context canceled' : '', metadata: new Metadata(),
              });
              return Promise.reject(new ServiceError('Failed to query Workflow', { cause }));
            }
            assert.equal(describes, firstQueryDescribe, 'retry must stay on the execution that timed out');
            return Promise.resolve({ goal: key, lineage, cursor: { sequence, token: current.token }, phase: current.phase,
              reasoningQueue: 'reasoning', wait: null, admission: false, reasoning: false, pausedFrom: null,
              fence: false, pending: null, wake: sequence });
          },
        };
      });
      t.mock.method(NativeConnection, 'connect', () => Promise.resolve({ close: () => Promise.resolve() }));
      t.mock.method(Worker, 'create', (options: { identity: string }) => {
        workerIdentity = options.identity;
        return Promise.resolve({ runUntil: <T>(work: () => Promise<T>) => work() });
      });
      const submitted: string[] = [];
      if (beforeProjection || pendingFinish) t.mock.method(GoalIngress.prototype, 'wake', (_context: unknown, target: unknown) => {
        assert.deepEqual(target, path);
        assert.equal(projected, false);
        if (beforeProjection) assert.equal(cancelProjected, false);
        if (++wakes === 1 && (completion === 'pending wake' || pendingFinish)) return Promise.resolve('pending');
        cancelProjected = true;
        return Promise.resolve('sent');
      });
      t.mock.method(GoalIngress.prototype, 'submit', (_context: unknown, input: unknown) => {
        const command = CommandSchema.parse(input);
        assert.equal(command.kind, 'goal_control');
        assert.ok(!slow || (sequence === 2 && command.control.kind === 'cancel') || queries === 2,
          'submit ran before the worker served the query');
        submitted.push(command.control.kind);
        if (slow && (sequence === 1 || command.control.kind === 'finish_cancel')) terminal = true;
        return Promise.resolve();
      });

      const close = closePreplanGoal(config, host, goalId, proof, false);
      if (completion === 'query denied' || cancelledBeforeDeadline) {
        await assert.rejects(close, (error: unknown) => {
          assert.ok(error instanceof Error && error.cause instanceof ServiceError);
          assert.equal(error.message, 'preplan_close_query');
          const rpc = error.cause.cause;
          assert.ok(rpc && 'code' in rpc);
          if (cancelledBeforeDeadline) assert.equal(rpc, cancellation);
          else assert.equal(rpc.code, grpcStatus.PERMISSION_DENIED);
          return true;
        });
        assert.equal(queries, 1);
        assert.equal(queueReads, 0);
        assert.deepEqual(submitted, []);
        return;
      }
      if (cancelledAfterDeadline) {
        await assert.rejects(close, { message: 'query_timeout' });
        assert.equal(queries, 1);
        assert.ok(queueReads > 0);
        assert.equal(now, readinessDeadline);
        assert.deepEqual(submitted, []);
        return;
      }
      if (noReply) {
        await assert.rejects(close, { message: 'query_timeout' });
        if (completion === 'no matching poller') {
          assert.equal(queries, 1);
          assert.equal(queueReads, 2);
        } else assert.equal(queries, 3, 'readiness budget must reach 30 seconds from the first query');
        assert.deepEqual(submitted, []);
        return;
      }
      if (completion === 'completion without projection') {
        await assert.rejects(close, { message: 'preplan_close_projection' });
        assert.deepEqual(submitted, ['cancel']);
        return;
      }
      assert.deepEqual(await close,
        { status: 'cancelled', goalId, lineage, sequence: 3, proofDigest });
      if (pendingFinish) {
        assert.equal(wakes, 2);
        assert.deepEqual(submitted, []);
        assert.equal(queries, 0);
        return;
      }
      if (completion === 'slow restart') assert.equal(queueReads, 2);
      if (completion === 'pending wake') assert.equal(wakes, 2);
      const expected = sequence === 1 || concurrent ? ['cancel'] : ['finish_cancel'];
      if (sequence === 2 && !concurrent && !beforeProjection) expected.unshift('cancel');
      assert.deepEqual(submitted, expected);
    });
  }
});
