import assert from 'node:assert/strict';
import { execFile, spawnSync } from 'node:child_process';
import { generateKeyPairSync, sign, verify } from 'node:crypto';
import { mkdtemp, rm, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { WorkflowClient } from '@temporalio/client';
import { NativeConnection, Worker } from '@temporalio/worker';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { preplanGoalCloseBytes, SignedPreplanGoalCloseSchema } from '../../src/contracts/preplan-goal-close.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { g5OwnerSpkiDigest } from '../../src/persistence/g5-owner-key.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { PrincipalBroker } from '../../src/persistence/principal-broker.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { project, workflowQueues } from '../../src/temporal/wire.ts';
import { WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import { pilotPlanPath } from '../../tools/g5-pilot-dispatch.ts';
import { closePreplanGoal } from '../../tools/g5-pilot-preplan-close.ts';
import { evidence } from '../contracts/fixtures.ts';
import { assertCrashSignal } from '../integration/g5-preplan-close.ts';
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

void test('#450 reads the committed projection after Temporal reports completion', async t => {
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
  const proof = { claims, signature: sign(null, preplanGoalCloseBytes(claims), privateKey).toString('base64url') };
  const proofDigest = canonicalDigest(proof);
  const cancelled = step(1, { sequence: 1, token: created.token }, proofDigest);
  const finished = step(2, { sequence: 2, token: cancelled.token }, proofDigest);

  for (const completion of ['startup', 'poll'] as const) {
    await t.test(completion, async t => {
      let projected = false;
      let describes = 0;
      const sql: Sql = { query: statement => {
        if (statement.includes('FROM v2.g5_owner_key_pin')) return Promise.resolve({ rowCount: 1,
          rows: [{ spki: publicKey.export({ format: 'der', type: 'spki' }), spki_digest: g5OwnerSpkiDigest(publicKey) }] });
        if (statement.includes('FROM v2.goal_heads')) return Promise.resolve({ rowCount: 1, rows: [{
          revision: 3, sequence: 3, scope_epoch: 1, plan_id: null, admission_open: false,
          workflow_key: key, workflow_lineage: lineage, workflow_sequence: projected ? 3 : 2,
          workflow_phase: projected ? finished.phase : cancelled.phase, workflow_token: projected ? finished.token : cancelled.token,
          workflow_terminal_pending: !projected, workflow_needs_reconciliation: !projected, preplan_close_digest: proofDigest,
        }] });
        if (statement.includes('FROM v2.goals')) return Promise.resolve({ rowCount: 1, rows: [{ body: goal }] });
        assert.match(statement, /FROM v2.outbox/u);
        return Promise.resolve({ rowCount: 3, rows: [created, cancelled, finished] });
      } };
      const pool = { connect: () => Promise.resolve({ ...sql, release() {} }), end: () => Promise.resolve() };
      const journal = new FileDenialJournal(root, 'unused', Buffer.alloc(32));
      const broker = new PrincipalBroker(pool, journal, config, unavailable);
      t.mock.method(broker.transactions, 'run', (_context: unknown, _options: unknown, work: (sql: Sql) => Promise<unknown>) => work(sql));
      const host = { resolve: (role: 'owner' | 'worker') =>
        Promise.resolve({ context: role === 'owner' ? ownerContext : workerContext, broker }),
        control: () => Promise.resolve(pool), observer: pool, recovery: unavailable, journal };
      t.mock.method(WorkflowClient.prototype, 'getHandle', () => ({ describe: () => {
        projected = ++describes >= (completion === 'startup' ? 1 : 2);
        return Promise.resolve({ runId: lineage, type: WORKFLOW_TYPE, taskQueue: workflowQueues(config.environmentId, scope).control,
          status: { name: projected ? 'COMPLETED' : 'RUNNING' } });
      } }));
      t.mock.method(NativeConnection, 'connect', () => Promise.resolve({ close: () => Promise.resolve() }));
      t.mock.method(Worker, 'create', () => Promise.resolve({ runUntil: <T>(work: () => Promise<T>) => work() }));
      const replay = t.mock.method(GoalIngress.prototype, 'submit', () => Promise.resolve());

      assert.deepEqual(await closePreplanGoal(config, host, goalId, proof, false),
        { status: 'cancelled', goalId, lineage, sequence: 3, proofDigest });
      assert.equal(replay.mock.callCount(), 1);
      assert.partialDeepStrictEqual(replay.mock.calls[0]?.arguments[1], { control: { kind: 'finish_cancel' } });
    });
  }
});
