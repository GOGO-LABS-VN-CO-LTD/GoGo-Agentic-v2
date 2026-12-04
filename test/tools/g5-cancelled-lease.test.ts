import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { G5ManifestSchema } from '../../src/entry/g5-attempt-contracts.ts';
import { configureExecution } from '../../src/execution/adapter.ts';
import { submitExecution } from '../../src/execution/index.ts';
import { ConnectionBroker } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { PrincipalBroker } from '../../src/persistence/principal-broker.ts';
import { pilotTarget } from '../../tools/g5-pilot-dispatch.ts';
import { worker } from '../contracts/fixtures.ts';
import { workerContext } from '../integration/temporal-fixture.ts';
import { attempt, config, fixture, path, root } from './g5-pilot-dispatch-fixture.ts';

void test('G5 cancelled replay releases the expired, unlaunched lease after a worker crash', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { manifestFile } = await pilot.attempt('export') as { manifestFile: string };
  const manifest = G5ManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  const { request } = manifest;
  t.mock.method(PrincipalBroker.prototype, 'resolve', () => Promise.resolve(workerContext));
  t.mock.method(ConnectionBroker.prototype, 'run',
    (_context: unknown, _operation: unknown, work: (sql: Sql) => Promise<unknown>) => work(pilot.sql));

  const crash = new Error('worker_interrupted_after_claim');
  const start = t.mock.fn(() => { throw crash; });
  configureExecution({ pool: pilot.pool, journal: pilot.journal, policy: config,
    credentials: { externalId: worker.actorId, sessionId: request.sessionId },
    verify: () => assert.fail('fixture principal is provided by the broker'), subject: worker,
    request, workspace: manifest.workspace, agentId: manifest.agentId, agentGrant: manifest.agentGrant,
    queueId: manifest.queueId, approvalGrantPolicyVersion: manifest.approvalGrantPolicyVersion,
    prompt: manifest.prompt, timeoutMs: manifest.timeoutMs, target: pilotTarget,
    inventoryRoot: attempt.inventoryRoot, artifactRoot: join(root, 'artifacts'), ledgerPath: attempt.ledgerPath,
    createLifecycle: inventory => ({
      start: () => {
        assert.deepEqual(inventory.list(), []);
        return start();
      },
      supervise: () => assert.fail('replay must not supervise'),
      reconcileFinished: () => assert.fail('there is no inventory to reconcile'),
    }),
    connect: () => assert.fail('replay must not connect to the publisher'),
  });

  await assert.rejects(submitExecution(request), crash);
  const command = ['cancel-attempt', path.goalId, request.attemptId, canonicalDigest(request), 'owner-cancel-abandoned'];
  assert.partialDeepStrictEqual(await pilot.cancel(command), { status: 'cancelled' });
  const cancelled = { status: 'blocked', reason: 'execution_attempt_cancelled' };
  assert.deepEqual(await submitExecution(request), cancelled);
  assert.equal(pilot.leaseState(), 'held', 'unexpired lease must stay held');

  pilot.expireLease();
  assert.deepEqual(await submitExecution(request), cancelled);
  assert.equal(pilot.leaseState(), 'released', 'cancelled replay must release the expired unlaunched lease');
  assert.deepEqual(await submitExecution(request), cancelled);
  assert.equal(start.mock.callCount(), 1);
});
