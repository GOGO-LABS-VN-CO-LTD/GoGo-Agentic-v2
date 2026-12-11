import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import type { PreplanGoalCloseClaims } from '../../src/contracts/preplan-goal-close.ts';
import { eventually, preplanCase, preplanOptions } from './g5-preplan-close.ts';

void test('#450 pre-plan close rejects invalid Owner proof and Temporal lineage', preplanOptions, t => preplanCase(t, async fixture => {
  const [target, noGrant, noHistory, replacement] = await fixture.withWorker(async () => [
    await fixture.create('old-pilot-proof'),
    await fixture.create('old-pilot-no-grant', false),
    await fixture.create('old-pilot-no-history'),
    await fixture.create('old-pilot-replaced'),
  ]);
  const { claims } = target;
  const initial = await target.events();
  const head = await target.head();
  const bindings: Partial<PreplanGoalCloseClaims>[] = [
    { environmentId: 'wrong-environment' },
    { path: { ...claims.path, goalId: 'g5-' + 'f'.repeat(64) } },
    { path: { ...claims.path, scope: { ...claims.path.scope, productId: 'different-product' } } },
    { owner: { ...claims.owner, actorId: 'different-owner' } },
    { workflowKey: 'f'.repeat(64) },
    { lineage: randomUUID() },
    { generation: claims.generation + 1 },
    { createCursor: { sequence: 1, token: 'f'.repeat(64) } },
  ];
  for (const binding of bindings) {
    await assert.rejects(target.close(await target.makeProof(binding)), /preplan_close_(binding|chain)/u);
  }
  for (const mutation of [{ reason: { ...claims.reason, evidenceId: 'tampered-reason' } },
    { evidence: { ...claims.evidence, digest: 'e'.repeat(64) } }]) {
    await assert.rejects(target.close(await target.makeProof(mutation, false)), /preplan_close_signature/u);
  }
  assert.deepEqual(await target.events(), initial);
  assert.deepEqual(await target.head(), head);
  assert.equal((await target.handle.describe()).runId, claims.lineage);

  await assert.rejects(noGrant.close(), /preplan_cancel/u);
  assert.equal((await noGrant.events()).length, 1);
  await noHistory.handle.terminate('Isolated fixture removes its old history');
  await noHistory.removeHistory();
  await eventually(t.signal, () => noHistory.handle.describe().then(() => undefined, () => true));
  await assert.rejects(noHistory.close(), /preplan_close_lineage/u);
  await assert.rejects(noHistory.handle.describe());
  assert.equal((await noHistory.events()).length, 1);

  await replacement.handle.terminate('Isolated fixture replaces its old history');
  const other = await fixture.startReplacement(replacement.workflowId);
  assert.notEqual(other, replacement.claims.lineage);
  assert.equal((await replacement.handle.describe()).status.name, 'COMPLETED');
  await assert.rejects(replacement.close(), /preplan_close_lineage/u);
  assert.equal((await replacement.handle.describe()).runId, other);
  assert.equal((await replacement.events()).length, 1);
}));
