import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { test } from 'node:test';
import { WorkflowNotFoundError } from '@temporalio/client';
import type { PreplanGoalCloseClaims } from '../../src/contracts/preplan-goal-close.ts';
import { preplanCase, preplanOptions } from './g5-preplan-close.ts';

void test('#450 pre-plan close rejects invalid Owner proof and Temporal lineage', preplanOptions, t => preplanCase(t, async fixture => {
  const [target, noGrant, noHistory, replacement, revoked] = await fixture.withWorker(async () => [
    await fixture.create('old-pilot-proof', true, {}),
    await fixture.create('old-pilot-no-grant', false, {}),
    await fixture.create('old-pilot-no-history'),
    await fixture.create('old-pilot-replaced'),
    await fixture.create('old-pilot-revoked-close-grant', true, {}),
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
    { fromPolicyDigest: 'e'.repeat(64) },
  ];
  for (const binding of bindings) {
    await assert.rejects(target.close(await target.makeProof(binding)), /preplan_close_(binding|chain|from)/u);
    assert.deepEqual(await target.issuances(), []);
    assert.deepEqual(await target.events(), initial);
    assert.deepEqual(await target.head(), head);
  }
  for (const mutation of [{ reason: { ...claims.reason, evidenceId: 'tampered-reason' } },
    { evidence: { ...claims.evidence, digest: 'e'.repeat(64) } }]) {
    await assert.rejects(target.close(await target.makeProof(mutation, false)), /preplan_close_signature/u);
  }
  assert.deepEqual(await target.events(), initial);
  assert.deepEqual(await target.head(), head);
  assert.equal((await target.handle.describe()).runId, claims.lineage);

  const displacedPolicy = '0'.repeat(64);
  await fixture.query('UPDATE v2.deployment SET policy_digest=$1 WHERE singleton', [displacedPolicy]);
  try {
    await assert.rejects(target.close(), /owner_principal/u);
    assert.deepEqual(await target.issuances(), []);
    assert.deepEqual(await target.events(), initial);
    assert.deepEqual(await target.head(), head);
  } finally {
    await fixture.query('UPDATE v2.deployment SET policy_digest=$1 WHERE singleton', [claims.fromPolicyDigest]);
  }

  await assert.rejects(target.close(await target.makeProof({ expiresAt: '2000-01-01T00:00:00.000Z' })),
    /preplan_close_proof_expired/u);
  assert.deepEqual(await target.issuances(), []);
  assert.deepEqual(await target.events(), initial);
  assert.deepEqual(await target.head(), head);
  const noGrantHead = await noGrant.head();
  const noGrantEvents = await noGrant.events();
  await assert.rejects(noGrant.close(), /preplan_close_original_grant/u);
  assert.deepEqual(await noGrant.issuances(), []);
  assert.deepEqual(await noGrant.head(), noGrantHead);
  assert.deepEqual(await noGrant.events(), noGrantEvents);
  await fixture.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
    [revoked.keys[0], revoked.grantId]);
  const revokedHead = await revoked.head();
  const revokedEvents = await revoked.events();
  await assert.rejects(revoked.close(), /preplan_close_original_grant/u);
  assert.deepEqual(await revoked.issuances(), []);
  assert.deepEqual(await revoked.head(), revokedHead);
  assert.deepEqual(await revoked.events(), revokedEvents);
  const missing = await noHistory.selectEmptyNamespace();
  await assert.rejects(missing.describe(), WorkflowNotFoundError);
  await assert.rejects(noHistory.close(), /preplan_close_lineage/u);
  await assert.rejects(missing.describe(), WorkflowNotFoundError);
  assert.equal((await noHistory.events()).length, 1);

  await replacement.handle.terminate('Isolated fixture replaces its old history');
  const other = await fixture.startReplacement(replacement.workflowId);
  assert.notEqual(other, replacement.claims.lineage);
  assert.equal((await replacement.handle.describe()).status.name, 'COMPLETED');
  await assert.rejects(replacement.close(), /preplan_close_lineage/u);
  assert.equal((await replacement.handle.describe()).runId, other);
  assert.equal((await replacement.events()).length, 1);
}));
