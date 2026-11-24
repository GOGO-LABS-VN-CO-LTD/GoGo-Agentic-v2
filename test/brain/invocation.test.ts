import assert from 'node:assert/strict';
import { test } from 'node:test';
import { brainInvocationBytes, brainInvocationDigest } from '../../src/brain/invocation.ts';
import { invocationHash, invocationHex, invocationVector } from './invocation-fixture.ts';

void test('D2 canonical invocation v1 matches fixed UTF-8 frames and binds every field', () => {
  assert.equal(brainInvocationBytes(invocationVector).toString('hex'), invocationHex);
  assert.equal(brainInvocationDigest(invocationVector), invocationHash);
  for (const [key, value] of Object.entries(invocationVector)) {
    const changed = typeof value === 'string' ? value + 'x' : value + 1;
    const alternative = key === 'brainScopeId' ? 'organization|other||' : changed;
    assert.notEqual(brainInvocationDigest({ ...invocationVector, [key]: alternative }), invocationHash, key);
  }
  assert.notEqual(brainInvocationDigest({ ...invocationVector, workflowId: 'a', runId: 'bc' }),
    brainInvocationDigest({ ...invocationVector, workflowId: 'ab', runId: 'c' }));
  for (const value of ['', 'a\0b', '\uD800', '\uDC00']) {
    assert.throws(() => brainInvocationDigest({ ...invocationVector, workflowId: value }));
  }
  for (const attempt of [0, 2_147_483_648]) {
    assert.throws(() => brainInvocationDigest({ ...invocationVector, attempt }));
  }
});
