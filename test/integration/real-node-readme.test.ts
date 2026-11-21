import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assertReadmePreflight, branchFact, readinessFact } from './real-node-readme.ts';

const branch = '- Branches: `develop` integrates group PRs; `master` changes only by an Owner-approved release merge.';
const readiness = '- Status: **NOT PRODUCTION READY**.';

void test('real-node README preflight and cited quotes accept the fixture statements', () => {
  assertReadmePreflight(`${branch}\n${readiness}`);
  assert.match('`develop` integrates group PRs', branchFact);
  assert.match('NOT PRODUCTION READY', readinessFact);
});

void test('real-node README preflight rejects a branch mention without its integration role', () => {
  const checkout = '`git checkout develop`';
  assert.throws(() => assertReadmePreflight(`${checkout}\n${readiness}`),
    /missing the integration branch statement/);
  assert.doesNotMatch(checkout, branchFact);
});

void test('real-node README preflight rejects a readiness phrase without a status statement', () => {
  const example = 'Use "NOT PRODUCTION READY" when a release gate fails.';
  assert.throws(() => assertReadmePreflight(`${branch}\n${example}`), /missing the production-readiness statement/);
  assert.doesNotMatch(example, readinessFact);
});
