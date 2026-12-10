import assert from 'node:assert/strict';
import { test } from 'node:test';
import { gogo } from '../contracts/fixtures.ts';
import { reasoningFixtureBrain } from '../integration/reasoning-fixture.ts';

void test('#305 worker-entry fixtures reusing a goal ID get distinct Brain keys', () => {
  const keys = ['br07-worker-entry', 'reasoning-worker-entry'].map(productId =>
    reasoningFixtureBrain({ ...gogo, productId }, 'entry-restart').keyId);
  assert.notEqual(keys[0], keys[1]);
});
