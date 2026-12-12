import assert from 'node:assert/strict';
import { test } from 'node:test';
import { preplanCase, preplanOptions } from './g5-preplan-close.ts';

void test('#450 retry resumes a committed cancel before projection', preplanOptions, t => preplanCase(t, async fixture => {
  const target = await fixture.withWorker(() => fixture.create('old-pilot-retry-cancel'));
  let cancel: unknown;
  await target.interrupt(2, false, async () => {
    assert.partialDeepStrictEqual(await target.head(), { sequence: 2, workflow_sequence: 1, workflow_phase: 'intake' });
    cancel = (await target.events())[1];
    assert.ok(cancel);
  });
  await target.assertClosed();
  assert.deepEqual((await target.events())[1], cancel);
}));
