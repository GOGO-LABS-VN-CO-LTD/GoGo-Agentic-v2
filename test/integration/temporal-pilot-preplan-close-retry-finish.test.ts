import assert from 'node:assert/strict';
import { test } from 'node:test';
import { preplanCase, preplanOptions } from './g5-preplan-close.ts';

void test('#450 retry waits for Temporal completion after finish_cancel commits', preplanOptions, t => preplanCase(t, async fixture => {
  const target = await fixture.withWorker(() => fixture.create('old-pilot-retry-finish', true, {}));
  let initialIssuance: unknown;
  let finish: unknown;
  await target.interrupt(3, false, async () => {
    assert.partialDeepStrictEqual(await target.head(), {
      sequence: 3, workflow_sequence: 2, workflow_phase: 'cancelling', workflow_terminal_pending: true,
    });
    finish = (await target.events())[2];
    assert.ok(finish);
    initialIssuance = await target.assertIssuance();
  });
  await target.interrupt(3, true, async () => {
    assert.partialDeepStrictEqual(await target.head(), {
      sequence: 3, workflow_sequence: 3, workflow_phase: 'cancelled', workflow_terminal_pending: false,
      workflow_wake_sequence: 3, workflow_needs_reconciliation: false,
    });
    assert.equal((await target.handle.describe()).status.name, 'RUNNING');
    assert.deepEqual((await target.events())[2], finish);
  });
  await target.assertClosed();
  assert.deepEqual(await target.assertIssuance(), initialIssuance);
  assert.deepEqual((await target.events())[2], finish);
  const other = await fixture.startReplacement(target.workflowId);
  assert.notEqual(other, target.claims.lineage);
  await assert.rejects(target.close(), /preplan_close_lineage/u);
  assert.deepEqual((await target.events())[2], finish);
}));
