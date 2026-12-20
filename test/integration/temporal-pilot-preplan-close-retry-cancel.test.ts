import assert from 'node:assert/strict';
import { test } from 'node:test';
import { closeExitProbe } from './fixtures/g5-close-exit-probe.ts';
import { eventually, preplanCase, preplanOptions } from './g5-preplan-close.ts';

void test('#450 retry resumes a committed cancel before projection', preplanOptions, t => preplanCase(t, async fixture => {
  const [target, other] = await fixture.withWorker(async () => [
    await fixture.create('old-pilot-retry-cancel', true, {}),
    await fixture.create('other-pilot-for-close-grant'),
  ]);
  const fault = closeExitProbe(t, 71, 'S509_PREMARKER');
  let verified = false;
  await fault.rejects(target.interrupt(2, false, () => {
    verified = true;
    return Promise.resolve();
  }, fault));
  assert.equal(verified, false);
  let initialIssuance: unknown;
  let cancel: unknown;
  await target.interrupt(2, false, async () => {
    assert.partialDeepStrictEqual(await target.head(), { sequence: 2, workflow_sequence: 1, workflow_phase: 'intake' });
    cancel = (await target.events())[1];
    assert.ok(cancel);
    initialIssuance = await target.assertIssuance();
    await target.assertReplacementDenied(other.path);
  });
  assert.partialDeepStrictEqual(await target.head(), { sequence: 2, workflow_sequence: 1, workflow_phase: 'intake' });
  await target.assertClosed();
  assert.deepEqual(await target.assertIssuance(), initialIssuance);
  assert.deepEqual((await target.events())[1], cancel);

  const projected = await fixture.withWorker(() => fixture.create('old-pilot-retry-projected-cancel', true, {}));
  await projected.interrupt(2, false, async () => {
    assert.partialDeepStrictEqual(await projected.head(), { sequence: 2, workflow_sequence: 1, workflow_phase: 'intake' });
  });
  await fixture.withWorker(() => eventually(t.signal, async () => (await projected.head()).workflow_sequence === 2 ? true : undefined));
  assert.partialDeepStrictEqual(await projected.head(), { sequence: 2, workflow_sequence: 2, workflow_phase: 'cancelling' });
  const projectedIssuance = await projected.assertIssuance();
  await projected.assertClosed(() => projected.closeWithDelayedPoll({ releaseAfterMs: 3_500 }));
  assert.deepEqual(await projected.assertIssuance(), projectedIssuance);

  const expiring = await fixture.withWorker(() => fixture.create('old-pilot-close-expiry', true, { proofTtlMs: 30_000 }));
  await expiring.interrupt(2, false, async () => {
    assert.equal((await expiring.head()).sequence, 2);
  });
  const receipt = await expiring.assertIssuance();
  await eventually(t.signal, async () => (await fixture.query(
    'SELECT clock_timestamp() >= $1::timestamptz AS expired', [receipt.expires_at],
  )).rows[0]?.expired === true ? true : undefined, 35_000);
  await assert.rejects(expiring.close(), /preplan_finish_cancel/u);
  assert.equal((await expiring.head()).sequence, 2);
  assert.equal((await expiring.events()).length, 2);
  assert.deepEqual(await expiring.issuances(), [receipt]);
}));
