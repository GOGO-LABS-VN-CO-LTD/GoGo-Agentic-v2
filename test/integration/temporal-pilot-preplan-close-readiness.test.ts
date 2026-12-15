import assert from 'node:assert/strict';
import { test } from 'node:test';
import { preplanCase, preplanOptions } from './g5-preplan-close.ts';

void test('#450 pre-plan cancel waits for a slow worker with an expired grant', preplanOptions, t => preplanCase(t, async fixture => {
  const target = await fixture.withWorker(() => fixture.create('old-pilot-slow-close', true, {}));
  await target.assertClosed(() => target.closeWithDelayedPoll({ releaseAfterMs: 3_500 }));
}));

void test('#450 pre-plan cancel times out when the worker never polls', preplanOptions, t => preplanCase(t, async fixture => {
  const target = await fixture.withWorker(() => fixture.create('old-pilot-no-query', true, {}));
  const head = await target.head();
  const events = await target.events();
  const original = await target.original();
  let elapsed = 0;
  await assert.rejects(target.closeWithDelayedPoll({
    onDenial: ms => { elapsed = ms; },
  }), { code: 1, stderr: /^BLOCKED query_timeout$/mu });
  assert.ok(elapsed >= 29_000 && elapsed <= 37_000, `expected denial near the 30 s readiness deadline, got ${elapsed} ms`);
  assert.deepEqual(await target.head(), head);
  assert.deepEqual(await target.events(), events);
  assert.deepEqual(events.map(event => event.workflow_control), [{ kind: 'create' }]);
  assert.deepEqual(await target.original(), original);
  assert.deepEqual(await target.issuances(), []);
}));
