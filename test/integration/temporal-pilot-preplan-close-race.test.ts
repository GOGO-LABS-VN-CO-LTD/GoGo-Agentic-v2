import assert from 'node:assert/strict';
import { test } from 'node:test';
import { withConnection } from '../../src/persistence/postgres.ts';
import { eventually, preplanCase, preplanOptions } from './g5-preplan-close.ts';

void test('#450 start_reasoning and pre-plan cancel serialize under the Goal lock', preplanOptions, t => preplanCase(t, async fixture => {
  const [reasoningFirst, cancelFirst] = await fixture.withWorker(async () => [
    await fixture.create('old-pilot-reasoning-wins'), await fixture.create('old-pilot-cancel-wins'),
  ]);
  await fixture.query(`CREATE FUNCTION public.pause_preplan_race() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      IF NEW.command_id = 'reason-' || NEW.goal_id THEN
        PERFORM pg_advisory_xact_lock(450, 1);
      END IF;
      RETURN NEW;
    END $$`);
  await fixture.query(`CREATE TRIGGER pause_preplan_race BEFORE INSERT ON v2.inbox
    FOR EACH ROW EXECUTE FUNCTION public.pause_preplan_race()`);
  // Use a separate session for the externally controlled barrier.
  const dsn = fixture.files.config.database.bootstrap;
  assert.ok(dsn);
  const { readPilotSecret } = await import('../../tools/g5-pilot.ts');
  const { postgresPool } = await import('../../src/persistence/postgres.ts');
  const lockPool = postgresPool((await readPilotSecret(dsn)).toString(), 1);
  try {
    await withConnection(lockPool, async lock => {
      await lock.query('SELECT pg_advisory_lock(450,1)');
      const first = reasoningFirst.startReasoning();
      try {
        await eventually(t.signal, async () => (await fixture.query(`SELECT 1 FROM pg_locks
          WHERE locktype='advisory' AND classid=450 AND objid=1 AND NOT granted`)).rowCount ? true : undefined);
        const close = assert.rejects(reasoningFirst.close(), /preplan_cancel|preplan_close_baseline/u);
        await eventually(t.signal, async () => (await fixture.query(`SELECT 1 FROM pg_stat_activity
          WHERE wait_event_type='Lock' AND usename='g5_control' AND query LIKE '%FOR UPDATE%'`)).rowCount ? true : undefined);
        await lock.query('SELECT pg_advisory_unlock(450,1)');
        await close;
      } finally {
        await lock.query('SELECT pg_advisory_unlock(450,1)');
        await first;
      }
    });
  } finally { await lockPool.end(); }
  const reasoningRows = await reasoningFirst.events();
  assert.equal(reasoningRows.length, 2);
  assert.deepEqual(reasoningRows[1]?.workflow_control, { kind: 'start_reasoning' });
  const reasoningHead = await reasoningFirst.head();
  assert.partialDeepStrictEqual(reasoningHead, { sequence: 2, admission_open: false, preplan_close_digest: null });
  assert.equal(reasoningHead.workflow_phase, reasoningHead.workflow_sequence === 1 ? 'intake' : 'reasoning');

  await cancelFirst.interrupt(2, false, async () => {
    assert.partialDeepStrictEqual(await cancelFirst.head(), { sequence: 2, workflow_sequence: 1, workflow_phase: 'intake' });
    await assert.rejects(cancelFirst.startReasoning(2), /goal_terminal/u);
    assert.equal((await cancelFirst.events()).length, 2);
    assert.equal((await fixture.query('SELECT 1 FROM v2.reasoning_segments WHERE (scope_id,goal_id)=($1,$2)', cancelFirst.keys)).rowCount, 0);
  });
  await cancelFirst.assertClosed();
  assert.equal((await fixture.query('SELECT 1 FROM v2.reasoning_segments WHERE (scope_id,goal_id)=($1,$2)', cancelFirst.keys)).rowCount, 0);
}));
