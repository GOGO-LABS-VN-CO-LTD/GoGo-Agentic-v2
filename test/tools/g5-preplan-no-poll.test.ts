import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { Worker } from '@temporalio/worker';
import type { WorkerOptions } from '@temporalio/worker';

void test('#454 never-polls fixture keeps the native close worker off the Goal queue', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'preplan-no-poll-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const config = join(directory, 'query.json');
  await writeFile(config, JSON.stringify({ reached: join(directory, 'reached') }));
  process.env.G5_TEST_PREPLAN_QUERY = config;
  const observed: WorkerOptions[] = [];
  t.mock.method(Worker, 'create', (options: WorkerOptions) => {
    observed.push(options);
    return Promise.resolve({});
  });
  await import('../integration/fixtures/g5-preplan-close-preload.ts');
  const options = { namespace: 'pilot', taskQueue: 'goal-control' };
  await Worker.create(options);
  assert.equal(observed.length, 1);
  assert.equal(observed[0]!.namespace, options.namespace);
  assert.notEqual(observed[0]!.taskQueue, options.taskQueue);
});
