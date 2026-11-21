import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { BrainTurnOutcomeSchema } from '../../src/brain/activity.ts';
import { worker } from '../contracts/fixtures.ts';
import { runInActivity } from '../brain-real/activity-context.ts';
import { brainWorld, goal, runId, workflowId } from './activity-fixture.ts';

// The brain-real suite runs on node:alpine (musl). @temporalio/worker's core-bridge is glibc-only
// on arm64 Linux, so neither it nor @temporalio/testing (which loads it) may be imported there.
void test('the brain-real suite imports no Temporal package with a native bridge', async () => {
  const directory = join(import.meta.dirname, '../brain-real');
  for (const name of await readdir(directory)) {
    if (!name.endsWith('.ts')) continue;
    const code = await readFile(join(directory, name), 'utf8');
    assert.doesNotMatch(code, /['"]@temporalio\/(?:testing|worker|core-bridge)['"]/, name);
  }
});

void test('runInActivity gives the Brain composition a Temporal Activity identity', async () => {
  const world = brainWorld();
  world.state.assignments.set('builder:investigator', worker);
  const turn = { path: goal, role: 'investigator', critiqueRequestDigest: null, deliveryAttemptId: 'attempt-1',
    evidence: [world.evidence] };
  const outcome = BrainTurnOutcomeSchema.parse(await runInActivity({ workflowId, runId, activityId: '7', attempt: 2 },
    world.turns, turn, new AbortController().signal));
  assert.equal(outcome.kind, 'ok');
  assert.ok(world.state.resolves.every(entry => entry.temporal.activityId === '7' && entry.temporal.attempt === 2
    && entry.temporal.workflowId === workflowId && entry.temporal.runId === runId));
  // Outside the helper there is no Activity context.
  await assert.rejects(world.turns(turn, new AbortController().signal));
});
