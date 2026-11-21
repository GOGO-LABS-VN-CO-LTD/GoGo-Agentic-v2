import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';
import { BrainTurnOutcomeSchema } from '../../src/brain/activity.ts';
import { worker } from '../contracts/fixtures.ts';
import { runInActivity } from '../brain-real/activity-context.ts';
import { brainWorld, goal, runId, workflowId } from './activity-fixture.ts';

// The brain-real suite runs on node:alpine (musl). @temporalio/worker's core-bridge is glibc-only
// on arm64 Linux, so neither it nor @temporalio/testing (which loads it) may be reached there,
// directly or through any module the suite imports.
const forbidden = '@temporalio\\/(?:worker|testing)|core-bridge';
// A resolve hook that refuses any forbidden specifier or resolved URL, and an exit check over the
// CommonJS cache for modules loaded by require() inside packages.
const hook = `export async function resolve(specifier, context, next) {
  const forbidden = new RegExp(${JSON.stringify(forbidden)});
  if (forbidden.test(specifier)) throw new Error('forbidden_native_temporal_import ' + specifier);
  const resolved = await next(specifier, context);
  if (forbidden.test(resolved.url)) throw new Error('forbidden_native_temporal_import ' + resolved.url);
  return resolved;
}`;
const preload = 'data:text/javascript,' + encodeURIComponent(`import { register, createRequire } from 'node:module';
register(${JSON.stringify('data:text/javascript,' + encodeURIComponent(hook))});
const cache = createRequire(process.cwd() + '/').cache;
process.on('exit', () => {
  const loaded = Object.keys(cache).filter(path => new RegExp(${JSON.stringify(forbidden)}).test(path));
  if (loaded.length) { process.stderr.write('forbidden_native_temporal_module ' + loaded.join(' ') + '\\n'); process.exitCode = 1; }
});`);

function load(file: string) {
  const root = join(import.meta.dirname, '../..');
  const env = { ...process.env };
  delete env.BRAIN_REAL;
  // A plain TAP run, not the parent runner's serialized child protocol.
  delete env.NODE_TEST_CONTEXT;
  return spawnSync(process.execPath, ['--import', 'tsx', '--import', preload, file],
    { cwd: root, env, encoding: 'utf8', timeout: 60_000 });
}

void test('the brain-real suite loads no Temporal package with a native bridge, transitively', () => {
  const suite = load('test/brain-real/matrix.test.ts');
  assert.equal(suite.status, 0, suite.stderr);
  // The suite really loaded: its only test is reported as skipped without BRAIN_REAL.
  assert.match(suite.stdout, /brain-real pinned Cognee Lane B matrix # SKIP/);
  // The guard can fail: a module that imports @temporalio/testing is refused, directly or through
  // another module.
  for (const fixture of ['test/fixtures/native-temporal-import.ts', 'test/fixtures/native-temporal-indirect.ts']) {
    const native = load(fixture);
    assert.notEqual(native.status, 0, fixture);
    assert.match(native.stderr, /forbidden_native_temporal_(?:import|module)/, fixture);
  }
});

// Loading cannot see a lazy import that only runs inside a live row, so the suite's own files are
// also scanned for the specifier, including dynamic imports.
void test('the brain-real suite names no Temporal package with a native bridge', async () => {
  const directory = join(import.meta.dirname, '../brain-real');
  for (const name of await readdir(directory)) {
    if (!name.endsWith('.ts')) continue;
    const code = await readFile(join(directory, name), 'utf8');
    assert.doesNotMatch(code, /['"`]@temporalio\/(?:testing|worker|core-bridge)['"`/]/, name);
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
