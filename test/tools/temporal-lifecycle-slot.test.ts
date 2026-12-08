import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import manifest from '../../package.json' with { type: 'json' };
import { integrationShards } from '../../tools/ci-shards.ts';
import policy from '../../tools/trusted-admission/policy.json' with { type: 'json' };

const suite = 'Temporal 1.32.2 and PostgreSQL durable Goal lifecycle';

const dispatchCases = [
  '#245 G5 approved pilot task reaches durable dispatchability',
  '#327 production dispatch preload keeps the off-host attempt bound through replay',
  '#382 Temporal replacement worker recovers claim and custody receipts',
  'F-06 G5 exported manifest denies out-of-scope workload changes',
  'G5 worker proof is denied on an upgraded deployment before explicit commission',
];

// Top-level TAP names from the lane before the planner cases moved.
const originalNames = [
  'Temporal server container builder receives 1 vCPU and 1 GiB',
  'Temporal admin-tools container builder receives 1 vCPU and 1 GiB',
  'Temporal topology PostgreSQL container builder receives 1 vCPU and 1 GiB',
  '#377 replays pre-patch approve, stop and resume from the HEAD fixture',
  '#377 status and Owner review have distinct purpose-bound goal.read grants',
  'duplicate wake waits for the Workflow Task consuming the idle poll',
  'production reasoning worker entry rejects expired C1 and missing required adapters before connecting',
  '#244 Temporal schema resume and frontend readiness',
  suite,
  ...dispatchCases,
  '#331 G5 prepare binds a loopback planner settlement before critique',
  '#331 G5 Owner approval rejects a revoked planner grant snapshot',
  '#331 G5 restart retains an ambiguous planner reservation without a second call',
  '#331 G5 rejects a different served model before candidate custody',
  '#331 G5 credential and switch refusals happen before provider start',
  '#331 G5 restart settles a retained authenticated planner response once',
  ...[
    'critic-closed', 'critic-pass', 'critic-wrong-model', 'critic-lost', 'critic-busy',
    'critic-grant', 'critic-evidence', 'critic-kill', 'critic-objection', 'critic-publish',
    'critic-deadline', 'critic-final-grant', 'critic-final-evidence', 'critic-cleanup-pending',
    'critic-relay',
  ].map(scenario => '#332 G5 prepare through pinned shell and durable critic fences: ' + scenario),
];

void test('Temporal lifecycle files register each original top-level case exactly once', () => {
  const script = manifest.scripts['test:temporal-lifecycle:it'];
  assert.deepEqual(policy.roster.find(entry => entry.slot === 'integration-temporal-lifecycle'), {
    slot: 'integration-temporal-lifecycle', kind: 'tap', script: 'test:temporal-lifecycle:it',
    title: suite, minimum: 29,
  });
  assert.match(script, /^V2_TEMPORAL_IT=1 /u);
  assert.match(script, / --test-concurrency=1 --test-timeout=540000 /u);
  const files = script.split(' ').filter(arg => arg.endsWith('.test.ts'));
  for (const entry of [manifest.scripts.test, manifest.scripts['test:temporal:it']]) {
    assert.deepEqual(entry.split(' ').filter(arg => files.includes(arg)), files);
  }

  // Node applies --test-timeout to each file, including its completed top-level cases.
  const names = files.flatMap(file => {
    const offline = script.replace('V2_TEMPORAL_IT=1', 'V2_TEMPORAL_IT=0').replace(files.join(' '), file);
    const tap = execFileSync('sh', ['-ec', offline], {
      cwd: new URL('../../', import.meta.url), encoding: 'utf8', timeout: 60_000,
      env: { ...process.env, NODE_TEST_CONTEXT: undefined },
    });
    const registered = [...tap.matchAll(/^# Subtest: (.+)$/gmu)]
      .map(([, name = '']) => name.replaceAll('\\#', '#'));
    if (registered.includes(suite)) {
      assert.deepEqual(registered.filter(name => dispatchCases.includes(name)), [], 'dispatch shares the lifecycle file deadline');
    }
    if (file.endsWith('/temporal-pilot-dispatch.test.ts')) assert.deepEqual(registered, dispatchCases);
    return registered;
  });
  assert.deepEqual(files, [
    'test/integration/temporal.test.ts',
    'test/integration/temporal-pilot-dispatch.test.ts',
    'test/integration/temporal-pilot-planner.test.ts',
    'test/integration/temporal-pilot-critique.test.ts',
  ]);
  assert.deepEqual(names.sort(), [...originalNames].sort());
});


void test('BR-07 registers one direct Temporal lifecycle case with the matching admission observation', () => {
  const label = 'BR-07 records the reasoning Worker api-turn boundary';
  const registrations = integrationShards.filter(shard => shard.kind === 'postgres' || shard.kind === 'temporal').flatMap(shard => {
    const files = manifest.scripts[shard.script].split(' ').filter(arg => arg.endsWith('.test.ts'));
    return files.flatMap(file => {
      const source = readFileSync(new URL('../../' + file, import.meta.url), 'utf8');
      return [...source.matchAll(/await t\.test\('([^']+)'/gu)].filter(([, name]) => name === label).map(() => shard.name);
    });
  });
  assert.deepEqual(registrations, ['integration-temporal-lifecycle']);
  const shard = integrationShards.find(entry => entry.name === registrations[0]);
  const gate = policy.roster.find(entry => entry.slot === registrations[0]);
  assert.ok(shard?.kind === 'temporal' && gate?.kind === 'tap');
  assert.deepEqual([shard.script, shard.title, shard.minimum], [gate.script, gate.title, gate.minimum]);
});
