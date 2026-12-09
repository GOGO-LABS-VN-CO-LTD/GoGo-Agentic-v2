import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import manifest from '../../package.json' with { type: 'json' };
import { temporalPilotCases, temporalPilotSlot } from '../../tools/trusted-admission/temporal-pilot.ts';
import { integrationShards } from '../../tools/ci-shards.ts';
import policy from '../../tools/trusted-admission/policy.json' with { type: 'json' };

const suite = 'Temporal 1.32.2 and PostgreSQL durable Goal lifecycle';
const pilotMinimum = 33;

const lifecycleFile = 'test/integration/temporal.test.ts';
const pilotFiles = [
  'test/integration/temporal-pilot-dispatch.test.ts',
  'test/integration/temporal-pilot-planner.test.ts',
  'test/integration/temporal-pilot-critique.test.ts',
];
const testFiles = (script: string) => script.split(' ').filter(arg => arg.endsWith('.test.ts'));

void test('#405 Temporal lifecycle and pilot keep their case registrations and per-file deadlines', () => {
  const lifecycle = manifest.scripts['test:temporal-lifecycle:it'];
  const pilot = manifest.scripts['test:temporal-pilot:it'];
  assert.deepEqual(testFiles(lifecycle), [lifecycleFile]);
  assert.deepEqual(testFiles(pilot), pilotFiles);
  for (const script of [lifecycle, pilot]) {
    assert.match(script, /^V2_TEMPORAL_IT=1 /u);
    assert.match(script, / --test-reporter=tap --test-concurrency=1 --test-timeout=540000 /u);
  }
  const files = [lifecycleFile, ...pilotFiles];
  for (const script of [manifest.scripts.test, manifest.scripts['test:temporal:it']]) {
    assert.deepEqual(testFiles(script).filter(file => files.includes(file)), files);
  }
  for (const [slot, minimum] of [['integration-temporal-lifecycle', 39], [temporalPilotSlot, pilotMinimum]] as const) {
    const shard = integrationShards.find(entry => entry.name === slot);
    const gate = policy.roster.find(entry => entry.slot === slot);
    assert.ok(shard?.kind === 'temporal' && gate?.kind === 'tap');
    assert.deepEqual([shard.script, shard.title, shard.minimum], [gate.script, gate.title, minimum]);
    assert.equal(gate.minimum, minimum);
  }

  const names = (script: string) => {
    const tap = execFileSync('sh', ['-ec', script.replace('V2_TEMPORAL_IT=1', 'V2_TEMPORAL_IT=0')], {
      cwd: new URL('../../', import.meta.url), encoding: 'utf8', timeout: 60_000,
      env: { ...process.env, NODE_TEST_CONTEXT: undefined },
    });
    return [...tap.matchAll(/^# Subtest: (.+)$/gmu)].map(([, name = '']) => name.replaceAll('\\#', '#'));
  };
  assert.deepEqual(names(lifecycle), [
    'Temporal server container builder receives 1 vCPU and 1 GiB',
    'Temporal admin-tools container builder receives 1 vCPU and 1 GiB',
    'Temporal topology PostgreSQL container builder receives 1 vCPU and 1 GiB',
    '#377 replays pre-patch approve, stop and resume from the HEAD fixture',
    '#377 status and Owner review have distinct purpose-bound goal.read grants',
    'duplicate wake waits for the Workflow Task consuming the idle poll',
    'production reasoning worker entry rejects expired C1 and missing required adapters before connecting',
    '#244 Temporal schema resume and frontend readiness',
    suite,
  ]);
  const pilotNames = pilotFiles.flatMap(file => names(pilot.replace(pilotFiles.join(' '), file)));
  assert.ok(pilotNames.length >= pilotMinimum);
  // Every protected name registers exactly once at the top level. Further cases are allowed.
  assert.equal(temporalPilotCases.length, pilotMinimum);
  for (const name of temporalPilotCases) assert.equal(pilotNames.filter(value => value === name).length, 1, name);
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

void test('#405 CI matrix CLI registers exactly one pilot slot', () => {
  const matrix = execFileSync(process.execPath, ['tools/ci-shards.ts'], {
    cwd: new URL('../../', import.meta.url), encoding: 'utf8',
    env: { ...process.env, GITHUB_OUTPUT: undefined },
  });
  assert.match(matrix, /^integration_matrix=/u);
  const { include } = JSON.parse(matrix.slice('integration_matrix='.length)) as { include: { name: string }[] };
  assert.equal(include.filter(({ name }) => name === 'integration-temporal-pilot').length, 1);
  assert.equal(include.length, 11);
});
