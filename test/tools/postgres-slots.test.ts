import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { integrationShards } from '../../tools/ci-shards.ts';
import { policySchema } from '../../tools/trusted-admission/contract.ts';

const root = new URL('../../', import.meta.url);
const { scripts } = JSON.parse(readFileSync(new URL('package.json', root), 'utf8')) as {
  scripts: Record<string, string>;
};

// The PostgreSQL case names across slots A and B.
const caseNames = [
  '#244 PG17 blank runtime commission and read-only doctor',
  '#270 Goal executable requires host binding and explicit scope',
  '#270 Goal release protects the compiled binding and reports private diagnostics',
  'PostgreSQL + pgvector persistence and restore',
  'PostgreSQL container builder receives 1 vCPU and 1 GiB',
  '#288 G5 publication via worker entry and Owner CLI: cancel-before-pull',
  '#288 G5 publication via worker entry and Owner CLI: cancel-before-push',
  '#288 G5 publication via worker entry and Owner CLI: cancel-during-pull',
  '#288 G5 publication via worker entry and Owner CLI: pull',
  '#288 G5 publication via worker entry and Owner CLI: push',
  '#288 G5 publication via worker entry and Owner CLI: read-after-push',
  '#288 G5 publication via worker entry and Owner CLI: revoke-before-pull',
  '#288 G5 publication via worker entry and Owner CLI: revoke-before-push',
  '#288 G5 publication via worker entry and Owner CLI: revoke-during-pull',
  '#288 G5 publication via worker entry and Owner CLI: two-workers',
  '#289 G5 attempt cancellation via Owner CLI and worker entry: before_launch',
  '#289 G5 attempt cancellation via Owner CLI and worker entry: probe_lost',
  '#289 G5 attempt cancellation via Owner CLI and worker entry: publish_dispatched',
  '#289 G5 attempt cancellation via Owner CLI and worker entry: running',
  '#289 G5 attempt cancellation via Owner CLI and worker entry: stop_before_cancel',
  '#365 production dispatch and planning: ready',
  '#365 production dispatch and planning: queued',
  '#365 production dispatch and planning: revoked',
  '#365 production dispatch and planning: fenced',
  '#379 all three expired grants renew through SQL completion',
  '#379 Temporal authorization fence rejects renewal without writes',
  '#379 root revocation blocks export, claim and SQL completion',
  '#380 C07 successor preserves the run budget and late settlement',
  '#380 C21 overlapping windows and shared account reservations',
  '#382 G5 pre-lease resume after signed renewal and competing commands',
  '#384 G5 prepare without delivery recovers one successor',
  '#384 G5 lost push acknowledgement runs only the pending pull',
  '#384 G5 lost PR acknowledgement reconciles the original attempt',
  '#372 G5 pilot launcher manifests bind each run to its G3 window',
];
const rootlessPublishPort = '#391 RootlessKit publishes PostgreSQL outside the client port range';

function listCases(script: string, admissionGuest = false) {
  // Keep the entry-point arguments and opt out of Docker. Node still reports
  // the original suite and the G5 boundary names when their bodies are skipped.
  assert.match(script, /^V2_PG_IT=1 /);
  const tap = execFileSync('sh', ['-ec', script.replace(/^V2_PG_IT=1 /, 'V2_PG_IT=0 ')], {
    cwd: root, encoding: 'utf8', timeout: 60_000,
    env: {
      ...process.env, NODE_TEST_CONTEXT: undefined,
      HOME: admissionGuest ? '/home/admission' : process.env.HOME,
      DOCKER_HOST: admissionGuest ? 'unix:///run/user/1000/docker.sock' : '',
    },
  });
  return [...tap.matchAll(/^( {0,4})ok \d+ - (.+?)(?: # SKIP(?: .*)?)?$/gm)]
    .map(([, indent, name = '']) => ({ depth: indent?.length, name: name.replaceAll('\\#', '#') }));
}

void test('PostgreSQL A and B register each original case exactly once', () => {
  const a = scripts['test:it:a'] ?? assert.fail('missing PostgreSQL slot A script');
  const b = scripts['test:it:b'] ?? assert.fail('missing PostgreSQL slot B script');
  const slotA = listCases(a);
  const slotB = listCases(b);
  assert.deepEqual(slotB.filter(({ depth }) => depth === 0).map(({ name }) => name), [
    'PostgreSQL G5 cancellation and publication',
    'PostgreSQL G5 ordered pilot admission',
  ]);
  // TAP writes the parent footer after its direct subtests. CI counts only the first suite in slot B.
  const countedSuiteEnd = slotB.findIndex(({ depth }) => depth === 0);
  const lifecycleCases = slotB.slice(0, countedSuiteEnd).filter(({ depth, name }) => depth === 4 && /^#(?:379|380) /u.test(name))
    .map(({ name }) => name).sort();
  assert.deepEqual(lifecycleCases, caseNames.filter(name => /^#(?:379|380) /u.test(name)).sort());
  for (const label of caseNames.filter(name => /^#(?:382|384) /u.test(name))) {
    assert.equal(slotA.filter(({ name }) => name === label).length, 0);
    assert.equal(slotB.slice(0, countedSuiteEnd).filter(({ name }) => name === label).length, 1);
  }
  const trusted = policySchema.parse(JSON.parse(readFileSync(new URL('tools/trusted-admission/policy.json', root), 'utf8')));
  const observed = trusted.roster.find(({ slot }) => slot === 'integration-postgres-b');
  const shard = integrationShards.find(({ name }) => name === 'integration-postgres-b');
  assert.ok(observed?.kind === 'tap' && shard?.kind === 'postgres');
  assert.deepEqual([observed.script, observed.title, observed.minimum], [shard.script, shard.title, shard.minimum]);
  assert.equal(slotB.slice(0, countedSuiteEnd).filter(({ depth }) => depth === 4).length, observed.minimum);
  const names = [
    ...slotA.filter(({ depth }) => depth === 0),
    ...slotB.filter(({ depth }) => depth === 4),
  ].map(({ name }) => name).sort();
  assert.deepEqual(names, [...caseNames].sort());

  const [bEntry] = b.split(' ').slice(-1);
  assert.equal(scripts['test:it'], `${a} ${bEntry}`);
});

void test('PostgreSQL A registers #391 exactly once in the Linux admission guest', () => {
  const a = scripts['test:it:a'] ?? assert.fail('missing PostgreSQL slot A script');
  const cases = listCases(a, true).filter(({ depth, name }) => depth === 0 && name === rootlessPublishPort);
  assert.equal(cases.length, process.platform === 'linux' ? 1 : 0);
});

void test('Checkpoint cases run once in PostgreSQL A with matching trusted-admission observation', () => {
  // The containing suite is skipped when listing cases without Docker.
  const labels = [
    '#378 verifiable pilot run checkpoints through Goal CLI',
    '#381 pilot checkpoint keeps legacy turn refs through attempt migration',
  ];
  const policy = policySchema.parse(JSON.parse(readFileSync(new URL('tools/trusted-admission/policy.json', root), 'utf8')));
  const registrations = integrationShards.filter(shard => shard.kind === 'postgres').flatMap(shard => {
    const entry = scripts[shard.script]?.split(' ').at(-1);
    assert.ok(entry);
    const source = readFileSync(new URL(entry, root), 'utf8');
    const cases = [...source.matchAll(/await t\.test\('([^']+)'/g)].map(([, name]) => name);
    const gate = policy.roster.find(candidate => candidate.slot === shard.name);
    assert.ok(gate?.kind === 'tap');
    assert.deepEqual([gate.script, gate.title, gate.minimum], [shard.script, shard.title, shard.minimum]);
    return cases.filter(name => labels.some(label => label === name)).map(name => [name, shard.name]);
  });
  assert.deepEqual(registrations, labels.map(label => [label, 'integration-postgres-a']));
});
