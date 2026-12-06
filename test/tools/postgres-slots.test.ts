import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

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
  '#379 ordered admission fences export after Owner grant expiry without renewal',
];

function listCases(script: string) {
  // Keep the entry-point arguments and opt out of Docker. Node still reports
  // the original suite and the G5 boundary names when their bodies are skipped.
  assert.match(script, /^V2_PG_IT=1 /);
  const tap = execFileSync('sh', ['-ec', script.replace(/^V2_PG_IT=1 /, 'V2_PG_IT=0 ')], {
    cwd: root, encoding: 'utf8', timeout: 60_000,
    env: { ...process.env, NODE_TEST_CONTEXT: undefined },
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
  assert.equal(slotB.slice(0, countedSuiteEnd).filter(({ depth, name }) => depth === 4 && name.startsWith('#379 ')).length, 1);
  const names = [
    ...slotA.filter(({ depth }) => depth === 0),
    ...slotB.filter(({ depth }) => depth === 4),
  ].map(({ name }) => name).sort();
  assert.deepEqual(names, [...caseNames].sort());

  const [bEntry] = b.split(' ').slice(-1);
  assert.equal(scripts['test:it'], `${a} ${bEntry}`);
});
