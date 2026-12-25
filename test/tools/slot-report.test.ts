import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { integrationShards, v2UnitShard } from '../../tools/ci-shards.ts';
import { registryProblems, slotReport } from '../../tools/slot-report.ts';
import { policySchema, type Policy } from '../../tools/trusted-admission/contract.ts';
import { observeSuite } from '../../tools/trusted-admission/gate.ts';
import { ledgerPath, ledgerSchema } from '../../tools/trusted-admission/retirement.ts';
import { pilotCasesBySlot, temporalPilotCritiqueASlot } from '../../tools/trusted-admission/temporal-pilot.ts';
import { unitTap } from './unit-tap-fixtures.ts';

const policy = policySchema.parse(JSON.parse(readFileSync(new URL('../../tools/trusted-admission/policy.json', import.meta.url), 'utf8')));
type Gate = Extract<Policy['roster'][number], { kind: 'tap' }>;
const tapGate = (slot: string) => {
  const gate = policy.roster.find(entry => entry.slot === slot);
  assert.ok(gate?.kind === 'tap');
  return gate;
};
const escape = (name: string) => name.replaceAll('#', '\\#');
const suiteTap = (gate: Gate, names: string[], failing: string[] = []) => [
  'TAP version 13', `# Subtest: ${escape(gate.title)}`,
  ...names.map((name, index) => `    ${failing.includes(name) ? 'not ok' : 'ok'} ${index + 1} - ${escape(name)}`),
  `    1..${names.length}`, `ok 1 - ${escape(gate.title)}`, '1..1',
].join('\n');
const casesFor = (gate: Gate, count: number) => {
  const required = gate.requiredCases ?? [];
  return [...required, ...Array.from({ length: Math.max(0, count - required.length) }, (_, index) => `case ${index}`)];
};

void test('#426 ci-shards.ts and policy.json describe every counted slot identically', t => {
  assert.deepEqual(registryProblems(policy, integrationShards), []);
  assert.ok(tapGate('integration-v2-unit-a').minimum >= 1033, '#527 unit A fence coverage');
  assert.ok(tapGate('integration-v2-unit-b').minimum >= 1611, '#527 unit B planning coverage');

  // #578: the ledger's standing bans make CI reject any record that still carries a retired name.
  const slotB = 'integration-v2-unit-b';
  const b = tapGate(slotB);
  const unit = v2UnitShard(slotB)!;
  const rule = { slot: slotB, to: b.minimum - 7, cases: Array.from({ length: 7 }, (_, index) => `retired case ${index}`),
    testFile: 'test/brain/retired.test.ts' };
  // The live ledger is append-only data of the protected checkout; it must parse.
  ledgerSchema.parse(JSON.parse(readFileSync(new URL(`../../${ledgerPath}`, import.meta.url), 'utf8')));
  const after = { ...b, minimum: rule.to };
  const reduced = unitTap({ ...unit, minimum: rule.to });
  assert.deepEqual(slotReport(after, reduced, rule.cases).problems, []);
  for (const tap of [
    reduced.replace('ok 1 - case 1\n', `ok 1 - ${rule.cases[0]}\n`),
    reduced.replace('ok 1 - case 1\n', `ok 1 - ${rule.cases[1]} # TODO\n`),
    reduced.replace(/^(ok \d+) - offline case # SKIP offline$/mu, `$1 - ${rule.cases[2]} # SKIP offline`),
    reduced.replace('ok 1 - case 1\n', ['# Subtest: suite', `    ok 1 - ${rule.cases[3]}`, '    1..1', 'ok 1 - suite',
      '  ---', "  type: 'suite'", '  ...', ''].join('\n')).replace('# suites 0', '# suites 1'),
  ]) {
    assert.deepEqual(slotReport(after, tap, rule.cases).problems, ['V2 unit TAP reports a retired case']);
  }
  // Without the ban (the stage still runs the retired file) the same names count as ordinary cases.
  const stage = unitTap(unit).replace('ok 1 - case 1\n', `ok 1 - ${rule.cases[0]}\n`);
  assert.deepEqual(slotReport(b, stage).problems, []);
  // The CLI reads the ledger of the checkout it runs in: an empty ledger bans nothing, another slot's entry bans
  // nothing here, and a retired path that exists again exempts nothing (F-04).
  const cwd = mkdtempSync(join(tmpdir(), 'slot-report-retired-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  mkdirSync(join(cwd, 'tools/trusted-admission'), { recursive: true });
  mkdirSync(join(cwd, 'test/brain'), { recursive: true });
  const file = join(cwd, 'unit.tap');
  writeFileSync(file, unitTap(unit).replace('ok 1 - case 1\n', `ok 1 - ${rule.cases[6]}\n`));
  const cli = (ledger: object[], ...target: string[]) => {
    writeFileSync(join(cwd, ledgerPath), JSON.stringify({ version: 1, retired: ledger }));
    return spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), new URL('../../tools/slot-report.ts', import.meta.url).pathname, slotB, file, ...target],
      { cwd, encoding: 'utf8' });
  };
  const entry = { slot: slotB, file: rule.testFile, blob: '1'.repeat(40), cases: rule.cases };
  const banned = cli([entry]);
  assert.equal(banned.status, 1, banned.stderr);
  assert.match(banned.stderr, new RegExp(`::error::${slotB}: V2 unit TAP reports a retired case`, 'u'));
  assert.equal(cli([]).status, 0);
  assert.equal(cli([{ ...entry, slot: 'integration-v2-unit-a' }]).status, 0);
  writeFileSync(join(cwd, rule.testFile), '');
  assert.equal(cli([entry]).status, 1);
  const git = (...args: string[]) => execFileSync('git', args, { cwd, encoding: 'utf8' }).trim();
  git('init', '--quiet');
  git('add', '--', ledgerPath);
  git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.test', '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Target bans retired cases');
  const target = git('rev-parse', 'HEAD');
  const workflow = readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  assert.ok(workflow.includes('RETIREMENT_TARGET_SHA: ${{ github.event.pull_request.base.sha }}'));
  assert.match(workflow, /docker run [^\n]*-e RETIREMENT_TARGET_SHA /u);
  assert.match(workflow, /tools\/slot-report\.ts [^\n]*v2-unit\.tap [^\n]*RETIREMENT_TARGET_SHA/u);
  const behind = cli([], target);
  assert.equal(behind.status, 1, behind.stderr);
  assert.match(behind.stderr, /V2 unit TAP reports a retired case/);
  const candidateOnly = 'new candidate retirement';
  writeFileSync(file, unitTap(unit).replace('ok 1 - case 1\n', `ok 1 - ${candidateOnly}\n`));
  assert.match(cli([{ ...entry, cases: [candidateOnly] }], target).stderr, /V2 unit TAP reports a retired case/);
});

void test('#426 registry drift is reported per field', () => {
  const gate = tapGate('integration-postgres-a');
  const drifted = { ...policy, roster: policy.roster.map(entry => entry.slot === gate.slot ? { ...gate, minimum: gate.minimum + 1 } : entry) };
  assert.ok(registryProblems(drifted, integrationShards).some(problem => /integration-postgres-a minimum differs/u.test(problem)));
  const unit = tapGate('integration-v2-unit-b');
  const unitDrift = { ...policy, roster: policy.roster.map(entry => entry.slot === unit.slot
    ? { ...unit, skipped: 60, conditionalCases: [] } : entry) };
  assert.deepEqual(registryProblems(unitDrift, integrationShards).map(problem => problem.split(' differs:')[0]), [
    `${unit.slot} skipped`, `${unit.slot} conditionalCases`,
  ]);
  const extra = { ...policy, roster: [...policy.roster, { ...gate, slot: 'integration-unsharded' }] };
  assert.ok(registryProblems(extra, integrationShards).some(problem => /integration-unsharded is in policy\.json but not in ci-shards\.ts/u.test(problem)));
  const missing = { ...policy, roster: policy.roster.filter(entry => entry.slot !== gate.slot) };
  assert.ok(registryProblems(missing, integrationShards).some(problem => /integration-postgres-a is in ci-shards\.ts but not in policy\.json/u.test(problem)));
});

void test('#426 an added passing case yields a raise edit and never a lower one', () => {
  const gate = tapGate('integration-postgres-a');
  const raised = slotReport(gate, suiteTap(gate, casesFor(gate, gate.minimum + 2)));
  assert.deepEqual(raised.problems, []);
  assert.equal(raised.observed, gate.minimum + 2);
  assert.deepEqual(raised.edits, [`tools/trusted-admission/policy.json and tools/ci-shards.ts: raise ${gate.slot} minimum ${gate.minimum} -> ${gate.minimum + 2}`]);
  const exact = slotReport(gate, suiteTap(gate, casesFor(gate, gate.minimum)));
  assert.deepEqual([exact.problems, exact.edits], [[], []]);
});

void test('#426 a lost or failing case is a problem, not a lower minimum', () => {
  const gate = tapGate('integration-postgres-a');
  const lost = slotReport(gate, suiteTap(gate, casesFor(gate, gate.minimum - 1)));
  assert.ok(lost.problems.some(problem => /below the minimum/u.test(problem)));
  assert.equal(lost.edits.some(edit => /lower|->/u.test(edit)), false);
  const names = casesFor(gate, gate.minimum);
  const failing = slotReport(gate, suiteTap(gate, names, [names.at(-1)!]));
  assert.ok(failing.problems.some(problem => /1 direct case\(s\) failed/u.test(problem)));
  assert.ok(slotReport(gate, 'TAP version 13\n').problems.some(problem => /not found/u.test(problem)));
});

void test('#426 required case lists are counted exactly once in both new PostgreSQL slots', () => {
  for (const slot of ['integration-postgres-a-entry', 'integration-postgres-b-publication-reconcile']) {
    const gate = tapGate(slot);
    const names = casesFor(gate, gate.minimum);
    const duplicated = slotReport(gate, suiteTap(gate, [...names.slice(0, -1), names[0]!]));
    assert.equal(duplicated.observed, gate.minimum);
    assert.ok(duplicated.problems.includes(`required case missing or duplicated: ${names[0]}`), slot);
  }
});

void test('#426 a pilot slot reports unprotected top-level cases as protected-list edits', () => {
  const gate = tapGate(temporalPilotCritiqueASlot);
  const cases = [...pilotCasesBySlot[temporalPilotCritiqueASlot], 'new pilot case'];
  const tap = ['TAP version 13', ...cases.map((name, index) => `ok ${index + 1} - ${escape(name)}`), `1..${cases.length}`].join('\n');
  const report = slotReport(gate, tap);
  assert.deepEqual(report.missingRequired, []);
  assert.deepEqual(report.unprotectedTopLevel, ['new pilot case']);
  assert.ok(report.edits.some(edit => edit.includes("add 'new pilot case'")));
  const missing = slotReport(gate, tap.replace(/^ok 1 - .*$/mu, ''));
  assert.ok(missing.problems.some(problem => problem.startsWith('required case missing or duplicated:')));
});

void test('#426 the measured count equals what the admission gate observes', () => {
  for (const gate of policy.roster) {
    if (gate.kind !== 'tap') continue;
    const unit = v2UnitShard(gate.slot);
    const tap = unit ? unitTap(unit, 0)
      : gate.slot.startsWith('integration-temporal-pilot')
      ? (() => {
        const cases = [...pilotCasesBySlot[gate.slot as keyof typeof pilotCasesBySlot]];
        return ['TAP version 13', ...cases.map((name, index) => `ok ${index + 1} - ${escape(name)}`), `1..${cases.length}`,
          `# tests ${cases.length}`, `# pass ${cases.length}`, '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0'].join('\n');
      })()
      : [suiteTap(gate, casesFor(gate, gate.minimum + 1)), `# tests ${gate.minimum + 2}`, `# pass ${gate.minimum + 2}`,
        '# fail 0', '# cancelled 0', '# skipped 0', '# todo 0'].join('\n');
    const observed = observeSuite(gate, tap);
    assert.ok(observed.kind === 'tap');
    assert.equal(slotReport(gate, tap).observed, observed.directPassed, gate.slot);
  }
});

void test('#354 both unit rosters cover the added cases and report stale minimums', () => {
  for (const [slot, previous, minimum] of [
    ['integration-v2-unit-a', [1003, 1011], 1012],
    ['integration-v2-unit-b', [1610], 1613],
  ] as const) {
    const gate = tapGate(slot);
    const unit = v2UnitShard(slot)!;
    assert.ok(unit.minimum >= minimum, slot);
    const tap = unitTap(unit, 0);
    for (const baseline of previous) {
      const stale = slotReport({ ...gate, minimum: baseline }, tap);
      assert.deepEqual(stale.edits, [
        `tools/trusted-admission/policy.json and tools/ci-shards.ts: raise ${slot} minimum ${baseline} -> ${unit.minimum}`,
      ]);
    }
    const current = slotReport(gate, tap);
    assert.deepEqual([...current.problems, ...current.edits], []);
  }
});

void test('#489 F-01 rejects a unit TAP summary with no case records', () => {
  const gate = tapGate('integration-v2-unit-a');
  const unit = v2UnitShard(gate.slot)!;
  const flat = unitTap(unit);
  const padded = flat.replace('ok 1 - case 1\n', `ok 1 - case${' '.repeat(65536)}1\n`);
  const started = performance.now();
  assert.deepEqual(observeSuite(gate, padded), observeSuite(gate, flat));
  assert.ok(performance.now() - started < 1000, 'long TAP label must parse within one second');
  const nested = flat.replace('ok 1 - case 1\n', [
    '# Subtest: suite', '    ok 1 - case 1', '    1..1', 'ok 1 - suite',
    '  ---', "  type: 'suite'", '  ...', '',
  ].join('\n')).replace('# suites 0', '# suites 1');
  assert.deepEqual(slotReport(gate, nested).problems, []);
  for (const tap of [
    flat.replace(/^(?:ok |1\.\.).*\n/gm, ''),
    flat.replace(/^1\.\..*\n/m, ''),
    nested.replace('    1..1', '    1..2'),
    flat.replace('ok 2 - case 2', 'ok 1 - case 2'),
    flat.replace('ok 1 - case 1', 'ok 1 - case 1 # SKIP'),
    flat.replace('ok 1 - case 1', 'not ok 1 - case 1'),
  ]) {
    assert.throws(() => observeSuite(gate, tap), /V2 unit TAP/);
    assert.ok(slotReport(gate, tap).problems.length > 0);
  }
});

void test('#426 skipped pilot cases and a renamed singular required case are problems', () => {
  const pilot = tapGate(temporalPilotCritiqueASlot);
  const cases = [...pilotCasesBySlot[temporalPilotCritiqueASlot]];
  const skipped = ['TAP version 13', ...cases.map((name, index) => `ok ${index + 1} - ${escape(name)} # SKIP V2_TEMPORAL_IT not set`), `1..${cases.length}`].join('\n');
  const report = slotReport(pilot, skipped);
  assert.equal(report.failed, cases.length);
  assert.ok(report.problems.some(problem => /direct case\(s\) failed, skipped or are TODO/u.test(problem)));
  const stop = policy.roster.find((entry): entry is Gate => entry.kind === 'tap' && entry.requiredCase !== undefined);
  assert.ok(stop, 'roster has a slot with a singular requiredCase');
  const renamed = Array.from({ length: stop.minimum }, (_, index) => `case ${index}`);
  assert.ok(slotReport(stop, suiteTap(stop, renamed)).problems.some(problem => problem.includes(`required case missing or duplicated: ${stop.requiredCase}`)));
  assert.deepEqual(slotReport(stop, suiteTap(stop, [stop.requiredCase!, ...renamed.slice(1)])).problems, []);
});

void test('#426 a counted shard that loses its minimum is reported; only the launcher is exempt', () => {
  const shards = integrationShards.map(shard => shard.name === 'integration-postgres-a'
    ? Object.fromEntries(Object.entries(shard).filter(([key]) => key !== 'minimum')) : shard) as unknown as typeof integrationShards;
  assert.ok(registryProblems(policy, shards).some(problem => problem === 'integration-postgres-a has no minimum in ci-shards.ts'));
});

void test('#426 CI fails a slot whose minimum is below the observed cases (Owner 2026-12-10)', () => {
  const workflow = readFileSync(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  assert.match(workflow, /- name: Slot minimum covers every observed case[\s\S]*?node --import tsx tools\/slot-report\.ts "\$SLOT" "\$log"/u);
  const gate = tapGate('integration-postgres-b-recovery');
  const directory = mkdtempSync(join(tmpdir(), 'slot-report-'));
  const run = (count: number) => {
    const file = join(directory, `${count}.tap`);
    writeFileSync(file, suiteTap(gate, casesFor(gate, count)));
    return spawnSync(process.execPath, ['--import', 'tsx', 'tools/slot-report.ts', gate.slot, file], { encoding: 'utf8' });
  };
  try {
    assert.equal(run(gate.minimum).status, 0);
    const raised = run(gate.minimum + 1);
    assert.equal(raised.status, 3);
    assert.match(raised.stderr, new RegExp(`raise ${gate.slot} minimum ${gate.minimum} -> ${gate.minimum + 1}`, 'u'));
    assert.equal(run(gate.minimum - 1).status, 1);
    const unit = v2UnitShard('integration-v2-unit-a')!;
    const file = join(directory, 'unit.tap');
    const extraSkips = unit.skipped + 3;
    for (const [minimum, skipped] of [[unit.minimum, extraSkips], [unit.minimum, unit.skipped - 3],
      [unit.minimum - 1, extraSkips], [unit.minimum + 1, extraSkips]] as const) {
      writeFileSync(file, unitTap({ ...unit, minimum, skipped }));
      const result = spawnSync(process.execPath, ['--import', 'tsx', 'tools/slot-report.ts', unit.name, file], { encoding: 'utf8' });
      assert.ifError(result.error);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, new RegExp(`${unit.name}: .*skipped ${unit.skipped} -> ${skipped}`, 'u'));
      if (minimum !== unit.minimum) assert.match(result.stderr, new RegExp(`minimum ${unit.minimum} -> ${minimum}`, 'u'));
    }
  } finally { rmSync(directory, { recursive: true, force: true }); }
});

void test('#489 check:slots rejects dropping a file and repeating another at the same count', t => {
  const cwd = mkdtempSync(join(tmpdir(), 'v2-unit-partition-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  symlinkSync(new URL('../', import.meta.url).pathname, join(cwd, 'test'), 'dir');
  const scripts = {
    check: 'npm run check:static && npm test && npm run build && npm run check:build',
    'check:verify': 'npm run check:static && npm run build && npm run check:build',
    test: 'V2_PG_IT=0 V2_G5_WORKSPACE_IT=0 V2_TEMPORAL_IT=0 V2_TEMPORAL_UNIT=0 node --import tsx --test --test-concurrency=1 test/guards.test.ts test/tools/slot-report.test.ts',
    'test:v2:a': 'V2_PG_IT=0 V2_G5_WORKSPACE_IT=0 V2_TEMPORAL_IT=0 V2_TEMPORAL_UNIT=0 node --import tsx --test --test-reporter=tap --test-concurrency=1 test/guards.test.ts',
    'test:v2:b': 'V2_PG_IT=0 V2_G5_WORKSPACE_IT=0 V2_TEMPORAL_IT=0 V2_TEMPORAL_UNIT=0 node --import tsx --test --test-reporter=tap --test-concurrency=1 test/guards.test.ts',
  };
  const check = () => {
    writeFileSync(join(cwd, 'package.json'), JSON.stringify({ scripts }));
    return spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'),
      new URL('../../tools/slot-report.ts', import.meta.url).pathname], { cwd, encoding: 'utf8' });
  };
  const result = check();
  assert.equal(result.status, 1);
  assert.match(result.stderr, /missing.*test\/tools\/slot-report\.test\.ts/);
  assert.match(result.stderr, /duplicated.*test\/guards\.test\.ts/);
  scripts['test:v2:b'] = scripts['test:v2:b'].replace('test/guards.test.ts', 'test/tools/slot-report.test.ts');
  assert.equal(check().status, 0);
  scripts['check:verify'] = 'npm run check:static && npm run build';
  const drift = check();
  assert.equal(drift.status, 1);
  assert.match(drift.stderr, /check:verify must match npm run check/);
});
