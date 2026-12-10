import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { integrationShards } from '../../tools/ci-shards.ts';
import { registryProblems, slotReport } from '../../tools/slot-report.ts';
import { policySchema, type Policy } from '../../tools/trusted-admission/contract.ts';
import { observeSuite } from '../../tools/trusted-admission/gate.ts';
import { pilotCasesBySlot, temporalPilotCritiqueSlot } from '../../tools/trusted-admission/temporal-pilot.ts';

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

void test('#426 ci-shards.ts and policy.json describe every counted slot identically', () => {
  assert.deepEqual(registryProblems(policy, integrationShards), []);
});

void test('#426 registry drift is reported per field', () => {
  const gate = tapGate('integration-postgres-a');
  const drifted = { ...policy, roster: policy.roster.map(entry => entry.slot === gate.slot ? { ...gate, minimum: gate.minimum + 1 } : entry) };
  assert.ok(registryProblems(drifted, integrationShards).some(problem => /integration-postgres-a minimum differs/u.test(problem)));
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

void test('#426 required case lists are counted exactly once', () => {
  const gate = policy.roster.find((entry): entry is Gate => entry.kind === 'tap' && (entry.requiredCases?.length ?? 0) > 0);
  assert.ok(gate, 'roster has a slot with requiredCases');
  const names = casesFor(gate, gate.minimum);
  const duplicated = slotReport(gate, suiteTap(gate, [...names, gate.requiredCases![0]!]));
  assert.ok(duplicated.problems.some(problem => problem.includes(`required case missing or duplicated: ${gate.requiredCases![0]}`)));
});

void test('#426 a pilot slot reports unprotected top-level cases as protected-list edits', () => {
  const gate = tapGate(temporalPilotCritiqueSlot);
  const cases = [...pilotCasesBySlot[temporalPilotCritiqueSlot], 'new pilot case'];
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
    const tap = gate.slot.startsWith('integration-temporal-pilot')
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
