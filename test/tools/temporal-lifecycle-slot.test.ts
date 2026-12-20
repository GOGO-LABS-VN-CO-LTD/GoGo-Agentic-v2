import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import manifest from '../../package.json' with { type: 'json' };
import { closeAdmissionFenceName, closeUnadmittedName, critiqueNames, critiqueASlot, critiqueBSlot, dispatchPlannerOnlyNames, dispatchPlannerSlot, historicalDispatchPlannerNames,
  pilotNamesFor, pilotSlots, telegramTransitionName, transitionCloseNames, transitionCloseSlot } from './temporal-tap-fixtures.ts';
import { protectedPilotCases } from '../../tools/trusted-admission/temporal-pilot.ts';
import { integrationShards, v2UnitShard } from '../../tools/ci-shards.ts';
import policy from '../../tools/trusted-admission/policy.json' with { type: 'json' };

const suite = 'Temporal 1.32.2 and PostgreSQL durable Goal lifecycle';

const lifecycleFile = 'test/integration/temporal.test.ts';
const reissueFiles = [
  'test/integration/temporal-pilot-caller-reissue.test.ts',
  'test/integration/temporal-pilot-caller-reissue-proofs.test.ts',
  'test/integration/temporal-pilot-caller-reissue-legacy.test.ts',
];
const telegramTransitionFile = 'test/integration/temporal-pilot-telegram-policy-transition.test.ts';
const critiqueFiles = [
  'test/integration/temporal-pilot-critique.test.ts',
  'test/integration/temporal-pilot-critique-recovery.test.ts',
  'test/integration/temporal-pilot-role-routes.test.ts',
];
const pilotFiles = [
  'test/integration/temporal-pilot-dispatch.test.ts',
  'test/integration/temporal-pilot-dispatch-policy.test.ts',
  'test/integration/temporal-pilot-dispatch-recovery.test.ts',
  'test/integration/temporal-pilot-close-admission-fence.test.ts',
  'test/integration/temporal-pilot-planner.test.ts',
  'test/integration/temporal-pilot-deployment-transition.test.ts',
  ...reissueFiles,
  'test/integration/temporal-pilot-verifier-revoke.test.ts',
  'test/integration/temporal-pilot-verifier-expiry.test.ts',
  'test/integration/temporal-pilot-preplan-close-proof.test.ts',
  'test/integration/temporal-pilot-preplan-close-race.test.ts',
  'test/integration/temporal-pilot-preplan-close-retry-cancel.test.ts',
  'test/integration/temporal-pilot-preplan-close-retry-finish.test.ts',
  'test/integration/temporal-pilot-preplan-close-transition.test.ts',
  'test/integration/temporal-pilot-preplan-close-work.test.ts',
  'test/integration/temporal-pilot-preplan-close-readiness.test.ts',
  telegramTransitionFile,
  ...critiqueFiles,
];
const testFiles = (script: string) => script.split(' ').filter(arg => arg.endsWith('.test.ts'));

void test('#478 critique cases stay split across two files in the protected slot', () => {
  const command = manifest.scripts['test:temporal-pilot-critique:it'];
  assert.deepEqual(testFiles(command), [...critiqueFiles, ...reissueFiles]);
  const cases = critiqueNames.filter(name => name.startsWith('#332 ') || name.startsWith('#381 '));
  const groups = [cases.slice(0, 12), cases.slice(12)];
  for (const [index, file] of critiqueFiles.slice(0, 2).entries()) {
    const tap = execFileSync(process.execPath, ['--import', 'tsx', '--test', '--test-reporter=tap', file], {
      encoding: 'utf8', env: { ...process.env, V2_TEMPORAL_IT: '0', NODE_TEST_CONTEXT: undefined },
    });
    const names = [...tap.matchAll(/^# Subtest: (.+)$/gmu)].map(([, name = '']) => name.replaceAll('\\#', '#'));
    assert.deepEqual(names, groups[index], file);
  }
});

void test('#478 dispatch-planner files fit the guest deadline at observed TA durations', () => {
  // Rounded up from executor 49599799679, using 49591075055 for its two unfinished cases.
  const durations = new Map([
    ['#245 G5 approved pilot task reaches durable dispatchability', 118],
    ['#327 production dispatch preload keeps the off-host attempt bound through replay', 112],
    ['#382 Temporal replacement worker recovers claim and custody receipts', 199],
    ['#384 G5 terminal policy projects abandon and cancellation through the Goal worker', 154],
    ['#383 G5 material revision preserves the logical run and requires fresh approval', 177],
    ['#383 G5 unrelated base movement preserves the approved revision', 157],
    ['#383 G5 forged base refresh cannot move the publish base', 84],
    ['F-06 G5 exported manifest denies out-of-scope workload changes', 78],
    ['G5 worker proof is denied on an upgraded deployment before explicit commission', 65],
    ['#331 G5 prepare binds a loopback planner settlement before critique', 59],
    ['#331 G5 Owner approval rejects a revoked planner grant snapshot', 48],
    ['#331 G5 restart retains an ambiguous planner reservation without a second call', 29],
    ['#331 G5 rejects a different served model before candidate custody', 24],
    ['#331 G5 credential and switch refusals happen before provider start', 35],
    ['#331 G5 restart settles a retained authenticated planner response once', 48],
    ['#374 G5 prepare grants a fresh turn to an old Goal', 41],
    // #497 budget before the first CI measurement, including the replacement poller.
    [closeUnadmittedName, 150],
    // #509 runs the pinned retry on a fresh topology.
    [closeAdmissionFenceName, 120],
  ]);
  const command = manifest.scripts['test:temporal-pilot-planner-only:it'];
  const deadlineMs = Number(/--test-timeout=(\d+)/u.exec(command)?.[1]);
  for (const file of testFiles(command)) {
    const tap = execFileSync(process.execPath, ['--import', 'tsx', '--test', '--test-reporter=tap', file], {
      cwd: new URL('../../', import.meta.url), encoding: 'utf8', timeout: 60_000,
      env: { ...process.env, NODE_TEST_CONTEXT: undefined, V2_TEMPORAL_IT: '0' },
    });
    let seconds = 0;
    for (const [, name] of tap.matchAll(/^# Subtest: (.+)$/gmu)) {
      const label = name!.replaceAll('\\#', '#');
      seconds += durations.get(label) ?? assert.fail(label);
      durations.delete(label);
    }
    assert.ok(seconds * 1000 < deadlineMs, file + ' needs ' + seconds + ' seconds');
  }
  assert.equal(durations.size, 0);
});

void test('#459 route-change cases run exactly once across all CI and TA integration slots', () => {
  const file = 'test/integration/temporal-pilot-role-routes.test.ts';
  const scripts: Record<string, string> = manifest.scripts;
  const owners = (slots: { slot: string; script: string }[]) => slots.flatMap(({ slot, script }) => {
    const command = scripts[script];
    assert.ok(command, script);
    return testFiles(command).filter(path => path === file).map(() => slot);
  });

  const ci = integrationShards.map(shard => ({ slot: shard.name, script: 'script' in shard ? shard.script : 'test:launcher:it' }));
  assert.deepEqual(owners(ci), [critiqueBSlot]);
  assert.deepEqual(owners(policy.roster.filter(gate => gate.kind === 'tap' && !v2UnitShard(gate.slot))), [critiqueBSlot]);
  for (const name of critiqueNames.filter(name => name.startsWith('#459 '))) {
    assert.deepEqual(policy.roster.flatMap(gate => gate.pilotCases?.filter(label => label === name).map(() => gate.slot) ?? []),
      [critiqueBSlot], name);
  }
});

void test('#405 Temporal lifecycle and pilot keep their case registrations and per-file deadlines', () => {
  const lifecycle = manifest.scripts['test:temporal-lifecycle:it'];
  const pilot = manifest.scripts['test:temporal-pilot:it'];
  assert.deepEqual(testFiles(lifecycle), [lifecycleFile]);
  assert.deepEqual(testFiles(pilot), pilotFiles);
  const dispatchPlanner = manifest.scripts['test:temporal-pilot-dispatch-planner:it'];
  const plannerOnly = manifest.scripts['test:temporal-pilot-planner-only:it'];
  const transitionClose = manifest.scripts['test:temporal-pilot-transition-close:it'];
  const critique = manifest.scripts['test:temporal-pilot-critique:it'];
  assert.deepEqual(testFiles(dispatchPlanner), pilotFiles.slice(0, -critiqueFiles.length).filter(file => !reissueFiles.includes(file) && file !== telegramTransitionFile));
  assert.deepEqual(testFiles(plannerOnly), pilotFiles.slice(0, 5));
  assert.deepEqual(testFiles(transitionClose), pilotFiles.slice(5, -critiqueFiles.length)
    .filter(file => !reissueFiles.includes(file)));
  const critiqueA = manifest.scripts['test:temporal-pilot-critique-a:it'];
  const critiqueB = manifest.scripts['test:temporal-pilot-critique-b:it'];
  assert.deepEqual([...testFiles(critiqueA), ...testFiles(critiqueB)], testFiles(critique));
  for (const script of [lifecycle, pilot, dispatchPlanner, plannerOnly, transitionClose, critique, critiqueA, critiqueB]) {
    assert.match(script, /^V2_TEMPORAL_IT=1 /u);
    const fileConcurrency = script === dispatchPlanner || script === plannerOnly ? 2 : 1;
    assert.ok(script.includes(` --test-reporter=tap --test-concurrency=${fileConcurrency} --test-timeout=540000 `),
      `expected file concurrency ${fileConcurrency} for ${testFiles(script)[0]}`);
  }
  const files = [lifecycleFile, ...pilotFiles];
  for (const script of [manifest.scripts.test, manifest.scripts['test:temporal:it']]) {
    assert.deepEqual(testFiles(script).filter(file => files.includes(file)), files);
  }
  for (const [slot, minimum] of [['integration-temporal-lifecycle', 39], [dispatchPlannerSlot, 18], [transitionCloseSlot, 13], [critiqueASlot, 12], [critiqueBSlot, 13]] as const) {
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
  assert.deepEqual(names(dispatchPlanner).sort(), [...historicalDispatchPlannerNames, closeUnadmittedName, closeAdmissionFenceName].sort());
  const activeNames = pilotSlots.flatMap(slot => {
    const gate = policy.roster.find(row => row.slot === slot);
    assert.ok(gate?.kind === 'tap');
    const registered = names(manifest.scripts[gate.script as keyof typeof manifest.scripts]).sort();
    assert.deepEqual(registered, pilotNamesFor(slot)?.toSorted());
    assert.deepEqual(registered, gate.pilotCases?.toSorted());
    return registered;
  }).sort();
  const legacyNames = [...historicalDispatchPlannerNames, telegramTransitionName, closeUnadmittedName, closeAdmissionFenceName, ...critiqueNames].sort();
  assert.deepEqual(activeNames, legacyNames);
  assert.deepEqual(policy.roster.flatMap(gate => gate.pilotCases?.includes(telegramTransitionName) ? [gate.slot] : []),
    [transitionCloseSlot]);
  assert.equal(new Set(activeNames).size, activeNames.length);
  assert.deepEqual(protectedPilotCases('integration-temporal-pilot-critique')?.toSorted(), critiqueNames.toSorted());
  assert.deepEqual(names(pilot).sort(), legacyNames);
  assert.deepEqual(protectedPilotCases('integration-temporal-pilot')?.toSorted(), legacyNames);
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

void test('#458 CI matrix CLI publishes the four pilot slots with their protected scripts', () => {
  const matrix = execFileSync(process.execPath, ['tools/ci-shards.ts'], {
    cwd: new URL('../../', import.meta.url), encoding: 'utf8',
    env: { ...process.env, GITHUB_OUTPUT: undefined },
  });
  assert.match(matrix, /^integration_matrix=/mu);
  const { include } = JSON.parse(/^integration_matrix=(.+)$/m.exec(matrix)![1]!) as { include: { name: string; script: keyof typeof manifest.scripts; title: string; minimum: number }[] };
  const source = include.find(({ name }) => name === dispatchPlannerSlot);
  const destination = include.find(({ name }) => name === transitionCloseSlot);
  assert.ok(source && destination);
  const destinationFiles = testFiles(manifest.scripts[destination.script]);
  const overlap = testFiles(manifest.scripts[source.script]).filter(file => destinationFiles.includes(file));
  assert.equal(overlap.length, 0, `Files shared by both pilot slots: ${overlap.join(', ')}`);
  assert.equal(include.filter(({ name }) => name === transitionCloseSlot).length, 1);
  const expected = [['dispatch-planner', 18], ['transition-close', 13], ['critique-a', 12], ['critique-b', 13]] as const;
  const slots = expected.map(([suffix]) => `integration-temporal-pilot-${suffix}`);
  assert.deepEqual(include.filter(({ name }) => slots.some(slot => slot === name)).map(({ name }) => name), slots);
  for (const [suffix, minimum] of expected) {
    const slot = `integration-temporal-pilot-${suffix}`;
    const rows = include.filter(({ name }) => name === slot);
    assert.equal(rows.length, 1, slot);
    const gate = policy.roster.find(row => row.slot === slot);
    assert.ok(gate);
    assert.deepEqual(rows.map(row => [row.script, row.title, row.minimum]), [[gate.script, gate.title, minimum]]);
    assert.equal(gate.minimum, minimum);
    assert.ok(rows[0] && manifest.scripts[rows[0].script]);
  }
  assert.equal(source.script, 'test:temporal-pilot-planner-only:it');
  assert.deepEqual(protectedPilotCases(dispatchPlannerSlot), dispatchPlannerOnlyNames);
  assert.deepEqual([destination?.script, destination?.title, destination?.minimum],
    ['test:temporal-pilot-transition-close:it', 'Temporal G5 pilot transition and close', 13]);
  assert.deepEqual(protectedPilotCases(transitionCloseSlot), transitionCloseNames);
  assert.equal(include.length, 17);
  assert.equal(policy.roster.filter(gate => !v2UnitShard(gate.slot)).length, 18);
});
