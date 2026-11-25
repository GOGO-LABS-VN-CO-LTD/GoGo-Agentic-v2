import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { integrationMatrices, integrationShards } from '../../tools/ci-shards.ts';
import { deniedRPCs } from '../integration/br20-rpc.ts';

void test('CI builds its integration matrix from the shard registry', async t => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  assert.ok(workflow.includes('run: node tools/ci-shards.ts'));
  for (const side of ['pool', 'linux']) {
    assert.ok(workflow.includes(`integration_matrix_${side}: \${{ steps.matrix.outputs.integration_matrix_${side} }}`), side);
    assert.ok(workflow.includes(`matrix: \${{ fromJSON(needs.scope.outputs.integration_matrix_${side}) }}`), side);
  }
  assert.ok(workflow.includes('name: ${{ matrix.name }}'));
  assert.ok(workflow.includes('CI_INTEGRATION_SHARD: ${{ matrix.name }}'));
  assert.match(workflow, /fail-fast: false/);

  const directory = await mkdtemp(join(tmpdir(), 'integration-gate-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const output = join(directory, 'github-output');
  const script = join(import.meta.dirname, '../../tools/ci-shards.ts');
  const result = spawnSync(process.execPath, [script], {
    encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: output },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const pool = integrationShards.filter(shard => shard.runner === 'pool');
  const linux = integrationShards.filter(shard => shard.runner !== 'pool');
  assert.equal(await readFile(output, 'utf8'),
    `integration_matrix_pool=${JSON.stringify({ include: pool })}\nintegration_matrix_linux=${JSON.stringify({ include: linux })}\n`);
});

void test('#132 shard runner: Linux-only shards stay on Blacksmith and a missing runner defaults there', () => {
  // Owner 2026-11-25 (TEMPORARY pool placement): every shard lands on exactly one side, none twice.
  const { pool, linux } = integrationMatrices();
  assert.deepEqual([...pool.include, ...linux.include].map(({ name }) => name).sort(), integrationShards.map(({ name }) => name).sort());
  assert.deepEqual(pool.include.map(({ name }) => name), ['integration-postgres', 'integration-temporal-lifecycle',
    'integration-temporal-brain', 'integration-temporal-br20', 'integration-g5-workspace']);
  // g5-stop reads host /proc; the launcher is not shown to run through a Mac VM; temporal-workflow
  // compares the host clock with the server in the Colima VM (drift failed it on CI #135).
  assert.deepEqual(linux.include.map(({ name }) => name), ['integration-temporal-workflow', 'integration-launcher', 'integration-g5-stop']);
  for (const shard of integrationShards) assert.ok(shard.runner === 'pool' || shard.runner === 'blacksmith', shard.name);
  const unmarked = integrationMatrices([{ name: 'a', runner: 'pool' }, { name: 'new-shard' }, { name: 'typo', runner: 'Pool' as 'pool' }]);
  assert.deepEqual(unmarked.linux.include.map(({ name }) => name), ['new-shard', 'typo']);
  assert.throws(() => integrationMatrices([{ name: 'only-linux' }]), /at least one shard/);
  assert.throws(() => integrationMatrices([{ name: 'only-pool', runner: 'pool' }]), /at least one shard/);
});

void test('E-07 CI requires a successful named PostgreSQL suite with every database case', async t => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const matrix = workflow.split('\n  integration-suite:\n')[1]?.split('\n  integration-suite-linux:\n')[0];
  const step = '      - name: ${{ matrix.gate }} (${{ env.CANDIDATE_SHA }})\n        id: postgres-gate\n';
  const postgres = matrix?.split(step)[1]?.split('\n      - name:')[0];
  assert.match(postgres ?? '', /if: matrix\.kind == 'postgres' && steps.receipt.outputs.reused != 'true'/);
  const gate = postgres?.split('        run: |\n')[1];
  assert.ok(gate, 'expected integration-postgres gate step');
  const directory = await mkdtemp(join(tmpdir(), 'integration-gate-'));
  t.after(() => rm(directory, { recursive: true, force: true }));

  const suite = 'PostgreSQL + pgvector persistence and restore';
  const summary = '# tests 50\n# fail 0\n# skipped 0\n# todo 0\n';
  const helper = 'ok 1 - test/integration/e02-claims.test.ts\n';
  const fixture = (count: number, outcome = `ok 2 - ${suite}`, caseSuffix = '') =>
    `# Subtest: ${suite}\n${Array.from({ length: count }, (_, i) => `    ok ${i + 1} - database case ${i + 1}${caseSuffix}\n`).join('')}${outcome}\n`;
  const cases = [
    { label: 'helper only', log: helper + summary, passes: false },
    { label: 'one missing database case', log: fixture(41) + summary, passes: false },
    { label: 'skipped suite', log: fixture(0, `ok 2 - ${suite} # SKIP`) + summary, passes: false },
    { label: 'skipped database cases', log: fixture(42, undefined, ' # SKIP') + summary, passes: false },
    { label: 'TODO database cases', log: fixture(42, undefined, ' # TODO') + summary, passes: false },
    { label: 'failed suite', log: fixture(42, `not ok 2 - ${suite}`) + summary, passes: false },
    { label: 'full suite', log: fixture(42) + summary, passes: true },
  ];
  for (const { label, log, passes } of cases) {
    await t.test(label, async () => {
      await writeFile(join(directory, 'integration.log'), log);
      const result = spawnSync('bash', ['-ec', gate], { cwd: directory, encoding: 'utf8' });
      assert.ifError(result.error);
      assert.equal(result.status === 0, passes, result.stdout + result.stderr);
    });
  }
});

void test('CI requires every direct case in each named Temporal suite', async t => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const matrix = workflow.split('\n  integration-suite:\n')[1]?.split('\n  integration-suite-linux:\n')[0];
  assert.ok(matrix);
  assert.ok(matrix.includes('group: gogo-pool'));
  // The Linux twin keeps Blacksmith; its steps equal these (test/tools/workflow-runners.test.ts).
  assert.ok(workflow.split('\n  integration-suite-linux:\n')[1]?.split('\n  integration:\n')[0]?.includes('runs-on: blacksmith-4vcpu-ubuntu-2604'));
  const heading = '      - name: ${{ matrix.gate }} (${{ env.CANDIDATE_SHA }})\n        id: temporal-gate\n';
  const step = matrix.split(heading)[1]?.split('\n      - name:')[0];
  assert.ok(step, 'expected Temporal gate step');
  assert.match(step, /if: matrix\.kind == 'temporal' && steps.receipt.outputs.reused != 'true'/);
  assert.ok(step.includes('TEMPORAL_SCRIPT: ${{ matrix.script }}'));
  assert.ok(step.includes('TEMPORAL_TITLE: ${{ matrix.title }}'));
  assert.ok(step.includes('TEMPORAL_MINIMUM: ${{ matrix.minimum }}'));
  const gate = step?.split('        run: |\n')[1];
  assert.ok(gate, 'expected Temporal gate step');
  const directory = await mkdtemp(join(tmpdir(), 'integration-gate-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await writeFile(join(directory, 'npm'), '#!/bin/sh\ntest "$1" = run && test "$2" = "$EXPECTED_SCRIPT" && cat tap.log\n', { mode: 0o700 });

  const temporalShards = integrationShards.filter(shard => shard.kind === 'temporal');
  assert.deepEqual(temporalShards.map(shard => shard.name).sort(),
    ['integration-temporal-br20', 'integration-temporal-brain', 'integration-temporal-lifecycle', 'integration-temporal-workflow']);
  // BR-20: one direct probe subtest per design §2 full method; the suite asserts that coverage itself,
  // so the shard minimum is exactly that count and only the BR-20 file runs in that shard.
  const br20 = temporalShards.find(shard => shard.name === 'integration-temporal-br20');
  assert.equal(br20?.minimum, Object.values(deniedRPCs).flat().length);
  assert.equal(br20.title, 'BR-20 stock Temporal privilege oracle with PostgreSQL and native Worker');
  const scripts = (JSON.parse(await readFile(new URL('../../package.json', import.meta.url), 'utf8')) as
    { scripts: Record<string, string> }).scripts;
  assert.match(scripts[br20.script] ?? '', /^V2_TEMPORAL_IT=1 .* test\/integration\/br20-stock\.test\.ts$/);
  for (const shard of temporalShards.filter(entry => entry !== br20)) {
    assert.doesNotMatch(scripts[shard.script] ?? '', /br20-stock/, shard.name + ' must not rerun BR-20');
  }
  for (const { name, script, title, minimum } of temporalShards) {
    const report = (count: number, outcome = `ok 2 - ${title}`) =>
      `ok 1 - container builder\n# Subtest: ${title}\n        ok 1 - nested case\n` +
      Array.from({ length: count }, (_, i) => `    ok ${i + 1} - direct case\n`).join('') +
      `${outcome}\n# tests ${count + 3}\n# fail 0\n# skipped 0\n# todo 0\n`;
    const cases = [
      { label: 'full suite', log: report(minimum), passes: true },
      { label: 'helper and nested cases do not replace a direct case', log: report(minimum - 1), passes: false },
      { label: 'wrong suite', log: report(minimum).replaceAll(title, 'Other suite'), passes: false },
      { label: 'skipped suite', log: report(minimum, `ok 2 - ${title} # SKIP`), passes: false },
      { label: 'skipped test', log: report(minimum).replace('# skipped 0', '# skipped 1'), passes: false },
      { label: 'TODO test', log: report(minimum).replace('# todo 0', '# todo 1'), passes: false },
    ];
    for (const { label, log, passes } of cases) {
      await t.test(`${name}: ${label}`, async () => {
        await writeFile(join(directory, 'tap.log'), log);
        const result = spawnSync('bash', ['-ec', gate], {
          cwd: directory, encoding: 'utf8', env: {
            ...process.env, PATH: `${directory}:${process.env.PATH}`,
            TEMPORAL_SCRIPT: script, EXPECTED_SCRIPT: script,
            TEMPORAL_TITLE: title, TEMPORAL_MINIMUM: String(minimum),
          },
        });
        assert.ifError(result.error);
        assert.equal(result.status === 0, passes, result.stdout + result.stderr);
      });
    }
  }
});

void test('G5 CI gate requires every named suite, minimum and required case', async t => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const matrix = workflow.split('\n  integration-suite:\n')[1]?.split('\n  integration-suite-linux:\n')[0];
  const heading = '      - name: ${{ matrix.gate }} (${{ env.CANDIDATE_SHA }})\n        id: g5-gate\n';
  const step = matrix?.split(heading)[1]?.split('\n      - name:')[0];
  assert.ok(step, 'expected G5 gate step');
  assert.match(step, /if: matrix\.kind == 'g5' && steps.receipt.outputs.reused != 'true'/);
  for (const field of ['script', 'title', 'minimum', 'requiredCase']) assert.ok(step.includes(`\${{ matrix.${field} }}`), field);
  assert.ok(step.includes('set -o pipefail'));
  const gate = step.split('        run: |\n')[1];
  assert.ok(gate);
  const directory = await mkdtemp(join(tmpdir(), 'integration-gate-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  // A missing suite file makes the npm script itself fail; pipefail must turn that red.
  await writeFile(join(directory, 'npm'), '#!/bin/sh\ntest "$1" = run && test "$2" = "$EXPECTED_SCRIPT" && cat tap.log && exit "${NPM_EXIT:-0}"\n', { mode: 0o700 });
  for (const shard of integrationShards.filter(entry => entry.kind === 'g5')) {
    const { script, title, minimum, requiredCase } = shard;
    assert.ok(minimum >= 5);
    const cases = (names: string[], outcome = `ok 1 - ${title}`) =>
      `# Subtest: ${title}\n        ok 1 - nested case\n` + names.map((name, i) => `    ok ${i + 1} - ${name}\n`).join('') +
      `    1..${names.length}\n${outcome}\n# tests ${names.length + 2}\n# fail 0\n# skipped 0\n# todo 0\n`;
    const full = [requiredCase, ...Array.from({ length: minimum - 1 }, (_, i) => `case ${i + 2}`)];
    const runs = [
      { label: 'full suite', log: cases(full), passes: true },
      { label: 'npm script failed (missing suite file)', log: cases(full), exit: '1', passes: false },
      { label: 'empty suite', log: cases([]), passes: false },
      { label: 'below minimum', log: cases(full.slice(0, minimum - 1)), passes: false },
      { label: 'missing required case', log: cases(full.map(name => name === requiredCase ? 'other case' : name)), passes: false },
      { label: 'required case only nested', log: cases(full.slice(1).concat('case x')).replace('nested case', requiredCase), passes: false },
      { label: 'TAP from another suite', log: cases(full).replaceAll(title, 'Other G5 suite'), passes: false },
      { label: 'suite failed', log: cases(full, `not ok 1 - ${title}`), passes: false },
      { label: 'skipped case', log: cases(full).replace('# skipped 0', '# skipped 1'), passes: false },
      { label: 'skip directive on a case', log: cases(full).replace('case 2', 'case 2 # SKIP'), passes: false },
      { label: 'todo case', log: cases(full).replace('# todo 0', '# todo 1'), passes: false },
    ];
    for (const { label, log, passes, exit } of runs) {
      await t.test(`${shard.name}: ${label}`, async () => {
        await writeFile(join(directory, 'tap.log'), log);
        const result = spawnSync('bash', ['-ec', gate], {
          cwd: directory, encoding: 'utf8', env: {
            ...process.env, PATH: `${directory}:${process.env.PATH}`, EXPECTED_SCRIPT: script, NPM_EXIT: exit ?? '0',
            G5_SCRIPT: script, G5_TITLE: title, G5_MINIMUM: String(minimum), G5_REQUIRED_CASE: requiredCase,
          },
        });
        assert.ifError(result.error);
        assert.equal(result.status === 0, passes, result.stdout + result.stderr);
      });
    }
  }
});

void test('#132 the integration aggregate needs both runner jobs', async () => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const job: string = workflow.split('\n  integration:\n')[1] ?? '';
  const gate: string = job.split('        run: |\n')[1] ?? '';
  assert.ok(gate, 'expected Verify integration result step');
  assert.ok(job.includes('POOL_RESULT: ${{ needs.integration-suite.result }}'));
  assert.ok(job.includes('LINUX_RESULT: ${{ needs.integration-suite-linux.result }}'));
  const cases = [
    { pool: 'success', linux: 'success', scoped: 'false', passes: true },
    { pool: 'skipped', linux: 'skipped', scoped: 'true', passes: true },
    { pool: 'success', linux: 'failure', scoped: 'false', passes: false },
    { pool: 'failure', linux: 'success', scoped: 'false', passes: false },
    { pool: 'success', linux: 'skipped', scoped: 'false', passes: false },
    { pool: 'skipped', linux: 'success', scoped: 'false', passes: false },
    { pool: 'cancelled', linux: 'success', scoped: 'true', passes: false },
    { pool: 'skipped', linux: 'skipped', scoped: 'false', passes: false },
  ];
  for (const { pool, linux, scoped, passes } of cases) {
    const result = spawnSync('bash', ['-ec', gate], {
      encoding: 'utf8', env: { ...process.env, POOL_RESULT: pool, LINUX_RESULT: linux, SKIPPED_BY_SCOPE: scoped },
    });
    assert.ifError(result.error);
    assert.equal(result.status === 0, passes, `${pool}/${linux}/${scoped}`);
  }
});
