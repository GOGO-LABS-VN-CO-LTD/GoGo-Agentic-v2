import assert from 'node:assert/strict';
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parse } from 'yaml';
import { integrationShards, v2Shards } from '../../tools/ci-shards.ts';
import { policySchema } from '../../tools/trusted-admission/contract.ts';
import { critiqueASlot, critiqueBSlot, dispatchPlannerSlot, dispatchPlannerSlots, pilotReportsFor, pilotSlots, transitionCloseSlot, transitionCloseSlots } from '../tools/temporal-tap-fixtures.ts';
import { deniedRPCs } from '../integration/br20-rpc.ts';

const recoverySlots = ['integration-postgres-b-recovery-a', 'integration-postgres-b-recovery-b'] as const;
const splitSlots = [...recoverySlots, ...dispatchPlannerSlots, ...transitionCloseSlots] as const;

void test('CI builds its integration matrix from the shard registry', async t => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  assert.ok(workflow.includes('run: node tools/ci-shards.ts'));
  assert.ok(workflow.includes('integration_matrix: ${{ steps.matrix.outputs.integration_matrix }}'));
  assert.ok(workflow.includes('matrix: ${{ fromJSON(needs.scope.outputs.integration_matrix) }}'));
  assert.ok(workflow.includes('name: ${{ matrix.name }}'));
  assert.ok(workflow.includes("fromJSON(needs.receipts.outputs.reused || '{}')[matrix.name]"));
  assert.match(workflow, /fail-fast: false/);

  const shardSteps = jobSteps(workflow, 'integration-suite-linux');
  for (const shard of integrationShards) {
    const expected = shard.gate + ' (${{ env.CANDIDATE_SHA }})';
    const matches = shardSteps.filter(step => step.name
      ?.replace("${{ matrix.kind == 'g5' && matrix.gate || 'G5 integration' }}", shard.kind === 'g5' ? shard.gate : 'G5 integration')
      .replace('${{ matrix.gate }}', shard.gate) === expected);
    assert.equal(matches.length, 1, shard.name + ' must publish one uniquely named gate');
    assert.equal(matches[0]?.if, `matrix.kind == '${shard.kind}' && steps.receipt.outputs.reused != 'true'`);
  }

  const directory = await mkdtemp(join(tmpdir(), 'integration-gate-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const script = join(import.meta.dirname, '../../tools/ci-shards.ts');
  for (const [runner, expected] of [['', 'ubuntu-24.04'], ['blacksmith-4vcpu-ubuntu-2604', 'blacksmith-4vcpu-ubuntu-2604']] as const) {
    const output = join(directory, expected);
    const result = spawnSync(process.execPath, [script], {
      encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: output, INTEGRATION_RUNNER: runner },
    });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    const emitted = await readFile(output, 'utf8');
    assert.match(emitted, /^integration_matrix=.+$/m);
    const matrix = JSON.parse(/^integration_matrix=(.+)$/m.exec(emitted)![1]!) as { include: Array<{ name: string; runner: string }> };
    const splitParents = ['integration-postgres-b-recovery', dispatchPlannerSlot, transitionCloseSlot];
    assert.deepEqual(
      matrix.include.map(shard => shard.name).filter(name => splitParents.some(parent => name.startsWith(parent))),
      splitParents.flatMap(parent => [parent + '-a', parent + '-b']),
    );
    for (const shard of matrix.include) assert.equal(shard.runner, expected, shard.name);
    assert.deepEqual(matrix.include, integrationShards.map(shard => ({ ...shard, runner: expected })));
  }

  const { jobs } = parse(workflow) as { jobs: Record<string, { 'runs-on': string }> };
  const matrixStep = jobSteps(workflow, 'scope').find(step => step.id === 'matrix');
  assert.equal(matrixStep?.env?.INTEGRATION_RUNNER, jobs['integration-suite-linux']?.['runs-on']);
});

type WorkflowStep = { name?: string; id?: string; uses?: string; if?: string; env?: Record<string, string>; run?: string; 'continue-on-error'?: boolean };

function jobSteps(workflow: string, job: string): WorkflowStep[] {
  const yaml = parse(workflow) as { jobs: Record<string, { steps: WorkflowStep[] }> };
  return yaml.jobs[job]?.steps ?? assert.fail(`missing ${job} job`);
}

void test('#135 scope refuses to publish a matrix from a stale checkout', async t => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const scope = jobSteps(workflow, 'scope');
  const [checkout, headCheck] = scope;
  assert.match(checkout?.uses ?? '', /^actions\/checkout@/);
  assert.equal(checkout?.['continue-on-error'] ?? false, false);
  assert.equal(headCheck?.if, undefined);
  assert.ok(headCheck?.run, 'scope must verify HEAD immediately after checkout');
  const matrix = scope.find(step => step.id === 'matrix')?.run;
  assert.ok(matrix);
  const directory = await mkdtemp(join(tmpdir(), 'scope-checkout-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const head = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' });
  assert.ifError(head.error);
  assert.equal(head.status, 0, head.stderr);
  const stale = '0'.repeat(40);
  const run = async (headGuard: string, candidate: string) => {
    const output = join(directory, 'github-output');
    await writeFile(output, '');
    const result = spawnSync('bash', ['-ec', headGuard + '\n' + matrix], {
      encoding: 'utf8', env: { ...process.env, CANDIDATE_SHA: candidate, GITHUB_OUTPUT: output },
    });
    assert.ifError(result.error);
    return { result, output: await readFile(output, 'utf8') };
  };
  const valid = await run(headCheck.run, head.stdout.trim());
  assert.equal(valid.result.status, 0, valid.result.stderr);
  assert.match(valid.output, /^integration_matrix=.+$/m);
  const invalid = await run(headCheck.run, stale);
  assert.equal(invalid.result.status, 1);
  assert.match(invalid.result.stdout, /Scope checkout does not match candidate SHA/);
  assert.equal(invalid.output, '');
  const mutant = await run(':', stale);
  assert.equal(mutant.result.status, 0, mutant.result.stderr);
  assert.equal(mutant.output, valid.output);
});

void test('#132 every expected integration shard is registered', () => {
  assert.deepEqual(integrationShards.map(({ name }) => name), [
    'integration-postgres-a-entry', 'integration-postgres-a', 'integration-postgres-b-publication',
    'integration-postgres-b-publication-reconcile', ...recoverySlots, 'integration-postgres-c',
    'integration-temporal-lifecycle', ...pilotSlots, 'integration-temporal-workflow',
    'integration-temporal-brain', 'integration-temporal-br20', 'integration-launcher',
    'integration-g5-stop', 'integration-g5-workspace',
  ]);
});

void test('#426 a failed counted gate still schedules the slot report', async () => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const report = jobSteps(workflow, 'integration-suite-linux').find(step => step.name?.startsWith('Slot minimum covers'));
  assert.equal(report?.if, "matrix.kind != 'launcher' && steps.receipt.outputs.reused != 'true' && " +
    "(success() || (failure() && (steps.postgres-gate.outcome == 'failure' || " +
    "steps.temporal-gate.outcome == 'failure' || steps.g5-gate.outcome == 'failure')))");
});

void test('E-07 CI requires a successful named PostgreSQL suite for each slot', async t => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const step = jobSteps(workflow, 'integration-suite-linux').find(candidate => candidate.id === 'postgres-gate');
  assert.equal(step?.if, "matrix.kind == 'postgres' && steps.receipt.outputs.reused != 'true'");
  const gate = step.run;
  assert.ok(gate, 'expected integration-postgres gate step');
  const directory = await mkdtemp(join(tmpdir(), 'integration-gate-'));
  t.after(() => rm(directory, { recursive: true, force: true }));

  const root = new URL('../../', import.meta.url);
  for (const entry of ['tools', 'node_modules']) await symlink(fileURLToPath(new URL(entry, root)), join(directory, entry));
  const policy = policySchema.parse(JSON.parse(await readFile(new URL('tools/trusted-admission/policy.json', root), 'utf8')));
  const helper = 'ok 1 - test/integration/e02-claims.test.ts\n';
  for (const { name, script, title, minimum } of integrationShards.filter(shard => shard.kind === 'postgres')) {
    const policyGate = policy.roster.find(entry => entry.slot === name);
    assert.ok(policyGate?.kind === 'tap');
    const required = policyGate.requiredCases ?? [];
    // The summary counts every test in the file, so it is never below the suite's direct cases.
    const summary = `# tests ${minimum + 3}\n# fail 0\n# skipped 0\n# todo 0\n`;
    const fixture = (count: number, outcome = `ok 2 - ${title}`, caseSuffix = '') => {
      const direct = Array.from({ length: count }, (_, i) => `    ok ${i + 1} - ${required[i] ?? 'database case ' + (i + 1)}${caseSuffix}\n`);
      return `# Subtest: ${title}\n${direct.join('')}    1..${count}\n${outcome}\n`;
    };
    let fullSuite = fixture(minimum) + summary;
    const regressions = [];
    if (name === 'integration-postgres-a' || name === 'integration-postgres-a-entry') {
      const suffix = name === 'integration-postgres-a' ? 'a' : 'a-entry';
      const baseline = await readFile(new URL(`tools/postgres-a-baseline/${suffix}.tap`, root), 'utf8');
      const rows = baseline.trimEnd().split('\n').filter(line => !line.includes('#391 RootlessKit'));
      const suite = rows.pop();
      const parentStart = rows.findLastIndex(line => line.startsWith('ok ')) + 1;
      rows.splice(parentStart, 0, `# Subtest: ${title}`);
      fullSuite = [...rows, `    1..${minimum}`, suite, summary].join('\n');
      if (suffix === 'a') {
        regressions.push(
          { label: 'duplicate replaces a direct case at the same minimum',
            log: fullSuite.replace('F-01 committed verify blocks claim and admission while the projection lags',
              '\\#21/1.01 approval gates claim and replacement invalidates admission'), passes: false },
          { label: 'duplicate replaces a nested case under the same parent',
            log: fullSuite.replace('F-02 PG same-scope extra destination Goal without intake appears in receipt',
              'F-01 PG missing current plan preserves history and admission stays closed'), passes: false },
        );
      }
    }
    const cases = [
      { label: 'helper only', log: helper + summary, passes: false },
      { label: 'one missing database case', log: fixture(minimum - 1) + summary, passes: false },
      { label: 'skipped suite', log: fixture(0, `ok 2 - ${title} # SKIP`) + summary, passes: false },
      { label: 'skipped database cases', log: fixture(minimum, undefined, ' # SKIP') + summary, passes: false },
      { label: 'TODO database cases', log: fixture(minimum, undefined, ' # TODO') + summary, passes: false },
      { label: 'failed suite', log: fixture(minimum, `not ok 2 - ${title}`) + summary, passes: false },
      { label: 'full suite', log: fullSuite, passes: true },
      ...regressions,
      ...required.map(label => ({ label: 'omitted ' + label, log: fixture(minimum).replace(label, 'extra unrelated case') + summary, passes: false })),
    ];
    for (const { label, log, passes } of cases) {
      await t.test(`${name}: ${label}`, async () => {
        await writeFile(join(directory, 'integration.log'), log);
        const result = spawnSync('bash', ['-ec', gate], {
          cwd: directory, encoding: 'utf8',
          env: { ...process.env, POSTGRES_SLOT: name, POSTGRES_SCRIPT: script,
            POSTGRES_TITLE: title, POSTGRES_MINIMUM: String(minimum), POSTGRES_CASES: JSON.stringify(policyGate.requiredCases ?? null) },
        });
        assert.ifError(result.error);
        assert.equal(result.status === 0, passes, result.stdout + result.stderr);
      });
    }
  }
});

void test('CI requires direct Temporal cases in each slot', async t => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const matrix = workflow.split('\n  integration-suite-linux:\n')[1]?.split('\n  integration:\n')[0];
  assert.ok(matrix);
  const { jobs } = parse(workflow) as { jobs: Record<string, { 'runs-on': string }> };
  assert.equal(jobs['integration-suite-linux']?.['runs-on'],
    "${{ vars.V2_RUNNER == 'blacksmith-4vcpu-ubuntu-2604' && 'blacksmith-4vcpu-ubuntu-2604' || 'ubuntu-24.04' }}");
  const heading = '      - name: Temporal integration (${{ env.CANDIDATE_SHA }})\n        id: temporal-gate\n';
  const step = matrix.split(heading)[1]?.split('\n      - name:')[0];
  assert.ok(step, 'expected Temporal gate step');
  assert.match(step, /if: matrix\.kind == 'temporal' && steps.receipt.outputs.reused != 'true'/);
  assert.ok(step.includes('TEMPORAL_SLOT: ${{ matrix.name }}'));
  assert.ok(step.includes('TEMPORAL_SCRIPT: ${{ matrix.script }}'));
  assert.ok(step.includes('TEMPORAL_TITLE: ${{ matrix.title }}'));
  assert.ok(step.includes('TEMPORAL_MINIMUM: ${{ matrix.minimum }}'));
  const gate = step?.split('        run: |\n')[1];
  assert.ok(gate, 'expected Temporal gate step');
  const directory = await mkdtemp(join(tmpdir(), 'integration-gate-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await writeFile(join(directory, 'npm'), '#!/bin/sh\ntest "$1" = run && test "$2" = "$EXPECTED_SCRIPT" && cat tap.log\n', { mode: 0o700 });

  await symlink(fileURLToPath(new URL('../../tools', import.meta.url)), join(directory, 'tools'));

  const temporalShards = integrationShards.filter(shard => shard.kind === 'temporal');
  assert.deepEqual(temporalShards.map(shard => shard.name).sort(),
    ['integration-temporal-br20', 'integration-temporal-brain', 'integration-temporal-lifecycle', ...pilotSlots, 'integration-temporal-workflow'].sort());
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
    const cases = pilotSlots.some(slot => slot === name) ? pilotReportsFor(name as typeof pilotSlots[number]) : [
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
            TEMPORAL_SLOT: name, TEMPORAL_SCRIPT: script, EXPECTED_SCRIPT: script,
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
  const matrix = workflow.split('\n  integration-suite-linux:\n')[1]?.split('\n  integration:\n')[0];
  const heading = '      - name: ${{ matrix.kind == \'g5\' && matrix.gate || \'G5 integration\' }} (${{ env.CANDIDATE_SHA }})\n        id: g5-gate\n';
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

void test('#132 the integration aggregate requires a successful matrix or a scope-approved skip', async () => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const gate = jobSteps(workflow, 'integration').find(step => step.name === 'Verify integration result');
  assert.ok(gate?.run);
  assert.deepEqual(gate.env, {
    SHARDS_RESULT: '${{ needs.integration-suite-linux.result }}',
    SKIPPED_BY_SCOPE: "${{ needs.scope.result == 'success' && needs.scope.outputs.integration == 'false' }}",
  });
  const cases = [
    { shards: 'success', scoped: 'false', passes: true },
    { shards: 'skipped', scoped: 'true', passes: true },
    { shards: 'failure', scoped: 'false', passes: false },
    { shards: 'failure', scoped: 'true', passes: false },
    { shards: 'cancelled', scoped: 'true', passes: false },
    { shards: 'skipped', scoped: 'false', passes: false },
  ];
  for (const { shards, scoped, passes } of cases) {
    const result: SpawnSyncReturns<string> = spawnSync('bash', ['-ec', gate.run], {
      encoding: 'utf8', env: { ...process.env, SHARDS_RESULT: shards, SKIPPED_BY_SCOPE: scoped },
    });
    assert.ifError(result.error);
    assert.equal(result.status === 0, passes, `${shards}/${scoped}`);
  }
});

void test('#135 integration rejects a missing named shard even when the matrix succeeds', async t => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const steps = jobSteps(workflow, 'integration');
  const resultGate = steps.find(step => step.name === 'Verify integration result')?.run;
  const roster = steps.find(step => step.name === 'Verify the full integration shard roster');
  assert.ok(resultGate);
  assert.ok(roster?.run);
  assert.equal(roster.if, "needs.integration-suite-linux.result == 'success'");

  const directory = await mkdtemp(join(tmpdir(), 'integration-roster-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const mock = join(directory, 'fetch.mjs');
  await writeFile(mock, `const details = JSON.parse(process.env.JOB_DETAILS);
  const realTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (callback, delay, ...args) => realTimeout(callback, delay === 60_000 ? 0 : delay, ...args);
  globalThis.fetch = async url => {
    if (url === 'https://ci.invalid/repos/test/repo/actions/jobs/77') {
      if (!details.length) throw new Error('Unexpected job detail lookup');
      return Response.json(details.shift());
    }
    const match = /^https:\\/\\/ci\\.invalid\\/repos\\/test\\/repo\\/actions\\/runs\\/42\\/attempts\\/(\\d+)\\/jobs\\?per_page=100$/.exec(url);
    const jobs = match && JSON.parse(process.env.FIXTURE)[Number(match[1]) - 1];
    if (!jobs) throw new Error(url);
    return Response.json({ jobs, total_count: jobs.length });
  };`);
  assert.deepEqual(roster.env, {
    CANDIDATE_SHA: '${{ github.event.pull_request.head.sha || github.sha }}',
    INTEGRATION_MATRIX: '${{ needs.scope.outputs.integration_matrix }}',
    REUSED: "${{ needs.receipts.outputs.reused || '{}' }}",
    GH_TOKEN: '${{ github.token }}',
  });
  const sha = 'a'.repeat(40);
  const passed = (name: string) => ({ name, status: 'completed', conclusion: 'success' });
  const scope = { ...passed('scope'), steps: [] };
  const shardJob = ({ name, gate }: { name: string; gate: string }) => ({
    ...passed(name), steps: [passed(`${gate} (${sha})`)],
  });
  const complete = integrationShards.map(shardJob);
  const brain = complete.find(job => job.name === 'integration-temporal-brain') ?? assert.fail('missing Brain shard');
  const missing = complete.filter(job => job !== brain);
  assert.equal(complete.length - missing.length, 1);
  const run = (script: string, attempts: (typeof complete)[], options: {
    reused?: Record<string, boolean>;
    details?: readonly object[];
    matrix?: { include: readonly { name: string; gate: string }[] };
  } = {}) => {
    const result = spawnSync('bash', ['-ec', script], {
      encoding: 'utf8', env: {
        ...process.env, SHARDS_RESULT: 'success', SKIPPED_BY_SCOPE: 'false',
        GITHUB_API_URL: 'https://ci.invalid', GITHUB_REPOSITORY: 'test/repo', GITHUB_RUN_ID: '42',
        GITHUB_RUN_ATTEMPT: String(attempts.length), CANDIDATE_SHA: sha,
        INTEGRATION_MATRIX: JSON.stringify(options.matrix ?? { include: integrationShards }),
        REUSED: JSON.stringify(options.reused ?? {}),
        NODE_OPTIONS: `--import=${pathToFileURL(mock).href}`,
        FIXTURE: JSON.stringify(attempts),
        JOB_DETAILS: JSON.stringify(options.details ?? []),
      },
    });
    assert.ifError(result.error);
    return result;
  };
  const fullGate = resultGate + '\n' + roster.run;
  const firstRun = [scope, { ...passed('v2'), steps: [] }, ...v2Shards.map(shardJob), ...complete];
  const pass = (result: SpawnSyncReturns<string>) => assert.equal(result.status, 0, result.stderr);
  const fail = (result: SpawnSyncReturns<string>, reason: RegExp) => {
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.match(result.stderr, reason);
  };

  pass(run(resultGate, [[scope, ...missing]])); // Mutant: only the matrix conclusions count.
  pass(run(fullGate, [firstRun]));
  fail(run(fullGate, [[scope, ...missing]]), /Missing integration shards: integration-temporal-brain/);
  const surplus = { name: 'integration-surplus', gate: 'New integration gate' };
  fail(run(fullGate, [[scope, ...missing, shardJob(surplus)]]), /Unexpected integration shard: integration-surplus/);
  pass(run(fullGate, [[scope, ...missing, { ...brain, conclusion: 'failure' }], [brain]]));
  fail(run(fullGate, [firstRun, [scope, ...missing]]), /Missing integration shards: integration-temporal-brain/);

  await t.test('#314/#409 all PostgreSQL replacements are required with the unsplit protected registry', () => {
    const postgres = integrationShards.filter(shard => shard.kind === 'postgres');
    const legacyPostgres = { name: 'integration-postgres', gate: postgres[0]!.gate };
    const legacyShards = [legacyPostgres, ...integrationShards.filter(shard => shard.kind !== 'postgres')];
    const legacyBase = fullGate.replace("import { integrationShards } from './tools/ci-shards.ts';",
      `const integrationShards = ${JSON.stringify(legacyShards)};`);
    pass(run(legacyBase, [firstRun]));
    for (const { name } of postgres) {
      fail(run(legacyBase, [firstRun.filter(job => job.name !== name)]), new RegExp(`Missing integration shards: ${name}`));
    }
    const postgresC = 'integration-postgres-c';
    const brokenMatrix = { include: integrationShards.filter(({ name }) => name !== postgresC) };
    const withoutC = firstRun.filter(job => job.name !== postgresC);
    fail(run(legacyBase, [withoutC], { matrix: brokenMatrix }), /Missing integration shards: integration-postgres-c/);
    const oldMatrix = { include: legacyShards };
    pass(run(legacyBase, [[scope, ...legacyShards.map(shardJob)]], { matrix: oldMatrix }));
    const mixedShards = [...oldMatrix.include, ...brokenMatrix.include.filter(shard => shard.kind === 'postgres')];
    fail(run(legacyBase, [[scope, ...mixedShards.map(shardJob)]], { matrix: { include: mixedShards } }),
      /Unexpected legacy PostgreSQL shard/);
  });

  const postgresC = 'integration-postgres-c';
  const publication = integrationShards.find(({ name }) => name === 'integration-postgres-b-publication');
  const dispatchPlanner = integrationShards.find(({ name }) => name === dispatchPlannerSlots[0]);
  assert.ok(publication && dispatchPlanner);
  const protectedShards = [
    ...integrationShards.filter(({ name }) => !name.startsWith('integration-postgres-b-') && !dispatchPlannerSlots.some(slot => slot === name) && name !== critiqueASlot && name !== critiqueBSlot),
    { name: 'integration-postgres-b', gate: publication.gate },
    { name: 'integration-temporal-pilot', gate: dispatchPlanner.gate },
  ];
  const useRegistry = (registry: typeof protectedShards) => fullGate.replace(
    "import { integrationShards } from './tools/ci-shards.ts';", `const integrationShards = ${JSON.stringify(registry)};`);
  await t.test('#489 both critique jobs inherit the protected gate during rollout', () => {
    const legacy = { name: 'integration-temporal-pilot-critique', gate: dispatchPlanner.gate };
    const previous = [...integrationShards.filter(({ name }) => name !== critiqueASlot && name !== critiqueBSlot), legacy];
    const gate = useRegistry(previous);
    pass(run(gate, [firstRun]));
    for (const slot of [critiqueASlot, critiqueBSlot]) {
      const include = integrationShards.filter(({ name }) => name !== slot);
      fail(run(gate, [firstRun.filter(job => job.name !== slot)], { matrix: { include } }),
        new RegExp(`Missing integration shards: ${slot}`));
      const forged = { name: slot, gate: 'Different gate' };
      fail(run(gate, [firstRun.map(job => job.name === slot ? shardJob(forged) : job)], {
        matrix: { include: integrationShards.map(shard => shard.name === slot ? forged : shard) },
      }), new RegExp(`Missing successful gate for ${slot}`));
    }
    fail(run(gate, [[scope, ...previous.map(shardJob)]], { matrix: { include: previous } }),
      /Unexpected legacy shard: integration-temporal-pilot-critique/);
  });
  await t.test('#480 requires both PostgreSQL companions with the previous and current protected registries', () => {
    const companions = ['integration-postgres-a-entry', 'integration-postgres-b-publication-reconcile'];
    const beforeSplit = useRegistry(integrationShards.filter(({ name }) => !companions.includes(name)));
    for (const gate of [beforeSplit, fullGate]) {
      pass(run(gate, [firstRun]));
      for (const slot of companions) {
        const matrix = { include: integrationShards.filter(({ name }) => name !== slot) };
        fail(run(gate, [firstRun.filter(job => job.name !== slot)], { matrix }),
          new RegExp(`Missing integration shards: ${slot}`));
        const wrongGate = { name: slot, gate: 'Different gate' };
        fail(run(gate, [firstRun.map(job => job.name === slot ? shardJob(wrongGate) : job)], {
          matrix: { include: integrationShards.map(shard => shard.name === slot ? wrongGate : shard) },
        }), new RegExp(`Missing successful gate for ${slot}`));
      }
    }
  });
  await t.test('#458 checks the new pilot job against the protected dispatch gate', () => {
    const legacyDispatch = { name: dispatchPlannerSlot, gate: dispatchPlanner.gate };
    const previous = [...integrationShards.filter(shard =>
      ![...dispatchPlannerSlots, ...transitionCloseSlots].some(slot => slot === shard.name)), legacyDispatch];
    const base = useRegistry(previous);
    const candidate = integrationShards;
    const jobs = [scope, ...candidate.map(shardJob)];
    const missingSlot = transitionCloseSlots[0];
    const withoutJob = jobs.filter(job => job.name !== missingSlot);
    fail(run(base, [withoutJob]), new RegExp(`Missing integration shards: ${missingSlot}`));
    const forgedGate = { name: missingSlot, gate: 'Different gate' };
    fail(run(base, [[...withoutJob, shardJob(forgedGate)]], {
      matrix: { include: candidate.map(shard => shard.name === missingSlot ? forgedGate : shard) },
    }), new RegExp(`Missing successful gate for ${missingSlot}`));
    pass(run(base, [jobs]));
    const withoutPair = candidate.filter(shard => !transitionCloseSlots.some(slot => slot === shard.name));
    fail(run(base, [[scope, ...withoutPair.map(shardJob)]], { matrix: { include: withoutPair } }),
      new RegExp(`Missing integration shards: ${transitionCloseSlots.join(', ')}`));
  });
  await t.test('#521 aggregate requires both jobs in each split with protected parent or child gates', async t => {
    const splitParents = [
      { name: 'integration-postgres-b-recovery', gate: publication.gate, slots: recoverySlots },
      { name: dispatchPlannerSlot, gate: dispatchPlanner.gate, slots: dispatchPlannerSlots },
      { name: transitionCloseSlot, gate: dispatchPlanner.gate, slots: transitionCloseSlots },
    ];
    const previous = useRegistry([
      ...integrationShards.filter(shard => !splitSlots.some(slot => slot === shard.name)),
      ...splitParents.map(({ name, gate }) => ({ name, gate })),
    ]);
    for (const workflowGate of [previous, fullGate]) {
      pass(run(workflowGate, [firstRun]));
      for (const slot of splitSlots) {
        const jobs = firstRun.filter(job => job.name !== slot);
        const include = integrationShards.filter(shard => shard.name !== slot);
        fail(run(workflowGate, [jobs]), new RegExp(`Missing integration shards: ${slot}`));
        fail(run(workflowGate, [jobs], { matrix: { include } }), new RegExp(`Missing integration shards: ${slot}`));
      }
    }
    for (const { name, gate, slots } of splitParents) {
      await t.test(`rejects replacing both children with a successful ${name}`, () => {
        const parent = { name, gate };
        const include = [...integrationShards.filter(shard => !slots.some(slot => slot === shard.name)), parent];
        const jobs = [scope, ...include.map(shardJob)];
        for (const workflowGate of [previous, fullGate]) {
          fail(run(workflowGate, [jobs], { matrix: { include } }), new RegExp(`Unexpected legacy shard: ${name}`));
        }
      });
    }
  });
  const preSplitShards = protectedShards.filter(({ name }) => name !== postgresC);
  await t.test('#420 both replacements inherit the exact gate from each old protected slot', () => {
    const protectedGate = useRegistry(protectedShards);
    pass(run(protectedGate, [firstRun]));
    for (const slot of [publication.name, ...recoverySlots, ...dispatchPlannerSlots, critiqueASlot, critiqueBSlot]) {
      const missingShard = integrationShards.filter(({ name }) => name !== slot);
      fail(run(protectedGate, [firstRun.filter(job => job.name !== slot)], { matrix: { include: missingShard } }),
        new RegExp(`Missing integration shards: ${slot}`));
      const wrongGate = { name: slot, gate: 'Different gate' };
      fail(run(protectedGate, [firstRun.map(job => job.name === slot ? shardJob(wrongGate) : job)],
        { matrix: { include: integrationShards.map(shard => shard.name === slot ? { ...shard, ...wrongGate } : shard) } }),
        new RegExp(`Missing successful gate for ${slot}`));
    }
  });
  const preSplitGate = fullGate.replace("import { integrationShards } from './tools/ci-shards.ts';",
    `const integrationShards = ${JSON.stringify(preSplitShards)};`);

  await t.test('#409 F-01 rejects a legacy PostgreSQL shard mixed with A/B', () => {
    const postgresB = integrationShards.find(({ name }) => name === 'integration-postgres-b-publication') ?? assert.fail('missing PostgreSQL publication');
    const legacyShard = { name: 'integration-postgres', gate: postgresB.gate };
    const mixedShards = [...preSplitShards, legacyShard];
    fail(run(preSplitGate, [[scope, ...mixedShards.map(shardJob)]], { matrix: { include: mixedShards } }),
      /Unexpected legacy PostgreSQL shard/);
  });

  await t.test('#409 F-02 requires the protected PostgreSQL gate for C on an A/B base', () => {
    const broken = integrationShards.filter(({ name }) => name !== postgresC);
    fail(run(preSplitGate, [firstRun.filter(job => job.name !== postgresC)], { matrix: { include: broken } }),
      /Missing integration shards: integration-postgres-c/);
    const temporal = integrationShards.find(({ name }) => name === brain.name) ?? assert.fail('missing Temporal Brain shard');
    const wrongGateShards = integrationShards.map(shard => shard.name === postgresC ? { ...shard, gate: temporal.gate } : shard);
    fail(run(preSplitGate, [[scope, ...wrongGateShards.map(shardJob)]], { matrix: { include: wrongGateShards } }),
      /Missing successful gate for integration-postgres-c/);
  });

  await t.test('F-06 requires the exact completed gate or a receipt for that shard', () => {
    const gate = brain.steps[0] ?? assert.fail('missing Brain gate');
    const withSteps = (...steps: typeof brain.steps) => [[scope, ...missing, { ...brain, steps }]];
    const skipped = withSteps({ ...gate, conclusion: 'skipped' });
    const noGate = /Missing successful gate for integration-temporal-brain/;
    const summary = { ...brain, id: 77, steps: [passed('Check Docker on the runner')] };
    const summaries = [[scope, ...missing, summary]];
    const detail = { ...brain, id: 77, run_id: 42 };
    const noSteps = { ...detail, status: 'in_progress', conclusion: null, steps: null };
    const pending = { ...detail, steps: [{ ...gate, status: 'in_progress', conclusion: null }] };
    pass(run(fullGate, summaries, { details: [noSteps, pending, detail] }));
    const wrongGate = { ...detail, steps: [passed(`Other gate (${sha})`)] };
    fail(run(fullGate, summaries, { details: Array.from({ length: 20 }, () => wrongGate) }), noGate);
    fail(run(fullGate, summaries, { details: [{ ...detail, id: 78 }] }), /job identity/);
    fail(run(fullGate, summaries, { details: [{ ...detail, conclusion: 'failure' }] }), /shard did not pass/);
    fail(run(fullGate, skipped), noGate);
    fail(run(fullGate, withSteps()), noGate);
    fail(run(fullGate, withSteps({ ...gate, name: gate.name.replace(sha, 'b'.repeat(40)) })), noGate);
    fail(run(fullGate, withSteps({ ...gate, status: 'in_progress' })), noGate);
    fail(run(fullGate, withSteps(passed(`Other gate (${sha})`))), noGate);
    fail(run(fullGate, skipped, { reused: { 'integration-postgres-a': true } }), noGate);
    const receipt = { reused: { [brain.name]: true } };
    pass(run(fullGate, skipped, receipt));
    fail(run(fullGate, [[scope, ...missing, { ...brain, conclusion: 'failure' }]], receipt), /shard did not pass/);
    fail(run(fullGate, [firstRun, [{ ...brain, steps: [] }]]), noGate);
    const jobOnly = fullGate.replace('step.name === gate && passed(step)', 'passed(job)');
    pass(run(jobOnly, skipped)); // Mutant accepts the green job with a skipped gate.
  });

  await t.test('F-07 requires every base shard and verifies each additional matrix gate', () => {
    const added = { matrix: { include: [...integrationShards, surplus] } };
    const ninth = shardJob(surplus);
    pass(run(fullGate, [[...firstRun, ninth]], added));
    fail(run(fullGate, [[...firstRun, { ...ninth, steps: brain.steps }]], added), /Missing successful gate for integration-surplus/);
    fail(run(fullGate, [firstRun], added), /Missing integration shards: integration-surplus/);
    const removed = { matrix: { include: added.matrix.include.filter(({ name }) => name !== brain.name) } };
    const replaced = [[scope, ...missing, ninth]];
    fail(run(fullGate, replaced, removed), /Missing integration shards: integration-temporal-brain/);
    const withoutProtectedBrain = fullGate.replace('new Map(integrationShards.map(({ name, gate }) => [name, gate]))',
      "new Map(integrationShards.filter(({ name }) => name !== 'integration-temporal-brain').map(({ name, gate }) => [name, gate]))");
    pass(run(withoutProtectedBrain, replaced, removed)); // Mutant lets the ninth shard replace a base shard.
    const renamed = { matrix: { include: [...removed.matrix.include, { name: brain.name, gate: surplus.gate }] } };
    fail(run(fullGate, [[scope, ...missing, { ...brain, steps: ninth.steps }]], renamed), /Missing successful gate for integration-temporal-brain/);
  });
});

void test('#489 CI V2 aggregate requires every exact-head shard gate once', async () => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const aggregate = jobSteps(workflow, 'v2').find(step => step.name === 'Verify the full V2 shard roster')?.run;
  assert.ok(aggregate);
  const script = /^node --input-type=module <<'NODE'\n([\s\S]+)\nNODE\s*$/.exec(aggregate)?.[1];
  assert.ok(script);
  const candidate = 'a'.repeat(40);
  const passed = { status: 'completed', conclusion: 'success' };
  const jobs = [
    ['scope', 'Classify PR paths'],
    ['v2-verify', 'Verify V2 guards and build'],
    ['integration-v2-unit-a', 'Run V2 unit A'],
    ['integration-v2-unit-b', 'Run V2 unit B'],
  ].map(([name, label], index) => ({
    name, id: index + 1, run_id: 42, run_attempt: 1, ...passed,
    steps: [{ name: `${label} (${candidate})`, ...passed }],
  }));
  const run = (list: typeof jobs) => spawnSync(process.execPath, ['--input-type=module', '-e', `
    const jobs = ${JSON.stringify(list)};
    globalThis.setTimeout = callback => callback();
    globalThis.fetch = async url => Response.json(url.includes('/attempts/')
      ? { jobs, total_count: jobs.length } : jobs.find(job => url.endsWith('/' + job.id)));
    ${script}
  `], {
    encoding: 'utf8', env: {
      ...process.env, CANDIDATE_SHA: candidate, GITHUB_RUN_ID: '42', GITHUB_RUN_ATTEMPT: '1',
      GITHUB_API_URL: 'https://api.example.invalid', GITHUB_REPOSITORY: 'example/repo',
      REUSED: '{}', SCOPE_RESULT: 'success', SHARDS_RESULT: 'success',
    },
  });
  assert.equal(run(jobs).status, 0);
  assert.match(run(jobs.slice(0, -1)).stderr, /Missing or unsuccessful V2 shard: integration-v2-unit-b/);
  assert.match(run([...jobs, jobs[2]!]).stderr, /Duplicate V2 job: integration-v2-unit-a/);
  assert.match(run(jobs.map(job => job.name === 'v2-verify' ? {
    ...job, steps: [{ name: `Verify and build V2 (${candidate})`, ...passed }],
  } : job)).stderr, /Missing successful V2 gate: v2-verify/);
});
