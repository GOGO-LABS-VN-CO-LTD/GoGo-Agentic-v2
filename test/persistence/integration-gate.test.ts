import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { test } from 'node:test';

void test('E-07 CI requires a successful named PostgreSQL suite with every database case', async t => {
  const workflow = await readFile(new URL('../../.github/workflows/ci.yml', import.meta.url), 'utf8');
  const matrix = workflow.split('\n  integration-suite:\n')[1]?.split('\n  integration:\n')[0];
  assert.match(matrix ?? '', /matrix:\n\s+suite: \[postgres, temporal, launcher\]/);
  assert.match(matrix ?? '', /fail-fast: false/);
  const step = '      - name: Reject a skipped or empty integration run (${{ env.CANDIDATE_SHA }})\n';
  const postgres = matrix?.split(step)[1]?.split('\n      - name:')[0];
  assert.match(postgres ?? '', /matrix\.suite == 'postgres'/);
  const gate = postgres?.split('        run: |\n')[1];
  assert.ok(gate, 'expected integration-postgres gate step');
  const directory = await mkdtemp(join(import.meta.dirname, '.integration-gate-'));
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
