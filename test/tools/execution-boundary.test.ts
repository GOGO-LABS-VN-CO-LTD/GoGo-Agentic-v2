import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { executionBoundaryViolations } from '../../tools/check-execution-boundary.ts';

const base: Record<string, string> = {
  'src/execution/internal/process-lifecycle.ts': "import { helper } from './helper.ts';\nexport const lifecycle = helper;\n",
  'src/execution/internal/helper.ts': "export const helper = 1;\n",
  'src/execution/index.ts': "import { denyExecutionPolicy } from './policy.ts';\nexport { denyExecutionPolicy };\n",
  'src/execution/policy.ts': 'export const denyExecutionPolicy = {};\n',
  'src/temporal/worker.ts': "import { denyExecutionPolicy } from '../execution/index.ts';\nimport { z } from 'zod';\nexport const w = [denyExecutionPolicy, z];\n",
  'test/integration/execution-stop.test.ts': "import { lifecycle } from '../../src/execution/internal/process-lifecycle.ts';\nexport const t = lifecycle;\n",
  'test/integration/fixtures/allow.ts': 'export const allow = {};\n',
};
const check = (extra: Record<string, string>) => executionBoundaryViolations(new Map(Object.entries({ ...base, ...extra })));

void test('G5 guard positive control: suites and internal modules may use the mechanism; production may use the deny façade', () => {
  assert.deepEqual(check({}), []);
});

void test('G5 guard negative controls: every forbidden production edge fails the check', async t => {
  const internal = "'../execution/internal/process-lifecycle.ts'";
  const cases: [string, Record<string, string>, RegExp][] = [
    ['direct static import', { 'src/temporal/worker.ts': `import { lifecycle } from ${internal};\nexport { lifecycle };\n` },
      /worker\.ts: reaches src\/execution\/internal\/process-lifecycle\.ts/],
    ['type-only import', { 'src/temporal/worker.ts': `import type { lifecycle } from ${internal};\nexport type L = typeof lifecycle;\n` },
      /reaches src\/execution\/internal/],
    ['re-export', { 'src/execution/index.ts': "export * from './internal/process-lifecycle.ts';\n" },
      /index\.ts: reaches src\/execution\/internal/],
    ['transitive barrel', { 'src/execution/index.ts': "export { lifecycle } from './internal/process-lifecycle.ts';\n" },
      /worker\.ts: reaches src\/execution\/internal\/process-lifecycle\.ts via src\/temporal\/worker\.ts -> src\/execution\/index\.ts/],
    ['dynamic import', { 'src/temporal/worker.ts': `export const load = () => import(${internal});\n` }, /reaches src\/execution\/internal/],
    ['const-bound dynamic import', { 'src/temporal/worker.ts': `const target = ${internal};\nexport const load = () => import(target);\n` },
      /reaches src\/execution\/internal/],
    ['computed dynamic import', { 'src/temporal/worker.ts': "export const load = (name: string) => import(`../execution/${name}`);\n" },
      /cannot be resolved statically/],
    ['shadowed const specifier', { 'src/temporal/worker.ts': "const target = 'zod';\nexport function load(target: string) { return import(target); }\n" },
      /cannot be resolved statically/],
    ['require', { 'src/temporal/worker.ts': `declare const require: (name: string) => unknown;\nexport const l = require(${internal});\n` },
      /reaches src\/execution\/internal/],
    ['createRequire', { 'src/temporal/worker.ts': `import { createRequire } from 'node:module';\nexport const l = createRequire(import.meta.url)(${internal});\n` },
      /reaches src\/execution\/internal/],
    ['import equals', { 'src/temporal/worker.ts': `import l = require(${internal});\nexport { l };\n` }, /reaches src\/execution\/internal/],
    ['import type node', { 'src/temporal/worker.ts': `export type L = import(${internal}).Lifecycle;\n` }, /reaches src\/execution\/internal/],
    ['test entry from production', { 'src/temporal/worker.ts': "import { allow } from '../../test/integration/fixtures/allow.ts';\nexport { allow };\n" },
      /reaches test\/integration\/fixtures\/allow\.ts/],
    ['unresolvable relative module', { 'src/temporal/worker.ts': "import { x } from '../execution/missing.ts';\nexport { x };\n" },
      /cannot be resolved statically/],
    ['subpath alias', { 'src/temporal/worker.ts': "import { x } from '#execution/internal';\nexport { x };\n" }, /cannot be resolved statically/],
  ];
  for (const [label, files, expected] of cases) {
    await t.test(label, () => {
      const failures = check(files);
      assert.ok(failures.some(failure => expected.test(failure)), `${label}: ${JSON.stringify(failures)}`);
    });
  }
});

void test('G5 guard allowlist names a single approved adapter and nothing else', () => {
  const files = new Map(Object.entries({ ...base,
    'src/execution/adapter.ts': "import { lifecycle } from './internal/process-lifecycle.ts';\nexport { lifecycle };\n" }));
  assert.equal(executionBoundaryViolations(files).length, 1);
  assert.deepEqual(executionBoundaryViolations(files, new Set(['src/execution/adapter.ts'])), []);
  // The allowlist covers internal edges only. A test entry stays forbidden.
  files.set('src/execution/adapter.ts', "import { allow } from '../../test/integration/fixtures/allow.ts';\nexport { allow };\n");
  assert.equal(executionBoundaryViolations(files, new Set(['src/execution/adapter.ts'])).length, 1);
});

void test('npm run check runs the G5 execution boundary guard on the repository', () => {
  const result = spawnSync(process.execPath, ['--import', 'tsx', 'tools/check-execution-boundary.ts'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
});
