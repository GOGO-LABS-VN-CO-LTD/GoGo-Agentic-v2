import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { relative } from 'node:path';
import { test } from 'node:test';
import { artifactViolations } from '../../tools/check-build-artifacts.ts';

void test('G5S1-F-05 the production artifact check rejects test entries, tools and an empty emit', () => {
  assert.deepEqual(artifactViolations(['src/execution/index.js', 'src/contracts/execution.js']), []);
  assert.equal(artifactViolations(['src/execution/index.js', 'test/execution/fixtures.js']).length, 1);
  assert.equal(artifactViolations(['src/a.js', 'test/integration/execution-stop.test.js']).length, 1);
  assert.equal(artifactViolations(['src/a.js', 'tools/lint.js']).length, 1);
  assert.deepEqual(artifactViolations([]), ['production build emitted nothing']);
});

void test('G5S1-F-05 tsconfig.build.json compiles application sources only, while tsconfig.json still covers the repo', () => {
  const tsc = (project: string) => {
    const result = spawnSync(process.execPath, ['node_modules/typescript/bin/tsc', '-p', project, '--listFilesOnly'], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.split('\n').map(file => relative(process.cwd(), file.trim())).filter(file => file && !file.startsWith('..')
      && !file.startsWith('node_modules'));
  };
  const production = tsc('tsconfig.build.json');
  assert.ok(production.includes('src/execution/index.ts'));
  assert.deepEqual(production.filter(file => !file.startsWith('src/')), []);
  const workspace = tsc('tsconfig.json');
  assert.ok(workspace.includes('test/integration/execution-stop.test.ts'), 'typecheck still covers tests');
});
