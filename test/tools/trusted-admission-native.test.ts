import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';

void test('GOGO-470 F-01 the executor gate loads with native Node type stripping', () => {
  const entry = new URL('../../tools/trusted-admission/gate.ts', import.meta.url);
  const env = { ...process.env };
  delete env.NODE_OPTIONS;
  // The executor invokes Node with the default strip-only loader and no preload flags.
  const result = spawnSync(process.execPath, ['--eval', `import(${JSON.stringify(entry.href)})`], {
    env, encoding: 'utf8', timeout: 10_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
});

void test('#482 the push lookup loads with native Node type stripping', () => {
  const entry = new URL('../../tools/find-admitted-tree.ts', import.meta.url);
  const env = { ...process.env };
  delete env.NODE_OPTIONS;
  const result = spawnSync(process.execPath, ['--eval', `import(${JSON.stringify(entry.href)})`], {
    env, encoding: 'utf8', timeout: 10_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
});
