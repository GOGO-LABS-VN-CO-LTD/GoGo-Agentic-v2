import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

void test('V1/.gitignore/01 preserves local ignore parity', async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'ci-ignore-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));

  const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
  const init = spawnSync('git', ['init', '--quiet', '--template='], { cwd, env, encoding: 'utf8' });
  assert.ifError(init.error);
  assert.equal(init.status, 0, init.stderr);
  copyFileSync(new URL('../../.gitignore', import.meta.url), join(cwd, '.gitignore'));

  const cases = [
    { path: '.agentic/state.json', status: 0 },
    { path: '.env.local', status: 0 },
    { path: 'node_modules/pkg/index.js', status: 0 },
    { path: 'src/index.ts', status: 1 },
  ];
  for (const { path, status } of cases) {
    await t.test(path, () => {
      const result = spawnSync('git', [
        '-c', 'core.excludesFile=/dev/null', 'check-ignore', '--no-index', '-v', '--', path,
      ], { cwd, env, encoding: 'utf8' });
      assert.ifError(result.error);
      assert.equal(result.status, status, result.stderr);
      if (status === 0) {
        assert.match(result.stdout, /^\.gitignore:\d+:/);
      }
    });
  }
});
