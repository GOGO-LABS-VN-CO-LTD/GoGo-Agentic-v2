import assert from 'node:assert/strict';
import { test } from 'node:test';
import manifest from '../../package.json' with { type: 'json' };

void test('package scripts run their steps explicitly when npm ignores lifecycle hooks', () => {
  const scripts = Object.keys(manifest.scripts);
  const hooks = scripts.filter(name =>
    (name.startsWith('pre') && scripts.includes(name.slice(3))) ||
    (name.startsWith('post') && scripts.includes(name.slice(4))));
  assert.deepEqual(hooks, [], 'npm skips pre/post hooks under NPM_CONFIG_IGNORE_SCRIPTS=true');
});
