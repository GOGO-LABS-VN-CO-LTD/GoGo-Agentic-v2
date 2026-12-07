import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { stageLegacyPilot } from '../integration/g5-pilot-dispatch.ts';

void test('#245 stages the pre-upgrade pilot in a depth-1 checkout', async t => {
  const root = process.cwd();
  const checkout = await mkdtemp(join(tmpdir(), 'g5-shallow-'));
  t.after(() => rm(checkout, { recursive: true, force: true }));
  execFileSync('git', ['clone', '--quiet', '--depth=1', '--no-checkout', pathToFileURL(root).href, checkout]);
  assert.equal(execFileSync('git', ['rev-list', '--count', 'HEAD'], { cwd: checkout, encoding: 'utf8' }).trim(), '1');
  process.chdir(checkout);
  try {
    const cwd = await stageLegacyPilot(t);
    const lastMigration = execFileSync(process.execPath, ['--import', 'tsx', '--input-type=module', '--eval',
      "import './test/integration/g5-pilot-dispatch-preload.ts'; import './tools/g5-pilot.ts';"
      + "import { migrations } from './src/persistence/postgres.ts'; process.stdout.write(migrations.at(-1));"],
    { cwd, encoding: 'utf8' });
    assert.equal(lastMigration, '0062_pilot_critic_turns.sql');
  } finally { process.chdir(root); }
});
