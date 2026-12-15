import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { chmod, mkdtemp, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const cases = [
  ['lease', '#352 Telegram host lease and conflict stop'],
  ['gate', '#352 Telegram host gate fences dispatch and reply'],
  ['custody', '#352 Telegram host release pin, bot custody and log redaction'],
] as const;

export async function registerTelegramHostPollCases(t: TestContext, enabled: boolean) {
  let compiled: string | undefined;
  if (enabled) {
    const build = await mkdtemp(join(tmpdir(), 'tg4-release-'));
    t.after(() => rm(build, { recursive: true, force: true }));
    await chmod(build, 0o755);
    await exec(process.execPath, ['node_modules/typescript/bin/tsc', '-p', 'tsconfig.build.json', '--outDir', build],
      { timeout: 60_000, signal: t.signal });
    // The fixture copies these modes into its release. Record what this runner produced.
    const mode = async (path: string) => ((await stat(join(build, path))).mode & 0o7777).toString(8);
    t.diagnostic('tg4 compiled modes umask=' + process.umask().toString(8) + ' src/entry=' + await mode('src/entry')
      + ' preload=' + await mode('src/entry/g5-telegram-preload.js'));
    compiled = build;
  }

  for (const [scenario, title] of cases) {
    await t.test(title, { skip: !enabled, timeout: 85_000 }, async () => {
      const { PostgreSqlContainer } = await import('@testcontainers/postgresql');
      const { GenericContainer, Wait } = await import('testcontainers');
      const { PGVECTOR_IMAGE, CONTAINER_QUOTA } = await import('./pg-fixture.ts');
      const { NODE_BASE } = await import('../../src/launcher/pins.ts');
      const pg = await new PostgreSqlContainer(PGVECTOR_IMAGE).withDatabase('test')
        .withResourcesQuota(CONTAINER_QUOTA).start();
      try {
        // The isolated harness has two real UIDs. Candidate code needs no sudo on the CI/TA host.
        const fixture = await new GenericContainer(NODE_BASE)
          .withNetworkMode('container:' + pg.getId())
          .withBindMounts([
            { source: process.cwd(), target: '/checkout', mode: 'ro' },
            { source: compiled!, target: '/compiled', mode: 'ro' },
          ])
          .withWorkingDir('/checkout')
          .withCommand(['sh', '-ec', 'echo tg4-ready; exec sleep 1000'])
          .withWaitStrategy(Wait.forLogMessage('tg4-ready'))
          .start();
        try {
          const admin = new URL(pg.getConnectionUri());
          admin.hostname = '127.0.0.1';
          admin.port = '5432';
          const result = await fixture.exec(['node', '--import', 'tsx', 'test/integration/fixtures/telegram-host-case.ts',
            scenario, admin.href]);
          assert.equal(result.exitCode, 0, result.output);
        } finally { await fixture.stop(); }
      } finally { await pg.stop(); }
    });
  }
}
