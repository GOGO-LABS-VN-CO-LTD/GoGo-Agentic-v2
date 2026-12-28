import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { checkoutCallerReissueBase, sameDeploymentBase } from '../integration/g5-caller-grant-reissue.ts';
import { callerReissueBaseSha } from '../../tools/trusted-admission/temporal-pilot.ts';
import { replayLockSources, replayLocks } from '../../tools/replay-locks.ts';

for (const [title, base] of [
  ['#454 legacy replay restores the pinned release in a HEAD-only admission checkout', undefined],
  ['#545 same-deployment RED restores the 13dc107 release in a HEAD-only admission checkout', sameDeploymentBase],
] as const) void test(title, async t => {
  const baseSha = base?.sha ?? callerReissueBaseSha;
  const source = await mkdtemp(join(tmpdir(), 'caller-head-only-'));
  t.after(() => rm(source, { recursive: true, force: true }));
  const git = (...args: string[]) => execFileSync('git', ['-C', source, ...args], { encoding: 'utf8', stdio: 'pipe' }).trim();
  git('init', '--quiet', '--template=');
  await cp('package-lock.json', join(source, 'package-lock.json'));
  await mkdir(join(source, 'node_modules'));
  git('add', 'package-lock.json');
  git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '--quiet', '-m', 'candidate');
  await writeFile(join(source, '.git/shallow'), git('rev-parse', 'HEAD') + '\n');
  assert.throws(() => git('cat-file', '-e', baseSha));
  const release = await checkoutCallerReissueBase(t, source, undefined, base);
  assert.equal(git('-C', release, 'rev-parse', 'HEAD'), baseSha);
  assert.equal(git('-C', release, 'status', '--porcelain', '--untracked-files=no'), '');
  assert.throws(() => git('cat-file', '-e', baseSha));
});

void test('#544 restores the required resume baseline without candidate Git history', async t => {
  const { checkoutLegacyRelease } = await import('../integration/g5-pilot-dispatch.ts');
  const source = await mkdtemp(join(tmpdir(), 'legacy-resume-head-only-'));
  const original = process.cwd();
  t.after(async () => {
    process.chdir(original);
    await rm(source, { recursive: true, force: true });
  });
  execFileSync('git', ['-C', source, 'init', '--quiet', '--template=']);
  await cp('package-lock.json', join(source, 'package-lock.json'));
  await symlink(await realpath('node_modules'), join(source, 'node_modules'));
  process.chdir(source);
  const release = await checkoutLegacyRelease(t, '13dc107');
  assert.ok(release, '13dc107 baseline is required');
  assert.equal(execFileSync('git', ['hash-object', join(release, 'tools/g5-pilot-dispatch.ts')],
    { encoding: 'utf8' }).trim(), '326a641df2e80a31090fd7ede95a85717bb41f66');
  assert.throws(() => execFileSync(process.execPath,
    ['--import', './tools/g5-pilot-host-preload.ts', 'test/integration/g5-pilot-cli.ts'], {
      cwd: release, stdio: 'pipe', env: { ...process.env, G5_DISPATCH_PRELOAD: join(release, 'src/entry/g5-pilot-dispatch-preload.ts') },
    }), /Error: fixture_inventory_pin_required/u);
});

void test('#590 the guest-like warm step reads the lock of every replayed release from its fixture', async t => {
  const scratch = await mkdtemp(join(tmpdir(), 'replay-locks-'));
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const commits = replayLockSources.flatMap(entry => 'commit' in entry ? [entry.commit] : []);
  assert.deepEqual(commits, [callerReissueBaseSha, sameDeploymentBase.sha]);
  const sha = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex');
  const locks = replayLocks(process.cwd(), scratch);
  assert.deepEqual(locks.map(entry => entry.fixture), replayLockSources.map(entry => entry.fixture));
  // Each historical release keeps the lock it shipped with, whatever lock the candidate carries now.
  const releaseLock = '5899f698b7673dd5d02afd98419f6c5d9bd9944d0e1ea3e1c39d0a651cec53d8';
  assert.deepEqual(locks.map(entry => sha(entry.lock)), [releaseLock, releaseLock, releaseLock, releaseLock]);
  // And each stays an approved input pin, so the warm step and the guest image keep its tarballs.
  const { npmLocks } = JSON.parse(await readFile('tools/trusted-admission/guest-image/inputs.lock.json', 'utf8')) as { npmLocks: string[] };
  for (const entry of locks) assert.ok(npmLocks.includes(sha(entry.lock)), entry.fixture);
  assert.deepEqual(replayLocks(scratch, scratch), []);
});
