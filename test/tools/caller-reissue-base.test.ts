import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cp, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { checkoutCallerReissueBase, sameDeploymentBase } from '../integration/g5-caller-grant-reissue.ts';
import { callerReissueBaseSha } from '../../tools/trusted-admission/temporal-pilot.ts';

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
