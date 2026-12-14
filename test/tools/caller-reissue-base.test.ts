import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cp, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { checkoutCallerReissueBase } from '../integration/g5-caller-grant-reissue.ts';
import { callerReissueBaseSha } from '../../tools/trusted-admission/temporal-pilot.ts';

void test('#454 legacy replay restores the pinned release in a HEAD-only admission checkout', async t => {
  const source = await mkdtemp(join(tmpdir(), 'caller-head-only-'));
  t.after(() => rm(source, { recursive: true, force: true }));
  const git = (...args: string[]) => execFileSync('git', ['-C', source, ...args], { encoding: 'utf8', stdio: 'pipe' }).trim();
  git('init', '--quiet', '--template=');
  await cp('package-lock.json', join(source, 'package-lock.json'));
  await mkdir(join(source, 'node_modules'));
  git('add', 'package-lock.json');
  git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '--quiet', '-m', 'candidate');
  await writeFile(join(source, '.git/shallow'), git('rev-parse', 'HEAD') + '\n');
  assert.throws(() => git('cat-file', '-e', callerReissueBaseSha));
  const release = await checkoutCallerReissueBase(t, source);
  assert.equal(git('-C', release, 'rev-parse', 'HEAD'), callerReissueBaseSha);
  assert.equal(git('-C', release, 'status', '--porcelain', '--untracked-files=no'), '');
  assert.throws(() => git('cat-file', '-e', callerReissueBaseSha));
});
