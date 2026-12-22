import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { chmod, chown, copyFile, cp, lstat, mkdir, readdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { promisify } from 'node:util';

const exec = promisify(execFile);
export const launcher = 'deploy/g5/host/g5-telegram-once.sh';
const https = 'deploy/g5/host/g5-telegram-https.ts';
const preload = 'dist/production/src/entry/g5-telegram-preload.js';

// A root copy keeps the source owner (libuv copyfile) and cp keeps the source mode.
// An installed release belongs to its installer, 0755/0644, whatever built the artifacts.
async function seal(path: string, uid: number, gid: number) {
  const stat = await lstat(path);
  if (!stat.isDirectory() && !stat.isFile()) return;
  if (stat.uid !== uid || stat.gid !== gid) await chown(path, uid, gid);
  await chmod(path, stat.isDirectory() ? 0o755 : 0o644);
  if (stat.isDirectory()) for (const name of await readdir(path)) await seal(join(path, name), uid, gid);
}

export async function stageTelegramRelease(release: string, compiled: string, checkout: string) {
  await mkdir(join(release, 'deploy/g5/host'), { recursive: true });
  await mkdir(join(release, 'dist'), { recursive: true });
  await cp(compiled, join(release, 'dist/production'), { recursive: true });
  await copyFile(join(checkout, launcher), join(release, launcher));
  await copyFile(join(checkout, https), join(release, https));
  await writeFile(join(release, 'package.json'), '{"type":"module"}');
  // Seal the staged copy before linking checkout dependencies.
  const { uid, gid } = await lstat(release);
  await seal(release, uid, gid);
  await chmod(join(release, launcher), 0o755);
}

// The launcher reports one public code for every refused release path. Name the component here,
// as root and as the runtime user, before the first launch. Paths and modes only.
export async function requireProtectedRelease(release: string, compiled: string, uid: number) {
  const row = async (path: string) => {
    const stat = await lstat(path);
    return { stat, text: [path, 'uid=' + String(stat.uid), 'mode=' + (stat.mode & 0o7777).toString(8),
      'nlink=' + String(stat.nlink)].join(' ') };
  };
  const rows: string[] = [];
  const seen = new Set<string>();
  let sound = true;
  for (const file of [preload, 'dist/production/src/entry/telegram.js', https]) {
    const leaf = join(release, file);
    for (let current = leaf; current !== dirname(release); current = dirname(current)) {
      if (seen.has(current)) continue;
      seen.add(current);
      const { stat, text } = await row(current);
      const runtime = await exec('/bin/sh', ['-c', '[ -' + (current === leaf ? 'r' : 'x') + ' "$1" ] && [ ! -w "$1" ]', 'sh', current],
        { uid, gid: uid }).then(() => true, () => false);
      const ok = stat.uid === 0 && (stat.mode & 0o022) === 0 && runtime
        && (current === leaf ? stat.isFile() && stat.nlink === 1 : stat.isDirectory());
      sound &&= ok;
      rows.push((ok ? 'ok   ' : 'FAIL ') + text + ' runtime=' + String(runtime));
    }
  }
  for (const source of ['', 'src', 'src/entry', 'src/entry/g5-telegram-preload.js']) {
    rows.push('from ' + (await row(join(compiled, source))).text);
  }
  assert.ok(sound, 'staged release is not a protected tree the runtime user can read\n' + rows.join('\n'));
  return rows;
}
