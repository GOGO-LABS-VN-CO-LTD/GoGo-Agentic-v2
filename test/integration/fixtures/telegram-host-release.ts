import { execFile } from 'node:child_process';
import { chmod, copyFile, cp, mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { promisify } from 'node:util';

const exec = promisify(execFile);
export const launcher = 'deploy/g5/host/g5-telegram-once.sh';

export async function stageTelegramRelease(release: string, compiled: string, checkout: string) {
  await mkdir(join(release, 'deploy/g5/host'), { recursive: true });
  await mkdir(join(release, 'dist'), { recursive: true });
  await cp(compiled, join(release, 'dist/production'), { recursive: true });
  await copyFile(join(checkout, launcher), join(release, launcher));
  const https = 'deploy/g5/host/g5-telegram-https.ts';
  await copyFile(join(checkout, https), join(release, https));
  await chmod(join(release, launcher), 0o755);
  await writeFile(join(release, 'package.json'), '{"type":"module"}');
  // cp preserves runner modes. Seal the staged copy before linking checkout dependencies.
  await exec('chmod', ['-R', 'go-w', release]);
}
