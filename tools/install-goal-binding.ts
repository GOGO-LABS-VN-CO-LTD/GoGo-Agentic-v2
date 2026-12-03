import { constants } from 'node:fs';
import { mkdtemp, open, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const [source, ...extra] = process.argv.slice(2);
if (!source || extra.length) throw new Error('expected_one_host_binding');
const directory = fileURLToPath(new URL('../src/entry/', import.meta.url));
const input = await open(source, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
try {
  const stat = await input.stat();
  if (!stat.isFile() || (stat.mode & 0o022) !== 0 || (stat.uid !== 0 && stat.uid !== process.getuid?.())) {
    throw new Error('untrusted_goal_binding');
  }
  const staging = await mkdtemp(join(directory, '.goal-binding-'));
  try {
    const staged = join(staging, 'goal-deployment.mts');
    await writeFile(staged, await input.readFile(), { mode: 0o600 });
    await rename(staged, join(directory, 'goal-deployment.mts'));
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
} finally {
  await input.close();
}
