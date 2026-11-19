import { spawn } from 'node:child_process';
import { chmod, mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { digest, id } from '../contracts/scope.ts';

const relativeFile = z.string().regex(/^[\w.-]+(?:\/[\w.-]+)*$/).max(240).refine(
  p => p.split('/').every(part => part !== '.' && part !== '..' && !part.startsWith('.')));
export const snapshotSpec = z.strictObject({
  repositoryId: id, commit: z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/),
  files: z.array(z.strictObject({ path: relativeFile, digest })).min(1).max(32),
}).refine(spec => new Set(spec.files.map(file => file.path)).size === spec.files.length);
export type SnapshotSpec = z.infer<typeof snapshotSpec>;

export async function exactPath(path: string) {
  if (!isAbsolute(path) || resolve(path) !== path || path.includes(',') || await realpath(path) !== path) {
    throw new Error('invalid_mount_path');
  }
  return path;
}

function git(repo: string, args: string[], limit: number, signal: AbortSignal): Promise<Buffer> {
  return new Promise((done, fail) => {
    const child = spawn('/usr/bin/git', ['--no-replace-objects', '-C', repo, ...args],
      { env: { PATH: '/usr/bin:/bin', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null',
        GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: '', GIT_TERMINAL_PROMPT: '0' },
        stdio: ['ignore', 'pipe', 'ignore'], signal: AbortSignal.any([signal, AbortSignal.timeout(4000)]) });
    const chunks: Buffer[] = [];
    let size = 0;
    child.stdout.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size <= limit) chunks.push(chunk);
      else child.kill('SIGKILL');
    });
    child.once('error', () => fail(new Error('snapshot_git_unavailable')));
    child.once('close', code => code === 0 && size <= limit ? done(Buffer.concat(chunks))
      : fail(new Error('snapshot_git_failed')));
  });
}

export async function makeSnapshot(root: string, repo: string, input: SnapshotSpec, signal: AbortSignal) {
  const spec = snapshotSpec.parse(input);
  await exactPath(root);
  await exactPath(repo);
  const runDir = await mkdtemp(join(root, 'node-'));
  const tree = join(runDir, 'tree');
  try {
    await mkdir(tree);
    for (const file of spec.files) {
      const entry = (await git(repo, ['ls-tree', '-z', spec.commit, '--', file.path], 1024, signal)).toString();
      const match = /^(?:100644|100755) blob ([a-f0-9]{40,64})\t([^\0]+)\0$/.exec(entry);
      if (match?.[2] !== file.path || !match[1]) throw new Error('snapshot_requires_regular_blob');
      const content = await git(repo, ['cat-file', 'blob', match[1]], 128 * 1024, signal);
      if (sha256(content) !== file.digest) throw new Error('snapshot_digest_mismatch');
      const target = join(tree, file.path);
      await mkdir(resolve(target, '..'), { recursive: true, mode: 0o755 });
      await writeFile(target, content, { flag: 'wx', mode: 0o444 });
    }
    await chmod(tree, 0o555);
    return { runDir, tree, digest: canonicalDigest(spec), dispose: () => rm(runDir, { force: true, recursive: true }) };
  } catch (error) {
    await rm(runDir, { force: true, recursive: true });
    throw error;
  }
}
