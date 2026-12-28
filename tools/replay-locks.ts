import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';

/**
 * #590: historical releases the suites replay with their own `npm ci --offline`. The guest-like warm step reads each
 * release's package-lock.json from these fixtures in the PROTECTED checkout only, so no host parser ever receives
 * candidate fixture bytes; a lock goes online only when its hash is an approved input pin. The suites verify the commit
 * or archive digest themselves before installing.
 */
export const replayLockSources = [
  { fixture: 'test/fixtures/caller-reissue-046e8b4.pack', commit: '046e8b4b23d93e7529cef0b09687e3b91e30aa96' },
  { fixture: 'test/fixtures/caller-reissue-13dc107.pack', commit: '13dc107ec8379873057050c4d55b6135510814f5' },
  { fixture: 'test/fixtures/g5-legacy-ff4a29b.tar.gz', member: 'g5-ff4a29b/package-lock.json' },
  { fixture: 'test/fixtures/g5-legacy-13dc107.tar.gz', member: 'g5-13dc107/package-lock.json' },
] as const;

const gitEnv = { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
const maxBuffer = 16 * 1024 * 1024;
export type HostParser = (tool: 'git' | 'tar', args: string[], options: { cwd?: string; input?: Buffer | undefined }) => Buffer;
const hostParser: HostParser = (tool, args, options) => execFileSync(tool, args, { ...options, env: gitEnv, maxBuffer });

/** The lock of every replayed release whose fixture the given (protected) tree carries, keyed by fixture path. */
export function replayLocks(source: string, scratch: string, parse: HostParser = hostParser): { fixture: string; lock: Buffer }[] {
  return replayLockSources.flatMap((entry): { fixture: string; lock: Buffer }[] => {
    const fixture = join(source, entry.fixture);
    if (!existsSync(fixture)) return [];
    if ('member' in entry) {
      return [{ fixture: entry.fixture, lock: parse('tar', ['-xzOf', fixture, entry.member], {}) }];
    }
    const repository = mkdtempSync(join(scratch, 'replay-lock-'));
    try {
      const git = (args: string[], input?: Buffer) => parse('git', args, { cwd: repository, input });
      git(['init', '--quiet', '--template=']);
      git(['index-pack', '--stdin'], readFileSync(fixture));
      return [{ fixture: entry.fixture, lock: git(['cat-file', 'blob', `${entry.commit}:package-lock.json`]) }];
    } finally {
      rmSync(repository, { recursive: true, force: true });
    }
  });
}

const dependencyMap = z.record(z.string(), z.string());
const lockRoot = z.strictObject({
  name: z.string(), version: z.string().optional(), license: z.string().optional(),
  dependencies: dependencyMap.optional(), devDependencies: dependencyMap.optional(),
  optionalDependencies: dependencyMap.optional(), peerDependencies: dependencyMap.optional(),
  engines: dependencyMap.optional(),
});
const lockFile = z.looseObject({ lockfileVersion: z.literal(3), packages: z.looseObject({ '': lockRoot }) });

/**
 * #590: the historical locks the warm step adds beside the candidate lock. They come from the protected checkout, and
 * each must already be an approved input pin before anything goes online.
 */
export function replayWarmLocks(protectedRoot: string, npmLocks: readonly string[], scratch: string,
  parse: HostParser = hostParser): Map<string, Buffer> {
  const locks = new Map<string, Buffer>();
  for (const { fixture, lock } of replayLocks(protectedRoot, scratch, parse)) {
    const digest = createHash('sha256').update(lock).digest('hex');
    if (!npmLocks.includes(digest)) throw new Error(`${fixture} package-lock.json has no approved input pin`);
    locks.set(digest, lock);
  }
  return locks;
}

/**
 * The manifest `npm ci` needs beside an approved lock, derived from the lock's root package only. Online cache
 * preparation then depends on hash-pinned bytes alone, and a new manifest/lock pair warms while the protected
 * package.json is still the old one. A root field npm could act on beyond these (workspaces, overrides…) is refused.
 */
export function lockManifest(lock: Buffer): string {
  const root = lockFile.parse(JSON.parse(lock.toString('utf8'))).packages[''];
  return JSON.stringify(root, null, 2) + '\n';
}
