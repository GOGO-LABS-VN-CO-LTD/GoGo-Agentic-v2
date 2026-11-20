import { randomUUID } from 'node:crypto';
import { chmod, mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { isAbsolute, join, resolve } from 'node:path';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { digest, id } from '../contracts/scope.ts';
import { commitId, EvidenceFailure } from '../context/collection.ts';
import type { Collected } from '../context/collection.ts';

const relativeFile = z.string().regex(/^[\w.-]+(?:\/[\w.-]+)*$/).max(240).refine(
  p => p.split('/').every(part => part !== '.' && part !== '..' && !part.startsWith('.')));
export const snapshotSpec = z.strictObject({
  repositoryId: id, commit: commitId,
  files: z.array(z.strictObject({ path: relativeFile, digest })).min(1).max(32),
}).refine(spec => new Set(spec.files.map(file => file.path)).size === spec.files.length);
export type SnapshotSpec = z.infer<typeof snapshotSpec>;
export type SnapshotTraversalMode = 0o700 | 0o711;

export async function exactPath(path: string) {
  if (!isAbsolute(path) || resolve(path) !== path || path.includes(',') || await realpath(path) !== path) {
    throw new Error('invalid_mount_path');
  }
  return path;
}

export function snapshotFiles(spec: SnapshotSpec, evidence: readonly Collected[]) {
  return spec.files.map(file => {
    const matches = evidence.filter(({ ref, provenance: { origin } }) => origin.kind === 'file'
      && origin.repositoryId === spec.repositoryId && origin.sourceRevision === spec.commit
      && origin.locator === file.path && ref.digest === file.digest);
    if (matches.length !== 1) throw new EvidenceFailure('missing_evidence');
    return { path: file.path, bytes: matches[0]!.bytes };
  });
}

export async function makeSnapshot(root: string, input: SnapshotSpec, evidence: readonly Collected[],
  signal: AbortSignal, traversalMode: SnapshotTraversalMode = 0o700) {
  const spec = snapshotSpec.parse(input);
  const files = snapshotFiles(spec, evidence);
  await exactPath(root);
  const prefix = traversalMode === 0o711 ? `node-${randomUUID()}-` : 'node-';
  const runDir = await mkdtemp(join(root, prefix));
  const tree = join(runDir, 'tree');
  try {
    await mkdir(tree);
    for (const [index, file] of files.entries()) {
      signal.throwIfAborted();
      if (sha256(file.bytes) !== spec.files[index]!.digest) throw new EvidenceFailure('artifact_digest_mismatch');
      const target = join(tree, file.path);
      await mkdir(resolve(target, '..'), { recursive: true, mode: 0o755 });
      await writeFile(target, file.bytes, { flag: 'wx', mode: 0o444 });
    }
    if (traversalMode === 0o711) {
      await chmod(runDir, traversalMode);
      await chmod(root, traversalMode);
    }
    // Docker mounts the private tree read-only. Its owner can remove it after release.
    return { runDir, tree, digest: canonicalDigest(spec), dispose: () => rm(runDir, { force: true, recursive: true }) };
  } catch (error) {
    await rm(runDir, { force: true, recursive: true });
    throw error;
  }
}
