import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import { offlineGitEnv, readJson, sha, unique, v1Repository } from './inputs.ts';

export const v1Baseline = '0072f727f6265d308c0bf15241d637fa787469d3';
const planBase = '8b1f01f07d6a492be71cbdb4ca95da319ee046c0';
export const historyPath = 'inputs/v1-first-parent.json';

const hexDigest = z.string().regex(/^[a-f0-9]{64}$/);
const timestamp = z.string().regex(/^-?\d+ [+-]\d{4}$/);
export const v1Issue = z.templateLiteral([v1Repository, '#', z.string().regex(/^[1-9]\d*$/)]);
const commitSchema = z.strictObject({
  sha,
  parents: z.array(sha).min(1),
  tree: sha,
  author_timestamp: timestamp,
  committer_timestamp: timestamp,
  issue: v1Issue.nullable(),
  object_base64: z.base64(),
});
const historySchema = z.strictObject({
  plan_base: z.literal(planBase),
  baseline: z.literal(v1Baseline),
  watermark: sha,
  range_sha256: hexDigest,
  commits: z.array(commitSchema),
});

type Commit = z.infer<typeof commitSchema>;
type History = z.infer<typeof historySchema>;

function readGitBytes(root: string, ...args: string[]): Buffer {
  return execFileSync('git', ['--no-replace-objects', '-c', 'protocol.allow=never', '-C', root, ...args], {
    env: offlineGitEnv, maxBuffer: 8 * 1024 * 1024,
  });
}

export function readV1Git(root: string, ...args: string[]): string {
  return readGitBytes(root, ...args).toString('utf8');
}

function commitFromObject(revision: string, bytes: Buffer): Commit {
  const oid = createHash('sha1').update(`commit ${bytes.length}\0`).update(bytes).digest('hex');
  if (oid !== revision) throw new Error(`V1 Git commit object SHA disagrees at ${revision}`);

  // Hash the original bytes above. Decode only the headers and subject used for metadata.
  const separator = bytes.indexOf('\n\n');
  if (separator === -1) throw new Error(`Missing V1 commit headers or message at ${revision}`);
  const headers = bytes.subarray(0, separator).toString('utf8');
  const subject = bytes.subarray(separator + 2).toString('utf8').split('\n', 1)[0] ?? '';
  const issueNumber = /\(#([1-9]\d*)\)$/.exec(subject)?.[1] ??
    /^Merge pull request #([1-9]\d*)\b/.exec(subject)?.[1];
  return commitSchema.parse({
    sha: revision,
    parents: [...headers.matchAll(/^parent ([a-f0-9]{40})$/gm)].map((match) => match[1]),
    tree: /^tree ([a-f0-9]{40})$/m.exec(headers)?.[1],
    author_timestamp: /^author .* (-?\d+ [+-]\d{4})$/m.exec(headers)?.[1],
    committer_timestamp: /^committer .* (-?\d+ [+-]\d{4})$/m.exec(headers)?.[1],
    issue: issueNumber ? `${v1Repository}#${issueNumber}` : null,
    object_base64: bytes.toString('base64'),
  });
}

function rangeDigest(commits: Commit[]): string {
  const hash = createHash('sha256');
  for (const commit of commits) {
    hash.update(`${commit.sha} ${commit.parents.join(' ')} ${commit.tree}\n`);
  }
  return hash.digest('hex');
}

export function readV1History(docs: string, watermark: string): History {
  const history = readJson(join(docs, historyPath), historySchema);
  if (history.watermark !== watermark || history.commits.at(-1)?.sha !== watermark) {
    throw new Error('V1 commit snapshot and register must end at the same watermark');
  }
  return history;
}

export function verifyV1History(history: History): void {
  const baselineIndex = history.commits.findIndex((commit) => commit.sha === v1Baseline);
  if (baselineIndex === -1) throw new Error('Incomplete A1 V1 commit history');
  unique(history.commits.map((commit) => commit.sha), 'Pinned V1 commits');
  let parent: string = planBase;
  for (const commit of history.commits) {
    if (commit.parents[0] !== parent || commit.sha === planBase) {
      throw new Error(`Incomplete first-parent V1 history at ${commit.sha}`);
    }
    const actual = commitFromObject(commit.sha, Buffer.from(commit.object_base64, 'base64'));
    if (!isDeepStrictEqual(commit, actual)) {
      throw new Error(`V1 Git commit object metadata disagrees at ${commit.sha}`);
    }
    parent = commit.sha;
  }
  if (parent !== history.watermark) throw new Error('Incomplete first-parent V1 history through the watermark');
  if (rangeDigest(history.commits.slice(baselineIndex + 1)) !== history.range_sha256) {
    throw new Error('V1 first-parent range digest disagrees');
  }
}

function gitRange(root: string, base: string, tip: string): Commit[] {
  const output = readV1Git(root, 'rev-list', '--first-parent', '--parents', '--exclude-first-parent-only',
    '--reverse', `${base}..${tip}`).trim();
  return output ? output.split('\n').map((line) => {
    const [revision, ...parents] = line.split(' ');
    const oid = sha.parse(revision);
    const commit = commitFromObject(oid, readGitBytes(root, 'cat-file', 'commit', oid));
    if (!isDeepStrictEqual(parents, commit.parents)) {
      throw new Error(`V1 rev-list parents differ from the Git commit object at ${oid}`);
    }
    return commit;
  }) : [];
}

function verifyV1Origin(root: string): void {
  const expected = `V1 origin must resolve to github.com/${v1Repository} over HTTPS or SSH.`;
  let origin: string;
  try {
    origin = readV1Git(root, 'remote', 'get-url', 'origin').replace(/\n$/, '');
  } catch (error) {
    throw new Error(expected, { cause: error });
  }
  const path = /^(?:https:\/\/github\.com(?::443)?\/|ssh:\/\/(?:git@)?github\.com(?::22)?\/|(?:git@)?github\.com:)(.+)$/i.exec(origin)?.[1];
  if (path?.replace(/\/$/, '').replace(/\.git$/i, '').toLowerCase() !== v1Repository.toLowerCase()) throw new Error(expected);
}

export function v1HistoryFromGit(root: string, revision: string): { history: History; incoming: string[] } {
  verifyV1Origin(root);
  const ref = 'refs/remotes/origin/master';
  let master: string;
  try {
    master = readV1Git(root, 'show-ref', '--verify', '--hash', ref).trim();
  } catch (error) {
    throw new Error(`V1 source requires a local ${ref} reference.`, { cause: error });
  }
  const watermark = sha.parse(readV1Git(root, 'rev-parse', '--verify', '--end-of-options', `${revision}^{commit}`).trim());
  const firstParents = readV1Git(root, 'rev-list', '--first-parent', master).trim().split('\n');
  if (!firstParents.includes(v1Baseline)) throw new Error(`V1 baseline ${v1Baseline} is outside the first-parent chain of ${ref}.`);
  const index = firstParents.indexOf(watermark);
  if (index === -1) throw new Error(`V1 watermark ${watermark} is outside the first-parent chain of ${ref}.`);
  const seed = gitRange(root, planBase, v1Baseline);
  const range = gitRange(root, v1Baseline, watermark);
  const history: History = {
    plan_base: planBase,
    baseline: v1Baseline,
    watermark,
    range_sha256: rangeDigest(range),
    commits: [...seed, ...range],
  };
  verifyV1History(history);
  return { history, incoming: firstParents.slice(0, index).reverse() };
}

export function compareV1HistoryWithGit(root: string, snapshot: History): string[] {
  const { history: actual, incoming } = v1HistoryFromGit(root, snapshot.watermark);
  for (let index = 0; index < Math.max(actual.commits.length, snapshot.commits.length); index++) {
    const expected = actual.commits[index];
    const recorded = snapshot.commits[index];
    if (!isDeepStrictEqual(expected, recorded)) {
      throw new Error(`V1 commit snapshot differs from Git at entry ${index + 1} (Git ${expected?.sha ?? 'missing'}, snapshot ${recorded?.sha ?? 'missing'})`);
    }
  }
  if (actual.range_sha256 !== snapshot.range_sha256) throw new Error('V1 commit snapshot range digest differs from Git');
  return incoming;
}
