import { isUtf8 } from 'node:buffer';
import { execFileSync } from 'node:child_process';
import { isAbsolute } from 'node:path';
import { classify } from '../ci-scope.ts';
import { distPath } from '../inputs.ts';
import { hash, policyPath, rosterDigest, schemaVersion, selectRoster, sha, target } from './contract.ts';
import type { Evaluation, Policy } from './contract.ts';
import { effectivePolicy, parsePolicyBlob } from './effective-policy.ts';
import { provenRetirements, retiredCaseRules } from './retired-cases.ts';
import type { RetiredCaseRule } from './retired-cases.ts';

type Entry = { mode: string; oid: string };
type Tree = Map<string, Entry>;
type Change = { path: string; before: Entry | undefined; after: Entry | undefined };
type ReadGit = (args: string[], input?: string) => Buffer;

const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const zeroOid = '0'.repeat(40);
const oidPattern = '[0-9a-f]{40}';
const rawHeader = new RegExp(`^:([0-7]{6}) ([0-7]{6}) (${oidPattern}) (${oidPattern}) ([ADMT])$`);
const treeHeader = new RegExp(`^([0-7]{6}) (blob|commit) (${oidPattern})\\t`);
const blobModes = new Set(['100644', '100755', '120000']);

function records(bytes: Buffer): string[] {
  const fields = decoder.decode(bytes).split('\0');
  if (fields.pop() !== '') throw new Error('Truncated Git output');
  return fields;
}

export function parseTree(bytes: Buffer): Tree {
  const tree: Tree = new Map();
  for (const record of records(bytes)) {
    const header = treeHeader.exec(record);
    if (!header) throw new Error('Invalid Git tree entry');
    const [prefix, mode, type, oid] = header;
    const path = record.slice(prefix.length);
    if (!mode || !oid || oid === zeroOid || path.split('/').some(part => !part || part === '.' || part === '..') ||
        tree.has(path) || !(type === 'blob' ? blobModes.has(mode) : mode === '160000')) {
      throw new Error('Invalid Git tree entry');
    }
    tree.set(path, { mode, oid });
  }
  return tree;
}

function sameEntry(a: Entry | undefined, b: Entry | undefined): boolean {
  return a?.mode === b?.mode && a?.oid === b?.oid;
}

function matchSide(entry: Entry | undefined, mode: string, oid: string): boolean {
  return mode === (entry?.mode ?? '000000') && oid === (entry?.oid ?? zeroOid);
}

function entryType(entry: Entry): string {
  return entry.mode.slice(0, 3);
}

// Cross-check the entire raw delta against both recursive trees. A short diff
// that ends at a valid NUL record is still incomplete if any tree delta is absent.
export function verifiedChanges(bytes: Buffer, base: Tree, head: Tree): Change[] {
  const fields = records(bytes);
  const paths = new Set([...base.keys(), ...head.keys()]);
  const changes = new Map<string, Change>();
  for (const path of paths) {
    const before = base.get(path);
    const after = head.get(path);
    if (!sameEntry(before, after)) changes.set(path, { path, before, after });
  }

  const result: Change[] = [];
  for (let index = 0; index < fields.length; index += 2) {
    const path = fields[index + 1];
    const [, oldMode, newMode, oldOid, newOid, status] = rawHeader.exec(fields[index] ?? '') ?? [];
    const change = path === undefined ? undefined : changes.get(path);
    if (!change || oldMode === undefined || newMode === undefined || oldOid === undefined || newOid === undefined) {
      throw new Error('Unexpected raw Git diff entry');
    }
    const { before, after } = change;
    const expected = !before ? 'A' : !after ? 'D' : entryType(before) === entryType(after) ? 'M' : 'T';
    if (status !== expected || !matchSide(before, oldMode, oldOid) || !matchSide(after, newMode, newOid)) {
      throw new Error('Raw Git diff entry disagrees with Git trees');
    }
    changes.delete(change.path);
    result.push(change);
  }

  if (changes.size !== 0) throw new Error('Raw Git diff is incomplete');
  return result;
}

function changesBetween(git: ReadGit, base: string, head: string, baseTree: Tree, headTree: Tree): Change[] {
  const diff = git(['diff-tree', '-r', '--raw', '--no-commit-id', '--no-abbrev', '-z', '--no-renames',
    '--no-ext-diff', '--no-textconv', '--no-relative', '--ignore-submodules=none', base, head, '--']);
  return verifiedChanges(diff, baseTree, headTree);
}

function isPolicyPath(path: string): boolean {
  // Protect every test oracle, including the fixtures imported by the Temporal Brain shard.
  return /^(?:\.github|deploy|tools|docs\/(?:inputs|parity)|test|src\/launcher)\//.test(path) ||
    path === 'src/temporal/topology.ts' ||
    /(?:^|\/)\.(?:gitattributes|gitmodules|npmrc)$/.test(path) ||
    /^(?:docs\/)?CODEOWNERS$/.test(path) ||
    /^docs\/(?:ac-register\.(?:json|md)|v1-delta-register\.md)$/.test(path) ||
    /^(?:package(?:-lock)?\.json|\.nvmrc|\.dockerignore|eslint\.config\.ts)$/.test(path) ||
    /(?:^|\/)(?:tsconfig[^/]*\.json|Dockerfile(?:\.[^/]+)?|[^/]+\.Dockerfile(?:\.dockerignore)?)$/i.test(path);
}

function policyEntries(tree: Tree): [string, Entry][] {
  return [...tree].filter(([path]) => isPolicyPath(path)).sort(([a], [b]) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
}

function policyDigest(entries: [string, Entry][]): string {
  // The policy file, gate parameters and action/image pins are bound by blob OID.
  return hash(JSON.stringify([schemaVersion, entries.map(([path, entry]) => [path, entry.mode, entry.oid])]));
}

/** Active policy digest of one commit in a (possibly shallow) trusted checkout, for the invalidator. */
export function policyDigestAt(directory: string, commit: string): string {
  if (!isAbsolute(directory)) throw new Error('Expected an absolute path to the trusted Git repository');
  const tree = parseTree(execFileSync('git', ['ls-tree', '-r', '-z', '--full-tree', sha.parse(commit)],
    { cwd: directory, env: gitEnv, maxBuffer, stdio: ['ignore', 'pipe', 'pipe'] }));
  return policyDigest(policyEntries(tree));
}

function plainMarkdown(bytes: Buffer): boolean {
  return isUtf8(bytes) && !bytes.includes(0) && !/^\uFEFF?#!/.test(bytes.toString('utf8'));
}

function allPlainMarkdown(changes: Change[], git: ReadGit, allowFileSetChanges = false): boolean {
  const oids = new Set<string>();
  for (const { before, after } of changes) {
    if (!allowFileSetChanges && (!before || !after)) return false;
    for (const entry of [before, after]) {
      if (!entry) continue;
      if (entry.mode !== '100644') return false;
      oids.add(entry.oid);
    }
  }
  if (oids.size === 0) return true;
  const response = git(['cat-file', '--batch'], [...oids].join('\n') + '\n');
  let offset = 0;
  let plain = true;
  for (const oid of oids) {
    const newline = response.indexOf(10, offset);
    if (newline < 0) throw new Error('Truncated Markdown blob header');
    const header = response.toString('ascii', offset, newline);
    const size = /^(?:[0-9a-f]{40}) blob ([0-9]+)$/.exec(header)?.[1];
    const start = newline + 1;
    const end = start + Number(size);
    if (!header.startsWith(oid) || !Number.isSafeInteger(end) || response[end] !== 10) {
      throw new Error('Missing or truncated Markdown blob');
    }
    plain = plainMarkdown(response.subarray(start, end)) && plain;
    offset = end + 1;
  }
  if (offset !== response.length) throw new Error('Unexpected Markdown blob output');
  return plain;
}

const maxBuffer = 64 * 1024 * 1024;
const gitEnv = {
  ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_NO_REPLACE_OBJECTS: '1', GIT_TERMINAL_PROMPT: '0',
};
export const proofHistoryLimit = 128;

function proofHistory(git: ReadGit, before: string, tip: string): string[][] | null {
  if (before === tip) return [];
  git(['merge-base', '--is-ancestor', before, tip]);
  const commits = git(['rev-list', '--parents', `--max-count=${proofHistoryLimit + 1}`, `${before}..${tip}`])
    .toString().trimEnd().split('\n').map(line => line.split(' ').map(value => sha.parse(value)));
  // A shallow boundary above the common ancestor has no visible parents.
  return commits.length > proofHistoryLimit || commits.some(([, parent]) => !parent) ? null : commits;
}

/** The caller resolves the protected target tip and trusted control revision before inspecting Git objects. */
export function inspect(
  directory: string, targetName: unknown, base: unknown, candidate: unknown, control: unknown,
  boundedPushHistory = false, retirementRules: readonly RetiredCaseRule[] = retiredCaseRules,
): { evaluation: Evaluation; policy: Policy; changedPaths: string[]; policyPaths: string[] } {
  if (!isAbsolute(directory)) throw new Error('Expected an absolute path to the trusted Git repository');
  const baseSha = sha.parse(base);
  const candidateSha = sha.parse(candidate);
  const policySha = sha.parse(control);
  const protectedTarget = target.parse(targetName);

  const git = (args: string[], input?: string) =>
    execFileSync('git', args, { cwd: directory, env: gitEnv, maxBuffer, input, stdio: ['pipe', 'pipe', 'pipe'] });

  const shallow = git(['rev-parse', '--is-shallow-repository']).toString() !== 'false\n';
  if (shallow && !boundedPushHistory) {
    throw new Error('A shallow Git repository cannot prove a unique merge base');
  }
  for (const commit of new Set([baseSha, candidateSha, policySha])) {
    if (git(['cat-file', '-t', commit]).toString() !== 'commit\n') throw new Error('Expected a Git commit object');
  }
  const mergeBases = git(['merge-base', '--all', baseSha, candidateSha]).toString().trimEnd().split('\n');
  if (mergeBases.length !== 1) throw new Error('Expected a unique merge base');
  const mergeBaseSha = sha.parse(mergeBases[0]);
  if (shallow && (!proofHistory(git, mergeBaseSha, baseSha) || !proofHistory(git, mergeBaseSha, candidateSha))) {
    throw new Error('Proof history exceeds the limit or is incomplete');
  }
  const trees = new Map<string, Tree>();
  for (const commit of new Set([mergeBaseSha, baseSha, candidateSha, policySha])) {
    trees.set(commit, parseTree(git(['ls-tree', '-r', '-z', '--full-tree', commit])));
  }
  const treeFor = (commit: string) => {
    const tree = trees.get(commit);
    if (!tree) throw new Error('Missing resolved Git tree');
    return tree;
  };
  const changes = changesBetween(git, mergeBaseSha, candidateSha, treeFor(mergeBaseSha), treeFor(candidateSha));
  const activeEntries = policyEntries(treeFor(policySha));
  const targetEntries = policyEntries(treeFor(baseSha));
  const proposedEntries = policyEntries(treeFor(candidateSha));

  const blobs = new Set<string>();
  for (const { before, after } of changes) {
    for (const entry of [before, after]) {
      if (entry && blobModes.has(entry.mode)) blobs.add(entry.oid);
    }
  }
  for (const [, entry] of [...activeEntries, ...targetEntries, ...proposedEntries]) {
    if (blobModes.has(entry.mode)) blobs.add(entry.oid);
  }
  if (blobs.size > 0) {
    const expected = [...blobs].map(oid => `${oid} blob\n`).join('');
    const checked = git(['cat-file', '--batch-check=%(objectname) %(objecttype)'], [...blobs].join('\n') + '\n');
    if (checked.toString() !== expected) throw new Error('Missing or invalid diff/policy blob');
  }

  const readPolicy = (entry: Entry | undefined) => {
    if (entry?.mode !== '100644') throw new Error('Admission policy must be a regular Git blob');
    return parsePolicyBlob(git(['cat-file', 'blob', entry.oid]));
  };
  const activeEntry = treeFor(policySha).get(policyPath);
  const activePolicy = readPolicy(activeEntry);
  const policyEdit = changes.find(change => change.path === policyPath);
  const retired = () => provenRetirements({
    control: treeFor(policySha), base: treeFor(baseSha), mergeBase: treeFor(mergeBaseSha), candidate: treeFor(candidateSha),
  }, oid => git(['cat-file', 'blob', oid]), retirementRules);
  const policy = policyEdit ? effectivePolicy(activePolicy, readPolicy(policyEdit.after), retired()) : activePolicy;
  const changedPaths = changes.map(change => change.path);
  const classified = classify(changedPaths, () => true);
  const scope = classified.integration ? 'full' : classified.v2 || !allPlainMarkdown(changes, git) ? 'v2' : 'none';
  const policyPaths = changedPaths.filter(isPolicyPath);
  const activeDigest = policyDigest(activeEntries);
  const targetDigest = policyDigest(targetEntries);
  const proposedDigest = policyDigest(proposedEntries);
  const policyChanged = policyPaths.length > 0 || proposedDigest !== targetDigest;
  const evaluation: Evaluation = {
    target: protectedTarget, baseSha, mergeBaseSha, candidateSha, policySha, policyVersion: policy.version,
    policyDigest: activeDigest, targetDigest, proposedDigest, policyChanged, scope,
    rosterDigest: rosterDigest(selectRoster(policy, scope)),
  };
  return { evaluation, policy, changedPaths, policyPaths };
}

// These documentation files are read by the offline v2 slot.
const proofDocuments = new Set([
  'docs/adr/0006-brain-dispatch-transport.md', 'docs/g5-host-runbook.md',
  'docs/g5-mac-mini-checklist.md', 'docs/planning-benchmark.md',
]);

/** Prove every commit since the signed base left the PR paths and evaluation inputs unchanged. */
export function unchangedProofInputs(
  directory: string, original: Evaluation, base: string, develop: string, fromMergeBase = false,
): boolean {
  const { evaluation, changedPaths } = inspect(
    directory, original.target, original.baseSha, original.candidateSha, original.policySha, fromMergeBase,
  );
  if (Object.entries(evaluation).some(([key, value]) => original[key as keyof Evaluation] !== value)) return false;

  const git = (args: string[], input?: string) =>
    execFileSync('git', args, { cwd: directory, env: gitEnv, maxBuffer, input, stdio: ['pipe', 'pipe', 'pipe'] });
  if (git(['merge-base', '--all', base, original.candidateSha]).toString() !== `${original.mergeBaseSha}\n`) return false;
  const prPaths = new Set(changedPaths);
  const trees = new Map<string, Tree>();
  const tree = (commit: string) => {
    const cached = trees.get(commit);
    if (cached) return cached;
    const entries = parseTree(git(['ls-tree', '-r', '-z', '--full-tree', commit]));
    trees.set(commit, entries);
    return entries;
  };
  const checkedEdges = new Set<string>();
  const ranges = [[original.baseSha, base], [original.policySha, develop]] as const;
  if (fromMergeBase && !proofHistory(git, original.mergeBaseSha, original.candidateSha)) return false;
  for (const [before, tip] of fromMergeBase ? [...ranges, [original.mergeBaseSha, base] as const] : ranges) {
    const commits = proofHistory(git, before, tip);
    if (!commits) return false;
    for (const [commit, parent] of commits) {
      // Walk all reachable commits, including merged branches. Compare a merge to its first
      // parent so changes already on the protected branch do not count as new merge inputs.
      if (!commit || !parent) return false;
      const edge = `${parent}..${commit}`;
      if (checkedEdges.has(edge)) continue;
      const changes = changesBetween(git, parent, commit, tree(parent), tree(commit));
      if (changes.some(({ path }) => prPaths.has(path) || isPolicyPath(path))) return false;
      // An empty roster has no slot inputs beyond the signed evaluation.
      if (original.scope !== 'none' && (changes.some(({ path }) => proofDocuments.has(path) || distPath.test(path) ||
          path.endsWith('/.md') || !/^(?:(?:docs|dev)\/.+|[^/.][^/]*)\.md$/.test(path)) || !allPlainMarkdown(changes, git, true))) return false;
      checkedEdges.add(edge);
    }
  }
  return true;
}
