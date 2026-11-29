import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { z } from 'zod';
import { readDeltaRegister } from './check-parity.ts';
import { compareSets, issueId, nonblank, readJson, runCheck, sha, unique, v1Repository } from './inputs.ts';
import { compareV1HistoryWithGit, readV1Git, readV1History, v1Baseline } from './v1-history.ts';

const g1Start = '9faf52cbc2ea5dc9e1dcf24a2e141eed88f2b469';
const g1Watermark = '93e33d7e46cfb444adac8e53ec07478545569146';
const issueNumber = z.int().positive();
const pathChange = z.strictObject({ status: z.enum(['A', 'D', 'M', 'T']), path: nonblank });
const vectorStatus = z.enum(['OPEN', 'BLOCKED']);
const packetSchema = z.strictObject({
  inspected_revision: sha,
  v1_watermark: z.literal(g1Watermark),
  v1_tree: sha,
  cutoff: z.iso.datetime({ precision: 0 }),
  tracked_files: z.int().positive(),
  a1_baseline: z.literal(v1Baseline),
  g1_delta_start: z.literal(g1Start),
  issue_snapshot: z.strictObject({
    source: z.literal('G1 parity brief, historical GitHub cutoff query summary'),
    query: z.url(),
    reported_total: z.literal(81),
    reported_closed: z.int().nonnegative(),
    reported_open: z.int().nonnegative(),
    open_at_cutoff: z.array(issueNumber),
    still_open: z.array(issueNumber),
    closed_since_a1: z.array(issueNumber),
    newly_open: z.array(z.strictObject({
      v1_issue: issueNumber,
      v2_issue: issueId.nullable(),
      disposition: nonblank,
    })),
  }),
  paths_from_a1: z.array(pathChange),
  paths_from_g1_start: z.array(pathChange),
  vectors: z.array(z.strictObject({
    v1_commit: sha,
    v1_pr: z.string().regex(/^#[1-9]\d*$/),
    parity_id: nonblank,
    v2_issue: issueId,
    caller: nonblank,
    caller_verified: z.boolean(),
    register_status: vectorStatus,
    disposition: vectorStatus,
    blocker: nonblank,
    // The register has no applicable runtime receipts for this inspected revision.
    receipt: z.null(),
    receipt_revision: z.null(),
  })),
});

type Packet = z.infer<typeof packetSchema>;

function verifyPaths(root: string, base: string, expected: Packet['paths_from_a1'], label: string): void {
  const entries = readV1Git(root, 'diff', '--name-status', '--no-renames', '-z', base, g1Watermark)
    .split('\0').slice(0, -1);
  const actual = [];
  for (let index = 0; index < entries.length; index += 2) {
    actual.push(`${entries[index]}\t${entries[index + 1]}`);
  }
  unique(expected.map(({ path }) => path), label);
  compareSets(actual, expected.map(({ status, path }) => `${status}\t${path}`), label);
}

function verifyIssues(docs: string, cutoff: string, snapshot: Packet['issue_snapshot']): void {
  const query = new URL(`https://github.com/${v1Repository}/issues`);
  query.searchParams.set('q', `is:issue created:<=${cutoff}`);
  const source = new URL(snapshot.query);
  if (source.origin + source.pathname !== query.origin + query.pathname ||
      source.searchParams.get('q') !== query.searchParams.get('q')) {
    throw new Error('V1 issue source query disagrees with the cutoff');
  }
  const archived = readFileSync(join(docs, 'inputs/v1-all-issues.txt'), 'utf8');
  const baselineOpen = [...archived.matchAll(/^(\d+) OPEN /gm)].map((match) => Number(match[1]));
  // These are the issue ID changes recorded in the G1 brief's cutoff query summary.
  const closed = [110, 120, 131, 138, 154, 160, 161, 164];
  const newlyOpen = [222, 227, 240, 241, 242, 244];
  const stillOpen = baselineOpen.filter((number) => !closed.includes(number));
  const cutoffOpen = [...stillOpen, ...newlyOpen];
  const groups = [
    { label: 'V1 issues closed since A1', actual: snapshot.closed_since_a1, expected: closed },
    { label: 'V1 issues newly open', actual: snapshot.newly_open.map(({ v1_issue }) => v1_issue), expected: newlyOpen },
    { label: 'V1 issues still open', actual: snapshot.still_open, expected: stillOpen },
    { label: 'V1 issues open at cutoff', actual: snapshot.open_at_cutoff, expected: cutoffOpen },
  ];
  for (const { label, actual, expected } of groups) {
    unique(actual, label);
    compareSets(actual, expected, label);
  }
  if (snapshot.reported_open !== cutoffOpen.length ||
      snapshot.reported_closed + snapshot.reported_open !== snapshot.reported_total) {
    throw new Error('V1 issue counts disagree with the cutoff summary');
  }
}

function verifyVectors(root: string, markdown: string, vectors: Packet['vectors']): void {
  const commits = readV1Git(root, 'rev-list', '--first-parent', `${g1Start}..${g1Watermark}`).trim().split('\n');
  unique(vectors.map(({ v1_commit }) => v1_commit), 'G1 vector commits');
  compareSets(commits, vectors.map(({ v1_commit }) => v1_commit), 'G1 vector commits');
  const rows = markdown.split('\n').filter((line) => line.startsWith(`| ${v1Repository}#`));
  for (const vector of vectors) {
    const row = rows.find((line) => {
      const [pr, revision] = line.split(' | ', 1)[0]?.split(' · ') ?? [];
      const prefix = /^`([a-f0-9]{7,40})`$/.exec(revision ?? '')?.[1];
      return pr === `| ${v1Repository}${vector.v1_pr}` && prefix && vector.v1_commit.startsWith(prefix);
    });
    const [, , , owner, , parity, status] = row?.split(' | ') ?? [];
    if (owner !== vector.v2_issue || parity !== `\`${vector.parity_id}\`` ||
        !status?.startsWith(`${vector.register_status} — `) ||
        (vector.register_status === 'BLOCKED' && vector.disposition !== 'BLOCKED')) {
      throw new Error(`G1 vector mapping disagrees with the register for ${vector.v1_pr} (${vector.v1_commit})`);
    }
  }
}

function verifyG1(root: string, docs: string, markdown: string, path: string): void {
  const packet = readJson(path, packetSchema);
  const tree = readV1Git(root, 'rev-parse', `${g1Watermark}^{tree}`).trim();
  const cutoff = readV1Git(root, 'show', '-s', '--format=%ct', g1Watermark).trim();
  const trackedFiles = readV1Git(root, 'ls-tree', '-r', '--name-only', '-z', tree).split('\0').length - 1;
  if (packet.v1_tree !== tree || packet.tracked_files !== trackedFiles ||
      Date.parse(packet.cutoff) !== Number(cutoff) * 1000) {
    throw new Error('G1 watermark tree, tracked file count or cutoff differs from local Git');
  }
  verifyPaths(root, v1Baseline, packet.paths_from_a1, 'G1 paths from A1');
  verifyPaths(root, g1Start, packet.paths_from_g1_start, 'G1 paths from delta start');
  verifyIssues(docs, packet.cutoff, packet.issue_snapshot);
  verifyVectors(root, markdown, packet.vectors);
  console.log(JSON.stringify(packet, null, 2));
}

runCheck(() => {
  const args = process.argv.slice(2);
  const [path, mode, packet] = args;
  if (!path || !(args.length === 1 || (args.length === 3 && mode === '--verify-g1' && packet))) {
    throw new Error('Usage: npm run advise:v1-deltas -- <local-v1-clone> [--verify-g1 <packet>]');
  }
  const root = resolve(path);
  const docs = join(process.cwd(), 'docs');
  const { markdown, watermark } = readDeltaRegister(docs);
  const incoming = compareV1HistoryWithGit(root, readV1History(docs, watermark));
  if (packet) {
    verifyG1(root, docs, markdown, packet);
    return;
  }
  if (!incoming.length) {
    console.log(`No V1 commits beyond the watermark ${watermark} on local origin/master.`);
    return;
  }
  console.log(`Register these V1 commits beyond ${watermark} on local origin/master:`);
  for (const commit of incoming) {
    console.log(readV1Git(root, 'log', '-1', '--format=%H %s', commit).trim()
      .replace(/(?<![\w/-])#\d+\b/g, (issue) => v1Repository + issue));
  }
});
