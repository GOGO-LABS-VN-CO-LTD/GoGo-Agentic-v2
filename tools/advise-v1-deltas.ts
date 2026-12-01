import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import { readDeltaRegister } from './check-parity.ts';
import { compareSets, issueId, nonblank, readJson, runCheck, sha, unique, v1Repository } from './inputs.ts';
import { compareV1HistoryWithGit, readV1Git, readV1History, v1Baseline } from './v1-history.ts';

const g1Start = '9faf52cbc2ea5dc9e1dcf24a2e141eed88f2b469';
const g1Watermark = '93e33d7e46cfb444adac8e53ec07478545569146';
const issueNumber = z.int().positive();
const pullRequestId = z.string().regex(/^#[1-9]\d*$/);
// Items explicitly marked open in GoGo-Agentic#241 as of the cutoff.
const retrospectiveItems = [
  {
    v1_issue: 222, v2_issue: '#20', v1_pr: '#226',
    replay: 'Expire AWS during a local check. Let the check finish and pause AWS-dependent steps. Restore AWS and resume the verified PR-update checkpoint once without Owner intervention or quarantine solely for expiry.',
  },
  {
    v1_issue: 227, v2_issue: '#20', v1_pr: '#230',
    replay: 'Fail CI on the published Goal head. Verify a reviewed fix for a diff-related failure, one rerun for a flaky job with a green matching base job, and an Owner question for a contract decision or the same failure twice.',
  },
  {
    v1_issue: 240, v2_issue: '#19', v1_pr: null,
    replay: 'Run trusted preflight under high load with timeout-only failures. Record host load and classify check_load_timeout. Retry when load drops within the configured limit and notify the Owner if exhausted. With a real assertion failure, keep the ordinary check failure path.',
  },
];
const issueQueryResult = z.strictObject({ query: nonblank, issue_numbers: z.array(issueNumber) });
const githubIssueSnapshotSchema = z.strictObject({
  repository: z.literal(v1Repository),
  cutoff: z.iso.datetime({ precision: 0 }),
  captured_at: z.iso.datetime({ precision: 0 }),
  queries: z.strictObject({
    all: issueQueryResult,
    open: issueQueryResult,
    closed_by_cutoff: issueQueryResult,
    closed_after_cutoff: issueQueryResult,
    open_updated_after_cutoff: issueQueryResult,
  }),
});
const parityIssueRows = z.object({ rows: z.array(z.object({
  source: nonblank,
  source_kind: z.enum(['tracked', 'open_v1_issue']),
  accountable_v2_issue: issueId,
})) });
const v2IssueSnapshot = z.object({ number: issueNumber, title: nonblank });
const pathChange = z.strictObject({ status: z.enum(['A', 'D', 'M', 'T']), path: nonblank });
const vectorStatus = z.enum(['OPEN', 'BLOCKED']);
const receiptSchema = z.strictObject({
  caller: nonblank,
  test_file: nonblank,
  test_name: nonblank,
  run_id: z.string().regex(/^[1-9]\d*$/),
  job_id: z.string().regex(/^[1-9]\d*$/),
  job_url: z.url(),
  tap: z.record(z.string().regex(/^[1-9]\d*$/), nonblank),
});

// Reviewed against the archived R0 job log. Pin the evidence independently of the input packet.
const contendedStopRun = {
  v1_commit: '3b48ef88245066f497bedf0b9741a14e31fbc78b',
  v1_pr: '#229',
  parity_id: 'V1/#164/01',
  revision: 'af76f57e5d529234f3240363628fb1ce8c269002',
  receipt: {
    caller: 'ProcessLifecycle.start/stop',
    test_file: 'test/integration/execution-stop.test.ts',
    test_name: 'VerifiedStopUnder20ContendedRuns',
    run_id: '45046434922',
    job_id: '137282028401',
    job_url: 'https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/45046434922/job/137282028401',
    tap: {
      262: 'ok 1 - VerifiedStopUnder20ContendedRuns',
      339: '# g5-stop phases ms {"setup":3674,"contended20":29290,"negativeControl":6176,"foreignIdentity":2480,"restart":3017,"maintenance":684,"cancelWindow":72,"heartbeat":7217,"deployUsage":445,"gateSession":984,"publicEntry":5769} total 66727',
      343: '# pass 13',
      344: '# fail 0',
      346: '# skipped 0',
    },
  },
};

const packetSchema = z.strictObject({
  inspected_revision: sha,
  v1_watermark: z.literal(g1Watermark),
  v1_tree: sha,
  cutoff: z.iso.datetime({ precision: 0 }),
  tracked_files: z.int().positive(),
  a1_baseline: z.literal(v1Baseline),
  g1_delta_start: z.literal(g1Start),
  issue_snapshot: z.strictObject({
    source: z.literal('GitHub issue search results in github-issues-at-cutoff.json'),
    query: z.url(),
    reported_total: z.int().nonnegative(),
    reported_closed: z.int().nonnegative(),
    reported_open: z.int().nonnegative(),
    open_at_cutoff: z.array(issueNumber),
    still_open: z.array(issueNumber),
    closed_since_a1: z.array(issueNumber),
    newly_open: z.array(z.strictObject({
      v1_issue: issueNumber,
      v2_issue: issueId.nullable(),
      disposition: z.string().trim(),
      crosswalk: z.array(z.strictObject({
        v1_issue: issueNumber,
        v2_issue: issueId,
        v1_pr: pullRequestId.nullable(),
        replay: nonblank,
      })).optional(),
    })),
  }),
  paths_from_a1: z.array(pathChange),
  paths_from_g1_start: z.array(pathChange),
  vectors: z.array(z.strictObject({
    v1_commit: sha,
    v1_pr: pullRequestId,
    parity_id: nonblank,
    v2_issue: issueId,
    caller: nonblank,
    caller_verified: z.boolean(),
    register_status: vectorStatus,
    disposition: vectorStatus,
    blocker: nonblank,
    receipt: receiptSchema.nullable(),
    receipt_revision: sha.nullable(),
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
  const github = readJson(join(docs, 'evidence/g1-2/github-issues-at-cutoff.json'), githubIssueSnapshotSchema);
  if (github.cutoff !== cutoff || github.captured_at < cutoff) {
    throw new Error('GitHub issue snapshot cutoff disagrees with G1 watermark');
  }
  const base = `repo:${v1Repository} is:issue created:<=${cutoff}`;
  const qualifiers = {
    all: '',
    open: ' is:open',
    closed_by_cutoff: ` is:closed closed:<=${cutoff}`,
    closed_after_cutoff: ` is:closed closed:>${cutoff}`,
    open_updated_after_cutoff: ` is:open updated:>${cutoff}`,
  } satisfies Record<keyof typeof github.queries, string>;
  for (const key of Object.keys(qualifiers) as (keyof typeof qualifiers)[]) {
    const result = github.queries[key];
    if (result.query !== base + qualifiers[key]) throw new Error(`Unexpected GitHub issue query: ${key}`);
    unique(result.issue_numbers, `GitHub issue query ${key}`);
  }
  if (github.queries.closed_after_cutoff.issue_numbers.length || github.queries.open_updated_after_cutoff.issue_numbers.length) {
    throw new Error('GitHub issue snapshot requires timeline reconciliation for changes after the cutoff');
  }
  const all = github.queries.all.issue_numbers;
  const cutoffOpen = github.queries.open.issue_numbers;
  const cutoffClosed = github.queries.closed_by_cutoff.issue_numbers;
  const partition = [...cutoffOpen, ...cutoffClosed];
  unique(partition, 'GitHub open and closed issue partition');
  compareSets(partition, all, 'GitHub issues at cutoff');

  const archived = readFileSync(join(docs, 'inputs/v1-all-issues.txt'), 'utf8');
  const baselineOpen = new Set([...archived.matchAll(/^(\d+) OPEN /gm)].map((match) => Number(match[1])));
  const closed = cutoffClosed.filter((number) => baselineOpen.has(number));
  const stillOpen = cutoffOpen.filter((number) => baselineOpen.has(number));
  const newlyOpen = cutoffOpen.filter((number) => !baselineOpen.has(number));
  compareSets([...closed, ...stillOpen], baselineOpen, 'A1 open issues in GitHub snapshot');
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
  if (snapshot.reported_open !== cutoffOpen.length || snapshot.reported_closed !== cutoffClosed.length ||
      snapshot.reported_total !== all.length) {
    throw new Error('V1 issue counts disagree with the GitHub snapshot');
  }

  const inheritedSources = new Set(stillOpen.map((number) => `${v1Repository}#${number}`));
  const { rows } = readJson(join(docs, 'parity/v1-parity-inventory.json'), parityIssueRows);
  const inherited = rows.filter((row) => row.source_kind === 'open_v1_issue' && inheritedSources.has(row.source));
  const sources = inherited.map(({ source }) => source);
  unique(sources, 'Inherited V1 issue mappings');
  compareSets(sources, inheritedSources, 'Inherited V1 issue mappings');
  for (const { source, accountable_v2_issue } of inherited) {
    verifyV2Issue(docs, source, accountable_v2_issue);
  }
  for (const { v1_issue, v2_issue, disposition } of snapshot.newly_open) {
    const source = `V1 issue #${v1_issue}`;
    if (v2_issue === null) throw new Error(`${source} needs an accountable V2 issue`);
    verifyV2Issue(docs, source, v2_issue);
    const detail = /^(?:must port|replacement evidence):\s+(.+)$/i.exec(disposition)?.[1];
    if (!detail || !hasDispositionDetail(detail)) {
      throw new Error(`${source} disposition must identify behavior to port or replacement evidence`);
    }
  }
}

function hasDispositionDetail(detail: string): boolean {
  if (/^(?:pending|tbd|todo|tba|placeholder|n\/a|none|unknown)\b/i.test(detail)) return false;
  const issueLink = /https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/(?:issues|pull)\/\d+(?:[?#][^\s)]*)?/gi;
  const prose = detail
    .replace(/\[[^\]]*\]\((https?:\/\/[^\s)]+)\)/gi, '$1')
    .replace(issueLink, ' ')
    .replace(/(?:(?:[\w.-]+\/)?[\w.-]+)?#\d+\b/g, ' ')
    .replace(/[\s\p{P}\p{S}]+/gu, ' ')
    .trim();
  return !/^(?:(?:see|also|refer|to|tracked|in|by|handled|under|v1|v2|issues?|pr|and|or|for|details)\b\s*)*$/i.test(prose);
}

function verifyRetrospectiveCrosswalk(snapshot: Packet['issue_snapshot'], vectors: Packet['vectors']): void {
  const issue = snapshot.newly_open.find(({ v1_issue }) => v1_issue === 241);
  const label = 'V1 issue #241 retrospective crosswalk';
  if (issue?.v2_issue !== '#2' || !issue.crosswalk) {
    throw new Error(label + ' is required under V2 #2');
  }
  const numbers = issue.crosswalk.map(({ v1_issue }) => v1_issue);
  unique(numbers, label);
  compareSets(numbers, retrospectiveItems.map(({ v1_issue }) => v1_issue), label);
  for (const item of retrospectiveItems) {
    const entry = issue.crosswalk.find(({ v1_issue }) => v1_issue === item.v1_issue);
    const source = snapshot.newly_open.find(({ v1_issue }) => v1_issue === item.v1_issue);
    const vector = vectors.find(({ v1_pr }) => v1_pr === item.v1_pr);
    if (!entry || entry.v2_issue !== item.v2_issue || entry.v2_issue !== source?.v2_issue ||
        entry.v1_pr !== item.v1_pr || (item.v1_pr !== null && vector?.v2_issue !== entry.v2_issue) ||
        entry.replay !== item.replay) {
      throw new Error(label + ' has an invalid owner or replay for V1 #' + item.v1_issue);
    }
  }
}

function verifyV2Issue(docs: string, source: string, issue: string): void {
  const number = Number(issue.slice(1));
  try {
    const archived = readJson(join(docs, 'inputs/issues', `${number}.json`), v2IssueSnapshot);
    if (archived.number === number) return;
    throw new Error(`archived issue number is #${archived.number}`);
  } catch (error) {
    throw new Error(`${source} cannot resolve V2 issue ${issue} in the archived issue inputs`, { cause: error });
  }
}

function verifyReceipt(vector: Packet['vectors'][number]): void {
  if (vector.receipt === null && vector.receipt_revision === null) return;
  const recorded = contendedStopRun;
  const { caller, test_file, test_name } = recorded.receipt;
  if (vector.v1_commit !== recorded.v1_commit || vector.v1_pr !== recorded.v1_pr ||
      vector.parity_id !== recorded.parity_id || !vector.caller_verified ||
      vector.caller !== `${caller} · ${test_file} · ${test_name}`) {
    throw new Error(`G1 receipt binding disagrees with the vector for ${vector.v1_pr}`);
  }
  if (vector.receipt_revision !== recorded.revision) {
    throw new Error(`G1 receipt revision disagrees with the recorded run for ${vector.v1_pr}`);
  }
  if (!isDeepStrictEqual(vector.receipt, recorded.receipt)) {
    throw new Error(`G1 receipt evidence disagrees with the recorded run for ${vector.v1_pr}`);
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
    verifyReceipt(vector);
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
  verifyRetrospectiveCrosswalk(packet.issue_snapshot, packet.vectors);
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
