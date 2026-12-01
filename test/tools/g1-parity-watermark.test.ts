import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';

const clone = process.env.V2_G1_V1_CLONE;
const packetPath = 'docs/evidence/g1-2/parity-watermark.json';
const snapshotPath = 'docs/evidence/g1-2/github-issues-at-cutoff.json';
const inventoryPath = 'docs/parity/v1-parity-inventory.json';
const watermark = '93e33d7e46cfb444adac8e53ec07478545569146';
const tree = '2912608e5aa018e928cac4cff8931dcf59887696';

type Packet = {
  inspected_revision: string;
  v1_watermark: string;
  v1_tree: string;
  cutoff: string;
  tracked_files: number;
  paths_from_a1: { status: string }[];
  paths_from_g1_start: { status: string }[];
  issue_snapshot: {
    reported_total: number;
    reported_closed: number;
    reported_open: number;
    still_open: number[];
    closed_since_a1: number[];
    open_at_cutoff: number[];
    newly_open: {
      v1_issue: number;
      v2_issue: string | null;
      disposition: string;
      crosswalk?: { v1_issue: number; v2_issue: string; v1_pr: string | null; replay: string }[];
    }[];
  };
  vectors: {
    v1_commit: string; v1_pr: string; parity_id: string; v2_issue: string; register_status: string;
    disposition: string; blocker: string;
    receipt: { caller: string; test_name: string; run_id: string; job_id: string; tap: Record<string, string> } | null;
    receipt_revision: string | null;
  }[];
};

void test('G1 watermark receipt through the group-gate CLI', { skip: !clone && 'Set V2_G1_V1_CLONE to a real local V1 clone' }, async (t) => {
  assert.ok(clone);
  const root = resolve(clone);
  const directory = mkdtempSync(join(tmpdir(), 'g1-watermark-test-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const run = (...args: string[]) => spawnSync('npm', ['--silent', 'run', 'advise:v1-deltas', '--', root, ...args],
    { encoding: 'utf8' });
  const inspect = (path: string) => run('--verify-g1', path);
  const inspectDocs = (cwd: string) => spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'),
    resolve('tools/advise-v1-deltas.ts'), root, '--verify-g1', packetPath], { cwd, encoding: 'utf8' });
  const readPacket = (raw: string): Packet => JSON.parse(raw) as Packet;
  const original = readFileSync(packetPath, 'utf8');

  const legacy = run();
  assert.equal(legacy.status, 0, legacy.stderr);
  assert.match(legacy.stdout, /^(?:No V1 commits beyond the watermark|Register these V1 commits beyond) [a-f0-9]{40} on local origin\/master[.:]/);

  const result = inspect(packetPath);
  assert.equal(result.status, 0, result.stderr);
  const packet = readPacket(result.stdout);
  assert.equal(packet.inspected_revision, '9decafac72907f37dba64525bbdd9d6ee34115cf');
  assert.equal(packet.v1_watermark, watermark);
  assert.equal(packet.v1_tree, tree);
  assert.equal(packet.cutoff, '2026-11-20T13:51:33Z');
  assert.equal(packet.tracked_files, 415);
  for (const [paths, modified] of [[packet.paths_from_a1, 62], [packet.paths_from_g1_start, 61]] as const) {
    assert.equal(paths.length, 8 + modified);
    assert.equal(paths.filter(({ status }) => status === 'A').length, 8);
    assert.equal(paths.filter(({ status }) => status === 'M').length, modified);
  }
  assert.deepEqual([packet.issue_snapshot.still_open.length, packet.issue_snapshot.closed_since_a1.length,
    packet.issue_snapshot.newly_open.length], [24, 8, 6]);
  assert.deepEqual([packet.issue_snapshot.reported_total, packet.issue_snapshot.reported_closed,
    packet.issue_snapshot.reported_open, packet.issue_snapshot.open_at_cutoff.length], [81, 51, 30, 30]);
  assert.deepEqual(packet.issue_snapshot.newly_open.map(({ v1_issue, v2_issue }) => [v1_issue, v2_issue]), [
    [222, '#20'], [227, '#20'], [240, '#19'], [241, '#2'], [242, '#22'], [244, '#20'],
  ]);
  const retrospective = packet.issue_snapshot.newly_open.find(({ v1_issue }) => v1_issue === 241);
  assert.deepEqual(retrospective?.crosswalk?.map(({ v1_issue, v2_issue, v1_pr }) => [v1_issue, v2_issue, v1_pr]), [
    [222, '#20', '#226'], [227, '#20', '#230'], [240, '#19', null],
  ]);
  const range = execFileSync('git', ['--no-replace-objects', '-c', 'protocol.allow=never', '-C', root,
    'log', '--first-parent', '--format=%H', `9faf52c..${watermark}`], { encoding: 'utf8' }).trim().split('\n');
  assert.equal(range.length, 14);
  assert.deepEqual(new Set(packet.vectors.map(({ v1_commit }) => v1_commit)), new Set(range));
  assert.equal(packet.vectors.filter(({ register_status }) => register_status === 'BLOCKED').length, 3);
  const receipts = packet.vectors.filter(({ receipt, receipt_revision }) => receipt !== null || receipt_revision !== null);
  assert.deepEqual(receipts.map(({ v1_pr }) => v1_pr), ['#229']);
  const historical = receipts[0];
  assert.ok(historical);
  assert.equal(historical.receipt_revision, 'af76f57e5d529234f3240363628fb1ce8c269002');
  assert.equal(historical.receipt?.caller, 'ProcessLifecycle.start/stop');
  assert.equal(historical.receipt?.test_name, 'VerifiedStopUnder20ContendedRuns');
  assert.equal(historical.receipt?.run_id, '45046434922');
  assert.equal(historical.receipt?.job_id, '137282028401');
  assert.equal(historical.receipt?.tap['262'], 'ok 1 - VerifiedStopUnder20ContendedRuns');
  assert.equal(historical.disposition, 'BLOCKED');
  assert.match(historical.blocker, /0637efec6ac3ce90f67c29a065ba8d05c17006db/);

  async function reject(name: string, edit: (input: Packet) => void, diagnostic: RegExp) {
    await t.test(name, () => {
      const input = readPacket(original);
      edit(input);
      const path = join(directory, 'edited.json');
      writeFileSync(path, JSON.stringify(input));
      const rejected = inspect(path);
      assert.equal(rejected.status, 1, rejected.stdout);
      assert.match(rejected.stderr, diagnostic);
    });
  }

  await reject('rejects a mismatched tree SHA', (input) => {
    input.v1_tree = watermark;
  }, /watermark tree/);
  await reject('rejects an omitted path', (input) => {
    input.paths_from_g1_start.pop();
  }, /G1 paths from delta start/);
  await reject('rejects a substituted issue ID with the same count', (input) => {
    const index = input.issue_snapshot.open_at_cutoff.indexOf(242);
    assert.notEqual(index, -1);
    input.issue_snapshot.open_at_cutoff[index] = 243;
  }, /V1 issues open at cutoff.*242.*243/);
  await reject('rejects a missing V2 owner for V1 issue #242', (input) => {
    const issue = input.issue_snapshot.newly_open.find(({ v1_issue }) => v1_issue === 242);
    assert.ok(issue);
    issue.v2_issue = null;
  }, /V1 issue #242.*V2 issue/);
  await reject('rejects a placeholder disposition for V1 issue #244 with a valid V2 owner', (input) => {
    const issue = input.issue_snapshot.newly_open.find(({ v1_issue }) => v1_issue === 244);
    assert.ok(issue);
    assert.equal(issue.v2_issue, '#20');
    issue.disposition = 'Pending DEV #2 issue-level ownership disposition.';
  }, /V1 issue #244.*disposition/);
  await reject('rejects V1 #241 without the reconciled retrospective crosswalk', (input) => {
    const issue = input.issue_snapshot.newly_open.find(({ v1_issue }) => v1_issue === 241);
    assert.ok(issue);
    delete issue.crosswalk;
  }, /V1 issue #241.*crosswalk/);
  await reject('rejects a crosswalk omitting the V1 #240 preflight replay', (input) => {
    const crosswalk = input.issue_snapshot.newly_open.find(({ v1_issue }) => v1_issue === 241)?.crosswalk;
    assert.ok(crosswalk);
    assert.equal(crosswalk.pop()?.v1_issue, 240);
  }, /V1 issue #241.*crosswalk.*missing \[240\]/);
  await reject('rejects the wrong replay vector for V1 #227 even with the same V2 owner', (input) => {
    const crosswalk = input.issue_snapshot.newly_open.find(({ v1_issue }) => v1_issue === 241)?.crosswalk;
    const entry = crosswalk?.find(({ v1_issue }) => v1_issue === 227);
    assert.ok(entry);
    entry.v1_pr = '#226';
  }, /V1 issue #241.*crosswalk.*replay for V1 #227/);
  await reject('rejects swapped replays for V1 #222 and #227 with intact owners and PRs', (input) => {
    const crosswalk = input.issue_snapshot.newly_open.find(({ v1_issue }) => v1_issue === 241)?.crosswalk;
    const aws = crosswalk?.find(({ v1_issue }) => v1_issue === 222);
    const ci = crosswalk?.find(({ v1_issue }) => v1_issue === 227);
    assert.ok(aws && ci);
    [aws.replay, ci.replay] = [ci.replay, aws.replay];
  }, /V1 issue #241.*crosswalk.*replay for V1 #222/);
  await reject('rejects a repo-qualified self-reference without disposition detail', (input) => {
    const issue = input.issue_snapshot.newly_open.find(({ v1_issue }) => v1_issue === 244);
    assert.ok(issue);
    issue.disposition = 'must port: See GoGo-Agentic#244';
  }, /V1 issue #244.*disposition/);
  await reject('rejects a disposition that only points back to V1 #244', (input) => {
    const issue = input.issue_snapshot.newly_open.find(({ v1_issue }) => v1_issue === 244);
    assert.ok(issue);
    issue.disposition = 'must port: See #244';
  }, /V1 issue #244.*disposition/);
  await reject('rejects a linked issue without replacement evidence for V1 #244', (input) => {
    const issue = input.issue_snapshot.newly_open.find(({ v1_issue }) => v1_issue === 244);
    assert.ok(issue);
    issue.disposition = 'replacement evidence: [V1 issue #244](https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic/issues/244)';
  }, /V1 issue #244.*disposition/);
  await t.test('rejects duplicate inherited V1 #9 sources with different valid V2 owners', () => {
    const cwd = join(directory, 'duplicate-source');
    cpSync('docs', join(cwd, 'docs'), { recursive: true });
    const path = join(cwd, inventoryPath);
    const inventory = JSON.parse(readFileSync(path, 'utf8')) as {
      rows: { source: string; source_kind: string; accountable_v2_issue: string }[];
    };
    const issue = inventory.rows.find(({ source_kind, source }) =>
      source_kind === 'open_v1_issue' && source === 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic#9');
    assert.ok(issue);
    assert.equal(issue.accountable_v2_issue, '#9');
    inventory.rows.push({ ...issue, accountable_v2_issue: '#20' });
    writeFileSync(path, JSON.stringify(inventory));
    const rejected = inspectDocs(cwd);
    assert.equal(rejected.status, 1, rejected.stderr);
    assert.match(rejected.stderr, /Inherited V1 issue mappings.*duplicate.*#9/);
  });
  await t.test('rejects a packet that disagrees with independent GitHub issue membership', () => {
    const cwd = join(directory, 'issue-membership');
    cpSync('docs', join(cwd, 'docs'), { recursive: true });
    const path = join(cwd, snapshotPath);
    const snapshot = JSON.parse(readFileSync(path, 'utf8')) as {
      queries: { open: { issue_numbers: number[] }; closed_by_cutoff: { issue_numbers: number[] } };
    };
    // Model a different upstream result with the same issue counts and a complete partition.
    const { open, closed_by_cutoff: closed } = snapshot.queries;
    assert.ok(open.issue_numbers.includes(244) && closed.issue_numbers.includes(238));
    open.issue_numbers = open.issue_numbers.map((number) => number === 244 ? 238 : number);
    closed.issue_numbers = closed.issue_numbers.map((number) => number === 238 ? 244 : number);
    writeFileSync(path, JSON.stringify(snapshot));
    const rejected = inspectDocs(cwd);
    assert.equal(rejected.status, 1);
    assert.match(rejected.stderr, /V1 issues newly open.*238.*244/);
  });
  await reject('rejects the #229 receipt attached to #237', (input) => {
    const target = input.vectors.find(({ v1_pr }) => v1_pr === '#237');
    const source = input.vectors.find(({ v1_pr }) => v1_pr === '#229');
    assert.ok(target && source);
    assert.equal(target.v2_issue, source.v2_issue);
    target.receipt = source.receipt;
    target.receipt_revision = source.receipt_revision;
    source.receipt = null;
    source.receipt_revision = null;
  }, /G1 receipt binding disagrees with the vector for #237/);
  await reject('rejects relabeling the #229 receipt as a run at the V2 base', (input) => {
    const source = input.vectors.find(({ v1_pr }) => v1_pr === '#229');
    assert.ok(source);
    source.receipt_revision = '0637efec6ac3ce90f67c29a065ba8d05c17006db';
  }, /G1 receipt revision disagrees with the recorded run for #229/);
  await reject('rejects swapping parity IDs between #243 and #234', (input) => {
    const target = input.vectors.find(({ v1_pr }) => v1_pr === '#234');
    const source = input.vectors.find(({ v1_pr }) => v1_pr === '#243');
    assert.ok(target && source);
    [target.parity_id, source.parity_id] = [source.parity_id, target.parity_id];
  }, /G1 vector mapping disagrees with the register for #234/);
});
