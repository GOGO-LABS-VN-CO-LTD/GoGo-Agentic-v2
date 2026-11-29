import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { repoRoot } from '../../tools/inputs.ts';

const owner = 'V1/#90/01';
const handoff = 'V1/docs/MENTION-HANDOFF-WORKFLOW.md/01';
const ownerCase = '#12/1.02 and #12/1.01 reject A and admit B once after fresh Owner review';
const root = repoRoot();
const positiveArtifact = process.env.V2_PARITY_REPLAY_ARTIFACT;
const base = 'c696fc557d78cc5120659a7fde4ef6673c42e018';
const ownerMerge = '9decafac72907f37dba64525bbdd9d6ee34115cf';
const revision = process.env.V2_PARITY_REPLAY_SHA ?? base;
const otherRevision = revision === base ? ownerMerge : base;

type Index = {
  rows: {
    id: string;
    status: string;
    reasons: string[];
    evidence: { case: string; tested_sha: string } | null;
    waiver: unknown;
  }[];
};

function ownerReceipt() {
  if (!positiveArtifact) return undefined;
  const artifact = JSON.parse(readFileSync(positiveArtifact, 'utf8')) as { replays: { row: string }[] };
  const receipt = artifact.replays.find(item => item.row === owner);
  assert.ok(receipt, 'Export must contain the Owner replay');
  return receipt;
}

function check(...args: string[]): Index['rows'][number] {
  const result = spawnSync(process.execPath, [
    '--import', 'tsx', 'tools/check-parity-replay-index.ts', '--revision', revision, ...args,
  ], { cwd: root, encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 1, result.stderr || result.stdout);
  assert.ok(result.stdout, result.stderr);
  const index = JSON.parse(result.stdout) as Index;
  assert.deepEqual(index.rows.map(row => row.id), [owner, handoff]);
  const [ownerRow, handoffRow] = index.rows;
  assert.ok(ownerRow);
  assert.ok(handoffRow);
  assert.equal(handoffRow.status, 'GAP');
  assert.equal(handoffRow.evidence, null);
  assert.match(handoffRow.reasons.join(' '), /sender\/recipient identity, wrong role denial and accepted handoff receipt/);
  assert.equal(ownerRow.status, 'GAP');
  return ownerRow;
}

void test('exports GAPs for both required rows when the replay artifact is omitted', () => {
  const row = check();
  assert.equal(row.evidence, null);
  assert.ok(row.reasons.includes('missing replay artifact'));
});

void test('exports an Owner GAP for a different full tested SHA', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'parity-replay-index-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, 'replay.json');
  const receipt = ownerReceipt() ?? { row: owner, case: ownerCase };
  writeFileSync(path, JSON.stringify({
    replays: [{ ...receipt, tested_sha: otherRevision }],
  }));
  const row = check('--artifact', path);
  assert.equal(row.evidence, null);
  assert.ok(row.reasons.includes(`tested SHA ${otherRevision} does not match expected revision ${revision}`));
});

void test('exports an Owner GAP for an undated waiver', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'parity-replay-index-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, 'waiver.json');
  const receipt = ownerReceipt();
  writeFileSync(path, JSON.stringify({
    replays: receipt ? [receipt] : [],
    waivers: [{ row: owner, decision: 'waive' }],
  }));
  const row = check('--artifact', path);
  assert.equal(row.waiver, null);
  assert.ok(row.reasons.includes('Owner waiver is missing a decision date'));
});

void test('indexes the real #189 replay as partial evidence and preserves both gaps', {
  skip: !positiveArtifact && 'Set V2_PARITY_REPLAY_ARTIFACT and V2_PARITY_REPLAY_SHA for the exported PG/Temporal run',
}, () => {
  assert.ok(positiveArtifact);
  assert.ok(process.env.V2_PARITY_REPLAY_SHA, 'Provide the independently checked full tested SHA');
  const row = check('--artifact', positiveArtifact);
  assert.equal(row.evidence?.case, ownerCase);
  assert.equal(row.evidence.tested_sha, revision);
  assert.ok(row.reasons.includes('original Owner question and missing-data feedback are not covered by #189'));
});
