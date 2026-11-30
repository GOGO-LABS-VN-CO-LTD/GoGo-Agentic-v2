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
// TAP excerpt and checkout SHA from the same integration-temporal-lifecycle job.
const positiveArtifact = join(root, 'test/fixtures/parity-replay-189.json');
const revision = '9decafac72907f37dba64525bbdd9d6ee34115cf';
const otherRevision = 'c696fc557d78cc5120659a7fde4ef6673c42e018';

type Index = {
  rows: {
    id: string;
    status: string;
    reasons: string[];
    evidence: { source: string; case: string; tested_sha: string; run_ref: string } | null;
    waiver: unknown;
  }[];
};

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
  return ownerRow;
}

void test('exports GAPs for both required rows when the replay artifact is omitted', () => {
  const row = check();
  assert.equal(row.status, 'GAP');
  assert.equal(row.evidence, null);
  assert.ok(row.reasons.includes('missing replay artifact'));
});

void test('exports an Owner GAP for a different full tested SHA', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'parity-replay-index-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, 'replay.json');
  const { replays: [receipt] } = JSON.parse(readFileSync(positiveArtifact, 'utf8')) as { replays: [object] };
  writeFileSync(path, JSON.stringify({
    replays: [{ ...receipt, tested_sha: otherRevision }],
  }));
  const row = check('--artifact', path);
  assert.equal(row.status, 'GAP');
  assert.equal(row.evidence, null);
  assert.ok(row.reasons.includes(`tested SHA ${otherRevision} does not match expected revision ${revision}`));
});

void test('accepts a dated Owner waiver and rejects it when only the date is removed', (t) => {
  const directory = mkdtempSync(join(tmpdir(), 'parity-replay-index-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, 'waiver.json');
  const undated = {
    row: owner,
    decision: 'waive',
    owner: 'example-owner',
    decision_ref: 'https://github.com/example/parity/issues/25#issuecomment-123',
  };
  const dated = { ...undated, decided_on: '2026-11-28' };
  writeFileSync(path, JSON.stringify({ waivers: [dated] }));
  const waived = check('--artifact', path);
  assert.equal(waived.status, 'WAIVED');
  assert.deepEqual(waived.waiver, dated);

  writeFileSync(path, JSON.stringify({ waivers: [undated] }));
  const gap = check('--artifact', path);
  assert.equal(gap.status, 'GAP');
  assert.equal(gap.waiver, null);
  assert.ok(gap.reasons.includes('Owner waiver is missing a decision date'));
});

void test('indexes the real #189 replay as partial evidence and preserves both gaps', () => {
  const row = check('--artifact', positiveArtifact);
  assert.equal(row.status, 'GAP');
  assert.ok(row.evidence);
  assert.equal(row.evidence.source, '#189');
  assert.equal(row.evidence.case, ownerCase);
  assert.equal(row.evidence.tested_sha, revision);
  assert.equal(row.evidence.run_ref,
    'https://github.com/GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2/actions/runs/46165004483/job/141040608259');
  assert.ok(row.reasons.includes('original Owner question and missing-data feedback are not covered by #189'));
});
