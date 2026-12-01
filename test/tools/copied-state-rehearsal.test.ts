import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { sha256 } from '../../src/contracts/digests.ts';
import { copy, manifestBytes, manifestPath, manifestSha256, snapshotPath } from './fixtures/copied-state-rehearsal/inputs.ts';
import type { reconcileCopiedState } from '../../tools/copied-state-rehearsal.ts';

const cli = fileURLToPath(new URL('../../tools/copied-state-rehearsal.ts', import.meta.url));
const [b, a] = copy;
assert.ok(a?.binding && b?.binding);
const aBinding = a.binding;
const manifest = JSON.parse(manifestBytes.toString('utf8')) as {
  v1Commit: string; snapshotSha256: string;
  goals: { goalId: string; mapping?: unknown; historical: {
    legacyActorId: string; legacyApprovalDigest: string; decidedAt: string; planBytesBase64: string; manifestBytesBase64: string;
  } }[];
};
const [sourceA] = manifest.goals;
assert.ok(sourceA);

function run(t: TestContext, copied = copy, sourceBytes = manifestBytes, pin = manifestSha256) {
  const temporary = mkdtempSync(join(tmpdir(), 'copied-state-rehearsal-'));
  t.after(() => rmSync(temporary, { recursive: true, force: true }));
  const copyPath = join(temporary, 'copy.json');
  writeFileSync(copyPath, JSON.stringify(copied));
  const sourcePath = sourceBytes === manifestBytes ? fileURLToPath(manifestPath) : join(temporary, 'manifest.json');
  if (sourceBytes !== manifestBytes) writeFileSync(sourcePath, sourceBytes);
  const child = spawnSync(process.execPath, ['--import', 'tsx', cli, sourcePath, pin, copyPath], { encoding: 'utf8' });
  assert.ifError(child.error);
  assert.equal(child.signal, null);
  // Keep the receipt in TAP, with unchanged legacy bytes represented by their hashes.
  const receipt = child.stdout ? JSON.parse(child.stdout) as ReturnType<typeof reconcileCopiedState> : undefined;
  const goals = receipt?.goals.map(({ historical, ...goal }) => ({ ...goal, historical: historical && {
    legacyActorId: historical.legacyActorId, decidedAt: historical.decidedAt, legacyApprovalDigest: historical.legacyApprovalDigest,
    planSha256: sha256(Buffer.from(historical.planBytesBase64, 'base64')),
    manifestSha256: sha256(Buffer.from(historical.manifestBytesBase64, 'base64')),
  } }));
  t.diagnostic(JSON.stringify({ exitCode: child.status, stderr: child.stderr, receipt: receipt && { ...receipt, goals } }));
  return { exitCode: child.status, stderr: child.stderr, receipt };
}

void test('pinned V1 journal export preserves source plan, execution manifest and historical decision', () => {
  const snapshot = readFileSync(snapshotPath);
  assert.equal(manifest.v1Commit, '0072f727f6265d308c0bf15241d637fa787469d3');
  assert.equal(sha256(snapshot), manifest.snapshotSha256);
  assert.equal(sha256(manifestBytes), manifestSha256);
  const rows = JSON.parse(snapshot.toString('utf8')) as {
    id: string; plan: string; manifest: string; approval_digest: string; owner: string; at: string;
  }[];
  assert.deepEqual(manifest.goals.map(g => g.goalId), rows.map(row => row.id));
  for (const [index, row] of rows.entries()) {
    const history = manifest.goals[index]!.historical;
    assert.deepEqual(Buffer.from(history.planBytesBase64, 'base64'), Buffer.from(row.plan));
    assert.deepEqual(Buffer.from(history.manifestBytesBase64, 'base64'), Buffer.from(row.manifest));
    assert.equal(history.legacyActorId, row.owner);
    assert.equal(history.legacyApprovalDigest, row.approval_digest);
    assert.equal(history.decidedAt, row.at);
  }
});

void test('copy B,A reconciles A,B and both equivalent approvals remain closed', t => {
  const { exitCode, receipt } = run(t);
  assert.equal(exitCode, 0);
  assert.equal(receipt?.manifestSha256, manifestSha256);
  assert.equal(receipt?.copiedCount, 2);
  assert.deepEqual(receipt?.goals.map(({ goalId, disposition, admissionOpen }) => ({ goalId, disposition, admissionOpen })), [
    { goalId: 'goal-a', disposition: 'eligible', admissionOpen: false },
    { goalId: 'goal-b', disposition: 'eligible', admissionOpen: false },
  ]);
  assert.deepEqual(receipt?.goals[0]?.historical, sourceA.historical);
});

void test('copy drops B', t => {
  const { exitCode, receipt } = run(t, [a]);
  assert.equal(exitCode, 1);
  assert.deepEqual(receipt?.missing, ['goal-b']);
});

void test('copy A,A has the same total but B is missing and A is duplicated', t => {
  const { exitCode, receipt } = run(t, [a, a]);
  assert.equal(exitCode, 1);
  assert.equal(receipt?.copiedCount, 2);
  assert.deepEqual(receipt?.missing, ['goal-b']);
  assert.deepEqual(receipt?.duplicate, ['goal-a']);
});

void test('copy has a Goal outside the pinned manifest', t => {
  const { exitCode, receipt } = run(t, [...copy, { ...a, goalId: 'goal-extra', binding: null }]);
  assert.equal(exitCode, 1);
  assert.deepEqual(receipt?.unexpected, ['goal-extra']);
});

for (const [field, value] of [
  ['legacyApprovalDigest', b.binding.legacyApprovalDigest], ['scope', 'fixture/other'], ['actor', b.binding.actor],
] as const) {
  void test(`copy changes only ${field} for A and keeps admission closed`, t => {
    const { exitCode, receipt } = run(t, [b, { ...a, binding: { ...aBinding, [field]: value } }]);
    assert.equal(exitCode, 1);
    assert.deepEqual(receipt?.goals.map(g => [g.goalId, g.disposition, g.admissionOpen]), [
      ['goal-a', 'history_only', false], ['goal-b', 'eligible', false],
    ]);
    assert.deepEqual(receipt?.goals[0]?.historical, sourceA.historical);
  });
}

void test('missing mapping preserves the historical decision as history_only', t => {
  const source = structuredClone(manifest);
  delete source.goals[0]!.mapping;
  const bytes = Buffer.from(JSON.stringify(source));
  const { exitCode, receipt } = run(t, copy, bytes, sha256(bytes));
  assert.equal(exitCode, 1);
  assert.equal(receipt?.goals[0]?.disposition, 'history_only');
  assert.deepEqual(receipt?.goals[0]?.historical, sourceA.historical);
});

void test('changed legacy plan bytes fail integrity even with a matching outer pin', t => {
  const source = structuredClone(manifest);
  const historical = source.goals[0]!.historical;
  historical.planBytesBase64 = Buffer.concat([Buffer.from(historical.planBytesBase64, 'base64'), Buffer.from(' ')]).toString('base64');
  const bytes = Buffer.from(JSON.stringify(source));
  const { exitCode, stderr } = run(t, copy, bytes, sha256(bytes));
  assert.equal(exitCode, 1);
  assert.match(stderr, /legacy_digest_mismatch/);
});
