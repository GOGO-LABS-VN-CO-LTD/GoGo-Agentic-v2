import assert from 'node:assert/strict';
import { spawnSync, type SpawnSyncReturns } from 'node:child_process';
import { chmodSync, linkSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../../tools/measure-rollback.ts', import.meta.url));
const pinnedV1 = '0072f727f6265d308c0bf15241d637fa787469d3';
const v2 = 'b'.repeat(40);
const bothDownAt = '2026-12-02T03:00:00.000Z';
const copiedState = {
  journal: { before_handover: 'journal-before.json', before_v1_restart: 'journal-restart.json' },
  topic: { before_handover: 'topic-before.json', before_v1_restart: 'topic-restart.json' },
  offset: { before_handover: 'offset-before.json', before_v1_restart: 'offset-restart.json' },
};
const snapshotBytes = {
  journal: '{"lastUpdateId":42}',
  topic: '{"topicId":42}',
  offset: '{"nextOffset":42}',
};

function fixture(t: TestContext, mode: 'normal' | 'forced' = 'normal') {
  const dir = mkdtempSync(join(tmpdir(), 'measure-rollback-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const evidence = {
    both_down: 'both-down.log',
    v1_service: 'v1-service.log',
    v2_exclusion: 'v2-exclusion.log',
    ...(mode === 'forced' && { postgres_stopped: 'postgres-stopped.log', temporal_stopped: 'temporal-stopped.log' }),
  };
  for (const path of Object.values(evidence)) writeFileSync(join(dir, path), path);
  const observation = {
    mode,
    pinned_v1_sha: pinnedV1,
    v2_sha: v2,
    both_down_at: bothDownAt,
    v1_serving_alone_at: '2026-12-02T03:01:00.000Z',
    serving_v1_sha: pinnedV1,
    evidence,
  };
  function run(input: object = observation) {
    const path = join(dir, 'observation.json');
    writeFileSync(path, JSON.stringify(input));
    const result = spawnSync(process.execPath, ['--import', 'tsx', cli, path], { encoding: 'utf8' });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    return result;
  }
  function withCopiedState() {
    for (const kind of ['journal', 'topic', 'offset'] as const) {
      const pair = copiedState[kind];
      writeFileSync(join(dir, pair.before_handover), snapshotBytes[kind]);
      writeFileSync(join(dir, pair.before_v1_restart), snapshotBytes[kind]);
    }
    return { ...observation, copied_state: structuredClone(copiedState) };
  }
  return { dir, run, withCopiedState };
}

function assertEvidenceError(result: SpawnSyncReturns<string>, message: RegExp) {
  assert.equal(result.status, 1, result.stderr);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, message);
}

void test('rejects a legacy observation that omits copied state', t => {
  const { dir, run } = fixture(t);
  writeFileSync(join(dir, 'journal-before.json'), '{"lastUpdateId":42}');
  writeFileSync(join(dir, 'journal-restart.json'), '{"lastUpdateId":43}');
  const { status, stdout, stderr } = run();
  t.diagnostic(JSON.stringify({ exitCode: status, stdout, stderr }));
  assert.notEqual(status, 0);
  assert.doesNotMatch(stdout, /"measurement"\s*:\s*"PASS"/);
  assert.match(stderr, /copied_state/);
});

for (const mode of ['normal', 'forced'] as const) {
  for (const [timestamp, elapsed, measurement, exitCode] of [
    ['2026-12-02T03:30:00.000Z', 1800, 'PASS', 0],
    ['2026-12-02T03:30:00.001Z', 1800.001, 'FAIL', 1],
  ] as const) {
    void test(`${mode}: reports ${measurement} at ${elapsed} seconds with matching snapshots`, t => {
      const { run, withCopiedState } = fixture(t, mode);
      const input = { ...withCopiedState(), v1_serving_alone_at: timestamp };
      const { status, stdout, stderr } = run(input);
      assert.equal(status, exitCode, stderr);
      assert.equal(stderr, '');
      assert.deepEqual(JSON.parse(stdout), {
        ...input, elapsed_seconds: elapsed, ceiling_seconds: 1800, measurement,
      });
    });
  }

  for (const kind of ['journal', 'topic', 'offset'] as const) {
    void test(`${mode}: rejects a one-byte change in the ${kind} snapshot`, t => {
      const { dir, run, withCopiedState } = fixture(t, mode);
      const input = withCopiedState();
      writeFileSync(join(dir, copiedState[kind].before_v1_restart), snapshotBytes[kind].replace('42', '43'));
      assertEvidenceError(run(input), new RegExp(`${kind} snapshot bytes differ`));
    });
  }

  void test(`${mode}: rejects journal snapshot references reused for a changed offset`, t => {
    const { dir, run, withCopiedState } = fixture(t, mode);
    const input = withCopiedState();
    writeFileSync(join(dir, copiedState.offset.before_v1_restart), snapshotBytes.offset.replace('42', '43'));
    input.copied_state.offset = { ...input.copied_state.journal };
    const result = run(input);
    t.diagnostic(JSON.stringify({ exitCode: result.status, stdout: result.stdout, stderr: result.stderr }));
    assertEvidenceError(result, /offset snapshot reference reuses a file from another pair/);
  });
}

void test('rejects a negative both-down interval even with matching snapshots', t => {
  const { run, withCopiedState } = fixture(t);
  const input = { ...withCopiedState(), v1_serving_alone_at: '2026-12-02T02:59:59.999Z' };
  assertEvidenceError(run(input), /V1 served before the both-down observation/);
});

void test('rejects a missing snapshot reference', t => {
  const { run, withCopiedState } = fixture(t);
  const input = withCopiedState();
  const { before_handover } = input.copied_state.offset;
  assertEvidenceError(run({
    ...input, copied_state: { ...input.copied_state, offset: { before_handover } },
  }), /before_v1_restart/);
});

void test('rejects a missing snapshot file', t => {
  const { dir, run, withCopiedState } = fixture(t);
  const input = withCopiedState();
  unlinkSync(join(dir, copiedState.topic.before_v1_restart));
  assertEvidenceError(run(input), /topic requires two local snapshot files/);
});

void test('rejects an unreadable snapshot file', { skip: process.getuid?.() === 0 }, t => {
  const { dir, run, withCopiedState } = fixture(t);
  const input = withCopiedState();
  chmodSync(join(dir, copiedState.journal.before_v1_restart), 0o000);
  assertEvidenceError(run(input), /EACCES/);
});

void test('rejects two snapshot paths that point to the same file', t => {
  const { dir, run, withCopiedState } = fixture(t);
  const input = withCopiedState();
  const { before_handover, before_v1_restart } = copiedState.journal;
  unlinkSync(join(dir, before_v1_restart));
  linkSync(join(dir, before_handover), join(dir, before_v1_restart));
  assertEvidenceError(run(input), /journal snapshot references point to the same file/);
});

void test('rejects a serving SHA different from the pinned V1 SHA', t => {
  const { run, withCopiedState } = fixture(t);
  assertEvidenceError(run({ ...withCopiedState(), serving_v1_sha: v2 }), /does not match the pinned V1 SHA/);
});

for (const [key, message] of [
  ['both_down', /both_down/],
  ['v1_service', /v1_service/],
  ['v2_exclusion', /v2_exclusion/],
  ['postgres_stopped', /requires PostgreSQL and Temporal stop evidence/],
  ['temporal_stopped', /requires PostgreSQL and Temporal stop evidence/],
] as const) {
  void test(`forced: rejects missing ${key} evidence`, t => {
    const { run, withCopiedState } = fixture(t, 'forced');
    const input = withCopiedState();
    const evidence: Partial<typeof input.evidence> = { ...input.evidence };
    delete evidence[key];
    assertEvidenceError(run({ ...input, evidence }), message);
  });
}
