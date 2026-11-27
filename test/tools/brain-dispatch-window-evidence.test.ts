import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { EvidenceError, evaluate, manifestContentDigest, readManifest } from '../../tools/brain-dispatch-window-evidence.ts';
import type { Manifest } from '../../tools/brain-dispatch-window-evidence.ts';

const file = JSON.parse(readFileSync(new URL('../../tools/brain-dispatch/approved-guest.json', import.meta.url), 'utf8')) as unknown;
const proposed = readManifest(file, false);
const archives = [{ package: 'clang', version: '1:18.0-59~exp2', sha256: 'a'.repeat(64) }];
const small: Manifest = { ...proposed, measurement: { calibrate: 10, sweep: 3, seed: '143' } };
const pinned: Manifest = { ...small, kernel: { ...small.kernel, buildId: 'b'.repeat(40), btfSha256: 'c'.repeat(64) },
  approval: { ...small.approval, approvedBy: 'owner', approvedAt: '2026-11-27' }, archives };
function approve(manifest: Manifest): Manifest {
  return { ...manifest, approval: { ...manifest.approval, contentSha256: manifestContentDigest(manifest) } };
}
const approved = approve(pinned);
const develop = { ref: 'refs/heads/develop', event: 'workflow_dispatch', sha: 'd'.repeat(40), runId: '123', runAttempt: '1' };
const SEQ = 4294966800; // + 1024 wraps past 2^32

const tuple = (overrides: Record<string, unknown> = {}) => ({ kind: 'tuple', release: '6.8.0-151-generic', build_id: 'b'.repeat(40),
  system_map_sha256: proposed.kernel.systemMapSha256, config_sha256: proposed.kernel.configSha256, btf_sha256: 'c'.repeat(64),
  tcp_bpf_push_symbols: 1, tcp_bpf_push_clones: 0, clock: 'CLOCK_MONOTONIC', network: 'none', archives, ...overrides });

// A passing trial: guard clock read at t0+1000, push entry +gap, exit +gap+300; deadline t0+delta.
function trial(phase: 'calibrate' | 'sweep', index: number, delta: number, gap = 400, overrides: Record<string, unknown> = {}) {
  const t0 = 1_000_000_000_000n;
  const pass = t0 + 1000n;
  const passed = BigInt(delta) > 1000n;
  return { kind: 'trial', phase, index, local_port: 40000 + index, cookie: String(9000 + index), delta_ns: String(delta),
    t0: String(t0), deadline: String(t0 + BigInt(delta)), t_pass: passed ? String(pass) : '0',
    t_push_entry: passed ? String(pass + BigInt(gap)) : '0', t_exit: passed ? String(pass + BigInt(gap) + 300n) : '0',
    seq_before: SEQ, seq_after: passed ? (SEQ + 1024) % 2 ** 32 : SEQ, verdicts: 1,
    passes: passed ? 1 : 0, pushes: passed ? 1 : 0, exits: passed ? 1 : 0, payload_bytes: 1024,
    sent: passed ? 1024 : -1, send_errno: passed ? 0 : 13, received_bytes: passed ? 1024 : 0, ...overrides };
}

const framed = (records: unknown[], end: string) => ['boot noise', 'WINDOW-BEGIN', ...records.map(record => JSON.stringify(record)), `WINDOW-END ${end}`, ''].join('\n');
const prepared = framed([], 'prepared');
const measured = (trials: unknown[], t = tuple(), done: unknown = { kind: 'done', calibrate: 10, sweep: 3, seed: '143' }) =>
  framed([t, { kind: 'calibration', good: 10 }, ...trials, done], 'ok');
const baseline = [...Array.from({ length: 10 }, (_, index) => trial('calibrate', index, 1e9)), trial('sweep', 0, 1200), trial('sweep', 1, 1600),
  trial('sweep', 2, 500)];

void test('#143-a manifest: schema-checked, and a guest run needs Owner approval', () => {
  // The committed manifest, approved or not, never carries a digest that differs from its content.
  if (proposed.approval.contentSha256 !== null) assert.equal(proposed.approval.contentSha256, manifestContentDigest(proposed));
  const unapproved = { ...proposed, approval: { ...proposed.approval, approvedBy: null, approvedAt: null, contentSha256: null } };
  assert.throws(() => readManifest(unapproved, true), /not Owner-approved/);
  const unsigned: Manifest = { ...approved, measurement: proposed.measurement };
  const real: Manifest = { ...unsigned, approval: { ...unsigned.approval, contentSha256: manifestContentDigest(unsigned) } };
  // Approval binds the content: a pin added after approval needs a new approval (S-147-01).
  assert.throws(() => readManifest({ ...unsigned, approval: { ...unsigned.approval, contentSha256: null } }, true), /not Owner-approved/);
  const repinned = { ...real, kernel: { ...real.kernel, btfSha256: 'e'.repeat(64) } };
  assert.throws(() => readManifest(repinned, true), /changed after approval/);
  assert.throws(() => readManifest(repinned, false), /changed after approval/);
  assert.equal(manifestContentDigest({ ...real, approval: { ...real.approval, approvedBy: 'someone else' } }), manifestContentDigest(real),
    'the approval block itself is outside the digest');
  assert.doesNotThrow(() => readManifest(real, true));
  // A missing approvedBy key is a schema error, not an approval (F-04).
  const noKey: Record<string, unknown> = { ...real.approval };
  delete noKey.approvedBy;
  assert.throws(() => readManifest({ ...real, approval: noKey }, true), /manifest: approval.approvedBy/);
  assert.throws(() => readManifest({ ...real, approval: { ...real.approval, approvedBy: '' } }, true), EvidenceError);
  assert.throws(() => readManifest({ ...real, archives: [{ package: 'x', version: '1', sha256: 'nope' }] }, false), /archives/);
  assert.throws(() => readManifest({ ...real, extra: true }, false), EvidenceError);
  assert.throws(() => readManifest({ ...real, measurement: { ...real.measurement, calibrate: 2 } }, false), /calibrate/);
});

void test('#143-a natural run: evidence only for a clean develop dispatch with an approved manifest; barrier never proved', () => {
  const summary = evaluate(prepared, measured(baseline), approved, develop);
  assert.equal(summary.oracle_kind, 'natural');
  assert.equal(summary.barrier_outcome, 'not-proved');
  // The summary names its run and the exact manifest content (S-147-02).
  assert.deepEqual([summary.run.run_id, summary.run.run_attempt, summary.manifest_content_sha256],
    ['123', '1', manifestContentDigest(approved)]);
  if (summary.run_class === 'inventory') assert.fail();
  assert.equal(summary.run_class, 'evidence');
  assert.deepEqual(summary.sweep.counts, { trials: 3, valid: 2, drop: 1, drop_leak: 0, invalid: 0 });
  assert.deepEqual(summary.calibration.counts, { trials: 10, valid: 10, drop: 0, drop_leak: 0, invalid: 0 });
  // deadline t0+1200 lies after the clock read (t0+1000) and at/before the push entry (t0+1400).
  assert.equal(summary.sweep.push_entry_at_or_after_deadline, 1);
  assert.equal(summary.sweep.clock_read_to_push_entry_ns?.max, '400');
  for (const context of [{ ...develop, ref: 'refs/heads/feature/x' }, { ...develop, event: 'pull_request' }]) {
    assert.equal(evaluate(prepared, measured(baseline), approved, context).run_class, 'candidate');
  }
});

void test('F-12: digest validates schema and prints the updated inventory digest', t => {
  const dir = mkdtempSync(join(tmpdir(), 'window-digest-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'manifest.json');
  const tool = fileURLToPath(new URL('../../tools/brain-dispatch-window-evidence.ts', import.meta.url));
  const digest = () => spawnSync(process.execPath, ['--import', 'tsx', tool, 'digest', path], { encoding: 'utf8' });
  const inventory = approve({ ...pinned, archives: null });
  const updated = { ...inventory, archives };
  writeFileSync(path, JSON.stringify(updated));
  const result = digest();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), manifestContentDigest(updated));
  writeFileSync(path, JSON.stringify({ ...updated, archives: [] }));
  const invalid = digest();
  assert.equal(invalid.status, 1);
  assert.match(invalid.stderr, /manifest: archives/);
});

for (const incomplete of [{ approvedBy: null }, { approvedAt: null }, { contentSha256: null }, { contentSha256: 'f'.repeat(64) }]) {
  void test(`F-13: invalid approval ${JSON.stringify(incomplete)} makes a clean run a candidate`, () => {
    const manifest = { ...approved, approval: { ...approved.approval, ...incomplete } };
    const summary = evaluate(prepared, measured(baseline), manifest, develop);
    assert.equal(summary.run_class, 'candidate');
    assert.deepEqual(summary.candidate_reasons, ['manifest not approved']);
  });
}

void test('#143-a inventory run reports archives and is never a measurement', () => {
  const inventory = framed([{ kind: 'inventory', archives }], 'inventory');
  const summary = evaluate(inventory, null, { ...approved, archives: null }, develop);
  assert.equal(summary.run_class, 'inventory');
  assert.throws(() => evaluate(inventory, null, approved, develop), /pins archives/);
  assert.throws(() => evaluate(framed([], 'inventory'), null, { ...approved, archives: null }, develop), /inventory record/);
  // A measurement needs the pinned inventory.
  assert.throws(() => evaluate(prepared, measured(baseline), { ...approved, archives: null }, develop), /archives differ/);
});

void test('#143-a rejects a tuple that is not the approved kernel', () => {
  for (const bad of [{ release: '6.8.0-147-generic' }, { system_map_sha256: 'e'.repeat(64) }, { config_sha256: 'e'.repeat(64) },
    { tcp_bpf_push_symbols: 0 }, { tcp_bpf_push_clones: 1 }, { network: 'loopback-only' }, { build_id: 'f'.repeat(40) },
    { btf_sha256: 'f'.repeat(64) }, { archives: [] }]) {
    assert.throws(() => evaluate(prepared, measured(baseline, tuple(bad)), approved, develop), EvidenceError, JSON.stringify(bad));
  }
});

for (const pin of ['buildId', 'btfSha256'] as const) {
  void test(`F-10: missing ${pin} keeps the measured tuple in a candidate`, () => {
    const manifest = approve({ ...approved, kernel: { ...approved.kernel, [pin]: null } });
    const observed = tuple();
    const summary = evaluate(prepared, measured(baseline, observed), manifest, develop);
    assert.equal(summary.run_class, 'candidate');
    assert.equal(summary.tuple.build_id, observed.build_id);
    assert.equal(summary.tuple.btf_sha256, observed.btf_sha256);
  });
}

for (const phase of ['calibrate', 'sweep'] as const) {
  void test(`F-11: a DROP leak in ${phase} keeps the run in candidate`, () => {
    const trials = baseline.map(sample => sample.phase === phase && sample.index === 0
      ? trial(phase, 0, 500, 400, { received_bytes: 1 }) : sample);
    const summary = evaluate(prepared, measured(trials), approved, develop);
    assert.equal(summary.run_class, 'candidate');
    const stats = phase === 'calibrate' ? summary.calibration : summary.sweep;
    assert.equal(stats.counts.drop_leak, 1);
    assert.equal(stats.counts.invalid, 0);
  });
}

void test('#143-a framing: guest failure keeps its stage/step, counts and seed must match', () => {
  const failure = framed([{ kind: 'error', stage: 'prepare', step: 'download', exit: 100 }], 'fail');
  assert.throws(() => evaluate(failure, null, approved, develop), /"step":"download"/);
  assert.throws(() => evaluate('no frame', null, approved, develop), /WINDOW-BEGIN/);
  assert.throws(() => evaluate(prepared, null, approved, develop), /no stage 2/);
  assert.throws(() => evaluate(prepared, framed([tuple()], 'fail'), approved, develop), /guest reported fail/);
  assert.throws(() => evaluate(prepared, measured(baseline.slice(0, -1)), approved, develop), /counts/);
  assert.throws(() => evaluate(prepared, measured(baseline, tuple(), { kind: 'done', calibrate: 10, sweep: 3, seed: '1' }), approved, develop), /seed/);
  assert.throws(() => evaluate(prepared, framed(['x'], 'ok').replace('"x"', '{not json'), approved, develop), /not JSON/);
});

void test('#143-a sample validity: seq wrap, empty or partial push, double send, lost event, drop leak', () => {
  const sweep = (overrides: Record<string, unknown>, delta = 1600) =>
    evaluate(prepared, measured([...baseline.slice(0, -1), trial('sweep', 2, delta, 400, overrides)]), approved, develop);
  const counts = (overrides: Record<string, unknown>) => {
    const summary = sweep(overrides);
    return summary.run_class === 'inventory' ? assert.fail() : summary.sweep.counts;
  };
  assert.equal(counts({}).valid, 3, 'payload counted across the seq wrap');
  assert.equal(counts({ seq_after: SEQ }).invalid, 1, 'empty push copies no payload');
  assert.equal(counts({ seq_after: (SEQ + 512) % 2 ** 32 }).invalid, 1, 'partial push');
  assert.equal(counts({ pushes: 2 }).invalid, 1, 'second push');
  assert.equal(counts({ exits: 0 }).invalid, 1, 'lost fexit event');
  assert.equal(counts({ received_bytes: 0 }).invalid, 1, 'recorder saw nothing');
  assert.equal(counts({ t_push_entry: '999999999000' }).invalid, 1, 'push before the clock read');
  assert.equal(counts({ verdicts: 2 }).invalid, 1, 'second verdict');
  // Any invalid sample keeps the run out of evidence (F-05).
  assert.equal(sweep({ pushes: 2 }).run_class, 'candidate');
  const leak = sweep({ received_bytes: 10 }, 500);
  assert.equal(leak.run_class === 'inventory' ? -1 : leak.sweep.counts.drop_leak, 1, 'bytes after a DROP verdict are reported');
  // Calibration alone cannot carry a run: no valid sweep sample is invalid evidence (F-05).
  assert.throws(() => evaluate(prepared, measured([...baseline.slice(0, -3), ...baseline.slice(-3).map(entry => ({ ...entry, pushes: 9 }))]),
    approved, develop), /no valid sweep sample/);
  assert.throws(() => sweep({ t_pass: '1.5' }), /decimal ns/);
});
