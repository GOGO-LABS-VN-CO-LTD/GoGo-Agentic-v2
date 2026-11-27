import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { EvidenceError, evaluate } from '../../tools/brain-dispatch-window-evidence.ts';
import type { Manifest } from '../../tools/brain-dispatch-window-evidence.ts';

const approvedFile = JSON.parse(readFileSync(new URL('../../tools/brain-dispatch/approved-guest.json', import.meta.url), 'utf8')) as Manifest;
const archives = [{ package: 'clang', version: '1:18.0-59~exp2', sha256: 'a'.repeat(64) }];
const small = { ...approvedFile, measurement: { calibrate: 2, sweep: 3, seed: '143' } };
const approved: Manifest = { ...small, approval: { approvedBy: 'owner', approvedAt: '2026-11-27' }, archives,
  kernel: { ...small.kernel, buildId: 'b'.repeat(40), btfSha256: 'c'.repeat(64) } };
const develop = { ref: 'refs/heads/develop', event: 'workflow_dispatch', sha: 'd'.repeat(40) };

const tuple = (overrides: Record<string, unknown> = {}) => ({ kind: 'tuple', release: '6.8.0-151-generic', build_id: 'b'.repeat(40),
  system_map_sha256: approvedFile.kernel.systemMapSha256, config_sha256: approvedFile.kernel.configSha256, btf_sha256: 'c'.repeat(64),
  tcp_bpf_push_symbols: 1, tcp_bpf_push_clones: 0, clock: 'CLOCK_MONOTONIC', network: 'loopback-only', archives, ...overrides });

// A passing trial: verdict at t0+1000, push entry +gap, exit +gap+300; deadline t0+delta.
function trial(phase: 'calibrate' | 'sweep', index: number, delta: number, gap = 400, overrides: Record<string, unknown> = {}) {
  const t0 = 1_000_000_000_000n;
  const pass = t0 + 1000n;
  const passed = BigInt(delta) > 1000n;
  return { kind: 'trial', phase, index, local_port: 40000 + index, cookie: String(9000 + index), delta_ns: String(delta),
    t0: String(t0), deadline: String(t0 + BigInt(delta)), t_pass: passed ? String(pass) : '0',
    t_push_entry: passed ? String(pass + BigInt(gap)) : '0', t_exit: passed ? String(pass + BigInt(gap) + 300n) : '0',
    seq_before: 4294966800, seq_after: passed ? (4294966800 + 1024) % 2 ** 32 : 4294966800, verdicts: 1,
    passes: passed ? 1 : 0, pushes: passed ? 1 : 0, exits: passed ? 1 : 0, payload_bytes: 1024,
    sent: passed ? 1024 : -1, send_errno: passed ? 0 : 13, received_bytes: passed ? 1024 : 0, ...overrides };
}

function serial(records: unknown[], end = 'WINDOW-END ok') {
  return ['boot noise', 'WINDOW-BEGIN', ...records.map(record => JSON.stringify(record)), end, ''].join('\n');
}
const run = (trials: unknown[], t = tuple()) => serial([t, { kind: 'calibration', good: 2 }, ...trials,
  { kind: 'done', calibrate: 2, sweep: 3, seed: '143' }]);
const baseline = [trial('calibrate', 0, 1e9), trial('calibrate', 1, 1e9), trial('sweep', 0, 1200), trial('sweep', 1, 1600),
  trial('sweep', 2, 500)];

void test('#143-a natural run: candidate unless develop dispatch with an approved manifest; barrier never proved', () => {
  const summary = evaluate(run(baseline), approved, develop);
  assert.equal(summary.run_class, 'evidence');
  assert.equal(summary.oracle_kind, 'natural');
  assert.equal(summary.barrier_outcome, 'not-proved');
  assert.deepEqual(summary.counts, { trials: 5, valid: 4, drop: 1, drop_leak: 0, invalid: 0 });
  // deadline t0+1200 lies after the verdict (t0+1000) and at/before the push entry (t0+1400): one late entry.
  assert.equal(summary.push_entry_at_or_after_deadline, 1);
  assert.equal(summary.verdict_to_push_entry_ns.max, '400');
  assert.equal(evaluate(run(baseline), approved, { ...develop, ref: 'refs/heads/feature/x' }).run_class, 'candidate');
  assert.equal(evaluate(run(baseline), approved, { ...develop, event: 'pull_request' }).run_class, 'candidate');
  assert.equal(evaluate(run(baseline), { ...approved, approval: { approvedBy: null, approvedAt: null } }, develop).run_class, 'candidate');
  // Inventory mode (no archive lock yet) is never evidence.
  assert.equal(evaluate(run(baseline), { ...approved, archives: null }, develop).run_class, 'candidate');
});

void test('#143-a rejects a tuple that is not the approved kernel', () => {
  for (const bad of [{ release: '6.8.0-147-generic' }, { system_map_sha256: 'e'.repeat(64) }, { config_sha256: 'e'.repeat(64) },
    { tcp_bpf_push_symbols: 0 }, { tcp_bpf_push_clones: 1 }, { network: 'up' }, { build_id: 'f'.repeat(40) },
    { btf_sha256: 'f'.repeat(64) }, { archives: [] }]) {
    assert.throws(() => evaluate(run(baseline, tuple(bad)), approved, develop), EvidenceError, JSON.stringify(bad));
  }
  // Unapproved build id / BTF are recorded, not enforced (first inventory run fills them in).
  assert.doesNotThrow(() => evaluate(run(baseline, tuple({ build_id: 'f'.repeat(40) })), small, develop));
});

void test('#143-a rejects a framing, count or seed mismatch and a guest failure', () => {
  assert.throws(() => evaluate('no frame', approved, develop), /WINDOW-BEGIN/);
  assert.throws(() => evaluate(serial([tuple()], 'WINDOW-END fail'), approved, develop), /guest reported failure/);
  assert.throws(() => evaluate(run(baseline.slice(0, 4)), approved, develop), /counts/);
  assert.throws(() => evaluate(serial([tuple(), ...baseline, { kind: 'done', calibrate: 2, sweep: 3, seed: '1' }]), approved, develop), /seed/);
  assert.throws(() => evaluate(serial(['x']).replace('"x"', '{not json'), approved, develop), /not JSON/);
});

void test('#143-a sample validity: seq wrap, empty or partial push, double send, lost event, drop leak', () => {
  const sample = (overrides: Record<string, unknown>) => evaluate(run([...baseline.slice(0, 4), trial('sweep', 2, 1600, 400, overrides)]), approved, develop).counts;
  // seq_before near 2^32: the payload still counts after wrap (baseline already wraps).
  assert.equal(sample({}).valid, 5);
  assert.equal(sample({ seq_after: 4294966800 }).invalid, 1, 'empty push copies no payload');
  assert.equal(sample({ seq_after: (4294966800 + 512) % 2 ** 32 }).invalid, 1, 'partial push');
  assert.equal(sample({ pushes: 2 }).invalid, 1, 'second push');
  assert.equal(sample({ exits: 0 }).invalid, 1, 'lost fexit event');
  assert.equal(sample({ received_bytes: 0 }).invalid, 1, 'recorder saw nothing');
  assert.equal(sample({ t_push_entry: '999999999000' }).invalid, 1, 'push before verdict');
  assert.equal(sample({ verdicts: 2 }).invalid, 1, 'second verdict');
  const leak = evaluate(run([...baseline.slice(0, 4), trial('sweep', 2, 500, 400, { received_bytes: 10 })]), approved, develop).counts;
  assert.equal(leak.drop_leak, 1, 'bytes after a DROP verdict are reported, not hidden');
  assert.throws(() => evaluate(run(baseline.map(entry => ({ ...entry, pushes: 9 }))), approved, develop), /no valid sample/);
  assert.throws(() => evaluate(run([...baseline.slice(0, 4), trial('sweep', 2, 1600, 400, { t_pass: '1.5' })]), approved, develop), /decimal ns/);
});
