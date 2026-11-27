import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';

// #143-a: validates the guest's framed ttyS1 output against tools/brain-dispatch/approved-guest.json and reduces it
// to a summary. oracle_kind is always `natural`: the samples carry no forced barrier, so the F-05 barrier outcome is
// `not-proved` by construction (Astra rulings D3/D5, workspace astra-143-deviations.md). A late push entry is an
// observation about the verdict-only control, never a pass or fail of the primitive.

export type Manifest = {
  approval: { approvedBy: string | null; approvedAt: string | null };
  kernel: { abi: string; systemMapSha256: string; configSha256: string; buildId: string | null; btfSha256: string | null };
  archives: { package: string; version: string; sha256: string }[] | null;
  measurement: { calibrate: number; sweep: number; seed: string };
};
export type RunContext = { ref: string; event: string; sha: string };

type Archive = { package: string; version: string; sha256: string };
type Tuple = {
  kind: 'tuple'; release: string; build_id: string; system_map_sha256: string; config_sha256: string; btf_sha256: string;
  tcp_bpf_push_symbols: number; tcp_bpf_push_clones: number; clock: string; network: string; archives: Archive[];
};
type Trial = {
  kind: 'trial'; phase: 'calibrate' | 'sweep'; index: number; local_port: number; cookie: string; delta_ns: string;
  t0: string; deadline: string; t_pass: string; t_push_entry: string; t_exit: string; seq_before: number; seq_after: number;
  verdicts: number; passes: number; pushes: number; exits: number; payload_bytes: number; sent: number;
  send_errno: number; received_bytes: number;
};

export class EvidenceError extends Error {}

const ns = (value: unknown, field: string): bigint => {
  if (typeof value !== 'string' || !/^-?\d+$/.test(value)) throw new EvidenceError(`${field} is not a decimal ns string`);
  return BigInt(value);
};

function frame(serial: string): unknown[] {
  const lines = serial.split(/\r?\n/).map(line => line.trim());
  const begin = lines.lastIndexOf('WINDOW-BEGIN');
  if (begin < 0) throw new EvidenceError('no WINDOW-BEGIN on ttyS1');
  const body = lines.slice(begin + 1);
  const end = body.findIndex(line => line.startsWith('WINDOW-END'));
  if (end < 0) throw new EvidenceError('no WINDOW-END on ttyS1');
  const records = body.slice(0, end).filter(Boolean).map((line, i) => {
    try { return JSON.parse(line) as unknown; } catch { throw new EvidenceError(`line ${i + 1} is not JSON`); }
  });
  const failed = records.find(record => (record as { kind?: string }).kind === 'error');
  if (body[end] !== 'WINDOW-END ok') {
    throw new EvidenceError(`guest reported failure: ${failed ? JSON.stringify(failed) : body[end]}`);
  }
  return records;
}

const sortArchives = (list: Archive[]) => [...list].sort((a, b) => a.package.localeCompare(b.package) || a.version.localeCompare(b.version));

function checkTuple(tuple: Tuple | undefined, manifest: Manifest) {
  if (!tuple) throw new EvidenceError('no tuple record');
  const want: [string, unknown, unknown][] = [
    ['release', tuple.release, manifest.kernel.abi],
    ['system_map_sha256', tuple.system_map_sha256, manifest.kernel.systemMapSha256],
    ['config_sha256', tuple.config_sha256, manifest.kernel.configSha256],
    ['tcp_bpf_push_symbols', tuple.tcp_bpf_push_symbols, 1],
    ['tcp_bpf_push_clones', tuple.tcp_bpf_push_clones, 0],
    ['clock', tuple.clock, 'CLOCK_MONOTONIC'],
    ['network', tuple.network, 'loopback-only'],
  ];
  if (manifest.kernel.buildId !== null) want.push(['build_id', tuple.build_id, manifest.kernel.buildId]);
  if (manifest.kernel.btfSha256 !== null) want.push(['btf_sha256', tuple.btf_sha256, manifest.kernel.btfSha256]);
  for (const [field, got, expected] of want) {
    if (got !== expected) throw new EvidenceError(`tuple ${field} is ${JSON.stringify(got)}, approved ${JSON.stringify(expected)}`);
  }
  if (manifest.archives !== null
    && JSON.stringify(sortArchives(tuple.archives)) !== JSON.stringify(sortArchives(manifest.archives))) {
    throw new EvidenceError('installed archives differ from the approved inventory');
  }
}

const mod32 = (value: number) => ((value % 2 ** 32) + 2 ** 32) % 2 ** 32;

/** A sample is valid only when one verdict passed, one push copied exactly the payload, and the order holds. */
function classify(trial: Trial): 'valid' | 'drop' | 'drop-leak' | 'invalid' {
  const pass = ns(trial.t_pass, 't_pass');
  if (trial.verdicts === 1 && trial.passes === 0 && pass === 0n) {
    return trial.pushes === 0 && trial.received_bytes === 0 ? 'drop' : 'drop-leak';
  }
  const entry = ns(trial.t_push_entry, 't_push_entry');
  const exit = ns(trial.t_exit, 't_exit');
  const deadline = ns(trial.deadline, 'deadline');
  const ok = trial.verdicts === 1 && trial.passes === 1 && trial.pushes === 1 && trial.exits === 1
    && pass > 0n && pass < deadline && pass <= entry && entry <= exit
    && mod32(trial.seq_after - trial.seq_before) === trial.payload_bytes
    && trial.sent === trial.payload_bytes && trial.received_bytes === trial.payload_bytes;
  return ok ? 'valid' : 'invalid';
}

const quantile = (sorted: bigint[], q: number) => sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))]!;

export function evaluate(serial: string, manifest: Manifest, context: RunContext) {
  const records = frame(serial);
  const tuple = records.find(record => (record as { kind?: string }).kind === 'tuple') as Tuple | undefined;
  checkTuple(tuple, manifest);
  const trials = records.filter(record => (record as { kind?: string }).kind === 'trial') as Trial[];
  const done = records.find(record => (record as { kind?: string }).kind === 'done') as
    { calibrate: number; sweep: number; seed: string } | undefined;
  if (!done) throw new EvidenceError('no done record');
  const { calibrate, sweep, seed } = manifest.measurement;
  const count = (phase: Trial['phase']) => trials.filter(trial => trial.phase === phase).length;
  if (done.calibrate !== calibrate || done.sweep !== sweep || done.seed !== seed
    || count('calibrate') !== calibrate || count('sweep') !== sweep) {
    throw new EvidenceError('trial counts or seed differ from the approved measurement');
  }

  const kinds = trials.map(trial => ({ trial, kind: classify(trial) }));
  const valid = kinds.filter(entry => entry.kind === 'valid').map(entry => entry.trial);
  if (!valid.length) throw new EvidenceError('no valid sample');
  const gaps = valid.map(trial => ns(trial.t_push_entry, 't_push_entry') - ns(trial.t_pass, 't_pass'))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const late = valid.filter(trial => ns(trial.t_push_entry, 't_push_entry') >= ns(trial.deadline, 'deadline'));
  const approved = manifest.approval.approvedBy !== null && manifest.archives !== null
    && manifest.kernel.buildId !== null && manifest.kernel.btfSha256 !== null;
  const evidence = approved && context.ref === 'refs/heads/develop' && context.event === 'workflow_dispatch';
  return {
    schema_version: 1,
    oracle_kind: 'natural' as const,
    run_class: evidence ? 'evidence' as const : 'candidate' as const,
    barrier_outcome: 'not-proved' as const,
    barrier_reason: 'natural samples carry no forced barrier between verdict and accept (Astra D3)',
    run: { ref: context.ref, event: context.event, sha: context.sha },
    tuple: tuple && { release: tuple.release, build_id: tuple.build_id, system_map_sha256: tuple.system_map_sha256,
      config_sha256: tuple.config_sha256, btf_sha256: tuple.btf_sha256, archives: tuple.archives.length },
    counts: {
      trials: trials.length, valid: valid.length,
      drop: kinds.filter(entry => entry.kind === 'drop').length,
      drop_leak: kinds.filter(entry => entry.kind === 'drop-leak').length,
      invalid: kinds.filter(entry => entry.kind === 'invalid').length,
    },
    verdict_to_push_entry_ns: {
      min: String(gaps[0]), p50: String(quantile(gaps, 0.5)), p90: String(quantile(gaps, 0.9)),
      p99: String(quantile(gaps, 0.99)), max: String(gaps[gaps.length - 1]),
    },
    push_entry_at_or_after_deadline: late.length,
    late_examples: late.slice(0, 5).map(trial => ({ phase: trial.phase, index: trial.index, deadline: trial.deadline,
      t_pass: trial.t_pass, t_push_entry: trial.t_push_entry, t_exit: trial.t_exit })),
  };
}

if (import.meta.main) {
  const [serialPath, manifestPath, outPath] = process.argv.slice(2);
  if (!serialPath || !manifestPath || !outPath) {
    console.error('usage: brain-dispatch-window-evidence.ts <ttyS1.log> <approved-guest.json> <summary.json>');
    process.exit(64);
  }
  const context = { ref: process.env.GITHUB_REF ?? '', event: process.env.GITHUB_EVENT_NAME ?? '', sha: process.env.GITHUB_SHA ?? '' };
  try {
    const summary = evaluate(readFileSync(serialPath, 'utf8'), JSON.parse(readFileSync(manifestPath, 'utf8')) as Manifest, context);
    writeFileSync(outPath, `${JSON.stringify(summary, null, 2)}\n`);
    const { GITHUB_STEP_SUMMARY } = process.env;
    if (GITHUB_STEP_SUMMARY) {
      appendFileSync(GITHUB_STEP_SUMMARY, `## #143-a window measurement\n\n- run_class: ${summary.run_class}\n`
        + `- barrier_outcome: ${summary.barrier_outcome} (${summary.barrier_reason})\n`
        + `- valid samples: ${summary.counts.valid}/${summary.counts.trials}, drop leaks: ${summary.counts.drop_leak}\n`
        + `- verdict→push entry ns: ${JSON.stringify(summary.verdict_to_push_entry_ns)}\n`
        + `- push entry at/after deadline: ${summary.push_entry_at_or_after_deadline}\n`);
    }
  } catch (error) {
    if (!(error instanceof EvidenceError)) throw error;
    console.error(`invalid evidence: ${error.message}`);
    process.exit(1);
  }
}
