import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { z } from 'zod';
import { canonicalDigest } from '../src/contracts/digests.ts';

// #143-a: validates the guest's framed ttyS1 output against tools/brain-dispatch/approved-guest.json and reduces it
// to a summary. oracle_kind is always `natural`: the samples carry no forced barrier, so the F-05 barrier outcome is
// `not-proved` by construction (Astra rulings D3/D5, workspace astra-143-deviations.md). t_pass is the guard's clock
// read taken before it returns SK_PASS, so a push entry at or after the deadline is reported only as an interval
// observation about the verdict-only control, never as proof that a payload passed after expiry.

const sha256 = z.string().regex(/^[0-9a-f]{64}$/);
const archive = z.object({ package: z.string().min(1), version: z.string().min(1), sha256 }).strict();
export const Manifest = z.object({
  schemaVersion: z.literal(1),
  purpose: z.string(),
  approval: z.object({
    approvedBy: z.string().min(1).nullable(), approvedAt: z.string().min(1).nullable(), contentSha256: sha256.nullable(), note: z.string(),
  }).strict(),
  image: z.object({ release: z.string(), url: z.url(), sha256 }).strict(),
  kernel: z.object({
    abi: z.string().min(1), version: z.string().min(1), imageSha256: sha256, modulesSha256: sha256,
    systemMapSha256: sha256, configSha256: sha256,
    buildId: z.string().regex(/^[0-9a-f]{40}$/).nullable(), btfSha256: sha256.nullable(),
  }).strict(),
  apt: z.object({ snapshot: z.string().regex(/^\d{8}T\d{6}Z$/), uri: z.url(), packages: z.array(z.string().min(1)).min(1) }).strict(),
  archives: z.array(archive).min(1).nullable(),
  measurement: z.object({ calibrate: z.int().min(10), sweep: z.int().min(1), seed: z.string().regex(/^\d+$/) }).strict(),
}).strict();
export type Manifest = z.infer<typeof Manifest>;
export type RunContext = { ref: string; event: string; sha: string; runId?: string | undefined; runAttempt?: string | undefined };

type Archive = z.infer<typeof archive>;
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

/** Digest of everything the Owner approves: the manifest without its approval block (S-147-01). */
export function manifestContentDigest(manifest: Manifest): string {
  const { approval: _approval, ...content } = manifest;
  void _approval;
  return canonicalDigest(content);
}

function parseManifest(value: unknown): Manifest {
  const parsed = Manifest.safeParse(value);
  if (!parsed.success) throw new EvidenceError(`manifest: ${parsed.error.issues.map(issue => issue.path.join('.')).join(', ')}`);
  return parsed.data;
}

function approvalError(manifest: Manifest, requireApproval: boolean): string | null {
  const { approvedBy, approvedAt, contentSha256 } = manifest.approval;
  if (requireApproval && (!approvedBy || !approvedAt || contentSha256 === null)) {
    return 'manifest is not Owner-approved: no guest run';
  }
  if (contentSha256 !== null && contentSha256 !== manifestContentDigest(manifest)) {
    return 'manifest content changed after approval: approve the new content';
  }
  return null;
}

/** Privileged guest runs require Owner approval bound to the exact manifest content (ruling D2). */
export function readManifest(value: unknown, requireApproval: boolean): Manifest {
  const manifest = parseManifest(value);
  const error = approvalError(manifest, requireApproval);
  if (error !== null) throw new EvidenceError(error);
  return manifest;
}

const ns = (value: unknown, field: string): bigint => {
  if (typeof value !== 'string' || !/^-?\d+$/.test(value)) throw new EvidenceError(`${field} is not a decimal ns string`);
  return BigInt(value);
};

const kindOf = (record: unknown) => (record as { kind?: unknown }).kind;

/** The last WINDOW-BEGIN..WINDOW-END frame; a failure frame raises with the guest's own stage/step record. */
function frame(serial: string, ends: readonly string[]): { records: unknown[]; end: string } {
  const lines = serial.split(/\r?\n/).map(line => line.trim());
  const begin = lines.lastIndexOf('WINDOW-BEGIN');
  if (begin < 0) throw new EvidenceError('no WINDOW-BEGIN on ttyS1');
  const body = lines.slice(begin + 1);
  const at = body.findIndex(line => line.startsWith('WINDOW-END'));
  if (at < 0) throw new EvidenceError('no WINDOW-END on ttyS1');
  const records = body.slice(0, at).filter(Boolean).map((line, i) => {
    try { return JSON.parse(line) as unknown; } catch { throw new EvidenceError(`line ${i + 1} is not JSON`); }
  });
  const end = body[at]!.slice('WINDOW-END '.length);
  if (!ends.includes(end)) {
    const failed = records.find(record => kindOf(record) === 'error');
    throw new EvidenceError(`guest reported ${end}: ${failed ? JSON.stringify(failed) : 'no error record'}`);
  }
  return { records, end };
}

const sortArchives = (list: Archive[]) => [...list].sort((a, b) => a.package.localeCompare(b.package) || a.version.localeCompare(b.version));
const sameArchives = (a: Archive[], b: Archive[]) => JSON.stringify(sortArchives(a)) === JSON.stringify(sortArchives(b));

function checkTuple(tuple: Tuple | undefined, manifest: Manifest) {
  if (!tuple) throw new EvidenceError('no tuple record');
  const want: [string, unknown, unknown][] = [
    ['release', tuple.release, manifest.kernel.abi],
    ['system_map_sha256', tuple.system_map_sha256, manifest.kernel.systemMapSha256],
    ['config_sha256', tuple.config_sha256, manifest.kernel.configSha256],
    ['tcp_bpf_push_symbols', tuple.tcp_bpf_push_symbols, 1],
    ['tcp_bpf_push_clones', tuple.tcp_bpf_push_clones, 0],
    ['clock', tuple.clock, 'CLOCK_MONOTONIC'],
    ['network', tuple.network, 'none'],
  ];
  // Check each available pin even when the other is pending Owner review.
  if (manifest.kernel.buildId !== null) want.push(['build_id', tuple.build_id, manifest.kernel.buildId]);
  if (manifest.kernel.btfSha256 !== null) want.push(['btf_sha256', tuple.btf_sha256, manifest.kernel.btfSha256]);
  for (const [field, got, expected] of want) {
    if (got !== expected) throw new EvidenceError(`tuple ${field} is ${JSON.stringify(got)}, approved ${JSON.stringify(expected)}`);
  }
  if (manifest.archives === null || !sameArchives(tuple.archives, manifest.archives)) {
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

function phaseStats(trials: Trial[]) {
  const kinds = trials.map(trial => ({ trial, kind: classify(trial) }));
  const valid = kinds.filter(entry => entry.kind === 'valid').map(entry => entry.trial);
  const gaps = valid.map(trial => ns(trial.t_push_entry, 't_push_entry') - ns(trial.t_pass, 't_pass'))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const late = valid.filter(trial => ns(trial.t_push_entry, 't_push_entry') >= ns(trial.deadline, 'deadline'));
  const straddling = valid.filter(trial => {
    const deadline = ns(trial.deadline, 'deadline');
    return ns(trial.t_push_entry, 't_push_entry') < deadline && deadline <= ns(trial.t_exit, 't_exit');
  });
  return {
    counts: {
      trials: trials.length, valid: valid.length,
      drop: kinds.filter(entry => entry.kind === 'drop').length,
      drop_leak: kinds.filter(entry => entry.kind === 'drop-leak').length,
      invalid: kinds.filter(entry => entry.kind === 'invalid').length,
    },
    clock_read_to_push_entry_ns: gaps.length ? {
      min: String(gaps[0]), p50: String(quantile(gaps, 0.5)), p90: String(quantile(gaps, 0.9)),
      p99: String(quantile(gaps, 0.99)), max: String(gaps[gaps.length - 1]),
    } : null,
    push_entry_at_or_after_deadline: late.length,
    push_interval_straddles_deadline: straddling.length,
    late_examples: late.slice(0, 5).map(trial => ({ index: trial.index, deadline: trial.deadline, t_pass: trial.t_pass,
      t_push_entry: trial.t_push_entry, t_exit: trial.t_exit })),
  };
}

function atBoundThreshold(record: unknown): boolean {
  if (kindOf(record) !== 'f05-threshold-vector') return false;
  const vector = record as { k_ns: unknown; deadline_ns: unknown; bound_ns: unknown };
  const k = ns(vector.k_ns, 'k_ns');
  const deadline = ns(vector.deadline_ns, 'deadline_ns');
  const bound = ns(vector.bound_ns, 'bound_ns');
  return bound >= 0n && bound <= deadline && k === deadline - bound;
}

const common = (context: RunContext, manifest: Manifest) => ({
  schema_version: 1, oracle_kind: 'natural' as const, barrier_outcome: 'not-proved' as const,
  barrier_reason: 'natural samples carry no forced barrier between verdict and accept (Astra D3)',
  run: { ref: context.ref, event: context.event, sha: context.sha, run_id: context.runId ?? null,
    run_attempt: context.runAttempt ?? null },
  manifest_content_sha256: manifestContentDigest(manifest),
});

/** prepare = ttyS1 of the networked boot; window = ttyS1 of the network-less boot (absent after inventory). */
export function evaluate(prepare: string, window: string | null, manifest: Manifest, context: RunContext) {
  const stage1 = frame(prepare, ['prepared', 'inventory']);
  if (stage1.end === 'inventory') {
    if (manifest.archives !== null) throw new EvidenceError('inventory frame while the manifest pins archives');
    const inventory = stage1.records.find(record => kindOf(record) === 'inventory') as { archives?: unknown } | undefined;
    const archives = z.array(archive).min(1).safeParse(inventory?.archives);
    if (!archives.success) throw new EvidenceError('inventory record is missing or malformed');
    return { ...common(context, manifest), run_class: 'inventory' as const, archives: sortArchives(archives.data) };
  }
  if (window === null) throw new EvidenceError('stage 1 prepared but there is no stage 2 output');
  const { records } = frame(window, ['ok']);
  const tuple = records.find(record => kindOf(record) === 'tuple') as Tuple | undefined;
  checkTuple(tuple, manifest);
  const trials = records.filter(record => kindOf(record) === 'trial') as Trial[];
  const done = records.find(record => kindOf(record) === 'done') as { calibrate: number; sweep: number; seed: string } | undefined;
  if (!done) throw new EvidenceError('no done record');
  const { calibrate, sweep, seed } = manifest.measurement;
  const byPhase = (phase: Trial['phase']) => trials.filter(trial => trial.phase === phase);
  if (done.calibrate !== calibrate || done.sweep !== sweep || done.seed !== seed
    || byPhase('calibrate').length !== calibrate || byPhase('sweep').length !== sweep) {
    throw new EvidenceError('trial counts or seed differ from the approved measurement');
  }
  const calibration = phaseStats(byPhase('calibrate'));
  const sweepStats = phaseStats(byPhase('sweep'));
  if (sweepStats.counts.valid === 0) throw new EvidenceError('no valid sweep sample');
  // This natural verifier has no certificate for B. An optional arithmetic vector only diagnoses strict equality.
  const f05Diagnostics = ['missing-applicable-bound'];
  if (records.some(atBoundThreshold)) f05Diagnostics.push('verdict-at-bound-threshold');
  if (calibration.push_interval_straddles_deadline || sweepStats.push_interval_straddles_deadline) {
    f05Diagnostics.push('first-accept-before-deadline-unproved');
  }
  const candidateReasons = [
    ...(approvalError(manifest, true) !== null ? ['manifest not approved'] : []),
    ...(manifest.kernel.buildId === null ? ['missing build_id pin'] : []),
    ...(manifest.kernel.btfSha256 === null ? ['missing btf_sha256 pin'] : []),
    ...(calibration.counts.invalid || sweepStats.counts.invalid ? ['invalid samples'] : []),
    ...(calibration.counts.drop_leak || sweepStats.counts.drop_leak ? ['DROP leak'] : []),
    ...(context.ref === 'refs/heads/develop' && context.event === 'workflow_dispatch' ? [] : ['not a develop dispatch']),
  ];
  return {
    ...common(context, manifest),
    run_class: candidateReasons.length === 0 ? 'evidence' as const : 'candidate' as const,
    candidate_reasons: candidateReasons,
    f05_diagnostics: f05Diagnostics,
    tuple: { release: tuple!.release, build_id: tuple!.build_id, system_map_sha256: tuple!.system_map_sha256,
      config_sha256: tuple!.config_sha256, btf_sha256: tuple!.btf_sha256, archives: tuple!.archives.length },
    calibration, sweep: sweepStats,
  };
}

if (import.meta.main) {
  const [command, ...args] = process.argv.slice(2);
  const read = (path: string) => readFileSync(path, 'utf8');
  try {
    if (command === 'manifest' && args.length === 1) {
      readManifest(JSON.parse(read(args[0]!)), true);
    } else if (command === 'digest' && args.length === 1) {
      // Prints the content digest the Owner writes into approval.contentSha256 when approving.
      console.log(manifestContentDigest(parseManifest(JSON.parse(read(args[0]!)))));
    } else if (command === 'evaluate' && args.length === 4) {
      const [prepare, window, manifestPath, out] = args as [string, string, string, string];
      const context = { ref: process.env.GITHUB_REF ?? '', event: process.env.GITHUB_EVENT_NAME ?? '', sha: process.env.GITHUB_SHA ?? '',
        runId: process.env.GITHUB_RUN_ID, runAttempt: process.env.GITHUB_RUN_ATTEMPT };
      let stage2: string | null = null;
      try { stage2 = read(window); } catch { stage2 = null; }
      const summary = evaluate(read(prepare), stage2, readManifest(JSON.parse(read(manifestPath)), true), context);
      writeFileSync(out, `${JSON.stringify(summary, null, 2)}\n`);
      const { GITHUB_STEP_SUMMARY } = process.env;
      if (GITHUB_STEP_SUMMARY) {
        appendFileSync(GITHUB_STEP_SUMMARY, `## #143-a window measurement\n\n- run_class: ${summary.run_class}\n`
          + `- barrier_outcome: ${summary.barrier_outcome} (${summary.barrier_reason})\n\n`
          + `\`\`\`json\n${JSON.stringify(summary, null, 2)}\n\`\`\`\n`);
      }
    } else {
      console.error('usage: brain-dispatch-window-evidence.ts manifest|digest <approved-guest.json>\n'
        + '       brain-dispatch-window-evidence.ts evaluate <prepare.log> <window.log> <approved-guest.json> <summary.json>');
      process.exit(64);
    }
  } catch (error) {
    if (!(error instanceof EvidenceError)) throw error;
    console.error(`invalid evidence: ${error.message}`);
    process.exit(1);
  }
}
