import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { manifestContentDigest, readManifest } from '../../tools/brain-dispatch-window-evidence.ts';

const cli = fileURLToPath(new URL('../../tools/brain-dispatch-window-evidence.ts', import.meta.url));
const manifestPath = new URL('../../tools/brain-dispatch/approved-guest.json', import.meta.url);
const pinned = readManifest(JSON.parse(readFileSync(manifestPath, 'utf8')), false);
const measurement = { calibrate: 10, sweep: 1, seed: '143' };
const fixture = { ...pinned, measurement };
// Populate the parser's approval fields for the reduced frame. This is not an approval or qualification receipt.
const manifest = { ...fixture, approval: {
  approvedBy: 'offline-parser-fixture', approvedAt: '2026-11-27', contentSha256: manifestContentDigest(fixture),
  note: 'Local CLI parser fixture only',
} };
const tuple = {
  kind: 'tuple', release: pinned.kernel.abi, build_id: pinned.kernel.buildId,
  system_map_sha256: pinned.kernel.systemMapSha256, config_sha256: pinned.kernel.configSha256,
  btf_sha256: pinned.kernel.btfSha256, tcp_bpf_push_symbols: 1, tcp_bpf_push_clones: 0,
  clock: 'CLOCK_MONOTONIC', network: 'none', archives: pinned.archives,
};

// Timing and payload counters from run 45942541274, sweep trial 58.
const earlyPush = {
  kind: 'trial', phase: 'sweep', index: 58, t0: '16938504834', deadline: '16938507083',
  t_pass: '16938505345', t_push_entry: '16938505405', t_exit: '16938506928',
  seq_before: 1242900406, seq_after: 1242901430, verdicts: 1, passes: 1, pushes: 1, exits: 1,
  payload_bytes: 1024, sent: 1024, received_bytes: 1024,
};
const calibration = Array.from({ length: measurement.calibrate }, (_, index) => ({
  ...earlyPush, phase: 'calibrate', index, deadline: '17938504834',
}));
// Same run, sweep trial 4. The observed push interval crosses the deadline.
const straddlingPush = {
  ...earlyPush, index: 4, t0: '6699506921', deadline: '6699508580', t_pass: '6699507433',
  t_push_entry: '6699507483', t_exit: '6699508976', seq_before: 2796015529, seq_after: 2796016553,
};
// Hypothetical B for the strict inequality only. No provenance or qualification is implied.
const thresholdVector = {
  kind: 'f05-threshold-vector', k_ns: earlyPush.t_pass, deadline_ns: earlyPush.deadline, bound_ns: '1738',
};

const cases = [
  { description: 'pinned tuple lacks an applicable bound', sweep: earlyPush, vectors: [],
    expected: ['missing-applicable-bound'] },
  { description: 'K at D − B fails the strict threshold', sweep: earlyPush, vectors: [thresholdVector],
    expected: ['missing-applicable-bound', 'verdict-at-bound-threshold'] },
  { description: 'successful pre-deadline push entry leaves first accept unproved', sweep: straddlingPush, vectors: [],
    expected: ['missing-applicable-bound', 'first-accept-before-deadline-unproved'] },
];

for (const { description, sweep, vectors, expected } of cases) {
  void test(`F-05 CLI: ${description}`, t => {
    const dir = mkdtempSync(join(tmpdir(), 'f05-oracle-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const prepare = join(dir, 'prepare.log');
    const window = join(dir, 'window.log');
    const manifestFile = join(dir, 'manifest.json');
    const output = join(dir, 'summary.json');
    const records = [tuple, ...calibration, sweep, ...vectors, { kind: 'done', ...measurement }];
    writeFileSync(prepare, 'WINDOW-BEGIN\nWINDOW-END prepared\n');
    writeFileSync(window, ['WINDOW-BEGIN', ...records.map(record => JSON.stringify(record)), 'WINDOW-END ok', ''].join('\n'));
    writeFileSync(manifestFile, JSON.stringify(manifest));

    execFileSync(process.execPath, ['--import', 'tsx', cli, 'evaluate', prepare, window, manifestFile, output], {
      env: { ...process.env, GITHUB_REF: 'refs/heads/develop', GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_STEP_SUMMARY: '' },
    });
    const summary = JSON.parse(readFileSync(output, 'utf8')) as {
      run_class: string; oracle_kind: string; barrier_outcome: string; f05_diagnostics?: string[];
    };
    assert.equal(summary.run_class, 'evidence');
    assert.equal(summary.oracle_kind, 'natural');
    assert.equal(summary.barrier_outcome, 'not-proved');
    assert.deepEqual(summary.f05_diagnostics, expected);
  });
}
