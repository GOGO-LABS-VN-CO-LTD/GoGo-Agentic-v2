import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { createHash } from 'node:crypto';
import { guestTimeout, hostTimeout, runGuest } from '../../tools/trusted-admission/gate.ts';
import type { GuestHost } from '../../tools/trusted-admission/gate.ts';
import { v2UnitShard } from '../../tools/ci-shards.ts';
import { gateCommand, policySchema } from '../../tools/trusted-admission/contract.ts';
import { pilotNamesFor, pilotTap } from './temporal-tap-fixtures.ts';
import { unitTap } from './unit-tap-fixtures.ts';
import { acceptanceGates, acceptImage, acceptanceHostTimeout, acceptanceQemuTimeout, localImageHost } from '../../tools/trusted-admission/guest-image/accept.ts';

// GOGO-82 PR 3: the guest image build is a protected develop job; it never checks out or runs candidate code,
// and the publish credentials reach exactly one step.
const root = resolve(import.meta.dirname, '../..');
const text = readFileSync(join(root, '.github/workflows/guest-image-build.yml'), 'utf8');
const dir = join(root, 'tools/trusted-admission/guest-image');
const source = (name: string) => readFileSync(join(dir, name), 'utf8');
const scripts = ['build.sh', 'reports.sh', 'provision.sh', 'extra-lock.sh', 'publish.sh'];
const jobs = text.split('\njobs:\n')[1] ?? '';
const build = jobs.split('\n  build:\n')[1] ?? '';
// Step blocks of the build job, keyed by name (or action for unnamed `uses:` steps).
const steps = new Map(build.split(/\n(?= {6}- )/).slice(1).map(block => [
  /^ {6}- (?:name: (.+)|uses: (\S+))/.exec(block)?.slice(1).find(Boolean) ?? '', block,
]));
const step = (name: string) => {
  const block = steps.get(name);
  assert.ok(block, `missing step ${name}`);
  return block;
};
const upload = 'Upload qcow2 to the public bucket';

void test('GOGO-82 guest image build is dispatch-only with one optional extra_lock_sha input', () => {
  const triggers = text.split('\npermissions:\n')[0]?.split('\non:\n')[1] ?? '';
  assert.deepEqual(triggers.match(/^ {2}[a-z_]+:/gm), ['  workflow_dispatch:']);
  assert.deepEqual(triggers.match(/^ {6}[a-z_]+:$/gm), ['      extra_lock_sha:']);
  assert.match(triggers, /\n {8}required: false\n {8}default: ''\n {8}type: string\n?$/);
  assert.doesNotMatch(text, /^\s*(?:push|pull_request|pull_request_target|schedule|workflow_run|workflow_call|repository_dispatch):/m);
});

void test('GOGO-82 guest image build refuses every ref except develop', () => {
  assert.deepEqual(jobs.match(/^ {2}[a-z-]+:$/gm), ['  refuse:', '  build:']);
  assert.deepEqual(jobs.match(/^ {4}if: .*$/gm), [
    "    if: github.ref != 'refs/heads/develop'",
    "    if: github.ref == 'refs/heads/develop'",
  ]);
  assert.match(jobs.split('\n  build:\n')[0] ?? '', /\n {10}exit 1$/);
});

void test('GOGO-82 guest image build holds contents: read only', () => {
  assert.match(text, /\npermissions:\n {2}contents: read\nconcurrency:/);
  assert.equal((text.match(/permissions:/g) ?? []).length, 1);
  assert.doesNotMatch(text, /:\s+write\b|secrets: inherit|actions\/cache|\bcache:/);
});

void test('GOGO-82 guest image build checks out only the protected workflow commit, never candidate code', () => {
  assert.deepEqual(text.match(/^ +ref:.*$/gm), ['          ref: ${{ github.workflow_sha }}']);
  assert.equal((text.match(/actions\/checkout@/g) ?? []).length, 1);
  assert.match(step('actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683'), /\n {10}persist-credentials: false$/);
  assert.doesNotMatch(text, /pull_request\.|refs\/pull|head_sha|head_ref|persist-credentials: true|git checkout|git worktree/);
  for (const action of [...text.matchAll(/^\s+- uses: (\S+)$/gm)].map(match => match[1])) {
    assert.match(action ?? '', /^actions\/(?:checkout|setup-node|upload-artifact)@[0-9a-f]{40}$/);
  }
  // The extra commit reaches only the blob reader, through env, and is never a ref or a checkout.
  assert.deepEqual([...text.matchAll(/^.*inputs\.extra_lock_sha.*$/gm)].map(match => match[0].trim()), [
    "if: inputs.extra_lock_sha != ''",
    'EXTRA_LOCK_SHA: ${{ inputs.extra_lock_sha }}',
  ]);
  assert.match(step('Read extra lockfile blobs'), /run: bash tools\/trusted-admission\/guest-image\/extra-lock\.sh "\$EXTRA_LOCK_SHA" /);
  const reader = source('extra-lock.sh');
  assert.match(reader, /git init --quiet --bare /);
  assert.match(reader, /fetch --quiet --no-tags --depth=1 /);
  assert.deepEqual([...reader.matchAll(/git -C "\$git_dir" (\S+)/g)].map(match => match[1]), ['-c', 'cat-file', 'cat-file', 'show']);
  assert.doesNotMatch(reader.split('\n').filter(line => !line.startsWith('#')).join('\n'), /checkout|worktree|npm |node |bash "\$/);
});

void test('GOGO-82 guest image build binds the publish environment to the build job and secrets to the upload step', () => {
  assert.deepEqual(text.match(/^ +environment:.*$/gm), ['    environment: guest-image-publish']);
  assert.match(build, /^ {4}environment: guest-image-publish$/m);
  const block = step(upload);
  assert.deepEqual([...text.matchAll(/\$\{\{ secrets\.([A-Z0-9_]+) \}\}/g)].map(match => match[1]),
    ['R2_ACCOUNT_ID', 'R2_ACCESS_KEY_ID', 'R2_SECRET_ACCESS_KEY', 'R2_BUCKET', 'GUEST_IMAGE_BASE_URL']);
  assert.equal((text.match(/secrets\./g) ?? []).length, 5);
  assert.equal((block.match(/secrets\./g) ?? []).length, 5);
  assert.match(block, /\n {8}run: bash tools\/trusted-admission\/guest-image\/publish\.sh "\$RUNNER_TEMP\/guest-image"$/);
  assert.equal((text.match(/github\.token/g) ?? []).length, 1);
  assert.match(step('Read extra lockfile blobs'), /GH_TOKEN: \$\{\{ github\.token \}\}/);
  // Expressions reach scripts only through env, never interpolated into a run line.
  assert.doesNotMatch(text.split('\n').filter(line => /^\s+run:/.test(line)).join('\n'), /\$\{\{/);
  assert.doesNotMatch(text.split(/\n {8}run: \|\n/).slice(1).map(body => body.split(/\n {6}-/)[0]).join('\n'), /\$\{\{/);
});

void test('GOGO-82 the qcow2 is uploaded only after self-acceptance and is never an Actions artifact', () => {
  const order = [...steps.keys()];
  const index = (name: string) => order.indexOf(name);
  assert.ok(index('Enable KVM') < index('Build the guest image'));
  assert.ok(index('Build the guest image') < index('Self-acceptance on develop HEAD'));
  assert.ok(index('Self-acceptance on develop HEAD') < index(upload));
  assert.doesNotMatch(step(upload), /if:/);
  assert.doesNotMatch(step('Self-acceptance on develop HEAD'), /continue-on-error|if:/);
  assert.match(step('Self-acceptance on develop HEAD'), /node tools\/trusted-admission\/guest-image\/accept\.ts "\$RUNNER_TEMP\/guest-image\/guest\.qcow2" "\$sha" \\\n {12}"\$GITHUB_WORKSPACE" "\$EXPECTED_HEAD"/);
  const artifact = step('actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02');
  assert.match(artifact, /\n {10}path: \$\{\{ runner\.temp \}\}\/guest-image\/evidence\/\n/);
  assert.doesNotMatch(source('build.sh'), /\$evidence\/[^"]*\.qcow2/);
  assert.match(source('build.sh'), /qemu-img convert -c -O qcow2 "\$work\/work\.qcow2" "\$out\/guest\.qcow2"/);
});

void test('GOGO-314 reports overlap acceptance and either failure blocks upload', () => {
  assert.match(step('Build the guest image'), /^ {10}DEFER_GUEST_IMAGE_REPORTS: '1'$/m);
  const body = step('Self-acceptance on develop HEAD').split('\n        run: |\n')[1];
  assert.ok(body);
  const work = mkdtempSync(join(tmpdir(), 'guest-report-schedule-'));
  try {
    const fixtureDir = join(work, 'tools/trusted-admission/guest-image');
    mkdirSync(fixtureDir, { recursive: true });
    writeFileSync(join(fixtureDir, 'reports.sh'), [
      'for ((i = 0; i < 100; i++)); do [[ -f "$WORK_DIR/accepted" ]] && break; sleep 0.01; done',
      '[[ -f "$WORK_DIR/accepted" ]] || exit 1',
      'touch "$WORK_DIR/reported"',
      'exit "$REPORT_STATUS"',
    ].join('\n'));
    const commands = [
      'jq() { echo fixture-digest; }',
      'node() { touch "$WORK_DIR/accepted"; return "$ACCEPTANCE_STATUS"; }',
      body,
    ].join('\n');
    for (const [report, accept] of [[0, 0], [7, 0], [0, 9]]) {
      rmSync(join(work, 'accepted'), { force: true });
      rmSync(join(work, 'reported'), { force: true });
      const result = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', commands], {
        cwd: work, encoding: 'utf8', timeout: 5_000,
        env: { ...process.env, WORK_DIR: work, RUNNER_TEMP: work, GITHUB_WORKSPACE: work,
          EXPECTED_HEAD: 'a'.repeat(40), REPORT_STATUS: String(report), ACCEPTANCE_STATUS: String(accept) },
      });
      assert.ifError(result.error);
      assert.equal(result.status, report || accept, result.stderr);
      assert.ok(existsSync(join(work, 'reported')), 'the workflow waits for the reports');
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

// Worst case of the host part of one slot, measured through the real runGuest + localImageHost path: every
// host command runs until the timeout it is given. The shared deadline caps the sum (review F-02).
function worstHostMinutes() {
  const work = mkdtempSync(join(tmpdir(), 'guest-budget-'));
  try {
    const qcow2 = join(work, 'image.qcow2');
    writeFileSync(qcow2, 'qcow2 fixture');
    let clock = 0;
    let spent = 0;
    const image = { url: 'https://images.example.test/admission.qcow2', sha256: 'f'.repeat(64) };
    const base: GuestHost = {
      run: (tool, _args, { timeout }) => {
        clock += timeout;
        spent += timeout;
        if (tool === 'sha256sum') return Buffer.from(image.sha256 + '  guest.qcow2\n');
        if (tool === 'qemu-img') return Buffer.from('{"format":"qcow2"}');
        return Buffer.alloc(0);
      },
      boot: directory => { writeFileSync(join(directory, 'status'), 'ok\n'); return 'tap'; },
      now: () => clock,
    };
    try { runGuest(image, { head: 'a'.repeat(40), pack: Buffer.alloc(0), script: 'test:fixture' }, localImageHost(qcow2, base)); }
    catch (error) { assert.match(String(error), /host deadline exceeded/); }
    return spent / 60_000;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

const { roster } = policySchema.parse(JSON.parse(readFileSync(join(root, 'tools/trusted-admission/policy.json'), 'utf8')));

void test('#405/#409 self-acceptance shares independent host and QEMU budgets across the F-05 smoke and the full roster', t => {
  // #580: the protected F-05 smoke boots first, inside the same budgets.
  const gates = acceptanceGates(roster);
  const work = mkdtempSync(join(tmpdir(), 'guest-roster-budget-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const qcow2 = join(work, 'image.qcow2');
  writeFileSync(qcow2, 'qcow2 fixture');
  const head = 'a'.repeat(40);
  const image = { url: 'https://images.example.test/admission.qcow2', sha256: 'f'.repeat(64) };

  const measure = (slotHostMs: number, slotQemuMs: number | ((bootIndex: number) => number)) => {
    let clock = 0;
    let hostMs = 0;
    const booted: string[] = [];
    const timeouts: number[] = [];
    const host = localImageHost(qcow2, {
      now: () => clock,
      run: (tool, _args, { timeout }) => {
        if (tool === 'xorriso') {
          hostMs += Math.min(slotHostMs, timeout);
          clock += Math.min(slotHostMs, timeout);
          if (timeout < slotHostMs) throw new Error('fixture host command timed out');
        }
        if (tool === 'sha256sum') return Buffer.from(image.sha256 + '  guest.qcow2\n');
        if (tool === 'qemu-img') return Buffer.from('{"format":"qcow2"}');
        return Buffer.alloc(0);
      },
      boot: (directory, timeout = guestTimeout) => {
        const bootMs = typeof slotQemuMs === 'number' ? slotQemuMs : slotQemuMs(timeouts.length);
        timeouts.push(timeout);
        clock += Math.min(bootMs, timeout);
        const script = readFileSync(join(directory, 'seed/command'), 'utf8').trim();
        const gate = gates.find(entry => gateCommand(entry, roster) === script);
        assert.ok(gate);
        booted.push(gate.slot);
        if (timeout < bootMs) throw new Error('fixture QEMU timed out');
        writeFileSync(join(directory, 'status'), `admission-v1 ${head} 0\n`);
        if (gate.kind === 'check') return '';
        const unit = v2UnitShard(gate.slot);
        if (unit) return unitTap(unit);
        if (pilotNamesFor(gate.slot)) return pilotTap(pilotNamesFor(gate.slot));
        const required = [...(gate.requiredCase ? [gate.requiredCase] : []), ...(gate.requiredCases ?? [])];
        return [`# Subtest: ${gate.title}`, ...Array.from({ length: gate.minimum }, (_, i) =>
          `    ok ${i + 1} - ${required[i] ?? 'case ' + (i + 1)}`),
        `    1..${gate.minimum}`, `ok 1 - ${gate.title}`, `# tests ${gate.minimum}`,
        '# fail 0', '# skipped 0', '# todo 0', ''].join('\n');
      },
    });
    const results = acceptImage({ image, input: { head, pack: Buffer.alloc(0) }, roster: gates, host, now: () => clock });
    return { results, booted, hostMs, timeouts, qemuMs: clock - hostMs };
  };

  // Leave shared host time for the final deadline check. QEMU can use its full budget.
  const slotHostMs = Math.min(hostTimeout - 1, Math.floor((acceptanceHostTimeout - 1) / gates.length));
  const slotQemuMs = Math.min(guestTimeout, Math.floor(acceptanceQemuTimeout / gates.length));
  const full = measure(slotHostMs, slotQemuMs);
  assert.equal(full.hostMs, gates.length * slotHostMs);
  assert.equal(full.qemuMs, gates.length * slotQemuMs);
  assert.deepEqual(full.booted, gates.map(gate => gate.slot));
  assert.equal(full.booted[0], 'integration-f05-guest-smoke');
  assert.ok(full.results.every(result => result.passed), JSON.stringify(full.results.filter(result => !result.passed)));

  const exhausted = measure(100_000, 16 * 60_000);
  assert.equal(exhausted.hostMs, 17 * 60_000);
  assert.deepEqual(exhausted.booted, gates.slice(0, 10).map(gate => gate.slot));
  assert.equal(exhausted.results.filter(result => result.passed).length, 10);
  assert.equal(exhausted.results[10]?.error, 'fixture host command timed out');

  const qemuExhausted = measure(1_000, 18 * 60_000);
  assert.equal(qemuExhausted.qemuMs, 198 * 60_000);
  assert.deepEqual(qemuExhausted.booted, gates.slice(0, 11).map(gate => gate.slot));
  assert.equal(qemuExhausted.results[11]?.error, 'Admission guest QEMU deadline exceeded');

  const qemuShortened = measure(1_000, bootIndex => {
    if (bootIndex < 10) return 16 * 60_000;
    if (bootIndex === 10) return 27 * 60_000;
    return 17 * 60_000;
  });
  assert.equal(qemuShortened.qemuMs, 198 * 60_000);
  assert.deepEqual(qemuShortened.timeouts, [...Array<number>(11).fill(guestTimeout), 11 * 60_000]);
  assert.equal(qemuShortened.results[11]?.error, 'fixture QEMU timed out');
});

void test('GOGO-82 guest image build fits the job timeout with the guest boot cap of every roster slot', () => {
  const slotMinutes = guestTimeout / 60_000;
  const hostMinutes = hostTimeout / 60_000;
  // The measured worst case of all host commands together, not one command's limit.
  const hostWorst = worstHostMinutes();
  assert.equal(hostWorst, hostMinutes, 'host commands of one slot share one deadline');
  const timeout = Number((/\n {4}timeout-minutes: (\d+)\n {4}env:/.exec(build) ?? [])[1]);
  const vm = Number((/\n {6}BUILD_VM_TIMEOUT_MINUTES: '(\d+)'\n/.exec(build) ?? [])[1]);
  for (const value of [slotMinutes, hostMinutes, timeout, vm]) assert.ok(value > 0);
  // Owner Directive 2026-12-21 (#537).
  assert.equal(slotMinutes, 30);
  // Setup 5, inputs 15, convert 10, upload 15. SBOMs (15) and Grype (10) run alongside all roster slots.
  // #580: the F-05 smoke boots once more inside the same shared acceptance budgets.
  const boots = acceptanceGates(roster).length;
  const rosterHostMinutes = Math.min(boots * hostWorst, acceptanceHostTimeout / 60_000);
  const rosterQemuMinutes = Math.min(boots * slotMinutes, acceptanceQemuTimeout / 60_000);
  const budget = 5 + 15 + vm + 10 + Math.max(15 + 10, rosterQemuMinutes + rosterHostMinutes) + 15;
  assert.ok(budget <= timeout, `budget ${budget}, timeout ${timeout}`);
  assert.equal(timeout, 310, 'preserve the guest image build cap');
  assert.ok(timeout <= 360, 'GitHub-hosted jobs stop at 6 hours');
  assert.match(source('build.sh'), /vm_timeout=\$\(\( \$\{BUILD_VM_TIMEOUT_MINUTES:-50\} \* 60 \)\)/);
  assert.match(source('build.sh'), /timeout --kill-after=30 "\$vm_timeout" qemu-system-x86_64 /);
});

void test('GOGO-82 build VM keeps disk backend and virtio device properties separate', () => {
  const builder = source('build.sh');
  assert.deepEqual([...builder.matchAll(/^\s+-drive "([^"]+)" \\/gm)].map(match => match[1]), [
    'file=$work/work.qcow2,if=none,id=gogo-root,format=qcow2,discard=unmap,detect-zeroes=unmap',
    'file=$work/cidata.iso,if=none,id=gogo-cidata,format=raw,readonly=on',
    'file=$work/payload.iso,if=none,id=gogo-payload,format=raw,readonly=on',
    'file=$work/out.raw,if=none,id=gogo-out,format=raw',
  ]);
  assert.deepEqual([...builder.matchAll(/^\s+-device ([^ ]+) \\/gm)].map(match => match[1]), [
    'virtio-blk-pci,drive=gogo-root',
    'virtio-blk-pci,drive=gogo-cidata',
    'virtio-blk-pci,drive=gogo-payload',
    'virtio-blk-pci,drive=gogo-out,serial=gogo-out',
  ]);
  assert.doesNotMatch(builder, /-drive "[^"\n]*serial=/);
  assert.match(source('provision.sh'), /^out=\/dev\/disk\/by-id\/virtio-gogo-out$/m);
});

void test('GOGO-82 build VM reports timeout separately from other invocation failures', () => {
  const builder = source('build.sh');
  assert.match(builder, /if \(\( qemu_exit == 124 \)\); then\n\s+fail "build VM timed out after \$\{vm_timeout\}s \(exit 124\)"/);
  assert.match(builder, /elif \(\( qemu_exit != 0 \)\); then\n\s+fail "build VM invocation failed \(exit \$qemu_exit\)"/);
  assert.doesNotMatch(builder, /124 = timeout/);
});

void test('GOGO-82 guest image scripts parse and pass shellcheck', t => {
  for (const name of scripts) {
    const result = spawnSync('bash', ['-n', join(dir, name)], { encoding: 'utf8' });
    assert.equal(result.status, 0, `${name}: ${result.stderr}`);
    assert.match(source(name), /^#!\/usr\/bin\/env bash\n(?:#.*\n)*set -euo pipefail\n/);
  }
  const probe = spawnSync('shellcheck', ['--version'], { encoding: 'utf8' });
  if (probe.error) {
    t.diagnostic('shellcheck is not installed on this host');
    return;
  }
  const result = spawnSync('shellcheck', ['-x', ...scripts.map(name => join(dir, name))], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stdout);
});

void test('GOGO-82 build verifies every input by sha256 and pinned signer before use', () => {
  const builder = source('build.sh');
  assert.match(builder, /awk -v want="\$want" '\$2 == "VALIDSIG" && \(\$3 == want \|\| \$NF == want\)/);
  assert.match(builder, /grep -c '\^\\\[GNUPG:\\\] VALIDSIG '/);
  for (const line of [
    'verify_sig "$keyring" "$dl/SHA256SUMS.gpg" "$dl/SHA256SUMS" "$(lock .ubuntu.signerFingerprint)"',
    'verify_sig "$dl/node-pubring.kbx" "$dl/SHASUMS256.txt.sig" "$dl/SHASUMS256.txt" "${node_signers[@]}"',
    'verify_sig "$dl/docker.gpg" "$dl/docker-InRelease" \'\' "$(lock .docker.keyFingerprint)"',
  ]) assert.ok(builder.includes(`\n${line}\n`), line);
  // Every download is hashed against the lock or the signed index, or is a signature checked by gpgv.
  const fetched = [...builder.matchAll(/^\s*fetch .* "(\$[^"]+)"(?: \d+)?$/gm)].map(match => match[1]);
  // #580: one more fetch, the F-05 licence texts and model cards (checked per file against the lock).
  assert.equal(fetched.length, 13);
  for (const file of fetched) {
    assert.ok(file && (builder.includes(`check_sha "${file}"`) || new RegExp(`verify_sig "[^"]+" "${file.replace(/[$/.]/g, '\\$&')}"`).test(builder)),
      `unverified download ${file}`);
  }
  assert.match(builder, /check_sha "\$keyring" "\$\(lock \.ubuntu\.keyring\.sha256\)"/);
  // GIB-F-06: the Packages hash comes from gpgv's verified output, never from the raw InRelease bytes.
  assert.match(builder, /args\+=\(--output "\$sig\.verified" "\$sig"\)/);
  assert.match(builder, /inside && \$3 == path \{ print \$1 \}' "\$dl\/docker-InRelease\.verified"\)/);
  assert.equal((builder.match(/"\$dl\/docker-InRelease"/g) ?? []).length, 2);
  // GIB-F-04: the extra lockfile's commit is evidence.
  assert.match(source('extra-lock.sh'), /printf '%s\\n' "\$sha" > "\$dest\/commit"/);
  assert.match(builder, /extra_lock_sha=\$\(cat "\$extra\/commit"\)\n  \[\[ \$extra_lock_sha =~ \^\[0-9a-f\]\{40\}\$ \]\] \|\| fail/);
  assert.match(builder, /extraLockSha: \(if \$extraLockSha == "" then null else \$extraLockSha end\)/);
  assert.match(builder, /jq -er '\.images\[\] \| "\\\(\.ref\) \\\(\.amd64\)"' "\$lockfile" > "\$payload\/images\.txt"/);
  assert.match(builder, /for file in status provision\.log versions\.txt images-verified\.txt f05-models-verified\.txt; do/);
  assert.match(builder, /node "\$here\/lock\.ts" prepare "\$repo" "\$lockfile" /);
  // The build VM gets the docker .debs on the payload disk and never talks to download.docker.com.
  assert.doesNotMatch(source('provision.sh'), /download\.docker\.com|curl |wget /);
  assert.match(builder, /-nic user,model=virtio-net-pci/);
  assert.match(builder, /jq -e '\.format == "qcow2" and \(\."backing-filename" \| not\) and \(\."format-specific"\.data\."data-file" \| not\)'/);
  assert.match(builder, /\(\( bytes <= max_bytes \)\)/);
  assert.match(builder, /^max_bytes=4294967296$/m);
});

void test('GOGO-82 provisioning follows design step 2: admission uid 1000, rootless docker, offline caches, wiped ids', () => {
  const p = source('provision.sh');
  for (const pattern of [
    /if getent passwd "\$uid" >\/dev\/null \|\| getent passwd ubuntu >\/dev\/null; then .*exit 1; fi/,
    /useradd --uid "\$uid" --user-group --create-home --shell \/bin\/bash "\$user"/,
    /test "\$\(id -nG "\$user"\)" = "\$user"/,
    /loginctl enable-linger "\$user"/,
    /install -D -m 0644 "\$payload\/delegate\.conf" \/etc\/systemd\/system\/user@\.service\.d\/delegate\.conf/,
    /as_user dockerd-rootless-setuptool\.sh install/,
    /\[\[ \$info == 2\\\|systemd\\\|\*rootless\* \]\]/,
    /for controller in cpu cpuset io memory pids; do/,
    /systemctl disable --now docker\.service docker\.socket containerd\.service/,
    /as_user docker pull --quiet --platform linux\/amd64 "\$ref"/,
    /grep -Fx "\$repo@\$\{ref##\*@\}" >\/dev\/null/,
    /while read -r ref amd64; do/,
    /echo "\$ref linux\/amd64 \$amd64" >> "\$stage\/images-verified\.txt"/,
    /done < "\$payload\/images\.txt"/,
    // GIB-F-03: npm may write only its cache in the admission home.
    /find "\/home\/\$user" -mindepth 1 -path "\/home\/\$user\/\.npm" -prune -o -print/,
    /home_paths > \/run\/home-before\.txt\nfor dir in "\$payload"\/npm\/\*\/; do/,
    /done\nhome_paths > \/run\/home-after\.txt\nif ! diff \/run\/home-before\.txt \/run\/home-after\.txt; then .*exit 1; fi/,
    /as_user npm ci --ignore-scripts --no-audit --no-fund --registry="\$registry"/,
    /as_user npm ci --offline --ignore-scripts --no-audit --no-fund/,
    /rm -rf "\$work\/node_modules"/,
    /"\$\{apt\[@\]\}" purge --auto-remove "\$\{APT_REMOVE\[@\]\}"/,
    /\(cd "\$payload\/debs" && sha256sum --strict -c debs\.sha256\)/,
    /install -m 0644 "\$payload\/admission-supervisor\.service" \/etc\/systemd\/system\/admission-supervisor\.service/,
    /install -m 0644 "\$payload\/99-admission-ttyS1\.rules" \/etc\/udev\/rules\.d\/99-admission-ttyS1\.rules/,
    /systemctl enable admission-supervisor\.service/,
    /touch \/etc\/cloud\/cloud-init\.disabled/,
    /truncate -s 0 \/etc\/machine-id/,
    /rm -f \/var\/lib\/dbus\/machine-id \/var\/lib\/systemd\/random-seed \/etc\/ssh\/ssh_host_\*/,
    /rm -rf \/var\/lib\/apt\/lists\/\*/,
    /-o "spdx-json=\$stage\/rootfs\.spdx\.json"/,
    /echo ok > "\$stage\/status"\n$/,
  ]) assert.match(p, pattern);
  assert.doesNotMatch(p, /usermod -aG|adduser .* (?:sudo|dialout|tty|docker)|NOPASSWD|docker load/);
  assert.doesNotMatch(p, /^\s*find "\/home\/\$user".*\.local\/share\/docker/m);
  const lock = JSON.parse(source('inputs.lock.json')) as { apt: { remove: string[] } };
  assert.deepEqual(lock.apt.remove, ['openssh-server', 'snapd']);
  assert.match(source('build.sh'), /^users: \[\]$/m);
});

// Run the provisioning loop with real descriptor bytes, tar and evidence files. Only the Docker transport is substituted.
void test('GIB-F-08 image evidence requires the manifest descriptor from the pinned linux/amd64 index', async t => {
  const work = mkdtempSync(join(tmpdir(), 'guest-image-index-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const blobs = join(work, 'blobs/sha256');
  mkdirSync(blobs, { recursive: true });
  const digest = (bytes: string) => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
  const blob = (mediaType: string, bytes: string) => {
    const id = digest(bytes);
    writeFileSync(join(blobs, id.slice(7)), bytes);
    return { mediaType, digest: id, size: Buffer.byteLength(bytes) };
  };
  const config = blob('application/vnd.oci.image.config.v1+json', '{"architecture":"amd64","os":"linux"}');
  const layer = blob('application/vnd.oci.image.layer.v1.tar', 'fixture layer');
  const mediaType = 'application/vnd.oci.image.manifest.v1+json';
  const manifest = blob(mediaType, JSON.stringify({ schemaVersion: 2, mediaType, config, layers: [layer] }));
  const dockerType = 'application/vnd.docker.distribution.manifest.v2+json';
  const dockerManifest = blob(dockerType, JSON.stringify({ schemaVersion: 2, mediaType: dockerType,
    config: { ...config, mediaType: 'application/vnd.docker.container.image.v1+json' },
    layers: [{ ...layer, mediaType: 'application/vnd.docker.image.rootfs.diff.tar' }] }));
  const amd64 = { ...manifest, platform: { architecture: 'amd64', os: 'linux' } };
  const arm64 = { ...amd64, digest: digest('other manifest'), platform: { architecture: 'arm64', os: 'linux' } };
  const index = { schemaVersion: 2, mediaType: 'application/vnd.oci.image.index.v1+json', manifests: [arm64, amd64] };
  const loop = /^while read -r ref amd64; do\n[\s\S]*?^done < "\$payload\/images\.txt"$/m.exec(source('provision.sh'))?.[0];
  assert.ok(loop);
  const transport = `
    set -euo pipefail
    payload=$PWD
    stage=$PWD
    as_user() {
      case "$1 $2" in
        'docker pull') [[ \${!#} == "$PINNED_REF" ]] ;;
        'docker image') [[ $3 == inspect && \${!#} == "$PINNED_REF" ]] && echo "fixture@\${PINNED_REF##*@}" ;;
        'docker buildx') [[ $3 == imagetools && $4 == inspect && $5 == --raw && $6 == "$PINNED_REF" ]] && cat index.json ;;
        'docker save') [[ "$*" == "docker save --platform linux/amd64 $PINNED_REF" ]] && tar -cf - blobs index.json ;;
        *) return 2 ;;
      esac
    }
  `;
  const cases = [
    { name: 'OCI amd64 manifest', index, pin: manifest.digest, pass: true },
    { name: 'Docker manifest list', index: { ...index, mediaType: 'application/vnd.docker.distribution.manifest.list.v2+json',
      manifests: [{ ...dockerManifest, platform: amd64.platform }] }, pin: dockerManifest.digest, pass: true },
    { name: 'OCI index without optional mediaType', index: { schemaVersion: 2, manifests: [amd64] }, pin: manifest.digest, pass: true },
    { name: 'unexpected index media type', index: { ...index, mediaType: config.mediaType }, pin: manifest.digest, pass: false },
    { name: 'same-image config blob', index, pin: config.digest, pass: false },
    { name: 'same-image layer blob', index, pin: layer.digest, pass: false },
    { name: 'other architecture', index, pin: arm64.digest, pass: false },
    { name: 'other OS', index: { ...index, manifests: [{ ...amd64, platform: { os: 'windows', architecture: 'amd64' } }] },
      pin: manifest.digest, pass: false },
    { name: 'config descriptor marked linux/amd64', index: { ...index, manifests: [{ ...config, platform: amd64.platform }] },
      pin: config.digest, pass: false },
    { name: 'ambiguous platform', index: { ...index, manifests: [amd64, { ...amd64, digest: arm64.digest }] }, pin: manifest.digest, pass: false },
    { name: 'different index bytes', index, pin: manifest.digest, pass: false, tamper: true },
  ];
  for (const sample of cases) {
    await t.test(sample.name, () => {
      const raw = JSON.stringify(sample.index);
      const ref = `fixture:latest@${digest(raw)}`;
      writeFileSync(join(work, 'images.txt'), `${ref} ${sample.pin}\n`);
      writeFileSync(join(work, 'index.json'), sample.tamper ? raw + '\n' : raw);
      const evidence = join(work, 'images-verified.txt');
      rmSync(evidence, { force: true });
      const result = spawnSync('bash', ['-c', transport + loop], {
        cwd: work, encoding: 'utf8', env: { PATH: process.env.PATH, PINNED_REF: ref },
      });
      assert.equal(result.status, sample.pass ? 0 : 1, `${result.stdout}\n${result.stderr}`);
      if (sample.pass) assert.equal(readFileSync(evidence, 'utf8'), `${ref} linux/amd64 ${sample.pin}\n`);
      else assert.equal(existsSync(evidence), false);
    });
  }
});

void test('GOGO-82 the supervisor, serial rule and delegation match the admission guest contract', () => {
  const unit = source('admission-supervisor.service');
  assert.match(unit, /^After=user@1000\.service /m);
  assert.match(unit, /^ExecStartPre=.*\[\[ -S \/run\/user\/1000\/docker\.sock \]\]/m);
  assert.match(unit, /^ExecStartPre=\/bin\/mount -t iso9660 -o ro,nosuid,nodev,noexec LABEL=ADMISSION \/run\/admission$/m);
  assert.match(unit, /^ExecStart=\/bin\/bash \/run\/admission\/guest\.sh$/m);
  assert.match(unit, /^StandardOutput=null$/m);
  assert.match(unit, /^FailureAction=poweroff$/m);
  assert.match(unit, /^WantedBy=multi-user\.target$/m);
  // gate.ts attaches the seed with this volume label.
  assert.match(readFileSync(join(root, 'tools/trusted-admission/gate.ts'), 'utf8'), /'-V', 'ADMISSION'/);
  assert.equal(source('99-admission-ttyS1.rules').split('\n').filter(line => line && !line.startsWith('#')).join('\n'),
    'KERNEL=="ttyS1", OWNER="root", GROUP="root", MODE="0600"');
  assert.match(source('delegate.conf'), /^\[Service\]\nDelegate=cpu cpuset io memory pids\n$/m);
});

// publish.sh driven with fake aws/curl on PATH: no network, no credentials.
function publishRun(t: TestContext, env: Record<string, string>, aws: (sha: string) => string[]) {
  const work = mkdtempSync(join(tmpdir(), 'guest-image-publish-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const bin = join(work, 'bin');
  const out = join(work, 'out');
  mkdirSync(bin);
  mkdirSync(join(out, 'evidence'), { recursive: true });
  const image = 'self-accepted image';
  const sha = createHash('sha256').update(image).digest('hex');
  const key = `admission-guest-20261122-${sha.slice(0, 12)}.qcow2`;
  writeFileSync(join(out, 'guest.qcow2'), image);
  writeFileSync(join(out, 'evidence', 'build.json'), JSON.stringify({ key, sha256: sha }));
  const log = join(work, 'aws.log');
  const tool = (name: string, lines: string[]) => writeFileSync(join(bin, name),
    [`#!${process.execPath}`, "const fs = require('node:fs');", 'const args = process.argv.slice(2);', ...lines].join('\n'), { mode: 0o755 });
  tool('aws', [`fs.appendFileSync(${JSON.stringify(log)}, JSON.stringify(args) + '\\n');`, ...aws(sha)]);
  // CI's check container has no jq: publish.sh must not need it.
  tool('jq', ['process.exit(127);']);
  tool('curl', [
    "if (args.includes('--location')) process.exit(9);",
    "fs.writeFileSync(args[args.indexOf('--dump-header') + 1], 'HTTP/2 200\\r\\ncontent-type: application/octet-stream\\r\\n\\r\\n');",
    "if (args[args.indexOf('--output') + 1] !== '-') process.exit(8);",
    `process.stdout.write(${JSON.stringify(image)});`,
  ]);
  const result = spawnSync('bash', [join(dir, 'publish.sh'), out], {
    encoding: 'utf8',
    env: { PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`, RUNNER_TEMP: work, GITHUB_STEP_SUMMARY: join(work, 'summary.md'), ...env },
  });
  const calls = (() => { try { return readFileSync(log, 'utf8').trim().split('\n').filter(Boolean).map(line => JSON.parse(line) as string[]); } catch { return []; } })();
  const publish = (() => { try { return JSON.parse(readFileSync(join(out, 'evidence', 'publish.json'), 'utf8')) as Record<string, unknown>; } catch { return undefined; } })();
  return { result, calls, publish, key, sha, summary: (() => { try { return readFileSync(join(work, 'summary.md'), 'utf8'); } catch { return ''; } })() };
}
const secrets = {
  R2_ACCOUNT_ID: 'account', R2_ACCESS_KEY_ID: 'id', R2_SECRET_ACCESS_KEY: 'secret', R2_BUCKET: 'bucket',
  GUEST_IMAGE_BASE_URL: 'https://images.example.test/guest',
};

void test('GOGO-82 without the publish secrets the upload is skipped, the run says so and does not fail', t => {
  const run = publishRun(t, { R2_BUCKET: 'bucket' }, () => ['process.exit(1);']);
  assert.equal(run.result.status, 0, run.result.stderr);
  assert.match(run.result.stdout, /::notice title=qcow2 NOT uploaded::guest-image-publish secrets absent \(R2_ACCOUNT_ID R2_ACCESS_KEY_ID R2_SECRET_ACCESS_KEY GUEST_IMAGE_BASE_URL\)/);
  assert.match(run.summary, /\*\*qcow2 NOT uploaded\*\*/);
  assert.deepEqual(run.calls, []);
  assert.deepEqual(run.publish, { uploaded: false, reason: 'secrets absent',
    missing: ['R2_ACCOUNT_ID', 'R2_ACCESS_KEY_ID', 'R2_SECRET_ACCESS_KEY', 'GUEST_IMAGE_BASE_URL'], key: run.key, sha256: run.sha });
});

void test('GOGO-82 a new immutable key is written once with If-None-Match and checked at the public URL', t => {
  const run = publishRun(t, secrets, () => [
    "if (args.includes('head-object')) { process.stderr.write('An error occurred (404) when calling the HeadObject operation: Not Found'); process.exit(254); }",
    "process.stdout.write('{}');",
  ]);
  assert.equal(run.result.status, 0, `${run.result.stderr}\n${run.result.stdout}`);
  assert.deepEqual(run.calls.map(args => args[4]), ['head-object', 'put-object']);
  const put = run.calls[1] ?? [];
  assert.deepEqual(put.slice(0, 4), ['s3api', '--endpoint-url', 'https://account.r2.cloudflarestorage.com', '--no-cli-pager']);
  for (const pair of [['--key', run.key], ['--bucket', 'bucket'], ['--if-none-match', '*'], ['--metadata', `sha256=${run.sha}`]]) {
    assert.equal(put[put.indexOf(pair[0] ?? '') + 1], pair[1]);
  }
  assert.deepEqual(run.publish, { uploaded: true, object: 'new', key: run.key, sha256: run.sha,
    publicCheck: { http: 200, redirect: false, sha256Match: true } });
});

void test('GOGO-82 an existing key is never overwritten', async t => {
  await t.test('same image already published', t => {
    const run = publishRun(t, secrets, sha => [`process.stdout.write(JSON.stringify({ Metadata: { sha256: '${sha}' } }));`]);
    assert.equal(run.result.status, 0, run.result.stdout);
    assert.deepEqual(run.calls.map(args => args[4]), ['head-object']);
    assert.equal(run.publish?.object, 'existing');
  });
  await t.test('different content under the same key', t => {
    const run = publishRun(t, secrets, () => [`process.stdout.write(JSON.stringify({ Metadata: { sha256: '${'0'.repeat(64)}' } }));`]);
    assert.equal(run.result.status, 1);
    assert.match(run.result.stdout, /already exists with different content; refusing to overwrite/);
    assert.deepEqual(run.calls.map(args => args[4]), ['head-object']);
  });
  await t.test('HEAD fails for another reason', t => {
    const run = publishRun(t, secrets, () => ["process.stderr.write('An error occurred (403) when calling the HeadObject operation: Forbidden'); process.exit(254);"]);
    assert.equal(run.result.status, 1);
    assert.deepEqual(run.calls.map(args => args[4]), ['head-object']);
  });
});

void test('GOGO-82 the extra lockfile reader refuses anything but a full commit SHA before touching the network', () => {
  for (const sha of ['', 'develop', 'a'.repeat(39), 'A'.repeat(40), `${'a'.repeat(40)} --upload-pack=x`]) {
    const result = spawnSync('bash', [join(dir, 'extra-lock.sh'), sha, tmpdir()], {
      encoding: 'utf8', env: { PATH: process.env.PATH ?? '', GH_TOKEN: 'token', GITHUB_REPOSITORY: 'example/repository' },
    });
    assert.equal(result.status, 1);
    assert.match(result.stdout, /extra_lock_sha must be a full 40-character lowercase commit SHA/);
  }
});

void test('#391 provisioning enters the detached netns through the RootlessKit child root', t => {
  const checks = /^client_range=.*\n[\s\S]*?^\[\[ \$client_low .* \]\]$/m.exec(source('provision.sh'))?.[0];
  assert.ok(checks);
  const work = mkdtempSync(join(tmpdir(), 'guest-rootless-netns-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const state = 'run/user/1000/dockerd-rootless';
  const childState = join('proc/1234/root', work, state);
  for (const path of [state, childState]) mkdirSync(join(work, path), { recursive: true });
  writeFileSync(join(work, state, 'child_pid'), '1234');
  writeFileSync(join(work, state, 'netns'), '');
  writeFileSync(join(work, childState, 'netns'), '32768 60999\n');
  const result = spawnSync('bash', ['-eu', '-c', [
    'uid=1000',
    'port_range=net.ipv4.ip_local_port_range',
    'sysctl() { echo "10000 32767"; }',
    'nsenter() {',
    '  if [[ ! -s ${1#--net=} ]]; then echo "nsenter: Invalid argument" >&2; return 1; fi',
    '  cat "${1#--net=}"',
    '}',
    checks.replaceAll('/run/user/', '$WORK_DIR/run/user/').replaceAll('/proc/', '$WORK_DIR/proc/'),
  ].join('\n')], { cwd: work, encoding: 'utf8', env: { ...process.env, WORK_DIR: work } });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /^KVM client_range=10000-32767 allocator_range=32768-60999$/m);
});

// GOGO-82 A6: the guest boots the locked kernel, never the cloud image kernel it replaced.
const kernelLock = (JSON.parse(source('inputs.lock.json')) as {
  kernel: { abi: string; version: string; imageSha256: string; modulesSha256: string; purge: string[] };
}).kernel;

void test('GOGO-82 provisioning installs the exact locked kernel and purges exactly the replaced family last', () => {
  const p = source('provision.sh');
  const install = p.indexOf('"${apt[@]}" -o "Dir::Cache::archives=$kernel_archives" -o APT::Keep-Downloaded-Packages=true ' +
    '\\\n  install "linux-image-$KERNEL_ABI=$KERNEL_VERSION" "linux-modules-$KERNEL_ABI=$KERNEL_VERSION"\n');
  const purge = p.indexOf('"${apt[@]}" purge "${KERNEL_PURGE[@]}"\n');
  assert.ok(install > 0 && purge > install, 'pinned install, then purge');
  assert.doesNotMatch(p, /purge --auto-remove "\$\{KERNEL_PURGE/);
  // Before the install: the snapshot offers the locked .debs; around it: exactly the two pins are added, nothing removed.
  const before = p.slice(p.indexOf("echo '== kernel"), install);
  assert.match(before, /^kernel_sha_check "linux-image-\$KERNEL_ABI=\$KERNEL_VERSION" "\$KERNEL_IMAGE_SHA256"\nkernel_sha_check "linux-modules-\$KERNEL_ABI=\$KERNEL_VERSION" "\$KERNEL_MODULES_SHA256"\ninstalled_names > \/run\/packages-before\.txt\n/m);
  assert.match(p.slice(install), /^installed_names > \/run\/packages-after\.txt\n(?:#[^\n]*\n)?kernel_delta_check \/run\/packages-before\.txt \/run\/packages-after\.txt "\$\(printf 'linux-image-%s\\nlinux-modules-%s\\n' "\$KERNEL_ABI" "\$KERNEL_ABI" \| LC_ALL=C sort\)" ''\n/m);
  // After every step that can load a module (images, buildx, npm), before the docker-backed versions record.
  for (const earlier of ["echo '== test images", "echo '== npm cache", "echo '== supervisor + serial port'"]) {
    assert.ok(p.indexOf(earlier) > 0 && p.indexOf(earlier) < purge, earlier);
  }
  const after = p.slice(purge);
  assert.match(after, /^installed_names > \/run\/packages-after\.txt\n(?:#[^\n]*\n)?kernel_delta_check \/run\/packages-before\.txt \/run\/packages-after\.txt '' "\$\(printf '%s\\n' "\$\{KERNEL_PURGE\[@\]\}" \| LC_ALL=C sort\)"\n/m);
  const check = after.indexOf('\nkernel_check\n');
  assert.ok(check > 0 && check < after.indexOf("echo '== versions'"), 'kernel_check runs after the purge, before versions');
  assert.match(p, /^export DEBIAN_FRONTEND=noninteractive /m);
  // versions.txt names the installed kernel and its locked digests; it does not claim a boot.
  assert.match(after, /echo "kernel-installed \$KERNEL_ABI linux-image-\$KERNEL_ABI=\$\(dpkg-query -W -f '\$\{Version\}' "linux-image-\$KERNEL_ABI"\) sha256 \$KERNEL_IMAGE_SHA256 linux-modules-\$KERNEL_ABI sha256 \$KERNEL_MODULES_SHA256"/);
  assert.doesNotMatch(p, /echo "kernel \$KERNEL_ABI boot/);
  assert.match(source('build.sh'), /printf 'KERNEL_ABI=%q\\nKERNEL_VERSION=%q\\n' "\$\(lock \.kernel\.abi\)" "\$\(lock \.kernel\.version\)"/);
  assert.match(source('build.sh'), /printf 'KERNEL_IMAGE_SHA256=%q\\nKERNEL_MODULES_SHA256=%q\\n' "\$\(lock \.kernel\.imageSha256\)" "\$\(lock \.kernel\.modulesSha256\)"/);
  assert.match(source('build.sh'), /printf 'KERNEL_PURGE=\(%s\)\\n' "\$\(jq -er '\.kernel\.purge \| map\(@sh\) \| join\(" "\)' "\$lockfile"\)"/);
  assert.deepEqual([kernelLock.abi, kernelLock.version], ['6.8.0-151-generic', '6.8.0-151.151']);
  assert.ok(kernelLock.purge.includes('linux-image-6.8.0-147-generic') && kernelLock.purge.includes('linux-image-virtual'));
});

// Run the kernel checks of provision.sh against a fake root with substituted dpkg-query and apt-cache.
type KernelFixture = {
  packages?: string[];          // `status|name=version` after the purge (status defaults to installed)
  installAdded?: string[]; installRemoved?: string[]; installBeforeRc?: string[];
  purgeAdded?: string[]; purgeRemoved?: string[]; purgeBeforeRc?: string[]; purgeAfterRc?: string[];
  imageSha?: string[]; modulesSha?: string[];
};
void test('GOGO-82 kernel checks pass only when the pinned kernel alone is installed and can boot', async t => {
  const block = /^# BEGIN kernel-checks[^\n]*\n([\s\S]*?)^# END kernel-checks$/m.exec(source('provision.sh'))?.[1];
  assert.ok(block);
  const { abi, version, purge, imageSha256, modulesSha256 } = kernelLock;
  const old = '6.8.0-147-generic';
  const pins = [`linux-image-${abi}`, `linux-modules-${abi}`];
  const run = (edit: (root: string) => KernelFixture) => {
    const work = mkdtempSync(join(tmpdir(), 'guest-kernel-'));
    try {
      const fake = join(work, 'root');
      for (const path of ['boot/grub', `lib/modules/${abi}`]) mkdirSync(join(fake, path), { recursive: true });
      for (const name of [`vmlinuz-${abi}`, `initrd.img-${abi}`, `System.map-${abi}`, `config-${abi}`]) writeFileSync(join(fake, 'boot', name), 'x');
      writeFileSync(join(fake, 'boot/grub/grub.cfg'), `menuentry 'Ubuntu' {\n\tlinux\t/vmlinuz-${abi} root=LABEL=cloudimg-rootfs ro\n}\n` +
        `menuentry 'Ubuntu (recovery)' {\n\tlinux\t/vmlinuz-${abi} root=LABEL=cloudimg-rootfs ro recovery nomodeset\n}\n`);
      const fixture = { packages: pins.map(name => `${name}=${version}`), installAdded: pins, installRemoved: [], purgeAdded: [],
        purgeRemoved: purge, imageSha: [imageSha256], modulesSha: [modulesSha256], ...edit(fake) };
      const status = fixture.packages.map(entry => entry.includes('|') ? entry : `installed|${entry}`);
      for (const pkg of fixture.purgeAfterRc ?? []) status.push(`config-files|${pkg}=1`);
      writeFileSync(join(work, 'status3'), status.map(entry => entry.replace('=', '|')).join('\n') + '\n');
      writeFileSync(join(work, 'image-sha'), fixture.imageSha.map(sha => `Package: x\nSHA256: ${sha}\n`).join('\n'));
      writeFileSync(join(work, 'modules-sha'), fixture.modulesSha.map(sha => `Package: x\nSHA256: ${sha}\n`).join('\n'));
      const base = ['bash', 'linux-base', 'linux-libc-dev'];
      // Feed dpkg status records through the same installed_names -> comm pipeline as provisioning.
      const snapshot = (name: string, installed: string[], rc: string[] = []) => {
        const records = [
          ...installed.filter(pkg => !rc.includes(pkg)).map(pkg => [pkg, 'install ok installed']),
          ...rc.map(pkg => [pkg, 'deinstall ok config-files']),
        ];
        mkdirSync(join(work, name));
        writeFileSync(join(work, name, 'status'), records.map(([pkg, state]) =>
          `Package: ${pkg}\nStatus: ${state}\nArchitecture: amd64\nVersion: 1\nMaintainer: Test <test@example.test>\nDescription: fixture\n`
        ).join('\n'));
      };
      snapshot('install-before', [...base, ...purge, ...fixture.installRemoved], fixture.installBeforeRc);
      snapshot('install-after', [...base, ...purge, ...fixture.installAdded]);
      snapshot('purge-before', [...base, ...pins, ...fixture.purgeRemoved], fixture.purgeBeforeRc);
      snapshot('purge-after', [...base, ...pins, ...fixture.purgeAdded], fixture.purgeAfterRc);
      const script = [
        'set -euo pipefail',
        `KERNEL_ABI='${abi}'; KERNEL_VERSION='${version}'; KERNEL_PURGE=(${purge.map(name => `'${name}'`).join(' ')})`,
        `KERNEL_IMAGE_SHA256='${imageSha256}'; KERNEL_MODULES_SHA256='${modulesSha256}'`,
        `kernel_root='${fake}'`,
        `apt-cache() { case "$2" in linux-image-*) cat '${join(work, 'image-sha')}' ;; *) cat '${join(work, 'modules-sha')}' ;; esac; }`,
        block,
        `kernel_sha_check "linux-image-$KERNEL_ABI=$KERNEL_VERSION" "$KERNEL_IMAGE_SHA256" || exit 6`,
        `kernel_sha_check "linux-modules-$KERNEL_ABI=$KERNEL_VERSION" "$KERNEL_MODULES_SHA256" || exit 6`,
        // Use native dpkg-query on Debian/Ubuntu. On macOS project the same two requested fields.
        'if command -v dpkg-query >/dev/null; then',
        '  dpkg-query() { command dpkg-query --admindir="$PWD/$db" "$@"; }',
        'else',
        '  dpkg-query() {',
        '    [[ $1 == -W && $2 == -f && $3 == \'${db:Status-Status}|${Package}\\n\' ]] || return 2',
        '    awk \'/^Package: / {pkg=$2} /^Status: / {print $4 "|" pkg}\' "$db/status"',
        '  }',
        'fi',
        'for db in install-before install-after purge-before purge-after; do installed_names > "$db.names"; done',
        `kernel_delta_check install-before.names install-after.names "$(printf 'linux-image-%s\\nlinux-modules-%s\\n' "$KERNEL_ABI" "$KERNEL_ABI" | LC_ALL=C sort)" '' || exit 5`,
        `kernel_delta_check purge-before.names purge-after.names '' "$(printf '%s\\n' "\${KERNEL_PURGE[@]}" | LC_ALL=C sort)" || exit 3`,
        `dpkg-query() { cat '${join(work, 'status3')}'; }`,
        'kernel_check || exit 4',
      ].join('\n');
      return spawnSync('bash', ['-c', script], { cwd: work, encoding: 'utf8' });
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  };
  const pinned = pins.map(name => `${name}=${version}`);
  const cases: [string, (root: string) => KernelFixture, number][] = [
    ['only the pinned kernel', () => ({ packages: [...pinned, 'linux-base=4.5', 'linux-libc-dev=6.8.0-147.147'] }), 0],
    ['pinned kernel on hold (hi) still passes', () => ({ packages: pinned.map(entry => `installed|${entry}`) }), 0],
    ['old vmlinuz left in /boot', root => { writeFileSync(join(root, 'boot', `vmlinuz-${old}`), 'x'); return {}; }, 4],
    ['old initrd left in /boot', root => { writeFileSync(join(root, 'boot', `initrd.img-${old}`), 'x'); return {}; }, 4],
    ['old grub entry', root => {
      writeFileSync(join(root, 'boot/grub/grub.cfg'), `\tlinux /vmlinuz-${abi} ro\n\tlinux /vmlinuz-${old} ro\n`); return {};
    }, 4],
    ['grub boots no kernel', root => { writeFileSync(join(root, 'boot/grub/grub.cfg'), 'set timeout=0\n'); return {}; }, 4],
    ['pin named only in a grub comment', root => {
      writeFileSync(join(root, 'boot/grub/grub.cfg'), `# vmlinuz-${abi}\n\tlinux /vmlinuz-${old} ro\n`); return {};
    }, 4],
    ['pin named only in a grub comment, no linux line', root => {
      writeFileSync(join(root, 'boot/grub/grub.cfg'), `# vmlinuz-${abi}\nmenuentry 'vmlinuz-${abi}' {\n}\n`); return {};
    }, 4],
    ['pinned initrd missing', root => { rmSync(join(root, 'boot', `initrd.img-${abi}`)); return {}; }, 4],
    ['old module tree left', root => { mkdirSync(join(root, 'lib/modules', old)); return {}; }, 4],
    ['extra kernel-family package', () => ({ packages: [...pinned, 'linux-tools-common=6.8.0-147.147'] }), 4],
    ['extra kernel package on hold (hi)', () => ({ packages: [...pinned, 'installed|linux-tools-6.8.0-147=6.8.0-147.147'] }), 4],
    ['extra kernel package half-installed (iF)', () => ({ packages: [...pinned, 'half-configured|linux-tools-6.8.0-147=6.8.0-147.147'] }), 4],
    ['old kernel left as config-files (rc)', () => ({ packages: [...pinned, 'config-files|linux-image-6.8.0-147-generic=6.8.0-147.147'] }), 4],
    ['pinned image only unpacked (iU)', () => ({ packages: [`unpacked|${pinned[0]!}`, pinned[1]!] }), 4],
    ['old kernel meta still installed', () => ({ packages: [...pinned, 'linux-image-virtual=6.8.0-147.147'] }), 4],
    ['wrong pinned version', () => ({ packages: [`linux-image-${abi}=6.8.0-151.152`, pinned[1]!] }), 4],
    ['modules package missing', () => ({ packages: [pinned[0]!] }), 4],
    ['apt removed one package less than the lock', () => ({ purgeRemoved: purge.slice(1) }), 3],
    ['apt removed an unlisted package', () => ({ purgeRemoved: [...purge, 'ubuntu-server'] }), 3],
    ['the purge added a package', () => ({ purgeAdded: ['linux-image-generic'] }), 3],
    ['the install pulled an unlocked dependency', () => ({ installAdded: [...pins, 'linux-firmware'] }), 5],
    ['unlocked dependency changes from rc to ii', () => ({ installBeforeRc: ['linux-firmware'], installAdded: [...pins, 'linux-firmware'] }), 5],
    ['purging only config-files cannot count as removing an installed package', () => ({ purgeBeforeRc: [purge[0]!] }), 3],
    ['purge changes a locked kernel from ii to rc and leaves residue', () => ({ purgeAfterRc: [purge[0]!] }), 4],
    ['the install removed a package', () => ({ installRemoved: ['kmod'] }), 5],
    ['the install added only one pin', () => ({ installAdded: [pins[0]!] }), 5],
    ['snapshot image sha256 differs from the lock', () => ({ imageSha: ['e'.repeat(64)] }), 6],
    ['snapshot modules sha256 differs from the lock', () => ({ modulesSha: ['e'.repeat(64)] }), 6],
    ['apt-cache emits conflicting image digests', () => ({ imageSha: [imageSha256, 'e'.repeat(64)] }), 6],
    ['apt-cache repeats the locked digest', () => ({ imageSha: [imageSha256, imageSha256] }), 0],
  ];
  for (const [name, edit, status] of cases) {
    await t.test(name, () => {
      const result = run(edit);
      assert.equal(result.status, status, `${result.stdout}${result.stderr}`);
    });
  }
});

// Hold is a selection. Only the dpkg installation state counts for the transaction delta.
void test('GOGO-82 installed_names lists only fully installed packages', t => {
  const block = /^# BEGIN kernel-checks[^\n]*\n([\s\S]*?)^# END kernel-checks$/m.exec(source('provision.sh'))?.[1];
  assert.ok(block);
  const work = mkdtempSync(join(tmpdir(), 'guest-installed-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  writeFileSync(join(work, 'status'), ['installed|held-tool', 'half-configured|broken-tool', 'unpacked|unpacked-tool',
    'config-files|old-kernel', 'not-installed|gone', 'installed|bash'].join('\n') + '\n');
  const result = spawnSync('bash', ['-c', [`dpkg-query() { cat '${join(work, 'status')}'; }`, block, 'installed_names'].join('\n')],
    { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.stdout.trim().split('\n'), ['bash', 'held-tool']);
});

// Run the production install transaction. The single apt-cache record always matches the lock.
// The apt stand-in writes independent archive bytes only when that transaction installs the pins.
void test('GOGO-82 provisioning verifies both retained kernel archives after install', async t => {
  const provision = source('provision.sh');
  const checks = /^# BEGIN kernel-checks[^\n]*\n([\s\S]*?)^# END kernel-checks$/m.exec(provision)?.[1];
  assert.ok(checks);
  const transaction = provision.slice(provision.indexOf("echo '== kernel ("), provision.indexOf("echo '== node'"))
    .replaceAll('/var/cache/apt/archives', './archives').replaceAll('/run/packages-', './packages-');
  const digest = (bytes: string) => createHash('sha256').update(bytes).digest('hex');
  for (const variant of ['valid', 'wrong image', 'wrong modules', 'missing modules']) {
    await t.test(variant, t => {
      const work = mkdtempSync(join(tmpdir(), 'guest-kernel-archive-'));
      t.after(() => rmSync(work, { recursive: true, force: true }));
      mkdirSync(join(work, 'archives'));
      const result = spawnSync('bash', ['-c', [
        'set -euo pipefail',
        checks,
        'apt=(fixture_install)',
        'apt-cache() { case "$2" in linux-image-*) echo "SHA256: $KERNEL_IMAGE_SHA256";; linux-modules-*) echo "SHA256: $KERNEL_MODULES_SHA256";; esac; }',
        'dpkg-query() { cat status; }',
        'echo "installed|bash" > status',
        'fixture_install() {',
        '  local cache=./archives keep=false',
        '  while [[ $1 == -o ]]; do',
        '    case "$2" in Dir::Cache::archives=*) cache=${2#*=};; APT::Keep-Downloaded-Packages=true) keep=true;; esac',
        '    shift 2',
        '  done',
        '  [[ $# == 3 && $1 == install && $2 == "linux-image-$KERNEL_ABI=$KERNEL_VERSION" && $3 == "linux-modules-$KERNEL_ABI=$KERNEL_VERSION" ]]',
        '  for kind in image modules; do',
        '    echo "installed|linux-$kind-$KERNEL_ABI" >> status',
        '    file="$cache/linux-${kind}-${KERNEL_ABI}_${KERNEL_VERSION}_amd64.deb"',
        '    if [[ $keep == true && "$VARIANT" != "missing $kind" ]]; then',
        '      if [[ "$VARIANT" == "wrong $kind" ]]; then printf corrupt; else printf "%s" "$kind"; fi > "$file"',
        '    fi',
        '  done',
        '}',
        transaction,
      ].join('\n')], {
        cwd: work, encoding: 'utf8',
        env: { ...process.env, VARIANT: variant, KERNEL_ABI: kernelLock.abi, KERNEL_VERSION: kernelLock.version,
          KERNEL_IMAGE_SHA256: digest('image'), KERNEL_MODULES_SHA256: digest('modules') },
      });
      const output = result.stdout + result.stderr;
      if (variant === 'valid') assert.equal(result.status, 0, output);
      else {
        assert.equal(result.status, 1, output);
        const kind = variant === 'wrong image' ? 'image' : 'modules';
        assert.ok(output.includes(`linux-${kind}-${kernelLock.abi}_${kernelLock.version}_amd64.deb`), output);
      }
    });
  }
});

// #580 PR 1: the F-05 offline prerequisites of the guest image.
void test('#580 the builder fetches and archives the F-05 model cache and notices on the runner, never in the VM', () => {
  const builder = source('build.sh');
  for (const line of [
    'models_manifest="$repo/$(lock .f05.models.manifest)"',
    'check_sha "$models_manifest" "$models_sha"',
    'fetched_models=$(python3 -I -B "$fetcher" fetch "$models_manifest" "$work/f05-models")',
    '[[ $fetched_models == "F05 models: fetch ok ($(lock .f05.models.files) files, manifest $models_sha)" ]] ||',
    'tar -C "$work/f05-models" --sort=name --owner=0 --group=0 --numeric-owner -cf "$payload/f05-models.tar" .',
    'rm -rf "$work/f05-models"',
    '  fetch "$url" "$payload/f05-notices/$name"',
    '  check_sha "$payload/f05-notices/$name" "$sha"',
    '  cp "$payload/f05-notices/$name" "$evidence/f05-notices/"',
    'done < <(jq -er \'.f05.notices[] | [.name, .url, .sha256] | @tsv\' "$lockfile")',
    '  printf \'F05_MODELS_SHA256=%q\\nF05_MODELS_FILES=%q\\n\' "$models_sha" "$(lock .f05.models.files)"',
    'rm -f "$payload/f05-models.tar"',
  ]) assert.ok(builder.includes(`\n${line}\n`), line);
  assert.match(builder, /printf 'COMPOSE_VERSION=%q\\n' "\$\(jq -er '\.docker\.debs\[\] \| select\(\.package == "docker-compose-plugin"\) \| \.version \|\n {4}capture\("\^\(\?<v>\[0-9\]\+\[\.\]\[0-9\]\+\[\.\]\[0-9\]\+\)-"\)\.v' "\$lockfile"\)"/);
  // The archive reaches the VM only on the read-only payload ISO, and the runner keeps one copy.
  assert.ok(builder.indexOf('xorriso -as mkisofs -quiet -r -J -V PAYLOAD') < builder.indexOf('rm -f "$payload/f05-models.tar"'));
  assert.ok(builder.indexOf('rm -f "$payload/f05-models.tar"') < builder.indexOf('timeout --kill-after=30 "$vm_timeout" qemu-system-x86_64'));
  const provision = source('provision.sh');
  assert.doesNotMatch(provision, /huggingface|fetch_models\.py" fetch|urllib/);
  assert.doesNotMatch(source('../../../deploy/cognee/f05/run-oracle.sh').split('fetch-models')[0] ?? '', /fetch_models\.py" fetch/);
});

void test('#580 provisioning checks the locked host tools and the root-owned model cache as admission', () => {
  const p = source('provision.sh');
  for (const pattern of [
    /^as_user python3 -I -c 'import sys; assert sys\.version_info\[0\] == 3, sys\.version'$/m,
    /^as_user openssl version$/m,
    /^compose_short=\$\(as_user docker compose version --short\)\n\[\[ \$\{compose_short#v\} == "\$COMPOSE_VERSION" \]\] \|\| \{ echo .*; exit 1; \}$/m,
    /^f05_root=\/opt\/gogo\/f05$/m,
    /^models_dir="\$f05_root\/models\/\$F05_MODELS_SHA256"$/m,
    /^as_user test ! -w "\$models_dir"$/m,
    /^as_user test ! -w "\$f05_root\/models"$/m,
    /^got_models=\$\(as_user python3 -I -B "\$payload\/fetch_models\.py" verify "\$payload\/models\.json" "\$models_dir"\)$/m,
    /^chown -R root:root "\$f05_root"$/m,
    /^  echo "docker-compose \$\(as_user docker compose version --short\)"$/m,
  ]) assert.match(p, pattern);
  // Host tools are checked after rootless Docker starts and before any cache or the kernel purge.
  assert.ok(p.indexOf('as_user docker buildx version') < p.indexOf('compose_short=$(as_user docker compose version --short)'));
  assert.ok(p.indexOf("echo '== F-05 model cache") < p.indexOf("echo '== replaced kernel"));
});

void test('#580 the model cache install accepts only the locked manifest, plain files and verified bytes', async t => {
  const provision = source('provision.sh');
  const block = provision.slice(provision.indexOf("echo '== F-05 model cache"), provision.indexOf("echo '== supervisor + serial port'"));
  assert.match(block, /^f05_root=\/opt\/gogo\/f05$/m);
  const fetcher = join(root, 'deploy/cognee/f05/fetch_models.py');
  const revision = 'a'.repeat(40);
  const files = { 'config.json': '{"fixture":1}\n', 'weights/model.bin': 'weights-fixture' };
  const digest = (bytes: string | Buffer) => createHash('sha256').update(bytes).digest('hex');
  const manifest = `${JSON.stringify({ version: 1, repos: [{ repo: 'org/model', revision,
    files: Object.entries(files).map(([path, text]) => ({ path, size: Buffer.byteLength(text), sha256: digest(text) })) }] })}\n`;
  // Members appended to the archive with Python's tarfile (types the system tar would not emit on its own).
  const append = (archive: string, variant: string) => {
    const snapshot = `./hub/models--org--model/snapshots/${revision}`;
    const code = [
      'import io, sys, tarfile',
      'archive, kind, snapshot = sys.argv[1:4]',
      'def member(name, type=tarfile.REGTYPE, data=b"", link=""):',
      '    info = tarfile.TarInfo(name); info.type = type; info.size = len(data); info.linkname = link',
      '    return info, (io.BytesIO(data) if data else None)',
      'members = {',
      '  "hard link": member(snapshot + "/weights/extra.bin", tarfile.LNKTYPE, link=snapshot + "/config.json"),',
      '  "hard link at a manifest path": member(snapshot + "/weights/model.bin", tarfile.LNKTYPE, link=snapshot + "/config.json"),',
      '  "fifo": member(snapshot + "/weights/pipe", tarfile.FIFOTYPE),',
      '  "device": member(snapshot + "/weights/model.bin", tarfile.CHRTYPE),',
      '  "extra file": member(snapshot + "/weights/extra.bin", data=b"x"),',
      '  "traversal": member("./hub/../../escape", data=b"x"),',
      '  "duplicate": member(snapshot + "/config.json", data=open(sys.argv[4], "rb").read()),',
      '}',
      'if kind == "PAX sparse":',
      '    info, data = member(snapshot + "/weights/model.bin", data=b"weights-fixture")',
      '    info.pax_headers = {"GNU.sparse.map": "0,15", "GNU.sparse.size": "15"}',
      '    with tarfile.open(archive, "a", format=tarfile.PAX_FORMAT) as tar: tar.addfile(info, data)',
      'else:',
      '    with tarfile.open(archive, "a", format=tarfile.GNU_FORMAT) as tar: tar.addfile(*members[kind])',
    ].join('\n');
    const result = spawnSync('python3', ['-I', '-c', code, archive, variant, snapshot, join(dirname(archive), 'config.fixture')], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
  };
  const appended = ['PAX sparse', 'hard link', 'hard link at a manifest path', 'fifo', 'device', 'extra file', 'traversal', 'duplicate'];
  // Variants the archive check refuses before anything is created or extracted.
  const archiveRefused = ['symlink', 'size', 'missing member', ...appended];
  for (const variant of ['valid', 'other manifest', 'existing root', 'symlink', 'corrupt byte', 'file count', 'size', 'missing member', ...appended,
    'symlink past the archive check']) {
    await t.test(variant, () => {
      const work = mkdtempSync(join(tmpdir(), 'f05-models-install-'));
      t.after(() => rmSync(work, { recursive: true, force: true }));
      const payload = join(work, 'payload');
      const cache = join(work, 'cache');
      const snapshot = join(cache, 'hub/models--org--model/snapshots', revision);
      mkdirSync(join(snapshot, 'weights'), { recursive: true });
      mkdirSync(join(payload, 'f05-notices'), { recursive: true });
      mkdirSync(join(cache, 'hub/models--org--model/refs'));
      writeFileSync(join(cache, 'hub/models--org--model/refs/main'), revision);
      for (const [path, text] of Object.entries(files)) {
        // These variants put their own member at this path (or none at all).
        if (['missing member', 'hard link at a manifest path', 'device', 'PAX sparse'].includes(variant) && path === 'weights/model.bin') continue;
        const bytes = variant === 'corrupt byte' && path === 'config.json' ? text.replace('1', '2') : text;
        writeFileSync(join(snapshot, path), variant === 'size' && path === 'config.json' ? `${bytes} ` : bytes);
      }
      if (variant.startsWith('symlink')) spawnSync('ln', ['-s', '/etc/passwd', join(snapshot, 'weights/link')]);
      writeFileSync(join(cache, 'f05-models.sha256'), digest(manifest));
      writeFileSync(join(payload, 'models.json'), manifest);
      writeFileSync(join(payload, 'f05-notices/apache-2.0.txt'), 'licence fixture');
      // COPYFILE_DISABLE: macOS tar would add AppleDouble `._*` members, which the archive check rightly refuses.
      assert.equal(spawnSync('tar', ['-C', cache, '-cf', join(payload, 'f05-models.tar'), '.'], { env: { ...process.env, COPYFILE_DISABLE: '1' } }).status, 0);
      writeFileSync(join(payload, 'config.fixture'), files['config.json']);
      if (appended.includes(variant)) append(join(payload, 'f05-models.tar'), variant);
      writeFileSync(join(payload, 'fetch_models.py'), readFileSync(fetcher));
      const f05Root = join(work, 'opt/gogo/f05');
      if (variant === 'existing root') mkdirSync(f05Root, { recursive: true });
      const sha = variant === 'other manifest' ? digest('other') : digest(manifest);
      const count = variant === 'file count' ? 3 : 2;
      const result = spawnSync('bash', ['-c', [
        'set -euo pipefail',
        'chown() { :; }',
        'as_user() { if [[ $1 == test ]]; then return 0; fi; "$@"; }',
        // Defence in depth: with the archive check neutered, the post-extraction scan still refuses the link.
        (variant === 'symlink past the archive check'
          ? block.replace('python3 -I -B - "$payload/models.json" "$payload/f05-models.tar" <<\'PY\'\n', "cat > /dev/null <<'PY'\n")
          : block).replace(/^f05_root=\/opt\/gogo\/f05$/m, `f05_root='${f05Root}'`),
      ].join('\n')], { cwd: work, encoding: 'utf8', timeout: 30_000,
        env: { ...process.env, payload, stage: work, F05_MODELS_SHA256: sha, F05_MODELS_FILES: String(count) } });
      const output = result.stdout + result.stderr;
      const installed = join(f05Root, 'models', sha);
      if (variant === 'valid') {
        assert.equal(result.status, 0, output);
        assert.equal(readFileSync(join(work, 'f05-models-verified.txt'), 'utf8'),
          `${installed} F05 models: verify ok (2 files, manifest ${sha})\n`);
        const mode = (path: string) => spawnSync('stat', process.platform === 'darwin' ? ['-f', '%Lp', path] : ['-c', '%a', path], { encoding: 'utf8' }).stdout.trim();
        assert.equal(mode(join(installed, 'hub/models--org--model/snapshots', revision, 'config.json')), '444');
        assert.equal(mode(join(installed, 'hub/models--org--model/snapshots', revision, 'weights')), '755');
        assert.equal(readFileSync(join(f05Root, 'licenses/apache-2.0.txt'), 'utf8'), 'licence fixture');
        assert.equal(existsSync(`${installed}.partial`), false);
        assert.match(output, /model archive: 11 members match the manifest/);
        return;
      }
      assert.notEqual(result.status, 0, output);
      assert.equal(existsSync(join(work, 'f05-models-verified.txt')), false, output);
      // Refused before extraction: no cache root, no partial tree.
      if (archiveRefused.includes(variant)) assert.equal(existsSync(f05Root), false, output);
      const snapshotName = `hub/models--org--model/snapshots/${revision}`;
      const notNamed = (path: string) => new RegExp(`model archive: '${snapshotName}/${path}' is not named by the manifest`);
      const notRegular = (path: string) => new RegExp(`model archive: '${snapshotName}/${path}' is not a regular file of its manifest size`);
      const reason = {
        'other manifest': /payload models\.json is not the locked manifest/,
        'existing root': /already exists/,
        symlink: notNamed('weights/link'),
        'corrupt byte': /F05 models: sha256 mismatch: org\/model\/config\.json/,
        'file count': /model cache: F05 models: verify ok \(2 files/,
        size: notRegular('config\\.json'),
        'missing member': new RegExp(`model archive: missing '${snapshotName}/weights/model\\.bin'`),
        'hard link': notNamed('weights/extra\\.bin'),
        'hard link at a manifest path': notRegular('weights/model\\.bin'),
        'PAX sparse': /model archive: sparse member/,
        fifo: notNamed('weights/pipe'),
        device: notRegular('weights/model\\.bin'),
        'extra file': notNamed('weights/extra\\.bin'),
        traversal: /model archive: 'hub\/\.\.\/\.\.\/escape' is not named by the manifest/,
        'symlink past the archive check': /model cache holds a link or special file/,
        duplicate: new RegExp(`model archive: duplicate member '${snapshotName}/config\\.json'`),
      }[variant];
      assert.ok(reason);
      assert.match(output, reason);
    });
  }
});

void test('#580 provisions pinned images in the classic rootless overlay2 store', () => {
  const provision = source('provision.sh');
  const commands = [
    'as_user mkdir -p "/home/$user/.config/docker"',
    `as_user tee "/home/$user/.config/docker/daemon.json" >/dev/null <<'JSON'`,
    '{"features":{"containerd-snapshotter":false},"storage-driver":"overlay2"}',
    'as_user dockerd-rootless-setuptool.sh install',
    `[[ $(as_user docker info --format '{{.Driver}}') == overlay2 ]]`,
    'as_user docker pull --quiet --platform linux/amd64 "$ref"',
  ];
  let previous = -1;
  for (const command of commands) {
    const index = provision.indexOf(command);
    assert.ok(index > previous, command);
    previous = index;
  }
});

void test('#580 A6: build.json keeps the peak runner disk use and the provisioning wall time', () => {
  const builder = source('build.sh');
  const at = (text: string) => {
    const index = builder.indexOf(text);
    assert.ok(index >= 0, text);
    return index;
  };
  for (const line of [
    'disk_used() { df -B1 --output=used "$work" | tail -n 1 | tr -d \' \'; }',
    'disk_start=$(disk_used)',
    '( while kill -0 $$ 2>/dev/null; do disk_used; sleep 5; done ) > "$work/disk-samples" 2>/dev/null &',
    'provision_seconds=$(( SECONDS - provision_start ))',
    'while read -r used; do sample_disk "$used"; done < "$work/disk-samples"',
    '  --argjson provisionSeconds "$provision_seconds" --argjson diskStart "$disk_start" --argjson diskPeak "$disk_peak" \\',
    '     measurements: { provisionSeconds: $provisionSeconds, diskUsedStartBytes: $diskStart, diskUsedPeakBytes: $diskPeak } }\' \\',
  ]) assert.ok(builder.includes(`\n${line}\n`), line);
  // A sample is taken while each large duplicate still exists, around the VM and before build.json is written.
  assert.ok(builder.lastIndexOf('sample_disk\n', at('rm -rf "$work/f05-models"\n')) > at('-cf "$payload/f05-models.tar" .'));
  assert.ok(builder.lastIndexOf('sample_disk\n', at('rm -f "$payload/f05-models.tar"\n')) > at('xorriso -as mkisofs -quiet -r -J -V PAYLOAD'));
  assert.ok(at('disk_sampler=$!') < at('provision_start=$SECONDS'));
  assert.ok(at('provision_start=$SECONDS') < at('timeout --kill-after=30 "$vm_timeout" qemu-system-x86_64'));
  assert.ok(at('qemu_exit=$?') < at('provision_seconds=$(( SECONDS - provision_start ))'));
  assert.ok(at('kill "$disk_sampler" 2>/dev/null || true') < at('if (( qemu_exit == 124 )); then'));
  assert.ok(builder.lastIndexOf('sample_disk\n', at('rm -f "$work/work.qcow2"')) > at('qemu-img convert -c -O qcow2'));
  assert.ok(builder.lastIndexOf('sample_disk\n', at('built_at=$(date -u')) > at('bash "$here/reports.sh"'));
});

void test('#580 A6: sample_disk keeps the largest byte count and refuses anything else', async t => {
  const builder = source('build.sh');
  const helpers = builder.slice(builder.indexOf('# #580 A6:'), builder.indexOf('disk_start=$(disk_used)\n'));
  assert.match(helpers, /^disk_peak=0$/m);
  const work = mkdtempSync(join(tmpdir(), 'build-disk-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  // df prints a header and the next value of DF_VALUES on each call.
  writeFileSync(join(work, 'df'), '#!/usr/bin/env bash\nn=$(cat "$DF_STATE" 2>/dev/null || echo 0)\necho $((n + 1)) > "$DF_STATE"\nread -ra v <<< "$DF_VALUES"\nprintf \' Used\\n%s\\n\' "${v[$n]}"\n');
  chmodSync(join(work, 'df'), 0o755);
  const run = (values: string, script: string) => spawnSync('bash', ['-c', [
    'set -euo pipefail', 'fail() { echo "::error::$*"; exit 1; }', `work='${work}'`, helpers,
    'disk_start=$(disk_used)', 'sample_disk "$disk_start"', script, 'echo "start=$disk_start peak=$disk_peak"'].join('\n')],
  { encoding: 'utf8', env: { ...process.env, PATH: `${work}${delimiter}${process.env.PATH ?? ''}`, DF_VALUES: values, DF_STATE: join(work, `state-${values.length}-${script.length}`) } });
  await t.test('peak over direct samples and VM samples', () => {
    const result = run('500 900 700', `sample_disk\nprintf '600\\n1200\\n800\\n' > '${work}/samples'\nwhile read -r used; do sample_disk "$used"; done < '${work}/samples'\nsample_disk`);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), 'start=500 peak=1200');
  });
  await t.test('a lower later sample keeps the peak', () => {
    const result = run('500 2000 100', 'sample_disk\nsample_disk');
    assert.equal(result.stdout.trim(), 'start=500 peak=2000', result.stderr);
  });
  await t.test('a value that is not a byte count fails the build', () => {
    const result = run('500 9G', 'sample_disk');
    assert.equal(result.status, 1);
    assert.match(result.stdout, /::error::disk use of .* is not a byte count: 9G/);
  });
});

void test('#580 the build summary reports the F-05 smoke apart from the roster', () => {
  assert.match(step('Write summary'), /jq '\{ head, passed, f05Smoke, slots \}' "\$E\/acceptance\.json"/);
  const accept = source('accept.ts');
  assert.match(accept, /roster: acceptanceGates\(roster\), host: localImageHost\(resolve\(qcow2\)\)/);
  assert.match(accept, /const summary = \{ head: input\.head, imageSha256, passed: results\.every\(result => result\.passed\), f05Smoke: smoke, slots \};/);
  assert.match(accept, /if \(!smoke\.passed\) throw new Error\('The F-05 offline guest smoke failed on the built image'\);/);
});
