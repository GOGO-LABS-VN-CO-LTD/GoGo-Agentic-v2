import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

// GOGO-82 PR 1: the KVM probe is a measurement on the executor's runner label, never an admission path.
const text = readFileSync(new URL('../../.github/workflows/guest-kvm-probe.yml', import.meta.url), 'utf8');
const executor = readFileSync(
  new URL('../../.github/workflows/trusted-admission-executor.yml', import.meta.url), 'utf8',
);
const imageSha256 = '04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94';

void test('GOGO-82 KVM probe is dispatch-only', () => {
  const triggers = text.split('\npermissions:\n')[0]?.split('\non:\n')[1] ?? '';
  assert.deepEqual(triggers.match(/^ {2}[a-z_]+:/gm), ['  workflow_dispatch:']);
  assert.doesNotMatch(triggers, /inputs:|branches|tags|paths|schedule|push|pull_request|workflow_run/);
});

void test('GOGO-82 KVM probe refuses every ref except develop', () => {
  const jobs = text.split('\njobs:\n')[1] ?? '';
  assert.deepEqual(jobs.match(/^ {2}[a-z-]+:$/gm), ['  refuse:', '  probe:']);
  assert.deepEqual(jobs.match(/^ {4}if: .*$/gm), [
    "    if: github.ref != 'refs/heads/develop'",
    "    if: github.ref == 'refs/heads/develop'",
  ]);
  assert.match(jobs.split('\n  probe:\n')[0] ?? '', /\n {10}exit 1$/);
});

void test('GOGO-82 KVM probe holds contents: read only, no secrets, no checkout', () => {
  assert.match(text, /\npermissions:\n {2}contents: read\nconcurrency:/);
  assert.equal((text.match(/permissions:/g) ?? []).length, 1);
  assert.doesNotMatch(text, /:\s+write\b|secrets\.|github\.token|GH_TOKEN|environment:|actions\/checkout|actions\/cache|pull_request/);
  for (const action of [...text.matchAll(/^\s+- uses: (\S+)$/gm)].map(match => match[1])) {
    assert.match(action ?? '', /^actions\/upload-artifact@[0-9a-f]{40}$/);
  }
  // Expressions reach scripts only through env, never interpolated into a run line.
  assert.doesNotMatch(text.split('\n').filter(line => /^\s+run:/.test(line)).join('\n'), /\$\{\{/);
});

void test('GOGO-82 KVM probe pins the stock image sha256 and fails on mismatch', () => {
  assert.equal((text.match(/IMAGE_SHA256: (\S+)/) ?? [])[1], imageSha256);
  assert.match(text, /IMAGE_URL: https:\/\/cloud-images\.ubuntu\.com\/releases\/noble\/release-20261017\/ubuntu-24\.04-server-cloudimg-amd64\.img\n/);
  assert.match(text, /if \[\[ "\$actual" != "\$IMAGE_SHA256" \]\]; then\n.*\n\s+puts error sha256-mismatch/);
  // A recorded error forbids the boot and makes the run fail.
  assert.match(text, /if \[\[ "\$\(jq -r '\.error \/\/ empty' "\$S"\)" == "" \]\]; then\n\s+boot_vm stock /);
  assert.match(text, /jq -e '\.result == "pass"'/);
  // GitHub's bash runs with -e: without set +e a failed boot aborts before the KVM verdict is written.
  assert.match(text, /run: \|\n\s+# .*\n\s+set \+e\n\s+set -uo pipefail\n/);
  assert.match(text, /wait "\$pid" && qemu_exit=0 \|\| qemu_exit=\$\?/);
});

void test('GOGO-82 KVM probe measures the executor runner with the guest boot shape', () => {
  // Issue #132: both move together; the probe is evidence only for the label the suite runs on.
  const selector = "${{ vars.V2_RUNNER == 'blacksmith-4vcpu-ubuntu-2604' && 'blacksmith-4vcpu-ubuntu-2604' || 'ubuntu-24.04' }}";
  assert.deepEqual(text.match(/runs-on: .*/g), [`runs-on: ${selector}`, `runs-on: ${selector}`]);
  const suite = executor.split('\n  suite:\n')[1]?.split('\n  collect:\n')[0] ?? '';
  assert.deepEqual(suite.match(/^ {4}runs-on: .*$/gm), [`    runs-on: ${selector}`]);
  assert.match(text, /qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 6G -smp 2 -nic none -snapshot -nographic/);
  assert.match(text, /KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS\+="static_node=kvm"/);
  assert.match(text, /test -w \/dev\/kvm/);
  assert.match(text, /VmHWM/);
  assert.match(text, /puts kvm "\$kvm"/);
});

const env = (name: string) => Number((text.match(new RegExp(`\\n {6}${name}: '(\\d+)'\\n`)) ?? [])[1]);

void test('KVM-F-01 an early QEMU exit is unusable only when stderr names KVM', () => {
  assert.match(text, /grep -qiE 'Could not access KVM\|failed to initiali\[sz\]e kvm\|\/dev\/kvm\|KVM kernel module' "\$out\/qemu-stderr-stock\.log" && kvm_stderr=true/);
  const verdict = text.split('\n').filter(line => /^\s+(?:if|elif|else) .*kvm=/.test(line)).map(line => line.trim());
  assert.deepEqual(verdict, [
    'if [[ "$(jq -r .kvmWritable "$S")" != true ]]; then kvm=unusable',
    'elif [[ $boot == login || $boot == kernel-only ]]; then kvm=usable',
    'elif [[ $boot == failed && $kvm_stderr == true ]]; then kvm=unusable',
    'else kvm=undetermined; fi',
  ]);
});

void test('KVM-F-02 RAM headroom is measured with the full 6 GiB guest preallocated', () => {
  assert.match(text, /\n\s+boot_vm prealloc "\$PREALLOC_TIMEOUT_SECONDS" kernel -mem-prealloc\n/);
  assert.match(text, /\(\( min_mem < 999999 \)\) && put memHeadroomMiB "\$min_mem"/);
  assert.match(text, /puts preallocBoot "\$prealloc"/);
  assert.match(text, /if \[\[ \$kvm == usable && \$boot == login && \$prealloc == ok \]\]; then puts result pass/);
});

void test('KVM-F-03 the serial log is read once more after the boot loop', () => {
  const after = text.split('\n            done\n')[1]?.split('kill -TERM')[0] ?? '';
  assert.match(after, /\[\[ \$kernel_s == null \]\] && grep -aq 'Linux version' "\$serial" && kernel_s=\$t\n/);
  assert.match(after, /\[\[ \$login_s == null \]\] && grep -aqE '\[a-z0-9-\]\+ login:' "\$serial" && login_s=\$t\n/);
});

void test('KVM-F-04 the udev settle exit code is recorded', () => {
  assert.match(text, /\n\s+sudo udevadm settle --timeout=10\n\s+put udevSettleExit "\$\?"\n/);
});

void test('KVM-F-05 the worst-case download and both boots fit the job timeout', () => {
  assert.match(text, /--retry 1 --max-time "\$DOWNLOAD_MAX_SECONDS"/);
  const timeout = Number((text.match(/\n {4}timeout-minutes: (\d+)\n {4}env:/) ?? [])[1]);
  const download = env('DOWNLOAD_MAX_SECONDS'), boot = env('BOOT_TIMEOUT_SECONDS'), prealloc = env('PREALLOC_TIMEOUT_SECONDS');
  for (const value of [timeout, download, boot, prealloc]) assert.ok(value > 0);
  // Setup + apt 5 min, curl retry delay, two stop sequences, summary + upload 1 min.
  assert.ok(5 * 60 + 2 * download + 10 + boot + 6 + prealloc + 6 + 60 <= timeout * 60);
});
