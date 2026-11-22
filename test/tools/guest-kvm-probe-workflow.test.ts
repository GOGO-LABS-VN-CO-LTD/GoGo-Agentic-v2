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
  assert.match(text, /if \[\[ "\$\(jq -r '\.error \/\/ empty' "\$S"\)" == "" \]\]; then\n\s+serial=/);
  assert.match(text, /jq -e '\.result == "pass"'/);
  // GitHub's bash runs with -e: without set +e a failed boot aborts before the KVM verdict is written.
  assert.match(text, /run: \|\n\s+# .*\n\s+set \+e\n\s+set -uo pipefail\n/);
  assert.match(text, /wait "\$pid" && qemu_exit=0 \|\| qemu_exit=\$\?/);
});

void test('GOGO-82 KVM probe measures the executor runner with the guest boot shape', () => {
  assert.deepEqual(text.match(/runs-on: \S+/g), ['runs-on: ubuntu-24.04', 'runs-on: ubuntu-24.04']);
  assert.match(executor, /\n  suite:\n(?:.*\n)*? {4}runs-on: ubuntu-24\.04\n/);
  assert.match(text, /qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 6G -smp 2 -nic none -snapshot -nographic/);
  assert.match(text, /KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS\+="static_node=kvm"/);
  assert.match(text, /test -w \/dev\/kvm/);
  assert.match(text, /VmHWM/);
  assert.match(text, /puts kvm "\$kvm"/);
});
