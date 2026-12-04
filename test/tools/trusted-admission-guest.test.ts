import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { closeSync, cpSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { delimiter, join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { hash, policyPath, policySchema, rosterDigest, schemaVersion, selectRoster } from '../../tools/trusted-admission/contract.ts';
import type { gateInput } from '../../tools/trusted-admission/control.ts';
import { captureGuestTap, guestResult } from '../../tools/trusted-admission/gate.ts';
import { git } from '../../tools/trusted-admission/github.ts';

const inheritedPath = process.env.PATH ?? '/usr/bin:/bin';
const gate = new URL('../../tools/trusted-admission/gate.ts', import.meta.url);
const guest = new URL('../../tools/trusted-admission/guest.sh', import.meta.url);

function scratch(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'admission-supervisor-'));
  t.after(() => {
    execFileSync('chmod', ['-R', 'u+w', dir]);
    rmSync(dir, { recursive: true, force: true });
  });
  mkdirSync(join(dir, 'bin'));
  mkdirSync(join(dir, 'home'));
  return dir;
}

function installCommand(dir: string, name: string, body: string) {
  writeFileSync(join(dir, 'bin', name), body, { mode: 0o755 });
}

function guestFixture(t: TestContext) {
  const dir = scratch(t);
  const repo = join(dir, 'repo');
  mkdirSync(repo);
  const npm = (args: string[]) => execFileSync('npm', args, {
    cwd: repo, env: { ...process.env, npm_config_cache: join(dir, 'home', '.npm') }, stdio: 'pipe',
  });
  const npmVersion = npm(['--version']).toString().trim();
  const git = (args: string[], input?: string) => execFileSync('git', args, {
    cwd: repo, env: { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' },
    input, stdio: ['pipe', 'pipe', 'pipe'],
  });
  writeFileSync(join(repo, 'input.txt'), 'tracked input\n');
  mkdirSync(join(repo, 'docs', 'inputs'), { recursive: true });
  writeFileSync(join(repo, 'docs', 'inputs', 'approved-dag.txt'), 'original\n');
  writeFileSync(join(repo, 'package.json'), JSON.stringify({
    name: 'admission-fixture', version: '1.0.0', scripts: {
      preinstall: 'printf "lifecycle write\\n" > input.txt',
      precheck: 'touch "$HOME/precheck-ran"',
      check: 'git rev-parse HEAD && mkdir -p dist && cat input.txt > dist/result',
      'test:it:a': 'printf "%s\\n" "${V2_TELEGRAM_PROCESS_TRACE:-unset}"',
      'test:it:b': 'printf "%s\\n" "${V2_TELEGRAM_PROCESS_TRACE:-unset}"',
    },
  }));
  npm(['install', '--package-lock-only', '--ignore-scripts', '--offline', '--no-audit', '--no-fund']);
  git(['init', '-q', '--template=']);
  git(['add', '--all']);
  git(['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
    '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Guest test fixture']);
  const sha = git(['rev-parse', 'HEAD']).toString().trim();
  writeFileSync(join(dir, 'head'), `${sha}\n`);
  writeFileSync(join(dir, 'command'), 'check\n');
  writeFileSync(join(dir, 'candidate.pack'), git(['pack-objects', '--stdout', '--revs'], `${sha}\n`));
  // Exercise the supervisor and real Git/npm without requiring a VM or root.
  // Only the guest's OS bindings are replaced.
  const osBindings = [
    'id() { if [[ "$*" = "-u admission" ]]; then echo 1000; else echo 0; fi; }',
    'chown() { :; }',
  ].join('\n');
  // The image ships runuser only as /usr/sbin/runuser (util-linux; rootfs SBOM of run 45140023012), and
  // sbin is not on the guest PATH. Model that layout: a runuser stand-in outside every PATH entry.
  mkdirSync(join(dir, 'sbin'));
  writeFileSync(join(dir, 'sbin', 'runuser'), '#!/bin/bash\n[[ $1 = -u && $2 = admission && $3 = -- ]] || exit 64\nshift 3\nexec "$@"\n',
    { mode: 0o755 });
  const script = readFileSync(guest, 'utf8')
    .replace('set -euo pipefail', `set -euo pipefail\n${osBindings}`)
    .replace('seed=/run/admission', 'seed=$1')
    .replace('/var/tmp/admission.XXXXXXXX', '"$seed"/work.XXXXXXXX')
    .replace('systemctl poweroff --no-block', ':')
    .replaceAll('/usr/sbin/runuser', '"$seed/sbin/runuser"')
    .replaceAll('/dev/ttyS1', '"$seed/status"')
    .replaceAll('/dev/ttyS2', '"$seed/tap"')
    .replaceAll('/usr/local/bin:/usr/bin:/bin', '"$PATH"')
    .replaceAll('/home/admission', '"$seed/home"')
    .replace('v22.22.2', process.version)
    .replace('10.9.7', npmVersion);
  writeFileSync(join(dir, 'guest.sh'), script);
  // Host sbin entries stay off the guest PATH so a host runuser (Linux CI) cannot hide a bare `runuser`.
  const guestPath = inheritedPath.split(delimiter).filter(entry => !/(^|\/)sbin\/?$/.test(entry)).join(delimiter);
  const run = () => spawnSync('bash', [join(dir, 'guest.sh'), dir], {
    env: { ...process.env, PATH: `${join(dir, 'bin')}${delimiter}${guestPath}` }, encoding: 'utf8',
  });
  const work = () => join(dir, readdirSync(dir).find(name => name.startsWith('work.')) ?? '');
  const status = () => readFileSync(join(dir, 'status'), 'utf8');
  return { dir, sha, npmVersion, run, work, status };
}

void test('TA2-F-01 installs and runs the gate with lifecycle hooks disabled and writable build output', t => {
  const fixture = guestFixture(t);
  const result = fixture.run();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(fixture.status(), `admission-v1 ${fixture.sha} 0\n`);
  assert.equal(readFileSync(join(fixture.work(), 'dist', 'result'), 'utf8'), 'tracked input\n');
  assert.equal(existsSync(join(fixture.dir, 'home', 'precheck-ran')), false);
  overwriteCopiedDag(fixture.work(), join(fixture.work(), 'dist', 'docs'));
  for (const path of ['', '.git', 'node_modules', 'input.txt', 'package.json', 'docs/inputs/approved-dag.txt']) {
    assert.equal(statSync(join(fixture.work(), path)).mode & 0o022, 0, path);
  }
});

void test('the supervisor enables Telegram process tracing only for the opted-in PostgreSQL shard A', async t => {
  for (const [script, optIn, expectedTrace] of [
    ['test:it:a', true, '1'],
    ['test:it:a', false, 'unset'],
    ['test:it:b', true, 'unset'],
  ] as const) {
    await t.test(`${script} with trace opt-in ${optIn}`, t => {
      const fixture = guestFixture(t);
      writeFileSync(join(fixture.dir, 'command'), `${script}\n`);
      if (optIn) writeFileSync(join(fixture.dir, 'telegram-process-trace'), '');
      const result = fixture.run();
      assert.equal(result.status, 0, result.stderr);
      assert.equal(fixture.status(), `admission-v1 ${fixture.sha} 0\n`);
      assert.equal(readFileSync(join(fixture.dir, 'tap'), 'utf8'), `${expectedTrace}\n`);
    });
  }
});

function overwriteCopiedDag(work: string, destination: string) {
  cpSync(join(work, 'docs'), destination, { recursive: true });
  const copied = join(destination, 'inputs', 'approved-dag.txt');
  const original = readFileSync(copied, 'utf8');
  writeFileSync(copied, 'changed copy\n');
  assert.equal(readFileSync(copied, 'utf8'), 'changed copy\n');
  assert.equal(readFileSync(join(work, 'docs', 'inputs', 'approved-dag.txt'), 'utf8'), original);
}

void test('TA2-F-01 admission cannot edit the source DAG and can overwrite its dist copy', {
  skip: userInfo().username !== 'admission' && 'requires the admission guest account',
}, t => {
  const work = process.cwd();
  const source = join(work, 'docs', 'inputs', 'approved-dag.txt');
  assert.equal(statSync(source).uid, 0);
  assert.equal(statSync(join(work, 'dist')).uid, userInfo().uid);
  assert.throws(() => closeSync(openSync(source, 'r+')), { code: 'EACCES' });
  const directory = mkdtempSync(join(work, 'dist', 'dag-fixture-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  overwriteCopiedDag(work, join(directory, 'docs'));
});

void test('GOGO-82 production Git still refuses the root-owned checkout in the admission guest', {
  skip: userInfo().username !== 'admission' && 'requires the admission guest account',
}, () => {
  // Test cases use their own Git fixtures (trusted-admission-workflow.test.ts); the control-plane git() keeps its
  // stripped env, so the supervisor-owned checkout stays untrusted for the candidate user.
  assert.equal(statSync(process.cwd()).uid, 0);
  assert.throws(() => git(process.cwd(), ['rev-parse', 'HEAD']),
    (error: unknown) => /detected dubious ownership/.test(String((error as { stderr?: unknown }).stderr)));
});

void test('TA2-F-01 refuses a receipt when the installed checkout no longer matches the commit', t => {
  const fixture = guestFixture(t);
  installCommand(fixture.dir, 'npm', [
    `#!${process.execPath}`,
    "const fs = require('node:fs');",
    `if (process.argv[2] === '-v') console.log(${JSON.stringify(fixture.npmVersion)});`,
    "else if (process.argv[2] === 'ci') fs.writeFileSync('input.txt', 'changed after checkout\\n');",
    "else fs.writeFileSync('gate-started', '');",
  ].join('\n'));
  const result = fixture.run();
  assert.notEqual(result.status, 0);
  assert.equal(readFileSync(join(fixture.work(), 'input.txt'), 'utf8'), 'changed after checkout\n');
  assert.equal(fixture.status(), `admission-v1 ${fixture.sha} fail:verify:1\n`);
  assert.throws(() => guestResult(fixture.sha, checkGate, fixture.status(), ''), /did not confirm/);
  assert.equal(existsSync(join(fixture.work(), 'gate-started')), false);
});

const checkGate = { slot: 'v2', kind: 'check', script: 'check' } as const;

void test('GOGO-82 a supervisor step that cannot start reports its name and exit code, never success', t => {
  const fixture = guestFixture(t);
  // Run 45140023012: the image has no runuser on the guest PATH, so the port check could not run.
  rmSync(join(fixture.dir, 'sbin', 'runuser'));
  const result = fixture.run();
  assert.match(result.stderr, /sbin\/runuser: No such file or directory/);
  // bash 5 (the guest) exits 127 here; macOS bash 3.2 exits 1. The line carries whichever code the shell had.
  assert.notEqual(result.status, 0);
  assert.equal(fixture.status(), `admission-v1 unknown fail:port:${result.status}\n`);
  assert.throws(() => guestResult(fixture.sha, checkGate, fixture.status(), ''), /did not confirm/);
});

function gateFixtureInput(head: string): ReturnType<typeof gateInput> {
  const policyText = readFileSync(new URL(`../../${policyPath}`, import.meta.url), 'utf8');
  const policy = policySchema.parse(JSON.parse(policyText));
  const roster = selectRoster(policy, 'v2');
  const policyDigest = hash(policyText);
  const revision = 'a'.repeat(40);
  const request: ReturnType<typeof gateInput>['request'] = {
    schemaVersion, roster, controller: { runId: 1, attempt: 1 }, nonce: hash('fixture nonce'),
    binding: {
      repositoryId: 1, pullRequest: 230, target: 'develop', baseSha: revision, mergeBaseSha: revision,
      candidateSha: head, policySha: revision, policyVersion: policy.version, policyDigest,
      targetDigest: policyDigest, proposedDigest: policyDigest, policyChanged: false, scope: 'v2',
      rosterDigest: rosterDigest(roster),
    },
  };
  return {
    request, slot: 'v2', record: {
      executor: { runId: 2, attempt: 1 }, requestArtifact: {
        ...request.controller, artifactId: 1, contentDigest: hash(JSON.stringify(request)),
      }, nonce: request.nonce, checkRunId: 1, slot: 'v2',
    },
  };
}

function runGateFixture(dir: string, destination: string, head: string, fixture: object, readGuest: string) {
  return spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), '--input-type=module', '-e', [
    'import assert from "node:assert/strict";',
    'import { readFileSync } from "node:fs";',
    `import { runGate, captureGuestTap } from ${JSON.stringify(gate.href)};`,
    'const { input, fixture } = JSON.parse(readFileSync(0, "utf8"));',
    `runGate(process.argv[1], () => input, request => ${readGuest});`,
  ].join('\n'), destination], {
    cwd: dir, env: { ...process.env, PATH: `${join(dir, 'bin')}${delimiter}${inheritedPath}` },
    input: JSON.stringify({ input: gateFixtureInput(head), fixture }), encoding: 'utf8', timeout: 15_000,
  });
}

void test('GOGO-82 a failing gate command appends a failure line and never the success receipt', t => {
  const fixture = guestFixture(t);
  installCommand(fixture.dir, 'npm', [
    `#!${process.execPath}`,
    `if (process.argv[2] === '-v') console.log(${JSON.stringify(fixture.npmVersion)});`,
    "else if (process.argv[2] === 'ci') require('node:fs').mkdirSync('node_modules', { recursive: true });",
    "else { console.log('gate output stays on the TAP port'); process.exit(3); }",
  ].join('\n'));
  const result = fixture.run();
  assert.equal(result.status, 3, result.stderr);
  const status = fixture.status();
  const tap = readFileSync(join(fixture.dir, 'tap'), 'utf8');
  assert.equal(status, `admission-v1 ${fixture.sha} fail:gate:3\n`);
  assert.equal(tap, 'gate output stays on the TAP port\n');

  const generic = 'Admission error: Guest supervisor did not confirm successful execution at the requested SHA';
  const diagnostic = 'Admission error: slot=v2 step=gate exit=3';
  const revision = 'a'.repeat(40);
  const cases = [
    { name: 'matching SHA', head: fixture.sha, status, expected: diagnostic },
    { name: 'CRLF', head: fixture.sha, status: status.replace('\n', '\r\n'), expected: diagnostic },
    { name: 'different requested SHA', head: revision, status, expected: generic },
    { name: 'unknown SHA', head: fixture.sha, status: status.replace(fixture.sha, 'unknown'), expected: generic },
    { name: 'extra serial line', head: fixture.sha, status: status + tap, expected: generic },
  ];
  for (const [index, entry] of cases.entries()) {
    const destination = join(fixture.dir, `gate-record-${index}`);
    const executor = runGateFixture(fixture.dir, destination, entry.head, { status: entry.status, tap },
      '({ head: request.binding.candidateSha, status: fixture.status, tap: fixture.tap })');
    assert.ifError(executor.error);
    assert.equal(executor.status, 1, entry.name);
    assert.equal(existsSync(destination), false, entry.name);
    assert.equal(executor.stdout, '', entry.name);
    assert.equal(executor.stderr, `${entry.expected}\n`, entry.name);
  }
});

void test('GOGO-82 an unvalidated seed head never reaches the status port', t => {
  const fixture = guestFixture(t);
  writeFileSync(join(fixture.dir, 'head'), 'not-a-sha 0\n');
  const result = fixture.run();
  assert.equal(fixture.status(), 'admission-v1 unknown fail:seed:1\n', result.stderr);
  assert.equal(result.status, 1, result.stderr);
});

const qemuCases = [
  { name: 'exit 7', command: 'process.exit(7);', outcome: 'nonzero-exit', exitStatus: 7, signal: null },
  { name: 'signal', command: 'process.kill(process.pid, "SIGTERM");', outcome: 'signal', exitStatus: null, signal: 'SIGTERM' },
  { name: 'timeout', command: 'setTimeout(() => process.exit(7), 2_500);',
    outcome: 'ETIMEDOUT', exitStatus: null, signal: 'SIGKILL', timeout: 1_000 },
  { name: 'success', command: '', outcome: 'success', exitStatus: 0, signal: null },
] as const;

void test('GOGO-314 QEMU rejects timeouts outside the guest cap before launching', () => {
  for (const timeout of [0, -1, 1.5, 1_080_001, NaN, Infinity]) {
    assert.throws(() => captureGuestTap('/nonexistent-guest-directory', timeout), {
      name: 'RangeError', message: /timeout must be an integer between 1 and 1080000 ms/,
    }, `timeout ${timeout}`);
  }
});

for (const scenario of qemuCases) {
  void test(`GOGO-314 QEMU diagnostic through runGate for ${scenario.name}`, t => {
    const dir = scratch(t);
    const destination = join(dir, 'gate-record');
    const head = 'b'.repeat(40);
    const tap = 'TAP version 13\n1..1\nok 1 - private serial marker\n';
    const stderrMarker = 'private stderr marker';
    installCommand(dir, 'qemu-system-x86_64', [
      `#!${process.execPath}`,
      'const { writeFileSync } = require("node:fs");',
      `writeFileSync(1, ${JSON.stringify(tap)});`,
      `writeFileSync(2, ${JSON.stringify(stderrMarker)});`,
      `writeFileSync("status", ${JSON.stringify(`admission-v1 ${head} 0\n`)});`,
      scenario.command,
    ].join('\n'));
    const result = runGateFixture(dir, destination, head, {
      tap, timeout: 'timeout' in scenario ? scenario.timeout : undefined,
    }, `{
      const tap = captureGuestTap(process.cwd(), fixture.timeout);
      assert.equal(tap, fixture.tap);
      return { head: request.binding.candidateSha, status: readFileSync('status', 'utf8'), tap };
    }`);
    const success = scenario.exitStatus === 0;
    assert.ifError(result.error);
    assert.equal(result.status, success ? 0 : 1, result.stderr);
    assert.equal(existsSync(join(destination, 'manifest.json')), success);
    assert.equal(readFileSync(join(dir, 'status'), 'utf8'), `admission-v1 ${head} 0\n`);
    assert.equal(result.stdout, '');
    assert.doesNotMatch(result.stderr, /private (serial|stderr) marker/);
    const [diagnostic, ...rest] = result.stderr.split('\n');
    const match = /^Admission QEMU: outcome=([a-zA-Z-]+) qemuElapsedMs=(\d+) exitStatus=(-?\d+|null) signal=(SIG[A-Z0-9]+|null)$/.exec(diagnostic ?? '');
    assert.ok(match, `Missing bounded QEMU diagnostic: ${result.stderr}`);
    assert.equal(match[1], scenario.outcome);
    assert.ok(Number.isSafeInteger(Number(match[2])) && Number(match[2]) >= 0);
    assert.equal(match[3], String(scenario.exitStatus));
    assert.equal(match[4], String(scenario.signal));
    assert.deepEqual(rest, success ? [''] : ['Admission error: Admission guest host command failed', '']);
  });
}

void test('TA2-F-04 stops the guest before an oversized serial producer reaches completion', t => {
  const dir = scratch(t);
  installCommand(dir, 'qemu-system-x86_64', `#!${process.execPath}\n` + [
    "const fs = require('node:fs');",
    "const backend = process.argv.at(-1);",
    "const serial = backend.startsWith('file:') ? fs.openSync(backend.slice(5), 'w') : 1;",
    "const oversized = fs.existsSync('oversized');",
    "fs.writeFileSync(serial, Buffer.alloc(8 * 1024 * 1024 + Number(oversized), 'x'));",
    "if (oversized) setTimeout(() => fs.writeFileSync('producer-finished', ''), 250);",
  ].join('\n'));
  const result = spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), '--input-type=module', '-e', [
    'import assert from "node:assert/strict";',
    'import { writeFileSync } from "node:fs";',
    `import { captureGuestTap } from ${JSON.stringify(gate.href)};`,
    'assert.equal(captureGuestTap(process.cwd()).length, 8 * 1024 * 1024);',
    'writeFileSync("oversized", "");',
    'assert.throws(() => captureGuestTap(process.cwd()), /receipt limit/);',
  ].join('\n')], {
    cwd: dir, env: { ...process.env, PATH: `${join(dir, 'bin')}${delimiter}${inheritedPath}` }, encoding: 'utf8',
  });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stderr, /^Admission QEMU: outcome=success qemuElapsedMs=\d+ exitStatus=0 signal=null\nAdmission QEMU: outcome=ENOBUFS qemuElapsedMs=\d+ exitStatus=null signal=SIGKILL\n$/);
  assert.equal(existsSync(join(dir, 'producer-finished')), false);
  assert.equal(existsSync(join(dir, 'tap')), false);
});
