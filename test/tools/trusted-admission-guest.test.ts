import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { closeSync, cpSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir, userInfo } from 'node:os';
import { delimiter, join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { v2UnitShards } from '../../tools/ci-shards.ts';
import { slotReport } from '../../tools/slot-report.ts';
import { failureReceiptSchema, guestFailureSchema, hash, policyPath, policySchema, rosterDigest, schemaVersion, selectRoster } from '../../tools/trusted-admission/contract.ts';
import type { gateInput } from '../../tools/trusted-admission/control.ts';
import { captureGuestTap, guestResult, readCandidateBaseline } from '../../tools/trusted-admission/gate.ts';
import { requireAdmittedPostgresACases, requirePostgresACases } from '../../tools/postgres-a-baseline.ts';
import { critiqueASlot, dispatchPlannerSlot, transitionCloseSlot } from './temporal-tap-fixtures.ts';
import { unitTap } from './unit-tap-fixtures.ts';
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
  writeFileSync(join(dir, 'sbin', 'runuser'), [
    '#!/bin/bash', '[[ $1 = -u && $2 = admission && $3 = -- ]] || exit 64', 'shift 3',
    // The stand-in shares the supervisor UID. Check the mode instead of simulating kernel access.
    'if [[ "$*" = "test ! -w "*gate-stderr ]]; then [[ -z $(find "$4" -perm -022 -print) ]]; exit; fi',
    'exec "$@"', '',
  ].join('\n'), { mode: 0o755 });
  const script = readFileSync(guest, 'utf8')
    .replace('set -euo pipefail', `set -euo pipefail\n${osBindings}`)
    .replace('seed=/run/admission', 'seed=$1')
    .replace('/var/tmp/admission.XXXXXXXX', '"$seed"/work.XXXXXXXX')
    .replace('systemctl poweroff --no-block', ':')
    .replaceAll('/usr/sbin/runuser', '"$seed/sbin/runuser"')
    .replaceAll('/dev/ttyS1', '"$seed/status"')
    .replaceAll('/dev/ttyS2', '"$seed/tap"')
    .replaceAll('/dev/ttyS3', '"$seed/gate-stderr"')
    .replaceAll('/usr/local/bin:/usr/bin:/bin', '"$PATH"')
    .replaceAll('/home/admission', '"$seed/home"')
    .replace('v22.22.2', process.version)
    .replace('10.9.7', npmVersion);
  writeFileSync(join(dir, 'guest.sh'), script);
  cpSync(new URL('../../tools/trusted-admission/guest-stderr.ts', import.meta.url), join(dir, 'guest-stderr.ts'));
  writeFileSync(join(dir, 'gate-stderr'), '', { mode: 0o600 });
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
  assert.equal(readFileSync(join(fixture.dir, 'gate-stderr'), 'utf8'), '');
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

void test('#489 F-02 requires both protected cases to pass in admission while allowing host skips', () => {
  const unit = v2UnitShards[1];
  const { name: slot, script, title, minimum, conditionalCases } = unit;
  const gate = { kind: 'tap', slot, script, title, minimum } as const;
  const head = 'b'.repeat(40);
  const status = `admission-v1 ${head} 0\n`;
  assert.deepEqual(slotReport(gate, unitTap(unit, 0)).problems, []);
  assert.throws(() => guestResult(head, gate, status, unitTap(unit, 0)), /V2 unit observation/);
  assert.throws(() => guestResult(head, gate, status, unitTap(unit, 1)), /V2 unit observation/);
  const green = unitTap(unit);
  assert.throws(() => guestResult(head, gate, status, green.replace(conditionalCases[1], conditionalCases[0])),
    /V2 unit observation/);
  const observation = guestResult(head, gate, status, green);
  assert.ok(observation.kind === 'tap');
  assert.equal(observation.conditionalPassed, 2);
});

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

function gateFixtureInput(head: string, slot = 'v2'): ReturnType<typeof gateInput> {
  const policyText = readFileSync(new URL(`../../${policyPath}`, import.meta.url), 'utf8');
  const policy = policySchema.parse(JSON.parse(policyText));
  const scope = slot === 'v2' ? 'v2' : 'full';
  const roster = selectRoster(policy, scope);
  const policyDigest = hash(policyText);
  const revision = 'a'.repeat(40);
  const request: ReturnType<typeof gateInput>['request'] = {
    schemaVersion, roster, controller: { runId: 1, attempt: 1 }, nonce: hash('fixture nonce'),
    binding: {
      repositoryId: 1, pullRequest: 230, target: 'develop', baseSha: revision, mergeBaseSha: revision,
      candidateSha: head, policySha: revision, policyVersion: policy.version, policyDigest,
      targetDigest: policyDigest, proposedDigest: policyDigest, policyChanged: false, scope,
      rosterDigest: rosterDigest(roster),
    },
  };
  return {
    request, slot, record: {
      executor: { runId: 2, attempt: 1 }, requestArtifact: {
        ...request.controller, artifactId: 1, contentDigest: hash(JSON.stringify(request)),
      }, nonce: request.nonce, checkRunId: 1, slot,
    },
  };
}

function runGateFixture(dir: string, destination: string, head: string, fixture: object, readGuest: string | undefined, slot = 'v2') {
  return spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'), '--input-type=module', '-e', [
    'import assert from "node:assert/strict";',
    'import { readFileSync } from "node:fs";',
    `import { runGate, captureGuestTap, systemHost } from ${JSON.stringify(gate.href)};`,
    'const { input, fixture } = JSON.parse(readFileSync(0, "utf8"));',
    `runGate(process.argv[1], () => input, ${readGuest === undefined ? 'undefined' : `request => ${readGuest}`});`,
  ].join('\n'), destination], {
    cwd: dir, env: { ...process.env, PATH: `${join(dir, 'bin')}${delimiter}${inheritedPath}`,
      GITHUB_REPOSITORY: 'fixture/admission', GITHUB_API_URL: 'https://api.github.com', GITHUB_REPOSITORY_ID: '1', GH_TOKEN: 'fixture',
      TAP_FIXTURE_ENV: 'EnvCanary' },
    input: JSON.stringify({ input: gateFixtureInput(head, slot), fixture }), encoding: 'utf8', timeout: 15_000,
  });
}

// #554 F-01: under 1 MiB of text whose 40 results share a 200 KB ancestor, so the paths expand to about 8 MB.
function expandingTap() {
  const children = Array.from({ length: 40 }, (_, index) => `    ok ${index + 1} - child ${index + 1}`);
  return [...children, `ok 1 - ${'x'.repeat(200_000)}`, ''].join('\n');
}

void test('#554 F-01 admission bounds the expanded PostgreSQL A paths of a candidate baseline and guest TAP', () => {
  const slot = 'integration-postgres-a';
  const baseline = readFileSync(new URL('../../tools/postgres-a-baseline/a.tap', import.meta.url), 'utf8');
  const expanding = expandingTap();
  assert.ok(Buffer.byteLength(expanding) < 1024 * 1024);
  const bound = /PostgreSQL A TAP expanded case paths exceed 4194304 bytes/u;
  assert.throws(() => requireAdmittedPostgresACases(slot, baseline, expanding), bound);
  assert.throws(() => requireAdmittedPostgresACases(slot, baseline + expanding, baseline), bound);
  // The parent appears in 32 expanded paths: 2 Mi UTF-16 code units, but 6 MiB in UTF-8.
  const children = Array.from({ length: 31 }, (_, index) => `    ok ${index + 1} - child`);
  const unicodeTap = [baseline, ...children, `ok 1 - ${'界'.repeat(64 * 1024)}`].join('\n');
  assert.throws(() => requireAdmittedPostgresACases(slot, unicodeTap, unicodeTap), bound);
  // Real baselines stay far below the bound, and the ordinary CI comparison has no bound.
  assert.doesNotThrow(() => requireAdmittedPostgresACases(slot, baseline, baseline));
  assert.throws(() => requirePostgresACases(slot, expanding), /TAP case multiset differs from Linux baseline/u);
});

// Wrap PostgreSQL A baseline rows in the protected suite, as the guest reports them.
function postgresATap(title: string, baselineText: string) {
  const rows = baselineText.trimEnd().split('\n');
  const suiteEnd = rows.length - 1;
  const children = rows.slice(0, suiteEnd);
  const suiteStart = children.findLastIndex(line => line.startsWith('ok ')) + 1;
  const directCases = children.slice(suiteStart).filter(line => line.startsWith('    ok ')).length;
  return [
    ...children.slice(0, suiteStart), `# Subtest: ${title}`, ...children.slice(suiteStart),
    `    1..${directCases}`, rows[suiteEnd], `# tests ${rows.length}`, '# fail 0', '# skipped 0', '# todo 0',
  ].join('\n');
}

function postgresAGate(head: string, suffix: string) {
  const slot = `integration-postgres-${suffix}`;
  const gate = gateFixtureInput(head, slot).request.roster.find(entry => entry.slot === slot);
  assert.ok(gate?.kind === 'tap');
  const baseline = readFileSync(new URL(`../../tools/postgres-a-baseline/${suffix}.tap`, import.meta.url), 'utf8');
  return { slot, gate, baseline };
}

for (const [suffix, missing, duplicate] of [
  ['a', 'F-02 PG same-scope extra destination Goal without intake appears in receipt',
    'F-01 PG missing current plan preserves history and admission stays closed'],
  ['a-entry', 'first attest', 'replay'],
] as const) {
  void test(`#480 protected guest requires the PostgreSQL ${suffix} case multiset`, t => {
    const dir = scratch(t);
    const head = 'a'.repeat(40);
    const { slot, gate, baseline } = postgresAGate(head, suffix);
    const tap = postgresATap(gate.title, baseline);
    for (const [name, log, valid] of [['baseline', tap, true], ['duplicate', tap.replace(missing, duplicate), false]] as const) {
      const destination = join(dir, name);
      const result = runGateFixture(dir, destination, head,
        { head, status: `admission-v1 ${head} 0\n`, tap: log, baseline }, 'fixture', slot);
      assert.ifError(result.error);
      assert.equal(result.status, valid ? 0 : 1, result.stderr);
      assert.equal(existsSync(join(destination, 'manifest.json')), valid);
      if (!valid) {
        assert.match(result.stderr, /TAP case multiset differs/u);
        assert.ok(!result.stderr.includes(missing) && !result.stderr.includes(duplicate));
      }
    }
  });

  void test(`#554 PostgreSQL ${suffix} admission compares guest TAP with the additive candidate baseline`, t => {
    const dir = scratch(t);
    const head = 'c'.repeat(40);
    const { slot, gate, baseline } = postgresAGate(head, suffix);
    const rows = baseline.trimEnd().split('\n');
    const suiteEnd = rows.length - 1;
    const lines = (edit: (rows: string[]) => void) => {
      const copy = [...rows];
      edit(copy);
      return copy.join('\n') + '\n';
    };
    // A nested child under the last direct case, as #367 adds children: the direct-suite minimum is unchanged.
    assert.match(rows[suiteEnd - 2] ?? '', /^ {4}ok /u);
    const added = lines(copy => copy.splice(suiteEnd - 1, 0, '        ok 1 - \\#554 candidate adds a PostgreSQL A case'));
    // Keeping a protected path at a greater multiplicity is still additive.
    const nested = rows.findIndex(line => line.startsWith('        ok '));
    assert.ok(nested >= 0);
    const repeated = lines(copy => copy.splice(nested + 1, 0, copy[nested]!));
    // Edits below stay nested, so the direct-case count and ordinals keep the observation valid.
    const dropped = lines(copy => copy.splice(nested, 1));
    const replaced = lines(copy => copy.splice(nested, 1, copy[nested]!.replace(/ - .+$/u, ' - #554 candidate renames a protected case')));
    const extraTap = lines(copy => copy.splice(suiteEnd - 1, 0, '        ok 1 - \\#554 candidate adds a PostgreSQL A case',
      '        ok 2 - #554 guest reports an extra case'));
    const scenarios: [name: string, candidate: string | undefined, tap: string, admitted: boolean][] = [
      ['unchanged', baseline, baseline, true],
      ['added', added, added, true],
      ['repeated', repeated, repeated, true],
      // Develop compared with its protected file, so a candidate adding a case could never be admitted.
      ['added-tap-protected-baseline', baseline, added, false],
      ['protected-tap-added-baseline', added, baseline, false],
      ['dropped', dropped, dropped, false],
      ['replaced', replaced, replaced, false],
      ['missing-baseline', undefined, baseline, false],
      ['unparseable-baseline', '    ok 1 - orphan\n', baseline, false],
      ['guest-missing', added, dropped, false],
      ['guest-extra', added, extraTap, false],
      ['guest-duplicate', baseline, repeated, false],
      ['expanded-baseline', expandingTap(), baseline, false],
    ];
    for (const [name, candidate, log, admitted] of scenarios) {
      const destination = join(dir, name);
      const result = runGateFixture(dir, destination, head, {
        head, status: `admission-v1 ${head} 0\n`, tap: postgresATap(gate.title, log),
        ...(candidate === undefined ? {} : { baseline: candidate }),
      }, 'fixture', slot);
      assert.ifError(result.error);
      assert.equal(result.status, admitted ? 0 : 1, `${name}: ${result.stderr}`);
      assert.equal(existsSync(join(destination, 'manifest.json')), admitted, name);
      if (!admitted) {
        assert.match(result.stderr, /PostgreSQL A TAP case multiset differs from the guest baseline/u, name);
        const receipt = JSON.parse(readFileSync(join(destination, 'failure', 'manifest.json'), 'utf8')) as
          { diagnostic: { kind: string; reason: string } };
        assert.deepEqual([receipt.diagnostic.kind, receipt.diagnostic.reason], ['host-rejection', 'postgres-case-multiset'], name);
        assert.ok(!result.stderr.includes('#554'), name);
      }
    }
  });
}

void test('#554 the gate reads only a regular candidate PostgreSQL A baseline blob from the candidate commit', t => {
  const dir = scratch(t);
  const repo = join(dir, 'repo');
  mkdirSync(join(repo, 'tools', 'postgres-a-baseline'), { recursive: true });
  const run = (...args: string[]) => execFileSync('git', args, { cwd: repo, encoding: 'utf8', env: {
    ...process.env, GIT_AUTHOR_NAME: 'Fixture', GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
    GIT_COMMITTER_NAME: 'Fixture', GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
  } }).trim();
  run('init', '--quiet');
  const commit = (files: Record<string, string | Buffer | { link: string } | null>) => {
    for (const [path, value] of Object.entries(files)) {
      const full = join(repo, path);
      rmSync(full, { force: true });
      if (value === null) continue;
      if (typeof value === 'string' || Buffer.isBuffer(value)) writeFileSync(full, value);
      else symlinkSync(value.link, full);
    }
    run('add', '--all');
    run('commit', '--quiet', '--allow-empty', '-m', 'fixture');
    return run('rev-parse', 'HEAD');
  };
  const a = 'tools/postgres-a-baseline/a.tap';
  const entry = 'tools/postgres-a-baseline/a-entry.tap';
  const regular = commit({ [a]: 'ok 1 - candidate a\n', [entry]: 'ok 1 - candidate entry\n' });
  assert.equal(readCandidateBaseline(repo, regular, 'integration-postgres-a'), 'ok 1 - candidate a\n');
  assert.equal(readCandidateBaseline(repo, regular, 'integration-postgres-a-entry'), 'ok 1 - candidate entry\n');
  assert.equal(readCandidateBaseline(repo, regular, 'integration-postgres-b-publication'), undefined);
  const linked = commit({ [a]: { link: 'a-entry.tap' } });
  assert.equal(readCandidateBaseline(repo, linked, 'integration-postgres-a'), undefined);
  // The candidate commit is read, never the working tree or another commit.
  assert.equal(readCandidateBaseline(repo, regular, 'integration-postgres-a'), 'ok 1 - candidate a\n');
  const removed = commit({ [a]: null });
  assert.equal(readCandidateBaseline(repo, removed, 'integration-postgres-a'), undefined);
  const oversized = commit({ [a]: 'x'.repeat(1024 * 1024 + 1) });
  assert.equal(readCandidateBaseline(repo, oversized, 'integration-postgres-a'), undefined);
  const invalid = commit({ [a]: Buffer.from([0x6f, 0x6b, 0xff, 0x0a]) });
  assert.equal(readCandidateBaseline(repo, invalid, 'integration-postgres-a'), undefined);
});

void test('GOGO-82 a failing gate command appends a failure line and never the success receipt', t => {
  const fixture = guestFixture(t);
  installCommand(fixture.dir, 'npm', [
    `#!${process.execPath}`,
    `if (process.argv[2] === '-v') console.log(${JSON.stringify(fixture.npmVersion)});`,
    "else if (process.argv[2] === 'ci') require('node:fs').mkdirSync('node_modules', { recursive: true });",
    "else { console.log('gate output stays on the TAP port'); console.error('npm error marker'); process.exit(3); }",
  ].join('\n'));
  const result = fixture.run();
  assert.equal(result.status, 3, result.stderr);
  const status = fixture.status();
  const tap = readFileSync(join(fixture.dir, 'tap'), 'utf8');
  assert.equal(status, `admission-v1 ${fixture.sha} fail:gate:3\n`);
  assert.equal(tap, 'gate output stays on the TAP port\n');
  assert.equal(Buffer.from(readFileSync(join(fixture.dir, 'gate-stderr'), 'utf8'), 'base64').toString(), 'npm error marker\n');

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
    assert.equal(existsSync(join(destination, 'manifest.json')), false, entry.name);
    assert.equal(existsSync(join(destination, 'failure', 'manifest.json')), entry.expected === diagnostic, entry.name);
    assert.equal(executor.stdout, '', entry.name);
    assert.equal(executor.stderr.split('\n').at(-2), entry.expected, entry.name);
  }
});

void test('GOGO-470 F-02 drains verbose stderr without growing a guest file on success', t => {
  const fixture = guestFixture(t);
  installCommand(fixture.dir, 'npm', [
    `#!${process.execPath}`,
    'const fs = require("node:fs");',
    `if (process.argv[2] === '-v') console.log(${JSON.stringify(fixture.npmVersion)});`,
    "else if (process.argv[2] === 'ci') fs.mkdirSync('node_modules', { recursive: true });",
    'else {',
    '  const chunk = Buffer.alloc(65536, 0x78);',
    '  for (let i = 0; i < 32; i++) fs.writeFileSync(2, chunk);',
    '  console.log("stderrFileBytes=" + fs.fstatSync(2).size);',
    '}',
  ].join('\n'));
  const result = fixture.run();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(fixture.status(), `admission-v1 ${fixture.sha} 0\n`);
  assert.equal(readFileSync(join(fixture.dir, 'gate-stderr'), 'utf8'), '');
  const tap = readFileSync(join(fixture.dir, 'tap'), 'utf8');
  assert.match(tap, /^stderrFileBytes=\d+\n$/);
  assert.ok(Number(tap.trim().split('=')[1]) <= 65537, tap);
});

void test('GOGO-470 F-02 a failing suite sends just the last 65537 bytes to the diagnostic port', t => {
  const fixture = guestFixture(t);
  const lastLine = 'npm error code ENOMEM\n';
  installCommand(fixture.dir, 'npm', [
    `#!${process.execPath}`,
    'const fs = require("node:fs");',
    `if (process.argv[2] === '-v') console.log(${JSON.stringify(fixture.npmVersion)});`,
    "else if (process.argv[2] === 'ci') fs.mkdirSync('node_modules', { recursive: true });",
    'else {',
    '  fs.writeFileSync(2, Buffer.alloc(65536, 0x61));',
    '  fs.writeFileSync(2, Buffer.alloc(65536, 0x62));',
    `  fs.writeFileSync(2, ${JSON.stringify(lastLine)});`,
    '  process.exitCode = 3;',
    '}',
  ].join('\n'));
  const result = fixture.run();
  assert.equal(result.status, 3, result.stderr);
  assert.equal(fixture.status(), `admission-v1 ${fixture.sha} fail:gate:3\n`);
  assert.equal(Buffer.from(readFileSync(join(fixture.dir, 'gate-stderr'), 'utf8'), 'base64').toString(),
    'b'.repeat(65537 - Buffer.byteLength(lastLine)) + lastLine);
});

function runGuestDiagnosticsFixture(t: TestContext, stderr: Buffer) {
  const dir = scratch(t);
  const head = 'b'.repeat(40);
  const destination = join(dir, 'record');
  const tap = 'TAP version 13\n# Subtest: test/integration/temporal.test.ts\n' +
    '    # Subtest: nested case\n    ok 1 - nested case\n' +
    '# tests 5\n# pass 1\n# fail 0\n# cancelled 2\n# skipped 1\n# todo 1\n';
  const imagePin = JSON.parse(readFileSync(new URL('../../tools/trusted-admission/guest-image.json', import.meta.url), 'utf8')) as { sha256: string };
  installCommand(dir, 'git', `#!/bin/bash\ncase "$1" in rev-parse) echo ${head};; pack-objects) echo fixture;; esac\n`);
  installCommand(dir, 'xorriso', '#!/bin/bash\nexit 0\n');
  installCommand(dir, 'curl', '#!/bin/bash\ntouch guest.qcow2\n');
  installCommand(dir, 'sha256sum', `#!/bin/bash\necho '${imagePin.sha256}  guest.qcow2'\n`);
  installCommand(dir, 'qemu-img', '#!/bin/bash\necho \'{"format":"qcow2"}\'\n');
  const encoded = stderr.toString('base64').match(/.{1,76}/g)?.join('\r\n') ?? '';
  installCommand(dir, 'qemu-system-x86_64', [`#!${process.execPath}`,
    'const fs = require("node:fs");',
    'const serial = process.argv.filter((_, index, args) => args[index - 1] === "-serial");',
    `fs.writeFileSync(serial[1].slice(5), ${JSON.stringify(`admission-v1 ${head} fail:gate:143\n`)});`,
    `fs.writeFileSync(serial[3].slice(5), ${JSON.stringify(encoded + '\r\n')});`,
    `process.stdout.write(${JSON.stringify(tap)});`,
  ].join('\n'));
  const result = runGateFixture(dir, destination, head, {}, undefined, lifecycleSlot);
  assert.equal(result.status, 1, result.stderr);
  return { result, destination, tap };
}

void test('GOGO-470 F-03 logs only allowed diagnostics and excludes cropped PEM and opaque env values', t => {
  // The first byte of the guest's 65537-byte capture is already inside the PEM body.
  const body = 'discarded-fragment\nYWJjZGVmZ2hpamtsbW5vcHFy\n-----END PRIVATE KEY-----\n' +
    'opaqueFixtureValue8a91\nTOKEN=fixture-credential\n::add-mask::fixture-command\n' +
    'Error [ERR_WORKER_OUT_OF_MEMORY]: free form env value\nnpm error code ENOMEM\n';
  const stderr = Buffer.from('x'.repeat(65537 - Buffer.byteLength(body)) + body);
  const { result, destination, tap } = runGuestDiagnosticsFixture(t, stderr);
  assert.match(result.stderr, /npmExit=143 signalHint=SIGTERM/);
  assert.match(result.stderr, /tests=5 pass=1 fail=0 cancelled=2 skipped=1 todo=1 lastUnfinished=temporal\.test\.ts/);
  assert.doesNotMatch(result.stderr, /YWJjZGVm|PRIVATE KEY|opaqueFixture|fixture-credential|add-mask|free form/);
  assert.match(result.stderr, /guest stderr \| Error \[ERR_WORKER_OUT_OF_MEMORY\]/);
  assert.match(result.stderr, /guest stderr \| ENOMEM/);
  const receipt = readFileSync(join(destination, 'failure', 'manifest.json'), 'utf8');
  assert.doesNotMatch(receipt, /stderr|lost worker|signalHint|lastUnfinished|cancelled/);
  const { diagnostic } = failureReceiptSchema.parse(JSON.parse(receipt));
  assert.ok('step' in diagnostic);
  assert.equal(diagnostic.tapBytes, Buffer.byteLength(tap));
});

void test('GOGO-470 F-04 bounds the final console.error record including header, prefixes and newline', t => {
  // R2 retains these complete lines and then adds a prefix to each, exceeding both caps.
  const line = 'Error [ERR_WORKER_OUT_OF_MEMORY]: ' + 'é'.repeat(146) + '\n';
  const { result } = runGuestDiagnosticsFixture(t, Buffer.from(line.repeat(200)));
  const diagnostics = result.stderr.slice(result.stderr.indexOf('Admission guest failure:'),
    result.stderr.lastIndexOf('Admission error:'));
  assert.ok(diagnostics.endsWith('\n'));
  const bytes = Buffer.byteLength(diagnostics);
  const lines = diagnostics.split('\n').length - 1;
  assert.ok(bytes <= 64 * 1024 && lines <= 200, `console.error wrote ${bytes} bytes across ${lines} lines`);
  assert.match(diagnostics, /guest stderr \| Error \[ERR_WORKER_OUT_OF_MEMORY\]\n/);
});

void test('GOGO-470 guest failure withholds ambiguous and incomplete TAP fields', async () => {
  const { formatGuestFailure } = await import('../../tools/trusted-admission/diagnostics.ts');
  assert.match(formatGuestFailure(lifecycleSlot, 1, '# Subtest: temporal.test.ts\nok 1 - temporal.test.ts\n# pass 1\n# pass 2\n# todo 0'),
    /tests=unknown pass=unknown fail=unknown cancelled=unknown skipped=unknown todo=unknown lastUnfinished=unknown/);
});

const pgSlot = 'integration-postgres-b-publication';
const pgTitle = 'PostgreSQL G5 publication';
const pgCase = '#288 G5 publication via worker entry and Owner CLI: two-workers';
const lifecycleSlot = 'integration-temporal-lifecycle';
const lifecycleTitle = 'Temporal 1.32.2 and PostgreSQL durable Goal lifecycle';
const plannerFile = 'temporal-pilot-planner.test.ts';
const plannerCase = '#331 G5 prepare binds a loopback planner settlement before critique';
const criticCase = '#332 G5 prepare through pinned shell and durable critic fences: critic-closed';

function slotFailure(t: TestContext, tap: string, slot = lifecycleSlot) {
  const dir = scratch(t);
  const destination = join(dir, 'record');
  const head = 'b'.repeat(40);
  const result = runGateFixture(dir, destination, head, { tap },
    '({ head: request.binding.candidateSha, status: `admission-v1 ${request.binding.candidateSha} fail:gate:1\\n`, tap: Buffer.from(fixture.tap), stderr: Buffer.from("StderrCanary\\n") })',
    slot);
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(existsSync(join(destination, 'manifest.json')), false);
  const text = readFileSync(join(destination, 'failure', 'manifest.json'), 'utf8');
  const receipt = failureReceiptSchema.parse(JSON.parse(text));
  assert.equal(receipt.measuredSha, head);
  assert.equal(result.stdout, '');
  assert.ok(result.stderr.split('\n').at(-2)!.length <= 512 + 'Admission error: '.length);
  assert.ok('step' in receipt.diagnostic);
  return { diagnostic: receipt.diagnostic, output: result.stdout + result.stderr + text };
}

void test('#480 #558 canonical decisions retain pre-split PostgreSQL failure labels', () => {
  for (const [slot, file, name, currentSlot, currentFile] of [
    ['integration-postgres-a', 'postgres.test.ts', '#415/A-01 dispatched pilot turns keep their slot',
      'integration-postgres-a-entry', 'postgres-a-entry.test.ts'],
    [pgSlot, 'postgres-g5-publication.ts', '#351 G5 CLI Telegram binding and concurrent run conflict',
      'integration-postgres-b-publication-reconcile', 'postgres-g5-publication.ts'],
    ['integration-postgres-b-recovery', 'postgres-g5-recovery.test.ts', '#497 Owner releases a stopped claim after caller grant expiry',
      'integration-postgres-b-recovery-resume', 'postgres-g5-recovery-resume.test.ts'],
    ['integration-postgres-b-recovery', 'postgres-g5-recovery-resume.ts', '#538 G5 resumes the same run after pre-publish denial',
      'integration-postgres-b-recovery-resume', 'postgres-g5-recovery-resume.ts'],
  ]) {
    const failure = {
      executor: { runId: 12, attempt: 1 }, checkRunId: 34,
      diagnostic: { slot, file, name, step: 'gate', exit: 1, ordinal: 1,
        failureType: 'testCodeFailure', pass: 0, fail: 1, skip: 0, tapBytes: 100 },
    };
    assert.deepEqual(guestFailureSchema.parse(failure), failure);
    const receipt = {
      ...failure, schemaVersion, requestArtifact: { runId: 10, attempt: 1, artifactId: 56, contentDigest: 'a'.repeat(64) },
      nonce: 'b'.repeat(64), measuredSha: 'c'.repeat(40),
    };
    assert.equal(failureReceiptSchema.safeParse(receipt).success, false);
    assert.equal(failureReceiptSchema.safeParse({
      ...receipt, diagnostic: { ...receipt.diagnostic, slot: currentSlot, file: currentFile },
    }).success, true);
  }
  // Labels that no split companion owns stay rejected under the old recovery slot.
  for (const [file, name] of [
    ['postgres-g5-recovery.test.ts', '#351 G5 CLI Telegram binding and concurrent run conflict'],
    ['postgres-g5-publication.ts', '#497 Owner releases a stopped claim after caller grant expiry'],
  ]) {
    assert.equal(guestFailureSchema.safeParse({
      executor: { runId: 12, attempt: 1 }, checkRunId: 34,
      diagnostic: { slot: 'integration-postgres-b-recovery', file, name, step: 'gate', exit: 1, ordinal: 1,
        failureType: 'testCodeFailure', pass: 0, fail: 1, skip: 0, tapBytes: 100 },
    }).success, false, name);
  }
});

void test('#558 every case moved to the resume slot stays readable in decisions issued before the cut-over', async t => {
  const policy = policySchema.parse(JSON.parse(readFileSync(new URL(`../../${policyPath}`, import.meta.url), 'utf8')));
  const resume = policy.roster.find(gate => gate.slot === 'integration-postgres-b-recovery-resume');
  const recovery = policy.roster.find(gate => gate.slot === 'integration-postgres-b-recovery');
  assert.ok(resume?.kind === 'tap' && recovery?.kind === 'tap');
  assert.equal(resume.requiredCases?.length, 6);
  for (const name of resume.requiredCases ?? []) {
    await t.test(name, () => {
      assert.ok(!recovery.requiredCases?.includes(name));
      // Pre-cut-over records name the recovery entry (before #558) or the shared registrar (stage 1).
      for (const [file, currentFile] of [['postgres-g5-recovery.test.ts', 'postgres-g5-recovery-resume.test.ts'],
        ['postgres-g5-recovery-resume.ts', 'postgres-g5-recovery-resume.ts']] as const) {
        const failure: Record<string, unknown> & { diagnostic: Record<string, unknown> } = {
          executor: { runId: 12, attempt: 1 }, checkRunId: 34,
          diagnostic: { slot: recovery.slot, file, name, step: 'gate', exit: 1, ordinal: 1,
            failureType: 'testCodeFailure', pass: 0, fail: 1, skip: 0, tapBytes: 100 },
        };
        assert.deepEqual(guestFailureSchema.parse(failure), failure, file);
        const receipt = { ...failure, schemaVersion, requestArtifact: { runId: 10, attempt: 1, artifactId: 56,
          contentDigest: 'a'.repeat(64) }, nonce: 'b'.repeat(64), measuredSha: 'c'.repeat(40) };
        // New receipts must report the case under the slot that now runs it.
        assert.equal(failureReceiptSchema.safeParse(receipt).success, false, file);
        assert.equal(failureReceiptSchema.safeParse({ ...receipt,
          diagnostic: { ...receipt.diagnostic, slot: resume.slot, file: currentFile } }).success, true, file);
      }
    });
  }
});

void test('#409 failure receipts expose PostgreSQL case and file labels only in their assigned slot', t => {
  const admissionSlot = 'integration-postgres-c';
  const admissionTitle = 'PostgreSQL G5 ordered pilot admission';
  const admissionFile = 'postgres-g5-admission.test.ts';
  const telegramFile = 'telegram-host-poll.test.ts';
  const telegramCase = '#352 Telegram host gate fences dispatch and reply';
  const ready = '#365 production dispatch and planning: ready';
  const window = '#372 G5 pilot launcher manifests bind each run to its G3 window';
  const recoverySlot = 'integration-postgres-b-recovery';
  const recoveryTitle = 'PostgreSQL G5 recovery';
  const recoveryFile = 'postgres-g5-recovery.ts';
  const recoveryCase = '#384 G5 lost push acknowledgement runs only the pending pull';
  const resumeSlot = 'integration-postgres-b-recovery-resume';
  const resumeTitle = 'PostgreSQL G5 recovery resume';
  const resumeFile = 'postgres-g5-recovery-resume.ts';
  const resumeCase = '#538 G5 resumes the same run after pre-publish denial';
  const entryFile = 'postgres-a-entry.test.ts';
  const entryCase = '#415/A-01 dispatched pilot turns keep their slot';
  const reconcileFile = 'postgres-g5-publication.ts';
  const reconcileCase = '#351 G5 CLI Telegram binding and concurrent run conflict';
  for (const [slot, title, file, name, expectedFile, expectedName] of [
    ['integration-postgres-a-entry', 'PostgreSQL + pgvector admission entry', entryFile, entryCase, entryFile, entryCase],
    ['integration-postgres-a', 'PostgreSQL + pgvector persistence and restore', entryFile, entryCase, 'unknown', 'unknown'],
    ['integration-postgres-b-publication-reconcile', 'PostgreSQL G5 publication reconciliation',
      reconcileFile, reconcileCase, reconcileFile, reconcileCase],
    [pgSlot, pgTitle, reconcileFile, reconcileCase, reconcileFile, 'unknown'],
    [admissionSlot, admissionTitle, admissionFile, ready, admissionFile, ready],
    [admissionSlot, admissionTitle, admissionFile, window, admissionFile, window],
    [admissionSlot, admissionTitle, telegramFile, telegramCase, telegramFile, telegramCase],
    [pgSlot, pgTitle, telegramFile, telegramCase, 'unknown', 'unknown'],
    [recoverySlot, recoveryTitle, recoveryFile, recoveryCase, recoveryFile, recoveryCase],
    [pgSlot, pgTitle, recoveryFile, recoveryCase, 'unknown', 'unknown'],
    [recoverySlot, recoveryTitle, 'postgres-g5-publication.ts', pgCase, 'unknown', 'unknown'],
    [resumeSlot, resumeTitle, resumeFile, resumeCase, resumeFile, resumeCase],
    [recoverySlot, recoveryTitle, resumeFile, resumeCase, 'unknown', 'unknown'],
    [resumeSlot, resumeTitle, recoveryFile, recoveryCase, 'unknown', 'unknown'],
    [pgSlot, pgTitle, admissionFile, ready, 'unknown', 'unknown'],
    [admissionSlot, admissionTitle, 'postgres-g5-publication.ts', pgCase, 'unknown', 'unknown'],
    [admissionSlot, admissionTitle, admissionFile, 'PrivateCaseLabel', admissionFile, 'unknown'],
  ] as const) {
    const tap = [
      'TAP version 13', `# Subtest: ${title}`, `    not ok 1 - ${name}`, '      ---',
      `      location: '/guest/checkout/test/integration/${file}:8:5'`,
      "      failureType: 'testCodeFailure'", '      ...', '    1..1', `not ok 1 - ${title}`,
      '# pass 0', '# fail 2', '# skipped 0', '',
    ].join('\n');
    const { diagnostic, output } = slotFailure(t, tap, slot);
    assert.deepEqual([diagnostic.slot, diagnostic.file, diagnostic.name], [slot, expectedFile, expectedName]);
    assert.doesNotMatch(output, /PrivateCaseLabel|\/guest\/checkout/);
  }
});

void test('#454 reports duration_ms for each protected pilot case when the slot fails', t => {
  const dir = scratch(t);
  const head = 'b'.repeat(40);
  const gate = gateFixtureInput(head, dispatchPlannerSlot).request.roster.find(gate => gate.slot === dispatchPlannerSlot);
  assert.ok(gate?.kind === 'tap');
  const name = gate.pilotCases?.find(name => name !== plannerCase);
  assert.ok(name);
  const record = (status: string, ordinal: number, label: string, ms: string) =>
    [status + ' ' + ordinal + ' - ' + label, '  ---', '  duration_ms: ' + ms, '  ...'].join('\n');
  const tap = [record('not ok', 1, name, '71001.25'), record('ok', 2, plannerCase, '12000'),
    record('ok', 3, 'PrivateCaseLabel', '42'), '1..3', '# pass 2', '# fail 1', '# skipped 0', ''].join('\n');
  const result = runGateFixture(dir, join(dir, 'record'), head, { tap },
    '({ head: request.binding.candidateSha, status: `admission-v1 ${request.binding.candidateSha} fail:gate:1\\n`, tap: fixture.tap })',
    dispatchPlannerSlot);
  assert.equal(result.status, 1);
  assert.deepEqual(result.stdout.trim().split('\n'), [
    'not ok ' + name + ' duration_ms=71001.25', 'ok ' + plannerCase + ' duration_ms=12000',
  ]);
  assert.doesNotMatch(result.stdout + result.stderr, /PrivateCaseLabel/u);
});

void test('#458 the transition-close failure receipt identifies readiness and measures only its own cases', t => {
  const readiness = '#450 pre-plan cancel times out when the worker never polls';
  const file = 'temporal-pilot-preplan-close-readiness.test.ts';
  const tap = [
    `not ok 1 - \\${readiness}`, '  ---', '  duration_ms: 9758',
    `  location: '/guest/checkout/test/integration/${file}:5:8'`, '  failureType: testCodeFailure', '  ...',
    `ok 2 - \\${plannerCase}`, '  ---', '  duration_ms: 1000', '  ...',
  ].join('\n');
  const dir = scratch(t);
  const destination = join(dir, 'record');
  const result = runGateFixture(dir, destination, 'b'.repeat(40), { tap },
    '({ head: request.binding.candidateSha, status: `admission-v1 ${request.binding.candidateSha} fail:gate:1\n`, tap: fixture.tap })',
    transitionCloseSlot);
  assert.equal(result.status, 1);
  assert.equal(result.stdout.trim(), `not ok ${readiness} duration_ms=9758`);
  const { diagnostic } = failureReceiptSchema.parse(JSON.parse(readFileSync(join(destination, 'failure', 'manifest.json'), 'utf8')));
  assert.ok('step' in diagnostic);
  assert.deepEqual([diagnostic.slot, diagnostic.file, diagnostic.name], [transitionCloseSlot, file, readiness]);
  assert.ok(!result.stderr.includes(plannerCase));
});

void test('#405 and #526 sanitize only the first failed pilot assertion within the pilot slot', t => {
  const secrets = [
    'AbCd0123456789aBcDeF', 'A+b/CdEfGhIjKlMnOp12',
    'ghp_pFixture', 'ghs_sFixture', 'gho_oFixture', 'ghu_uFixture', 'sk-keyFixture',
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sigFixture',
    '/private/PathCanary', 'C:\\Users\\WinCanary', 'https://fixture:pass@host.test/UrlCanary',
  ];
  const crossing = 'ghp_' + 'CrossingSecret'.repeat(3);
  const prefix = `${plannerCase}: error=rows mismatch second line ${secrets.map(() => '[redacted]').join(' ')} expected=2 actual=`;
  const padding = 'a '.repeat(Math.floor((288 - prefix.length) / 2));
  const tap = [
    'TAP version 13',
    '# StdoutCanary',
    `# Subtest: \\${plannerCase}`,
    `not ok 1 - \\${plannerCase}`,
    '  ---',
    `  location: '/guest/checkout/test/integration/${plannerFile}:4:6'`,
    "  failureType: 'testCodeFailure'",
    '  error: |-',
    '    rows mismatch',
    `    second line ${secrets.slice(0, -3).join(' ')}`,
    ...secrets.slice(-3).map(secret => `    ${secret}`),
    '  code: ERR_ASSERTION',
    '  expected: 2',
    `  actual: "é\\t${padding}${crossing} more rows"`,
    '  stack: StackCanary',
    '  ...',
    `# Subtest: \\${criticCase}`,
    `not ok 2 - \\${criticCase}`,
    '  ---',
    "  location: '/guest/checkout/test/integration/temporal-pilot-critique.test.ts:5:8'",
    "  failureType: 'testCodeFailure'",
    '  code: ERR_ASSERTION',
    '  message: LaterCaseCanary',
    '  ...',
    '1..2', '# pass 0', '# fail 2', '# skipped 0', '',
  ].join('\n');
  const { diagnostic, output } = slotFailure(t, tap, dispatchPlannerSlot);
  const expected = (prefix + padding + '[redacted] more rows').slice(0, 300);
  assert.equal(expected.length, 300);
  assert.ok(prefix.length + padding.length < 300 && prefix.length + padding.length + crossing.length > 300);
  assert.deepEqual(diagnostic, {
    slot: dispatchPlannerSlot, step: 'gate', exit: 1, file: plannerFile, ordinal: 1, name: plannerCase,
    failureType: 'testCodeFailure', pass: 0, fail: 2, skip: 0, tapBytes: Buffer.byteLength(tap),
    firstAssertion: expected,
  });
  for (const secret of [...secrets, 'Crossing', 'ghp_', 'UrlCanary', 'WinCanary', 'PathCanary']) {
    assert.ok(!output.includes(secret), secret);
  }
  assert.doesNotMatch(output, /\/guest\/checkout|StdoutCanary|StderrCanary|EnvCanary|StackCanary|LaterCaseCanary|TAP version 13/);

  const message = `not ok 1 - \\${plannerCase}\n  ---\n  message: |-\n    row count\n    differs\n  ...\n`;
  assert.partialDeepStrictEqual(slotFailure(t, message, dispatchPlannerSlot).diagnostic,
    { firstAssertion: `${plannerCase}: row count differs` });
  for (const invalid of [message.replace('  ...\n', ''), message.replace(plannerCase, 'UnprotectedCanary')]) {
    const following = message.replace('not ok 1', 'not ok 2');
    const { diagnostic: ignored } = slotFailure(t, invalid + following, dispatchPlannerSlot);
    assert.ok(!('firstAssertion' in ignored));
  }
});

void test('#405 pilot diagnostics are bound to the pilot slot', t => {
  const name = '#383 G5 material revision preserves the logical run and requires fresh approval';
  const file = 'temporal-pilot-dispatch-policy.test.ts';
  const tap = `TAP version 13\nnot ok 1 - \\${name}\n  ---\n  location: '/guest/${file}:4:6'\n  ...\n`;
  const pilot = slotFailure(t, tap, dispatchPlannerSlot).diagnostic;
  assert.deepEqual([pilot.file, pilot.name], [file, name]);
  const critique = slotFailure(t, tap, critiqueASlot).diagnostic;
  assert.deepEqual([critique.file, critique.name], ['unknown', 'unknown']);
  const critiqueFile = 'temporal-pilot-critique.test.ts';
  const critiqueTap = tap.replace(file, critiqueFile).replace(name, criticCase);
  const critiqueOwn = slotFailure(t, critiqueTap, critiqueASlot).diagnostic;
  assert.deepEqual([critiqueOwn.file, critiqueOwn.name], [critiqueFile, criticCase]);
  const dispatch = slotFailure(t, critiqueTap, dispatchPlannerSlot).diagnostic;
  assert.deepEqual([dispatch.file, dispatch.name], ['unknown', 'unknown']);
  const lifecycle = slotFailure(t, tap).diagnostic;
  assert.deepEqual([lifecycle.file, lifecycle.name], ['unknown', 'unknown']);
  for (const diagnostic of [{ ...pilot, slot: lifecycleSlot }, { ...pilot, slot: lifecycleSlot, file: undefined }]) {
    assert.equal(failureReceiptSchema.shape.diagnostic.safeParse(diagnostic).success, false);
  }
});

void test('#405 guestResult requires all 39 lifecycle direct cases', () => {
  const policy = policySchema.parse(JSON.parse(readFileSync(new URL('../../' + policyPath, import.meta.url), 'utf8')));
  const lifecycle = policy.roster.find(gate => gate.slot === lifecycleSlot);
  assert.ok(lifecycle?.kind === 'tap');
  const head = 'b'.repeat(40);
  const status = `admission-v1 ${head} 0\n`;
  const lifecycleTap = (count: number) => [
    `# Subtest: ${lifecycle.title}`, ...Array.from({ length: count }, (_, i) => `    ok ${i + 1} - case ${i + 1}`),
    `    1..${count}`, `ok 1 - ${lifecycle.title}`, `# tests ${count}`, '# fail 0', '# skipped 0', '# todo 0', '',
  ].join('\n');
  assert.equal(guestResult(head, lifecycle, status, lifecycleTap(39)).kind, 'tap');
  assert.throws(() => guestResult(head, lifecycle, status, lifecycleTap(38)), /Suite observation/);
});

void test('#344 uses nested child evidence and scopes repeated ordinals to their parents', t => {
  const child = 'owner cancellation immediately after the first workflow projection reaches cancelled';
  const tap = [
    'TAP version 13',
    `# Subtest: ${lifecycleTitle}`,
    '    # Subtest: Owner approval is ordered, persisted across drain, and stop closes immediately',
    '        ok 1 - Owner approval # SKIP',
    '        1..1',
    '    ok 1 - Owner approval is ordered, persisted across drain, and stop closes immediately',
    '    not ok 2 - expected assertion failure # TODO',
    '    # Subtest: Process kill preserves same Goal and Owner wait, duplicate delivery and compatible replay',
    `        not ok 1 - ${child}`,
    '          ---',
    "          location: '/guest/checkout/test/integration/temporal.test.ts:286:5'",
    "          failureType: 'hookFailed'",
    '          ...',
    '        ok 2 - server restart # SKIP',
    '        1..2',
    '    not ok 3 - Process kill preserves same Goal and Owner wait, duplicate delivery and compatible replay',
    '      ---',
    "      failureType: 'subtestsFailed'",
    '      ...',
    '    1..3',
    `not ok 1 - ${lifecycleTitle}`,
    '  ---',
    "  failureType: 'subtestsFailed'",
    '  ...',
    '1..1', '# pass 1', '# fail 3', '# skipped 2', '# todo 1', '',
  ].join('\n');
  const { diagnostic } = slotFailure(t, tap);
  assert.deepEqual(diagnostic, {
    slot: lifecycleSlot, step: 'gate', exit: 1, file: 'temporal.test.ts', ordinal: 1, name: child,
    failureType: 'hookFailed', pass: 1, fail: 3, skip: 2, tapBytes: Buffer.byteLength(tap),
  });
});

void test('#344 reports Node file timeout and cancellation from the direct diagnostic', t => {
  for (const [failureType, error] of [
    ['testTimeoutFailure', 'test timed out after 540000ms'],
    ['cancelledByParent', 'test did not finish before its parent and was cancelled'],
  ] as const) {
    const file = `test/integration/${plannerFile}`;
    const tap = [
      'TAP version 13',
      `# Subtest: ${file}`,
      `not ok 1 - ${file}`,
      '  ---',
      '  duration_ms: 540002.12',
      "  type: 'test'",
      `  location: '/guest/checkout/${file}:1:1'`,
      `  failureType: '${failureType}'`,
      `  error: '${error}'`,
      "  code: 'ERR_TEST_FAILURE'",
      '  ...',
      '1..1', '# tests 1', '# suites 0', '# pass 0', '# fail 0', '# cancelled 1', '# skipped 0', '# todo 0', '',
    ].join('\n');
    const { diagnostic, output } = slotFailure(t, tap, dispatchPlannerSlot);
    assert.deepEqual(diagnostic, {
      slot: dispatchPlannerSlot, step: 'gate', exit: 1, file: plannerFile, ordinal: 1, name: plannerFile,
      failureType, pass: 0, fail: 0, skip: 0, tapBytes: Buffer.byteLength(tap),
    });
    assert.doesNotMatch(output, /\/guest\/checkout|ERR_TEST_FAILURE|test timed out after|did not finish/);
    const ambiguous = slotFailure(t, tap.replace(error, `Guest message: ${error}`), dispatchPlannerSlot);
    assert.equal(ambiguous.diagnostic.failureType, 'unknown');
    assert.doesNotMatch(ambiguous.output, /Guest message/);
  }
});

void test('#344 F-01 reports a protected file result without location and rejects conflicts', t => {
  const tap = `TAP version 13\nnot ok 1 - ${plannerFile}\n`;
  const { diagnostic } = slotFailure(t, tap, dispatchPlannerSlot);
  assert.deepEqual(diagnostic, {
    slot: dispatchPlannerSlot, step: 'gate', exit: 1, file: plannerFile, ordinal: 1, name: plannerFile,
    failureType: 'unknown', pass: 'unknown', fail: 'unknown', skip: 'unknown', tapBytes: Buffer.byteLength(tap),
  });

  for (const location of ['/guest/temporal.test.ts:1:1', '/guest/unprotected.test.ts:1:1', 'malformed']) {
    const conflict = slotFailure(t, tap + `  ---\n  location: '${location}'\n  ...\n`, dispatchPlannerSlot);
    assert.equal(conflict.diagnostic.file, 'unknown', location);
    assert.equal(conflict.diagnostic.name, 'unknown', location);
  }
});

void test('#344 F-02 reports Node cancellation when the first failure is a child of a timed-out suite', t => {
  const child = 'owner cancellation immediately after the first workflow projection reaches cancelled';
  const error = 'test did not finish before its parent and was cancelled';
  const tap = [
    'TAP version 13',
    `# Subtest: ${lifecycleTitle}`,
    `    not ok 1 - ${child}`,
    '      ---',
    "      location: '/guest/checkout/test/integration/temporal.test.ts:286:5'",
    "      failureType: 'cancelledByParent'",
    `      error: '${error}'`,
    "      code: 'ERR_TEST_FAILURE'",
    '      ...',
    '    1..1',
    `not ok 1 - ${lifecycleTitle}`,
    '  ---',
    "  failureType: 'testTimeoutFailure'",
    "  error: 'test timed out after 540000ms'",
    '  ...',
    '1..1', '# pass 0', '# fail 0', '# cancelled 2', '# skipped 0', '',
  ].join('\n');
  const { diagnostic, output } = slotFailure(t, tap);
  assert.deepEqual(diagnostic, {
    slot: lifecycleSlot, step: 'gate', exit: 1, file: 'temporal.test.ts', ordinal: 1, name: child,
    failureType: 'cancelledByParent', pass: 0, fail: 0, skip: 0, tapBytes: Buffer.byteLength(tap),
  });
  assert.doesNotMatch(output, /\/guest\/checkout|ERR_TEST_FAILURE|did not finish|test timed out after/);

  const ambiguous = slotFailure(t, tap.replace(error, `Guest message: ${error}`));
  assert.equal(ambiguous.diagnostic.failureType, 'unknown');
  assert.doesNotMatch(ambiguous.output, /Guest message/);
});

void test('#344 withholds ambiguous, unprotected and partial diagnostic fields', t => {
  const cases = [
    {
      tap: 'not ok 1 - 7293851046\n  ---\n  location: \'/private/SecretPath/launcher.test.ts:7:1\'\n' +
        '  failureType: SecretAlpha\n  error: |-\n    not ok 2 - FakeYamlCase\n    failureType: hookFailed\n  ...\n',
      ordinal: 1, name: 'unknown',
    },
    {
      tap: `not ok 1 - \\${plannerCase}\n  ---\n  location: '/guest/${plannerFile}:4:6'\n` +
        '  location: \'/private/SecretPath/temporal.test.ts:7:1\'\n' +
        "  failureType: 'hookFailed'\n  failureType: 'testCodeFailure'\n  ...\n",
      ordinal: 1, name: plannerCase,
    },
    {
      tap: `not ok 1 - \\${plannerCase}\nok 1 - already reported\n`,
      ordinal: 'unknown', name: 'unknown',
    },
    {
      tap: `not ok 1 - SecretAlpha\x1b[31m${'X'.repeat(513)}\n  ---\n` +
        `  location: '/guest/${plannerFile}:4:6'\n  failureType: 'hookFailed'\n  ...`,
      ordinal: 1, name: 'unknown',
    },
  ];
  for (const { tap, ordinal, name } of cases) {
    const { diagnostic, output } = slotFailure(t, 'TAP version 13\n' + tap, dispatchPlannerSlot);
    assert.deepEqual({ file: diagnostic.file, ordinal: diagnostic.ordinal, name: diagnostic.name, type: diagnostic.failureType },
      { file: 'unknown', ordinal, name, type: 'unknown' });
    assert.doesNotMatch(output, /7293851046|SecretAlpha|SecretPath|FakeYamlCase|\x1b|X{20}|TAP version 13|\/guest\//);
  }
});

void test('#320 failed TAP reaches a separate exact-head receipt through runGate', t => {
  const dir = scratch(t);
  const head = 'b'.repeat(40);
  const destination = join(dir, 'record');
  const tap = [
    'TAP version 13',
    `# Subtest: ${pgTitle}`,
    '    not ok 1 - expected failure # TODO pending fix',
    '      ---',
    "      failureType: 'hookFailed'",
    '      ...',
    `    not ok 2 - ${pgCase}`,
    '      ---',
    "      location: '/guest/checkout/test/integration/postgres-g5-publication.ts:4290:9'",
    "      failureType: 'testCodeFailure'",
    '      error: PrivateError42',
    '      ...',
    '    not ok 3 - AnotherPrivateCase42',
    '    1..3',
    `not ok 1 - ${pgTitle}`,
    '# tests 4',
    '# pass 0',
    '# fail 3',
    '# skipped 0',
    '# todo 1',
    '',
  ].join('\n');
  const result = runGateFixture(dir, destination, head, { tap },
    '({ head: request.binding.candidateSha, status: `admission-v1 ${request.binding.candidateSha} fail:gate:1\\n`, tap: Buffer.from(fixture.tap) })', pgSlot);
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(existsSync(join(destination, 'manifest.json')), false);
  assert.equal(existsSync(join(destination, 'failure', 'manifest.json')), true, result.stderr);
  const text = readFileSync(join(destination, 'failure', 'manifest.json'), 'utf8');
  assert.deepEqual(failureReceiptSchema.parse(JSON.parse(text)).diagnostic, {
    slot: pgSlot, step: 'gate', exit: 1, file: 'postgres-g5-publication.ts', ordinal: 2, name: pgCase, failureType: 'testCodeFailure',
    pass: 0, fail: 3, skip: 0, tapBytes: Buffer.byteLength(tap),
  });
  assert.match(result.stderr, /"ordinal":2.*"failureType":"testCodeFailure"/);
  assert.doesNotMatch(result.stdout + result.stderr + text, /PrivateError42|AnotherPrivateCase42|\/guest\/checkout/);
});

void test('#320 QEMU exit 0 preserves supervisor failure and bounded TAP evidence', t => {
  const dir = scratch(t);
  const head = 'b'.repeat(40);
  const header = `TAP version 13\n# Subtest: ${pgTitle}\n`;
  const unknown = {
    file: 'unknown', ordinal: 'unknown', name: 'unknown', failureType: 'unknown', pass: 'unknown', fail: 'unknown', skip: 'unknown',
  };
  const observed = gateFixtureInput(head, pgSlot).request.roster.find(gate => gate.slot === pgSlot);
  assert.ok(observed?.kind === 'tap');
  const direct = observed.minimum;
  const passed = direct + 1;
  const green = Buffer.from(header + Array.from({ length: direct }, (_, index) =>
    `    ok ${index + 1} - ${observed.requiredCases?.[index] ?? 'case ' + (index + 1)}\n`).join('') +
    `    1..${direct}\nok 1 - ${pgTitle}\n# tests ${passed}\n# pass ${passed}\n# fail 0\n# skipped 0\n# todo 0\n`);
  const truncated = Buffer.from(header + `    not ok 1 - ${pgCase}\n      ---\n      failureTy`);
  const unsafe = Buffer.concat([
    Buffer.from(header + '    not ok 1 - SecretAlpha739\x1b'),
    Buffer.from([255]),
    Buffer.from('\n      ---\n      failureType: SecretType531\n      error: |-\n' +
      "          failureType: 'hookFailed'\n          not ok 1 - SecretYaml918\n      ...\n" +
      `    1..1\nnot ok 1 - ${pgTitle}\n# pass 0\n# fail 2\n# skipped 0\n# fail 3\n`),
  ]);
  const cases = [
    { tap: green, status: '0', measured: head },
    { tap: green, status: 'fail:gate:1', measured: head, details: { ...unknown, pass: passed, fail: 0, skip: 0 } },
    { tap: truncated, status: 'fail:gate:1', measured: head, details: { ...unknown, ordinal: 1, name: pgCase } },
    { tap: unsafe, status: 'fail:gate:1', measured: head, details: { ...unknown, ordinal: 1 } },
    { tap: unsafe, status: 'fail:gate:1', measured: 'c'.repeat(40) },
  ];
  for (const [index, scenario] of cases.entries()) {
    const destination = join(dir, `record-${index}`);
    installCommand(dir, 'qemu-system-x86_64', [
      `#!${process.execPath}`, 'const fs = require("node:fs");',
      `fs.writeFileSync(1, Buffer.from(${JSON.stringify(scenario.tap.toString('base64'))}, 'base64'));`,
      'fs.writeFileSync(2, "SecretStderr135");',
      `fs.writeFileSync('status', ${JSON.stringify(`admission-v1 ${scenario.measured} ${scenario.status}\n`)});`,
    ].join('\n'));
    const result = runGateFixture(dir, destination, head, {}, `({
      head: request.binding.candidateSha, tap: systemHost.boot(process.cwd()), status: readFileSync('status', 'utf8')
    })`, pgSlot);
    assert.ifError(result.error);
    assert.match(result.stderr, /outcome=success .* exitStatus=0/);
    assert.equal(result.status, scenario.status === '0' ? 0 : 1, result.stderr);
    assert.equal(existsSync(join(destination, 'manifest.json')), scenario.status === '0');
    const path = join(destination, 'failure', 'manifest.json');
    assert.equal(existsSync(path), !!scenario.details, result.stderr);
    const receipt = scenario.details ? readFileSync(path, 'utf8') : '';
    if (scenario.details) assert.deepEqual(failureReceiptSchema.parse(JSON.parse(receipt)).diagnostic, {
      slot: pgSlot, step: 'gate', exit: 1, ...scenario.details, tapBytes: scenario.tap.length,
    });
    assert.doesNotMatch(result.stdout + result.stderr + receipt, /Secret(?:Alpha|Type|Yaml|Stderr)\d+/);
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
  for (const timeout of [0, -1, 1.5, 1_800_001, NaN, Infinity]) {
    assert.throws(() => captureGuestTap('/nonexistent-guest-directory', timeout), {
      name: 'RangeError', message: /timeout must be an integer between 1 and 1800000 ms/,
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
    "const backend = process.argv.filter((_, index, args) => args[index - 1] === '-serial')[2];",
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
