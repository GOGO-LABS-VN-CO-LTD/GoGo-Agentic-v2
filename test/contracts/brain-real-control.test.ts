import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
import { parse } from 'yaml';

const workflow = readFileSync(new URL('../../.github/workflows/brain-real.yml', import.meta.url), 'utf8');
const deploy = new URL('../../deploy/cognee/', import.meta.url);
const driver = readFileSync(new URL('run-real.sh', deploy), 'utf8');
const script = (name: string) => fileURLToPath(new URL(name, deploy));
const root = process.getuid?.() === 0;

function evaluateWorkflowExpression(expression: string, context: object): boolean {
  return Boolean(runInNewContext(expression, context, { timeout: 100 }));
}

function foldedExpression(block: string, indent: number): string {
  const lines = block.match(new RegExp(`^ {${indent}}if: >-\\r?\\n((?: {${indent + 2}}.*\\r?\\n)+)`, 'm'))?.[1];
  assert.ok(lines, 'folded if expression missing');
  return lines.replace(new RegExp(`^ {${indent + 2}}`, 'gm'), '').trim().replace(/\r?\n/g, ' ');
}

/** A `docker` on PATH that records its argv and fails `compose` when asked. */
function stubDocker(dir: string) {
  const bin = join(dir, 'bin');
  const log = join(dir, 'docker.log');
  mkdirSync(bin);
  writeFileSync(join(bin, 'docker'), [
    '#!/usr/bin/env bash',
    'printf "%s\\n" "$*" >> "$STUB_DOCKER_LOG"',
    '[[ "$1" == compose && -n "${STUB_COMPOSE_FAIL:-}" ]] && exit 1',
    'exit 0',
  ].join('\n') + '\n', { mode: 0o755 });
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH ?? ''}`, STUB_DOCKER_LOG: log };
  return { env, calls: () => (existsSync(log) ? readFileSync(log, 'utf8') : '') };
}

/** Candidate scratch the way a hostile suite could leave it: nested mode-000 dirs. */
function hostileScratch(evidence: string) {
  const deep = join(evidence, '.working.ABCDEFGH', 'runtime', 'a', 'b');
  mkdirSync(deep, { recursive: true });
  writeFileSync(join(deep, 'receipt.json'), '{}');
  chmodSync(join(evidence, '.working.ABCDEFGH', 'runtime', 'a', 'b'), 0o000);
  chmodSync(join(evidence, '.working.ABCDEFGH', 'runtime', 'a'), 0o000);
  chmodSync(join(evidence, '.working.ABCDEFGH', 'runtime'), 0o000);
  return join(evidence, '.working.ABCDEFGH');
}

void test('brain-real uses the workflow SHA checkout to execute the host driver', () => {
  const job = workflow.split(/^  brain-real:\s*$/m)[1];
  assert.ok(job);
  assert.match(job, /^        id: control\r?\n        with:\r?\n          ref: \$\{\{ github\.sha \}\}\r?\n          path: control\r?$/m);
  const step = job.match(/^        id: suite\r?\n((?: {8,}.*\r?\n)+)/m)?.[1];
  assert.ok(step);
  assert.match(step, /^        working-directory: control\r?$/m);
  assert.match(step, /^        run: bash deploy\/cognee\/run-real\.sh\r?$/m);
});

void test('brain-real preflight rejects missing or symlinked suite files at the candidate ref', t => {
  const step = workflow.match(/^        id: candidate-suite\r?\n((?: {8,}.*\r?\n)+)/m)?.[1];
  assert.ok(step);
  assert.match(step, /^        if: steps\.candidate\.outputs\.operation == 'real' && steps\.authorization\.outputs\.authorization == 'granted'\r?$/m);
  const script = step.split(/^        run: \|\r?$/m)[1];
  assert.ok(script);

  const cwd = mkdtempSync(join(tmpdir(), 'brain-real-preflight-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  symlinkSync(fileURLToPath(new URL('../../', import.meta.url)), join(cwd, 'control'));
  const candidate = join(cwd, 'candidate');
  const suite = join(candidate, 'test', 'brain-real');
  const summary = join(cwd, 'summary');
  mkdirSync(suite, { recursive: true });
  const git = (...args: string[]) => execFileSync('git', ['-C', candidate, '-c', 'core.symlinks=true', ...args], {
    encoding: 'utf8',
  }).trim();
  git('init', '-q', '--template=');
  const run = () => spawnSync('bash', ['-e', '-c', script], {
    cwd, encoding: 'utf8',
    env: { ...process.env, CANDIDATE_SHA: git('write-tree'), GITHUB_STEP_SUMMARY: summary },
  });

  const missing = run();
  assert.ifError(missing.error);
  assert.equal(missing.status, 1, missing.stderr);
  assert.match(readFileSync(summary, 'utf8'), /^BLOCKED: Candidate .*\(test\/brain-real\/matrix\.test\.ts\)\.$/m);

  writeFileSync(join(suite, 'matrix.test.ts'), 'throw new Error("Preflight must not execute this file");');
  writeFileSync(join(suite, 'provider.ts'), '');
  symlinkSync('provider.ts', join(suite, 'registry.ts'));
  git('add', '--', 'test/brain-real');
  const symlinked = run();
  assert.ifError(symlinked.error);
  assert.equal(symlinked.status, 1, symlinked.stderr);
  assert.match(symlinked.stderr, /^BLOCKED: Candidate .*\(test\/brain-real\/registry\.ts\)\.$/m);

  rmSync(join(suite, 'registry.ts'));
  writeFileSync(join(suite, 'registry.ts'), '');
  git('add', '--', 'test/brain-real/registry.ts');
  const complete = run();
  assert.ifError(complete.error);
  assert.equal(complete.status, 0, complete.stderr);
  assert.equal(existsSync(join(suite, 'a3-candidate.ts')), false, 'legacy candidate must not require v2-only files');

  // F-12: the tree has the file, but the archive the driver runs from does not.
  writeFileSync(join(candidate, '.gitattributes'), 'test/brain-real/provider.ts export-ignore\n');
  git('add', '--', '.gitattributes');
  const ignored = run();
  assert.ifError(ignored.error);
  assert.equal(ignored.status, 1, ignored.stderr);
  assert.match(ignored.stderr, /^BLOCKED: Candidate .*\(test\/brain-real\/provider\.ts\)\.$/m);

  rmSync(join(candidate, '.gitattributes'));
  for (const parent of ['test/brain-real', 'test']) {
    const path = join(candidate, parent);
    const target = join(cwd, 'outside-suite');
    renameSync(path, target);
    symlinkSync(target, path);
    git('add', '-A');
    const linkedParent = run();
    assert.ifError(linkedParent.error);
    assert.equal(linkedParent.status, 1, parent);
    assert.match(linkedParent.stderr, /missing a regular suite file/);
    rmSync(path);
    renameSync(target, path);
  }
});

void test('F-13 candidate export requires A3 files only when trusted control selects a3-rev2', t => {
  const cwd = mkdtempSync(join(tmpdir(), 'brain-real-versioned-export-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const control = join(cwd, 'control');
  const candidate = join(cwd, 'candidate');
  const suite = join(candidate, 'test/brain-real');
  mkdirSync(join(control, 'deploy/cognee'), { recursive: true });
  mkdirSync(suite, { recursive: true });
  for (const name of ['export-candidate.sh', 'cops.py']) {
    writeFileSync(join(control, 'deploy/cognee', name), readFileSync(new URL(name, deploy)));
  }
  writeFileSync(join(control, 'deploy/cognee/contract-policy.json'),
    JSON.stringify({ version: 1, contractVersion: 'a3-rev2', v2Admission: 'open' }));
  for (const name of ['matrix.test.ts', 'provider.ts', 'registry.ts']) writeFileSync(join(suite, name), '');
  const git = (...args: string[]) => execFileSync('git', ['-C', candidate, ...args], { encoding: 'utf8' }).trim();
  git('init', '-q', '--template=');
  git('add', '--', 'test/brain-real');
  const destination = join(cwd, 'export');
  mkdirSync(destination);
  const result = spawnSync('bash', [join(control, 'deploy/cognee/export-candidate.sh'), candidate, git('write-tree'), destination],
    { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /a3-candidate\.ts/);
});

void test('brain-real driver and preflight share one candidate export', () => {
  assert.match(workflow, /bash control\/deploy\/cognee\/export-candidate\.sh "\$PWD\/candidate" "\$CANDIDATE_SHA"/);
  assert.match(driver, /bash "\$control\/export-candidate\.sh" "\$candidate" "\$BRAIN_REAL_CANDIDATE_SHA" "\$scratch\/source"/);
  assert.doesNotMatch(driver, /git -C "\$candidate" archive/);
  assert.doesNotMatch(workflow, /ls-tree/);
});

void test('brain-real suite container carries CPU, memory, PID, file and log caps', t => {
  const run = driver.match(/^docker run --detach --pull never --name "\$suite"[\s\S]*?sleep infinity >\/dev\/null$/m)?.[0];
  assert.ok(run);
  const dir = mkdtempSync(join(tmpdir(), 'brain-real-mount-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { env, calls } = stubDocker(dir);
  execFileSync('bash', ['-ec', run], { env: { ...env, suite: 'suite', scratch: dir } });
  const flags = calls();
  for (const flag of ['--cpus 1', '--memory 1g', '--memory-swap 1g', '--pids-limit 256', '--oom-score-adj 1000',
    '--ulimit nofile=1024:1024', '--ulimit fsize=16777216:16777216', '--log-driver none', '--read-only']) {
    assert.ok(flags.includes(` ${flag} `), flag);
  }
  // Swap equal to memory: no swap for the suite.
  assert.equal(flags.match(/--memory (\S+)/)?.[1], flags.match(/--memory-swap (\S+)/)?.[1]);
  // Output is hard-capped before it reaches the host file, and a full cap fails the run.
  assert.match(driver, /2>&1 \| head -c "\$suite_tap_max" > "\$scratch\/raw-tap"$/m);
  assert.match(driver, /^\(\( \$\(wc -c < "\$scratch\/raw-tap"\) < suite_tap_max \)\) \|\| fail /m);
  assert.match(flags, /--tmpfs \/work:rw,nosuid,nodev,size=64m,nr_inodes=4096,mode=1777 /);
  // The rootfs is read-only; tsx needs a writable, bounded /tmp for its transform cache.
  assert.match(flags, /--tmpfs \/tmp:rw,nosuid,nodev,size=64m,nr_inodes=4096,mode=1777 /);
  assert.doesNotMatch(flags, /type=bind,[^ ]*target=\/work(?: |,)/);
  const collect = driver.indexOf('bash "$control/collect-suite-evidence.sh" "$suite" "$scratch/runtime"');
  assert.ok(collect > driver.indexOf('wait "$suite_process"'));
  assert.ok(driver.indexOf('docker kill "$suite"') > collect);
  assert.ok(driver.indexOf('"$control/validate-real-evidence.py" "$scratch/runtime"') > collect);
});

void test('brain-real pins one auth secret per run, only in the Compose up environment', t => {
  const start = driver.indexOf("jwt_secret=$(od");
  const end = driver.indexOf("jwt_secret=''\n", start);
  assert.ok(start > 0 && end > start);
  const snippet = driver.slice(start, end + "jwt_secret=''\n".length);
  const dir = mkdtempSync(join(tmpdir(), 'brain-real-secret-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const bin = join(dir, 'bin');
  mkdirSync(bin);
  writeFileSync(join(bin, 'docker'), [
    '#!/usr/bin/env bash',
    'printf "argv=%s\\n" "$*" >> "$STUB_LOG"',
    'printf "env=%s\\n" "${BRAIN_JWT_SECRET:-}" >> "$STUB_LOG"',
  ].join('\n') + '\n', { mode: 0o755 });
  const log = join(dir, 'log');
  const runs = [1, 2].map(() => {
    writeFileSync(log, '');
    const out = execFileSync('bash', ['-ec', [
      'fail() { echo "BLOCKED: $1" >&2; exit 1; }', 'compose=(docker compose --project-name p)',
      snippet, 'printf "after=%s\\n" "$jwt_secret"; printf "exported=%s\\n" "${BRAIN_JWT_SECRET:-}"'].join('\n')],
    { env: { ...process.env, PATH: `${bin}:${process.env.PATH ?? ''}`, STUB_LOG: log }, encoding: 'utf8' });
    const calls = readFileSync(log, 'utf8');
    const secret = calls.match(/^env=(.*)$/m)?.[1] ?? '';
    assert.match(secret, /^[a-f0-9]{64}$/);
    assert.match(calls, /^argv=compose --project-name p up --detach /m);
    assert.ok(!calls.match(/^argv=.*$/m)?.[0].includes(secret), 'secret never in argv');
    // Cleared after the one Compose call and never exported to later children or output.
    assert.equal(out, 'after=\nexported=\n');
    return secret;
  });
  assert.notEqual(runs[0], runs[1]);
  // Cognee must hold it before any measurement, and must not report a generated one.
  assert.match(driver, /^ {2}test -n "\$FASTAPI_USERS_JWT_SECRET"$/m);
  assert.match(driver, /grep -Fc 'FASTAPI_USERS_JWT_SECRET is not set'/);
  assert.equal((driver.match(/BRAIN_JWT_SECRET/g) ?? []).length, 1);
  assert.doesNotMatch(driver, /set -x|echo "\$jwt_secret|printf[^\n]*jwt_secret/);
  const compose = readFileSync(new URL('compose.yml', deploy), 'utf8');
  assert.match(compose, /^ {6}FASTAPI_USERS_JWT_SECRET: \$\{BRAIN_JWT_SECRET:-\}$/m);
});

void test('brain-real scratch cleanup removes unreadable candidate data and fails when any remains', t => {
  const dir = mkdtempSync(join(tmpdir(), 'brain-real-scratch-'));
  t.after(() => { spawnSync('chmod', ['-R', 'u+rwx', dir]); rmSync(dir, { recursive: true, force: true }); });
  const evidence = join(dir, 'raw');
  mkdirSync(evidence);
  writeFileSync(join(evidence, 'tap.log'), 'TAP version 13\n');
  // A symlink to a protected directory outside the scratch must not be followed.
  const outside = join(dir, 'outside');
  mkdirSync(outside);
  writeFileSync(join(outside, 'keep'), 'x');
  chmodSync(outside, 0o500);
  const scratch = hostileScratch(evidence);
  chmodSync(join(scratch, 'runtime'), 0o700);
  symlinkSync(outside, join(scratch, 'runtime', 'link'));
  chmodSync(join(scratch, 'runtime'), 0o000);
  if (!root) {
    // FAIL-before: the previous plain `rm -rf` leaves candidate data behind.
    assert.notEqual(spawnSync('rm', ['-rf', '--', scratch]).status, 0);
    assert.ok(existsSync(scratch));
  }

  const cleaned = spawnSync('bash', [script('cleanup-scratch.sh'), evidence], { encoding: 'utf8' });
  assert.ifError(cleaned.error);
  assert.equal(cleaned.status, 0, cleaned.stderr);
  assert.equal(existsSync(scratch), false);
  assert.equal(readFileSync(join(evidence, 'tap.log'), 'utf8'), 'TAP version 13\n');
  assert.equal(statSync(outside).mode & 0o777, 0o500);
  assert.equal(readFileSync(join(outside, 'keep'), 'utf8'), 'x');

  if (!root) {
    hostileScratch(evidence);
    chmodSync(evidence, 0o500);
    const stuck = spawnSync('bash', [script('cleanup-scratch.sh'), evidence], { encoding: 'utf8' });
    chmodSync(evidence, 0o700);
    assert.equal(stuck.status, 1);
    assert.match(stuck.stderr, /^BLOCKED: candidate scratch data remains under /m);
  }
  assert.equal(spawnSync('bash', [script('cleanup-scratch.sh'), 'relative']).status, 1);
});

void test('brain-real cleanup purges scratch even when Docker cleanup fails', t => {
  const dir = mkdtempSync(join(tmpdir(), 'brain-real-cleanup-'));
  t.after(() => { spawnSync('chmod', ['-R', 'u+rwx', dir]); rmSync(dir, { recursive: true, force: true }); });
  const { env, calls } = stubDocker(dir);
  const evidence = join(dir, 'raw');
  mkdirSync(evidence);
  const scratch = hostileScratch(evidence);

  const failed = spawnSync('bash', [script('cleanup-real.sh'), 'brain-real-1-1', evidence],
    { env: { ...env, STUB_COMPOSE_FAIL: '1' }, encoding: 'utf8' });
  assert.equal(failed.status, 1, 'a failed Docker cleanup still fails the step');
  assert.equal(existsSync(scratch), false);
  assert.match(calls(), /^compose --env-file \/dev\/null --project-name brain-real-1-1 .* down --volumes --timeout 10$/m);

  hostileScratch(evidence);
  const passed = spawnSync('bash', [script('cleanup-real.sh'), 'brain-real-1-1', evidence], { env, encoding: 'utf8' });
  assert.equal(passed.status, 0, passed.stderr);
  assert.equal(existsSync(scratch), false);
  assert.equal(spawnSync('bash', [script('cleanup-real.sh'), 'brain-real-x'], { env }).status, 1);

  // The driver purges its own scratch, and the workflow fallback passes the evidence directory.
  assert.match(driver, /^  bash "\$control\/cleanup-scratch\.sh" "\$evidence" \|\| status=1$/m);
  assert.doesNotMatch(driver, /rm -rf -- "\$scratch"/);
  assert.match(workflow, /run: bash control\/deploy\/cognee\/cleanup-real\.sh "brain-real-\$\{GITHUB_RUN_ID\}-\$\{GITHUB_RUN_ATTEMPT\}" "\$RAW"$/m);
  assert.match(workflow, /^          RAW: \$\{\{ steps\.evidence\.outputs\.raw \}\}$/m);
});

void test('brain-real host scripts parse in Bash without executing Docker', () => {
  for (const name of ['run-real.sh', 'cleanup-real.sh', 'cleanup-scratch.sh', 'export-candidate.sh', 'collect-suite-evidence.sh']) {
    const result = spawnSync('bash', ['-n', fileURLToPath(new URL(name, deploy))], { encoding: 'utf8' });
    assert.ifError(result.error);
    assert.equal(result.status, 0, `${name}\n${result.stdout}${result.stderr}`);
  }
});

void test('brain-real evidence validator regressions pass without host or Docker access', () => {
  const suite = fileURLToPath(new URL('validate-real-evidence_test.py', deploy));
  const result = spawnSync('python3', ['-IB', suite], { encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

void test('A3 S1 C-OPS, read-only sampler and dormant v2 contract regressions pass without host or Docker access', () => {
  const suite = fileURLToPath(new URL('cops_test.py', deploy));
  const result = spawnSync('python3', ['-IB', suite], { encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

void test('A3 S2 side-door contract, BR-16 twin fixture, protected cleanup and BR-18 manifest regressions pass offline', () => {
  const suite = fileURLToPath(new URL('a3s2_test.py', deploy));
  const result = spawnSync('python3', ['-IB', suite], { encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  // The contract pins the served OpenAPI digest S0 measured; v2 stays dormant.
  const contract = JSON.parse(readFileSync(new URL('side-door-contract.json', deploy), 'utf8')) as { openApi: { sha256: string } };
  assert.equal(contract.openApi.sha256, '03806e124e1c1b7ebde3546155f9fa0beb29217879324006555c29188fdfdc01');
});

void test('A3 S5 dormant topology, registry bootstrap, bundle verifier, history scan and row validators pass offline', () => {
  const suite = fileURLToPath(new URL('a3s5_test.py', deploy));
  const result = spawnSync('python3', ['-IB', suite], { encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  // Dormant: nothing on the legacy path starts the A3 overlay.
  assert.doesNotMatch(driver, /a3-compose|a3_topology|temporal_scan|bundle_verify|registry_bootstrap|a3s5_rows/);
  assert.doesNotMatch(workflow, /a3-compose|a3_topology|temporal_scan|bundle_verify|registry_bootstrap|a3s5_rows/);
});

void test('A3 S5 the history scanner decodes the proto JSON that @temporalio/common historyToJSON emits', async t => {
  const { historyToJSON } = await import('@temporalio/common/proto-utils');
  const bytes = (text: string) => new TextEncoder().encode(text);
  const json = (value: unknown) => ({ metadata: { encoding: bytes('json/plain') }, data: bytes(JSON.stringify(value)) });
  const canary = `CANARY-${randomBytes(8).toString('hex')}`;
  // Plain numbers stand in for the int64 `Long` fields; protobufjs `fromObject` converts them.
  type History = Parameters<typeof historyToJSON>[0];
  const history = historyToJSON({ events: [
    { eventId: 1, eventType: 1, workflowExecutionStartedEventAttributes: {
      workflowType: { name: 'goal' }, taskQueue: { name: 'q', kind: 1 }, input: { payloads: [json({ goal: 'g' })] },
      header: { fields: { h: json('x') } }, memo: { fields: { m: { metadata: { encoding: bytes('binary/null') } } } } } },
    { eventId: 2, eventType: 10, userMetadata: { summary: json('summary'), details: json('details') }, activityTaskScheduledEventAttributes: { activityId: '5', activityType: { name: 'reason' } } },
    { eventId: 3, eventType: 11, activityTaskStartedEventAttributes: { scheduledEventId: 2, attempt: 1, identity: 'w' } },
    { eventId: 4, eventType: 13, activityTaskFailedEventAttributes: { scheduledEventId: 2, startedEventId: 3, failure: {
      message: 'm', applicationFailureInfo: { type: 'GOAL_REASONING_RECONCILIATION_REQUIRED', nonRetryable: true,
        details: { payloads: [json('d')] } } } } },
    { eventId: 5, eventType: 26, workflowExecutionSignaledEventAttributes: { signalName: 'redrive', input: { payloads: [json({ note: canary })] } } },
    { eventId: 6, eventType: 2, workflowExecutionCompletedEventAttributes: { result: { payloads: [json(true)] } } },
  ] } as unknown as History);
  const dir = mkdtempSync(join(tmpdir(), 'a3s5-history-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'history.json');
  writeFileSync(file, history);
  const probe = [
    'import json, runpy, sys',
    's = runpy.run_path(sys.argv[1]); h = json.load(open(sys.argv[2]))',
    "scan = s['_Scan']({'canary': [sys.argv[3]]})",
    'kinds = []',
    "for e in h['events']:",
    "    kind = s['_event_type'](e); s['_attributes'](e, kind); kinds.append(kind); scan.walk(e, 'other', proto=True)",
    "print(json.dumps({'payloads': scan.payloads, 'findings': sorted(scan.findings), 'kinds': kinds}))",
  ].join('\n');
  const result = spawnSync('python3', ['-IB', '-c', probe, script('temporal_scan.py'), file, canary], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(!result.stdout.includes(canary), 'scanner output carries no canary');
  const out = JSON.parse(result.stdout) as { payloads: number; findings: string[]; kinds: string[] };
  assert.equal(out.payloads, 8);
  assert.deepEqual(out.findings, ['canary@signal']);
  assert.equal(out.kinds[4], 'EVENT_TYPE_WORKFLOW_EXECUTION_SIGNALED');
  for (const field of ['summary', 'details']) {
    writeFileSync(file, historyToJSON({ events: [{ eventId: 1, eventType: 10,
      activityTaskScheduledEventAttributes: { activityId: '5' }, userMetadata: { [field]: { data: bytes('opaque') } },
    }] } as unknown as History));
    const invalid = spawnSync('python3', ['-IB', '-c', probe, script('temporal_scan.py'), file, canary], { encoding: 'utf8' });
    assert.equal(invalid.status, 1);
    assert.match(invalid.stderr, /payload_without_encoding/);
  }
});

void test('A3 S1 the driver selects the legacy contract before any Docker call, and v2 ships dormant', () => {
  const policy = JSON.parse(readFileSync(new URL('contract-policy.json', deploy), 'utf8')) as unknown;
  assert.deepEqual(policy, { version: 1, contractVersion: 'legacy', v2Admission: 'closed' });
  const selection = driver.indexOf('cops.py" select "$control/contract-policy.json"');
  assert.ok(selection > 0);
  assert.match(driver, /\[\[ "\$contract" == legacy \]\] \|\| fail 'contract v2 is dormant'/);
  assert.ok(selection < driver.indexOf('docker '), 'contract selection must precede the first Docker call');
  const selected = spawnSync('python3', ['-IB', script('cops.py'), 'select', script('contract-policy.json')], { encoding: 'utf8' });
  assert.equal(selected.status, 0, selected.stderr);
  assert.equal(selected.stdout.trim(), 'legacy');
});

void test('A3S1-F-07 the hosted preflight selects the contract from trusted control policy before Mac mini dispatch', t => {
  const preflight = workflow.split(/^  brain-real:\s*$/m)[0] ?? '';
  const step = preflight.match(/^        id: contract\r?\n((?: {8,}.*\r?\n)+)/m)?.[1];
  assert.ok(step, 'contract selection step missing');
  assert.match(step, /^        if: steps\.candidate\.outputs\.operation == 'real' && steps\.authorization\.outputs\.authorization == 'granted'\r?$/m);
  assert.match(preflight, /^      contract: \$\{\{ steps\.contract\.outputs\.contract \}\}\r?$/m);
  // Selection happens before the budget allocation that admits the self-hosted job.
  assert.ok(preflight.indexOf('id: contract') < preflight.indexOf('id: budget'));
  const job = workflow.split(/^  brain-real:\s*$/m)[1] ?? '';
  assert.match(job, /needs\.preflight\.outputs\.operation == 'real' && needs\.preflight\.outputs\.authorization == 'granted'/);
  assert.match(job, /needs\.preflight\.outputs\.contract == 'legacy'/);
  assert.doesNotMatch(job, /needs\.preflight\.outputs\.operation == 'real' \|\|/);
  const script = step.split(/^        run: \|\r?$/m)[1];
  assert.ok(script);

  // Run the step itself against the shipped policy and against dormant or unknown policies.
  const run = (policy: unknown) => {
    const cwd = mkdtempSync(join(tmpdir(), 'brain-real-contract-'));
    t.after(() => rmSync(cwd, { recursive: true, force: true }));
    mkdirSync(join(cwd, 'control/deploy/cognee'), { recursive: true });
    writeFileSync(join(cwd, 'control/deploy/cognee/cops.py'), readFileSync(new URL('cops.py', deploy)));
    writeFileSync(join(cwd, 'control/deploy/cognee/contract-policy.json'), JSON.stringify(policy));
    const output = join(cwd, 'output');
    const summary = join(cwd, 'summary');
    writeFileSync(output, '');
    writeFileSync(summary, '');
    const result = spawnSync('bash', ['-euo', 'pipefail', '-c', script], {
      cwd, encoding: 'utf8', env: { ...process.env, GITHUB_OUTPUT: output, GITHUB_STEP_SUMMARY: summary },
    });
    return { status: result.status, output: readFileSync(output, 'utf8'), summary: readFileSync(summary, 'utf8') };
  };
  const shipped = JSON.parse(readFileSync(new URL('contract-policy.json', deploy), 'utf8')) as unknown;
  assert.deepEqual(run(shipped), { status: 0, output: 'contract=legacy\n', summary: '' });
  for (const policy of [
    { version: 1, contractVersion: 'a3-rev2', v2Admission: 'closed' },
    { version: 1, contractVersion: 'a3-rev2', v2Admission: 'open' },
    { version: 1, contractVersion: 'unknown', v2Admission: 'closed' },
  ]) {
    const result = run(policy);
    assert.notEqual(result.status, 0, JSON.stringify(policy));
    assert.equal(result.output, '');
    assert.match(result.summary, /BLOCKED: trusted policy does not select a runnable evidence contract/);
  }
});

void test('F-05 evaluates the exact Mac job if expression for real/denied/legacy and real/granted/contract-other', () => {
  const job = workflow.split(/^  brain-real:\s*$/m)[1] ?? '';
  const expression = foldedExpression(job, 4);
  const evaluate = (operation: string, authorization: string, contract: string) => evaluateWorkflowExpression(expression, {
    github: { ref: 'refs/heads/develop', ref_protected: true, run_attempt: '1' },
    needs: { preflight: { outputs: { attempt: '1', operation, authorization, contract } } },
  });
  assert.equal(evaluate('real', 'denied', 'legacy'), false, 'real/denied/legacy');
  assert.equal(evaluate('real', 'granted', 'contract-other'), false, 'real/granted/contract-other');
  assert.equal(evaluate('real', 'granted', 'legacy'), true, 'real/granted/legacy');
  assert.equal(evaluate('cleanup', '', ''), true, 'cleanup remains admitted');
});

void test('F-05 evaluates the exact Compose if expression instead of matching independent clauses', () => {
  const preflight = workflow.split(/^  brain-real:\s*$/m)[0] ?? '';
  const compose = preflight.match(/^      - name: Validate control Compose project\r?\n((?: {8,}.*\r?\n)+)/m)?.[1];
  assert.ok(compose, 'Compose validation step missing');
  const expression = foldedExpression(compose, 8);
  const evaluate = (operation: string, authorization: string) => evaluateWorkflowExpression(expression, {
    steps: { candidate: { outputs: { operation } }, authorization: { outputs: { authorization } } },
  });
  assert.equal(evaluate('real', 'denied'), false, 'real/denied');
  assert.equal(evaluate('real', 'granted'), true, 'real/granted');
  assert.equal(evaluate('validate', ''), true, 'validate');
});

void test('S-01 every third-party action in brain-real is pinned to a full commit SHA', () => {
  const { jobs } = parse(workflow) as { jobs: Record<string, { steps: { uses?: string }[] }> };
  for (const [name, job] of Object.entries(jobs)) {
    for (const step of job.steps) {
      if ('uses' in step) assert.match(step.uses, /@[0-9a-f]{40}$/, name + ': ' + step.uses);
    }
  }
});

void test('F-04 pre-main failures retain a schema-valid denied authorization receipt', t => {
  const preflight = workflow.split(/^  brain-real:\s*$/m)[0] ?? '';
  const fallback = preflight.match(/^      - name: Stage fail-closed authorization receipt\r?\n((?: {8,}.*\r?\n)+)/m)?.[1];
  assert.ok(fallback, 'authorization fallback step missing');
  assert.ok(preflight.indexOf('id: authorization-fallback') < preflight.indexOf('uses: actions/checkout@'),
    'fallback must precede every checkout and other fallible preflight step');
  const script = fallback.split(/^        run: \|\r?$/m)[1]?.replace(/^ {10}/gm, '');
  assert.ok(script, 'authorization fallback script missing');
  const cwd = mkdtempSync(join(tmpdir(), 'brain-authorization-fallback-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const result = spawnSync('bash', ['-euo', 'pipefail', '-c', script], {
    cwd, encoding: 'utf8', env: { ...process.env, CANDIDATE_SHA: 'c'.repeat(40), REPOSITORY_ID: '819' },
  });
  assert.equal(result.status, 0, result.stderr);
  const receipt = JSON.parse(readFileSync(join(cwd, 'brain-authorization/manifest.json'), 'utf8')) as Record<string, unknown>;
  assert.deepEqual({ authorization: receipt.authorization, reason: receipt.reason, repositoryId: receipt.repositoryId,
    candidateSha: receipt.candidateSha, pullRequest: receipt.pullRequest, evaluation: receipt.evaluation },
  { authorization: 'denied', reason: 'preflight unavailable', repositoryId: 819,
    candidateSha: 'c'.repeat(40), pullRequest: null, evaluation: null });
  assert.match(String(receipt.checkedAt), /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000Z$/);
});

void test('R03-SEC-01 real execution requires an exact App-ledger authorization receipt', () => {
  const preflight = workflow.split(/^  brain-real:\s*$/m)[0] ?? '';
  const job = workflow.split(/^  brain-real:\s*$/m)[1] ?? '';
  assert.match(preflight, /^      authorization: \$\{\{ steps\.authorization\.outputs\.authorization \}\}\r?$/m);
  assert.match(preflight, /^      harness_digest: \$\{\{ steps\.authorization\.outputs\.harness_digest \}\}\r?$/m);
  assert.match(preflight, /^      checks: read\r?$/m);
  assert.match(preflight, /^      pull-requests: read\r?$/m);
  assert.match(preflight, /name: brain-authorization-\$\{\{ github\.run_attempt \}\}/);
  assert.match(preflight, /uses: actions\/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02/);
  const compose = preflight.match(/^      - name: Validate control Compose project\r?\n((?: {8,}.*\r?\n)+)/m)?.[1];
  assert.ok(compose, 'Compose validation step missing');
  assert.match(compose, /steps\.candidate\.outputs\.operation != 'real'/);
  assert.match(compose, /steps\.authorization\.outputs\.authorization == 'granted'/);
  assert.match(job, /needs\.preflight\.outputs\.authorization == 'granted'/);
  assert.match(job, /^          BRAIN_REAL_HARNESS_DIGEST: \$\{\{ needs\.preflight\.outputs\.harness_digest \}\}\r?$/m);
  assert.doesNotMatch(job, /operation == 'real' && needs\.preflight\.outputs\.contract == 'legacy'\) \|\|/);
  const recheck = driver.indexOf("fail 'candidate harness differs from hosted authorization'");
  const firstInventory = driver.indexOf('for kind in container network volume; do');
  assert.ok(recheck > 0 && recheck < firstInventory, 'host recheck must precede the first Docker inventory');
  assert.match(driver, /BRAIN_REAL_HARNESS_DIGEST/);
});
