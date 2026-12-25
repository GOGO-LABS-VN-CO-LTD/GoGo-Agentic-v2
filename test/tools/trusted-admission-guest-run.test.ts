import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { mock, test } from 'node:test';
import type { TestContext } from 'node:test';
import { v2UnitShards } from '../../tools/ci-shards.ts';
import { unitTap } from './unit-tap-fixtures.ts';
import { executorRequest, failureReceiptSchema, hash, policyPath, policySchema, rosterDigest } from '../../tools/trusted-admission/contract.ts';
import { withRetiredCaseBans } from '../../tools/trusted-admission/effective-policy.ts';
import { runGuest } from '../../tools/trusted-admission/gate.ts';
import type { GuestHost } from '../../tools/trusted-admission/gate.ts';

const head = 'a'.repeat(40);
const input = { head, pack: Buffer.from('candidate pack bytes'), script: 'test:fixture' };
const image = (content: string) => ({ url: 'https://images.example.test/admission.qcow2', sha256: hash(content) });

void test('GOGO-82 T1 the image download has its own limit above the default host command timeout', () => {
  const calls: { tool: string; args: string[]; timeout: number }[] = [];
  const host: GuestHost = {
    run: (tool, args, { timeout }) => {
      calls.push({ tool, args, timeout });
      if (tool === 'curl') throw new Error('stop after download');
      return Buffer.alloc(0);
    },
    boot: () => assert.fail('boot must not run'),
  };
  assert.throws(() => runGuest(image('unused'), input, host), /stop after download/);
  const xorriso = calls.find(call => call.tool === 'xorriso');
  const curl = calls.find(call => call.tool === 'curl');
  assert.ok(xorriso && curl);
  assert.equal(xorriso.timeout, 180_000);
  const flag = curl.args.indexOf('--max-time');
  assert.ok(flag >= 0, 'curl must bound the transfer itself');
  const maxTime = Number(curl.args[flag + 1]);
  assert.ok(Number.isInteger(maxTime) && maxTime >= 300, `--max-time ${maxTime}`);
  // The process limit must outlast curl's own limit so curl, not SIGTERM, ends a slow transfer.
  assert.ok(curl.timeout >= (maxTime + 30) * 1000, `timeout ${curl.timeout}`);
  assert.deepEqual(curl.args.slice(-4), ['--output', 'guest.qcow2', '--url', 'https://images.example.test/admission.qcow2']);
});

// Fake host tools on PATH drive the real execFileSync/spawnSync paths without network, ISO tools or a VM.
function fakeTools(t: TestContext, { content, info, curlFailure = [] }: { content: string; info: object; curlFailure?: string[] }) {
  const dir = mkdtempSync(join(tmpdir(), 'admission-guest-run-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const bin = join(dir, 'bin');
  const seen = join(dir, 'seen');
  mkdirSync(bin);
  mkdirSync(seen);
  const marker = (name: string) => join(seen, name);
  const tool = (name: string, lines: string[]) => writeFileSync(join(bin, name),
    [`#!${process.execPath}`, "const fs = require('node:fs');", "const path = require('node:path');",
      "const args = process.argv.slice(2);", ...lines].join('\n'), { mode: 0o755 });
  tool('xorriso', [
    "const seed = args.at(-1);",
    `for (const file of fs.readdirSync(seed)) fs.copyFileSync(path.join(seed, file), path.join(${JSON.stringify(seen)}, 'seed-' + file));`,
    "fs.writeFileSync(args[args.indexOf('-o') + 1], 'iso');",
  ]);
  tool('curl', [`fs.writeFileSync(args[args.indexOf('--output') + 1], ${JSON.stringify(content)});`, ...curlFailure]);
  tool('sha256sum', [
    "const digest = require('node:crypto').createHash('sha256').update(fs.readFileSync(args[0])).digest('hex');",
    "console.log(digest + '  ' + args[0]);",
  ]);
  tool('qemu-img', [`fs.writeFileSync(${JSON.stringify(marker('qemu-img'))}, '');`, `console.log(${JSON.stringify(JSON.stringify(info))});`]);
  tool('qemu-system-x86_64', [
    `fs.writeFileSync(${JSON.stringify(marker('boot'))}, String(fs.statSync('guest.qcow2').mode & 0o777));`,
    `fs.writeFileSync('status', ${JSON.stringify(`admission-v1 ${head} 0\n`)});`,
    "process.stdout.write('TAP fixture\\n');",
  ]);
  const previous = process.env.PATH;
  process.env.PATH = `${bin}${delimiter}${previous ?? '/usr/bin:/bin'}`;
  t.after(() => { process.env.PATH = previous; });
  return { booted: () => existsSync(marker('boot')), inspected: () => existsSync(marker('qemu-img')), seen: marker };
}

const qcow2 = { format: 'qcow2', 'virtual-size': 25769803776 };

void test('GOGO-470 curl failures log validated metrics and preserve the subprocess error', async t => {
  for (const [exit, outcome, metrics, expected] of [
    [28, 'timeout', '200 300.001234 32768\n', 'httpStatus=200 timeSeconds=300.001234 bytesReceived=32768'],
    [22, 'nonzero-exit', '503 0.013579 0\n', 'httpStatus=503 timeSeconds=0.013579 bytesReceived=0'],
    [56, 'nonzero-exit', '200 1.2 fake-token\n', 'httpStatus=unknown timeSeconds=unknown bytesReceived=unknown'],
  ] as const) {
    await t.test(`curl exit ${exit}`, t => {
      const report = mock.method(console, 'error', () => {});
      t.after(() => report.mock.restore());
      const tools = fakeTools(t, { content: 'partial', info: qcow2, curlFailure: [
        "if (!args.includes('--write-out')) process.exit(" + exit + ');',
        `process.stdout.write(${JSON.stringify(metrics)});`,
        'console.error("private curl stderr");',
        `process.exit(${exit});`,
      ] });
      assert.throws(() => runGuest(image('unused'), input), { status: exit });
      assert.equal(report.mock.callCount(), 1);
      assert.equal(report.mock.calls[0]?.arguments[0], `Admission image download: outcome=${outcome} curlExit=${exit} ${expected}`);
      assert.equal(tools.inspected(), false);
      assert.equal(tools.booted(), false);
    });
  }
});

void test('GOGO-82 T5 runGuest boots a pinned standalone qcow2 with only the seed attached', t => {
  const unit = v2UnitShards[0];
  const policy = policySchema.parse(JSON.parse(readFileSync(new URL(`../../${policyPath}`, import.meta.url), 'utf8')));
  const destination = mkdtempSync(join(tmpdir(), 'admission-host-rejection-'));
  t.after(() => rmSync(destination, { recursive: true, force: true }));
  const policyDigest = hash('policy');
  const request = executorRequest({
    target: 'develop', repositoryId: 1, pullRequest: 493, baseSha: head, mergeBaseSha: head, candidateSha: head,
    policySha: head, policyVersion: policy.version, policyDigest, targetDigest: policyDigest, proposedDigest: policyDigest,
    policyChanged: false, scope: 'full', rosterDigest: rosterDigest(policy.roster),
  }, policy, { runId: 1, attempt: 1 }, hash('nonce'));
  const record = {
    slot: unit.name, executor: { runId: 2, attempt: 3 }, checkRunId: 4, nonce: request.nonce,
    requestArtifact: { ...request.controller, artifactId: 5, contentDigest: hash(JSON.stringify(request)) },
  };
  const unexpectedSkips = unit.skipped + 3;
  const gateUrl = new URL('../../tools/trusted-admission/gate.ts', import.meta.url);
  const result = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
    import { readFileSync } from 'node:fs';
    import { runGate } from ${JSON.stringify(gateUrl.href)};
    const { request, record, guest } = JSON.parse(readFileSync(0, 'utf8'));
    runGate(process.argv[1], () => ({ request, slot: record.slot, record }), () => guest);
  `, destination], { encoding: 'utf8', input: JSON.stringify({ request, record,
    guest: { head, status: `admission-v1 ${head} 0\n`, tap: unitTap({ ...unit, skipped: unexpectedSkips }) },
  }) });
  assert.ifError(result.error);
  assert.equal(result.status, 1, result.stderr);
  assert.equal(existsSync(join(destination, 'manifest.json')), false);
  const { slot, ...binding } = record;
  const failure = failureReceiptSchema.parse(JSON.parse(readFileSync(join(destination, 'failure', 'manifest.json'), 'utf8')));
  assert.deepEqual(failure, { schemaVersion: 1, ...binding, measuredSha: head, diagnostic: {
    slot, kind: 'host-rejection', reason: 'observation',
    counts: { directPassed: unit.minimum, skipped: unexpectedSkips, conditionalPassed: 0, failed: 0, todo: 0 },
  } });

  // #578: the guest gate of a retirement binds the retired names. The host parser rejects one that is still reported,
  // even when the B total is exactly the reduced minimum, and admits the same total without it.
  const ruleSlot = 'integration-v2-unit-b';
  const retiredNames = Array.from({ length: 7 }, (_, index) => `retired case ${index}`);
  const activeB = policy.roster.find(gate => gate.slot === ruleSlot);
  assert.ok(activeB?.kind === 'tap' && activeB.skipped !== undefined && activeB.conditionalCases !== undefined);
  const rule = { slot: ruleSlot, cases: retiredNames, to: activeB.minimum - 7 };
  const retiredB = { ...activeB, minimum: rule.to, retiredCases: [...rule.cases] };
  const cutPolicy = { ...policy, roster: policy.roster.map(gate => gate.slot === rule.slot ? retiredB : gate) };
  const bans = new Map([[ruleSlot, retiredNames]]);
  for (const list of [{ conditionalCases: [...activeB.conditionalCases, retiredNames[0]!] },
    { requiredCase: retiredNames[1]! }, { requiredCases: [retiredNames[2]!] }, { pilotCases: [retiredNames[3]!] }]) {
    const proposed = { ...policy, roster: policy.roster.map(gate => gate.slot === ruleSlot ? { ...activeB, ...list } : gate) };
    assert.throws(() => withRetiredCaseBans(policy, bans, proposed), /protected list contains a retired case/i);
  }
  const cutRequest = executorRequest({ ...request.binding, pullRequest: 577, rosterDigest: rosterDigest(cutPolicy.roster) }, cutPolicy,
    request.controller, request.nonce);
  assert.deepEqual(cutRequest.roster.find(gate => gate.slot === rule.slot), retiredB);
  const reducedTap = unitTap({ minimum: rule.to, skipped: activeB.skipped, conditionalCases: activeB.conditionalCases });
  const runs = [
    reducedTap.replace('ok 1 - case 1\n', `ok 1 - ${rule.cases[6]}\n`),
    reducedTap.replace('ok 1 - case 1\n', `ok 1 - ${rule.cases[5]} # SKIP retired\n`),
    reducedTap,
  ].map((tap, index) => {
    const target = join(destination, `retired-${index}`);
    mkdirSync(target);
    return { destination: target, request: cutRequest, record: { ...record, slot: rule.slot,
      requestArtifact: { ...record.requestArtifact, contentDigest: hash(JSON.stringify(cutRequest)) } },
    guest: { head, status: `admission-v1 ${head} 0\n`, tap } };
  });
  const retiredRun = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
    import { readFileSync } from 'node:fs';
    import { runGate } from ${JSON.stringify(gateUrl.href)};
    for (const { destination, request, record, guest } of JSON.parse(readFileSync(0, 'utf8'))) {
      runGate(destination, () => ({ request, slot: record.slot, record }), () => guest);
    }
  `], { encoding: 'utf8', input: JSON.stringify(runs) });
  assert.ifError(retiredRun.error);
  assert.equal(retiredRun.status, 1, retiredRun.stderr);
  for (const run of runs.slice(0, 2)) {
    assert.equal(existsSync(join(run.destination, 'manifest.json')), false);
    const rejected = failureReceiptSchema.parse(JSON.parse(readFileSync(join(run.destination, 'failure', 'manifest.json'), 'utf8')));
    assert.deepEqual(rejected.diagnostic, { slot: rule.slot, kind: 'host-rejection', reason: 'tap' });
  }
  const admitted = JSON.parse(readFileSync(join(runs[2]!.destination, 'manifest.json'), 'utf8')) as
    { observation: { directPassed: number; conditionalPassed: number } };
  assert.equal(admitted.observation.directPassed - admitted.observation.conditionalPassed, rule.to);
  assert.equal(existsSync(join(runs[2]!.destination, 'failure')), false);

  const tools = fakeTools(t, { content: 'standalone image', info: qcow2 });
  assert.deepEqual(runGuest(image('standalone image'), input), { status: `admission-v1 ${head} 0\n`, tap: 'TAP fixture\n' });
  assert.equal(readFileSync(tools.seen('boot'), 'utf8'), String(0o400));
  assert.equal(readFileSync(tools.seen('seed-head'), 'utf8'), `${head}\n`);
  assert.equal(readFileSync(tools.seen('seed-command'), 'utf8'), 'test:fixture\n');
  assert.equal(readFileSync(tools.seen('seed-candidate.pack'), 'utf8'), 'candidate pack bytes');
  assert.equal(readFileSync(tools.seen('seed-guest.sh'), 'utf8'),
    readFileSync(new URL('../../tools/trusted-admission/guest.sh', import.meta.url), 'utf8'));
  assert.equal(readFileSync(tools.seen('seed-guest-stderr.ts'), 'utf8'),
    readFileSync(new URL('../../tools/trusted-admission/guest-stderr.ts', import.meta.url), 'utf8'));
});

void test('GOGO-82 T5 runGuest refuses an image whose sha256 differs from the pin before inspecting or booting it', t => {
  const tools = fakeTools(t, { content: 'substituted image', info: qcow2 });
  assert.throws(() => runGuest(image('pinned image'), input), /^Error: Admission guest image digest mismatch$/);
  assert.equal(tools.inspected(), false);
  assert.equal(tools.booted(), false);
});

void test('GOGO-82 T5 runGuest refuses a qcow2 that is not self-contained before booting it', async t => {
  for (const [name, info] of [
    ['backing file', { ...qcow2, 'backing-filename': '/var/tmp/base.img' }],
    ['external data file', { ...qcow2, 'format-specific': { type: 'qcow2', data: { 'data-file': '/var/tmp/data.raw' } } }],
    ['raw format', { ...qcow2, format: 'raw' }],
  ] as const) {
    await t.test(name, t => {
      const tools = fakeTools(t, { content: 'pinned image', info });
      assert.throws(() => runGuest(image('pinned image'), input), /^Error: Guest image must be self-contained$/);
      assert.equal(tools.inspected(), true);
      assert.equal(tools.booted(), false);
    });
  }
});

void test('GOGO-82 review F-02 host commands of one slot share one decreasing deadline', () => {
  let clock = 0;
  const timeouts: [string, number][] = [];
  const pinned = image('shared deadline');
  const host: GuestHost = {
    run: (tool, _args, { timeout }) => {
      timeouts.push([tool, timeout]);
      if (tool === 'curl') { clock += 200_000; return Buffer.alloc(0); }
      clock += 50_000;
      if (tool === 'sha256sum') return Buffer.from(pinned.sha256 + '  guest.qcow2\n');
      if (tool === 'qemu-img') return Buffer.from('{"format":"qcow2"}');
      return Buffer.alloc(0);
    },
    boot: () => { throw new Error('stop before boot'); },
    now: () => clock,
  };
  // chmod needs the downloaded file; stopping at boot is enough to read every host timeout.
  assert.throws(() => runGuest(pinned, input, { ...host, run: (tool, args, options) => {
    if (tool === 'curl') writeFileSync(join(options.cwd, 'guest.qcow2'), 'x');
    return host.run(tool, args, options);
  } }), /stop before boot/);
  // The download keeps its own limit and does not draw on the 180 s host deadline.
  assert.deepEqual(timeouts.map(([tool, timeout]) => tool === 'curl' ? [tool, 'own'] : [tool, timeout]),
    [['xorriso', 180_000], ['curl', 'own'], ['sha256sum', 130_000], ['qemu-img', 80_000]]);
  const slow: GuestHost = { ...host, run: (tool, args, options) => {
    if (tool === 'curl') writeFileSync(join(options.cwd, 'guest.qcow2'), 'x');
    clock += tool === 'curl' ? 0 : 100_000;
    return tool === 'sha256sum' ? Buffer.from(pinned.sha256 + '  guest.qcow2\n') : Buffer.alloc(0);
  } };
  timeouts.length = 0;
  assert.throws(() => runGuest(pinned, input, slow), /host deadline exceeded/);
});
