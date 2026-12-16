import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs, { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { v2UnitShard } from '../../tools/ci-shards.ts';
import { gateCommand, policySchema } from '../../tools/trusted-admission/contract.ts';
import { runGuest } from '../../tools/trusted-admission/gate.ts';
import type { GuestHost } from '../../tools/trusted-admission/gate.ts';
import { pilotNamesFor, pilotTap } from './temporal-tap-fixtures.ts';
import { acceptImage, localImageHost, packHead } from '../../tools/trusted-admission/guest-image/accept.ts';
import {
  guestImageFindings, lockFindings, lockSchema, prepare, readLock, readRepoPins, registryFindings, sha256,
} from '../../tools/trusted-admission/guest-image/lock.ts';
import type { InputLock } from '../../tools/trusted-admission/guest-image/lock.ts';

const root = resolve(import.meta.dirname, '../..');
const lockPath = join(root, 'tools/trusted-admission/guest-image/inputs.lock.json');
const realLock = readLock(lockPath);
const realPin: unknown = JSON.parse(readFileSync(join(root, 'tools/trusted-admission/guest-image.json'), 'utf8'));
const pinned = { url: 'https://images.example.test/admission-guest-20261122-0123456789ab.qcow2', sha256: 'c'.repeat(64) };
const pinFiles = ['package.json', 'package-lock.json', 'src/launcher/pins.ts', 'test/integration/pg-fixture.ts', 'src/temporal/topology.ts'];

function tree(t: TestContext, edit: (path: string, text: string) => string = (_, text) => text) {
  const dir = mkdtempSync(join(tmpdir(), 'guest-image-lock-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const path of pinFiles) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), edit(path, readFileSync(join(root, path), 'utf8')));
  }
  return dir;
}
// A lock built from the fixture tree itself: what a correct pin PR would commit.
const matchingLock = (dir: string): InputLock => {
  const repo = readRepoPins(dir);
  return { ...realLock, images: repo.images.map(ref => ({ ref, source: 'fixture', amd64: `sha256:${'d'.repeat(64)}` })),
    node: { ...realLock.node, version: repo.node, npm: repo.npm }, npmLocks: [repo.packageLockSha256] };
};

void test('GOGO-82 T3 the repository guest image lock holds while the develop pin is set', () => {
  // Only binding once guest-image.json is pinned: until then package-lock.json may move ahead of the last build.
  assert.deepEqual(guestImageFindings(realPin, realLock, readRepoPins(root)), []);
});

void test('G5 schema tools build offline from digest-pinned guest images', () => {
  const dockerfile = readFileSync(join(root, 'deploy/g5/temporal/schema-tools.Dockerfile'), 'utf8');
  const instructions = dockerfile.split('\n').filter(line => !/^\s*#/.test(line)).join('\n')
    .replace(/\\\r?\n/g, '');
  assert.doesNotMatch(instructions, /\b(?:apk|apt|curl|wget)\b/i);
  const stages = instructions.split('\n').filter(line => /^\s*FROM\b/i.test(line));
  assert.equal(stages.length, 2);
  for (const stage of stages) {
    const ref = stage.trim().split(/\s+/)[1] ?? '';
    assert.match(ref, /@sha256:[a-f0-9]{64}$/);
    assert.ok(realLock.images.some(image => image.ref === ref), `Image missing from guest preload: ${ref}`);
  }
});

void test('GOGO-82 T3 reads the four image pins and Node/npm engines from the repository constants', () => {
  const repo = readRepoPins(root);
  assert.equal(repo.images.length, 4);
  assert.deepEqual(new Set(repo.images.map(ref => ref.split(':')[0])),
    new Set(['node', 'pgvector/pgvector', 'temporalio/server', 'temporalio/admin-tools']));
  assert.match(repo.node, /^v\d+\.\d+\.\d+$/);
  assert.equal(repo.packageLockSha256, sha256(readFileSync(join(root, 'package-lock.json'))));
});

void test('GOGO-82 T3 a pinned image whose lock disagrees with the tree fails, one finding per skew', async t => {
  const skews: [string, (path: string, text: string) => string, RegExp][] = [
    ['pgvector digest', (path, text) => path === 'test/integration/pg-fixture.ts' ? text.replace(/@sha256:[0-9a-f]{64}/, `@sha256:${'0'.repeat(64)}`) : text,
      /pgvector\/pgvector:0\.8\.1-pg17@sha256:0{64} is not in the guest image lock/],
    ['Temporal schema image', (path, text) => path === 'src/temporal/topology.ts'
      ? text.replace(/(TEMPORAL_SCHEMA_IMAGE = 'temporalio\/admin-tools:)1\.32\.2/, '$11.32.3') : text,
    /temporalio\/admin-tools:1\.32\.3@/],
    ['Node base image', (path, text) => path === 'src/launcher/pins.ts' ? text.replace('node:22.22.2-alpine@', 'node:22.22.3-alpine@') : text,
      /node:22\.22\.3-alpine@/],
    ['Node engine', (path, text) => path === 'package.json' ? text.replace(/("node": ")22\.22\.2"/, '$122.22.3"') : text,
      /Locked Node v22\.22\.2 differs from engines v22\.22\.3/],
    ['npm engine', (path, text) => path === 'package.json' ? text.replace(/("npm": ")10\.9\.7"/, '$110.9.8"') : text,
      /Locked npm 10\.9\.7 differs from engines 10\.9\.8/],
    ['package-lock.json', (path, text) => path === 'package-lock.json' ? text.replace(/\n$/, '\n\n') : text,
      /package-lock\.json sha256 [0-9a-f]{64} is not in the pinned image's npm cache/],
  ];
  for (const [name, edit, finding] of skews) {
    await t.test(name, t => {
      const lock = matchingLock(tree(t));
      const skewed = readRepoPins(tree(t, edit));
      const findings = guestImageFindings(pinned, lock, skewed);
      assert.ok(findings.some(text => finding.test(text)), findings.join('\n'));
      // The same skew is not enforced while no image is pinned.
      assert.deepEqual(guestImageFindings(null, lock, skewed), []);
    });
  }
});

void test('GOGO-82 T3 a lock that matches the tree passes, and an extra or duplicate locked image fails', t => {
  const dir = tree(t);
  const lock = matchingLock(dir);
  const repo = readRepoPins(dir);
  assert.deepEqual(guestImageFindings(pinned, lock, repo), []);
  const extra = { ref: `alpine:3.22@sha256:${'e'.repeat(64)}`, source: 'fixture', amd64: `sha256:${'f'.repeat(64)}` };
  assert.match(lockFindings({ ...lock, images: [...lock.images, extra] }, repo).join('\n'), /Locked image alpine:3\.22@.* is not a repository pin/);
  const [first] = lock.images;
  assert.ok(first);
  assert.match(lockFindings({ ...lock, images: [...lock.images, first] }, repo).join('\n'), /Duplicate image/);
});

void test('GOGO-82 the committed lock carries the signed-off input identities', () => {
  assert.equal(realLock.docker.keyFingerprint, '9DC858229FC7DD38854AE2D88D81803C0EBFCD88');
  assert.equal(realLock.ubuntu.signerFingerprint, 'D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81');
  assert.equal(realLock.ubuntu.sha256, '04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94');
  assert.equal(realLock.node.sha256, '88fd1ce767091fd8d4a99fdb2356e98c819f93f3b1f8663853a2dee9b438068a');
  assert.match(realLock.ubuntu.url, /\/releases\/noble\/release-20261017\//);
  assert.match(realLock.apt.uri, new RegExp(`^https://snapshot\\.ubuntu\\.com/ubuntu/${realLock.apt.snapshot}$`));
});

void test('GOGO-82 A6 the lock pins the replacement kernel to the snapshot and never purges the pin', () => {
  assert.equal(realLock.apt.snapshot, '20261120T000000Z');
  assert.deepEqual([realLock.kernel.abi, realLock.kernel.version], ['6.8.0-151-generic', '6.8.0-151.151']);
  assert.deepEqual([realLock.kernel.imageSha256, realLock.kernel.modulesSha256], [
    '0100b9df02a44fd4038bf4f0b98e3f8699bfb6c398d8eeac3c607af34f96a2f8', 'b1784b7a049c8b1841bcb464bb2b8d101a0c265bf2263059d815bef1f4aed91a']);
  assert.match(realLock.notes.kernel ?? '', /apt-cache show can expose only one pocket/);
  assert.match(realLock.notes.kernel ?? '', /SHA256 of both cached \.debs after install/);
  const raw = JSON.parse(readFileSync(lockPath, 'utf8')) as InputLock;
  const reject = (lock: InputLock, message: RegExp) => assert.match(
    lockSchema.safeParse(lock).error?.issues.map(issue => issue.message).join('\n') ?? 'accepted', message);
  assert.equal(lockSchema.safeParse(raw).success, true);
  reject({ ...raw, apt: { ...raw.apt, uri: 'https://snapshot.ubuntu.com/ubuntu/20261124T000000Z' } }, /apt\.uri must name apt\.snapshot/);
  reject({ ...raw, kernel: { ...raw.kernel, version: '6.8.0-149.149' } }, /kernel\.version must belong to kernel\.abi/);
  for (const name of ['linux-image-6.8.0-151-generic', 'linux-modules-6.8.0-151-generic', 'linux-headers-6.8.0-151']) {
    reject({ ...raw, kernel: { ...raw.kernel, purge: [...raw.kernel.purge, name] } }, /must not remove the pinned kernel/);
  }
  reject({ ...raw, kernel: { ...raw.kernel, purge: [...raw.kernel.purge, raw.kernel.purge[0]!] } }, /duplicates/);
  for (const field of ['imageSha256', 'modulesSha256'] as const) {
    assert.equal(lockSchema.safeParse({ ...raw, kernel: { ...raw.kernel, [field]: 'not-a-digest' } }).success, false, field);
    const rest = Object.fromEntries(Object.entries(raw.kernel).filter(([key]) => key !== field));
    assert.equal(lockSchema.safeParse({ ...raw, kernel: rest }).success, false, `${field} required`);
  }
});

const lockfile = (packages: Record<string, object>, version = 3) => JSON.stringify({ lockfileVersion: version, packages: { '': {}, ...packages } });
const ok = { resolved: 'https://registry.npmjs.org/a/-/a-1.0.0.tgz', integrity: 'sha512-abc' };

void test('GOGO-82 refuses lockfiles that resolve outside registry.npmjs.org', () => {
  const registry = realLock.npmRegistry;
  assert.deepEqual(registryFindings(readFileSync(join(root, 'package-lock.json'), 'utf8'), registry), []);
  assert.deepEqual(registryFindings(lockfile({ 'node_modules/a': ok, 'node_modules/a/node_modules/b': { inBundle: true } }), registry), []);
  for (const [entry, finding] of [
    [{ ...ok, resolved: 'git+ssh://git@github.com/x/a.git#0123' }, /resolves outside/],
    [{ ...ok, resolved: 'https://registry.npmjs.org.evil.test/a.tgz' }, /resolves outside/],
    [{ ...ok, resolved: 'http://registry.npmjs.org/a/-/a-1.0.0.tgz' }, /resolves outside/],
    [{ ...ok, resolved: 'file:../a' }, /resolves outside/],
    [{ version: '1.0.0' }, /resolves outside/],
    [{ link: true, resolved: 'packages/a' }, /linked package/],
    [{ ...ok, integrity: 'sha1-abc' }, /no sha512 integrity/],
    [{ inBundle: true, resolved: 'https://example.test/a.tgz', integrity: 'sha512-x' }, /resolves outside/],
  ] as const) {
    assert.match(registryFindings(lockfile({ 'node_modules/a': entry }), registry).join('\n'), finding);
  }
  assert.deepEqual(registryFindings(lockfile({ 'node_modules/a': ok }, 2), registry), ['Lockfile is not an npm v3 lockfile']);
});

// GIB-F-03: the guest repeats the registry check where npm runs (provision.sh); both must refuse the same lockfiles.
const guestCheck = (() => {
  const match = /\/usr\/local\/bin\/node -e '\n([\s\S]*?)\n  ' "\$work\/package-lock\.json" "\$registry"/.exec(
    readFileSync(join(root, 'tools/trusted-admission/guest-image/provision.sh'), 'utf8'));
  assert.ok(match?.[1], 'provision.sh registry check not found');
  return match[1];
})();
function guestAccepts(t: TestContext, text: string) {
  const dir = mkdtempSync(join(tmpdir(), 'guest-image-npm-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'package-lock.json'), text);
  const result = spawnSync(process.execPath, ['-e', guestCheck, join(dir, 'package-lock.json'), realLock.npmRegistry], { encoding: 'utf8' });
  return result.status === 0;
}

void test('GIB-F-03 every package key other than the root must sit under node_modules/, on the host and in the guest', t => {
  const registry = realLock.npmRegistry;
  const accepted = [
    readFileSync(join(root, 'package-lock.json'), 'utf8'),
    lockfile({ 'node_modules/a': ok, 'node_modules/a/node_modules/b': { inBundle: true } }),
  ];
  for (const text of accepted) {
    assert.deepEqual(registryFindings(text, registry), []);
    assert.equal(guestAccepts(t, text), true);
  }
  const refused: [Record<string, object>, RegExp][] = [
    [{ 'packages/a': ok }, /packages\/a is not under node_modules\//],
    [{ 'packages/a': { inBundle: true } }, /packages\/a is not under node_modules\//],
    [{ '../outside': ok }, /\.\.\/outside is not under node_modules\//],
    [{ 'node_modules/a': { ...ok, resolved: 'git+ssh://git@github.com/x/a.git#0123' } }, /resolves outside/],
    [{ 'node_modules/a': { link: true, resolved: 'packages/a' } }, /linked package/],
    [{ 'node_modules/a': { ...ok, integrity: 'sha1-abc' } }, /no sha512 integrity/],
    [{ 'node_modules/a': { inBundle: true, resolved: 'https://example.test/a.tgz', integrity: 'sha512-x' } }, /resolves outside/],
  ];
  for (const [packages, finding] of refused) {
    const text = lockfile(packages);
    assert.match(registryFindings(text, registry).join('\n'), finding);
    assert.equal(guestAccepts(t, text), false, JSON.stringify(packages));
  }
  assert.equal(guestAccepts(t, lockfile({ 'node_modules/a': ok }, 2)), false);
});

for (const runtime of ['host', 'guest'] as const) {
  void test(`GIB-F-07 ${runtime} rejects noncanonical package paths before the bundled exemption`, t => {
    const accepts = (text: string) => runtime === 'host'
      ? registryFindings(text, realLock.npmRegistry).length === 0 : guestAccepts(t, text);
    const nested = 'node_modules/@scope/parent/node_modules/@scope/child';
    assert.ok(accepts(lockfile({ [nested]: ok })));
    for (const path of ['node_modules/../fixture', 'node_modules/a/../b', 'node_modules/./a', 'node_modules//a',
      'node_modules/a/', 'node_modules/', 'node_modules/a\\b', 'node_modules/a\0b']) {
      for (const entry of [ok, { inBundle: true }]) {
        assert.equal(accepts(lockfile({ [path]: entry })), false, JSON.stringify({ path, entry }));
      }
    }
  });
}

void test('GOGO-82 prepare checks every cached lockfile and records exactly their sha256 values', t => {
  const develop = tree(t);
  const extra = tree(t, (path, text) => path === 'package-lock.json' ? text.replace(/\n$/, '\n\n') : text);
  const { findings, resolved } = prepare(develop, lockPath, [develop, extra]);
  assert.deepEqual(findings, []);
  assert.deepEqual(resolved.npmLocks, [develop, extra].map(dir => sha256(readFileSync(join(dir, 'package-lock.json')))).sort());
  const outside = tree(t, (path, text) => path === 'package-lock.json'
    ? text.replace(/"resolved": "https:\/\/registry\.npmjs\.org\//, '"resolved": "https://mirror.example.test/') : text);
  assert.match(prepare(develop, lockPath, [develop, outside]).findings.join('\n'), /resolves outside https:\/\/registry\.npmjs\.org\//);
  const skewed = tree(t, (path, text) => path === 'src/launcher/pins.ts' ? text.replace('node:22.22.2-alpine@', 'node:22.22.3-alpine@') : text);
  assert.match(prepare(skewed, lockPath, [skewed]).findings.join('\n'), /node:22\.22\.3-alpine@/);
});

const roster = policySchema.parse(JSON.parse(readFileSync(join(root, 'tools/trusted-admission/policy.json'), 'utf8'))).roster;
const head = 'b'.repeat(40);
const image = { url: 'https://guest-image.invalid/admission-guest.qcow2', sha256: 'a'.repeat(64) };
const neverHost: GuestHost = { run: () => assert.fail('host must not run'), boot: () => assert.fail('boot must not run') };
const tapFor = (title: string, count: number, labels: readonly string[] = []) => [
  'TAP version 13', `# Subtest: ${title}`,
  ...Array.from({ length: count }, (_, index) => `    ok ${index + 1} - ${labels[index] ?? `case ${index + 1}`}`),
  `    1..${count}`, `ok 1 - ${title}`, '1..1', `# tests ${count}`, '# suites 1', `# pass ${count}`, '# fail 0', '# cancelled 0',
  '# skipped 0', '# todo 0', '',
].join('\n');

void test('self-acceptance packs the lifecycle fixture from a HEAD-only checkout', t => {
  const dir = mkdtempSync(join(tmpdir(), 'guest-replay-pack-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (cwd: string, ...args: string[]) => execFileSync('git', args, { cwd }).toString().trim();
  const origin = join(dir, 'origin');
  const repo = join(dir, 'checkout');
  git(dir, 'init', '-q', origin);
  const commit = (message: string) => git(origin, '-c', 'user.name=test', '-c', 'user.email=test@example.org',
    '-c', 'commit.gpgSign=false', 'commit', '-qm', message);
  writeFileSync(join(origin, 'runtime.ts'), 'historical runtime');
  git(origin, 'add', 'runtime.ts');
  commit('historical runtime');
  const baseline = git(origin, 'rev-parse', 'HEAD');
  git(origin, 'rm', 'runtime.ts');
  const fixture = 'ordered-recovery-8956a1f.json';
  writeFileSync(join(origin, fixture), readFileSync(new URL('../integration/fixtures/' + fixture, import.meta.url)));
  git(origin, 'add', fixture);
  commit('protected head');
  git(dir, 'clone', '-q', '--no-local', '--depth=1', origin, repo);
  const head = git(repo, 'rev-parse', 'HEAD');
  assert.equal(spawnSync('git', ['cat-file', '-e', baseline], { cwd: repo }).status, 1);
  const input = packHead(repo, head);
  const slots = roster.filter(gate => ['v2', 'integration-temporal-lifecycle'].includes(gate.slot));
  assert.equal(slots.length, 2);
  const results = acceptImage({ image, input, roster: slots, host: neverHost, run: (_, guest) => {
    const slot = slots.find(gate => gate.script === guest.script)!;
    const checkout = join(dir, slot.slot);
    git(dir, 'init', '-q', checkout);
    execFileSync('git', ['index-pack', '--stdin'], { cwd: checkout, input: guest.pack });
    assert.equal(spawnSync('git', ['cat-file', '-e', baseline], { cwd: checkout }).status, 1);
    if (slot.kind === 'check') {
      return { status: `admission-v1 ${head} 0\n`, tap: '' };
    }
    assert.equal(git(checkout, 'show', head + ':' + fixture), readFileSync(join(repo, fixture), 'utf8').trim());
    return { status: `admission-v1 ${head} 0\n`, tap: tapFor(slot.title, slot.minimum) };
  } });
  assert.deepEqual(results.map(result => result.error), [undefined, undefined]);
});

void test('GOGO-82 self-acceptance runs every roster slot through guestResult and fails on any slot', () => {
  const seen: string[] = [];
  const results = acceptImage({ image, input: { head, pack: Buffer.from('pack') }, roster, host: neverHost, now: () => 0,
    run: (_image, input) => {
      seen.push(input.script);
      const gate = roster.find(entry => gateCommand(entry, roster) === input.script);
      assert.ok(gate);
      if (gate.slot === 'integration-temporal-brain') return { status: `admission-v1 ${'c'.repeat(40)} 0\n`, tap: '' };
      if (gate.kind === 'check') return { status: `admission-v1 ${head} 0\n`, tap: '' };
      const unit = v2UnitShard(gate.slot);
      if (unit) {
        const tap = `# tests ${gate.minimum + unit.skipped}\n# pass ${gate.minimum}\n# fail 0\n# cancelled 0\n# skipped ${unit.skipped}\n# todo 0\n`;
        return { status: `admission-v1 ${head} 0\n`, tap };
      }
      const count = gate.slot === 'integration-g5-stop' ? gate.minimum - 1 : gate.minimum;
      const pilotNames = pilotNamesFor(gate.slot);
      const labels = gate.requiredCases ?? (gate.requiredCase ? [gate.requiredCase] : []);
      return { status: `admission-v1 ${head} 0\n`, tap: pilotNames ? pilotTap(pilotNames) : tapFor(gate.title, count, labels) };
    } });
  assert.deepEqual(seen, roster.map(gate => gateCommand(gate, roster)));
  const failed = results.filter(result => !result.passed).map(result => [result.slot, result.error]);
  assert.deepEqual(failed, [
    ['integration-temporal-brain', 'Guest supervisor did not confirm successful execution at the requested SHA'],
    ['integration-g5-stop', 'Suite observation did not satisfy the policy for integration-g5-stop'],
  ]);
  assert.equal(results.filter(result => result.passed).length, roster.length - failed.length);
});

void test('GOGO-82 self-acceptance records the supervisor failure line only when the whole status matches it', () => {
  const [check] = roster;
  const tapGate = roster.find(gate => gate.slot === 'integration-postgres-a-entry');
  assert.ok(check && tapGate);
  const other = 'c'.repeat(40);
  const successReceipt = `admission-v1 ${head} 0`;
  const cases: [string, string][] = [
    [`${successReceipt}\n`, successReceipt],
    [`${successReceipt}\r\n`, successReceipt],
    [`admission-v1 ${other} 0\n`, 'unrecognized supervisor status'],
    [`admission-v1 ${head} fail:install:1\n`, `admission-v1 ${head} fail:install:1`],
    [`admission-v1 ${head} fail:gate:3\r\n`, `admission-v1 ${head} fail:gate:3`],
    ['admission-v1 unknown fail:port:127\n', 'admission-v1 unknown fail:port:127'],
    ['', 'no supervisor status'],
    [`admission-v1 ${head} fail:install:1\ninternal text 42\n`, 'unrecognized supervisor status'],
    [`admission-v1 ${head} fail:install:1\r\n\u001b[31m<b>"x"</b>`, 'unrecognized supervisor status'],
    [`admission-v1 ${head} 0\nadmission-v1 ${head} fail:report:1\n`, 'unrecognized supervisor status'],
    [`admission-v1 ${other} fail:install:1\n`, 'unrecognized supervisor status'],
    [`admission-v1 ${head} fail:secretstep:1\n`, 'unrecognized supervisor status'],
    [`admission-v1 ${head} fail:install:0\n`, 'unrecognized supervisor status'],
    [`admission-v1 ${head} fail:install:256\n`, 'unrecognized supervisor status'],
    [`admission-v1 ${head} fail:install:1`, 'unrecognized supervisor status'],
  ];
  for (const [status, expected] of cases) {
    const [passed, failed] = acceptImage({ image, input: { head, pack: Buffer.from('pack') }, roster: [check, tapGate],
      host: neverHost, now: () => 0,
      run: (_image, input) => ({ status: input.script === check.script ? `admission-v1 ${head} 0\n` : status, tap: '' }) });
    assert.deepEqual([passed?.passed, passed?.status], [true, undefined]);
    assert.deepEqual([failed?.passed, failed?.status], [false, expected], JSON.stringify(status));
    if (expected === successReceipt) {
      assert.ok(failed?.error, 'Empty TAP must report its missing numeric summary');
      assert.deepEqual(JSON.parse(failed.error), [{
        expected: 'number', code: 'invalid_type', path: [], message: 'Invalid input: expected number, received undefined',
      }]);
    } else {
      assert.equal(failed?.error, 'Guest supervisor did not confirm successful execution at the requested SHA', JSON.stringify(status));
    }
  }
});

void test('GOGO-82 self-acceptance never replays subprocess output in a slot error', () => {
  const [gate] = roster;
  assert.ok(gate);
  const [result] = acceptImage({ image, input: { head, pack: Buffer.from('pack') }, roster: [gate], host: neverHost,
    run: () => { throw Object.assign(new Error('qemu printed secret-ish output'), { stderr: 'secret' }); } });
  assert.deepEqual(result && [result.passed, result.error], [false, 'Admission guest host command failed']);
});

void test('GOGO-82 self-acceptance answers only the download with a hard link to the built image', t => {
  const dir = mkdtempSync(join(tmpdir(), 'guest-image-accept-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const qcow2 = join(dir, 'built.qcow2');
  writeFileSync(qcow2, 'built image');
  const work = join(dir, 'work');
  mkdirSync(work);
  const delegated: string[] = [];
  const host = localImageHost(qcow2, { run: tool => { delegated.push(tool); return Buffer.from('ok'); }, boot: () => 'tap' });
  const curl = ['--fail', '--max-time', '300', '--output', 'guest.qcow2', '--url', image.url];
  assert.deepEqual(host.run('curl', curl, { cwd: work, timeout: 1 }), Buffer.alloc(0));
  assert.equal(readFileSync(join(work, 'guest.qcow2'), 'utf8'), 'built image');
  assert.equal(statSync(join(work, 'guest.qcow2')).ino, statSync(qcow2).ino);
  assert.equal(host.run('sha256sum', ['guest.qcow2'], { cwd: work, timeout: 1 }).toString(), 'ok');
  assert.equal(host.boot(work), 'tap');
  assert.deepEqual(delegated, ['sha256sum']);
  assert.throws(() => host.run('curl', ['--output', 'other.qcow2', '--url', image.url], { cwd: work, timeout: 1 }), /download shape/);
  assert.equal(existsSync(join(work, 'other.qcow2')), false);
});

void test('GOGO-82 self-acceptance creates the slot beside the image and surfaces EXDEV', t => {
  const dir = mkdtempSync(join(tmpdir(), 'guest-image-exdev-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const qcow2 = join(dir, 'built.qcow2');
  writeFileSync(qcow2, 'built image');
  t.mock.method(fs, 'linkSync', () => {
    throw Object.assign(new Error('EXDEV: cross-device link not permitted'), { code: 'EXDEV' });
  });
  const host = localImageHost(qcow2, {
    run(tool, _args, { cwd }) {
      assert.equal(tool, 'xorriso');
      assert.equal(dirname(cwd), dir);
      return Buffer.alloc(0);
    },
    boot: () => assert.fail('EXDEV must stop the slot before boot'),
  });
  assert.throws(() => runGuest(image, { head, pack: Buffer.alloc(0), script: 'test:fixture' }, host),
    { code: 'EXDEV', message: /cross-device link/ });
  assert.deepEqual(fs.readdirSync(dir), ['built.qcow2']);
});
