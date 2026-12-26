import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs, { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { v2UnitShard } from '../../tools/ci-shards.ts';
import { gateCommand, policySchema } from '../../tools/trusted-admission/contract.ts';
import { guestResult, runGuest } from '../../tools/trusted-admission/gate.ts';
import type { GuestHost } from '../../tools/trusted-admission/gate.ts';
import { pilotNamesFor, pilotTap } from './temporal-tap-fixtures.ts';
import { unitTap } from './unit-tap-fixtures.ts';
import { acceptanceGates, acceptImage, localImageHost, packHead } from '../../tools/trusted-admission/guest-image/accept.ts';
import { f05SmokeCases, f05SmokeGate } from '../../tools/trusted-admission/guest-image/f05-smoke-gate.ts';
import { externalRoutes, hostId, readEnv, subordinateStart } from '../../tools/trusted-admission/guest-image/f05-smoke.ts';
import {
  composeImages, composeVersion, dockerfileBases, guestImageFindings, lockFindings, lockSchema, prepare, readLock, readRepoPins,
  registryFindings, sha256,
} from '../../tools/trusted-admission/guest-image/lock.ts';
import type { InputLock } from '../../tools/trusted-admission/guest-image/lock.ts';

const root = resolve(import.meta.dirname, '../..');
const lockPath = join(root, 'tools/trusted-admission/guest-image/inputs.lock.json');
const realLock = readLock(lockPath);
const realPin: unknown = JSON.parse(readFileSync(join(root, 'tools/trusted-admission/guest-image.json'), 'utf8'));
const pinned = { url: 'https://images.example.test/admission-guest-20261122-0123456789ab.qcow2', sha256: 'c'.repeat(64) };
const pinFiles = ['package.json', 'package-lock.json', 'src/launcher/pins.ts', 'test/integration/pg-fixture.ts', 'src/temporal/topology.ts',
  'deploy/cognee/f05/Dockerfile', 'deploy/cognee/f05/compose.yml', 'deploy/cognee/f05/models.json'];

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
    node: { ...realLock.node, version: repo.node, npm: repo.npm }, npmLocks: [repo.packageLockSha256],
    f05: { ...realLock.f05, models: { ...realLock.f05.models, ...repo.f05Models } } };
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

void test('GOGO-82 T3 reads the image pins, Node/npm engines and the F-05 model manifest from the repository', () => {
  const repo = readRepoPins(root);
  // #580: the F-05 Dockerfile bases and compose.yml front join the four constants; pgvector is shared and counted once.
  assert.equal(repo.images.length, 7);
  assert.deepEqual(new Set(repo.images.map(ref => ref.split(':')[0])),
    new Set(['node', 'pgvector/pgvector', 'temporalio/server', 'temporalio/admin-tools', 'cognee/cognee', 'python', 'nginx']));
  assert.deepEqual(repo.f05Models, { sha256: 'cc46434c4cb70007eb432927f947d3c9c29913af564160c1c0a933f13125162c', files: 12, bytes: 850604807 });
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
    // #580: the F-05 build bases, the stack's third-party image and the model manifest are guest pins too.
    ['F-05 Cognee base', (path, text) => path === 'deploy/cognee/f05/Dockerfile'
      ? text.replace('cognee/cognee:1.6.10@sha256:b000', 'cognee/cognee:1.6.10@sha256:0000') : text,
    /Image cognee\/cognee:1\.6\.10@sha256:0000[0-9a-f]{60} is not in the guest image lock/],
    ['F-05 collector base', (path, text) => path === 'deploy/cognee/f05/Dockerfile'
      ? text.replace('python:3.12-slim-bookworm@', 'python:3.12.14-slim-bookworm@') : text,
    /Image python:3\.12\.14-slim-bookworm@/],
    ['F-05 front image', (path, text) => path === 'deploy/cognee/f05/compose.yml' ? text.replace('nginx:1.29.3-alpine@', 'nginx:1.29.4-alpine@') : text,
      /Image nginx:1\.29\.4-alpine@/],
    // F-03: a service whose key is quoted still names an image the lock must carry.
    ['F-05 quoted-key service', (path, text) => path === 'deploy/cognee/f05/compose.yml'
      ? text.replace(/^networks:$/m, `  extra:\n    "image": "redis:7@sha256:${'d'.repeat(64)}"\nnetworks:`) : text,
    /Image redis:7@sha256:d{64} is not in the guest image lock/],
    ['F-05 model manifest bytes', (path, text) => path === 'deploy/cognee/f05/models.json' ? text.replace(/\n$/, '\n\n') : text,
      /Locked deploy\/cognee\/f05\/models\.json sha256 cc46434c[0-9a-f]{56} differs from the tree [0-9a-f]{64}/],
    ['F-05 model file size', (path, text) => path === 'deploy/cognee/f05/models.json' ? text.replace('"size": 4103,', '"size": 4104,') : text,
      /Locked model cache 12 files\/850604807 bytes differs from the manifest 12 files\/850604808 bytes/],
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
        return { status: `admission-v1 ${head} 0\n`, tap: unitTap(unit) };
      }
      const count = gate.slot === 'integration-g5-stop' ? gate.minimum - 1 : gate.minimum;
      const pilotNames = pilotNamesFor(gate.slot);
      const labels = [...(gate.requiredCase ? [gate.requiredCase] : []), ...(gate.requiredCases ?? [])];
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

// #580 PR 1: the F-05 guest re-pin.
const f05Dockerfile = readFileSync(join(root, 'deploy/cognee/f05/Dockerfile'), 'utf8');
const f05Compose = readFileSync(join(root, 'deploy/cognee/f05/compose.yml'), 'utf8');

void test('#580 the F-05 Dockerfile bases and compose images are digest pins read strictly', async t => {
  assert.deepEqual(dockerfileBases(f05Dockerfile), [
    'cognee/cognee:1.6.10@sha256:b000b272e7216d55e8e961b1badf8961d9f978d5d84b20e69a7757bac21d6906',
    'python:3.12-slim-bookworm@sha256:782412e85d0f0984994c290652577d4018aff08145c85b262bb63dc0c7522254',
  ]);
  assert.deepEqual(composeImages(f05Compose), [
    'pgvector/pgvector:0.8.1-pg17@sha256:3e8b3adfd27b5707128f60956f62a793c3c9326ea8cfaf0eab7adccb5d700b21',
    'nginx:1.29.3-alpine@sha256:b3c656d55d7ad751196f21b7fd2e8d4da9cb430e32f646adcf92441b72f82b14',
  ]);
  const cognee = 'FROM cognee/cognee:1.6.10@sha256:b000b272e7216d55e8e961b1badf8961d9f978d5d84b20e69a7757bac21d6906 AS gate';
  const dockerfileMutants: [string, string, RegExp][] = [
    ['remote frontend', `# syntax=docker/dockerfile:1.7\n${f05Dockerfile}`, /:1 names a remote Dockerfile frontend/],
    ['remote frontend, spaced', `#  SYNTAX = docker/dockerfile:1\n${f05Dockerfile}`, /names a remote Dockerfile frontend/],
    ['tag-only base', f05Dockerfile.replace(cognee, 'FROM cognee/cognee:1.6.10 AS gate'), /:8 is not FROM <repo>:<tag>@sha256:<digest>/],
    ['digest-only base', f05Dockerfile.replace(cognee, 'FROM cognee/cognee@sha256:' + 'b'.repeat(64) + ' AS gate'), /:8 is not FROM/],
    ['stage base', f05Dockerfile.replace(/^FROM python:\S+ AS collector$/m, 'FROM gate AS collector'), /:40 is not FROM/],
    ['platform flag', f05Dockerfile.replace(cognee, `FROM --platform=linux/amd64 ${cognee.slice(5)}`), /:8 is not FROM/],
    ['continued FROM', f05Dockerfile.replace(cognee, `FROM \\\n  ${cognee.slice(5)}`), /:8 continues a FROM line/],
    ['lowercase from', f05Dockerfile.replace(cognee, cognee.replace('FROM', 'from')), /:8 is not FROM/],
    ['no FROM', '# empty\n', /has no FROM/],
  ];
  for (const [name, text, error] of dockerfileMutants) await t.test(`Dockerfile: ${name}`, () => assert.throws(() => dockerfileBases(text), error));
  const nginx = /^(\s+)image: (nginx:\S+)$/m;
  const pin = (repo: string) => `${repo}:1@sha256:${'c'.repeat(64)}`;
  const extra = (lines: string) => f05Compose.replace(/^networks:$/m, `${lines}\nnetworks:`);
  // F-03: the services come from the parsed YAML, so a quoted key or a flow mapping cannot hide an image.
  assert.deepEqual(composeImages(extra(`  extra:\n    "image": ${pin('quoted')}`)).at(-1), pin('quoted'));
  assert.deepEqual(composeImages(extra(`  extra: { 'image': ${pin('flow')} }`)).at(-1), pin('flow'));
  assert.deepEqual(composeImages(f05Compose.replace(nginx, '$1image: $2 # front')), composeImages(f05Compose));
  const composeMutants: [string, string, RegExp][] = [
    ['tag-only service', f05Compose.replace(/nginx:1\.29\.3-alpine@sha256:[0-9a-f]{64}/, 'nginx:1.29.3-alpine'), /services\.front\.image is not a digest pin/],
    ['renamed local image', f05Compose.replace('gogo-f05-gate:${F05_RUN_ID:?}', 'gogo-f05-gate:latest'), /services\.cognee-gate builds an image that is not built locally/],
    ['local image without build', f05Compose.replace(nginx, '$1image: gogo-f05-gate:${F05_RUN_ID:?}'), /services\.front names a local image without building it/],
    ['quoted key, tag only', extra('  extra:\n    "image": busybox:1'), /services\.extra\.image is not a digest pin/],
    ['single-quoted key, tag only', extra("  extra:\n    'image': busybox:1"), /services\.extra\.image is not a digest pin/],
    ['image moved into another key', f05Compose.replace(nginx, '$1x: { image: $2 }'), /not the F-05 Compose shape: services\.front\.image/],
    ['anchor and alias', f05Compose.replace(nginx, '$1image: &pin $2').replace(/^networks:$/m, '  extra:\n    image: *pin\nnetworks:'), /uses a YAML (?:alias|anchor or tag)/],
    ['merge key', extra(`  extra:\n    <<: { image: ${pin('merged')} }\n    image: ${pin('own')}`), /uses a YAML merge key or a complex key/],
    ['complex key', extra('  extra:\n    ? [image]\n    : busybox:1'), /uses a YAML merge key or a complex key/],
    ['Compose tag', f05Compose.replace(nginx, '$1image: !override $2'), /is not plain YAML: Unresolved tag: !override/],
    ['core tag', f05Compose.replace(nginx, '$1image: !!str $2'), /uses a YAML anchor or tag/],
    ['duplicate key', f05Compose.replace(nginx, `$1image: $2\n$1image: busybox:1`), /is not plain YAML: Map keys must be unique/],
    ['second document', `${f05Compose}---\nservices: {}\n`, /is not plain YAML/],
    ['include', `include:\n  - other.yml\n${f05Compose}`, /not the F-05 Compose shape: .*include/],
    ['extension field', `x-image: ${pin('ext')}\n${f05Compose}`, /not the F-05 Compose shape: .*x-image/],
    ['extends', extra('  extra:\n    image: ' + pin('own') + '\n    extends: { file: other.yml, service: web }'), /services\.extra extends is refused/],
    ['pre_start image', extra('  extra: { image: ' + pin('own') + ', pre_start: [{ image: busybox:1 }] }'), /services\.extra .*pre_start/],
    ['provider', extra('  extra: { image: ' + pin('own') + ', provider: { type: helper } }'), /services\.extra .*provider/],
    ['image mount', extra('  extra: { image: ' + pin('own') + ', volumes: [{ type: image, source: busybox:1, target: /mnt }] }'), /services\.extra\.volumes/],
    ['additional build context', f05Compose.replace('target: gate }', 'target: gate, additional_contexts: { base: docker-image://busybox:1 } }'), /services\.cognee-gate\.build .*additional_contexts/],
    ['no services', 'name: gogo-f05\n', /not the F-05 Compose shape: services/],
  ];
  for (const [name, text, error] of composeMutants) await t.test(`compose: ${name}`, () => assert.throws(() => composeImages(text), error));
});

void test('#580 readRepoPins refuses a tree whose F-05 build would resolve anything remotely', t => {
  const dir = tree(t, (path, text) => path === 'deploy/cognee/f05/Dockerfile' ? `# syntax=docker/dockerfile:1.7\n${text}` : text);
  assert.throws(() => readRepoPins(dir), /deploy\/cognee\/f05\/Dockerfile:1 names a remote Dockerfile frontend/);
  assert.match(String((() => { try { prepare(dir, lockPath, [dir]); return 'accepted'; } catch (error) { return error; } })()),
    /remote Dockerfile frontend/);
});

void test('#580 the committed lock pins the F-05 images, model cache, notices, host tools and Compose plugin', () => {
  const amd64 = new Map(realLock.images.map(image => [image.ref.split(':')[0] ?? '', image.amd64]));
  assert.equal(amd64.get('cognee/cognee'), 'sha256:18fec55f1dba901628c8e698e40c7160e8be824da32bd74a55b2b01a9089826a');
  assert.equal(amd64.get('python'), 'sha256:9c47360a2a0355e2da18516d0b1c2126ec22c195d2185e97347c9d98398c5bef');
  assert.equal(amd64.get('nginx'), 'sha256:667473807103639a0aca5b49534a216d2b64f0fb868aaa801f023da0cdd781c7');
  assert.deepEqual(realLock.f05.models, { manifest: 'deploy/cognee/f05/models.json',
    sha256: 'cc46434c4cb70007eb432927f947d3c9c29913af564160c1c0a933f13125162c', files: 12, bytes: 850604807 });
  for (const notice of realLock.f05.notices) {
    // Model cards at the pinned model revisions, the MIT text at a commit; the Apache text is bound by sha256.
    assert.ok(/^https:\/\/huggingface\.co\/[^/]+\/[^/]+\/resolve\/[0-9a-f]{40}\/README\.md$/.test(notice.url) ||
      /^https:\/\/raw\.githubusercontent\.com\/FlagOpen\/FlagEmbedding\/[0-9a-f]{40}\/LICENSE$/.test(notice.url) ||
      notice.url === 'https://www.apache.org/licenses/LICENSE-2.0.txt', notice.url);
  }
  for (const revision of ['07d99c0ba5d15cb3b24e0a236fa99bdd4ef87a5c', 'aa8f8b060edb00e03bfdd08813a2949946c8ba55', '5c38ec7c405ec4b44b94cc5a9bb96e735b38267a']) {
    assert.ok(realLock.f05.notices.some(notice => notice.url.includes(`/resolve/${revision}/`)), revision);
  }
  assert.deepEqual(realLock.apt.packages.slice(-2), ['python3', 'openssl']);
  assert.equal(composeVersion(realLock), '5.8.1');
  assert.deepEqual(realLock.docker.debs.find(deb => deb.package === 'docker-compose-plugin'), {
    package: 'docker-compose-plugin', version: '5.8.1-1~ubuntu.24.04~noble',
    filename: 'dists/noble/pool/stable/amd64/docker-compose-plugin_5.8.1-1~ubuntu.24.04~noble_amd64.deb',
    sha256: '9929835b00e60dadf2e8e7b843c2cd3fc3920cc3ea7148db4d1f15c9287eae10' });
});

void test('#580 the lock schema refuses duplicate notices and a missing, doubled or unversioned Compose plugin', () => {
  const raw = JSON.parse(readFileSync(lockPath, 'utf8')) as InputLock;
  const reject = (lock: InputLock, message: RegExp) => assert.match(
    lockSchema.safeParse(lock).error?.issues.map(issue => issue.message).join('\n') ?? 'accepted', message);
  const compose = raw.docker.debs.find(deb => deb.package === 'docker-compose-plugin')!;
  const others = raw.docker.debs.filter(deb => deb !== compose);
  reject({ ...raw, f05: { ...raw.f05, notices: [...raw.f05.notices, raw.f05.notices[0]!] } }, /f05\.notices has duplicate names/);
  reject({ ...raw, docker: { ...raw.docker, debs: others } }, /exactly one docker-compose-plugin/);
  reject({ ...raw, docker: { ...raw.docker, debs: [...raw.docker.debs, compose] } }, /exactly one docker-compose-plugin/);
  reject({ ...raw, docker: { ...raw.docker, debs: [...others, { ...compose, version: '5:5.8.1' }] } }, /must start with <major>\.<minor>\.<patch>-/);
  assert.equal(lockSchema.safeParse({ ...raw, f05: { ...raw.f05, models: { ...raw.f05.models, manifest: 'models.json' } } }).success, false);
  assert.equal(lockSchema.safeParse({ ...raw, f05: { ...raw.f05, notices: [] } }).success, false);
  assert.equal(lockSchema.safeParse({ ...raw, f05: { ...raw.f05, notices: [{ ...raw.f05.notices[0]!, url: 'http://example.test/x' }] } }).success, false);
  const rest = Object.fromEntries(Object.entries(raw).filter(([key]) => key !== 'f05'));
  assert.equal(lockSchema.safeParse(rest).success, false, 'f05 required');
});

void test('#580 self-acceptance boots the F-05 smoke first and never as a roster slot', () => {
  const gates = acceptanceGates(roster);
  assert.equal(gates[0], f05SmokeGate);
  assert.deepEqual(gates.slice(1), roster);
  assert.equal(f05SmokeGate.minimum, f05SmokeCases.length);
  assert.deepEqual(f05SmokeGate.requiredCases, [...f05SmokeCases]);
  assert.ok(!roster.some(gate => gate.slot === f05SmokeGate.slot));
  assert.throws(() => acceptanceGates([...roster, f05SmokeGate]), /must not be a roster slot/);
  const tap = roster.find(gate => gate.kind === 'tap')!;
  assert.throws(() => acceptanceGates([...roster, { ...tap, slot: 'integration-other', script: f05SmokeGate.script }]), /must not be a roster slot/);
  const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { scripts: Record<string, string> };
  assert.equal(manifest.scripts[f05SmokeGate.script],
    'node --import tsx --test --test-reporter=tap --test-concurrency=1 tools/trusted-admission/guest-image/f05-smoke.ts');
});

void test('#580 the smoke suite emits TAP that the smoke gate accepts only when every case passes', async t => {
  const work = mkdtempSync(join(tmpdir(), 'f05-smoke-tap-'));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const smoke = join(root, 'tools/trusted-admission/guest-image/f05-smoke.ts');
  const tapOf = (variant: string) => {
    const file = join(work, `${variant}.ts`);
    writeFileSync(file, [
      `import { registerSmoke } from ${JSON.stringify(smoke)};`,
      `import { f05SmokeCases } from ${JSON.stringify(join(root, 'tools/trusted-admission/guest-image/f05-smoke-gate.ts'))};`,
      `const variant = ${JSON.stringify(variant)};`,
      'registerSmoke(Object.fromEntries(f05SmokeCases.map((name, index) => [name, (t: { skip(): void }) => {',
      "  if (variant === 'fail' && index === 4) throw new Error('build failed');",
      "  if (variant === 'skip' && index === 7) t.skip();",
      '}])) as never);',
    ].join('\n'));
    // A nested runner inherits NODE_TEST_CONTEXT and would stream to this runner instead of printing TAP.
    const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => key !== 'NODE_TEST_CONTEXT'));
    return spawnSync(process.execPath, ['--import', 'tsx', '--test', '--test-reporter=tap', file], { cwd: root, encoding: 'utf8', timeout: 60_000, env }).stdout;
  };
  const accepted = guestResult(head, f05SmokeGate, `admission-v1 ${head} 0\n`, tapOf('pass'));
  assert.equal(accepted.kind === 'tap' && accepted.directPassed, f05SmokeCases.length);
  await t.test('a failed case fails the smoke', () => assert.throws(
    () => guestResult(head, f05SmokeGate, `admission-v1 ${head} 0\n`, tapOf('fail')), /failed, skipped, or incomplete direct case/));
  await t.test('a skipped case fails the smoke', () => assert.throws(
    () => guestResult(head, f05SmokeGate, `admission-v1 ${head} 0\n`, tapOf('skip')), /failed, skipped, or incomplete direct case/));
  await t.test('a missing case fails the smoke', () => assert.throws(() => guestResult(head,
    { ...f05SmokeGate, minimum: f05SmokeGate.minimum + 1, requiredCases: [...f05SmokeCases, 'F-05 smoke: extra'] },
    `admission-v1 ${head} 0\n`, tapOf('pass')), /did not satisfy the policy/));
});

void test('#580 smoke helpers: loopback-only routes, rootless subordinate ids and run-oracle env files', () => {
  const header = 'Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n';
  assert.deepEqual(externalRoutes(header, `${'0'.repeat(32)} 80 ${'0'.repeat(32)} 00 ${'0'.repeat(32)} 00000000 00000001 00000000 00200001       lo\n`), []);
  assert.deepEqual(externalRoutes(`${header}eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n`, ''), ['eth0']);
  assert.deepEqual(externalRoutes(header, `${'f'.repeat(32)} 40 ${'0'.repeat(32)} 00 ${'0'.repeat(32)} 00000100 00000001 00000000 00000001 enp0s2\n`), ['enp0s2']);
  assert.equal(subordinateStart('root:1:2\nadmission:100000:65536\n', 'admission'), 100000);
  assert.throws(() => subordinateStart('admission:100000:65536\nadmission:200000:65536\n', 'admission'), /Expected one/);
  assert.throws(() => subordinateStart('admission:100000:1000\n', 'admission'), /at least 65536/);
  assert.throws(() => subordinateStart('other:100000:65536\n', 'admission'), /Expected one/);
  assert.equal(hostId(100000, 2000), 101999);
  assert.equal(hostId(100000, 1), 100000);
  assert.throws(() => hostId(100000, 0), /non-root/);
  assert.deepEqual([...readEnv('gate_image=sha256:a\nplatform=linux/amd64\n')], [['gate_image', 'sha256:a'], ['platform', 'linux/amd64']]);
  assert.throws(() => readEnv('a=1\na=2\n'), /Duplicate/);
  assert.throws(() => readEnv('=1\n'), /Malformed/);
});
