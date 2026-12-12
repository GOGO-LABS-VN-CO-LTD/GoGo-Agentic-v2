import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { promises as fs } from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { ProductSchema } from '../../src/contracts/scope.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { TrustedWorkspaceRegistry, workspaceEntry } from '../../src/execution/internal/worktrees.ts';
import { preflight, probePostgres } from '../../tools/g5-preflight.ts';
import commissionTemplate from '../../deploy/g5/templates/commission.json' with { type: 'json' };
import doctorTemplate from '../../deploy/g5/templates/doctor.json' with { type: 'json' };

const repo = fileURLToPath(new URL('../..', import.meta.url));
const sentinel = 'g5-private-fixture-sentinel';
const dsn = (login: string, host = 'localhost', database = 'runtime') =>
  `postgresql://${login}:${sentinel}@${host}/${database}`;
const blockedProbe = 'BLOCKED postgres evidence_unavailable';
const ownerPem = () => generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' });
const stdoutLine = (result: { stdout: string; stderr: string }, line: string) =>
  assert.ok(result.stdout.split('\n').includes(line), `Expected line: ${line}\n${result.stdout}${result.stderr}`);

const templates = [commissionTemplate, doctorTemplate].map(template => ({ ...template, scope: ProductSchema.parse(template.scope) }));
const execHome = '/Users/gogo-exec';
const sandboxName = 'GoGo-Agentic-v2-sandbox';
const git = (...args: string[]) => execFileSync('git', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();

async function sandboxCheckout(t: TestContext) {
  const root = await fs.realpath(await fs.mkdtemp(join(os.tmpdir(), 'g5-sandbox-')));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const checkout = join(root, sandboxName);
  git('init', '--template=', '--initial-branch=main', '--object-format=sha1', checkout);
  git('-C', checkout, '-c', 'user.name=G5 fixture', '-c', 'user.email=fixture@example.invalid',
    'commit', '--allow-empty', '--no-gpg-sign', '-m', 'Fixture sandbox base');
  const baseOid = git('-C', checkout, 'rev-parse', 'HEAD');
  return { root, checkout, baseOid };
}

void test('F-01 templates point prepare to the local sandbox checkout', async t => {
  const { root, checkout, baseOid } = await sandboxCheckout(t);
  for (const { dispatch, scope } of templates) {
    const repository = dispatch.repository.replace(execHome + '/', root + '/');
    const workspace = workspaceEntry({ ...dispatch, repository, scope, ref: 'refs/heads/main', allowedPaths: ['g5-proof.txt'] });
    assert.equal(repository, checkout);
    assert.equal(workspace.baseOid, baseOid);
  }
});

void test('F-02 template workspace layout is accepted by TrustedWorkspaceRegistry', async t => {
  const { root, checkout } = await sandboxCheckout(t);
  for (const { dispatch, scope } of templates) {
    const tenantRoot = dispatch.tenantRoot.replace(execHome, root);
    const worktreeRoot = dispatch.worktreeRoot.replace(execHome, root);
    await fs.mkdir(tenantRoot, { recursive: true });
    await fs.mkdir(worktreeRoot, { recursive: true });
    const workspace = workspaceEntry({ ...dispatch, repository: checkout, scope, ref: 'refs/heads/main', tenantRoot, worktreeRoot,
      allowedPaths: ['g5-proof.txt'] });
    assert.deepEqual(new TrustedWorkspaceRegistry([workspace]).list(scope), [workspace]);
    assert.equal(tenantRoot, root);
    assert.equal(dirname(worktreeRoot), join(root, 'work'));
  }
});

void test('F-03 first-run checklist refuses existing configs before writing either file', async t => {
  const root = await fs.mkdtemp(join(os.tmpdir(), 'g5-checklist-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const checklist = await fs.readFile(join(repo, 'docs/g5-mac-mini-checklist.md'), 'utf8');
  const fence = '```';
  const block = checklist.split(fence + 'sh\n')[1]!.split('\n' + fence)[0]!;
  const run = (home: string) => {
    const result = spawnSync('sh', ['-c', 'id() { printf "%s\\n" gogo-runtime; }\n' + block], {
      cwd: repo, encoding: 'utf8', env: { ...process.env, HOME: home, RELEASE_SHA: git('rev-parse', 'HEAD') },
    });
    assert.ifError(result.error);
    return result;
  };
  const fresh = join(root, 'fresh');
  const first = run(fresh);
  assert.equal(first.status, 0, first.stderr);
  for (const name of ['commission.json', 'doctor.json']) {
    assert.equal(await fs.readFile(join(fresh, 'g5', name), 'utf8'), await fs.readFile(join(repo, 'deploy/g5/templates', name), 'utf8'));
  }
  for (const [existing, absent] of [['commission.json', 'doctor.json'], ['doctor.json', 'commission.json']] as const) {
    for (const symlink of [false, true]) {
      const home = await fs.mkdtemp(join(root, 'existing-'));
      const target = join(home, 'g5', existing);
      await fs.mkdir(dirname(target));
      if (symlink) await fs.symlink('missing.json', target);
      else await fs.writeFile(target, sentinel);
      assert.equal(run(home).status, 1, existing + ', symlink=' + symlink);
      await assert.rejects(fs.lstat(join(home, 'g5', absent)), { code: 'ENOENT' });
      if (symlink) assert.equal(await fs.readlink(target), 'missing.json');
      else assert.equal(await fs.readFile(target, 'utf8'), sentinel);
    }
  }
});

async function fixture(t: TestContext) {
  const root = await fs.realpath(await fs.mkdtemp(join(os.tmpdir(), 'g5-preflight-')));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const local = (path: string) => path.replaceAll('/Users/gogo-runtime/g5', root);
  const commission = JSON.parse(local(JSON.stringify(commissionTemplate))) as typeof commissionTemplate;
  const doctor = JSON.parse(local(JSON.stringify(doctorTemplate))) as typeof doctorTemplate;
  commission.temporal.probeDbPort = doctor.temporal.probeDbPort = 5432;
  const commissionPath = join(root, 'commission.json');
  const doctorPath = join(root, 'doctor.json');
  const home = join(root, 'runtime-home');
  const instance = join(home, '.colima/_lima/colima-g5rt');
  const vmDisk = join(dirname(instance), '_disks/colima-g5rt');
  const work = join(home, 'work');
  const preload = join(root, 'offline.mjs');
  for (const path of [instance, vmDisk, work, commission.custody.directory, dirname(commission.custody.witness),
    dirname(commission.custody.keyFile), dirname(commission.temporal.configFile)]) {
    await fs.mkdir(path, { recursive: true, mode: 0o700 });
  }
  await fs.writeFile(join(vmDisk, 'datadisk'), '');
  await fs.symlink(instance, join(vmDisk, 'in_use_by'), 'dir');
  const write = (path: string, value: string | Buffer) => fs.writeFile(path, value, { mode: 0o600 });
  const save = () => Promise.all([write(commissionPath, JSON.stringify(commission)), write(doctorPath, JSON.stringify(doctor))]);
  const logins = {
    bootstrap: 'postgres', migrator: 'g5_migrate', provision: 'g5_provision', control: 'g5_control',
    app: 'g5_exec_app', recovery: 'g5_recovery', verifier: 'g5_inventory_verifier', verification: 'g5_check_ingest', doctor: 'g5_doctor',
  };
  for (const name of Object.keys(logins) as (keyof typeof logins)[]) {
    await write(commission.database[name], dsn(logins[name], name === 'bootstrap' ? '127.0.0.1:5432' : 'localhost') + '\r\n');
  }
  for (const path of [commission.identities.owner.proofFile, commission.identities.worker.proofFile,
    commission.inventory.artifact, commission.inventory.signature, commission.temporal.persistence.passwordFile,
    commission.temporal.visibility.passwordFile, doctor.temporal.persistence.probePasswordFile,
    doctor.temporal.visibility.probePasswordFile]) await write(path, sentinel);
  for (const path of [commission.identities.owner.publicKeyFile, commission.identities.worker.publicKeyFile,
    commission.dispatch.attempt.workerProofPublicKey]) await write(path, ownerPem());
  await write(commission.custody.keyFile, Buffer.alloc(32));
  await save();

  const currentUser = os.userInfo();
  const account = { ...currentUser, username: 'gogo-runtime', homedir: home };
  await write(preload, `
    import os from 'node:os';
    import { createRequire, syncBuiltinESMExports } from 'node:module';
    os.userInfo = () => (${JSON.stringify(account)});
    syncBuiltinESMExports();
    const pg = createRequire(${JSON.stringify(join(repo, 'package.json'))})('pg');
    pg.Pool.prototype.connect = async () => { throw new Error(${JSON.stringify(sentinel)}); };
  `);
  const args = [commissionPath, doctorPath, vmDisk];
  const call = (command: string, argv: string[]) => {
    const result = spawnSync(command, argv, {
      cwd: repo, encoding: 'utf8', timeout: 15_000,
      env: { ...process.env, NODE_OPTIONS: '--import=' + pathToFileURL(preload).href, npm_config_logs_max: '0' },
    });
    assert.ifError(result.error);
    assert.doesNotMatch(result.stdout + result.stderr, new RegExp(sentinel, 'u'));
    return result;
  };
  const cli = () => call('npm', ['run', 'g5:preflight', '--', ...args]);
  const pilot = (mode: string, path: string) => call(process.execPath, ['--import', 'tsx', 'tools/g5-pilot.ts', mode, path]);
  const asRuntime = () => {
    t.mock.method(os, 'userInfo', () => account);
    syncBuiltinESMExports();
    t.after(() => {
      t.mock.restoreAll();
      syncBuiltinESMExports();
    });
  };
  return { root, commission, doctor, commissionPath, doctorPath, instance, vmDisk, work, write, save, args, cli, pilot, asRuntime };
}

async function snapshot(root: string) {
  const files = await fs.readdir(root, { recursive: true });
  return Promise.all(files.sort().map(async name => {
    const path = join(root, name);
    const info = await fs.lstat(path);
    return [name, info.mode, info.uid, info.isSymbolicLink() ? await fs.readlink(path)
      : info.isFile() ? await fs.readFile(path) : null];
  }));
}

void test('npm caller rejects a multiline runtime DSN before PostgreSQL', async t => {
  const f = await fixture(t);
  const path = f.commission.database.app;
  await f.write(path, dsn('g5_exec_app', 'local\nhost'));
  const before = await snapshot(f.root);
  const result = f.cli();
  stdoutLine(result, 'FAIL runtime_dsn invalid_dsn_or_target_mismatch');
  assert.equal(result.status, 1);
  assert.equal(result.stderr, '');
  assert.doesNotMatch(result.stdout, /^(?:PASS|BLOCKED) postgres /mu);
  assert.deepEqual(await snapshot(f.root), before);
});

void test('filled templates reach the real preflight and pilot callers', async t => {
  const f = await fixture(t);
  await fs.chmod(f.doctorPath, 0o400);
  await fs.chmod(f.commission.identities.worker.publicKeyFile, 0o400);
  const before = await snapshot(f.root);
  const result = f.cli();
  for (const name of ['runtime_user', 'config', 'temporal', 'deployment', 'host_pgdata', 'custody', 'input_paths',
    'public_keys', 'owner_worker_keys', 'owner_issuer_keys', 'worker_issuer_keys', 'runtime_dsn']) {
    stdoutLine(result, 'PASS ' + name + ' valid');
  }
  stdoutLine(result, blockedProbe);
  assert.equal(result.status, 2);
  assert.equal(result.stderr, '');

  // The pilot parsed its private schema and reached its first live dependency.
  assert.equal(f.pilot('commission', f.commissionPath).stderr, 'identity_credentials\n');
  assert.equal(f.pilot('doctor', f.doctorPath).stderr, 'app_login\n');
  assert.deepEqual(await snapshot(f.root), before);
});

function statusOf(results: Awaited<ReturnType<typeof preflight>>, name: string) {
  return results.find(result => result.name === name)?.status;
}

const noProbe = (): never => assert.fail('PostgreSQL probe must not run');

void test('#443 commission preflight requires a verification DSN for dispatch', async t => {
  const f = await fixture(t);
  f.asRuntime();
  await f.write(f.commissionPath, JSON.stringify({ ...f.commission, database: { ...f.commission.database, verification: undefined } }));
  assert.equal(statusOf(await preflight(f.args, noProbe), 'runtime_dsn'), 'FAIL');
});

void test('DSNs reject individual target, login and URL errors', async t => {
  const f = await fixture(t);
  f.asRuntime();
  const path = f.doctor.database.doctor;
  const valid = dsn('g5_doctor');
  for (const value of [dsn('g5_doctor', '[::1]'), dsn('g5_doctor', 'localhost:55433'), dsn('g5_doctor', 'localhost', 'other'),
    dsn('g5_exec_app'), valid + '?sslmode=require', valid + '#fragment', valid + '\n\n', valid + '\rnext']) {
    await f.write(path, value);
    assert.equal(statusOf(await preflight(f.args, noProbe), 'runtime_dsn'), 'FAIL');
  }
});

void test('preflight checks path and permission metadata before reading inputs', async t => {
  const f = await fixture(t);
  f.asRuntime();
  assert.equal(statusOf(await preflight(['commission.json', ...f.args.slice(1)], noProbe), 'config'), 'FAIL');

  const path = f.commission.identities.owner.proofFile;
  f.commission.identities.owner.proofFile = 'owner-proof.json';
  await f.save();
  assert.equal(statusOf(await preflight(f.args, noProbe), 'input_paths'), 'FAIL');
  f.commission.identities.owner.proofFile = path;
  await f.save();
  await fs.chmod(path, 0o644);
  assert.equal(statusOf(await preflight(f.args, noProbe), 'input_paths'), 'FAIL');
  await fs.chmod(path, 0o600);

  const lstat = fs.lstat;
  t.mock.method(fs, 'lstat', async (file: string) => {
    const info = await lstat(file);
    if (file === path) info.uid += 1;
    return info;
  });
  syncBuiltinESMExports();
  assert.equal(statusOf(await preflight(f.args, noProbe), 'input_paths'), 'FAIL');
});

void test('custody checks initial witness, empty journal and HMAC length', async t => {
  const f = await fixture(t);
  f.asRuntime();
  const key = f.commission.custody.keyFile;
  const witness = f.commission.custody.witness;
  const log = join(f.commission.custody.directory, 'denials.jsonl');
  const run = async (mapping = f.args) => statusOf(await preflight(mapping, noProbe), 'custody');
  const noMapping = f.args.slice(0, 2);
  assert.equal(statusOf(await preflight(noMapping, noProbe), 'host_pgdata'), 'BLOCKED');
  assert.equal(statusOf(await preflight([...noMapping, join(f.root, 'missing-vm-disk')], noProbe), 'host_pgdata'), 'BLOCKED');
  await f.write(key, Buffer.alloc(31));
  assert.equal(await run(), 'FAIL');
  await f.write(key, Buffer.alloc(32));
  assert.equal(await run(noMapping), 'PASS');

  await fs.chmod(dirname(witness), 0o755);
  assert.equal(await run(), 'FAIL');
  await fs.chmod(dirname(witness), 0o700);
  await f.write(witness, sentinel);
  assert.equal(await run(), 'FAIL');
  await fs.unlink(witness);
  await fs.symlink(join(f.root, 'missing-witness'), witness);
  assert.equal(await run(), 'FAIL');
  await fs.unlink(witness);
  await f.write(log, sentinel);
  assert.equal(await run(), 'FAIL');
});

void test('preflight rejects a valid directory outside the work roots when it is not the g5rt VM disk', async t => {
  const f = await fixture(t);
  f.asRuntime();
  const other = join(f.root, 'other-disk');
  const alias = join(f.root, 'disk-alias');
  const keyFile = join(f.vmDisk, 'journal.hmac');
  await f.write(keyFile, Buffer.alloc(32));
  const originalKey = f.commission.custody.keyFile;
  f.commission.custody.keyFile = f.doctor.custody.keyFile = keyFile;
  await f.save();
  await fs.mkdir(other, { mode: 0o700 });
  await fs.symlink(other, alias, 'dir');
  for (const disk of [other, alias, f.instance]) {
    const results = await preflight([f.commissionPath, f.doctorPath, disk], noProbe);
    assert.deepEqual(results.find(result => result.name === 'host_pgdata'),
      { status: 'FAIL', name: 'host_pgdata', reason: 'vm_disk_profile_mismatch' });
    assert.equal(statusOf(results, 'custody'), 'FAIL');
  }

  f.commission.custody.keyFile = f.doctor.custody.keyFile = originalKey;
  await f.save();
  await fs.unlink(alias);
  await fs.symlink(f.vmDisk, alias, 'dir');
  const results = await preflight([f.commissionPath, f.doctorPath, alias], () => Promise.resolve({
    status: 'PASS', name: 'postgres', reason: 'fixture',
  }));
  assert.equal(statusOf(results, 'host_pgdata'), 'PASS');
  assert.equal(statusOf(results, 'postgres'), 'PASS');
});

void test('preflight requires the g5rt data disk attachment and private Colima directories', async t => {
  const f = await fixture(t);
  f.asRuntime();
  const marker = join(f.vmDisk, 'in_use_by');
  const image = join(f.vmDisk, 'datadisk');
  const other = join(dirname(f.instance), 'colima-other');
  await fs.mkdir(other, { mode: 0o700 });
  const status = async () => statusOf(await preflight(f.args, noProbe), 'host_pgdata');
  await fs.unlink(marker);
  assert.equal(await status(), 'BLOCKED');
  await fs.symlink(other, marker, 'dir');
  assert.equal(await status(), 'BLOCKED');
  await fs.unlink(marker);
  await fs.symlink(f.instance, marker, 'dir');
  await fs.unlink(image);
  assert.equal(await status(), 'BLOCKED');
  await fs.symlink(f.commission.custody.keyFile, image);
  assert.equal(await status(), 'BLOCKED');
  await fs.unlink(image);
  await fs.writeFile(image, '');
  const lima = dirname(f.instance);
  for (const dir of [f.vmDisk, dirname(f.vmDisk), f.instance, lima, dirname(lima)]) {
    await fs.chmod(dir, 0o755);
    assert.equal(await status(), 'BLOCKED', dir);
    await fs.chmod(dir, 0o700);
  }
});

void test('preflight blocks credentials when the VM disk overlaps a work root', async t => {
  const f = await fixture(t);
  f.asRuntime();
  const execWork = join(f.root, 'executor-work');
  const runtimeDisk = join(f.work, 'runtime-disk');
  const alias = join(f.root, 'disk-alias');
  for (const path of [execWork, runtimeDisk]) await fs.mkdir(path, { mode: 0o700 });
  await fs.symlink(f.vmDisk, alias, 'dir');
  const realpath = fs.realpath;
  t.mock.method(fs, 'realpath', (path: string) => realpath(path === '/Users/gogo-exec/work' ? execWork : path));
  syncBuiltinESMExports();

  for (const disk of [f.work, runtimeDisk, execWork, f.root]) {
    const results = await preflight([f.commissionPath, f.doctorPath, disk], noProbe);
    assert.equal(statusOf(results, 'host_pgdata'), 'FAIL');
  }
  for (const root of [f.vmDisk, f.instance]) {
    f.doctor.dispatch.worktreeRoot = join(root, 'dispatch-work');
    await f.save();
    for (const disk of [f.vmDisk, alias]) {
      const results = await preflight([f.commissionPath, f.doctorPath, disk], noProbe);
      assert.deepEqual(results.find(result => result.name === 'host_pgdata'),
        { status: 'FAIL', name: 'host_pgdata', reason: 'vm_disk_overlaps_work_or_invalid_work_root' });
    }
  }
});

void test('custody excludes the VM disk and both work roots through parent aliases', async t => {
  const f = await fixture(t);
  f.asRuntime();
  const execWork = join(f.root, 'executor-work');
  await fs.mkdir(execWork, { mode: 0o700 });
  const realpath = fs.realpath;
  t.mock.method(fs, 'realpath', (path: string) => realpath(path === '/Users/gogo-exec/work' ? execWork : path));
  syncBuiltinESMExports();

  const alias = join(f.root, 'alias');
  for (const root of [f.work, execWork, f.vmDisk, f.instance]) {
    const protectedDirectory = join(root, 'protected');
    await fs.mkdir(protectedDirectory, { mode: 0o700 });
    await fs.symlink(root, alias, 'dir');
    const keyFile = join(protectedDirectory, 'journal.hmac');
    await f.write(keyFile, Buffer.alloc(32));
    for (const path of [keyFile, join(alias, 'protected', 'journal.hmac')]) {
      f.commission.custody.keyFile = f.doctor.custody.keyFile = path;
      await f.save();
      assert.equal(statusOf(await preflight(f.args, noProbe), 'custody'), 'FAIL');
    }
    await fs.unlink(alias);
  }

  const adjacent = f.vmDisk + '-custody';
  await fs.mkdir(adjacent, { mode: 0o700 });
  const keyFile = join(adjacent, 'journal.hmac');
  await f.write(keyFile, Buffer.alloc(32));
  f.commission.custody.keyFile = f.doctor.custody.keyFile = keyFile;
  await f.save();
  const before = await snapshot(f.root);
  const results = await preflight(f.args, url => {
    assert.equal(url.host, '127.0.0.1:5432');
    assert.equal(url.pathname, '/runtime');
    assert.equal(url.username, 'postgres');
    return probePostgres(url, () => ({
      connect: () => Promise.resolve({
        query: () => Promise.resolve({
          rows: [{ version: 170006, vector_available: true, temporal_public_access: [false, false] }], rowCount: 1,
        }),
        release() {},
      }),
      end: () => Promise.resolve(),
    }));
  });
  assert.ok(results.every(result => result.status === 'PASS'));
  assert.equal(statusOf(results, 'postgres'), 'PASS');
  assert.deepEqual(await snapshot(f.root), before);
});

void test('public keys require three distinct Ed25519 SPKIs across both configs', async t => {
  const f = await fixture(t);
  f.asRuntime();
  const paths = [
    f.commission.identities.owner.publicKeyFile,
    f.commission.identities.worker.publicKeyFile,
    f.commission.dispatch.attempt.workerProofPublicKey,
  ] as const;
  for (const [left, right, name] of [[0, 1, 'owner_worker_keys'], [0, 2, 'owner_issuer_keys'], [1, 2, 'worker_issuer_keys']] as const) {
    const original = await fs.readFile(paths[right]);
    await f.write(paths[right], await fs.readFile(paths[left]));
    assert.equal(statusOf(await preflight(f.args, noProbe), name), 'FAIL');
    await f.write(paths[right], original);
  }
  const mismatch = join(f.root, 'other-worker.pub');
  await f.write(mismatch, ownerPem());
  const saved = f.doctor.identities.worker.publicKeyFile;
  f.doctor.identities.worker.publicKeyFile = mismatch;
  await f.save();
  assert.equal(statusOf(await preflight(f.args, noProbe), 'public_keys'), 'FAIL');
  f.doctor.identities.worker.publicKeyFile = saved;
  await f.save();
  const wrongType = generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'pem' });
  for (const input of [sentinel, wrongType]) {
    await f.write(paths[0], input);
    assert.equal(statusOf(await preflight(f.args, noProbe), 'public_keys'), 'FAIL');
  }
});

void test('Temporal endpoints and deployment pairing are checked offline', async t => {
  const f = await fixture(t);
  f.asRuntime();
  for (const change of [{ frontendAddress: 'temporal:7233' }, { frontendAddress: 'localhost:65536' },
    { probeDbHost: 'pg' }, { probeDbPort: 0 }, { serverDbHost: 'pg:5432' }, { serverDbPort: 65536 }]) {
    const original = f.doctor.temporal;
    f.doctor.temporal = { ...original, ...change };
    await f.save();
    assert.equal(statusOf(await preflight(f.args, noProbe), 'temporal'), 'FAIL');
    f.doctor.temporal = original;
  }
  const probePort = f.doctor.temporal.probeDbPort;
  f.commission.temporal.probeDbPort = f.doctor.temporal.probeDbPort = 55432;
  await f.save();
  assert.equal(statusOf(await preflight(f.args, noProbe), 'runtime_dsn'), 'FAIL');
  f.commission.temporal.probeDbPort = f.doctor.temporal.probeDbPort = probePort;
  f.doctor.environmentId = 'different-deployment';
  await f.save();
  assert.equal(statusOf(await preflight(f.args, noProbe), 'deployment'), 'FAIL');
});

void test('PostgreSQL evidence uses SELECT only, classifies results and closes on success or failure', async () => {
  for (const [version, vector, access, status, reason] of [
    [170006, true, [false, false], 'PASS', 'pg17_vector_available'],
    [160013, true, [false, false], 'FAIL', 'requires_pg17'],
    [170000, false, [false, false], 'FAIL', 'vector_unavailable'],
    [170006, true, [false, true], 'FAIL', 'temporal_public_access'],
    [170006, true, [false], 'BLOCKED', 'temporal_databases_unavailable'],
    [170006, true, null, 'BLOCKED', 'evidence_unavailable'],
    [null, null, null, 'BLOCKED', 'evidence_unavailable'],
  ] as const) {
    let released = false;
    let closed = false;
    const calls: string[] = [];
    const query: Sql['query'] = statement => {
      calls.push(statement);
      return Promise.resolve({ rows: [{ version, vector_available: vector, temporal_public_access: access }], rowCount: 1 });
    };
    const result = await probePostgres(new URL(dsn('postgres')), () => ({
      connect: () => Promise.resolve({ query, release() { released = true; } }),
      end() { closed = true; return Promise.resolve(); },
    }));
    assert.deepEqual(result, { status, name: 'postgres', reason });
    assert.equal(calls.length, 1);
    assert.match(calls[0]!, /^SELECT\s+current_setting\('server_version_num'\).*pg_catalog\.pg_available_extensions/su);
    assert.match(calls[0]!, /acl\.grantee = 0 AND acl\.privilege_type IN \('CONNECT', 'TEMPORARY'\)/u);
    assert.ok(released && closed);
  }
  let closed = false;
  const result = await probePostgres(new URL(dsn('postgres')), () => ({
    connect: () => Promise.reject(new Error(sentinel)), end() { closed = true; return Promise.resolve(); },
  }));
  assert.deepEqual(result, { status: 'BLOCKED', name: 'postgres', reason: 'evidence_unavailable' });
  assert.ok(closed);
});
