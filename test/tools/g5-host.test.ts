import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';

const hostScript = 'deploy/g5/host/g5-host.sh';
const network = 'g5rt-pg';
const pgdataVolume = 'g5rt-pgdata';
const pgSecretVolume = 'g5rt-pgsecret';
const configVolume = 'g5rt-temporal-config';
const pgLogin = 'g5_bootstrap';

function fixture(t: TestContext) {
  // Emulate the fixed runtime home and socket in the copy. Sandboxed tests cannot bind Unix sockets.
  const root = mkdtempSync(join(process.platform === 'darwin' ? '/private/tmp' : tmpdir(), 'g5-host-'));
  const home = join(root, 'runtime');
  const outside = join(root, 'gogo-exec');
  const repo = join(home, 'release');
  const runtime = join(home, 'g5');
  const instance = join(home, '.colima/_lima/colima-g5rt');
  const vmDisk = join(dirname(instance), '_disks/colima-g5rt');
  const bootstrap = join(runtime, 'bootstrap');
  const secrets = join(runtime, 'secrets');
  const temporal = join(runtime, 'temporal');
  const config = join(temporal, 'production.yaml');
  const dynamic = join(temporal, 'production-dynamic.yaml');
  const commission = join(runtime, 'commission.json');
  const witness = join(runtime, 'witness.json');
  const socketDir = join(home, '.colima/g5rt');
  for (const path of [instance, vmDisk, bootstrap, secrets, temporal, outside, socketDir, join(repo, 'deploy/g5/host'),
    join(repo, 'deploy/g5/temporal'), join(repo, 'src/temporal'), join(repo, 'node_modules/@temporalio/client')]) {
    mkdirSync(path, { recursive: true, mode: 0o700 });
  }
  writeFileSync(join(vmDisk, 'datadisk'), '');
  symlinkSync(instance, join(vmDisk, 'in_use_by'), 'dir');

  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(join(socketDir, 'docker.sock'), '');
  const script = join(repo, hostScript);
  const source = readFileSync(hostScript, 'utf8');
  assert.match(source, /\[ -S "\$socket" \]/u);
  assert.match(source, /\[ -t 2 \]/u);
  // Shell functions work on a noexec temp mount and require no writes to the release checkout.
  const shims = ['docker', 'colima', 'id', 'stat', 'psql'].map(command =>
    command + '() { "$FIXTURE_NODE" "$FIXTURE_DRIVER" ' + command + ' "$@"; }');
  writeFileSync(script, source.replace('#!/bin/sh', ['#!/bin/sh', ...shims].join('\n')).replaceAll('/Users/gogo-runtime', home)
    .replace('[ -S "$socket" ]', '[ -f "$socket" ]')
    .replace('[ -t 2 ]', '[ -f "$FIXTURE_STATE/events" ]'));
  for (const path of ['package.json', 'deploy/g5/temporal/schema-tools.Dockerfile', 'deploy/g5/temporal-schema.sh',
    'src/temporal/topology.ts']) {
    copyFileSync(path, join(repo, path));
  }
  for (const module of ['tsx', 'yaml']) {
    symlinkSync(resolve('node_modules', module), join(repo, 'node_modules', module));
  }
  const sdk = join(repo, 'node_modules/@temporalio/client');
  writeFileSync(join(sdk, 'package.json'), '{"type":"module","main":"index.js"}');
  writeFileSync(join(sdk, 'index.js'), `
import assert from 'node:assert/strict';
import { appendFileSync } from 'node:fs';
const log = (event, value = '') => appendFileSync(process.env.FIXTURE_STATE + '/events', JSON.stringify([event, value]) + '\\n');
export const Connection = { lazy(options) {
  assert.equal(options.address, '127.0.0.1:7233');
  let checks = 0;
  let expired = false;
  const now = performance.now.bind(performance);
  Object.defineProperty(globalThis, 'performance', { value: { now: () => now() + (expired ? 60_000 : 0) } });
  return {
    withDeadline(deadline, check) {
      assert.ok(deadline > Date.now() && deadline <= Date.now() + 1_000);
      return check();
    },
    healthService: { async check(request) {
      log('health', request.service);
      checks += 1;
      expired = process.env.FIXTURE_HEALTH === 'timeout';
      if (process.env.FIXTURE_HEALTH === 'unavailable') {
        expired = true;
        throw new Error('connection unavailable');
      }
      return { status: !expired && checks > 1 ? 1 : 2 };
    } },
    async close() { log('health-close'); },
  };
} };
`);

  for (const store of ['temporal_persistence', 'temporal_visibility']) {
    writeFileSync(join(secrets, store + '.password'), 'fixture-secret', { mode: 0o600 });
  }
  writeFileSync(join(bootstrap, 'pg-superuser.password'), 'fixture-secret', { mode: 0o600 });
  const stagedPgSecret = join(root, 'pg-superuser.password');
  writeFileSync(stagedPgSecret, 'fixture-secret', { mode: 0o400 });
  for (const name of [pgdataVolume, pgSecretVolume]) writeFileSync(join(root, name + '.volume'), '');
  writeFileSync(join(root, 'pg-volume-state'), 'ready');
  writeFileSync(witness, '{}\n', { mode: 0o600 });
  const configure = (path: string) => writeFileSync(commission, JSON.stringify({
    temporal: { configFile: path }, custody: { witness },
  }), { mode: 0o600 });
  const yaml = (address = 'pg:5432') => `persistence:
  datastores:
    primary:
      sql: {connectAddr: "${address}", password: fixture-secret}
    visibility:
      sql: {connectAddr: "pg:5432", password: fixture-secret}
`;
  writeFileSync(config, yaml(), { mode: 0o600 });
  configure(config);

  const pg = {
    Image: 'sha256:pg-image', State: { Running: true },
    HostConfig: { NetworkMode: network, Privileged: false, PublishAllPorts: false,
      PortBindings: { '5432/tcp': [{ HostIp: '127.0.0.1', HostPort: '55432' }] } },
    Config: { User: '', Entrypoint: ['docker-entrypoint.sh'], Cmd: ['postgres'], Env: [
      'PGDATA=/var/lib/postgresql/data/pgdata', 'POSTGRES_USER=' + pgLogin, 'POSTGRES_DB=postgres',
      'POSTGRES_PASSWORD_FILE=/run/secrets/pg/pg-superuser.password',
      'POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust',
    ] },
    Mounts: [
      { Type: 'volume', Name: pgdataVolume, Source: '/vm/volumes/' + pgdataVolume, Destination: '/var/lib/postgresql/data', RW: true },
      { Type: 'volume', Name: pgSecretVolume, Source: '/vm/volumes/' + pgSecretVolume, Destination: '/run/secrets/pg', RW: false },
    ],
    NetworkSettings: { Networks: { [network]: {} }, Ports: { '5432/tcp': [{ HostIp: '127.0.0.1', HostPort: '55432' }] } },
  };
  const savePg = () => writeFileSync(join(root, 'pg.json'), JSON.stringify([pg]));
  savePg();
  const eventFile = join(root, 'events');
  function run(operation: 'prepare' | 'start-temporal', env: NodeJS.ProcessEnv = {}) {
    writeFileSync(eventFile, '');
    const result = spawnSync('/bin/sh', [script, operation], {
        encoding: 'utf8', timeout: 15_000,
        env: { PATH: process.env.PATH, HOME: home, FIXTURE_STATE: root, FIXTURE_NODE: process.execPath,
          FIXTURE_DRIVER: resolve('test/tools/g5-host-fixture.ts'), PG_NETWORK: network,
          G5_PG_BOOTSTRAP_DIR: bootstrap, G5_PG_PORT: '55432', G5_BOOTSTRAP_LOGIN: pgLogin,
          G5_RUNTIME_DB: 'g5_runtime', TEMPORAL_SECRETS_DIR: secrets, COMMISSION_CONFIG: commission, ...env },
      });
    assert.ifError(result.error);
    const events = readFileSync(eventFile, 'utf8').trim().split('\n').filter(Boolean)
      .map(line => JSON.parse(line) as [string, string | string[]]);
    const docker = events.flatMap(([kind, args]) => kind === 'docker' && Array.isArray(args) ? [args.slice(2)] : []);
    assert.ok(docker.every(args => !args.some(arg => arg.includes('type=bind') || arg.includes('fixture-secret'))));
    const output = result.stdout + result.stderr;
    assert.doesNotMatch(output, /fixture-secret/u);
    return { status: result.status, output, events, docker };
  }
  return { run, root, pg, savePg, instance, vmDisk, bootstrap, secrets, outside, config, configure, dynamic, yaml, stagedPgSecret };
}

void test('prepare refuses custody escapes and rejects drift before sending any credential', t => {
  const f = fixture(t);
  const link = join(f.root, 'runtime/g5/escape');
  symlinkSync(f.outside, link);
  const outside = f.run('prepare', { TEMPORAL_SECRETS_DIR: link });
  assert.equal(outside.status, 1, outside.output);
  assert.match(outside.output, /below the approved runtime root/u);

  rmSync(join(f.root, 'pg.json'));
  writeFileSync(join(f.root, 'pg-volume-state'), 'empty');
  const bootstrap = f.run('prepare', { G5_PG_BOOTSTRAP_DIR: link });
  assert.equal(bootstrap.status, 1, bootstrap.output);
  assert.match(bootstrap.output, /below the approved runtime root/u);
  assert.equal(bootstrap.docker.some(args => args.includes('-i')), false);

  f.savePg();
  const localBind = f.run('prepare', { FIXTURE_VOLUME_BIND: pgdataVolume });
  assert.equal(localBind.status, 1, localBind.output);
  assert.match(localBind.output, /invalid or missing VM volume g5rt-pgdata/u);
  assert.equal(localBind.docker.some(([verb]) => verb === 'run' || verb === 'start'), false);
});

void test('prepare creates native PG volumes and streams the bootstrap password only on empty PGDATA', t => {
  const f = fixture(t);
  rmSync(join(f.root, 'pg.json'));
  for (const name of [pgdataVolume, pgSecretVolume]) rmSync(join(f.root, name + '.volume'));
  writeFileSync(join(f.root, 'pg-volume-state'), 'empty');
  const result = f.run('prepare');
  assert.equal(result.status, 0, result.output);
  assert.deepEqual(result.events.filter(([kind]) => kind === 'stage').map(([, name]) => name), [
    'pg-superuser.password', 'temporal-schema.sh', 'temporal_persistence.password', 'temporal_visibility.password',
  ]);
  const stage = result.docker.find(args => args.includes('pg-superuser.password') && args[0] === 'run')!;
  assert.deepEqual(stage.slice(-3), ['pg-superuser.password', '999:999', '0400']);
  assert.ok(result.docker.some(([verb, subcommand, , , name]) => verb === 'volume' && subcommand === 'create' && name === pgdataVolume));
  assert.ok(result.docker.some(([verb, name]) => verb === 'start' && name === 'pg'));
});

void test('prepare emits owner and ACL checks and revokes PUBLIC inside the recovery transaction', t => {
  const f = fixture(t);
  const result = f.run('prepare');
  assert.equal(result.status, 0, result.output);
  const sql = result.events.flatMap(([kind, statement]) => kind === 'sql' ? [String(statement)] : []);
  assert.match(sql[0]!, /pg_get_userbyid\(datdba\) <> datname\s+OR \(NOT datallowconn AND datacl IS NOT NULL\)/u);
  const stores = sql.filter(statement => statement.includes('CREATE DATABASE :"store"'));
  assert.equal(stores.length, 2);
  for (const statement of stores) {
    assert.match(statement, /CREATE DATABASE :"store" OWNER :"store" ALLOW_CONNECTIONS false;\s+\\endif/u);
    assert.match(statement, /BEGIN;\s+SELECT NOT datallowconn AS closed,\s+pg_get_userbyid\(datdba\) = :'store' AND \(datallowconn OR datacl IS NULL\)/u);
    assert.match(statement, /\\if :valid\s+\\else\s+\\echo[^\n]+\s+SELECT 1\/0;\s+\\endif\s+\\if :closed\s+REVOKE CONNECT, TEMPORARY ON DATABASE :"store" FROM PUBLIC;\s+ALTER DATABASE :"store" ALLOW_CONNECTIONS true;\s+\\endif\s+COMMIT;/u);
  }
  assert.ok(result.output.split('\n').includes('HOST_PGDATA=' + f.vmDisk));
  assert.equal(result.docker.some(([verb, subcommand, ...args]) => ['create', 'start'].includes(verb!) ||
    (verb === 'volume' && subcommand === 'create' && args.some(arg => [pgdataVolume, pgSecretVolume].includes(arg)))), false);
  assert.equal(result.events.some(([kind, name]) => kind === 'stage' && name === 'pg-superuser.password'), false);
  assert.ok(result.docker.some(([verb, subcommand, name]) => verb === 'volume' && subcommand === 'rm' && name === 'schema-volume'));
});

void test('host kit rejects a missing or mismatched data disk attachment and loose parent permissions', t => {
  const f = fixture(t);
  const marker = join(f.vmDisk, 'in_use_by');
  const image = join(f.vmDisk, 'datadisk');
  function rejected(operation: 'prepare' | 'start-temporal', reason: RegExp) {
    const result = f.run(operation);
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, reason);
    assert.doesNotMatch(result.output, /^HOST_PGDATA=/mu);
    assert.equal(result.events.some(([kind]) => ['psql', 'stage'].includes(kind)), false);
  }
  rmSync(marker);
  rejected('prepare', /cannot verify the data disk attached to the g5rt instance/u);
  symlinkSync(f.outside, marker, 'dir');
  rejected('start-temporal', /cannot verify the data disk attached to the g5rt instance/u);
  rmSync(marker);
  symlinkSync(f.instance, marker, 'dir');
  rmSync(image);
  rejected('prepare', /cannot verify the data disk attached to the g5rt instance/u);
  writeFileSync(image, '');
  chmodSync(dirname(f.vmDisk), 0o755);
  rejected('prepare', /Colima disk directories must be owned by gogo-runtime with mode 0700/u);
});

void test('prepare requires SCRAM on every loopback PostgreSQL client call', t => {
  const result = fixture(t).run('prepare', { PGREQUIREAUTH: 'password' });
  assert.equal(result.status, 0, result.output);
  const calls = result.events.flatMap(([kind, args]) => kind === 'psql' && Array.isArray(args) ? [args] : []);
  assert.deepEqual(calls.map(args => args[args.indexOf('-U') + 1]), [
    pgLogin, pgLogin, pgLogin, pgLogin, 'temporal_persistence_probe', pgLogin, 'temporal_visibility_probe',
  ]);
  for (const [requireAuth, ...args] of calls) {
    assert.equal(requireAuth, 'scram-sha-256');
    assert.equal(args[args.indexOf('-h') + 1], '127.0.0.1');
    assert.match(args[args.indexOf('-d') + 1]!, /^require_auth=scram-sha-256 dbname=\w+$/u);
  }
  const readiness = result.docker.find(args => args.includes('pg_isready'));
  assert.deepEqual(readiness?.slice(0, 5), ['exec', '-e', 'PGREQUIREAUTH=scram-sha-256', 'pg', 'pg_isready']);
});

void test('prepare rejects an old PostgreSQL client before any password connection', t => {
  const result = fixture(t).run('prepare', { FIXTURE_PSQL_VERSION: '15.12' });
  assert.equal(result.status, 1, result.output);
  assert.match(result.output, /libpq 16 or later/u);
  assert.equal(result.events.some(([kind]) => kind === 'psql'), false);
});

void test('prepare rejects invalid bootstrap password metadata on initialized PGDATA before using PG', t => {
  const f = fixture(t);
  // A stopped PG must stay stopped, and no administrative SQL or secret staging may run.
  f.pg.State.Running = false;
  f.savePg();
  chmodSync(f.stagedPgSecret, 0o644);
  const assertRefusal = (env?: NodeJS.ProcessEnv) => {
    const result = f.run('prepare', env);
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /invalid PG bootstrap password custody in VM volume/u);
    assert.equal(result.docker.some(([verb, ...args]) => verb === 'start' || verb === 'exec' || args.includes('-i')), false);
    assert.equal(result.events.some(([kind]) => kind === 'sql'), false);
  };

  assertRefusal();
  chmodSync(f.stagedPgSecret, 0o400);
  assertRefusal({ FIXTURE_PG_SECRET_OWNER: '998:999' });
  assertRefusal({ FIXTURE_PG_SECRET_OWNER: '999:998' });
  rmSync(f.stagedPgSecret);
  assertRefusal();
  const target = join(f.root, 'regular-password');
  writeFileSync(target, 'fixture-secret', { mode: 0o400 });
  symlinkSync(target, f.stagedPgSecret);
  assertRefusal();
  rmSync(f.stagedPgSecret);
  mkdirSync(f.stagedPgSecret, { mode: 0o400 });
  assertRefusal();
});

void test('start-temporal rejects running and stopped config volume consumers before streaming any config', t => {
  const f = fixture(t);
  writeFileSync(join(f.root, configVolume + '.volume'), '');
  const consumer = join(f.root, 'other.json');
  const configSource = '/vm/volumes/' + configVolume;
  for (const [Running, mount] of [
    [true, { Type: 'volume', Name: configVolume }],
    [false, { Type: 'volume', Name: configVolume }],
    [true, { Type: 'bind', Source: configSource }],
    [false, { Type: 'bind', Source: '/vm/volumes' }],
    [false, { Type: 'bind', Source: configSource + '/production.yaml' }],
  ] as const) {
    writeFileSync(consumer, JSON.stringify([{ State: { Running }, Mounts: [mount] }]));
    const result = f.run('start-temporal');
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /Temporal config volume is mounted by another container/u);
    assert.equal(result.docker.some(([verb]) => ['run', 'create', 'start'].includes(verb!)), false);
    assert.equal(existsSync(f.dynamic), false);
  }

  for (const [env, error] of [
    [{ FIXTURE_CONTAINER_LIST_FAIL: '1' }, /list containers for Temporal config volume/u],
    [{ FIXTURE_MOUNT_INSPECT_FAIL: 'other' }, /inspect container mounts for Temporal config volume/u],
  ] as const) {
    const result = f.run('start-temporal', env);
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, error);
    assert.equal(result.docker.some(([verb]) => ['run', 'create', 'start'].includes(verb!)), false);
  }
});

void test('start-temporal rejects PG image, PGDATA and configured or live port drift before mounting credentials', t => {
  const f = fixture(t);
  const mutate = [
    () => { f.pg.Image = 'sha256:replacement'; },
    () => { f.pg.Mounts[0]!.Source = f.outside; },
    () => { f.pg.Mounts[0]!.Name = 'other-volume'; },
    () => { f.pg.Config.User = '505'; },
    () => { f.pg.Config.Env.push('PGDATA=/other'); },
    () => { f.pg.HostConfig.PortBindings['5432/tcp'][0]!.HostIp = '0.0.0.0'; },
    () => { f.pg.NetworkSettings.Ports['5432/tcp'][0]!.HostPort = '55433'; },
  ];
  const original = JSON.stringify(f.pg);
  for (const change of mutate) {
    Object.assign(f.pg, JSON.parse(original) as typeof f.pg);
    change();
    f.savePg();
    const result = f.run('start-temporal');
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /pg image, network, port, mounts/u);
    assert.equal(result.docker.some(([verb]) => ['run', 'create', 'start'].includes(verb!)), false);
    assert.equal(existsSync(f.dynamic), false);
  }
});

void test('start-temporal rejects out-of-root config and an unexpected rendered datastore endpoint', t => {
  const f = fixture(t);
  const path = join(f.outside, 'production.yaml');
  copyFileSync(f.config, path);
  f.configure(path);
  const outside = f.run('start-temporal');
  assert.equal(outside.status, 1, outside.output);
  assert.match(outside.output, /below the approved runtime root/u);
  assert.equal(existsSync(join(f.outside, 'production-dynamic.yaml')), false);

  f.configure(f.config);
  writeFileSync(f.config, f.yaml('other:5432'));
  const endpoint = f.run('start-temporal');
  assert.equal(endpoint.status, 1, endpoint.output);
  assert.match(endpoint.output, /must target the private pg:5432/u);
  assert.equal(existsSync(f.dynamic), false);
});

void test('start-temporal checks readability with the server identity and rechecks PG before starting', t => {
  const f = fixture(t);
  const unreadable = f.run('start-temporal', { FIXTURE_CONFIG_UNREADABLE: '1' });
  assert.equal(unreadable.status, 1, unreadable.output);
  assert.match(unreadable.output, /UID cannot read the configs/u);
  assert.equal(unreadable.docker.some(([verb]) => verb === 'create' || verb === 'start'), false);

  const swapped = f.run('start-temporal', { FIXTURE_SWAP_PG: '1' });
  assert.equal(swapped.status, 1, swapped.output);
  assert.match(swapped.output, /pg image, network, port, mounts/u);
  const creation = swapped.docker.find(([verb]) => verb === 'create')!;
  assert.equal(creation[creation.indexOf('--user') + 1], '505:20');
  assert.equal(swapped.docker.some(([verb]) => verb === 'start'), false);

  f.savePg();
  const container = join(f.root, 'g5-temporal.json');
  const inspect = JSON.parse(readFileSync(container, 'utf8')) as [{ Config: { User: string; Env: string[] } }];
  inspect[0].Config.User = '1000';
  writeFileSync(container, JSON.stringify(inspect));
  const wrongUser = f.run('start-temporal');
  assert.equal(wrongUser.status, 1, wrongUser.output);
  assert.match(wrongUser.output, /g5-temporal image, network, port, mounts, user/u);
  assert.equal(wrongUser.docker.some(([verb]) => verb === 'start'), false);

  inspect[0].Config.User = '505:20';
  inspect[0].Config.Env = ['PATH=/usr/local/bin:/usr/bin:/bin'];
  writeFileSync(container, JSON.stringify(inspect));
  const oldContainer = f.run('start-temporal');
  assert.equal(oldContainer.status, 1, oldContainer.output);
  assert.match(oldContainer.output, /USER=temporal.*remove g5-temporal and re-run/u);
  assert.equal(oldContainer.docker.some(([verb]) => ['run', 'create', 'start', 'rm'].includes(verb!)), false);
  assert.equal(creation[creation.indexOf('--env') + 1], 'USER=temporal');
});

void test('start-temporal waits for SERVING and fails on bounded health timeouts', t => {
  const f = fixture(t);
  const health = ['health', 'temporal.api.workflowservice.v1.WorkflowService'];
  const close = ['health-close', ''];
  for (const scenario of ['timeout', 'unavailable']) {
    const result = f.run('start-temporal', { FIXTURE_HEALTH: scenario });
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /did not reach SERVING at 127\.0\.0\.1:7233 within 60s/u);
    assert.doesNotMatch(result.output, /frontend SERVING/u);
    assert.deepEqual(result.events.filter(([name]) => name.startsWith('health')), [health, close]);
  }

  const result = f.run('start-temporal');
  assert.equal(result.status, 0, result.output);
  assert.match(result.output, /frontend SERVING at 127\.0\.0\.1:7233/u);
  assert.equal(result.events.some(([kind]) => kind === 'stage'), false);
  assert.equal(result.docker.some(([verb]) => ['create', 'start'].includes(verb!)), false);
  writeFileSync(f.config, f.yaml() + '# changed\n');
  const drift = f.run('start-temporal');
  assert.equal(drift.status, 1, drift.output);
  assert.match(drift.output, /staged config differs/u);
  assert.equal(drift.events.some(([kind]) => kind === 'stage' || kind === 'health'), false);
  assert.equal(drift.docker.some(([verb]) => verb === 'start' || verb === 'create'), false);
  assert.deepEqual(result.events.filter(([name]) => name.startsWith('health')), [health, health, close]);
});
