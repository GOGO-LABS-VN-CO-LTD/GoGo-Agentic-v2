import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';

const hostScript = 'deploy/g5/host/g5-host.sh';
const network = 'g5-private';
const pgInit = [
  'if [ ! -s "$PGDATA/PG_VERSION" ]; then',
  '  export POSTGRES_PASSWORD_FILE=/run/g5-bootstrap/password',
  'fi',
  'exec docker-entrypoint.sh postgres',
].join('\n');

function fixture(t: TestContext) {
  // Emulate the fixed runtime home and socket in the copy. Sandboxed tests cannot bind Unix sockets.
  const root = mkdtempSync(join(process.platform === 'darwin' ? '/private/tmp' : tmpdir(), 'g5-host-'));
  const home = join(root, 'runtime');
  const outside = join(root, 'gogo-exec');
  const repo = join(home, 'release');
  const runtime = join(home, 'g5');
  const pgdata = join(runtime, 'pgdata');
  const bootstrap = join(runtime, 'bootstrap');
  const secrets = join(runtime, 'secrets');
  const temporal = join(runtime, 'temporal');
  const config = join(temporal, 'production.yaml');
  const dynamic = join(temporal, 'production-dynamic.yaml');
  const commission = join(runtime, 'commission.json');
  const witness = join(runtime, 'witness.json');
  const socketDir = join(home, '.colima/g5rt');
  for (const path of [pgdata, bootstrap, secrets, temporal, outside, socketDir, join(repo, 'deploy/g5/host'),
    join(repo, 'deploy/g5/temporal'), join(repo, 'src/temporal'), join(repo, 'node_modules/@temporalio/client')]) {
    mkdirSync(path, { recursive: true });
  }

  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(join(socketDir, 'docker.sock'), '');
  const script = join(repo, hostScript);
  const source = readFileSync(hostScript, 'utf8');
  assert.match(source, /\[ -S "\$socket" \]/u);
  assert.match(source, /\[ -t 2 \]/u);
  // Shell functions work on a noexec temp mount and require no writes to the release checkout.
  const shims = ['docker', 'colima', 'id', 'stat', 'mktemp', 'psql'].map(command =>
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

  writeFileSync(join(pgdata, 'PG_VERSION'), '17\n');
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
    Config: { Entrypoint: ['sh'], Cmd: ['-ec', pgInit], Env: ['PGDATA=/var/lib/postgresql/data', 'POSTGRES_USER=bootstrap'] },
    Mounts: [
      { Type: 'bind', Source: pgdata, Destination: '/var/lib/postgresql/data', RW: true },
      { Type: 'bind', Source: bootstrap, Destination: '/run/g5-bootstrap', RW: false },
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
          FIXTURE_DRIVER: resolve('test/tools/g5-host-fixture.ts'), PG_NETWORK: network, G5_PGDATA: pgdata,
          G5_PG_BOOTSTRAP_DIR: bootstrap, G5_PG_PORT: '55432', G5_BOOTSTRAP_LOGIN: 'bootstrap',
          G5_RUNTIME_DB: 'runtime', TEMPORAL_SECRETS_DIR: secrets, COMMISSION_CONFIG: commission, ...env },
      });
    assert.ifError(result.error);
    const events = readFileSync(eventFile, 'utf8').trim().split('\n').filter(Boolean)
      .map(line => JSON.parse(line) as [string, string | string[]]);
    const docker = events.flatMap(([kind, args]) => kind === 'docker' && Array.isArray(args) ? [args.slice(2)] : []);
    const output = result.stdout + result.stderr;
    assert.doesNotMatch(output, /fixture-secret/u);
    return { status: result.status, output, events, docker };
  }
  return { run, root, pg, savePg, pgdata, outside, config, configure, dynamic, yaml };
}

void test('prepare refuses physical bind escapes before writing a PGDATA marker', t => {
  const f = fixture(t);
  const link = join(f.pgdata, 'escape');
  symlinkSync(f.outside, link);
  writeFileSync(join(f.outside, 'PG_VERSION'), '17\n');
  for (const env of [
    { G5_PGDATA: f.outside }, { G5_PGDATA: link }, { G5_PG_BOOTSTRAP_DIR: link }, { TEMPORAL_SECRETS_DIR: link },
  ]) {
    f.pg.Mounts[0]!.Source = env.G5_PGDATA ? f.outside : f.pgdata;
    if (env.G5_PG_BOOTSTRAP_DIR) f.pg.Mounts[1]!.Source = f.outside;
    f.savePg();
    const result = f.run('prepare', env);
    assert.equal(result.events.some(([name]) => name === 'marker'), false, 'marker written before mount validation');
    assert.equal(result.status, 1, result.output);
    assert.match(result.output, /below the approved runtime root/u);
  }

  const vmEscape = f.run('prepare', { FIXTURE_VM_REDIRECT: f.pgdata });
  assert.equal(vmEscape.status, 1, vmEscape.output);
  assert.match(vmEscape.output, /does not resolve to the approved path in Colima/u);
  assert.equal(vmEscape.events.some(([name]) => name === 'marker'), false);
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
  assert.ok(result.output.includes('HOST_PGDATA=' + f.pgdata));
});

void test('start-temporal rejects PG image, PGDATA and configured or live port drift before mounting credentials', t => {
  const f = fixture(t);
  const mutate = [
    () => { f.pg.Image = 'sha256:replacement'; },
    () => { f.pg.Mounts[0]!.Source = f.outside; },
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
  const inspect = JSON.parse(readFileSync(container, 'utf8')) as [{ Config: { User: string } }];
  inspect[0].Config.User = '1000';
  writeFileSync(container, JSON.stringify(inspect));
  const wrongUser = f.run('start-temporal');
  assert.equal(wrongUser.status, 1, wrongUser.output);
  assert.match(wrongUser.output, /g5-temporal image, network, port, mounts, user/u);
  assert.equal(wrongUser.docker.some(([verb]) => verb === 'start'), false);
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
  assert.deepEqual(result.events.filter(([name]) => name.startsWith('health')), [health, health, close]);
});
