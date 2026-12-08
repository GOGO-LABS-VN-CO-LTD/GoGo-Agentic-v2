import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, existsSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [command, ...args] = process.argv.slice(2);
const root = process.env.FIXTURE_STATE!;
const network = process.env.PG_NETWORK!;
const state = (name: string) => join(root, name);
const log = (event: string, data: readonly string[] | string) =>
  appendFileSync(state('events'), JSON.stringify([event, data]) + '\n');
type Inspect = [{ Image: string; State: { Running: boolean }; Mounts: { Name: string }[] }];
const containerId = (name: string) => 'id-' + name;

function runVolumeCheck(script: string, value: string, input?: Buffer) {
  // Run the host kit's shell program against the fixture files. Only the VM
  // identity, GNU stat metadata and volume paths are emulated.
  const shims = ['id', 'stat'].map(verb => verb + '() { "$FIXTURE_NODE" "$FIXTURE_DRIVER" ' + verb + ' "$@"; }');
  const result = spawnSync('/bin/sh', ['-ec', [...shims, script].join('\n'), '--', value], { input, encoding: 'utf8' });
  assert.ifError(result.error);
  process.exitCode = result.status ?? 1;
}

function docker() {
  log('docker', args);
  if (args[0] === 'context') {
    console.log('unix://' + process.env.HOME + '/.colima/g5rt/docker.sock');
    return;
  }

  assert.deepEqual(args.slice(0, 2), ['--context', 'colima-g5rt']);
  const [verb, subcommand] = args.slice(2);
  const last = args.at(-1)!;
  const option = (key: string) => args[args.indexOf(key) + 1];
  switch (verb) {
    case 'info':
      console.log('linux');
      return;
    case 'image':
      assert.equal(subcommand, 'inspect');
      if (option('--format') === '{{.Config.User}}') {
        assert.equal(last, 'sha256:pg-image');
        console.log('');
        return;
      }
      assert.ok(last === 'g5-temporal-schema' || /@sha256:[a-f0-9]{64}$/u.test(last));
      console.log(last.startsWith('pgvector/') ? 'sha256:pg-image' : 'sha256:temporal-image');
      return;
    case 'network':
      assert.equal(subcommand, 'inspect');
      assert.equal(last, network);
      console.log(JSON.stringify([{ Name: network, Driver: 'bridge', Scope: 'local', Internal: false,
        Options: {}, Containers: { pg: { Name: 'pg' } } }]));
      return;
    case 'container': {
      if (subcommand === 'ls') {
        assert.ok(args.includes('--quiet') && args.includes('--no-trunc'));
        if (process.env.FIXTURE_CONTAINER_LIST_FAIL) process.exit(1);
        for (const entry of readdirSync(root).filter(name => name.endsWith('.json'))) {
          const [container] = JSON.parse(readFileSync(state(entry), 'utf8')) as Inspect;
          if (args.includes('--all') || container.State.Running) console.log(containerId(entry.slice(0, -5)));
        }
        return;
      }
      assert.equal(subcommand, 'inspect');
      const container = last.replace(/^id-/u, '');
      const name = state(container + '.json');
      if (!existsSync(name)) process.exit(1);
      const data = readFileSync(name, 'utf8');
      switch (args.includes('--format') ? option('--format') : undefined) {
        case '{{.State.Running}}':
          console.log(String((JSON.parse(data) as Inspect)[0].State.Running));
          break;
        case '{{.Id}}':
          console.log(containerId(container));
          break;
        case '{{json .Mounts}}':
          if (process.env.FIXTURE_MOUNT_INSPECT_FAIL === container) process.exit(1);
          console.log(JSON.stringify((JSON.parse(data) as Inspect)[0].Mounts));
          break;
        default:
          assert.ok(!args.includes('--format'));
          console.log(data);
      }
      return;
    }
    case 'volume': {
      if (subcommand === 'create') {
        const name = last === 'local' ? 'schema-volume' : last;
        writeFileSync(state(name + '.volume'), '');
        console.log(name);
        return;
      }
      if (subcommand === 'rm') {
        assert.equal(last, 'schema-volume');
        rmSync(state(last + '.volume'));
        return;
      }
      assert.equal(subcommand, 'inspect');
      if (!existsSync(state(last + '.volume'))) process.exit(1);
      console.log(JSON.stringify([{ Name: last, Driver: 'local', Scope: 'local', Mountpoint: '/vm/volumes/' + last,
        Options: process.env.FIXTURE_VOLUME_BIND === last ? { type: 'none', o: 'bind', device: '/host/path' } : null }]));
      return;
    }
    case 'create': {
      const name = option('--name');
      const postgres = name === 'pg';
      assert.ok(postgres || name === 'g5-temporal');
      const [host, published, target] = option('-p')!.split(':');
      const port = { [target + '/tcp']: [{ HostIp: host, HostPort: published }] };
      const mounts = args.flatMap((arg, i) => arg === '--mount' ? [args[i + 1]!] : []).map(item => {
        const [type, src, dst, ...options] = item.split(',');
        const volume = src?.slice(4);
        return { Type: type?.slice(5), Name: volume, Source: '/vm/volumes/' + volume,
          Destination: dst?.slice(4), RW: !options.includes('readonly') };
      });
      const image = postgres ? 'sha256:pg-image' : 'sha256:temporal-image';
      const env = args.slice(0, args.indexOf(image))
        .flatMap((arg, i) => arg === '-e' || arg === '--env' ? [args[i + 1]!] : []);
      const config = postgres ? { User: '', Entrypoint: ['docker-entrypoint.sh'], Cmd: ['postgres'], Env: env } : {
        User: option('--user'), Entrypoint: ['temporal-server'], Cmd: ['--root', '/etc/temporal', '--env', 'production', 'start'], Env: env,
      };
      if (postgres) assert.ok(args.includes('sha256:pg-image') && !args.includes('--user') && !args.includes('--entrypoint'));
      writeFileSync(state(name + '.json'), JSON.stringify([{
        Image: image, State: { Running: false },
        HostConfig: { NetworkMode: network, Privileged: false, PublishAllPorts: false, PortBindings: port },
        Config: config, Mounts: mounts, NetworkSettings: { Networks: { [network]: {} }, Ports: port },
      }]));
      if (process.env.FIXTURE_SWAP_PG) {
        const pg = JSON.parse(readFileSync(state('pg.json'), 'utf8')) as Inspect;
        pg[0].Image = 'sha256:replacement';
        writeFileSync(state('pg.json'), JSON.stringify(pg));
      }
      return;
    }
    case 'start': {
      assert.ok(last === 'pg' || last === 'g5-temporal');
      if (last === 'pg') writeFileSync(state('pg-volume-state'), 'ready');
      const file = state(last + '.json');
      const data = JSON.parse(readFileSync(file, 'utf8')) as Inspect;
      data[0].State.Running = true;
      writeFileSync(file, JSON.stringify(data));
      return;
    }
    case 'exec':
      if (args.includes('pg_isready')) return;
      assert.ok(args.includes('pg_controldata'));
      console.log('Database system identifier: 1234567890');
      return;
    case 'build':
      return;
    case 'run': {
      if (args.includes('/run/secrets/temporal')) {
        assert.equal(option('--network'), network);
        assert.equal(option('--user'), 'postgres');
        assert.match(option('--mount')!, /src=schema-volume,.*readonly/u);
        console.log('temporal_persistence=1.0\ntemporal_visibility=1.0');
        return;
      }
      assert.equal(option('--network'), 'none');
      if (args.some(arg => arg.includes('pgdata/PG_VERSION'))) {
        assert.match(option('--mount')!, /src=g5rt-pgdata,.*readonly/u);
        console.log(readFileSync(state('pg-volume-state'), 'utf8'));
        return;
      }
      if (option('--mount')?.includes('src=g5rt-pgsecret,dst=/run/secrets/pg,')) {
        assert.ok(!args.includes('-i') && args.includes('sha256:pg-image'));
        assert.equal(option('--user'), '0');
        assert.match(option('--mount')!, /dst=\/run\/secrets\/pg,readonly,volume-nocopy$/u);
        runVolumeCheck(args.at(-3)!, root);
        return;
      }
      assert.ok(args.includes('-i'));
      if (option('--user') === '0') {
        const [script, separator, name, owner, mode] = args.slice(-5);
        assert.ok(args.includes('sha256:pg-image'));
        assert.equal(separator, '--');
        assert.match(script!, /cat >"\$tmp"[\s\S]*chown "\$2" "\$tmp"[\s\S]*chmod "\$3" "\$tmp"/u);
        const payload = readFileSync(0);
        assert.ok(payload.length > 0);
        if (name?.startsWith('production')) {
          assert.equal(owner, '505:20');
          assert.equal(mode, '0600');
          rmSync(state(name), { force: true });
          writeFileSync(state(name), payload, { mode: process.env.FIXTURE_CONFIG_UNREADABLE ? 0o000 : 0o600 });
        } else {
          assert.equal(owner, '999:999');
          assert.equal(mode, '0400');
        }
        log('stage', name!);
        return;
      }
      assert.equal(option('--user'), '505:20');
      assert.ok(args.includes('sha256:temporal-image'));
      assert.match(option('--mount')!, /src=g5rt-temporal-config,.*readonly/u);
      const script = args.at(-3)!.replace('/etc/temporal/config/', '$FIXTURE_STATE/');
      runVolumeCheck(script, last, readFileSync(0));
      return;
    }
    default:
      assert.fail('Unexpected fake Docker call: ' + args.join(' '));
  }
}

switch (command) {
  case 'docker':
    docker();
    break;
  case 'id':
    console.log(args[0] === '-un' ? 'gogo-runtime' : args[0] === '-g' ? '20' : '505');
    break;
  case 'stat':
    {
      const mode = (statSync(args.at(-1)!).mode & 0o7777).toString(8);
      if (args[0] === '-c' && args[1] === '%u:%g:%a') {
        console.log((process.env.FIXTURE_PG_SECRET_OWNER ?? '999:999') + ':' + mode);
      } else {
        assert.ok((args[0] === '-c' && args[1] === '%u:%a') || (args[0] === '-f' && args[1] === '%u:%Lp'));
        console.log('505:' + mode);
      }
    }
    break;
  case 'colima':
    assert.deepEqual(args, ['status', '--profile', 'g5rt']);
    break;
  case 'psql':
    if (args[0] === '--version') {
      console.log(`psql (PostgreSQL) ${process.env.FIXTURE_PSQL_VERSION ?? '16.0'}`);
      break;
    }
    log('psql', [process.env.PGREQUIREAUTH ?? '', ...args]);
    if (args.includes('-c')) {
      console.log('1.0');
    } else {
      log('sql', readFileSync(0, 'utf8'));
    }
    break;
  default:
    assert.fail('Unexpected fixture command: ' + command);
}
