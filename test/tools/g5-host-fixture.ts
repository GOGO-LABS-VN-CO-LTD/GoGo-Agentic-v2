import assert from 'node:assert/strict';
import { appendFileSync, existsSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [command, ...args] = process.argv.slice(2);
const root = process.env.FIXTURE_STATE!;
const network = process.env.PG_NETWORK!;
const state = (name: string) => join(root, name);
const log = (event: string, data: readonly string[] | string) =>
  appendFileSync(state('events'), JSON.stringify([event, data]) + '\n');
type Inspect = [{ Image: string; State: { Running: boolean } }];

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
      assert.equal(subcommand, 'inspect');
      const name = state(last + '.json');
      if (!existsSync(name)) process.exit(1);
      const data = readFileSync(name, 'utf8');
      console.log(args.includes('--format') ? String((JSON.parse(data) as Inspect)[0].State.Running) : data);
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
      const env = args.flatMap((arg, i) => arg === '-e' ? [args[i + 1]!] : []);
      const config = postgres ? { User: '', Entrypoint: ['docker-entrypoint.sh'], Cmd: ['postgres'], Env: env } : {
        User: option('--user'), Entrypoint: ['temporal-server'], Cmd: ['--root', '/etc/temporal', '--env', 'production', 'start'],
      };
      if (postgres) assert.ok(args.includes('sha256:pg-image') && !args.includes('--user') && !args.includes('--entrypoint'));
      writeFileSync(state(name + '.json'), JSON.stringify([{
        Image: postgres ? 'sha256:pg-image' : 'sha256:temporal-image', State: { Running: false },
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
          writeFileSync(state(name), payload);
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
      assert.match(args.at(-3)!, /test -r "\$config" && test "\$\(stat -c "%u:%a" "\$config"\)" = "\$\(id -u\):600"/u);
      if (process.env.FIXTURE_CONFIG_UNREADABLE || !readFileSync(state(last)).equals(readFileSync(0))) process.exit(1);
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
    assert.deepEqual(args.slice(0, -1), ['-f', '%u:%Lp']);
    console.log('505:' + (statSync(args.at(-1)!).mode & 0o777).toString(8));
    break;
  case 'colima':
    assert.deepEqual(args, ['status', '--profile', 'g5rt']);
    break;
  case 'psql':
    if (args.includes('-c')) {
      console.log('1.0');
    } else {
      log('sql', readFileSync(0, 'utf8'));
    }
    break;
  default:
    assert.fail('Unexpected fixture command: ' + command);
}
