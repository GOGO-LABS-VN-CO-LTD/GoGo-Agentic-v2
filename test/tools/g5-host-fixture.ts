import assert from 'node:assert/strict';
import { appendFileSync, existsSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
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
      assert.ok(last === 'g5-temporal-schema' || /@sha256:[a-f0-9]{64}$/u.test(last));
      console.log(last.startsWith('pgvector/') ? 'sha256:pg-image' : 'sha256:temporal-image');
      return;
    case 'network':
      assert.equal(subcommand, 'inspect');
      assert.equal(last, network);
      console.log(JSON.stringify([{ Driver: 'bridge', Scope: 'local', Internal: false,
        Options: { 'com.docker.network.bridge.host_binding_ipv4': '127.0.0.1' }, Containers: { pg: { Name: 'pg' } } }]));
      return;
    case 'container': {
      assert.equal(subcommand, 'inspect');
      const name = state(last + '.json');
      if (!existsSync(name)) process.exit(1);
      const data = readFileSync(name, 'utf8');
      console.log(args.includes('--format') ? String((JSON.parse(data) as Inspect)[0].State.Running) : data);
      return;
    }
    case 'create': {
      assert.equal(option('--name'), 'g5-temporal');
      const port = { '7233/tcp': [{ HostIp: '127.0.0.1', HostPort: '7233' }] };
      const mounts = args.flatMap((arg, i) => arg === '--mount' ? [args[i + 1]!] : []).map(item => {
        const [, src, dst, access] = item.split(',');
        return { Type: 'bind', Source: src?.slice(4), Destination: dst?.slice(4), RW: access !== 'readonly' };
      });
      writeFileSync(state('g5-temporal.json'), JSON.stringify([{
        Image: 'sha256:temporal-image', State: { Running: false },
        HostConfig: { NetworkMode: network, Privileged: false, PublishAllPorts: false, PortBindings: port },
        Config: { User: args.includes('--user') ? option('--user') : '1000',
          Entrypoint: ['temporal-server'], Cmd: ['--root', '/etc/temporal', '--env', 'production', 'start'] },
        Mounts: mounts, NetworkSettings: { Networks: { [network]: {} }, Ports: port },
      }]));
      if (process.env.FIXTURE_SWAP_PG) {
        const pg = JSON.parse(readFileSync(state('pg.json'), 'utf8')) as Inspect;
        pg[0].Image = 'sha256:replacement';
        writeFileSync(state('pg.json'), JSON.stringify(pg));
      }
      return;
    }
    case 'start': {
      assert.equal(last, 'g5-temporal');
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
    case 'run':
      if (args.includes('/run/secrets/temporal')) {
        console.log('temporal_persistence=1.0\ntemporal_visibility=1.0');
        return;
      }
      assert.equal(option('--network'), 'none');
      assert.equal(option('--user'), '505:20');
      assert.ok(args.includes('sha256:temporal-image'));
      assert.match(last, /test -r "\$config" && test "\$\(stat -c "%u:%a" "\$config"\)" = "\$\(id -u\):600"/u);
      if (process.env.FIXTURE_CONFIG_UNREADABLE) process.exit(1);
      return;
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
    if (args[0] === 'status') break;
    assert.deepEqual(args.slice(0, 6), ['ssh', '--profile', 'g5rt', '--', 'sudo', '-n']);
    if (args[6] === 'cat') {
      process.stdout.write(readFileSync(args.at(-1)!));
    } else {
      assert.equal(args[6], 'realpath');
      const path = args.at(-1)!;
      console.log(path === process.env.FIXTURE_VM_REDIRECT ? '/outside-runtime' : realpathSync(path));
    }
    break;
  case 'mktemp': {
    log('marker', args);
    // Record the attempted write as well as its cleanup by the script.
    assert.equal(args.length, 1);
    const template = args[0]!;
    assert.match(template, /\.g5-host-mapping\.XXXXXX$/u);
    const path = template.slice(0, -6) + randomBytes(6).toString('hex');
    writeFileSync(path, '', { flag: 'wx', mode: 0o600 });
    console.log(path);
    break;
  }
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
