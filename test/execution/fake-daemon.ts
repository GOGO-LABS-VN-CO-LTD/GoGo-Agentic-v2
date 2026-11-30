import { randomUUID } from 'node:crypto';
import { ATTEMPT_LABEL, SLOT_LABEL, SUPERVISOR_ENTRY } from '../../src/execution/internal/process-lifecycle.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';

type Result = Awaited<ReturnType<DockerClient>>;
type Container = { createArgs: string[]; id: string; labels: Record<string, string>; running: boolean; startedAt: string; exitCode: number; gated: boolean; output?: Result; done?: (r: Result) => void };
export const image = `sha256:${'a'.repeat(64)}`;
export const bootId = '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e';
export const limits = { startMs: 1_000, graceMs: 100, verifyMs: 1_000, heartbeatMs: 100, runMs: 60_000 };
export const ok = (output = ''): Result => ({ code: 0, output, interrupted: false, stderr: '' });

export type Faults = {
  beforeRemove?: () => Promise<void>; exitAfterRelease?: number; create?: 'interrupted' | 'reject'; signal?: number; signalExits?: boolean; rmLost?: boolean; rmAckLost?: boolean;
  heartbeat?: () => number; onInspect?: () => void;
  inspectFault?: 'mount' | 'identity';
  malformedInspect?: boolean; malformedInventory?: boolean;
  ignoreTerm?: boolean; daemonId?: string; onInfo?: () => void; supervisorState?: string; release?: number; onRelease?: () => void; signalLostAndRemoved?: boolean;
};
export function daemon(faults: Faults = {}) {
  const containers = new Map<string, Container>();
  const calls: string[][] = [];
  const stop = (c: Container, code: number) => {
    c.running = false;
    c.exitCode = code;
    c.done?.(c.output ?? ok('{"type":"fixture"}'));
  };
  const client: DockerClient = (argv) => {
    calls.push([...argv]);
    const [command, ...rest] = argv;
    if (command === 'info') {
      faults.onInfo?.();
      return Promise.resolve(ok(`${faults.daemonId ?? 'daemon-1'}\n`));
    }
    if (command === 'create') {
      if (faults.create === 'interrupted') return Promise.resolve({ code: null, output: '', interrupted: true });
      if (faults.create === 'reject') return Promise.resolve({ code: 125, output: '', interrupted: false, stderr: 'rejected' });
      const labels = Object.fromEntries(rest.flatMap((value, i) => rest[i - 1] === '--label' ? [value.split('=') as [string, string]] : []));
      const id = randomUUID().replaceAll('-', '').padEnd(64, '0');
      containers.set(id, { createArgs: rest, id, labels, running: false, startedAt: '0001-01-01T00:00:00Z', exitCode: 0, gated: true });
      return Promise.resolve(ok(id + '\n'));
    }
    if (command === 'container' && rest[0] === 'ls') {
      const [key, value] = (rest.at(-1) ?? '').split(/=(.*)/s);
      const found = [...containers.values()].filter(c => key === 'id' ? c.id === value : `${SLOT_LABEL}=${c.labels[SLOT_LABEL]}` === value);
      return Promise.resolve(ok(found.map(c => c.id).join('\n')));
    }
    const c = containers.get(argv.at(command === 'container' || command === 'kill' ? -1 : command === 'start' ? 2 : 1) ?? '');
    if (command === 'container' && rest[0] === 'inspect') {
      faults.onInspect?.();
      if (!c) return Promise.resolve({ code: 1, output: '[]', interrupted: false,
        stderr: `Error: No such container: ${argv.at(-1)}` });
      const args = c.createArgs;
      const bind = args.find(value => value.startsWith('type=bind,src=') && value.endsWith(',dst=/repo'));
      const source = bind?.slice('type=bind,src='.length, -',dst=/repo'.length);
      const labels = faults.inspectFault === 'identity' ? { ...c.labels, [ATTEMPT_LABEL]: 'other-attempt' } : c.labels;
      const tmpfs: Record<string, string> = {};
      for (const [index, arg] of args.entries()) {
        const separator = arg.indexOf(':');
        if (args[index - 1] === '--tmpfs' && separator !== -1) tmpfs[arg.slice(0, separator)] = arg.slice(separator + 1);
      }
      return Promise.resolve(ok(JSON.stringify([{ Id: c.id, Image: image, Name: '/' + args[args.indexOf('--name') + 1],
        Config: { Labels: labels, User: args[args.indexOf('--user') + 1], WorkingDir: '/repo',
          Entrypoint: ['node', '--disable-warning=ExperimentalWarning', '--experimental-strip-types', SUPERVISOR_ENTRY],
          Cmd: args.slice(args.indexOf(image) + 1) },
        Mounts: source ? [{ Type: 'bind', Source: faults.inspectFault === 'mount' && c.running ? '/wrong-worktree' : source,
          Destination: '/repo', RW: true, Propagation: 'rprivate' }] : [],
        HostConfig: { ReadonlyRootfs: true, NetworkMode: 'none', CapDrop: ['ALL'], CapAdd: null,
          SecurityOpt: ['no-new-privileges=true'], Memory: 512 * 1024 * 1024, NanoCpus: 1_000_000_000, PidsLimit: 64,
          Ulimits: [{ Name: 'nofile', Soft: 256, Hard: 256 }],
          Tmpfs: tmpfs },
        State: { OOMKilled: false, Pid: faults.malformedInspect ? String(c.running ? 710 : 0) : c.running ? 710 : 0,
          Running: c.running, ExitCode: c.exitCode, StartedAt: c.startedAt } }])));
    }
    if (!c) return Promise.resolve({ code: 1, output: '', interrupted: false, stderr: 'missing' });
    if (command === 'start') {
      c.running = true;
      c.startedAt = new Date(Math.floor(Date.now() / 1000) * 1000).toISOString();
      return new Promise(resolve => { c.done = resolve; });
    }
    if (command === 'exec' && argv.includes('state')) {
      return Promise.resolve(ok(JSON.stringify({ identity: { pid: 7, pgid: 7, processStart: '123', bootId, supervisorPid: 6 },
        gated: c.gated, supervisor: { pid: 6, heartbeat: faults.heartbeat?.() ?? 1, state: faults.supervisorState ?? 'S' }, workloadReady: !c.gated })));
    }
    if (command === 'exec' && argv.includes('release')) {
      faults.onRelease?.();
      const code = faults.release ?? 0;
      if (code === 0) {
        c.gated = false;
        if (faults.exitAfterRelease !== undefined) stop(c, faults.exitAfterRelease);
      }
      return Promise.resolve({ code, output: '', interrupted: false });
    }
    if (command === 'exec' && argv.includes('signal')) {
      if (faults.signalLostAndRemoved) {
        // The exec result is lost and the container is gone without any exit readback.
        containers.delete(c.id);
        return Promise.resolve({ code: null, output: '', interrupted: true });
      }
      const code = faults.signal ?? 0;
      if ((code === 0 || faults.signalExits) && !faults.ignoreTerm) stop(c, 0);
      return Promise.resolve({ code, output: '', interrupted: false });
    }
    if (command === 'exec' && argv.includes('inventory')) {
      return Promise.resolve(ok(JSON.stringify([{ pid: 1, ppid: faults.malformedInventory ? '0' : 0, pgid: 1, start: '1' }])));
    }
    if (command === 'kill') {
      stop(c, 137);
      return Promise.resolve(ok());
    }
    if (command === 'container' && rest[0] === 'rm' && faults.beforeRemove) {
      return faults.beforeRemove().then(() => { containers.delete(c.id); return ok(); });
    }
    if (command === 'container' && rest[0] === 'rm') {
      if (faults.rmLost) return Promise.resolve({ code: null, output: '', interrupted: true });
      containers.delete(c.id);
      // The daemon removed the container but the acknowledgement never reached the client.
      if (faults.rmAckLost) return Promise.resolve({ code: null, output: '', interrupted: true });
      return Promise.resolve(ok());
    }
    return Promise.resolve({ code: 1, output: '', interrupted: false });
  };
  return { client, calls, containers };
}

