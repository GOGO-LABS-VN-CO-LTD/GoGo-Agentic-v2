import fs from 'node:fs/promises';
import childProcess from 'node:child_process';
import type { ExecFileOptionsWithStringEncoding } from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import { dirname, join } from 'node:path';
import type { MockTracker } from 'node:test';

export async function pilotAdmissionKeys(runtimeHome: string) {
  const directory = join(runtimeHome, 'credentials');
  await fs.mkdir(directory, { mode: 0o700 });
  const openrouter = join(directory, 'openrouter.key');
  const artifact = join(directory, 'artifact.key');
  await fs.writeFile(openrouter, 'pilot_credential', { mode: 0o600 });
  await fs.writeFile(artifact, Buffer.alloc(32, 71).toString('base64url'), { mode: 0o600 });
  return { openrouter, artifact };
}

export function pilotExecutionProbeIO(mock: MockTracker, readDaemon: () => string | undefined) {
  const execFile = childProcess.execFile;
  mock.method(childProcess, 'execFile', (file: string, args: string[], options: ExecFileOptionsWithStringEncoding,
    callback: (error: Error | null, stdout: string, stderr: string) => void) => {
    if (file !== '/usr/bin/sudo') return execFile(file, args, options, callback);
    if (JSON.stringify(args.slice(0, 5)) !== JSON.stringify(['-n', '-H', '-u', 'gogo-exec', '--'])
        || JSON.stringify(args.slice(6)) !== JSON.stringify([
          '--host', 'unix:///Users/gogo-exec/.colima/g5/docker.sock', 'info', '--format', '{{.ID}}',
        ])) throw new Error('unexpected execution probe command');
    const daemon = readDaemon();
    callback(daemon ? null : new Error('execution daemon unreachable'), daemon ? daemon + '\n' : '', '');
  });
  syncBuiltinESMExports();
}

// Stand in for the operator's OS account and the root-owned, read-only gate.
export function pilotPlanningHostIO(mock: MockTracker, gate: string, home = os.userInfo().homedir, socket?: string) {
  const account = os.userInfo();
  const gateDirectory = dirname(gate);
  const stat = fs.lstat;
  const open = fs.open;
  const access = fs.access;
  mock.method(os, 'userInfo', () => ({ ...account, username: 'gogo-runtime', homedir: home }));
  mock.method(fs, 'lstat', async (file: string, options?: { bigint?: boolean }) => {
    const current = await stat(file, options);
    if (file === socket) current.isSocket = () => true;
    if (file === gateDirectory || gateDirectory.startsWith(file === '/' ? '/' : file + '/')) {
      Object.assign(current, { uid: 0, mode: 0o40755 });
    }
    return current;
  });
  mock.method(fs, 'open', async (file: string, flags: number, mode?: number) => {
    const handle = await open(file, flags, mode);
    if (file === gate) {
      const read = handle.stat.bind(handle);
      mock.method(handle, 'stat', async () => Object.assign(await read(), { uid: 0, mode: 0o100644 }));
    }
    return handle;
  });
  mock.method(fs, 'access', (file: string, mode?: number) =>
    file === gate || file === gateDirectory || gateDirectory.startsWith(file === '/' ? '/' : file + '/')
      ? Promise.reject(Object.assign(new Error('read only'), { code: 'EACCES' }))
      : access(file, mode));
  syncBuiltinESMExports();
}
