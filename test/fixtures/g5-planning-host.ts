import fs from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import { dirname } from 'node:path';
import type { MockTracker } from 'node:test';

// Stand in for the operator's OS account and the root-owned, read-only gate.
export function pilotPlanningHostIO(mock: MockTracker, gate: string, home = os.userInfo().homedir, socket?: string) {
  const account = os.userInfo();
  const gateDirectory = dirname(gate);
  const stat = fs.lstat;
  const open = fs.open;
  const access = fs.access;
  mock.method(os, 'userInfo', () => ({ ...account, username: 'gogo-runtime', homedir: home }));
  mock.method(fs, 'lstat', async (file: string) => {
    const current = await stat(file);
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
