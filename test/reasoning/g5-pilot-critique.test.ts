import assert from 'node:assert/strict';
import { constants } from 'node:fs';
import fs from 'node:fs/promises';
import { chmod, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { readPilotClaudeToken } from '../../src/launcher/claude-token.ts';
import { pilotCritiqueSlot, pilotNoticeId, requirePilotStart } from '../../src/entry/g5-pilot-critique.ts';
import { pilotOwnerGateOpen } from '../../src/entry/g5-pilot-planning.ts';

void test('pilot outbox identity is stable per scoped turn and failure reason', () => {
  const path = { scope: { tenantId: 'a' }, goalId: 'goal' };
  const event = pilotNoticeId(path, 'turn', 'provider_busy');
  assert.equal(pilotNoticeId(path, 'turn', 'provider_busy'), event);
  assert.notEqual(pilotNoticeId({ ...path, scope: { tenantId: 'b' } }, 'turn', 'provider_busy'), event);
  assert.notEqual(pilotNoticeId(path, 'turn', 'provider_unavailable'), event);
});

void test('pilot slots require a contiguous standard schedule', () => {
  assert.equal(pilotCritiqueSlot([]), 'ba');
  assert.equal(pilotCritiqueSlot(['ba']), 'architecture');
  assert.equal(pilotCritiqueSlot(['ba', 'architecture', 'qa']), 'security');
  assert.equal(pilotCritiqueSlot(['ba', 'architecture', 'qa', 'security']), undefined);
  assert.throws(() => pilotCritiqueSlot(['architecture']), /pilot_critique_schedule/u);
});

void test('pilot start rejects closed, unreadable and expired gates', async () => {
  const signal = new AbortController().signal;
  await requirePilotStart(() => Promise.resolve(true), signal);
  await assert.rejects(requirePilotStart(() => Promise.resolve(false), signal), /pilot_planning_disabled/u);
  await assert.rejects(requirePilotStart(() => Promise.reject(new Error('read')), signal), /pilot_planning_disabled/u);
  await assert.rejects(requirePilotStart(() => Promise.resolve(true), AbortSignal.abort()), /pilot_planning_deadline/u);
});

void test('pilot Claude token custody rejects shared roots, symlink parents and open modes', async () => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'pilot-token-')));
  try {
    const file = join(root, 'token');
    const token = 'canary'.repeat(8);
    await writeFile(file, token, { mode: 0o600 });
    assert.equal(readPilotClaudeToken(file, []), token);
    assert.throws(() => readPilotClaudeToken(file, [root]), /unsafe_provider_login/u);
    await symlink(file, join(root, 'token-link'));
    assert.throws(() => readPilotClaudeToken(join(root, 'token-link'), []), /unsafe_provider_login/u);
    await chmod(file, 0o644);
    assert.throws(() => readPilotClaudeToken(file, []), /unsafe_provider_login/u);
    await chmod(file, 0o600);
    await symlink(root, join(root, 'alias'));
    assert.throws(() => readPilotClaudeToken(join(root, 'alias', 'token'), []), /unsafe_provider_login/u);
    await chmod(root, 0o755);
    assert.throws(() => readPilotClaudeToken(file, []), /unsafe_provider_login/u);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

void test('pilot kill switch rejects a runtime-owned gate and writable parent', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'pilot-gate-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const gate = join(root, 'gate');
  await writeFile(gate, 'open\n', { mode: 0o644 });
  await chmod(root, 0o755);
  await assert.rejects(pilotOwnerGateOpen(gate, []), /pilot_gate_custody/u);
  await chmod(root, 0o775);
  await assert.rejects(pilotOwnerGateOpen(gate, []), /pilot_gate_custody/u);
});

for (const { code, state } of [
  { code: 'EROFS', state: 'open' },
  { code: 'EROFS', state: 'closed' },
  { code: 'EIO', state: 'open' },
]) {
  void test(`pilot kill switch with ${code} at / and gate state ${state}`, async t => {
    const root = await realpath(await mkdtemp(join(tmpdir(), 'pilot-gate-')));
    t.after(() => rm(root, { recursive: true, force: true }));
    const gate = join(root, 'gate');
    await writeFile(gate, `${state}\n`, { mode: 0o644 });
    await chmod(gate, 0o644);

    // Model root custody while keeping the gate read and inode checks on a real file.
    const directories = new Set(['/']);
    for (let directory = root; directory !== '/'; directory = dirname(directory)) directories.add(directory);
    const { access, lstat, open } = fs;
    t.mock.method(process as NodeJS.Process & { getuid(): number }, 'getuid', () => 10001);
    t.mock.method(fs, 'lstat', async (path: string) => {
      const stat = await lstat(path);
      if (directories.has(path)) Object.assign(stat, { uid: 0, mode: (stat.mode & ~0o7777) | 0o755 });
      if (path === gate) stat.uid = 0;
      return stat;
    });
    t.mock.method(fs, 'open', async (path: string, flags: number) => {
      const fd = await open(path, flags);
      if (path === gate) {
        const stat = fd.stat.bind(fd);
        t.mock.method(fd, 'stat', async () => Object.assign(await stat(), { uid: 0 }));
      }
      return fd;
    });
    const rootError = Object.assign(new Error(code), { code });
    const probe = t.mock.method(fs, 'access', (path: string, mode?: number) => {
      if (mode !== constants.W_OK || (path !== gate && !directories.has(path))) return access(path, mode);
      return Promise.reject(path === '/' ? rootError : Object.assign(new Error('EACCES'), { code: 'EACCES' }));
    });
    syncBuiltinESMExports();
    t.after(() => {
      t.mock.restoreAll();
      syncBuiltinESMExports();
    });

    try {
      if (code === 'EIO') await assert.rejects(pilotOwnerGateOpen(gate, []), error => error === rootError);
      else {
        assert.equal(await pilotOwnerGateOpen(gate, []), state === 'open');
        assert.equal(await pilotOwnerGateOpen(gate, [], 'closed'), state === 'closed');
      }
    } finally {
      assert.ok(probe.mock.calls.some(call => call.arguments[0] === '/' && call.arguments[1] === constants.W_OK),
        'expected access(\'/\', W_OK)');
    }
  });
}
