import assert from 'node:assert/strict';
import { chmod, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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
  await requirePilotStart(() => Promise.resolve(true), Date.now() + 10_000, signal);
  await assert.rejects(requirePilotStart(() => Promise.resolve(false), Date.now() + 10_000, signal), /pilot_planning_disabled/u);
  await assert.rejects(requirePilotStart(() => Promise.reject(new Error('read')), Date.now() + 10_000, signal), /pilot_planning_disabled/u);
  await assert.rejects(requirePilotStart(() => Promise.resolve(true), Date.now() - 1, signal), /pilot_planning_deadline/u);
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
