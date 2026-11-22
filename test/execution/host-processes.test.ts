import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { attestProcView, hostProcessProbe } from '../../src/execution/internal/host-processes.ts';

void test('G5S1-F-08 only a complete scan from the attested daemon proc view can report zero', t => {
  const root = mkdtempSync(join(tmpdir(), 'g5-proc-'));
  t.after(() => rmSync(root, { force: true, recursive: true }));
  const id = 'a'.repeat(64);
  const mount = '21 1 0:20 / /proc rw - proc proc rw';
  for (const dir of ['self/ns', 'sys/kernel/random', '123']) mkdirSync(join(root, dir), { recursive: true });
  for (const ns of ['pid', 'mnt', 'cgroup']) symlinkSync(ns + ':[1]', join(root, 'self/ns', ns));
  writeFileSync(join(root, 'self/mountinfo'), mount);
  writeFileSync(join(root, 'sys/kernel/random/boot_id'), 'boot');
  writeFileSync(join(root, '123/cgroup'), `0::/system.slice/docker-${id}.scope\n`);
  const view = attestProcView(id, 123, 'boot', root);
  assert.ok(view);
  assert.equal(attestProcView('b'.repeat(64), 123, 'boot', root), null);
  assert.equal(hostProcessProbe(id, view, 'boot', root), 1);
  writeFileSync(join(root, '123/cgroup'), `0::/system.slice/docker-${id}.scope (deleted)\n`);
  assert.equal(hostProcessProbe(id, view, 'boot', root), 1);
  writeFileSync(join(root, 'self/mountinfo'), mount + ',hidepid=2');
  assert.equal(attestProcView(id, 123, 'boot', root), null);
  writeFileSync(join(root, 'self/mountinfo'), mount);
  rmSync(join(root, '123'), { recursive: true });
  assert.equal(hostProcessProbe(id, undefined, 'boot', root), null);
  assert.equal(hostProcessProbe(id, view, 'boot', root), 0);
  mkdirSync(join(root, '222/cgroup'), { recursive: true }); // EISDIR is a read error, not an exited PID.
  assert.equal(hostProcessProbe(id, view, 'boot', root), null);
  rmSync(join(root, '222/cgroup'), { recursive: true });
  assert.equal(hostProcessProbe(id, view, 'boot', root), null, 'missing cgroup on a live PID');
  rmSync(join(root, '222'), { recursive: true });
  writeFileSync(join(root, 'self/mountinfo'), mount + ',hidepid=2');
  assert.equal(hostProcessProbe(id, view, 'boot', root), null);
});
