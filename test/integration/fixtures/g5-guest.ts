import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export function runGuestScan(args: readonly string[], script: string, home: string, remaining = false, shareHome?: string): string {
  const [mode, bootId, daemonId, containerId, argument] = args.slice(9);
  const fixture = mkdtempSync(join(home, 'guest-proc-'));
  try {
    for (const dir of ['self/ns', '1/ns', 'sys/kernel/random']) mkdirSync(join(fixture, dir), { recursive: true });
    for (const dir of ['self/ns', '1/ns']) {
      for (const ns of ['pid', 'mnt', 'cgroup']) symlinkSync(ns + ':[1]', join(fixture, dir, ns));
    }
    const sharePath = shareHome === '1' ? home : join(home, 'work');
    const extra = shareHome === 'nfs4' ? `3 0 0:3 / ${home} rw - nfs4 host:/home rw\n` : '';
    writeFileSync(join(fixture, 'self/mountinfo'),
      `1 0 0:1 / /proc rw - proc proc rw\n2 0 0:2 / ${sharePath} rw - virtiofs opaque-tag rw\n${extra}`);
    writeFileSync(join(fixture, 'sys/kernel/random/boot_id'), bootId!);
    writeFileSync(join(fixture, '1/cgroup'), '0::/init.scope\n');
    const pid = mode === 'attest' ? argument : mode === 'count' && remaining ? '711' : undefined;
    if (pid) {
      mkdirSync(join(fixture, pid));
      writeFileSync(join(fixture, pid, 'cgroup'), `0::/system.slice/docker-${containerId}.scope (deleted)\n`);
    }
    // Keep production shell logic. Redirect its proc reads to the fixture and stub guest-only commands.
    const commands = `id() { echo 0; }
docker() { printf '%s\\n' "$FIXTURE_DAEMON"; }
sha256sum() { if test -x /usr/bin/sha256sum; then /usr/bin/sha256sum; else /usr/bin/shasum -a 256; fi; }
`;
    const result = spawnSync('/bin/sh', ['-s', '--', ...args.slice(9)], {
      input: commands + script.replaceAll('/proc/', '$FIXTURE_PROC/'), encoding: 'utf8',
      env: { PATH: '/usr/bin:/bin', FIXTURE_PROC: fixture, FIXTURE_DAEMON: daemonId },
    });
    if (result.error || result.status !== 0) throw new Error(result.stderr || 'guest fixture scan failed', { cause: result.error });
    return result.stdout;
  } finally { rmSync(fixture, { recursive: true, force: true }); }
}
