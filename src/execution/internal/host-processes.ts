import { execFileSync } from 'node:child_process';

import { mkdtempSync, readdirSync, readFileSync, readlinkSync, rmdirSync, statSync } from 'node:fs';
import { basename } from 'node:path';
import { join } from 'node:path';
import { canonicalDigest } from '../../contracts/digests.ts';
import { containerIdSchema } from '../../contracts/execution.ts';

function inContainer(root: string, pid: string, id: string) {
  const lines = readFileSync(join(root, pid, 'cgroup'), 'utf8').trimEnd().split('\n');
  if (!lines.every(line => /^\d+:[^:]*:\//.test(line))) throw new Error('invalid_proc_cgroup');
  // A lingering task can still name the removed cgroup with a kernel ' (deleted)' suffix.
  return lines.some(line => line.slice(line.indexOf(':/') + 1).includes(id));
}

// The same proc mount and namespaces must expose the daemon's live container init before exit
// and the complete process table after removal. hidepid can silently omit entries from readdir.
function view(root: string, bootId: string) {
  const mounts = readFileSync(join(root, 'self/mountinfo'), 'utf8').split('\n');
  const proc = mounts.filter(line => line.split(' ')[4] === '/proc');
  const [mount, fs] = (proc[0] ?? '').split(' - ');
  if (proc.length !== 1 || mount?.split(' ')[3] !== '/' || !fs?.startsWith('proc ')
      || /(?:^|[, ])hidepid=(?!0(?:[, ]|$)|off(?:[, ]|$))/.test(proc[0] ?? '')
      || mounts.some(line => /^\/proc\/\d+(?:\/|$)/.test(line.split(' ')[4] ?? ''))
      || readFileSync(join(root, 'sys/kernel/random/boot_id'), 'utf8').trim() !== bootId) return null;
  const namespaces = ['pid', 'mnt', 'cgroup'].map(name => readlinkSync(join(root, 'self/ns', name)));
  return canonicalDigest([bootId, mount, fs, ...namespaces]);
}

export function attestProcView(containerId: string, initPid: number, bootId: string, root = '/proc') {
  try {
    if (initPid <= 0 || !inContainer(root, String(initPid), containerIdSchema.parse(containerId))) return null;
    return view(root, bootId);
  } catch { return null; }
}

export function hostProcessProbe(containerId: string, expectedView: string | undefined, bootId: string, root = '/proc'): number | null {
  try {
    const id = containerIdSchema.parse(containerId);
    if (!expectedView || view(root, bootId) !== expectedView) return null;
    let count = 0;
    for (const pid of readdirSync(root).filter(name => /^\d+$/.test(name))) {
      try { if (inContainer(root, pid, id)) count++; }
      catch (error) {
        if (!['ENOENT', 'ESRCH'].includes((error as NodeJS.ErrnoException).code ?? '')) return null;
        // ENOENT on a live process's cgroup file is an incomplete scan.
        try { statSync(join(root, pid)); return null; } catch (statError) {
          if ((statError as NodeJS.ErrnoException).code !== 'ENOENT') return null;
        }
      }
    }
    return count;
  } catch { return null; }
}

// Executed as root in Colima's g5 guest. The view fingerprint must match the one
// observed with the container init present. Root avoids silent hidepid omissions.
const guestScan = `set -eu
mode=$1 boot=$2 daemon=$3 id=$4 argument=$5
test "$(id -u)" = 0
test "$(cat /proc/sys/kernel/random/boot_id)" = "$boot"
test "$(docker --host unix:///var/run/docker.sock info --format '{{.ID}}')" = "$daemon"
mount=$(awk '$5 == "/proc" { print } $5 ~ /^\\/proc\\/[0-9]/ { bad=1 } END { if (bad) exit 1 }' /proc/self/mountinfo)
test "$(printf '%s\\n' "$mount" | wc -l)" -eq 1
printf '%s\\n' "$mount" | awk '$4 != "/" || $0 !~ / - proc / || $0 ~ /[, ]hidepid=/ { exit 1 }'
pidns=$(readlink /proc/self/ns/pid)
mountns=$(readlink /proc/self/ns/mnt)
cgroupns=$(readlink /proc/self/ns/cgroup)
test "$pidns" = "$(readlink /proc/1/ns/pid)"
test "$mountns" = "$(readlink /proc/1/ns/mnt)"
test "$cgroupns" = "$(readlink /proc/1/ns/cgroup)"
view=$(printf '%s\\n' "$boot" "$daemon" "$mount" "$pidns" "$mountns" "$cgroupns" | sha256sum)
view=$(echo "$view" | cut -d " " -f 1)
case "$mode" in
  ready)
    # Accept one work share and known guest-local filesystems. Unknown mount types fail closed.
    awk -v work="$id" '
      {
        for (i = 7; i <= NF && $i != "-"; i++) {}
        if ($5 == work) at_work++
        fs = $(i+1)
        if (fs ~ /^(virtiofs|9p|fuse[.]sshfs)$/) {
          shares++
          if ($4 == "/" && $5 == work) expected++
        } else if (fs !~ /^(ext[234]|xfs|btrfs|vfat|iso9660|squashfs|overlay|rootfs)$/ &&
                   fs !~ /^(proc|sysfs|devtmpfs|tmpfs|ramfs|devpts|cgroup2?|nsfs|mqueue|hugetlbfs|autofs)$/ &&
                   fs !~ /^(securityfs|debugfs|tracefs|configfs|pstore|efivarfs|bpf|fusectl|binfmt_misc)$/) bad = 1
      }
      END { exit !(!bad && shares == 1 && expected == 1 && at_work == 1) }
    ' /proc/self/mountinfo
    # Mount tags can be opaque. A fresh host marker identifies the source directory.
    test -d "$id/$argument"
    printf '%s\\n' "$view" ;;
  attest)
    grep -Fq "$id" "/proc/$argument/cgroup"
    printf '%s\\n' "$view" ;;
  count)
    test "$view" = "$argument"
    count=0
    for proc in /proc/[0-9]*; do
      if contents=$(cat "$proc/cgroup"); then
        test -n "$contents"
        case "$contents" in *"$id"*) count=$((count + 1));; esac
      elif test -d "$proc"; then
        exit 1
      fi
    done
    printf '%s\\n' "$count" ;;
  *) exit 1 ;;
esac
`;

export type GuestProcessProbe = {
  ready(): boolean;
  attest(containerId: string, initPid: number): string | null;
  count(containerId: string, expectedView: string): number | null;
};

export function g5GuestProbe(binary: string, daemonId: string, bootId: string, home: string): GuestProcessProbe {
  const probe = (mode: string, id = '-', argument = '-') => {
    try {
      return execFileSync(binary, ['ssh', '--profile', 'g5', '--', 'sudo', '-n', '/bin/sh', '-s', '--',
        mode, bootId, daemonId, id, argument], { input: guestScan, encoding: 'utf8',
        env: { HOME: home, PATH: '/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin' },
        timeout: 8_000, maxBuffer: 32 * 1024, stdio: ['pipe', 'pipe', 'pipe'] }).trim();
    } catch { return ''; }
  };
  const validView = (value: string) => /^[a-f0-9]{64}$/u.test(value);
  return {
    ready() {
      const work = join(home, 'work');
      try {
        const marker = mkdtempSync(join(work, '.g5-mount-'));
        try { return validView(probe('ready', work, basename(marker))); }
        finally { rmdirSync(marker); }
      } catch { return false; }
    },
    attest(id, pid) {
      if (!containerIdSchema.safeParse(id).success || !Number.isSafeInteger(pid) || pid <= 0) return null;
      const view = probe('attest', id, String(pid));
      return validView(view) ? view : null;
    },
    count(id, view) {
      if (!containerIdSchema.safeParse(id).success || !validView(view)) return null;
      const output = probe('count', id, view);
      const count = Number(output);
      return /^\d+$/u.test(output) && Number.isSafeInteger(count) ? count : null;
    },
  };
}
