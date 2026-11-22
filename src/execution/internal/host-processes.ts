import { readdirSync, readFileSync, readlinkSync, statSync } from 'node:fs';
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
