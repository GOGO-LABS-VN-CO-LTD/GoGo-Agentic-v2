// Each reporter stream belongs to one isolated base test process, including its helper-registered cases.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';

const { commands, deadline } = JSON.parse(readFileSync(0, 'utf8')) as { commands: string[][]; deadline: number };
const queue = commands.values();
let failed = false;
async function worker() {
  for (const args of queue) {
    const remaining = deadline - Date.now();
    if (failed || remaining <= 0) { failed = true; return; }
    const child = spawn(process.execPath, args, { detached: true, stdio: 'ignore' });
    const timer = setTimeout(() => {
      failed = true;
      // node --test has a child of its own. Stop the whole file's process group.
      if (child.pid) {
        try { process.kill(-child.pid, 'SIGKILL'); } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error;
        }
      }
    }, Math.min(120_000, remaining));
    try {
      const status = await new Promise<number | null>(resolve => {
        child.once('error', () => resolve(null));
        child.once('exit', resolve);
      });
      if (status !== 0) failed = true;
    } finally {
      clearTimeout(timer);
    }
  }
}

await Promise.all(Array.from({ length: Math.min(3, commands.length) }, worker));
if (failed || Date.now() >= deadline) process.exitCode = 1;
