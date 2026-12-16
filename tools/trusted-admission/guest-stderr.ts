// Run by the supervisor from the read-only seed with the status port already closed.
import { spawn } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { constants } from 'node:os';

const [port, command, ...args] = process.argv.slice(2);
if (!port || !command) process.exit(127);
const child = spawn(command, args, { stdio: ['inherit', 'inherit', 'pipe'] });

// One extra byte tells the host to discard a possibly truncated first line.
const tail = Buffer.alloc(64 * 1024 + 1);
let next = 0;
let length = 0;
child.stderr.on('data', (chunk: Buffer) => {
  const bytes = chunk.subarray(-tail.length);
  const first = bytes.copy(tail, next);
  bytes.copy(tail, 0, first);
  next = (next + bytes.length) % tail.length;
  length = Math.min(tail.length, length + bytes.length);
});
child.stderr.on('error', () => { /* Diagnostic stream errors do not set the suite exit code. */ });

child.once('error', (error: NodeJS.ErrnoException) => {
  process.exitCode = error.code === 'ENOENT' ? 127 : 126;
});
child.once('exit', (code, signal) => {
  const status = code ?? (128 + (signal ? constants.signals[signal] : 0));
  process.exitCode = status;
  // Let queued pipe reads run, then stop at the suite's exit even if a descendant still owns stderr.
  setImmediate(() => {
    child.stderr.destroy();
    if (status === 0 || length === 0) return;
    const bytes = length < tail.length ? tail.subarray(0, length)
      : Buffer.concat([tail.subarray(next), tail.subarray(0, next)], length);
    try {
      writeFileSync(port, bytes.toString('base64') + '\n');
    } catch {
      // Diagnostic serial writes are best effort.
    }
  });
});
