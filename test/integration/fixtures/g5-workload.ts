// Deterministic G5 stop workload. Runs inside the g5-stop image under the supervisor, with Node
// type stripping and builtins only. Readiness is written only after every handler and descendant
// is in place, so the suite never signals before the scenario exists.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';

const [mode, ...rest] = process.argv.slice(2);
const ready = process.env.G5_READY_FILE ?? '/run/g5/workload-ready';
const keepAlive = () => setInterval(() => {}, 1000);

async function escapee() {
  // A detached child calls setsid, so it leaves the supervised process group and ignores TERM/INT.
  const marker = '/run/g5/escapee-ready';
  const child = spawn(process.execPath, ['-e', `process.on('SIGTERM',()=>{});process.on('SIGINT',()=>{});
require('node:fs').writeFileSync(${JSON.stringify(marker)}, String(process.pid));setInterval(()=>{},1000);`],
  { detached: true, stdio: 'ignore' });
  child.unref();
  while (!existsSync(marker)) await delay(10);
}

if (mode === 'graceful') {
  for (const name of ['SIGTERM', 'SIGINT'] as const) {
    process.on(name, () => {
      writeFileSync('/run/g5/workload-signal', name);
      process.exit(0);
    });
  }
  keepAlive();
  writeFileSync(ready, 'ready');
} else if (mode === 'ignore-term') {
  process.on('SIGTERM', () => {});
  process.on('SIGINT', () => {});
  keepAlive();
  writeFileSync(ready, 'ready');
} else if (mode === 'escape' || mode === 'escape-ignore') {
  // The escapee always survives a group TERM. The leader exits on TERM or ignores TERM and INT.
  if (mode === 'escape-ignore') {
    process.on('SIGTERM', () => {});
    process.on('SIGINT', () => {});
  } else process.on('SIGTERM', () => process.exit(0));
  await escapee();
  keepAlive();
  writeFileSync(ready, 'ready');
} else if (mode === 'print') {
  // Legal filenames that contain "deploy" are ordinary arguments, not a deploy action.
  const [file] = rest;
  if (!file?.includes('deploy')) process.exit(2);
  writeFileSync(ready, 'ready');
  process.stdout.write(readFileSync('/opt/g5-fixture/codex-sample.jsonl', 'utf8'));
  process.stderr.write(`opened ${file} Authorization: Bearer sk-fixture-${'x'.repeat(24)}\n`);
} else if (mode === 'session') {
  // Each run gets a private writable session store: a marker from an earlier run must not exist.
  const marker = '/tmp/g5-session';
  if (existsSync(marker)) process.exit(3);
  writeFileSync(marker, 'private');
  writeFileSync(ready, 'ready');
} else process.exit(2);
