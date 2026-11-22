// In-container supervisor for G5 / V2-017. It runs under the container init (docker --init) with
// Node's type stripping and no node_modules, so it uses Node builtins and erasable syntax only.
// The host never trusts a PID alone: every signal names the process group and its start time.
import { spawn } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';

export const STATE_DIR = '/run/g5';
export const SUPERVISOR_EXIT = { identityMismatch: 3, groupGone: 4, usage: 64 } as const;
const READY_FILE = `${STATE_DIR}/workload-ready`;
const ACK_FILE = `${STATE_DIR}/identity-ack`;
const signalNumbers: Partial<Record<string, number>> = { SIGINT: 2, SIGKILL: 9, SIGTERM: 15 };
const signals = { INT: 'SIGINT', TERM: 'SIGTERM', KILL: 'SIGKILL' } as const;
type SignalName = keyof typeof signals;
export type ProcStat = { pid: number; ppid: number; pgid: number; start: string };

// /proc/<pid>/stat: "pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt
// utime stime cutime cstime priority nice threads itrealvalue starttime ...". comm may hold spaces or ')'.
export function parseStat(text: string): ProcStat | null {
  const open = text.indexOf(' (');
  const close = text.lastIndexOf(') ');
  if (open < 1 || close < open) return null;
  const fields = text.slice(close + 2).trim().split(' ');
  const pid = Number(text.slice(0, open));
  const ppid = Number(fields[1]);
  const pgid = Number(fields[2]);
  const start = fields[19];
  if (!Number.isSafeInteger(pid) || !Number.isSafeInteger(ppid) || !Number.isSafeInteger(pgid)
      || start === undefined || !/^[0-9]{1,20}$/.test(start)) return null;
  return { pid, ppid, pgid, start };
}

function readStat(pid: number): ProcStat | null {
  try { return parseStat(readFileSync(`/proc/${pid}/stat`, 'utf8')); } catch { return null; }
}

function processes(): ProcStat[] {
  return readdirSync('/proc').filter(name => /^[0-9]+$/.test(name)).flatMap(name => {
    const stat = readStat(Number(name));
    return stat && stat.pid !== process.pid ? [stat] : [];
  });
}

function readJson(name: string): unknown {
  try { return JSON.parse(readFileSync(`${STATE_DIR}/${name}`, 'utf8')) as unknown; } catch { return null; }
}

function writeState(name: string, value: unknown) {
  const temporary = `${STATE_DIR}/.${name}.tmp`;
  writeFileSync(temporary, JSON.stringify(value), { mode: 0o600 });
  renameSync(temporary, `${STATE_DIR}/${name}`);
}

function option(args: string[], name: string, fallback: number) {
  const index = args.indexOf(name);
  const value = index >= 0 && index < args.indexOf('--') ? Number(args[index + 1]) : fallback;
  if (!Number.isSafeInteger(value) || value < 10 || value > 600_000) process.exit(SUPERVISOR_EXIT.usage);
  return value;
}

function run(args: string[]) {
  const separator = args.indexOf('--');
  const [command, ...argv] = separator >= 0 ? args.slice(separator + 1) : [];
  if (!command) process.exit(SUPERVISOR_EXIT.usage);
  const ackTimeout = option(args, '--ack-timeout-ms', 20_000);
  const heartbeatMs = option(args, '--heartbeat-ms', 250);
  // A detached child calls setsid before exec, so its PID is the process group ID the host
  // signals. libuv returns from spawn only after exec, so the group exists when we read it.
  const child = spawn(command, argv, { detached: true, stdio: ['ignore', 'inherit', 'inherit'],
    env: { ...process.env, G5_READY_FILE: READY_FILE } });
  let exited = false;
  const forward = (name: 'SIGINT' | 'SIGTERM') => {
    if (child.pid !== undefined && !exited) {
      try { process.kill(-child.pid, name); } catch { /* The group is already gone. */ }
    }
  };
  process.on('SIGTERM', () => forward('SIGTERM'));
  process.on('SIGINT', () => forward('SIGINT'));
  child.once('error', () => process.exit(SUPERVISOR_EXIT.usage));
  child.once('exit', (code, signal) => {
    exited = true;
    writeState('exit.json', { code, signal });
    // Keep the container until the host has read the start identity or the readiness failure
    // (bounded by the acknowledgement timeout), then exit. Exit of this
    // process ends the init's only child, and the kernel kills every remaining process in the
    // container PID namespace, including descendants that left the group.
    const deadline = Date.now() + ackTimeout;
    const finish = () => {
      if (!existsSync(ACK_FILE) && Date.now() < deadline) {
        setTimeout(finish, 20);
        return;
      }
      process.exit(code ?? 128 + (signal ? signalNumbers[signal] ?? 0 : 0));
    };
    finish();
  });
  const stat = child.pid === undefined ? null : readStat(child.pid);
  if (!stat || stat.pgid !== stat.pid) {
    writeState('readiness.json', { ready: false });
    forward('SIGTERM');
    return;
  }
  writeState('identity.json', {
    pid: stat.pid, pgid: stat.pgid, processStart: stat.start, supervisorPid: process.pid,
    bootId: readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim(),
  });
  let sequence = 0;
  const beat = () => writeState('heartbeat.json', { sequence: ++sequence });
  beat();
  setInterval(beat, heartbeatMs).unref();
}

function signalGroup(args: string[]) {
  const [name, pgidText, start] = args;
  const pgid = Number(pgidText);
  if (!name || !(name in signals) || !Number.isSafeInteger(pgid) || pgid < 2 || !start || !/^[0-9]{1,20}$/.test(start)) {
    process.exit(SUPERVISOR_EXIT.usage);
  }
  const leader = readStat(pgid);
  if (!leader) process.exit(SUPERVISOR_EXIT.groupGone);
  // A reused PID or a foreign process has a different start time or group.
  if (leader.start !== start || leader.pgid !== pgid) process.exit(SUPERVISOR_EXIT.identityMismatch);
  process.kill(-pgid, signals[name as SignalName]);
}

const [mode, ...rest] = process.argv.slice(2);
if (import.meta.url === `file://${process.argv[1] ?? ''}`) {
  if (mode === 'run') run(rest);
  else if (mode === 'signal') signalGroup(rest);
  else if (mode === 'state') {
    const identity = readJson('identity.json');
    const readiness = readJson('readiness.json');
    if (rest[0] === '--ack' && (identity !== null || readiness !== null)) writeFileSync(ACK_FILE, '', { mode: 0o600 });
    process.stdout.write(JSON.stringify({ identity, readiness, workloadReady: existsSync(READY_FILE),
      heartbeat: readJson('heartbeat.json'), exit: readJson('exit.json') }));
  } else if (mode === 'inventory') process.stdout.write(JSON.stringify(processes()));
  else process.exit(SUPERVISOR_EXIT.usage);
}
