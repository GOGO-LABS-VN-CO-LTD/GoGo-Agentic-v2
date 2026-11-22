// In-container supervisor for G5 / V2-017. It runs under the container init (docker --init) with
// Node's type stripping and no node_modules, so it uses Node builtins and erasable syntax only.
//
// The supervisor writes no state file. Identity and liveness come from the kernel (/proc), read by
// a fresh `docker exec` of this file, so a workload with the same UID cannot forge them. The
// workload starts behind a gate: its process group leader stops itself before exec and runs only
// after the host has durably recorded the identity and sends `release`. The only file the workload
// may write for the host is the readiness marker used by fixtures.
import { spawn } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';

export const STATE_DIR = '/run/g5';
export const SUPERVISOR_EXIT = { identityMismatch: 3, groupGone: 4, notGated: 5, usage: 64, gateTimeout: 70 } as const;
const READY_FILE = `${STATE_DIR}/workload-ready`;
const signalNumbers: Partial<Record<string, number>> = { SIGINT: 2, SIGKILL: 9, SIGTERM: 15 };
const signals = { INT: 'SIGINT', TERM: 'SIGTERM', KILL: 'SIGKILL', CONT: 'SIGCONT' } as const;
type SignalName = keyof typeof signals;
export type ProcStat = { pid: number; state: string; ppid: number; pgid: number; start: string };
const stopped = new Set(['T', 't']);

// /proc/<pid>/stat: "pid (comm) state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt
// utime stime cutime cstime priority nice threads itrealvalue starttime ...". comm may hold spaces or ')'.
export function parseStat(text: string): ProcStat | null {
  const open = text.indexOf(' (');
  const close = text.lastIndexOf(') ');
  if (open < 1 || close < open) return null;
  const fields = text.slice(close + 2).trim().split(' ');
  const pid = Number(text.slice(0, open));
  const state = fields[0] ?? '';
  const ppid = Number(fields[1]);
  const pgid = Number(fields[2]);
  const start = fields[19];
  if (!Number.isSafeInteger(pid) || !/^[A-Za-z]$/.test(state) || !Number.isSafeInteger(ppid) || !Number.isSafeInteger(pgid)
      || start === undefined || !/^[0-9]{1,20}$/.test(start)) return null;
  return { pid, state, ppid, pgid, start };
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

const byStart = (a: ProcStat, b: ProcStat) => Number(BigInt(a.start) - BigInt(b.start)) || a.pid - b.pid;

// Kernel-derived view: the supervisor is the earliest child of the init (descendants reparented to
// the init start later), and the leader is its earliest child that leads its own process group.
export function derive(all: readonly ProcStat[]) {
  const supervisor = all.filter(entry => entry.ppid === 1 && entry.pid !== 1).sort(byStart)[0] ?? null;
  const leader = supervisor ? all.filter(entry => entry.ppid === supervisor.pid && entry.pgid === entry.pid).sort(byStart)[0] ?? null : null;
  return { supervisor, leader };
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
  const gateTimeout = option(args, '--gate-timeout-ms', 20_000);
  // A detached child calls setsid, so its PID is the group ID. The gate shell stops itself and
  // keeps that PID and start time across exec.
  const child = spawn('/bin/sh', ['-c', 'kill -STOP $$ && exec "$0" "$@"', command, ...argv], {
    detached: true, stdio: ['ignore', 'inherit', 'inherit'], env: { ...process.env, G5_READY_FILE: READY_FILE },
  });
  let exited = false;
  const forward = (name: 'SIGINT' | 'SIGTERM') => {
    if (child.pid !== undefined && !exited) {
      try { process.kill(-child.pid, name); } catch { /* The group is already gone. */ }
    }
  };
  process.on('SIGTERM', () => forward('SIGTERM'));
  process.on('SIGINT', () => forward('SIGINT'));
  child.once('error', () => process.exit(SUPERVISOR_EXIT.usage));
  // Exit of this process ends the init's only child, and the kernel then kills every remaining
  // process in the container PID namespace, including descendants that left the group.
  child.once('exit', (code, signal) => {
    exited = true;
    process.exit(code ?? 128 + (signal ? signalNumbers[signal] ?? 0 : 0));
  });
  // A gate the host never releases ends the run instead of waiting forever.
  const deadline = Date.now() + gateTimeout;
  let released = false;
  const watch = setInterval(() => {
    const leader = child.pid === undefined ? null : readStat(child.pid);
    if (leader && !stopped.has(leader.state)) released = true;
    if (released) clearInterval(watch);
    else if (Date.now() > deadline && child.pid !== undefined) {
      try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ }
      process.exit(SUPERVISOR_EXIT.gateTimeout);
    }
  }, 20);
}

// Signal (or release) the group only when its leader still has the recorded start time.
function signalGroup(args: string[], release: boolean) {
  const [name, pgidText, start] = release ? ['CONT', ...args] : args;
  const pgid = Number(pgidText);
  if (!name || !(name in signals) || !Number.isSafeInteger(pgid) || pgid < 2 || !start || !/^[0-9]{1,20}$/.test(start)) {
    process.exit(SUPERVISOR_EXIT.usage);
  }
  const leader = readStat(pgid);
  if (!leader) process.exit(SUPERVISOR_EXIT.groupGone);
  // A reused PID or a foreign process has a different start time or group.
  if (leader.start !== start || leader.pgid !== pgid) process.exit(SUPERVISOR_EXIT.identityMismatch);
  if (release && !stopped.has(leader.state)) process.exit(SUPERVISOR_EXIT.notGated);
  process.kill(-pgid, signals[name as SignalName]);
}

const [mode, ...rest] = process.argv.slice(2);
if (import.meta.url === `file://${process.argv[1] ?? ''}`) {
  if (mode === 'run') run(rest);
  else if (mode === 'signal') signalGroup(rest, false);
  else if (mode === 'release') signalGroup(rest, true);
  else if (mode === 'state') {
    const all = processes();
    const { supervisor, leader } = derive(all);
    process.stdout.write(JSON.stringify({
      identity: leader && supervisor ? { pid: leader.pid, pgid: leader.pgid, processStart: leader.start, supervisorPid: supervisor.pid,
        bootId: readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim() } : null,
      gated: leader ? stopped.has(leader.state) : false,
      supervisor: supervisor ? { pid: supervisor.pid, state: supervisor.state } : null,
      workloadReady: existsSync(READY_FILE),
    }));
  } else if (mode === 'inventory') process.stdout.write(JSON.stringify(processes()));
  else process.exit(SUPERVISOR_EXIT.usage);
}
