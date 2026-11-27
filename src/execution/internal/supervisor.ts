// In-container supervisor for G5 / V2-017. It runs under the container init (docker --init) with
// Node's type stripping and no node_modules, so it uses Node builtins and erasable syntax only.
//
// The supervisor publishes its heartbeat in its kernel thread name. Identity and liveness come from the kernel (/proc), read by
// a fresh `docker exec` of this file, so a workload with the same UID cannot forge them. The
// workload starts behind a gate: its process group leader stops itself before exec and runs only
// after the host has durably recorded the identity and sends `release`. The only file the workload
// may write for the host is the readiness marker used by fixtures.
import { spawn } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';

export const STATE_DIR = '/run/g5';
export const SUPERVISOR_EXIT = { identityMismatch: 3, groupGone: 4, notGated: 5, usage: 64, gateTimeout: 70 } as const;
const READY_FILE = `${STATE_DIR}/workload-ready`;
const signalNumbers: Partial<Record<string, number>> = { SIGINT: 2, SIGKILL: 9, SIGTERM: 15 };
const signals = { INT: 'SIGINT', TERM: 'SIGTERM', KILL: 'SIGKILL' } as const;
type SignalName = keyof typeof signals;
export type ProcStat = { pid: number; state: string; ppid: number; pgid: number; start: string; heartbeat: number | null; gateClosed: boolean; comm: string };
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
  const comm = text.slice(open + 2, close);
  const beat = /^g5-([cr])-(\d{1,10})$/.exec(comm);
  return { pid, state, ppid, pgid, start, comm, heartbeat: beat ? Number(beat[2]) : null, gateClosed: beat?.[1] === 'c' };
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

// The supervisor owns both the watchdog and SIGCONT. Only successful delivery disarms the timer.
export function armGate(timeout: number, expire: () => void) {
  let closed = true;
  const timer = setTimeout(() => { closed = false; expire(); }, timeout);
  return (resume: () => void) => {
    if (!closed) return false;
    resume();
    closed = false;
    clearTimeout(timer);
    return true;
  };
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
    const exitCode = code ?? 128 + (signal ? signalNumbers[signal] ?? 0 : 0);
    // Keep the namespace alive until the release exec has read the ACK, even for /bin/true.
    // The helper marks itself before requesting release; its PID/start pair cannot be replayed.
    const deadline = Date.now() + gateTimeout;
    const waitForReader = () => {
      if (reader && readStat(reader.pid)?.start === reader.start && Date.now() < deadline) setTimeout(waitForReader, 5);
      else process.exit(exitCode);
    };
    waitForReader();
  });
  const openGate = armGate(gateTimeout, () => {
    if (child.pid !== undefined) {
      try { process.kill(-child.pid, 'SIGKILL'); } catch { /* gone */ }
    }
    process.exit(SUPERVISOR_EXIT.gateTimeout);
  });
  // Only this thread group can write its kernel comm. The gate ACK and heartbeat remain
  // readable by a separate exec even when the supervisor event loop stalls.
  let sequence = 0;
  let released = false;
  let reader: ProcStat | null = null;
  const heartbeat = () => writeFileSync('/proc/thread-self/comm', `g5-${released ? 'r' : 'c'}-${++sequence}`);
  process.on('SIGUSR2', () => {
    if (released || !child.pid) return;
    const leader = readStat(child.pid);
    if (!leader || leader.pgid !== leader.pid || !stopped.has(leader.state)) return;
    reader = processes().find(entry => entry.comm === 'g5-release') ?? null;
    if (!reader) return;
    released = openGate(() => process.kill(-leader.pid, 'SIGCONT'));
    heartbeat();
  });
  heartbeat();
  setInterval(heartbeat, 50);
}

async function release(args: string[]) {
  const { supervisor, leader } = derive(processes());
  if (!supervisor || !leader || args.length !== 2 || args[0] !== String(leader.pgid) || args[1] !== leader.start) {
    process.exit(SUPERVISOR_EXIT.identityMismatch);
  }
  if (!supervisor.gateClosed || !stopped.has(leader.state)) process.exit(SUPERVISOR_EXIT.notGated);
  writeFileSync('/proc/thread-self/comm', 'g5-release');
  process.kill(supervisor.pid, 'SIGUSR2');
  // The host bounds this exec by verifyMs; a lost ACK goes through the stop protocol.
  for (;;) {
    const current = readStat(supervisor.pid);
    if (!current || current.start !== supervisor.start) process.exit(SUPERVISOR_EXIT.groupGone);
    if (current.heartbeat !== null && !current.gateClosed) return;
    await delay(5);
  }
}

function parseSignalArgs(args: readonly string[]) {
  const [name, pgidText, start] = args;
  const pgid = Number(pgidText);
  if (args.length !== 3 || !name || !Object.hasOwn(signals, name)
      || !Number.isSafeInteger(pgid) || pgid < 2 || !start || !/^[0-9]{1,20}$/.test(start)) {
    process.exit(SUPERVISOR_EXIT.usage);
  }
  return { signal: signals[name as SignalName], pgid, start };
}

function signalGroup(args: string[]) {
  const { signal, pgid, start } = parseSignalArgs(args);
  const leader = readStat(pgid);
  if (!leader) process.exit(SUPERVISOR_EXIT.groupGone);
  // A reused PID or a foreign process has a different start time or group.
  if (leader.start !== start || leader.pgid !== pgid) process.exit(SUPERVISOR_EXIT.identityMismatch);
  process.kill(-pgid, signal);
}

const [mode, ...rest] = process.argv.slice(2);
if (import.meta.url === `file://${process.argv[1] ?? ''}`) {
  if (mode === 'run') run(rest);
  else if (mode === 'signal') signalGroup(rest);
  else if (mode === 'release') await release(rest);
  else if (mode === 'state' && rest.length === 0) {
    const all = processes();
    const { supervisor, leader } = derive(all);
    process.stdout.write(JSON.stringify({
      identity: leader && supervisor ? { pid: leader.pid, pgid: leader.pgid, processStart: leader.start, supervisorPid: supervisor.pid,
        bootId: readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim() } : null,
      gated: Boolean(supervisor?.gateClosed && leader && stopped.has(leader.state)),
      supervisor: supervisor ? { pid: supervisor.pid, state: supervisor.state, heartbeat: supervisor.heartbeat } : null,
      workloadReady: existsSync(READY_FILE),
    }));
  } else if (mode === 'inventory' && rest.length === 0) process.stdout.write(JSON.stringify(processes()));
  else process.exit(SUPERVISOR_EXIT.usage);
}
