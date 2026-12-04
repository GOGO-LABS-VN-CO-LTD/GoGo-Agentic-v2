import { execFileSync, spawnSync } from 'node:child_process';
import type { SpawnSyncOptionsWithBufferEncoding } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { constants, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { z } from 'zod';
import { digest } from './contract.ts';
import type { Policy, RequestManifest, ResultManifest } from './contract.ts';
import { gateInput, writeGateRecord } from './control.ts';
import { fetchObjects, git } from './github.ts';
import { requireObservation } from './verify.ts';

type Gate = Policy['roster'][number];
type Observation = ResultManifest['proofs'][number]['observation'];
const maxTap = 8 * 1024 * 1024;
const supervisorSteps = ['start', 'port', 'seed', 'checkout', 'tree', 'toolchain', 'install', 'verify', 'fixture', 'gate', 'residue', 'report'];

export function parseGuestFailure(status: string) {
  const match = /^admission-v1 ([0-9a-f]{40}|unknown) fail:([a-z]+):([1-9][0-9]{0,2})\r?\n$/.exec(status);
  if (!match) return undefined;
  const [, head = '', step = '', code = ''] = match;
  const exit = Number(code);
  if (!supervisorSteps.includes(step) || exit > 255) return undefined;
  return { head, step, exit };
}

export function observeSuite(gate: Gate, tap: string): Observation {
  if (gate.kind === 'check') return { kind: 'check', script: gate.script, checkPassed: true, buildPassed: true };
  const lines = tap.split(/\r?\n/);
  const summary = (field: string) => {
    const matches = lines.flatMap(line => {
      const match = new RegExp(`^# ${field} (\\d+)$`).exec(line);
      return match ? [Number(match[1])] : [];
    });
    return z.number().int().nonnegative().parse(matches.length === 1 ? matches[0] : undefined);
  };
  const unescape = (entry: string) => entry.replaceAll('\\#', '#');
  let suiteCount = 0;
  let suitePassed = false;
  let inside = false;
  const directOrdinals = new Set<number>();
  let plan: number | undefined;
  let requiredCase: string | undefined;
  for (const line of lines) {
    if (`# Subtest: ${gate.title}` === unescape(line)) {
      if (suiteCount !== 0) throw new Error('Duplicate named suite');
      suiteCount++;
      inside = true;
      continue;
    }
    if (!inside) continue;
    if (/^(?:ok|not ok) \d+ - /.test(line)) {
      if (plan === undefined || plan !== directOrdinals.size) {
        throw new Error('Named suite plan does not match the direct case count');
      }
      for (const ordinal of directOrdinals) {
        if (ordinal < 1 || ordinal > plan) throw new Error('Direct case ordinal is outside the suite plan');
      }
      suitePassed = unescape(line.replace(/^ok \d+ - /, '')) === gate.title;
      inside = false;
      continue;
    }
    const planned = /^    1\.\.(\d+)$/.exec(line)?.[1];
    if (planned !== undefined) {
      if (plan !== undefined) throw new Error('Duplicate named suite plan');
      plan = Number(planned);
    }
    const directCase = /^    (ok|not ok) (\d+) - (.+)$/.exec(line);
    if (!directCase) continue;
    const [, result, ordinalText, name = ''] = directCase;
    if (result !== 'ok' || / # (?:SKIP|TODO)(?: |$)/i.test(name)) {
      throw new Error('Named suite has a failed, skipped, or incomplete direct case');
    }
    const ordinal = Number(ordinalText);
    if (!Number.isSafeInteger(ordinal) || directOrdinals.has(ordinal)) {
      throw new Error('Invalid or duplicate direct case ordinal');
    }
    directOrdinals.add(ordinal);
    if (unescape(name) === gate.requiredCase) requiredCase = gate.requiredCase;
  }
  return { kind: 'tap', script: gate.script, title: gate.title, minimum: gate.minimum, suiteCount, suitePassed,
    tests: summary('tests'), directPassed: directOrdinals.size, failed: summary('fail'), skipped: summary('skipped'), todo: summary('todo'),
    ...(requiredCase ? { requiredCase } : {}) };
}

export function guestResult(head: string, gate: Gate, status: string, tap: string,
  options?: { requireG5Measurements: boolean }): Observation {
  const measurements = options?.requireG5Measurements ? ' g5-fixture=ok g5-residue=ok' : '';
  const receipt = `admission-v1 ${head} 0${measurements}`;
  if (status !== receipt + '\n' && status !== receipt + '\r\n') {
    if (options?.requireG5Measurements) {
      throw new Error('Guest supervisor did not confirm G5 fixture and residue at the requested SHA');
    }
    throw new Error('Guest supervisor did not confirm successful execution at the requested SHA');
  }
  const observation = observeSuite(gate, tap);
  requireObservation(observation, gate);
  return observation;
}

export function requireGuestImage(pin: unknown) {
  if (pin === null) throw new Error('Admission guest image is awaiting an approved pin on develop');
  return z.strictObject({ url: z.url({ protocol: /^https$/ }).refine(value => {
    const url = new URL(value);
    return !url.username && !url.password;
  }), sha256: digest }).parse(pin);
}

function boundedText(file: string, limit: number) {
  if (statSync(file).size > limit) throw new Error('Guest data exceeded the receipt limit');
  return readFileSync(file, 'utf8');
}

// 18-minute guest cap per slot (Owner 2026-11-25).
export const guestTimeout = 1_080_000;

export function captureGuestTap(directory: string, timeout = guestTimeout): string {
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > guestTimeout) {
    throw new RangeError(`Guest timeout must be an integer between 1 and ${guestTimeout} ms`);
  }
  // The untrusted TAP port reaches a bounded host pipe and never opens a host file.
  const options: SpawnSyncOptionsWithBufferEncoding = {
    cwd: directory, env: { PATH: process.env.PATH, HOME: directory }, timeout,
    stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: maxTap, killSignal: 'SIGKILL',
  };
  const started = performance.now();
  const result = spawnSync('qemu-system-x86_64', [
    '-nodefaults', '-no-user-config', '-machine', 'q35,accel=kvm', '-cpu', 'host', '-m', '6G', '-smp', '2',
    '-display', 'none', '-monitor', 'none', '-nic', 'none', '-no-reboot', '-snapshot',
    '-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
    '-drive', 'file=guest.qcow2,if=virtio,format=qcow2', '-cdrom', 'seed.iso',
    '-serial', 'null', '-serial', 'file:status', '-serial', 'stdio',
  ], options);
  const qemuElapsedMs = Math.floor(performance.now() - started);
  const exitStatus = Number.isInteger(result.status) ? result.status : null;
  const signal = result.signal && Object.hasOwn(constants.signals, result.signal) ? result.signal : null;
  const errorCode = result.error && 'code' in result.error ? result.error.code : undefined;
  let outcome: 'success' | 'nonzero-exit' | 'signal' | 'ETIMEDOUT' | 'ENOBUFS' | 'spawn-error';
  if (errorCode === 'ETIMEDOUT' || errorCode === 'ENOBUFS') outcome = errorCode;
  else if (result.error) outcome = 'spawn-error';
  else if (signal) outcome = 'signal';
  else outcome = exitStatus === 0 ? 'success' : 'nonzero-exit';
  console.error(`Admission QEMU: outcome=${outcome} qemuElapsedMs=${qemuElapsedMs} exitStatus=${exitStatus} signal=${signal}`);

  if (errorCode === 'ENOBUFS') {
    throw new Error('Guest TAP exceeded the receipt limit');
  }
  if (result.error || result.status !== 0) throw new Error('Admission guest host command failed');
  return result.stdout.toString('utf8');
}

export type GuestImage = ReturnType<typeof requireGuestImage>;
export interface GuestInput {
  head: string;
  pack: Buffer;
  script: string;
  g5FixtureImage?: string;
  telegramProcessTrace?: boolean;
}
export interface GuestHost {
  slotParent?: string;
  run(tool: string, args: string[], options: { cwd: string; timeout: number }): Buffer;
  boot(directory: string): string;
  /** Clock for the shared host deadline; tests inject one. Defaults to Date.now. */
  now?(): number;
}

// ONE deadline shared by every non-download host command of a slot (xorriso, sha256sum, qemu-img): each
// command gets only the time the slot has left, so the host part of a slot never exceeds this (review F-02).
export const hostTimeout = 180_000;
export const downloadMaxTime = 300;
// The process limit stays above curl's own limit so curl reports the timeout and exits first.
export const downloadTimeout = (downloadMaxTime + 30) * 1000;

export const systemHost: GuestHost = {
  run: (tool, args, { cwd, timeout }) => execFileSync(tool, args, {
    cwd, env: { PATH: process.env.PATH, HOME: cwd }, timeout, stdio: ['ignore', 'pipe', 'pipe'],
  }),
  boot: captureGuestTap,
};

// Shared by per-PR admission and the image smoke: download, verify and boot one pinned image.
export function runGuest(image: GuestImage, input: GuestInput, host: GuestHost = systemHost) {
  const directory = mkdtempSync(join(host.slotParent ?? tmpdir(), 'admission-guest-'));
  const now = () => host.now?.() ?? Date.now();
  let hostLeft = hostTimeout;
  const runHost = (tool: string, args: string[]) => {
    if (hostLeft <= 0) throw new Error('Admission guest host deadline exceeded');
    const started = now();
    try { return host.run(tool, args, { cwd: directory, timeout: hostLeft }); }
    finally { hostLeft -= Math.max(0, now() - started); }
  };
  try {
    const seed = join(directory, 'seed');
    mkdirSync(seed);
    writeFileSync(join(seed, 'candidate.pack'), input.pack);
    writeFileSync(join(seed, 'head'), `${input.head}\n`);
    writeFileSync(join(seed, 'command'), `${input.script}\n`);
    if (input.g5FixtureImage) writeFileSync(join(seed, 'g5-fixture-image'), `${input.g5FixtureImage}\n`);
    if (input.telegramProcessTrace) writeFileSync(join(seed, 'telegram-process-trace'), '');
    copyFileSync(new URL('./guest.sh', import.meta.url), join(seed, 'guest.sh'));
    // Only the seed is attached. No host filesystem, command files, socket, credentials or NIC.
    runHost('xorriso', ['-as', 'mkisofs', '-quiet', '-r', '-J', '-V', 'ADMISSION', '-o', 'seed.iso', seed]);
    // The download keeps its own limit and does not draw on the shared host deadline.
    host.run('curl', ['--fail', '--silent', '--show-error', '--proto', '=https', '--max-filesize', '4294967296',
      '--max-time', String(downloadMaxTime), '--output', 'guest.qcow2', '--url', image.url], { cwd: directory, timeout: downloadTimeout });
    if (runHost('sha256sum', ['guest.qcow2']).toString().split(/\s/, 1)[0] !== image.sha256) {
      throw new Error('Admission guest image digest mismatch');
    }
    const diskInfo = JSON.parse(runHost('qemu-img', ['info', '--output=json', 'guest.qcow2']).toString()) as
      { format?: string; 'backing-filename'?: string; 'format-specific'?: { data?: { 'data-file'?: string } } };
    if (diskInfo.format !== 'qcow2' || diskInfo['backing-filename'] || diskInfo['format-specific']?.data?.['data-file']) {
      throw new Error('Guest image must be self-contained');
    }
    chmodSync(join(directory, 'guest.qcow2'), 0o400);
    const tap = host.boot(directory);
    return { status: boundedText(join(directory, 'status'), 512), tap };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function preparePack(request: RequestManifest) {
  const directory = mkdtempSync(join(tmpdir(), 'admission-pack-'));
  try {
    fetchObjects(directory, request.binding.pullRequest, true);
    const head = git(directory, ['rev-parse', 'refs/admission/candidate']).toString().trim();
    if (head !== request.binding.candidateSha) throw new Error('Candidate SHA changed before execution');
    const pack = git(directory, ['pack-objects', '--stdout', '--revs'], { input: `${head}\n`, maxBuffer: 64 * 1024 * 1024 });
    return { head, pack };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function readGuest(request: RequestManifest, gate: Gate) {
  const pin: unknown = JSON.parse(readFileSync(new URL('./guest-image.json', import.meta.url), 'utf8'));
  // Refuse an unpinned image before any candidate object is fetched.
  const image = requireGuestImage(pin);
  const { head, pack } = preparePack(request);
  return { head, ...runGuest(image, { head, pack, script: gate.script }) };
}

function executeGuest(request: RequestManifest, gate: Gate, read: typeof readGuest) {
  const { head, status, tap } = read(request, gate);
  const failure = parseGuestFailure(status);
  if (failure?.head === head) throw new Error(`slot=${gate.slot} step=${failure.step} exit=${failure.exit}`);
  return { measuredSha: head, observation: guestResult(head, gate, status, tap) };
}

export function runGate(destinationArg: string | undefined, input = gateInput, read = readGuest) {
  try {
    const { request, slot, record } = input();
    const destination = resolve(z.string().min(1).parse(destinationArg));
    if (slot === 'none') writeGateRecord(destination, { ...record, measuredSha: null, observation: null });
    else {
      const gate = request.roster.find(entry => entry.slot === slot);
      if (!gate) throw new Error('Slot is missing from protected roster');
      writeGateRecord(destination, { ...record, ...executeGuest(request, gate, read) });
    }
  } catch (error) {
    // Never replay untrusted serial output or a subprocess error containing arguments.
    const message = error instanceof Error && !('stderr' in error) ? error.message : 'Admission guest host command failed';
    console.error('Admission error:', message.replace(/[\r\n]/g, ' ').slice(0, 512));
    process.exitCode = 1;
  }
}

if (import.meta.main) runGate(process.argv[2]);
