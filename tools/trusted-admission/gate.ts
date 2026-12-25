import { execFileSync, spawnSync } from 'node:child_process';
import type { SpawnSyncOptionsWithBufferEncoding } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { constants, tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { z } from 'zod';
import { postgresABaselinePath, requireAdmittedPostgresACases } from '../postgres-a-baseline.ts';
import { digest, gateCommand, protectedCaseLabel, protectedFileLabel, schemaVersion, sha, supervisorStep, testFailureType, unitExpectation, unknownEvidence as unknown } from './contract.ts';
import type { FailureReceipt, GuestFailure, Policy, RequestManifest, ResultManifest } from './contract.ts';
import { gateInput, writeGateFailure, writeGateRecord } from './control.ts';
import { encodedStderrLimit, formatGuestFailure } from './diagnostics.ts';
import { fetchObjects, git } from './github.ts';
import { parseTree } from './inspect.ts';
import { callerReissueBaseSha, needsCallerReissueBase, observePilotSlot, pilotCasesForGate, protectedPilotCases } from './temporal-pilot.ts';
import { requireObservation } from './verify.ts';

type Gate = Policy['roster'][number];
type Observation = ResultManifest['proofs'][number]['observation'];
const maxTap = 8 * 1024 * 1024;
const guestStderrFile = 'gate-stderr';

export function parseGuestFailure(status: string) {
  const match = /^admission-v1 ([0-9a-f]{40}|unknown) fail:([a-z]+):([1-9][0-9]{0,2})\r?\n$/.exec(status);
  if (!match) return undefined;
  const [, head = '', step = '', code = ''] = match;
  const exit = Number(code);
  const parsed = supervisorStep.safeParse(step);
  if (!parsed.success || exit > 255) return undefined;
  return { head, step: parsed.data, exit };
}

function tapFailure(gate: Extract<Gate, { kind: 'tap' }>, tap: string, tapBytes: number): Omit<GuestFailure['diagnostic'], 'slot' | 'step' | 'exit'> {
  const lines = tap.split(/\r?\n/);
  lines.pop(); // A partial serial line is not evidence.
  const parents = [new Set<number>()];
  type Fields = Map<string, string[]>;
  let first: { ordinal: number; name: string; line: number; indent: string; siblings: Set<number> } | undefined;
  let duplicateOrdinal = false;
  let yaml: { indent: string; fields: Fields | undefined } | undefined;
  let diagnostic: Fields | undefined;
  const footer = new Map<string, number[]>();
  for (const [index, line] of lines.entries()) {
    if (yaml) {
      if (line === `${yaml.indent}...`) {
        if (yaml.fields) diagnostic = yaml.fields;
        yaml = undefined;
      } else if (yaml.fields && line.startsWith(yaml.indent)) {
        const field = /^(location|failureType|error):(?: (.*))?$/.exec(line.slice(yaml.indent.length));
        if (field?.[1]) {
          const values = yaml.fields.get(field[1]) ?? [];
          values.push(field[2] ?? '');
          yaml.fields.set(field[1], values);
        }
      }
      continue;
    }
    const indent = /^( +)---$/.exec(line)?.[1];
    if (indent) {
      // Only the selected record's immediate, completed diagnostic can supply fields.
      yaml = { indent, fields: first?.line === index - 1 && indent === `${first.indent}  ` ? new Map() : undefined };
      continue;
    }
    const subtest = /^((?: {4})*)# Subtest: /.exec(line);
    if (subtest) {
      const depth = (subtest[1]?.length ?? 0) / 4;
      if (parents[depth]) {
        parents.length = depth + 1;
        parents.push(new Set());
      }
      continue;
    }
    const record = /^((?: {4})*)(not ok|ok) ([1-9]\d*) - (.+)$/.exec(line);
    if (record) {
      const [, indent = '', status, number, label = ''] = record;
      const depth = indent.length / 4;
      const siblings = parents[depth];
      if (!siblings) continue;
      parents.length = depth + 1;
      const ordinal = Number(number);
      if (!first && status === 'not ok' && !/[ \t]+#[ \t]*(?:TODO|SKIP)(?:[ \t]|$)/i.test(label)) {
        first = { ordinal, name: label.replaceAll('\\#', '#'), line: index, indent, siblings };
        duplicateOrdinal = siblings.has(ordinal);
      } else if (first?.siblings === siblings && first.ordinal === ordinal) {
        duplicateOrdinal = true;
      }
      siblings.add(ordinal);
      continue;
    }
    const field = /^# (pass|fail|skipped) (.*)$/.exec(line);
    if (field?.[1]) {
      const key = field[1];
      const value = /^\d+$/.test(field[2] ?? '') ? Number(field[2]) : NaN;
      const values = footer.get(key) ?? [];
      values.push(value);
      footer.set(key, values);
    }
  }
  const valid = first && !duplicateOrdinal && Number.isSafeInteger(first.ordinal) ? first : undefined;
  const scalar = (key: string) => {
    const values = diagnostic?.get(key);
    return values?.length === 1 ? values[0]?.replace(/^(['"])(.*)\1$/, '$2') : undefined;
  };
  const fileLabel = (path: string | undefined) => path && /^[-\w./]{0,4095}[-\w.]$/.test(path) ?
    protectedFileLabel(gate.slot, basename(path)) : unknown;
  const location = /^(.{1,4096}):[1-9]\d*:[1-9]\d*$/.exec(scalar('location') ?? '')?.[1];
  const locatedFile = valid ? fileLabel(location) : unknown;
  const reportedFile = valid?.indent === '' ? fileLabel(valid.name) : unknown;
  const fileResult = reportedFile !== unknown;
  let file = locatedFile;
  if (fileResult) {
    file = !diagnostic?.has('location') || reportedFile === locatedFile ? reportedFile : unknown;
  }
  const name = fileResult ? file : valid ? protectedCaseLabel(gate.slot, valid.name) : unknown;
  const type = testFailureType.safeParse(scalar('failureType'));
  let failureType: GuestFailure['diagnostic']['failureType'] =
    valid && type.success && (!fileResult || file !== unknown) ? type.data : unknown;
  if (fileResult && failureType === 'testTimeoutFailure' && !/^test timed out after [1-9]\d*ms$/.test(scalar('error') ?? '')) {
    failureType = unknown;
  }
  if (failureType === 'cancelledByParent' &&
      scalar('error') !== 'test did not finish before its parent and was cancelled') {
    failureType = unknown;
  }
  const count = (key: string) => {
    const values = footer.get(key);
    return values?.length === 1 && Number.isSafeInteger(values[0]) ? values[0] : undefined;
  };
  const pass = count('pass');
  const fail = count('fail');
  const skip = count('skipped');
  // Node counts timeouts and cancellations under `cancelled`, separately from `fail`.
  const cancelled = failureType === 'testTimeoutFailure' || failureType === 'cancelledByParent';
  const complete = pass !== undefined && fail !== undefined && skip !== undefined && (!valid || fail > 0 || cancelled);
  return {
    ordinal: valid?.ordinal ?? unknown, file, name, failureType,
    pass: complete ? pass : unknown, fail: complete ? fail : unknown, skip: complete ? skip : unknown, tapBytes,
  };
}

function observeUnitTap(lines: string[], conditionalCases: readonly string[], retiredCases: readonly string[] = []) {
  const counts = { pass: 0, fail: 0, skipped: 0, todo: 0, suites: 0 };
  const scopes = [{ records: 0, planned: false }];
  const conditional = new Map<string, boolean>();
  const invalid = 'V2 unit TAP case records do not match their plan';
  // #578: a retired name in any record, at any depth and with any directive, rejects the slot.
  const retired = new Set(retiredCases);
  const requireNotRetired = (...names: string[]) => {
    if (names.some(name => retired.has(name) || retired.has(name.trimEnd()))) throw new Error('V2 unit TAP reports a retired case');
  };
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index] ?? '';
    const plan = /^((?: {4})*)1\.\.(\d+)$/.exec(line);
    const record = /^((?: {4})*)(ok|not ok) ([1-9]\d*) - (.+)$/.exec(line);
    if (!plan && !record) {
      const subtest = /^(?: {4})*# Subtest: (.+)$/.exec(line)?.[1];
      if (subtest !== undefined) requireNotRetired(subtest.replaceAll('\\#', '#'));
      if (/^\s*(?:Bail out!|(?:ok|not ok)(?:\s|$)|1\.\.)/i.test(line)) throw new Error(invalid);
      continue;
    }
    const indent = (plan ?? record)?.[1] ?? '';
    const depth = indent.length / 4;
    if (depth === scopes.length && !scopes.at(-1)?.planned) scopes.push({ records: 0, planned: false });
    const scope = scopes[depth];
    if (!scope || scope.planned) throw new Error(invalid);
    // Node closes a nested plan immediately before emitting its parent result.
    if (depth < scopes.length - 1) {
      if (!record || depth !== scopes.length - 2 || !scopes.at(-1)?.planned) throw new Error(invalid);
      scopes.pop();
    }
    if (plan) {
      if (Number(plan[2]) !== scope.records) throw new Error(invalid);
      scope.planned = true;
      continue;
    }
    if (!record || Number(record[3]) !== ++scope.records) throw new Error(invalid);
    const label = record[4] ?? '';
    // Only try the first character of each whitespace run.
    const directive = /(?<![ \t])[ \t]+#[ \t]*(SKIP|TODO)(?:[ \t]|$)/i.exec(label);
    const outcome = directive?.[1]?.toUpperCase() === 'TODO' ? 'todo'
      : directive ? 'skipped' : record[2] === 'ok' ? 'pass' : 'fail';
    const name = label.slice(0, directive?.index ?? label.length).replaceAll('\\#', '#');
    requireNotRetired(name, label.replaceAll('\\#', '#'));
    const diagnosticIndent = indent + '  ';
    let suite = false;
    if (lines[index + 1] === diagnosticIndent + '---') {
      const yamlEnd = diagnosticIndent + '...';
      while (++index < lines.length && lines[index] !== yamlEnd) {
        if (lines[index] === diagnosticIndent + "type: 'suite'") suite = true;
      }
      if (index === lines.length) throw new Error(invalid);
    }
    if (suite && outcome === 'fail') throw new Error('V2 unit TAP has a failed suite');
    // Suite results occupy plan positions but do not contribute to Node's test totals.
    counts[suite ? 'suites' : outcome]++;
    if (depth === 0 && conditionalCases.includes(name)) {
      conditional.set(name, !conditional.has(name) && !suite && outcome === 'pass');
    }
  }
  if (scopes.length !== 1 || !scopes[0]?.planned) throw new Error(invalid);
  return { ...counts, conditionalPassed: [...conditional.values()].filter(Boolean).length };
}

export function observeSuite(gate: Gate, tap: string, command = gate.script): Observation {
  if (gate.kind === 'check') return { kind: 'check', script: command, checkPassed: true, buildPassed: true };
  const pilotCases = pilotCasesForGate(gate);
  if (pilotCases) {
    return { kind: 'tap', script: gate.script, title: gate.title, minimum: gate.minimum,
      suiteCount: 0, suitePassed: false, ...observePilotSlot(gate.slot, tap, gate.minimum, pilotCases) };
  }
  const lines = tap.split(/\r?\n/);
  const summary = (field: string) => {
    const matches = lines.flatMap(line => {
      const match = new RegExp(`^# ${field} (\\d+)$`).exec(line);
      return match ? [Number(match[1])] : [];
    });
    return z.number().int().nonnegative().parse(matches.length === 1 ? matches[0] : undefined);
  };
  const unit = unitExpectation(gate);
  if (unit) {
    const tests = summary('tests');
    const passed = summary('pass');
    const failed = summary('fail');
    const skipped = summary('skipped');
    const todo = summary('todo');
    const records = observeUnitTap(lines, unit.conditionalCases, gate.retiredCases);
    if (summary('cancelled') !== 0 || tests !== passed + failed + skipped + todo ||
        passed !== records.pass || failed !== records.fail || skipped !== records.skipped ||
        todo !== records.todo || summary('suites') !== records.suites) {
      throw new Error('V2 unit TAP has cancellations or an inconsistent summary');
    }
    return { kind: 'tap', script: gate.script, title: gate.title, minimum: gate.minimum,
      suiteCount: 0, suitePassed: false, tests, directPassed: passed, failed, skipped, todo, conditionalPassed: records.conditionalPassed };
  }
  const unescape = (entry: string) => entry.replaceAll('\\#', '#');
  let suiteCount = 0;
  let suitePassed = false;
  let inside = false;
  const directOrdinals = new Set<number>();
  let plan: number | undefined;
  let requiredCase: string | undefined;
  const requiredCases = new Map<string, number>();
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
    const label = unescape(name);
    if (label === gate.requiredCase) requiredCase = gate.requiredCase;
    if (gate.requiredCases?.includes(label)) requiredCases.set(label, (requiredCases.get(label) ?? 0) + 1);
  }
  return { kind: 'tap', script: gate.script, title: gate.title, minimum: gate.minimum, suiteCount, suitePassed,
    tests: summary('tests'), directPassed: directOrdinals.size, failed: summary('fail'), skipped: summary('skipped'), todo: summary('todo'),
    ...(requiredCase ? { requiredCase } : {}),
    ...(gate.requiredCases && { requiredCases: gate.requiredCases.filter(label => requiredCases.get(label) === 1) }) };
}

function requireGuestSuccess(head: string, status: string, requireG5Measurements?: boolean) {
  const measurements = requireG5Measurements ? ' g5-fixture=ok g5-residue=ok' : '';
  const receipt = `admission-v1 ${head} 0${measurements}`;
  if (status !== receipt + '\n' && status !== receipt + '\r\n') {
    if (requireG5Measurements) {
      throw new Error('Guest supervisor did not confirm G5 fixture and residue at the requested SHA');
    }
    throw new Error('Guest supervisor did not confirm successful execution at the requested SHA');
  }
}

export function guestResult(head: string, gate: Gate, status: string, tap: string,
  options?: { requireG5Measurements?: boolean; command?: string }): Observation {
  requireGuestSuccess(head, status, options?.requireG5Measurements);
  const observation = observeSuite(gate, tap, options?.command);
  requireObservation(observation, gate, options?.command);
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

// 30-minute guest cap per slot (Owner Directive 2026-12-21 (#537)).
export const guestTimeout = 1_800_000;

export function captureGuestTap(directory: string, timeout = guestTimeout): string {
  return captureGuestTapBuffer(directory, timeout).toString('utf8');
}

export function captureGuestTapBuffer(directory: string, timeout = guestTimeout,
  reportBootFailure?: (exitStatus: number | null, stderr: string) => void): Buffer {
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > guestTimeout) {
    throw new RangeError(`Guest timeout must be an integer between 1 and ${guestTimeout} ms`);
  }
  // The untrusted TAP port reaches a bounded host pipe and never opens a host file.
  const options: SpawnSyncOptionsWithBufferEncoding = {
    cwd: directory, env: { PATH: process.env.PATH, HOME: directory }, timeout,
    stdio: ['ignore', 'pipe', reportBootFailure ? 'pipe' : 'ignore'], maxBuffer: maxTap, killSignal: 'SIGKILL',
  };
  const started = performance.now();
  const result = spawnSync('qemu-system-x86_64', [
    '-nodefaults', '-no-user-config', '-machine', 'q35,accel=kvm', '-cpu', 'host', '-m', '6G', '-smp', '2',
    '-display', 'none', '-monitor', 'none', '-nic', 'none', '-no-reboot', '-snapshot',
    '-sandbox', 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny',
    '-drive', 'file=guest.qcow2,if=virtio,format=qcow2', '-cdrom', 'seed.iso',
    '-serial', 'null', '-serial', 'file:status', '-serial', 'stdio',
    '-serial', `file:${guestStderrFile}`,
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

  if (reportBootFailure && outcome !== 'success') {
    // Keep the CI diagnostic on one line and strip terminal control and Unicode formatting codes.
    const stderr = result.stderr?.toString('utf8').replace(/[\r\n\u2028\u2029]+/g, ' ')
      .replace(/[\p{Cc}\p{Cf}]/gu, '').trim().slice(0, 512) ?? '';
    reportBootFailure(exitStatus, stderr);
  }
  if (errorCode === 'ENOBUFS') {
    throw new Error('Guest TAP exceeded the receipt limit');
  }
  if (result.error || result.status !== 0) throw new Error('Admission guest host command failed');
  return result.stdout;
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
  hostBudget?: { remainingMs: number };
  qemuBudget?: { remainingMs: number };
  run(tool: string, args: string[], options: { cwd: string; timeout: number }): Buffer;
  boot(directory: string, timeout?: number): Buffer | string;
  /** Monotonic millisecond clock for shared budgets; tests inject one. */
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
  boot: captureGuestTapBuffer,
};

function reportDownloadFailure(error: unknown) {
  const { status, stdout, code } = (error ?? {}) as { status?: unknown; stdout?: unknown; code?: unknown };
  const curlExit = typeof status === 'number' && Number.isInteger(status) ? status : unknown;
  const outcome = curlExit === 28 ? 'timeout' : code === 'ETIMEDOUT' ? 'host-timeout' :
    curlExit === unknown ? 'process-error' : 'nonzero-exit';
  const metrics = Buffer.isBuffer(stdout) && stdout.length <= 128 ? stdout.toString() : '';
  const [, http = unknown, seconds = unknown, bytes = unknown] = /^(\d{3}) (\d{1,9}(?:\.\d{1,9})?) (\d{1,16})\r?\n$/.exec(metrics) ?? [];
  console.error(`Admission image download: outcome=${outcome} curlExit=${curlExit} httpStatus=${http} timeSeconds=${seconds} bytesReceived=${bytes}`);
}

function readGuestStderr(directory: string) {
  try {
    const encoded = boundedText(join(directory, guestStderrFile), encodedStderrLimit).replace(/[\r\n]/g, '');
    if (encoded.length % 4 === 0 && /^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) return Buffer.from(encoded, 'base64');
  } catch {
    // Missing or oversized diagnostics cannot affect the slot's result.
  }
  return undefined;
}

// Shared by per-PR admission and the image smoke: download, verify and boot one pinned image.
export function runGuest(image: GuestImage, input: GuestInput, host: GuestHost = systemHost) {
  const { status, tap } = runGuestCapture(image, input, host);
  return { status, tap: tap.toString() };
}

function runGuestCapture(image: GuestImage, input: GuestInput, host: GuestHost = systemHost) {
  const now = () => host.now?.() ?? Math.floor(performance.now());
  const started = now();
  const shared = host.hostBudget;
  const qemuBudget = host.qemuBudget;
  if (shared && shared.remainingMs <= 0) throw new Error('Admission guest host deadline exceeded');
  const bootTimeout = Math.min(guestTimeout, qemuBudget?.remainingMs ?? guestTimeout);
  if (bootTimeout <= 0) throw new Error('Admission guest QEMU deadline exceeded');
  const directory = mkdtempSync(join(host.slotParent ?? tmpdir(), 'admission-guest-'));
  let hostLeft = hostTimeout;
  let bootMs = 0;
  const sharedLeft = () => shared ? shared.remainingMs - Math.max(0, now() - started) : Infinity;
  const runHost = (tool: string, args: string[]) => {
    const timeout = Math.min(hostLeft, sharedLeft());
    if (timeout <= 0) throw new Error('Admission guest host deadline exceeded');
    const commandStarted = now();
    try { return host.run(tool, args, { cwd: directory, timeout }); }
    finally { hostLeft -= Math.max(0, now() - commandStarted); }
  };
  let result: { status: string; tap: ReturnType<GuestHost['boot']>; stderr?: Buffer | undefined };
  try {
    const seed = join(directory, 'seed');
    mkdirSync(seed);
    writeFileSync(join(seed, 'candidate.pack'), input.pack);
    writeFileSync(join(seed, 'head'), `${input.head}\n`);
    writeFileSync(join(seed, 'command'), `${input.script}\n`);
    if (input.g5FixtureImage) writeFileSync(join(seed, 'g5-fixture-image'), `${input.g5FixtureImage}\n`);
    if (input.telegramProcessTrace) writeFileSync(join(seed, 'telegram-process-trace'), '');
    copyFileSync(new URL('./guest.sh', import.meta.url), join(seed, 'guest.sh'));
    copyFileSync(new URL('./guest-stderr.ts', import.meta.url), join(seed, 'guest-stderr.ts'));
    // Only the seed is attached. No host filesystem, command files, socket, credentials or NIC.
    runHost('xorriso', ['-as', 'mkisofs', '-quiet', '-r', '-J', '-V', 'ADMISSION', '-o', 'seed.iso', seed]);
    const download = ['--fail', '--silent', '--show-error', '--proto', '=https', '--max-filesize', '4294967296',
      '--max-time', String(downloadMaxTime), '--write-out', '%{http_code} %{time_total} %{size_download}\n',
      '--output', 'guest.qcow2', '--url', image.url];
    // Self-acceptance links a local image. Per-PR admission downloads it under a separate timeout.
    try {
      if (shared) runHost('curl', download);
      else host.run('curl', download, { cwd: directory, timeout: downloadTimeout });
    } catch (error) {
      reportDownloadFailure(error);
      throw error;
    }
    if (runHost('sha256sum', ['guest.qcow2']).toString().split(/\s/, 1)[0] !== image.sha256) {
      throw new Error('Admission guest image digest mismatch');
    }
    const diskInfo = JSON.parse(runHost('qemu-img', ['info', '--output=json', 'guest.qcow2']).toString()) as
      { format?: string; 'backing-filename'?: string; 'format-specific'?: { data?: { 'data-file'?: string } } };
    if (diskInfo.format !== 'qcow2' || diskInfo['backing-filename'] || diskInfo['format-specific']?.data?.['data-file']) {
      throw new Error('Guest image must be self-contained');
    }
    chmodSync(join(directory, 'guest.qcow2'), 0o400);
    if (sharedLeft() <= 0) throw new Error('Admission guest host deadline exceeded');
    const bootStarted = now();
    let tap: ReturnType<GuestHost['boot']>;
    try { tap = host.boot(directory, bootTimeout); }
    finally {
      bootMs = Math.max(0, now() - bootStarted);
      if (qemuBudget) qemuBudget.remainingMs -= bootMs;
    }
    if (qemuBudget && qemuBudget.remainingMs < 0) throw new Error('Admission guest QEMU deadline exceeded');
    const status = boundedText(join(directory, 'status'), 512);
    result = { status, tap };
    const failure = parseGuestFailure(status);
    if (failure?.head === input.head && failure.step === 'gate') result.stderr = readGuestStderr(directory);
  } finally {
    rmSync(directory, { recursive: true, force: true });
    if (shared) shared.remainingMs -= Math.max(0, now() - started - bootMs);
  }
  if (shared && shared.remainingMs <= 0) throw new Error('Admission guest host deadline exceeded');
  return result;
}

const candidateBaselineLimit = 1024 * 1024;
const baselineDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/**
 * #554: read the candidate's PostgreSQL A baseline as data from the exact candidate commit. Only a regular blob is
 * accepted. The blob is part of the candidate tree, so its OID is bound by the proposed policy digest. Any absent,
 * linked, oversized or non-UTF-8 file yields undefined, which the gate rejects.
 */
export function readCandidateBaseline(directory: string, head: string, slot: string): string | undefined {
  const path = postgresABaselinePath(slot);
  if (!path) return undefined;
  try {
    const entries = parseTree(git(directory, ['ls-tree', '-z', '--full-tree', sha.parse(head), '--', path]));
    const entry = entries.get(path);
    if (entries.size !== 1 || entry?.mode !== '100644') return undefined;
    const size = Number(git(directory, ['cat-file', '-s', entry.oid]).toString().trim());
    if (!Number.isSafeInteger(size) || size > candidateBaselineLimit) return undefined;
    return baselineDecoder.decode(git(directory, ['cat-file', 'blob', entry.oid], { maxBuffer: candidateBaselineLimit + 1 }));
  } catch {
    return undefined;
  }
}

function preparePack(request: RequestManifest, slot: string, base?: string) {
  const directory = mkdtempSync(join(tmpdir(), 'admission-pack-'));
  try {
    fetchObjects(directory, request.binding.pullRequest, true, 'develop', base);
    const head = git(directory, ['rev-parse', 'refs/admission/candidate']).toString().trim();
    if (head !== request.binding.candidateSha) throw new Error('Candidate SHA changed before execution');
    const pack = git(directory, ['pack-objects', '--stdout', '--revs'],
      { input: [head, ...(base ? [base] : [])].join('\n') + '\n', maxBuffer: 64 * 1024 * 1024 });
    return { head, pack, baseline: readCandidateBaseline(directory, head, slot) };
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

function readGuest(request: RequestManifest, gate: Gate) {
  const pin: unknown = JSON.parse(readFileSync(new URL('./guest-image.json', import.meta.url), 'utf8'));
  // Refuse an unpinned image before any candidate object is fetched.
  const image = requireGuestImage(pin);
  const { head, pack, baseline } = preparePack(request, gate.slot,
    needsCallerReissueBase(gate.script) ? callerReissueBaseSha : undefined);
  return { head, baseline, ...runGuestCapture(image, { head, pack, script: gateCommand(gate, request.roster) }) };
}

function reportPilotDurations(gate: Gate, tap: string) {
  if (gate.kind !== 'tap') return;
  const cases = new Set(protectedPilotCases(gate.slot));
  if (!cases.size) return;
  // Only emit a protected label once and a bounded numeric field from its own TAP record.
  const records = /^(ok|not ok) [1-9]\d* - ([^\r\n]+)\r?\n  ---\r?\n  duration_ms: (\d{1,9}(?:\.\d{1,9})?)\r?\n/gm;
  for (const [, status, label, ms] of tap.matchAll(records)) {
    const name = label!.replaceAll('\\#', '#');
    if (cases.delete(name)) console.log(status + ' ' + name + ' duration_ms=' + ms);
  }
}

function executeGuest(request: RequestManifest, gate: Gate, read: typeof readGuest): { measuredSha: string } &
  ({ observation: Observation; diagnostic?: never } | { diagnostic: FailureReceipt['diagnostic']; observation?: never }) {
  const { head, status, tap, stderr, baseline } = read(request, gate);
  const failure = parseGuestFailure(status);
  if (head !== request.binding.candidateSha) throw new Error('Gate measured a different PR head');
  const tapBytes = Buffer.isBuffer(tap) ? tap.length : Buffer.byteLength(tap);
  const text = tap.toString();
  if (failure?.head === head) {
    const { step, exit } = failure;
    if (step === 'gate') {
      console.error(formatGuestFailure(gate.slot, exit, text, stderr));
      reportPilotDurations(gate, text);
    }
    const details: ReturnType<typeof tapFailure> = step === 'gate' && gate.kind === 'tap' ? tapFailure(gate, text, tapBytes) : {
      ordinal: unknown, name: unknown, failureType: unknown, pass: unknown, fail: unknown, skip: unknown, tapBytes: unknown,
    };
    const diagnostic: GuestFailure['diagnostic'] = { slot: gate.slot, step, exit, ...details };
    return { measuredSha: head, diagnostic };
  }
  requireGuestSuccess(head, status);
  const command = gateCommand(gate, request.roster);
  let observation: Observation | undefined;
  try {
    observation = observeSuite(gate, text, command);
    requireObservation(observation, gate, command);
  } catch {
    const counts = observation?.kind === 'tap' && observation.conditionalPassed !== undefined ? {
      directPassed: observation.directPassed, skipped: observation.skipped,
      conditionalPassed: observation.conditionalPassed, failed: observation.failed, todo: observation.todo,
    } : undefined;
    return { measuredSha: head, diagnostic: { slot: gate.slot, kind: 'host-rejection',
      reason: observation ? 'observation' : 'tap', ...(counts && { counts }) } };
  }
  try {
    requireAdmittedPostgresACases(gate.slot, text, baseline);
  } catch {
    // Baseline diagnostics can include untrusted TAP labels.
    return { measuredSha: head, diagnostic: { slot: gate.slot, kind: 'host-rejection', reason: 'postgres-case-multiset' } };
  }
  reportPilotDurations(gate, text);
  return { measuredSha: head, observation };
}

export function runGate(destinationArg: string | undefined, input = gateInput, read = readGuest) {
  try {
    const { request, slot, record } = input();
    const destination = resolve(z.string().min(1).parse(destinationArg));
    if (slot === 'none') writeGateRecord(destination, { ...record, measuredSha: null, observation: null });
    else {
      const gate = request.roster.find(entry => entry.slot === slot);
      if (!gate) throw new Error('Slot is missing from protected roster');
      const result = executeGuest(request, gate, read);
      if (result.diagnostic) {
        const { executor, requestArtifact, nonce, checkRunId } = record;
        writeGateFailure(destination, { schemaVersion, executor, requestArtifact, nonce, checkRunId,
          measuredSha: result.measuredSha, diagnostic: result.diagnostic });
        if ('kind' in result.diagnostic) {
          const message = result.diagnostic.reason === 'postgres-case-multiset'
            ? 'PostgreSQL A TAP case multiset differs from the guest baseline' : 'Host rejected guest observation';
          throw new Error(`${message} ${JSON.stringify(result.diagnostic)}`);
        }
        const { step, exit } = result.diagnostic;
        const details = step === 'gate' && gate.kind === 'tap' ? ` ${JSON.stringify(result.diagnostic)}` : '';
        throw new Error(`slot=${slot} step=${step} exit=${exit}${details}`);
      }
      writeGateRecord(destination, { ...record, measuredSha: result.measuredSha, observation: result.observation });
    }
  } catch (error) {
    // Never replay untrusted serial output or a subprocess error containing arguments.
    const message = error instanceof Error && !('stderr' in error) ? error.message : 'Admission guest host command failed';
    console.error('Admission error:', message.replace(/[\r\n]/g, ' ').slice(0, 512));
    process.exitCode = 1;
  }
}

if (import.meta.main) runGate(process.argv[2]);
