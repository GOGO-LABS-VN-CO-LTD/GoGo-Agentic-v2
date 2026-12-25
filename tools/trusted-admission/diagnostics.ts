import { basename } from 'node:path';
import { constants } from 'node:os';
import { stripVTControlCharacters } from 'node:util';
import { isMap, isScalar, parseDocument } from 'yaml';
import { firstAssertionLimit, protectedCaseLabel, protectedFileLabel, redactAssertionSecrets, unknownEvidence } from './contract.ts';

function assertionLine(value: string) {
  return redactAssertionSecrets(stripVTControlCharacters(value))
    .replace(/[^\x20-\x7e]+/gu, ' ').replace(/ +/g, ' ').trim();
}

const nodeAssertionFields = ['error', 'expected', 'actual'] as const;

export function formatFirstAssertion(name: string, block: string) {
  try {
    const document = parseDocument(block, { logLevel: 'silent' });
    if (document.errors.length || document.warnings.length || !isMap(document.contents)) return undefined;
    document.contents.items = document.contents.items.filter(({ key }) => isScalar(key) &&
      (key.value === 'message' || key.value === 'code' || nodeAssertionFields.some(field => field === key.value)));
    const fields = document.toJS({ maxAliasCount: 0 }) as Record<string, unknown>;
    const detail = typeof fields.message === 'string' ? assertionLine(fields.message) : '';
    const parts = detail ? [detail] : [];
    if (!detail && fields.code === 'ERR_ASSERTION') {
      for (const key of nodeAssertionFields) {
        const field = fields[key];
        if (field === undefined) continue;
        const line = assertionLine(typeof field === 'string' && field !== '' ? field : JSON.stringify(field));
        if (line) parts.push(key + '=' + line);
      }
    }
    if (!parts.length) return undefined;
    return assertionLine(name + ': ' + parts.join(' ')).slice(0, firstAssertionLimit).trimEnd();
  } catch {
    // Invalid diagnostics must never prevent a denial.
    return undefined;
  }
}

const stderrLimit = 64 * 1024;
// Base64 wraps every 76 characters and the guest tty can emit CRLF.
export const encodedStderrLimit = Math.ceil((stderrLimit + 1) / 3) * 4 + 2400;

const logLineLimit = 200;
const nodeErrorCodes = new Set([
  'ERR_ASSERTION', 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER', 'ERR_DLOPEN_FAILED', 'ERR_MODULE_NOT_FOUND',
  'ERR_OUT_OF_RANGE', 'ERR_SCRIPT_EXECUTION_TIMEOUT', 'ERR_TEST_FAILURE', 'ERR_UNHANDLED_REJECTION',
  'ERR_WORKER_NOT_RUNNING', 'ERR_WORKER_OUT_OF_MEMORY',
]);

function allowedStderrDiagnostic(line: string) {
  // Allowlist: a known Node error code or OS errno, optionally with a built-in Error class.
  // Recognize standalone codes, npm code records and Node's Class [CODE] form.
  // Emit only the validated class and code. Discard messages, env values and all other lines.
  const error = /^(Error|AggregateError|RangeError|ReferenceError|SyntaxError|TypeError) \[([A-Z0-9_]+)\](?::[^\p{Cc}\p{Cf}]*)?$/u.exec(line);
  const code = error?.[2] ?? /^(?:npm error code )?([A-Z0-9_]+)$/.exec(line)?.[1];
  if (!code || (!nodeErrorCodes.has(code) && !Object.hasOwn(constants.errno, code))) return undefined;
  return error ? `${error[1]} [${code}]` : code;
}

function boundedFailureLog(summary: string, stderr: Buffer) {
  const header = 'Admission guest stderr diagnostic codes:';
  const lines = stderr.subarray(-stderrLimit).toString('utf8').split(/\r?\n/);
  if (stderr.length > stderrLimit) lines.shift();
  lines.pop(); // An unterminated serial line may be partial.

  const tail: string[] = [];
  // Count the whole console.error record, including its implicit last newline.
  let bytes = Buffer.byteLength(summary + '\n' + header + '\n');
  for (let index = lines.length - 1; index >= 0; index--) {
    const diagnostic = allowedStderrDiagnostic(lines[index]!);
    if (!diagnostic) continue;
    const line = `guest stderr | ${diagnostic}`;
    const lineBytes = Buffer.byteLength(line) + 1;
    if (tail.length + 2 >= logLineLimit || bytes + lineBytes > stderrLimit) break;
    tail.push(line);
    bytes += lineBytes;
  }
  return tail.length ? [summary, header, ...tail.reverse()].join('\n') : summary;
}

const tapFields = ['tests', 'pass', 'fail', 'cancelled', 'skipped', 'todo'] as const;

export function formatGuestFailure(slot: string, exit: number, tap: string, stderr?: Buffer) {
  const counts = new Map<string, number | typeof unknownEvidence>();
  let pending: string | undefined;
  const lines = tap.split(/\r?\n/);
  lines.pop(); // The serial stream may end with a partial line.
  for (const line of lines) {
    const start = /^# Subtest: (.+)$/.exec(line)?.[1];
    if (start !== undefined) pending = start;
    const end = /^(?:not ok|ok) [1-9]\d* - (.+)$/.exec(line)?.[1];
    if (pending !== undefined && end?.replace(/\s+#\s*(?:SKIP|TODO)\b.*$/i, '') === pending) pending = undefined;
    const field = /^# (tests|pass|fail|cancelled|skipped|todo) (.*)$/.exec(line);
    if (field?.[1]) {
      const value = /^\d+$/.test(field[2] ?? '') ? Number(field[2]) : NaN;
      counts.set(field[1], !counts.has(field[1]) && Number.isSafeInteger(value) ? value : unknownEvidence);
    }
  }

  const label = pending?.replaceAll('\\#', '#') ?? '';
  const name = protectedCaseLabel(slot, label);
  const lastUnfinished = name === unknownEvidence ? protectedFileLabel(slot, basename(label)) : name;
  // runuser/Bash collapse a signal to 128 + signal number, which can also be an explicit exit code.
  const signal = Object.entries(constants.signals).find(([, number]) => number === exit - 128)?.[0] ?? 'unknown';
  const summary = tapFields.map(field => `${field}=${counts.get(field) ?? unknownEvidence}`).join(' ');
  const message = `Admission guest failure: slot=${slot} npmExit=${exit} signalHint=${signal} ${summary} lastUnfinished=${lastUnfinished}`;
  return stderr ? boundedFailureLog(message, stderr) : message;
}
