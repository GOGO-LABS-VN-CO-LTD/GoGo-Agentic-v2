import { execFileSync } from 'node:child_process';
import fs, { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { digest, gateCommand, policySchema, sha } from '../contract.ts';
import type { Policy } from '../contract.ts';
import { guestResult, parseGuestFailure, runGuest, systemHost } from '../gate.ts';
import type { GuestHost, GuestImage, GuestInput } from '../gate.ts';
import { f05SmokeGate } from './f05-smoke-gate.ts';

// GOGO-82 PR 3 self-acceptance: the freshly built image runs every roster slot on develop HEAD through the
// same runGuest + guestResult path as admission. Only the download is replaced by a link to the local file.
export const acceptanceHostTimeout = 17 * 60_000;
export const acceptanceQemuTimeout = 198 * 60_000;

type Gate = Policy['roster'][number];
type RunGuest = (image: GuestImage, input: GuestInput, host?: GuestHost) => { status: string; tap: string };

export interface SlotResult {
  slot: string; script: string; passed: boolean; seconds: number; error?: string; status?: string; tap?: string;
}

export function localImageHost(qcow2: string, base: GuestHost = systemHost): GuestHost {
  return {
    slotParent: dirname(qcow2),
    run(tool, args, options) {
      if (tool !== 'curl') return base.run(tool, args, options);
      const output = args[args.indexOf('--output') + 1];
      if (output !== 'guest.qcow2' || args.at(-2) !== '--url') throw new Error('Unexpected guest download shape');
      const target = join(options.cwd, output);
      // A hard link keeps one copy on the runner's small disk; runGuest removes only its own name.
      fs.linkSync(qcow2, target);
      return Buffer.alloc(0);
    },
    boot: (directory, timeout) => base.boot(directory, timeout),
    now: () => base.now?.() ?? Math.floor(performance.now()),
  };
}

function safeMessage(error: unknown) {
  // Never replay a subprocess error that may carry arguments or output.
  const message = error instanceof Error && !('stderr' in error) ? error.message : 'Admission guest host command failed';
  return message.replace(/[\r\n]/g, ' ').slice(0, 512);
}

// A failed slot keeps the supervisor's line as a diagnostic only when the WHOLE status is exactly the success
// receipt (the TAP then failed) or `admission-v1 <requested head|unknown> fail:<guest.sh step>:<exit code>`. Anything else is reported as a fixed
// message, so no other serial text ever reaches acceptance.json, the CI log or the step summary.
export const emptyStatus = 'no supervisor status';
export const unrecognizedStatus = 'unrecognized supervisor status';

function diagnosticStatus(head: string, status: string) {
  if (status === '') return emptyStatus;
  if (status === `admission-v1 ${head} 0\n` || status === `admission-v1 ${head} 0\r\n`) return `admission-v1 ${head} 0`;
  const failure = parseGuestFailure(status);
  if (!failure || (failure.head !== head && failure.head !== 'unknown')) {
    return unrecognizedStatus;
  }
  return `admission-v1 ${failure.head} fail:${failure.step}:${failure.exit}`;
}

export function acceptImage(
  { image, input, roster, host, run = runGuest, now = () => Date.now() }:
  { image: GuestImage; input: Omit<GuestInput, 'script'>; roster: Gate[]; host: GuestHost; run?: RunGuest; now?: () => number },
): SlotResult[] {
  const acceptanceHost = {
    ...host,
    hostBudget: { remainingMs: acceptanceHostTimeout },
    qemuBudget: { remainingMs: acceptanceQemuTimeout },
  };
  return roster.map(gate => {
    const started = now();
    const script = gateCommand(gate, roster);
    let tap: string | undefined;
    let status: string | undefined;
    try {
      const result = run(image, { ...input, script }, acceptanceHost);
      tap = result.tap;
      status = result.status;
      guestResult(input.head, gate, result.status, result.tap, { command: script });
      return { slot: gate.slot, script, passed: true, seconds: Math.round((now() - started) / 1000), tap };
    } catch (error) {
      return { slot: gate.slot, script, passed: false, seconds: Math.round((now() - started) / 1000),
        error: safeMessage(error), ...(status === undefined ? {} : { status: diagnosticStatus(input.head, status) }),
        ...(tap === undefined ? {} : { tap }) };
    }
  });
}

/**
 * #580: the protected disconnected F-05 smoke boots first, then every roster slot, all within the same shared host
 * and QEMU budgets. The smoke is never a roster slot, so it can neither replace nor shadow one.
 */
export function acceptanceGates(roster: Gate[]): Gate[] {
  if (roster.some(gate => gate.slot === f05SmokeGate.slot || (gate.kind === 'tap' && gate.script === f05SmokeGate.script))) {
    throw new Error('The F-05 guest smoke must not be a roster slot');
  }
  return [f05SmokeGate, ...roster];
}

export function packHead(repo: string, expected: string) {
  const head = execFileSync('git', ['-C', repo, 'rev-parse', 'HEAD']).toString().trim();
  if (head !== expected) throw new Error('Checked-out HEAD is not the expected develop commit');
  const pack = execFileSync('git', ['-C', repo, 'pack-objects', '--stdout', '--revs'],
    { input: `${head}\n`, maxBuffer: 64 * 1024 * 1024 });
  return { head, pack };
}

if (import.meta.main) {
  try {
    const [qcow2, imageSha256, repo, expected, out] = process.argv.slice(2);
    if (!qcow2 || !imageSha256 || !repo || !expected || !out) {
      throw new Error('Usage: accept.ts <guest.qcow2> <sha256> <repo> <expected-head> <out-dir>');
    }
    const roster = policySchema.parse(JSON.parse(readFileSync(resolve(repo, 'tools/trusted-admission/policy.json'), 'utf8'))).roster;
    const input = packHead(resolve(repo), sha.parse(expected));
    // The URL is never fetched: localImageHost answers the download with the built file.
    const image = { url: 'https://guest-image.invalid/admission-guest.qcow2', sha256: digest.parse(imageSha256) };
    const results = acceptImage({ image, input, roster: acceptanceGates(roster), host: localImageHost(resolve(qcow2)) });
    mkdirSync(join(resolve(out), 'tap'), { recursive: true });
    for (const result of results) if (result.tap !== undefined) writeFileSync(join(resolve(out), 'tap', `${result.slot}.tap`), result.tap);
    const [smoke, ...slots] = results.map(result => ({ ...result, tap: undefined }));
    if (!smoke || smoke.slot !== f05SmokeGate.slot) throw new Error('The F-05 guest smoke result is missing');
    // The F-05 prerequisite smoke is reported apart from the roster: it is not full B1 acceptance (design PR step 2).
    const summary = { head: input.head, imageSha256, passed: results.every(result => result.passed), f05Smoke: smoke, slots };
    writeFileSync(join(resolve(out), 'acceptance.json'), `${JSON.stringify(summary, null, 2)}\n`);
    for (const result of [smoke, ...slots]) console.log(`${result.passed ? 'PASS' : 'FAIL'} ${result.slot} ${result.seconds}s${result.error ? ` ${result.error}` : ''}${result.status === undefined ? '' : ` [status: ${result.status}]`}`);
    if (!smoke.passed) throw new Error('The F-05 offline guest smoke failed on the built image');
    if (!summary.passed) throw new Error('At least one roster slot failed on the built image');
  } catch (error) {
    console.error('Guest image self-acceptance failed:', safeMessage(error));
    process.exitCode = 1;
  }
}
