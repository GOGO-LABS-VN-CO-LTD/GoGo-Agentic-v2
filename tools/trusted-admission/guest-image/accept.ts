import { execFileSync } from 'node:child_process';
import { copyFileSync, linkSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { digest, policySchema, sha } from '../contract.ts';
import type { Policy } from '../contract.ts';
import { guestResult, runGuest, systemHost } from '../gate.ts';
import type { GuestHost, GuestImage, GuestInput } from '../gate.ts';

// GOGO-82 PR 3 self-acceptance: the freshly built image runs every roster slot on develop HEAD through the
// same runGuest + guestResult path as admission. Only the download is replaced by a link to the local file.
type Gate = Policy['roster'][number];
type RunGuest = (image: GuestImage, input: GuestInput, host?: GuestHost) => { status: string; tap: string };

export interface SlotResult {
  slot: string; script: string; passed: boolean; seconds: number; error?: string; status?: string; tap?: string;
}

export function localImageHost(qcow2: string, base: GuestHost = systemHost): GuestHost {
  return {
    run(tool, args, options) {
      if (tool !== 'curl') return base.run(tool, args, options);
      const output = args[args.indexOf('--output') + 1];
      if (output !== 'guest.qcow2' || args.at(-2) !== '--url') throw new Error('Unexpected guest download shape');
      const target = join(options.cwd, output);
      // A hard link keeps one copy on the runner's small disk; runGuest removes only its own name.
      try { linkSync(qcow2, target); } catch { copyFileSync(qcow2, target); }
      return Buffer.alloc(0);
    },
    boot: directory => base.boot(directory),
    // Self-acceptance runs on the same shared host deadline as admission.
    now: () => base.now?.() ?? Date.now(),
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
const supervisorSteps = ['start', 'port', 'seed', 'checkout', 'tree', 'toolchain', 'install', 'verify', 'gate', 'report'];
export const emptyStatus = 'no supervisor status';
export const unrecognizedStatus = 'unrecognized supervisor status';

function diagnosticStatus(head: string, status: string) {
  if (status === '') return emptyStatus;
  if (status === `admission-v1 ${head} 0\n` || status === `admission-v1 ${head} 0\r\n`) return `admission-v1 ${head} 0`;
  const match = /^admission-v1 ([0-9a-f]{40}|unknown) fail:([a-z]+):([1-9][0-9]{0,2})\r?\n$/.exec(status);
  if (!match) return unrecognizedStatus;
  const [line, reported = '', step = '', code = ''] = match;
  if ((reported !== head && reported !== 'unknown') || !supervisorSteps.includes(step) || Number(code) > 255) {
    return unrecognizedStatus;
  }
  return line.trimEnd();
}

export function acceptImage(
  { image, input, roster, host, run = runGuest, now = () => Date.now() }:
  { image: GuestImage; input: Omit<GuestInput, 'script'>; roster: Gate[]; host: GuestHost; run?: RunGuest; now?: () => number },
): SlotResult[] {
  return roster.map(gate => {
    const started = now();
    let tap: string | undefined;
    let status: string | undefined;
    try {
      const result = run(image, { ...input, script: gate.script }, host);
      tap = result.tap;
      status = result.status;
      guestResult(input.head, gate, result.status, result.tap);
      return { slot: gate.slot, script: gate.script, passed: true, seconds: Math.round((now() - started) / 1000), tap };
    } catch (error) {
      return { slot: gate.slot, script: gate.script, passed: false, seconds: Math.round((now() - started) / 1000),
        error: safeMessage(error), ...(status === undefined ? {} : { status: diagnosticStatus(input.head, status) }),
        ...(tap === undefined ? {} : { tap }) };
    }
  });
}

function packHead(repo: string, expected: string) {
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
    const results = acceptImage({ image, input: { head: input.head, pack: input.pack }, roster, host: localImageHost(resolve(qcow2)) });
    mkdirSync(join(resolve(out), 'tap'), { recursive: true });
    for (const result of results) if (result.tap !== undefined) writeFileSync(join(resolve(out), 'tap', `${result.slot}.tap`), result.tap);
    const summary = { head: input.head, imageSha256, passed: results.every(result => result.passed),
      slots: results.map(result => ({ ...result, tap: undefined })) };
    writeFileSync(join(resolve(out), 'acceptance.json'), `${JSON.stringify(summary, null, 2)}\n`);
    for (const result of summary.slots) console.log(`${result.passed ? 'PASS' : 'FAIL'} ${result.slot} ${result.seconds}s${result.error ? ` ${result.error}` : ''}${result.status === undefined ? '' : ` [status: ${result.status}]`}`);
    if (!summary.passed) throw new Error('At least one roster slot failed on the built image');
  } catch (error) {
    console.error('Guest image self-acceptance failed:', safeMessage(error));
    process.exitCode = 1;
  }
}
