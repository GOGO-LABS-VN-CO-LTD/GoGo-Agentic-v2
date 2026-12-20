import { execFileSync } from 'node:child_process';
import type { Policy } from './trusted-admission/contract.ts';
import { captureGuestTapBuffer, guestResult, parseGuestFailure, runGuest } from './trusted-admission/gate.ts';
import type { GuestHost, GuestImage } from './trusted-admission/gate.ts';
import { temporalPilotCritiqueASlot, temporalPilotCritiqueBSlot,
  temporalPilotDispatchPlannerSlot, temporalPilotTransitionCloseSlot } from './trusted-admission/temporal-pilot.ts';

const temporalVmSlots = new Set<string>([
  temporalPilotDispatchPlannerSlot, temporalPilotTransitionCloseSlot, temporalPilotCritiqueASlot, temporalPilotCritiqueBSlot,
]);

export function supportsTemporalVmSlot(slot: string) {
  return temporalVmSlots.has(slot);
}

export const vmSlots = new Set<string>([
  'integration-postgres-a-entry', 'integration-postgres-a',
  'integration-postgres-b-publication', 'integration-postgres-b-publication-reconcile', 'integration-postgres-b-recovery',
  'integration-postgres-c', 'integration-launcher', 'integration-g5-stop',
]);

export function runGuestSlot(gate: Policy['roster'][number], getGuest: () => { image: GuestImage; host: GuestHost } | { error: unknown },
  candidate: string, head: string, fixtureImage: string, base?: string) {
  const g5 = gate.slot === 'integration-g5-stop';
  const started = performance.now();
  let bootAttempted = false;
  try {
    const prepared = getGuest();
    if ('error' in prepared) throw prepared.error;
    const { image, host } = prepared;

    // Pack the depth-one staged checkout, which can already be owned by root.
    const pack = execFileSync('git', ['-c', `safe.directory=${candidate}`, 'pack-objects', '--stdout', '--revs'], {
      cwd: candidate, input: [head, ...(base ? [base] : [])].join('\n') + '\n', maxBuffer: 64 * 1024 * 1024,
      env: { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' },
    });
    const { tap, status } = runGuest(image, {
      head, pack, script: gate.script, telegramProcessTrace: gate.script === 'test:it:a',
      ...(g5 ? { g5FixtureImage: fixtureImage } : {}),
    }, {
      ...host,
      boot(directory, timeout) {
        bootAttempted = true;
        console.log(`${gate.slot} qcow2_sha256=${image.sha256}`);
        return captureGuestTapBuffer(directory, timeout, (exitStatus, stderr) => {
          console.error(`[${gate.slot}] QEMU exitStatus=${exitStatus} stderr=${stderr || '(empty)'}`);
        });
      },
    });
    if (tap) console.log(tap.trimEnd().replace(/^/gm, `[${gate.slot}] `));
    const failure = parseGuestFailure(status);
    if (failure?.head === head) throw new Error(`guest supervisor step=${failure.step} exit=${failure.exit}`);
    if (g5) {
      const observation = guestResult(head, gate, status, tap, { requireG5Measurements: true });
      if (observation.kind !== 'tap' || observation.directPassed < 12) {
        throw new Error('G5 requires all 12 supervised stop subtests');
      }
    } else {
      guestResult(head, gate, status, tap);
    }
    console.log(`[${gate.slot}] receipt ${status.trimEnd()}`);
    console.log(`${gate.slot} PASS`);
    return true;
  } catch (error) {
    const message = error instanceof Error && !('stderr' in error) ? error.message : 'Admission guest host command failed';
    const verdict = bootAttempted ? 'FAIL' : 'BLOCKED';
    console.error(`${gate.slot} ${verdict}: ${message.replace(/[\r\n]/g, ' ').slice(0, 512)}`);
    return false;
  } finally {
    console.log(`${gate.slot} elapsed_ms=${Math.round(performance.now() - started)}`);
  }
}
