// #576 B1. The sender clock bounds the handoff only; deadline evidence for A and E belongs to the authority.
// Node's high-resolution timer is clock_gettime(CLOCK_MONOTONIC) on Linux (libuv uv_hrtime), the same clock ID and
// unit as a bpf_ktime_get_ns write guard. CLOCK_MONOTONIC stops across suspend, so every read is bracketed against
// /proc/uptime (CLOCK_BOOTTIME, 10 ms resolution): a gap beyond that resolution is a lost continuity and closes the
// sender. There is no in-process BOOTTIME reader, so a BOOTTIME guard is refused rather than approximated.
import { readFileSync } from 'node:fs';
import type { DispatchClock } from './ingress.ts';
import { BrainIssuanceFailure } from './issuance-outcome.ts';

export type DispatchClockGuard = Readonly<{ domain: DispatchClock['domain']; bootId: string }>;

const uptimeResolutionMs = 10;
// Two quantized uptime reads differ from the true interval by at most two resolution steps.
const continuityToleranceMs = 2 * uptimeResolutionMs;
const bootIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

const unavailable = () => new BrainIssuanceFailure('unavailable');

function bootTimeMs(): number {
  const match = /^([0-9]+)\.([0-9]{2}) [0-9]+\.[0-9]{2}\n$/.exec(readFileSync('/proc/uptime', 'utf8'));
  if (!match) throw unavailable();
  return Number(match[1]) * 1_000 + Number(match[2]) * 10;
}

const monotonicMs = () => Number(process.hrtime.bigint()) / 1_000_000;

export function createDispatchClock(guard: DispatchClockGuard, platform: NodeJS.Platform = process.platform): DispatchClock {
  try {
    if (platform !== 'linux' || guard.domain !== 'CLOCK_MONOTONIC' || !bootIdPattern.test(guard.bootId)) throw unavailable();
    if (readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim() !== guard.bootId) throw unavailable();
    const originMono = monotonicMs();
    const originBoot = bootTimeMs();
    let last = originMono;
    let broken = false;
    return Object.freeze({
      domain: 'CLOCK_MONOTONIC' as const,
      nowMs() {
        if (broken) throw unavailable();
        const mono = monotonicMs();
        const boot = bootTimeMs();
        // A suspend advances BOOTTIME but not MONOTONIC; a backwards step means a different clock source.
        const drift = (boot - originBoot) - (mono - originMono);
        if (!Number.isFinite(mono) || mono < last || Math.abs(drift) > continuityToleranceMs) {
          broken = true;
          throw unavailable();
        }
        last = mono;
        return mono;
      },
    });
  } catch {
    throw unavailable();
  }
}
