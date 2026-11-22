import type { TenantContext } from '../contracts/identity.ts';
import type { Scope } from '../contracts/scope.ts';
import type { BrainRoutes } from './activity.ts';
import type { CredentialProvider } from './adapter.ts';
import type { RegisteredSource } from './call.ts';

// G4 R3.9 (e), Owner C1 2026-11-22 (OD-5 narrow) with O-1 (third port `registrations`) and O-3 (`notAfter`).
// While G8 has no real route, the production root may run with these explicit closed ports for the G8-owned inputs:
// `routes` resolves no route, `credentials` and `registrations` refuse. A turn then reaches no provider; only real
// `none` turns (no Brain partition, every ref `direct`) complete. The window ends at `notAfter`, read by the pilot
// entry from `V2_PILOT_C1_NOT_AFTER` (no default); after it every port fails and construction fails, so the worker
// does not start. C1 ends at pilot S1 or at the first real G8 route, whichever is first: the G8 PR that binds a real
// route deletes this module. test/brain/closed-ports.test.ts pins that only the pilot entry imports it.

// Structurally the `BrainRegistrations` port of PR-A (src/brain/authority.ts, G4 S6a-1), kept local so this module does
// not depend on PR-A's merge. Once PR-A is on develop, the pilot entry passes these ports where `BrainRegistrations`
// is expected; the type test in closed-ports.test.ts and the entry's own typecheck catch any drift.
export type ClosedBrainRegistrations = (context: TenantContext, brainScope: Scope, brain: string, signal: AbortSignal) =>
  Promise<{ generation: number; sources: readonly RegisteredSource[] }>;

export type ClosedPorts = Readonly<{
  routes: BrainRoutes;
  credentials: CredentialProvider;
  registrations: ClosedBrainRegistrations;
}>;

const DAY_MS = 86_400_000;
const dateOnly = /^(\d{4})-(\d{2})-(\d{2})$/;

// `notAfter` is a calendar date `YYYY-MM-DD`, inclusive, in UTC: the window is open until the end of that day.
// Anything else (missing, empty, a timestamp, an impossible date such as 2026-02-30) is unparsable.
function windowEnd(notAfter: unknown): number | undefined {
  if (typeof notAfter !== 'string') return;
  const match = dateOnly.exec(notAfter);
  if (!match) return;
  const [year, month, day] = [Number(match[1]), Number(match[2]), Number(match[3])];
  const start = Date.UTC(year, month - 1, day);
  const parsed = new Date(start);
  if (parsed.getUTCFullYear() !== year || parsed.getUTCMonth() !== month - 1 || parsed.getUTCDate() !== day) return;
  return start + DAY_MS;
}

export function providerNotBound(input: { id: 'C1-OD5'; notAfter: string | undefined },
  options: Readonly<{ now?: () => number }> = {}): ClosedPorts {
  const now = options.now ?? Date.now;
  if (input?.id !== 'C1-OD5') throw new Error('closed_ports_id_unknown');
  const end = windowEnd(input.notAfter);
  const open = () => {
    if (end === undefined || !(now() < end)) throw new Error('closed_ports_window_expired');
  };
  open();
  // Each call reads the clock again and rejects (never throws synchronously) once the window has ended.
  const port = <T>(body: () => T) => (): Promise<T> => {
    try {
      open();
      return Promise.resolve(body());
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
  };
  const refuse = () => {
    throw new Error('brain_provider_not_bound');
  };
  return Object.freeze({
    routes: Object.freeze(port(() => Object.freeze([]))),
    credentials: Object.freeze(port<unknown>(refuse)),
    registrations: Object.freeze(port<never>(refuse)),
  });
}
