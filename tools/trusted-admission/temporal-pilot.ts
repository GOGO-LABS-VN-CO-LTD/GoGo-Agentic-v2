import { readFileSync } from 'node:fs';

export const temporalPilotSlot = 'integration-temporal-pilot';
export const temporalPilotDispatchPlannerSlot = 'integration-temporal-pilot-dispatch-planner';
export const temporalPilotCritiqueSlot = 'integration-temporal-pilot-critique';

const dispatchPlannerCases = [
  '#245 G5 approved pilot task reaches durable dispatchability',
  '#327 production dispatch preload keeps the off-host attempt bound through replay',
  '#382 Temporal replacement worker recovers claim and custody receipts',
  '#384 G5 terminal policy projects abandon and cancellation through the Goal worker',
  '#383 G5 material revision preserves the logical run and requires fresh approval',
  '#383 G5 unrelated base movement preserves the approved revision',
  '#383 G5 forged base refresh cannot move the publish base',
  'F-06 G5 exported manifest denies out-of-scope workload changes',
  'G5 worker proof is denied on an upgraded deployment before explicit commission',
  ...[
    'prepare binds a loopback planner settlement before critique',
    'Owner approval rejects a revoked planner grant snapshot',
    'restart retains an ambiguous planner reservation without a second call',
    'rejects a different served model before candidate custody',
    'credential and switch refusals happen before provider start',
    'restart settles a retained authenticated planner response once',
  ].map(name => `#331 G5 ${name}`),
  '#374 G5 prepare grants a fresh turn to an old Goal',
] as const;

const critiqueCases = [
  ...[
    'closed', 'pass', 'wrong-model', 'lost', 'busy', 'grant', 'evidence', 'kill', 'objection', 'publish',
    'deadline', 'final-grant', 'final-evidence', 'cleanup-pending', 'relay',
  ].map(name => `#332 G5 prepare through pinned shell and durable critic fences: critic-${name}`),
  '#381 G5 prepare resumes after pending, author and critic process deaths',
  ...['long-run', 'concurrent', 'prestart-retry', 'window-expired']
    .map(name => `#332 G5 prepare through pinned shell and durable critic fences: critic-${name}`),
] as const;

export const pilotCasesBySlot = {
  [temporalPilotSlot]: [...dispatchPlannerCases, ...critiqueCases],
  [temporalPilotDispatchPlannerSlot]: dispatchPlannerCases,
  [temporalPilotCritiqueSlot]: critiqueCases,
} satisfies Record<string, readonly string[]>;

export function protectedPilotCases(slot: string): readonly string[] | undefined {
  return Object.entries(pilotCasesBySlot).find(([name]) => name === slot)?.[1];
}

function observeTemporalPilot(tap: string, minimum: number, cases: readonly string[]) {
  const invalid = 'Temporal pilot TAP did not report every expected top-level case exactly once';
  const protectedCases = new Set(cases);
  const unprotected = new Set<string>();
  const remaining = new Set(protectedCases);
  const lines = tap.split(/\r?\n/);
  const results = lines.filter(line => /^(?:ok|not ok)(?:[ \t]|$)/.test(line));
  const directPassed = results.length;
  if (!Number.isSafeInteger(minimum) || directPassed < minimum) throw new Error(invalid);
  for (const [index, line] of results.entries()) {
    const prefix = `ok ${index + 1} - `;
    if (!line.startsWith(prefix) || /[ \t]+#[ \t]*(?:SKIP|TODO)(?:[ \t]|$)/i.test(line)) {
      throw new Error(invalid);
    }
    const name = line.slice(prefix.length).replaceAll('\\#', '#');
    if (!protectedCases.has(name)) unprotected.add(name);
    else if (!remaining.delete(name)) throw new Error(invalid);
  }
  const edits = [...unprotected].map(name => `add '${name}' to the protected list`);
  if (directPassed > minimum) edits.push(`raise minimum ${minimum} -> ${directPassed}`);
  if (edits.length) throw new Error(`Temporal pilot TAP: ${edits.join('; ')}`);
  const plans = lines.filter(line => /^1\.\./.test(line));
  if (remaining.size !== 0 || plans.length !== 1 || plans[0] !== `1..${directPassed}`) throw new Error(invalid);

  const summary = (field: string) => {
    const matches = lines.filter(line => line.startsWith(`# ${field} `));
    const count = matches.length === 1 ? matches[0]?.slice(field.length + 3) : undefined;
    return count !== undefined && /^\d+$/.test(count) ? Number(count) : NaN;
  };
  // Pilot parents may run subtests. Their summary counts are separate from the top-level roster.
  const tests = summary('tests');
  if (!Number.isSafeInteger(tests) || tests < directPassed || summary('pass') !== tests ||
      ['fail', 'cancelled', 'skipped', 'todo'].some(field => summary(field) !== 0)) {
    throw new Error('Temporal pilot TAP summary is missing or inconsistent');
  }
  return { tests, directPassed, failed: 0, skipped: 0, todo: 0 };
}

export function observePilotSlot(slot: string, tap: string, minimum: number) {
  const cases = protectedPilotCases(slot);
  if (!cases) throw new Error('Unknown Temporal pilot slot');
  return observeTemporalPilot(tap, minimum, cases);
}

if (import.meta.main) {
  const [file, minimum, slot = temporalPilotSlot] = process.argv.slice(2);
  if (!file || !minimum) throw new Error('Usage: temporal-pilot.ts <tap-log> <minimum> [slot]');
  const { directPassed } = observePilotSlot(slot, readFileSync(file, 'utf8'), Number(minimum));
  console.log(`Temporal pilot cases passed: ${directPassed}`);
}
