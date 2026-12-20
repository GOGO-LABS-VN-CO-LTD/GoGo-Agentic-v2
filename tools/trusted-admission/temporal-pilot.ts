import { readFileSync } from 'node:fs';
import policy from './policy.json' with { type: 'json' };

export const temporalPilotSlot = 'integration-temporal-pilot';
export const temporalPilotDispatchPlannerSlot = 'integration-temporal-pilot-dispatch-planner';
export const temporalPilotTransitionCloseSlot = 'integration-temporal-pilot-transition-close';
export const temporalPilotDispatchPlannerSlots = [`${temporalPilotDispatchPlannerSlot}-a`, `${temporalPilotDispatchPlannerSlot}-b`] as const;
export const temporalPilotTransitionCloseSlots = [`${temporalPilotTransitionCloseSlot}-a`, `${temporalPilotTransitionCloseSlot}-b`] as const;
export const temporalPilotCritiqueSlot = 'integration-temporal-pilot-critique';
export const temporalPilotCritiqueASlot = 'integration-temporal-pilot-critique-a';
export const temporalPilotCritiqueBSlot = 'integration-temporal-pilot-critique-b';

export const callerReissueBaseSha = '046e8b4b23d93e7529cef0b09687e3b91e30aa96';
export function needsCallerReissueBase(script: string) {
  return script === 'test:temporal-pilot-critique-b:it' || script === 'test:temporal-pilot-critique:it' || script === 'test:temporal-pilot:it';
}

function policyCases(slot: string): string[] {
  const cases = policy.roster.find(entry => entry.slot === slot)?.pilotCases;
  if (!cases) throw new Error(`Missing protected pilot cases for ${slot}`);
  return cases;
}
const [dispatchPlannerA, dispatchPlannerB] = temporalPilotDispatchPlannerSlots;
const [transitionCloseA, transitionCloseB] = temporalPilotTransitionCloseSlots;
const dispatchPlannerCases = [...policyCases(dispatchPlannerA), ...policyCases(dispatchPlannerB)];
const transitionCloseCases = [...policyCases(transitionCloseA), ...policyCases(transitionCloseB)];
const critiqueA = policyCases(temporalPilotCritiqueASlot);
const critiqueB = policyCases(temporalPilotCritiqueBSlot);
const critiqueCases = [...critiqueA, ...critiqueB];

export const pilotCasesBySlot = {
  [temporalPilotSlot]: [...new Set([...dispatchPlannerCases, ...transitionCloseCases, ...critiqueCases])],
  [temporalPilotDispatchPlannerSlot]: dispatchPlannerCases,
  [temporalPilotTransitionCloseSlot]: transitionCloseCases,
  [dispatchPlannerA]: policyCases(dispatchPlannerA),
  [dispatchPlannerB]: policyCases(dispatchPlannerB),
  [transitionCloseA]: policyCases(transitionCloseA),
  [transitionCloseB]: policyCases(transitionCloseB),
  [temporalPilotCritiqueASlot]: critiqueA,
  [temporalPilotCritiqueBSlot]: critiqueB,
  [temporalPilotCritiqueSlot]: critiqueCases,
} satisfies Record<string, readonly string[]>;

export function protectedPilotCases(slot: string): readonly string[] | undefined {
  return Object.entries(pilotCasesBySlot).find(([name]) => name === slot)?.[1];
}

// Legacy gates stored their pilot names in protected code instead of the roster.
export function pilotCasesForGate(gate: { slot: string; pilotCases?: readonly string[] | undefined }) {
  return gate.pilotCases ?? protectedPilotCases(gate.slot);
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

export function observePilotSlot(slot: string, tap: string, minimum: number, cases = protectedPilotCases(slot)) {
  if (!cases) throw new Error('Unknown Temporal pilot slot');
  return observeTemporalPilot(tap, minimum, cases);
}

if (import.meta.main) {
  const [file, minimum, slot = temporalPilotSlot] = process.argv.slice(2);
  if (!file || !minimum) throw new Error('Usage: temporal-pilot.ts <tap-log> <minimum> [slot]');
  const { directPassed } = observePilotSlot(slot, readFileSync(file, 'utf8'), Number(minimum));
  console.log(`Temporal pilot cases passed: ${directPassed}`);
}
