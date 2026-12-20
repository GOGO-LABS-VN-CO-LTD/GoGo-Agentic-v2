import { isDeepStrictEqual } from 'node:util';
import { protectedIntegrationSplits } from '../ci-shards.ts';
import { policySchema, unitExpectation, type Policy } from './contract.ts';
import { pilotCasesForGate } from './temporal-pilot.ts';

export function parsePolicyBlob(blob: Buffer): Policy {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(blob);
  return policySchema.parse(JSON.parse(text));
}

type TapGate = Extract<Policy['roster'][number], { kind: 'tap' }>;

function preservesProtectedSplit(parent: TapGate, active: Policy, proposed: Policy) {
  return protectedIntegrationSplits.some(({ destinations: partition }) => {
    if (partition[0].splitFrom !== parent.slot ||
        partition.some(child => child.slot === parent.slot) !== proposed.roster.some(gate => gate.slot === parent.slot) ||
        partition.reduce((total, child) => total + child.minimum, 0) !== parent.minimum) return false;

    const field = partition[0].requiredCases ? 'requiredCases' : 'pilotCases';
    const parentCases = parent[field];
    if (!parentCases || parent[field === 'requiredCases' ? 'pilotCases' : 'requiredCases']) return false;

    const cases = new Set<string>();
    for (const child of partition) {
      const { splitFrom, requiresActive, ...expected } = child;
      if (splitFrom !== parent.slot ||
          !isDeepStrictEqual(expected, proposed.roster.find(gate => gate.slot === expected.slot)) ||
          (requiresActive && !isDeepStrictEqual(expected, active.roster.find(gate => gate.slot === expected.slot)))) {
        return false;
      }
      const names = expected[field];
      if (!names) return false;
      for (const name of names) {
        if (cases.has(name)) return false;
        cases.add(name);
      }
    }
    return isDeepStrictEqual(cases, new Set(parentCases));
  });
}

// Proposed TAP expectations can cross the candidate boundary under the guards below. Commands, suite titles,
// required cases, gate version and slot selection remain owned by the protected checkout.
export function effectivePolicy(active: Policy, proposed: Policy): Policy {
  const roster = active.roster.map(gate => {
    if (gate.kind !== 'tap') return gate;
    const next = proposed.roster.find(entry => entry.slot === gate.slot);
    if (next?.kind !== 'tap' || next.minimum < gate.minimum) {
      if (preservesProtectedSplit(gate, active, proposed)) return gate;
      throw new Error(`Proposed ${gate.slot} minimum must be at least ${gate.minimum}`);
    }
    const minimum = next.minimum;
    const unit = unitExpectation(gate);
    if (unit) {
      if (next.skipped === undefined && next.conditionalCases === undefined && gate.skipped === undefined) {
        return { ...gate, minimum };
      }
      const { skipped, conditionalCases } = next;
      if (skipped === undefined || conditionalCases === undefined ||
          !unit.conditionalCases.every(name => conditionalCases.includes(name))) {
        throw new Error(`Proposal removes a protected conditional case or skip expectation from ${gate.slot}`);
      }
      return { ...gate, minimum, skipped, conditionalCases };
    }
    const previousCases = pilotCasesForGate(gate);
    if (!previousCases) return { ...gate, minimum };
    // Older policy blobs kept pilot names in protected code.
    const pilotCases = next.pilotCases ?? (gate.pilotCases ? [] : [...previousCases]);
    if (!previousCases.every(name => pilotCases.includes(name))) {
      throw new Error(`Proposal removes a protected pilot case from ${gate.slot}`);
    }
    return { ...gate, minimum, pilotCases };
  });
  return { ...active, roster };
}
