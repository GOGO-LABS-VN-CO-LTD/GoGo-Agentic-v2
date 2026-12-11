import { policySchema, type Policy } from './contract.ts';
import { pilotCasesForGate } from './temporal-pilot.ts';

export function parsePolicyBlob(blob: Buffer): Policy {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(blob);
  return policySchema.parse(JSON.parse(text));
}

// Only monotonic TAP expectations cross the candidate boundary. Commands, suite titles,
// required cases, gate version and slot selection remain owned by the protected checkout.
export function effectivePolicy(active: Policy, proposed: Policy): Policy {
  const roster = active.roster.map(gate => {
    if (gate.kind !== 'tap') return gate;
    const next = proposed.roster.find(entry => entry.slot === gate.slot);
    if (next?.kind !== 'tap' || next.minimum < gate.minimum) {
      throw new Error(`Proposed ${gate.slot} minimum must be at least ${gate.minimum}`);
    }
    const minimum = next.minimum;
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
