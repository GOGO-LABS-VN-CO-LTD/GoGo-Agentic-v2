import { isDeepStrictEqual } from 'node:util';
import { stagedIntegrationPartitions } from '../ci-shards.ts';
import { policySchema, unitExpectation, type Policy } from './contract.ts';
import { pilotCasesForGate, temporalPilotDispatchPlannerSlot, temporalPilotTransitionCloseSlot } from './temporal-pilot.ts';

export function parsePolicyBlob(blob: Buffer): Policy {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(blob);
  return policySchema.parse(JSON.parse(text));
}

type TapGate = Extract<Policy['roster'][number], { kind: 'tap' }>;

function preservesPilotSplit(
  source: TapGate, next: TapGate, destination: TapGate | undefined, proposedDestination: TapGate | undefined,
) {
  if (source.minimum !== 28 || source.pilotCases?.length !== 28 ||
      next.minimum !== 16 || next.pilotCases?.length !== 16 ||
      destination?.minimum !== 12 || destination.pilotCases?.length !== 12 ||
      !isDeepStrictEqual(destination, proposedDestination)) return false;
  const union = new Set([...next.pilotCases, ...destination.pilotCases]);
  return union.size === 28 && source.pilotCases.every(name => union.has(name));
}

function preservesStagedPartition(parent: TapGate, proposed: Policy) {
  const partition = stagedIntegrationPartitions.find(entry => entry.parent === parent.slot);
  if (!partition) return false;
  const [first, second] = partition.destinations;
  if (first.minimum + second.minimum !== parent.minimum ||
      !partition.destinations.every(expected =>
        isDeepStrictEqual(expected, proposed.roster.find(gate => gate.slot === expected.slot)))) return false;

  const firstCases = 'requiredCases' in first ? first.requiredCases : first.pilotCases;
  const secondCases = 'requiredCases' in second ? second.requiredCases : second.pilotCases;
  const parentCases = 'requiredCases' in first ? parent.requiredCases : parent.pilotCases;
  if (!parentCases) return false;
  const union = new Set([...firstCases, ...secondCases]);
  return union.size === firstCases.length + secondCases.length &&
    isDeepStrictEqual(union, new Set(parentCases));
}

// Proposed TAP expectations can cross the candidate boundary under the guards below. Commands, suite titles,
// required cases, gate version and slot selection remain owned by the protected checkout.
export function effectivePolicy(active: Policy, proposed: Policy): Policy {
  const destination = (policy: Policy) => policy.roster.find(
    (gate): gate is TapGate => gate.kind === 'tap' && gate.slot === temporalPilotTransitionCloseSlot,
  );
  const roster = active.roster.map(gate => {
    if (gate.kind !== 'tap') return gate;
    const next = proposed.roster.find(entry => entry.slot === gate.slot);
    if (next?.kind !== 'tap' || next.minimum < gate.minimum) {
      if (!next && preservesStagedPartition(gate, proposed)) return gate;
      // #458: review the exact partition using both already-protected gates.
      if (gate.slot === temporalPilotDispatchPlannerSlot && next?.kind === 'tap' &&
          preservesPilotSplit(gate, next, destination(active), destination(proposed))) return gate;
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
