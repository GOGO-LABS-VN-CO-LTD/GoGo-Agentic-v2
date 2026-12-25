import { isDeepStrictEqual } from 'node:util';
import { policySchema, unitExpectation, type Policy } from './contract.ts';
import { protectedNamesOf, resolvePolicyRetirements, type MeasureBase, type RetirementTrees, type SlotCut } from './retirement.ts';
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

const recoverySlot = 'integration-postgres-b-recovery';
const recoveryResumeSlot = 'integration-postgres-b-recovery-resume';

/**
 * #558: the recovery cut-over may lower the old slot only by the cases its already-protected resume slot names in
 * full. The resume gate must be identical in the active and proposed policy, every resume case must be a protected
 * required case of the old slot, and the proposal must keep every other field and exactly the remaining required
 * cases. Returns the reduced gate built from protected data, or undefined.
 */
function recoverySplit(source: TapGate, next: TapGate, destination: TapGate | undefined,
  proposedDestination: TapGate | undefined): TapGate | undefined {
  const moved = destination?.requiredCases ?? [];
  const required = source.requiredCases ?? [];
  if (!destination || !isDeepStrictEqual(destination, proposedDestination) || moved.length === 0 ||
      moved.length !== destination.minimum || new Set(moved).size !== moved.length ||
      new Set(required).size !== required.length || !moved.every(name => required.includes(name)) ||
      next.minimum + destination.minimum !== source.minimum) return undefined;
  const kept = required.filter(name => !moved.includes(name));
  const reduced = { ...source, minimum: next.minimum, requiredCases: kept };
  return isDeepStrictEqual(next, reduced) ? reduced : undefined;
}

/**
 * #578: a V2 unit slot may drop at most the counted cases of the test files the retirement resolver proved deleted with
 * their production code. The proposal changes nothing but the minimum. The reduced gate binds the proof; the bans are
 * added for every gate afterwards.
 */
function retirementCut(source: TapGate, next: TapGate, cut: SlotCut): TapGate | undefined {
  // Protected names never reach a cut: the resolver refuses them (retirement.ts protectedNamesOf).
  // F-06: the proposal may lower by at most the proven count, so new cases added in the same PR keep counting;
  // the guest still verifies the proposed total exactly.
  const unit = unitExpectation(source);
  const to = next.minimum;
  if (!unit || source.skipped === undefined || source.conditionalCases === undefined ||
      source.retiredCases !== undefined || source.retirement !== undefined || cut.count < 1 || to < 1 ||
      to >= source.minimum || to < source.minimum - cut.count || cut.names.length !== cut.count ||
      !isDeepStrictEqual(next, { ...source, minimum: to })) return undefined;
  return { ...source, minimum: to, retirement: { from: source.minimum, to, count: cut.count,
    measurementDigest: cut.measurementDigest, proofDigest: cut.proofDigest } };
}

/** #578 F-01: the standing bans of the ledger bind every effective gate they name, whether or not the policy changed. */
export function withRetiredCaseBans(policy: Policy, bans: ReadonlyMap<string, readonly string[]>, proposed = policy): Policy {
  if (bans.size === 0) return policy;
  const protectedName = protectedNamesOf(policy);
  const proposedName = proposed === policy ? protectedName : protectedNamesOf(proposed);
  for (const [slot, names] of bans) {
    if (names.some(name => protectedName(slot, name) || proposedName(slot, name))) {
      throw new Error(`Protected list contains a retired case from ${slot}`);
    }
  }
  return { ...policy, roster: policy.roster.map(gate => {
    const names = bans.get(gate.slot);
    if (gate.kind !== 'tap' || !names?.length) return gate;
    return { ...gate, retiredCases: [...names] };
  }) };
}

// Proposed TAP expectations can cross the candidate boundary under the guards below. Commands, suite titles,
// required cases, gate version and slot selection remain owned by the protected checkout.
// `cuts` are only those the retirement resolver proved from the protected Git trees (retirement.ts).
export function effectivePolicy(active: Policy, proposed: Policy, cuts: readonly SlotCut[] = []): Policy {
  const destination = (policy: Policy) => policy.roster.find(
    (gate): gate is TapGate => gate.kind === 'tap' && gate.slot === temporalPilotTransitionCloseSlot,
  );
  const resume = (policy: Policy) => policy.roster.find(
    (gate): gate is TapGate => gate.kind === 'tap' && gate.slot === recoveryResumeSlot,
  );
  const roster = active.roster.map(gate => {
    if (gate.kind !== 'tap') return gate;
    const next = proposed.roster.find(entry => entry.slot === gate.slot);
    if (next?.kind !== 'tap' || next.minimum < gate.minimum) {
      // #458: review the exact partition using both already-protected gates.
      if (gate.slot === temporalPilotDispatchPlannerSlot && next?.kind === 'tap' &&
          preservesPilotSplit(gate, next, destination(active), destination(proposed))) return gate;
      const split = gate.slot === recoverySlot && next?.kind === 'tap'
        ? recoverySplit(gate, next, resume(active), resume(proposed)) : undefined;
      if (split) return split;
      const cut = cuts.find(entry => entry.slot === gate.slot);
      const reduced = cut && next?.kind === 'tap' ? retirementCut(gate, next, cut) : undefined;
      if (reduced) return reduced;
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

/**
 * #578: the one composition TA (`inspect`) and Guest-like use. The ledger is checked and its standing bans bind every
 * effective gate, with or without a proposed policy (F-01); a proposal may use only the cuts Git proves.
 */
export function admittedPolicy(trees: RetirementTrees, readBlob: (oid: string) => Buffer, active: Policy,
  proposed: Policy | undefined, measure: MeasureBase | undefined): Policy {
  const { cuts, bans } = resolvePolicyRetirements(trees, readBlob, active, measure);
  return withRetiredCaseBans(proposed ? effectivePolicy(active, proposed, cuts) : active, bans, proposed);
}
