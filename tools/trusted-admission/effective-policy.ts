import { isDeepStrictEqual } from 'node:util';
import { policySchema, unitExpectation, type Policy } from './contract.ts';
import type { RetiredCaseRule } from './retired-cases.ts';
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
 * #578: a V2 unit slot may drop exactly the cases of a protected retirement rule that Git already proved: the active
 * minimum is the rule's origin, the proposal changes nothing but the minimum to the rule's target, and no retired name
 * is a conditional, required or pilot case. The reduced gate carries the retired names so every TAP parser rejects them.
 */
function retiredCasesCut(source: TapGate, next: TapGate, rule: RetiredCaseRule): TapGate | undefined {
  const unit = unitExpectation(source);
  const protectedNames = [...(unit?.conditionalCases ?? []), ...(source.requiredCases ?? []),
    ...(source.requiredCase ? [source.requiredCase] : []), ...(source.pilotCases ?? [])];
  if (!unit || source.skipped === undefined || source.conditionalCases === undefined || source.retiredCases !== undefined ||
      source.slot !== rule.slot || source.script !== rule.script || source.minimum !== rule.from ||
      next.minimum !== rule.to || rule.from - rule.to !== rule.cases.length || new Set(rule.cases).size !== rule.cases.length ||
      rule.cases.some(name => protectedNames.includes(name)) ||
      !isDeepStrictEqual(next, { ...source, minimum: rule.to })) return undefined;
  return { ...source, minimum: rule.to, retiredCases: [...rule.cases] };
}

// Proposed TAP expectations can cross the candidate boundary under the guards below. Commands, suite titles,
// required cases, gate version and slot selection remain owned by the protected checkout.
// `retired` lists only rules proven from the protected Git trees (retired-cases.ts).
export function effectivePolicy(active: Policy, proposed: Policy, retired: readonly RetiredCaseRule[] = []): Policy {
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
      const rule = next?.kind === 'tap' ? retired.find(entry => entry.slot === gate.slot) : undefined;
      const cut = rule && next?.kind === 'tap' ? retiredCasesCut(gate, next, rule) : undefined;
      if (cut) return cut;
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
