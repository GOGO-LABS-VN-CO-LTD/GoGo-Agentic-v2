import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import type { Grant } from '../contracts/expansion.ts';
import type { PlanVersion } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { CritiqueEntry } from './critique-ledger.ts';

const validated = new WeakMap<object, { context: TenantContext; plan: string; entry: string; grant?: Grant }>();

// Called by the critique service after readback or disposition verification.
export function attestCritique(context: TenantContext, plan: PlanVersion, entry: CritiqueEntry, grant?: Grant) {
  const proof = {};
  validated.set(proof, { context, plan: planDigest(plan), entry: canonicalDigest(entry), ...(grant && { grant }) });
  return proof;
}

export function critiqueAttestation(context: TenantContext, plan: PlanVersion, entry: CritiqueEntry, proof: object | undefined) {
  const binding = proof && validated.get(proof);
  return binding?.context === context && binding.plan === planDigest(plan) && binding.entry === canonicalDigest(entry) ? binding : undefined;
}
