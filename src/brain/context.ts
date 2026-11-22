import type { ScopedEvidence } from '../context/collection.ts';
import type { AuthorizedBrainCall } from './call.ts';
import type { BrainReadPort, CallReceipt, EvidenceQuery, Failure } from './port.ts';

type BrainEvidence =
  | { kind: 'context_recovery_required'; reason: Failure | 'missing_evidence'; receipt: CallReceipt }
  | { kind: 'ok'; evidence: ScopedEvidence[]; degraded: boolean; omitted: number; reasons: Failure[]; receipt: CallReceipt };

// The existing collector must still authorize any subsequent use, display or export.
export async function brainEvidence(port: BrainReadPort, call: AuthorizedBrainCall, query: EvidenceQuery,
  mandatory: boolean, signal: AbortSignal): Promise<BrainEvidence> {
  const result = await port.retrieve(call, query, signal);
  if (result.kind !== 'ok') return mandatory
    ? { kind: 'context_recovery_required', reason: result.kind, receipt: result.receipt }
    : { kind: 'ok', evidence: [], degraded: true, omitted: 0, reasons: [result.kind], receipt: result.receipt };
  const evidence = result.value.filter(hit => hit.claimEligible).map(hit => hit.evidence);
  if (mandatory && !evidence.length) {
    return { kind: 'context_recovery_required', reason: 'missing_evidence', receipt: result.receipt };
  }
  const citeOnly = result.value.length - evidence.length;
  return {
    kind: 'ok', evidence, degraded: result.degraded || citeOnly > 0,
    omitted: result.omitted + citeOnly, reasons: citeOnly ? [...new Set<Failure>([...result.reasons, 'unverified'])] : result.reasons, receipt: result.receipt,
  };
}
