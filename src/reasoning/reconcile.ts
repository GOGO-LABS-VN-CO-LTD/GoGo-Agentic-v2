import type { EvidenceRef, GoalPath } from '../contracts/scope.ts';
import type { Effects } from '../persistence/effects.ts';
import type { ReasoningStore, TurnRequest } from './store.ts';
import { hasTerminalReceipt, settlement } from './receipt.ts';

// Readback is the existing #43 reconciliation path. An independently verified
// stop alone cannot prove that an already started provider call was absent.
export async function reconcileReasoning(effects: Effects, store: ReasoningStore, path: GoalPath, turn: TurnRequest,
  verifyStop: () => Promise<EvidenceRef | null>) {
  const proof = await verifyStop();
  if (!proof) throw new Error('reasoning_stop_unverified');
  const observed = await store.readRecoveryReceipt(path, turn.intent.expectedRevision, turn.invocation.invocationId);
  const started = (await store.attemptStart(turn)) === 'started';
  // Settlement is independent of the dispatch acknowledgement. Write it before
  // making the attempt terminal so a crash can resume with the ledger intact.
  await store.settleAfterReadback(path, settlement(turn.invocation, observed?.receipt ?? (!started ? {
    raw: { source: 'unavailable', reason: 'unavailable' }, servedSource: null, served: null, providerRequestId: null,
  } : undefined), observed?.succeeded ?? false));
  return effects.reconcile(store.context, turn.attempt, attempt => {
    if (observed && hasTerminalReceipt(observed.receipt)) {
      return Promise.resolve({ kind: 'single_match', receipt: { evidenceId: attempt.deliveryAttemptId,
        revision: attempt.sequence, digest: observed.observationDigest } });
    }
    return Promise.resolve(started ? { kind: 'ambiguous' } : { kind: 'proven_absence', receipt: proof });
  });
}
