import { deny, EvidenceRefSchema, sameGoal } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath } from '../contracts/scope.ts';
import type { Effects } from '../persistence/effects.ts';
import type { ReasoningStore, TurnRequest } from './store.ts';
import { hasTerminalReceipt, settlement } from './receipt.ts';

// Readback is the existing #43 reconciliation path. An independently verified
// stop alone cannot prove that an already started provider call was absent.
export async function reconcileReasoning(effects: Effects, store: ReasoningStore, path: GoalPath, turn: TurnRequest,
  verifyStop: () => Promise<EvidenceRef | null>) {
  if (!sameGoal(path, turn.attempt.path)) return deny('reasoning_attempt_unavailable');
  await effects.checkReconcile(store.context, turn.attempt.path);
  const stop = await verifyStop();
  if (!stop) throw new Error('reasoning_stop_unverified');
  const proof = EvidenceRefSchema.parse(stop);
  const start = await store.attemptStart(turn);
  const started = start === 'started';
  const readReceipt = () => store.readRecoveryReceipt(path, turn.intent.expectedRevision, turn.invocation.invocationId);
  // Settle before making the attempt terminal so a crash can resume with the ledger intact.
  const settle = (observed: Awaited<ReturnType<ReasoningStore['readRecoveryReceipt']>>) =>
    store.settleAfterReadback(path, settlement(turn.invocation, observed?.receipt ?? (!started ? {
      raw: { source: 'unavailable', reason: 'unavailable' }, servedSource: null, served: null, providerRequestId: null,
    } : undefined), observed?.succeeded ?? false, observed?.billedUsd));
  if (start === 'missing') {
    if (await readReceipt()) throw new Error('reasoning_attempt_unavailable');
    await store.verifyMissingAttempt(path, turn);
    if (!await store.hasPreparation(path, turn.intent.expectedRevision, turn)) return 'absent';
    await settle(null);
    await store.markReconciledAbsence(path, turn, proof);
    return 'absent';
  }
  const disposition = await effects.reconcile(store.context, turn.attempt, async attempt => {
    const observed = await readReceipt();
    await settle(observed);
    if (observed && hasTerminalReceipt(observed.receipt)) {
      return { kind: 'single_match', receipt: { evidenceId: attempt.deliveryAttemptId,
        revision: attempt.sequence, digest: observed.observationDigest } };
    }
    return started ? { kind: 'ambiguous' } : { kind: 'proven_absence', receipt: proof };
  });
  if (disposition === 'absent') await store.markReconciledAbsence(path, turn, proof);
  return disposition;
}
