import { deny, EvidenceRefSchema, sameGoal } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath } from '../contracts/scope.ts';
import type { Effects } from '../persistence/effects.ts';
import { boundInvocation } from './store.ts';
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
  let observed: Awaited<ReturnType<ReasoningStore['readRecoveryReceipt']>> = null;
  const record = (prepared: TurnRequest) => settlement(boundInvocation(prepared), observed?.receipt ?? (!started ? {
    raw: { source: 'unavailable', reason: 'unavailable' }, servedSource: null, served: null, providerRequestId: null,
  } : undefined), observed?.succeeded ?? false, observed?.billedUsd);
  if (start === 'missing') {
    await effects.checkReconcile(store.context, turn.attempt.path, async sql => {
      if (await store.markReconciledAbsence(sql, path, turn, proof, true)) await store.settleAfterReadback(sql, path, record(await store.preparedTurn(sql, path, turn)));
    });
    return 'absent';
  }
  return effects.reconcile(store.context, turn.attempt, async attempt => {
    observed = await store.readRecoveryReceipt(path, turn.intent.expectedRevision, turn.invocation.invocationId);
    if (observed && hasTerminalReceipt(observed.receipt)) {
      return { kind: 'single_match', receipt: { evidenceId: attempt.deliveryAttemptId,
        revision: attempt.sequence, digest: observed.observationDigest } };
    }
    return started ? { kind: 'ambiguous' } : { kind: 'proven_absence', receipt: proof };
  }, async (sql, observation) => {
    await store.settleAfterReadback(sql, path, record(await store.preparedTurn(sql, path, turn)));
    if (observation.kind === 'proven_absence') await store.markReconciledAbsence(sql, path, turn, proof, false);
  });
}
