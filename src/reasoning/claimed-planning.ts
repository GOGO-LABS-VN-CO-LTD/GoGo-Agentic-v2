import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { deny, DomainDenial } from '../contracts/scope.ts';
import type { EvidenceRef } from '../contracts/scope.ts';
import type { PlannerTurn } from '../entry/production-planning.ts';
import { ClaimedPlanningStore, startClaimedPlanningTurn } from '../persistence/telegram-planning-start.ts';
import type { ClaimedStart } from '../persistence/telegram-planning-start.ts';
import { MAX_PROMPT_BYTES } from './routes.ts';
import type { RouteSelection } from './routes.ts';

// TGP-P1b storage commit 1 (#574, tgp1b-storage.md §3 row 1): the claimed synthesis turn on the production worker.
// `previous = null`, the pinned OpenRouter model, exactly one provider call after the start commits. The reply is
// sealed (authored) only after its settlement is verified: served identity, reported usage and billed cost under cap.
// Handoff, critique and publish are commit 2; the Goal workflow schedules this from commit 3.

export type ClaimedSynthesisPorts = {
  start: (input: ClaimedStart) => ReturnType<typeof startClaimedPlanningTurn>;
  store: Pick<ClaimedPlanningStore, 'observe' | 'settle' | 'author' | 'reconcile'>;
  planner: PlannerTurn;
  // The independently verified stop of an earlier attempt that dispatched and lost its reply (commit 3: the workflow's
  // activity evidence). Without it such a start stays parked on `claimed_planning_reconciliation_required`.
  verifyStop?: () => Promise<EvidenceRef | null>;
};

export async function runClaimedSynthesis(input: ClaimedStart, ports: ClaimedSynthesisPorts, prompt: string) {
  if (input.turn.role !== 'synthesis' || input.turn.slot !== 'synthesis') return deny('claimed_turn_binding');
  if (Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) return deny('context_prompt_too_large');
  const route: RouteSelection = input.route;
  // A turn that already started (crash after CAS, lost ACK, retry) never calls the provider again: settle it.
  const settledBefore = await settleOrReconcile(ports);
  if (settledBefore) return seal(ports, settledBefore, route);
  const lease = await ports.start(input);
  const remaining = Math.floor(lease.deadline - performance.now());
  if (remaining <= 0) return deny('claimed_planning_deadline');
  const stopped = new AbortController();
  const signal = AbortSignal.any([input.signal, stopped.signal, AbortSignal.timeout(remaining)]);
  try {
    // Dispatch is the last fence: refused or unreached, the start stays pending and settles absent once its lease
    // ends. After dispatch a lost reply is never settled as absent: it needs reconciliation.
    await lease.checkLease(signal, true);
    const result = await ports.planner(prompt, signal);
    await ports.store.observe({ output: result.ok ? canonicalJson(result.proposal) : null, receipt: result.receipt,
      ...(result.ok ? { billedUsd: result.billedMicros / 1_000_000 } : {}) });
  } finally {
    stopped.abort();
  }
  const settled = await ports.store.settle() ?? deny('claimed_planning_reconciliation_required');
  return seal(ports, settled, route);
}

async function settleOrReconcile(ports: ClaimedSynthesisPorts) {
  try {
    return await ports.store.settle();
  } catch (error) {
    if (!(error instanceof DomainDenial) || error.message !== 'claimed_planning_reconciliation_required' || !ports.verifyStop) throw error;
    return ports.store.reconcile(ports.verifyStop);
  }
}

async function seal(ports: ClaimedSynthesisPorts, settled: NonNullable<Awaited<ReturnType<ClaimedPlanningStore['settle']>>>,
  route: RouteSelection) {
  if (settled.usage.outcome !== 'succeeded' || settled.output === null) {
    return { kind: 'failed' as const, usage: settled.usage };
  }
  const sealed = await ports.store.author(canonicalDigest(settled.output), settled, route);
  return { kind: 'sealed' as const, reply: settled.output, replyDigest: sealed.replyDigest, usage: sealed.usage };
}

function canonicalJson(value: unknown) {
  return z.json().parse(JSON.parse(JSON.stringify(value ?? null)));
}
