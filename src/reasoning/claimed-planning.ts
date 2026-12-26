import { providerVerifiedModel } from '../contracts/cli.ts';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { deny } from '../contracts/scope.ts';
import { ClaimedPlanningStore, startClaimedPlanningTurn } from '../persistence/telegram-planning-start.ts';
import type { ClaimedStart } from '../persistence/telegram-planning-start.ts';
import { claimedOutputJson } from '../persistence/telegram-planning-trusted.ts';
import type { ClaimedDispatch } from '../persistence/telegram-planning-trusted.ts';
import { MAX_PROMPT_BYTES, modelIdentity } from './routes.ts';
import type { RouteSelection } from './routes.ts';

// TGP-P1b storage commit 1 (#574, tgp1b-storage.md §3 row 1): the claimed synthesis turn on the production worker.
// `previous = null`, the pinned OpenRouter model, exactly one provider call after the start commits. The reply is
// sealed (authored) only after its settlement is verified: served identity, reported usage and billed cost under cap.
// Handoff, critique and publish are commit 2; the Goal workflow schedules this from commit 3. A dispatched turn that lost
// its reply stays parked on `claimed_planning_reconciliation_required` until the trusted reconciler closes it with a
// verified stop (tgp1b-budget.md §3); the worker never brings a proof of its own.

export type ClaimedSynthesisPorts = {
  start: (input: ClaimedStart) => ReturnType<typeof startClaimedPlanningTurn>;
  store: Pick<ClaimedPlanningStore, 'observe' | 'settle' | 'author'>;
  // The provider adapter's port (IPC): its compare-and-set dispatches the start, it sends the one POST and binds the
  // provider's request ID before it answers (tgp1b-adapter.md). The worker holds no provider key.
  dispatch: ClaimedDispatch;
};

export async function runClaimedSynthesis(input: ClaimedStart, ports: ClaimedSynthesisPorts, prompt: string) {
  if (input.turn.role !== 'synthesis' || input.turn.slot !== 'synthesis') return deny('claimed_turn_binding');
  // tgp1b-intake-design.md §1: only the prompt whose digest the stored turn binds is ever sent.
  if (!input.turn.context || sha256(Buffer.from(prompt, 'utf8')) !== input.turn.context.promptDigest) {
    return deny('claimed_turn_prompt_binding');
  }
  return runClaimedTurn(input, ports, prompt, seal);
}

// tgp1b-3c.md Q1: one critic slot as a claimed turn on the pinned Claude CLI route. `dispatch` is the launcher
// supervisor's port (IPC): its CAS binds a session, spawns the CLI once and records the run's receipt bound to that
// session before it answers. The worker seals the same observation (no billed amount: 0 OpenRouter micros reserved).
// A critique completes on its own path (tgp1b-step3-review F-01): never the planner's candidate author, which needs a
// provider bill and request ID. A replay of a completed critique returns the same review from storage.
export async function runClaimedCritique(input: ClaimedStart, ports: ClaimedSynthesisPorts, prompt: string) {
  if (input.turn.role !== 'challenger' || !input.turn.slot.startsWith('critique-') || input.turn.invocation.route !== 'claude_cli'
      || input.route.provider !== 'claude') {
    return deny('claimed_turn_binding');
  }
  return runClaimedTurn(input, ports, prompt, completeCritique);
}

type Settled = NonNullable<Awaited<ReturnType<ClaimedPlanningStore['settle']>>>;
type Complete<T> = (ports: ClaimedSynthesisPorts, settled: Settled, route: RouteSelection) => Promise<T>;

// The critique's completion: a succeeded settlement of this turn's invocation, served by the pinned critic model as the
// provider reported it (Claude CLI: no provider request ID, no bill), with its sealed output. Anything else failed.
type Critique = { kind: 'failed'; usage: Settled['usage'] }
  | { kind: 'critiqued'; review: NonNullable<Settled['output']>; reviewDigest: string; observationDigest: string; usage: Settled['usage'];
    receipt: NonNullable<Settled['receipt']> };
export function completeCritique(_ports: ClaimedSynthesisPorts, settled: Settled, route: RouteSelection): Promise<Critique> {
  const { usage, output, observationDigest, receipt } = settled;
  const served = usage.kind === 'settlement' ? providerVerifiedModel(usage) : null;
  if (usage.outcome !== 'succeeded' || output === null || observationDigest === null || !receipt || !served
      || canonicalDigest(modelIdentity(served)) !== canonicalDigest(modelIdentity(route)) || usage.providerRequestId !== null) {
    return Promise.resolve({ kind: 'failed', usage });
  }
  return Promise.resolve({ kind: 'critiqued', review: output, reviewDigest: canonicalDigest(output), observationDigest, usage, receipt });
}

async function runClaimedTurn<T>(input: ClaimedStart, ports: ClaimedSynthesisPorts, prompt: string, complete: Complete<T>) {
  const api = input.route.provider === 'openrouter';
  if (Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) return deny('context_prompt_too_large');
  const route: RouteSelection = input.route;
  // A turn that already started (crash after CAS, lost ACK, retry) never calls the provider again: settle it.
  const settledBefore = await ports.store.settle();
  if (settledBefore) return complete(ports, settledBefore, route);
  const lease = await ports.start(input);
  const remaining = Math.floor(lease.deadline - performance.now());
  if (remaining <= 0) return deny('claimed_planning_deadline');
  const stopped = new AbortController();
  const signal = AbortSignal.any([input.signal, stopped.signal, AbortSignal.timeout(remaining)]);
  try {
    // The adapter's dispatch is the last fence: refused, the start stays pending and settles absent once its lease ends.
    // After dispatch a lost reply (the IPC answer never arrived) is never settled as absent: it needs reconciliation.
    const outcome = await ports.dispatch(input.turn, lease.leaseId, prompt, signal);
    if (outcome.kind === 'refused') return deny('claimed_planning_dispatch_refused');
    // Dispatched with no provider request ID (tgp1b-3c.md Q2): held for the reconciler, nothing observed or retried.
    if (outcome.kind === 'parked') return deny('claimed_planning_reconciliation_required');
    const { result } = outcome;
    await ports.store.observe({ output: result.ok ? claimedOutputJson(result.proposal) : null, receipt: result.receipt,
      ...(result.ok && api ? { billedUsd: result.billedMicros / 1_000_000 } : {}) });
  } finally {
    stopped.abort();
  }
  const settled = await ports.store.settle() ?? deny('claimed_planning_reconciliation_required');
  return complete(ports, settled, route);
}

async function seal(ports: ClaimedSynthesisPorts, settled: Settled, route: RouteSelection) {
  if (settled.usage.outcome !== 'succeeded' || settled.output === null) {
    return { kind: 'failed' as const, usage: settled.usage };
  }
  const sealed = await ports.store.author(canonicalDigest(settled.output), settled, route);
  return { kind: 'sealed' as const, reply: settled.output, replyDigest: sealed.replyDigest, usage: sealed.usage };
}
