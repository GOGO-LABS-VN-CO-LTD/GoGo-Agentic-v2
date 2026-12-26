import type { Collected, ContextCollector } from '../context/collection.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { DomainDenial, deny } from '../contracts/scope.ts';
import type { CritiqueDispatch, CritiqueRequest } from '../planning/critique.ts';
import type { PlanCandidate } from '../planning/candidates.ts';
import { CommandSchema } from '../persistence/commands.ts';
import type { Commands } from '../persistence/commands.ts';
import type { PlanningClaimRef } from '../persistence/telegram-planning-claim.ts';
import { ClaimedTurnInProgress, observationBinding } from '../persistence/telegram-planning-start.ts';
import { criticSlot } from '../persistence/telegram-planning-turns.ts';
import type { ClaimedPrepareOutcome, ClaimedTurn, TelegramPlanningTurns } from '../persistence/telegram-planning-turns.ts';
import type { runClaimedCritique } from './claimed-planning.ts';
import { buildCritiquePrompt } from './prompt.ts';
import { MAX_PROMPT_BYTES, modelIdentity } from './routes.ts';

type Critique = Awaited<ReturnType<typeof runClaimedCritique>>;
type Reply = Awaited<ReturnType<CritiqueDispatch['run']>>;

// TGP-P1b I3b (#574, tgp1b-i3a-decisions.md ruling 5): one critic slot of the claimed attempt as PlanCritic's dispatch.
// Only a request whose canonical digest the sealed handoff carries runs, as the canonical critic turn of that digest on
// the pinned Claude CLI route, over the claimed reader's challenger export of exactly that turn's evidence. The
// readback is the trusted, durable one: the settlement the supervisor's receipt fixed (served model, bound session in
// `raw[0].eventId`) and the worker's sealed observation that agrees with it. A restart settles the started turn again
// and returns the same six fields; it never starts a second session. A start that is in progress or parked for the
// reconciler waits (`unconfirmed`): it is never deferred as unavailable, and later slots do not start.
export type ClaimedCriticPorts = Readonly<{
  worker: TenantContext;
  // The handoff's ordered request digests (0125), read back from the sealed handoff.
  sealed: readonly string[];
  // The claimed reader for this attempt with `exportUse: 'challenger'` (the same reader PlanCritic collects with).
  reader: Pick<ContextCollector, 'use'>;
  // The canonical critic turn of a sealed request digest (buildClaimedTurn over the worker's facts).
  turn(requestDigest: string): ClaimedTurn;
  prepare(turn: ClaimedTurn, signal: AbortSignal): Promise<ClaimedPrepareOutcome>;
  // runClaimedCritique on this turn's start and store, with the supervisor's dispatch port.
  critique(turn: ClaimedTurn, prompt: string, signal: AbortSignal): Promise<Critique>;
  queueAndNotify: CritiqueDispatch['queueAndNotify'];
}>;

export function claimedCritiqueDispatch(ports: ClaimedCriticPorts): CritiqueDispatch {
  return {
    queueAndNotify: ports.queueAndNotify,
    async run(context, request, signal) {
      if (context !== ports.worker) return deny('claimed_critique_binding');
      const requestDigest = canonicalDigest(request);
      if (!ports.sealed.includes(requestDigest)) return deny('claimed_critique_request');
      const turn = ports.turn(requestDigest);
      if (turn.role !== 'challenger' || turn.requestDigest !== requestDigest || turn.slot !== criticSlot(requestDigest)
          || turn.invocation.route !== 'claude_cli' || !request.freshSession || !request.readOnly
          || canonicalDigest(modelIdentity(request.route)) !== canonicalDigest(turn.invocation.requested)) {
        return deny('claimed_critique_binding');
      }
      const ordered = [turn.input, ...turn.evidence];
      const refs = (items: readonly { ref: unknown }[]) => new Set(items.map(item => canonicalDigest(item.ref)));
      const supplied = refs(ordered);
      const requested = refs(request.evidence);
      if (supplied.size !== requested.size || [...supplied].some(ref => !requested.has(ref))) return deny('claimed_critique_binding');
      const prepared = await ports.prepare(turn, signal);
      if (prepared.kind !== 'prepared') return deny(`claimed_critique_${prepared.code}`);
      const collected = await ports.reader.use(context, request.plan.path, ordered, 'export', signal,
        (items: readonly Collected[]) => items);
      const prompt = claimedCritiquePrompt(request, turn, collected);
      let critique: Critique;
      try {
        critique = await ports.critique(turn, prompt, signal);
      } catch (error) {
        if (error instanceof ClaimedTurnInProgress
            || error instanceof DomainDenial && error.message === 'claimed_planning_reconciliation_required') return { kind: 'unconfirmed' };
        throw error;
      }
      signal.throwIfAborted();
      return claimedCritiqueReadback(turn, requestDigest, critique);
    },
  };
}

// The critic sees the plan, its review and the exported evidence; the Owner task is the direct input itself.
export function claimedCritiquePrompt(request: CritiqueRequest, turn: ClaimedTurn, collected: readonly Collected[]) {
  const input = collected.find(item => canonicalDigest(item.ref) === canonicalDigest(turn.input.ref)) ?? deny('claimed_critique_binding');
  const objective = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input.bytes);
  const prompt = buildCritiquePrompt({ objective }, request, collected);
  if (Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) return deny('context_prompt_too_large');
  return prompt;
}

// The six DispatchReceipt fields from the trusted, durable readback of one critic turn.
export function claimedCritiqueReadback(turn: ClaimedTurn, requestDigest: string, critique: Critique): Reply {
  if (critique.kind === 'failed') {
    const raw = critique.usage.kind === 'settlement' ? critique.usage.raw[0] : undefined;
    // A run that reported nothing (the CLI was unavailable, or its response was lost and reconciled) defers; any other
    // failure is the reply's own fault.
    return critique.usage.outcome === 'lost_response' || raw?.source === 'unavailable'
      ? { kind: 'unavailable', reason: 'provider_unavailable' } : { kind: 'invalid_input', code: 'malformed_plan_critique' };
  }
  const { usage, receipt, review, reviewDigest, observationDigest } = critique;
  const settled = usage.kind === 'settlement' ? usage.raw[0] : undefined;
  // The settlement names the session the supervisor bound (0124 receipt writer); the sealed receipt names the same one.
  if (usage.kind !== 'settlement' || usage.invocation.invocationId !== turn.invocation.invocationId || usage.raw.length !== 1
      || settled?.source !== 'claude_result' || receipt.raw.source !== 'claude_result' || receipt.raw.eventId !== settled.eventId) {
    return deny('critique_readback_mismatch');
  }
  return { kind: 'confirmed', output: review, receipt: {
    requestDigest, sessionId: settled.eventId, invocationId: turn.invocation.invocationId, outputDigest: reviewDigest,
    receipt: observationBinding(turn, observationDigest).reference, usage: receipt,
  } };
}

// The one publish envelope of a claimed candidate (tgp1b-i3a-decisions.md 3, 5): every identifier derives from the attempt
// and the candidate digest, so a restart or a publisher that lost the ACK rebuilds the identical command, binds the same
// values (a replay) and resubmits it; Commands then answers from its inbox. The request hash is what Commands hashes.
export function claimedPublishCommand(claim: Pick<PlanningClaimRef, 'attemptId'>, candidate: PlanCandidate) {
  const { plan } = candidate;
  const key = (kind: string) => `tgp-${kind}-${canonicalDigest(['tgp-publish-command-v1', kind, claim.attemptId, candidate.digest])}`;
  const command = CommandSchema.parse({ kind: 'publish_plan', path: { scope: plan.path.scope, goalId: plan.path.goalId },
    commandId: key('publish'), eventId: key('publish-event'), correlationId: key('publish-correlation'),
    expectedRevision: plan.revision - 1, plan });
  return { command, requestHash: canonicalDigest(command) };
}

// Bind once at candidate.revision - 1 (0126: after both critique gates), then submit the identical envelope through the
// worker's Commands. A parked bind submits nothing.
export async function publishClaimedCandidate(ports: Readonly<{ worker: TenantContext;
  turns: Pick<TelegramPlanningTurns, 'bindPublish'>; commands: Pick<Commands, 'execute'> }>, claim: PlanningClaimRef,
candidate: PlanCandidate, signal?: AbortSignal) {
  const { command, requestHash } = claimedPublishCommand(claim, candidate);
  const bound = await ports.turns.bindPublish(claim, { commandId: command.commandId, requestHash,
    expectedRevision: command.expectedRevision }, signal);
  if (bound.kind === 'parked') return bound;
  return { kind: 'published' as const, command, event: await ports.commands.execute(ports.worker, command) };
}
