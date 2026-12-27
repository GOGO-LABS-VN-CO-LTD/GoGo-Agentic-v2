import type { Collected, ContextCollector } from '../context/collection.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { DomainDenial, deny } from '../contracts/scope.ts';
import type { CritiqueRequest } from '../planning/critique.ts';
import { critiqueState } from '../planning/critique-ledger.ts';
import type { CritiqueLedger } from '../planning/critique-ledger.ts';
import type { ClaimedAttestation } from '../planning/claimed-attester.ts';
import type { PlanCandidate } from '../planning/candidates.ts';
import { CommandSchema } from '../persistence/commands.ts';
import type { Commands } from '../persistence/commands.ts';
import type { PlanningClaimRef } from '../persistence/telegram-planning-claim.ts';
import { ClaimedTurnInProgress } from '../persistence/telegram-planning-start.ts';
import { criticSlot } from '../persistence/telegram-planning-turns.ts';
import type { ClaimedPrepareOutcome, ClaimedTurn, TelegramPlanningTurns } from '../persistence/telegram-planning-turns.ts';
import type { ClaimedCriticOutcome } from './claimed-planning.ts';
import { buildCritiquePrompt } from './prompt.ts';
import { MAX_PROMPT_BYTES, modelIdentity } from './routes.ts';

// The worker's reply for one critic slot: status only. `observed`: the supervisor committed the sealed envelope with the
// session's receipt and the settlement is the pinned critic's; the verdict is the attester's (ClaimedCritic).
export type ClaimedCriticReply = { kind: 'observed' } | { kind: 'unavailable'; reason: 'provider_unavailable' }
  | { kind: 'invalid_input'; code: string } | { kind: 'unconfirmed' };
export type ClaimedCriticDispatch = Readonly<{
  run(context: TenantContext, request: CritiqueRequest, signal: AbortSignal): Promise<ClaimedCriticReply>;
  // The trusted readback of a slot that already started (tgp1b-park-clear-decision.md): its settlement from storage only.
  // It never prepares, exports or starts: zero new starts. The slot's turn must belong to `attemptId`.
  settle(context: TenantContext, attemptId: string, request: CritiqueRequest, signal: AbortSignal): Promise<ClaimedCriticReply>;
}>;

// TGP-P1b I3b (#574, tgp1b-i3a-decisions.md ruling 5), I6c-2 (0133, tgp1b-obskey-decision.md option 3): one critic slot of
// the claimed attempt on the worker. Only a request whose canonical digest the sealed handoff carries runs, as the
// canonical critic turn of that digest on the pinned Claude CLI route, over the claimed reader's challenger export of
// exactly that turn's evidence. The worker reads status, IDs and digests only: the review is sealed to the attester. A
// restart settles the started turn again; it never starts a second session. A start that is in progress or parked for the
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
  // runClaimedCritic on this turn's start and store, with the supervisor's dispatch port.
  critique(turn: ClaimedTurn, prompt: string, signal: AbortSignal): Promise<ClaimedCriticOutcome>;
  // This turn's store settleCritic, completed on the pinned critic route (completeCritic); undefined if it never started.
  settle(turn: ClaimedTurn, signal: AbortSignal): Promise<ClaimedCriticOutcome | undefined>;
}>;

const unconfirmed = (error: unknown) => error instanceof ClaimedTurnInProgress
  || error instanceof DomainDenial && error.message === 'claimed_planning_reconciliation_required';

export function claimedCritiqueDispatch(ports: ClaimedCriticPorts): ClaimedCriticDispatch {
  const bind = (context: TenantContext, request: CritiqueRequest) => {
    if (context !== ports.worker) return deny('claimed_critique_binding');
    const requestDigest = canonicalDigest(request);
    if (!ports.sealed.includes(requestDigest)) return deny('claimed_critique_request');
    const turn = ports.turn(requestDigest);
    if (turn.role !== 'challenger' || turn.requestDigest !== requestDigest || turn.slot !== criticSlot(requestDigest)
        || turn.invocation.route !== 'claude_cli' || !request.freshSession || !request.readOnly
        || canonicalDigest(modelIdentity(request.route)) !== canonicalDigest(turn.invocation.requested)) {
      return deny('claimed_critique_binding');
    }
    return turn;
  };
  return {
    async settle(context, attemptId, request, signal) {
      const turn = bind(context, request);
      if (turn.attemptId !== attemptId) return deny('claimed_critique_binding');
      let settled: ClaimedCriticOutcome | undefined;
      try {
        settled = await ports.critique(turn, '', signal);
      } catch (error) {
        if (unconfirmed(error)) return { kind: 'unconfirmed' };
        throw error;
      }
      signal.throwIfAborted();
      return claimedCriticStatus(turn, settled ?? deny('claimed_critique_not_started'));
    },
    async run(context, request, signal) {
      const turn = bind(context, request);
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
      let critique: ClaimedCriticOutcome;
      try {
        critique = await ports.critique(turn, prompt, signal);
      } catch (error) {
        if (unconfirmed(error)) return { kind: 'unconfirmed' };
        throw error;
      }
      signal.throwIfAborted();
      return claimedCriticStatus(turn, critique);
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

// The worker's status of one settled critic turn (no review, no receipt body).
export function claimedCriticStatus(turn: ClaimedTurn, critique: ClaimedCriticOutcome): ClaimedCriticReply {
  const { usage } = critique;
  if (usage.kind !== 'settlement' || usage.invocation.invocationId !== turn.invocation.invocationId) return deny('critique_readback_mismatch');
  if (critique.kind === 'failed') {
    const raw = usage.raw[0];
    // A run that reported nothing (the CLI was unavailable, or its response was lost and reconciled) is unavailable; any
    // other failure is the reply's own fault.
    return usage.outcome === 'lost_response' || raw?.source === 'unavailable'
      ? { kind: 'unavailable', reason: 'provider_unavailable' } : { kind: 'invalid_input', code: 'malformed_plan_critique' };
  }
  if (usage.raw.length !== 1 || usage.raw[0]?.source !== 'claude_result') return deny('critique_readback_mismatch');
  return { kind: 'observed' };
}

export type ClaimedCritiqueAttesterPort = Readonly<{
  schedule(context: TenantContext, attemptId: string): Promise<ClaimedAttestation>;
  verdict(context: TenantContext, attemptId: string, slot: CritiqueRequest['slot'], requestDigest: string): Promise<ClaimedAttestation>;
}>;

// TGP-P1b I6c-2 (tgp1b-obskey-decision.md option 3, tgp1b-i6c2-schedule.md): the claimed critique on the worker. The
// attester writes the schedule before the first critic dispatch; per sealed request, in order, the worker runs the slot
// to `observed`, then asks the attester for the verdict by lookup keys (attempt, slot, request digest) and gets back
// `attested(entryId, entryDigest)` or `parked(code)`. A slot that already has an attested verdict is not run again. A lost
// ACK (either side) re-runs the same keys: the slot settles from storage and the attester answers the committed verdict.
// tgp1b-i6c2-schedule.md §2, tgp1b-park-clear-decision.md: every stop is a park naming its stage and code, for the durable
// Temporal state: `schedule` (the attester denied the schedule, before any critic dispatch: no slot), `critic` (the slot's
// run) and `verdict` (the attester denied the slot's verdict after observation) also name the slot and request digest;
// the committed schedule stays, nothing is deferred and no verdict is written, and the next slot does not start. An
// unavailable critic parks `claimed_critic_unavailable`; a start whose outcome is not known yet (in progress, or waiting for
// the trusted reconciler) parks `claimed_planning_reconciliation_required`. A re-run after either reads the same
// invocation's settlement (or its start) back first: it answers the same park and never starts the slot a second time.
export class ClaimedCritic {
  constructor(private readonly ports: Readonly<{ attester: ClaimedCritiqueAttesterPort; ledger: Pick<CritiqueLedger, 'read'>;
    dispatch: ClaimedCriticDispatch }>) {}

  async review(context: TenantContext, attemptId: string, candidate: PlanCandidate, requests: readonly CritiqueRequest[], signal: AbortSignal) {
    const { attester, ledger, dispatch } = this.ports;
    const { plan } = candidate;
    const scheduled = await attester.schedule(context, attemptId);
    if (scheduled.kind === 'parked') return { kind: 'parked' as const, stage: 'schedule' as const, code: scheduled.code };
    const done = new Set(critiqueState(plan, await ledger.read(context, plan)).verdicts.map(entry => entry.slot));
    for (const request of requests) {
      if (done.has(request.slot)) continue;
      signal.throwIfAborted();
      const requestDigest = canonicalDigest(request);
      const park = (stage: 'critic' | 'verdict', code: string) => ({ kind: 'parked' as const, stage, code, slot: request.slot, requestDigest });
      const result = await dispatch.run(context, request, signal);
      signal.throwIfAborted();
      if (result.kind === 'unavailable') return park('critic', 'claimed_critic_unavailable');
      if (result.kind === 'invalid_input') return result;
      if (result.kind === 'unconfirmed') return park('critic', 'claimed_planning_reconciliation_required');
      const verdict = await attester.verdict(context, attemptId, request.slot, requestDigest);
      if (verdict.kind === 'parked') return park('verdict', verdict.code);
      done.add(request.slot);
    }
    return { kind: 'reviewed' as const, ...critiqueState(plan, await ledger.read(context, plan)) };
  }

  // tgp1b-park-clear-decision.md: the one automatic recovery of a claimed park. A slot parked `critic` /
  // `claimed_planning_reconciliation_required` is read back on the same attempt and invocation, from storage only (zero
  // new starts, no later slot): still unknown keeps the park; a lost or unavailable result parks
  // `claimed_critic_unavailable` (terminal); malformed output is `invalid_input`; a matching observed settlement asks the
  // attester for the slot's verdict once (attested resolves the slot, a denial parks at stage `verdict`). Any other park, or
  // a park whose slot and request digest are not one of the attempt's sealed requests, is refused before any read.
  async readback(context: TenantContext, attemptId: string, requests: readonly CritiqueRequest[], park: ClaimedSlotPark,
    signal: AbortSignal) {
    if (park.stage !== 'critic' || park.code !== 'claimed_planning_reconciliation_required') return deny('claimed_readback_park');
    const request = requests.find(item => item.slot === park.slot && canonicalDigest(item) === park.requestDigest)
      ?? deny('claimed_readback_request');
    const { slot, requestDigest } = park;
    const parked = (stage: 'critic' | 'verdict', code: string) => ({ kind: 'parked' as const, stage, code, slot, requestDigest });
    signal.throwIfAborted();
    const result = await this.ports.dispatch.settle(context, attemptId, request, signal);
    signal.throwIfAborted();
    if (result.kind === 'unconfirmed') return parked('critic', 'claimed_planning_reconciliation_required');
    if (result.kind === 'unavailable') return parked('critic', 'claimed_critic_unavailable');
    if (result.kind === 'invalid_input') return result;
    const verdict = await this.ports.attester.verdict(context, attemptId, request.slot, requestDigest);
    if (verdict.kind === 'parked') return parked('verdict', verdict.code);
    return { kind: 'resolved' as const, slot, requestDigest };
  }
}

// A park that names a critic slot (claimed-planning.ts ClaimedPark, stages `critic` and `verdict`).
export type ClaimedSlotPark = Readonly<{ stage: string; code: string; slot: string; requestDigest: string }>;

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
