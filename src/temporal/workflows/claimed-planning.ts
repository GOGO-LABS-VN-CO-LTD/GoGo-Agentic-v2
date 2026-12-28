import type { Cursor } from './protocol.ts';

// TGP-P1b slice 4 (#574, tgp1b-i6c2-schedule.md §2): the claimed planning attempt's durable Temporal state. A claimed
// critique that stops parks with its code, slot and request digest here, carried through continue-as-new; the attempt's
// committed schedule stays in PostgreSQL, nothing is deferred and no verdict is written. While parked, the next slot and
// the publish do not run: a duplicate wake, a replay or a re-run that answers again keeps the first park. Two codes are
// the critic's own: `claimed_critic_unavailable` (the settled invocation reported nothing) and
// `claimed_planning_reconciliation_required` (the start's outcome is not known; it waits for the trusted readback). Any
// other code is the attester's park. Scheduling (the Goal workflow under `patched('telegram-claimed-planning-v1')`) is
// I6c-3. No Owner command clears a park (tgp1b-park-clear-decision.md); the only transition out of one is the guarded
// trusted readback below.
export const claimedCriticParkCodes = ['claimed_critic_unavailable', 'claimed_planning_reconciliation_required'] as const;

// Validated by the strict wire schemas in schema.ts (claimedPlanningSchema, claimedCritiqueReplySchema). The stage says
// where the attempt stopped (tgp1b-park-clear-decision.md): `handoff` (the rebuilt candidate or requests disagree with
// the sealed handoff, tgp1b-step2-decision.md: before any critic work), `schedule` (the attester denied the schedule, before any
// critic dispatch) and `publish` (the publish binding refused, e.g. `critique_unattested`) have no critic slot, so they
// carry none; `critic` (the slot's run) and `verdict` (the attester denied the slot's verdict after observation) name the
// sealed slot and request digest. A slot or digest is never invented for a stage that has none.
// I6c-3 step 3: `review` is a semantic refusal inside the critique step that names no sealed slot (a binding or grant
// denial from the critic dispatch); it carries none rather than an invented one.
export type ClaimedPark = { stage: 'handoff' | 'schedule' | 'review' | 'publish'; code: string }
  | { stage: 'critic' | 'verdict'; code: string; slot: string; requestDigest: string };
// I6c-3 step 3: the attempt's step state. `attemptId` is null until the claim answered (a claim refusal parks before an
// attempt exists). `create` is the projected create's cursor, pinned when the path starts (the claim's input on every
// step). `sealed` is the seal's record (step 2), `reviewed` the critique step's status, `published` the publish receipt's
// IDs and digest. `ended` is the attempt's terminal invalid input (malformed output): nothing further runs, no readback.
export type ClaimedPublication = { commandId: string; eventId: string; receiptDigest: string };
export type ClaimedPlanning = { attemptId: string | null; park: ClaimedPark | null; create?: Cursor; sealed?: ClaimedSealed;
  reviewed?: true; published?: ClaimedPublication; ended?: { code: string } };
// The worker's claimed planning activity reply: status, IDs and digests only (no review, no receipt body).
export type ClaimedCritiqueReply = { kind: 'reviewed' } | ({ kind: 'parked' } & ClaimedPark) | { kind: 'invalid_input'; code: string };

// The state after one critique reply. A parked attempt stays parked on its first record, whatever a later reply says.
export function recordClaimedCritique(state: ClaimedPlanning, reply: ClaimedCritiqueReply): ClaimedPlanning {
  if (state.park) return state;
  if (reply.kind !== 'parked') return state;
  const { kind, ...park } = reply;
  void kind;
  return { ...state, park };
}

// The next slot and the publish run only while the attempt is not parked.
export function claimedMayProceed(state: ClaimedPlanning) {
  return state.park === null && !state.ended;
}

// I6c-3 step 1 (tgp1b-park-clear-decision.md): the trusted readback of a `critic` /
// `claimed_planning_reconciliation_required` park, on the same attempt and invocation. The worker reads the slot's
// settlement from storage (zero new starts) and, when observed and matching, asks the attester for the slot's verdict once.
export const claimedReadbackParkCode = 'claimed_planning_reconciliation_required';
export type ClaimedReadbackAsk = { attemptId: string; slot: string; requestDigest: string };
export type ClaimedReadbackReply = { kind: 'resolved'; slot: string; requestDigest: string }
  | { kind: 'parked'; stage: 'critic' | 'verdict'; code: string; slot: string; requestDigest: string }
  | { kind: 'invalid_input'; code: string };

// The readback the state asks for: only an attempt parked at its critic slot with the reconciliation code has one.
export function claimedReadbackAsk(state: ClaimedPlanning): ClaimedReadbackAsk | null {
  const park = state.park;
  if (state.ended || state.attemptId === null || park?.stage !== 'critic' || park.code !== claimedReadbackParkCode) return null;
  return { attemptId: state.attemptId, slot: park.slot, requestDigest: park.requestDigest };
}

// The guarded transition. The reply applies only when the state still holds the exact park it was asked about (same
// attempt, stage, code, slot and request digest) and the reply names that slot and digest; anything else (a stale or
// duplicate reply, a reply for another attempt, slot or digest, a park already moved on) leaves the state unchanged.
// resolved → the park clears (the slot's verdict is attested); still unknown → unchanged; `claimed_critic_unavailable` or an
// attester denial at `verdict` → that park replaces it (terminal for the attempt: a retry is a new attempt).
// `invalid_input` leaves the state as it is: malformed output is the attempt's invalid input, handled like the critique's.
export function readbackClaimedPark(state: ClaimedPlanning, asked: ClaimedReadbackAsk, reply: ClaimedReadbackReply): ClaimedPlanning {
  const current = claimedReadbackAsk(state);
  if (!current || current.attemptId !== asked.attemptId || current.slot !== asked.slot || current.requestDigest !== asked.requestDigest) {
    return state;
  }
  if (reply.kind === 'invalid_input' || reply.slot !== asked.slot || reply.requestDigest !== asked.requestDigest) return state;
  if (reply.kind === 'resolved') return { ...state, park: null };
  if (reply.stage === 'critic' && reply.code === claimedReadbackParkCode) return state;
  const { kind, ...park } = reply;
  void kind;
  return { ...state, park };
}

// I6c-3 step 2 (tgp1b-step2-decision.md): the seal activity's durable record, the workflow's proof that the handoff row
// exists. Only the seal activity creates the row; critique, readback and publish run only with this record (an ID alone is
// not the predecessor). IDs and digests only: the claim reference, the sealed candidate's digest and revision, the ordered
// request digests and the one publish command identity (tgp1b-i3a-decisions.md 3, 5), so a publish whose ACK was lost is
// recovered from its bound command and inbox receipt before any reconstruction (the head has moved after commit).
export type ClaimedSealed = {
  claim: { attemptId: string; planId: string; grantId: string; grantSetDigest: string };
  candidateDigest: string; candidateRevision: number; requestDigests: string[];
  publish: { commandId: string; requestHash: string; expectedRevision: number };
};

// I6c-3 step 3 (tgp1b-i6c-design.md §3): the Goal workflow's claimed planning steps, in order, each one Temporal activity on
// the reasoning queue over the step module (src/reasoning/claimed-step.ts). Every ask carries the pinned create cursor;
// every step after the seal carries the seal's record, so no downstream step runs without its durable predecessor.
export type ClaimedStepAsk =
  | { kind: 'synthesize' | 'seal'; create: Cursor }
  | { kind: 'critique' | 'publish'; create: Cursor; sealed: ClaimedSealed }
  | { kind: 'readback'; create: Cursor; sealed: ClaimedSealed; ask: ClaimedReadbackAsk };
export type ClaimedStepReply =
  | { kind: 'synthesized'; attemptId: string }
  | { kind: 'sealed'; sealed: ClaimedSealed }
  | { kind: 'reviewed' }
  | { kind: 'resolved'; slot: string; requestDigest: string }
  | ({ kind: 'published' } & ClaimedPublication)
  | ({ kind: 'parked' } & ClaimedPark)
  | { kind: 'invalid_input'; code: string };
export type ClaimedStepView = { planning?: 'claimed'; phase: string; pending: unknown; cursor: Cursor; claimedPlanning?: ClaimedPlanning };

// The next claimed step, or none. Only a Goal started on the claimed path, still at intake with nothing pending: the first
// step starts only at the create's own cursor (sequence 1, the create projected and committed), which it pins; later steps
// use the pinned cursor. A parked attempt asks only for the trusted readback of a reconciliation park; an ended or
// published attempt asks for nothing.
export function claimedNext(view: ClaimedStepView): ClaimedStepAsk | null {
  if (view.planning !== 'claimed' || view.phase !== 'intake' || view.pending) return null;
  const state = view.claimedPlanning;
  const create = state?.create ?? (view.cursor.sequence === 1 && view.cursor.token ? view.cursor : null);
  if (!create || state?.ended || state?.published) return null;
  if (state?.park) {
    const ask = claimedReadbackAsk(state);
    return ask && state.sealed ? { kind: 'readback', create, sealed: state.sealed, ask } : null;
  }
  if (!state?.attemptId) return { kind: 'synthesize', create };
  if (!state.sealed) return { kind: 'seal', create };
  return state.reviewed ? { kind: 'publish', create, sealed: state.sealed } : { kind: 'critique', create, sealed: state.sealed };
}

const ended = (state: ClaimedPlanning, code: string): ClaimedPlanning => ({ ...state, ended: { code } });
const parkOf = (reply: Extract<ClaimedStepReply, { kind: 'parked' }>): ClaimedPark => {
  const { kind, ...park } = reply;
  void kind;
  return park;
};

// The state after one step's reply. Only the reply kinds of the asked step apply; any other kind ends the attempt (a worker
// answering another step is a divergence, never progress). A first park, an end or a publication is kept whatever a later
// reply says; the readback is the one transition out of a park (readbackClaimedPark). The attempt ID never changes once set,
// and a seal for another attempt ends it.
export function recordClaimedStep(state: ClaimedPlanning, ask: ClaimedStepAsk, reply: ClaimedStepReply): ClaimedPlanning {
  if (state.ended || state.published) return state;
  if (ask.kind === 'readback') {
    if (reply.kind !== 'resolved' && reply.kind !== 'invalid_input' && !(reply.kind === 'parked' && (reply.stage === 'critic' || reply.stage === 'verdict'))) {
      return claimedReadbackAsk(state) ? ended(state, 'claimed_step_reply_mismatch') : state;
    }
    if (reply.kind === 'invalid_input') return claimedReadbackAsk(state) ? ended(state, reply.code) : state;
    const next = readbackClaimedPark(state, ask.ask, reply);
    // A resolved slot reopens the critique step: it skips every attested slot and runs the next one.
    if (next.park !== null || state.park === null) return next;
    const { reviewed, ...reopened } = next;
    void reviewed;
    return reopened;
  }
  if (state.park) return state;
  if (reply.kind === 'parked') return { ...state, park: parkOf(reply) };
  // Invalid input ends the attempt at any step: no step after it runs, a re-delivered reply changes nothing.
  if (reply.kind === 'invalid_input') return ended(state, reply.code);
  switch (ask.kind) {
    case 'synthesize':
      if (reply.kind !== 'synthesized') break;
      return state.attemptId === null || state.attemptId === reply.attemptId ? { ...state, attemptId: reply.attemptId }
        : ended(state, 'claimed_attempt_changed');
    case 'seal':
      if (reply.kind !== 'sealed') break;
      return reply.sealed.claim.attemptId === state.attemptId ? { ...state, sealed: reply.sealed } : ended(state, 'claimed_attempt_changed');
    case 'critique':
      if (reply.kind === 'reviewed') return { ...state, reviewed: true };
      break;
    case 'publish':
      if (reply.kind !== 'published') break;
      return reply.commandId === ask.sealed.publish.commandId
        ? { ...state, published: { commandId: reply.commandId, eventId: reply.eventId, receiptDigest: reply.receiptDigest } }
        : ended(state, 'claimed_publish_receipt_conflict');
  }
  return ended(state, 'claimed_step_reply_mismatch');
}
