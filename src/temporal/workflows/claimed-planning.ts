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
export type ClaimedPark = { stage: 'handoff' | 'schedule' | 'publish'; code: string }
  | { stage: 'critic' | 'verdict'; code: string; slot: string; requestDigest: string };
export type ClaimedPlanning = { attemptId: string; park: ClaimedPark | null };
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
  return state.park === null;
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
  if (park?.stage !== 'critic' || park.code !== claimedReadbackParkCode) return null;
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
