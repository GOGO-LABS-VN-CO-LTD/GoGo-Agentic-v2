// TGP-P1b slice 4 (#574, tgp1b-i6c2-schedule.md §2): the claimed planning attempt's durable Temporal state. A claimed
// critique that stops parks with its code, slot and request digest here, carried through continue-as-new; the attempt's
// committed schedule stays in PostgreSQL, nothing is deferred and no verdict is written. While parked, the next slot and
// the publish do not run: a duplicate wake, a replay or a re-run that answers again keeps the first park. Two codes are
// the critic's own: `claimed_critic_unavailable` (the settled invocation reported nothing) and
// `claimed_planning_reconciliation_required` (the start's outcome is not known; it waits for the trusted readback). Any
// other code is the attester's park. Scheduling (the Goal workflow under `patched('telegram-claimed-planning-v1')`) and
// what may clear a park (a durable Owner command or disposition at the right revision) are I6c-3.
export const claimedCriticParkCodes = ['claimed_critic_unavailable', 'claimed_planning_reconciliation_required'] as const;

// Validated by the strict wire schemas in schema.ts (claimedPlanningSchema, claimedCritiqueReplySchema). The stage says
// where the attempt stopped (tgp1b-park-clear-decision.md): `schedule` (the attester denied the schedule, before any
// critic dispatch) and `publish` (the publish binding refused, e.g. `critique_unattested`) have no critic slot, so they
// carry none; `critic` (the slot's run) and `verdict` (the attester denied the slot's verdict after observation) name the
// sealed slot and request digest. A slot or digest is never invented for a stage that has none.
export type ClaimedPark = { stage: 'schedule' | 'publish'; code: string }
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
