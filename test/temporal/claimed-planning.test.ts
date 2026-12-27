import assert from 'node:assert/strict';
import { test } from 'node:test';
import { claimedMayProceed, claimedReadbackAsk, readbackClaimedPark, recordClaimedCritique } from '../../src/temporal/workflows/claimed-planning.ts';
import type { ClaimedCritiqueReply, ClaimedPark, ClaimedPlanning, ClaimedReadbackReply } from '../../src/temporal/workflows/claimed-planning.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { claimedCritiqueReplySchema, claimedPlanningSchema, claimedReadbackAskSchema, claimedReadbackReplySchema, goalStartSchema,
  snapshotSchema } from '../../src/temporal/workflows/schema.ts';

const ref = { goal: 'a'.repeat(64), lineage: 'ecb34119-0dfa-4628-85aa-b241ed6bd4ba' };
const cursor = { sequence: 4, token: 'b'.repeat(64) };
const base: Snapshot = { ...ref, cursor, phase: 'reasoning', reasoning: true, reasoningTrigger: cursor,
  reasoningQueue: 'fixture', wait: null, admission: false, pending: null, pausedFrom: null, wake: 4, fence: false };
const attemptId = `tgp-attempt-${'c'.repeat(64)}`;
const slotted = { slot: 'correctness', requestDigest: 'd'.repeat(64) };
const parks = {
  handoff: { kind: 'parked', stage: 'handoff', code: 'claimed_handoff_conflict' },
  schedule: { kind: 'parked', stage: 'schedule', code: 'claimed_schedule_direct_input' },
  unavailable: { kind: 'parked', stage: 'critic', code: 'claimed_critic_unavailable', ...slotted },
  unknown: { kind: 'parked', stage: 'critic', code: 'claimed_planning_reconciliation_required', ...slotted },
  verdict: { kind: 'parked', stage: 'verdict', code: 'claimed_attester_requests', ...slotted },
  publish: { kind: 'parked', stage: 'publish', code: 'critique_unattested' },
} as const satisfies Record<string, ClaimedCritiqueReply>;

void test('#574 a claimed park is durable Temporal state: stage and code (slot and digest only where a slot exists), first kept', () => {
  const fresh: ClaimedPlanning = { attemptId, park: null };
  assert.equal(claimedMayProceed(fresh), true);
  assert.equal(recordClaimedCritique(fresh, { kind: 'reviewed' }), fresh);
  for (const reply of Object.values(parks)) {
    const parked = recordClaimedCritique(fresh, reply);
    const { kind, ...park } = reply;
    assert.equal(kind, 'parked');
    assert.deepEqual(parked, { attemptId, park });
    assert.equal(claimedMayProceed(parked), false);
    // A duplicate wake or re-run answers again, or answers otherwise: the first park stays and nothing proceeds.
    for (const again of [...Object.values(parks), { kind: 'reviewed' } as const]) assert.equal(recordClaimedCritique(parked, again), parked);
  }
});

void test('#574 the claimed planning state rides continue-as-new strictly; a slotless stage carries no slot', () => {
  for (const reply of Object.values(parks)) {
    const { kind, ...park } = reply;
    void kind;
    const snapshot: Snapshot = { ...base, claimedPlanning: { attemptId, park } };
    assert.deepEqual(snapshotSchema.parse(snapshot), snapshot);
    assert.deepEqual(goalStartSchema.parse({ goal: base.goal, reasoningQueue: base.reasoningQueue, continuation: snapshot }).continuation, snapshot);
    assert.equal(claimedCritiqueReplySchema.safeParse(reply).success, true);
  }
  const wrongParks = [
    { stage: 'schedule', code: 'claimed_schedule_direct_input', ...slotted }, { stage: 'publish', code: 'critique_unattested', slot: 'correctness' },
    { stage: 'handoff', code: 'claimed_handoff_conflict', ...slotted },
    { stage: 'critic', code: 'claimed_critic_unavailable' }, { stage: 'verdict', code: 'claimed_attester_requests', slot: 'correctness' },
    { code: 'claimed_critic_unavailable', ...slotted }, { stage: 'other', code: 'claimed_critic_unavailable' },
    { stage: 'critic', code: 'claimed_critic_unavailable', ...slotted, verdict: 'clear' },
    { stage: 'critic', code: 'claimed_critic_unavailable', slot: 'correctness', requestDigest: 'not-a-digest' },
    { stage: 'schedule', code: 'Bad Code' },
  ];
  for (const park of wrongParks) {
    const state = { attemptId, park };
    assert.equal(claimedPlanningSchema.safeParse(state).success, false, JSON.stringify(park));
    assert.equal(snapshotSchema.safeParse({ ...base, claimedPlanning: state }).success, false);
    assert.equal(goalStartSchema.safeParse({ goal: base.goal, reasoningQueue: base.reasoningQueue,
      continuation: { ...base, claimedPlanning: state } }).success, false);
    assert.equal(claimedCritiqueReplySchema.safeParse({ kind: 'parked', ...park }).success, false, JSON.stringify(park));
  }
  assert.equal(claimedPlanningSchema.safeParse({ attemptId, park: null, extra: true }).success, false);
  for (const wrong of [{ kind: 'reviewed', reviews: [] }, { ...parks.unavailable, citations: [] }, { kind: 'deferred', slot: 'correctness' },
    { kind: 'waiting_readback', slot: 'correctness' }]) {
    assert.equal(claimedCritiqueReplySchema.safeParse(wrong).success, false, JSON.stringify(wrong));
  }
});

// I6c-3 step 1 (tgp1b-park-clear-decision.md): the trusted readback is the only way out of a park, and only out of
// `critic` / `claimed_planning_reconciliation_required`, on the exact attempt, slot and request digest.
void test('#574 the claimed readback transition is guarded: exact park, attempt, slot and digest; otherwise nothing moves', () => {
  const strip = (reply: Extract<ClaimedCritiqueReply, { kind: 'parked' }>): ClaimedPark => { const { kind, ...park } = reply; void kind; return park; };
  const parked: ClaimedPlanning = { attemptId, park: strip(parks.unknown) };
  const asked = claimedReadbackAsk(parked);
  assert.deepEqual(asked, { attemptId, ...slotted });
  assert.ok(asked);
  const ask = asked;
  assert.deepEqual(claimedReadbackAskSchema.parse(ask), ask);
  // No other park, and no unparked attempt, asks for a readback: the critic's unavailable, the attester's verdict and
  // schedule denials and the publish refusal stay where they are.
  for (const other of [parks.handoff, parks.schedule, parks.unavailable, parks.verdict, parks.publish]) {
    assert.equal(claimedReadbackAsk({ attemptId, park: strip(other) }), null);
  }
  assert.equal(claimedReadbackAsk({ attemptId, park: null }), null);
  const replies = {
    resolved: { kind: 'resolved', ...slotted },
    pending: { kind: 'parked', stage: 'critic', code: 'claimed_planning_reconciliation_required', ...slotted },
    lost: { kind: 'parked', stage: 'critic', code: 'claimed_critic_unavailable', ...slotted },
    denied: { kind: 'parked', stage: 'verdict', code: 'claimed_attester_requests', ...slotted },
    malformed: { kind: 'invalid_input', code: 'malformed_plan_critique' },
  } as const satisfies Record<string, ClaimedReadbackReply>;
  for (const reply of Object.values(replies)) assert.deepEqual(claimedReadbackReplySchema.parse(reply), reply);
  // Observed and attested: the slot's park clears. Still unknown: unchanged. Lost/unavailable or a verdict denial: that park
  // replaces it, and no readback is asked again. Malformed: the state is untouched (invalid input, handled as the critique's).
  assert.deepEqual(readbackClaimedPark(parked, ask, replies.resolved), { attemptId, park: null });
  assert.equal(readbackClaimedPark(parked, ask, replies.pending), parked);
  const lost = readbackClaimedPark(parked, ask, replies.lost);
  assert.deepEqual(lost, { attemptId, park: strip(parks.unavailable) });
  assert.equal(claimedReadbackAsk(lost), null);
  assert.equal(claimedMayProceed(lost), false);
  assert.deepEqual(readbackClaimedPark(parked, ask, replies.denied), { attemptId, park: strip(parks.verdict) });
  assert.equal(readbackClaimedPark(parked, ask, replies.malformed), parked);
  // Wrong attempt, wrong slot, wrong digest (in the ask or in the reply), a duplicate reply after the park moved on, and a
  // reply against a park that never asked: 0 advancement.
  const otherAttempt = `tgp-attempt-${'e'.repeat(64)}`;
  for (const wrongAsk of [{ ...ask, attemptId: otherAttempt }, { ...ask, slot: 'security' }, { ...ask, requestDigest: 'f'.repeat(64) }]) {
    for (const reply of Object.values(replies)) assert.equal(readbackClaimedPark(parked, wrongAsk, reply), parked);
  }
  for (const reply of [{ ...replies.resolved, slot: 'security' }, { ...replies.resolved, requestDigest: 'f'.repeat(64) },
    { ...replies.lost, slot: 'security' }, { ...replies.denied, requestDigest: 'f'.repeat(64) }] as ClaimedReadbackReply[]) {
    assert.equal(readbackClaimedPark(parked, ask, reply), parked);
  }
  assert.equal(readbackClaimedPark({ ...parked, attemptId: otherAttempt }, ask, replies.resolved).park, parked.park);
  const cleared = readbackClaimedPark(parked, ask, replies.resolved);
  for (const reply of Object.values(replies)) assert.equal(readbackClaimedPark(cleared, ask, reply), cleared);
  for (const reply of Object.values(replies)) assert.equal(readbackClaimedPark(lost, ask, reply), lost);
  for (const other of [parks.schedule, parks.verdict, parks.publish]) {
    const state: ClaimedPlanning = { attemptId, park: strip(other) };
    for (const reply of Object.values(replies)) assert.equal(readbackClaimedPark(state, ask, reply), state);
  }
  // The reply carries status and IDs only.
  for (const wrong of [{ kind: 'resolved', slot: 'correctness' }, { ...replies.resolved, verdict: 'clear' },
    { kind: 'parked', stage: 'schedule', code: 'claimed_schedule_direct_input' }, { kind: 'parked', stage: 'publish', code: 'critique_unattested' },
    { kind: 'reviewed' }, { ...replies.lost, receipt: {} }]) {
    assert.equal(claimedReadbackReplySchema.safeParse(wrong).success, false, JSON.stringify(wrong));
  }
  assert.equal(claimedReadbackAskSchema.safeParse({ ...ask, extra: 1 }).success, false);
});
