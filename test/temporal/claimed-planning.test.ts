import assert from 'node:assert/strict';
import { test } from 'node:test';
import { claimedMayProceed, recordClaimedCritique } from '../../src/temporal/workflows/claimed-planning.ts';
import type { ClaimedCritiqueReply, ClaimedPlanning } from '../../src/temporal/workflows/claimed-planning.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { claimedCritiqueReplySchema, claimedPlanningSchema, goalStartSchema, snapshotSchema } from '../../src/temporal/workflows/schema.ts';

const ref = { goal: 'a'.repeat(64), lineage: 'ecb34119-0dfa-4628-85aa-b241ed6bd4ba' };
const cursor = { sequence: 4, token: 'b'.repeat(64) };
const base: Snapshot = { ...ref, cursor, phase: 'reasoning', reasoning: true, reasoningTrigger: cursor,
  reasoningQueue: 'fixture', wait: null, admission: false, pending: null, pausedFrom: null, wake: 4, fence: false };
const attemptId = `tgp-attempt-${'c'.repeat(64)}`;
const slotted = { slot: 'correctness', requestDigest: 'd'.repeat(64) };
const parks = {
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
