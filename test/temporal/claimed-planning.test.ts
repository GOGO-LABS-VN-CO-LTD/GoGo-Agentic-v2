import assert from 'node:assert/strict';
import { test } from 'node:test';
import { claimedMayProceed, recordClaimedCritique } from '../../src/temporal/workflows/claimed-planning.ts';
import { claimedCritiqueReplySchema, claimedPlanningSchema } from '../../src/temporal/workflows/schema.ts';
import type { ClaimedPlanning } from '../../src/temporal/workflows/claimed-planning.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { goalStartSchema, snapshotSchema } from '../../src/temporal/workflows/schema.ts';

const ref = { goal: 'a'.repeat(64), lineage: 'ecb34119-0dfa-4628-85aa-b241ed6bd4ba' };
const cursor = { sequence: 4, token: 'b'.repeat(64) };
const base: Snapshot = { ...ref, cursor, phase: 'reasoning', reasoning: true, reasoningTrigger: cursor,
  reasoningQueue: 'fixture', wait: null, admission: false, pending: null, pausedFrom: null, wake: 4, fence: false };
const attemptId = `tgp-attempt-${'c'.repeat(64)}`;
const unavailable = { kind: 'parked', code: 'claimed_critic_unavailable', slot: 'correctness', requestDigest: 'd'.repeat(64) } as const;
const unknown = { kind: 'parked', code: 'claimed_planning_reconciliation_required', slot: 'correctness', requestDigest: 'd'.repeat(64) } as const;

void test('#574 a claimed critique park is durable Temporal state: code, slot and request digest, first record kept', () => {
  const fresh: ClaimedPlanning = { attemptId, park: null };
  assert.equal(claimedMayProceed(fresh), true);
  assert.equal(recordClaimedCritique(fresh, { kind: 'reviewed' }), fresh);
  for (const reply of [unavailable, unknown]) {
    const parked = recordClaimedCritique(fresh, reply);
    assert.deepEqual(parked, { attemptId, park: { code: reply.code, slot: reply.slot, requestDigest: reply.requestDigest } });
    assert.equal(claimedMayProceed(parked), false);
    // A duplicate wake or re-run answers again, or answers otherwise: the first park stays and nothing proceeds.
    for (const again of [reply, unavailable, unknown, { kind: 'reviewed' } as const, { ...reply, slot: 'security' }]) {
      assert.equal(recordClaimedCritique(parked, again), parked);
    }
  }
});

void test('#574 the claimed planning state rides continue-as-new strictly; the critique reply carries no review', () => {
  const claimedPlanning = { attemptId, park: { code: unknown.code, slot: unknown.slot, requestDigest: unknown.requestDigest } };
  const snapshot: Snapshot = { ...base, claimedPlanning };
  assert.deepEqual(snapshotSchema.parse(snapshot), snapshot);
  const start = goalStartSchema.parse({ goal: base.goal, reasoningQueue: base.reasoningQueue, continuation: snapshot });
  assert.deepEqual(start.continuation, snapshot);
  for (const wrong of [{ ...claimedPlanning, extra: true }, { ...claimedPlanning, park: { ...claimedPlanning.park, verdict: 'clear' } },
    { ...claimedPlanning, park: { ...claimedPlanning.park, requestDigest: 'not-a-digest' } }, { ...claimedPlanning, park: undefined },
    { ...claimedPlanning, park: { ...claimedPlanning.park, code: 'Bad Code' } }]) {
    assert.equal(claimedPlanningSchema.safeParse(wrong).success, false, JSON.stringify(wrong));
    assert.equal(snapshotSchema.safeParse({ ...base, claimedPlanning: wrong }).success, false);
    assert.equal(goalStartSchema.safeParse({ goal: base.goal, reasoningQueue: base.reasoningQueue,
      continuation: { ...base, claimedPlanning: wrong } }).success, false);
  }
  assert.equal(claimedCritiqueReplySchema.safeParse(unavailable).success, true);
  for (const wrong of [{ kind: 'reviewed', reviews: [] }, { ...unavailable, citations: [] }, { kind: 'deferred', slot: 'correctness' },
    { kind: 'waiting_readback', slot: 'correctness' }]) {
    assert.equal(claimedCritiqueReplySchema.safeParse(wrong).success, false, JSON.stringify(wrong));
  }
});
