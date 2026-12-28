import assert from 'node:assert/strict';
import { test } from 'node:test';
import { claimedAskKey, claimedDue, claimedMayProceed, claimedNext, claimedReadbackAsk, claimedRetryExhausted, readbackClaimedPark, recordClaimedCritique,
  recordClaimedFailure, recordClaimedStep } from '../../src/temporal/workflows/claimed-planning.ts';
import { transitionRetry } from '../../src/temporal/workflows/retry.ts';
import { DomainDenial } from '../../src/contracts/scope.ts';
import { ClaimedTurnInProgress } from '../../src/persistence/telegram-planning-start.ts';
import { claimedRefusal, claimedUnsettledOf } from '../../src/reasoning/claimed-step.ts';
import type { ClaimedCritiqueReply, ClaimedPark, ClaimedPlanning, ClaimedReadbackReply, ClaimedSealed, ClaimedStepAsk, ClaimedStepReply,
  ClaimedStepView, ClaimedSynthesisRef } from '../../src/temporal/workflows/claimed-planning.ts';
import { MockActivityEnvironment } from '@temporalio/testing';
import { claimedActivities } from '../../src/temporal/activities.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { claimedCritiqueReplySchema, claimedPlanningSchema, claimedReadbackAskSchema, claimedReadbackReplySchema, claimedStepAskSchema,
  claimedStepReplySchema, goalStartSchema, snapshotSchema } from '../../src/temporal/workflows/schema.ts';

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

// I6c-3 step 3 (tgp1b-i6c-design.md §3): the workflow's claimed step schedule. Pure functions over the snapshot, so every
// restart, replay, duplicate wake and continue-as-new reaches the same next step from the same durable state.
const create = { sequence: 1, token: '1'.repeat(64) };
const recordAt0 = (state: ClaimedPlanning, ask: ClaimedStepAsk, reply: ClaimedStepReply) => recordClaimedStep(state, ask, reply, 0);
const sealed: ClaimedSealed = {
  claim: { attemptId, planId: `plan-${'2'.repeat(64)}`, grantId: `grant-${'3'.repeat(64)}`, grantSetDigest: '4'.repeat(64) },
  candidateDigest: '5'.repeat(64), candidateRevision: 3, requestDigests: ['d'.repeat(64), '6'.repeat(64)],
  publish: { commandId: `cmd-${'7'.repeat(64)}`, requestHash: '8'.repeat(64), expectedRevision: 2 },
};
const view = (claimedPlanning?: ClaimedPlanning, over: Partial<ClaimedStepView> = {}): ClaimedStepView =>
  ({ planning: 'claimed', phase: 'intake', pending: null, cursor: create, ...(claimedPlanning ? { claimedPlanning } : {}), ...over });
const strip = (reply: Extract<ClaimedStepReply, { kind: 'parked' }>): ClaimedPark => { const { kind, ...park } = reply; void kind; return park; };
const publication = { commandId: sealed.publish.commandId, eventId: `event-${'9'.repeat(64)}`, receiptDigest: 'a'.repeat(64) };
// The workflow's step: ask, then fold the reply into the state, as recovery.ts drive does.
const step = (state: ClaimedPlanning | undefined, reply: (ask: ClaimedStepAsk) => ClaimedStepReply, over: Partial<ClaimedStepView> = {}) => {
  const ask = claimedNext(view(state, over));
  assert.ok(ask, 'expected a claimed step');
  assert.deepEqual(claimedStepAskSchema.parse(ask), ask);
  const answer = reply(ask);
  assert.deepEqual(claimedStepReplySchema.parse(answer), answer);
  return { ask, next: recordAt0(state ?? { attemptId: null, park: null, create: ask.create }, ask, answer) };
};

void test('#574 claimed steps run in order: synthesize, seal, critique, publish; each downstream step carries the seal record', () => {
  const asks: string[] = [];
  let state: ClaimedPlanning | undefined;
  const replies: Record<string, ClaimedStepReply> = {
    synthesize: { kind: 'synthesized', attemptId }, seal: { kind: 'sealed', sealed }, critique: { kind: 'reviewed' },
    publish: { kind: 'published', ...publication },
  };
  for (;;) {
    const ask = claimedNext(view(state));
    if (!ask) break;
    asks.push(ask.kind);
    assert.deepEqual(ask.create, create);
    if (ask.kind === 'critique' || ask.kind === 'publish') assert.deepEqual(ask.sealed, sealed);
    const reply = replies[ask.kind];
    assert.ok(reply);
    state = step(state, () => reply).next;
    // Rides continue-as-new: the snapshot round-trips and the successor asks the same next step.
    const snapshot: Snapshot = { ...base, phase: 'intake', planning: 'claimed', cursor: create, claimedPlanning: state };
    assert.deepEqual(snapshotSchema.parse(snapshot), snapshot);
    assert.deepEqual(claimedNext(view(snapshotSchema.parse(snapshot).claimedPlanning)), claimedNext(view(state)));
  }
  assert.deepEqual(asks, ['synthesize', 'seal', 'critique', 'publish']);
  assert.deepEqual(state, { attemptId, park: null, create, sealed, reviewed: true, published: publication });
  // Published: nothing more is scheduled and a duplicate reply changes nothing.
  for (const reply of Object.values(replies)) assert.equal(recordAt0(state, { kind: 'publish', create, sealed }, reply), state);
});

void test('#574 the claimed schedule starts only on the claimed path, at intake, with nothing pending, from the create cursor', () => {
  assert.deepEqual(claimedNext(view()), { kind: 'synthesize', create });
  for (const over of [{ planning: undefined }, { phase: 'reasoning' }, { phase: 'paused' }, { pending: { sequence: 2 } },
    { cursor: { sequence: 2, token: '1'.repeat(64) } }, { cursor: { sequence: 1, token: null } }] as Partial<ClaimedStepView>[]) {
    assert.equal(claimedNext(view(undefined, over)), null, JSON.stringify(over));
  }
  // Once pinned, the create cursor is the attempt's even after the Goal's cursor moved on.
  const pinned: ClaimedPlanning = { attemptId, park: null, create };
  assert.deepEqual(claimedNext(view(pinned, { cursor: { sequence: 5, token: 'f'.repeat(64) } })), { kind: 'seal', create });
  // An older snapshot (`{ attemptId, park }`) still parses and schedules nothing new without a pinned create.
  const old = { attemptId, park: null };
  assert.deepEqual(claimedPlanningSchema.parse(old), old);
  assert.equal(claimedNext(view(old, { cursor: { sequence: 4, token: 'b'.repeat(64) } })), null);
});

void test('#574 invalid input ends the claimed attempt at any step; an ended attempt schedules nothing and keeps its first end', () => {
  const states: Record<string, ClaimedPlanning> = {
    synthesize: { attemptId: null, park: null, create }, seal: { attemptId, park: null, create },
    critique: { attemptId, park: null, create, sealed }, publish: { attemptId, park: null, create, sealed, reviewed: true },
  };
  for (const [kind, state] of Object.entries(states)) {
    const ask = claimedNext(view(state));
    assert.equal(ask?.kind, kind);
    assert.ok(ask);
    const ended = recordAt0(state, ask, { kind: 'invalid_input', code: 'malformed_plan_critique' });
    assert.deepEqual(ended.ended, { code: 'malformed_plan_critique' });
    assert.equal(claimedNext(view(ended)), null);
    assert.equal(claimedMayProceed(ended), false);
    assert.equal(claimedReadbackAsk(ended), null);
    for (const again of [{ kind: 'reviewed' }, { kind: 'synthesized', attemptId }, { kind: 'sealed', sealed }, { kind: 'published', ...publication },
      { kind: 'invalid_input', code: 'other_code' }, { kind: 'parked', stage: 'publish', code: 'critique_unattested' }] as ClaimedStepReply[]) {
      assert.equal(recordAt0(ended, ask, again), ended);
    }
  }
  // A malformed readback ends a parked attempt too.
  const parked: ClaimedPlanning = { attemptId, park: strip({ kind: 'parked', stage: 'critic', code: 'claimed_planning_reconciliation_required', ...slotted }), create, sealed };
  const ask = claimedNext(view(parked));
  assert.equal(ask?.kind, 'readback');
  assert.ok(ask);
  assert.deepEqual(recordAt0(parked, ask, { kind: 'invalid_input', code: 'malformed_plan_critique' }).ended, { code: 'malformed_plan_critique' });
});

void test('#574 claimed parks hold at schedule, verdict, publish and handoff; only a reconciliation park asks for the readback', () => {
  const states: [ClaimedPlanning, ClaimedStepReply][] = [
    [{ attemptId: null, park: null, create }, { kind: 'parked', stage: 'handoff', code: 'claimed_planning_reconciliation_required' }],
    [{ attemptId, park: null, create }, { kind: 'parked', stage: 'handoff', code: 'claimed_handoff_conflict' }],
    [{ attemptId, park: null, create, sealed }, { kind: 'parked', stage: 'schedule', code: 'claimed_schedule_direct_input' }],
    [{ attemptId, park: null, create, sealed }, { kind: 'parked', stage: 'verdict', code: 'claimed_attester_requests', ...slotted }],
    [{ attemptId, park: null, create, sealed }, { kind: 'parked', stage: 'review', code: 'claimed_review_direct_input' }],
    [{ attemptId, park: null, create, sealed, reviewed: true }, { kind: 'parked', stage: 'publish', code: 'claimed_review_direct_input' }],
    [{ attemptId, park: null, create, sealed, reviewed: true }, { kind: 'parked', stage: 'publish', code: 'claimed_publish_receipt_conflict' }],
  ];
  for (const [state, reply] of states) {
    const { next } = step(state, () => reply);
    assert.ok(reply.kind === 'parked');
    assert.deepEqual(next.park, strip(reply));
    // Restart / replay / duplicate wake: the same parked state asks for nothing, and any later reply keeps the first park.
    assert.equal(claimedNext(view(next)), null, JSON.stringify(reply));
    const ask = claimedNext(view(state));
    assert.ok(ask);
    for (const again of [{ kind: 'reviewed' }, { kind: 'sealed', sealed }, { kind: 'published', ...publication },
      { kind: 'parked', stage: 'publish', code: 'critique_unattested' }] as ClaimedStepReply[]) {
      assert.equal(recordAt0(next, ask, again), next);
    }
  }
  // A critic reconciliation park asks the readback with the seal record; resolved reopens the critique, which skips attested slots.
  const parked: ClaimedPlanning = { attemptId, create, sealed, reviewed: true,
    park: strip({ kind: 'parked', stage: 'critic', code: 'claimed_planning_reconciliation_required', ...slotted }) };
  const ask = claimedNext(view(parked));
  assert.deepEqual(ask, { kind: 'readback', create, sealed, ask: { attemptId, ...slotted } });
  assert.ok(ask);
  assert.deepEqual(recordAt0(parked, ask, { kind: 'resolved', ...slotted }), { attemptId, park: null, create, sealed });
  assert.equal(claimedNext(view(recordAt0(parked, ask, { kind: 'resolved', ...slotted })))?.kind, 'critique');
  // Still unknown: unchanged and asks again. Lost: the unavailable park replaces it and no readback is asked.
  const pending = recordAt0(parked, ask, { kind: 'parked', stage: 'critic', code: 'claimed_planning_reconciliation_required', ...slotted });
  assert.equal(pending, parked);
  const lost = recordAt0(parked, ask, { kind: 'parked', stage: 'critic', code: 'claimed_critic_unavailable', ...slotted });
  assert.equal(lost.park?.code, 'claimed_critic_unavailable');
  assert.equal(claimedNext(view(lost)), null);
  // A readback answered with a non-readback reply is a divergence that ends the attempt; once the park moved on it is ignored.
  assert.deepEqual(recordAt0(parked, ask, { kind: 'reviewed' }).ended, { code: 'claimed_step_reply_mismatch' });
  assert.equal(recordAt0(lost, ask, { kind: 'reviewed' }), lost);
  // Without the seal record no readback is asked (a reconciliation park before the seal is terminal).
  const { sealed: dropped, ...unsealed } = parked;
  void dropped;
  assert.equal(claimedNext(view(unsealed)), null);
});

void test('#574 a claimed step reply for another step, attempt or command ends the attempt; no downstream step runs', () => {
  const fresh: ClaimedPlanning = { attemptId: null, park: null, create };
  const otherAttempt = `tgp-attempt-${'e'.repeat(64)}`;
  const cases: [ClaimedPlanning, ClaimedStepReply, string][] = [
    [fresh, { kind: 'reviewed' }, 'claimed_step_reply_mismatch'],
    [fresh, { kind: 'sealed', sealed }, 'claimed_step_reply_mismatch'],
    [{ ...fresh, attemptId }, { kind: 'synthesized', attemptId }, 'claimed_step_reply_mismatch'],
    [{ ...fresh, attemptId }, { kind: 'sealed', sealed: { ...sealed, claim: { ...sealed.claim, attemptId: otherAttempt } } }, 'claimed_attempt_changed'],
    [{ ...fresh, attemptId, sealed }, { kind: 'published', ...publication }, 'claimed_step_reply_mismatch'],
    [{ ...fresh, attemptId, sealed, reviewed: true }, { kind: 'published', ...publication, commandId: `cmd-${'e'.repeat(64)}` },
      'claimed_publish_receipt_conflict'],
    [{ ...fresh, attemptId, sealed, reviewed: true }, { kind: 'reviewed' }, 'claimed_step_reply_mismatch'],
  ];
  for (const [state, reply, code] of cases) {
    const ask = claimedNext(view(state));
    assert.ok(ask);
    const next = recordAt0(state, ask, reply);
    assert.deepEqual(next.ended, { code }, JSON.stringify(reply));
    assert.equal(claimedNext(view(next)), null);
  }
  // Seal-before-downstream: the critique and publish asks do not exist without the record, and the ask schema refuses them.
  assert.equal(claimedNext(view({ ...fresh, attemptId }))?.kind, 'seal');
  for (const kind of ['critique', 'publish', 'readback']) {
    assert.equal(claimedStepAskSchema.safeParse({ kind, create }).success, false, kind);
  }
  assert.equal(claimedStepAskSchema.safeParse({ kind: 'synthesize', create: { sequence: 1, token: null } }).success, false);
  assert.equal(claimedStepAskSchema.safeParse({ kind: 'seal', create, sealed }).success, false);
});

void test('#574 the claimed step activity parks without a runner or a claimable create, and passes the cancellation signal', async () => {
  const ref = { goal: 'a'.repeat(64), lineage: 'ecb34119-0dfa-4628-85aa-b241ed6bd4ba' };
  const ask = { kind: 'synthesize', create } as const;
  const claimable = { path: { scopeId: 'scope', goalId: 'goal' }, logicalRunId: `goal-${ref.goal}`, createCursor: create };
  const order = (found: typeof claimable | null) => ({ claimedCreate: () => Promise.resolve(found) }) as unknown as Parameters<typeof claimedActivities>[0];
  const env = () => new MockActivityEnvironment();
  assert.deepEqual(await env().run(claimedActivities(order(claimable)).claimedPlanningStep, ref, ask),
    { kind: 'parked', stage: 'handoff', code: 'claimed_planning_disabled' });
  let ran = 0;
  const runner = (_create: unknown, asked: ClaimedStepAsk, signal: AbortSignal) => {
    ran++;
    assert.deepEqual(asked, ask);
    assert.ok(signal instanceof AbortSignal);
    return Promise.resolve({ kind: 'synthesized', attemptId } as const);
  };
  assert.deepEqual(await env().run(claimedActivities(order(null), runner).claimedPlanningStep, ref, ask),
    { kind: 'parked', stage: 'handoff', code: 'unclaimable' });
  assert.equal(ran, 0);
  assert.deepEqual(await env().run(claimedActivities(order(claimable), runner).claimedPlanningStep, ref, ask), { kind: 'synthesized', attemptId });
  assert.equal(ran, 1);
  // A malformed ask never reaches the runner.
  await assert.rejects(env().run(claimedActivities(order(claimable), runner).claimedPlanningStep, ref, { kind: 'critique', create } as unknown as ClaimedStepAsk));
  assert.equal(ran, 1);
});

// I6c-3 step 4 (tgp1b-step3-gaps-decision.md 1): the transport budget of one exact ask, the workflow's own (four invocations,
// 1/2/4 s). The deadline is durable state (a wake asks nothing earlier), it rides continue-as-new, and the fourth failure
// records the attempt's one terminal park at the step's stage; a readback keeps its park and only stops probing.
const synthesisRef: ClaimedSynthesisRef = { ...sealed.claim, turnId: `tgp-turn-${'a'.repeat(64)}`, invocationId: `tgp-invocation-${'b'.repeat(64)}` };
void test('#574 claimed transport failures spend four invocations per exact ask, 1/2/4 s, then one terminal park at the step stage', () => {
  const budget = { attempts: transitionRetry.attempts, initialDelayMs: transitionRetry.initialDelayMs, maxDelayMs: transitionRetry.maxDelayMs };
  assert.deepEqual([budget.attempts, budget.initialDelayMs, budget.maxDelayMs], [4, 1_000, 4_000]);
  const reconcile = { stage: 'critic', code: 'claimed_planning_reconciliation_required', ...slotted } as const;
  const cases: [string, ClaimedPlanning, ClaimedPark | 'kept'][] = [
    ['synthesize', { attemptId: null, park: null, create }, { stage: 'handoff', code: claimedRetryExhausted }],
    ['seal', { attemptId, park: null, create }, { stage: 'handoff', code: claimedRetryExhausted }],
    ['critique', { attemptId, park: null, create, sealed }, { stage: 'review', code: claimedRetryExhausted }],
    ['publish', { attemptId, park: null, create, sealed, reviewed: true }, { stage: 'publish', code: claimedRetryExhausted }],
    ['readback', { attemptId, park: reconcile, create, sealed }, 'kept'],
    ['synthesis_readback', { attemptId: null, park: { stage: 'handoff', code: 'claimed_planning_reconciliation_required' }, create,
      synthesis: synthesisRef }, 'kept'],
    ['synthesis_readback', { attemptId: null, park: null, create, synthesis: synthesisRef }, { stage: 'handoff', code: claimedRetryExhausted }],
  ];
  for (const [kind, start, exhausted] of cases) {
    const ask = claimedNext(view(start));
    assert.equal(ask?.kind, kind);
    assert.ok(ask);
    let state = start;
    const deadlines: number[] = [];
    for (let failure = 1; failure <= 3; failure++) {
      const now = 10_000 * failure;
      state = recordClaimedFailure(state, ask, now, budget);
      deadlines.push(claimedDue(state, ask) - now);
      // The same ask, not before its deadline, and nothing else moved.
      assert.deepEqual(claimedNext(view(state)), ask);
      assert.deepEqual({ ...state, retry: undefined }, { ...start, retry: undefined });
      // Continue-as-new after any failure carries the exact budget.
      const snapshot: Snapshot = { ...base, phase: 'intake', planning: 'claimed', cursor: create, claimedPlanning: state };
      assert.deepEqual(snapshotSchema.parse(snapshot).claimedPlanning, state);
    }
    assert.deepEqual(deadlines, [1_000, 2_000, 4_000], kind);
    const last = recordClaimedFailure(state, ask, 40_000, budget);
    assert.equal(last.retry?.exhausted, true);
    assert.equal(last.retry?.failures, 4);
    assert.equal(last.retry?.incident, exhausted === 'kept' ? claimedRetryExhausted : undefined);
    assert.deepEqual(last.park, exhausted === 'kept' ? start.park : exhausted, kind);
    if (exhausted === 'kept') assert.deepEqual(kind === 'readback' ? last.park : last.synthesis, kind === 'readback' ? reconcile : synthesisRef);
    // No fifth ask, no further failure counted, no reply applied.
    assert.equal(claimedNext(view(last)), null);
    assert.equal(recordClaimedFailure(last, ask, 50_000, budget), last);
    for (const reply of [{ kind: 'resolved', ...slotted }, { kind: 'synthesized', attemptId }, { kind: 'reviewed' }, { kind: 'sealed', sealed },
      { kind: 'published', ...publication }] as ClaimedStepReply[]) assert.equal(recordClaimedStep(last, ask, reply, 50_000), last);
    assert.deepEqual(claimedPlanningSchema.parse(last), last);
  }
  // A failure of another ask starts its own count; durable progress to another operation resets the budget; a successful
  // read that is still pending is no failure and keeps it.
  const fresh: ClaimedPlanning = { attemptId: null, park: null, create };
  const synthesizeAsk = { kind: 'synthesize', create } as const;
  const failed = recordClaimedFailure(recordClaimedFailure(fresh, synthesizeAsk, 0, budget), synthesizeAsk, 1_000, budget);
  assert.equal(failed.retry?.failures, 2);
  assert.equal(recordClaimedFailure(failed, { kind: 'seal', create }, 5_000, budget).retry?.failures, 1);
  assert.equal(recordClaimedStep(failed, synthesizeAsk, { kind: 'synthesized', attemptId }, 5_000).retry, undefined);
  const parked: ClaimedPlanning = { attemptId, park: reconcile, create, sealed };
  const readAsk = claimedNext(view(parked));
  assert.ok(readAsk);
  const pendingFailure = recordClaimedFailure(parked, readAsk, 0, budget);
  assert.equal(recordClaimedStep(pendingFailure, readAsk, { kind: 'parked', ...reconcile }, 2_000), pendingFailure);
  assert.ok(readAsk.kind === 'readback');
  assert.notEqual(claimedAskKey(readAsk), claimedAskKey({ ...readAsk, ask: { ...readAsk.ask, slot: 'security' } }));
  assert.equal(claimedPlanningSchema.safeParse({ ...fresh, retry: { ask: 'x', failures: 5, eligibleAt: 0 } }).success, false);
});

// I6c-3 step 4 (tgp1b-step3-gaps-decision.md 2): without the claimed step bundle a claimed create parks for good.
void test('#574 claimed planning disabled is terminal for its create: handoff stage, no attempt or slot, never reactivated', () => {
  const ask = claimedNext(view());
  assert.ok(ask);
  const disabled = recordClaimedStep({ attemptId: null, park: null, create }, ask, { kind: 'parked', stage: 'handoff', code: 'claimed_planning_disabled' }, 0);
  assert.deepEqual(disabled, { attemptId: null, park: { stage: 'handoff', code: 'claimed_planning_disabled' }, create });
  // A later wake, resume or restart (any view of the same snapshot) asks nothing; any later reply keeps the park.
  for (const over of [{}, { cursor: { sequence: 9, token: 'f'.repeat(64) } }] as Partial<ClaimedStepView>[]) {
    assert.equal(claimedNext(view(disabled, over)), null);
  }
  for (const reply of [{ kind: 'synthesized', attemptId }, { kind: 'parked', stage: 'handoff', code: 'claimed_handoff_conflict' }, { kind: 'reviewed' },
    { kind: 'unsettled', state: 'in_progress', retryAfterMs: 5, synthesis: synthesisRef }] as ClaimedStepReply[]) {
    assert.equal(recordClaimedStep(disabled, ask, reply, 0), disabled);
  }
  assert.equal(claimedPlanningSchema.safeParse({ ...disabled, park: { stage: 'handoff', code: 'claimed_planning_disabled', ...slotted } }).success, false);
});

// I6c-3 step 4 (tgp1b-step3-gaps-decision.md 3, 5): an uncertain synthesis is read back, never started again.
void test('#574 claimed synthesis readback: in progress waits for the lease, reconciliation holds, verified success seals, failure ends', () => {
  const fresh: ClaimedPlanning = { attemptId: null, park: null, create };
  const synthesizeAsk = { kind: 'synthesize', create } as const;
  // A live lease: the same invocation is checked again after retryAfterMs, by the readback, not by another synthesize.
  const live = recordClaimedStep(fresh, synthesizeAsk, { kind: 'unsettled', state: 'in_progress', retryAfterMs: 60_000, synthesis: synthesisRef }, 120_000);
  assert.deepEqual(live, { ...fresh, synthesis: synthesisRef, checkAt: 180_000 });
  const readAsk = claimedNext(view(live));
  assert.deepEqual(readAsk, { kind: 'synthesis_readback', create, synthesis: synthesisRef });
  assert.ok(readAsk?.kind === 'synthesis_readback');
  assert.equal(claimedDue(live, readAsk), 180_000);
  assert.deepEqual(claimedStepAskSchema.parse(readAsk), readAsk);
  // Restarted inside the lease: still in progress, a later check.
  const later = recordClaimedStep(live, readAsk, { kind: 'unsettled', state: 'in_progress', retryAfterMs: 10_000, synthesis: synthesisRef }, 180_000);
  assert.equal(later.checkAt, 190_000);
  // Dispatched without an observation after the lease: the reconciliation park with the invocation's identity; pending holds.
  const parked = recordClaimedStep(later, readAsk, { kind: 'unsettled', state: 'reconciliation', synthesis: synthesisRef }, 190_000);
  assert.deepEqual(parked, { ...fresh, synthesis: synthesisRef, park: { stage: 'handoff', code: 'claimed_planning_reconciliation_required' } });
  assert.deepEqual(claimedNext(view(parked)), readAsk);
  assert.equal(recordClaimedStep(parked, readAsk, { kind: 'unsettled', state: 'reconciliation', synthesis: synthesisRef }, 200_000), parked);
  // The synthesize step parking for reconciliation records the same state directly.
  assert.deepEqual(recordClaimedStep(fresh, synthesizeAsk, { kind: 'unsettled', state: 'reconciliation', synthesis: synthesisRef }, 0), parked);
  // Another invocation, turn or attempt (in the ask or the reply): nothing moves.
  const other = { ...synthesisRef, invocationId: `tgp-invocation-${'e'.repeat(64)}` };
  for (const reply of [{ kind: 'unsettled', state: 'reconciliation', synthesis: other }, { kind: 'unsettled', state: 'in_progress', retryAfterMs: 5, synthesis: other }] as ClaimedStepReply[]) {
    assert.equal(recordClaimedStep(parked, readAsk, reply, 0), parked);
  }
  for (const reply of [{ kind: 'synthesized', attemptId }, { kind: 'parked', stage: 'handoff', code: 'claimed_synthesis_failed' }] as ClaimedStepReply[]) {
    assert.equal(recordClaimedStep(parked, { ...readAsk, synthesis: other }, reply, 0), parked);
  }
  // Late verified success: the attempt advances to the seal; no critique before it; a duplicate readback is ignored.
  const sealedNext = recordClaimedStep(parked, readAsk, { kind: 'synthesized', attemptId }, 300_000);
  assert.deepEqual(sealedNext, { ...fresh, synthesis: synthesisRef, attemptId, park: null });
  assert.equal(claimedNext(view(sealedNext))?.kind, 'seal');
  assert.equal(recordClaimedStep(sealedNext, readAsk, { kind: 'synthesized', attemptId }, 300_000), sealedNext);
  assert.equal(recordClaimedStep(sealedNext, readAsk, { kind: 'parked', stage: 'handoff', code: 'claimed_synthesis_failed' }, 300_000), sealedNext);
  const snapshot: Snapshot = { ...base, phase: 'intake', planning: 'claimed', cursor: create, claimedPlanning: parked };
  assert.deepEqual(snapshotSchema.parse(snapshot).claimedPlanning, parked);
  // A definitive failed or lost-output settlement, or a revoked fence: a terminal handoff park.
  for (const code of ['claimed_synthesis_failed', 'planning_revoked']) {
    const failed = recordClaimedStep(parked, readAsk, { kind: 'parked', stage: 'handoff', code }, 0);
    assert.deepEqual(failed.park, { stage: 'handoff', code });
    assert.equal(claimedNext(view(failed)), null);
  }
  // A reply of another step's kind ends the attempt.
  assert.deepEqual(recordClaimedStep(parked, readAsk, { kind: 'reviewed' }, 0).ended, { code: 'claimed_step_reply_mismatch' });
  // An older reconciliation park without the invocation's identity is not read back.
  assert.equal(claimedNext(view({ ...fresh, park: { stage: 'handoff', code: 'claimed_planning_reconciliation_required' } })), null);
  for (const wrong of [{ kind: 'unsettled', state: 'in_progress', retryAfterMs: 0, synthesis: synthesisRef },
    { kind: 'unsettled', state: 'in_progress', retryAfterMs: 180_001, synthesis: synthesisRef }, { kind: 'unsettled', state: 'reconciliation' },
    { kind: 'unsettled', state: 'reconciliation', synthesis: { ...synthesisRef, extra: 1 } }]) {
    assert.equal(claimedStepReplySchema.safeParse(wrong).success, false, JSON.stringify(wrong));
  }
});

// I6c-3 step 4 (tgp1b-step3-gaps-decision.md 5): a live lease is typed before any generic denial mapping.
void test('#574 a live synthesis lease is unsettled, never a terminal park; reconciliation is unsettled; other denials are not', () => {
  assert.deepEqual(claimedUnsettledOf(new ClaimedTurnInProgress(59_999.2), synthesisRef),
    { kind: 'unsettled', state: 'in_progress', retryAfterMs: 60_000, synthesis: synthesisRef });
  assert.equal(claimedUnsettledOf(new ClaimedTurnInProgress(0.2), synthesisRef)?.kind, 'unsettled');
  assert.deepEqual(claimedUnsettledOf(new ClaimedTurnInProgress(0.2), synthesisRef), { kind: 'unsettled', state: 'in_progress', retryAfterMs: 1, synthesis: synthesisRef });
  assert.deepEqual(claimedUnsettledOf(new ClaimedTurnInProgress(10_000_000), synthesisRef),
    { kind: 'unsettled', state: 'in_progress', retryAfterMs: 180_000, synthesis: synthesisRef });
  assert.deepEqual(claimedUnsettledOf(new DomainDenial('claimed_planning_reconciliation_required'), synthesisRef),
    { kind: 'unsettled', state: 'reconciliation', synthesis: synthesisRef });
  for (const error of [new DomainDenial('claimed_planning_started'), new Error('claimed_planning_reconciliation_required'), undefined]) {
    assert.equal(claimedUnsettledOf(error, synthesisRef), undefined);
  }
  assert.equal(claimedRefusal(new ClaimedTurnInProgress(5)), undefined);
  assert.equal(claimedRefusal(new DomainDenial('claimed_planning_started')), 'claimed_planning_started');
});
