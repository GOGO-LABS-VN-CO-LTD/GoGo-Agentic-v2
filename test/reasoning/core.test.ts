import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { allowedAuthority, matchesClientHello } from '../../src/launcher/egress.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { EMPTY_SCRATCH, evaluate, GRAPH_VERSION } from '../../src/reasoning/graph.ts';
import { readCli, settlement } from '../../src/reasoning/receipt.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { Checkpoint, checkpointRef, nextScratch, parseTurn } from '../../src/reasoning/store.ts';
import { reduce } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import type { UsageInvocation } from '../../src/contracts/usage.ts';
import { effectAuthority, evidence, gogo, productB, planAuthority, hash, epoch, worker, owner } from '../contracts/fixtures.ts';

const scoped = { scope: gogo, brain: 'product-brain', ref: evidence };
const proposal = { kind: 'proposal', citations: [evidence], summary: 'Verified repository evidence.' };
const graphInput = { allowed: [evidence], scratch: EMPTY_SCRATCH, epoch, recipient: () => worker };
const route = ROUTES.investigator;
const intent = effectAuthority(planAuthority(), null).recordedIntent;
const invocation: UsageInvocation = {
  version: 1, invocationId: 'invocation-1', scope: gogo, costCenterId: 'gogo', brainId: null, issueId: '7',
  agentRole: 'investigator', phase: 'plan', traceId: 'trace-1', correlationId: 'corr-1', route: route.ledger,
  requested: { model: route.model, provider: route.provider, family: route.family }, billingAccountId: 'codex-host',
  reservedAt: '2026-11-19T00:00:00Z',
  work: { kind: 'execution', run: intent.path, deliveryAttemptId: 'attempt-1', fixRoundId: intent.fixRoundId },
};

void test('one node yields a question or handoff without changing wording or recipient', () => {
  const question = { questionId: 'q-1', wording: 'Which ref?', options: [{ optionId: 'a', wording: 'Branch A' }, { optionId: 'b', wording: 'Branch B' }] };
  const asked = evaluate({ ...graphInput, role: 'supervisor', question }, { kind: 'question', question, citations: [evidence] });
  assert.equal(asked.kind, 'question');
  assert.deepEqual(asked.reply, { kind: 'question', question, citations: [evidence] });
  assert.deepEqual(evaluate({ ...graphInput, role: 'investigator' }, proposal), {
    kind: 'handoff', next: 'challenger', recipient: worker, epoch, reply: proposal, scratch: EMPTY_SCRATCH,
  });
});

void test('independent objection survives correction; author cannot clear it and loops are bounded', () => {
  const critique = { ...proposal, kind: 'objection' };
  const challenged = evaluate({ ...graphInput, role: 'challenger' }, critique);
  assert.equal(challenged.kind, 'handoff');
  assert.equal(challenged.scratch.corrections, 1);
  assert.throws(() => evaluate({ ...graphInput, role: 'synthesis', scratch: challenged.scratch }, proposal),
    /unresolved_independent_objection/);
  assert.throws(() => evaluate({ ...graphInput, role: 'investigator' },
    { ...proposal, kind: 'cleared', objection: challenged.scratch.objection }), /invalid_role_output/);
  const corrected = evaluate({ ...graphInput, role: 'investigator', scratch: challenged.scratch }, proposal);
  assert.equal(corrected.scratch.objection, challenged.scratch.objection);
  const again = evaluate({ ...graphInput, role: 'challenger', scratch: corrected.scratch }, critique);
  assert.equal(evaluate({ ...graphInput, role: 'challenger', scratch: again.scratch }, critique).kind, 'wait');
  const accepted = evaluate({ ...graphInput, role: 'challenger', scratch: again.scratch },
    { ...proposal, kind: 'cleared', objection: again.scratch.objection });
  assert.equal(evaluate({ ...graphInput, role: 'synthesis', scratch: accepted.scratch }, proposal).kind, 'complete');
});

void test('malformed output, revoked/forged citations, and model-authored approval reject', () => {
  assert.throws(() => evaluate({ ...graphInput, role: 'investigator' }, '{truncated'));
  assert.throws(() => evaluate({ ...graphInput, role: 'investigator', allowed: [] }, proposal), /unverified_reasoning_citation/);
  assert.throws(() => evaluate({ ...graphInput, role: 'investigator' }, { ...proposal, approvedBy: owner }));
  assert.throws(() => evaluate({ ...graphInput, role: 'investigator' }, { kind: 'approve', citations: [evidence] }));
});

void test('checkpoint loss, old versions, poisoned scratch, stale route and other tenant fail closed', () => {
  const snapshot = { repositoryId: 'example-repo', commit: 'a'.repeat(40), files: [{ path: 'README.md', digest: hash }] };
  const args = { role: 'investigator', snapshot, input: scoped, evidence: [], grantEpoch: epoch, previous: null } as const;
  const attempt = { version: 1, path: intent.path, logicalActionId: intent.logicalActionId, deliveryAttemptId: 'attempt-1',
    sequence: 1, recordedAt: invocation.reservedAt };
  const turn = parseTurn({ args, intent: { ...intent, approvedAction: { ...intent.approvedAction,
    argumentsDigest: canonicalDigest(args) } }, attempt, invocation });
  const record = Checkpoint.parse({ version: 1, graph: GRAPH_VERSION, path: { scope: gogo, goalId: intent.path.goalId },
    sequence: 4, args, invocation: invocation.invocationId,
    outcome: evaluate({ ...graphInput, role: 'investigator' }, proposal), receipt: null });
  assert.deepEqual(checkpointRef(record), checkpointRef(structuredClone(record)));
  assert.equal(Checkpoint.safeParse({ ...record, graph: 'old' }).success, false);
  assert.equal(Checkpoint.safeParse({ ...record, outcome: { ...record.outcome, scratch: { ...EMPTY_SCRATCH, policy: 'approve' } } }).success, false);
  assert.throws(() => nextScratch(null, { ...turn, args: { ...turn.args, role: 'challenger' } }), /reasoning_checkpoint_required/);
  assert.throws(() => nextScratch(record, turn), /stale_reasoning_checkpoint/);
  assert.throws(() => nextScratch({ ...record, path: { ...record.path, scope: productB } }, turn), /stale_reasoning_checkpoint/);
});

void test('approved workflow waits are epoch-bound and replan fences reasoning', () => {
  const initial: Snapshot = { goal: hash, lineage: null, reasoningQueue: 'gogo', cursor: { sequence: 3, token: hash },
    phase: 'executing', wait: null, admission: false, reasoning: false, pausedFrom: null, fence: false, pending: null, wake: 3 };
  const active = reduce(initial, { kind: 'start_approved_reasoning' });
  assert.equal(active.reasoning, true);
  const waiting = reduce(active, { kind: 'reasoned', wait: { kind: 'handoff', digest: hash, epoch, deadlineMs: 200 } });
  assert.equal(waiting.phase, 'waiting_input');
  assert.equal(reduce(waiting, { kind: 'answer', digest: hash, epoch: epoch - 1 }), waiting);
  assert.equal(reduce(waiting, { kind: 'answer', digest: hash, epoch }).phase, 'executing');
  const reassigned = reduce(waiting, { kind: 'reassign_handoff', digest: hash, epoch, recipientDigest: canonicalDigest(owner) });
  assert.equal(reassigned.wait?.epoch, epoch + 1);
  assert.equal(reassigned.wait?.recipientDigest, canonicalDigest(owner));
  assert.equal(reduce(reassigned, { kind: 'answer', digest: hash, epoch }), reassigned);
  assert.equal(reduce(reassigned, { kind: 'answer', digest: hash, epoch: epoch + 1 }).phase, 'executing');
  const replan = reduce(active, { kind: 'material_replan' });
  assert.equal(replan.reasoning, false);
  assert.equal(reduce(replan, { kind: 'reasoned', wait: null }), replan);
});

void test('CLI receipts keep reported units, missing served identity and billed-response loss distinct', () => {
  const response = JSON.stringify({ type: 'turn.completed', request_id: 'request-1', usage: { input_tokens: 12 } });
  const parsed = readCli('investigator', response + '\ninvalid model reply', invocation.invocationId);
  assert.equal(parsed.proposal, undefined);
  const billed = settlement(invocation, parsed.receipt);
  assert.deepEqual(billed.units.inputTokens, { status: 'reported', value: 12 });
  assert.equal(billed.providerRequestId, 'request-1');
  assert.equal(billed.served, null);
  const lost = settlement(invocation);
  assert.equal(lost.outcome, 'lost_response');
  assert.deepEqual(lost.units.inputTokens, { status: 'unknown', reason: 'lost_response' });
});

void test('fair FIFO turns are shared across tenants and a restart keeps the holder', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'v2-slots-'));
  const db = join(dir, 'slots.sqlite');
  let slots = new ProviderSlots(db);
  const a = canonicalDigest(gogo);
  const b = canonicalDigest(productB);
  try {
    const first = slots.claim('codex', a, 'a1', randomUUID());
    assert.ok(first);
    assert.equal(slots.claim('codex', a, 'a2', randomUUID()), null);
    assert.equal(slots.claim('codex', b, 'b1', randomUUID()), null);
    slots.close();
    slots = new ProviderSlots(db);
    assert.equal(slots.read('codex')?.nonce, first.nonce);
    assert.equal(slots.claim('codex', b, 'b1', randomUUID()), null);
    assert.throws(() => slots.release({ ...first, nonce: randomUUID() }), /stale_provider_turn/);
    slots.release(first);
    assert.equal(slots.claim('codex', a, 'a2', randomUUID()), null);
    const second = slots.claim('codex', b, 'b1', randomUUID());
    assert.ok(second);
    slots.quarantine(second);
    assert.equal(slots.claim('codex', a, 'a2', randomUUID()), null);
    slots.release(second);
    assert.ok(slots.claim('codex', a, 'a2', randomUUID()));
  } finally {
    slots.close();
    await rm(dir, { force: true, recursive: true });
  }
});

void test('egress accepts only exact provider authority and requires matching TLS ClientHello', () => {
  assert.equal(allowedAuthority('CONNECT chatgpt.com:443 HTTP/1.1', 'codex'), 'chatgpt.com');
  assert.equal(allowedAuthority('CONNECT chatgpt.com:443 HTTP/1.1', 'claude'), null);
  assert.equal(allowedAuthority('CONNECT chatgpt.com.evil.invalid:443 HTTP/1.1', 'codex'), null);
  assert.equal(allowedAuthority('CONNECT 169.254.169.254:443 HTTP/1.1', 'codex'), null);
  assert.equal(matchesClientHello(Buffer.from('CONNECT chatgpt.com'), 'chatgpt.com'), false);
});

void test('G2-15 a stopped waiter cannot rejoin through a delayed poll', () => {
  const slots = new ProviderSlots(':memory:');
  try {
    const a = canonicalDigest(gogo);
    const b = canonicalDigest(productB);
    const active = slots.claim('codex', a, 'active', randomUUID());
    assert.ok(active);
    assert.equal(slots.enqueue('codex', b, 'stopped'), false);
    slots.cancelQueued('codex', b, 'stopped');
    slots.enqueue('codex', b, 'stopped');
    slots.release(active);
    assert.ok(slots.claim('codex', a, 'eligible', randomUUID()));
  } finally { slots.close(); }
});
