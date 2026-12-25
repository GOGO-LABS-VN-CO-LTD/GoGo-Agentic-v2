import { LegacyReasoningStoreFixture as ReasoningStore, LegacyContextCollectorFixture as ContextCollector } from '../fixtures/legacy-ingress.ts';
import { z } from 'zod';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import dns from 'node:dns/promises';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { Server } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Duplex } from 'node:stream';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { providerVerifiedModel } from '../../src/contracts/cli.ts';
import { allowedAuthority, matchesClientHello, serveProxy } from '../../src/launcher/egress.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { EMPTY_SCRATCH, evaluate, GRAPH_VERSION } from '../../src/reasoning/graph.ts';
import { hasTerminalReceipt, readCli, settlement } from '../../src/reasoning/receipt.ts';
import { CLI_ROUTES, defaultSelection, launcherTool, loadRouteRegistry, modelIdentity, ROUTES, type Role, type RouteBinding } from '../../src/reasoning/routes.ts';
import { boundInvocation, Checkpoint, checkpointRef, nextScratch, parseTurn, ReasoningStore as RoutedStore } from '../../src/reasoning/store.ts';
import { LaunchArguments } from '../../src/reasoning/checkpoint.ts';
import { reconcileReasoning } from '../../src/reasoning/reconcile.ts';
import { reduce } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import type { UsageInvocation } from '../../src/contracts/usage.ts';
import { authenticate, effectAuthority, evidence, gogo, productB, planAuthority, hash, epoch, worker, owner } from '../contracts/fixtures.ts';

import { ConnectionBroker, scopeKey } from '../../src/persistence/postgres.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { Effects } from '../../src/persistence/effects.ts';
import { PolicyDenied } from '../../src/persistence/policy.ts';
import { buildReasoningPrompt } from '../../src/reasoning/prompt.ts';

const scoped = { scope: gogo, brain: 'product-brain', ref: evidence };
const proposal = { kind: 'proposal', citations: [evidence], summary: 'Verified repository evidence.' };
const graphInput = { allowed: [evidence], scratch: EMPTY_SCRATCH, epoch, recipient: () => worker };
const route = CLI_ROUTES.investigator;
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
  const { ledger: apiRoute, model, provider, family } = ROUTES.investigator;
  const requested = { model, provider, family };
  const bound = { args, intent: { ...intent, approvedAction: { ...intent.approvedAction,
    argumentsDigest: canonicalDigest(args) } }, attempt };
  assert.throws(() => parseTurn({ ...bound, invocation }), /invalid_reasoning_turn_binding/);
  const turn = parseTurn({ ...bound, invocation: { ...invocation, requested, route: apiRoute } });
  const record = Checkpoint.parse({ version: 1, graph: GRAPH_VERSION, path: { scope: gogo, goalId: intent.path.goalId },
    sequence: 4, args, invocation: invocation.invocationId,
    outcome: evaluate({ ...graphInput, role: 'investigator' }, proposal), receipt: null });
  assert.deepEqual(checkpointRef(record), checkpointRef(structuredClone(record)));
  assert.equal(Checkpoint.safeParse({ ...record, graph: 'old' }).success, false);
  assert.equal(Checkpoint.safeParse({ ...record, outcome: { ...record.outcome, scratch: { ...EMPTY_SCRATCH, policy: 'approve' } } }).success, false);
  assert.throws(() => nextScratch(null, { ...turn, args: { ...turn.args, role: 'challenger' } }), /reasoning_checkpoint_required/);
  assert.throws(() => nextScratch(record, turn), /stale_reasoning_checkpoint/);
  assert.throws(() => nextScratch({ ...record, path: { ...record.path, scope: productB } }, turn), /stale_reasoning_checkpoint/);
  // #574 TGP-P1b: only a synthesis carrying a 0114 claim that the caller verified live starts without a checkpoint.
  const planningClaim = { attemptId: 'tgp-attempt-' + '1'.repeat(64), planId: 'tgp-plan-' + '2'.repeat(64), grantId: 'tgp-publish-' + '3'.repeat(64),
    grantSetDigest: '4'.repeat(64) };
  const synthesis = { ...turn, args: { ...turn.args, role: 'synthesis' as const, previous: null } };
  const claimed = { ...synthesis, args: { ...synthesis.args, planningClaim } };
  assert.throws(() => nextScratch(null, synthesis), /reasoning_checkpoint_required/);
  assert.throws(() => nextScratch(null, synthesis, true), /reasoning_checkpoint_required/);
  assert.throws(() => nextScratch(null, claimed), /reasoning_checkpoint_required/);
  assert.throws(() => nextScratch(null, { ...claimed, args: { ...claimed.args, role: 'challenger' } }, true), /reasoning_checkpoint_required/);
  assert.deepEqual(nextScratch(null, claimed, true), { corrections: 0, objection: null, preceding: null });
  // The claim binds a create-origin synthesis, or a challenger critique slot with its exact request digest.
  assert.equal(LaunchArguments.safeParse(claimed.args).success, true);
  const critic = { ...claimed.args, role: 'challenger', critiqueRequestDigest: '5'.repeat(64) };
  assert.equal(LaunchArguments.safeParse(critic).success, true);
  for (const wrong of [{ ...claimed.args, role: 'investigator' }, { ...claimed.args, previous: checkpointRef(record) },
    { ...claimed.args, planningClaim: { ...planningClaim, extra: 1 } }, { ...claimed.args, critiqueRequestDigest: '5'.repeat(64) },
    { ...critic, critiqueRequestDigest: undefined }, { ...critic, previous: checkpointRef(record) }]) {
    assert.equal(LaunchArguments.safeParse(wrong).success, false);
  }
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

const sample = new URL('../fixtures/codex-0.167.2-exec-json-sample.jsonl', import.meta.url);
const verified = { code: 0, model: route.model, stderr: '' };

void test('G3-R04 recorded Codex 0.167.2 response attests the verified pinned launch', async () => {
  const output = await readFile(sample, 'utf8');
  const { receipt, proposal } = readCli('investigator', output, invocation.invocationId, verified);
  const row = settlement(invocation, receipt, true);
  assert.deepEqual(row.served, invocation.requested);
  assert.equal(row.servedSource, 'attested_requested');
  const standalone = readCli('investigator', output, invocation.invocationId).receipt;
  assert.equal(standalone.served, null);
  assert.equal(standalone.failure?.class, 'identity_unverified');
  assert.equal(row.providerRequestId, null);
  assert.deepEqual(row.units.cacheWriteTokens, { status: 'reported', value: 0 });
  assert.deepEqual(row.units.reasoningTokens, { status: 'reported', value: 0 });
  assert.equal(proposal, undefined); // The recorded agent reply is plain text.
});

void test('G3-R03 failed launch records safe diagnostic and exit in settlement', async () => {
  const output = await readFile(sample, 'utf8');
  const { receipt } = readCli('investigator', output, invocation.invocationId, {
    ...verified, code: 1, stderr: 'HTTP 401 Unauthorized Bearer secret-token prompt content',
  });
  const row = settlement(invocation, receipt);
  assert.deepEqual(row.failure, { class: 'auth', exitCode: 1, stderrTail: 'authentication rejected' });
  assert.equal(row.served, null);
  assert.equal(row.servedSource, null);
  assert.deepEqual(row.units.inputTokens, { status: 'reported', value: 13504 });
});

void test('Codex attestation fails closed on reroute, unexpected events or a different pin', async () => {
  const output = await readFile(sample, 'utf8');
  for (const [stream, launch] of [
    [output, { ...verified, model: ROUTES.supervisor.model }],
    [output, { ...verified, stderr: 'model rerouted: old -> new' + ' '.repeat(4096) }],
    [output + '{"type":"error"}', verified], [output + 'invalid', verified],
    [output.replace('"turn.completed"', '"turn.completed","model":"unexpected"'), verified],
  ] as const) {
    const { receipt } = readCli('investigator', stream, invocation.invocationId, launch);
    assert.equal(receipt.served, null);
    assert.equal(receipt.servedSource, null);
    assert.equal(receipt.failure?.class, 'identity_unverified');
  }
});

void test('a refusal without usage queues the pin while an ambiguous failed exit requires readback', () => {
  for (const [output, stderr, expectedClass, outcome] of [
    ['', 'HTTP 401 Unauthorized', 'auth', 'lost_response'],
    ['{"type":"turn.failed","error":{"message":"model_not_found: private text"}}', '', 'identity_unverified', 'lost_response'],
    ['', 'TLS connection failed: private text', 'egress', 'lost_response'],
    ['', 'deadline exceeded private text', 'timeout', 'lost_response'],
    ['', 'private text', 'cli_error', 'lost_response'],
  ] as const) {
    const { receipt } = readCli('investigator', output, 'invocation', { ...verified, code: 1, stderr });
    const row = settlement(invocation, receipt);
    assert.equal(row.failure?.class, expectedClass);
    assert.equal(row.outcome, outcome);
    assert.equal(row.served, null);
    assert.doesNotMatch(JSON.stringify(row), /private text/);
  }
});

void test('Claude accepts only its pinned, single modelUsage key', () => {
  for (const model of [ROUTES.challenger.model, 'claude-opus-5-5'] as const) {
    const pin = { provider: 'claude', model, family: 'claude' } as const;
    for (const models of [[model], ['other'], [], [model, 'other']]) {
      const output = JSON.stringify({ type: 'result', is_error: false, result: '{}', session_id: 'session',
        modelUsage: Object.fromEntries(models.map(key => [key, {}])), usage: {} });
      const { receipt, proposal } = readCli('challenger', output, 'invocation', { ...verified, model }, pin);
      const exact = models.length === 1 && models[0] === model;
      assert.equal(receipt.served?.model, models.length === 1 ? models[0] : undefined);
      assert.equal(receipt.servedSource, models.length === 1 ? 'provider_reported' : null);
      assert.equal(receipt.failure?.class, exact ? undefined : 'identity_unverified');
      assert.deepEqual(proposal, exact ? {} : undefined);
    }
  }
});

void test('CLI receipts keep reported units, missing served identity and billed-response loss distinct', () => {
  const response = JSON.stringify({ type: 'turn.completed', usage: { input_tokens: 12 } });
  const parsed = readCli('investigator', response + '\ninvalid model reply', invocation.invocationId);
  assert.equal(parsed.proposal, undefined);
  const billed = settlement(invocation, parsed.receipt);
  assert.deepEqual(billed.units.inputTokens, { status: 'reported', value: 12 });
  assert.equal(billed.providerRequestId, null);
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

for (const [name, connect, denied] of [
  ['malformed CONNECT', 'CONNECT chatgpt.com:443 HTTP/1.2', 'HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n'],
  ['malformed ClientHello', 'CONNECT chatgpt.com:443 HTTP/1.1', 'HTTP/1.1 200 Connection Established\r\n\r\n'],
] as const) {
  void test(`egress listener rejects ${name} before upstream lookup`, { timeout: 5000 }, async t => {
    const dir = await mkdtemp(join(tmpdir(), 'v2-egress-'));
    t.after(() => rm(dir, { recursive: true, force: true }));
    // Exercise the listener's connection handler over an in-memory duplex transport.
    const listen = t.mock.method(Server.prototype, 'listen', function (this: Server) { return this; });
    const lookup = t.mock.method(dns, 'lookup', () => Promise.reject(new Error('unexpected upstream lookup')));
    syncBuiltinESMExports();
    const transport = new Duplex({
      read() {},
      write(chunk: Buffer, _encoding, done) {
        this.emit('response', chunk.toString('ascii'));
        done();
      },
    });
    const client = Object.assign(transport, { setTimeout: () => transport });
    try {
      const server = serveProxy('codex', join(dir, 'proxy.sock'));
      assert.equal(listen.mock.callCount(), 1);
      const response = once(client, 'response');
      server.emit('connection', client);
      client.push(Buffer.from(connect + '\r\n\r\n'));
      assert.deepEqual(await response, [denied]);
      if (name === 'malformed ClientHello') {
        const closed = once(client, 'close');
        client.push(Buffer.from([22, 3, 1, 0, 4, 2, 0, 0, 0]));
        await closed;
      } else {
        assert.equal(client.writableEnded, true);
      }
      assert.equal(lookup.mock.callCount(), 0);
    } finally {
      client.destroy();
      lookup.mock.restore();
      syncBuiltinESMExports();
    }
  });
}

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

void test('R49-01 request attestation yields only advisory output', async () => {
  const output = (await readFile(sample, 'utf8')).replace('"OK"', JSON.stringify(JSON.stringify(proposal)));
  const result = readCli('investigator', output, invocation.invocationId, verified);
  assert.equal(result.proposal, undefined);
  assert.deepEqual(result.advisoryProposal, proposal);
  assert.equal(result.receipt.servedSource, 'attested_requested');
  assert.equal(providerVerifiedModel(settlement(invocation, result.receipt, true)), null);
  const synthesis = readCli('synthesis', output, 'final', { ...verified, model: CLI_ROUTES.synthesis.model });
  assert.equal(synthesis.receipt.failure?.class, 'identity_unverified');
  assert.equal(synthesis.proposal, undefined);
  assert.equal(synthesis.advisoryProposal, undefined);
});

void test('R49-02 diagnostics and old text-derived readback cannot release a started attempt', () => {
  for (const [code, output, stderr] of [
    [1, '', 'authentication succeeded before connection lost'],
    [1, '', 'model_not_found'],
    [77, '', 'authentication rejected'],
    [77, '{"type":"turn.started"}', 'authentication rejected'],
  ] as const) {
    const { receipt } = readCli('investigator', output, 'invocation', { ...verified, code, stderr });
    assert.equal(hasTerminalReceipt(receipt), false);
    assert.equal(settlement(invocation, receipt).outcome, 'lost_response');
  }
  const claudeError = JSON.stringify({ type: 'result', is_error: true, result: 'authentication failed',
    session_id: 'session', usage: {} });
  assert.equal(hasTerminalReceipt(readCli('challenger', claudeError, 'invocation', {
    ...verified, model: ROUTES.challenger.model,
  }).receipt), false);
  const proven = { ...verified, code: 77, stderr: '', preTurnRefusal: 'auth' as const };
  const receipt = readCli('investigator', '', 'invocation', proven).receipt;
  assert.equal(hasTerminalReceipt(receipt), true);
  assert.equal(settlement(invocation, receipt).outcome, 'failed');
  for (const [output, code] of [[' ', 77], ['{"type":"turn.started"}', 77], ['', 1]] as const) {
    assert.equal(hasTerminalReceipt(readCli('investigator', output, 'invocation', { ...proven, code }).receipt), false);
  }
  assert.equal(hasTerminalReceipt({ raw: { source: 'unavailable', reason: 'not_reported' }, served: null,
    providerRequestId: null, failure: { class: 'auth', exitCode: 1, stderrTail: 'authentication rejected' } }), false);
});

void test('R49-04 model-less Codex settlement rejects provider provenance and reads historical rows', async () => {
  const output = await readFile(sample, 'utf8');
  const row = settlement(invocation, readCli('investigator', output, invocation.invocationId, verified).receipt);
  assert.equal(UsageLedgerRecordSchema.safeParse({ ...row, servedSource: 'provider_reported' }).success, false);
  const { servedSource, ...historical } = row;
  assert.equal(servedSource, 'attested_requested');
  assert.ok(UsageLedgerRecordSchema.safeParse(historical).success);
});

const cliInvocation = invocation;

function continuationFixture(t: TestContext, resumed?: 'resume' | 'answer', routing?: {
  role: Role; invocationId: string; current: RouteBinding; prepared?: RouteBinding; savedDefault?: RouteBinding['route'];
}) {
  const path = { scope: gogo, goalId: intent.path.goalId };
  const first = { ...evidence, revision: 2 };
  const second = { ...evidence, revision: 5 };
  const answer = (wait: typeof first) => ({ kind: 'answer', wait, epoch: wait.revision, answer: evidence });
  const sequence = 8;
  const question = 'Which branch of the approved repository?';
  const objective = 'Review the repository.';
  const commit = 'b'.repeat(40);
  const args = { role: routing?.role ?? 'supervisor', snapshot: { repositoryId: 'example-repo', commit, files: [{ path: 'src/a.ts', digest: hash }] },
    input: scoped, evidence: [], grantEpoch: epoch, previous: resumed === 'resume' ? null : second };
  const route = ROUTES[args.role];
  const invocation = { ...cliInvocation, ...(routing && { invocationId: routing.invocationId }),
    agentRole: args.role, requested: modelIdentity(route), route: route.ledger };
  const base = planAuthority().plan;
  const plan = { ...base, pinnedModels: routing?.savedDefault ? [modelIdentity(routing.savedDefault)]
    : [invocation.requested, ...(routing ? [modelIdentity(routing.current.route)] : [])], tasks: base.tasks.map(task => ({ ...task, baseRevision: commit })) };
  const turn = parseTurn({ args, invocation, intent: { ...intent, expectedRevision: sequence, planDigest: planDigest(plan),
    approvedAction: { ...intent.approvedAction, argumentsDigest: canonicalDigest(args),
      ...(routing && { tool: { ...intent.approvedAction.tool!, destination: launcherTool(route.provider).destination } }) } },
    attempt: { version: 1, path: intent.path, logicalActionId: intent.logicalActionId, deliveryAttemptId: 'attempt-1',
      sequence: 1, recordedAt: invocation.reservedAt } });
  const goal = { version: 1, path, environmentId: 'dev', owner, phase: 'reasoning', workflowSequence: sequence,
    projectionLag: 0, objective, createdAt: invocation.reservedAt };
  const unexpected = () => assert.fail('unexpected external read');
  const broker = new ConnectionBroker({ connect: unexpected, end: unexpected }, { head: unexpected });
  const visited: number[] = [];
  const retry = { offered: false, body: undefined as unknown, started: true };
  const encryption = new ArtifactEncryption(unexpected);
  t.mock.method(broker, 'run', (...[, , work]: Parameters<ConnectionBroker['run']>) => work({
    query(query, parameters) {
      let rows: Record<string, unknown>[] = [];
      if (query.includes('FROM v2.goal_heads')) rows = [{ revision: sequence, sequence, scope_epoch: epoch, plan_id: null,
        admission_open: false, workflow_phase: 'reasoning', workflow_sequence: sequence }];
      else if (query.includes('AS kind,s.token,s.phase')) rows = [{ phase: 'reasoning', kind: 'answer' }];
      else if (query.includes('FROM v2.reasoning_requests')) rows = [{ body: turn }];
      else if (retry.offered && query.includes('FROM v2.reasoning_retries')) {
        const deliveryAttemptId = 'replacement';
        rows = [{ ordinal: 1, body: { ...turn, attempt: { ...turn.attempt, deliveryAttemptId },
          invocation: { ...invocation, invocationId: 'next', work: { ...invocation.work, deliveryAttemptId } } } }];
      } else if (retry.offered && parameters?.includes(invocation.invocationId) && query.includes('FROM v2.reasoning_turns')) {
        rows = [{ body: parameters.includes('retryable') ? {} : retry.body }];
      } else if (routing && query.includes('FROM v2.goal_role_routes')) {
        rows = routing.current.revision === 0 ? [] : [routing.current];
      } else if (routing && query.includes('FROM v2.goal_reasoning_defaults')) {
        rows = routing.savedDefault ? [{ route: routing.savedDefault }] : [];
      }
      else if (routing?.prepared && query.includes('FROM v2.reasoning_turns') && parameters?.includes('prepared')) {
        rows = [{ body: { routeBinding: routing.prepared } }];
      } else if (query.includes('FROM v2.delivery_attempts')) {
        rows = [{ started: retry.started, invocation_id: invocation.invocationId, body: turn.attempt }];
      } else if (query.includes('FROM v2.plan_versions')) {
        rows = [{ plan, goal, digest: planDigest(plan), canonical_bytes: planBytes(plan) }];
      }
      else if (query.includes('AS objective')) rows = [{ objective, workflow_control: resumed === 'resume' ? { kind: 'resume', evidence } : answer(second) }];
      else if (query.includes("workflow_control->>'kind'='start_reasoning'")) {
        rows = [{ workflow_control: { kind: 'start_reasoning', question } }];
      } else if (query.includes('SELECT origin.workflow_control')) {
        const ref = visited.length ? first : second;
        assert.deepEqual(parameters, [scopeKey(gogo), path.goalId, ref.revision, ref, visited.length ? 5 : 8]);
        visited.push(ref.revision);
        rows = [{ workflow_control: resumed ? { kind: 'resume', evidence } : ref === second ? answer(first) : { kind: 'start_reasoning', question } }];
      } else assert.match(query, /FROM v2.reasoning_(turns|retries)/);
      return Promise.resolve({ rows, rowCount: rows.length });
    },
  }));
  const collector = new ContextCollector(broker, { read: 'knowledge', export: 'knowledge' }, unexpected, unexpected);
  const registry = loadRouteRegistry();
  if (routing) registry.roles[routing.role].allow.push(routing.current.route);
  const store = routing ? new RoutedStore(broker, authenticate('worker'), collector, encryption, 'key',
    { recordReasoningNotice: unexpected }, registry) : new ReasoningStore(broker, authenticate('worker'), collector, encryption, 'key');
  return { load: () => store.load(path, sequence, false), retry, encryption, visited, objective, question, store, turn, path };
}

for (const start of ['missing', 'started'] as const) {
  void test(`G4S4B-F-02 reasoning recovery without a grant has no callbacks or writes (${start})`, async t => {
    const { store, turn, path } = continuationFixture(t);
    const unused = () => assert.fail('unexpected port');
    const denied = new PolicyDenied('grant-required');
    const broker = new ConnectionBroker({ connect: unused, end: unused }, { head: unused });
    t.mock.method(broker, 'run', (...[, , work]: Parameters<ConnectionBroker['run']>) => work({ query: unused }));
    const effects = new Effects(broker, unused, unused, {
      grant: () => Promise.resolve(undefined),
      gate: {
        checkIn: () => Promise.reject(denied),
        authorizeIn: unused, withAuthorizedIn: unused, requireAuthorizedOperation: unused,
      },
    });
    const verifyStop = t.mock.fn(() => Promise.resolve(evidence));
    const attemptStart = t.mock.method(store, 'attemptStart', () => Promise.resolve(start));
    const readback = t.mock.method(store, 'readRecoveryReceipt', () => Promise.resolve(null));
    const settle = t.mock.method(store, 'settleAfterReadback', () => Promise.resolve());
    const mark = t.mock.method(store, 'markReconciledAbsence', () => Promise.resolve(true));
    const [result] = await Promise.allSettled([reconcileReasoning(effects, store, path, turn, verifyStop)]);
    for (const port of [verifyStop, attemptStart, readback, settle, mark]) assert.equal(port.mock.callCount(), 0);
    assert.deepEqual(result, { status: 'rejected', reason: denied });
  });
}

void test('#459 default registry and deployment template preserve the pilot challenger pin', async () => {
  const template = await readFile(new URL('../../deploy/g5/templates/reasoning-routes.json', import.meta.url), 'utf8');
  for (const registry of [loadRouteRegistry(), loadRouteRegistry(template)]) {
    assert.deepEqual(registry.roles.challenger.default, modelIdentity(CLI_ROUTES.challenger));
    assert.ok(registry.roles.challenger.allow.some(route => route.model === 'claude-opus-5-5'));
  }
});

void test('#459 graph challenger uses the stored Goal default before checking the plan pin', async t => {
  const opus = loadRouteRegistry().roles.challenger.allow.find(route => route.model === 'claude-opus-5-5')!;
  assert.notDeepEqual(opus, defaultSelection('challenger'));
  const { load, turn } = continuationFixture(t, 'answer', { role: 'challenger', invocationId: 'graph-challenger',
    current: { route: opus, revision: 0 }, savedDefault: opus });
  assert.equal(turn.invocation.requested.model, 'claude-fable-5-2');
  const result = await load();
  assert.ok(result?.kind === 'ready');
  assert.deepEqual(result.turn.routeBinding, { route: opus, revision: 0 });
  assert.deepEqual(boundInvocation(result.turn).requested, modelIdentity(opus));
});

void test('#459 worker readback retains A and selects the new revision for B', async t => {
  const alternatives = {
    supervisor: modelIdentity(CLI_ROUTES.investigator),
    investigator: defaultSelection('synthesis'),
    synthesis: defaultSelection('investigator'),
    challenger: { provider: 'claude', family: 'claude', model: 'claude-opus-5-5' },
  } satisfies Record<Role, RouteBinding['route']>;
  for (const role of Object.keys(alternatives) as Role[]) {
    await t.test(role, async t => {
      const before = { route: defaultSelection(role), revision: 0 };
      const after = { route: alternatives[role], revision: 1 };
      const original = continuationFixture(t, 'answer', { role, invocationId: 'switch-a', current: after, prepared: before });
      const next = continuationFixture(t, 'answer', { role, invocationId: 'switch-b', current: after });
      const a = await original.load();
      const b = await next.load();
      assert.ok(a?.kind === 'ready' && b?.kind === 'ready');
      assert.deepEqual(a.turn.routeBinding, before);
      assert.deepEqual(b.turn.routeBinding, after);
      assert.deepEqual(boundInvocation(a.turn).requested, modelIdentity(before.route));
      assert.deepEqual(boundInvocation(b.turn).requested, modelIdentity(after.route));
    });
  }
});

void test('R49-03 store loads the original Owner question across two clarification answers', async t => {
  const { load, visited, objective, question } = continuationFixture(t);
  const loaded = await load();
  assert.ok(loaded?.kind === 'ready');
  assert.deepEqual(loaded.ownerTask, { objective, question });
  assert.deepEqual(visited, [5, 2]);
  assert.ok(buildReasoningPrompt('investigator', loaded.ownerTask, [], null, null)?.includes(JSON.stringify({ objective, question })));
});

void test('R49-02 historical retry marker still requires terminal readback or an unstarted attempt', async t => {
  const { load, retry, encryption } = continuationFixture(t);
  retry.offered = true;
  const receipt = { raw: { source: 'unavailable', reason: 'not_reported' }, served: null, providerRequestId: null,
    failure: { class: 'auth', exitCode: 1, stderrTail: 'authentication rejected' } };
  const bytes = Buffer.from(JSON.stringify({ receipt, succeeded: false, observationDigest: hash }));
  t.mock.method(encryption, 'open', () => Promise.resolve(bytes));
  retry.body = { keyId: 'key', digest: sha256(bytes), ciphertext: 'QQ==' };
  assert.deepEqual(await load(), { kind: 'reconciliation_required', attempt: 'attempt-1', provider: 'codex' });
  retry.body = undefined;
  assert.deepEqual(await load(), { kind: 'reconciliation_required', attempt: 'attempt-1', provider: 'codex' });
  retry.started = false;
  const replacement = await load();
  assert.ok(replacement?.kind === 'ready');
  assert.equal(replacement.turn.invocation.invocationId, 'next');
});

void test('R49-08 resumed and answered prompts retain the originating Owner wording', async t => {
  for (const stage of ['resume', 'answer'] as const) {
    const { load, question } = continuationFixture(t, stage);
    const loaded = await load();
    assert.ok(loaded && 'ownerTask' in loaded);
    const prompt = buildReasoningPrompt('investigator', loaded.ownerTask, [], null, null);
    assert.ok(prompt);
    assert.deepEqual(z.object({ ownerTask: z.object({ question: z.string() }) }).parse(JSON.parse(prompt)).ownerTask, { question });
  }
});
