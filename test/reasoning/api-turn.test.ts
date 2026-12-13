import assert from 'node:assert/strict';
import { test } from 'node:test';
import { CliReceipt, providerVerifiedModel } from '../../src/contracts/cli.ts';
import type { UsageInvocation } from '../../src/contracts/usage.ts';
import { apiReserveMicros } from '../../src/persistence/benchmark.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { hasTerminalReceipt, settlement } from '../../src/reasoning/receipt.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { gogo } from '../contracts/fixtures.ts';

const { provider, model, family } = ROUTES.investigator;
const requested = { provider, model, family };
const tokens = { prompt_tokens: 3, completion_tokens: 2 };
const body = { id: 'provider-event', model, choices: [{ message: { content: '{"kind":"proposal"}' } }],
  usage: { ...tokens, cost: 0.00001 } };
const invocation: UsageInvocation = {
  version: 1, invocationId: 'api-invocation', scope: gogo, costCenterId: 'gogo', brainId: null,
  issueId: '10', agentRole: 'investigator', phase: 'plan', traceId: 'test', correlationId: 'test',
  work: { kind: 'planning', planningWorkId: 'api-invocation', goalId: 'goal' },
  requested, route: 'api', billingAccountId: 'test', reservedAt: '2026-01-02T00:00:00Z',
};

void test('OpenRouter pins the route and records the echoed identity, usage and billed cost', async () => {
  const signal = new AbortController().signal;
  let request: { usage?: { include?: boolean } } | undefined;
  const turn = openRouterTurn('stub-key', (url, init) => {
    assert.equal(url, 'https://openrouter.ai/api/v1/chat/completions');
    assert.equal(init?.signal, signal);
    assert.equal(init?.redirect, 'error');
    assert.ok(typeof init?.body === 'string');
    request = JSON.parse(init.body) as { usage?: { include?: boolean } };
    const usage = { ...tokens, ...(request.usage?.include === true && { cost: 0.28 }) };
    return Promise.resolve(Response.json({ ...body, usage }, { status: 200 }));
  });
  const result = await turn('investigator', 'bounded prompt', signal);
  assert.ok(request);
  assert.equal(Object.hasOwn(request, 'temperature'), false, 'OpenRouter request must omit temperature');
  assert.partialDeepStrictEqual(request, { model, usage: { include: true },
    provider: { only: ['openai'], allow_fallbacks: false,
      require_parameters: true, max_price: { prompt: 5, completion: 30, request: 0, image: 0 } } });
  assert.equal(result.billedUsd, 0.28);
  assert.deepEqual(result.proposal, { kind: 'proposal' });
  assert.deepEqual(providerVerifiedModel(result.receipt), requested);
  const row = settlement(invocation, result.receipt, true, result.billedUsd);
  assert.deepEqual(providerVerifiedModel(row), requested);
  assert.equal(row.providerRequestId, body.id);
  assert.deepEqual(row.units.inputTokens, { status: 'reported', value: 3 });
  assert.equal(row.cost.kind, 'provider_billed');
  assert.equal(row.cost.amount, '0.28');
  assert.equal(providerVerifiedModel({ ...result.receipt, providerRequestId: null }), null);
  assert.equal(providerVerifiedModel({ ...result.receipt, providerRequestId: 'other-event' }), null);
  assert.equal(providerVerifiedModel({ ...row, providerRequestId: null }), null);
  assert.equal(providerVerifiedModel({ ...row, providerRequestId: 'other-event' }), null);
});

void test('#459 OpenRouter uses the bound price policy for the request and reserve', async () => {
  const selected = { provider, model: ROUTES.synthesis.model, family, upstream: 'openai' as const,
    maxPrice: { prompt: 8, completion: 40, request: 0.05, image: 0 } };
  const turn = openRouterTurn('stub-key', (_url, init) => {
    assert.ok(typeof init?.body === 'string');
    assert.partialDeepStrictEqual(JSON.parse(init.body), { model: selected.model,
      provider: { max_price: selected.maxPrice, only: ['openai'], allow_fallbacks: false } });
    return Promise.resolve(Response.json({ ...body, model: selected.model, usage: { ...tokens, cost: 0.46 } }));
  });
  assert.equal(apiReserveMicros({ ...invocation, requested: { provider, model: selected.model, family } }, selected), 475984);
  const result = await turn('investigator', 'bound prompt', new AbortController().signal, selected);
  assert.deepEqual(result.proposal, { kind: 'proposal' });
  assert.equal(result.receipt.served?.model, selected.model);
});

for (const [name, usage] of [['cost', tokens], ['usage', undefined]] as const) {
  void test('OpenRouter retains a terminal receipt when the provider omits ' + name, async () => {
    const turn = openRouterTurn('stub-key', () => Promise.resolve(Response.json({ ...body, usage })));
    const result = await turn('investigator', 'bounded prompt', new AbortController().signal);
    assert.equal(result.billedUsd, undefined);
    assert.equal(hasTerminalReceipt(result.receipt), true);
    const row = settlement(invocation, result.receipt, true, result.billedUsd);
    assert.equal(row.outcome, 'succeeded');
    assert.deepEqual(row.cost, { kind: 'unknown', reason: 'not_reported' });
  });
}

for (const [name, stage, response] of [
  ['alias echo', 'model_mismatch', () => Response.json({ ...body, model: model + ':alias' })],
  ['different echo', 'model_mismatch', () => Response.json({ ...body, model: ROUTES.synthesis.model })],
  ['missing model', 'model_mismatch', () => Response.json({ ...body, model: undefined })],
  ['null model', 'model_mismatch', () => Response.json({ ...body, model: null })],
  ['missing id', 'identity', () => Response.json({ ...body, id: undefined })],
  ['non-2xx', 'http_status', () => new Response('private response body', { status: 429 })],
  ['invalid JSON', 'parse', () => new Response('private response body')],
  ['invalid envelope', 'parse', () => Response.json(null)],
  ['failed stream', 'read', () => new Response(new ReadableStream({
    start(controller) { controller.error(new Error('stub-key bounded prompt private response body')); },
  }))],
] as const) {
  void test('OpenRouter rejects ' + name, async () => {
    let calls = 0;
    const turn = openRouterTurn('stub-key', () => {
      calls++;
      return Promise.resolve(response());
    });
    const result = await turn('investigator', 'bounded prompt', new AbortController().signal);
    assert.equal(calls, 1);
    assert.equal(result.receipt.served, null);
    assert.equal(result.receipt.servedSource, null);
    assert.equal(result.proposal, undefined);
    assert.equal(providerVerifiedModel(result.receipt), null);
    const row = settlement(invocation, result.receipt, false, result.billedUsd);
    const identity = stage === 'model_mismatch' || stage === 'identity';
    assert.deepEqual(CliReceipt.parse(result.receipt).failure, {
      class: identity ? 'identity_unverified' : 'cli_error',
      exitCode: stage === 'model_mismatch' ? 0 : null,
      stderrTail: '',
      openRouter: { httpStatus: stage === 'http_status' ? 429 : 200, stage },
    });
    assert.deepEqual(row.failure, result.receipt.failure);
    assert.equal(providerVerifiedModel(row), null);
    if (result.receipt.raw.source === 'provider') {
      assert.equal(row.cost.kind, 'provider_billed');
      assert.equal(row.outcome, 'failed');
    } else assert.equal(row.outcome, 'lost_response');
  });
}

void test('OpenRouter records a read failure without an HTTP status when fetch rejects', async () => {
  const turn = openRouterTurn('stub-key', () => Promise.reject(new Error('stub-key bounded prompt')));
  const result = await turn('investigator', 'bounded prompt', new AbortController().signal);
  assert.equal(hasTerminalReceipt(result.receipt), false);
  assert.deepEqual(result.receipt.failure, {
    class: 'cli_error', exitCode: null, stderrTail: '', openRouter: { httpStatus: null, stage: 'read' },
  });
});

void test('OpenRouter preserves billed cost and terminal usage when proposal JSON is malformed', async () => {
  const turn = openRouterTurn('stub-key', () => Promise.resolve(Response.json({
    ...body, choices: [{ message: { content: 'private response body' } }],
  })));
  const result = await turn('investigator', 'bounded prompt', new AbortController().signal);
  assert.equal(result.proposal, undefined);
  assert.equal(result.billedUsd, body.usage.cost);
  assert.equal(hasTerminalReceipt(result.receipt), true);
  assert.deepEqual(result.receipt.failure, {
    class: 'cli_error', exitCode: 0, stderrTail: '', openRouter: { httpStatus: 200, stage: 'parse' },
  });
});

void test('OpenRouter retains the bill and rejects output when billed cost exceeds reserve', async () => {
  const billedUsd = 0.35;
  const turn = openRouterTurn('stub-key', () => Promise.resolve(Response.json({ ...body,
    usage: { ...body.usage, prompt_tokens: 'malformed', cost: billedUsd },
  })));
  const result = await turn('investigator', 'bounded prompt', new AbortController().signal);
  assert.equal(result.overReserve, true);
  assert.equal(result.proposal, undefined);
  const row = settlement(invocation, result.receipt, true, result.billedUsd);
  assert.deepEqual(row.failure?.openRouter, { httpStatus: 200, stage: 'over_reserve' });
  assert.equal(row.outcome, 'failed');
  assert.equal(row.cost.kind, 'provider_billed');
  assert.equal(row.cost.amount, '0.35');
  assert.equal(providerVerifiedModel(row), null);
});

void test('OpenRouter synthesis uses its own billing reserve', async () => {
  const { provider, model, family } = ROUTES.synthesis;
  assert.equal(apiReserveMicros(invocation), 286_720);
  assert.equal(apiReserveMicros({ ...invocation, agentRole: 'synthesis', requested: { provider, model, family } }), 425_984);
  const turn = openRouterTurn('stub-key', () => Promise.resolve(Response.json({
    ...body, model, usage: { ...body.usage, cost: 0.35 },
  })));
  const result = await turn('synthesis', 'bounded prompt', new AbortController().signal);
  assert.equal(result.billedUsd, 0.35);
  assert.deepEqual(result.proposal, { kind: 'proposal' });
  assert.deepEqual(providerVerifiedModel(result.receipt), { provider, model, family });
});
