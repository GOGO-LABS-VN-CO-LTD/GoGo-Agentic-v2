import assert from 'node:assert/strict';
import { test } from 'node:test';
import { providerVerifiedModel } from '../../src/contracts/cli.ts';
import type { UsageInvocation } from '../../src/contracts/usage.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { settlement } from '../../src/reasoning/receipt.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { gogo } from '../contracts/fixtures.ts';

const { provider, model, family } = ROUTES.investigator;
const requested = { provider, model, family };
const body = { id: 'provider-event', model, choices: [{ message: { content: '{"kind":"proposal"}' } }],
  usage: { prompt_tokens: 3, completion_tokens: 2, cost: 0.00001 } };
const invocation: UsageInvocation = {
  version: 1, invocationId: 'api-invocation', scope: gogo, costCenterId: 'gogo', brainId: null,
  issueId: '10', agentRole: 'investigator', phase: 'plan', traceId: 'test', correlationId: 'test',
  work: { kind: 'planning', planningWorkId: 'api-invocation', goalId: 'goal' },
  requested, route: 'api', billingAccountId: 'test', reservedAt: '2026-01-02T00:00:00Z',
};

void test('OpenRouter pins the route and records the echoed identity, usage and billed cost', async () => {
  const signal = new AbortController().signal;
  const turn = openRouterTurn('stub-key', (url, init) => {
    assert.equal(url, 'https://openrouter.ai/api/v1/chat/completions');
    assert.equal(init?.signal, signal);
    assert.equal(init?.redirect, 'error');
    assert.ok(typeof init?.body === 'string');
    const request: unknown = JSON.parse(init.body);
    assert.partialDeepStrictEqual(request, { model, provider: { only: ['openai'], allow_fallbacks: false,
      require_parameters: true, max_price: { prompt: 5, completion: 30, request: 0, image: 0 } } });
    return Promise.resolve(Response.json(body));
  });
  const result = await turn('investigator', 'bounded prompt', signal);
  assert.deepEqual(result.proposal, { kind: 'proposal' });
  assert.deepEqual(providerVerifiedModel(result.receipt), requested);
  const row = settlement(invocation, result.receipt, true, result.billedUsd);
  assert.deepEqual(providerVerifiedModel(row), requested);
  assert.equal(row.providerRequestId, body.id);
  assert.deepEqual(row.units.inputTokens, { status: 'reported', value: 3 });
  assert.equal(row.cost.kind, 'provider_billed');
  assert.equal(row.cost.amount, '0.00001');
  assert.equal(providerVerifiedModel({ ...result.receipt, providerRequestId: null }), null);
  assert.equal(providerVerifiedModel({ ...result.receipt, providerRequestId: 'other-event' }), null);
  assert.equal(providerVerifiedModel({ ...row, providerRequestId: null }), null);
  assert.equal(providerVerifiedModel({ ...row, providerRequestId: 'other-event' }), null);
});

for (const [name, response] of [
  ['alias echo', () => Response.json({ ...body, model: model + ':alias' })],
  ['different echo', () => Response.json({ ...body, model: ROUTES.synthesis.model })],
  ['missing model', () => Response.json({ ...body, model: undefined })],
  ['null model', () => Response.json({ ...body, model: null })],
  ['missing id', () => Response.json({ ...body, id: undefined })],
  ['non-2xx', () => Response.json(body, { status: 429 })],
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
    assert.equal(providerVerifiedModel(row), null);
    if (result.receipt.raw.source === 'provider') {
      assert.equal(row.cost.kind, 'provider_billed');
      assert.equal(row.outcome, 'failed');
    } else assert.equal(row.outcome, 'lost_response');
  });
}

void test('OpenRouter retains the bill and rejects output when billed cost exceeds reserve', async () => {
  const turn = openRouterTurn('stub-key', () => Promise.resolve(Response.json({ ...body,
    usage: { ...body.usage, prompt_tokens: 'malformed', cost: 1.251 },
  })));
  const result = await turn('investigator', 'bounded prompt', new AbortController().signal);
  assert.equal(result.overReserve, true);
  assert.equal(result.proposal, undefined);
  const row = settlement(invocation, result.receipt, true, result.billedUsd);
  assert.equal(row.outcome, 'failed');
  assert.equal(row.cost.kind, 'provider_billed');
  assert.equal(row.cost.amount, '1.251');
  assert.equal(providerVerifiedModel(row), null);
});
