import assert from 'node:assert/strict';
import { test } from 'node:test';
import { judgeTransportDigest } from '../../src/reasoning/benchmark-judge.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { openRouterRequestBody } from '../../src/reasoning/openrouter-request.ts';
import { Role, ROUTES } from '../../src/reasoning/routes.ts';
import type { OpenRouterRoute } from '../../src/reasoning/routes.ts';
import snapshot from '../fixtures/openrouter-supported-parameters.json' with { type: 'json' };

type Price = ReturnType<typeof openRouterRequestBody>['provider']['max_price'];
const models: Readonly<Record<string, { supportedParameters: readonly string[]; price: Price }>> = snapshot.models;
// These OpenRouter envelope fields are outside the model's supported_parameters list.
const envelopeFields = new Set(['model', 'messages', 'stream', 'provider', 'usage']);

function assertSupported(model: string, request: ReturnType<typeof openRouterRequestBody>) {
  const listed = models[model];
  assert.ok(listed, `Missing OpenRouter capability snapshot entry for ${model}`);
  for (const parameter of Object.keys(request)) {
    if (!envelopeFields.has(parameter)) {
      assert.ok(listed.supportedParameters.includes(parameter), `${model} does not support ${parameter} (snapshot ${snapshot.retrievedAt})`);
    }
  }
  for (const unit of ['prompt', 'completion', 'request', 'image'] as const) {
    const cap = request.provider.max_price[unit];
    assert.ok(listed.price[unit] <= cap,
      `${model} listed ${unit} price ${listed.price[unit]} exceeds cap ${cap} (snapshot ${snapshot.retrievedAt})`);
  }
}

const fixtureOptions = {
  messages: [{ role: 'user', content: 'fixture prompt' }], provider: 'fixture',
  maxTokens: 32, maxPrice: ROUTES.investigator.maxPrice,
} as const;

for (const role of Role.options) {
  const route = ROUTES[role];
  if (route.provider !== 'openrouter') continue;
  void test(`OpenRouter ${role} fits the pinned parameters and pricing for ${route.model}`, async () => {
    assert.ok(role === 'investigator' || role === 'synthesis', `Missing API transport coverage for ${role}`);
    let request: ReturnType<typeof openRouterRequestBody> | undefined;
    const turn = openRouterTurn('fixture-key', (_url, init) => {
      assert.ok(typeof init?.body === 'string');
      request = JSON.parse(init.body) as ReturnType<typeof openRouterRequestBody>;
      return Promise.resolve(new Response(null, { status: 400 }));
    });
    await turn(role, 'fixture prompt', new AbortController().signal);
    assert.ok(request);
    assert.partialDeepStrictEqual(request, { model: route.model, max_tokens: 4_096,
      response_format: { type: 'json_object' }, usage: { include: true },
      provider: { require_parameters: true } });
    assertSupported(route.model, request);
    assert.deepEqual(request.provider.max_price, route.maxPrice);
  });
}

void test('OpenRouter sends explicitly declared temperature, including zero', () => {
  const route: Pick<OpenRouterRoute, 'model' | 'sampling'> = {
    model: 'fixture/temperature-supported', sampling: { temperature: 0 },
  };
  const request: unknown = JSON.parse(JSON.stringify(openRouterRequestBody(route, fixtureOptions)));
  assert.partialDeepStrictEqual(request, { model: route.model, temperature: 0, provider: { require_parameters: true } });
});

void test('The offline capability check rejects temperature on an unsupported model', () => {
  const route: OpenRouterRoute = { ...ROUTES.investigator, sampling: { temperature: 0.2 } };
  const request = openRouterRequestBody(route, fixtureOptions);
  assert.throws(() => assertSupported(route.model, request), /does not support temperature/);
});

void test('The benchmark judge transport digest binds the declared sampling', () => {
  const pin = { provider: 'fixture', certifiedContextTokens: 2048, pricingReceipt: 'a'.repeat(64) };
  const sampled = { ...pin, sampling: { temperature: 0 } };
  assert.notEqual(judgeTransportDigest(pin), judgeTransportDigest(sampled));
  assert.notEqual(judgeTransportDigest(sampled), judgeTransportDigest({ ...pin, sampling: { temperature: 0.2 } }));
});
