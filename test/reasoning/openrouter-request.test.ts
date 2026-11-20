import assert from 'node:assert/strict';
import { test } from 'node:test';
import { judgeTransportDigest } from '../../src/reasoning/benchmark-judge.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { openRouterRequestBody } from '../../src/reasoning/openrouter-request.ts';
import { Role, ROUTES } from '../../src/reasoning/routes.ts';
import type { OpenRouterRoute } from '../../src/reasoning/routes.ts';
import snapshot from '../fixtures/openrouter-supported-parameters.json' with { type: 'json' };

const supportedParameters: Readonly<Record<string, readonly string[]>> = snapshot.models;
// These OpenRouter envelope fields are outside the model's supported_parameters list.
const envelopeFields = new Set(['model', 'messages', 'stream', 'provider', 'usage']);

function assertSupported(model: string, request: object) {
  const supported = supportedParameters[model];
  assert.ok(supported, `Missing OpenRouter capability snapshot entry for ${model}`);
  for (const parameter of Object.keys(request)) {
    if (!envelopeFields.has(parameter)) {
      assert.ok(supported.includes(parameter), `${model} does not support ${parameter} (snapshot ${snapshot.retrievedAt})`);
    }
  }
}

const fixtureOptions = {
  messages: [{ role: 'user', content: 'fixture prompt' }], provider: 'fixture',
  maxTokens: 32, maxPrice: { prompt: 5, completion: 30, request: 0, image: 0 },
} as const;

for (const role of Role.options) {
  const route = ROUTES[role];
  if (route.provider !== 'openrouter') continue;
  void test(`OpenRouter ${role} sends only parameters supported by ${route.model}`, async () => {
    assert.ok(role === 'investigator' || role === 'synthesis', `Missing API transport coverage for ${role}`);
    let request: object | undefined;
    const turn = openRouterTurn('fixture-key', (_url, init) => {
      assert.ok(typeof init?.body === 'string');
      request = JSON.parse(init.body) as object;
      return Promise.resolve(new Response(null, { status: 400 }));
    });
    await turn(role, 'fixture prompt', new AbortController().signal);
    assert.ok(request);
    assert.partialDeepStrictEqual(request, { model: route.model, usage: { include: true },
      provider: { require_parameters: true } });
    assertSupported(route.model, request);
  });
}

void test('OpenRouter sends explicitly declared temperature, including zero', () => {
  const route: OpenRouterRoute = { model: 'fixture/temperature-supported', sampling: { temperature: 0 } };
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
