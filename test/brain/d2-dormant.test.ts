import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createBrainCredentialProvider } from '../../src/brain/issuance.ts';
import { createCogneeBrainRoutes } from '../../src/brain/adapters/cognee.ts';

void test('D2 production route without injected ingress never resolves a call or reaches transport', () => {
  assert.throws(() => createCogneeBrainRoutes({
    pins: [], imageDigest: '0'.repeat(64), audience: 'brain',
  }), /brain_ingress_unavailable/);
});

void test('D2 production credential provider without injected broker fails at construction', () => {
  assert.throws(() => createBrainCredentialProvider(), /brain_credential_broker_unavailable/);
});
