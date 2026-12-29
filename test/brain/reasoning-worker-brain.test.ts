import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { requireCurrentInventoryPin, verifiedBrainConfig } from '../../src/entry/reasoning-worker-brain.ts';
import { readBrainInventoryPin } from '../../src/persistence/brain-inventory-pin.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { audience, imageDigest, inventoryPinPath, readBrainMaterial, routePin, writeBrainMaterial } from './reasoning-worker-brain-fixture.ts';

const environmentId = 'dev-fixture';

async function material(t: TestContext) {
  const directory = await mkdtemp(join(tmpdir(), 'v2-worker-brain-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  writeBrainMaterial(directory, environmentId, { negatives: true });
  return directory;
}

// A direct caller may read a test pin. The production entry passes no options, so it always reads the root-owned pin.
const testPin = (directory: string) => ({ readPin: () => readBrainInventoryPin(inventoryPinPath(directory)) });

void test('#576 a complete G8 configuration yields the pinned inventory digest, both client pins and the route pins', async t => {
  const directory = await material(t);
  const brain = readBrainMaterial(directory);
  const verified = await verifiedBrainConfig(brain, environmentId, testPin(directory));
  assert.equal(verified.inventoryDigest, sha256('worker-entry-inventory'));
  assert.equal(verified.broker, brain.broker);
  assert.equal(verified.ingress, brain.ingress);
  assert.deepEqual(verified.routes, { pins: brain.routes?.pins, imageDigest, audience });
});

void test('#576 the worker refuses each missing or unusable G8 input with its own reason', async t => {
  const directory = await material(t);
  const valid = () => readBrainMaterial(directory);
  const foreign = readBrainMaterial(directory, 'foreign-worker').broker;
  const serverOnly = readBrainMaterial(directory, 'server-only').broker;
  const twoUris = readBrainMaterial(directory, 'two-uris').broker;
  const otherWorker = readBrainMaterial(directory, 'other-worker').broker;
  const otherCa = readFileSync(join(directory, 'other-ca.crt'));
  const cases: [string, unknown, string][] = [
    ['no Brain config', undefined, 'reasoning_worker_brain_config_required'],
    ['not an object', 'brain', 'reasoning_worker_brain_config_required'],
    ['no broker pin', { ...valid(), broker: undefined }, 'brain_credential_binding_required'],
    ['null broker pin', { ...valid(), broker: null }, 'brain_credential_binding_required'],
    ['no ingress pin', { ...valid(), ingress: undefined }, 'brain_ingress_binding_required'],
    ['no routes', { ...valid(), routes: undefined }, 'brain_route_pin_required'],
    ['no route pins', { ...valid(), routes: { pins: [], imageDigest, audience } }, 'brain_route_pin_required'],
    ['no pin for the image', { ...valid(), routes: { pins: [routePin({ imageDigest: sha256('other') })], imageDigest, audience } },
      'brain_route_pin_required'],
    ['no pin for the audience', { ...valid(), routes: { pins: [routePin({ audience: 'other' })], imageDigest, audience } },
      'brain_route_pin_required'],
    ['broker CA fingerprint mismatch', { ...valid(), broker: { ...valid().broker, caFingerprint: sha256('x') } }, 'brain_broker_ca_invalid'],
    ['broker CA not a CA', { ...valid(), broker: { ...valid().broker, ca: valid().broker?.cert } }, 'brain_broker_ca_invalid'],
    ['broker URI missing', { ...valid(), broker: { ...valid().broker, brokerUri: '' } }, 'brain_broker_uri_required'],
    ['broker socket relative', { ...valid(), broker: { ...valid().broker, path: 'broker.sock' } }, 'brain_broker_socket_invalid'],
    ['broker client from another CA', { ...valid(), broker: { ...valid().broker, cert: foreign?.cert, key: foreign?.key } },
      'brain_broker_client_identity_invalid'],
    ['broker client without client usage', { ...valid(), broker: { ...valid().broker, cert: serverOnly?.cert, key: serverOnly?.key } },
      'brain_broker_client_identity_invalid'],
    ['broker client with two URIs', { ...valid(), broker: { ...valid().broker, cert: twoUris?.cert, key: twoUris?.key } },
      'brain_broker_client_identity_invalid'],
    ['broker key of another certificate', { ...valid(), broker: { ...valid().broker, key: foreign?.key } },
      'brain_broker_client_identity_invalid'],
    ['broker certificate unparsable', { ...valid(), broker: { ...valid().broker, cert: Buffer.from('x') } },
      'brain_broker_client_identity_invalid'],
    ['ingress CA from another root', { ...valid(), ingress: { ...valid().ingress, ca: otherCa } }, 'brain_ingress_ca_invalid'],
    ['ingress URI missing', { ...valid(), ingress: { ...valid().ingress, ingressUri: undefined } }, 'brain_ingress_uri_required'],
    ['ingress socket with NUL', { ...valid(), ingress: { ...valid().ingress, path: '/run/x\0y' } }, 'brain_ingress_socket_invalid'],
    ['ingress client from another CA', { ...valid(), ingress: { ...valid().ingress, cert: foreign?.cert, key: foreign?.key } },
      'brain_ingress_client_identity_invalid'],
    ['broker client of another workload under the same CA', { ...valid(), broker: { ...valid().broker,
      cert: otherWorker?.cert, key: otherWorker?.key } }, 'brain_broker_client_identity_invalid'],
    ['ingress expected client URI differs', { ...valid(), ingress: { ...valid().ingress, clientUri: 'urn:gogo:other-worker' } },
      'brain_ingress_client_identity_invalid'],
    ['broker expected client URI missing', { ...valid(), broker: { ...valid().broker, clientUri: undefined } },
      'brain_broker_client_uri_required'],
    ['expired route pin', { ...valid(), routes: { pins: [routePin({ expiresAt: Date.now() - 1_000 })], imageDigest, audience } },
      'brain_route_pin_unusable'],
    ['duplicate dispatch key', { ...valid(), routes: { pins: [routePin({ expiresAt: Date.now() - 1_000 }), routePin()],
      imageDigest, audience } }, 'brain_route_pin_unusable'],
    ['route pin with empty query', { ...valid(), routes: { pins: [routePin({ endpoint: 'https://brain.example.test/?' })],
      imageDigest, audience } }, 'brain_route_pin_unusable'],
    ['route pin with empty fragment', { ...valid(), routes: { pins: [routePin({ endpoint: 'https://brain.example.test/#' })],
      imageDigest, audience } }, 'brain_route_pin_unusable'],
    ['plain HTTP route pin', { ...valid(), routes: { pins: [routePin({ endpoint: 'http://brain.example.test/' })], imageDigest, audience } },
      'brain_route_pin_unusable'],
    ['route pin endpoint with a path', { ...valid(), routes: { pins: [routePin({ endpoint: 'https://brain.example.test/api/' })],
      imageDigest, audience } }, 'brain_route_pin_unusable'],
  ];
  for (const [name, brain, reason] of cases) {
    await assert.rejects(verifiedBrainConfig(brain, environmentId, testPin(directory)), { message: reason }, name);
  }
  // One usable pin among unusable ones is enough; dispatch still rechecks expiry per call.
  const pins = [routePin({ generation: 2, expiresAt: Date.now() - 1_000 }), routePin({ endpoint: 'https://brain.example.test' })];
  await verifiedBrainConfig({ ...valid(), routes: { pins, imageDigest, audience } }, environmentId, testPin(directory));
  await assert.rejects(verifiedBrainConfig(valid(), 'other-environment', testPin(directory)),
    { message: 'brain_inventory_environment_mismatch' });
  for (const [name, path] of [['missing', join(directory, 'missing.json')], ['not JSON', join(directory, 'ca.crt')]]) {
    await assert.rejects(verifiedBrainConfig(valid(), environmentId, { readPin: () => readBrainInventoryPin(path) }),
      { message: 'brain_inventory_pin_unavailable' }, name);
  }
});

void test('#576 F-03 a CA past its validity is refused even while the leaf is still valid', async t => {
  const directory = await material(t);
  const brain = readBrainMaterial(directory, 'long-worker', 'short-ca');
  const caEnd = Date.parse(new X509Certificate(readFileSync(join(directory, 'short-ca.crt'))).validTo);
  const leaf = new X509Certificate(readFileSync(join(directory, 'long-worker.crt')));
  const after = caEnd + 3_600_000;
  assert.ok(Date.parse(leaf.validTo) > after);
  await verifiedBrainConfig(brain, environmentId, testPin(directory));
  await assert.rejects(verifiedBrainConfig(brain, environmentId, { ...testPin(directory), now: () => after }),
    { message: 'brain_broker_ca_invalid' });
});

void test('#576 F-02 the deployment cannot point the worker at a test inventory pin', async t => {
  const directory = await material(t);
  // Load a fresh copy so only its default inventory reader is replaced.
  const worker = new URL('../../src/entry/reasoning-worker-brain.ts?default-reader', import.meta.url);
  const reader = 'data:text/javascript,' + encodeURIComponent(`
    export const calls = [];
    export function readBrainInventoryPin(...args) {
      calls.push(args);
      return { environmentId: 'dev-fixture', inventoryDigest: 'isolated-reader' };
    }`);
  const hooks = registerHooks({
    resolve(specifier, context, nextResolve) {
      if (context.parentURL === worker.href && specifier === '../persistence/brain-inventory-pin.ts') {
        return { url: reader, shortCircuit: true };
      }
      return nextResolve(specifier, context);
    },
  });
  const isolated = await import(worker.href).finally(() => hooks.deregister()) as typeof import('../../src/entry/reasoning-worker-brain.ts');
  const verified = await isolated.verifiedBrainConfig({ ...readBrainMaterial(directory), testInventoryPinPath: inventoryPinPath(directory) },
    environmentId);
  assert.equal(verified.inventoryDigest, 'isolated-reader');
  const { calls } = await import(reader) as { calls: unknown[][] };
  assert.deepEqual(calls, [[]]);
});

void test('#576 refusals never carry key material, a password or a JWT', async t => {
  const directory = await material(t);
  const brain = readBrainMaterial(directory);
  const key = brain.broker?.key.toString('utf8') ?? '';
  const error = await verifiedBrainConfig({ ...brain, broker: { ...brain.broker, key: Buffer.from(key.replace('A', 'B')) } }, environmentId,
    testPin(directory))
    .then(() => undefined, (failure: unknown) => failure);
  assert.ok(error instanceof Error);
  assert.equal(error.message, 'brain_broker_client_identity_invalid');
  assert.equal(error.cause, undefined);
  assert.doesNotMatch(String(error.stack), /PRIVATE KEY|BEGIN/);
});

// I6d slice 5 F-02: the database's answer for v2.brain_inventory_pin_current. `serving` is the current receipt's
// environment and digest (absent: no current receipt); `answer` overrides the row the function returns.
function inventoryDatabase(serving: Readonly<{ environmentId: string; digest: string }> | undefined,
  options: Readonly<{ fail?: Error; answer?: unknown }> = {}) {
  const queries: Array<{ text: string; parameters: unknown[] | undefined }> = [];
  const pool: ConnectionPool = {
    connect: () => Promise.resolve({
      release: () => undefined,
      query: (text: string, parameters?: unknown[]) => {
        queries.push({ text, parameters });
        if (options.fail) return Promise.reject(options.fail);
        const current = 'answer' in options ? options.answer
          : serving !== undefined && parameters?.[0] === serving.environmentId && parameters[1] === serving.digest;
        return Promise.resolve({ rows: [{ current }], rowCount: 1 });
      },
    }),
    end: () => Promise.resolve(),
  };
  return { pool, queries };
}

// The previous rotation's pin: the same signing key and environment, only the digest of the replaced inventory.
function rotatePin(directory: string, digest: string) {
  const file = inventoryPinPath(directory);
  const pin = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
  writeFileSync(file, JSON.stringify({ ...pin, inventory_digest: digest }));
  return pin;
}

void test('I6d F-02 a well-formed stale inventory pin is refused before any poll', async t => {
  const directory = await material(t);
  const current = sha256('rotated-inventory');
  const before = rotatePin(directory, sha256('worker-entry-inventory'));
  const verified = await verifiedBrainConfig(readBrainMaterial(directory), environmentId, testPin(directory));
  const after = JSON.parse(readFileSync(inventoryPinPath(directory), 'utf8')) as Record<string, unknown>;
  assert.deepEqual([after.key_id, after.environment_id], [before.key_id, before.environment_id], 'same key and environment');
  const { pool, queries } = inventoryDatabase({ environmentId, digest: current });
  await assert.rejects(requireCurrentInventoryPin(pool, environmentId, verified.inventoryDigest), { message: 'brain_inventory_stale' });
  assert.deepEqual(queries, [{ text: 'SELECT v2.brain_inventory_pin_current($1, $2) AS current',
    parameters: [environmentId, sha256('worker-entry-inventory')] }]);
  // No current receipt at all (no confirmed restore, or the gate is closed) is no different.
  await assert.rejects(requireCurrentInventoryPin(inventoryDatabase(undefined).pool, environmentId, verified.inventoryDigest),
    { message: 'brain_inventory_stale' });
});

void test('I6d F-02 the pin of the current inventory receipt passes, and only a literal true does', async t => {
  const directory = await material(t);
  const verified = await verifiedBrainConfig(readBrainMaterial(directory), environmentId, testPin(directory));
  const serving = { environmentId, digest: verified.inventoryDigest };
  const { pool, queries } = inventoryDatabase(serving);
  await requireCurrentInventoryPin(pool, environmentId, verified.inventoryDigest);
  assert.equal(queries.length, 1);
  // The same digest asked for another environment is not current.
  await assert.rejects(requireCurrentInventoryPin(pool, 'other-environment', verified.inventoryDigest), { message: 'brain_inventory_stale' });
  for (const answer of [null, 't', 1, 'true', undefined]) {
    await assert.rejects(requireCurrentInventoryPin(inventoryDatabase(serving, { answer }).pool, environmentId, verified.inventoryDigest),
      { message: 'brain_inventory_stale' }, String(answer));
  }
});

void test('I6d F-02 a database error stops the worker with that error, never as a passed check', async t => {
  const directory = await material(t);
  const verified = await verifiedBrainConfig(readBrainMaterial(directory), environmentId, testPin(directory));
  const failure = Object.assign(new Error('connect ECONNREFUSED 127.0.0.1:1'), { code: 'ECONNREFUSED' });
  const { pool, queries } = inventoryDatabase({ environmentId, digest: verified.inventoryDigest }, { fail: failure });
  await assert.rejects(requireCurrentInventoryPin(pool, environmentId, verified.inventoryDigest), error => error === failure);
  assert.equal(queries.length, 1);
  const refused: ConnectionPool = { connect: () => Promise.reject(failure), end: () => Promise.resolve() };
  await assert.rejects(requireCurrentInventoryPin(refused, environmentId, verified.inventoryDigest), error => error === failure);
});
