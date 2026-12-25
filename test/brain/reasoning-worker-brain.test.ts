import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { verifiedBrainConfig } from '../../src/entry/reasoning-worker-brain.ts';
import { audience, imageDigest, readBrainMaterial, routePin, writeBrainMaterial } from './reasoning-worker-brain-fixture.ts';

const environmentId = 'dev-fixture';

async function material(t: TestContext) {
  const directory = await mkdtemp(join(tmpdir(), 'v2-worker-brain-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  writeBrainMaterial(directory, environmentId, { negatives: true });
  return directory;
}

void test('#576 a complete G8 configuration yields the pinned inventory digest, both client pins and the route pins', async t => {
  const directory = await material(t);
  const brain = readBrainMaterial(directory);
  const verified = await verifiedBrainConfig(brain, environmentId);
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
    ['inventory pin missing', { ...valid(), testInventoryPinPath: join(directory, 'missing.json') }, 'brain_inventory_pin_unavailable'],
    ['inventory pin not JSON', { ...valid(), testInventoryPinPath: join(directory, 'ca.crt') }, 'brain_inventory_pin_unavailable'],
  ];
  for (const [name, brain, reason] of cases) {
    await assert.rejects(verifiedBrainConfig(brain, environmentId), { message: reason }, name);
  }
  await assert.rejects(verifiedBrainConfig(valid(), 'other-environment'), { message: 'brain_inventory_environment_mismatch' });
});

void test('#576 refusals never carry key material, a password or a JWT', async t => {
  const directory = await material(t);
  const brain = readBrainMaterial(directory);
  const key = brain.broker?.key.toString('utf8') ?? '';
  const error = await verifiedBrainConfig({ ...brain, broker: { ...brain.broker, key: Buffer.from(key.replace('A', 'B')) } }, environmentId)
    .then(() => undefined, (failure: unknown) => failure);
  assert.ok(error instanceof Error);
  assert.equal(error.message, 'brain_broker_client_identity_invalid');
  assert.equal(error.cause, undefined);
  assert.doesNotMatch(String(error.stack), /PRIVATE KEY|BEGIN/);
});
