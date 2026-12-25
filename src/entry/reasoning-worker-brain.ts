import { createPrivateKey, X509Certificate } from 'node:crypto';
import { isAbsolute } from 'node:path';
import type { BrainBrokerClientPin } from '../brain/broker-ipc-client.ts';
import { pinnedCa } from '../brain/broker-ipc-wire.ts';
import type { BrainIngressClientPin } from '../brain/ingress-ipc-client.ts';
import { readBrainInventoryPin } from '../persistence/brain-inventory-pin.ts';

// #576: the G8 inputs of the production reasoning worker. The trusted Node preload supplies them with the rest of the
// deployment; nothing here comes from argv or an environment value.
export type ReasoningWorkerBrainRoutes = Readonly<{
  // Route probe pins, validated field by field by the route factory the entry builds.
  pins: readonly Readonly<Record<string, unknown>>[];
  imageDigest: string;
  audience: string;
}>;

export type ReasoningWorkerBrain = Readonly<{
  broker?: BrainBrokerClientPin | null;
  ingress?: BrainIngressClientPin | null;
  routes?: ReasoningWorkerBrainRoutes;
  // Same contract as Recovery's option: only a test deployment names a pin path. Production reads the root-owned
  // /etc/gogo/brain/inventory-pin.json with its ownership and mode checks.
  testInventoryPinPath?: string;
}>;

const clientUsage = '1.3.6.1.5.5.7.3.2';
const uriPattern = /^[a-zA-Z][a-zA-Z0-9+.-]*:[a-zA-Z0-9:/@._%+~-]+$/;

function record(value: unknown): Readonly<Record<string, unknown>> | undefined {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

// A refusal names the missing input only. It never carries a cause, so no key, certificate or path reaches a log.
function refuse(reason: string): never {
  throw new Error(reason);
}

function attempt<T>(reason: string, body: () => T): T {
  try {
    return body();
  } catch {
    return refuse(reason);
  }
}

// The client pins must already prove what the TLS handshake will rely on: one pinned CA, a client certificate issued by
// it for client authentication with exactly one URI identity, the matching private key, a peer URI and a socket path.
// `createBrainBrokerClient(null)` and an empty pin still construct a callable client, so construction proves nothing.
function clientPin(value: unknown, label: 'broker' | 'ingress', uriField: 'brokerUri' | 'ingressUri', now: number) {
  const pin = record(value);
  if (!pin) return refuse(label === 'broker' ? 'brain_credential_binding_required' : 'brain_ingress_binding_required');
  const ca = attempt(`brain_${label}_ca_invalid`, () => {
    if (!Buffer.isBuffer(pin.ca) || typeof pin.caFingerprint !== 'string') throw new Error();
    return new X509Certificate(pinnedCa({ ca: pin.ca, caFingerprint: pin.caFingerprint }));
  });
  const uri = pin[uriField];
  if (typeof uri !== 'string' || !uriPattern.test(uri)) refuse(`brain_${label}_uri_required`);
  const path = pin.path;
  if (label === 'broker' ? typeof path !== 'string' : path !== undefined && typeof path !== 'string') refuse(`brain_${label}_socket_invalid`);
  if (typeof path === 'string' && (!isAbsolute(path) || path.includes('\0'))) refuse(`brain_${label}_socket_invalid`);
  const valid = attempt(`brain_${label}_client_identity_invalid`, () => {
    if (!Buffer.isBuffer(pin.cert) || !Buffer.isBuffer(pin.key)) return false;
    const cert = new X509Certificate(pin.cert);
    const key = createPrivateKey(pin.key);
    const identities = (cert.subjectAltName?.match(/(?:[^",]|"(?:[^"\\]|\\.)*")+/g) ?? [])
      .map(name => name.trimStart()).filter(name => name.startsWith('URI:'));
    return !cert.ca && cert.checkIssued(ca) && cert.verify(ca.publicKey) && cert.checkPrivateKey(key)
      && (cert.keyUsage ?? []).includes(clientUsage) && identities.length === 1 && uriPattern.test(identities[0]!.slice(4))
      && Date.parse(cert.validFrom) <= now && now < Date.parse(cert.validTo);
  });
  if (!valid) refuse(`brain_${label}_client_identity_invalid`);
}

function routePins(value: unknown): ReasoningWorkerBrainRoutes {
  const routes = record(value);
  const pins = Array.isArray(routes?.pins) ? routes.pins.map(record) : [];
  const { imageDigest, audience } = routes ?? {};
  if (typeof imageDigest !== 'string' || typeof audience !== 'string' || !pins.length || pins.some(pin => !pin)
      || !pins.some(pin => pin?.imageDigest === imageDigest && pin.audience === audience)) {
    return refuse('brain_route_pin_required');
  }
  return { pins: pins as Readonly<Record<string, unknown>>[], imageDigest, audience };
}

// Startup check of the G8 binding, before any database pool or Temporal poll. Each refusal is one specific reason.
export async function verifiedBrainConfig(value: unknown, environmentId: string, now: () => number = Date.now) {
  const brain = record(value);
  if (!brain) return refuse('reasoning_worker_brain_config_required');
  clientPin(brain.broker, 'broker', 'brokerUri', now());
  clientPin(brain.ingress, 'ingress', 'ingressUri', now());
  const routes = routePins(brain.routes);
  const testPath = brain.testInventoryPinPath;
  if (testPath !== undefined && typeof testPath !== 'string') refuse('brain_inventory_pin_unavailable');
  let pin: Awaited<ReturnType<typeof readBrainInventoryPin>>;
  try {
    pin = await readBrainInventoryPin(testPath);
  } catch {
    return refuse('brain_inventory_pin_unavailable');
  }
  if (pin.environmentId !== environmentId) refuse('brain_inventory_environment_mismatch');
  return {
    broker: brain.broker as BrainBrokerClientPin, ingress: brain.ingress as BrainIngressClientPin, routes,
    inventoryDigest: pin.inventoryDigest,
  };
}
