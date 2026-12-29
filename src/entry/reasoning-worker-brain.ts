import { createPrivateKey, X509Certificate } from 'node:crypto';
import { isAbsolute } from 'node:path';
import type { BrainBrokerClientPin } from '../brain/broker-ipc-client.ts';
import { pinnedCa } from '../brain/broker-ipc-wire.ts';
import type { BrainIngressClientPin } from '../brain/ingress-ipc-client.ts';
import { readBrainInventoryPin } from '../persistence/brain-inventory-pin.ts';
import { withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool } from '../persistence/postgres.ts';

// #576: the G8 inputs of the production reasoning worker. The trusted Node preload supplies them with the rest of the
// deployment; nothing here comes from argv or an environment value.
export type ReasoningWorkerBrainRoutes = Readonly<{
  // Route probe pins, validated field by field by the route factory the entry builds.
  pins: readonly Readonly<Record<string, unknown>>[];
  imageDigest: string;
  audience: string;
}>;

// `clientUri` is the worker identity this binding's roster expects; the client certificate must carry exactly it.
type ClientIdentity = Readonly<{ clientUri: string }>;

// The inventory pin is not part of the deployment: the worker reads only the root-owned
// /etc/gogo/brain/inventory-pin.json, with its ownership and mode checks (#576 F-02).
export type ReasoningWorkerBrain = Readonly<{
  broker?: (BrainBrokerClientPin & ClientIdentity) | null;
  ingress?: (BrainIngressClientPin & ClientIdentity) | null;
  routes?: ReasoningWorkerBrainRoutes;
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
    const authority = new X509Certificate(pinnedCa({ ca: pin.ca, caFingerprint: pin.caFingerprint }));
    if (!(Date.parse(authority.validFrom) <= now && now < Date.parse(authority.validTo))) throw new Error();
    return authority;
  });
  const uri = pin[uriField];
  if (typeof uri !== 'string' || !uriPattern.test(uri)) refuse(`brain_${label}_uri_required`);
  const path = pin.path;
  if (label === 'broker' ? typeof path !== 'string' : path !== undefined && typeof path !== 'string') refuse(`brain_${label}_socket_invalid`);
  if (typeof path === 'string' && (!isAbsolute(path) || path.includes('\0'))) refuse(`brain_${label}_socket_invalid`);
  const clientUri = pin.clientUri;
  if (typeof clientUri !== 'string' || !uriPattern.test(clientUri)) refuse(`brain_${label}_client_uri_required`);
  const valid = attempt(`brain_${label}_client_identity_invalid`, () => {
    if (!Buffer.isBuffer(pin.cert) || !Buffer.isBuffer(pin.key)) return false;
    const cert = new X509Certificate(pin.cert);
    const key = createPrivateKey(pin.key);
    const identities = (cert.subjectAltName?.match(/(?:[^",]|"(?:[^"\\]|\\.)*")+/g) ?? [])
      .map(name => name.trimStart()).filter(name => name.startsWith('URI:'));
    return !cert.ca && cert.checkIssued(ca) && cert.verify(ca.publicKey) && cert.checkPrivateKey(key)
      && (cert.keyUsage ?? []).includes(clientUsage) && identities.length === 1 && identities[0] === 'URI:' + clientUri
      && Date.parse(cert.validFrom) <= now && now < Date.parse(cert.validTo);
  });
  if (!valid) refuse(`brain_${label}_client_identity_invalid`);
}

// Ingress forwards only to an exact https origin (no path, credentials, query or fragment).
function httpsOrigin(value: unknown) {
  try {
    if (typeof value !== 'string') return false;
    const url = new URL(value);
    return url.protocol === 'https:' && (value === url.origin || value === url.origin + '/');
  } catch {
    return false;
  }
}

function routePins(value: unknown, now: number): ReasoningWorkerBrainRoutes {
  const routes = record(value);
  const pins = Array.isArray(routes?.pins) ? routes.pins.map(record) : [];
  const { imageDigest, audience } = routes ?? {};
  const matching = pins.filter(pin => pin?.imageDigest === imageDigest && pin?.audience === audience);
  if (typeof imageDigest !== 'string' || typeof audience !== 'string' || !pins.length || pins.some(pin => !pin) || !matching.length) {
    return refuse('brain_route_pin_required');
  }
  // imageDigest and audience are fixed by the filter above. Dispatch also matches these five fields.
  const dispatchFields = ['providerInstance', 'endpointId', 'generation', 'datasetId', 'openApiDigest'] as const;
  if (matching.some((pin, index) => matching.slice(0, index).some(other =>
    dispatchFields.every(field => pin?.[field] === other?.[field])))) {
    return refuse('brain_route_pin_unusable');
  }
  // At least one matching pin must be usable now: unexpired and reachable through ingress. The route factory still
  // rechecks expiry at every dispatch.
  if (!matching.some(pin => typeof pin?.expiresAt === 'number' && pin.expiresAt > now && httpsOrigin(pin?.endpoint))) {
    return refuse('brain_route_pin_unusable');
  }
  return { pins: pins as Readonly<Record<string, unknown>>[], imageDigest, audience };
}

type PinReader = () => ReturnType<typeof readBrainInventoryPin>;

// Every refusal of the G8 binding checks (`verifiedBrainBinding`), one specific reason each (I6d 5b-1 review F-10: the
// Telegram reasoning preload surfaces exactly these).
export const brainBindingCodes = ['reasoning_worker_brain_config_required', 'brain_credential_binding_required',
  'brain_ingress_binding_required', ...(['broker', 'ingress'] as const).flatMap(label => ['ca_invalid', 'uri_required',
    'socket_invalid', 'client_uri_required', 'client_identity_invalid'].map(reason => `brain_${label}_${reason}`)),
  'brain_route_pin_required', 'brain_route_pin_unusable'] as const;

// The per-peer client pins and the route pins, without the inventory pin. The Telegram reasoning custody reader runs
// it on the pins it read, so a refusal there carries the same code as at the entry's startup.
export function verifiedBrainBinding(value: unknown, now: number) {
  const brain = record(value);
  if (!brain) return refuse('reasoning_worker_brain_config_required');
  clientPin(brain.broker, 'broker', 'brokerUri', now);
  clientPin(brain.ingress, 'ingress', 'ingressUri', now);
  return { broker: brain.broker as BrainBrokerClientPin, ingress: brain.ingress as BrainIngressClientPin, routes: routePins(brain.routes, now) };
}

// Startup check of the G8 binding, before any database pool or Temporal poll. Each refusal is one specific reason.
// The production entry passes no options: it always reads the root-owned pin. Only a direct caller (a unit test) may
// supply another reader; nothing in the deployment object can.
export async function verifiedBrainConfig(value: unknown, environmentId: string,
  options: Readonly<{ now?: () => number; readPin?: PinReader }> = {}) {
  const now = options.now ?? Date.now;
  const readPin: PinReader = options.readPin ?? (() => readBrainInventoryPin());
  const { broker, ingress, routes } = verifiedBrainBinding(value, now());
  let pin: Awaited<ReturnType<typeof readBrainInventoryPin>>;
  try {
    pin = await readPin();
  } catch {
    return refuse('brain_inventory_pin_unavailable');
  }
  if (pin.environmentId !== environmentId) refuse('brain_inventory_environment_mismatch');
  return { broker, ingress, routes, inventoryDigest: pin.inventoryDigest };
}

// I6d slice 5 F-02: a well-formed pin can still be stale (a previous rotation's pin keeps a valid key and the same
// environment). Before any poll the entry asks the database whether the pin names the current inventory receipt
// (v2.brain_inventory_pin_current, 0135): the worker learns one boolean and reads no inventory table. Only a literal
// true passes; a database error propagates, so the entry stops without polling.
export async function requireCurrentInventoryPin(pool: ConnectionPool, environmentId: string, inventoryDigest: string) {
  const { rows } = await withConnection(pool, sql =>
    sql.query('SELECT v2.brain_inventory_pin_current($1, $2) AS current', [environmentId, inventoryDigest]));
  if (rows.length !== 1 || rows[0]?.current !== true) throw new Error('brain_inventory_stale');
}
