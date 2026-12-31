import { ArtifactEncryption } from '../persistence/artifact-encryption.ts';
import type { ArtifactBinding } from '../persistence/artifact-encryption.ts';
import { FileDenialJournal } from '../persistence/journal.ts';
import { readHostCredential } from './g5-host-files.ts';
import { brainBindingCodes, verifiedBrainBinding } from './reasoning-worker-brain.ts';
import type { ReasoningWorkerBrain } from './reasoning-worker-brain.ts';
import { telegramReasoningKeyCapabilities } from './telegram-production-config.ts';
import type { TelegramProductionConfig, TelegramReasoningKeyPurpose } from './telegram-production-config.ts';

// I6d 5b-1 (tgp1b-i6d5b-shape.md §2): the reasoning process's custody reader. It resolves only the references of the
// commissioned `reasoning` section, each a service-owned 0600 file in this UID's own 0700 directory (the G5 host-file
// reader: this process's UID, absolute, real path, no link, one hard link, bounded size, not under a forbidden root). A
// file owned by another UID, group/other bits, a link or a path outside the commission refuses before any client, pool or
// poll is built. Refusals carry a code only: no path, DSN, key or certificate text.
export const telegramReasoningCustodyCode = 'telegram_reasoning_custody';
export const telegramReasoningDatabaseCode = 'telegram_reasoning_database_binding';
export const telegramReasoningArtifactKeyCode = 'telegram_reasoning_artifact_key';
// The Brain pins refuse with the entry's own G8 codes (review F-10).
export const telegramReasoningCustodyCodes = [telegramReasoningCustodyCode, telegramReasoningDatabaseCode,
  telegramReasoningArtifactKeyCode, ...brainBindingCodes] as const;

export type TelegramReasoningCustody = Readonly<{
  // F-03: the one DSN of this process, validated against the commissioned login and database. The entry's pool opens
  // from exactly this value.
  dsn: string;
  workerCredential: string;
  // The reasoning process's own denial journal, keyed from its custody.
  journal: FileDenialJournal;
  brain: ReasoningWorkerBrain;
  // The commissioned purpose → key ID map. Every key was read and decoded here; its bytes are not retained: each
  // capability re-reads its own key under the same checks (`reasoningArtifactCapability`, review Q5).
  artifactKeyIds: Readonly<Record<TelegramReasoningKeyPurpose, string>>;
}>;

// The same rule as the Telegram host's own DSN check (openTelegramProductionHost): the commissioned login and database
// on loopback, with a password, nothing else.
export function commissionedDatabase(dsn: string | undefined, database: Readonly<{ login: string; name: string }>) {
  if (dsn === undefined) return false;
  let url: URL;
  try { url = new URL(dsn.trim()); } catch { return false; }
  return ['postgres:', 'postgresql:'].includes(url.protocol) && url.username === database.login && url.password !== ''
    && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname) && url.search === '' && url.hash === ''
    && url.pathname === '/' + database.name;
}

function refuse(code: string): never {
  throw new Error(code);
}

const read = (config: TelegramProductionConfig, path: string) =>
  readHostCredential(path, config.forbiddenRoots, telegramReasoningCustodyCode).catch(() => refuse(telegramReasoningCustodyCode));

// Review F-06: a key file holds one line, the canonical base64 of exactly 32 bytes (AES-256-GCM). Anything else (hex, raw
// bytes, a longer or shorter key, non-canonical padding) refuses. The returned key is the caller's to zero.
const base64Key = /^[A-Za-z0-9+/]{43}=$/u;
// I6d 5c-2: the same rule for the control process's intake key, under its own refusal code.
export function decodeCommissionedArtifactKey(bytes: Buffer, encoding: string, code: string) {
  const text = bytes.toString('utf8').trim();
  bytes.fill(0);
  if (encoding !== 'base64' || !base64Key.test(text)) return refuse(code);
  const key = Buffer.from(text, 'base64');
  if (key.byteLength !== 32 || key.toString('base64') !== text) {
    key.fill(0);
    return refuse(code);
  }
  return key;
}

function artifactKeyBinding(config: TelegramProductionConfig, purpose: TelegramReasoningKeyPurpose) {
  const ref = config.reasoning?.artifactKeys[purpose];
  if (!ref) return refuse('telegram_production_config');
  return Object.freeze({ purpose, keyId: ref.keyId, file: ref.file, encoding: ref.encoding });
}

async function readReasoningArtifactKey(config: TelegramProductionConfig, ref: ReturnType<typeof artifactKeyBinding>) {
  const key = decodeCommissionedArtifactKey(await read(config, ref.file), ref.encoding, telegramReasoningArtifactKeyCode);
  return { keyId: ref.keyId, key };
}

type Seal = ArtifactEncryption['seal'];
type Open = ArtifactEncryption['open'];
type Capability<P extends TelegramReasoningKeyPurpose> = Readonly<{ keyId: string }
  & ('seal' extends (typeof telegramReasoningKeyCapabilities)[P][number] ? { seal: Seal } : unknown)
  & ('open' extends (typeof telegramReasoningKeyCapabilities)[P][number] ? { open: Open } : unknown)>;

// Review F-05/Q5: the one capability a purpose allows (store: seal and open; Goal artifacts and observation: seal only;
// snapshot: open only), bound to the purpose's commissioned key ID. Each use re-reads the key under the full custody,
// purpose, key ID and encoding checks; another key ID is refused.
export function reasoningArtifactCapability<P extends TelegramReasoningKeyPurpose>(config: TelegramProductionConfig, purpose: P): Capability<P> {
  const ref = artifactKeyBinding(config, purpose);
  const encryption = new ArtifactEncryption(async keyId => {
    if (keyId !== ref.keyId) return undefined;
    const result = await readReasoningArtifactKey(config, ref);
    if (result.keyId === ref.keyId) return result.key;
    result.key.fill(0);
    return undefined;
  });
  const allowed: readonly string[] = telegramReasoningKeyCapabilities[ref.purpose];
  const capability: Record<string, unknown> = { keyId: ref.keyId };
  if (allowed.includes('seal')) capability.seal = (keyId: string, plaintext: Uint8Array, binding: ArtifactBinding) => encryption.seal(keyId, plaintext, binding);
  if (allowed.includes('open')) capability.open = (keyId: string, sealed: Buffer, binding: ArtifactBinding) => encryption.open(keyId, sealed, binding);
  return Object.freeze(capability) as Capability<P>;
}

// `now` is for a direct caller (a unit test) proving certificate validity windows.
export async function readTelegramReasoningCustody(config: TelegramProductionConfig,
  options: Readonly<{ now?: number }> = {}): Promise<TelegramReasoningCustody> {
  const commission = config.reasoning;
  if (!commission) return refuse('telegram_production_config');
  const now = options.now ?? Date.now();
  const text = async (path: string) => {
    const bytes = await read(config, path);
    try { return bytes.toString('utf8').trim(); } finally { bytes.fill(0); }
  };
  const dsn = await text(commission.appDsnFile);
  if (!commissionedDatabase(dsn, config.database)) refuse(telegramReasoningDatabaseCode);
  const workerCredential = await text(commission.worker.credentialFile);
  if (!workerCredential) refuse(telegramReasoningCustodyCode);
  const journalKey = await read(config, commission.journal.keyFile);
  let journal: FileDenialJournal;
  try { journal = new FileDenialJournal(commission.journal.directory, commission.journal.witness, journalKey); }
  catch { return refuse(telegramReasoningCustodyCode); } finally { journalKey.fill(0); }
  // Each Brain client pin is read from custody and proven by the entry's own per-peer G8 validator before any client
  // exists (review F-10: the specific `brain_*` code survives): the pinned CA by fingerprint and validity, a client
  // certificate it issued for client authentication whose one URI identity is the commissioned client URI, the matching
  // key, the peer URI and an absolute socket; then the route pins for the commissioned image and audience.
  const pin = async (files: NonNullable<TelegramProductionConfig['reasoning']>['brain']['broker']) => ({
    ca: await read(config, files.caFile), caFingerprint: files.caFingerprint, cert: await read(config, files.certFile),
    key: await read(config, files.keyFile), clientUri: files.clientUri, path: files.socket });
  const { broker, ingress, routes } = commission.brain;
  const brain: ReasoningWorkerBrain = Object.freeze({ broker: { ...await pin(broker), brokerUri: broker.peerUri },
    ingress: { ...await pin(ingress), ingressUri: ingress.peerUri },
    routes: { pins: routes.pins, imageDigest: routes.imageDigest, audience: routes.audience } });
  verifiedBrainBinding(brain, now);
  const artifactKeyIds = {} as Record<TelegramReasoningKeyPurpose, string>;
  for (const purpose of Object.keys(telegramReasoningKeyCapabilities) as TelegramReasoningKeyPurpose[]) {
    const { keyId, key } = await readReasoningArtifactKey(config, artifactKeyBinding(config, purpose));
    key.fill(0);
    artifactKeyIds[purpose] = keyId;
  }
  return Object.freeze({ dsn, workerCredential, journal, brain, artifactKeyIds: Object.freeze(artifactKeyIds) });
}
