import { X509Certificate } from 'node:crypto';
import { FileDenialJournal } from '../persistence/journal.ts';
import { readHostCredential } from './g5-host-files.ts';
import type { ReasoningWorkerBrain } from './reasoning-worker-brain.ts';
import { validateClaimedIpcPin } from './telegram-production-claimed-ports.ts';
import type { TelegramProductionConfig } from './telegram-production-config.ts';

// I6d 5b-1 (tgp1b-i6d5b-shape.md §2): the reasoning process's custody reader. It resolves only the references of the
// commissioned `reasoning` section, each a service-owned 0600 file in this UID's own 0700 directory (the G5 host-file
// reader: absolute, real path, no link, one hard link, bounded size, not under a forbidden root). A file owned by another
// UID, group/other bits, a link or a path outside the commission refuses before any client, pool or poll is built.
// Refusals carry a code only: no path, DSN, key or certificate text.
export const telegramReasoningCustodyCode = 'telegram_reasoning_custody';
export const telegramReasoningDatabaseCode = 'telegram_reasoning_database_binding';
export const telegramReasoningBrainPinCode = 'telegram_reasoning_brain_pin';
export const telegramReasoningCustodyCodes = [telegramReasoningCustodyCode, telegramReasoningDatabaseCode, telegramReasoningBrainPinCode,
  'brain_route_pin_required'] as const;

export type TelegramReasoningCustody = Readonly<{
  // F-03: the one DSN of this process, validated against the commissioned login and database. The entry's pool opens
  // from exactly this value.
  dsn: string;
  workerCredential: string;
  // The reasoning process's own denial journal, keyed from its custody.
  journal: FileDenialJournal;
  brain: ReasoningWorkerBrain;
  // The commissioned purpose → key ID map. Key bytes are proven present and sized here and are not retained: the
  // purpose-scoped factories read their own key (5b-2).
  artifactKeyIds: Readonly<Record<string, string>>;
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

// `uid` is the owner every file must have: this process's UID. Only a direct caller (a unit test) passes another.
export async function readTelegramReasoningCustody(config: TelegramProductionConfig,
  options: Readonly<{ uid?: number | undefined; now?: number }> = {}): Promise<TelegramReasoningCustody> {
  const commission = config.reasoning;
  if (!commission) return refuse('telegram_production_config');
  const uid = 'uid' in options ? options.uid : process.getuid?.();
  if (uid === undefined) refuse(telegramReasoningCustodyCode);
  const now = options.now ?? Date.now();
  const read = (path: string) => readHostCredential(path, config.forbiddenRoots, telegramReasoningCustodyCode, uid)
    .catch(() => refuse(telegramReasoningCustodyCode));
  const text = async (path: string) => {
    const bytes = await read(path);
    try { return bytes.toString('utf8').trim(); } finally { bytes.fill(0); }
  };
  const dsn = await text(commission.appDsnFile);
  if (!commissionedDatabase(dsn, config.database)) refuse(telegramReasoningDatabaseCode);
  const workerCredential = await text(commission.worker.credentialFile);
  if (!workerCredential) refuse(telegramReasoningCustodyCode);
  const journalKey = await read(commission.journal.keyFile);
  let journal: FileDenialJournal;
  try { journal = new FileDenialJournal(commission.journal.directory, commission.journal.witness, journalKey); }
  catch { return refuse(telegramReasoningCustodyCode); } finally { journalKey.fill(0); }
  // Each Brain client pin is proven from custody before any client exists: the pinned CA by fingerprint and validity,
  // a client certificate it issued for client authentication whose one URI identity is the commissioned client URI, the
  // matching key, the peer URI and an absolute socket. The entry's G8 check verifies the binding again in full.
  const pin = async (files: NonNullable<TelegramProductionConfig['reasoning']>['brain']['broker']) => {
    const [ca, cert, key] = [await read(files.caFile), await read(files.certFile), await read(files.keyFile)];
    try {
      validateClaimedIpcPin({ ca, caFingerprint: files.caFingerprint, cert, key, peerUri: files.peerUri, path: files.socket }, now);
      const names = new X509Certificate(cert).subjectAltName?.split(',').map(name => name.trim()).filter(name => name.startsWith('URI:'));
      if (names?.length !== 1 || names[0] !== 'URI:' + files.clientUri) throw new Error();
    } catch { return refuse(telegramReasoningBrainPinCode); }
    return { ca, caFingerprint: files.caFingerprint, cert, key, clientUri: files.clientUri, path: files.socket };
  };
  const { broker, ingress, routes } = commission.brain;
  const brokerPin = await pin(broker);
  const ingressPin = await pin(ingress);
  // At least one route probe pin is for the commissioned image and audience; the entry checks each pin field by field.
  if (!routes.pins.some(route => route.imageDigest === routes.imageDigest && route.audience === routes.audience)) {
    refuse('brain_route_pin_required');
  }
  const artifactKeyIds: Record<string, string> = {};
  for (const { purpose, keyId, file } of commission.artifactKeys) {
    const key = await read(file);
    const sized = key.byteLength >= 32;
    key.fill(0);
    if (!sized) refuse(telegramReasoningCustodyCode);
    artifactKeyIds[purpose] = keyId;
  }
  return Object.freeze({ dsn, workerCredential, journal,
    brain: Object.freeze({ broker: { ...brokerPin, brokerUri: broker.peerUri }, ingress: { ...ingressPin, ingressUri: ingress.peerUri },
      routes: { pins: routes.pins, imageDigest: routes.imageDigest, audience: routes.audience } }),
    artifactKeyIds: Object.freeze(artifactKeyIds) });
}
