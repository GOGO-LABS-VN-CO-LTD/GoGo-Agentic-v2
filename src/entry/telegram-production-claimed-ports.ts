import { createPrivateKey, X509Certificate } from 'node:crypto';
import { pinnedCa, unixPath } from '../brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../brain/broker-ipc-wire.ts';
import { deny } from '../contracts/scope.ts';
import type { ClaimedDispatch, ClaimedReceiptVerification } from '../persistence/telegram-planning-trusted.ts';
import type { CritiqueAttesterClientPin } from '../reasoning/critique-attester-client.ts';
import { createPlannerDispatchClient } from '../reasoning/planner-ipc-client.ts';
import { createReceiptVerifyClient } from '../reasoning/receipt-verify-client.ts';
import { readHostCredential } from './g5-host-files.ts';
import type { TelegramProductionConfig } from './telegram-production-config.ts';

// I6d slice 2 (tgp1b-i6d-design.md row 2): the concrete claimed-step ports of this slice, built from the commissioned
// config: the provider adapter client (`plannerDispatch`) and the receipt verifier client (`receipts`). Each pin is read
// from custody files (0600, this UID, a 0700 parent, no link) and proven before any connection: the pinned CA by
// fingerprint and validity, a client certificate it issued for client authentication with exactly one URI identity, the
// matching key, the peer's URI and an absolute socket path. Any gap refuses with one code and no path or text.
export const telegramClaimedIpcCode = 'telegram_production_claimed_ipc';
export type ClaimedIpcPin = CaPin & TlsCredentials & Readonly<{ peerUri: string; path: string }>;
const clientAuth = '1.3.6.1.5.5.7.3.2';
const uriPattern = /^[a-zA-Z][a-zA-Z0-9+.-]*:[a-zA-Z0-9:/@._%+~-]+$/u;

export function validateClaimedIpcPin(pin: ClaimedIpcPin, now = Date.now()) {
  try {
    const live = (certificate: X509Certificate) => Date.parse(certificate.validFrom) <= now && now < Date.parse(certificate.validTo);
    const authority = new X509Certificate(pinnedCa(pin));
    const leaf = new X509Certificate(pin.cert);
    const names = leaf.subjectAltName?.split(',').map(name => name.trim()).filter(name => name.startsWith('URI:')) ?? [];
    if (!live(authority) || !live(leaf) || leaf.ca || !leaf.checkIssued(authority) || !leaf.verify(authority.publicKey)
        || !leaf.keyUsage?.includes(clientAuth) || names.length !== 1 || !leaf.checkPrivateKey(createPrivateKey(pin.key))
        || !uriPattern.test(pin.peerUri)) throw new Error();
    unixPath(pin.path);
  } catch { throw new Error(telegramClaimedIpcCode); }
}

export async function readClaimedIpcPin(config: TelegramProductionConfig, which: 'planner' | 'verifier' | 'supervisor' | 'attester'): Promise<ClaimedIpcPin> {
  const files = config.claimedIpc?.[which];
  if (!files) throw new Error(telegramClaimedIpcCode);
  let pin: ClaimedIpcPin;
  try {
    const read = (path: string) => readHostCredential(path, config.forbiddenRoots, telegramClaimedIpcCode);
    const [ca, cert, key] = [await read(files.caFile), await read(files.certFile), await read(files.keyFile)];
    pin = { ca, caFingerprint: files.caFingerprint, cert, key, peerUri: files.peerUri, path: files.socket };
  } catch { throw new Error(telegramClaimedIpcCode); }
  validateClaimedIpcPin(pin);
  return pin;
}

export async function telegramPlannerDispatchAdapter(config: TelegramProductionConfig): Promise<ClaimedDispatch> {
  const { peerUri, ...pin } = await readClaimedIpcPin(config, 'planner');
  return createPlannerDispatchClient({ ...pin, adapterUri: peerUri });
}

// I6d slice 3: the critic slot's dispatch to the launcher supervisor, on the planner wire with the supervisor's own pin.
// The supervisor answers status and IDs only (`observed`, `refused`, `parked`). An `answered` reply (a review or receipt
// on the worker's wire) never leaves this client: it is refused with a payload-free code (review F-02), and the critic
// step still refuses one too.
export async function telegramCriticDispatchAdapter(config: TelegramProductionConfig): Promise<ClaimedDispatch> {
  const { peerUri, ...pin } = await readClaimedIpcPin(config, 'supervisor');
  const client = createPlannerDispatchClient({ ...pin, adapterUri: peerUri });
  return async (turn, leaseId, prompt, signal) => {
    const outcome = await client(turn, leaseId, prompt, signal);
    if (outcome.kind === 'answered') return deny('claimed_critic_answer_refused');
    return outcome;
  };
}

export async function telegramReceiptsAdapter(config: TelegramProductionConfig): Promise<ClaimedReceiptVerification> {
  const { peerUri, ...pin } = await readClaimedIpcPin(config, 'verifier');
  return createReceiptVerifyClient({ ...pin, verifierUri: peerUri });
}

// I6d slice 4 (tgp1b-i6d-design.md row 4): the worker's pin to the independent critique attester, from its own
// `claimedIpc.attester` files: the attester's own CA by fingerprint, peer URI and socket. The claimed step builds the
// client from it (`createCritiqueAttesterClient`), which sends lookup keys only.
export async function telegramAttesterAdapter(config: TelegramProductionConfig): Promise<CritiqueAttesterClientPin> {
  const { peerUri, ...pin } = await readClaimedIpcPin(config, 'attester');
  return { ...pin, attesterUri: peerUri };
}
