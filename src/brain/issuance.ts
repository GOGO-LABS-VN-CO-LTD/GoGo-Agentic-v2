import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { digest, DomainDenial } from '../contracts/scope.ts';
import { tenantBinding } from '../persistence/postgres.ts';
import type { JournalHead, Sql } from '../persistence/postgres.ts';
import type { CredentialSearch, RegistrySnapshotSchema } from './call.ts';
import { brainInvocationDigest, brainInvocationRow } from './invocation.ts';
import type { BrainInvocation } from './invocation.ts';
import { BrainIssuanceFailure } from './issuance-outcome.ts';

const ticketBrand: unique symbol = Symbol('BrainReadTicket');
export type BrainReadTicket = Readonly<{ [ticketBrand]: true; toJSON(): never }>;
const tickets = new WeakMap<BrainReadTicket, {
  raw: Uint8Array; invocationDigest: string; principalId: string; signal: AbortSignal;
}>();

export function issuanceHead(head: JournalHead, inventoryDigest: unknown) {
  return { watermark: head.sequence, head_hash: head.hash, inventory_digest: digest.parse(inventoryDigest) };
}

export async function issueBrainReadTicket(sql: Sql, decisionId: string, invocation: BrainInvocation,
  search: CredentialSearch, registry: z.infer<typeof RegistrySnapshotSchema>, inventoryDigest: unknown,
  signal: AbortSignal): Promise<BrainReadTicket> {
  signal.throwIfAborted();
  const bound = tenantBinding(sql);
  if (!bound?.deployment || bound.deployment.environmentId !== invocation.environmentId) {
    throw new Error('brain_read_transaction_invalid');
  }
  const raw = randomBytes(32);
  try {
    const { rows } = await sql.query(`SELECT v2.issue_brain_read_ticket($1,
      jsonb_populate_record(NULL::v2.brain_read_invocation,$2),
      jsonb_populate_record(NULL::v2.brain_read_expectation,$3), $4, $5) AS ticket_id`, [
      decisionId, brainInvocationRow(invocation), {
        registry_incarnation: registry.registryIncarnation, generation: registry.manifest.generation,
        credential_epoch: registry.credentialEpoch,
        dataset_id: registry.datasetId, manifest_digest: registry.manifestDigest, endpoint_id: registry.endpointId,
        query_digest: search.queryDigest, search_mode: search.mode, top_k: search.topK,
        head: issuanceHead(bound.head, inventoryDigest),
      }, sha256(raw), new Date(search.deadline),
    ]);
    signal.throwIfAborted();
    if (rows.length === 1 && rows[0]?.ticket_id === null) throw new DomainDenial('brain_ticket_denied');
    if (rows.length !== 1 || !z.uuid().safeParse(rows[0]?.ticket_id).success) throw new Error('brain_ticket_unavailable');
    const ticket: BrainReadTicket = Object.freeze({
      [ticketBrand]: true,
      toJSON(): never { throw new Error('brain_ticket_not_serializable'); },
    });
    tickets.set(ticket, { raw, invocationDigest: brainInvocationDigest(invocation),
      principalId: bound.context.principal.subject.principalId, signal });
    signal.addEventListener('abort', () => {
      tickets.delete(ticket);
      raw.fill(0);
    }, { once: true });
    return ticket;
  } catch (error) {
    raw.fill(0);
    signal.throwIfAborted();
    if (error instanceof DomainDenial) throw error;
    throw new Error('brain_ticket_unavailable');
  }
}

// Consumed at the worker's authenticated IPC boundary, after the PolicyGate COMMIT returned.
export async function presentBrainReadTicket<T>(ticket: BrainReadTicket | undefined, principalId: string, signal: AbortSignal,
  present: (raw: Uint8Array, invocationDigest: string) => Promise<T>): Promise<T> {
  signal.throwIfAborted();
  const bound = ticket && tickets.get(ticket);
  if (!ticket || !bound || bound.principalId !== principalId || bound.signal !== signal) throw new BrainIssuanceFailure('denied');
  tickets.delete(ticket);
  try {
    return await present(bound.raw, bound.invocationDigest);
  } finally {
    bound.raw.fill(0);
  }
}

type Material = Readonly<{ handle: Uint8Array; invocationDigest: string; correlationId: string }>;
const credentialMaterials = new WeakMap<object, Omit<Material, 'correlationId'>>();
const forwardMaterials = new WeakMap<object, Material>();

export function createBrainCredentialProvider(present?: (ticket: Uint8Array, invocationDigest: string, signal: AbortSignal) =>
Promise<{ jwt: string; handle: Uint8Array }>): import('./adapter.ts').CredentialProvider {
  if (typeof present !== 'function') throw new Error('brain_credential_broker_unavailable');
  return (context, _binding, signal, ticket) => {
    const principalId = context.principal.subject.principalId;
    return presentBrainReadTicket(ticket, principalId, signal, async (raw, invocationDigest) => {
      const { jwt, handle } = await present(raw, invocationDigest, signal);
      if (signal.aborted || handle.byteLength !== 32) {
        handle.fill(0);
        throw new Error('brain_credential_unavailable');
      }
      const credential = Object.freeze({ kind: 'principal', principalId, secret: jwt });
      credentialMaterials.set(credential, { handle, invocationDigest });
      signal.addEventListener('abort', () => {
        credentialMaterials.delete(credential);
        handle.fill(0);
      }, { once: true });
      return credential;
    });
  };
}

export function bindPrivateForward(credential: unknown, request: object, correlationId: string): boolean {
  if (typeof credential !== 'object' || credential === null) return false;
  const material = credentialMaterials.get(credential);
  if (!material) return false;
  credentialMaterials.delete(credential);
  forwardMaterials.set(request, { ...material, correlationId });
  return true;
}

export function takePrivateForward(request: object): Material | undefined {
  const material = forwardMaterials.get(request);
  forwardMaterials.delete(request);
  return material;
}
