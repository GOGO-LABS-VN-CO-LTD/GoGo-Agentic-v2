import { randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { digest, id } from '../contracts/scope.ts';
import { JournalHeadSchema, transaction, transactionIO, untilAborted, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../persistence/postgres.ts';
import { issuanceHead } from './issuance.ts';
import { BrainIssuanceFailure, filterIssuanceFailure } from './issuance-outcome.ts';
import type { BrainWorkerBinding } from './credential-broker.ts';
import type { DispatchSender } from './dispatch-recovery.ts';
import { UnknownDispatchOutcome } from './prepared-dispatch.ts';
import type { PreparedDispatch } from './prepared-dispatch.ts';
import { searchBodyBytes } from './receiver-wire.ts';
import type { ReceiverFrame } from './receiver-wire.ts';

const Search = z.strictObject({
  datasetIds: z.tuple([z.uuid()]), searchType: z.enum(['CHUNKS','CHUNKS_LEXICAL']),
  queryText: z.string().min(1).max(8192), topK: z.int().min(1).max(64),
});
const Claim = z.object({ claim_id: z.uuid(), provider_instance: id, endpoint_id: id });
export const ingressResponseCap = 1_048_576;
export const BrainSearchRequest = z.strictObject({
  origin: z.url(), method: z.literal('POST'), path: z.literal('/api/v1/search'),
  deadline: z.int().positive(), correlationId: id, invocationDigest: digest, body: Search,
});

export type CogneeIngressTransport = Readonly<{
  openApi(endpoint: URL, signal: AbortSignal): Promise<Response>;
  search(request: {
    origin: string; method: 'POST'; path: '/api/v1/search'; deadline: number; correlationId: string;
    invocationDigest: string; body: { datasetIds: [string]; searchType: string; queryText: string; topK: number };
  }, handle: Uint8Array, bearer: string, signal: AbortSignal): Promise<Response>;
}>;

export type DispatchClock = Readonly<{
  domain: 'CLOCK_MONOTONIC' | 'CLOCK_BOOTTIME';
  // Milliseconds in the same kernel clock domain and boot as the guard, with no process-local offset.
  nowMs(): number;
}>;
export type DispatchClockSample = Readonly<{
  domain: DispatchClock['domain']; beforeMs: number; afterMs: number; remainingMicros: number;
}>;

export type PreparedBrainForward = {
  // Resolve only after the request is handed to a ready transport. The transport must abort any queued write
  // on cancellation, check the absolute deadline at the actual write, and disarm on full handoff.
  // A timeout failure from this method certifies that zero bytes were handed off. Never redirect, retry, or resend.
  // The handoff signal fences the write. The signal from prepare governs the response lifetime.
  // #576 B1: the frame carries the capability, claim, stable dispatch ID, incarnation, D, bearer and exact body bytes.
  handoff(frame: ReceiverFrame, signal: AbortSignal, expiresAt: number, clock: DispatchClockSample): Promise<{ response: Promise<Response> }>;
  // Idempotent. Return only after all queued bytes and write capability are gone.
  close(): void;
};

export function createBrainIngress(config: {
  dispatch: PreparedDispatch; claimPool: ConnectionPool; denials: DenialAuthority; inventoryDigest: string;
  endpoints: readonly Readonly<{ providerInstance: string; endpointId: string; origin: string }>[];
  prepare(origin: string, path: string, signal: AbortSignal, sender: DispatchSender): Promise<PreparedBrainForward>;
  dispatchClock: DispatchClock;
  now?: () => number;
}) {
  if (config.dispatch.pool === config.claimPool) throw new Error('brain_ingress_requires_distinct_pools');
  const inventory = digest.parse(config.inventoryDigest);
  const endpointPins = config.endpoints.map(pin => ({ ...pin }));
  const now = config.now ?? Date.now;
  const dispatchClock = config.dispatchClock;
  return async (peer: BrainWorkerBinding, input: unknown, handle: Uint8Array, bearer: string, signal: AbortSignal) => {
    const stopped = new AbortController();
    let prepared: PreparedBrainForward | undefined;
    let closed = false;
    const close = () => {
      if (prepared && !closed) {
        prepared.close();
        closed = true;
      }
    };
    const rawNonce = randomBytes(32);
    let deadlineSignal: AbortSignal | undefined;
    let awaitingHandoff = false;
    try {
      const request = BrainSearchRequest.safeParse(input).data;
      if (!request) throw new BrainIssuanceFailure('denied');
      const remaining = request.deadline - now();
      if (handle.byteLength !== 32 || !/^Bearer [A-Za-z0-9_.-]+$/.test(bearer) || bearer.length > 16_391
          || !request.origin.startsWith('https://') || new URL(request.origin).origin !== request.origin) {
        throw new BrainIssuanceFailure('denied');
      }
      if (remaining <= 0) throw new BrainIssuanceFailure('timeout');
      const requestDeadline = AbortSignal.timeout(Math.min(remaining, 120_000));
      deadlineSignal = requestDeadline;
      const call = AbortSignal.any([signal, stopped.signal, requestDeadline]);
      call.throwIfAborted();
      const { workloadId, workerLogin } = peer;
      if (!id.safeParse(workloadId).success || !/^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}$/.test(workerLogin)) throw new BrainIssuanceFailure('denied');
      const handleDigest = sha256(handle);
      // Serialized exactly once. The receiver recomputes the request digest from these bytes.
      const { datasetIds, searchType, queryText, topK } = request.body;
      const body = searchBodyBytes({ datasetIds, searchType, queryText, topK });
      // The claim's request ID is the stable dispatch ID for R, A and E.
      const dispatchId = randomUUID();
      const binding = {
        request_id: dispatchId, invocation_digest: request.invocationDigest, correlation_id: request.correlationId,
        jwt_fingerprint: sha256(bearer.slice(7)), origin: request.origin, method: request.method, path: request.path,
        dataset_id: request.body.datasetIds[0], query_digest: sha256(request.body.queryText), search_mode: request.body.searchType,
        top_k: request.body.topK, deadline: new Date(request.deadline).toISOString(),
      };
      const result = await config.dispatch.run(async (sql, xid, sender, call) => {
        const claim = await withConnection(config.claimPool, client => transaction(client, async claimSql => {
          await claimSql.query('SET LOCAL ROLE v2_brain_ingress');
          const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
          call.throwIfAborted();
          const { rows } = await claimSql.query(`SELECT * FROM v2.claim_brain_forward_v2($1,$2,$3,
            jsonb_populate_record(NULL::v2.brain_forward_request,$4),$5,$6)`,
          [handleDigest, workloadId, workerLogin, { ...binding, head }, sha256(rawNonce), xid]);
          if (rows.length === 0) throw new BrainIssuanceFailure('denied');
          return z.tuple([Claim]).parse(rows)[0];
        }), call);
        call.throwIfAborted();
        const pins = endpointPins.filter(pin => pin.providerInstance === claim.provider_instance && pin.endpointId === claim.endpoint_id);
        const pin = pins[0];
        if (pins.length !== 1 || pin?.origin !== request.origin) throw new BrainIssuanceFailure('denied');
        const opening = config.prepare(pin.origin, request.path, call, sender);
        try {
          prepared = await untilAborted(opening, call);
        } catch (error) {
          void opening.then(late => late.close()).catch(() => undefined);
          throw error;
        }
        call.throwIfAborted();
        const transport = prepared;
        const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
        call.throwIfAborted();
        const beforeMs = dispatchClock.nowMs();
        const { rows } = await sql.query(`WITH locked AS MATERIALIZED (
          SELECT * FROM v2.lock_brain_forward_v2($1,$2,jsonb_populate_record(NULL::v2.brain_forward_request,$3))
        ) SELECT expires_at, registry_incarnation::text AS incarnation,
          floor(extract(epoch FROM expires_at - clock_timestamp()) * 1000000)::text AS remaining_us
          FROM locked`, [claim.claim_id, sha256(rawNonce), { ...binding, head }]);
        const afterMs = dispatchClock.nowMs();
        rawNonce.fill(0);
        if (rows.length !== 1 || rows[0]?.expires_at === null) throw new BrainIssuanceFailure('denied');
        const incarnation = BigInt(z.string().regex(/^[1-9][0-9]{0,15}$/).parse(rows[0]?.incarnation));
        const expiresAt = Math.min(z.date().parse(rows[0]?.expires_at).getTime(), request.deadline);
        const remainingMicros = Number(z.string().regex(/^-?[0-9]+$/).parse(rows[0]?.remaining_us));
        if (!Number.isSafeInteger(remainingMicros)) throw new BrainIssuanceFailure('unavailable');
        if (!Number.isFinite(beforeMs) || !Number.isFinite(afterMs) || beforeMs < 0 || afterMs < beforeMs) {
          throw new BrainIssuanceFailure('unavailable');
        }
        const clock = { domain: dispatchClock.domain, beforeMs, afterMs, remainingMicros };
        return { close, arm: async (armSignal: AbortSignal) => {
          const armMs = dispatchClock.nowMs();
          if (!Number.isFinite(armMs) || armMs < afterMs) throw new BrainIssuanceFailure('unavailable');
          const remaining = Math.floor(Math.min(expiresAt - now(), beforeMs + remainingMicros / 1_000 - armMs));
          if (remaining <= 0) throw new BrainIssuanceFailure('timeout');
          const handoffSignal = AbortSignal.any([armSignal, AbortSignal.timeout(Math.min(remaining, 120_000))]);
          handoffSignal.throwIfAborted();
          awaitingHandoff = true;
          const sent = transport.handoff({ handle, claimId: claim.claim_id, dispatchId, incarnation,
            deadline: expiresAt, bearer, body }, handoffSignal, expiresAt, clock);
          void sent.then(({ response }) => response.catch(() => undefined), () => undefined);
          try {
            const handedOff = await untilAborted(sent, handoffSignal);
            awaitingHandoff = false;
            return handedOff;
          } catch (error) {
            // Only the sender can certify zero bytes. All ambiguous handoffs are terminal.
            if (error instanceof BrainIssuanceFailure && error.kind === 'timeout') {
              awaitingHandoff = false;
              throw error;
            }
            throw new UnknownDispatchOutcome();
          }
        } };
      }, call);
      call.throwIfAborted();
      const upstream = await untilAborted(result.response, call);
      if (!upstream.ok || !upstream.body) return new Response(null, { status: upstream.status });
      const response = await readIngressBody(upstream, call);
      try { return new Response(response.length ? response : null, { status: upstream.status }); }
      finally { response.fill(0); }
    } catch (error) {
      throw filterIssuanceFailure(awaitingHandoff ? new UnknownDispatchOutcome() : error, deadlineSignal);
    } finally {
      stopped.abort();
      rawNonce.fill(0);
      try {
        close();
      } catch {
        // Cleanup cannot override the filtered outcome of a one-shot dispatch.
      }
    }
  };
}

// The caller owns and wipes the returned buffer.
export async function readIngressBody(response: Response, signal: AbortSignal): Promise<Buffer<ArrayBuffer>> {
  signal.throwIfAborted();
  if (!response.body) return Buffer.alloc(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      signal.throwIfAborted();
      const reading = reader.read();
      const part = await untilAborted(reading, signal).catch((error: unknown) => {
        void reading.then(result => result.value?.fill(0), () => undefined);
        throw error;
      });
      if (part.done) return Buffer.concat(chunks, size);
      chunks.push(part.value);
      size += part.value.byteLength;
      if (size > ingressResponseCap) throw new BrainIssuanceFailure('unavailable');
    }
  } finally {
    for (const chunk of chunks) chunk.fill(0);
    void reader.cancel().catch(() => undefined);
  }
}
