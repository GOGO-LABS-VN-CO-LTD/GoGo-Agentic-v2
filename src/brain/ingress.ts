import { randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { digest, id } from '../contracts/scope.ts';
import { JournalHeadSchema, transaction, transactionIO, untilAborted, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../persistence/postgres.ts';
import { issuanceHead } from './issuance.ts';
import { BrainIssuanceFailure, filterIssuanceFailure } from './issuance-outcome.ts';

const Search = z.strictObject({
  datasetIds: z.tuple([z.uuid()]), searchType: z.enum(['CHUNKS','CHUNKS_LEXICAL']),
  queryText: z.string().min(1).max(8192), topK: z.int().min(1).max(64),
});
const Claim = z.object({ claim_id: z.uuid(), provider_instance: id, endpoint_id: id });
const Request = z.strictObject({
  origin: z.url(), method: z.literal('POST'), path: z.literal('/api/v1/search'),
  deadline: z.int().positive(), correlationId: id, invocationDigest: digest, body: Search,
});

export type PreparedBrainForward = {
  // Resolve only after the request is handed to a ready transport. The transport must abort any queued write
  // on cancellation, and check the absolute deadline at the actual write. Never redirect, retry, or resend.
  // The handoff signal fences the write. The signal from prepare governs the response lifetime.
  handoff(bearer: string, body: string, signal: AbortSignal, expiresAt: number): Promise<{ response: Promise<Response> }>;
  close(): void;
};

export function createBrainIngress<Peer>(config: {
  dispatchPool: ConnectionPool; claimPool: ConnectionPool; denials: DenialAuthority; inventoryDigest: string;
  endpoints: readonly Readonly<{ providerInstance: string; endpointId: string; origin: string }>[];
  authenticate(peer: Peer, signal: AbortSignal): Promise<string | undefined>;
  prepare(origin: string, path: string, signal: AbortSignal): Promise<PreparedBrainForward>;
  now?: () => number;
}) {
  const inventory = digest.parse(config.inventoryDigest);
  // A dispatch transaction holds its connection while claim needs a second checkout.
  if (config.dispatchPool === config.claimPool) throw new Error('brain_ingress_requires_distinct_pools');
  const endpointPins = config.endpoints.map(pin => ({ ...pin }));
  const now = config.now ?? Date.now;
  return async (peer: Peer, input: unknown, handle: Uint8Array, bearer: string, signal: AbortSignal) => {
    const stopped = new AbortController();
    let prepared: PreparedBrainForward | undefined;
    const rawNonce = randomBytes(32);
    let deadlineSignal: AbortSignal | undefined;
    try {
      const request = Request.safeParse(input).data;
      if (!request) throw new BrainIssuanceFailure('denied');
      const remaining = request.deadline - now();
      if (handle.byteLength !== 32 || !/^Bearer [A-Za-z0-9_.-]+$/.test(bearer) || bearer.length > 16_391
          || new URL(request.origin).origin !== request.origin) {
        throw new BrainIssuanceFailure('denied');
      }
      if (remaining <= 0) throw new BrainIssuanceFailure('timeout');
      const requestDeadline = AbortSignal.timeout(Math.min(remaining, 120_000));
      deadlineSignal = requestDeadline;
      const call = AbortSignal.any([signal, stopped.signal, requestDeadline]);
      call.throwIfAborted();
      const workload = id.safeParse(await config.authenticate(peer, call)).data;
      if (!workload) throw new BrainIssuanceFailure('denied');
      const handleDigest = sha256(handle);
      const binding = {
        request_id: randomUUID(), invocation_digest: request.invocationDigest, correlation_id: request.correlationId,
        jwt_fingerprint: sha256(bearer.slice(7)), origin: request.origin, method: request.method, path: request.path,
        dataset_id: request.body.datasetIds[0], query_digest: sha256(request.body.queryText), search_mode: request.body.searchType,
        top_k: request.body.topK, deadline: new Date(request.deadline).toISOString(),
      };
      const result = await withConnection(config.dispatchPool, dispatch => transaction(dispatch, async sql => {
        // Observe fence loss before preparing or entering the transport handoff.
        void sql.failure?.catch(() => stopped.abort());
        await sql.query('SET LOCAL ROLE v2_brain_ingress');
        const xid = (await sql.query('SELECT pg_current_xact_id()::text AS xid')).rows[0]?.xid;
        if (typeof xid !== 'string') throw new Error('brain_dispatch_transaction_unavailable');
        const claim = await withConnection(config.claimPool, client => transaction(client, async claimSql => {
          await claimSql.query('SET LOCAL ROLE v2_brain_ingress');
          const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
          const { rows } = await claimSql.query(`SELECT * FROM v2.claim_brain_forward($1,$2,
            jsonb_populate_record(NULL::v2.brain_forward_request,$3),$4,$5)`,
          [handleDigest, workload, { ...binding, head }, sha256(rawNonce), xid]);
          if (rows.length === 0) throw new BrainIssuanceFailure('denied');
          return z.tuple([Claim]).parse(rows)[0];
        }), call);
        call.throwIfAborted();
        const pins = endpointPins.filter(pin => pin.providerInstance === claim.provider_instance && pin.endpointId === claim.endpoint_id);
        const pin = pins[0];
        if (pins.length !== 1 || pin?.origin !== request.origin) throw new BrainIssuanceFailure('denied');
        const transport = await config.prepare(pin.origin, request.path, call);
        if (call.aborted) {
          transport.close();
          call.throwIfAborted();
        }
        prepared = transport;
        const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
        const { rows } = await sql.query(`SELECT v2.lock_brain_forward($1,$2,
          jsonb_populate_record(NULL::v2.brain_forward_request,$3)) AS expires_at`, [claim.claim_id, sha256(rawNonce), { ...binding, head }]);
        rawNonce.fill(0);
        if (rows[0]?.expires_at === null) throw new BrainIssuanceFailure('denied');
        const expiresAt = Math.min(z.date().parse(rows[0]?.expires_at).getTime(), request.deadline);
        const remaining = expiresAt - now();
        if (remaining <= 0) throw new BrainIssuanceFailure('timeout');
        deadlineSignal = AbortSignal.timeout(Math.min(remaining, 120_000));
        const handoffSignal = AbortSignal.any([call, deadlineSignal]);
        handoffSignal.throwIfAborted();
        // This call site is linear: an ACK loss never re-enters it and the nonce is never exposed.
        const { datasetIds, searchType, queryText, topK } = request.body;
        const sent = transport.handoff(bearer, JSON.stringify({ datasetIds, searchType, query: queryText, topK }),
          handoffSignal, expiresAt);
        // Drain a response rejection even if the fence or deadline won the handoff race.
        void sent.then(({ response }) => response.catch(() => undefined), () => undefined);
        const handedOff = await untilAborted(sent, handoffSignal);
        deadlineSignal = requestDeadline;
        return handedOff;
      }), call);
      call.throwIfAborted();
      const upstream = await untilAborted(result.response, call);
      if (!upstream.ok || !upstream.body) return new Response(null, { status: upstream.status });
      const reader = upstream.body.getReader();
      const bytes: Uint8Array[] = [];
      let size = 0;
      try {
        for (;;) {
          call.throwIfAborted();
          const part = await untilAborted(reader.read(), call);
          if (part.done) break;
          size += part.value.byteLength;
          if (size > 1_048_576) throw new Error('brain_forward_response_too_large');
          bytes.push(part.value);
        }
      } finally {
        void reader.cancel().catch(() => undefined);
      }
      return new Response(Buffer.concat(bytes), { status: upstream.status });
    } catch (error) {
      throw filterIssuanceFailure(error, deadlineSignal);
    } finally {
      stopped.abort();
      rawNonce.fill(0);
      try {
        prepared?.close();
      } catch {
        // Cleanup cannot override the filtered outcome of a one-shot dispatch.
      }
    }
  };
}
