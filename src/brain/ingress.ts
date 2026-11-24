import { randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { digest, id } from '../contracts/scope.ts';
import { JournalHeadSchema, transaction, transactionIO, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../persistence/postgres.ts';
import { issuanceHead } from './issuance.ts';

const Search = z.strictObject({
  datasetIds: z.tuple([z.uuid()]), searchType: z.enum(['CHUNKS','CHUNKS_LEXICAL']),
  queryText: z.string().min(1).max(8192), topK: z.int().min(1).max(64),
});
const Request = z.strictObject({
  origin: z.url(), method: z.literal('POST'), path: z.literal('/api/v1/search'),
  deadline: z.int().positive(), correlationId: id, invocationDigest: digest, body: Search,
});

export type PreparedBrainForward = {
  // Resolve only after the request is handed to a ready transport. The transport must abort any queued write
  // on cancellation, and must never redirect, reconnect to retry, or resend following an ambiguous outcome.
  handoff(bearer: string, body: string, signal: AbortSignal): Promise<{ response: Promise<Response> }>;
  close(): void;
};

export function createBrainIngress<Peer>(config: {
  pool: ConnectionPool; denials: DenialAuthority; inventoryDigest: string; origins: readonly string[];
  authenticate(peer: Peer, signal: AbortSignal): Promise<string>;
  prepare(origin: string, path: string, signal: AbortSignal): Promise<PreparedBrainForward>;
  now?: () => number;
}) {
  const inventory = digest.parse(config.inventoryDigest);
  const origins = new Set(config.origins);
  const now = config.now ?? Date.now;
  return async (peer: Peer, input: unknown, handle: Uint8Array, bearer: string, signal: AbortSignal) => {
    const stopped = new AbortController();
    let prepared: PreparedBrainForward | undefined;
    const rawNonce = randomBytes(32);
    try {
      const request = Request.parse(input);
      const remaining = request.deadline - now();
      if (handle.byteLength !== 32 || !/^Bearer [A-Za-z0-9_.-]+$/.test(bearer) || bearer.length > 16_391
          || !origins.has(request.origin) || new URL(request.origin).origin !== request.origin || remaining <= 0) {
        throw new Error('brain_forward_invalid');
      }
      const call = AbortSignal.any([signal, stopped.signal, AbortSignal.timeout(Math.min(remaining, 120_000))]);
      call.throwIfAborted();
      const workload = id.parse(await config.authenticate(peer, call));
      const handleDigest = sha256(handle);
      const binding = {
        request_id: randomUUID(), invocation_digest: request.invocationDigest, correlation_id: request.correlationId,
        jwt_fingerprint: sha256(bearer.slice(7)), origin: request.origin, method: request.method, path: request.path,
        dataset_id: request.body.datasetIds[0], query_digest: sha256(request.body.queryText), search_mode: request.body.searchType,
        top_k: request.body.topK, deadline: new Date(request.deadline).toISOString(),
      };
      prepared = await config.prepare(request.origin, request.path, call);
      const transport = prepared;
      const result = await withConnection(config.pool, dispatch => transaction(dispatch, async sql => {
        await sql.query('SET LOCAL ROLE v2_brain_ingress');
        const xid = (await sql.query('SELECT pg_current_xact_id()::text AS xid')).rows[0]?.xid;
        if (typeof xid !== 'string') throw new Error('brain_dispatch_transaction_unavailable');
        const claim = await withConnection(config.pool, client => transaction(client, async claimSql => {
          await claimSql.query('SET LOCAL ROLE v2_brain_ingress');
          const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
          const { rows } = await claimSql.query(`SELECT v2.claim_brain_forward($1,$2,
            jsonb_populate_record(NULL::v2.brain_forward_request,$3),$4,$5) AS claim_id`,
          [handleDigest, workload, { ...binding, head }, sha256(rawNonce), xid]);
          return z.uuid().parse(rows[0]?.claim_id);
        }), call);
        call.throwIfAborted();
        const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
        const { rows } = await sql.query(`SELECT v2.lock_brain_forward($1,$2,
          jsonb_populate_record(NULL::v2.brain_forward_request,$3)) AS ready`, [claim, sha256(rawNonce), { ...binding, head }]);
        rawNonce.fill(0);
        if (rows[0]?.ready !== true) throw new Error('brain_dispatch_denied');
        call.throwIfAborted();
        // This call site is linear: an ACK loss never re-enters it and the nonce is never exposed.
        const { datasetIds, searchType, queryText, topK } = request.body;
        const sent = transport.handoff(bearer, JSON.stringify({ datasetIds, searchType, query: queryText, topK }), call);
        const lost = sql.failure?.catch(() => {
          stopped.abort();
          throw new Error('brain_dispatch_fence_lost');
        });
        const handedOff = await (lost ? Promise.race([sent, lost]) : sent);
        void handedOff.response.catch(() => undefined);
        return handedOff;
      }), call);
      call.throwIfAborted();
      const upstream = await result.response;
      if (!upstream.ok || !upstream.body) return new Response(null, { status: upstream.status });
      const reader = upstream.body.getReader();
      const bytes: Uint8Array[] = [];
      let size = 0;
      try {
        for (;;) {
          call.throwIfAborted();
          const part = await reader.read();
          if (part.done) break;
          size += part.value.byteLength;
          if (size > 1_048_576) throw new Error('brain_forward_response_too_large');
          bytes.push(part.value);
        }
      } finally {
        void reader.cancel().catch(() => undefined);
      }
      return new Response(Buffer.concat(bytes), { status: upstream.status });
    } catch {
      throw new Error('brain_forward_unavailable');
    } finally {
      rawNonce.fill(0);
      prepared?.close();
    }
  };
}
