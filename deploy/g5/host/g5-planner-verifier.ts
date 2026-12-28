import { once } from 'node:events';
import { chmod } from 'node:fs/promises';
import type { Socket } from 'node:net';
import { createServer } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { z } from 'zod';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../../../src/brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../../../src/brain/broker-ipc-wire.ts';
import { canonicalDigest, canonicalize, sha256 } from '../../../src/contracts/digests.ts';
import { DomainDenial } from '../../../src/contracts/scope.ts';
import type { Scope } from '../../../src/contracts/scope.ts';
import { openPlannerVerifierCredentials } from '../../../src/entry/production-planning.ts';
import { openRouterFamily } from '../../../src/planning/benchmark-corpus.ts';
import type { ConnectionPool } from '../../../src/persistence/postgres.ts';
import { ClaimedReceiptVerifier, ClaimedReconcilePoll, ClaimedReconciler, pollClaimedReconciliation }
  from '../../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedHoldAlertSink, ClaimedPollEvent, ClaimedReceiptVerification, ProviderCorrelationReadback, ProviderRequestReadback }
  from '../../../src/persistence/telegram-planning-trusted.ts';
import { plannerVerifierSocketPath, ReceiptVerifyRequest, receiptVerifyOpcode, receiptVerifyRefusals, receiptVerifyRequestCap }
  from '../../../src/reasoning/planner-ipc-wire.ts';
import { providerReceipt } from '../../../src/reasoning/api-turn.ts';

// The receipt verifier and reconciler (tgp1b-3c-review Q3, Q4, alert poll): a separate process under its own UID and DB
// role (v2_planner_verifier), outside `src/` like the provider adapter, holding only the billing account's read
// credentials. It never POSTs a completion. The OpenRouter readbacks below are its whole transport:
// * generation readback: GET /api/v1/generation?id= on a read-only inference key (a management key is refused there);
// * correlation lookup: /api/v1/analytics/meta must list the generation, session and API key dimensions, then one
//   /api/v1/analytics/query filtered to the commissioned planner key and the dispatch's exact session; the distinct
//   generation IDs are enumerated and the sole candidate is verified by generation readback (same ID, same session).
//   A missing dimension, a non-200, a truncated or malformed answer, or a window past 30 days is `incomplete`.
// Owner/infra items: the verifier UID and login of v2_planner_verifier, the two key files, the planner key hash, the
// commissioned scopes and the alert recipient (the sink). Live qualification against OpenRouter has not been run.
const base = 'https://openrouter.ai/api/v1';
const bodyCap = 262_144;
const generationId = z.string().max(128).regex(/^gen-[0-9A-Za-z-]+$/u);
type Fetch = typeof fetch;

async function boundedJson(response: Response): Promise<unknown> {
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  const reader = response.body?.getReader();
  try {
    while (reader) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > bodyCap) { await reader.cancel(); throw new Error('openrouter_readback_too_large'); }
      chunks.push(chunk.value);
    }
  } finally { reader?.releaseLock(); }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

const nullableCount = z.int().nonnegative().nullish();
const Generation = z.object({
  id: generationId, model: z.string().min(1).max(256), total_cost: z.number().nonnegative().finite(), created_at: z.iso.datetime({ offset: true }),
  billing_revision: z.int().nonnegative().optional(),
  session_id: z.string().max(256).nullable(), finish_reason: z.string().max(128).nullish(), cancelled: z.boolean().nullish(),
  tokens_prompt: nullableCount, tokens_completion: nullableCount, native_tokens_reasoning: nullableCount,
});
type Generation = z.infer<typeof Generation>;
type GenerationRead = { kind: 'found'; data: Generation; digest: string } | { kind: 'missing' | 'pending' };

async function readGeneration(key: string, fetcher: Fetch, requestId: string, signal: AbortSignal): Promise<GenerationRead> {
  const wanted = generationId.safeParse(requestId);
  if (!wanted.success) return { kind: 'missing' };
  let response: Response;
  try {
    response = await fetcher(`${base}/generation?id=${encodeURIComponent(wanted.data)}`,
      { method: 'GET', redirect: 'error', signal, headers: { Authorization: 'Bearer ' + key } });
  } catch { return { kind: 'pending' }; }
  if (response.status === 404) { await response.body?.cancel().catch(() => {}); return { kind: 'missing' }; }
  if (response.status !== 200) { await response.body?.cancel().catch(() => {}); return { kind: 'pending' }; }
  const parsed = z.object({ data: Generation }).safeParse(await boundedJson(response).catch(() => undefined));
  if (!parsed.success || parsed.data.data.id !== wanted.data) return { kind: 'pending' };
  const data = parsed.data.data;
  return { kind: 'found', data, digest: sha256(Buffer.from(canonicalize(1, { source: 'openrouter-generation-v1', data }))) };
}

// The authenticated readback of one generation on the billing account. Terminal once it reports a finish (or a
// cancellation) and its total cost; the billing evidence names the generation, its content digest and billing month.
export function openRouterGenerationReadback(readKey: string, fetcher: Fetch = fetch): ProviderRequestReadback {
  return async (requestId, signal) => {
    const read = await readGeneration(readKey, fetcher, requestId, signal);
    if (read.kind !== 'found') return { kind: read.kind };
    const { data } = read;
    if (data.finish_reason == null && data.cancelled !== true) return { kind: 'pending' };
    const family = openRouterFamily(data.model);
    const served = family ? { provider: 'openrouter', model: data.model, family } : null;
    const receipt = { ...providerReceipt({ id: data.id, model: data.model, usage: {
      ...(data.tokens_prompt == null ? {} : { prompt_tokens: data.tokens_prompt }),
      ...(data.tokens_completion == null ? {} : { completion_tokens: data.tokens_completion }),
      ...(data.native_tokens_reasoning == null ? {} : { completion_tokens_details: { reasoning_tokens: data.native_tokens_reasoning } }),
      cost: data.total_cost } }, served), completedTurn: true as const };
    return { kind: 'terminal', receipt, billedUsd: data.total_cost,
      billing: { evidence: { evidenceId: data.id, revision: data.billing_revision ?? 1, digest: read.digest },
        billingPeriod: new Date(data.created_at).toISOString().slice(0, 7), sessionId: data.session_id } };
  };
}

const named = z.union([z.string(), z.object({ name: z.string() }).loose(), z.object({ id: z.string() }).loose(),
  z.object({ key: z.string() }).loose()]).transform(entry => typeof entry === 'string' ? entry
  : 'name' in entry ? entry.name : 'id' in entry ? entry.id : entry.key);
const Meta = z.object({ data: z.object({ dimensions: z.array(named) }).loose() });
const required = ['generation_id', 'session_id', 'api_key_id'] as const;
const Query = z.object({ data: z.object({
  data: z.array(z.object({ generation_id: z.unknown(), session_id: z.unknown(), api_key_id: z.unknown() }).loose()).max(64),
  metadata: z.object({ truncated: z.literal(false) }).loose() }) });
const windowMs = 30 * 24 * 3600_000;

export function openRouterCorrelationReadback({ managementKey, readKey, plannerKeyHash, fetcher = fetch, now = () => Date.now() }:
  { managementKey: string; readKey: string; plannerKeyHash: string; fetcher?: Fetch; now?: () => number }): ProviderCorrelationReadback {
  const headers = { Authorization: 'Bearer ' + managementKey, 'Content-Type': 'application/json' };
  return async ({ correlation, startedAt }, signal) => {
    const start = Date.parse(startedAt) - 60_000;
    const end = now() + 60_000;
    if (!Number.isFinite(start) || end - start > windowMs) return { kind: 'incomplete' };
    try {
      const metaResponse = await fetcher(`${base}/analytics/meta`, { method: 'GET', redirect: 'error', signal, headers });
      if (metaResponse.status !== 200) { await metaResponse.body?.cancel().catch(() => {}); return { kind: 'incomplete' }; }
      const meta = Meta.safeParse(await boundedJson(metaResponse));
      if (!meta.success || required.some(name => !meta.data.data.dimensions.includes(name))) return { kind: 'incomplete' };
      const queryResponse = await fetcher(`${base}/analytics/query`, { method: 'POST', redirect: 'error', signal, headers,
        body: JSON.stringify({ metrics: ['request_count'], dimensions: [...required],
          filters: [{ field: 'session_id', operator: 'eq', value: correlation }, { field: 'api_key_id', operator: 'eq', value: plannerKeyHash }],
          time_range: { start: new Date(start).toISOString(), end: new Date(end).toISOString() }, limit: 64 }) });
      if (queryResponse.status !== 200) { await queryResponse.body?.cancel().catch(() => {}); return { kind: 'incomplete' }; }
      const rows = Query.safeParse(await boundedJson(queryResponse));
      if (!rows.success) return { kind: 'incomplete' };
      const ids = new Set<string>();
      for (const row of rows.data.data.data) {
        const candidate = generationId.safeParse(row.generation_id);
        if (!candidate.success || row.session_id !== correlation || row.api_key_id !== plannerKeyHash) return { kind: 'incomplete' };
        ids.add(candidate.data);
      }
      if (ids.size === 0) return { kind: 'none' };
      if (ids.size > 1) return { kind: 'ambiguous' };
      const [sole] = ids as unknown as [string];
      const read = await readGeneration(readKey, fetcher, sole, signal);
      if (read.kind !== 'found' || read.data.session_id !== correlation) return { kind: 'incomplete' };
      return { kind: 'unique', providerRequestId: sole, evidence: { evidenceId: sole, revision: 1,
        digest: sha256(Buffer.from(canonicalize(1, { source: 'openrouter-correlation-v1', correlation, plannerKeyHash,
          rows: rows.data.data.data, generation: read.digest }))) } };
    } catch { return { kind: 'incomplete' }; }
  };
}

// I6d slice 2 (tgp1b-i6d-design.md row 2): the worker's `claimedSteps.receipts` endpoint, in this process. mTLS on its
// own Unix socket; only the commissioned worker URI under the pinned CA is served (the adapter's or any other identity
// is dropped before a byte is read). One bounded request per connection; the readback and the record run to the end
// even when the worker hangs up, and the reply is a status byte plus, for a refusal, one code from the closed set.
// Identical concurrent requests (same turn, envelope, observation) share one verification: one readback, one record.
// `ClaimedReceiptVerifier` itself compares the bound generation, the terminal receipt, the served model and the billed
// amount; the database binds the envelope digest to the stored observation and the settlement to the stored reservation.
export type ReceiptVerifierPin = CaPin & TlsCredentials & Readonly<{ workerUri: string; path?: string }>;
const refusals = new Set<string>(receiptVerifyRefusals);
// F-04: distinct verifications outstanding at once, counted apart from sockets (accepted work outlives a hang-up).
export const receiptVerifyOutstandingCap = 16;

// `scopes` (F-03): the commissioned scopes, the same allowlist as the reconciliation poll; a turn outside them is refused
// before any lookup or readback.
export async function listenReceiptVerifier(pin: ReceiptVerifierPin, verifier: ClaimedReceiptVerification, scopes: readonly Scope[]) {
  const allowed = new Set(scopes.map(scope => canonicalDigest(scope)));
  if (allowed.size === 0) throw new Error('claimed_reconciler_scopes_required');
  const path = unixPath(pin.path ?? plannerVerifierSocketPath);
  let ready = false;
  const connections = new Set<Socket>();
  const inFlight = new Map<string, Promise<void>>();
  const server = createServer({
    ca: pinnedCa(pin), cert: pin.cert, key: pin.key, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', requestCert: true,
    rejectUnauthorized: true, handshakeTimeout: 5_000,
  }, socket => {
    if (!ready || pinnedPeerUri(socket, 'client') !== pin.workerUri) {
      socket.destroy();
      return;
    }
    void serve(socket).catch(() => socket.destroy());
  });
  server.maxConnections = 16;
  server.on('connection', (socket: Socket) => {
    connections.add(socket);
    socket.once('close', () => connections.delete(socket));
  });

  // F-01: keyed on the whole parsed request (turn with its invocation, envelope, observation): only identical requests
  // share one answer.
  function verifyOnce(request: z.infer<typeof ReceiptVerifyRequest>) {
    if (!allowed.has(canonicalDigest(request.turn.invocation.scope))) throw new DomainDenial('claimed_planning_reconciliation_required');
    const key = canonicalDigest(['tgp-receipt-verify-v2', request.turn, request.envelopeDigest, request.observation]);
    const running = inFlight.get(key);
    if (running) return running;
    if (inFlight.size >= receiptVerifyOutstandingCap) throw new Error('receipt_verifier_busy');
    const started = Promise.resolve().then(() => verifier.verify(request.turn, request.envelopeDigest, request.observation))
      .finally(() => inFlight.delete(key));
    inFlight.set(key, started);
    return started;
  }

  async function serve(socket: TLSSocket) {
    const call = socketCall(socket);
    const timer = setTimeout(call.stop, 5_000);
    timer.unref();
    const request = await readFrame(socket, call, 2, receiptVerifyRequestCap).finally(() => clearTimeout(timer));
    let reply: Buffer;
    try {
      if (request[0] !== receiptVerifyOpcode) throw new DomainDenial('claimed_planning_reconciliation_required');
      const parsed = ReceiptVerifyRequest.safeParse(JSON.parse(request.subarray(1).toString('utf8')));
      if (!parsed.success) throw new DomainDenial('claimed_planning_reconciliation_required');
      await verifyOnce(parsed.data);
      reply = frame(1);
      frameBody(reply)[0] = statusCodes.indexOf('ok');
    } catch (error) {
      const code = error instanceof DomainDenial && refusals.has(error.message) ? error.message : undefined;
      reply = frame(1 + (code ? Buffer.byteLength(code) : 0));
      frameBody(reply)[0] = statusCodes.indexOf(code ? 'denied' : 'unavailable');
      if (code) frameBody(reply).write(code, 1, 'utf8');
    } finally {
      request.fill(0);
    }
    if (socket.destroyed) return;
    socket.end(reply);
  }

  try {
    server.listen({ path });
    await once(server, 'listening');
    await chmod(path, 0o660);
    ready = true;
  } catch (error) {
    if (server.listening) server.close();
    throw error;
  }
  return {
    close: () => new Promise<void>((resolve, reject) => {
      ready = false;
      for (const socket of connections) socket.destroy();
      server.close(error => error ? reject(error) : resolve());
    }),
  };
}

// The production reconciler: credentials from the custody-checked planning configuration, the verifier's own pool
// (login of v2_planner_verifier), the commissioned scopes and the Owner's alert recipient. A missing recipient or
// scope list refuses to start rather than polling silently.
// I6d slice 2: the receipt endpoint (`receiptPin`) is served beside the poll, on the same generation readback, and closes
// when the poll ends.
export async function startPlannerVerifier(input: Readonly<{ pool: ConnectionPool; environmentId: string; scopes: readonly Scope[];
  providers: unknown; forbiddenKeyPaths: readonly string[]; sink?: ClaimedHoldAlertSink; intervalMs: number; signal: AbortSignal;
  report: (event: ClaimedPollEvent) => void; fetcher?: Fetch; receiptPin: ReceiptVerifierPin }>) {
  if (!input.sink) throw new Error('telegram_planner_alert_recipient_required');
  const { managementKey, readKey, plannerKeyHash } = await openPlannerVerifierCredentials(input.providers, input.forbiddenKeyPaths);
  const generation = openRouterGenerationReadback(readKey, input.fetcher);
  const correlation = openRouterCorrelationReadback({ managementKey, readKey, plannerKeyHash, ...(input.fetcher ? { fetcher: input.fetcher } : {}) });
  const poll = new ClaimedReconcilePoll(new ClaimedReconciler(input.pool, input.environmentId), input.scopes, input.sink,
    { correlation, generation }, input.report);
  const receipts = await listenReceiptVerifier(input.receiptPin, new ClaimedReceiptVerifier(input.pool, input.environmentId, generation),
    input.scopes);
  try {
    return await pollClaimedReconciliation(poll, input.intervalMs, input.signal, input.report);
  } finally { await receipts.close(); }
}
