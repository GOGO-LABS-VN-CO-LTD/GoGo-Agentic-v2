// #576 B1 / ADR 0006 option (a). Receiver: pins the ingress peer, reads exactly one frame per connection, reserves R
// in PostgreSQL, checks the post-commit window, mints one admission token and forwards the request bytes once to the
// pinned backend over mTLS. It never retries, redirects, re-mints from the ledger or forwards without a fresh R win.
// Dormant: no production composition root constructs it while the factory refuses to arm (#141, #143).
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import type { Socket } from 'node:net';
import { createServer } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { sha256 } from '../contracts/digests.ts';
import { id } from '../contracts/scope.ts';
import { pinnedCa, pinnedPeerUri, readFrame } from './broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from './broker-ipc-wire.ts';
import { BrainIssuanceFailure, filterIssuanceFailure } from './issuance-outcome.ts';
import type { ReceiverAuthority, Reservation } from './receiver-authority.ts';
import { jtiDigest, mintAdmissionToken, newJti } from './receiver-token.ts';
import type { AdmissionIssuer } from './receiver-token.ts';
import { controlAlpn, createControlRegistry } from './receiver-control.ts';
import type { ControlObservation } from './receiver-control.ts';
import { decodeReceiverFrame, encodeReceiverReply, parseSearchBody, receiverFrameCap, receiverFrameFixedBytes,
  sealedPayloadCap, sealResult } from './receiver-wire.ts';
import type { ExecutionReceipt, ReceiverFrame, SearchBody } from './receiver-wire.ts';

export const admissionHeader = 'x-gogo-brain-admission';
const frameTimeoutMs = 5_000;
const connectionLifetimeMs = 300_000;

// The ingress half-closes after its single frame, so the read side ending is expected and must not cancel the
// in-flight reservation. Close, error or the lifetime cancel; any further byte is refused by readFrame.
function halfClosedCall(socket: TLSSocket) {
  const disconnected = new AbortController();
  const stop = () => disconnected.abort();
  socket.once('close', stop);
  socket.on('error', stop);
  const signal = AbortSignal.any([disconnected.signal, AbortSignal.timeout(connectionLifetimeMs)]);
  signal.addEventListener('abort', () => socket.destroy(), { once: true });
  return { signal, stop };
}
const forwardTimeoutMs = 120_000;

// One backend endpoint: the exact origin the claim was bound to, its CA and server identity, the audience of the
// deployment that verifies admission tokens, and the backend operation that deployment's gate reports as observed for
// each search mode (F-03; deploy/cognee/f05/entrypoints.json for the F-05 gate). A receipt naming any other operation
// is work the gate did not observe for the admitted mode, and its result is discarded.
export type SearchMode = 'CHUNKS' | 'CHUNKS_LEXICAL';
export type BackendPin = CaPin & Readonly<{ endpointId: string; origin: string; serverIdentity: string; audience: string;
  operations: Readonly<Record<SearchMode, string>> }>;
const backendOperation = /^[a-z][a-z0-9_.:]{0,127}$/;
export type ReceiverListenerPin = CaPin & TlsCredentials & Readonly<{
  // One receiver serves one pinned backend deployment.
  host: string; port: number; ingressPeers: readonly string[]; backend: BackendPin;
  // Client credential the receiver presents to the backend; its certificate digest is bound into the token (cnf).
  backendClient: TlsCredentials;
}>;

type Backend = { endpointId: string; origin: string; ca: Buffer; serverIdentity: string; audience: string;
  operations: Readonly<Record<SearchMode, string>> };

function forward(backend: Backend, client: TlsCredentials, bearer: string, token: string, body: Uint8Array,
  signal: AbortSignal): Promise<{ status: number; payload: Buffer }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    const wipe = () => { for (const chunk of chunks) chunk.fill(0); };
    const req = httpsRequest(new URL('/api/v1/search', backend.origin), {
      method: 'POST', agent: false, ca: backend.ca, cert: client.cert, key: client.key, rejectUnauthorized: true,
      // SNI comes from the pin, never from the origin: an IP-dialled origin still names the pinned DNS identity, which
      // the front routes on. The CA and the exact SAN check below decide identity.
      minVersion: 'TLSv1.3', signal, ...(isIP(backend.serverIdentity) ? {} : { servername: backend.serverIdentity }),
      headers: { authorization: bearer, [admissionHeader]: token, 'content-type': 'application/json',
        'content-length': String(body.byteLength) },
      checkServerIdentity: (_host, cert) => {
        const peer = new X509Certificate(cert.raw);
        const matches = isIP(backend.serverIdentity) ? peer.checkIP(backend.serverIdentity)
          : peer.checkHost(backend.serverIdentity, { subject: 'never', wildcards: false });
        return matches ? undefined : new BrainIssuanceFailure('denied');
      },
    }, response => {
      response.once('error', reject);
      response.once('close', wipe);
      let size = 0;
      response.on('data', (chunk: Buffer) => {
        chunks.push(chunk);
        size += chunk.length;
        if (size > sealedPayloadCap) {
          response.destroy();
          reject(new BrainIssuanceFailure('unavailable'));
        }
      });
      response.once('end', () => {
        const status = response.statusCode ?? 0;
        // Redirects are never followed: a 3xx is returned as-is and the adapter refuses it.
        resolve({ status, payload: Buffer.concat(chunks, size) });
        wipe();
      });
    });
    req.once('error', reject);
    req.end(body);
  });
}

// The result is released only with an E receipt read back from the authority: admitted spend, timely execution, and
// the same dispatch, reservation, request bytes, mode, observed backend operation and result bytes. Anything else
// discards the result unread.
async function executionReceipt(authority: ReceiverAuthority, backend: Backend, frame: ReceiverFrame, search: SearchBody,
  reservation: Reservation, result: Uint8Array, signal: AbortSignal): Promise<ExecutionReceipt> {
  const row = await authority.ledger(frame.dispatchId, signal);
  if (row?.executionOutcome === 'late') throw new BrainIssuanceFailure('timeout');
  if (!row || row.reservationId !== reservation.reservationId || row.spendOutcome !== 'admitted'
    || row.executionOutcome !== 'timely' || row.requestDigest !== sha256(frame.body) || row.resultDigest !== sha256(result)
    || row.deadline !== reservation.deadline || row.searchMode !== search.searchType
    || row.backendOperation !== backend.operations[search.searchType] || row.spendSequence === null
    || row.executedUpper === null || !(row.executedUpper < row.deadline)) throw new BrainIssuanceFailure('unavailable');
  return {
    version: 1, dispatchId: frame.dispatchId, reservationId: row.reservationId, spendSequence: row.spendSequence,
    requestDigest: row.requestDigest, resultDigest: row.resultDigest, outcome: 'timely', searchMode: row.searchMode,
    executedUpper: row.executedUpper, deadline: row.deadline,
  };
}

export async function listenBrainReceiver(config: {
  pin: ReceiverListenerPin | null; authority: ReceiverAuthority; issuer: AdmissionIssuer; now?: () => number;
  /** Dispatch-correlated control outcome (no secret, no bytes); for operators and the F-05 oracle. */
  observe?: (event: ControlObservation) => void;
}) {
  const { pin, authority, issuer } = config;
  const now = config.now ?? Date.now;
  const controls = createControlRegistry(now);
  const observe = (event: ControlObservation) => {
    try { config.observe?.(event); } catch { /* an observer never changes the outcome */ }
  };
  if (!pin || !Number.isInteger(pin.port) || pin.port < 0 || pin.port > 65_535 || pin.ingressPeers.length === 0) {
    throw new BrainIssuanceFailure('denied');
  }
  const ca = pinnedCa(pin);
  const ingressPeers = new Set(pin.ingressPeers);
  const pinned = pin.backend;
  if (!id.safeParse(pinned.endpointId).success || !pinned.audience || !pinned.serverIdentity
    || !URL.canParse(pinned.origin) || new URL(pinned.origin).origin !== pinned.origin || !pinned.origin.startsWith('https://')) {
    throw new BrainIssuanceFailure('denied');
  }
  const operations = (pinned as { operations?: Partial<Record<SearchMode, unknown>> }).operations;
  if (!operations || typeof operations.CHUNKS !== 'string' || typeof operations.CHUNKS_LEXICAL !== 'string'
    || !backendOperation.test(operations.CHUNKS) || !backendOperation.test(operations.CHUNKS_LEXICAL)) {
    throw new BrainIssuanceFailure('denied');
  }
  const backend: Backend = { endpointId: pinned.endpointId, origin: pinned.origin, ca: pinnedCa(pinned),
    serverIdentity: pinned.serverIdentity, audience: pinned.audience,
    operations: Object.freeze({ CHUNKS: operations.CHUNKS, CHUNKS_LEXICAL: operations.CHUNKS_LEXICAL }) };
  const backendClient = pin.backendClient;
  const tokenPeerDigest = sha256(new X509Certificate(backendClient.cert).raw);

  let ready = false;
  const connections = new Set<Socket>();
  const server = createServer({
    ca, cert: pin.cert, key: pin.key, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', requestCert: true,
    rejectUnauthorized: true, handshakeTimeout: 5_000, allowHalfOpen: true, ALPNProtocols: [controlAlpn],
  }, socket => {
    const uri = pinnedPeerUri(socket, 'client');
    if (!ready || !uri || !ingressPeers.has(uri)) {
      socket.destroy();
      return;
    }
    // The control channel is never routed to the search path, and the search path never reads a control frame.
    if (socket.alpnProtocol === controlAlpn) {
      void controls.accept(socket, uri).catch(() => socket.destroy());
      return;
    }
    void serve(socket, uri, halfClosedCall(socket)).catch(() => socket.destroy());
  });
  server.maxConnections = 64;
  server.on('connection', (socket: Socket) => {
    connections.add(socket);
    socket.once('close', () => connections.delete(socket));
  });

  async function serve(socket: TLSSocket, ingressPeer: string, call: ReturnType<typeof halfClosedCall>) {
    const { signal } = call;
    const timer = setTimeout(call.stop, frameTimeoutMs);
    timer.unref();
    const raw = await readFrame(socket, call, receiverFrameFixedBytes, receiverFrameCap).finally(() => clearTimeout(timer));
    let reply: Buffer;
    let payload: Buffer | undefined;
    let sealed: Buffer | undefined;
    try {
      const frame = decodeReceiverFrame(raw);
      const search = parseSearchBody(frame.body);
      const jti = newJti();
      // The claim digest binds the origin, so only the pinned backend's origin can win R.
      const reservation = await authority.reserve({
        handleDigest: sha256(frame.handle), claimId: frame.claimId, dispatchId: frame.dispatchId, ingressPeer, tokenPeerDigest,
        requestDigest: sha256(frame.body), origin: backend.origin, jwtFingerprint: sha256(frame.bearer.slice(7)),
        datasetId: search.datasetIds[0], queryDigest: sha256(search.queryText), searchMode: search.searchType, topK: search.topK,
        deadline: frame.deadline, incarnation: frame.incarnation, jtiDigest: jtiDigest(jti),
      }, signal);
      if (!reservation || reservation.endpointId !== backend.endpointId) throw new BrainIssuanceFailure('denied');
      // R committed. Only a timely post-commit sample lets the winner mint; otherwise the reservation is abandoned.
      const window = await authority.mintWindow(reservation.reservationId, jtiDigest(jti), signal);
      if (!window?.timely) throw new BrainIssuanceFailure('timeout');
      // Astra case 8a: the request socket half-closed at handoff, so only the control channel can show that the ingress
      // call is still live. A fresh challenge for this peer, dispatch and reservation must be answered first.
      const control = await controls.prove({ dispatchId: frame.dispatchId, claimId: frame.claimId, peer: ingressPeer,
        reservationId: reservation.reservationId, deadline: reservation.deadline, signal });
      observe({ dispatchId: frame.dispatchId, outcome: control.outcome });
      if (control.outcome !== 'proved' || !control.alive) throw new BrainIssuanceFailure('unavailable');
      const live = AbortSignal.any([signal, control.alive]);
      live.throwIfAborted();
      const minted = mintAdmissionToken(issuer, {
        audience: backend.audience, reservationId: reservation.reservationId, dispatchId: frame.dispatchId,
        requestDigest: sha256(frame.body), peerDigest: tokenPeerDigest, deadline: reservation.deadline, scope: reservation.scope,
      }, now(), jti);
      if (minted.expiresAt !== reservation.tokenExpiresAt) throw new BrainIssuanceFailure('unavailable');
      const timeout = AbortSignal.timeout(Math.min(forwardTimeoutMs, Math.max(1, reservation.deadline - now())));
      const forwarded = AbortSignal.any([live, timeout]);
      forwarded.throwIfAborted();
      let result;
      try {
        result = await forward(backend, backendClient, frame.bearer, minted.token, frame.body, forwarded);
      } catch {
        // Bytes may have reached the backend: the outcome is unknown and nothing is retried.
        throw new BrainIssuanceFailure('unavailable');
      }
      payload = result.payload;
      if (result.status < 200 || result.status > 299) {
        // A non-success status carries no result: the error body is never relayed.
        reply = encodeReceiverReply('ok', result.status);
      } else {
        sealed = sealResult(await executionReceipt(authority, backend, frame, search, reservation, payload, signal), payload);
        reply = encodeReceiverReply('ok', result.status, sealed);
      }
    } catch (error) {
      signal.throwIfAborted();
      reply = encodeReceiverReply(filterIssuanceFailure(error).kind);
    } finally {
      raw.fill(0);
      payload?.fill(0);
      sealed?.fill(0);
    }
    const wipe = () => reply.fill(0);
    socket.once('close', wipe);
    socket.end(reply, wipe);
  }

  try {
    server.listen({ host: pin.host, port: pin.port });
    await once(server, 'listening');
    ready = true;
  } catch {
    if (server.listening) server.close();
    throw new BrainIssuanceFailure('unavailable');
  }
  return {
    address: () => server.address(),
    /** Open connections on the listener (search and control), against `maxConnections`. */
    occupancy: () => connections.size,
    close: () => new Promise<void>((resolve, reject) => {
      ready = false;
      controls.close();
      for (const socket of connections) socket.destroy();
      server.close(error => error ? reject(new BrainIssuanceFailure('unavailable')) : resolve());
    }),
  };
}
