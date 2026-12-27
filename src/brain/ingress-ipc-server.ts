import { ZodError } from 'zod';

import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { chmod } from 'node:fs/promises';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import type { Socket } from 'node:net';
import { createServer } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { id } from '../contracts/scope.ts';
import { untilAborted } from '../persistence/postgres.ts';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from './broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from './broker-ipc-wire.ts';
import type { BrainWorkerBinding } from './credential-broker.ts';
import { readIngressBody } from './ingress.ts';
import type { createBrainIngress } from './ingress.ts';
import { ingressSocketPath } from './ingress-ipc-client.ts';
import { exactHttpsOrigin, handleBytes, ingressResponseCap, OpenApiRequest, openApiOpcode, openApiRequestCap,
  parseIpcJson, responsePrefixBytes, SearchRequest, searchOpcode, searchRequestCap } from './ingress-ipc-wire.ts';
import { BrainIssuanceFailure, filterIssuanceFailure } from './issuance-outcome.ts';

type WorkerPin = BrainWorkerBinding & Readonly<{ caFingerprint: string; uri: string; environment: string }>;
type OpenApiPin = CaPin & Readonly<{ origin: string; serverIdentity: string }>;
export type BrainIngressListenerPin = CaPin & TlsCredentials & Readonly<{
  path?: string; environment: string; workers: readonly WorkerPin[];
}>;

function openApi(origin: string, ca: Buffer, serverIdentity: string, signal: AbortSignal): Promise<Response> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    const wipe = () => { for (const chunk of chunks) chunk.fill(0); };
    const req = httpsRequest(new URL('/openapi.json', origin), {
      method: 'GET', agent: false, ca, rejectUnauthorized: true, signal,
      // SNI from the pinned DNS identity, also when the origin dials an IP (#576 B1 front routing).
      ...(isIP(serverIdentity) ? {} : { servername: serverIdentity }),
      checkServerIdentity: (_host, cert) => {
        const peer = new X509Certificate(cert.raw);
        const matches = isIP(serverIdentity) ? peer.checkIP(serverIdentity)
          : peer.checkHost(serverIdentity, { subject: 'never', wildcards: false });
        return matches ? undefined : new BrainIssuanceFailure('denied');
      },
    }, response => {
      response.once('close', wipe);
      response.once('error', reject);
      if (response.statusCode !== 200) {
        response.destroy();
        reject(new BrainIssuanceFailure('denied'));
        return;
      }
      let size = 0;
      response.on('data', (chunk: Buffer) => {
        chunks.push(chunk);
        size += chunk.length;
        if (size > ingressResponseCap) {
          response.destroy();
          reject(new BrainIssuanceFailure('unavailable'));
        }
      });
      response.once('end', () => {
        const bytes = Buffer.concat(chunks, size);
        try { resolve(new Response(bytes)); } finally { bytes.fill(0); wipe(); }
      });
    });
    req.once('error', reject);
    req.end();
  });
}

// Trusted deployment loads the root-owned pin. Bindings from it are checked against live
// roster state at search claim time. The default listener has no search sender.
export async function listenBrainIngress(config: {
  pin: BrainIngressListenerPin | null;
  openApiPins: readonly OpenApiPin[];
  search?: ReturnType<typeof createBrainIngress>;
}) {
  const { pin, search } = config;
  if (!pin || !id.safeParse(pin.environment).success) throw new BrainIssuanceFailure('denied');
  const ca = pinnedCa(pin);
  const path = unixPath(pin.path ?? ingressSocketPath);
  const workers = new Map<string, BrainWorkerBinding>();
  for (const worker of pin.workers) {
    if (worker.caFingerprint !== pin.caFingerprint || worker.environment !== pin.environment) continue;
    if (workers.has(worker.uri) || !id.safeParse(worker.workloadId).success
      || !/^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}$/.test(worker.workerLogin)) throw new BrainIssuanceFailure('denied');
    workers.set(worker.uri, Object.freeze({ workerLogin: worker.workerLogin, workloadId: worker.workloadId }));
  }
  const endpoints = new Map<string, { ca: Buffer; serverIdentity: string }>();
  for (const endpoint of config.openApiPins) {
    if (!exactHttpsOrigin(endpoint.origin) || endpoints.has(endpoint.origin) || !endpoint.serverIdentity) {
      throw new BrainIssuanceFailure('denied');
    }
    endpoints.set(endpoint.origin, { ca: pinnedCa(endpoint), serverIdentity: endpoint.serverIdentity });
  }

  let ready = false;
  const connections = new Set<Socket>();
  const server = createServer({
    ca, cert: pin.cert, key: pin.key, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', requestCert: true,
    rejectUnauthorized: true, handshakeTimeout: 5_000,
  }, socket => {
    const uri = pinnedPeerUri(socket, 'client');
    const peer = uri && workers.get(uri);
    if (!ready || !peer) {
      socket.destroy();
      return;
    }
    void serve(socket, peer, socketCall(socket)).catch(() => socket.destroy());
  });
  server.maxConnections = 64;
  server.on('connection', (socket: Socket) => {
    connections.add(socket);
    socket.once('close', () => connections.delete(socket));
  });

  async function serve(socket: TLSSocket, peer: BrainWorkerBinding, call: ReturnType<typeof socketCall>) {
    const { signal } = call;
    const timer = setTimeout(call.stop, 5_000);
    timer.unref();
    const request = await readFrame(socket, call, 2, searchRequestCap).finally(() => clearTimeout(timer));
    let reply: Buffer;
    try {
      signal.throwIfAborted();
      let response: Response;
      if (request[0] === openApiOpcode && request.length <= openApiRequestCap) {
        const { origin } = OpenApiRequest.parse(parseIpcJson(request.subarray(1)));
        const endpoint = endpoints.get(origin);
        if (!endpoint) throw new BrainIssuanceFailure('denied');
        const timeout = AbortSignal.timeout(120_000);
        try {
          const activation = AbortSignal.any([signal, timeout]);
          response = await untilAborted(openApi(origin, endpoint.ca, endpoint.serverIdentity, activation), activation);
        } catch (error) {
          throw filterIssuanceFailure(error, timeout);
        }
      } else if (request[0] === searchOpcode && request.length > 1 + handleBytes && search) {
        const value = SearchRequest.parse(parseIpcJson(request.subarray(1 + handleBytes)));
        const handle = request.subarray(1, 1 + handleBytes);
        response = await search(peer, value.request, handle, value.bearer, signal);
      } else {
        throw new BrainIssuanceFailure('denied');
      }
      signal.throwIfAborted();
      const bytes = await readIngressBody(response, signal);
      try {
        reply = frame(responsePrefixBytes + bytes.length);
        frameBody(reply).writeUInt16BE(response.status, 1);
        frameBody(reply).set(bytes, responsePrefixBytes);
      } finally {
        bytes.fill(0);
      }
    } catch (error) {
      signal.throwIfAborted();
      reply = frame(1);
      frameBody(reply)[0] = statusCodes.indexOf(error instanceof ZodError
        ? 'denied' : filterIssuanceFailure(error).kind);
    } finally {
      request.fill(0);
    }
    const wipe = () => reply.fill(0);
    socket.once('close', wipe);
    socket.end(reply, wipe);
  }

  try {
    server.listen({ path });
    await once(server, 'listening');
    await chmod(path, 0o660);
    ready = true;
  } catch {
    if (server.listening) server.close();
    throw new BrainIssuanceFailure('unavailable');
  }

  return {
    close: () => new Promise<void>((resolve, reject) => {
      ready = false;
      for (const socket of connections) socket.destroy();
      server.close(error => error ? reject(new BrainIssuanceFailure('unavailable')) : resolve());
    }),
  };
}
