import { once } from 'node:events';
import { chmod } from 'node:fs/promises';
import { createServer } from 'node:tls';
import type { Socket } from 'node:net';
import type { TLSSocket } from 'node:tls';
import { digest, id } from '../contracts/scope.ts';
import type { ConnectionPool, DenialAuthority } from '../persistence/postgres.ts';
import { createBrainCredentialBroker } from './credential-broker.ts';
import type { BrainWorkerBinding } from './credential-broker.ts';
import { createBrainNativeAuthEndpoint } from './broker-native-auth.ts';
import type { BrainNativeAuthPin } from './broker-native-auth.ts';
import { frame, frameBody, pinnedPeerUri, pinnedCa, readFrame, requestBytes, socketCall, statusCodes,
  unixPath } from './broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from './broker-ipc-wire.ts';
import { BrainIssuanceFailure, filterIssuanceFailure } from './issuance-outcome.ts';

type WorkerLogin = BrainWorkerBinding & Readonly<{ environment: string }>;
type WorkerPin = WorkerLogin & Readonly<{ caFingerprint: string; uri: string }>;

// Load from trusted, read-only deployment configuration before starting the listener.
export type BrainBrokerListenerPin = CaPin & TlsCredentials & Readonly<{
  path: string;
  environment: string;
  workers: readonly WorkerPin[];
  // Control supplies these rows from the provisioning of v2.brain_read_worker_logins.
  provisionedLogins: readonly WorkerLogin[];
}>;

export async function listenBrainCredentialBroker(config: {
  pin: BrainBrokerListenerPin | null;
  endpoints: readonly BrainNativeAuthPin[];
  pool: ConnectionPool;
  denials: DenialAuthority;
  inventoryDigest: string;
}) {
  const pin = config.pin;
  if (!pin || !id.safeParse(pin.environment).success) throw new BrainIssuanceFailure('denied');
  const { environment, caFingerprint } = pin;
  const ca = pinnedCa(pin);
  const path = unixPath(pin.path);
  const workers = new Map<string, BrainWorkerBinding>();
  for (const worker of pin.workers) {
    if (worker.environment !== environment || worker.caFingerprint !== caFingerprint) continue;
    const matches = pin.provisionedLogins.filter(row => row.workerLogin === worker.workerLogin || row.workloadId === worker.workloadId);
    const row = matches[0];
    if (matches.length !== 1 || row?.environment !== environment || row.workerLogin !== worker.workerLogin
        || row.workloadId !== worker.workloadId || !id.safeParse(worker.workloadId).success
        || !/^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}$/.test(worker.workerLogin) || workers.has(worker.uri)) {
      throw new BrainIssuanceFailure('denied');
    }
    workers.set(worker.uri, Object.freeze({ workerLogin: worker.workerLogin, workloadId: worker.workloadId }));
  }
  const endpointKeys = new Set<string>();
  const endpoints = config.endpoints.flatMap(endpoint => {
    const key = JSON.stringify([endpoint.providerInstance, endpoint.endpointId]);
    if (endpointKeys.has(key)) throw new BrainIssuanceFailure('denied');
    endpointKeys.add(key);
    const ready = createBrainNativeAuthEndpoint(endpoint);
    return ready ? [ready] : [];
  });
  const issue = createBrainCredentialBroker<BrainWorkerBinding>({
    pool: config.pool, denials: config.denials, inventoryDigest: digest.parse(config.inventoryDigest),
    authenticate: peer => Promise.resolve(peer), endpoints,
  });

  let ready = false;
  const connections = new Set<Socket>();
  const server = createServer({
    ca, cert: pin.cert, key: pin.key, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', requestCert: true,
    rejectUnauthorized: true, handshakeTimeout: 5_000,
  }, socket => {
    if (!ready) {
      socket.destroy();
      return;
    }
    const uri = pinnedPeerUri(socket, 'client');
    const peer = uri && workers.get(uri);
    if (!peer) {
      socket.destroy();
      return;
    }
    const call = socketCall(socket);
    void serve(socket, peer, call).catch(() => socket.destroy());
  });

  server.maxConnections = 64;
  server.on('connection', (socket: Socket) => {
    connections.add(socket);
    socket.once('close', () => connections.delete(socket));
  });

  async function serve(socket: TLSSocket, peer: BrainWorkerBinding, call: ReturnType<typeof socketCall>) {
    const { signal } = call;
    const frameTimer = setTimeout(call.stop, 5_000);
    frameTimer.unref();
    const request = await readFrame(socket, call, requestBytes, requestBytes).finally(() => clearTimeout(frameTimer));
    let response: Buffer;
    let handle: Uint8Array | undefined;
    try {
      signal.throwIfAborted();
      if (endpoints.length === 0) throw new BrainIssuanceFailure('denied');
      const result = await issue(peer, request.subarray(0, 32), request.toString('hex', 32), signal);
      handle = result.handle;
      signal.throwIfAborted();
      response = frame(1 + handle.length + Buffer.byteLength(result.jwt));
      const body = frameBody(response);
      body.set(handle, 1);
      body.write(result.jwt, 33, 'ascii');
    } catch (error) {
      signal.throwIfAborted();
      response = frame(1);
      frameBody(response)[0] = statusCodes.indexOf(filterIssuanceFailure(error).kind);
    } finally {
      request.fill(0);
      handle?.fill(0);
    }
    const wipe = () => response.fill(0);
    socket.once('close', wipe);
    socket.end(response, wipe);
  }

  try {
    server.listen({ path });
    await once(server, 'listening');
    await chmod(path, 0o660);
    ready = true;
  } catch (error) {
    if (server.listening) server.close();
    throw new BrainIssuanceFailure('unavailable', { cause: error });
  }

  return {
    close: () => new Promise<void>((resolve, reject) => {
      ready = false;
      for (const socket of connections) socket.destroy();
      server.close(error => error ? reject(new BrainIssuanceFailure('unavailable')) : resolve());
    }),
  };
}
