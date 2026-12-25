import { once } from 'node:events';
import { chmod } from 'node:fs/promises';
import type { Socket } from 'node:net';
import { createServer } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../../../src/brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../../../src/brain/broker-ipc-wire.ts';
import { openPlannerProvider } from '../../../src/entry/production-planning.ts';
import type { ConnectionPool } from '../../../src/persistence/postgres.ts';
import { ClaimedPlannerDispatch } from '../../../src/persistence/telegram-planning-trusted.ts';
import { plannerAdapterSocketPath, PlannerDispatchRequest, plannerDispatchOpcode, plannerRequestCap } from '../../../src/reasoning/planner-ipc-wire.ts';

// The provider adapter (tgp1b-adapter.md): a separate process under its own UID, the only holder of the planner's
// provider key, answering the worker over mTLS on a Unix socket. It runs outside `src/` so the worker's import graph
// never reaches a listener or the key. Per request: the 0118 compare-and-set, one POST on the lease's deadline, the
// request ID bound, then the answer. The worker's connection closing never cancels the POST or the bind.
// Owner/infra items, not set up here: the adapter UID and socket directory, its certificate and the worker's client
// certificate, the provider key file's ownership, a dedicated database role in place of the interim provisioner.
export type PlannerAdapterPin = CaPin & TlsCredentials & Readonly<{ workerUri: string; path?: string }>;
type Dispatcher = Pick<ClaimedPlannerDispatch, 'dispatch'>;

export async function listenPlannerAdapter(pin: PlannerAdapterPin, dispatcher: Dispatcher) {
  const path = unixPath(pin.path ?? plannerAdapterSocketPath);
  let ready = false;
  const connections = new Set<Socket>();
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

  async function serve(socket: TLSSocket) {
    const call = socketCall(socket);
    const timer = setTimeout(call.stop, 5_000);
    timer.unref();
    const request = await readFrame(socket, call, 2, plannerRequestCap).finally(() => clearTimeout(timer));
    let reply: Buffer;
    try {
      if (request[0] !== plannerDispatchOpcode) throw new Error('denied');
      const { turn, leaseId, prompt } = PlannerDispatchRequest.parse(JSON.parse(request.subarray(1).toString('utf8')));
      const json = JSON.stringify(await dispatcher.dispatch(turn, leaseId, prompt));
      reply = frame(1 + Buffer.byteLength(json));
      frameBody(reply)[0] = statusCodes.indexOf('ok');
      frameBody(reply).write(json, 1, 'utf8');
    } catch (error) {
      reply = frame(1);
      frameBody(reply)[0] = statusCodes.indexOf(error instanceof SyntaxError || (error as Error).message === 'denied'
        || (error as Error).name === 'ZodError' ? 'denied' : 'unavailable');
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

// The production adapter: the provider from the custody-checked planning configuration (key file, privacy review,
// cap), the interim provisioning pool, then the socket.
export async function startPlannerAdapter(input: Readonly<{ pin: PlannerAdapterPin; pool: ConnectionPool; environmentId: string;
  providers: unknown; forbiddenKeyPaths: readonly string[] }>) {
  const planner = await openPlannerProvider(input.providers, input.forbiddenKeyPaths);
  return await listenPlannerAdapter(input.pin, new ClaimedPlannerDispatch(input.pool, input.environmentId, planner));
}
