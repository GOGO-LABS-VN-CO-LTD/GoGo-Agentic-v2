import { once } from 'node:events';
import { chmod } from 'node:fs/promises';
import type { Socket } from 'node:net';
import { createServer } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../../../src/brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../../../src/brain/broker-ipc-wire.ts';
import type { TenantContext } from '../../../src/contracts/identity.ts';
import { ClaimedCritiqueAttester } from '../../../src/planning/claimed-attester.ts';
import { PostgresCritiqueLedger } from '../../../src/planning/critique-ledger.ts';
import type { CritiqueObservationOpener } from '../../../src/planning/critique-observation-port.ts';
import type { PlanningClaimsBinding } from '../../../src/planning/telegram-planning-manifest.ts';
import { ConnectionBroker } from '../../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy } from '../../../src/persistence/postgres.ts';
import { critiqueAttesterOpcode, CritiqueAttesterReply, CritiqueAttesterRequest, critiqueAttesterRequestCap,
  critiqueAttesterSocketPath } from '../../../src/reasoning/critique-attester-wire.ts';
import type { CritiqueAttesterRequest as AttesterRequest } from '../../../src/reasoning/critique-attester-wire.ts';

// TGP-P1b I6c slice 3 (#574, tgp1b-i6c-design.md §1): the critique attester service. A separate process under its own UID,
// the only holder of the `g5_critique_attester` login (NOINHERIT: v2_app, then v2_critique_writer for the one append)
// and of the critic observation opener's keys, answering the commissioned worker over mTLS on its own Unix socket. It
// lives outside `src/` so the worker's import graph never reaches a listener, the login or the keys. Per request: the
// peer must be the commissioned worker's URI; the strict v1 request names lookup keys only; the attester core derives
// every fact on its own transaction for that worker's context and answers `attested` or `parked`. A parse failure or a
// foreign field is `denied`; anything else (storage, transport) is `unavailable`, and the worker retries the same keys.
// Owner/infra items, not set up here: the attester UID and socket directory, its certificate and the worker's client
// certificate, the `g5_critique_attester` login and its credential, the opener keyring, the service unit (I6d).
export type CritiqueAttesterPin = CaPin & TlsCredentials & Readonly<{ workerUri: string; path?: string }>;
type Core = Pick<ClaimedCritiqueAttester, 'schedule' | 'verdict'>;

// `worker` resolves the commissioned worker's verified context per request (subject and epochs as they stand now), so an
// epoch change takes effect without a restart; a resolver failure answers `unavailable`.
export async function listenCritiqueAttester(pin: CritiqueAttesterPin, worker: () => Promise<TenantContext>, attester: Core) {
  const path = unixPath(pin.path ?? critiqueAttesterSocketPath);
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
  server.maxConnections = 8;
  server.on('connection', (socket: Socket) => {
    connections.add(socket);
    socket.once('close', () => connections.delete(socket));
  });

  async function serve(socket: TLSSocket) {
    const call = socketCall(socket);
    const timer = setTimeout(call.stop, 5_000);
    timer.unref();
    const request = await readFrame(socket, call, 2, critiqueAttesterRequestCap).finally(() => clearTimeout(timer));
    const answer = (status: typeof statusCodes[number], json = '') => {
      const reply = frame(1 + Buffer.byteLength(json));
      frameBody(reply)[0] = statusCodes.indexOf(status);
      if (json) frameBody(reply).write(json, 1, 'utf8');
      return reply;
    };
    let asked: AttesterRequest | undefined;
    try {
      if (request[0] === critiqueAttesterOpcode) asked = CritiqueAttesterRequest.parse(JSON.parse(request.subarray(1).toString('utf8')));
    } catch { asked = undefined; } finally { request.fill(0); }
    let reply: Buffer;
    if (!asked) reply = answer('denied');
    else {
      try {
        const context = await worker();
        const result = asked.op === 'attestClaimedSchedule' ? await attester.schedule(context, asked.attemptId)
          : await attester.verdict(context, asked.attemptId, asked.slot, asked.requestDigest);
        reply = answer('ok', JSON.stringify(CritiqueAttesterReply.parse(result)));
      } catch { reply = answer('unavailable'); }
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

// The production attester: its own login's pool (assumes v2_app; the ledger switches to v2_critique_writer only for the
// append), the resolver of the commissioned worker's verified context (I6d), the planning binding and the observation opener, then the socket.
export async function startCritiqueAttester(input: Readonly<{ pin: CritiqueAttesterPin; pool: ConnectionPool; denials: DenialAuthority;
  deployment: DeploymentPolicy; worker: () => Promise<TenantContext>; binding: () => PlanningClaimsBinding; opener: CritiqueObservationOpener }>) {
  const broker = new ConnectionBroker(input.pool, input.denials, true, input.deployment);
  const attester = new ClaimedCritiqueAttester(new PostgresCritiqueLedger(broker, broker, 'v2_critique_writer'), input.binding, input.opener);
  return await listenCritiqueAttester(input.pin, input.worker, attester);
}
