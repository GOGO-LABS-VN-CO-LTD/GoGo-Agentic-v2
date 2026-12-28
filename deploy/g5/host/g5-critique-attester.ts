import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { chmod } from 'node:fs/promises';
import type { Socket } from 'node:net';
import { createServer } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../../../src/brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../../../src/brain/broker-ipc-wire.ts';
import type { TenantContext } from '../../../src/contracts/identity.ts';
import { DomainDenial, sameScope } from '../../../src/contracts/scope.ts';
import type { Scope } from '../../../src/contracts/scope.ts';
import { ClaimedCritiqueAttester } from '../../../src/planning/claimed-attester.ts';
import { PostgresCritiqueLedger } from '../../../src/planning/critique-ledger.ts';
import { sealedBoxCritiqueObservationOpener } from '../../../src/planning/critique-observation-box.ts';
import type { CritiqueObservationKey, SealedBoxCodec } from '../../../src/planning/critique-observation-box.ts';
import type { PlanningClaimsBinding } from '../../../src/planning/telegram-planning-manifest.ts';
import { ConnectionBroker } from '../../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority, DeploymentPolicy } from '../../../src/persistence/postgres.ts';
import { PrincipalBroker } from '../../../src/persistence/principal-broker.ts';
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
// I6d slice 4: the service composition below (`startCritiqueAttester`); the host items above stay Owner/infra (slice 6).
export type CritiqueAttesterPin = CaPin & TlsCredentials & Readonly<{ workerUri: string; path?: string }>;
type Core = Pick<ClaimedCritiqueAttester, 'schedule' | 'verdict'>;

// I6d slice 4 review F-01: the resolver's confirmed refusal of the commissioned worker (no active binding or membership
// for it, or one for another deployment). The listener answers it as a park (`claimed_attester_worker`), so a revoked
// worker parks its attempt instead of spending retries; any other resolver failure (storage, the denial gate) stays
// `unavailable`.
export class AttesterWorkerRefused extends Error {
  constructor() { super('claimed_attester_worker'); }
}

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
      } catch (error) {
        reply = error instanceof AttesterWorkerRefused
          ? answer('ok', JSON.stringify(CritiqueAttesterReply.parse({ kind: 'parked', code: error.message }))) : answer('unavailable');
      }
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

// I6d slice 4 (tgp1b-i6d-design.md row 4): the commissioned worker as the attester resolves it on every call. The worker
// is named by its commissioned identity (channel `worker`, external ID); the mTLS peer check has already bound the
// connection to that worker's certificate. Each call resolves the live membership on the attester's own login under
// `v2_app` (PrincipalBroker: identity binding, membership, epoch, deployment policy, the denial gate), so a revoked or
// re-epoched worker takes effect on the next call without a restart, and a context is minted only in this process.
export type CommissionedWorker = Readonly<{ externalId: string }>;
export function commissionedWorkerResolver(input: Readonly<{ pool: ConnectionPool; denials: DenialAuthority; deployment: DeploymentPolicy;
  scope: Scope; worker: CommissionedWorker }>): () => Promise<TenantContext> {
  const principals = new PrincipalBroker(input.pool, input.denials, input.deployment, () => Promise.resolve({ channel: 'worker' as const,
    externalId: input.worker.externalId, sessionId: 'critique-attester-' + randomUUID() }));
  return () => principals.resolve(undefined, input.scope).catch((error: unknown) => {
    // `invalid_principal_binding` (PrincipalBindingMissing included) is a decided refusal; anything else is indeterminate.
    if (error instanceof DomainDenial && error.message === 'invalid_principal_binding') throw new AttesterWorkerRefused();
    throw error;
  });
}

// The production attester: its own login's pool (authorizes under v2_app; the ledger switches to v2_critique_writer only
// for the append), the commissioned worker resolved per call, the planning binding and the observation opener over the
// retained key versions (I6d slice 3 ring, behind the sealed-box codec seam), then the socket. It refuses to start
// without a key version, without an admitted codec (`critique_observation_codec_unavailable`), or with a binding for
// another environment or Product than the opener's.
export async function startCritiqueAttester(input: Readonly<{ pin: CritiqueAttesterPin; pool: ConnectionPool; denials: DenialAuthority;
  deployment: DeploymentPolicy; scope: Scope; worker: CommissionedWorker; binding: () => PlanningClaimsBinding;
  observationKeys: readonly CritiqueObservationKey[]; codec?: SealedBoxCodec | undefined }>) {
  if (input.observationKeys.length === 0) throw new Error('claimed_attester_opener_required');
  const opener = sealedBoxCritiqueObservationOpener(input.codec, { environment: input.deployment.environmentId, scope: input.scope,
    keys: input.observationKeys });
  const binding = input.binding();
  if (binding.environmentId !== input.deployment.environmentId || !sameScope(binding.scope, input.scope)) {
    throw new Error('claimed_attester_binding');
  }
  const broker = new ConnectionBroker(input.pool, input.denials, true, input.deployment);
  const attester = new ClaimedCritiqueAttester(new PostgresCritiqueLedger(broker, broker, 'v2_critique_writer'), input.binding, opener);
  return await listenCritiqueAttester(input.pin, commissionedWorkerResolver(input), attester);
}
