import { once } from 'node:events';
import { connect } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { digest } from '../contracts/scope.ts';
import { frame, frameBody, pinnedPeerUri, maxJwtBytes, pinnedCa, readFrame, requestBytes, socketCall, statusCodes,
  unixPath } from './broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from './broker-ipc-wire.ts';
import { BrainIssuanceFailure, filterIssuanceFailure } from './issuance-outcome.ts';

export type BrainBrokerClientPin = CaPin & TlsCredentials & Readonly<{ brokerUri: string; path: string }>;

export function createBrainBrokerClient(pin: BrainBrokerClientPin | null) {
  const options = pin && { ca: pinnedCa(pin), path: unixPath(pin.path), cert: pin.cert, key: pin.key, rejectUnauthorized: true,
    minVersion: 'TLSv1.3' as const, maxVersion: 'TLSv1.3' as const,
    // The broker has a URI SAN rather than a DNS name. Check it after the chain is verified.
    checkServerIdentity: () => undefined };
  const brokerUri = pin?.brokerUri;
  return async (ticket: Uint8Array, invocationDigest: string, signal: AbortSignal) => {
    let socket: TLSSocket | undefined;
    let request: Buffer | undefined;
    let reply: Buffer | undefined;
    try {
      signal.throwIfAborted();
      if (!options || !brokerUri || ticket.byteLength !== 32 || !digest.safeParse(invocationDigest).success) {
        throw new BrainIssuanceFailure('denied');
      }
      socket = connect(options);
      const call = socketCall(socket, signal);
      await once(socket, 'secureConnect', { signal: call.signal });
      if (pinnedPeerUri(socket, 'server') !== brokerUri) throw new BrainIssuanceFailure('denied');
      call.signal.throwIfAborted();
      request = frame(requestBytes);
      const body = frameBody(request);
      body.set(ticket);
      body.write(invocationDigest, 32, 32, 'hex');
      const response = readFrame(socket, call, 1, 1 + 32 + maxJwtBytes);
      const sent = request;
      socket.write(sent, () => sent.fill(0));
      reply = await response;
      // The broker closes after its reply. EOF after a complete frame is expected.
      signal.throwIfAborted();
      const status = statusCodes[reply[0]!];
      if (status && status !== 'ok' && reply.length === 1) throw new BrainIssuanceFailure(status);
      if (status !== 'ok' || reply.length <= 33) throw new BrainIssuanceFailure('unavailable');
      const jwt = reply.toString('utf8', 33);
      if (!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(jwt)) throw new BrainIssuanceFailure('unavailable');
      return { jwt, handle: Buffer.from(reply.subarray(1, 33)) };
    } catch (error) {
      throw filterIssuanceFailure(error);
    } finally {
      socket?.destroy();
      request?.fill(0);
      reply?.fill(0);
    }
  };
}
