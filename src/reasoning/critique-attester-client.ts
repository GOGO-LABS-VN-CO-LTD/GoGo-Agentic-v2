import { once } from 'node:events';
import { connect } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../brain/broker-ipc-wire.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny } from '../contracts/scope.ts';
import type { ClaimedCritiqueAttesterPort } from './claimed-critique.ts';
import { critiqueAttesterOpcode, CritiqueAttesterReply, critiqueAttesterReplyCap, CritiqueAttesterRequest, critiqueAttesterRequestCap,
  critiqueAttesterSocketPath } from './critique-attester-wire.ts';

export type CritiqueAttesterClientPin = CaPin & TlsCredentials & Readonly<{ attesterUri: string; path?: string; timeoutMs?: number }>;

// The worker's client of the critique attester (tgp1b-i6c-design.md §1). Only for the worker it was built for: any other
// context is refused before connecting (the attester answers for its one commissioned worker, whatever the caller says).
// One request per connection, no retry; a lost or unreadable answer is an error and the claimed critique stops there.
// A retry re-sends the same keys and the attester answers its committed entry.
export function createCritiqueAttesterClient(pin: CritiqueAttesterClientPin | null, worker: TenantContext): ClaimedCritiqueAttesterPort {
  const options = pin && { ca: pinnedCa(pin), path: unixPath(pin.path ?? critiqueAttesterSocketPath), cert: pin.cert, key: pin.key,
    rejectUnauthorized: true, minVersion: 'TLSv1.3' as const, maxVersion: 'TLSv1.3' as const,
    checkServerIdentity: () => undefined };
  const attesterUri = pin?.attesterUri;
  const timeoutMs = pin?.timeoutMs ?? 30_000;
  const call = async (context: TenantContext, input: CritiqueAttesterRequest) => {
    if (context !== worker) return deny('claimed_attester_binding');
    if (!options || !attesterUri) throw new Error('claimed_attester_denied');
    const json = JSON.stringify(CritiqueAttesterRequest.parse(input));
    const size = 1 + Buffer.byteLength(json);
    if (size > critiqueAttesterRequestCap) throw new Error('claimed_attester_denied');
    let socket: TLSSocket | undefined;
    try {
      socket = connect(options);
      const connection = socketCall(socket, AbortSignal.timeout(timeoutMs));
      await once(socket, 'secureConnect', { signal: AbortSignal.any([connection.signal, AbortSignal.timeout(5_000)]) });
      if (pinnedPeerUri(socket, 'server') !== attesterUri) throw new Error('claimed_attester_denied');
      const request = frame(size);
      const body = frameBody(request);
      body[0] = critiqueAttesterOpcode;
      body.write(json, 1, 'utf8');
      const response = readFrame(socket, connection, 1, critiqueAttesterReplyCap);
      socket.write(request);
      const reply = await response;
      const status = statusCodes[reply[0]!];
      if (status !== 'ok') throw new Error('claimed_attester_' + (status ?? 'unavailable'));
      return CritiqueAttesterReply.parse(JSON.parse(reply.subarray(1).toString('utf8')));
    } finally {
      socket?.destroy();
    }
  };
  return {
    schedule: (context, attemptId) => call(context, { version: 1, op: 'attestClaimedSchedule', attemptId }),
    verdict: (context, attemptId, slot, requestDigest) => call(context, { version: 1, op: 'attestClaimedCritique', attemptId, slot, requestDigest }),
  };
}
