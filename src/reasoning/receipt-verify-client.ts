import { once } from 'node:events';
import { connect } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../brain/broker-ipc-wire.ts';
import { deny } from '../contracts/scope.ts';
import type { ClaimedObservation, ClaimedReceiptVerification } from '../persistence/telegram-planning-trusted.ts';
import type { ClaimedTurn } from '../persistence/telegram-planning-turns.ts';
import { plannerVerifierSocketPath, receiptVerifyOpcode, receiptVerifyRefusals, receiptVerifyReplyCap, receiptVerifyRequestCap }
  from './planner-ipc-wire.ts';

export type ReceiptVerifierClientPin = CaPin & TlsCredentials & Readonly<{ verifierUri: string; path?: string }>;

// The whole call, bounded: above the verifier's own 15 s generation readback plus its two short transactions, inside the
// claimed step's activity timeout. Connecting has its own 5 s bound, as on the adapter wire.
export const receiptVerifyCallMs = 30_000;
const refusals = new Set<string>(receiptVerifyRefusals);

// I6d slice 2: the worker's `claimedSteps.receipts`. One request, no retry. A refusal the verifier names keeps its code
// (the same DomainDenial the in-process verifier raised); a lost, refused or unreadable answer is not a verification and
// lands where a pending readback lands: `claimed_planning_reconciliation_required`, nothing recorded, the reservation
// kept, the same invocation read back later.
export function createReceiptVerifyClient(pin: ReceiptVerifierClientPin): ClaimedReceiptVerification {
  const options = { ca: pinnedCa(pin), path: unixPath(pin.path ?? plannerVerifierSocketPath), cert: pin.cert, key: pin.key,
    rejectUnauthorized: true, minVersion: 'TLSv1.3' as const, maxVersion: 'TLSv1.3' as const, checkServerIdentity: () => undefined };
  const verifierUri = pin.verifierUri;
  return {
    verify: async (turn: ClaimedTurn, envelopeDigest: string, observation: ClaimedObservation) => {
      let socket: TLSSocket | undefined;
      let request: Buffer | undefined;
      let reply: Buffer;
      try {
        const json = JSON.stringify({ turn, envelopeDigest, observation });
        const size = 1 + Buffer.byteLength(json);
        if (size > receiptVerifyRequestCap) return deny('claimed_planning_reconciliation_required');
        socket = connect(options);
        const call = socketCall(socket, AbortSignal.timeout(receiptVerifyCallMs));
        await once(socket, 'secureConnect', { signal: AbortSignal.any([call.signal, AbortSignal.timeout(5_000)]) });
        if (pinnedPeerUri(socket, 'server') !== verifierUri) return deny('claimed_planning_reconciliation_required');
        request = frame(size);
        const body = frameBody(request);
        body[0] = receiptVerifyOpcode;
        body.write(json, 1, 'utf8');
        const response = readFrame(socket, call, 1, receiptVerifyReplyCap);
        socket.write(request);
        reply = await response;
      } catch (error) {
        if (error instanceof Error && error.message === 'claimed_planning_reconciliation_required') throw error;
        return deny('claimed_planning_reconciliation_required');
      } finally {
        socket?.destroy();
        request?.fill(0);
      }
      const status = statusCodes[reply[0]!];
      if (status === 'ok' && reply.length === 1) return;
      const code = reply.subarray(1).toString('utf8');
      return deny(status === 'denied' && refusals.has(code) ? code : 'claimed_planning_reconciliation_required');
    },
  };
}
