// #576 B1. Production PreparedBrainForward: one pinned mTLS connection to the receiver per dispatch, opened in
// prepare without request bytes. handoff writes exactly one frame, ends the write side in the same tick and returns
// the response promise separately, so the ingress can COMMIT PREPARED while the receiver waits on the keys.
// No redirect, retry, resend, reconnect, pooling or environment proxy exists on this path.
import { once } from 'node:events';
import { connect } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { pinnedCa, pinnedPeerUri, readFrame, socketCall } from './broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from './broker-ipc-wire.ts';
import type { DispatchSender } from './dispatch-recovery.ts';
import type { DispatchClock, PreparedBrainForward } from './ingress.ts';
import { BrainIssuanceFailure } from './issuance-outcome.ts';
import { UnknownDispatchOutcome } from './prepared-dispatch.ts';
import { decodeReceiverReply, encodeReceiverFrame, receiverReplyPrefixBytes } from './receiver-wire.ts';
import { ingressResponseCap } from './ingress-ipc-wire.ts';

export type ReceiverForwardPin = CaPin & TlsCredentials & Readonly<{
  receiverUri: string; host: string; port: number; origins: readonly string[]; dispatchClock: DispatchClock;
}>;

const connectTimeoutMs = 5_000;

export function createPreparedBrainForward(pin: ReceiverForwardPin) {
  const ca = pinnedCa(pin);
  const origins = new Set(pin.origins);
  const { dispatchClock } = pin;
  if (!Number.isInteger(pin.port) || pin.port < 1 || pin.port > 65_535 || !pin.host || !pin.receiverUri) {
    throw new BrainIssuanceFailure('denied');
  }
  return async (origin: string, path: string, signal: AbortSignal, sender: DispatchSender): Promise<PreparedBrainForward> => {
    signal.throwIfAborted();
    if (!origins.has(origin) || path !== '/api/v1/search' || !sender.senderId) throw new BrainIssuanceFailure('denied');
    const socket: TLSSocket = connect({
      host: pin.host, port: pin.port, servername: undefined, ca, cert: pin.cert, key: pin.key,
      rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', checkServerIdentity: () => undefined,
      session: undefined,
    });
    socket.setNoDelay(true);
    const call = socketCall(socket, signal);
    try {
      await once(socket, 'secureConnect', { signal: AbortSignal.any([call.signal, AbortSignal.timeout(connectTimeoutMs)]) });
      if (pinnedPeerUri(socket, 'server') !== pin.receiverUri) throw new BrainIssuanceFailure('denied');
    } catch (error) {
      socket.destroy();
      throw error instanceof BrainIssuanceFailure ? error : new BrainIssuanceFailure('unavailable');
    }
    // Write capability exists only until handoff starts or close runs; neither can be undone.
    let writable = true;
    let handedOff = false;
    // Bytes are never queued before handoff, so destroying the socket discards nothing in flight.
    const close = () => {
      writable = false;
      socket.destroy();
    };
    return {
      close,
      async handoff(request, handoffSignal, expiresAt, clock) {
        // A second handoff on this connection is refused outright; after close nothing was ever written.
        if (handedOff) throw new BrainIssuanceFailure('denied');
        if (!writable) throw new BrainIssuanceFailure('timeout');
        writable = false;
        handedOff = true;
        // Every refusal below happens before the only write call: zero bytes were handed to the kernel.
        let encoded: Buffer;
        try {
          encoded = encodeReceiverFrame(request);
        } catch {
          socket.destroy();
          throw new BrainIssuanceFailure('timeout');
        }
        const budgetEnd = clock.beforeMs + clock.remainingMicros / 1_000;
        let nowMs: number;
        try { nowMs = dispatchClock.nowMs(); } catch { nowMs = Number.NaN; }
        if (handoffSignal.aborted || call.signal.aborted || socket.destroyed || !socket.writable
          || !(Date.now() < expiresAt) || clock.domain !== dispatchClock.domain || !Number.isFinite(nowMs)
          || !(nowMs < budgetEnd)) {
          encoded.fill(0);
          socket.destroy();
          throw new BrainIssuanceFailure('timeout');
        }
        const response = readFrame(socket, call, 1, receiverReplyPrefixBytes + ingressResponseCap).then(body => {
          try {
            const reply = decodeReceiverReply(body);
            if (reply.status !== 'ok') throw new BrainIssuanceFailure(reply.status);
            const payload = Buffer.from(reply.payload);
            try { return new Response(payload.length ? payload : null, { status: reply.httpStatus }); }
            finally { payload.fill(0); }
          } finally {
            body.fill(0);
          }
        }, () => { throw new UnknownDispatchOutcome(); });
        void response.catch(() => undefined);
        const written = new Promise<void>((resolve, reject) => {
          socket.write(encoded, error => {
            encoded.fill(0);
            if (error) reject(new UnknownDispatchOutcome());
            else resolve();
          });
          // One frame per connection: the write side ends now, so no later byte can follow it.
          socket.end();
        });
        try {
          await written;
        } catch (error) {
          socket.destroy();
          throw error;
        }
        return { response };
      },
    };
  };
}
