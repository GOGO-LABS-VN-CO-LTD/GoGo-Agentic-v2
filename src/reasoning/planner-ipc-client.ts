import { once } from 'node:events';
import { connect } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from '../brain/broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from '../brain/broker-ipc-wire.ts';
import type { ClaimedDispatch } from '../persistence/telegram-planning-trusted.ts';
import { plannerAdapterSocketPath, PlannerDispatchReply, plannerDispatchOpcode, plannerReplyCap, plannerRequestCap } from './planner-ipc-wire.ts';

export type PlannerAdapterClientPin = CaPin & TlsCredentials & Readonly<{ adapterUri: string; path?: string }>;

// The worker's side of the provider adapter (tgp1b-adapter.md). One request, no retry: a lost answer (socket closed,
// timeout, unreadable reply) is an error, and the worker parks the turn; the adapter's compare-and-set means a replay
// could never send a second provider request anyway. The worker's signal only ends this connection: the adapter runs
// the provider call on the lease's own deadline and binds the request ID whether or not anyone is still listening.
export function createPlannerDispatchClient(pin: PlannerAdapterClientPin | null): ClaimedDispatch {
  const options = pin && { ca: pinnedCa(pin), path: unixPath(pin.path ?? plannerAdapterSocketPath), cert: pin.cert, key: pin.key,
    rejectUnauthorized: true, minVersion: 'TLSv1.3' as const, maxVersion: 'TLSv1.3' as const,
    checkServerIdentity: () => undefined };
  const adapterUri = pin?.adapterUri;
  return async (turn, leaseId, prompt, signal) => {
    let socket: TLSSocket | undefined;
    let request: Buffer | undefined;
    try {
      signal.throwIfAborted();
      if (!options || !adapterUri) throw new Error('claimed_planning_adapter_denied');
      socket = connect(options);
      const call = socketCall(socket, signal);
      await once(socket, 'secureConnect', { signal: AbortSignal.any([call.signal, AbortSignal.timeout(5_000)]) });
      if (pinnedPeerUri(socket, 'server') !== adapterUri) throw new Error('claimed_planning_adapter_denied');
      const json = JSON.stringify({ turn, leaseId, prompt });
      const size = 1 + Buffer.byteLength(json);
      if (size > plannerRequestCap) throw new Error('claimed_planning_adapter_denied');
      request = frame(size);
      const body = frameBody(request);
      body[0] = plannerDispatchOpcode;
      body.write(json, 1, 'utf8');
      const response = readFrame(socket, call, 1, plannerReplyCap);
      socket.write(request);
      const reply = await response;
      const status = statusCodes[reply[0]!];
      if (status !== 'ok') throw new Error('claimed_planning_adapter_' + (status ?? 'unavailable'));
      return PlannerDispatchReply.parse(JSON.parse(reply.subarray(1).toString('utf8')));
    } finally {
      socket?.destroy();
      request?.fill(0);
    }
  };
}
