import { once } from 'node:events';
import { connect } from 'node:tls';
import type { TLSSocket } from 'node:tls';
import type { CogneeIngressTransport } from './ingress.ts';
import { frame, frameBody, pinnedCa, pinnedPeerUri, readFrame, socketCall, statusCodes, unixPath } from './broker-ipc-wire.ts';
import type { CaPin, TlsCredentials } from './broker-ipc-wire.ts';
import { exactHttpsOrigin, handleBytes, ingressResponseCap, OpenApiRequest, openApiOpcode, openApiRequestCap,
  responsePrefixBytes, SearchRequest, searchOpcode, searchRequestCap } from './ingress-ipc-wire.ts';
import { BrainIssuanceFailure, filterIssuanceFailure } from './issuance-outcome.ts';

export const ingressSocketPath = '/run/gogo-brain/ingress/rpc.sock';
export type BrainIngressClientPin = CaPin & TlsCredentials & Readonly<{ ingressUri: string; path?: string }>;

export function createBrainIngressClient(pin: BrainIngressClientPin | null): CogneeIngressTransport {
  const options = pin && { ca: pinnedCa(pin), path: unixPath(pin.path ?? ingressSocketPath), cert: pin.cert, key: pin.key,
    rejectUnauthorized: true, minVersion: 'TLSv1.3' as const, maxVersion: 'TLSv1.3' as const,
    checkServerIdentity: () => undefined };
  const ingressUri = pin?.ingressUri;
  async function rpc(opcode: number, value: object, cap: number, signal: AbortSignal, handle?: Uint8Array) {
    let socket: TLSSocket | undefined;
    let request: Buffer | undefined;
    let reply: Buffer<ArrayBuffer> | undefined;
    try {
      signal.throwIfAborted();
      if (!options || !ingressUri) throw new BrainIssuanceFailure('denied');
      socket = connect(options);
      const call = socketCall(socket, signal);
      await once(socket, 'secureConnect', { signal: AbortSignal.any([call.signal, AbortSignal.timeout(5_000)]) });
      if (pinnedPeerUri(socket, 'server') !== ingressUri) throw new BrainIssuanceFailure('denied');
      call.signal.throwIfAborted();
      const json = JSON.stringify(value);
      const size = 1 + (handle?.length ?? 0) + Buffer.byteLength(json);
      if (size > cap) throw new BrainIssuanceFailure('denied');
      request = frame(size);
      const body = frameBody(request);
      body[0] = opcode;
      if (handle) body.set(handle, 1);
      body.write(json, 1 + (handle?.length ?? 0), 'utf8');
      const response = readFrame(socket, call, 1, responsePrefixBytes + ingressResponseCap);
      const sent = request;
      socket.write(sent, () => sent.fill(0));
      reply = await response;
      signal.throwIfAborted();
      const status = statusCodes[reply[0]!];
      if (status && status !== 'ok' && reply.length === 1) throw new BrainIssuanceFailure(status);
      if (status !== 'ok' || reply.length < responsePrefixBytes) throw new BrainIssuanceFailure('unavailable');
      const httpStatus = reply.readUInt16BE(1);
      const bytes = reply.subarray(responsePrefixBytes);
      if (opcode === openApiOpcode && httpStatus !== 200) throw new BrainIssuanceFailure('unavailable');
      return new Response(bytes.length ? bytes : null, { status: httpStatus });
    } catch (error) {
      throw filterIssuanceFailure(error);
    } finally {
      socket?.destroy();
      request?.fill(0);
      reply?.fill(0);
    }
  }

  return {
    async openApi(endpoint, signal) {
      const { origin } = endpoint;
      if (!exactHttpsOrigin(origin) || endpoint.href !== origin + '/openapi.json'
        || !OpenApiRequest.safeParse({ origin }).success) throw new BrainIssuanceFailure('denied');
      return await rpc(openApiOpcode, { origin }, openApiRequestCap, signal);
    },
    async search(request, handle, bearer, signal) {
      // The adapter spends its authorization on the original search object before invoking RPC.
      const value = SearchRequest.safeParse({ request, bearer }).data;
      if (!value || !exactHttpsOrigin(value.request.origin) || handle.length !== handleBytes) throw new BrainIssuanceFailure('denied');
      return await rpc(searchOpcode, value, searchRequestCap, signal, handle);
    },
  };
}
