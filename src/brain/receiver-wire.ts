// #576 B1 / ADR 0006 option (a). Ingress -> receiver frame over pinned mTLS. One frame per connection, fixed layout,
// exact lengths. The receiver recomputes every digest from these bytes; nothing here is trusted on its own.
import { z } from 'zod';
import { frame, frameBody, maxJwtBytes, statusCodes } from './broker-ipc-wire.ts';
import { ingressResponseCap } from './ingress.ts';
import { BrainIssuanceFailure } from './issuance-outcome.ts';

export const receiverFrameVersion = 1;
export const receiverSearchOpcode = 1;
export const receiverHandleBytes = 32;
// version, opcode, handle, claim id, dispatch id, incarnation, deadline, bearer length, body length.
export const receiverFrameFixedBytes = 1 + 1 + receiverHandleBytes + 16 + 16 + 8 + 8 + 2 + 4;
export const receiverBearerCap = maxJwtBytes + 7;
export const receiverBodyCap = 64 * 1_024;
export const receiverFrameCap = receiverFrameFixedBytes + receiverBearerCap + receiverBodyCap;
export const receiverReplyPrefixBytes = 3;

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const bearerPattern = /^Bearer [A-Za-z0-9_.-]+$/;
const maxIncarnation = 9_007_199_254_740_991n;

export type ReceiverFrame = Readonly<{
  handle: Uint8Array; claimId: string; dispatchId: string; incarnation: bigint; deadline: number;
  bearer: string; body: Uint8Array;
}>;

// Search body fields. The wire key of `queryText` is `query`; it is renamed only at the JSON edge.
const SearchFields = z.strictObject({
  datasetIds: z.tuple([z.uuid()]), searchType: z.enum(['CHUNKS', 'CHUNKS_LEXICAL']),
  queryText: z.string().min(1).max(8192), topK: z.int().min(1).max(64),
});
export type SearchBody = z.infer<typeof SearchFields>;

const deny = () => new BrainIssuanceFailure('denied');

// The one serialization of a search body. Ingress sends these bytes and the receiver accepts no other encoding.
export function searchBodyBytes(body: SearchBody): Buffer {
  const value = SearchFields.parse(body);
  return Buffer.from(JSON.stringify({ datasetIds: value.datasetIds, searchType: value.searchType, query: value.queryText,
    topK: value.topK }), 'utf8');
}

const utf8 = new TextDecoder('utf-8', { fatal: true });
const wireKey = (key: string) => key === 'query' ? 'queryText' : key === 'queryText' ? '' : key;
export function parseSearchBody(raw: Uint8Array): SearchBody {
  try {
    const wire: unknown = JSON.parse(utf8.decode(raw));
    if (typeof wire !== 'object' || wire === null || Array.isArray(wire)) throw deny();
    const parsed = SearchFields.parse(Object.fromEntries(Object.entries(wire).map(([key, value]) => [wireKey(key), value])));
    // Re-encoding must reproduce the exact bytes: no whitespace, order, duplicate-key or escape variant passes.
    if (!searchBodyBytes(parsed).equals(raw)) throw deny();
    return parsed;
  } catch {
    throw deny();
  }
}

export function uuidBytes(value: string): Buffer {
  if (!uuidPattern.test(value)) throw deny();
  return Buffer.from(value.replaceAll('-', ''), 'hex');
}

export function uuidText(bytes: Uint8Array): string {
  const hex = Buffer.from(bytes).toString('hex');
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join('-');
}

function checked(value: ReceiverFrame): ReceiverFrame {
  if (value.handle.byteLength !== receiverHandleBytes || !uuidPattern.test(value.claimId) || !uuidPattern.test(value.dispatchId)
    || value.incarnation < 1n || value.incarnation > maxIncarnation || !Number.isSafeInteger(value.deadline) || value.deadline <= 0
    || value.bearer.length > receiverBearerCap || !bearerPattern.test(value.bearer)
    || value.body.byteLength < 1 || value.body.byteLength > receiverBodyCap) throw deny();
  return value;
}

// Returns a complete broker-framed buffer. The caller wipes it after the write completes.
export function encodeReceiverFrame(input: ReceiverFrame): Buffer {
  const value = checked(input);
  const bearer = Buffer.from(value.bearer, 'ascii');
  const output = frame(receiverFrameFixedBytes + bearer.length + value.body.byteLength);
  const body = frameBody(output);
  let at = 0;
  body[at++] = receiverFrameVersion;
  body[at++] = receiverSearchOpcode;
  body.set(value.handle, at); at += receiverHandleBytes;
  uuidBytes(value.claimId).copy(body, at); at += 16;
  uuidBytes(value.dispatchId).copy(body, at); at += 16;
  body.writeBigUInt64BE(value.incarnation, at); at += 8;
  body.writeBigUInt64BE(BigInt(value.deadline), at); at += 8;
  body.writeUInt16BE(bearer.length, at); at += 2;
  body.writeUInt32BE(value.body.byteLength, at); at += 4;
  bearer.copy(body, at); at += bearer.length;
  body.set(value.body, at);
  bearer.fill(0);
  return output;
}

// Decodes the body of one broker frame. Views alias `body`; the caller wipes it.
export function decodeReceiverFrame(body: Buffer): ReceiverFrame {
  if (body.length < receiverFrameFixedBytes || body.length > receiverFrameCap
    || body[0] !== receiverFrameVersion || body[1] !== receiverSearchOpcode) throw deny();
  let at = 2;
  const handle = body.subarray(at, at + receiverHandleBytes); at += receiverHandleBytes;
  const claimId = uuidText(body.subarray(at, at + 16)); at += 16;
  const dispatchId = uuidText(body.subarray(at, at + 16)); at += 16;
  const incarnation = body.readBigUInt64BE(at); at += 8;
  const deadline = body.readBigUInt64BE(at); at += 8;
  const bearerLength = body.readUInt16BE(at); at += 2;
  const bodyLength = body.readUInt32BE(at); at += 4;
  if (at + bearerLength + bodyLength !== body.length || deadline > BigInt(Number.MAX_SAFE_INTEGER)) throw deny();
  const bearerBytes = body.subarray(at, at + bearerLength); at += bearerLength;
  if (bearerBytes.some(byte => byte > 0x7e || byte < 0x20)) throw deny();
  return checked({ handle, claimId, dispatchId, incarnation, deadline: Number(deadline),
    bearer: bearerBytes.toString('ascii'), body: body.subarray(at) });
}

export type ReceiverReply = { status: 'ok'; httpStatus: number; payload: Uint8Array }
  | { status: Exclude<typeof statusCodes[number], 'ok'> };

export function encodeReceiverReply(status: typeof statusCodes[number], httpStatus = 0, payload: Uint8Array = Buffer.alloc(0)): Buffer {
  if (status !== 'ok') {
    const output = frame(1);
    frameBody(output)[0] = statusCodes.indexOf(status);
    return output;
  }
  if (!Number.isInteger(httpStatus) || httpStatus < 100 || httpStatus > 599 || payload.byteLength > ingressResponseCap) {
    throw new BrainIssuanceFailure('unavailable');
  }
  const output = frame(receiverReplyPrefixBytes + payload.byteLength);
  const body = frameBody(output);
  body[0] = 0;
  body.writeUInt16BE(httpStatus, 1);
  body.set(payload, receiverReplyPrefixBytes);
  return output;
}

export function decodeReceiverReply(body: Buffer): ReceiverReply {
  const status = statusCodes[body[0] ?? -1];
  if (status && status !== 'ok' && body.length === 1) return { status };
  if (status !== 'ok' || body.length < receiverReplyPrefixBytes || body.length > receiverReplyPrefixBytes + ingressResponseCap) {
    throw new BrainIssuanceFailure('unavailable');
  }
  const httpStatus = body.readUInt16BE(1);
  if (httpStatus < 100 || httpStatus > 599) throw new BrainIssuanceFailure('unavailable');
  return { status, httpStatus, payload: body.subarray(receiverReplyPrefixBytes) };
}

// E receipt that seals a backend result. The receiver builds it only from the authority ledger after the gate
// recorded a timely E bound to this dispatch, request and result digest; the adapter re-checks it against the bytes
// it sent and received before any byte of the result is used. Upper bound and deadline are authority milliseconds.
const counter = z.int().min(0).max(Number.MAX_SAFE_INTEGER);
const hex = z.string().regex(/^[0-9a-f]{64}$/);
export const ExecutionReceipt = z.strictObject({
  version: z.literal(1), dispatchId: z.uuid(), reservationId: z.uuid(), spendSequence: counter.min(1),
  requestDigest: hex, resultDigest: hex, outcome: z.literal('timely'),
  searchMode: z.enum(['CHUNKS', 'CHUNKS_LEXICAL']), executedUpper: counter, deadline: counter,
}).refine(receipt => receipt.executedUpper < receipt.deadline);
export type ExecutionReceipt = z.infer<typeof ExecutionReceipt>;

const sealMagic = Buffer.from('GBR1', 'ascii');
const sealPrefixBytes = sealMagic.length + 2;
const sealReceiptCap = 1_024;
// Equal to ingressResponseCap (ingress.ts), written out because ingress.ts imports this module (test pins equality).
export const sealedResultCap = 1_048_576;
export const sealedPayloadCap = sealedResultCap - sealPrefixBytes - sealReceiptCap;

export function sealResult(receipt: ExecutionReceipt, result: Uint8Array): Buffer {
  const parsed = ExecutionReceipt.safeParse(receipt);
  if (!parsed.success) throw new BrainIssuanceFailure('unavailable');
  const head = Buffer.from(JSON.stringify(parsed.data), 'utf8');
  if (head.length > sealReceiptCap || result.byteLength > sealedPayloadCap) throw new BrainIssuanceFailure('unavailable');
  const output = Buffer.alloc(sealPrefixBytes + head.length + result.byteLength);
  sealMagic.copy(output, 0);
  output.writeUInt16BE(head.length, sealMagic.length);
  head.copy(output, sealPrefixBytes);
  output.set(result, sealPrefixBytes + head.length);
  return output;
}

// Throws `unavailable` on any malformed seal: a result without an intact receipt is discarded, never used.
export function openSealedResult(bytes: Uint8Array): { receipt: ExecutionReceipt; result: Buffer } {
  const input = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (input.length < sealPrefixBytes || input.length > sealedResultCap
    || !input.subarray(0, sealMagic.length).equals(sealMagic)) throw new BrainIssuanceFailure('unavailable');
  const length = input.readUInt16BE(sealMagic.length);
  if (length === 0 || length > sealReceiptCap || sealPrefixBytes + length > input.length) {
    throw new BrainIssuanceFailure('unavailable');
  }
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(input.subarray(sealPrefixBytes, sealPrefixBytes + length)));
  } catch {
    throw new BrainIssuanceFailure('unavailable');
  }
  const receipt = ExecutionReceipt.safeParse(value);
  if (!receipt.success) throw new BrainIssuanceFailure('unavailable');
  return { receipt: receipt.data, result: input.subarray(sealPrefixBytes + length) };
}
