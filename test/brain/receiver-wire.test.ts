import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { ingressResponseCap } from '../../src/brain/ingress.ts';
import { decodeReceiverFrame, decodeReceiverReply, encodeReceiverFrame, encodeReceiverReply, openSealedResult, parseSearchBody,
  receiverBodyCap, receiverFrameCap, receiverFrameFixedBytes, sealedResultCap, sealResult, searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import type { ReceiverFrame } from '../../src/brain/receiver-wire.ts';

const dataset = '40970bfd-337f-45e5-9844-5df537179e54';
const search = { datasetIds: [dataset] as [string], searchType: 'CHUNKS' as const, queryText: 'seeded marker', topK: 3 };
const valid = (): ReceiverFrame => ({
  handle: Buffer.alloc(32, 7), claimId: '0f6c1c62-8d1a-4c7e-9f61-2a0e3c3b5e11', dispatchId: '9b1a8d0e-4b8f-4d2a-8e0c-6a5f1d2e3c4b',
  incarnation: 3n, deadline: 1_767_000_000_123, bearer: 'Bearer aaa.bbb.ccc', body: searchBodyBytes(search),
});
// The broker frame header (version, u32 length) wraps the receiver body.
const body = (frame: Buffer) => frame.subarray(5);

void test('B1 receiver frame round-trips every field and binds the exact body bytes', () => {
  const frame = encodeReceiverFrame(valid());
  assert.equal(frame.readUInt32BE(1), frame.length - 5);
  const decoded = decodeReceiverFrame(body(frame));
  const expected = valid();
  assert.deepEqual({ ...decoded, handle: Buffer.from(decoded.handle), body: Buffer.from(decoded.body) },
    { ...expected, handle: Buffer.from(expected.handle), body: Buffer.from(expected.body) });
  assert.equal(sha256(decoded.body), sha256(searchBodyBytes(search)));
  assert.deepEqual(parseSearchBody(decoded.body), search);
});

void test('B1 receiver frame rejects truncated, trailing, oversized and foreign frames', () => {
  const good = body(encodeReceiverFrame(valid()));
  const denied = { message: 'brain_read_denied' };
  assert.throws(() => decodeReceiverFrame(good.subarray(0, good.length - 1)), denied);
  assert.throws(() => decodeReceiverFrame(Buffer.concat([good, Buffer.from([0])])), denied);
  assert.throws(() => decodeReceiverFrame(good.subarray(0, receiverFrameFixedBytes - 1)), denied);
  for (const [offset, value] of [[0, 2], [1, 9]] as const) {
    const changed = Buffer.from(good);
    changed[offset] = value;
    assert.throws(() => decodeReceiverFrame(changed), denied);
  }
  assert.throws(() => encodeReceiverFrame({ ...valid(), handle: Buffer.alloc(31) }), denied);
  assert.throws(() => encodeReceiverFrame({ ...valid(), body: Buffer.alloc(receiverBodyCap + 1, 0x20) }), denied);
  assert.throws(() => encodeReceiverFrame({ ...valid(), bearer: 'Bearer ' + 'a'.repeat(16_385) }), denied);
  assert.throws(() => encodeReceiverFrame({ ...valid(), bearer: 'Basic abc' }), denied);
  assert.throws(() => encodeReceiverFrame({ ...valid(), claimId: 'not-a-uuid' }), denied);
  assert.throws(() => encodeReceiverFrame({ ...valid(), incarnation: 0n }), denied);
  assert.throws(() => encodeReceiverFrame({ ...valid(), deadline: 0 }), denied);
  assert.ok(good.length <= receiverFrameCap);
});

void test('B1 receiver search body accepts only the canonical single encoding', () => {
  const denied = { message: 'brain_read_denied' };
  const raw = searchBodyBytes(search).toString('utf8');
  assert.deepEqual(parseSearchBody(Buffer.from(raw)), search);
  for (const variant of [
    raw.replace('{', '{ '),
    JSON.stringify({ searchType: 'CHUNKS', datasetIds: [dataset], query: 'seeded marker', topK: 3 }),
    raw.replace('"topK":3', '"topK":3,"topK":4'),
    raw.replace('"topK":3', '"topK":3,"extra":1'),
    raw.replace('CHUNKS', 'GRAPH_COMPLETION'),
    raw.replace('"topK":3', '"topK":65'),
    raw.replace(dataset, 'x'),
    raw + '\n',
  ]) assert.throws(() => parseSearchBody(Buffer.from(variant)), denied, variant);
  assert.throws(() => parseSearchBody(Buffer.from([0xff, 0xfe])), denied);
});

void test('B1 receiver reply carries a status, an HTTP status and a capped payload', () => {
  const ok = decodeReceiverReply(body(encodeReceiverReply('ok', 200, Buffer.from('[]'))));
  assert.ok(ok.status === 'ok');
  assert.deepEqual({ ...ok, payload: Buffer.from(ok.payload).toString() }, { status: 'ok', httpStatus: 200, payload: '[]' });
  assert.deepEqual(decodeReceiverReply(body(encodeReceiverReply('denied'))), { status: 'denied' });
  assert.deepEqual(decodeReceiverReply(body(encodeReceiverReply('unavailable'))), { status: 'unavailable' });
  assert.throws(() => encodeReceiverReply('ok', 200, Buffer.alloc(1_048_577)), { message: 'brain_read_unavailable' });
  assert.throws(() => decodeReceiverReply(Buffer.from([0, 0])), { message: 'brain_read_unavailable' });
  assert.throws(() => decodeReceiverReply(Buffer.from([9])), { message: 'brain_read_unavailable' });
  assert.throws(() => decodeReceiverReply(Buffer.from([1, 0, 200])), { message: 'brain_read_unavailable' });
});

void test('B1 sealed result opens only with an intact, timely E receipt', () => {
  const result = Buffer.from('[{"dataset_id":"' + dataset + '","search_result":[]}]');
  const receipt = { version: 1 as const, dispatchId: valid().dispatchId, reservationId: 'f3a0c1d2-1111-4222-8333-944455556666',
    spendSequence: 7, requestDigest: sha256(searchBodyBytes(search)), resultDigest: sha256(result), outcome: 'timely' as const,
    searchMode: 'CHUNKS' as const, executedUpper: 1_767_000_000_000, deadline: 1_767_000_000_123 };
  assert.equal(sealedResultCap, ingressResponseCap);
  const sealed = sealResult(receipt, result);
  assert.deepEqual(openSealedResult(sealed), { receipt, result });
  const unavailable = { message: 'brain_read_unavailable' };
  assert.throws(() => sealResult({ ...receipt, executedUpper: receipt.deadline }, result), unavailable);
  assert.throws(() => openSealedResult(result), unavailable);
  const tampered = Buffer.from(sealed);
  tampered.writeUInt8(tampered.readUInt8(8) ^ 1, 8);
  assert.throws(() => openSealedResult(tampered), unavailable);
  assert.throws(() => openSealedResult(sealed.subarray(0, 10)), unavailable);
});
