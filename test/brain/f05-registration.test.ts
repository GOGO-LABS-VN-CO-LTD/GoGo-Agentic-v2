import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { f05NativeEmail, f05RegistrationsFromGraph } from '../integration/brain-f05-stack.ts';

// #576 B1 oracle design decision 5. The real export runs against Cognee's persisted chunks in the F-05 lane; this
// pins the mapping it feeds into the D2 registration overrides, and every way it must fail setup instead of
// registering a guess.
const documents = [
  { name: 'tenant-a.txt', text: 'Alpha tenant decision: ship the ferry on Tuesday.\n\nAlpha keeps the harbour key.' },
  { name: 'tenant-b.txt', text: 'Beta tenant decision: hold the ferry until Friday.' },
];
const chunk = (id: string, text: string, chunkIndex: number, documentId: string) =>
  ({ id, type: 'DocumentChunk', label: 'chunk', properties: { text, chunk_index: chunkIndex, document_id: documentId } });
const docA = '0b7d2f0e-6a1c-4d1e-9f3a-5c2b8e4d6a10';
const docB = '0b7d2f0e-6a1c-4d1e-9f3a-5c2b8e4d6a11';
const passageA = 'Alpha keeps the harbour key.';
const passageB = documents[1]!.text;
const graph = { nodes: [
  { id: '9e0d6c1a-2b3f-4a5e-8d7c-6b5a4f3e2d10', type: 'Document', label: 'tenant-a', properties: {} },
  chunk('9e0d6c1a-2b3f-4a5e-8d7c-6b5a4f3e2d11', passageA, 1, docA),
  chunk('9e0d6c1a-2b3f-4a5e-8d7c-6b5a4f3e2d12', passageB, 0, docB),
], edges: [] };

void test('B1 F-05 registration maps persisted chunks to exact passages and refuses ambiguity', () => {
  const start = Buffer.byteLength(documents[0]!.text.slice(0, documents[0]!.text.indexOf(passageA)));
  assert.deepEqual(f05RegistrationsFromGraph(graph, documents), [
    { chunkId: '9e0d6c1a-2b3f-4a5e-8d7c-6b5a4f3e2d11', providerDocumentId: docA, chunkIndex: 1,
      passageDigest: sha256(Buffer.from(passageA)), spanStart: start, spanEnd: start + Buffer.byteLength(passageA),
      sourceName: 'tenant-a.txt' },
    { chunkId: '9e0d6c1a-2b3f-4a5e-8d7c-6b5a4f3e2d12', providerDocumentId: docB, chunkIndex: 0,
      passageDigest: sha256(Buffer.from(passageB)), spanStart: 0, spanEnd: Buffer.byteLength(passageB),
      sourceName: 'tenant-b.txt' },
  ]);
  const refuse = (nodes: unknown[], docs = documents, message = /f05 registration/) =>
    assert.throws(() => f05RegistrationsFromGraph({ nodes }, docs), message);
  const [, a, b] = graph.nodes as [unknown, ReturnType<typeof chunk>, ReturnType<typeof chunk>];
  refuse([b], documents, /a seed source produced no chunk/);
  refuse([], documents, /no persisted chunks/);
  refuse([a, b, a], documents, /duplicate chunk id/);
  refuse([a, chunk('9e0d6c1a-2b3f-4a5e-8d7c-6b5a4f3e2d13', 'Gamma, not seeded.', 0, docB)], documents, /no seed source or to several/);
  refuse([a, b], [...documents, { name: 'copy.txt', text: passageB }], /no seed source or to several/);
  refuse([chunk(a.id, 'ferry', 0, docA), b], documents, /no seed source or to several|repeats inside a source/);
  refuse([chunk(a.id, 'Alpha', 0, docA), b], documents, /repeats inside a source/);
  for (const broken of [{ ...a, id: 'not-a-uuid' }, { ...a, properties: { ...a.properties, text: '' } },
    { ...a, properties: { ...a.properties, chunk_index: -1 } }, { ...a, properties: { ...a.properties, chunk_index: '1' } },
    { ...a, properties: { ...a.properties, document_id: undefined } }]) {
    refuse([broken, b], documents, /lacks id, text, chunk_index or document_id/);
  }
  assert.throws(() => f05RegistrationsFromGraph({}, documents), /no nodes/);
  // Decision 6 override: a reserved non-deliverable address that Cognee's EmailStr accepts (no `.invalid`/`.test`).
  assert.equal(f05NativeEmail, 'brain-native@f05.example.org');
});
