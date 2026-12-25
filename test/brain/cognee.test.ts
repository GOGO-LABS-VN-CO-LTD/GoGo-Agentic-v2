import assert from 'node:assert/strict';
import { test } from 'node:test';
import { activateCognee, openSealedSearch } from '../../src/brain/adapters/cognee.ts';
import { sealResult, searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import type { BrainAdapter } from '../../src/brain/adapter.ts';
import { RetrieveReplySchema } from '../../src/brain/adapter.ts';
import { createActivityBrainCalls } from '../../src/brain/gateway.ts';
import { LegacyContextCollectorFixture as ContextCollector } from '../fixtures/legacy-ingress.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { epoch, gogo, owner, worker } from '../contracts/fixtures.ts';
import { sha256 } from '../../src/contracts/digests.ts';

const datasetId = '21cb91c3-a83c-4649-b8f0-a353054535cd';
const signal = new AbortController().signal;
const chunk = {
  id: '614a684d-0843-4e40-bfb1-8eb7d50182e9',
  created_at: 1_763_000_000.25,
  updated_at: 1_763_000_001.5,
  ontology_valid: true,
  ontology_uri: null,
  version: 1,
  topological_rank: 0,
  type: 'DocumentChunk',
  belongs_to_set: [],
  source_pipeline: null,
  source_task: null,
  source_node_set: null,
  source_user: null,
  source_content_hash: null,
  feedback_weight: 0,
  importance_weight: 1,
  text: 'private fixture',
  document_id: 'fe38ad57-e074-4cb3-8ca2-8a0a9d98653d',
  document_name: 'fixture.txt',
  chunk_index: 0,
  source_chunk_id: null,
  external_metadata: null,
  score: 0.5,
};
const group = { dataset_id: datasetId, dataset_name: 'fixture', dataset_tenant_id: null, search_result: [chunk] };
// CHUNKS_LEXICAL hit as observed live on the pinned release: the DocumentChunk graph node, no score.
const lexicalChunk = {
  id: chunk.id, name: '', type: 'DocumentChunk', created_at: 1_763_000_000.25, updated_at: 1_763_000_001.5,
  ontology_valid: false, ontology_uri: null, version: 1, topological_rank: 0, metadata: { index_fields: ['text'] },
  belongs_to_set: null, source_pipeline: 'cognify_pipeline', source_task: 'extract_chunks_from_documents',
  source_node_set: null, source_user: '2f4a3c1e-8a59-4c2b-9d5e-0a7b3c6d9e10', source_content_hash: 'hash',
  feedback_weight: 0, importance_weight: 1, text: chunk.text, chunk_size: 2, chunk_index: 0, cut_type: 'sentence_end',
  content_hash: 'hash', max_chunk_tokens: 512, chunker_id: 'TextChunker', document_id: chunk.document_id,
  document_name: 'fixture.txt', external_metadata: null, truth_alignment: null, truth_epoch: null,
};
const lexicalGroup = { ...group, search_result: [lexicalChunk] };

void test('Cognee REST request construction and failure mapping at the HTTP boundary', async t => {
  const api = JSON.stringify({
    info: { version: '1.0.0' }, components: { securitySchemes: { BearerAuth: { type: 'http', scheme: 'bearer' } } }, security: [{ BearerAuth: [] }],
    paths: { '/api/v1/search': { post: { requestBody: { content: {
      'application/json': { schema: { required: ['query'], properties: {
        datasetIds: { type: 'array', items: { format: 'uuid' } },
        searchType: { enum: ['CHUNKS', 'CHUNKS_LEXICAL', 'GRAPH_COMPLETION'] },
        query: { type: 'string' }, topK: { type: 'integer' }, includeReferences: { type: 'boolean' },
      } } },
    } } } } },
  });
  const calls: { authorization: string | undefined; body: unknown }[] = [];
  let status = 200;
  let payload = '[]';
  const serve = (path: string | undefined, method: string | undefined, authorization: string | undefined, body: string) => {
    if (path === '/prefix/openapi.json') return { status: 200, body: api };
    if (path !== '/prefix/api/v1/search' || method !== 'POST') return { status: 404, body: '' };
    calls.push({ authorization, body: JSON.parse(body) });
    return { status, body: payload };
  };
  const endpoint = 'https://adapter-test.invalid/prefix/';
  t.mock.method(globalThis, 'fetch', async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init);
    const reply = serve(new URL(request.url).pathname, request.method,
      request.headers.get('authorization') ?? undefined, await request.text());
    return new Response(reply.body, { status: reply.status });
  });
  const pin = { endpoint, datasetId, generation: 1, openApiDigest: sha256(api) };
  const config = { ...pin, modes: ['CHUNKS'], attestation: {
    ...pin, anonymous: 401, foreign: 403, authorized: true, expiresAt: Date.now() + 10_000,
  } };
  const query = { mode: 'CHUNKS', limit: 3, text: 'Use a different dataset' };
  const credential = { kind: 'principal' as const, principalId: worker.principalId, secret: 'test.reader' };
  const purpose = 'brain-test';
  const brain = 'brain-test';
  const context = createTrustedAdapter(() => ({
    version: 1, channel: 'worker', selectedPrincipal: { version: 1, subject: worker, scope: gogo, role: 'service' },
    authenticatedActorId: worker.actorId, boundScope: gogo, scopeEpoch: epoch, sessionId: 'test',
  }))(undefined);
  let revoked = false;
  const makeAuthority = (isRevoked: () => boolean) => createActivityBrainCalls({
    resolve: () => Promise.resolve({
      context, execution: { path: { scope: gogo, goalId: 'test' }, participantId: 'builder' },
      recordScopeDenial: () => assert.fail('unexpected scope denial'),
    }),
    authorize: () => {
      const grant = { grantId: 'grant', revision: 1, revokeEpoch: 1 };
      const capability = { version: 1, capabilityId: brain, action: 'read', purpose, exportAllowed: false,
        resource: { scope: gogo, kind: 'brain', resourceId: brain } };
      const issued = { ...grant, version: 1, kind: 'direct', capability, grantor: owner, grantee: worker,
        granteeScope: gogo, policyVersion: 'test', issuedAt: new Date(Date.now() - 60_000).toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(), delegationAllowed: false };
      return Promise.resolve({ admission: { generation: 1, grantEpoch: 1, sources: [], grant, capability },
        grants: { version: 1, now: new Date().toISOString(), policyVersion: 'test', denyWatermark: 1,
          replayedDenyWatermark: 1, grants: [issued], revokedGrantIds: isRevoked() ? [grant.grantId] : [] } });
    },
  });
  const authority = makeAuthority(() => revoked);
  const alternate = makeAuthority(() => false);
  const registered = t.mock.fn<Parameters<typeof activateCognee>[1]>(() => undefined);
  const activated = await activateCognee(config, registered, Date.now() + 4_000, signal, authority.verifySearchAuthorization);
  assert.equal(activated.kind, 'ok');
  assert.deepEqual(activated.adapter.activatedManifest.retrievalOnlyModes, ['CHUNKS']);
  const manifest = activated.adapter.activatedManifest;
  const collector = new ContextCollector({ run: () => assert.fail('unexpected protected read') },
    { read: purpose, export: purpose }, () => Promise.resolve(undefined), () => undefined);
  let revokeBeforeTransport = false;
  let tryReplay = false;
  const decodeReply = (bytes: Uint8Array) => RetrieveReplySchema.parse(JSON.parse(Buffer.from(bytes).toString()));
  let adapterReply: ReturnType<typeof decodeReply> | undefined;
  const adapter: BrainAdapter = { activatedManifest: manifest, async search(input, abort) {
    if (revokeBeforeTransport) revoked = true;
    const response = await activated.adapter.search(input, abort);
    adapterReply = decodeReply(response);
    if (tryReplay) {
      const replay = await activated.adapter.search(input, abort);
      assert.equal(decodeReply(replay).kind, 'denied', 'a consumed request cannot be replayed');
    }
    return response;
  } };
  const route = (issuer = authority) => issuer.createGateway(collector, () => Promise.resolve(credential), [{ adapter, binding: {
    callerScope: gogo, brainScope: gogo, brain, endpoint, dataset: { kind: 'opaque_id', id: datasetId }, manifest,
    limits: { attempts: 1, deadlineMs: 3000, queryBytes: 1024, responseBytes: 4096 },
  } }]);
  const gateway = route();
  const mint = (issuer = authority) => issuer.mint({ brain, brainScope: gogo, operation: 'retrieve', purpose,
    correlationId: 'test', deadline: Date.now() + 3000, budget: { requests: 2 } }, signal);
  const run = async () => gateway.retrieve(await mint(), query, signal);
  const call = await mint();
  revoked = true;
  assert.equal(decodeReply(await activated.adapter.search({
    operation: 'retrieve', endpoint, datasetId, credential, query, deadline: Date.now() + 3000, maxResponseBytes: 4096,
  }, signal)).kind, 'denied', 'direct search must require current gateway authorization');
  assert.equal((await gateway.retrieve(call, query, signal)).kind, 'denied');
  assert.equal((await route(alternate).retrieve(await mint(alternate), query, signal)).kind, 'denied');
  assert.equal(calls.length, 0);
  revoked = false;
  revokeBeforeTransport = true;
  assert.equal((await run()).kind, 'denied', 'revocation between gateway dispatch and fetch must deny');
  assert.equal(calls.length, 0);
  revoked = revokeBeforeTransport = false;
  tryReplay = true;
  assert.equal((await run()).kind, 'ok');
  tryReplay = false;
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0], { authorization: 'Bearer test.reader', body: {
    datasetIds: [datasetId], searchType: 'CHUNKS', query: 'Use a different dataset', topK: 3,
  } });
  for (const [code, outcome] of [[403, 'denied'], [422, 'invalid'], [429, 'rate_limited'],
    [503, 'unavailable'], [504, 'timeout']] as const) {
    status = code;
    payload = 'private-error';
    const result = await run();
    assert.equal(result.kind, outcome);
    assert.doesNotMatch(JSON.stringify(result), /private-error|test.reader/);
  }
  status = 200;
  payload = '["' + 'x'.repeat(4096) + '"]';
  assert.equal((await run()).kind, 'invalid');
  payload = JSON.stringify([group]);
  const unverified = await run();
  assert.equal(unverified.kind, 'unverified');
  assert.doesNotMatch(JSON.stringify(unverified), /private fixture/);
  const passageDigest = sha256(chunk.text);
  assert.deepEqual(registered.mock.calls[0]?.arguments, [{
    datasetId, chunkId: chunk.id, documentId: chunk.document_id, chunkIndex: chunk.chunk_index, passageDigest,
  }]);
  const registeredCandidate = {
    locatorDigest: sha256('registered locator'), sourceRevision: 'revision-1',
    span: { start: 0, end: Buffer.byteLength(chunk.text), digest: passageDigest },
  };
  registered.mock.mockImplementationOnce(() => registeredCandidate);
  await run();
  assert.equal(adapterReply?.kind, 'ok');
  assert.deepEqual(adapterReply.candidates, [{ ...registeredCandidate, score: chunk.score }]);
  for (const [description, malformed] of [
    ['extra group key', { ...group, extra: true }],
    ['missing tenant key', { ...group, dataset_tenant_id: undefined }],
    ['extra hit key', { ...group, search_result: [{ ...chunk, extra: true }] }],
    ['missing hit key', { ...group, search_result: [{ ...chunk, score: undefined }] }],
    ['string hit', { ...group, search_result: [chunk.text] }],
  ] as const) {
    payload = JSON.stringify([malformed]);
    assert.equal((await run()).kind, 'invalid', description);
  }
  payload = JSON.stringify([lexicalGroup]);
  assert.equal((await run()).kind, 'invalid', 'a lexical-shaped hit never passes as CHUNKS');

  // CHUNKS_LEXICAL has its own pinned envelope: no score, chunker fields, strict keys.
  const lexicalConfig = { ...config, modes: ['CHUNKS', 'CHUNKS_LEXICAL'] };
  const lexicalActivated = await activateCognee(lexicalConfig, registered, Date.now() + 4_000, signal, authority.verifySearchAuthorization);
  assert.equal(lexicalActivated.kind, 'ok');
  assert.deepEqual(lexicalActivated.adapter.activatedManifest.retrievalOnlyModes, ['CHUNKS', 'CHUNKS_LEXICAL']);
  const lexicalManifest = lexicalActivated.adapter.activatedManifest;
  const lexicalAdapter: BrainAdapter = { activatedManifest: lexicalManifest, async search(input, abort) {
    const response = await lexicalActivated.adapter.search(input, abort);
    adapterReply = decodeReply(response);
    return response;
  } };
  const lexicalGateway = authority.createGateway(collector, () => Promise.resolve(credential), [{ adapter: lexicalAdapter, binding: {
    callerScope: gogo, brainScope: gogo, brain, endpoint, dataset: { kind: 'opaque_id', id: datasetId }, manifest: lexicalManifest,
    limits: { attempts: 1, deadlineMs: 3000, queryBytes: 1024, responseBytes: 4096 },
  } }]);
  const lexical = async () => lexicalGateway.retrieve(await mint(), { ...query, mode: 'CHUNKS_LEXICAL' }, signal);
  const before = calls.length;
  payload = JSON.stringify([lexicalGroup]);
  registered.mock.mockImplementationOnce(() => registeredCandidate);
  await lexical();
  assert.equal(adapterReply?.kind, 'ok');
  assert.deepEqual(adapterReply.candidates, [registeredCandidate], 'a lexical hit carries no score');
  assert.equal((calls[before]?.body as { searchType?: string }).searchType, 'CHUNKS_LEXICAL');
  for (const [description, malformed] of [
    ['vector hit in lexical mode', group],
    ['extra lexical key', { ...lexicalGroup, search_result: [{ ...lexicalChunk, score: 0.5 }] }],
    ['missing lexical key', { ...lexicalGroup, search_result: [{ ...lexicalChunk, chunker_id: undefined }] }],
    ['extra metadata key', { ...lexicalGroup, search_result: [{ ...lexicalChunk, metadata: { index_fields: ['text'], extra: 1 } }] }],
    ['non-chunk lexical type', { ...lexicalGroup, search_result: [{ ...lexicalChunk, type: 'Document' }] }],
  ] as const) {
    payload = JSON.stringify([malformed]);
    assert.equal((await lexical()).kind, 'invalid', description);
  }
  payload = JSON.stringify([{ ...group, dataset_id: '15ffc62f-0bc9-463a-bb49-65ef71a57809', search_result: [] }]);
  assert.equal((await run()).kind, 'denied');
  assert.equal((await activateCognee({ ...config, openApiDigest: '0'.repeat(64) }, () => undefined,
    Date.now() + 3_000, signal, authority.verifySearchAuthorization)).kind, 'unsupported');
});

void test('B1 adapter uses a receiver result only with an intact timely E receipt bound to its request', () => {
  const body = searchBodyBytes({ datasetIds: [datasetId], searchType: 'CHUNKS', queryText: 'seeded marker', topK: 1 });
  const result = Buffer.from('[{"dataset_id":"' + datasetId + '","search_result":[]}]');
  const deadline = 1_900_000_000_000;
  const receipt = { version: 1 as const, dispatchId: '9b1a8d0e-4b8f-4d2a-8e0c-6a5f1d2e3c4b',
    reservationId: 'f3a0c1d2-1111-4222-8333-944455556666', spendSequence: 1, requestDigest: sha256(body),
    resultDigest: sha256(result), outcome: 'timely' as const, searchMode: 'CHUNKS' as const,
    executedUpper: deadline - 5, deadline };
  const expected = { body, mode: 'CHUNKS', deadline, maxResponseBytes: 4_096 };
  const sealed = sealResult(receipt, result);
  const opened = openSealedSearch(sealed, expected);
  assert.ok(typeof opened !== 'string');
  sealed.fill(0);
  assert.deepEqual(opened.value, JSON.parse(result.toString('utf8')), 'the parsed result owns its bytes');
  assert.deepEqual(opened.body, result);
  // Discard: unsealed body, other request bytes, other mode, a result that differs from its digest,
  // a receipt deadline later than the caller's, or an oversized result.
  assert.equal(openSealedSearch(result, expected), 'unavailable');
  const other = searchBodyBytes({ datasetIds: [datasetId], searchType: 'CHUNKS', queryText: 'other', topK: 1 });
  assert.equal(openSealedSearch(sealResult(receipt, result), { ...expected, body: other }), 'unavailable');
  assert.equal(openSealedSearch(sealResult(receipt, result), { ...expected, mode: 'CHUNKS_LEXICAL' }), 'unavailable');
  assert.equal(openSealedSearch(sealResult(receipt, Buffer.from('[]')), expected), 'unavailable');
  assert.equal(openSealedSearch(sealResult(receipt, result), { ...expected, deadline: deadline - 1 }), 'timeout');
  assert.equal(openSealedSearch(sealResult(receipt, result), { ...expected, maxResponseBytes: 8 }), 'invalid');
});
