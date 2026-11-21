import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Provider, WARMUP_QUERY } from '../brain-real/provider.ts';

// Owner 2026-11-21 (option A): each counted search is preceded by exactly one re-warm of the same
// dataset, with the dataset owner's credential, after a marker inside the open window, and the
// re-warm is never counted as a measured search.
void test('brain-real re-warms the searched dataset once, as its owner, right before the counted search', async t => {
  const endpoint = 'https://brain-real.invalid';
  const owner = { id: '7c1b1b5e-2f6a-4c55-9a43-0d5c2e1f6a01', token: 'owner.token' };
  const reader = { id: '7c1b1b5e-2f6a-4c55-9a43-0d5c2e1f6a02', token: 'reader.token' };
  const datasetIds = ['11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222',
    '44444444-4444-4444-8444-444444444444'];
  const log: { path: string; authorization: string | null; body: unknown }[] = [];
  const spec = { paths: {
    '/api/v1/search': { post: { requestBody: { content: { 'application/json': { schema: { properties: {
      datasetIds: {}, searchType: {}, query: {}, topK: {},
    } } } } } } },
    '/api/v1/datasets': { post: { requestBody: { content: { 'application/json': { schema: { properties: { name: {} } } } } } } },
  } };
  let created = 0;
  let slowRewarm = false;
  t.mock.method(globalThis, 'fetch', async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init);
    const path = new URL(request.url).pathname;
    const text = request.method === 'GET' ? '' : await request.text();
    log.push({ path, authorization: request.headers.get('authorization'), body: text ? JSON.parse(text) as unknown : null });
    if (path === '/openapi.json') return new Response(JSON.stringify(spec));
    if (path === '/api/v1/datasets') return new Response(JSON.stringify({ id: datasetIds[created++] }));
    if (path === '/api/v1/search') {
      // A slow re-warm (owner credential) must not count toward the counted search's elapsedMs.
      if (request.headers.get('authorization') === 'Bearer owner.token' && slowRewarm) {
        await new Promise(resolve => setTimeout(resolve, 300));
      }
      return new Response('[]', { status: request.headers.get('authorization') === 'Bearer denied.token' ? 403 : 200 });
    }
    return new Response(null, { status: 404 });
  });
  const provider = new Provider(endpoint, 1000, 1000);
  const { sha256 } = await import('../../src/contracts/digests.ts');
  await provider.discover(sha256(Buffer.from(JSON.stringify(spec))));
  const first = await provider.dataset(owner);
  const second = await provider.dataset(owner);
  log.length = 0;

  await assert.rejects(provider.search(reader, first.id, 'CHUNKS', 'canary'), /rewarm_target_unknown/, 'needs an open window');
  assert.equal(log.length, 0);
  provider.window = 'BR-03';
  const traced = await provider.traceSearch(second, reader, () => provider.search(reader, second.id, 'CHUNKS', 'canary'));
  assert.equal(traced.searches, 1, 'the re-warm is not a measured search');
  assert.ok(traced.scoped);
  assert.deepEqual(log.map(entry => entry.path), ['/brain-real/BR-03/rewarm', '/api/v1/search', '/api/v1/search']);
  assert.deepEqual(log[1], { path: '/api/v1/search', authorization: 'Bearer owner.token',
    body: { datasetIds: [second.id], searchType: 'CHUNKS', query: WARMUP_QUERY, topK: 1 } });
  assert.deepEqual(log[2], { path: '/api/v1/search', authorization: 'Bearer reader.token',
    body: { datasetIds: [second.id], searchType: 'CHUNKS', query: 'canary', topK: 8 } });
  assert.equal(provider.rewarms.length, 1);

  // An unscoped search re-warms the caller's only dataset; two owned datasets are ambiguous.
  await assert.rejects(provider.search(owner, undefined, 'CHUNKS', 'canary'), /rewarm_target_ambiguous/);
  const solo = { id: '7c1b1b5e-2f6a-4c55-9a43-0d5c2e1f6a03', token: 'solo.token' };
  const own = await provider.dataset(solo);
  log.length = 0;
  await provider.search(solo, undefined, 'CHUNKS', 'canary');
  assert.deepEqual(log.map(entry => [entry.path, entry.authorization]), [['/brain-real/BR-03/rewarm', null],
    ['/api/v1/search', 'Bearer solo.token'], ['/api/v1/search', 'Bearer solo.token']]);
  assert.deepEqual((log[1]?.body as { datasetIds: string[] }).datasetIds, [own.id]);
  assert.equal((log[2]?.body as { datasetIds?: string[] }).datasetIds, undefined, 'the counted search stays unscoped');
  log.length = 0;
  await assert.rejects(provider.rewarm('33333333-3333-4333-8333-333333333333'), /rewarm_target_unknown/);
  await provider.rewarm(first.id);
  assert.deepEqual(log.map(entry => [entry.path, entry.authorization]),
    [['/brain-real/BR-03/rewarm', null], ['/api/v1/search', 'Bearer owner.token']]);
  assert.deepEqual((log[1]?.body as { datasetIds: string[] }).datasetIds, [first.id]);
  assert.equal(provider.rewarms.length, 3);

  // R69-F-02: elapsedMs times the counted request alone, for a 200 and for a denial.
  slowRewarm = true;
  const ok = await provider.search(reader, first.id, 'CHUNKS', 'canary');
  const deniedSearch = await provider.search({ id: reader.id, token: 'denied.token' }, first.id, 'CHUNKS', 'canary');
  assert.equal(deniedSearch.status, 403);
  for (const result of [ok, deniedSearch]) {
    assert.ok(Number.isInteger(result.elapsedMs) && result.elapsedMs >= 0 && result.elapsedMs < 250,
      'excludes the 300 ms re-warm: ' + String(result.elapsedMs));
  }
  assert.ok(provider.rewarms.slice(-2).every(ms => ms >= 290), 'the re-warm itself was slow');
});
