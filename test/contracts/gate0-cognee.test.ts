import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Duplex, PassThrough } from 'node:stream';
import { text } from 'node:stream/consumers';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { CogneeClient } from '../../tools/gate0-cognee.ts';

const datasetId = '10000000-0000-4000-8000-000000000009';
const config = { token: 'gate0-principal', datasetId };
const root = fileURLToPath(new URL('../fixtures/brain-synthetic/', import.meta.url));
const schema = (mime: string, ...fields: string[]) => ({
  post: { requestBody: { content: { [mime]: { schema: {
    properties: Object.fromEntries(fields.map(field => [field, {}])),
  } } } } },
});

type Request = { path: string | undefined; method: string | undefined; auth: string | undefined; body: string };

function fixture(t: TestContext, paths: object, reply: (req: Request) => [number, unknown]) {
  const calls: Request[] = [];
  const server = createServer((req, res) => {
    void text(req).then(body => {
      const call = { path: req.url, method: req.method, auth: req.headers.authorization, body };
      const [status, value] = req.url === '/openapi.json' ? [200, { paths }] : reply(call);
      calls.push(call);
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value));
    }).catch(() => res.destroy());
  });
  // Feed the local HTTP server a duplex pair instead of opening a TCP listener.
  // Both sides still parse the serialized HTTP request and response, including multipart.
  const transport: typeof fetch = async (input, init) => {
    const outgoing = new globalThis.Request(input, init);
    const destination = new URL(outgoing.url);
    const body = Buffer.from(await outgoing.arrayBuffer());
    const headers = Object.fromEntries(outgoing.headers);
    headers['content-length'] = String(body.length);
    headers.connection = 'close';
    return new Promise<Response>((resolve, reject) => {
      const upstream = new PassThrough();
      const downstream = new PassThrough();
      const peer = Duplex.from({ readable: upstream, writable: downstream });
      const socket = Duplex.from({ readable: downstream, writable: upstream });
      const destroy = () => { peer.destroy(); socket.destroy(); };
      server.emit('connection', peer);
      const client = request(destination, {
        method: outgoing.method, headers, createConnection: () => socket, signal: outgoing.signal,
      }, response => {
        void text(response).then(result => resolve(new Response(result, { status: response.statusCode ?? 500 })))
          .catch(reject).finally(destroy);
      });
      client.on('error', error => { destroy(); reject(error); });
      client.end(body);
    });
  };
  t.after(() => server.close());
  return { calls, client: new CogneeClient('http://127.0.0.1', transport) };
}

const ingestPaths = {
  '/api/v1/add': schema('multipart/form-data', 'data', 'datasetId'),
  '/api/v1/cognify': schema('application/json', 'datasetIds', 'runInBackground'),
};

void test('Gate 0 upload verifies fixture digests and uses the same principal and UUID for add and cognify', async t => {
  const { client, calls } = fixture(t, ingestPaths, req => req.path === '/api/v1/add'
    ? [200, {}] : [200, [{ status: 'PipelineRunCompleted' }]]);
  await client.ingest(config, root);
  const [add, cognify] = calls.filter(call => call.method === 'POST');
  assert.equal(add?.path, '/api/v1/add');
  assert.equal(add.auth, 'Bearer gate0-principal');
  assert.match(add.body, new RegExp('name="datasetId"\\r\\n\\r\\n' + datasetId));
  assert.equal(Array.from(add.body.matchAll(/name="data"; filename="[^"]+"/g)).length, 6);
  assert.doesNotMatch(add.body, /name="datasetName"/);
  assert.equal(cognify?.path, '/api/v1/cognify');
  assert.equal(cognify.auth, add.auth);
  assert.deepEqual(JSON.parse(cognify.body), { datasetIds: [datasetId], runInBackground: false });
});

// Field names of the pinned Cognee 1.6.10 OpenAPI (sha256 03806e12…): the query field is `query`.
const searchPaths = { '/api/v1/search': schema('application/json', 'datasetIds', 'searchType', 'query') };

void test('Gate 0 sends exactly 100 CHUNKS searches with the configured UUID and bearer token', async t => {
  const { client, calls } = fixture(t, searchPaths, () => [200, []]);
  const timings: number[] = [];
  await client.searches(config, ms => timings.push(ms));
  const searches = calls.filter(call => call.path === '/api/v1/search');
  assert.equal(timings.length, 100);
  assert.equal(searches.length, 100);
  for (const call of searches) {
    assert.equal(call.auth, 'Bearer gate0-principal');
    assert.deepEqual(JSON.parse(call.body), {
      datasetIds: [datasetId], searchType: 'CHUNKS', query: 'What is the latest GoGo decision?',
    });
  }
});

void test('Gate 0 fails closed on missing scope and makes no fallback search after HTTP denial', async t => {
  const { client, calls } = fixture(t, searchPaths, () => [403, { detail: 'private' }]);
  await assert.rejects(client.searches({ token: config.token, datasetId: 'name-only' }, () => {}), /dataset UUID/);
  await assert.rejects(client.searches({ datasetId }, () => {}), /principal credential/);
  assert.equal(calls.length, 0);
  await assert.rejects(client.searches(config, () => {}), /HTTP 403/);
  assert.equal(calls.filter(call => call.method === 'POST').length, 1);
});

void test('Gate 0 rejects a cognify acknowledgement without completion', async t => {
  const { client } = fixture(t, ingestPaths, req => req.path === '/api/v1/add'
    ? [200, {}] : [200, { status: 'started' }]);
  await assert.rejects(client.ingest(config, root), /did not confirm completion/);
});

void test('Gate 0 bootstrap uses distinct generated credentials and retains only the scoped principal config', async t => {
  const { client, calls } = fixture(t, {
    '/api/v1/datasets': schema('application/json', 'name'),
  }, req => {
    if (req.path === '/api/v1/auth/register') return [201, {}];
    if (req.path === '/api/v1/auth/login') return [200, { access_token: config.token }];
    return [201, { id: datasetId }];
  });
  assert.deepEqual(await client.bootstrap(), config);
  const [register, login, create] = calls.filter(call => call.method === 'POST');
  const principal: unknown = JSON.parse(register?.body ?? '{}');
  assert.ok(principal && typeof principal === 'object' && 'email' in principal && 'password' in principal);
  // Cognee's EmailStr rejects special-use names such as .invalid; the Owner designated this address.
  assert.equal(principal.email, 'namnh@gogo.id.vn');
  const form = new URLSearchParams(login?.body);
  assert.equal(form.get('username'), principal.email);
  assert.equal(form.get('password'), principal.password);
  assert.equal(create?.auth, 'Bearer ' + config.token);
  assert.match(create.body, /"name":"gate0-[a-f0-9]+"/);
});

void test('Gate 0 CLI saves bootstrap credentials only to a private file and redacts failures', () => {
  const directory = mkdtempSync(join(tmpdir(), 'gate0-client-'));
  try {
    const output = join(directory, 'principal.json');
    const paths = { '/api/v1/datasets': schema('application/json', 'name') };
    // Stub the child process fetch before loading the real CLI. No sockets are opened.
    const stub = `globalThis.fetch = async url => {
      const pathname = new URL(url).pathname;
      if (pathname === '/openapi.json') return Response.json({ paths: ${JSON.stringify(paths)} });
      if (pathname === '/api/v1/auth/login') return Response.json({ access_token: ${JSON.stringify(config.token)} });
      return Response.json({ id: ${JSON.stringify(datasetId)} });
    };`;
    const cli = fileURLToPath(new URL('../../tools/gate0-cognee.ts', import.meta.url));
    const args = ['--no-warnings', '--import', 'data:text/javascript,' + encodeURIComponent(stub), cli];
    const created = spawnSync(process.execPath, [...args, 'bootstrap', output], { encoding: 'utf8' });
    assert.equal(created.status, 0);
    assert.equal(created.stdout + created.stderr, '');
    assert.equal(statSync(output).mode & 0o777, 0o600);
    assert.deepEqual(JSON.parse(readFileSync(output, 'utf8')), config);

    const existing = spawnSync(process.execPath, [...args, 'bootstrap', output], { encoding: 'utf8' });
    const malformed = spawnSync(process.execPath, [...args, 'search'], { input: config.token, encoding: 'utf8' });
    for (const result of [existing, malformed]) {
      assert.equal(result.status, 1);
      assert.equal(result.stdout, '');
      assert.equal(result.stderr.trim(), 'Cognee request or contract check failed');
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

void test('Gate 0 Compose keeps the Cognee model cache offline and read-only', () => {
  const compose = readFileSync(new URL('../../deploy/cognee/compose.yml', import.meta.url), 'utf8');
  const cognee = compose.match(/^  cognee:\r?\n((?: {4}.*\r?\n)*)/m)?.[1];
  assert.ok(cognee, 'Cognee service is missing');
  assert.match(cognee, /^ {6}FASTEMBED_CACHE_PATH: \/models\/hub\r?$/m);
  assert.match(cognee, /^ {6}HF_HUB_OFFLINE: (?:"1"|'1')\r?$/m);
  assert.match(cognee, /^ {6}- models:\/models:ro\r?$/m);
});

void test('Gate 0 preflight, sampler and teardown regressions pass without host or Docker access', () => {
  const suite = fileURLToPath(new URL('../../deploy/cognee/gate0_test.py', import.meta.url));
  const result = spawnSync('python3', ['-IB', suite], { encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});
