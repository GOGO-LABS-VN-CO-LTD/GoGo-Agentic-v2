import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { GitHub } from '../../tools/trusted-admission/github.ts';
import type { Run } from '../../tools/trusted-admission/github.ts';

const repoApi = 'https://api.github.com/repos/example/repository';
const token = 'offline-test-token';
const storageHostname = 'storage.example.test';
const signedUrl = (attempt: number) => `https://${storageHostname}/artifact.zip?signature=offline-${attempt}`;
const repositoryId = 819;
const artifactId = 700;
const run: Run = {
  id: 900, run_attempt: 1, workflow_id: 12, path: '.github/workflows/trusted-admission-executor.yml',
  event: 'workflow_run', status: 'completed', conclusion: 'success', head_sha: 'c'.repeat(40), head_branch: 'develop',
  repository: { id: repositoryId }, head_repository: { id: repositoryId },
};
const name = `admission-result-${run.run_attempt}`;
const manifest = JSON.stringify({ controllerArtifact: { runId: 800, attempt: 1 } });
// Stored ZIP with one manifest.json containing the manifest above.
const bytes = Buffer.from(
  'UEsDBBQAAAAAAAAAIQDxPrQ7MAAAADAAAAANAAAAbWFuaWZlc3QuanNvbnsiY29udHJvbGxlckFydGlmYWN0Ijp7' +
  'InJ1bklkIjo4MDAsImF0dGVtcHQiOjF9fVBLAQIUAxQAAAAAAAAAIQDxPrQ7MAAAADAAAAANAAAAAAAAAAAAAACA' +
  'AQAAAABtYW5pZmVzdC5qc29uUEsFBgAAAAABAAEAOwAAAFsAAAAAAA==', 'base64');
const digest = (value: string | Uint8Array) => createHash('sha256').update(value).digest('hex');

function serveArtifact(t: TestContext, outcomes: (number | Error)[],
  { listedDigest, listingStatus = 200 }: { listedDigest?: string; listingStatus?: number } = {}) {
  for (const [key, value] of Object.entries({
    GITHUB_API_URL: 'https://api.github.com', GITHUB_REPOSITORY: 'example/repository',
    GITHUB_REPOSITORY_ID: String(repositoryId), GH_TOKEN: token,
  })) {
    const original = process.env[key];
    process.env[key] = value;
    t.after(() => {
      if (original === undefined) delete process.env[key];
      else process.env[key] = original;
    });
  }

  const listingUrl = `${repoApi}/actions/runs/${run.id}/artifacts?name=${name}&per_page=100`;
  const redirectUrl = `${repoApi}/actions/artifacts/${artifactId}/zip`;
  let redirects = 0;
  let downloads = 0;
  const calls: { url: string; redirect: RequestRedirect; authorization: string | null }[] = [];
  t.mock.method(globalThis, 'fetch', (input: string | URL, init: RequestInit) => {
    const request = new Request(input, init);
    calls.push({ url: request.url, redirect: request.redirect, authorization: request.headers.get('authorization') });
    if (request.url === listingUrl) {
      if (listingStatus !== 200) {
        return Promise.resolve(new Response(`${signedUrl(1)} ${token}`, { status: listingStatus }));
      }
      return Promise.resolve(Response.json({ total_count: 1, artifacts: [{
        id: artifactId, name, expired: false, size_in_bytes: bytes.length,
        digest: `sha256:${listedDigest ?? digest(bytes)}`,
        workflow_run: { id: run.id, repository_id: repositoryId, head_sha: run.head_sha },
      }] }));
    }
    if (request.url === redirectUrl) {
      return Promise.resolve(new Response(null, { status: 302, headers: { location: signedUrl(++redirects) } }));
    }
    assert.equal(request.url, signedUrl(redirects));
    const outcome = outcomes[downloads++];
    assert.ok(outcome, 'Unexpected extra storage GET');
    if (outcome instanceof Error) return Promise.reject(outcome);
    return Promise.resolve(new Response(outcome === 200 ? new Uint8Array(bytes) : null, { status: outcome }));
  });

  t.after(() => {
    assert.deepEqual(calls, [
      { url: listingUrl, redirect: 'error', authorization: `Bearer ${token}` },
      ...Array.from({ length: downloads }, (_, index) => [
        { url: redirectUrl, redirect: 'manual', authorization: `Bearer ${token}` },
        { url: signedUrl(index + 1), redirect: 'error', authorization: null },
      ]).flat(),
    ]);
  });
  return { gh: new GitHub(), redirectCount: () => redirects, downloadCount: () => downloads };
}

async function assertSafeError(promise: Promise<unknown>, expected: string) {
  await assert.rejects(promise, error => {
    assert.ok(error instanceof Error);
    for (const secret of [signedUrl(1), storageHostname, token]) {
      assert.equal(error.message.includes(secret), false);
    }
    assert.equal(error.message, expected);
    return true;
  });
}

for (const statuses of [[503, 200], [503, 503, 200]]) {
  void test(`artifact recovers from storage ${statuses.join(' → ')}`, async t => {
    const { gh, downloadCount } = serveArtifact(t, statuses);
    assert.deepEqual(await gh.artifact(run, name), {
      artifact: { runId: run.id, attempt: run.run_attempt, artifactId, contentDigest: digest(manifest) },
      text: manifest,
    });
    assert.equal(downloadCount(), statuses.length);
  });
}

void test('artifact stops after three storage 503 responses', async t => {
  const { gh, downloadCount } = serveArtifact(t, [503, 503, 503]);
  await assertSafeError(gh.artifact(run, name), 'Artifact download failed (503)');
  assert.equal(downloadCount(), 3);
});

void test('artifact reports a terminal storage HTTP status without retrying', async t => {
  const { gh, redirectCount, downloadCount } = serveArtifact(t, [403]);
  await assertSafeError(gh.artifact(run, name), 'Artifact download failed (403)');
  assert.deepEqual([redirectCount(), downloadCount()], [1, 1]);
});

void test('artifact preserves the listing HTTP status without downloading', async t => {
  const { gh, redirectCount, downloadCount } = serveArtifact(t, [], { listingStatus: 502 });
  await assertSafeError(gh.artifact(run, name), 'GitHub metadata request failed (502)');
  assert.deepEqual([redirectCount(), downloadCount()], [0, 0]);
});

void test('artifact stops after one storage GET when fetch rejects on proxy 407', async t => {
  const proxyError = Object.assign(new Error(`Proxy response (407) for ${signedUrl(1)} with ${token}`), {
    code: 'UND_ERR_ABORTED',
  });
  const failure = new TypeError('fetch failed', { cause: proxyError });
  const { gh, redirectCount, downloadCount } = serveArtifact(t, [failure, failure, failure]);
  await assertSafeError(gh.artifact(run, name), 'Artifact download failed (TransportError)');
  assert.deepEqual([redirectCount(), downloadCount()], [1, 1]);
});

void test('artifact retries a storage fetch timeout and socket failure', async t => {
  const timeout = new DOMException('The operation was aborted due to timeout', 'TimeoutError');
  const socketError = Object.assign(new Error('other side closed'), { code: 'UND_ERR_SOCKET' });
  const { gh, redirectCount, downloadCount } = serveArtifact(t, [
    timeout, new TypeError('fetch failed', { cause: socketError }), 200,
  ]);
  assert.equal((await gh.artifact(run, name)).text, manifest);
  assert.deepEqual([redirectCount(), downloadCount()], [3, 3]);
});

void test('artifact reports a fixed transport error when the final attempt times out', async t => {
  const timeout = new DOMException(`Timeout for ${signedUrl(3)} with ${token}`, 'TimeoutError');
  const { gh, redirectCount, downloadCount } = serveArtifact(t, [503, 503, timeout]);
  await assertSafeError(gh.artifact(run, name), 'Artifact download failed (TransportError)');
  assert.deepEqual([redirectCount(), downloadCount()], [3, 3]);
});

void test('artifact stops after the first download on a ZIP digest mismatch', async t => {
  const { gh, downloadCount } = serveArtifact(t, [200], { listedDigest: digest('different archive') });
  await assert.rejects(gh.artifact(run, name), { message: 'GitHub artifact digest mismatch' });
  assert.equal(downloadCount(), 1);
});
