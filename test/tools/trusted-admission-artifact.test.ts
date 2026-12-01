import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { GitHub } from '../../tools/trusted-admission/github.ts';
import type { Run } from '../../tools/trusted-admission/github.ts';

const repoApi = 'https://api.github.com/repos/example/repository';
const token = 'offline-test-token';
const repositoryId = 819;
const artifactId = 700;
const run: Run = {
  id: 900, run_attempt: 1, workflow_id: 12, path: '.github/workflows/trusted-admission-executor.yml',
  event: 'workflow_run', status: 'completed', conclusion: 'success', head_sha: 'c'.repeat(40), head_branch: 'develop',
  repository: { id: repositoryId }, head_repository: { id: repositoryId },
};
const name = `admission-result-${run.run_attempt}`;
const manifest = JSON.stringify({ controllerArtifact: { runId: 800, attempt: 1 } });
const digest = (value: string | Uint8Array) => createHash('sha256').update(value).digest('hex');

function serveArtifact(t: TestContext, outcomes: (number | Error)[], listedDigest?: string) {
  const scratch = mkdtempSync(join(tmpdir(), 'admission-artifact-test-'));
  t.after(() => rmSync(scratch, { recursive: true, force: true }));
  const archive = join(scratch, 'artifact.zip');
  writeFileSync(join(scratch, 'manifest.json'), manifest);
  execFileSync('zip', ['-q', archive, 'manifest.json'], { cwd: scratch });
  const bytes = readFileSync(archive);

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
  const signedUrl = (attempt: number) => `https://storage.example.test/artifact.zip?signature=offline-${attempt}`;
  let redirects = 0;
  let downloads = 0;
  const calls: { url: string; redirect: RequestRedirect; authorization: string | null }[] = [];
  t.mock.method(globalThis, 'fetch', (input: string | URL, init: RequestInit) => {
    const request = new Request(input, init);
    calls.push({ url: request.url, redirect: request.redirect, authorization: request.headers.get('authorization') });
    if (request.url === listingUrl) {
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
  await assert.rejects(gh.artifact(run, name), { message: 'Artifact download failed' });
  assert.equal(downloadCount(), 3);
});

void test('artifact stops after one storage GET when fetch rejects on proxy 407', async t => {
  const proxyError = Object.assign(new Error('Proxy response (407) !== 200 when HTTP Tunneling'), {
    code: 'UND_ERR_ABORTED',
  });
  const failure = new TypeError('fetch failed', { cause: proxyError });
  const { gh, redirectCount, downloadCount } = serveArtifact(t, [failure, failure, failure]);
  await assert.rejects(gh.artifact(run, name), { message: 'Artifact download failed' });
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

void test('artifact stops after the first download on a ZIP digest mismatch', async t => {
  const { gh, downloadCount } = serveArtifact(t, [200], digest('different archive'));
  await assert.rejects(gh.artifact(run, name), { message: 'GitHub artifact digest mismatch' });
  assert.equal(downloadCount(), 1);
});
