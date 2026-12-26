import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, verify } from 'node:crypto';
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { githubAppJwt, githubSnapshotReader, listenSnapshotReader, readGitHubAppKey } from '../../deploy/g5/host/g5-snapshot-reader.ts';
import type { GitHubFetch } from '../../deploy/g5/host/g5-snapshot-reader.ts';
import { createSnapshotReaderClient } from '../../src/context/snapshot-ipc-client.ts';
import { verifySnapshotRead } from '../../src/context/telegram-snapshot.ts';
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';

// TGP-P1b step 5 (#574, Owner 2026-12-26): the worker reaches the GitHub snapshot reader only over mTLS on a Unix socket;
// the reader (outside src/, under the App key's UID) reads one commit for exactly its commissioned scope.
const readerUri = 'urn:gogo:broker';
const workerUri = 'urn:gogo:worker';
const scope = { repository: 'gogo-labs/agentic', repositoryId: '1234567', installationId: '7654321', baseRef: 'main',
  paths: ['README.md', 'docs/plan.md'] };
const commit = 'a'.repeat(40);
const bytesOf = (path: string) => new TextEncoder().encode(`nội dung ${path}\n`);

void test('#574 snapshot reader IPC: the worker reads its commissioned scope over mTLS, nothing else', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'snapshot-reader-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const path = join(directory, 'rpc.sock');
  const reads: unknown[] = [];
  const server = await listenSnapshotReader({ ...certs.trust, ...certs.broker, workerUri, path }, scope, (target, signal) => {
    reads.push(target);
    assert.equal(signal.aborted, false);
    return Promise.resolve({ commit, files: target.paths.map(file => ({ path: file, bytes: bytesOf(file) })) });
  });
  t.after(() => server.close());
  const client = createSnapshotReaderClient({ ...certs.trust, ...certs.worker, readerUri, path });
  const read = await client(scope, AbortSignal.timeout(10_000));
  assert.deepEqual(verifySnapshotRead(scope, read), read);
  assert.equal(read.commit, commit);
  assert.deepEqual(read.files.map(file => [file.path, Buffer.from(file.bytes).toString()]),
    scope.paths.map(file => [file, Buffer.from(bytesOf(file)).toString()]));
  assert.equal(reads.length, 1);
  // Any other scope (another repository, ref, path set or order) is refused before any read.
  for (const other of [{ ...scope, repositoryId: '1' }, { ...scope, baseRef: 'dev' }, { ...scope, paths: ['README.md'] },
    { ...scope, paths: [...scope.paths].reverse() }, { ...scope, installationId: '9' }]) {
    await assert.rejects(client(other, AbortSignal.timeout(10_000)), /evidence_denied/u);
  }
  // Path escapes never reach the wire.
  await assert.rejects(client({ ...scope, paths: ['../secret'] }, AbortSignal.timeout(10_000)));
  assert.equal(reads.length, 1);
  // A client pinned to another server identity, or with no pin, is refused.
  await assert.rejects(createSnapshotReaderClient({ ...certs.trust, ...certs.worker, readerUri: 'urn:gogo:other', path })(scope,
    AbortSignal.timeout(10_000)), /evidence_denied/u);
  await assert.rejects(createSnapshotReaderClient(null)(scope, AbortSignal.timeout(10_000)), /evidence_denied/u);
  // A peer presenting a certificate other than the worker's gets no answer.
  await assert.rejects(createSnapshotReaderClient({ ...certs.trust, ...certs.broker, readerUri, path })(scope, AbortSignal.timeout(10_000)));
  assert.equal(reads.length, 1);
  // A reader failure is unavailable, not a partial pin.
  const failing = await listenSnapshotReader({ ...certs.trust, ...certs.broker, workerUri, path: join(directory, 'fail.sock') }, scope,
    () => Promise.reject(new Error('github down')));
  t.after(() => failing.close());
  await assert.rejects(createSnapshotReaderClient({ ...certs.trust, ...certs.worker, readerUri, path: join(directory, 'fail.sock') })(scope,
    AbortSignal.timeout(10_000)), /github_unavailable/u);
});

const blobSha = (bytes: Uint8Array) => createHash('sha1').update(`blob ${bytes.byteLength}\0`).update(bytes).digest('hex');
function fakeGitHub(options: { moveBranchAfterRef?: boolean; type?: string; badSha?: boolean; permissions?: Record<string, string>;
  size?: number } = {}) {
  const calls: { url: string; method: string; body?: string; auth: string }[] = [];
  let head = commit;
  const fetch: GitHubFetch = (url, init) => {
    calls.push({ url, method: init.method, auth: init.headers.authorization ?? '', ...(init.body ? { body: init.body } : {}) });
    const ok = (value: unknown) => Promise.resolve({ status: 200, json: () => Promise.resolve(value) });
    if (url.endsWith('/app/installations/7654321/access_tokens')) {
      return Promise.resolve({ status: 201, json: () => Promise.resolve({ token: 'ghs_installation', permissions: options.permissions ?? { contents: 'read' } }) });
    }
    if (url.endsWith('/repositories/1234567/git/ref/heads/main')) {
      const answer = { ref: 'refs/heads/main', object: { type: 'commit', sha: head } };
      if (options.moveBranchAfterRef) head = 'b'.repeat(40);
      return ok(answer);
    }
    const match = /\/repositories\/1234567\/contents\/(.+)\?ref=([0-9a-f]{40})$/u.exec(url);
    if (match) {
      const file = decodeURIComponent(match[1]!);
      // The branch moved: reading at the branch would serve other bytes; the reader must ask at the resolved commit.
      const bytes = match[2] === commit ? bytesOf(file) : new TextEncoder().encode('moved');
      return ok({ type: options.type ?? 'file', path: file, encoding: 'base64', content: Buffer.from(bytes).toString('base64'),
        size: options.size ?? bytes.byteLength, sha: options.badSha ? '0'.repeat(40) : blobSha(bytes) });
    }
    return Promise.resolve({ status: 404, json: () => Promise.resolve({}) });
  };
  return { fetch, calls };
}

void test('#574 snapshot reader: one repository-scoped contents:read token, one commit, regular files with matching blob IDs', async () => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const now = new Date('2026-12-26T00:00:00.000Z');
  const github = fakeGitHub({ moveBranchAfterRef: true });
  const read = await githubSnapshotReader({ appId: '42', privateKeyPem, fetch: github.fetch, now: () => now })(scope, AbortSignal.timeout(5_000));
  assert.equal(read.commit, commit);
  assert.deepEqual(read.files.map(file => Buffer.from(file.bytes).toString()), scope.paths.map(file => Buffer.from(bytesOf(file)).toString()));
  const [mint, ...rest] = github.calls;
  assert.deepEqual(JSON.parse(mint!.body!), { repository_ids: [1234567], permissions: { contents: 'read' } });
  const jwt = mint!.auth.replace('Bearer ', '').split('.');
  assert.ok(verify('RSA-SHA256', Buffer.from(`${jwt[0]}.${jwt[1]}`), publicKey, Buffer.from(jwt[2]!, 'base64url')));
  assert.deepEqual(JSON.parse(Buffer.from(jwt[1]!, 'base64url').toString()), { iat: 1798243140, exp: 1798243680, iss: '42' });
  assert.deepEqual(rest.map(call => [call.method, call.auth, call.url.replace('https://api.github.com', '')]), [
    ['GET', 'Bearer ghs_installation', '/repositories/1234567/git/ref/heads/main'],
    ['GET', 'Bearer ghs_installation', `/repositories/1234567/contents/README.md?ref=${commit}`],
    ['GET', 'Bearer ghs_installation', `/repositories/1234567/contents/docs/plan.md?ref=${commit}`]]);
  assert.equal(githubAppJwt('42', privateKeyPem, now).split('.').length, 3);
  // A directory or symlink, a blob ID that does not match the bytes, an oversized file, or a token wider than contents:read.
  for (const options of [{ type: 'dir' }, { type: 'symlink' }, { badSha: true }, { size: 256 * 1024 + 1 },
    { permissions: { contents: 'read', metadata: 'read' } }, { permissions: { contents: 'write' } }]) {
    await assert.rejects(githubSnapshotReader({ appId: '42', privateKeyPem, fetch: fakeGitHub(options).fetch, now: () => now })(scope,
      AbortSignal.timeout(5_000)), /unavailable/u, JSON.stringify(options));
  }
});

void test('#574 snapshot reader: the App key file fails closed unless it is a private regular file of the reader UID', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'snapshot-key-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const key = join(directory, 'app.pem');
  writeFileSync(key, 'PEM');
  chmodSync(key, 0o600);
  assert.equal(await readGitHubAppKey(key), 'PEM');
  chmodSync(key, 0o640);
  await assert.rejects(readGitHubAppKey(key), /snapshot_reader_key_custody/u);
  chmodSync(key, 0o400);
  assert.equal(await readGitHubAppKey(key), 'PEM');
  await assert.rejects(readGitHubAppKey(key, 0x7fff_fff0), /snapshot_reader_key_custody/u);
  const link = join(directory, 'link.pem');
  symlinkSync(key, link);
  await assert.rejects(readGitHubAppKey(link), /snapshot_reader_key_custody/u);
});
