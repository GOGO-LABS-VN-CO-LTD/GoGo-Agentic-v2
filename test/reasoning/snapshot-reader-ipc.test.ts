import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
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
const rootTree = '1'.repeat(40);
const docsTree = '2'.repeat(40);
type Entry = { path: string; mode: string; type: string; sha: string; size?: number };
type FakeOptions = { moveBranchAfterRef?: boolean; readme?: Partial<Entry>; docs?: Partial<Entry>; badSha?: boolean;
  size?: number; blobSize?: number; entrySize?: number; truncated?: boolean; permissions?: Record<string, string>; selection?: string;
  repositories?: unknown };
// GitHub's Git database: commit → root tree {README.md, docs/} → docs tree {plan.md}; blobs by ID. A moved branch points
// at another commit whose files carry other bytes.
function fakeGitHub(options: FakeOptions = {}) {
  const calls: { url: string; method: string; body?: string; auth: string }[] = [];
  let head = commit;
  const blobs = new Map(scope.paths.map(path => [blobSha(bytesOf(path)), bytesOf(path)]));
  const file = (path: string, name: string, mode = '100644'): Entry =>
    ({ path: name, mode, type: 'blob', sha: blobSha(bytesOf(path)), size: options.entrySize ?? options.size ?? bytesOf(path).byteLength });
  const trees: Record<string, Entry[]> = {
    [rootTree]: [{ ...file('README.md', 'README.md'), ...options.readme },
      { path: 'docs', mode: '040000', type: 'tree', sha: docsTree, ...options.docs }, file('LICENSE', 'LICENSE')],
    [docsTree]: [file('docs/plan.md', 'plan.md', '100755')],
  };
  const fetch: GitHubFetch = (url, init) => {
    calls.push({ url, method: init.method, auth: init.headers.authorization ?? '', ...(init.body ? { body: init.body } : {}) });
    const ok = (value: unknown) => Promise.resolve({ status: 200, json: () => Promise.resolve(value) });
    const path = url.replace('https://api.github.com', '');
    if (path === '/app/installations/7654321/access_tokens') {
      return Promise.resolve({ status: 201, json: () => Promise.resolve({ token: 'ghs_installation',
        permissions: options.permissions ?? { contents: 'read' }, repository_selection: options.selection ?? 'selected',
        repositories: options.repositories ?? [{ id: 1234567, full_name: 'gogo-labs/agentic' }] }) });
    }
    if (path === '/repositories/1234567/git/ref/heads/main') {
      const answer = { ref: 'refs/heads/main', object: { type: 'commit', sha: head } };
      if (options.moveBranchAfterRef) head = 'b'.repeat(40);
      return ok(answer);
    }
    if (path === `/repositories/1234567/git/commits/${commit}`) return ok({ sha: commit, tree: { sha: rootTree } });
    if (path === `/repositories/1234567/git/commits/${'b'.repeat(40)}`) return ok({ sha: 'b'.repeat(40), tree: { sha: '3'.repeat(40) } });
    const tree = /^\/repositories\/1234567\/git\/trees\/([0-9a-f]{40})$/u.exec(path)?.[1];
    if (tree && trees[tree]) return ok({ sha: tree, truncated: options.truncated ?? false, tree: trees[tree] });
    const blob = /^\/repositories\/1234567\/git\/blobs\/([0-9a-f]{40})$/u.exec(path)?.[1];
    const bytes = blob ? blobs.get(blob) : undefined;
    if (blob && bytes) {
      return ok({ sha: options.badSha ? '0'.repeat(40) : blob, encoding: 'base64', content: Buffer.from(bytes).toString('base64'),
        size: options.blobSize ?? options.size ?? bytes.byteLength });
    }
    return Promise.resolve({ status: 404, json: () => Promise.resolve({}) });
  };
  return { fetch, calls };
}

void test('#574 snapshot reader: one repository-scoped contents:read token, one commit, regular files walked through its trees', async () => {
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
  // Ref → pinned commit → its trees (each read once) → each leaf's blob by ID; never the Contents API, never the branch.
  assert.deepEqual(rest.map(call => [call.method, call.auth, call.url.replace('https://api.github.com', '')]), [
    ['GET', 'Bearer ghs_installation', '/repositories/1234567/git/ref/heads/main'],
    ['GET', 'Bearer ghs_installation', `/repositories/1234567/git/commits/${commit}`],
    ['GET', 'Bearer ghs_installation', `/repositories/1234567/git/trees/${rootTree}`],
    ['GET', 'Bearer ghs_installation', `/repositories/1234567/git/blobs/${blobSha(bytesOf('README.md'))}`],
    ['GET', 'Bearer ghs_installation', `/repositories/1234567/git/trees/${docsTree}`],
    ['GET', 'Bearer ghs_installation', `/repositories/1234567/git/blobs/${blobSha(bytesOf('docs/plan.md'))}`]]);
  assert.equal(githubAppJwt('42', privateKeyPem, now).split('.').length, 3);
  const linkTarget = blobSha(new TextEncoder().encode('LICENSE'));
  // F-01: a symlink leaf (GitHub lists it as a blob of mode 120000), a symlinked or submodule ancestor, a directory or
  // submodule leaf, a truncated tree listing; a blob ID that does not match the bytes, an oversized file, a blob size
  // other than the tree entry's. F-05: a token wider than contents:read, or not selected to exactly the commissioned ID.
  for (const options of [{ readme: { mode: '120000', sha: linkTarget } }, { docs: { type: 'blob', mode: '120000', sha: linkTarget } },
    { docs: { type: 'commit', mode: '160000' } }, { readme: { type: 'tree', mode: '040000', sha: docsTree } },
    { readme: { type: 'commit', mode: '160000' } }, { readme: { mode: '100664' } }, { truncated: true },
    { badSha: true }, { size: 256 * 1024 + 1 }, { blobSize: 1 }, { entrySize: 1 },
    { permissions: { contents: 'read', metadata: 'read' } }, { permissions: { contents: 'write' } }, { selection: 'all' },
    { repositories: [] }, { repositories: [{ id: 1234568 }] }, { repositories: [{ id: 1234567 }, { id: 1 }] },
    { repositories: [{ id: '1234567' }] }] satisfies FakeOptions[]) {
    await assert.rejects(githubSnapshotReader({ appId: '42', privateKeyPem, fetch: fakeGitHub(options).fetch, now: () => now })(scope,
      AbortSignal.timeout(5_000)), /unavailable/u, JSON.stringify(options));
  }
  // F-05: an ID the JSON number cannot carry exactly is refused before any token is minted.
  for (const repositoryId of ['9007199254740993', '12345678901234567890']) {
    const lossy = fakeGitHub();
    await assert.rejects(githubSnapshotReader({ appId: '42', privateKeyPem, fetch: lossy.fetch, now: () => now })({ ...scope, repositoryId },
      AbortSignal.timeout(5_000)), /unavailable/u, repositoryId);
    assert.equal(lossy.calls.length, 0);
  }
});

void test('#574 snapshot reader: the App key file fails closed unless it is a private regular file of the reader UID', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'snapshot-key-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const key = join(directory, 'app.pem');
  writeFileSync(key, 'PEM');
  chmodSync(key, 0o600);
  assert.equal(await readGitHubAppKey(key), 'PEM');
  chmodSync(key, 0o400);
  assert.equal(await readGitHubAppKey(key), 'PEM');
  // F-04: exactly 0600 or 0400 — group/other bits, an execute bit or a setuid/sticky bit all fail.
  for (const mode of [0o640, 0o604, 0o700, 0o500, 0o200, 0o4600, 0o1600]) {
    chmodSync(key, mode);
    await assert.rejects(readGitHubAppKey(key), /snapshot_reader_key_custody/u, mode.toString(8));
  }
  chmodSync(key, 0o600);
  await assert.rejects(readGitHubAppKey(key, 0x7fff_fff0), /snapshot_reader_key_custody/u);
  const link = join(directory, 'link.pem');
  symlinkSync(key, link);
  await assert.rejects(readGitHubAppKey(link), /snapshot_reader_key_custody/u);
  await assert.rejects(readGitHubAppKey(directory), /snapshot_reader_key_custody/u);
  await assert.rejects(readGitHubAppKey(join(directory, 'absent.pem')), /snapshot_reader_key_custody/u);
  const fifo = join(directory, 'fifo.pem');
  execFileSync('mkfifo', ['-m', '600', fifo]);
  await assert.rejects(readGitHubAppKey(fifo), /snapshot_reader_key_custody/u);
});
