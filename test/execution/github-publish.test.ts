import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { test } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { g5ReadTokenBundle } from '../../src/entry/g5-pilot-dispatch-preload.ts';
import { verifyG5Installation, sandboxGitHub, sandboxGitHubReadback } from '../../src/execution/internal/github-publish.ts';

import { fixtureInstallation, fixtureRepo, fixtureToken, invalidInstallationTokens } from '../integration/fixtures/g5-token.ts';

const target = { repositoryId: 1234, installationId: 5678, owner: 'goGo-fixture', repo: 'sandbox' };
const slug = `${target.owner}/${target.repo}`;
const repo = { id: target.repositoryId, full_name: slug.toLowerCase() };
const token = fixtureToken;
const installation = { forRepository: () => Promise.resolve(token) };
const oid = 'a'.repeat(40);
const head = 'g5/test-branch';
const base = 'main';
const examplePull = { number: 14, html_url: `https://github.com/${slug}/pull/14`,
  head: { ref: head, sha: oid, repo }, base: { ref: base, sha: 'b'.repeat(40), repo } };

void test('G5 GitHub publisher rechecks the verified installation binding and TTL on reconnect', async t => {
  const sandbox = { installationId: 187497840, repositoryId: fixtureRepo.id,
    owner: 'GOGO-LABS-VN-CO-LTD', repo: 'GoGo-Agentic-v2-sandbox' };
  let now = Date.now();
  const fixture = fixtureInstallation(now);
  t.mock.method(Date, 'now', () => now);
  const api = 'https://api.github.com';
  const fetch = t.mock.method(globalThis, 'fetch', (url: string, options: RequestInit) => {
    assert.equal(new Headers(options.headers).get('authorization'), 'Bearer ' + token);
    if (url === api + '/installation/repositories?per_page=2') {
      return Promise.resolve(Response.json({ total_count: 1, repositories: [fixtureRepo] }));
    }
    assert.equal(url, api + '/repos/' + fixtureRepo.full_name);
    return Promise.resolve(Response.json(fixtureRepo));
  });
  assert.equal(token.length, 520);
  for (const invalid of Object.values(invalidInstallationTokens)) {
    const bundle = fixture.bundle({ tokenDigest: sha256(invalid) }, invalid);
    await assert.rejects(verifyG5Installation(Buffer.from(bundle), Buffer.from(fixture.pin), 60_000),
      { message: 'g5_installation_token_unavailable' });
  }
  const tokens = await verifyG5Installation(Buffer.from(fixture.bundle()), Buffer.from(fixture.pin), 60_000);
  const connect = sandboxGitHub(tokens);
  assert.ok(await connect(sandbox));
  await assert.rejects(connect({ ...sandbox, installationId: 187497841 }), { message: 'g5_installation_token_unavailable' });
  await assert.rejects(connect({ ...sandbox, repositoryId: 1 }), { message: 'g5_installation_token_unavailable' });
  now = Date.parse(fixture.claims.expiresAt) - 120_000;
  assert.ok(await connect(sandbox));
  now++;
  await assert.rejects(connect(sandbox), { message: 'g5_installation_token_unavailable' });
  now = Date.parse(fixture.claims.expiresAt);
  await assert.rejects(connect(sandbox), { message: 'g5_installation_token_unavailable' });
  assert.equal(fetch.mock.callCount(), 3);
});

void test('G5 pilot readback accepts opaque installation tokens and rejects malformed values', () => {
  const fixture = fixtureInstallation();
  const permissions = { contents: 'read', pull_requests: 'read' };
  for (const candidate of [fixtureToken, 'ghs_' + 'a'.repeat(36), 'ghs_a', 'ghs_' + 'a'.repeat(4092)]) {
    const bundle: unknown = JSON.parse(fixture.bundle({ permissions, tokenDigest: sha256(candidate) }, candidate));
    assert.equal(g5ReadTokenBundle.parse(bundle).token, candidate);
  }
  for (const [label, invalid] of Object.entries(invalidInstallationTokens)) {
    const bundle: unknown = JSON.parse(fixture.bundle({ permissions, tokenDigest: sha256(invalid) }, invalid));
    assert.equal(g5ReadTokenBundle.safeParse(bundle).success, false, label);
  }
});

void test('G5 GitHub connection verifies repository ID and slug before returning a writer', async t => {
  let metadata = repo;
  t.mock.method(globalThis, 'fetch', (url: string, options: RequestInit) => {
    assert.equal(url, 'https://api.github.com/repos/' + slug);
    assert.equal(new Headers(options.headers).get('authorization'), 'Bearer ' + token);
    return Promise.resolve(Response.json(metadata));
  });
  const connect = sandboxGitHub(installation);
  assert.ok(await connect(target));
  for (const invalid of [{ ...repo, id: 99 }, { ...repo, full_name: 'elsewhere/sandbox' }]) {
    metadata = invalid;
    await assert.rejects(connect(target), /github_repository_mismatch/);
  }
});

void test('G5 GitHub transport errors do not expose installation credentials', async t => {
  const basic = Buffer.from('x-access-token:' + token).toString('base64');
  const sensitive = token + ' ' + basic;
  const fetch = t.mock.method(globalThis, 'fetch', () => Promise.reject(new Error(sensitive)));
  const connect = sandboxGitHub(installation);
  await assert.rejects(connect(target), { message: 'github_publish_unavailable' });
  fetch.mock.mockImplementation(() => Promise.resolve(new Response(sensitive)));
  await assert.rejects(connect(target), { message: 'github_publish_unavailable' });
});

void test('G5 PR readback verifies both refs, both repositories and the canonical PR URL', async t => {
  let response = examplePull;
  t.mock.method(globalThis, 'fetch', (url: string) => {
    const parsed = new URL(url);
    if (parsed.pathname === '/repos/' + slug) return Promise.resolve(Response.json(repo));
    assert.equal(parsed.pathname, '/repos/' + slug + '/pulls');
    assert.deepEqual(Object.fromEntries(parsed.searchParams), { head: target.owner + ':' + head, state: 'all', per_page: '2' });
    return Promise.resolve(Response.json([response]));
  });
  const remote = await sandboxGitHub(installation)(target);
  assert.deepEqual(await remote.findPulls(head, base), [{ number: 14, url: examplePull.html_url, sha: oid }]);
  for (const invalid of [
    { head: { ...examplePull.head, ref: 'wrong-head' } },
    { base: { ...examplePull.base, ref: 'wrong-base' } },
    { head: { ...examplePull.head, repo: { ...repo, id: 99 } } },
    { head: { ...examplePull.head, repo: { ...repo, full_name: 'elsewhere/sandbox' } } },
    { base: { ...examplePull.base, repo: { ...repo, id: 99 } } },
    { base: { ...examplePull.base, repo: { ...repo, full_name: 'elsewhere/sandbox' } } },
    { html_url: `https://elsewhere.example/${slug}/pull/14` },
    { html_url: `https://github.com/${slug}/pull/15` },
  ]) {
    response = { ...examplePull, ...invalid };
    await assert.rejects(remote.findPulls(head, base), /github_pr_binding_mismatch/);
  }
});

void test('#384 independent reconciliation sees a conflicting PR against a different base', async () => {
  const file = 'g5-proof.txt';
  const content = 'approved run\n';
  const foreign = { ...examplePull, number: 15, html_url: `https://github.com/${slug}/pull/15`,
    base: { ...examplePull.base, ref: 'release' } };
  const reader = sandboxGitHubReadback(installation, (path, options) => {
    assert.equal(options.method, undefined);
    if (path.startsWith('/installation/')) return Promise.resolve(Response.json({ total_count: 1, repositories: [repo] }));
    if (path === '/repos/' + slug) return Promise.resolve(Response.json(repo));
    if (path.includes('/git/ref/')) return Promise.resolve(Response.json({ ref: 'refs/heads/' + head, object: { type: 'commit', sha: oid } }));
    if (path.includes('/commits/')) return Promise.resolve(Response.json({ sha: oid, parents: [{ sha: examplePull.base.sha }], files: [{ filename: file }] }));
    if (path.includes('/contents/')) return Promise.resolve(Response.json({ type: 'file', path: file, encoding: 'base64',
      content: Buffer.from(content).toString('base64'), size: Buffer.byteLength(content) }));
    const query = new URL(path, 'https://example.invalid').searchParams;
    assert.equal(query.get('state'), 'all');
    const selectedBase = query.get('base');
    return Promise.resolve(Response.json([examplePull, foreign].filter(pull => !selectedBase || pull.base.ref === selectedBase)));
  });
  await assert.rejects(reader(target, 'refs/heads/' + head, file, oid, base), /github_pr_binding_mismatch/u);
});

void test('F-04 commit readback requires exactly the approved changed path', async t => {
  const file = 'g5-proof.txt';
  const content = 'approved run\n';
  const parents = [{ sha: examplePull.base.sha }];
  let files: { filename: string; previous_filename?: string }[] = [{ filename: file }];
  let headers = {};
  const fetch = t.mock.method(globalThis, 'fetch', (url: string) => {
    const path = 'https://api.github.com/repos/' + slug;
    if (url === path) return Promise.resolve(Response.json(repo));
    if (url === `${path}/commits/${oid}`) return Promise.resolve(Response.json({ sha: oid, parents, files }, { headers }));
    assert.equal(url, `${path}/contents/${file}?ref=${oid}`);
    return Promise.resolve(Response.json({ type: 'file', path: file, encoding: 'base64',
      content: Buffer.from(content).toString('base64'), size: Buffer.byteLength(content) }));
  });
  const remote = await sandboxGitHub(installation)(target);
  assert.deepEqual(await remote.readCommit(oid, file), { parents: [examplePull.base.sha], content });
  for (const invalid of [[{ filename: file }, { filename: 'package.json' }], [],
    [{ filename: 'outside.txt' }], [{ filename: file, previous_filename: 'outside.txt' }]]) {
    files = invalid;
    await assert.rejects(remote.readCommit(oid, file), /github_commit_files_mismatch/u);
  }
  files = [{ filename: file }];
  headers = { link: '<https://api.github.com/fixture?page=2>; rel="next"' };
  await assert.rejects(remote.readCommit(oid, file), /github_commit_files_mismatch/u);
  assert.equal(fetch.mock.calls.filter(({ arguments: [url] }) => typeof url === 'string' && url.includes('/contents/')).length, 1);
});

void test('G5 push passes an empty-ref lease and confines the token to a scoped Git header', async t => {
  t.mock.method(globalThis, 'fetch', () => Promise.resolve(Response.json(repo)));
  const key = 'G5_GITHUB_TEST_PARENT_SECRET';
  process.env[key] = 'parent-secret-fixture';
  const execute = t.mock.method(childProcess, 'execFile', (_binary: unknown, _argv: unknown, _options: unknown,
    callback: (error: Error | null) => void) => callback(null));
  syncBuiltinESMExports();
  t.after(() => {
    delete process.env[key];
    t.mock.restoreAll();
    syncBuiltinESMExports();
  });
  const remote = await sandboxGitHub(installation)(target);
  const ref = `refs/heads/${head}`;
  await remote.push('/fixture/worktree', ref, null, oid);
  assert.equal(execute.mock.callCount(), 1);
  const [binary, argv, options] = execute.mock.calls[0]!.arguments;
  const auth = Buffer.from('x-access-token:' + token).toString('base64');
  assert.equal(binary, 'git');
  assert.deepEqual(argv, ['-C', '/fixture/worktree', 'push', '--no-verify', `--force-with-lease=${ref}:`, '--',
    `https://github.com/${slug}.git`, `${oid}:${ref}`]);
  assert.deepEqual(options, { timeout: 8_000, killSignal: 'SIGKILL', env: {
    PATH: '/usr/bin:/bin', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0',
    GIT_CONFIG_COUNT: '3', GIT_CONFIG_KEY_0: `http.https://github.com/${slug}.git.extraHeader`,
    GIT_CONFIG_VALUE_0: 'Authorization: Basic ' + auth, GIT_CONFIG_KEY_1: 'http.followRedirects',
    GIT_CONFIG_VALUE_1: 'false', GIT_CONFIG_KEY_2: 'credential.helper', GIT_CONFIG_VALUE_2: '',
  } });
  assert.ok(!JSON.stringify(argv).includes(token) && !JSON.stringify(argv).includes(auth));
});
