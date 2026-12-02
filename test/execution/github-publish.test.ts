import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { generateKeyPairSync, verify } from 'node:crypto';
import { syncBuiltinESMExports } from 'node:module';
import { test } from 'node:test';
import { githubInstallationTokens, sandboxGitHub } from '../../src/execution/internal/github-publish.ts';

const target = { repositoryId: 1234, installationId: 5678, owner: 'goGo-fixture', repo: 'sandbox' };
const slug = `${target.owner}/${target.repo}`;
const repo = { id: target.repositoryId, full_name: slug.toLowerCase() };
const token = 'fixture-installation-token';
const installation = { forRepository: () => Promise.resolve(token) };
const oid = 'a'.repeat(40);
const head = 'g5/test-branch';
const base = 'main';
const examplePull = { number: 14, html_url: `https://github.com/${slug}/pull/14`,
  head: { ref: head, sha: oid, repo }, base: { ref: base, sha: 'b'.repeat(40), repo } };

void test('G5 installation JWT requests only the granted repository and permissions, then checks the token scope', async t => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  let repositories = [repo];
  const fetch = t.mock.method(globalThis, 'fetch', (url: string, options: RequestInit) => {
    assert.equal(url, 'https://api.github.com/app/installations/5678/access_tokens');
    assert.equal(options.method, 'POST');
    assert.equal(options.redirect, 'error');
    assert.equal(typeof options.body, 'string');
    assert.deepEqual(JSON.parse(options.body as string), {
      repository_ids: [1234], permissions: { contents: 'write', pull_requests: 'write' },
    });
    const authorization = new Headers(options.headers).get('authorization')!;
    const [header, payload, signature] = authorization.slice('Bearer '.length).split('.') as [string, string, string];
    assert.deepEqual(JSON.parse(Buffer.from(header, 'base64url').toString()), { alg: 'RS256', typ: 'JWT' });
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString()) as { iss: string };
    assert.equal(claims.iss, '9988');
    assert.ok(verify('RSA-SHA256', Buffer.from(header + '.' + payload), publicKey, Buffer.from(signature, 'base64url')));
    return Promise.resolve(Response.json({ token, repositories }));
  });
  const tokens = githubInstallationTokens('9988', () => Promise.resolve(privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()));
  assert.equal(await tokens.forRepository(target), token);
  for (const invalid of [[], [repo, repo], [{ ...repo, id: 99 }], [{ ...repo, full_name: 'somewhere/sandbox' }]]) {
    repositories = invalid;
    await assert.rejects(tokens.forRepository(target), /github_token_scope_mismatch/);
  }
  assert.equal(fetch.mock.callCount(), 5);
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

void test('G5 PR readback verifies both refs, both repositories and the canonical PR URL', async t => {
  let response = examplePull;
  t.mock.method(globalThis, 'fetch', (url: string) => {
    const parsed = new URL(url);
    if (parsed.pathname === '/repos/' + slug) return Promise.resolve(Response.json(repo));
    assert.equal(parsed.pathname, '/repos/' + slug + '/pulls');
    assert.deepEqual(Object.fromEntries(parsed.searchParams), { head: target.owner + ':' + head, base, state: 'all', per_page: '2' });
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
