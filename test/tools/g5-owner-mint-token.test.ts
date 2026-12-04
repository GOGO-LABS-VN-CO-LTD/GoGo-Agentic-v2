import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, verify } from 'node:crypto';
import { existsSync, lstatSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { g5ReceiptBytes, g5TokenBundle } from '../../src/execution/g5-installation.ts';
import { fixtureBasic, fixtureRepo, fixtureToken } from '../integration/fixtures/g5-token.ts';

void test('G5 Owner CLI mints one bound token into a new private file and redacts output', async t => {
  const root = mkdtempSync(join(tmpdir(), 'g5-owner-mint-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const appKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const receiptKey = generateKeyPairSync('ed25519');
  const rsaPath = join(root, 'app.pem');
  const receiptPath = join(root, 'receipt.pem');
  writeFileSync(rsaPath, appKey.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  writeFileSync(receiptPath, receiptKey.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  const now = Date.now();
  const expiry = new Date(now + 3_600_000).toISOString();
  const trace = join(root, 'api');
  const preload = join(root, 'github.mjs');
  const output = join(root, 'installation.json');
  writeFileSync(preload, `
import assert from 'node:assert/strict'
import { verify } from 'node:crypto'
import { appendFileSync } from 'node:fs'
const variant = process.env.G5_TEST_MINT
const repo = ${JSON.stringify(fixtureRepo)}
const token = ${JSON.stringify(fixtureToken)}
const appPublicKey = ${JSON.stringify(appKey.publicKey.export({ format: 'pem', type: 'spki' }))}
const now = ${now}
Date.now = () => now
let requests = 0
globalThis.fetch = async (url, options) => {
  assert.equal(options.redirect, 'error')
  const [header, payload, signature] = new Headers(options.headers).get('Authorization').slice('Bearer '.length).split('.')
  assert.deepEqual(JSON.parse(Buffer.from(header, 'base64url').toString()), { alg: 'RS256', typ: 'JWT' })
  const jwt = JSON.parse(Buffer.from(payload, 'base64url').toString())
  assert.equal(jwt.iss, 5992876)
  assert.ok(jwt.iat * 1000 <= now && jwt.exp * 1000 > now && jwt.exp - jwt.iat <= 600)
  assert.ok(verify('RSA-SHA256', Buffer.from(header + '.' + payload), appPublicKey, Buffer.from(signature, 'base64url')))
  if (++requests === 1) {
    assert.equal(url, 'https://api.github.com/repos/' + repo.full_name + '/installation')
    assert.equal(options.method, undefined)
    appendFileSync(${JSON.stringify(trace)}, 'lookup\\n')
    return Response.json({ id: variant === 'wrong installation' ? 187497841 : 187497840,
      app_id: 5992876, account: { login: 'GOGO-LABS-VN-CO-LTD' } })
  }
  assert.equal(requests, 2)
  assert.equal(url, 'https://api.github.com/app/installations/187497840/access_tokens')
  assert.equal(options.method, 'POST')
  assert.deepEqual(JSON.parse(options.body), { repository_ids: [1476144936],
    permissions: { contents: 'write', pull_requests: 'write' } })
  appendFileSync(${JSON.stringify(trace)}, 'mint\\n')
  if (variant === 'network error') throw new Error(token + ' ' + ${JSON.stringify(fixtureBasic)})
  const grants = { contents: 'write', pull_requests: 'write' }
  if (variant !== 'no metadata') grants.metadata = 'read'
  if (variant === 'extra permission') grants.issues = 'write'
  const repositories = variant === 'extra repo' ? [repo, { id: 1, full_name: 'other/repo' }]
    : variant === 'wrong repo' ? [{ ...repo, id: 1 }] : [repo]
  const ttl = variant === 'expired' ? 0 : variant === 'lifetime over one hour' ? 3_600_001 : 3_600_000
  return Response.json({ token, permissions: grants, repositories, expires_at: new Date(now + ttl).toISOString() })
}
`);
  const assertRedacted = (data: string) => {
    assert.equal(data.includes(fixtureToken) || data.includes(fixtureBasic), false, 'installation credential leaked');
  };
  const invoke = (variant: string) => {
    rmSync(trace, { force: true });
    const child = spawnSync(process.execPath, ['--import', 'tsx', '--import', preload, 'tools/g5-owner-mint-token.ts',
      rsaPath, receiptPath, output], { encoding: 'utf8', timeout: 10_000, env: { PATH: process.env.PATH, G5_TEST_MINT: variant } });
    assert.ifError(child.error);
    assertRedacted(child.stdout + child.stderr + readFileSync(trace, 'utf8'));
    return child;
  };
  for (const variant of ['wrong installation', 'extra repo', 'wrong repo', 'extra permission', 'expired',
    'lifetime over one hour', 'network error']) {
    await t.test(variant, () => {
      const result = invoke(variant);
      assert.equal(result.status, 1);
      assert.equal(result.stdout, '');
      assert.match(result.stderr, /^G5 token mint failed\./u);
      assert.equal(existsSync(output), false);
      assert.equal(readFileSync(trace, 'utf8'), variant === 'wrong installation' ? 'lookup\n' : 'lookup\nmint\n');
    });
  }
  for (const variant of ['default metadata', 'no metadata']) {
    await t.test(variant, () => {
      const result = invoke(variant);
      assert.equal(result.status, 0);
      assert.equal(result.stdout, expiry + '\n');
      assert.equal(result.stderr, '');
      const stat = lstatSync(output);
      assert.ok(stat.isFile() && stat.nlink === 1);
      assert.equal(stat.mode & 0o7777, 0o600);
      const raw = readFileSync(output, 'utf8');
      const { token, receipt } = g5TokenBundle.parse(JSON.parse(raw));
      assert.equal(token === fixtureToken, true);
      assertRedacted(JSON.stringify(receipt));
      assert.equal(receipt.claims.tokenDigest, sha256(fixtureToken));
      assert.equal(receipt.claims.expiresAt, expiry);
      assert.equal(receipt.claims.mintedAt, new Date(now).toISOString());
      assert.equal(receipt.claims.permissions.metadata, variant === 'no metadata' ? undefined : 'read');
      assert.ok(verify(null, g5ReceiptBytes(receipt.claims), receiptKey.publicKey, Buffer.from(receipt.signature, 'base64url')));
      assert.equal(invoke(variant).status, 1);
      assert.equal(readFileSync(output, 'utf8') === raw, true, 'existing token file was changed');
      rmSync(output);
    });
  }
});
