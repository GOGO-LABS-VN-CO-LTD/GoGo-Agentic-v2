import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, verify } from 'node:crypto';
import { existsSync, lstatSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { g5ReceiptBytes, g5TokenBundle } from '../../src/execution/g5-installation.ts';
import { fixtureBasic, fixtureRepo, fixtureToken, invalidInstallationTokens } from '../integration/fixtures/g5-token.ts';

void test('G5 Owner CLI mints one bound token into a new private file and redacts output', async t => {
  const root = mkdtempSync(join(tmpdir(), 'g5-owner-mint-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const appKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const receiptKey = generateKeyPairSync('ed25519');
  const rsaPath = join(root, 'app.pem');
  const receiptPath = join(root, 'receipt.pem');
  writeFileSync(rsaPath, appKey.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  writeFileSync(receiptPath, receiptKey.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  const now = Math.floor(Date.now() / 1_000) * 1_000;
  const expiry = new Date(now + 3_600_000).toISOString();
  const trace = join(root, 'api');
  const preload = join(root, 'github.mjs');
  const output = join(root, 'installation.json');
  writeFileSync(preload, `
import assert from 'node:assert/strict'
import { verify } from 'node:crypto'
import { appendFileSync } from 'node:fs'
const variant = process.env.G5_TEST_MINT
const permission = process.env.G5_TEST_MINT_PERMISSION
const repo = ${JSON.stringify(fixtureRepo)}
const token = ${JSON.stringify(invalidInstallationTokens)}[variant] ?? ${JSON.stringify(fixtureToken)}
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
    permissions: { contents: permission, pull_requests: permission } })
  appendFileSync(${JSON.stringify(trace)}, 'mint\\n')
  if (variant === 'network error') throw new Error(token + ' ' + ${JSON.stringify(fixtureBasic)})
  const grants = { contents: permission, pull_requests: permission }
  if (variant !== 'no metadata') grants.metadata = 'read'
  if (variant === 'extra permission') grants.issues = 'read'
  if (variant === 'contents write') grants.contents = 'write'
  if (variant === 'pull requests write') grants.pull_requests = 'write'
  if (variant === 'metadata write') grants.metadata = 'write'
  if (variant === 'missing permission') delete grants.pull_requests
  const repositories = variant === 'extra repo' ? [repo, { id: 1, full_name: 'other/repo' }]
    : variant === 'wrong repo' ? [{ ...repo, id: 1 }] : [repo]
  const skew = { 'clock skew at limit': 60_000, 'clock skew over limit': 61_000,
    'lifetime over one hour': 60_000 }[variant] ?? 0
  const ttl = { expired: 0, 'lifetime over one hour': 3_600_001, 'missing date with skew': 3_600_001 }[variant] ?? 3_600_000
  const headers = variant === 'missing date with skew' ? {} : { Date: new Date(now + skew).toUTCString() }
  return Response.json({ token, permissions: grants, repositories, expires_at: new Date(now + skew + ttl).toISOString() },
    { headers })
}
`);
  const assertRedacted = (data: string) => {
    assert.equal(data.includes(fixtureToken) || data.includes(fixtureBasic), false, 'installation credential leaked');
  };
  const invoke = (variant: string, permission: 'read' | 'write') => {
    rmSync(trace, { force: true });
    const args = permission === 'read' ? ['--read-only', rsaPath, output] : [rsaPath, receiptPath, output];
    const child = spawnSync(process.execPath, ['--import', 'tsx', '--import', preload, 'tools/g5-owner-mint-token.ts',
      ...args], { encoding: 'utf8', timeout: 10_000,
      env: { PATH: process.env.PATH, G5_TEST_MINT: variant, G5_TEST_MINT_PERMISSION: permission } });
    assert.ifError(child.error);
    assertRedacted(child.stdout + child.stderr + readFileSync(trace, 'utf8'));
    return child;
  };
  for (const permission of ['write', 'read'] as const) {
    const rejected = ['wrong installation', 'extra repo', 'wrong repo', 'extra permission', 'missing permission',
      'metadata write', 'expired', 'clock skew over limit', 'lifetime over one hour', 'missing date with skew', 'network error',
      ...Object.keys(invalidInstallationTokens)];
    if (permission === 'read') rejected.push('contents write', 'pull requests write');
    for (const variant of rejected) {
      await t.test(permission + ': rejects ' + variant, () => {
        const result = invoke(variant, permission);
        assert.equal(result.status, 1);
        assert.equal(result.stdout, '');
        assert.match(result.stderr, /^G5 token mint failed\./u);
        assert.equal(existsSync(output), false);
        assert.equal(readFileSync(trace, 'utf8'), variant === 'wrong installation' ? 'lookup\n' : 'lookup\nmint\n');
      });
    }
    for (const variant of ['default metadata', 'no metadata', 'clock skew at limit']) {
      await t.test(permission + ': accepts ' + variant, () => {
        const result = invoke(variant, permission);
        const skew = variant === 'clock skew at limit' ? 60_000 : 0;
        const expectedExpiry = skew ? new Date(now + 3_600_000 + skew).toISOString() : expiry;
        assert.equal(result.status, 0);
        assert.equal(result.stdout, expectedExpiry + '\n');
        assert.equal(result.stderr, '');
        const stat = lstatSync(output);
        assert.ok(stat.isFile() && stat.nlink === 1);
        assert.equal(stat.mode & 0o7777, 0o600);
        const raw = readFileSync(output, 'utf8');
        if (permission === 'read') {
          assert.equal(raw === fixtureToken + '\n', true, 'readback requires the raw token');
        } else {
          const { token, receipt } = g5TokenBundle.parse(JSON.parse(raw));
          assert.equal(token === fixtureToken, true);
          assertRedacted(JSON.stringify(receipt));
          assert.equal(receipt.claims.tokenDigest, sha256(fixtureToken));
          assert.equal(receipt.claims.expiresAt, expectedExpiry);
          assert.equal(receipt.claims.mintedAt, new Date(now + skew).toISOString());
          assert.equal(receipt.claims.permissions.metadata, variant === 'no metadata' ? undefined : 'read');
          assert.ok(verify(null, g5ReceiptBytes(receipt.claims), receiptKey.publicKey, Buffer.from(receipt.signature, 'base64url')));
        }
        assert.equal(invoke(variant, permission).status, 1);
        assert.equal(readFileSync(output, 'utf8') === raw, true, 'existing token file was changed');
        rmSync(output);
      });
    }
  }
});
