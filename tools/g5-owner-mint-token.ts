import { createPrivateKey, sign } from 'node:crypto';
import { constants } from 'node:fs';
import { link, mkdtemp, open, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { z } from 'zod';
import { sha256 } from '../src/contracts/digests.ts';
import { githubToken } from '../src/contracts/github.ts';
import { g5AppId, g5ReceiptBytes, g5ReceiptClaims, g5Repo, g5Target, g5TokenMaxLifetimeMs, g5TokenPermissions, g5TokenPurpose,
  g5WritePermissions, githubRepository, matchesGitHubRepository, validG5TokenLifetime } from '../src/execution/g5-installation.ts';

const ownerClockSkewMs = 60_000;
const readPermissions = { contents: 'read', pull_requests: 'read' } as const;
const readTokenPermissions = z.strictObject({
  contents: z.literal(readPermissions.contents), pull_requests: z.literal(readPermissions.pull_requests),
  metadata: z.literal('read').optional(),
});
const installation = z.object({ id: z.literal(g5Target.installationId), app_id: z.literal(g5AppId),
  account: z.object({ login: z.string() }) });
const mintedToken = z.object({ token: githubToken, expires_at: z.iso.datetime(),
  repositories: z.tuple([githubRepository]) });

async function privateKey(path: string, type: 'rsa' | 'ed25519') {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.uid !== process.getuid?.() || (stat.mode & 0o7777) !== 0o600 || stat.nlink !== 1
        || stat.size > 256 * 1024) throw new Error('g5_mint_key_custody');
    const pem = await file.readFile();
    try {
      const key = createPrivateKey({ key: pem, format: 'pem' });
      if (key.asymmetricKeyType !== type) throw new Error('g5_mint_key_type');
      return key;
    } finally { pem.fill(0); }
  } finally { await file.close(); }
}

async function github(path: string, jwt: string, body?: object): Promise<Response> {
  const response = await fetch('https://api.github.com' + path, {
    redirect: 'error', signal: AbortSignal.timeout(8_000),
    headers: { Authorization: 'Bearer ' + jwt, Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json', 'X-GitHub-Api-Version': '2022-11-28' },
    ...(body && { method: 'POST', body: JSON.stringify(body) }),
  });
  if (!response.ok) throw new Error('g5_mint_api_unavailable');
  return response;
}

async function main(args: string[]) {
  const readOnly = args[0] === '--read-only';
  const [appKeyPath, secondPath, writeOutputPath] = readOnly ? args.slice(1) : args;
  const outputPath = readOnly ? secondPath : writeOutputPath;
  if (args.length !== 3 || !appKeyPath || !secondPath || !outputPath) {
    process.stderr.write('Usage: g5-owner-mint-token APP_RSA_KEY RECEIPT_ED25519_KEY OUTPUT\n'
      + '       g5-owner-mint-token --read-only APP_RSA_KEY OUTPUT\n');
    process.exitCode = 1;
    return;
  }
  const appKey = await privateKey(appKeyPath, 'rsa');
  const receiptKey = readOnly ? undefined : await privateKey(secondPath, 'ed25519');
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const iat = Math.floor(Date.now() / 1_000) - 30;
  const jwtBody = encode({ alg: 'RS256', typ: 'JWT' }) + '.' + encode({ iat, exp: iat + 540, iss: g5AppId });
  const jwt = jwtBody + '.' + sign('RSA-SHA256', Buffer.from(jwtBody), appKey).toString('base64url');

  const lookup = await github('/repos/' + g5Repo.full_name + '/installation', jwt);
  const bound = installation.parse(await lookup.json());
  if (bound.account.login.toLowerCase() !== g5Target.owner.toLowerCase()) throw new Error('g5_mint_installation');
  const response = await github(`/app/installations/${bound.id}/access_tokens`, jwt,
    { repository_ids: [g5Repo.id], permissions: readOnly ? readPermissions : g5WritePermissions });
  const minted = mintedToken.extend({ permissions: readOnly ? readTokenPermissions : g5TokenPermissions })
    .parse(await response.json());
  const now = Date.now();
  const expiresAt = Date.parse(minted.expires_at);
  // When the Owner clock is behind, use GitHub's response time to keep the signed lifetime at one hour.
  const mintedAt = expiresAt - now > g5TokenMaxLifetimeMs ? Date.parse(response.headers.get('date') ?? '') : now;
  if (!matchesGitHubRepository(minted.repositories[0], g5Target) || mintedAt - now > ownerClockSkewMs
      || !validG5TokenLifetime(mintedAt, expiresAt, Math.max(now, mintedAt), 0)) {
    throw new Error('g5_mint_scope_or_expiry');
  }
  let contents = minted.token;
  if (receiptKey) {
    const claims = g5ReceiptClaims.parse({ purpose: g5TokenPurpose, appId: g5AppId, installationId: bound.id,
      repository: g5Repo, permissions: minted.permissions, tokenDigest: sha256(minted.token),
      mintedAt: new Date(mintedAt).toISOString(), expiresAt: minted.expires_at });
    const signature = sign(null, g5ReceiptBytes(claims), receiptKey).toString('base64url');
    contents = JSON.stringify({ token: minted.token, receipt: { claims, signature } });
  }

  const directory = await mkdtemp(join(dirname(outputPath), '.g5-mint-'));
  try {
    const temporary = join(directory, 'installation.json');
    await writeFile(temporary, contents + '\n', { flag: 'wx', mode: 0o600 });
    if (Date.now() >= expiresAt) throw new Error('g5_mint_expired');
    await link(temporary, outputPath);
  } finally { await rm(directory, { recursive: true, force: true }); }
  process.stdout.write(minted.expires_at + '\n');
}

process.umask(0o077);
await main(process.argv.slice(2)).catch(() => {
  process.stderr.write('G5 token mint failed. Check key custody, GitHub binding, scope, expiry, and output path.\n');
  process.exitCode = 1;
});
