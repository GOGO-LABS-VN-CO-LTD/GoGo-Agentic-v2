import { createPrivateKey, sign } from 'node:crypto';
import { constants } from 'node:fs';
import { link, mkdtemp, open, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { z } from 'zod';
import { sha256 } from '../src/contracts/digests.ts';
import { g5AppId, g5ReceiptBytes, g5ReceiptClaims, g5Repo, g5Target, g5TokenPermissions, g5TokenPurpose,
  g5WritePermissions, githubRepository, githubToken, matchesGitHubRepository, validG5TokenLifetime } from '../src/execution/g5-installation.ts';

const installation = z.object({ id: z.literal(g5Target.installationId), app_id: z.literal(g5AppId),
  account: z.object({ login: z.string() }) });
const mintedToken = z.object({ token: githubToken, expires_at: z.iso.datetime(), permissions: g5TokenPermissions,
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

async function github(path: string, jwt: string, body?: object): Promise<unknown> {
  const response = await fetch('https://api.github.com' + path, {
    redirect: 'error', signal: AbortSignal.timeout(8_000),
    headers: { Authorization: 'Bearer ' + jwt, Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json', 'X-GitHub-Api-Version': '2022-11-28' },
    ...(body && { method: 'POST', body: JSON.stringify(body) }),
  });
  if (!response.ok) throw new Error('g5_mint_api_unavailable');
  return response.json();
}

async function main(args: string[]) {
  const [appKeyPath, receiptKeyPath, outputPath] = args;
  if (args.length !== 3 || !appKeyPath || !receiptKeyPath || !outputPath) {
    process.stderr.write('Usage: g5-owner-mint-token APP_RSA_KEY RECEIPT_ED25519_KEY OUTPUT\n');
    process.exitCode = 1;
    return;
  }
  const appKey = await privateKey(appKeyPath, 'rsa');
  const receiptKey = await privateKey(receiptKeyPath, 'ed25519');
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const iat = Math.floor(Date.now() / 1_000) - 30;
  const jwtBody = encode({ alg: 'RS256', typ: 'JWT' }) + '.' + encode({ iat, exp: iat + 540, iss: g5AppId });
  const jwt = jwtBody + '.' + sign('RSA-SHA256', Buffer.from(jwtBody), appKey).toString('base64url');

  const bound = installation.parse(await github('/repos/' + g5Repo.full_name + '/installation', jwt));
  if (bound.account.login.toLowerCase() !== g5Target.owner.toLowerCase()) throw new Error('g5_mint_installation');
  const minted = mintedToken.parse(await github(`/app/installations/${bound.id}/access_tokens`, jwt,
    { repository_ids: [g5Repo.id], permissions: g5WritePermissions }));
  const now = Date.now();
  const expiresAt = Date.parse(minted.expires_at);
  if (!matchesGitHubRepository(minted.repositories[0], g5Target) || !validG5TokenLifetime(now, expiresAt, now, 0)) {
    throw new Error('g5_mint_scope_or_expiry');
  }
  const claims = g5ReceiptClaims.parse({ purpose: g5TokenPurpose, appId: g5AppId, installationId: bound.id,
    repository: g5Repo, permissions: minted.permissions, tokenDigest: sha256(minted.token),
    mintedAt: new Date(now).toISOString(), expiresAt: minted.expires_at });
  const signature = sign(null, g5ReceiptBytes(claims), receiptKey).toString('base64url');

  const directory = await mkdtemp(join(dirname(outputPath), '.g5-mint-'));
  try {
    const temporary = join(directory, 'installation.json');
    await writeFile(temporary, JSON.stringify({ token: minted.token, receipt: { claims, signature } }) + '\n',
      { flag: 'wx', mode: 0o600 });
    if (Date.now() >= expiresAt) throw new Error('g5_mint_expired');
    await link(temporary, outputPath);
  } finally { await rm(directory, { recursive: true, force: true }); }
  process.stdout.write(claims.expiresAt + '\n');
}

process.umask(0o077);
await main(process.argv.slice(2)).catch(() => {
  process.stderr.write('G5 token mint failed. Check key custody, GitHub binding, scope, expiry, and output path.\n');
  process.exitCode = 1;
});
