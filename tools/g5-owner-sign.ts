import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { link, mkdtemp, open, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../src/contracts/digests.ts';
import { digest, id, ProductSchema, SubjectSchema } from '../src/contracts/scope.ts';
import { readBrainInventoryPin } from '../src/persistence/brain-inventory-pin.ts';
import { verifyBrainInventory } from '../src/persistence/brain-inventory-verifier.ts';

const proofClaims = z.strictObject({
  channel: z.enum(['cli', 'worker']), externalId: z.string().min(1).max(512),
  sessionId: id, subject: SubjectSchema, scope: ProductSchema, environmentId: id,
  policyDigest: digest, expiresAt: z.iso.datetime(),
});
const approvalClaims = z.strictObject({ goalId: id, reviewId: id, planDigest: digest, expiresAt: z.iso.datetime() });

async function readPrivateKey(path: string) {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.uid !== process.getuid?.() || (info.mode & 0o7777) !== 0o600) {
      throw new Error('private_key_custody');
    }
    const pem = await file.readFile();
    try {
      const key = createPrivateKey({ key: pem, format: 'pem' });
      if (key.asymmetricKeyType !== 'ed25519') throw new Error('private_key_type');
      return key;
    } finally { pem.fill(0); }
  } finally { await file.close(); }
}

async function publish(path: string, artifact: string | Buffer) {
  const directory = await mkdtemp(join(dirname(path), '.g5-sign-'));
  try {
    const temporary = join(directory, 'artifact');
    await writeFile(temporary, artifact, { flag: 'wx', mode: 0o600 });
    // Publish a complete artifact atomically, without replacing a previous file.
    await link(temporary, path);
  } finally { await rm(directory, { recursive: true, force: true }); }
}

async function main(args: string[]) {
  const [command, privatePath, verificationPath, inputPath, outputPath] = args;
  if (args.length !== 5 || !command || !privatePath || !verificationPath || !inputPath || !outputPath
    || !['proof', 'inventory', 'approval'].includes(command)) {
    process.stderr.write('Usage: g5-owner-sign <proof|inventory|approval> PRIVATE_KEY PUBLIC_KEY_OR_PIN INPUT OUTPUT\n');
    process.exitCode = 1;
    return;
  }
  const key = await readPrivateKey(privatePath);
  const input = await readFile(inputPath);
  if (command === 'inventory') {
    const pin = await readBrainInventoryPin(verificationPath);
    const signature = sign(null, input, key);
    verifyBrainInventory(input, signature, pin);
    await publish(outputPath, signature);
    return;
  }

  const publicPem = await readFile(verificationPath, 'utf8');
  if (!publicPem.startsWith('-----BEGIN PUBLIC KEY-----')) throw new Error('public_key_format');
  const publicKey = createPublicKey(publicPem);
  const claims = (command === 'proof' ? proofClaims : approvalClaims).parse(JSON.parse(input.toString('utf8')));
  const ttl = Date.parse(claims.expiresAt) - Date.now();
  const maxTtl = (command === 'proof' ? 30 : 5) * 60_000;
  if (ttl <= 0 || ttl > maxTtl || publicKey.asymmetricKeyType !== 'ed25519') throw new Error('signing_claims_or_key');
  const bytes = Buffer.from(canonicalDigest(claims), 'ascii');
  const signature = sign(null, bytes, key);
  if (!verify(null, bytes, publicKey, signature)) throw new Error('signature_verification');
  await publish(outputPath, JSON.stringify({ claims, signature: signature.toString('base64url') }) + '\n');
}

process.umask(0o077);
await main(process.argv.slice(2)).catch(() => {
  process.stderr.write('G5 signing failed. Check key custody, claims/TTL, verification key or pin, and output path.\n');
  process.exitCode = 1;
});
