import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { link, mkdtemp, open, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { z } from 'zod';
import { NewCallerGrantReissueClaimsSchema, callerGrantReissueBytes } from '../src/contracts/caller-grant-reissue.ts';
import { DeploymentTransitionClaimsSchema, deploymentTransitionBytes, TelegramTransitionClaimsSchema } from '../src/contracts/deployment-transition.ts';
import { PreplanGoalCloseClaimsSchema, preplanGoalCloseBytes } from '../src/contracts/preplan-goal-close.ts';
import { PilotOwnerRecoveryClaims, pilotOwnerRecoveryBytes } from '../src/contracts/pilot-owner-recovery.ts';
import { canonicalDigest, sha256 } from '../src/contracts/digests.ts';
import { RenewRunAuthorizationSchema, runRenewalBytes } from '../src/contracts/run-renewal.ts';
import { G5AttemptReviewSchema, verifyG5WorkerSignature, workerProofMaxTtlMs } from '../src/entry/g5-attempt-contracts.ts';
import { digest, id, ProductSchema, SubjectSchema } from '../src/contracts/scope.ts';
import { readBrainInventoryPin } from '../src/persistence/brain-inventory-pin.ts';
import { verifyBrainInventory } from '../src/persistence/brain-inventory-verifier.ts';
import { verificationClaims } from '../src/persistence/g5-verification.ts';
import { g5OwnerApprovalClaims, g5OwnerRunClaims, g5OwnerSpkiDigest, RouteChangeClaims, routeChangeSigningBytes } from '../src/persistence/g5-owner-key.ts';
import { SignedTelegramPlanningManifestSchema, TelegramPlanningClaimsSchema, telegramPlanningManifestBytes }
  from '../src/planning/telegram-planning-manifest.ts';

import { pilotGrantBytes, pilotGrantClaims, pilotGrantExpiry } from './g5-pilot-grant.ts';

const proofClaims = z.strictObject({
  channel: z.enum(['cli', 'worker']), externalId: z.string().min(1).max(512),
  sessionId: id, subject: SubjectSchema, scope: ProductSchema, environmentId: id,
  policyDigest: digest, expiresAt: z.iso.datetime(),
});

const renewalDraft = z.union([RenewRunAuthorizationSchema,
  z.strictObject({ claims: RenewRunAuthorizationSchema, signingBytesBase64: z.base64() })]);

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

async function signAttempt(privatePath: string, publicPath: string, inputPath: string, outputPath: string) {
  const evidencePath = process.env.G5_ATTEMPT_EVIDENCE;
  if (!evidencePath) throw new Error('attempt_evidence_required');
  const [inputStat, evidenceStat] = await Promise.all([stat(inputPath), stat(evidencePath)]);
  if (!inputStat.isFile() || !evidenceStat.isFile()
      || (inputStat.dev === evidenceStat.dev && inputStat.ino === evidenceStat.ino)) throw new Error('attempt_evidence_required');
  const review = G5AttemptReviewSchema.parse(JSON.parse(await readFile(inputPath, 'utf8')));
  const evidence = G5AttemptReviewSchema.parse(JSON.parse(await readFile(evidencePath, 'utf8')));
  const { claims, request, attemptId, scope } = review;
  const ttl = Date.parse(claims.expiresAt) - Date.now();
  if (canonicalDigest(review) !== canonicalDigest(evidence) || claims.requestDigest !== canonicalDigest(request)
      || claims.sessionId !== request.sessionId || attemptId !== request.attemptId
      || canonicalDigest(scope) !== canonicalDigest(request.path.scope) || ttl <= 0 || ttl > workerProofMaxTtlMs) {
    throw new Error('attempt_evidence_mismatch');
  }
  const hash = canonicalDigest(claims);
  process.stderr.write(JSON.stringify({ environmentId: review.environmentId, attemptId, scope, claims }, null, 2) + '\n');
  const confirmation = createInterface({ input: process.stdin, output: process.stderr });
  try {
    if (await confirmation.question('Confirm the reviewed claims digest ' + hash + '\n') !== hash) {
      throw new Error('attempt_not_confirmed');
    }
  } finally { confirmation.close(); }
  if (Date.parse(claims.expiresAt) <= Date.now()) throw new Error('attempt_expired');
  const pem = await readFile(publicPath, 'utf8');
  if (!pem.startsWith('-----BEGIN PUBLIC KEY-----')) throw new Error('public_key_format');
  const key = await readPrivateKey(privatePath);
  const signature = sign(null, Buffer.from(hash, 'ascii'), key).toString('base64url');
  const proof = { claims, signature };
  if (!verifyG5WorkerSignature(proof, createPublicKey(pem))) throw new Error('signature_verification');
  await publish(outputPath, JSON.stringify(proof) + '\n');
}

// I6d slice 1 (tgp1b-i6d-design.md): the Owner signs the exact canonical commissioning payload of a production Telegram
// route (the planning manifest claims) on the Owner machine. The tool shows what the Owner reviews (scope, repositories,
// snapshot paths, destinations, models, budget, window, worker, grant policies), takes the typed digest of the exact
// bytes the installer pins, and only then reads owner.key. Only the signed public artifact leaves this machine. The
// public key must be the one the claims name (`signerKeyId`): a key commissioned for another purpose cannot sign it.
async function signPlanningManifest(privatePath: string, publicPath: string, inputPath: string, outputPath: string) {
  const claims = TelegramPlanningClaimsSchema.parse(JSON.parse(await readFile(inputPath, 'utf8')));
  const pem = await readFile(publicPath, 'utf8');
  if (!pem.startsWith('-----BEGIN PUBLIC KEY-----')) throw new Error('public_key_format');
  const publicKey = createPublicKey(pem);
  if (publicKey.asymmetricKeyType !== 'ed25519' || claims.signerKeyId !== g5OwnerSpkiDigest(publicKey)) throw new Error('signing_claims_or_key');
  const notBefore = Date.parse(claims.notBefore);
  const notAfter = Date.parse(claims.notAfter);
  if (!(notBefore < notAfter) || notAfter <= Date.now()) throw new Error('signing_claims_or_key');
  const bytes = telegramPlanningManifestBytes(claims);
  const hash = sha256(bytes);
  const review = { environmentId: claims.environmentId, scope: claims.scope, routeId: claims.routeId, revision: claims.revision,
    window: [claims.notBefore, claims.notAfter], worker: claims.worker,
    repositories: claims.repositories.map(({ repository, baseRef, allowedPaths, snapshotPaths }) => ({ repository, baseRef, allowedPaths, snapshotPaths })),
    destinations: { synthesis: claims.providerGrantPolicy.launchers.synthesis.destination,
      challenger: claims.providerGrantPolicy.launchers.challenger.destination },
    models: claims.models, budget: claims.budget, publishGrantPolicy: claims.publishGrantPolicy,
    providerGrantPolicy: claims.providerGrantPolicy, directInputUse: claims.directInputUse ?? null,
    requirements: claims.requirements, signerKeyId: claims.signerKeyId };
  process.stderr.write(JSON.stringify({ review, claims }, null, 2) + '\n');
  const confirmation = createInterface({ input: process.stdin, output: process.stderr });
  try {
    if (await confirmation.question('Confirm the planning manifest digest ' + hash + '\n') !== hash) throw new Error('manifest_not_confirmed');
  } finally { confirmation.close(); }
  if (Date.parse(claims.notAfter) <= Date.now()) throw new Error('signing_claims_or_key');
  const key = await readPrivateKey(privatePath);
  const signature = sign(null, bytes, key);
  if (!verify(null, bytes, publicKey, signature)) throw new Error('signature_verification');
  const signed = SignedTelegramPlanningManifestSchema.parse({ claims, signature: signature.toString('base64url') });
  await publish(outputPath, JSON.stringify(signed) + '\n');
}

async function main(args: string[]) {
  const [command, privatePath, verificationPath, inputPath, outputPath] = args;
  if (args.length !== 5 || !command || !privatePath || !verificationPath || !inputPath || !outputPath
    || !['proof', 'inventory', 'approval', 'run', 'attempt', 'renew', 'verification', 'grant', 'transition-deployment', 'close-preplan-goal', 'release-stopped-claim', 'close-unadmitted-goal', 'reissue-caller-grants', 'route-change', 'planning-manifest'].includes(command)) {
    process.stderr.write('Usage: g5-owner-sign <proof|inventory|approval|run|attempt|renew|verification|grant|transition-deployment|close-preplan-goal|release-stopped-claim|close-unadmitted-goal|reissue-caller-grants|route-change|planning-manifest> PRIVATE_KEY PUBLIC_KEY_OR_PIN INPUT OUTPUT\n');
    process.exitCode = 1;
    return;
  }
  if (command === 'attempt') return signAttempt(privatePath, verificationPath, inputPath, outputPath);
  if (command === 'planning-manifest') return signPlanningManifest(privatePath, verificationPath, inputPath, outputPath);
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
  if (command === 'renew') {
    // Accept the host's renew-export draft as is. Its byte copy must equal what these claims canonicalize to.
    const draft = renewalDraft.parse(JSON.parse(input.toString('utf8')));
    const claims = 'claims' in draft ? draft.claims : draft;
    if (Date.parse(claims.expiresAt) <= Date.now() || publicKey.asymmetricKeyType !== 'ed25519') {
      throw new Error('signing_claims_or_key');
    }
    const bytes = runRenewalBytes(claims);
    if ('claims' in draft && !Buffer.from(draft.signingBytesBase64, 'base64').equals(bytes)) throw new Error('renewal_draft_bytes');
    const signature = sign(null, bytes, key);
    if (!verify(null, bytes, publicKey, signature)) throw new Error('signature_verification');
    await publish(outputPath, JSON.stringify({ claims, signature: signature.toString('base64url') }) + '\n');
    return;
  }
  if (command === 'release-stopped-claim' || command === 'close-unadmitted-goal') {
    const claims = PilotOwnerRecoveryClaims.parse(JSON.parse(input.toString('utf8')));
    if (claims.action !== command || Date.parse(claims.expiresAt) <= Date.now() || publicKey.asymmetricKeyType !== 'ed25519') {
      throw new Error('signing_claims_or_key');
    }
    const bytes = pilotOwnerRecoveryBytes(claims);
    const signature = sign(null, bytes, key);
    if (!verify(null, bytes, publicKey, signature)) throw new Error('signature_verification');
    await publish(outputPath, JSON.stringify({ claims, signature: signature.toString('base64url') }) + '\n');
    return;
  }
  if (command === 'close-preplan-goal') {
    const claims = PreplanGoalCloseClaimsSchema.parse(JSON.parse(input.toString('utf8')));
    if (publicKey.asymmetricKeyType !== 'ed25519') throw new Error('signing_claims_or_key');
    const bytes = preplanGoalCloseBytes(claims);
    const signature = sign(null, bytes, key);
    if (!verify(null, bytes, publicKey, signature)) throw new Error('signature_verification');
    await publish(outputPath, JSON.stringify({ claims, signature: signature.toString('base64url') }) + '\n');
    return;
  }
  if (command === 'route-change') {
    const claims = RouteChangeClaims.parse(JSON.parse(input.toString('utf8')));
    const ttl = Date.parse(claims.expiresAt) - Date.now();
    if (ttl <= 0 || ttl > 5 * 60_000 || publicKey.asymmetricKeyType !== 'ed25519') throw new Error('signing_claims_or_key');
    const bytes = routeChangeSigningBytes(claims);
    const signature = sign(null, bytes, key);
    if (!verify(null, bytes, publicKey, signature)) throw new Error('signature_verification');
    await publish(outputPath, JSON.stringify({ claims, signature: signature.toString('base64url') }) + '\n');
    return;
  }
  if (command === 'reissue-caller-grants') {
    const claims = NewCallerGrantReissueClaimsSchema.parse(JSON.parse(input.toString('utf8')));
    if (Date.parse(claims.issuedAt) > Date.now() || Date.parse(claims.expiresAt) <= Date.now()
        || publicKey.asymmetricKeyType !== 'ed25519') throw new Error('signing_claims_or_key');
    const bytes = callerGrantReissueBytes(claims);
    const signature = sign(null, bytes, key);
    if (!verify(null, bytes, publicKey, signature)) throw new Error('signature_verification');
    await publish(outputPath, JSON.stringify({ claims, signature: signature.toString('base64url') }) + '\n');
    return;
  }
  if (command === 'transition-deployment') {
    const claims = z.union([DeploymentTransitionClaimsSchema, TelegramTransitionClaimsSchema]).parse(JSON.parse(input.toString('utf8')));
    if (Date.parse(claims.expiresAt) <= Date.now() || publicKey.asymmetricKeyType !== 'ed25519') {
      throw new Error('signing_claims_or_key');
    }
    const bytes = deploymentTransitionBytes(claims);
    const signature = sign(null, bytes, key);
    if (!verify(null, bytes, publicKey, signature)) throw new Error('signature_verification');
    await publish(outputPath, JSON.stringify({ claims, signature: signature.toString('base64url') }) + '\n');
    return;
  }
  if (command === 'verification' || command === 'grant') {
    const draft: unknown = JSON.parse(input.toString('utf8'));
    const claims = command === 'grant' ? pilotGrantClaims.parse(draft) : verificationClaims.parse(draft);
    if (claims.action === 'issue-grant' && (Date.parse(claims.issuedAt) > Date.now()
        || Date.parse(pilotGrantExpiry(claims)) <= Date.now() || publicKey.asymmetricKeyType !== 'ed25519')) {
      throw new Error('signing_claims_or_key');
    }
    const bytes = claims.action === 'issue-grant' ? pilotGrantBytes(claims) : Buffer.from(canonicalDigest(claims), 'ascii');
    const signature = sign(null, bytes, key);
    if (!verify(null, bytes, publicKey, signature)) throw new Error('signature_verification');
    await publish(outputPath, JSON.stringify({ claims, signature: signature.toString('base64url') }) + '\n');
    return;
  }
  const claims = (command === 'proof' ? proofClaims : command === 'run' ? g5OwnerRunClaims : g5OwnerApprovalClaims).parse(JSON.parse(input.toString('utf8')));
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
