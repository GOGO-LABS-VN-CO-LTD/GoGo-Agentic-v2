import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { link, mkdtemp, open, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { z } from 'zod';
import { canonicalDigest, planDigest } from '../src/contracts/digests.ts';
import { G5AttemptReviewSchema, verifyG5WorkerSignature, workerProofMaxTtlMs } from '../src/entry/g5-attempt-contracts.ts';
import { digest, id, PlanPathSchema, ProductSchema, revision, SubjectSchema, TaskPathSchema } from '../src/contracts/scope.ts';
import { readBrainInventoryPin } from '../src/persistence/brain-inventory-pin.ts';
import { verifyBrainInventory } from '../src/persistence/brain-inventory-verifier.ts';

import { PlanTaskSchema, PlanVersionSchema } from '../src/contracts/domain.ts';
import { GrantRefSchema } from '../src/contracts/expansion.ts';
import { pilotTaskGraph, pilotTarget } from '../src/entry/g5-pilot-dispatch-config.ts';
import { pilotPlanPath, pilotReviewBindings } from './g5-pilot-dispatch.ts';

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

const reviewBindings = z.object({
  path: PlanPathSchema, taskPath: TaskPathSchema, repositoryId: digest, scopeEpoch: revision, planDigest: digest,
  target: z.object({ repositoryId: z.number(), installationId: z.number(), owner: id, repo: id }),
  builderGrants: z.array(GrantRefSchema).length(2),
  write: z.strictObject({ key: id, baseSha: z.string(), baseRef: z.literal('refs/heads/main'), file: z.literal('g5-proof.txt') }),
});
const signingSelection = z.strictObject({
  profile: z.literal('two-task'), runId: id, scope: ProductSchema, agentId: id, repositoryId: digest,
  baseSha: z.string().regex(/^[0-9a-f]{40}$/u), target: reviewBindings.shape.target,
});

async function reviewApproval(preparePath: string, reviewPath: string, selectionPath: string) {
  const [rawPrepare, rawReview, rawSelection] = await Promise.all([preparePath, reviewPath, selectionPath].map(async path =>
    JSON.parse(await readFile(path, 'utf8')) as unknown));
  const selected = signingSelection.parse(rawSelection);
  const prepared = reviewBindings.parse(rawPrepare);
  const review = reviewBindings.extend({
    profile: z.literal('two-task'), task: PlanTaskSchema, tasks: z.array(PlanTaskSchema).length(2),
    plan: PlanVersionSchema, reviewId: z.uuid(), expiresAt: z.iso.datetime(), confirmationDigest: digest,
  }).parse(rawReview);
  const path = pilotPlanPath(selected, selected.runId);
  const graph = pilotTaskGraph(selected.profile);
  const taskPath = { ...path, taskId: graph[0]!.taskId };
  const { builderGrants, writeFor, actionsFor } = pilotReviewBindings(path, selected.repositoryId, selected.agentId, selected.baseSha);
  const exactDigest = planDigest(review.plan);
  const expected = { path, taskPath, repositoryId: selected.repositoryId, scopeEpoch: review.plan.scopeEpoch,
    planDigest: exactDigest, target: pilotTarget, builderGrants, write: writeFor(taskPath.taskId) };
  const equal = (left: unknown, right: unknown) => canonicalDigest(left) === canonicalDigest(right);
  const tasks = graph.map(({ taskId }) => review.plan.tasks.find(task => task.path.taskId === taskId));
  if (!equal(selected.target, pilotTarget) || !equal(prepared, expected) || !equal(reviewBindings.parse(review), expected)
    || !equal(review.plan.path, path) || review.confirmationDigest !== exactDigest
    || review.plan.tasks.length !== 2 || !equal(review.tasks, review.plan.tasks) || !equal(review.task, tasks[0])
    || !equal(review.plan.planning.repositories, [{ repositoryId: selected.repositoryId, installationId: String(pilotTarget.installationId) }])
    || !graph.every(({ taskId, dependencies }, index) => {
      const task = tasks[index];
      return task && equal(task.path, { ...path, taskId }) && task.repositoryId === selected.repositoryId
        && task.baseRevision === selected.baseSha && equal(task.allowedPaths, [expected.write.file])
        && equal(task.dependencies, dependencies)
        && equal(task.allowedActions.map(canonicalDigest).sort(), actionsFor(writeFor(taskId)).map(canonicalDigest).sort());
    })) throw new Error('approval_review_binding');

  const now = Date.now();
  const deadline = Math.min(Date.parse(review.expiresAt), now + 240_000);
  if (deadline <= now) throw new Error('approval_review_expired');
  const claims = approvalClaims.parse({ goalId: path.goalId, reviewId: review.reviewId, planDigest: exactDigest,
    expiresAt: new Date(deadline).toISOString() });
  process.stderr.write(JSON.stringify({
    profile: selected.profile, runId: selected.runId, ...expected, tasks, reviewId: review.reviewId,
    reviewExpiresAt: review.expiresAt, expiresAt: claims.expiresAt, ttlMs: deadline - now,
  }, null, 2) + '\n');
  const confirmation = createInterface({ input: process.stdin, output: process.stderr });
  try {
    if (await confirmation.question('Confirm the reviewed plan digest ' + exactDigest + '\n') !== exactDigest) {
      throw new Error('approval_not_confirmed');
    }
  } finally { confirmation.close(); }
  return claims;
}

async function main(args: string[]) {
  const [command, privatePath, verificationPath, inputPath, outputPath] = args;
  const reviewed = command === 'approval-two-task';
  if (args.length !== (reviewed ? 7 : 5) || !command || !privatePath || !verificationPath || !inputPath || !outputPath
    || !['proof', 'inventory', 'approval', 'attempt', 'approval-two-task'].includes(command)) {
    process.stderr.write('Usage: g5-owner-sign <proof|inventory|approval|attempt> PRIVATE_KEY PUBLIC_KEY_OR_PIN INPUT OUTPUT\n       g5-owner-sign approval-two-task PRIVATE_KEY PUBLIC_KEY PREPARE OUTPUT REVIEW LOCAL_SELECTION\n');
    process.exitCode = 1;
    return;
  }
  if (command === 'attempt') return signAttempt(privatePath, verificationPath, inputPath, outputPath);
  const reviewedClaims = reviewed ? await reviewApproval(inputPath, args[5]!, args[6]!) : undefined;
  const key = await readPrivateKey(privatePath);
  if (command === 'inventory') {
    const input = await readFile(inputPath);
    const pin = await readBrainInventoryPin(verificationPath);
    const signature = sign(null, input, key);
    verifyBrainInventory(input, signature, pin);
    await publish(outputPath, signature);
    return;
  }

  const publicPem = await readFile(verificationPath, 'utf8');
  if (!publicPem.startsWith('-----BEGIN PUBLIC KEY-----')) throw new Error('public_key_format');
  const publicKey = createPublicKey(publicPem);
  const claims = reviewedClaims ?? (command === 'proof' ? proofClaims : approvalClaims).parse(JSON.parse(await readFile(inputPath, 'utf8')));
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
