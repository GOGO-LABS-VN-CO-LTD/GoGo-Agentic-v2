import { createPublicKey, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { SignedDelegatedVerificationSchema } from '../contracts/delegation-envelope.ts';
import { id, sameGoal, sameScope, sameSubject, type GoalPath, type RunPath, type Subject } from '../contracts/scope.ts';
import { assertControlGrant } from './commands.ts';
import { g5OwnerSpkiDigest } from './g5-owner-key.ts';
import { CompletionReadback } from './replan.ts';
import { scopeKey, type Sql } from './postgres.ts';

export const verificationClaims = z.strictObject({ action: z.literal('record-verification'), environmentId: id,
  check: CompletionReadback.shape.checks.element });
const signedVerification = z.strictObject({ claims: verificationClaims, signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u) });

export async function ingestPilotVerification(input: unknown, environmentId: string, policyDigest: string, goal: GoalPath, verifier: Subject,
  key: KeyObject, sql: Sql) {
  const { claims, signature } = signedVerification.parse(input);
  const { check } = claims;
  const { path, grant } = check;
  if (key.asymmetricKeyType !== 'ed25519' || !verify(null, Buffer.from(canonicalDigest(claims), 'ascii'), key,
    Buffer.from(signature, 'base64url'))) throw new Error('verification_signature');
  // The live grant's capability ID commits to the original Owner-signed issue claims.
  const capabilityId = 'g5-pilot-' + canonicalDigest({
    version: 1, action: 'issue-grant', kind: 'verification', environmentId, policyDigest,
    path: { scope: path.scope, goalId: path.goalId }, planId: path.planId, taskId: path.taskId,
    grantId: grant.grantId, grantee: grant.grantee, issuedAt: grant.issuedAt, expiresAt: grant.expiresAt,
  });
  if (claims.environmentId !== environmentId || !sameGoal(path, goal) || !sameSubject(check.verifiedBy, verifier)
      || !sameSubject(grant.grantee, verifier) || !sameScope(grant.granteeScope, goal.scope)
      || grant.kind !== 'direct' || grant.capability.capabilityId !== capabilityId
      || grant.capability.action !== 'verify' || grant.capability.purpose !== 'verify'
      || grant.capability.resource.kind !== 'task' || grant.capability.resource.resourceId !== path.taskId
      || !sameScope(grant.capability.resource.scope, path.scope)) throw new Error('verification_binding');
  await assertControlGrant(sql, grant);
  await sql.query('SELECT v2.record_g5_verification($1,$2,$3)', [claims, signature, g5OwnerSpkiDigest(key)]);
  return { path, verificationCheckId: check.verificationCheckId, exactRevision: check.exactRevision };
}

/**
 * #246 B3: the delegated path. The independent verifier (the qa-verify pin of a v2 envelope) signs the check; this
 * verifies the Ed25519 signature with the presented SPKI, then the isolated ingest login's entry
 * (v2.record_delegated_verification, 0108) requires that SPKI to be the pin, the live verification leaf, its current
 * claim, lease epoch, reservation and kill/revoke epochs, and the leaf's exact execution Run. The Owner-signed path
 * above is unchanged; publication still waits for v2.g5_publish_verified at the exact SHA.
 */
export async function ingestDelegatedVerification(input: unknown, environmentId: string, goal: GoalPath, sql: Sql) {
  const proof = SignedDelegatedVerificationSchema.parse(input);
  const { claims } = proof;
  const { check } = claims;
  let key: KeyObject;
  try {
    key = createPublicKey({ key: Buffer.from(proof.spki, 'base64url'), format: 'der', type: 'spki' });
  } catch {
    throw new Error('verification_signature');
  }
  if (key.asymmetricKeyType !== 'ed25519' || !verify(null, Buffer.from(canonicalDigest(claims), 'ascii'), key,
    Buffer.from(proof.signature, 'base64url'))) throw new Error('verification_signature');
  const { grant } = check;
  if (claims.environmentId !== environmentId || !sameGoal(check.path, goal) || !sameSubject(check.verifiedBy, grant.grantee)
      || !sameScope(grant.granteeScope, goal.scope) || grant.kind !== 'direct' || grant.delegationAllowed
      || grant.capability.action !== 'verify' || grant.capability.purpose !== 'verify'
      || grant.capability.resource.kind !== 'task' || grant.capability.resource.resourceId !== check.path.taskId
      || !sameScope(grant.capability.resource.scope, check.path.scope)) throw new Error('verification_binding');
  const { rows } = await sql.query('SELECT v2.record_delegated_verification($1,$2) AS ack',
    [claims, { spki: proof.spki, signature: proof.signature }]);
  const ack = DelegatedAckSchema.parse(rows[0]?.ack);
  if (canonicalDigest(ack.path) !== canonicalDigest(check.path) || ack.verificationCheckId !== check.verificationCheckId
      || ack.exactRevision !== check.exactRevision) throw new Error('verification_binding');
  return { path: check.path, verificationCheckId: check.verificationCheckId, exactRevision: check.exactRevision };
}
const DelegatedAckSchema = z.strictObject({ path: z.unknown(), verificationCheckId: id, exactRevision: id, keyDigest: z.string() });

export async function g5PublishVerified(sql: Sql, path: RunPath, planDigest: string, head: string) {
  const { rows } = await sql.query('SELECT v2.g5_publish_verified($1,$2,$3,$4,$5,$6,$7) AS verified',
    [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId, planDigest, head]);
  return rows[0]?.verified === true;
}

// The independent reader's receipt for a confirmed delivery whose host ledger lost the acknowledgement.
// Callers still bind the returned receipt to the prepared SHA and the confirmed evidence digest.
export async function readAdoptedPublishReceipt(sql: Sql, runKey: readonly unknown[], actionId: string, attemptId: string,
  evidenceDigest: unknown): Promise<unknown> {
  const { rows: [adopted] } = await sql.query(`SELECT receipt FROM v2.g5_publish_adopted_receipts
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,receipt_digest)=($1,$2,$3,$4,$5,$6,$7,$8)`,
  [...runKey, actionId, attemptId, evidenceDigest]);
  return adopted?.receipt;
}
