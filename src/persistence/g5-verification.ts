import { verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { id, sameGoal, sameScope, sameSubject, type GoalPath, type RunPath, type Subject } from '../contracts/scope.ts';
import { assertControlGrant } from './commands.ts';
import { CompletionReadback } from './replan.ts';
import { scopeKey, type Sql } from './postgres.ts';

export const verificationClaims = z.strictObject({ action: z.literal('record-verification'), environmentId: id,
  check: CompletionReadback.shape.checks.element });
const signedVerification = z.strictObject({ claims: verificationClaims, signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u) });

export async function ingestPilotVerification(input: unknown, environmentId: string, policyDigest: string, goal: GoalPath, verifier: Subject,
  key: KeyObject, read: Sql, write: (work: (sql: Sql) => Promise<void>) => Promise<void>) {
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
  await assertControlGrant(read, grant);
  const keys = [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId,
    check.verificationCheckId, check.exactRevision];
  await write(async sql => {
    const { rowCount } = await sql.query(`INSERT INTO v2.g5_verification_receipts
      (scope_id,goal_id,plan_id,task_id,run_id,check_id,exact_revision,body)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`, [...keys, check]);
    if (rowCount === 1) return;
    const { rows } = await read.query(`SELECT body FROM v2.g5_verification_receipts
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,check_id,exact_revision)=($1,$2,$3,$4,$5,$6,$7)`, keys);
    if (!rows[0] || canonicalDigest(rows[0].body) !== canonicalDigest(check)) throw new Error('verification_conflict');
  });
  return { path, verificationCheckId: check.verificationCheckId, exactRevision: check.exactRevision };
}

export async function g5PublishVerified(sql: Sql, path: RunPath, planDigest: string, head: string) {
  const { rows } = await sql.query('SELECT v2.g5_publish_verified($1,$2,$3,$4,$5,$6,$7) AS verified',
    [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId, planDigest, head]);
  return rows[0]?.verified === true;
}
