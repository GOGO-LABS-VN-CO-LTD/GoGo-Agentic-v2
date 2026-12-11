import assert from 'node:assert/strict';
import { createPrivateKey, createPublicKey, sign, type KeyObject } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { canonicalDigest, sha256 } from '../../../src/contracts/digests.ts';
import { SubjectSchema } from '../../../src/contracts/scope.ts';
import type { ExecutionRequest } from '../../../src/contracts/execution.ts';
import { ingestPilotVerification } from '../../../src/persistence/g5-verification.ts';
import { readG5OwnerKey } from '../../../src/persistence/g5-owner-key.ts';
import { postgresPool, scopeKey, scopeParts, transaction, withConnection, type ConnectionPool } from '../../../src/persistence/postgres.ts';

export async function fixtureVerificationCredentials(file: string) {
  const { dsn, privateKey, policyVersion } = JSON.parse(await readFile(file, 'utf8')) as {
    dsn: string; privateKey: string; policyVersion: string;
  };
  return { dsn, privateKey: createPrivateKey(privateKey), policyVersion };
}

// Test setup supplies a verifier grant. Only signed ingest records a prepared delivery's checks.
export async function seedPublishVerification(admin: ConnectionPool, request: ExecutionRequest,
  credentials: { dsn?: string; privateKey: KeyObject; policyVersion: string }) {
  const path = request.path;
  const scope = scopeKey(path.scope);
  const prepared = await withConnection(admin, connection => transaction(connection, async sql => {
    const { rows: [decision] } = await sql.query(`SELECT d.body->>'sha' AS sha, task->'dod' AS checks,
      g.body->'owner' AS verifier, gate.watermark, gate.head, deployment.environment_id, deployment.policy_digest,
      m.actor_id, m.principal_id, m.epoch, clock_timestamp() AS now,
      to_regprocedure('v2.record_g5_verification(jsonb,text,v2.digest)') IS NOT NULL AS signed_writer
      FROM v2.delivery_attempts d JOIN v2.plan_versions p USING (scope_id,goal_id,plan_id)
      JOIN v2.goals g USING (scope_id,goal_id)
      JOIN v2.memberships m ON m.scope_id=d.scope_id AND m.active AND m.role='service'
        AND 'execution'=ANY(m.purposes) AND 'dispatch'=ANY(m.privileges)
      CROSS JOIN v2.deployment deployment CROSS JOIN v2.recovery_gate gate,
      LATERAL jsonb_array_elements(p.body->'tasks') task
      WHERE (d.scope_id,d.goal_id,d.plan_id,d.task_id,d.run_id,d.attempt_id)=($1,$2,$3,$4,$5,$6)
        AND p.digest=$7 AND task#>>'{path,taskId}'=d.task_id AND d.body->>'kind'='g5_publish'
      ORDER BY m.actor_id LIMIT 1`,
    [scope, path.goalId, path.planId, path.taskId, path.executionRunId, request.attemptId, request.planDigest]);
    if (!decision) return;
    const { environment_id: environmentId, policy_digest: policyDigest } = decision;
    const verifier = SubjectSchema.parse(decision.verifier);
    assert.ok(typeof environmentId === 'string' && typeof policyDigest === 'string');
    const grantId = 'test-verification-' + canonicalDigest(path);
    await sql.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 443))', [grantId]);
    const { rows: [existing] } = await sql.query('SELECT body FROM v2.grants WHERE (scope_id,grant_id)=($1,$2)', [scope, grantId]);
    const [kind, root, workspace, product] = scopeParts(path.scope);
    const binding = { root_kind: kind, root_id: root, workspace, product, policy: policyDigest, environment: environmentId,
      actor: decision.actor_id, principal: decision.principal_id, epoch: String(decision.epoch), role: 'service',
      purpose: 'execution', channel: 'worker', watermark: String(decision.watermark), head: decision.head };
    const bind = (connection: typeof sql) => connection.query(`SELECT set_config('v2.' || name, value, true)
      FROM jsonb_each_text($1::jsonb) AS settings(name,value)`, [binding]);
    const issuedAt = (decision.now as Date).toISOString();
    const expiresAt = new Date(Date.parse(issuedAt) + 600_000).toISOString();
    const goal = { scope: path.scope, goalId: path.goalId };
    const capabilityId = 'g5-pilot-' + canonicalDigest({ version: 1, action: 'issue-grant', kind: 'verification',
      environmentId, policyDigest, path: goal, planId: path.planId, taskId: path.taskId, grantId, grantee: verifier, issuedAt, expiresAt });
    const grant = existing?.body ?? { version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0,
      issuedAt, expiresAt, grantor: verifier, grantee: verifier, granteeScope: path.scope, delegationAllowed: false,
      policyVersion: credentials.policyVersion, capability: { version: 1, capabilityId, action: 'verify', purpose: 'verify',
        exportAllowed: false, resource: { kind: 'task', resourceId: path.taskId, scope: path.scope } } };
    if (!existing) {
      await bind(sql);
      await sql.query('SELECT v2.store_policy_grant(v2.policy_grant_row($1))', [grant]);
    }
    const publicKey = createPublicKey(credentials.privateKey);
    const spki = publicKey.export({ type: 'spki', format: 'der' });
    await sql.query(`INSERT INTO v2.g5_owner_key_pin (environment_id,spki,spki_digest)
      VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, [environmentId, spki, sha256(spki)]);
    return { decision, environmentId, policyDigest, goal, verifier, grant, publicKey, bind };
  }));
  if (!prepared) return;
  const { decision, environmentId, policyDigest, goal, verifier, grant, publicKey, bind } = prepared;
  const pool = credentials.dsn && decision.signed_writer ? postgresPool(credentials.dsn, 1) : admin;
  try {
    await withConnection(pool, connection => transaction(connection, async sql => {
      if (pool === admin && decision.signed_writer) await sql.query('SET LOCAL SESSION AUTHORIZATION g5_check_ingest');
      const lock = await sql.query('SELECT v2.lock_open_gate($1,$2) AS ready', [String(decision.watermark), decision.head]);
      assert.equal(lock.rows[0]?.ready, true);
      await bind(sql);
      const key = decision.signed_writer ? await readG5OwnerKey(sql, environmentId) : publicKey;
      const checks = decision.checks as { verificationCheckId: string }[];
      for (const { verificationCheckId } of checks) {
        const evidenceDigest = canonicalDigest({ path, sha: decision.sha, verificationCheckId });
        const check = { path, verificationCheckId, exactRevision: decision.sha, result: 'pass',
          evidence: { evidenceId: evidenceDigest, revision: 1, digest: evidenceDigest }, verifiedBy: verifier, grant };
        const claims = { action: 'record-verification', environmentId, check };
        const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), credentials.privateKey).toString('base64url');
        if (decision.signed_writer) {
          await ingestPilotVerification({ claims, signature }, environmentId, policyDigest, goal, verifier, key, sql);
        } else {
          // Historical-cut tests explicitly install the 0081 schema before applying the normal upgrade.
          await sql.query(`INSERT INTO v2.g5_verification_receipts
            (scope_id,goal_id,plan_id,task_id,run_id,check_id,exact_revision,body)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
          [scope, path.goalId, path.planId, path.taskId, path.executionRunId, verificationCheckId, decision.sha, check]);
        }
      }
    }));
  } finally {
    if (pool !== admin) await pool.end();
  }
}
