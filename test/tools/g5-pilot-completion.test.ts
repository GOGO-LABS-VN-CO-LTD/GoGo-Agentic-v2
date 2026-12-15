import assert from 'node:assert/strict';
import { test } from 'node:test';
import { generateKeyPairSync, sign } from 'node:crypto';
import { ingestPilotVerification } from '../../src/persistence/g5-verification.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { readPilotCompletion } from '../../src/entry/g5-pilot-dispatch-preload.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import { verifiedBase } from '../../src/persistence/replan.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { owner, ownerGrant, planPath } from '../contracts/fixtures.ts';

void test('#383 Astra F-03 requires a persisted verifier receipt for every carried check', async () => {
  const path = { ...planPath, taskId: 'proof-a', executionRunId: 'completed-a' };
  const revision = 'a'.repeat(40);
  const receipt = { evidenceId: 'execution-exit', revision: 1, digest: canonicalDigest(path) };
  const checks = ['first-check', 'second-check'].map(verificationCheckId => ({
    path, verificationCheckId, exactRevision: revision,
    evidence: { ...receipt, evidenceId: verificationCheckId }, result: 'pass' as const, verifiedBy: owner,
    grant: ownerGrant,
  }));
  const observation = { receipt, proof: { path, planDigest: canonicalDigest('plan'), inputDigest: canonicalDigest('input'),
    exactRevision: revision, checks: checks.map(item => ({ dodId: item.verificationCheckId, evidence: item.evidence })) },
  readback: { revision, checks } };
  let persisted = checks.slice(0, 1);
  const sql: Sql = { query(statement, keys) {
    assert.deepEqual(keys, [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId]);
    const rows = statement.includes('FROM v2.executions') ? [{ exit_receipt: receipt }] : persisted.map(body => ({ body }));
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  assert.equal(await readPilotCompletion(sql, observation), null);
  persisted = [checks[0]!, { ...checks[1]!, exactRevision: 'b'.repeat(40) }];
  assert.equal(await readPilotCompletion(sql, observation), null);
  persisted = checks;
  assert.deepEqual(await readPilotCompletion(sql, observation), observation.readback);
});

void test('#439 verifier binds the signed check to its grant Goal, plan and task', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const path = { ...planPath, taskId: 'g5-proof', executionRunId: 'completed-a' };
  const policyDigest = canonicalDigest('pilot-policy');
  const capabilityId = 'g5-pilot-' + canonicalDigest({ version: 1, action: 'issue-grant', environmentId: 'pilot',
    policyDigest, path: { scope: path.scope, goalId: path.goalId }, kind: 'verification', grantId: ownerGrant.grantId,
    grantee: owner, issuedAt: ownerGrant.issuedAt, expiresAt: ownerGrant.expiresAt, planId: path.planId, taskId: path.taskId });
  const grant = { ...ownerGrant, capability: { ...ownerGrant.capability, capabilityId, purpose: 'verify', action: 'verify',
    resource: { scope: path.scope, kind: 'task' as const, resourceId: path.taskId } } };
  const revision = 'a'.repeat(40);
  const receipt = { evidenceId: 'exit', revision: 1, digest: canonicalDigest(path) };
  const check = { path, exactRevision: revision, verificationCheckId: 'verify-file',
    evidence: receipt, verifiedBy: owner, grant, result: 'pass' as const };
  const claims = { action: 'record-verification', environmentId: 'pilot', check };
  const attestation = (value: typeof claims) => ({ claims: value,
    signature: sign(null, Buffer.from(canonicalDigest(value), 'ascii'), privateKey).toString('base64url') });
  const observation = { receipt, proof: { path, planDigest: canonicalDigest('plan'), inputDigest: canonicalDigest('input'),
    exactRevision: revision, checks: [{ dodId: 'proof-file', evidence: receipt }] }, readback: { revision, checks: [check] } };
  let authorized = true;
  const rows: { body: unknown }[] = [];
  const writer: Sql = { query(statement, keys) {
    if (statement.includes('v2.control_grant')) {
      return Promise.resolve({ rowCount: 1, rows: [{ allowed: authorized }] });
    }
    assert.match(statement, /v2.record_g5_verification/u);
    const submitted = keys?.[0] as typeof claims;
    assert.deepEqual(keys, [submitted, attestation(submitted).signature, sha256(publicKey.export({ type: 'spki', format: 'der' }))]);
    if (rows.length && canonicalDigest(rows[0]?.body) !== canonicalDigest((keys?.[0] as typeof claims).check)) {
      return Promise.reject(new Error('verification_conflict'));
    }
    if (!rows.length) rows.push({ body: (keys?.[0] as typeof claims).check });
    return Promise.resolve({ rowCount: 1, rows: [] });
  } };
  const sql: Sql = { query(statement) {
    const result = statement.includes('FROM v2.executions') ? [{ exit_receipt: receipt }] : rows;
    return Promise.resolve({ rowCount: result.length, rows: result });
  } };
  const ingest = (input: unknown, goal = planPath) => ingestPilotVerification(input, 'pilot', policyDigest, goal, owner, publicKey,
    writer);
  const signed = attestation(claims);
  await assert.rejects(ingest({ ...signed, claims: { ...claims, check: { ...check, exactRevision: 'b'.repeat(40) } } }),
    /verification_signature/u);
  assert.equal(await readPilotCompletion(sql, observation), null);
  authorized = false;
  await assert.rejects(ingest(signed), /grant_unavailable/u);
  assert.equal(rows.length, 0);
  authorized = true;
  for (const target of [{ ...path, goalId: 'another-goal', planId: 'another-goal-plan' },
    { ...path, planId: 'successor-plan' }]) {
    await assert.rejects(ingest(attestation({ ...claims, check: { ...check, path: target } }), target),
      /verification_binding/u);
  }
  assert.equal(rows.length, 0);
  await ingest(signed);
  await ingest(signed);
  await assert.rejects(ingest(attestation({ ...claims, check: { ...check, evidence: { ...receipt, revision: 2 } } })),
    /verification_conflict/u);
  assert.equal(rows.length, 1);
  assert.deepEqual(await readPilotCompletion(sql, observation), observation.readback);
});

void test('#383 Astra A-03 a control refresh starts only from a base the control session marked', async () => {
  const statements: string[] = [];
  let rows: { revision: string }[] = [];
  const sql: Sql = { query(statement, keys) {
    assert.deepEqual(keys, [scopeKey(planPath.scope), planPath.goalId, planPath.planId, 'proof-a']);
    statements.push(statement);
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  const marked = /session_user<>'g5_control' OR to_jsonb\(d\)->>'g5_control_recorded'='true'/u;
  // No marked decision: the caller falls back to the approved base.
  assert.equal(await verifiedBase(sql, planPath, 'proof-a', true), undefined);
  assert.match(statements[0]!, marked);
  rows = [{ revision: 'b'.repeat(40) }];
  assert.equal(await verifiedBase(sql, planPath, 'proof-a', true), 'b'.repeat(40));
  // Readers outside the refresh path keep following every recorded decision.
  assert.equal(await verifiedBase(sql, planPath, 'proof-a'), 'b'.repeat(40));
  assert.doesNotMatch(statements[2]!, marked);
});
