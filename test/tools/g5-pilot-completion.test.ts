import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { readPilotCompletion } from '../../src/entry/g5-pilot-dispatch-preload.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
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
