import assert from 'node:assert/strict';
import test from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { checkClaimCheckpoint } from '../../src/persistence/run-checkpoint.ts';
import { gogo, hash, taskPath } from '../contracts/fixtures.ts';

void test('#450 claim resume preserves a pre-0084 head reference until a close proof is recorded', async () => {
  const environmentId = 'pilot';
  const goalPath = { scope: gogo, goalId: taskPath.goalId };
  const legacyHead = { goal_id: goalPath.goalId, workflow_wait: null };
  const key = [goalPath.goalId];
  const source = 'goal_heads';
  const predecessor = { requestId: 'claim', approvalId: 'approval', planDigest: hash };
  const logicalRunId = 'goal-' + workflowKey(environmentId, goalPath);
  const facts = { goalPath, logicalRunId, requestRevision: 1, planDigest: hash, approvalId: predecessor.approvalId,
    claimRequestId: predecessor.requestId, stepCursor: null, refs: [{ scope: gogo, version: 1, source, key,
      digest: canonicalDigest(legacyHead), provenance: canonicalDigest({ environmentId, goalPath, source, key }) }] };
  const manifest = { ...facts, schemaVersion: 1, sequence: 1, parentDigest: null, cutoff: canonicalDigest(facts) };
  const resume = (proof: string | null) => {
    const sql: Sql = { query(statement) {
      const rows = statement.includes('FROM v2.run_checkpoints c JOIN')
        ? [{ manifest, environment: environmentId, source_cutoff: manifest.cutoff }]
        : statement.includes('WITH binding AS') ? [{ source, row: { ...legacyHead, preplan_close_digest: proof } }] : [];
      return Promise.resolve({ rows, rowCount: rows.length });
    } };
    return checkClaimCheckpoint(sql, taskPath, canonicalDigest(manifest), predecessor);
  };
  assert.deepEqual(await resume(null), { logicalRunId, requestRevision: 1, reconcileRequired: false });
  assert.equal(await resume(hash), null);
});
