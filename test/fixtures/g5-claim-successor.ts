import assert from 'node:assert/strict';
import { unlink } from 'node:fs/promises';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { digest, id, revision, TaskPathSchema } from '../../src/contracts/scope.ts';

export const admittedSuccessorSchema = z.object({
  status: z.literal('resumed'), admitted: z.literal(true), resumeFrom: z.literal('claim_successor'),
  requestId: id, commandId: id, predecessorRequestId: id, checkpointDigest: digest, logicalRunId: id,
  requestRevision: revision, expectedGeneration: revision,
  claim: z.object({ path: TaskPathSchema, approvalId: id, planDigest: digest, requestId: id, scopeEpoch: revision }),
});

export function seedEmptyPublishLedger(path: string) {
  const ledger = new DatabaseSync(path);
  try {
    ledger.exec(`CREATE TABLE g5_publish (key TEXT PRIMARY KEY, prepared TEXT NOT NULL, receipt TEXT,
      push_dispatched INTEGER NOT NULL DEFAULT 0, pull_dispatched INTEGER NOT NULL DEFAULT 0)`);
  } finally { ledger.close(); }
}

export async function prepareD1RecoveryLedger(ledgerPath: string, mode: 'd1-empty-ledger' | 'd1-revoked-root' | 'd1-missing-ledger') {
  const ledger = new DatabaseSync(ledgerPath, { readOnly: true });
  try {
    assert.equal(ledger.prepare('SELECT 1 FROM g5_publish LIMIT 1').get(), undefined);
    assert.equal(ledger.prepare("SELECT 1 FROM sqlite_master WHERE name='g5_publish_conflicts'").get(), undefined);
  } finally { ledger.close(); }
  // Simulate the historical missing file only after verifying the stopped publisher left no evidence in it.
  if (mode === 'd1-missing-ledger') await unlink(ledgerPath);
}
