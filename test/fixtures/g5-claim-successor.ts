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
