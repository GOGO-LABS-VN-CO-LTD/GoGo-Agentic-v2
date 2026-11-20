import { z } from 'zod';
import { MemoryRecordSchema } from '../contracts/expansion.ts';
import type { Scope } from '../contracts/scope.ts';
import { revision } from '../contracts/scope.ts';
import { scopeKey } from './postgres.ts';
import type { Sql } from './postgres.ts';

// Runs inside the caller's protected citation read, under the current denial gate.
export async function readMemoryVersion(sql: Sql, scope: Scope, brain: string, memory: { memoryId: string; revision: number }) {
  const binding = [scopeKey(scope), brain, memory.memoryId, memory.revision];
  const result = await sql.query(`SELECT body, current_setting('v2.watermark') AS watermark,
      EXISTS (SELECT 1 FROM v2.memory_versions newer
        WHERE (newer.scope_id,newer.brain_id,newer.memory_id)=($1,$2,$3) AND newer.revision>$4) AS superseded
    FROM v2.memory_versions
    WHERE (scope_id,brain_id,memory_id,revision)=($1,$2,$3,$4) AND v2.can_memory($1,$2,$3,$4)`, binding);
  const row = result.rows[0];
  if (!row) return;
  return z.strictObject({
    body: MemoryRecordSchema, superseded: z.boolean(),
    watermark: z.string().regex(/^\d+$/).transform(Number).pipe(revision),
  }).parse(row);
}
