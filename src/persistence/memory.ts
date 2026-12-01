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
      (SELECT max(visible.revision)::text FROM v2.memory_versions visible
        WHERE (visible.scope_id,visible.brain_id,visible.memory_id)=($1,$2,$3)) AS "currentRevision"
    FROM v2.memory_versions
    WHERE (scope_id,brain_id,memory_id,revision)=($1,$2,$3,$4) AND v2.can_memory($1,$2,$3,$4)`, binding);
  const row = result.rows[0];
  if (!row) return;
  const storedRevision = z.string().regex(/^\d+$/).transform(Number).pipe(revision);
  const pinned = z.strictObject({
    body: MemoryRecordSchema, currentRevision: storedRevision, watermark: storedRevision,
  }).parse(row);
  return { ...pinned, superseded: pinned.currentRevision > memory.revision };
}
