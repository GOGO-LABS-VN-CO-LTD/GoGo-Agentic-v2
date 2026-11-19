import type { GoalPath } from '../contracts/scope.ts';
import { canonicalDigest, canonicalize, sha256 } from '../contracts/digests.ts';
import { deny, GoalPathSchema, id, revision, sameGoal } from '../contracts/scope.ts';
import type { ArtifactEncryption } from '../persistence/brain.ts';
import { scopeKey, transactionIO } from '../persistence/postgres.ts';
import type { Sql } from '../persistence/postgres.ts';
import { StoredCheckpoint, contentBinding, ContentMetadata, writeReadback } from './store.ts';

export type ReasoningMigrationKeys = {
  encryption: ArtifactEncryption;
  keyId(path: GoalPath): string;
};

// The migration transaction owns the tables. No other session sees relaxed RLS,
// partially rewritten references, or a migration receipt before resealing succeeds.
export async function migrateReasoningContent(sql: Sql, keys?: ReasoningMigrationKeys) {
  const tables = ['reasoning_turns', 'reasoning_content', 'reasoning_legacy_content', 'goals', 'reasoning_requests'];
  for (const name of tables) await sql.query(`ALTER TABLE v2.${name} NO FORCE ROW LEVEL SECURITY`);
  await sql.query(`DECLARE reasoning_upgrade NO SCROLL CURSOR FOR
    SELECT t.scope_id,t.goal_id,t.sequence,t.stage,t.invocation_id,t.body AS metadata,g.body->'path' AS path,
      a.body AS archived,c.ciphertext,p.body->>'invocation' AS prepared,r.body#>>'{invocation,invocationId}' AS requested
    FROM v2.reasoning_turns t JOIN v2.goals g USING(scope_id,goal_id)
    LEFT JOIN v2.reasoning_legacy_content a ON (a.scope_id,a.goal_id,a.sequence,a.stage)=(t.scope_id,t.goal_id,t.sequence,t.stage)
      AND t.body='{}'
    LEFT JOIN v2.reasoning_content c ON (c.scope_id,c.goal_id,c.sequence,c.stage,c.invocation_id)=
      (t.scope_id,t.goal_id,t.sequence,t.stage,t.invocation_id)
    LEFT JOIN v2.reasoning_turns p ON (p.scope_id,p.goal_id,p.sequence,p.stage)=(t.scope_id,t.goal_id,t.sequence,'prepared')
      AND p.body ? 'invocation'
    LEFT JOIN v2.reasoning_requests r ON (r.scope_id,r.goal_id,r.sequence)=(t.scope_id,t.goal_id,t.sequence)
    WHERE t.stage='observed' OR (t.stage='checkpoint' AND a.body IS NOT NULL)`);
  for (;;) {
    const { rows } = await sql.query('FETCH 32 FROM reasoning_upgrade');
    if (!rows.length) break;
    if (!keys) return deny('reasoning_migration_keys_required');
    for (const row of rows) {
      const path = GoalPathSchema.parse(row.path);
      const sequence = revision.parse(Number(row.sequence));
      if (scopeKey(path.scope) !== row.scope_id || path.goalId !== row.goal_id) return deny('invalid_reasoning_migration_path');
      const position = [row.scope_id, path.goalId, sequence, row.stage];
      if (row.stage === 'checkpoint') {
        const record = StoredCheckpoint.parse(row.archived);
        if (!sameGoal(record.path, path) || record.sequence !== sequence) return deny('invalid_legacy_checkpoint');
        const inputs = [record.args.input, ...record.args.evidence, ...(record.clarification?.search ?? [])];
        const manifest = record.manifest ?? [];
        const lineage = { inputs, manifest, ...(record.clarification ? { decisionDigest: record.clarification.manifestDigest } : {}) };
        const keyId = keys.keyId(path);
        // Preserve the original canonical bytes referenced by the committed wait.
        const bytes = Buffer.from(canonicalize(1, record));
        const digest = sha256(bytes);
        const binding = contentBinding(path, sequence, 'checkpoint', record.invocation, digest, canonicalDigest(lineage));
        const ciphertext = await transactionIO(() => keys.encryption.seal(keyId, bytes, binding));
        const metadata = ContentMetadata.parse({ ...lineage, keyId, digest, invocation: record.invocation });
        await sql.query(`UPDATE v2.reasoning_turns SET invocation_id=$5,body=$6
          WHERE (scope_id,goal_id,sequence,stage)=($1,$2,$3,$4)`, [...position, record.invocation, metadata]);
        await sql.query('INSERT INTO v2.reasoning_content VALUES ($1,$2,$3,$4,$5,$6)', [...position, record.invocation, ciphertext]);
      } else if (row.archived != null) {
        const invocation = id.parse(row.prepared ?? row.requested);
        if (row.requested && invocation !== row.requested) return deny('conflicting_legacy_invocation');
        await sql.query(`UPDATE v2.reasoning_turns SET invocation_id=$5
          WHERE (scope_id,goal_id,sequence,stage,invocation_id)=($1,$2,$3,$4,'legacy')`,
          [...position, invocation]);
        await writeReadback(sql, keys.encryption, keys.keyId(path), path, sequence, invocation, row.archived);
      } else {
        const { keyId, digest, inputs, manifest, invocation } = ContentMetadata.parse(row.metadata);
        const ciphertext = row.ciphertext;
        if (invocation !== row.invocation_id || !Buffer.isBuffer(ciphertext)) return deny('invalid_observation_binding');
        const binding = contentBinding(path, sequence, 'observed', invocation, digest, canonicalDigest({ inputs, manifest }));
        const bytes = await transactionIO(() => keys.encryption.open(keyId, ciphertext, binding));
        if (sha256(bytes) !== digest) return deny('invalid_observation_digest');
        await writeReadback(sql, keys.encryption, keyId, path, sequence, invocation, JSON.parse(bytes.toString('utf8')));
      }
    }
  }
  await sql.query('CLOSE reasoning_upgrade');
  await sql.query(`UPDATE v2.reasoning_turns SET invocation_id=body->>'invocation'
    WHERE stage='prepared' AND invocation_id='legacy' AND body ? 'invocation'`);
  for (const name of tables) await sql.query(`ALTER TABLE v2.${name} FORCE ROW LEVEL SECURITY`);
}
