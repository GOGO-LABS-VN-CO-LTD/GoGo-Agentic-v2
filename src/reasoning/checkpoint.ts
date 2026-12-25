import { z } from 'zod';
import { Manifest, ScopedEvidence } from '../context/collection.ts';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { QuestionSchema } from '../contracts/domain.ts';
import { digest, EvidenceRefSchema, GoalPathSchema, id, revision, sameGoal, SubjectSchema } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath } from '../contracts/scope.ts';
import { snapshotSpec } from '../launcher/snapshot.ts';
import type { ArtifactDecryptor } from '../persistence/brain.ts';
import { scopeKey, transactionIO } from '../persistence/postgres.ts';
import type { Sql } from '../persistence/postgres.ts';
import { GRAPH_VERSION, Outcome, Scratch } from './graph.ts';
import { CliReceipt } from './receipt.ts';
import { Role } from './routes.ts';

export type ContentStage = 'observed' | 'checkpoint';

export const LaunchArguments = z.strictObject({
  role: Role, snapshot: snapshotSpec, input: ScopedEvidence, evidence: z.array(ScopedEvidence).max(63),
  grantEpoch: revision, previous: EvidenceRefSchema.nullable(), critiqueRequestDigest: digest.optional(),
  // TGP-P1b: the create-origin synthesis of a claimed production Telegram attempt (0114 receipt identifiers and the
  // 0115 grant-set digest).
  planningClaim: z.strictObject({ attemptId: id, planId: id, grantId: id, grantSetDigest: digest }).optional(),
}).refine(args => new Set([args.input, ...args.evidence].map(item => canonicalDigest(item.ref))).size === args.evidence.length + 1,
  'ambiguous_reasoning_evidence')
  .refine(args => args.critiqueRequestDigest === undefined ? args.evidence.length <= 31 : (args.role === 'challenger' && args.previous === null),
    'invalid_critique_launch_binding')
  // A claim binds the create-origin synthesis, or (tgp1b-producer.md §2b.4) a challenger slot of its critique, which
  // carries the exact critique request digest and starts a fresh session (no previous checkpoint).
  .refine(args => args.planningClaim === undefined || (args.previous === null && (args.role === 'synthesis'
    ? args.critiqueRequestDigest === undefined : args.role === 'challenger' && args.critiqueRequestDigest !== undefined)),
  'invalid_planning_claim_binding');
export type LaunchArguments = z.infer<typeof LaunchArguments>;

export const Checkpoint = z.strictObject({
  version: z.literal(1), graph: z.literal(GRAPH_VERSION), path: GoalPathSchema, sequence: revision,
  args: LaunchArguments, invocation: id, outcome: Outcome, receipt: CliReceipt.nullable(),
  manifest: Manifest.optional(),
  clarification: z.strictObject({ recipient: SubjectSchema, search: z.array(ScopedEvidence).min(1).max(32), manifestDigest: digest }).optional(),
});
export type Checkpoint = z.infer<typeof Checkpoint>;
// Existing waits retain their original digest when question display rules change.
const HistoricalQuestion = z.strictObject({ kind: z.literal('question'), scratch: Scratch,
  reply: z.strictObject({ kind: z.literal('question'), citations: z.array(EvidenceRefSchema).min(1).max(32), question: QuestionSchema }),
});
export const StoredCheckpoint = Checkpoint.extend({ outcome: z.union([Outcome, HistoricalQuestion]) });

export const ContentMetadata = z.strictObject({
  invocation: id, keyId: id, digest, inputs: z.array(ScopedEvidence).min(1).max(64),
  manifest: Manifest, decisionDigest: digest.optional(),
});

export function contentBinding(path: GoalPath, sequence: number, stage: ContentStage, invocation: string, digest: string, lineage: string) {
  return { scope: path.scope, brainId: 'reasoning-content', reference: {
    evidenceId: canonicalDigest({ scope: path.scope, goalId: path.goalId, stage, invocation, lineage }), revision: sequence, digest,
  } };
}

export function checkpointRef(record: Checkpoint): EvidenceRef {
  return { evidenceId: canonicalDigest({ path: record.path, sequence: record.sequence, kind: 'reasoning' }),
    revision: record.sequence, digest: canonicalDigest(record) };
}

export async function checkpointIsPublished(sql: Sql, path: GoalPath, ref: EvidenceRef) {
  return (await sql.query(`SELECT 1 FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND sequence>$3
    AND workflow_control->>'kind'='reasoned' AND workflow_control->'checkpoint'=$4::jsonb`,
  [scopeKey(path.scope), path.goalId, ref.revision, ref])).rowCount === 1;
}

export async function readContentCiphertext(sql: Sql, path: GoalPath, sequence: number, stage: ContentStage, invocation: string) {
  const row = (await sql.query(`SELECT ciphertext FROM v2.reasoning_content
    WHERE (scope_id,goal_id,sequence,stage,invocation_id)=($1,$2,$3,$4,$5)`,
  [scopeKey(path.scope), path.goalId, sequence, stage, invocation])).rows[0];
  return Buffer.isBuffer(row?.ciphertext) ? row.ciphertext : undefined;
}

export async function verifiedCheckpointEvidence(sql: Sql, path: GoalPath, reference: EvidenceRef, item: ScopedEvidence,
  decrypt: ArtifactDecryptor) {
  const ref = EvidenceRefSchema.parse(reference);
  const load = async () => {
    if (!await checkpointIsPublished(sql, path, ref)) return undefined;
    const row = (await sql.query(`SELECT body FROM v2.reasoning_turns
      WHERE (scope_id,goal_id,sequence,stage)=($1,$2,$3,'checkpoint')`,
    [scopeKey(path.scope), path.goalId, ref.revision])).rows[0];
    return ContentMetadata.safeParse(row?.body).data;
  };
  const metadata = await load();
  if (!metadata || metadata.digest !== ref.digest) return undefined;
  const { inputs, manifest, invocation, keyId, digest, decisionDigest } = metadata;
  const itemDigest = canonicalDigest(item);
  const index = inputs.findIndex(input => canonicalDigest(input) === itemDigest);
  const entry = manifest[index];
  if (index < 0 || (entry ? canonicalDigest(entry.ref) !== canonicalDigest(item.ref) : !decisionDigest)) return undefined;

  const ciphertext = await readContentCiphertext(sql, path, ref.revision, 'checkpoint', invocation);
  if (!ciphertext) return undefined;
  const lineage = canonicalDigest({ inputs, manifest, ...(decisionDigest ? { decisionDigest } : {}) });
  const binding = contentBinding(path, ref.revision, 'checkpoint', invocation, digest, lineage);
  const bytes = await transactionIO(() => decrypt(keyId, ciphertext, binding));
  if (sha256(bytes) !== digest) return undefined;
  const record = StoredCheckpoint.safeParse(JSON.parse(Buffer.from(bytes).toString('utf8'))).data;
  if (!record || !sameGoal(record.path, path) || record.invocation !== invocation
      || canonicalDigest(checkpointRef(record)) !== canonicalDigest(ref)) return undefined;

  const primary = [record.args.input, ...record.args.evidence];
  const clarification = record.clarification;
  if (canonicalDigest(inputs) !== canonicalDigest([...primary, ...(clarification?.search ?? [])])
      || (decisionDigest && !clarification)
      || manifest.length !== (decisionDigest ? primary.length : inputs.length)
      || (record.manifest && canonicalDigest(manifest.slice(0, primary.length)) !== canonicalDigest(record.manifest))
      || (clarification && (decisionDigest ?? canonicalDigest(manifest.slice(primary.length))) !== clarification.manifestDigest)) {
    return undefined;
  }

  const recheck = async () => {
    // The provisioner holds the Goal head lock. Read again through the caller's RLS.
    const current = await load();
    if (!current || canonicalDigest(current) !== canonicalDigest(metadata)) return false;
    const sealed = await readContentCiphertext(sql, path, ref.revision, 'checkpoint', invocation);
    return sealed?.equals(ciphertext) === true;
  };
  // A legacy decision covers the full collection, even when this item also has a primary entry.
  if (decisionDigest) return { inputs, primaryManifest: manifest, decisionDigest, recheck };
  return entry && { entry, recheck };
}

