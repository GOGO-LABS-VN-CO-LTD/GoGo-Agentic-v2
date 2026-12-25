import { canonicalDigest } from '../contracts/digests.ts';
import { DocumentSchema, SourceSchema } from '../contracts/expansion.ts';
import type { Document } from '../contracts/expansion.ts';
import { sameScope } from '../contracts/scope.ts';
import type { ArtifactEncryption } from '../persistence/brain.ts';
import { scopeKey, transaction, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../persistence/postgres.ts';
import { telegramIntakeBrain, TelegramIntakeReadersSchema } from '../planning/telegram-intake-evidence.ts';
import type { TelegramIntakeReader } from '../planning/telegram-intake-evidence.ts';
import { sealGoalArtifact, writeGoalArtifact } from './artifacts.ts';
import type { GoalArtifact, SealedGoalArtifact } from './artifacts.ts';
import { EvidenceFailure } from './collection.ts';

// TGP-P1b (#574): the trusted provisioner of a Telegram request's direct evidence. It runs after the Goal's create
// committed, in ONE v2_provision transaction: source -> document -> source and document ACL per commissioned reader ->
// artifact -> artifact_documents -> goal_evidence_bindings (`input`) -> goal_evidence_origins (`direct`, through the
// narrow 0109 function). Only after it commits does the caller clear the Goal's intake digest.
//
// Replay with the same data converges and grants nothing: ACL rows are written only by the transaction that created
// the source and document, at ACL revision 1. A revoke bumps the revision, so a later replay can never re-grant.
// Another digest, lineage, key or origin fails closed.
export type GoalArtifactProvisioner = (artifact: GoalArtifact) => Promise<void>;

export function directIntakeProvisioner(pool: ConnectionPool, encryption: Pick<ArtifactEncryption, 'seal'>,
  commissionedReaders: unknown): GoalArtifactProvisioner {
  const readers = TelegramIntakeReadersSchema.parse(commissionedReaders);
  return async artifact => {
    const sealed = await sealGoalArtifact(encryption, artifact);
    const document = directDocument(sealed);
    if (readers.some(reader => !sameScope(reader.scope, sealed.path.scope))) throw new EvidenceFailure('evidence_denied');
    const { path, evidence: { brain, ref } } = sealed;
    try {
      await withConnection(pool, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_provision');
        await writeDirectLineage(sql, document, readers);
        await writeGoalArtifact(sql, sealed);
        await sql.query('SELECT v2.record_direct_intake_origin($1,$2,$3,$4,$5,$6)',
          [scopeKey(path.scope), path.goalId, brain, ref.evidenceId, ref.revision, ref.digest]);
      }));
    } catch (error) {
      // No commissioned Brain row (or a reader without its membership) leaves a dangling foreign key: refused.
      if (error instanceof Error && 'code' in error && error.code === '23503') throw new EvidenceFailure('evidence_denied');
      throw error;
    }
  };
}

// Exactly one document, in the intake Brain, whose source and document carry the artifact's own digest and pin the
// origin's request revision, at revision 1 and ACL revision 1.
function directDocument({ evidence, origin, documents }: SealedGoalArtifact): Document {
  const only = documents.length === 1 ? documents[0] : undefined;
  const document = only && DocumentSchema.parse(only.document);
  if (!document || only.revision !== 1 || origin.kind !== 'input' || 'repositoryId' in origin
      || evidence.brain !== telegramIntakeBrain || document.brainId !== evidence.brain || !sameScope(document.scope, evidence.scope)
      || document.source.brainId !== evidence.brain || !sameScope(document.source.scope, evidence.scope)
      || document.digest !== evidence.ref.digest || document.source.digest !== evidence.ref.digest
      || document.source.sourceRevision !== origin.sourceRevision || document.source.aclRevision !== 1) {
    throw new EvidenceFailure('invalid_evidence_metadata');
  }
  return document;
}

// The ACL revision is the only field a revoke changes; everything else must match the request exactly.
const withoutAcl = (source: Document['source']) => Object.fromEntries(Object.entries(source).filter(([key]) => key !== 'aclRevision'));

export async function writeDirectLineage(sql: Sql, document: Document, readers: readonly TelegramIntakeReader[]) {
  const { source } = document;
  const scope = scopeKey(document.scope);
  const sourceKey = [scope, document.brainId, source.sourceId] as const;
  const documentKey = [scope, document.brainId, document.documentId] as const;
  const createdSource = await sql.query(`INSERT INTO v2.sources (scope_id,brain_id,source_id,source_revision,acl_revision,body)
    VALUES ($1,$2,$3,$4,1,$5::jsonb) ON CONFLICT (scope_id,brain_id,source_id) DO NOTHING`,
  [...sourceKey, source.sourceRevision, JSON.stringify(source)]);
  const createdDocument = await sql.query(`INSERT INTO v2.documents
    (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
    VALUES ($1,$2,$3,$4,$5,1,1,$6,$7::jsonb,1) ON CONFLICT (scope_id,brain_id,document_id) DO NOTHING`,
  [...documentKey, source.sourceId, source.sourceRevision, document.freshUntil, JSON.stringify(document)]);
  const created = createdSource.rowCount === 1;
  if (created !== (createdDocument.rowCount === 1)) throw new EvidenceFailure('invalid_evidence_metadata');
  if (created) {
    for (const reader of readers) {
      const grantee = [scopeKey(reader.scope), reader.principalId, reader.actorId, reader.export] as const;
      await sql.query(`INSERT INTO v2.source_acl (scope_id,brain_id,source_id,grantee_scope,principal_id,actor_id,acl_revision,export_allowed)
        VALUES ($1,$2,$3,$4,$5,$6,1,$7)`, [...sourceKey, ...grantee]);
      await sql.query(`INSERT INTO v2.document_acl (scope_id,brain_id,document_id,grantee_scope,principal_id,actor_id,acl_revision,export_allowed)
        VALUES ($1,$2,$3,$4,$5,$6,1,$7)`, [...documentKey, ...grantee]);
    }
    return;
  }
  // Replay: compare only, never write an ACL row.
  const stored = (await sql.query(`SELECT s.source_revision, s.body AS source, d.source_id, d.source_revision AS document_source_revision,
      d.document_revision::text AS document_revision, d.expires_at, d.body AS document
    FROM v2.sources s JOIN v2.documents d ON (d.scope_id,d.brain_id,d.source_id)=(s.scope_id,s.brain_id,s.source_id)
    WHERE (s.scope_id,s.brain_id,s.source_id)=($1,$2,$3) AND (d.scope_id,d.brain_id,d.document_id)=($1,$2,$4)`,
  [...sourceKey, document.documentId])).rows[0];
  const storedDocument = stored && DocumentSchema.safeParse(stored.document).data;
  const storedSource = stored && SourceSchema.safeParse(stored.source).data;
  if (!stored || !storedDocument || !storedSource || stored.source_revision !== source.sourceRevision
      || stored.document_source_revision !== source.sourceRevision || stored.source_id !== source.sourceId
      || stored.document_revision !== '1' || !(stored.expires_at instanceof Date)
      || stored.expires_at.toISOString() !== document.freshUntil
      || canonicalDigest(withoutAcl(storedSource)) !== canonicalDigest(withoutAcl(source))
      || canonicalDigest({ ...storedDocument, source: withoutAcl(storedDocument.source) })
        !== canonicalDigest({ ...document, source: withoutAcl(source) })) {
    throw new EvidenceFailure('invalid_evidence_metadata');
  }
}
