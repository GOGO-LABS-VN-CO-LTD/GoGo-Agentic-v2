import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { DocumentSchema } from '../contracts/expansion.ts';
import { digest, revision, sameScope } from '../contracts/scope.ts';
import { readArtifact } from '../persistence/brain.ts';
import type { ArtifactDecryptor } from '../persistence/brain.ts';
import { scopeKey } from '../persistence/postgres.ts';
import { EvidenceFailure } from './collection.ts';
import type { EvidenceReader, ReadRequest } from './collection.ts';

const databaseRevision = z.string().regex(/^\d+$/).transform(Number).pipe(revision);
const rowSchema = z.object({
  body: DocumentSchema, document_revision: databaseRevision, acl_revision: databaseRevision,
  source_digest: digest, expires_at: z.date(),
});

export class ArtifactEvidenceReader implements EvidenceReader {
  constructor(private readonly decrypt: ArtifactDecryptor) {}

  async observe({ binding, sql }: ReadRequest) {
    const { scope, brain, ref } = binding.evidence;
    const result = await sql.query(`SELECT d.body,d.document_revision,d.acl_revision,d.expires_at,
      v2.context_source_digest(d.scope_id,d.brain_id,d.document_id,d.document_revision,d.document_digest) AS source_digest
      FROM v2.artifacts a JOIN v2.artifact_documents l USING (scope_id,brain_id,evidence_id,revision)
      LEFT JOIN v2.documents d
        ON (d.scope_id,d.brain_id,d.document_id,d.document_revision,d.document_digest) =
           (l.document_scope_id,l.document_brain_id,l.document_id,l.document_revision,l.document_digest)
      WHERE (a.scope_id,a.brain_id,a.evidence_id,a.revision,a.digest)=($1,$2,$3,$4,$5)
      ORDER BY l.document_scope_id,l.document_brain_id,l.document_id`, [scopeKey(scope), brain, ref.evidenceId, ref.revision, ref.digest]);
    if (!result.rows.length || result.rows.some(row => row.body === null || row.source_digest === null)) {
      throw new EvidenceFailure('evidence_denied');
    }
    const rows = result.rows.map(row => rowSchema.parse(row));
    if (rows.some(row => row.body.source.digest !== row.source_digest)) throw new EvidenceFailure('source_changed');
    const primary = rows.filter(row => sameScope(row.body.scope, scope) && row.body.brainId === brain
      && row.body.source.sourceRevision === binding.origin.sourceRevision);
    if (primary.length !== 1) throw new EvidenceFailure('source_changed');
    const source = primary[0]!.body.source;
    if ('repositoryId' in binding.origin && (primary[0]!.body.digest !== ref.digest || source.digest !== ref.digest)) {
      throw new EvidenceFailure('artifact_digest_mismatch');
    }
    const lineage = rows.map(({ body, document_revision, acl_revision, source_digest }) => ({
      scope: body.scope, brain: body.brainId, documentId: body.documentId, documentRevision: document_revision,
      documentAclRevision: acl_revision, documentDigest: body.digest, sourceId: body.source.sourceId,
      sourceRevision: body.source.sourceRevision, sourceAclRevision: body.source.aclRevision, sourceDigest: source_digest,
    }));
    return {
      origin: binding.origin, collector: source.collectorPrincipalId, collectedAt: source.observedAt,
      freshUntil: new Date(Math.min(...rows.flatMap(row => [row.expires_at.getTime(), Date.parse(row.body.freshUntil)]))).toISOString(),
      contentDigest: ref.digest,
      corpusRevision: canonicalDigest(lineage),
      brainAclRevision: canonicalDigest(lineage.map(({ scope, brain, sourceId, sourceAclRevision, documentId, documentAclRevision }) =>
        ({ scope, brain, sourceId, sourceAclRevision, documentId, documentAclRevision }))),
      lineage,
    };
  }

  async read({ binding, sql }: ReadRequest) {
    const { scope, brain, ref } = binding.evidence;
    try {
      return await readArtifact(sql, scope, brain, ref, this.decrypt);
    } catch (error) {
      if (error instanceof Error && error.message === 'artifact_digest_mismatch') {
        throw new EvidenceFailure('artifact_digest_mismatch');
      }
      if (error instanceof Error && error.message === 'artifact_unavailable') throw new EvidenceFailure('evidence_denied');
      throw error;
    }
  }
}
