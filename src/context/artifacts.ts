import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { DocumentSchema } from '../contracts/expansion.ts';
import type { Document } from '../contracts/expansion.ts';
import { digest, GoalPathSchema, id, revision, sameScope } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { readArtifact } from '../persistence/brain.ts';
import type { ArtifactDecryptor, ArtifactEncryption } from '../persistence/brain.ts';
import { scopeKey, transaction, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../persistence/postgres.ts';
import { ContextCollector, EvidenceFailure, Origin, ScopedEvidence } from './collection.ts';
import type { EvidenceReader, ReadRequest, ResolveEvidence } from './collection.ts';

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

function bindingKey(path: GoalPath, item: ScopedEvidence) {
  return [scopeKey(path.scope), path.goalId, scopeKey(item.scope), item.brain, item.ref.evidenceId, item.ref.revision] as const;
}

const lineageProjection = 'jsonb_agg(to_jsonb(l) ORDER BY l.document_scope_id,l.document_brain_id,l.document_id)';

type GoalArtifact = {
  path: GoalPath; evidence: ScopedEvidence; origin: Origin; keyId: string; bytes: Uint8Array;
  documents: readonly { document: Document; revision: number }[];
};

// The provisioning caller supplies the authorized Goal and its trusted source adapter supplies the origin.
export async function provisionGoalArtifact(pool: ConnectionPool, encryption: Pick<ArtifactEncryption, 'seal'>, artifact: GoalArtifact) {
  const path = GoalPathSchema.parse(artifact.path);
  const evidence = ScopedEvidence.parse(artifact.evidence);
  const origin = Origin.parse(artifact.origin);
  const keyId = id.parse(artifact.keyId);
  if (!sameScope(path.scope, evidence.scope)) throw new EvidenceFailure('evidence_denied');
  const { scope, brain, ref } = evidence;
  const key = [scopeKey(scope), brain, ref.evidenceId, ref.revision];
  const ciphertext = await encryption.seal(keyId, artifact.bytes, { scope, brainId: brain, reference: ref });
  await withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const inserted = await sql.query(`INSERT INTO v2.artifacts (scope_id,brain_id,evidence_id,revision,digest,ciphertext,key_id)
      VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (scope_id,brain_id,evidence_id,revision) DO NOTHING`,
    [...key, ref.digest, ciphertext, keyId]);
    const links = artifact.documents.map(({ document, revision }) => [scopeKey(document.scope), document.brainId,
      document.documentId, document.source.sourceRevision, document.digest, revision]);
    if (inserted.rowCount === 1) {
      for (const link of links) {
        await sql.query(`INSERT INTO v2.artifact_documents (scope_id,brain_id,evidence_id,revision,
          document_scope_id,document_brain_id,document_id,source_revision,document_digest,document_revision)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, [...key, ...link]);
      }
    } else {
      const stored = await sql.query(`SELECT jsonb_build_array(l.document_scope_id,l.document_brain_id,l.document_id,
        l.source_revision,l.document_digest,l.document_revision) AS link
        FROM v2.artifacts a JOIN v2.artifact_documents l USING (scope_id,brain_id,evidence_id,revision)
        WHERE (a.scope_id,a.brain_id,a.evidence_id,a.revision,a.digest,a.key_id)=($1,$2,$3,$4,$5,$6)`,
      [...key, ref.digest, keyId]);
      const remaining = new Set(stored.rows.map(row => JSON.stringify(row.link)));
      if (!remaining.size || remaining.size !== links.length || !links.every(link => remaining.delete(JSON.stringify(link)))) {
        throw new EvidenceFailure('invalid_evidence_metadata');
      }
    }
    await registerGoalArtifact(sql, path, evidence, origin);
  }));
}

export async function registerGoalArtifact(sql: Sql, target: GoalPath, evidence: ScopedEvidence, trustedOrigin: Origin) {
  const path = GoalPathSchema.parse(target);
  const item = ScopedEvidence.parse(evidence);
  const origin = Origin.parse(trustedOrigin);
  if (!sameScope(path.scope, item.scope)) throw new EvidenceFailure('evidence_denied');
  const key = bindingKey(path, item);
  const row = (await sql.query(`SELECT ${lineageProjection} AS lineage
    FROM v2.artifacts a JOIN v2.artifact_documents l USING (scope_id,brain_id,evidence_id,revision)
    LEFT JOIN v2.documents d
      ON (d.scope_id,d.brain_id,d.document_id,d.document_revision,d.document_digest,d.source_revision) =
         (l.document_scope_id,l.document_brain_id,l.document_id,l.document_revision,l.document_digest,l.source_revision)
    LEFT JOIN v2.sources s ON (s.scope_id,s.brain_id,s.source_id,s.source_revision) =
                             (d.scope_id,d.brain_id,d.source_id,d.source_revision)
    WHERE (a.scope_id,a.brain_id,a.evidence_id,a.revision,a.digest)=($3,$4,$5,$6,$7)
      AND EXISTS (SELECT FROM v2.goals g WHERE (g.scope_id,g.goal_id)=($1,$2))
    HAVING count(*) BETWEEN 1 AND 128 AND count(s.source_id)=count(*)
      AND count(*) FILTER (WHERE (d.scope_id,d.brain_id,d.source_revision)=($3,$4,$8))=1
      AND bool_and(CASE WHEN (d.scope_id,d.brain_id,d.source_revision)=($3,$4,$8) AND $9::boolean
        THEN d.document_digest=$7 AND (s.body->>'digest')=$7 ELSE true END)`,
  [...key, item.ref.digest, origin.sourceRevision, 'repositoryId' in origin])).rows[0];
  if (!row) throw new EvidenceFailure('evidence_denied');
  const insert = await sql.query(`INSERT INTO v2.goal_evidence_bindings
    (scope_id,goal_id,artifact_scope_id,brain_id,evidence_id,revision,digest,origin,lineage)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb) ON CONFLICT DO NOTHING`,
  [...key, item.ref.digest, origin, JSON.stringify(row.lineage)]);
  if (insert.rowCount === 1) return;
  const existing = (await sql.query(`SELECT digest,origin,lineage FROM v2.goal_evidence_bindings
    WHERE (scope_id,goal_id,artifact_scope_id,brain_id,evidence_id,revision)=($1,$2,$3,$4,$5,$6)`, [...key])).rows[0];
  if (existing?.digest !== item.ref.digest || canonicalDigest(existing.origin) !== canonicalDigest(origin)
      || canonicalDigest(existing.lineage) !== canonicalDigest(row.lineage)) {
    throw new EvidenceFailure('invalid_evidence_metadata');
  }
}

type CollectorArgs = ConstructorParameters<typeof ContextCollector>;
export type GoalArtifactAccess = Readonly<{
  purposes: CollectorArgs[1]; receipt: CollectorArgs[3]; policy: CollectorArgs[4]; consent?: CollectorArgs[5];
}>;

export function goalArtifactCollector(broker: CollectorArgs[0], decrypt: ArtifactDecryptor, access: GoalArtifactAccess) {
  const reader = new ArtifactEvidenceReader(decrypt);
  const resolve: ResolveEvidence = async (_context, path, item, signal, sql) => {
    if (!sameScope(path.scope, item.scope)) return undefined;
    signal.throwIfAborted();
    const row = (await sql.query(`SELECT b.origin FROM v2.goal_evidence_bindings b
      WHERE (b.scope_id,b.goal_id,b.artifact_scope_id,b.brain_id,b.evidence_id,b.revision,b.digest)=($1,$2,$3,$4,$5,$6,$7)
        AND b.lineage = (SELECT ${lineageProjection} FROM v2.artifact_documents l
          WHERE (l.scope_id,l.brain_id,l.evidence_id,l.revision)=(b.artifact_scope_id,b.brain_id,b.evidence_id,b.revision))`,
    [...bindingKey(path, item), item.ref.digest])).rows[0];
    if (!row) return undefined;
    return { binding: { path, evidence: item, origin: Origin.parse(row.origin),
      adapterId: 'goal-artifact', read: null, export: null }, reader };
  };
  return new ContextCollector(broker, access.purposes, resolve, access.receipt, access.policy, access.consent);
}
