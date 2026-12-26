import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { ApprovalSchema, PlanVersionSchema } from '../contracts/domain.ts';
import { DocumentSchema } from '../contracts/expansion.ts';
import type { Document } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { digest, GoalPathSchema, id, revision, sameGoal, samePlan, sameScope } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath } from '../contracts/scope.ts';
import { readArtifact } from '../persistence/brain.ts';
import type { ArtifactDecryptor, ArtifactEncryption } from '../persistence/brain.ts';
import { bindTenantSettings, scopeKey, tenantBinding, transaction, transactionIO, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../persistence/postgres.ts';
import { verifiedCheckpointEvidence } from '../reasoning/checkpoint.ts';
import { ContextCollector, EvidenceFailure, Origin, provenanceManifest, ScopedEvidence } from './collection.ts';
import type { EvidenceBinding, EvidenceReader, ReadRequest, ResolveEvidence } from './collection.ts';

const databaseRevision = z.string().regex(/^\d+$/).transform(Number).pipe(revision);
const rowSchema = z.object({
  body: DocumentSchema, document_revision: databaseRevision, acl_revision: databaseRevision,
  source_digest: digest, expires_at: z.date(),
});

export type LineageRow = z.infer<typeof rowSchema>;

// The observation of one artifact from its complete pinned lineage rows (document body, revisions, expiry and source
// digest, ordered by document key): the generic reader's projection, shared with the claimed direct-input reader so
// both produce byte-identical provenance.
export function lineageObservation(binding: Pick<EvidenceBinding, 'evidence' | 'origin'>, rows: readonly LineageRow[]) {
  const { scope, brain, ref } = binding.evidence;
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
    return lineageObservation(binding, result.rows.map(row => rowSchema.parse(row)));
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

export type GoalArtifact = {
  path: GoalPath; evidence: ScopedEvidence; origin: Origin; keyId: string; bytes: Uint8Array;
  documents: readonly { document: Document; revision: number }[];
};
export type ExistingGoalArtifact = Pick<GoalArtifact, 'evidence' | 'origin'> & { purpose: string };

// The provisioning caller supplies the authorized Goal and its trusted source adapter supplies the origin.
export async function provisionGoalArtifact(pool: ConnectionPool, encryption: Pick<ArtifactEncryption, 'seal'>, artifact: GoalArtifact) {
  const sealed = await sealGoalArtifact(encryption, artifact);
  await withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    await writeGoalArtifact(sql, sealed);
  }));
}

export type SealedGoalArtifact = Omit<GoalArtifact, 'bytes'> & { ciphertext: Buffer };

// Parses the artifact and seals its bytes with the exact scoped reference, outside any transaction.
export async function sealGoalArtifact(encryption: Pick<ArtifactEncryption, 'seal'>, artifact: GoalArtifact): Promise<SealedGoalArtifact> {
  const path = GoalPathSchema.parse(artifact.path);
  const evidence = ScopedEvidence.parse(artifact.evidence);
  const origin = Origin.parse(artifact.origin);
  const keyId = id.parse(artifact.keyId);
  if (!sameScope(path.scope, evidence.scope)) throw new EvidenceFailure('evidence_denied');
  const { scope, brain, ref } = evidence;
  const ciphertext = await encryption.seal(keyId, artifact.bytes, { scope, brainId: brain, reference: ref });
  return { path, evidence, origin, keyId, documents: artifact.documents, ciphertext };
}

// Writes the artifact, its document links and the Goal binding inside the caller's v2_provision transaction. The same
// artifact again converges; another key, digest or lineage is `invalid_evidence_metadata`.
export async function writeGoalArtifact(sql: Sql, { path, evidence, origin, keyId, documents, ciphertext }: SealedGoalArtifact) {
  const { scope, brain, ref } = evidence;
  const key = [scopeKey(scope), brain, ref.evidenceId, ref.revision];
  const inserted = await sql.query(`INSERT INTO v2.artifacts (scope_id,brain_id,evidence_id,revision,digest,ciphertext,key_id)
    VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (scope_id,brain_id,evidence_id,revision) DO NOTHING`,
  [...key, ref.digest, ciphertext, keyId]);
  const links = documents.map(({ document, revision }) => [scopeKey(document.scope), document.brainId,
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
}

function acceptsArtifactScope(path: GoalPath, item: ScopedEvidence) {
  return sameScope(path.scope, item.scope) || (item.scope.kind === 'organization' && !('workspaceId' in item.scope)
    && item.scope.organizationId === path.scope.organizationId);
}

export async function checkCompanyArtifactIntake(sql: Sql, path: GoalPath, artifact: ExistingGoalArtifact) {
  const item = ScopedEvidence.parse(artifact.evidence);
  if (sameScope(path.scope, item.scope) || !acceptsArtifactScope(path, item)) throw new EvidenceFailure('evidence_denied');
  // Artifact SELECT enforces can_artifact, including a live grant and ACLs for all linked documents.
  const result = await sql.query(`SELECT (v2.owned($1,'goal_read') OR v2.owned($1,'command') OR v2.owned($1,'dispatch'))
    AND EXISTS (SELECT FROM v2.artifacts WHERE (scope_id,brain_id,evidence_id,revision,digest)=($2,$3,$4,$5,$6)) AS allowed`,
  [scopeKey(path.scope), scopeKey(item.scope), item.brain, item.ref.evidenceId, item.ref.revision, item.ref.digest]);
  if (result.rows[0]?.allowed !== true) throw new EvidenceFailure('evidence_denied');
}

export async function registerGoalArtifact(sql: Sql, target: GoalPath, evidence: ScopedEvidence, trustedOrigin: Origin,
  verifiedLineage?: unknown) {
  const path = GoalPathSchema.parse(target);
  const item = ScopedEvidence.parse(evidence);
  const origin = Origin.parse(trustedOrigin);
  if (!acceptsArtifactScope(path, item)) throw new EvidenceFailure('evidence_denied');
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
  if (verifiedLineage !== undefined && canonicalDigest(row.lineage) !== canonicalDigest(verifiedLineage)) {
    throw new EvidenceFailure('source_changed');
  }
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

type VerifiedBackfill = { lineage: unknown } & ({ digest: string; approval: unknown } | { recheck: () => Promise<boolean> });

async function withBindingTransaction(pool: ConnectionPool, sql: Sql, path: GoalPath, lockHead: boolean,
  signal: AbortSignal | undefined, bind: (writer: Sql) => Promise<void>) {
  const bound = tenantBinding(sql);
  if (!bound || !sameScope(bound.context.principal.scope, path.scope)) throw new EvidenceFailure('evidence_denied');
  await withConnection(pool, client => transaction(client, async writer => {
    await writer.query('SET LOCAL ROLE v2_provision');
    await bindTenantSettings(writer, bound.context, bound.request, bound.head, bound.deployment);
    if (lockHead) {
      const lock = await writer.query('SELECT goal_id FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR UPDATE',
        [scopeKey(path.scope), path.goalId]);
      if (lock.rowCount !== 1) throw new EvidenceFailure('source_changed');
    }
    await bind(writer);
  }), signal);
}

export async function bindExistingGoalArtifact(pool: ConnectionPool, sql: Sql, path: GoalPath,
  evidence: ScopedEvidence, origin: Origin, signal?: AbortSignal, verified?: VerifiedBackfill) {
  await withBindingTransaction(pool, sql, path, !!verified, signal, async writer => {
    if (verified) {
      if ('recheck' in verified) {
        if (!await verified.recheck()) throw new EvidenceFailure('source_changed');
      } else {
        const current = (await writer.query(`SELECT p.digest,a.body AS approval ${approvedHead}`, [scopeKey(path.scope), path.goalId])).rows[0];
        if (!current || current.digest !== verified.digest || canonicalDigest(current.approval) !== canonicalDigest(verified.approval)) {
          throw new EvidenceFailure('source_changed');
        }
      }
      signal?.throwIfAborted();
    }
    await registerGoalArtifact(writer, path, evidence, origin, verified?.lineage);
  });
}

type CollectorArgs = ConstructorParameters<typeof ContextCollector>;
type GoalArtifactRecovery = Readonly<{
  pool: ConnectionPool;
  // Origin details are held by the original source adapter. Manifests store only their digest.
  origin: (context: TenantContext, path: GoalPath, evidence: ScopedEvidence, signal: AbortSignal) => Promise<Origin | undefined>;
}>;
export type GoalArtifactAccess = Readonly<{
  purposes: CollectorArgs[1]; receipt: CollectorArgs[3]; policy: CollectorArgs[4]; consent?: CollectorArgs[5];
  recovery: GoalArtifactRecovery;
}>;

const approvedHead = `FROM v2.goal_heads h JOIN v2.plan_versions p USING (scope_id,goal_id,plan_id)
    JOIN LATERAL (SELECT body,plan_digest FROM v2.approvals
      WHERE (scope_id,goal_id,plan_id)=(p.scope_id,p.goal_id,p.plan_id)
        AND task_id IS NULL AND body->>'decision' IN ('approve','reject')
      ORDER BY decision_sequence DESC LIMIT 1) a ON a.plan_digest=p.digest
    WHERE (h.scope_id,h.goal_id)=($1,$2) AND a.body->>'decision'='approve'`;

async function approvedArtifactProof(sql: Sql, path: GoalPath, item: ScopedEvidence) {
  const row = (await sql.query(`SELECT p.body AS plan, p.digest, a.body AS approval ${approvedHead}`, bindingKey(path, item).slice(0, 2))).rows[0];
  const plan = PlanVersionSchema.safeParse(row?.plan).data;
  const approval = ApprovalSchema.safeParse(row?.approval).data;
  if (!plan || !approval || !sameGoal(plan.path, path) || !samePlan(approval.path, plan.path)
      || approval.taskId !== null || approval.decision !== 'approve' || approval.planDigest !== row?.digest
      || approval.planRevision !== plan.revision || approval.scopeEpoch !== plan.scopeEpoch
      || approval.effectiveConfigDigest !== plan.effectiveConfigDigest || approval.grantSnapshotDigest !== plan.grantSnapshotDigest
      || planDigest(plan) !== approval.planDigest) return undefined;
  const entry = plan.planning.provenance.find(entry => canonicalDigest(entry.ref) === canonicalDigest(item.ref));
  return entry && { entry, digest: approval.planDigest, approval };
}

async function recoverGoalArtifact(recovery: GoalArtifactRecovery, reader: ArtifactEvidenceReader, decrypt: ArtifactDecryptor,
  context: TenantContext, path: GoalPath, item: ScopedEvidence, signal: AbortSignal, sql: Sql, checkpoint?: EvidenceRef) {
  const proof = checkpoint === undefined
    ? await approvedArtifactProof(sql, path, item)
    : await verifiedCheckpointEvidence(sql, path, checkpoint, item, decrypt);
  if (!proof) return undefined;
  const lineage = (await sql.query(`SELECT ${lineageProjection} AS lineage FROM v2.artifact_documents l
    WHERE (l.scope_id,l.brain_id,l.evidence_id,l.revision)=($1,$2,$3,$4)`, bindingKey(path, item).slice(2))).rows[0]?.lineage;
  if (!lineage) return undefined;
  const candidate = await transactionIO(() => recovery.origin(context, path, item, signal));
  const origin = Origin.safeParse(candidate).data;
  if (!origin) return undefined;
  const binding: EvidenceBinding = { path, evidence: item, origin, adapterId: 'goal-artifact', read: null, export: null };
  if ('decisionDigest' in proof && proof.decisionDigest) {
    const { inputs, primaryManifest, decisionDigest, recheck } = proof;
    // The ordinary collection path authorizes and reads every sibling before any legacy binding is written.
    const bindAfterCollection = async (writer: Sql, refs: readonly ScopedEvidence[], manifest: ReturnType<typeof provenanceManifest>) => {
      if (canonicalDigest(refs) !== canonicalDigest(inputs)
          || canonicalDigest(manifest.slice(0, primaryManifest.length)) !== canonicalDigest(primaryManifest)
          || canonicalDigest(manifest.slice(primaryManifest.length)) !== decisionDigest
          || !await recheck()) throw new EvidenceFailure('source_changed');
      await registerGoalArtifact(writer, path, item, origin, lineage);
    };
    return { binding, reader, bindAfterCollection };
  }
  const { entry: expected, ...authority } = proof;
  const verifyBeforeCollection = async () => {
    const request = { context, binding, sql, signal };
    const before = await reader.observe(request);
    const bytes = await reader.read(request);
    const after = await reader.observe(request);
    if (Date.parse(before.collectedAt) > Date.now() || Date.parse(before.freshUntil) <= Date.now()
        || bytes.byteLength > 128 * 1024 || before.lineage.some(entry => entry.scope.kind === 'personal_domain')
        || canonicalDigest(before) !== canonicalDigest(after)) return false;
    const [manifest] = provenanceManifest([{ ref: item.ref, bytes, provenance: { ...before, ref: item.ref,
      ownershipRoot: { version: 1, kind: 'organization', organizationId: path.scope.organizationId }, brain: item.brain } }]);
    if (canonicalDigest(manifest) !== canonicalDigest(expected)) return false;
    signal.throwIfAborted();
    await bindExistingGoalArtifact(recovery.pool, sql, path, item, origin, signal, { lineage, ...authority });
    return true;
  };
  return { binding, reader, verifyBeforeCollection };
}

export function goalArtifactCollector(broker: CollectorArgs[0], decrypt: ArtifactDecryptor, access: GoalArtifactAccess) {
  if (typeof access?.recovery?.origin !== 'function' || typeof access.recovery.pool?.connect !== 'function') {
    throw new Error('goal_artifact_recovery_required');
  }
  const reader = new ArtifactEvidenceReader(decrypt);
  const resolve: ResolveEvidence = async (context, path, item, signal, sql, checkpoint) => {
    if (!acceptsArtifactScope(path, item)) return undefined;
    signal.throwIfAborted();
    const row = (await sql.query(`SELECT b.origin FROM v2.goal_evidence_bindings b
      WHERE (b.scope_id,b.goal_id,b.artifact_scope_id,b.brain_id,b.evidence_id,b.revision,b.digest)=($1,$2,$3,$4,$5,$6,$7)
        AND b.lineage = (SELECT ${lineageProjection} FROM v2.artifact_documents l
          WHERE (l.scope_id,l.brain_id,l.evidence_id,l.revision)=(b.artifact_scope_id,b.brain_id,b.evidence_id,b.revision))`,
    [...bindingKey(path, item), item.ref.digest])).rows[0];
    if (!row) return recoverGoalArtifact(access.recovery, reader, decrypt, context, path, item, signal, sql, checkpoint);
    return { binding: { path, evidence: item, origin: Origin.parse(row.origin),
      adapterId: 'goal-artifact', read: null, export: null }, reader };
  };
  const resolveResources: NonNullable<CollectorArgs[7]> = async (context, item, signal, sql) => {
    const { scope, brain, ref } = item;
    if (scope.kind !== 'organization' || 'workspaceId' in scope
      || context.principal.scope.kind !== 'organization' || scope.organizationId !== context.principal.scope.organizationId) return [];

    // The lineage RLS already requires live sharing and document ACLs before it exposes resource IDs.
    signal.throwIfAborted();
    const { rows } = await sql.query(`SELECT d.document_id,d.source_id
      FROM v2.artifacts a JOIN v2.artifact_documents l USING (scope_id,brain_id,evidence_id,revision)
      JOIN v2.documents d ON (d.scope_id,d.brain_id,d.document_id,d.document_revision,d.document_digest) =
        (l.document_scope_id,l.document_brain_id,l.document_id,l.document_revision,l.document_digest)
      WHERE (a.scope_id,a.brain_id,a.evidence_id,a.revision,a.digest)=($1,$2,$3,$4,$5)
        AND (d.scope_id,d.brain_id)=(a.scope_id,a.brain_id)
      ORDER BY d.document_id LIMIT 128`, [scopeKey(scope), brain, ref.evidenceId, ref.revision, ref.digest]);
    return ([['source', 'source_id'], ['document', 'document_id']] as const).flatMap(([kind, column]) =>
      [...new Set(rows.map(row => id.parse(row[column])))].map(resourceId => ({ kind, resourceId })));
  };
  return new ContextCollector(broker, access.purposes, resolve, access.receipt, access.policy, access.consent, Date.now, resolveResources,
    (sql, path, signal, bind) => withBindingTransaction(access.recovery.pool, sql, path, true, signal, bind));
}
