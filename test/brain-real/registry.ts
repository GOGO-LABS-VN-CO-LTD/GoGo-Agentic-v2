import { randomBytes, randomUUID } from 'node:crypto';
import { ArtifactEvidenceReader } from '../../src/context/artifacts.ts';
import { registeredEvidence } from '../../src/context/collection.ts';
import type { EvidenceBinding } from '../../src/context/collection.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Document, MemoryRecord } from '../../src/contracts/expansion.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { postgresPool, scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { authenticate, epoch, gogo, organization, owner, reviewer, worker } from '../contracts/fixtures.ts';
import { bootstrap, fixtureDeployment, storeGrant } from '../integration/pg-fixture.ts';
import type { Candidate } from '../../src/brain/adapter.ts';
import type { RegisteredSource, ResolvedBrainExecution } from '../../src/brain/call.ts';
import type { Fixtures } from './provider.ts';

export const goal = { scope: gogo, goalId: 'brain-real-goal' };
export const purpose = 'reason';
const scope = scopeKey(gogo);
const registry = 'registry:5432/test';
const head = { sequence: 0, hash: '0'.repeat(64) };

function readGrant(brainId: string, principalId: string) {
  return { grantId: brainId + ':' + principalId, revision: 1, revokeEpoch: 1 };
}

export class Registry {
  private readonly key = randomBytes(32);
  private readonly encryption = new ArtifactEncryption(() => Promise.resolve(this.key));
  private readonly reader = new ArtifactEvidenceReader(this.encryption.open.bind(this.encryption));
  private readonly admin = postgresPool('postgres://brain_fixture:disposable-registry-fixture@' + registry, 1);
  private readonly app = postgresPool('postgres://v2_app_fixture:v2-app-fixture@' + registry, 1);
  private readonly principals = new PrincipalBroker(this.app, { head: () => Promise.resolve(head) }, fixtureDeployment,
    (credential: { externalId: string; sessionId: string }) => Promise.resolve({ ...credential, channel: 'worker' }));
  readonly broker = this.principals.transactions;
  readonly policy: IngressPolicy = {
    gate: new PolicyGate(this.principals),
    grant: (context, request) => Promise.resolve(readGrant(request.resource.resourceId, context.principal.subject.principalId)),
  };
  private ready?: Promise<void>;

  private async prepare() {
    await bootstrap(this.admin);
    await withConnection(this.admin, client => transaction(client, async sql => {
      await sql.query('UPDATE v2.recovery_gate SET is_open=true');
      for (const target of [organization, { ...organization, workspaceId: gogo.workspaceId }, gogo]) {
        await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(target));
      }
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,'owner',$4,ARRAY[$5]::v2.id[],ARRAY['read'])`, [scope, owner.principalId, owner.actorId, epoch, purpose]);
      for (const subject of [worker, reviewer]) {
        await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
          VALUES ($1,$2,$3,'service',$4,ARRAY[$5]::v2.id[],ARRAY['read'])`,
        [scope, subject.principalId, subject.actorId, epoch, purpose]);
        await sql.query(`INSERT INTO v2.identity_bindings(channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
          VALUES ('worker',$1,$2,$3,$4,$5,true)`, [sha256(subject.principalId), subject.actorId, scope, subject.principalId, epoch]);
      }
    }));
  }

  async resolveExecution(subject: typeof worker, sessionId: string, participantId: string): Promise<ResolvedBrainExecution> {
    await (this.ready ??= this.prepare());
    const context = await this.principals.resolve({ externalId: subject.principalId, sessionId }, gogo);
    return {
      context, execution: { path: goal, participantId },
      recordScopeDenial: (request, signal) =>
        this.principals.recordBrainReadDenial(context, gogo, request, 'cross_scope_resource', signal),
    };
  }

  async snapshot() {
    this.ready ??= this.prepare();
    await this.ready;
    return withConnection(this.admin, async sql => canonicalDigest((await sql.query(`SELECT
      (SELECT count(*)::text FROM v2.sources) AS sources,
      (SELECT count(*)::text FROM v2.documents) AS documents,
      (SELECT count(*)::text FROM v2.artifacts) AS artifacts`)).rows));
  }

  async register(brainId: string, docs: Fixtures['docs'], options: { memory?: boolean; deniedSource?: string; canonicalRevision?: number } = {}) {
    this.ready ??= this.prepare();
    await this.ready;
    const brain = { version: 1, kind: 'product', scope: gogo, brainId,
      ownerPrincipalId: worker.principalId, keyId: 'synthetic-key:' + brainId } as const;
    const prefix = [scope, brainId];
    const at = new Date(Date.now() - 60_000).toISOString();
    const freshUntil = new Date(Date.now() + 20 * 60_000).toISOString();
    return withConnection(this.admin, client => transaction(client, async sql => {
      await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
        [...prefix, brain.ownerPrincipalId, brain.keyId, brain]);
      for (const subject of [worker, reviewer]) {
        await storeGrant(sql, {
          version: 1, kind: 'direct', ...readGrant(brainId, subject.principalId), grantor: owner, grantee: subject, granteeScope: gogo,
          capability: { version: 1, capabilityId: 'brain-real-read', action: 'read', purpose, exportAllowed: false,
            resource: { kind: 'brain', scope: gogo, resourceId: brainId } },
          policyVersion: fixtureDeployment.rolePolicy.policyId, issuedAt: at, expiresAt: freshUntil, delegationAllowed: false,
        }, authenticate('owner'));
      }
      const entries = [];
      for (const doc of docs) {
        const digest = doc.sha256;
        const sourceId = brainId + ':' + doc.sourceId;
        const sourceRevision = 'revision-' + (options.canonicalRevision ?? doc.revision);
        const documentId = sourceId;
        const ref = { evidenceId: doc.sourceId, revision: 1, digest };
        const document: Document = { version: 1, scope: gogo, brainId, documentId, digest, classification: 'internal',
          freshUntil, source: { version: 1, scope: gogo, brainId, sourceId, sourceRevision,
            aclRevision: 1, collectorPrincipalId: worker.principalId, digest, observedAt: at } };
        await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [...prefix, sourceId, sourceRevision, document.source]);
        await sql.query(`INSERT INTO v2.documents
          (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
          VALUES ($1,$2,$3,$4,$5,1,1,$6,$7,1)`, [...prefix, documentId, sourceId, sourceRevision, freshUntil, document]);
        if (doc.sourceId !== options.deniedSource) {
          for (const subject of [worker, reviewer]) {
            await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$4,$5,$6,1,false)',
              [...prefix, sourceId, scope, subject.principalId, subject.actorId]);
            await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$4,$5,$6,1,false)',
              [...prefix, documentId, scope, subject.principalId, subject.actorId]);
          }
        }
        const ciphertext = await this.encryption.seal(brain.keyId, doc.content, { scope: gogo, brainId, reference: ref });
        await sql.query('INSERT INTO v2.artifacts VALUES ($1,$2,$3,1,$4,$5,$6)',
          [...prefix, ref.evidenceId, digest, ciphertext, brain.keyId]);
        await sql.query('INSERT INTO v2.artifact_documents VALUES ($1,$2,$3,1,$1,$2,$4,$5,$6,1)',
          [...prefix, ref.evidenceId, documentId, sourceRevision, digest]);
        const evidence = { scope: gogo, brain: brainId, ref };
        const origin = { kind: 'source', locator: doc.path, sourceRevision } as const;
        const binding: EvidenceBinding = { path: goal, evidence, origin, adapterId: 'fixture-artifact', read: null, export: null };
        const lineage = [{ scope: gogo, brain: brainId, documentId, documentRevision: 1, documentAclRevision: 1,
          sourceId, sourceRevision, sourceAclRevision: 1, documentDigest: digest, sourceDigest: digest }];
        const provenanceDigest = canonicalDigest({
          origin, collector: worker.principalId, collectedAt: at, freshUntil, contentDigest: digest,
          corpusRevision: canonicalDigest(lineage), lineage, ref, ownershipRoot: organization, brain: brainId,
          brainAclRevision: canonicalDigest([{ scope: gogo, brain: brainId, documentId, documentAclRevision: 1, sourceId, sourceAclRevision: 1 }]),
        });
        const source: RegisteredSource = { evidence, locatorDigest: canonicalDigest([brainId, ref]), provenanceDigest, use: 'factual_evidence' };
        let memory: MemoryRecord | undefined;
        if (options.memory) {
          const memoryId = sourceId;
          memory = { version: 1, brain, memoryId, revision: 1, ownerPrincipalId: worker.principalId, authorPrincipalId: worker.principalId,
            kind: 'decision', classification: 'internal', verification: { status: 'verified', verifierPrincipalId: worker.principalId, evidence: ref },
            document, lineage: [ref], contentRef: ref, recordedAt: at, freshUntil, expiresAt: freshUntil,
            retentionPolicyId: 'fixture-only', denyWatermark: 0 };
          source.memoryHead = { memoryId, revision: 1 };
          await sql.query('INSERT INTO v2.memory_identities(scope_id,brain_id,memory_id) VALUES ($1,$2,$3)', [...prefix, memoryId]);
          await this.writeMemory(sql, memory);
        }
        entries.push({ doc, source, binding, reader: this.reader, memory });
      }
      return entries;
    }));
  }

  private async writeMemory(sql: Sql, memory: MemoryRecord) {
    await sql.query(`INSERT INTO v2.memory_versions
      (scope_id,brain_id,memory_id,revision,document_id,expires_at,tombstoned,body,document_revision)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1)`, [scope, memory.brain.brainId, memory.memoryId, memory.revision,
      memory.document.documentId, memory.expiresAt, !!memory.tombstone, memory]);
  }

  async tombstone(memory: MemoryRecord) {
    await withConnection(this.admin, sql => this.writeMemory(sql, { ...memory, revision: 2,
      tombstone: { deniedAt: new Date().toISOString(), watermark: 0 } }));
  }

  async expire(memory: MemoryRecord) {
    const expiresAt = new Date(Date.now() - 1000).toISOString();
    const expired = { ...memory, expiresAt, freshUntil: expiresAt };
    await withConnection(this.admin, sql => sql.query(`UPDATE v2.memory_versions SET expires_at=$5,body=$6
      WHERE (scope_id,brain_id,memory_id,revision)=($1,$2,$3,$4)`,
    [scope, memory.brain.brainId, memory.memoryId, memory.revision, expiresAt, expired]));
  }

  async revokeSource(brain: string, sourceId: string) {
    await withConnection(this.admin, sql => sql.query(`DELETE FROM v2.source_acl
      WHERE (scope_id,brain_id,source_id,principal_id)=($1,$2,$3,$4)`, [scope, brain, brain + ':' + sourceId, worker.principalId]));
  }

  async close() {
    await Promise.all([this.admin.end(), this.app.end()]);
  }
}

export type Registration = Awaited<ReturnType<Registry['register']>>[number];
export const newBrain = () => 'brain-' + randomUUID();
export const resolve = (registrations: Registration[]) => registeredEvidence(registrations);

export function chunkRegistration(entry: Registration, text: string, passageDigest: string): Candidate & { memory?: NonNullable<RegisteredSource['memoryHead']> } | undefined {
  const bytes = Buffer.from(text);
  const start = entry.doc.content.indexOf(bytes);
  if (start < 0) return;
  return { locatorDigest: entry.source.locatorDigest, sourceRevision: 'revision-' + entry.doc.revision,
    span: { start, end: start + bytes.length, digest: passageDigest },
    ...(entry.source.memoryHead ? { memory: entry.source.memoryHead } : {}) };
}
