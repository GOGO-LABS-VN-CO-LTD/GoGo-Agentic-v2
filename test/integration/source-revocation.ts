import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import type { TestContext } from 'node:test';
import { goalArtifactCollector, provisionGoalArtifact } from '../../src/context/artifacts.ts';
import { EvidenceFailure } from '../../src/context/collection.ts';
import type { DenialReceipt } from '../../src/context/collection.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Brain, Document } from '../../src/contracts/expansion.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { Commands } from '../../src/persistence/commands.ts';
import { Recovery } from '../../src/persistence/journal.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { gogo, grant, grantRef } from '../contracts/fixtures.ts';
import { fixtureBroker, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { seedReasoningScope } from './reasoning-fixture.ts';
import { fields, goalFor } from './temporal-fixture.ts';

export async function sourceRevocationCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool,
  recoveryPool: ConnectionPool, journal: DenialJournal) {
  const scope = { ...gogo, productId: 'source-revocation' };
  const scopeId = scopeKey(scope);
  const { ownerContext, workerContext } = await seedReasoningScope(admin, scope, journal);
  const owner = ownerContext.principal.subject;
  const caller = workerContext.principal.subject;
  await withConnection(admin, sql => sql.query(`UPDATE v2.memberships SET purposes=array_append(purposes,'planning')
    WHERE (scope_id,principal_id,actor_id)=($1,$2,$3)`, [scopeId, owner.principalId, owner.actorId]));
  const broker = fixtureBroker(app, journal, true);
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('context already verified'));
  const gate = new PolicyGate(principals);
  const purpose = 'verify';
  const encryptionKey = randomBytes(32);
  const encryption = new ArtifactEncryption(() => Promise.resolve(encryptionKey));

  async function fixture(label: string, signal: AbortSignal, connectorId?: string) {
    const path = { scope, goalId: label };
    const brain: Brain = { version: 1, kind: 'product', scope, brainId: label, ownerPrincipalId: owner.principalId, keyId: label };
    const bytes = Buffer.from('The approved export includes a UTF-8 header.\n');
    const ref = { evidenceId: label, revision: 1, digest: sha256(bytes) };
    const evidence = { scope, brain: brain.brainId, ref };
    const origin = { kind: 'source', locator: label, ...(connectorId && { connectorId }), sourceRevision: 'rev-1' } as const;
    const source = { version: 1 as const, scope, brainId: brain.brainId, sourceId: label + '-source',
      sourceRevision: origin.sourceRevision, aclRevision: 1, digest: ref.digest,
      collectorPrincipalId: owner.principalId, observedAt: '2026-01-01T00:00:00Z' };
    const document: Document = { version: 1, scope, brainId: brain.brainId, documentId: label + '-document', source,
      digest: ref.digest, classification: 'private', freshUntil: '2999-01-01T00:00:00Z' };
    const input = { path, evidence, origin, bytes, keyId: brain.keyId, documents: [{ document, revision: 1 }] };
    const grantId = label + '-citation-read';
    const readGrant = { ...grant(caller, { version: 1, capabilityId: grantId, action: 'read', purpose, exportAllowed: false,
      resource: { scope, kind: 'brain', resourceId: brain.brainId } }, grantId, scope),
    grantor: owner, kind: 'direct' as const, expiresAt: document.freshUntil };
    const connectorGrantId = label + '-connector-read';
    const createGrantId = label + '-goal-create';
    await provision(admin, async sql => {
      const key = [scopeId, brain.brainId];
      await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
        [...key, owner.principalId, brain.keyId, brain]);
      await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)',
        [...key, source.sourceId, source.sourceRevision, source]);
      await sql.query(`INSERT INTO v2.documents
        (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
        VALUES ($1,$2,$3,$4,$5,1,1,$6,$7,1)`,
      [...key, document.documentId, source.sourceId, source.sourceRevision, document.freshUntil, document]);
      await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$1,$4,$5,1,false)',
        [...key, source.sourceId, caller.principalId, caller.actorId]);
      await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$1,$4,$5,1,false)',
        [...key, document.documentId, caller.principalId, caller.actorId]);
      await storeGrant(sql, readGrant, ownerContext);
      await storeGrant(sql, { ...readGrant, grantId: createGrantId, grantee: owner, capability: {
        ...readGrant.capability, capabilityId: createGrantId, action: 'create', purpose: 'planning',
        resource: { scope, kind: 'goal', resourceId: path.goalId },
      } }, ownerContext);
      if (connectorId) await storeGrant(sql, { ...readGrant, grantId: connectorGrantId, capability: {
        ...readGrant.capability, capabilityId: connectorGrantId, resource: { scope, kind: 'tool', resourceId: connectorId },
      } }, ownerContext);
    });
    const commands = new Commands(broker, { gate, grant: (_context, request) => Promise.resolve(
      request.operation === 'goal.create' ? grantRef(createGrantId) : undefined) }, { pool: admin, encryption,
      resolve: () => Promise.resolve([input]),
    });
    await commands.execute(ownerContext, { ...fields(path, 'create', 0), kind: 'create_goal',
      goal: { ...goalFor(path), environmentId: fixtureDeployment.environmentId, owner } });
    const build = () => provisionGoalArtifact(admin, encryption, input);

    const receipts: DenialReceipt[] = [];
    const requestDigest = canonicalDigest({ path, refs: [evidence], subject: caller });
    const collector = goalArtifactCollector(broker, encryption.open.bind(encryption), {
      purposes: { read: purpose, export: purpose }, receipt: receipt => receipts.push(receipt),
      policy: { gate, grant: (_context, request) => Promise.resolve(grantRef(
        request.operation === 'connector.read' ? connectorGrantId : grantId)) },
      recovery: { pool: admin, origin: (_context, target, item) => Promise.resolve(
        canonicalDigest([target, item]) === canonicalDigest([path, evidence]) ? origin : undefined) },
    });
    async function allowed() {
      let callbacks = 0;
      await collector.use(workerContext, path, [evidence], 'citation', signal, async (items, _signal, sql) => {
        callbacks++;
        assert.ok(sql);
        assert.deepEqual((await sql.query(`SELECT current_user AS role, bool_and(relforcerowsecurity AND row_security_active(oid)) AS rls
          FROM pg_class WHERE oid IN ('v2.artifacts'::regclass,'v2.documents'::regclass,'v2.goal_evidence_bindings'::regclass)`)).rows,
          [{ role: 'v2_app', rls: true }]);
        assert.equal(items.length, 1);
        const item = items[0]!;
        assert.deepEqual(item.bytes, bytes);
        assert.deepEqual(item.ref, ref);
        assert.deepEqual(item.provenance.origin, origin);
        assert.equal(item.provenance.contentDigest, ref.digest);
        assert.deepEqual(item.provenance.lineage, [{
          scope, brain: brain.brainId, sourceId: source.sourceId, sourceRevision: source.sourceRevision,
          sourceAclRevision: 1, sourceDigest: ref.digest, documentId: document.documentId, documentRevision: 1,
          documentAclRevision: 1, documentDigest: ref.digest,
        }]);
      });
      assert.equal(callbacks, 1, 'citation callback must receive the expected evidence once');
      assert.deepEqual(receipts, []);
    }
    async function denied(code: 'missing_evidence' | 'evidence_denied' = 'missing_evidence') {
      let callbacks = 0;
      const previous = receipts.length;
      const replay = collector.use(workerContext, path, [evidence], 'citation', signal, () => { callbacks++; });
      try {
        await assert.rejects(replay, (error: unknown) => error instanceof EvidenceFailure && error.code === code);
      } finally {
        assert.equal(callbacks, 0, 'citation callback must never receive revoked evidence');
      }
      assert.deepEqual(receipts.slice(previous),
        [{ stage: 'citation', code, requestDigest, attempts: 1, disposition: 'abstain' }]);
    }
    return { allowed, denied, build, input, source, document, connectorGrantId };
  }

  await t.test('#33/3.02 #34/1.02 source ACL replacement hides the same citation', async subtest => {
    const f = await fixture('source-acl', subtest.signal);
    const { source, document } = f;
    await f.allowed();
    await provision(admin, async sql => {
      // Publish the next ACL for the same source revision without carrying the caller forward.
      const updated = { ...source, aclRevision: 2 };
      assert.equal((await sql.query(`UPDATE v2.sources SET acl_revision=2,body=$5
        WHERE (scope_id,brain_id,source_id,source_revision)=($1,$2,$3,$4) AND acl_revision=1`,
      [scopeId, source.brainId, source.sourceId, source.sourceRevision, updated])).rowCount, 1);
      assert.equal((await sql.query(`UPDATE v2.documents SET source_acl_revision=2,body=$4
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3) AND source_acl_revision=1`,
      [scopeId, source.brainId, document.documentId, { ...document, source: updated }])).rowCount, 1);
    });
    await f.denied();
  });

  await t.test('#33/3.03 revoking connector.read denies replay with a live evidence grant', async subtest => {
    const f = await fixture('source-connector', subtest.signal, 'export-connector');
    await f.allowed();
    await new Recovery(recoveryPool, journal).apply({ kind: 'revoke_grant', scope, targetId: f.connectorGrantId,
      commandId: 'source-connector-revoke' });
    await f.denied('evidence_denied');
    const decisions = await withConnection(admin, sql => sql.query(`SELECT outcome,code,grant_id FROM v2.policy_decisions
      WHERE scope_id=$1 AND principal_id=$2 AND operation='connector.read' ORDER BY outcome`, [scopeId, caller.principalId]));
    assert.deepEqual(decisions.rows, [
      { outcome: 'allow', code: 'allow', grant_id: f.connectorGrantId },
      { outcome: 'deny', code: 'grant_invalid_or_expired', grant_id: f.connectorGrantId },
    ]);
  });

  await t.test('#33/3.04 PG citation projection stays denied after one-document tombstone and stale reprovision', async subtest => {
    const f = await fixture('source-tombstone', subtest.signal);
    const { path, evidence: { brain, ref } } = f.input;
    const key = [scopeId, brain, ref.evidenceId, ref.revision];

    async function rebuildProjection() {
      // Keep the source, document and denial journal intact while rebuilding the derived projection.
      await withConnection(admin, client => transaction(client, async sql => {
        assert.equal((await sql.query(`DELETE FROM v2.goal_evidence_bindings
          WHERE (artifact_scope_id,brain_id,evidence_id,revision)=($1,$2,$3,$4) AND goal_id=$5`, [...key, path.goalId])).rowCount, 1);
        assert.equal((await sql.query(`DELETE FROM v2.artifact_documents
          WHERE (scope_id,brain_id,evidence_id,revision)=($1,$2,$3,$4)`, key)).rowCount, 1);
        assert.equal((await sql.query(`DELETE FROM v2.artifacts
          WHERE (scope_id,brain_id,evidence_id,revision)=($1,$2,$3,$4)`, key)).rowCount, 1);
      }));
      await f.build();
      await withConnection(admin, sql => sql.query('REINDEX SCHEMA v2'));
      const rebuilt = await withConnection(admin, sql => sql.query(`SELECT b.digest,l.document_id,l.source_revision,l.document_digest
        FROM v2.goal_evidence_bindings b JOIN v2.artifact_documents l
          ON (b.artifact_scope_id,b.brain_id,b.evidence_id,b.revision)=(l.scope_id,l.brain_id,l.evidence_id,l.revision)
        WHERE (b.artifact_scope_id,b.brain_id,b.evidence_id,b.revision,b.goal_id)=($1,$2,$3,$4,$5)`, [...key, path.goalId]));
      assert.deepEqual(rebuilt.rows, [{ digest: ref.digest, document_id: f.document.documentId,
        source_revision: f.source.sourceRevision, document_digest: ref.digest }]);
    }

    // A rebuild without a tombstone must still emit the original citation.
    await rebuildProjection();
    await f.allowed();

    // This source has exactly one document. The authority tombstones that document.
    const denial = { kind: 'tombstone_document', scope, brainId: brain, targetId: f.document.documentId,
      commandId: 'source-revocation-tombstone' } as const;
    await new Recovery(recoveryPool, journal).apply(denial);
    assert.deepEqual((await journal.read()).entries.at(-1)?.denial, denial);
    await f.denied();
    await rebuildProjection();
    await f.denied();
  });
}
