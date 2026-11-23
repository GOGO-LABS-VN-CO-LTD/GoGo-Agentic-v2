import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { bindTenantSettings, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, DenialAuthority, Sql } from '../../src/persistence/postgres.ts';
import { CapabilityManifestSchema } from '../../src/brain/port.ts';
import { RegisteredSourceSchema } from '../../src/brain/call.ts';
import { fixtureDeployment, fixturePolicyDigest, provision, storeGrant } from './pg-fixture.ts';
import { gogo, organization, personal, productB } from '../contracts/fixtures.ts';

export type BrainProviderRegistryDb = {
  admin: ConnectionPool;
  app: ConnectionPool;
  mutation: ConnectionPool;
  broker: ConnectionBroker;
  journal: DenialAuthority;
  owner: TenantContext;
  companyOwner: TenantContext;
  wrongActor: TenantContext;
  foreignActor: TenantContext;
  personalOwner: TenantContext;
};

const early = '2020-01-01T00:00:00Z';
const future = '2999-01-01T00:00:00Z';
const environmentId = fixtureDeployment.environmentId;
const callerScopeId = scopeKey(gogo);
const companyScopeId = scopeKey(organization);
const personalScopeId = scopeKey(personal);
const productBScopeId = scopeKey(productB);
const brainId = 'brain';
const artifactDigest = sha256(Buffer.from('synthetic artifact'));
const accessControl = { purpose: 'access-control', action: 'read' } as const;
const reasonRead = { purpose: 'reason', action: 'read' } as const;
let uuidOrdinal = 1;

function uuid() {
  return `00000000-0000-4000-8000-${String(uuidOrdinal++).padStart(12, '0')}`;
}

function command(label: string, extra: Record<string, unknown> = {}) {
  return { eventId: uuid(), commandId: `d1-${label}`, digest: sha256(`d1:${label}`),
    correlationId: `d1-${label}`, ...extra };
}

function route(generation: number, datasetId: string) {
  const manifest = CapabilityManifestSchema.parse({
    version: 1, provider: 'cognee', adapterVersion: '1', apiVersion: '1.0.0', generation,
    restrictedSearch: true, principalCredential: true, opaqueDatasetId: true, provenance: true,
    retrievalOnlyModes: ['CHUNKS'], operations: ['retrieve', 'recall'],
  });
  const attestedAt = new Date(Date.now() - 60_000).toISOString();
  const attestationExpiresAt = new Date(Date.now() + 20 * 60_000).toISOString();
  return {
    environmentId, callerScopeId, brainScopeId: companyScopeId, brainId, generation,
    providerInstance: 'cognee-fixture', endpointId: 'cognee-internal', datasetId,
    manifest: manifest as Record<string, unknown>, manifestDigest: canonicalDigest(manifest),
    servedOpenApiSha256: sha256('openapi'), searchModes: ['CHUNKS'], maxResults: 32, expectedSourceCount: 1,
    attestedAt, attestationExpiresAt,
    probeAttestation: { version: 1, endpointId: 'cognee-internal', datasetId, generation,
      servedOpenApiSha256: sha256('openapi'), anonymousDenied: true, foreignDenied: true, authorizedSucceeded: true,
      attestedAt, expiresAt: attestationExpiresAt },
  };
}

function binding(generation: number, brainScopeId = companyScopeId) {
  return { environmentId, callerScopeId, brainScopeId, brainId, generation };
}

function registration(generation: number, datasetId: string, use: 'factual_evidence' | 'citation_only' = 'factual_evidence') {
  return {
    ...binding(generation), datasetId, locatorDigest: sha256(`locator:${generation}`),
    sourceId: 'source', sourceRevision: 'rev-1', sourceAclRevision: 1,
    documentId: 'document', documentRevision: 1, documentDigest: artifactDigest,
    evidenceId: 'artifact', evidenceRevision: 1, evidenceDigest: artifactDigest,
    scopedEvidence: { scope: organization, brain: brainId,
      ref: { evidenceId: 'artifact', revision: 1, digest: artifactDigest } },
    provenanceDigest: sha256(`provenance:${generation}`), use, spanStart: 0, spanEnd: 8,
    passageDigest: sha256(`passage:${generation}`), chunkId: uuid(), providerDocumentId: uuid(), chunkIndex: generation,
  };
}

function reasonGrant(issuer: TenantContext, reader: TenantContext,
  grantId = 'd1-company-brain-read'): Extract<Grant, { kind: 'direct' }> {
  return {
    version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0,
    policyVersion: 'fixture-policy', grantor: issuer.principal.subject, grantee: reader.principal.subject,
    granteeScope: reader.principal.scope, issuedAt: early, expiresAt: future, delegationAllowed: false,
    capability: { version: 1, capabilityId: 'd1-company-brain-read', action: 'read', purpose: 'reason',
      exportAllowed: false, resource: { scope: organization, kind: 'brain', resourceId: brainId } },
  };
}

export async function brainProviderRegistryCases(t: TestContext, db: BrainProviderRegistryDb) {
  const deployment = { environmentId, policyDigest: fixturePolicyDigest };
  async function mutate<T>(context: TenantContext, role: 'v2_registry_route_writer' | 'v2_registry_credential_writer',
    work: (sql: Sql) => Promise<T>) {
    const head = await db.journal.head();
    return withConnection(db.mutation, client => transaction(client, async sql => {
      await sql.query(`SET LOCAL ROLE ${role}`);
      await bindTenantSettings(sql, context, accessControl, head, deployment);
      return work(sql);
    }));
  }
  const stage = (context: TenantContext, value: ReturnType<typeof route>, expected: number, receipt: ReturnType<typeof command>) =>
    mutate(context, 'v2_registry_route_writer', sql => sql.query('SELECT v2.stage_brain_route_generation($1,$2,$3) AS generation',
      [value, expected, receipt]));
  const register = (value: ReturnType<typeof registration>, receipt: ReturnType<typeof command>) =>
    mutate(db.owner, 'v2_registry_route_writer', sql => sql.query('SELECT v2.register_brain_source($1,$2) AS locator', [value, receipt]));
  const activate = (generation: number, expected: number, receipt: ReturnType<typeof command>) =>
    mutate(db.owner, 'v2_registry_route_writer', sql => sql.query('SELECT v2.activate_brain_route_generation($1,$2,$3) AS generation',
      [binding(generation), expected, receipt]));
  const revokeRoute = (generation: number, receipt: ReturnType<typeof command>) =>
    mutate(db.owner, 'v2_registry_route_writer', sql => sql.query("SELECT v2.revoke_brain_route_generation($1,'active',$2)",
      [binding(generation), receipt]));
  const inspect = (query: string, parameters: unknown[] = []) =>
    withConnection(db.admin, sql => sql.query(query, parameters));
  async function waitForLock(queryFragment: string) {
    for (let attempt = 0; attempt < 200; attempt++) {
      const waiting = await inspect(`SELECT 1 FROM pg_stat_activity
        WHERE wait_event_type='Lock' AND query LIKE '%' || $1 || '%'`, [queryFragment]);
      if (waiting.rowCount) return;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    assert.fail(`query did not block: ${queryFragment}`);
  }

  // Holds the route key R in another registry role's transaction and proves `probe` waits for it.
  async function holdRouteLock<T>(role: 'v2_registry_route_writer' | 'v2_registry_credential_writer',
    probe: () => Promise<T>, queryFragment: string) {
    const holder = await db.mutation.connect();
    try {
      await holder.query('BEGIN');
      await holder.query(`SET LOCAL ROLE ${role}`);
      await bindTenantSettings(holder, db.owner, accessControl, await db.journal.head(), deployment);
      await holder.query(`SELECT pg_advisory_xact_lock(hashtextextended(concat_ws('|',$1::text,$2::text,$3::text,$4::text),0))`,
        [environmentId, callerScopeId, companyScopeId, brainId]);
      const pending = probe();
      pending.catch(() => undefined);
      await waitForLock(queryFragment);
      await holder.query('COMMIT');
      return await pending;
    } finally {
      await holder.query('ROLLBACK').catch(() => undefined);
      holder.release();
    }
  }

  const registryGrant = reasonGrant(db.companyOwner, db.owner);
  await provision(db.admin, async sql => {
    await storeGrant(sql, registryGrant, db.companyOwner);
    await storeGrant(sql, reasonGrant(db.companyOwner, db.foreignActor, 'd1-foreign-company-brain-read'), db.companyOwner);
  });

  await t.test('D1 catalog hardens four owner-separated tables and exposes only narrow runtime functions', async () => {
    const tables = ['brain_route_generations', 'brain_source_registrations',
      'brain_principal_credentials', 'brain_provider_events'];
    const catalog = await inspect(`SELECT relname,relrowsecurity,relforcerowsecurity,pg_get_userbyid(relowner) AS owner
      FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='v2' AND relname=ANY($1) ORDER BY relname`, [tables]);
    assert.deepEqual(catalog.rows, [...tables].sort().map(relname =>
      ({ relname, relrowsecurity: true, relforcerowsecurity: true, owner: 'v2_owner' })));
    const roles = await inspect(`SELECT rolname,rolcanlogin,rolsuper,rolbypassrls FROM pg_roles
      WHERE rolname=ANY($1) ORDER BY rolname`,
    [['v2_owner','v2_registry_controller','v2_credential_provisioner','v2_registry_audit',
      'v2_registry_route_writer','v2_registry_credential_writer']]);
    assert.equal(roles.rowCount, 6);
    assert.ok(roles.rows.every(row => row.rolcanlogin === false && row.rolsuper === false && row.rolbypassrls === false));
    for (const table of tables) {
      for (const privilege of ['INSERT','UPDATE','DELETE']) {
        const held = await inspect('SELECT has_table_privilege($1,$2,$3) AS held', ['v2_app', `v2.${table}`, privilege]);
        assert.equal(held.rows[0]?.held, false, `v2_app ${privilege} v2.${table}`);
      }
    }
    const secretColumns = await inspect(`SELECT table_name,column_name FROM information_schema.columns
      WHERE table_schema='v2' AND table_name=ANY($1)
        AND column_name ~* '(jwt|password|passwd|signing_key|bearer|refresh_token)'`, [tables]);
    assert.deepEqual(secretColumns.rows, []);
    for (const broadRole of ['v2_app', 'v2_runtime_admin']) {
      for (const entry of ['v2.stage_brain_route_generation(jsonb,bigint,jsonb)',
        'v2.advance_brain_credential_epoch(jsonb,bigint,jsonb,jsonb)']) {
        assert.equal((await inspect('SELECT has_function_privilege($1,$2,$3) AS held',
          [broadRole, entry, 'EXECUTE'])).rows[0]?.held, false, `${broadRole} executes ${entry}`);
      }
    }
  });

  const dataset1 = '10000000-0000-4000-8000-000000000001';
  const route1 = route(1, dataset1);
  const staged1 = command('stage-1');
  await t.test('D1 stage/register is idempotent, rejects wrong actors, Personal Brain and secret-shaped metadata', async () => {
    assert.deepEqual(CapabilityManifestSchema.parse(route1.manifest), route1.manifest);
    assert.deepEqual((await stage(db.owner, route1, 0, staged1)).rows, [{ generation: '1' }]);
    assert.deepEqual((await stage(db.owner, route1, 0, staged1)).rows, [{ generation: '1' }]);
    await assert.rejects(stage(db.owner, route1, 0, { ...staged1, digest: sha256('changed') }),
      /brain_registry_command_conflict/);
    await assert.rejects(stage(db.wrongActor, route(2, '10000000-0000-4000-8000-000000000002'), 1, command('wrong-actor')),
      { code: '42501' });
    await assert.rejects(stage(db.owner, { ...route(2, '10000000-0000-4000-8000-000000000003'),
      brainScopeId: personalScopeId }, 1, command('personal-route')), { code: '42501' });
    await assert.rejects(stage(db.owner, { ...route(2, '10000000-0000-4000-8000-000000000004'),
      manifest: { version: 1, password: 'must-not-persist' } }, 1, command('secret-manifest')), { code: '42501' });
    const invalidManifestRoute = route(2, '10000000-0000-4000-8000-000000000005');
    invalidManifestRoute.manifest = { ...invalidManifestRoute.manifest, adapterVersion: '' };
    invalidManifestRoute.manifestDigest = canonicalDigest(invalidManifestRoute.manifest);
    await assert.rejects(stage(db.owner, invalidManifestRoute, 1, command('invalid-manifest')), { code: '23514' });
    await assert.rejects(stage(db.owner, route(3, '10000000-0000-4000-8000-000000000006'), 1, command('generation-skip')),
      { code: '40001', message: 'brain_registry_generation_conflict' });
    const staleAttestation = route(2, '10000000-0000-4000-8000-000000000007');
    const staleAt = new Date(Date.now() - 30 * 60_000).toISOString();
    staleAttestation.attestedAt = staleAt;
    staleAttestation.probeAttestation = { ...staleAttestation.probeAttestation, attestedAt: staleAt };
    await assert.rejects(stage(db.owner, staleAttestation, 1, command('stale-attestation')),
      { code: '23514', constraint: 'brain_route_attestation_window' });
    // Column CHECK on attestation_expires_at (0033:137) is auto-named brain_route_generations_check1.
    const longAttestation = route(2, '10000000-0000-4000-8000-000000000008');
    const longExpiry = new Date(Date.parse(longAttestation.attestedAt) + 61 * 60_000).toISOString();
    longAttestation.attestationExpiresAt = longExpiry;
    longAttestation.probeAttestation = { ...longAttestation.probeAttestation, expiresAt: longExpiry };
    await assert.rejects(stage(db.owner, longAttestation, 1, command('long-attestation')),
      { code: '23514', constraint: 'brain_route_generations_check1' });
    const registered = registration(1, dataset1);
    const registerReceipt = command('register-1');
    assert.deepEqual((await register(registered, registerReceipt)).rows,
      [{ locator: registered.locatorDigest }]);
    assert.deepEqual((await register(registered, registerReceipt)).rows, [{ locator: registered.locatorDigest }]);
    await assert.rejects(register({ ...registered, spanEnd: registered.spanEnd + 1 }, registerReceipt),
      /brain_registry_command_conflict/);
    await assert.rejects(db.broker.run(db.owner, accessControl, sql =>
      sql.query('SELECT v2.stage_brain_route_generation($1,1,$2)', [route(2, uuid()), command('app-stage')])),
    { code: '42501' });
  });

  await t.test('D1 ACL heads can narrow in place and stale registration pins fail closed', async () => {
    // ACL revisions are monotonic (0002 trigger), so each narrowed head lives in one transaction that rolls back.
    // 'coherent' republishes the same grantees at revision 2 and moves the document's source pin, so the
    // registration's own pin (revision 1) is the only stale value.
    const head = await db.journal.head();
    for (const narrowing of ['source-only', 'coherent'] as const) {
      await assert.rejects(withConnection(db.admin, client => transaction(client, async sql => {
        const narrowed = await sql.query(`UPDATE v2.sources SET acl_revision=2,
          body=jsonb_set(body,'{aclRevision}','2'::jsonb) WHERE (scope_id,brain_id,source_id)=($1,$2,'source')`,
        [companyScopeId, brainId]);
        assert.equal(narrowed.rowCount, 1, 'ACL head narrows in place despite the pinned registration');
        if (narrowing === 'coherent') {
          const document = await sql.query(`UPDATE v2.documents SET source_acl_revision=2,
            body=jsonb_set(body,'{source,aclRevision}','2'::jsonb) WHERE (scope_id,brain_id,document_id)=($1,$2,'document')`,
          [companyScopeId, brainId]);
          assert.equal(document.rowCount, 1);
          const grantees = await sql.query(`INSERT INTO v2.source_acl
              (scope_id,brain_id,source_id,grantee_scope,principal_id,actor_id,acl_revision,export_allowed)
            SELECT scope_id,brain_id,source_id,grantee_scope,principal_id,actor_id,2,export_allowed FROM v2.source_acl
            WHERE (scope_id,brain_id,source_id,acl_revision)=($1,$2,'source',1)`, [companyScopeId, brainId]);
          assert.ok(grantees.rowCount! > 0);
        }
        await sql.query('SET LOCAL ROLE v2_registry_route_writer');
        await bindTenantSettings(sql, db.owner, accessControl, head, deployment);
        await assert.rejects(sql.query('SELECT v2.activate_brain_route_generation($1,$2,$3) AS generation',
          [binding(1), 0, command(`activate-stale-source-acl-${narrowing}`)]), /brain_registry_activation_conflict/);
        throw new Error('d1_narrowed_acl_rolled_back');
      })), /d1_narrowed_acl_rolled_back/);
    }
    const restored = await inspect(`SELECT acl_revision FROM v2.sources
      WHERE (scope_id,brain_id,source_id)=($1,$2,'source')`, [companyScopeId, brainId]);
    assert.deepEqual(restored.rows, [{ acl_revision: '1' }]);
  });

  await t.test('D1 full-scope FK mutant and one-active-generation mutant have behavioral red oracles', async () => {
    const registered = registration(1, dataset1);
    await assert.rejects(withConnection(db.admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_registry_controller');
      await sql.query(`INSERT INTO v2.brain_source_registrations
        (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,dataset_id,locator_digest,
          source_id,source_revision,source_acl_revision,document_id,document_revision,document_digest,
          evidence_id,evidence_revision,evidence_digest,scoped_evidence,provenance_digest,use,span_start,span_end,
          passage_digest,chunk_id,provider_document_id,chunk_index)
        VALUES ($1,$2,$3,$4,1,$5,$6,'source','rev-1',1,'document',1,$7,'artifact',1,$7,$8,$9,
          'factual_evidence',0,8,$10,$11,$12,99)`,
      [environmentId, productBScopeId, companyScopeId, brainId, dataset1, sha256('foreign-locator'), artifactDigest,
        registered.scopedEvidence, sha256('foreign-provenance'), sha256('foreign-passage'), uuid(), uuid()]);
    })), { code: '23503', constraint: 'brain_source_registration_route_fk' });
    await assert.rejects(withConnection(db.admin, client => transaction(client, async sql => {
      await sql.query('ALTER TABLE v2.brain_source_registrations DROP CONSTRAINT brain_source_registration_route_fk');
      await sql.query('SET LOCAL ROLE v2_registry_controller');
      const admitted = await sql.query(`INSERT INTO v2.brain_source_registrations
        (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,dataset_id,locator_digest,
          source_id,source_revision,source_acl_revision,document_id,document_revision,document_digest,
          evidence_id,evidence_revision,evidence_digest,scoped_evidence,provenance_digest,use,span_start,span_end,
          passage_digest,chunk_id,provider_document_id,chunk_index)
        VALUES ($1,$2,$3,$4,1,$5,$6,'source','rev-1',1,'document',1,$7,'artifact',1,$7,$8,$9,
          'factual_evidence',0,8,$10,$11,$12,100) RETURNING locator_digest`,
      [environmentId, productBScopeId, companyScopeId, brainId, dataset1, sha256('valid-mutant-locator'), artifactDigest,
        registered.scopedEvidence, sha256('valid-mutant-provenance'), sha256('valid-mutant-passage'), uuid(), uuid()]);
      assert.equal(admitted.rowCount, 1);
      throw new Error('valid_fk_mutant_admitted_foreign_registration');
    })), /valid_fk_mutant_admitted_foreign_registration/);

    await activate(1, 0, command('activate-1'));
    const dataset2 = '10000000-0000-4000-8000-000000000002';
    await stage(db.owner, route(2, dataset2), 1, command('stage-2'));
    await register(registration(2, dataset2, 'citation_only'), command('register-2'));
    await assert.rejects(withConnection(db.admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_registry_controller');
      await sql.query(`UPDATE v2.brain_route_generations SET status='active',activated_at=clock_timestamp()
        WHERE environment_id=$1 AND caller_scope_id=$2 AND brain_scope_id=$3 AND brain_id=$4 AND generation=2`,
      [environmentId, callerScopeId, companyScopeId, brainId]);
    })), { code: '23505', constraint: 'one_active_brain_route_generation' });
    await assert.rejects(withConnection(db.admin, client => transaction(client, async sql => {
      await sql.query('DROP INDEX v2.one_active_brain_route_generation');
      await sql.query('SET LOCAL ROLE v2_registry_controller');
      const admitted = await sql.query(`UPDATE v2.brain_route_generations SET status='active',activated_at=clock_timestamp()
        WHERE environment_id=$1 AND caller_scope_id=$2 AND brain_scope_id=$3 AND brain_id=$4 AND generation=2
        RETURNING generation`, [environmentId, callerScopeId, companyScopeId, brainId]);
      assert.equal(admitted.rowCount, 1);
      throw new Error('valid_unique_mutant_admitted_second_active_route');
    })), /valid_unique_mutant_admitted_second_active_route/);
  });

  await t.test('D1 Company read is scoped A to B to A; Personal and foreign route data stay hidden', async () => {
    const readRoutes = (context: TenantContext) => db.broker.run(context, reasonRead, sql =>
      sql.query('SELECT brain_scope_id,generation,status FROM v2.brain_route_generations ORDER BY generation'));
    assert.deepEqual((await readRoutes(db.owner)).rows, [{ brain_scope_id: companyScopeId, generation: '1', status: 'active' }]);
    assert.deepEqual((await readRoutes(db.personalOwner)).rows, []);
    assert.deepEqual((await readRoutes(db.owner)).rows, [{ brain_scope_id: companyScopeId, generation: '1', status: 'active' }]);
    const registrations = await db.broker.run(db.owner, reasonRead, sql => sql.query(
      'SELECT locator_digest,scoped_evidence,provenance_digest,use FROM v2.brain_source_registrations ORDER BY generation'));
    assert.equal(registrations.rowCount, 1);
    for (const row of registrations.rows) RegisteredSourceSchema.parse({
      locatorDigest: row.locator_digest, evidence: row.scoped_evidence,
      provenanceDigest: row.provenance_digest, use: row.use,
    });
    assert.ok((await db.broker.run(db.owner, reasonRead,
      sql => sql.query('SELECT event_type FROM v2.brain_provider_events'))).rowCount! >= 3);
    await withConnection(db.app, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_app');
      const head = await db.journal.head();
      const pids: unknown[] = [];
      for (const [context, expected] of [[db.owner, 1], [db.foreignActor, 0], [db.owner, 1]] as const) {
        await bindTenantSettings(sql, context, reasonRead, head, deployment);
        const result = await sql.query(`SELECT pg_backend_pid() AS pid,
          (SELECT count(*)::int FROM v2.brain_route_generations) AS count`);
        pids.push(result.rows[0]?.pid);
        assert.equal(result.rows[0]?.count, expected);
      }
      assert.equal(new Set(pids).size, 1, 'A to B to A must reuse one backend');
    }));
  });

  await t.test('D1 credential epoch is monotonic, principal-scoped and does not persist native secrets', async () => {
    const credential = (epoch: number, suffix: string, effectiveAt = early) => ({
      principalId: db.owner.principal.subject.principalId, actorId: db.owner.principal.subject.actorId,
      grantId: registryGrant.grantId, grantRevision: registryGrant.revision, grantEpoch: registryGrant.revokeEpoch,
      credentialEpoch: epoch, cogneeUserId: `20000000-0000-4000-8000-${suffix.padStart(12, '0')}`,
      credentialRef: `credref:gogo-${epoch}`, effectiveAt,
    });
    const advance = (expected: number, value: ReturnType<typeof credential>, receipt: ReturnType<typeof command>) =>
      mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query('SELECT v2.advance_brain_credential_epoch($1,$2,$3,$4) AS epoch',
        [binding(1), expected, value, receipt]));
    const revoke = (expected: number, receipt: ReturnType<typeof command>) =>
      mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query('SELECT v2.revoke_brain_principal_credential($1,$2,$3) AS epoch',
        [{ ...binding(1), principalId: db.owner.principal.subject.principalId }, expected, receipt]));
    const ack = (pending: number, receipt: ReturnType<typeof command>) =>
      mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(
        'SELECT v2.ack_brain_principal_credential_revocation($1,$2,$3) AS epoch',
        [{ ...binding(1), principalId: db.owner.principal.subject.principalId }, pending, receipt]));
    const futureEffective = new Date(Date.now() + 5 * 60_000).toISOString();
    assert.deepEqual((await advance(-1, credential(0, '1', futureEffective), command('credential-0'))).rows, [{ epoch: '0' }]);
    await assert.rejects(advance(-1, credential(0, '2'), command('credential-stale')), /brain_credential_epoch_conflict/);
    assert.equal((await db.broker.run(db.owner, reasonRead,
      sql => sql.query('SELECT credential_epoch FROM v2.brain_principal_credentials'))).rowCount, 0);
    await withConnection(db.admin, sql => sql.query(`UPDATE v2.brain_principal_credentials
      SET effective_at=statement_timestamp()-interval '1 second' WHERE credential_epoch=0`));
    assert.deepEqual((await db.broker.run(db.owner, reasonRead,
      sql => sql.query('SELECT credential_epoch,status FROM v2.brain_principal_credentials'))).rows,
    [{ credential_epoch: '0', status: 'active' }]);
    await assert.rejects(db.broker.run(db.owner, reasonRead,
      sql => sql.query('SELECT credential_ref FROM v2.brain_principal_credentials')), { code: '42501' });
    assert.deepEqual((await revoke(0, command('credential-revoke-0', { reason: 'grant_revoked' }))).rows, [{ epoch: '1' }]);
    await assert.rejects(advance(1, credential(2, '2'), command('credential-before-ack')),
      /brain_credential_epoch_conflict/);
    assert.deepEqual((await ack(0, command('credential-ack-0'))).rows, [{ epoch: '0' }]);
    assert.deepEqual((await advance(1, credential(2, '2'), command('credential-2'))).rows, [{ epoch: '2' }]);
    const visible = await db.broker.run(db.owner, reasonRead, sql => sql.query(
      'SELECT principal_id,credential_epoch,status FROM v2.brain_principal_credentials'));
    assert.deepEqual(visible.rows, [{ principal_id: db.owner.principal.subject.principalId,
      credential_epoch: '2', status: 'active' }]);
    const decisionId = sha256('d1-ticket-policy-decision');
    await inspect(`INSERT INTO v2.policy_decisions
      (decision_id,scope_id,actor_id,principal_id,role,session_id,channel,environment_id,operation,outcome,code,
        policy_digest,request_digest,target_digest,deny_watermark,correlation_id,binding_kind)
      VALUES ($1,$2,$3,$4,'owner','d1-ticket-session','worker',$5,'brain.retrieve','allow','allowed',$6,$7,$8,0,
        'd1-ticket-correlation','read') ON CONFLICT DO NOTHING`,
    [decisionId, callerScopeId, db.owner.principal.subject.actorId, db.owner.principal.subject.principalId,
      environmentId, fixturePolicyDigest, sha256('d1-ticket-request'), sha256('d1-ticket-target')]);
    const ticket = { ...binding(1), credentialEpoch: 2, principalId: db.owner.principal.subject.principalId,
      actorId: db.owner.principal.subject.actorId, grantId: registryGrant.grantId,
      grantRevision: registryGrant.revision, grantEpoch: registryGrant.revokeEpoch, policyDecisionId: decisionId,
      turnGoalId: 'd1-ticket-goal', turnWorkflowId: 'd1-ticket-workflow', turnRunId: 'd1-ticket-run',
      turnActivityId: 'd1-ticket-activity', turnAttempt: 1, turnParticipantId: 'd1-ticket-participant',
      ticketDigest: sha256('d1-ticket'), issuerWorkloadId: 'd1-ticket-workload',
      expiresAt: new Date(Date.now() + 10 * 60_000).toISOString() };
    assert.deepEqual((await mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(
      'SELECT v2.issue_brain_ticket($1,$2) AS ticket', [ticket, command('ticket-issue')]))).rows,
    [{ ticket: ticket.ticketDigest }]);
    const consumed = { ...ticket, consumedAt: new Date().toISOString() };
    const consumeReceipt = command('ticket-consume');
    await assert.rejects(mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(
      'SELECT v2.consume_brain_ticket($1,$2)', [consumed, consumeReceipt])), { code: '40001' });
    await db.broker.run(db.owner, accessControl, sql => sql.query(`INSERT INTO v2.brain_turn_records
      (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id,delivery_attempt_id,outcome,body)
      VALUES ($1,$2,$3,$4,$5,$6,$7,'d1-ticket-delivery','none','{"kind":"none"}')`,
    [callerScopeId,ticket.turnGoalId,ticket.turnWorkflowId,ticket.turnRunId,ticket.turnActivityId,
      ticket.turnAttempt,ticket.turnParticipantId]));
    assert.deepEqual((await mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(
      'SELECT v2.consume_brain_ticket($1,$2) AS ticket', [consumed, consumeReceipt]))).rows,
    [{ ticket: ticket.ticketDigest }]);
    assert.deepEqual((await revoke(2, command('credential-revoke-2', { reason: 'generation_rotation' }))).rows, [{ epoch: '3' }]);
    assert.deepEqual((await ack(2, command('credential-ack-2'))).rows, [{ epoch: '2' }]);
    await assert.rejects(advance(3, { ...credential(4, '4'), credentialRef: 'credref:jwt-secret' },
      command('credential-secret')), { code: '23514' });
    assert.deepEqual((await advance(3, credential(4, '4'), command('credential-4'))).rows, [{ epoch: '4' }]);
    assert.deepEqual((await revoke(4, command('credential-revoke-4', { reason: 'generation_rotation' }))).rows, [{ epoch: '5' }]);
    assert.deepEqual((await ack(4, command('credential-ack-4'))).rows, [{ epoch: '4' }]);
  });

  await t.test('D1 publish and staged revoke race on one state; the serialized loser reports the state conflict', async () => {
    await assert.rejects(holdRouteLock('v2_registry_credential_writer',
      () => activate(2, 99, command('activate-lock-probe')), 'activate_brain_route_generation'),
    { code: '40001', message: 'brain_registry_activation_conflict' });
    const publisher = await db.mutation.connect();
    try {
      await publisher.query('BEGIN');
      await publisher.query('SET LOCAL ROLE v2_registry_route_writer');
      await bindTenantSettings(publisher, db.owner, accessControl, await db.journal.head(), deployment);
      await publisher.query(`SELECT pg_advisory_xact_lock(hashtextextended(concat_ws('|',$1::text,$2::text,$3::text,$4::text),0))`,
        [environmentId, callerScopeId, companyScopeId, brainId]);
      const losing = mutate(db.owner, 'v2_registry_route_writer', sql => sql.query(
        "SELECT v2.revoke_brain_route_generation($1,'staged',$2)",
        [binding(2), command('revoke-staged-2', { reason: 'operator_revoke' })]));
      await waitForLock('revoke_brain_route_generation');
      assert.deepEqual((await publisher.query('SELECT v2.activate_brain_route_generation($1,1,$2) AS generation',
        [binding(2), command('activate-2')])).rows, [{ generation: '2' }]);
      await publisher.query('COMMIT');
      await assert.rejects(losing, { code: '40001' });
    } finally {
      await publisher.query('ROLLBACK').catch(() => undefined);
      publisher.release();
    }
    const active = await inspect(`SELECT generation FROM v2.brain_route_generations
      WHERE environment_id=$1 AND caller_scope_id=$2 AND brain_scope_id=$3 AND brain_id=$4 AND status='active'`,
    [environmentId, callerScopeId, companyScopeId, brainId]);
    assert.deepEqual(active.rows, [{ generation: '2' }]);
    const activationEvents = await inspect(`SELECT count(*)::integer AS count FROM v2.brain_provider_events
      WHERE event_type='route_activated' AND generation=2`);
    assert.deepEqual(activationEvents.rows, [{ count: 1 }]);
    const citation = await db.broker.run(db.owner, reasonRead, sql => sql.query(
      'SELECT locator_digest,scoped_evidence,provenance_digest,use FROM v2.brain_source_registrations WHERE generation=2'));
    assert.equal(citation.rowCount, 1);
    RegisteredSourceSchema.parse({ locatorDigest: citation.rows[0]?.locator_digest,
      evidence: citation.rows[0]?.scoped_evidence, provenanceDigest: citation.rows[0]?.provenance_digest,
      use: citation.rows[0]?.use });
  });

  await t.test('D1 route and credential writers share the route lock across two transactions', async () => {
    const credential = {
      principalId: db.owner.principal.subject.principalId, actorId: db.owner.principal.subject.actorId,
      credentialEpoch: 0, grantId: registryGrant.grantId, grantRevision: registryGrant.revision,
      grantEpoch: registryGrant.revokeEpoch, cogneeUserId: '20000000-0000-4000-8000-000000000200',
      credentialRef: 'credref:gogo-route-2', effectiveAt: early,
    };
    await assert.rejects(holdRouteLock('v2_registry_route_writer', () => mutate(db.owner, 'v2_registry_credential_writer',
      sql => sql.query('SELECT v2.advance_brain_credential_epoch($1,$2,$3,$4)',
        [binding(2), 7, credential, command('credential-lock-probe')])), 'advance_brain_credential_epoch'),
    { code: '40001', message: 'brain_credential_epoch_conflict' });
    const provisioner = await db.mutation.connect();
    try {
      await provisioner.query('BEGIN');
      await provisioner.query('SET LOCAL ROLE v2_registry_credential_writer');
      await bindTenantSettings(provisioner, db.owner, accessControl, await db.journal.head(), deployment);
      await provisioner.query(`SELECT pg_advisory_xact_lock(hashtextextended(concat_ws('|',$1::text,$2::text,$3::text,$4::text),0))`,
        [environmentId, callerScopeId, companyScopeId, brainId]);
      const revoking = revokeRoute(2, command('revoke-active-2', { reason: 'operator_revoke' }));
      await waitForLock('revoke_brain_route_generation');
      assert.deepEqual((await provisioner.query('SELECT v2.advance_brain_credential_epoch($1,-1,$2,$3) AS epoch',
        [binding(2), credential, command('credential-route-2')])).rows, [{ epoch: '0' }]);
      await provisioner.query('COMMIT');
      await revoking;
    } finally {
      await provisioner.query('ROLLBACK').catch(() => undefined);
      provisioner.release();
    }
    assert.deepEqual((await inspect(`SELECT r.status,c.status AS credential_status
      FROM v2.brain_route_generations r JOIN v2.brain_principal_credentials c USING
        (environment_id,caller_scope_id,brain_scope_id,brain_id,generation)
      WHERE r.generation=2 AND c.credential_epoch=0`)).rows,
    [{ status: 'revoked', credential_status: 'revocation_pending' }]);
    await mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(
      'SELECT v2.ack_brain_principal_credential_revocation($1,0,$2)',
      [{ ...binding(2), principalId: db.owner.principal.subject.principalId }, command('credential-route-2-ack')]));
  });

  await t.test('D1 event failure after route mutation rolls both tables back', async () => {
    const failed = command('event-failure');
    await inspect(`CREATE FUNCTION v2.d1_fail_registry_event() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN RAISE EXCEPTION 'd1_event_failure'; END $$`);
    await inspect(`CREATE TRIGGER d1_fail_registry_event BEFORE INSERT ON v2.brain_provider_events
      FOR EACH ROW WHEN (NEW.idempotency_key='d1-event-failure') EXECUTE FUNCTION v2.d1_fail_registry_event()`);
    try {
      await assert.rejects(stage(db.owner, route(3, '10000000-0000-4000-8000-000000000003'), 2, failed),
        /d1_event_failure/);
    } finally {
      await inspect('DROP TRIGGER d1_fail_registry_event ON v2.brain_provider_events');
      await inspect('DROP FUNCTION v2.d1_fail_registry_event()');
    }
    const rows = await inspect(`SELECT
      count(*) FILTER (WHERE generation=3)::integer AS routes,
      (SELECT count(*)::integer FROM v2.brain_provider_events WHERE idempotency_key=$5) AS events
      FROM v2.brain_route_generations WHERE environment_id=$1 AND caller_scope_id=$2
        AND brain_scope_id=$3 AND brain_id=$4`,
    [environmentId, callerScopeId, companyScopeId, brainId, failed.commandId]);
    assert.deepEqual(rows.rows, [{ routes: 0, events: 0 }]);
    await assert.rejects(stage(db.owner, { ...route(3, dataset1), providerInstance: 'cognee-alias' }, 2,
      command('dataset-alias')), { code: '23505', constraint: 'brain_route_dataset_owner' });
  });
}
