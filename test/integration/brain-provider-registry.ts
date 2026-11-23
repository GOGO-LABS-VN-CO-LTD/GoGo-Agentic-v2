import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { bindTenantSettings, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, DenialAuthority, Sql } from '../../src/persistence/postgres.ts';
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
  return {
    environmentId, callerScopeId, brainScopeId: companyScopeId, brainId, generation,
    providerInstance: 'cognee-fixture', endpointId: 'cognee-internal', datasetId,
    manifest: { version: 1, provider: 'cognee', generation } as Record<string, unknown>,
    manifestDigest: sha256(`manifest:${generation}`),
    servedOpenApiSha256: sha256('openapi'), searchModes: ['CHUNKS'], maxResults: 32, expectedSourceCount: 1,
    attestedAt: early, attestationExpiresAt: future,
  };
}

function binding(generation: number, brainScopeId = companyScopeId) {
  return { environmentId, callerScopeId, brainScopeId, brainId, generation };
}

function registration(generation: number, datasetId: string) {
  return {
    ...binding(generation), datasetId, locatorDigest: sha256(`locator:${generation}`),
    sourceId: 'source', sourceRevision: 'rev-1', sourceAclRevision: 1,
    documentId: 'document', documentRevision: 1, documentDigest: artifactDigest,
    evidenceId: 'artifact', evidenceRevision: 1, evidenceDigest: artifactDigest,
    scopedEvidence: { scope: organization, brain: brainId,
      ref: { evidenceId: 'artifact', revision: 1, digest: artifactDigest } },
    provenanceDigest: sha256(`provenance:${generation}`), use: 'factual_evidence', spanStart: 0, spanEnd: 8,
    passageDigest: sha256(`passage:${generation}`), chunkId: uuid(), providerDocumentId: uuid(), chunkIndex: generation,
  };
}

function reasonGrant(issuer: TenantContext, reader: TenantContext): Extract<Grant, { kind: 'direct' }> {
  return {
    version: 1, kind: 'direct', grantId: 'd1-company-brain-read', revision: 1, revokeEpoch: 0,
    policyVersion: 'fixture-policy', grantor: issuer.principal.subject, grantee: reader.principal.subject,
    granteeScope: reader.principal.scope, issuedAt: early, expiresAt: future, delegationAllowed: false,
    capability: { version: 1, capabilityId: 'd1-company-brain-read', action: 'read', purpose: 'reason',
      exportAllowed: false, resource: { scope: organization, kind: 'brain', resourceId: brainId } },
  };
}

export async function brainProviderRegistryCases(t: TestContext, db: BrainProviderRegistryDb) {
  const deployment = { environmentId, policyDigest: fixturePolicyDigest };
  async function mutate<T>(context: TenantContext, work: (sql: Sql) => Promise<T>) {
    const head = await db.journal.head();
    return withConnection(db.mutation, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_runtime_admin');
      await bindTenantSettings(sql, context, accessControl, head, deployment);
      return work(sql);
    }));
  }
  const stage = (context: TenantContext, value: ReturnType<typeof route>, expected: number, receipt: ReturnType<typeof command>) =>
    mutate(context, sql => sql.query('SELECT v2.stage_brain_route_generation($1,$2,$3) AS generation',
      [value, expected, receipt]));
  const register = (value: ReturnType<typeof registration>, receipt: ReturnType<typeof command>) =>
    mutate(db.owner, sql => sql.query('SELECT v2.register_brain_source($1,$2) AS locator', [value, receipt]));
  const activate = (generation: number, expected: number, receipt: ReturnType<typeof command>) =>
    mutate(db.owner, sql => sql.query('SELECT v2.activate_brain_route_generation($1,$2,$3) AS generation',
      [binding(generation), expected, receipt]));
  const revokeRoute = (generation: number, receipt: ReturnType<typeof command>) =>
    mutate(db.owner, sql => sql.query("SELECT v2.revoke_brain_route_generation($1,'active',$2)",
      [binding(generation), receipt]));
  const inspect = (query: string, parameters: unknown[] = []) =>
    withConnection(db.admin, sql => sql.query(query, parameters));

  await provision(db.admin, sql => storeGrant(sql, reasonGrant(db.companyOwner, db.owner), db.companyOwner));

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
    [['v2_owner','v2_registry_controller','v2_credential_provisioner','v2_registry_audit']]);
    assert.equal(roles.rowCount, 4);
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
  });

  const dataset1 = '10000000-0000-4000-8000-000000000001';
  const route1 = route(1, dataset1);
  const staged1 = command('stage-1');
  await t.test('D1 stage/register is idempotent, rejects wrong actors, Personal Brain and secret-shaped metadata', async () => {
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
    const registered = registration(1, dataset1);
    assert.deepEqual((await register(registered, command('register-1'))).rows,
      [{ locator: registered.locatorDigest }]);
    await assert.rejects(db.broker.run(db.owner, accessControl, sql =>
      sql.query('SELECT v2.stage_brain_route_generation($1,1,$2)', [route(2, uuid()), command('app-stage')])),
    { code: '42501' });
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

    await activate(1, 0, command('activate-1'));
    const dataset2 = '10000000-0000-4000-8000-000000000002';
    await stage(db.owner, route(2, dataset2), 1, command('stage-2'));
    await register(registration(2, dataset2), command('register-2'));
    await assert.rejects(withConnection(db.admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_registry_controller');
      await sql.query(`UPDATE v2.brain_route_generations SET status='active',activated_at=clock_timestamp()
        WHERE environment_id=$1 AND caller_scope_id=$2 AND brain_scope_id=$3 AND brain_id=$4 AND generation=2`,
      [environmentId, callerScopeId, companyScopeId, brainId]);
    })), { code: '23505', constraint: 'one_active_brain_route_generation' });
  });

  await t.test('D1 Company read is scoped A to B to A; Personal and foreign route data stay hidden', async () => {
    const readRoutes = (context: TenantContext) => db.broker.run(context, reasonRead, sql =>
      sql.query('SELECT brain_scope_id,generation,status FROM v2.brain_route_generations ORDER BY generation'));
    assert.deepEqual((await readRoutes(db.owner)).rows, [{ brain_scope_id: companyScopeId, generation: '1', status: 'active' }]);
    assert.deepEqual((await readRoutes(db.personalOwner)).rows, []);
    assert.deepEqual((await readRoutes(db.owner)).rows, [{ brain_scope_id: companyScopeId, generation: '1', status: 'active' }]);
    assert.equal((await db.broker.run(db.owner, reasonRead,
      sql => sql.query('SELECT * FROM v2.brain_source_registrations'))).rowCount, 1);
    assert.ok((await db.broker.run(db.owner, reasonRead,
      sql => sql.query('SELECT event_type FROM v2.brain_provider_events'))).rowCount! >= 3);
  });

  await t.test('D1 credential epoch is monotonic, principal-scoped and does not persist native secrets', async () => {
    const credential = (epoch: number, suffix: string) => ({
      principalId: db.owner.principal.subject.principalId, actorId: db.owner.principal.subject.actorId,
      credentialEpoch: epoch, cogneeUserId: `20000000-0000-4000-8000-${suffix.padStart(12, '0')}`,
      credentialRef: `credref:gogo-${epoch}`, effectiveAt: early,
    });
    const advance = (expected: number, value: ReturnType<typeof credential>, receipt: ReturnType<typeof command>) =>
      mutate(db.owner, sql => sql.query('SELECT v2.advance_brain_credential_epoch($1,$2,$3,$4) AS epoch',
        [binding(1), expected, value, receipt]));
    const revoke = (expected: number, receipt: ReturnType<typeof command>) =>
      mutate(db.owner, sql => sql.query('SELECT v2.revoke_brain_principal_credential($1,$2,$3) AS epoch',
        [{ ...binding(1), principalId: db.owner.principal.subject.principalId }, expected, receipt]));
    assert.deepEqual((await advance(-1, credential(0, '1'), command('credential-0'))).rows, [{ epoch: '0' }]);
    await assert.rejects(advance(-1, credential(0, '2'), command('credential-stale')), /brain_credential_epoch_conflict/);
    assert.deepEqual((await revoke(0, command('credential-revoke-0', { reason: 'grant_revoked' }))).rows, [{ epoch: '1' }]);
    assert.deepEqual((await advance(1, credential(2, '2'), command('credential-2'))).rows, [{ epoch: '2' }]);
    const visible = await db.broker.run(db.owner, reasonRead, sql => sql.query(
      'SELECT principal_id,credential_epoch,status,credential_ref FROM v2.brain_principal_credentials'));
    assert.deepEqual(visible.rows, [{ principal_id: db.owner.principal.subject.principalId,
      credential_epoch: '2', status: 'active', credential_ref: 'credref:gogo-2' }]);
    await assert.rejects(mutate(db.owner, sql => sql.query(
      'SELECT v2.advance_brain_credential_epoch($1,2,$2,$3)', [binding(1),
        { ...credential(3, '3'), credentialRef: 'credref:jwt-secret' }, command('credential-secret')])), { code: '23514' });
    await revoke(2, command('credential-revoke-2', { reason: 'generation_rotation' }));
  });

  await t.test('D1 concurrent publish/revoke has one winner and conflict rollback leaves one event', async () => {
    const activateCommands = [command('activate-2-a'), command('activate-2-b')];
    const activated = await Promise.allSettled(activateCommands.map(receipt => activate(2, 1, receipt)));
    assert.equal(activated.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(activated.filter(result => result.status === 'rejected').length, 1);
    const active = await inspect(`SELECT generation FROM v2.brain_route_generations
      WHERE environment_id=$1 AND caller_scope_id=$2 AND brain_scope_id=$3 AND brain_id=$4 AND status='active'`,
    [environmentId, callerScopeId, companyScopeId, brainId]);
    assert.deepEqual(active.rows, [{ generation: '2' }]);
    const activationEvents = await inspect(`SELECT count(*)::integer AS count FROM v2.brain_provider_events
      WHERE event_type='route_activated' AND generation=2`);
    assert.deepEqual(activationEvents.rows, [{ count: 1 }]);

    const revokeCommands = [command('revoke-2-a', { reason: 'operator_revoke' }),
      command('revoke-2-b', { reason: 'operator_revoke' })];
    const revoked = await Promise.allSettled(revokeCommands.map(receipt => revokeRoute(2, receipt)));
    assert.equal(revoked.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(revoked.filter(result => result.status === 'rejected').length, 1);
    const revokeEvents = await inspect(`SELECT count(*)::integer AS count FROM v2.brain_provider_events
      WHERE event_type='route_revoked' AND generation=2`);
    assert.deepEqual(revokeEvents.rows, [{ count: 1 }]);
  });

  await t.test('D1 dataset ownership and failed mutation roll back route and event together', async () => {
    const failed = command('duplicate-dataset');
    await assert.rejects(stage(db.owner, route(3, dataset1), 2, failed),
      { code: '23505', constraint: 'brain_route_dataset_owner' });
    const rows = await inspect(`SELECT
      count(*) FILTER (WHERE generation=3)::integer AS routes,
      (SELECT count(*)::integer FROM v2.brain_provider_events WHERE idempotency_key=$5) AS events
      FROM v2.brain_route_generations WHERE environment_id=$1 AND caller_scope_id=$2
        AND brain_scope_id=$3 AND brain_id=$4`,
    [environmentId, callerScopeId, companyScopeId, brainId, failed.commandId]);
    assert.deepEqual(rows.rows, [{ routes: 0, events: 0 }]);
  });
}
