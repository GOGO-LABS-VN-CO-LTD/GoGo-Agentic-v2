import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { activateCognee } from '../../src/brain/adapters/cognee.ts';
import type { TestContext } from 'node:test';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { bindTenantSettings, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { Recovery } from '../../src/persistence/journal.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { PrincipalBroker, RegistryRecovery } from '../../src/persistence/policy.ts';
import { CapabilityManifestSchema } from '../../src/brain/port.ts';
import { RegisteredSourceSchema } from '../../src/brain/call.ts';
import { fixtureDeployment, fixturePolicyDigest, provision, storeGrant } from './pg-fixture.ts';
import { gogo, organization, personal, productB } from '../contracts/fixtures.ts';

export type BrainProviderRegistryDb = {
  admin: ConnectionPool;
  app: ConnectionPool;
  mutation: ConnectionPool;
  route: ConnectionPool;
  credential: ConnectionPool;
  broker: ConnectionBroker;
  // A-06: registry revokes go through Recovery.apply, so the suite owns its database, journal and recovery login.
  recovery: ConnectionPool;
  journal: DenialJournal;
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
const openApiBytes = JSON.stringify({
  info: { version: '1.0.0' }, security: [{ BearerAuth: [] }],
  components: { securitySchemes: { BearerAuth: { type: 'http', scheme: 'bearer' } } },
  paths: { '/api/v1/search': { post: { requestBody: { content: { 'application/json': { schema: { properties: {
    datasetIds: { type: 'array', items: { format: 'uuid' } }, searchType: { enum: ['CHUNKS'] },
    query: { type: 'string' }, topK: { type: 'integer' },
  } } } } } } } },
});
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
    servedOpenApiSha256: sha256(openApiBytes), searchModes: ['CHUNKS'], maxResults: 32, expectedSourceCount: 1,
    attestedAt, attestationExpiresAt,
    probeAttestation: { version: 1, endpointId: 'cognee-internal', datasetId, generation,
      servedOpenApiSha256: sha256(openApiBytes), anonymousDenied: true, foreignDenied: true, authorizedSucceeded: true,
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
    return withConnection(role === 'v2_registry_route_writer' ? db.route : db.credential, client => transaction(client, async sql => {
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
  const activate = async (generation: number, expected: number, receipt: ReturnType<typeof command>) => {
    const observed = await publishReceipt(t, generation, receipt);
    return mutate(db.owner, 'v2_registry_route_writer', sql => sql.query('SELECT v2.activate_brain_route_generation($1,$2,$3) AS generation',
      [binding(generation), expected, observed]));
  };
  // A-06: the 0033 revoke entry points are no longer executable by runtime logins; revokes are journaled.
  const registry = new RegistryRecovery(new PrincipalBroker(db.app, db.journal, fixtureDeployment,
    () => Promise.reject(new Error('fixture context already verified'))), new Recovery(db.recovery, db.journal), db.route, db.credential);
  const revocation = (receipt: ReturnType<typeof command> & { reason?: unknown }) => ({
    scope: db.owner.principal.scope, environmentId, callerScopeId, brainScopeId: companyScopeId, brainId,
    idempotencyKey: receipt.commandId, eventId: receipt.eventId, correlationId: receipt.correlationId,
    reason: typeof receipt.reason === 'string' ? receipt.reason : 'operator_revoke' });
  const revokeRouteDirect = () => mutate(db.owner, 'v2_registry_route_writer', sql =>
    sql.query("SELECT v2.revoke_brain_route_generation($1,'active',$2)", [binding(1), command('direct-revoke')]));
  const revokeRoute = (generation: number, receipt: ReturnType<typeof command>,
    expectedStatus: 'staged' | 'active' = 'active') =>
    registry.revokeRoute(db.owner, { ...revocation(receipt), generation, expectedStatus });
  const inspect = (query: string, parameters: unknown[] = []) =>
    withConnection(db.admin, sql => sql.query(query, parameters));
  // Roll back successful writes too, so each counterfactual starts from the same live fixture.
  async function isolated(work: (sql: Sql) => Promise<void>) {
    await withConnection(db.admin, async sql => {
      await sql.query('BEGIN');
      try { await work(sql); } finally { await sql.query('ROLLBACK'); }
    });
  }
  async function asRole(sql: Sql, role: 'v2_app' | 'v2_credential_provisioner' | 'v2_registry_controller'
    | 'v2_registry_route_writer' | 'v2_registry_credential_writer', context = db.owner) {
    await sql.query(`SET LOCAL ROLE ${role}`);
    await bindTenantSettings(sql, context, role === 'v2_app' ? reasonRead : accessControl,
      await db.journal.head(), deployment);
  }
  async function rejected(sql: Sql, work: () => Promise<unknown>, code: string, message: string) {
    await sql.query('SAVEPOINT denied_operation');
    await assert.rejects(work, { code, message });
    await sql.query('ROLLBACK TO SAVEPOINT denied_operation');
    await sql.query('RELEASE SAVEPOINT denied_operation');
  }
  async function publishReceipt(child: TestContext, generation: number, receipt: ReturnType<typeof command>) {
    const row = (await inspect(`SELECT dataset_id, generation, search_modes, served_openapi_sha256, manifest,
      manifest_digest, attestation_expires_at FROM v2.brain_route_generations
      WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation)=($1,$2,$3,$4,$5)`,
    [environmentId, callerScopeId, companyScopeId, brainId, generation])).rows[0]!;
    const endpoint = 'https://cognee-fixture.invalid';
    const transport = child.mock.method(globalThis, 'fetch', (url: string) => {
      assert.equal(url, endpoint + '/openapi.json');
      return Promise.resolve(new Response(openApiBytes));
    });
    try {
      const pin = { endpoint, datasetId: row.dataset_id, generation: Number(row.generation), openApiDigest: row.served_openapi_sha256 };
      const activated = await activateCognee({ ...pin, modes: row.search_modes, attestation: {
        ...pin, anonymous: 401, foreign: 403, authorized: true, expiresAt: Number(row.attestation_expires_at),
      } }, () => undefined, Date.now() + 5000, new AbortController().signal, () => Promise.resolve(false));
      assert.equal(activated.kind, 'ok');
      const manifest = activated.adapter.activatedManifest;
      assert.deepEqual(manifest, row.manifest);
      const observedManifestDigest = canonicalDigest(manifest);
      assert.equal(observedManifestDigest, row.manifest_digest);
      return { ...receipt, observedManifestDigest };
    } finally {
      transport.mock.restore();
    }
  }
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
    const holder = await (role === 'v2_registry_route_writer' ? db.route : db.credential).connect();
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

  await t.test('A-06 runtime logins cannot commit a registry revoke outside Recovery.apply', async () => {
    const appLogin = String((await withConnection(db.app, sql => sql.query('SELECT session_user AS login'))).rows[0]?.login);
    const mutationLogin = String((await withConnection(db.mutation, sql => sql.query('SELECT session_user AS login'))).rows[0]?.login);
    const routeLogin = String((await withConnection(db.route, sql => sql.query('SELECT session_user AS login'))).rows[0]?.login);
    const credentialLogin = String((await withConnection(db.credential, sql => sql.query('SELECT session_user AS login'))).rows[0]?.login);
    for (const role of ['v2_app', 'v2_runtime_admin', 'v2_registry_route_writer', 'v2_registry_credential_writer',
      'v2_policy', 'v2_recovery', appLogin, mutationLogin, routeLogin, credentialLogin]) {
      for (const entry of ['v2.revoke_brain_route_generation(jsonb,text,jsonb)',
        'v2.revoke_brain_principal_credential(jsonb,bigint,jsonb)']) {
        assert.equal((await inspect("SELECT has_function_privilege($1::name,$2,'EXECUTE') AS held", [role, entry])).rows[0]?.held,
          false, `${role} executes ${entry}`);
      }
    }
    await assert.rejects(revokeRouteDirect(), { code: '42501', message: 'permission denied for function revoke_brain_route_generation' });
  });

  await t.test('S-16 rejects inherited broad memberships at migration time', async () => {
    const migration = await readFile(new URL('../../migrations/0033_brain_provider_bindings.sql', import.meta.url), 'utf8');
    const guard = migration.slice(0, migration.indexOf('GRANT USAGE ON SCHEMA'));
    for (const broad of ['v2_app', 'v2_runtime_admin']) {
      for (const privileged of ['v2_registry_controller', 'v2_credential_provisioner', 'v2_registry_audit',
        'v2_registry_route_writer', 'v2_registry_credential_writer']) {
        await isolated(async sql => {
          await sql.query('CREATE ROLE d1_membership_bridge NOLOGIN');
          await sql.query(`GRANT ${privileged} TO d1_membership_bridge`);
          await sql.query(`GRANT d1_membership_bridge TO ${broad}`);
          await assert.rejects(sql.query(guard), { code: '42501', message: 'brain_registry_broad_runtime_membership' });
        });
      }
    }
  });
  await t.test('close_credentials effective EXECUTE is confined to its owner and route controller at runtime', async () => {
    const signature = 'v2.brain_route_close_credentials(text,text,text,text,bigint)';
    const acl = await inspect(`SELECT pg_get_userbyid(p.proowner) AS owner,
      EXISTS (SELECT 1 FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee=0 AND a.privilege_type='EXECUTE') AS public_execute
      FROM pg_proc p WHERE p.oid=$1::regprocedure`, [signature]);
    assert.deepEqual(acl.rows, [{ owner: 'v2_credential_provisioner', public_execute: false }]);
    const sessionRole = async (pool: ConnectionPool) =>
      String((await withConnection(pool, sql => sql.query('SELECT session_user AS login'))).rows[0]?.login);
    const appLogin = await sessionRole(db.app);
    const mutationLogin = await sessionRole(db.mutation);
    const routeLogin = await sessionRole(db.route);
    const credentialLogin = await sessionRole(db.credential);
    for (const [login, forbidden] of [[routeLogin, 'v2_registry_credential_writer'], [credentialLogin, 'v2_registry_route_writer'],
      [mutationLogin, 'v2_registry_route_writer'], [mutationLogin, 'v2_registry_credential_writer']]) {
      assert.deepEqual((await inspect("SELECT pg_has_role($1::name,$2::name,'MEMBER') AS member", [login, forbidden])).rows, [{ member: false }]);
    }
    for (const [login, inherited] of [[appLogin, 'v2_app'], [mutationLogin, 'v2_runtime_admin'],
      [routeLogin, 'v2_registry_route_writer'], [credentialLogin, 'v2_registry_credential_writer']]) {
      assert.equal((await inspect("SELECT pg_has_role($1::name,$2::name,'MEMBER') AS member", [login, inherited])).rows[0]?.member, true);
    }
    for (const role of ['v2_credential_provisioner', 'v2_registry_controller', 'v2_app', 'v2_runtime_admin',
      'v2_registry_audit', 'v2_registry_route_writer', 'v2_registry_credential_writer', appLogin, mutationLogin, routeLogin, credentialLogin]) {
      const allowed = ['v2_credential_provisioner', 'v2_registry_controller'].includes(role);
      const privileges = await inspect(`SELECT has_function_privilege($1::name,$2,'EXECUTE') AS held,
        (pg_has_role($1::name,'v2_registry_controller','MEMBER') OR
         pg_has_role($1::name,'v2_credential_provisioner','MEMBER')) AS can_assume_definer`, [role, signature]);
      assert.deepEqual(privileges.rows, [{ held: allowed, can_assume_definer: allowed }], role);
    }
  });
  await t.test('0031 provisioner has no direct access to turn bodies or key columns', async () => {
    await isolated(async sql => {
      await asRole(sql, 'v2_credential_provisioner');
      await rejected(sql, () => sql.query('SELECT body FROM v2.brain_turn_records LIMIT 0'),
        '42501', 'permission denied for table brain_turn_records');
      await assert.rejects(sql.query('SELECT goal_id FROM v2.brain_turn_records LIMIT 0'), { code: '42501' });
    });
    const unrestricted = await inspect(`SELECT polname FROM pg_policy
      WHERE polrelid='v2.brain_turn_records'::regclass AND polcmd IN ('r','*')
        AND pg_get_expr(polqual,polrelid)='true' AND
          (0::oid=ANY(polroles) OR EXISTS (SELECT FROM unnest(polroles) AS grantee(id)
            WHERE id<>0 AND id IN ('v2_policy'::regrole,'v2_credential_provisioner'::regrole)))`);
    assert.deepEqual(unrestricted.rows, []);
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

  await t.test('A-02 staged manifest matches the digest emitted by the pinned Cognee adapter', async child => {
    const observed = await publishReceipt(child, 1, command('manifest-readback'));
    const prepare = (receipt: object) => mutate(db.owner, 'v2_registry_route_writer', sql =>
      sql.query('SELECT v2.activate_brain_route_generation($1,0,$2)', [binding(1), receipt]));
    await assert.rejects(prepare(command('missing-manifest-proof')), { code: '40001', message: 'brain_registry_manifest_conflict' });
    await assert.rejects(prepare({ ...observed, observedManifestDigest: sha256('different-manifest') }),
      { code: '40001', message: 'brain_registry_manifest_conflict' });
    for (const delta of [{ adapterVersion: '2' }, { apiVersion: '2.0.0' }, { operations: ['retrieve'] },
      { operations: ['recall', 'retrieve'] }]) {
      const bad = route(2, uuid());
      bad.manifest = { ...bad.manifest, ...delta };
      bad.manifestDigest = canonicalDigest(bad.manifest);
      await assert.rejects(stage(db.owner, bad, 1, command('divergent-manifest')), { code: '23514' });
    }
  });
  await t.test('M05 Personal and organization roots with the same root ID keep separate write authority', async () => {
    const sameId = { ...personal, personalDomainId: organization.organizationId };
    const key = scopeKey(sameId);
    await isolated(async sql => {
      await sql.query("INSERT INTO v2.scopes(root_kind,root_id) VALUES ('personal_domain',$1)", [organization.organizationId]);
      await sql.query(`INSERT INTO v2.memberships SELECT $1,principal_id,actor_id,role,active,epoch,purposes,privileges
        FROM v2.memberships WHERE scope_id=$2 AND principal_id=$3`, [key, personalScopeId, db.personalOwner.principal.subject.principalId]);
      await sql.query(`INSERT INTO v2.brains SELECT $1,brain_id,owner_id,'d1-personal-key',
        body || jsonb_build_object('scope',$3::jsonb,'keyId','d1-personal-key')
        FROM v2.brains WHERE scope_id=$2 AND brain_id=$4`, [key, personalScopeId, sameId, brainId]);
      await asRole(sql, 'v2_registry_route_writer');
      await rejected(sql, () => sql.query('SELECT v2.stage_brain_route_generation($1,0,$2)',
        [{ ...route(1, uuid()), brainScopeId: key }, command('same-root-personal')]), '42501', 'brain_registry_scope_unavailable');
    });
  });
  await t.test('A-04 replay binds the receipt to one existing locator and A-07 enforces strict nested evidence', async () => {
    await isolated(async sql => {
      await asRole(sql, 'v2_registry_route_writer');
      const second = { ...registration(1, dataset1), locatorDigest: sha256('second-locator') };
      const write = (value: object, label: string) => sql.query('SELECT v2.register_brain_source($1,$2) AS locator',
        [value, command(label)]);
      for (const evidence of [
        { ...second.scopedEvidence, ref: { ...second.scopedEvidence.ref, extra: true } },
        { ...second.scopedEvidence, scope: { kind: 'organization', organizationId: organization.organizationId } },
        { ...second.scopedEvidence, scope: { ...organization, workspaceId: '' } },
      ]) {
        await sql.query('SAVEPOINT bad_evidence');
        await assert.rejects(write({ ...second, scopedEvidence: evidence }, 'invalid-evidence'), { code: '23514' });
        await sql.query('ROLLBACK TO SAVEPOINT bad_evidence');
      }
      assert.deepEqual((await write(second, 'second-registration')).rows, [{ locator: second.locatorDigest }]);
      await rejected(sql, () => write(second, 'register-1'), '23505', 'brain_registry_command_conflict');
    });
  });
  await t.test('A-03 same revision on a second authorized source cannot publish another source document', async () => {
    await isolated(async sql => {
      await sql.query(`INSERT INTO v2.sources SELECT scope_id,brain_id,'other-source',source_revision,acl_revision,
        body || '{"sourceId":"other-source"}' FROM v2.sources WHERE (scope_id,brain_id,source_id)=($1,$2,'source')`,
      [companyScopeId, brainId]);
      await sql.query(`INSERT INTO v2.source_acl SELECT scope_id,brain_id,'other-source',grantee_scope,principal_id,
        actor_id,acl_revision,export_allowed FROM v2.source_acl WHERE (scope_id,brain_id,source_id)=($1,$2,'source')`,
      [companyScopeId, brainId]);
      await asRole(sql, 'v2_registry_route_writer');
      const other = uuid();
      await sql.query('SELECT v2.stage_brain_route_generation($1,1,$2)', [route(2, other), command('other-stage')]);
      await sql.query('SELECT v2.register_brain_source($1,$2)',
        [{ ...registration(2, other), sourceId: 'other-source' }, command('other-source')]);
      await rejected(sql, () => sql.query('SELECT v2.activate_brain_route_generation($1,0,$2)',
        [binding(2), { ...command('other-activate'), observedManifestDigest: route(2, other).manifestDigest }]), '40001', 'brain_registry_activation_conflict');
    });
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
          [binding(1), 0, { ...command(`activate-stale-source-acl-${narrowing}`), observedManifestDigest: route1.manifestDigest }]), /brain_registry_activation_conflict/);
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

  await t.test('D1 credential epoch is monotonic, principal-scoped and does not persist native secrets', async cohort => {
    const credential = (epoch: number, suffix: string, effectiveAt = early) => ({
      principalId: db.owner.principal.subject.principalId, actorId: db.owner.principal.subject.actorId,
      grantId: registryGrant.grantId, grantRevision: registryGrant.revision, grantEpoch: registryGrant.revokeEpoch,
      credentialEpoch: epoch, cogneeUserId: `20000000-0000-4000-8000-${suffix.padStart(12, '0')}`,
      credentialRef: `credref:gogo-${epoch}`, effectiveAt,
    });
    const advance = (expected: number, value: ReturnType<typeof credential>, receipt: ReturnType<typeof command>) =>
      mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query('SELECT v2.advance_brain_credential_epoch($1,$2,$3,$4) AS epoch',
        [binding(1), expected, value, receipt]));
    // Returns the journaled marker epoch (expected + 1), as the 0033 entry point returned it.
    const revoke = async (expected: number, receipt: ReturnType<typeof command>) => {
      const denial = await registry.revokeCredential(db.owner, { ...revocation(receipt), generation: 1,
        principalId: db.owner.principal.subject.principalId, actorId: db.owner.principal.subject.actorId,
        expectedEpoch: expected, grant: { grantId: registryGrant.grantId, revision: registryGrant.revision,
          revokeEpoch: registryGrant.revokeEpoch } });
      assert.equal(denial.kind, 'revoke_brain_principal_credential');
      const marker = await inspect(`SELECT status FROM v2.brain_principal_credentials
        WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id,credential_epoch)=
          ($1,$2,$3,$4,1,$5,$6)`, [environmentId, callerScopeId, companyScopeId, brainId,
        db.owner.principal.subject.principalId, expected + 1]);
      assert.deepEqual(marker.rows, [{ status: 'revoked' }]);
      return { rows: [{ epoch: String(denial.kind === 'revoke_brain_principal_credential' ? denial.markerEpoch : NaN) }] };
    };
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
    function seedDecision(sql: Sql, context: TenantContext, id: string) {
      return sql.query(`INSERT INTO v2.policy_decisions
        (decision_id,scope_id,actor_id,principal_id,role,session_id,channel,environment_id,operation,outcome,code,
          policy_digest,request_digest,target_digest,deny_watermark,correlation_id,binding_kind)
        VALUES ($1,$2,$3,$4,$9,'d1-ticket-session','worker',$5,'brain.retrieve','allow','allowed',$6,$7,$8,0,
          'd1-ticket-correlation','read') ON CONFLICT DO NOTHING`,
      [id, callerScopeId, context.principal.subject.actorId, context.principal.subject.principalId,
        environmentId, fixturePolicyDigest, sha256('d1-ticket-request'), sha256('d1-ticket-target'), context.principal.role]);
    }
    await withConnection(db.admin, sql => seedDecision(sql, db.owner, decisionId));
    const ticket = { ...binding(1), credentialEpoch: 2, principalId: db.owner.principal.subject.principalId,
      actorId: db.owner.principal.subject.actorId, grantId: registryGrant.grantId,
      grantRevision: registryGrant.revision, grantEpoch: registryGrant.revokeEpoch, policyDecisionId: decisionId,
      turnGoalId: 'd1-ticket-goal', turnWorkflowId: 'd1-ticket-workflow', turnRunId: 'd1-ticket-run',
      turnActivityId: 'd1-ticket-activity', turnAttempt: 1, turnParticipantId: 'd1-ticket-participant',
      ticketDigest: sha256('d1-ticket'), issuerWorkloadId: 'd1-ticket-workload',
      expiresAt: new Date(Date.now() + 4 * 60_000).toISOString() };
    const fresh = (label: string) => ({ ...ticket, ticketDigest: sha256(label), turnActivityId: label });
    const issueSql = 'SELECT v2.issue_brain_ticket($1,$2) AS ticket';
    const consumeSql = 'SELECT v2.consume_brain_ticket($1,$2) AS ticket';
    const issue = (value: typeof ticket, receipt = command(value.turnActivityId + '-issue')) =>
      mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(issueSql, [value, receipt]));
    const consume = (value: typeof ticket, receipt: ReturnType<typeof command>) =>
      mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(consumeSql, [value, receipt]));
    const conflict = { code: '40001', message: 'brain_ticket_consume_conflict' };
    const replayConflict = { code: '23505', message: 'brain_registry_command_conflict' };
    const unavailable = { code: '42501', message: 'brain_ticket_binding_unavailable' };
    const turnKey = [callerScopeId,ticket.turnGoalId,ticket.turnWorkflowId,ticket.turnRunId,ticket.turnActivityId,
      ticket.turnAttempt,ticket.turnParticipantId];
    const turnProbe = 'SELECT v2.brain_ticket_turn_recorded($1,$2,$3,$4,$5,$6,$7) AS settled';

    await cohort.test('S-17 consume requires a committed issue for the submitted ticket', async () => {
      await assert.rejects(consume(fresh('never-issued'), command('no-issue')), conflict);
    });
    await cohort.test('S-13 issue caps ticket lifetime at five minutes', async () => {
      await assert.rejects(issue({ ...fresh('ttl-cap'), expiresAt: future }),
        { code: '23514', constraint: 'brain_ticket_issue_lifetime' });
    });
    await cohort.test('S-13 consume uses database time after expiry', async () => {
      const expiring = fresh('expired-ticket');
      const short = await mutate(db.owner, 'v2_registry_credential_writer', async sql => {
        const deadline = (await sql.query("SELECT clock_timestamp()+interval '1 second' AS expiry")).rows[0]!.expiry as Date;
        const value = { ...expiring, expiresAt: deadline.toISOString() };
        await sql.query(issueSql, [value, command('expiring-issue')]);
        return value;
      });
      await inspect('SELECT pg_sleep(GREATEST(0,extract(epoch FROM $1::timestamptz-clock_timestamp())))', [short.expiresAt]);
      await assert.rejects(consume(short, command('expired-consume')), conflict);
      const forged = { ...short, consumedAt: early };
      await assert.rejects(consume(forged, command('backdated-consume')), { code: '42501', message: 'brain_registry_scope_unavailable' });
    });
    await cohort.test('S-13 grant expiring during the consume statement denies authorization', () => isolated(async sql => {
      const value = fresh('grant-expires-during-consume');
      // Use a transaction-local grant expiry and a server-side barrier in the consume statement.
      const limited = await sql.query(`UPDATE v2.grants SET expires_at=clock_timestamp()+interval '2 seconds'
        WHERE (scope_id,grant_id,revision,revoke_epoch)=($1,$2,$3,$4) RETURNING expires_at::text AS deadline`,
      [companyScopeId, ticket.grantId, ticket.grantRevision, ticket.grantEpoch]);
      assert.equal(limited.rowCount, 1);
      const deadline = limited.rows[0]!.deadline;
      await asRole(sql, 'v2_registry_credential_writer');
      await sql.query(issueSql, [value, command('short-grant')]);
      await rejected(sql, () => sql.query(`WITH barrier AS MATERIALIZED (
          SELECT pg_sleep(GREATEST(0,extract(epoch FROM $3::timestamptz-clock_timestamp()))+0.01))
        SELECT CASE WHEN statement_timestamp() < $3 AND clock_timestamp() >= $3
          THEN v2.consume_brain_ticket($1,$2) ELSE 'missed_barrier' END FROM barrier`,
      [value, command('consume-short-grant'), deadline]), unavailable.code, unavailable.message);
    }));
    await cohort.test('A-01/S-14/S-17 a fresh invocation yields one login permit across concurrent consumes and retries', async () => {
      const issueReceipt = command('ticket-issue');
      assert.deepEqual((await issue(ticket, issueReceipt)).rows, [{ ticket: ticket.ticketDigest }]);
      const other = fresh('other-issued');
      await issue(other);
      await assert.rejects(issue(other, issueReceipt), replayConflict);
      const winner = command('winning-consume');
      const holder = await db.credential.connect();
      try {
        await holder.query('BEGIN');
        await asRole(holder, 'v2_registry_credential_writer');
        assert.deepEqual((await holder.query(consumeSql, [ticket, winner])).rows, [{ ticket: ticket.ticketDigest }]);
        const loser = assert.rejects(consume(ticket, command('losing-consume')), conflict);
        void loser.catch(() => undefined);
        await waitForLock('consume_brain_ticket');
        await holder.query('COMMIT');
        await loser;
      } finally {
        await holder.query('ROLLBACK').catch(() => undefined);
        holder.release();
      }
      assert.deepEqual((await consume(ticket, winner)).rows, [{ ticket: null }], 'lost ACK cannot authorize a second login');
      await assert.rejects(consume(other, winner), replayConflict);
      await assert.rejects(consume({ ...ticket, turnAttempt: 2 }, winner), replayConflict);
      assert.deepEqual((await inspect(`SELECT count(*)::integer AS count FROM v2.brain_provider_events
        WHERE event_type='ticket_consumed' AND ticket_digest=$1`, [ticket.ticketDigest])).rows, [{ count: 1 }]);
      const settledTicket = { ...ticket, ticketDigest: sha256('settled-ticket') };
      await issue(settledTicket, command('issue-before-outcome'));
      await db.broker.run(db.owner, accessControl, sql => sql.query(`INSERT INTO v2.brain_turn_records
        (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id,delivery_attempt_id,outcome,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7,'d1-ticket-delivery','none','{"kind":"none"}')`, turnKey));
      await assert.rejects(consume(settledTicket, command('already-settled')), conflict);
      await isolated(async sql => {
        await asRole(sql, 'v2_credential_provisioner');
        assert.deepEqual((await sql.query(turnProbe, turnKey)).rows, [{ settled: true }]);
        for (let i = 1; i < turnKey.length; i++) {
          const different = [...turnKey];
          different[i] = i === 5 ? 2 : 'other-key';
          assert.deepEqual((await sql.query(turnProbe, different)).rows, [{ settled: false }]);
        }
        await asRole(sql, 'v2_credential_provisioner', db.foreignActor);
        assert.deepEqual((await sql.query(turnProbe, turnKey)).rows, [{ settled: false }]);
      });
    });

    const readMapping = async (sql: Sql, context = db.owner) => {
      await asRole(sql, 'v2_app', context);
      return (await sql.query('SELECT grant_id FROM v2.brain_principal_credentials')).rows;
    };
    await cohort.test('M20 only the target source ACL changes while the writer retains access', () => isolated(async sql => {
      const reader = db.wrongActor;
      const subject = reader.principal.subject;
      const grant = reasonGrant(db.companyOwner, reader, 'd1-target-brain-read');
      await storeGrant(sql, grant, db.companyOwner);
      const aclKey = [companyScopeId, brainId, callerScopeId, subject.principalId, subject.actorId];
      await sql.query(`UPDATE v2.memberships SET purposes=array_append(purposes,'reason'::v2.id)
        WHERE scope_id=$1 AND principal_id=$2`, [callerScopeId, subject.principalId]);
      await sql.query("INSERT INTO v2.source_acl VALUES ($1,$2,'source',$3,$4,$5,1,true)", aclKey);
      await sql.query("INSERT INTO v2.document_acl VALUES ($1,$2,'document',$3,$4,$5,1,true)", aclKey);
      const policyDecisionId = sha256('d1-target-decision');
      await seedDecision(sql, reader, policyDecisionId);
      const target = { ...fresh('target-acl'), ...subject, grantId: grant.grantId, policyDecisionId, credentialEpoch: 0 };
      const material = { ...credential(0, '321'), ...subject, grantId: grant.grantId, credentialRef: 'credref:d1-target' };
      const advanceTarget = () => sql.query('SELECT v2.advance_brain_credential_epoch($1,-1,$2,$3) AS epoch',
        [binding(1), material, command('target-advance')]);
      const removeAccess = async () => {
        await sql.query('RESET ROLE');
        assert.equal((await sql.query(`DELETE FROM v2.source_acl WHERE
          (scope_id,brain_id,source_id,grantee_scope,principal_id,actor_id,acl_revision)=($1,$2,'source',$3,$4,$5,1)`,
        aclKey)).rowCount, 1);
      };
      await asRole(sql, 'v2_registry_credential_writer');
      await sql.query('SAVEPOINT unprovisioned');
      assert.deepEqual((await advanceTarget()).rows, [{ epoch: '0' }]);
      await sql.query(issueSql, [target, command('target-issue')]);
      assert.deepEqual(await readMapping(sql, reader), [{ grant_id: grant.grantId }]);
      await removeAccess();
      assert.deepEqual(await readMapping(sql, reader), []);
      assert.equal((await sql.query('SELECT generation FROM v2.brain_route_generations')).rowCount, 1);
      assert.deepEqual(await readMapping(sql), [{ grant_id: registryGrant.grantId }]);
      await asRole(sql, 'v2_registry_credential_writer');
      await rejected(sql, () => sql.query(consumeSql, [target, command('target-consume')]), unavailable.code, unavailable.message);
      await rejected(sql, () => sql.query(issueSql, [{ ...target, ticketDigest: sha256('next-target-ticket') },
        command('next-target-ticket')]), unavailable.code, unavailable.message);
      await sql.query('ROLLBACK TO SAVEPOINT unprovisioned');
      await removeAccess();
      await asRole(sql, 'v2_registry_credential_writer');
      await rejected(sql, advanceTarget, '40001', 'brain_credential_epoch_conflict');
    }));
    const advanceSql = 'SELECT v2.advance_brain_credential_epoch($1,3,$2,$3) AS epoch';
    const retireMapping = async (sql: Sql) => {
      const key = { ...binding(1), principalId: ticket.principalId };
      // Rolled-back fixture setup inside one superuser transaction: only the 0033 function owner (NOLOGIN,
      // never granted to a runtime login) may still run it; the journaled path is covered by the cohort above.
      await asRole(sql, 'v2_credential_provisioner');
      await sql.query('SELECT v2.revoke_brain_principal_credential($1,2,$2)',
        [key, command('cohort-revoke', { reason: 'grant_revoked' })]);
      await asRole(sql, 'v2_registry_credential_writer');
      await sql.query('SELECT v2.ack_brain_principal_credential_revocation($1,2,$2)', [key, command('cohort-ack')]);
    };
    for (const change of ['document-tombstone', 'contributor-tombstone', 'source-identity', 'grant-pin'] as const) {
      await cohort.test(`S-04/S-15/A-03/A-05 live cohort: ${change}`, () => isolated(async sql => {
        const candidate = fresh(change);
        const newGrant = reasonGrant(db.companyOwner, db.owner, 'd1-replacement-grant');
        const key = [companyScopeId, brainId];
        if (change === 'contributor-tombstone') {
          await sql.query(`INSERT INTO v2.documents
            (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
            SELECT scope_id,brain_id,'contributor',source_id,source_revision,source_acl_revision,acl_revision,expires_at,
              body || '{"documentId":"contributor"}',document_revision FROM v2.documents
            WHERE (scope_id,brain_id,document_id)=($1,$2,'document')`, key);
          await sql.query(`INSERT INTO v2.document_acl SELECT scope_id,brain_id,'contributor',grantee_scope,principal_id,
            actor_id,acl_revision,export_allowed FROM v2.document_acl WHERE (scope_id,brain_id,document_id)=($1,$2,'document')`, key);
          await sql.query(`INSERT INTO v2.artifact_documents SELECT scope_id,brain_id,evidence_id,revision,document_scope_id,
            document_brain_id,'contributor',source_revision,document_digest,document_revision FROM v2.artifact_documents
            WHERE (scope_id,brain_id,evidence_id,revision,document_id)=($1,$2,'artifact',1,'document')`, key);
        }
        if (change === 'grant-pin') await storeGrant(sql, newGrant, db.companyOwner);
        assert.deepEqual(await readMapping(sql), [{ grant_id: registryGrant.grantId }]);
        await asRole(sql, 'v2_registry_credential_writer');
        await sql.query(issueSql, [candidate, command('live-cohort')]);
        await sql.query('SAVEPOINT positive_advance');
        await retireMapping(sql);
        assert.deepEqual((await sql.query(advanceSql, [binding(1), credential(4, '4'), command('cohort-advance')])).rows, [{ epoch: '4' }]);
        await sql.query('ROLLBACK TO SAVEPOINT positive_advance');
        await sql.query('RESET ROLE');
        if (change === 'grant-pin') {
          assert.equal((await sql.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
            [companyScopeId, registryGrant.grantId])).rowCount, 1);
        } else if (change === 'source-identity') {
          // Move the current document to an equally authorized source while retaining its revision and digest.
          await sql.query(`INSERT INTO v2.sources SELECT scope_id,brain_id,'twin',source_revision,acl_revision,
            body || '{"sourceId":"twin"}' FROM v2.sources WHERE (scope_id,brain_id,source_id)=($1,$2,'source')`, key);
          await sql.query(`INSERT INTO v2.source_acl SELECT scope_id,brain_id,'twin',grantee_scope,principal_id,
            actor_id,acl_revision,export_allowed FROM v2.source_acl WHERE (scope_id,brain_id,source_id)=($1,$2,'source')`, key);
          assert.equal((await sql.query(`UPDATE v2.documents SET source_id='twin',
            body=jsonb_set(body,'{source,sourceId}','"twin"') WHERE (scope_id,brain_id,document_id)=($1,$2,'document')`, key)).rowCount, 1);
        } else {
          await sql.query(`INSERT INTO v2.denials(sequence,command_id,scope_id,kind,brain_id,target_id,entry_hash)
            SELECT coalesce(max(sequence),0)+1,'d1-local-denial',$1,'tombstone_document',$2,$3,$4 FROM v2.denials`,
          [...key, change === 'document-tombstone' ? 'document' : 'contributor', sha256(change)]);
        }
        assert.deepEqual(await readMapping(sql), [], change);
        assert.equal((await sql.query('SELECT generation FROM v2.brain_route_generations')).rowCount, 1);
        if (change === 'source-identity') assert.equal((await sql.query('SELECT locator_digest FROM v2.brain_source_registrations')).rowCount, 0);
        await asRole(sql, 'v2_registry_credential_writer');
        await rejected(sql, () => sql.query(consumeSql, [candidate, command('consume-after-change')]), unavailable.code, unavailable.message);
        await rejected(sql, () => sql.query(issueSql, [fresh('issue-after-change'), command('issue-after-change')]), unavailable.code, unavailable.message);
        await retireMapping(sql);
        await rejected(sql, () => sql.query(advanceSql, [binding(1), credential(4, '4'), command('cohort-advance')]),
          '40001', 'brain_credential_epoch_conflict');
        if (change === 'grant-pin') {
          await sql.query(advanceSql, [binding(1), { ...credential(4, '4'), grantId: newGrant.grantId }, command('replacement')]);
          assert.deepEqual(await readMapping(sql), [{ grant_id: newGrant.grantId }]);
          await asRole(sql, 'v2_registry_credential_writer');
          const replacement = { ...fresh('replacement'), credentialEpoch: 4, grantId: newGrant.grantId };
          assert.deepEqual((await sql.query(issueSql, [replacement, command('replacement-issue')])).rows, [{ ticket: replacement.ticketDigest }]);
        }
      }));
    }
    await cohort.test('S-13 route revoke between issue and consume denies a fresh permit', () => isolated(async sql => {
      const target = fresh('route-revoked-ticket');
      await asRole(sql, 'v2_registry_credential_writer');
      await sql.query(issueSql, [target, command('before-route-revoke')]);
      // Rolled-back fixture: the 0033 function owner stands in for the journaled replay inside one transaction.
      await asRole(sql, 'v2_registry_controller');
      await sql.query("SELECT v2.revoke_brain_route_generation($1,'active',$2)",
        [binding(1), command('local-route-revoke', { reason: 'operator_revoke' })]);
      await asRole(sql, 'v2_registry_credential_writer');
      await rejected(sql, () => sql.query(consumeSql, [target, command('after-route-revoke')]), unavailable.code, unavailable.message);
    }));
    const revokedTicket = fresh('revoked-ticket');
    await issue(revokedTicket);
    assert.deepEqual((await revoke(2, command('credential-revoke-2', { reason: 'generation_rotation' }))).rows, [{ epoch: '3' }]);
    await cohort.test('S-13 credential revoked between issue and consume denies a fresh permit',
      () => assert.rejects(consume(revokedTicket, command('consume-revoked')), unavailable));
    assert.deepEqual((await ack(2, command('credential-ack-2'))).rows, [{ epoch: '2' }]);
    await assert.rejects(advance(3, { ...credential(4, '4'), credentialRef: 'credref:jwt-secret' },
      command('credential-secret')), { code: '23514' });
    assert.deepEqual((await advance(3, credential(4, '4'), command('credential-4'))).rows, [{ epoch: '4' }]);
    assert.deepEqual((await revoke(4, command('credential-revoke-4', { reason: 'generation_rotation' }))).rows, [{ epoch: '5' }]);
    // Keep generation 1 pending until the successor is active.
  });

  await t.test('D1 publish and staged revoke race on one state; the serialized loser reports the state conflict', async () => {
    await assert.rejects(holdRouteLock('v2_registry_credential_writer',
      () => activate(2, 99, command('activate-lock-probe')), 'activate_brain_route_generation'),
    { code: '40001', message: 'brain_registry_activation_conflict' });
    const publisher = await db.route.connect();
    try {
      await publisher.query('BEGIN');
      // A-06 lock order (design §1): a registry writer holds the shared gate lock before R, so a journaled revoke
      // (gate FOR UPDATE, then R) serializes behind it at the gate.
      await publisher.query('SET LOCAL ROLE v2_registry_route_writer');
      await bindTenantSettings(publisher, db.owner, accessControl, await db.journal.head(), deployment);
      // An exact stage replay acquires the real writer's shared gate and route lock.
      assert.deepEqual((await publisher.query('SELECT v2.stage_brain_route_generation($1,0,$2) AS generation',
        [route1, staged1])).rows, [{ generation: '1' }]);
      const headBefore = await db.journal.head();
      const losing = revokeRoute(2, command('revoke-staged-2', { reason: 'operator_revoke' }), 'staged');
      await waitForLock('recovery');
      assert.deepEqual((await publisher.query('SELECT v2.activate_brain_route_generation($1,1,$2) AS generation',
        [binding(2), await publishReceipt(t, 2, command('activate-2'))])).rows, [{ generation: '2' }]);
      await publisher.query('COMMIT');
      // The serialized loser sees `active` instead of `staged` in the authorizer and nothing reaches the journal.
      await assert.rejects(losing, { message: 'brain_registry_revoke_not_authorized' });
      assert.deepEqual(await db.journal.head(), headBefore);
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
    const advanceSuccessor = () => mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(
      'SELECT v2.advance_brain_credential_epoch($1,-1,$2,$3)',
      [binding(2), credential, command('successor-before-ack')]));
    await assert.rejects(advanceSuccessor(), { code: '40001', message: 'brain_credential_epoch_conflict' });
    const ackReceipt = command('credential-ack-4');
    await mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(
      'SELECT v2.ack_brain_principal_credential_revocation($1,4,$2)',
      [{ ...binding(1), principalId: credential.principalId }, ackReceipt]));
    await assert.rejects(holdRouteLock('v2_registry_route_writer', () => mutate(db.owner, 'v2_registry_credential_writer',
      sql => sql.query('SELECT v2.advance_brain_credential_epoch($1,$2,$3,$4)',
        [binding(2), 7, credential, command('credential-lock-probe')])), 'advance_brain_credential_epoch'),
    { code: '40001', message: 'brain_credential_epoch_conflict' });
    const provisioner = await db.credential.connect();
    try {
      await provisioner.query('BEGIN');
      await provisioner.query('SET LOCAL ROLE v2_registry_credential_writer');
      await bindTenantSettings(provisioner, db.owner, accessControl, await db.journal.head(), deployment);
      assert.deepEqual((await provisioner.query('SELECT v2.ack_brain_principal_credential_revocation($1,4,$2) AS epoch',
        [{ ...binding(1), principalId: credential.principalId }, ackReceipt])).rows, [{ epoch: '4' }]);
      const revoking = revokeRoute(2, command('revoke-active-2', { reason: 'operator_revoke' }));
      await waitForLock('recovery');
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
