import { randomBytes, randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { ZodError } from 'zod';
import { createBrainCredentialBroker } from '../../src/brain/credential-broker.ts';
import type { DispatchClock } from '../../src/brain/ingress.ts';
import { createBrainIngress } from '../../src/brain/ingress.ts';
import { createReceiverAuthority } from '../../src/brain/receiver-authority.ts';
import type { ReserveInput } from '../../src/brain/receiver-authority.ts';
import { admissionScopeDigest, jtiDigest, newJti } from '../../src/brain/receiver-token.ts';
import { parseSearchBody } from '../../src/brain/receiver-wire.ts';
import type { ReceiverFrame } from '../../src/brain/receiver-wire.ts';
import { BrainIssuanceFailure } from '../../src/brain/issuance-outcome.ts';
import { createBrainAuthority } from '../../src/brain/authority.ts';
import { readBrainRegistrations } from '../../src/brain/registrations.ts';
import { brainInvocationDigest, brainInvocationRow } from '../../src/brain/invocation.ts';
import { issuanceHead, issueBrainReadTicket, presentBrainReadTicket } from '../../src/brain/issuance.ts';
import { workerExternalId } from '../../src/brain/executions.ts';
import { policyRequestFields } from '../../src/contracts/policy.ts';
import { invocationHash, invocationHex, invocationVector } from '../brain/invocation-fixture.ts';
import { activateCognee } from '../../src/brain/adapters/cognee.ts';
import { inventoryHex, inventoryHash, inventoryVector } from '../brain/inventory-vector.ts';
import { functionGuard, provePgMutant, uniqueGuard } from './d2-pg-mutants.ts';
import { dispatchMutants, loadDispatchMutant } from './d2-dispatch-mutants.ts';
import type { DispatchMutantId } from './d2-dispatch-mutants.ts';
import { createBrainIngressClient } from '../../src/brain/ingress-ipc-client.ts';
import { listenBrainIngress } from '../../src/brain/ingress-ipc-server.ts';
import { createPreparedDispatch } from '../../src/brain/prepared-dispatch.ts';
import { createDispatchRecovery, dispatchGid, fileDispatchJournal, preparedStatement } from '../../src/brain/dispatch-recovery.ts';
import type { DispatchJournal, DispatchMetadata } from '../../src/brain/dispatch-recovery.ts';
import { brokerRpcCases } from './broker-ipc-fixture.ts';
import { signedInventory } from './brain-inventory-fixture.ts';
import type { InventoryChallenge, InventoryProof } from '../../src/persistence/brain-inventory-pin.ts';
import { encodeBrainInventory } from '../../src/persistence/brain-inventory-verifier.ts';
import type { BrainInventoryRow } from '../../src/persistence/brain-inventory-verifier.ts';
import type { TestContext } from 'node:test';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { bindTenantSettings, latestRecoveryRelease, migrate, postgresPool, scopeKey, transaction, untilAborted, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { Recovery } from '../../src/persistence/journal.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { PolicyGate, PrincipalBroker, RegistryRecovery } from '../../src/persistence/policy.ts';
import { CapabilityManifestSchema } from '../../src/brain/port.ts';
import { RegisteredSourceSchema } from '../../src/brain/call.ts';
import { fixtureBroker, fixtureDeployment, fixturePolicyDigest, provision, storeGrant } from './pg-fixture.ts';
import { gogo, organization, personal, productB } from '../contracts/fixtures.ts';

export type BrainProviderRegistryDb = {
  admin: ConnectionPool;
  app: ConnectionPool;
  mutationLogin: string;
  brainBroker: ConnectionPool;
  brainBrokerUri: string;
  brainIngress: ConnectionPool;
  openLockObserver(test: TestContext): ConnectionPool;
  openBrainClaim(scope: TestContext): ConnectionPool;
  inventoryVerifier: ConnectionPool;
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
  async function waitForLock(queryFragment: string, blocker: number | null = null, observer = db.admin,
    operationFinished: () => boolean = () => false): Promise<boolean> {
    for (let attempt = 0; attempt < 200; attempt++) {
      const waiting = await withConnection(observer, sql => sql.query(`SELECT 1 FROM pg_stat_activity
        WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%' || $1 || '%'
          AND ($2::int IS NULL OR $2=ANY(pg_blocking_pids(pid)))`, [queryFragment, blocker]));
      if (waiting.rowCount) return true;
      if (operationFinished()) return false;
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
    const { mutationLogin } = db;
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
    const { mutationLogin } = db;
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
  await t.test('D2 receipt, inventory, live issuance, replay and role boundaries on PostgreSQL', async suite => {
    const tables = ['brain_read_receipt_bindings', 'brain_first_issuance_inventory', 'brain_read_tickets',
      'brain_ticket_consumptions', 'brain_jwt_issuances', 'brain_forward_claims',
      'brain_read_worker_logins', 'brain_read_service_logins', 'brain_inventory_receipts'];
    const endpoints = [
      ['issue_brain_read_ticket', 'v2_brain_issuance_definer', true, false, false],
      ['consume_brain_read_ticket', 'v2_brain_issuance_definer', false, false, false],
      ['consume_brain_read_ticket_v2', 'v2_brain_issuance_definer', false, true, false],
      ['commit_brain_jwt_issue', 'v2_brain_issuance_definer', false, true, false],
      ['claim_brain_forward', 'v2_brain_issuance_definer', false, false, false],
      ['claim_brain_forward_v2', 'v2_brain_issuance_definer', false, false, true],
      ['lock_brain_forward', 'v2_brain_issuance_definer', false, false, true],
      ['lock_brain_worker_binding', 'v2_owner', false, false, false],
    ] as const;
    const assertPermissions = async (sql: Sql) => {
      const { rows } = await sql.query(`SELECT p.proname, p.prosecdef, p.proconfig,
        pg_get_userbyid(p.proowner) AS owner,
        EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f',p.proowner))) a
          WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE') AS public_execute,
        has_function_privilege('v2_app',p.oid,'EXECUTE') AS app,
        has_function_privilege('v2_brain_broker',p.oid,'EXECUTE') AS broker,
        has_function_privilege('v2_brain_ingress',p.oid,'EXECUTE') AS ingress
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='v2' AND p.proname=ANY($1)`,
      [endpoints.map(([name]) => name)]);
      assert.equal(rows.length, endpoints.length);
      for (const [name, owner, app, broker, ingress] of endpoints) {
        const row = rows.find(row => row.proname === name);
        assert.ok(row, name);
        assert.deepEqual([row.prosecdef, row.proconfig, row.owner, row.public_execute, row.app, row.broker, row.ingress],
          [true, ['search_path=pg_catalog, v2, pg_temp'], owner, false, app, broker, ingress], name);
      }
    };
    await withConnection(db.admin, assertPermissions);
    await withConnection(db.brainBroker, async sql => {
      const { rows } = await sql.query(`SELECT session_user AS login,
        has_function_privilege(session_user,'v2.consume_brain_read_ticket(v2.digest,v2.id,v2.digest,v2.brain_read_head)','EXECUTE') AS old,
        has_function_privilege(session_user,'v2.consume_brain_read_ticket_v2(v2.digest,v2.id,text,v2.digest,v2.brain_read_head)','EXECUTE') AS current,
        has_function_privilege(session_user,'v2.lock_brain_worker_binding(name,v2.id,v2.id)','EXECUTE') AS roster_lock`);
      assert.deepEqual(rows, [{ login: 'v2_brain_broker_fixture', old: false, current: true, roster_lock: false }]);
      await assert.rejects(sql.query('SELECT * FROM v2.consume_brain_read_ticket(NULL,NULL,NULL,NULL)'), { code: '42501' });
      await assert.rejects(sql.query('SELECT v2.lock_brain_worker_binding(NULL,NULL,NULL)'), { code: '42501' });
      await assert.rejects(sql.query('SELECT login_name FROM v2.brain_read_worker_logins'), { code: '42501' });
    });
    assert.equal((await inspect(`SELECT has_function_privilege('v2_brain_issuance_definer',
      'v2.lock_brain_worker_binding(name,v2.id,v2.id)','EXECUTE') AS allowed`)).rows[0]?.allowed, true);
    const assertNoSchemaCreate = async (sql: Sql) => {
      // v2_owner owns the schema. Include every provisioned v2 runtime, definer, and fixture login.
      const { rows } = await sql.query(`SELECT rolname, has_schema_privilege(oid,'v2','CREATE') AS can_create
        FROM pg_roles WHERE starts_with(rolname,'v2_') AND rolname <> 'v2_owner' ORDER BY rolname`);
      assert.ok(rows.some(row => row.rolname === 'v2_policy'));
      assert.deepEqual(rows.filter(row => row.can_create !== false), []);
    };
    await withConnection(db.admin, assertNoSchemaCreate);
    await isolated(async sql => {
      await sql.query('GRANT CREATE ON SCHEMA v2 TO v2_policy');
      await assert.rejects(assertNoSchemaCreate(sql), assert.AssertionError, 'missing temporary CREATE revoke');
    });
    await isolated(async sql => {
      await sql.query('GRANT EXECUTE ON FUNCTION v2.lock_brain_forward(uuid,v2.digest,v2.brain_forward_request) TO PUBLIC');
      await assert.rejects(assertPermissions(sql), assert.AssertionError, 'missing REVOKE PUBLIC must turn the catalog oracle red');
    });
    assert.deepEqual((await inspect(`SELECT count(*)::int AS count FROM pg_class c
      JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='v2' AND c.relname=ANY($1)
      AND c.relrowsecurity AND c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='v2_owner'`, [tables])).rows,
    [{ count: tables.length }]);
    for (const [pool, role] of [[db.app, 'v2_app'], [db.brainBroker, 'v2_brain_broker'], [db.brainIngress, 'v2_brain_ingress']] as const) {
      await withConnection(pool, sql => assert.rejects(sql.query('SELECT ticket_id FROM v2.brain_read_tickets'), { code: '42501' }));
      await withConnection(pool, sql => assert.rejects(sql.query('SET ROLE v2_brain_issuance_definer'), { code: '42501' }));
      assert.equal((await inspect("SELECT pg_has_role($1,'v2_brain_issuance_definer','MEMBER') AS inherited", [role])).rows[0]?.inherited, false);
    }

    const sqlVector = await inspect(`SELECT encode(v2.brain_invocation_bytes_v1(i),'hex') AS bytes,
      v2.brain_invocation_digest_v1(i) AS digest FROM jsonb_populate_record(NULL::v2.brain_read_invocation,$1) i`,
    [brainInvocationRow(invocationVector)]);
    assert.equal(sqlVector.rows[0]?.bytes === invocationHex && sqlVector.rows[0]?.digest === invocationHash, true);

    const route3 = route(3, '10000000-0000-4000-8000-000000000003');
    await stage(db.owner, route3, 2, command('d2-stage'));
    await register(registration(3, route3.datasetId), command('d2-register'));
    await activate(3, 0, command('d2-activate'));

    const native = '20000000-0000-4000-8000-000000000303';
    const nativeB = '20000000-0000-4000-8000-000000000304';
    const definition = (await inspect(`SELECT p.prosecdef AS definer, p.proconfig AS config,
      pg_get_userbyid(p.proowner) AS owner, role.rolcanlogin, role.rolsuper, role.rolbypassrls,
      has_function_privilege('v2_brain_inventory_verifier_fixture',p.oid,'EXECUTE') AS verifier,
      has_function_privilege('v2_recovery',p.oid,'EXECUTE') AS recovery,
      EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee=0 AND a.privilege_type='EXECUTE') AS public
      FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace JOIN pg_roles role ON role.oid=p.proowner
      WHERE n.nspname='v2' AND p.proname='load_brain_first_inventory'`)).rows;
    assert.deepEqual(definition, [{ definer: true, config: ['search_path=pg_catalog, v2, pg_temp'],
      owner: 'v2_brain_inventory_definer', rolcanlogin: false, rolsuper: false, rolbypassrls: false,
      verifier: true, recovery: false, public: false }]);
    for (const table of ['brain_first_issuance_inventory', 'brain_inventory_receipts']) {
      const { rows } = await inspect(`SELECT role, privilege, has_table_privilege(role,$1,privilege) AS allowed
        FROM unnest(ARRAY['v2_brain_inventory_definer','v2_brain_inventory_verifier_fixture','v2_recovery_fixture']) AS roles(role)
        CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE']) AS privileges(privilege)`,
      ['v2.' + table]);
      assert.equal(rows.length, 15);
      for (const row of rows) {
        assert.equal(row.allowed, row.role === 'v2_brain_inventory_definer'
          && ['SELECT', 'INSERT'].includes(String(row.privilege)));
      }
    }

    const sqlInventoryVector = await inspect(`SELECT encode(v2.brain_inventory_bytes($1,ARRAY(
      SELECT jsonb_populate_record(NULL::v2.brain_inventory_row,value) FROM jsonb_array_elements($2::jsonb)
    )),'hex') AS bytes`, [inventoryVector[0].environment_id, JSON.stringify(inventoryVector)]);
    assert.equal(sqlInventoryVector.rows[0]?.bytes, inventoryHex);
    assert.equal(sha256(Buffer.from(String(sqlInventoryVector.rows[0]?.bytes), 'hex')), inventoryHash);
    await inspect(`INSERT INTO v2.brain_read_worker_logins VALUES ('v2_app_fixture',$1,'d2-worker-workload')`, [environmentId]);
    await inspect(`INSERT INTO v2.brain_read_service_logins VALUES
      ('v2_brain_broker_fixture',$1,'v2_brain_broker'), ('v2_brain_ingress_fixture',$1,'v2_brain_ingress'),
      ('v2_brain_receiver_fixture',$1,'v2_brain_receiver'), ('v2_brain_gate_fixture',$1,'v2_brain_gate')`, [environmentId]);

    const temporal = { workflowId: 'd2-workflow', runId: 'd2-run', activityId: 'd2-activity', attempt: 513 };
    const makeReader = async (suffix: string, nativeId: string) => {
      const subject = { actorId: 'd2-worker' + suffix, principalId: 'd2-specialist' + suffix };
      const externalId = workerExternalId(environmentId, subject.principalId);
      await inspect(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,'specialist',1,ARRAY['reason']::v2.id[],ARRAY['read'])`,
      [callerScopeId, subject.principalId, subject.actorId]);
      await inspect(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
        VALUES ('worker',$1,$2,$3,$4,1,true)`, [sha256(externalId), subject.actorId, callerScopeId, subject.principalId]);
      await inspect(`INSERT INTO v2.source_acl VALUES ($1,$2,'source',$3,$4,$5,1,true)`,
        [companyScopeId, brainId, callerScopeId, subject.principalId, subject.actorId]);
      await inspect(`INSERT INTO v2.document_acl VALUES ($1,$2,'document',$3,$4,$5,1,true)`,
        [companyScopeId, brainId, callerScopeId, subject.principalId, subject.actorId]);
      const principals = new PrincipalBroker(db.app, db.journal, fixtureDeployment, (sessionId: string) => Promise.resolve({
        channel: 'worker' as const, externalId, sessionId,
      }));
      const worker = await principals.resolve(canonicalDigest(temporal), gogo);
      const grant = reasonGrant(db.companyOwner, worker, 'd2-first-issuance' + suffix);
      await provision(db.admin, sql => storeGrant(sql, grant, db.companyOwner));
      const ref = { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch };
      await mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(
        'SELECT v2.advance_brain_credential_epoch($1,-1,$2,$3)', [binding(3), {
          ...subject, credentialEpoch: 0, grantId: ref.grantId, grantRevision: ref.revision, grantEpoch: ref.revokeEpoch,
          cogneeUserId: nativeId, credentialRef: 'credref:d2-fixture' + suffix, effectiveAt: early,
        }, command('d2-provision' + suffix)]));
      return { principals, worker, ref, subject, externalId };
    };
    const readerA = await makeReader('', native);
    const readerB = await makeReader('-b', nativeB);
    const readerOutside = await makeReader('-outside', '20000000-0000-4000-8000-000000000305');
    const mappings = await inspect(`SELECT to_jsonb(i) AS body FROM (
      SELECT c.environment_id,c.caller_scope_id,c.brain_scope_id,c.brain_id,c.generation,c.provider_instance,$1::uuid AS dataset_id,
        c.principal_id,c.actor_id,c.credential_epoch,c.grant_id,c.grant_revision,c.grant_epoch,
        c.provision_command_id,c.provision_command_digest,v2.brain_native_subject_digest_v1(c.cognee_user_id) AS native_subject_digest
      FROM v2.brain_principal_credentials c WHERE c.principal_id=ANY($2) AND c.generation=3
    ) i`, [route3.datasetId, [readerA.subject.principalId, readerB.subject.principalId]]);
    assert.equal(mappings.rows.length, 2);
    const inventoryRows = mappings.rows.map(row => row.body as BrainInventoryRow);
    const signed = await signedInventory(inventoryRows, environmentId);
    suite.after(signed.close);
    const inventory = signed.pin.inventory_digest;
    const recovery = (pin = signed.files.testPinPath, pool = db.recovery) =>
      new Recovery(pool, db.journal, { testInventoryPinPath: pin });
    const load = (request: InventoryChallenge) => signed.load(db.inventoryVerifier, request);
    const inventoryCounts = async () => (await inspect(`SELECT
      (SELECT count(*)::int FROM v2.brain_first_issuance_inventory) AS rows,
      (SELECT count(*)::int FROM v2.brain_inventory_receipts) AS receipts`)).rows[0];

    const { principals, worker, ref, subject } = readerA;
    const invocation = { environmentId, callerScopeId, goalId: 'd2-goal', ...temporal, participantId: 'builder:qa',
      deliveryAttemptId: 'd2-delivery', brainScopeId: companyScopeId, brainId };
    const resource = { scope: organization, kind: 'brain' as const, resourceId: brainId };
    const correlationId = canonicalDigest({ temporal, participantId: invocation.participantId, brain: brainId, brainScope: organization });
    const request = { version: 1 as const, operation: 'evidence.read' as const, resource, purpose: 'reason', correlationId, grant: ref };
    const deadline = new Date(Date.now() + 240_000);
    const proof = async () => issuanceHead(await db.journal.head(), inventory);
    const expectation = async () => ({
      registry_incarnation: (await inspect('SELECT registry_incarnation FROM v2.recovery_gate WHERE singleton')).rows[0]?.registry_incarnation,
      generation: 3, credential_epoch: 0, dataset_id: route3.datasetId, manifest_digest: route3.manifestDigest,
      endpoint_id: route3.endpointId, query_digest: sha256('synthetic query'),
      search_mode: 'CHUNKS', top_k: 1, head: await proof(),
    });
    const counts = async () => (await inspect(`SELECT
      (SELECT count(*)::int FROM v2.policy_decisions WHERE correlation_id=$1 AND outcome='allow') AS allows,
      (SELECT count(*)::int FROM v2.brain_read_receipt_bindings b JOIN v2.policy_decisions p USING (decision_id)
       WHERE p.correlation_id=$1) AS bindings,
      (SELECT count(*)::int FROM v2.brain_read_tickets) AS tickets`, [correlationId])).rows[0];
    const engine = fixtureBroker(db.app, db.journal, true);
    const readVisible = (context: TenantContext, scope = organization) => engine.run(context, reasonRead,
      sql => readBrainRegistrations(sql, context, scope, brainId, suite.signal));
    assert.equal((await readVisible(worker)).generation, 3);
    await assert.rejects(readVisible(db.foreignActor), /brain_registration_route_unavailable/);
    await assert.rejects(engine.run(worker, reasonRead,
      sql => readBrainRegistrations(sql, worker, personal, brainId, suite.signal)), /brain_registration_route_unavailable/);
    assert.equal((await readVisible(worker)).generation, 3);

    const authority = createBrainAuthority({ gate: new PolicyGate(principals), grant: () => Promise.resolve(ref), inventoryDigest: inventory });
    const lookup = () => authority(worker, { path: { scope: gogo, goalId: invocation.goalId }, participantId: invocation.participantId },
      { brain: brainId, brainScope: organization, operation: 'retrieve', purpose: 'reason', deadline: deadline.getTime(),
        correlationId, budget: { requests: 1 } }, suite.signal, {
        invocation, search: { queryDigest: sha256('synthetic query'),
          mode: 'CHUNKS', topK: 1, deadline: deadline.getTime() }, validate: () => true,
      });
    const countConstraint = 'brain_route_generations_expected_source_count_check';
    // Test-only fixture state above the signed D1 cap, so D1's cohort sees an exact count of 257.
    await withConnection(db.admin, client => transaction(client, async sql => {
      await sql.query(`ALTER TABLE v2.brain_route_generations DROP CONSTRAINT ${countConstraint}`);
      await sql.query('UPDATE v2.brain_route_generations SET expected_source_count=257 WHERE generation=3');
      await sql.query(`INSERT INTO v2.brain_source_registrations
      (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,dataset_id,locator_digest,source_id,
       source_revision,source_acl_revision,document_id,document_revision,document_digest,evidence_id,evidence_revision,
       evidence_digest,scoped_evidence,provenance_digest,use,span_start,span_end,passage_digest,chunk_id,provider_document_id,chunk_index)
      SELECT r.environment_id,r.caller_scope_id,r.brain_scope_id,r.brain_id,r.generation,r.dataset_id,
       encode(sha256(convert_to('d2-limit-' || n,'UTF8')),'hex'),r.source_id,r.source_revision,r.source_acl_revision,
       r.document_id,r.document_revision,r.document_digest,r.evidence_id,r.evidence_revision,r.evidence_digest,
       r.scoped_evidence,r.provenance_digest,r.use,r.span_start,r.span_end,r.passage_digest,gen_random_uuid(),
       r.provider_document_id,10000+n
      FROM v2.brain_source_registrations r CROSS JOIN generate_series(1,256) n WHERE r.generation=3`);
    }));
    try {
      const beforeOverflow = await counts();
      await assert.rejects(lookup(), (error: unknown) =>
        error instanceof Error && error.message === 'brain_registrations_unavailable'
        && error.cause instanceof ZodError && error.cause.issues.some(issue =>
          issue.code === 'too_big' && issue.path.join('.') === 'registrations' && issue.maximum === 256));
      assert.deepEqual(await counts(), beforeOverflow, 'source 257 rolls back receipt, binding and ticket');
    } finally {
      await withConnection(db.admin, client => transaction(client, async sql => {
        await sql.query('DELETE FROM v2.brain_source_registrations WHERE generation=3 AND chunk_index > 10000');
        await sql.query('UPDATE v2.brain_route_generations SET expected_source_count=1 WHERE generation=3');
        await sql.query(`ALTER TABLE v2.brain_route_generations ADD CONSTRAINT ${countConstraint}
          CHECK (expected_source_count BETWEEN 1 AND 256)`);
      }));
    }
    const beforeEmptyInventory = await counts();
    assert.equal(await lookup(), undefined, 'a first-issuance proof missing from inventory fails closed');
    assert.deepEqual(await counts(), beforeEmptyInventory, 'PolicyGate callback rolls back the empty inventory refusal');

    const writeReceipt = (sql: Sql, receipt: object, grantRef: typeof ref, invocationRow: typeof invocation) =>
      sql.query('SELECT v2.record_brain_read_allow($1,$2,jsonb_populate_record(NULL::v2.brain_read_invocation,$3))',
        [receipt, { ...grantRef, scopeId: companyScopeId }, brainInvocationRow(invocationRow)]);
    const receiptFor = (label: string, invocationRow: typeof invocation, grantRef: typeof ref) => {
      const { workflowId, runId, activityId, attempt } = invocationRow;
      const temporal = { workflowId, runId, activityId, attempt };
      const target = { ...resource, resourceId: invocationRow.brainId };
      const correlationId = canonicalDigest({ temporal, participantId: invocationRow.participantId,
        brain: invocationRow.brainId, brainScope: organization });
      return { decisionId: sha256(label), correlationId,
        requestDigest: canonicalDigest(policyRequestFields({ ...request, resource: target, correlationId, grant: grantRef })),
        targetDigest: canonicalDigest(target) };
    };
    await suite.test('F-03 standalone receipt rejects a live grant for another Brain', async () => {
      const wrong = { ...invocation, brainId: 'different-brain-same-scope' };
      const wrongReceipt = receiptFor('d2-wrong-brain-receipt', wrong, ref);
      const validReceipt = receiptFor('d2-exact-brain-receipt', invocation, ref);
      const failure: unknown = await engine.run(worker, reasonRead, sql => writeReceipt(sql, wrongReceipt, ref, wrong))
        .then(() => undefined, (error: unknown) => error);
      await engine.run(worker, reasonRead, sql => writeReceipt(sql, validReceipt, ref, invocation));
      // Admin uses another login and connection, so only committed rows are visible.
      const { rows } = await inspect(`SELECT p.decision_id, b.invocation_digest_v1 FROM v2.policy_decisions p
        LEFT JOIN v2.brain_read_receipt_bindings b USING (decision_id) WHERE p.decision_id=ANY($1) AND p.outcome='allow'`,
      [[wrongReceipt.decisionId, validReceipt.decisionId]]);
      assert.deepEqual(rows, [{ decision_id: validReceipt.decisionId, invocation_digest_v1: brainInvocationDigest(invocation) }]);
      assert.ok(failure instanceof Error && 'code' in failure);
      assert.deepEqual([failure.code, failure.message], ['42501', 'policy_allow_not_authorized']);
    });

    const run = async (label: string, opts: {
      delivery?: string; generation?: number; ordinary?: boolean; rollback?: boolean; sqlOnly?: boolean;
      activityId?: string; reader?: typeof readerA; raw?: Uint8Array; pool?: ConnectionPool; expires?: Date;
      reuseDecision?: string; inventoryDigest?: string;
    } = {}) => {
      const raw = opts.raw ?? randomBytes(32);
      const ticketDigest = sha256(raw);
      if (!opts.raw) raw.fill(0);
      const expected = await expectation();
      const reader = opts.reader ?? readerA;
      const identity = opts.activityId ? { ...temporal, activityId: opts.activityId } : temporal;
      const binding = { ...invocation, ...identity };
      const activeWorker = opts.activityId ? await reader.principals.resolve(canonicalDigest(identity), gogo) : reader.worker;
      const receipt = receiptFor(label, binding, reader.ref);
      const broker = opts.pool ? fixtureBroker(opts.pool, db.journal, true) : engine;
      return broker.run(activeWorker, reasonRead, async sql => {
        if (opts.ordinary) {
          await sql.query(`SELECT v2.record_policy_allow($1,'evidence.read','read','{"kind":"read"}',$2)`,
            [receipt, { ...reader.ref, scopeId: companyScopeId }]);
        } else if (!opts.reuseDecision) {
          await writeReceipt(sql, receipt, reader.ref, binding);
        }
        if (!opts.sqlOnly) {
          const facts = await readBrainRegistrations(sql, activeWorker, organization, brainId, suite.signal);
          assert.equal(facts.generation, 3);
          assert.equal(facts.sources.length, 1);
        }
        const { rows } = await sql.query(`SELECT v2.issue_brain_read_ticket($1,
          jsonb_populate_record(NULL::v2.brain_read_invocation,$2),
          jsonb_populate_record(NULL::v2.brain_read_expectation,$3),$4,$5) AS ticket_id`,
        [opts.reuseDecision ?? receipt.decisionId,
          brainInvocationRow({ ...binding, deliveryAttemptId: opts.delivery ?? invocation.deliveryAttemptId }),
          { ...expected, generation: opts.generation ?? expected.generation,
            head: { ...expected.head, inventory_digest: opts.inventoryDigest ?? expected.head.inventory_digest } }, ticketDigest, opts.expires ?? deadline]);
        if (opts.rollback) throw new Error('forced_credential_rollback');
        return rows[0]?.ticket_id ? ticketDigest : undefined;
      });
    };
    const baseline = await counts();
    assert.equal(await run('d2-empty'), undefined, 'active D1 mapping outside inventory is ineligible');
    assert.deepEqual(await counts(), { allows: Number(baseline?.allows) + 1, bindings: Number(baseline?.bindings) + 1, tickets: 0 });

    const assertDormantSql = async () => {
      const head = await proof();
      assert.equal((await withConnection(db.brainBroker, sql => sql.query(
        'SELECT * FROM v2.consume_brain_read_ticket_v2($1,$2,$3,$4,jsonb_populate_record(NULL::v2.brain_read_head,$5))',
        [sha256('d2-missing-ticket'), 'd2-worker-workload', 'v2_app_fixture', brainInvocationDigest(invocation), head]))).rowCount, 0);
      assert.equal((await withConnection(db.brainIngress, sql => sql.query(`SELECT * FROM v2.claim_brain_forward_v2(
        $1,$2,'v2_app_fixture',jsonb_populate_record(NULL::v2.brain_forward_request,$3),$4,pg_current_xact_id())`,
      [sha256('d2-missing-handle'), 'd2-worker-workload', { head }, sha256('d2-missing-nonce')]))).rowCount, 0);
      assert.deepEqual((await inspect(`SELECT
        (SELECT count(*)::int FROM v2.brain_read_tickets) AS tickets,
        (SELECT count(*)::int FROM v2.brain_ticket_consumptions) AS consumptions,
        (SELECT count(*)::int FROM v2.brain_forward_claims) AS claims`)).rows, [{ tickets: 0, consumptions: 0, claims: 0 }]);
    };
    await assertDormantSql();
    await assert.rejects(recovery(signed.files.testPinPath + '.missing').restore(load), { code: 'ENOENT' });
    assert.deepEqual(await inventoryCounts(), { rows: 0, receipts: 0 });

    await writeFile(signed.files.signature, Buffer.alloc(64));
    await assert.rejects(recovery().restore(load), /brain_inventory_signature_invalid/);
    assert.deepEqual(await inventoryCounts(), { rows: 0, receipts: 0 });
    await writeFile(signed.files.signature, signed.signature);
    await writeFile(signed.files.testPinPath, JSON.stringify({ ...signed.pin, inventory_digest: sha256('wrong-digest') }));
    await assert.rejects(recovery().restore(load), /brain_inventory_digest_mismatch/);
    assert.deepEqual(await inventoryCounts(), { rows: 0, receipts: 0 });
    await writeFile(signed.files.testPinPath, JSON.stringify(signed.pin));

    const wrongKey = await signedInventory(inventoryRows, environmentId);
    suite.after(wrongKey.close);
    await writeFile(signed.files.testPinPath, JSON.stringify(wrongKey.pin));
    await assert.rejects(recovery().restore(load), /brain_inventory_signature_invalid/);
    assert.deepEqual(await inventoryCounts(), { rows: 0, receipts: 0 });
    await writeFile(signed.files.testPinPath, JSON.stringify(signed.pin));

    const extraBytes = await signedInventory(inventoryRows, environmentId, Buffer.concat([signed.bytes, Buffer.of(0)]));
    suite.after(extraBytes.close);
    await assert.rejects(recovery(extraBytes.files.testPinPath).restore(request => extraBytes.load(db.inventoryVerifier, request)),
      /brain_inventory_trailing_bytes/);
    assert.deepEqual(await inventoryCounts(), { rows: 0, receipts: 0 });
    const vectorBytes = Buffer.from(inventoryHex, 'hex');
    const firstLength = encodeBrainInventory(environmentId, [inventoryVector[0]]).length;
    const headerLength = firstLength + encodeBrainInventory(environmentId, [inventoryVector[1]]).length - vectorBytes.length;
    const reversed = Buffer.concat([vectorBytes.subarray(0, headerLength), vectorBytes.subarray(firstLength),
      vectorBytes.subarray(headerLength, firstLength)]);
    const unsorted = await signedInventory(inventoryVector, environmentId, reversed);
    suite.after(unsorted.close);
    await assert.rejects(recovery(unsorted.files.testPinPath).restore(request => unsorted.load(db.inventoryVerifier, request)),
      /brain_inventory_row_invalid/);
    assert.deepEqual(await inventoryCounts(), { rows: 0, receipts: 0 });

    let refusedChallenge: InventoryChallenge | undefined;
    await assert.rejects(recovery().restore(request => {
      refusedChallenge = request;
      return Promise.resolve();
    }), /recovery_inventory_proof_mismatch/);
    assert.ok(refusedChallenge);
    assert.deepEqual(await inventoryCounts(), { rows: 0, receipts: 0 });
    // Recovery has released its single connection while the challenge still names a closed gate.
    for (const runtime of [db.recovery, db.app, db.brainBroker, db.brainIngress]) {
      await assert.rejects(signed.load(runtime, refusedChallenge), { code: '42501' });
      await withConnection(runtime, sql => assert.rejects(sql.query('SET ROLE v2_brain_inventory_verifier'), { code: '42501' }));
    }
    await withConnection(db.recovery, async sql => {
      await assert.rejects(sql.query('SELECT v2.complete_registry_restore(0,$1,1)', ['0'.repeat(64)]), { code: '42501' });
      await assert.rejects(sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'), { code: '42501' });
    });
    await assertDormantSql();

    // Execute the actual PG COMMIT, then drop its result at the calling seam.
    const loseCommitAck = (pool: ConnectionPool, nth = 1): ConnectionPool => ({
      end: () => Promise.resolve(),
      async connect() {
        if (nth === 0) throw new Error('fixture_reconnect_unavailable');
        const client = await pool.connect();
        return { ...client, async query(statement, params) {
          // No SQL, including compensation on the original backend, reaches PG after the lost ACK.
          if (nth === 0) throw new Error('fixture_commit_ack_lost');
          const result = await client.query(statement, params);
          if ((statement === 'COMMIT' || statement.startsWith('COMMIT PREPARED')) && --nth === 0) throw new Error('fixture_commit_ack_lost');
          return result;
        } };
      },
    });

    let oldVerifierProof: InventoryProof | undefined;
    const originalProof = await recovery().restore(async request => {
      const badProjection = inventoryRows.map(row => ({ ...row, actor_id: 'd2-wrong-typed-actor' }));
      await withConnection(db.inventoryVerifier, sql => assert.rejects(sql.query(`SELECT v2.load_brain_first_inventory(
        ARRAY(SELECT jsonb_populate_record(NULL::v2.brain_inventory_row,value) FROM jsonb_array_elements($1::jsonb)),
        $2,$3,$4,$5,$6,$7,$8,$9,$10)`, [JSON.stringify(badProjection), environmentId, inventory, badProjection.length,
        signed.pin.key_id, signed.signature, request.incarnation, request.head.sequence, request.head.hash, request.challenge]),
      /brain_inventory_proof_mismatch/));
      assert.deepEqual(await inventoryCounts(), { rows: 0, receipts: 0 });
      let peer: Promise<InventoryProof> | undefined;
      const holder: ConnectionPool = { ...db.inventoryVerifier, async connect() {
        const client = await db.inventoryVerifier.connect();
        const pid = (await client.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid;
        return { ...client, async query(statement, params) {
          if (statement === 'COMMIT') {
            peer = load(request);
            void peer.catch(() => undefined);
            // The first loader still holds the gate row. Require the other verifier PID to wait on it.
            await waitForLock('lock_brain_inventory_gate', Number(pid));
          }
          return client.query(statement, params);
        } };
      } };
      const first = await signed.load(holder, request);
      const second = await peer;
      assert.deepEqual(first, second);
      assert.deepEqual(await load(request), first);
      oldVerifierProof = first;
      return first;
    });
    assert.ok(oldVerifierProof);
    assert.deepEqual((await inspect(`SELECT proof_id,environment_id,inventory_digest,row_count::int AS row_count,key_id,
      signature,verifier_login,incarnation::int AS incarnation,journal_sequence::int AS journal_sequence,journal_hash,challenge
      FROM v2.brain_inventory_receipts WHERE proof_id=$1`, [originalProof.proofId])).rows, [{
      proof_id: originalProof.proofId, environment_id: environmentId, inventory_digest: inventory,
      row_count: 2, key_id: signed.pin.key_id, signature: signed.signature, verifier_login: 'v2_brain_inventory_verifier_fixture',
      incarnation: originalProof.incarnation, journal_sequence: originalProof.head.sequence,
      journal_hash: originalProof.head.hash, challenge: originalProof.challenge,
    }]);
    assert.deepEqual((await inspect(`SELECT has_column_privilege(role,'v2.recovery_gate','brain_issuance_proof_id','UPDATE') AS writable
      FROM unnest(ARRAY['v2_recovery','v2_brain_inventory_verifier','v2_app','v2_brain_broker','v2_brain_ingress']) AS roles(role)`)).rows,
    Array.from({ length: 5 }, () => ({ writable: false })));
    assert.deepEqual(await inventoryCounts(), { rows: 2, receipts: 1 });
    await assert.rejects(run('d2-pending-open', { sqlOnly: true }), /denial_authority_unavailable/);
    await assertDormantSql();
    await assert.rejects(recovery(signed.files.testPinPath, loseCommitAck(db.recovery, 3)).restore(load), /fixture_commit_ack_lost/);
    assert.deepEqual((await inspect(`SELECT is_open,restore_required,brain_inventory_proof_id IS NOT NULL AS staged
      FROM v2.recovery_gate WHERE singleton`)).rows, [{ is_open: false, restore_required: true, staged: true }]);
    await assert.rejects(run('d2-lost-stage-ack', { sqlOnly: true }), /denial_authority_unavailable/);
    await assertDormantSql();
    await assert.rejects(recovery().confirmRestore(originalProof), /recovery_inventory_proof_mismatch/);
    const acknowledged = await recovery().restore(load);
    await assert.rejects(recovery().confirmRestore({ ...acknowledged, confirmationKey: uuid() }), /recovery_inventory_proof_mismatch/);
    await recovery().confirmRestore(acknowledged);
    await recovery().confirmRestore(acknowledged);
    assert.equal(await run('d2-no-ingress', { sqlOnly: true }), undefined, 'signed mappings alone cannot activate D2');
    await assertDormantSql();

    // Simulate an independently approved D2b deployment only in the positive controls.
    const approveDeployment = (proof: InventoryProof) =>
      inspect('UPDATE v2.recovery_gate SET brain_issuance_proof_id=$1 WHERE singleton', [proof.proofId]);
    await approveDeployment(acknowledged);
    assert.equal(await run('d2-outside-inventory', { reader: readerOutside, sqlOnly: true }), undefined);
    assert.equal(await run('d2-wrong-deployment-digest', { inventoryDigest: sha256('wrong-deployment'), sqlOnly: true }), undefined);
    assert.equal(await run('d2-old-receipt', { reuseDecision: sha256('d2-exact-brain-receipt') }), undefined,
      'an exact receipt from a committed transaction cannot mint a ticket');
    const audited = await counts();
    assert.equal(await run('d2-empty-audit-replay', { reuseDecision: sha256('d2-empty') }), undefined);
    assert.deepEqual(await counts(), audited, 'the retained allow/binding cannot mint after commissioning');
    assert.equal(await run('d2-wrong-delivery', { delivery: 'other-delivery' }), undefined);
    assert.equal(await run('d2-wrong-generation', { generation: 2 }), undefined);
    assert.equal(await run('d2-ordinary-receipt', { ordinary: true }), undefined);
    const before = await counts();
    await assert.rejects(run('d2-aborted', { rollback: true }), /forced_credential_rollback/);
    assert.deepEqual(await counts(), before);
    const valid = await run('d2-issue');
    assert.ok(typeof valid === 'string', 'one participant receipt must mint one ticket');
    assert.deepEqual(await counts(), { allows: Number(before?.allows) + 1, bindings: Number(before?.bindings) + 1, tickets: 1 });
    assert.equal(await run('d2-mint-replay'), undefined, 'a new receipt does not renew the turn budget');

    const consume = async (workload: string, invocationDigest: string, digest = valid, login: string | null = 'v2_app_fixture') => {
      const head = await proof();
      return withConnection(db.brainBroker, sql => sql.query(
        'SELECT consume_id FROM v2.consume_brain_read_ticket_v2($1,$2,$3,$4,jsonb_populate_record(NULL::v2.brain_read_head,$5))',
        [digest, workload, login, invocationDigest, head]));
    };
    const invocationDigest = brainInvocationDigest(invocation);
    assert.equal((await consume('other-workload', invocationDigest)).rowCount, 0);
    assert.equal((await consume('d2-worker-workload', invocationDigest, valid, null)).rowCount, 0);
    assert.equal((await consume('d2-worker-workload', invocationDigest, valid, 'V2_APP_FIXTURE')).rowCount, 0);
    assert.equal((await consume('d2-worker-workload', brainInvocationDigest({ ...invocation, callerScopeId: productBScopeId }))).rowCount, 0);
    await inspect('UPDATE v2.identity_bindings SET active=false WHERE channel=$1 AND external_digest=$2',
      ['worker', sha256(readerA.externalId)]);
    try {
      assert.equal((await consume('d2-worker-workload', invocationDigest)).rowCount, 0, 'actor identity is no longer live');
    } finally {
      await inspect('UPDATE v2.identity_bindings SET active=true WHERE channel=$1 AND external_digest=$2',
        ['worker', sha256(readerA.externalId)]);
    }
    assert.equal((await consume('d2-worker-workload', brainInvocationDigest({ ...invocation, deliveryAttemptId: 'other' }))).rowCount, 0);
    await inspect('GRANT v2_app TO v2_brain_broker_fixture');
    try {
      assert.equal((await consume('d2-worker-workload', invocationDigest)).rowCount, 0, 'a broker that inherits app must be refused');
    } finally {
      await inspect('REVOKE v2_app FROM v2_brain_broker_fixture');
    }
    const raced = await Promise.all([consume('d2-worker-workload', invocationDigest), consume('d2-worker-workload', invocationDigest)]);
    assert.deepEqual(raced.map(result => result.rowCount).sort(), [0, 1]);
    const consumeId = raced.find(result => result.rowCount === 1)?.rows[0]?.consume_id;
    assert.equal((await consume('d2-worker-workload', invocationDigest)).rowCount, 0);

    const handle = sha256(randomBytes(32));
    const fixtureToken = randomBytes(32).toString('base64url');
    const fingerprint = sha256(fixtureToken);
    const commit = async (observed: string, consumed = consumeId, handleDigest = handle) => {
      const head = await proof();
      return withConnection(db.brainBroker, sql => sql.query(`SELECT v2.commit_brain_jwt_issue($1,$2,$3,$4,$5,
        jsonb_populate_record(NULL::v2.brain_read_head,$6)) IS NOT NULL AS issued`,
      [consumed, observed, fingerprint, new Date(Date.now() + 40_000), handleDigest, head]));
    };
    assert.equal((await commit(uuid())).rows[0]?.issued, false);
    assert.equal((await commit(native)).rows[0]?.issued, true);
    assert.equal((await commit(native, consumeId, sha256(randomBytes(32)))).rows[0]?.issued, false);

    const nonce = sha256(randomBytes(32));
    const requestBinding = { head: await proof(), request_id: 'd2-request', invocation_digest: invocationDigest,
      correlation_id: correlationId, jwt_fingerprint: fingerprint, origin: 'https://cognee-fixture.invalid',
      method: 'POST', path: '/api/v1/search', dataset_id: route3.datasetId, query_digest: sha256('synthetic query'),
      search_mode: 'CHUNKS', top_k: 1, deadline: deadline.toISOString() };
    const claimSql = `SELECT * FROM v2.claim_brain_forward_v2($1,$2,'v2_app_fixture',
      jsonb_populate_record(NULL::v2.brain_forward_request,$3),$4,$5)`;
    const lockSql = 'SELECT v2.lock_brain_forward($1,$2,jsonb_populate_record(NULL::v2.brain_forward_request,$3)) IS NOT NULL AS ready';
    const claim = async (xid: unknown, forward = requestBinding, nonceDigest = nonce, handleDigest = handle) =>
      withConnection(db.brainIngress, sql => sql.query(claimSql, [handleDigest, 'd2-worker-workload', forward, nonceDigest, xid]));
    let claimId: unknown;
    let exclusiveFence: Promise<unknown> | undefined;
    await withConnection(db.brainIngress, dispatch => transaction(dispatch, async sql => {
      const xid = (await sql.query('SELECT pg_current_xact_id()::text AS xid')).rows[0]?.xid;
      assert.equal((await claim(xid, { ...requestBinding, dataset_id: uuid() })).rows[0]?.claim_id, undefined);
      claimId = (await claim(xid)).rows[0]?.claim_id;
      assert.ok(typeof claimId === 'string');
      assert.equal((await claim(xid, requestBinding, sha256(randomBytes(32)))).rows[0]?.claim_id, undefined,
        'a fresh nonce cannot reclaim an already spent handle');
      assert.equal((await sql.query(lockSql, [claimId, nonce, requestBinding])).rows[0]?.ready, true);
      exclusiveFence = withConnection(db.recovery, fence => fence.query(`SELECT singleton FROM v2.recovery_gate
        WHERE singleton FOR UPDATE /* d2-revoke-exclusive-fence */`));
      void exclusiveFence.catch(() => undefined);
      await waitForLock('d2-revoke-exclusive-fence');
    }));
    await exclusiveFence;
    assert.equal((await withConnection(db.brainIngress, sql => sql.query(lockSql, [claimId, nonce, requestBinding]))).rows[0]?.ready, false);
    const safeAudit = await engine.run(db.owner, reasonRead,
      sql => sql.query('SELECT * FROM v2.read_brain_issuance_audit($1,$2)', [companyScopeId, brainId]));
    assert.deepEqual(safeAudit.rows.map(row => row.phase).sort(), ['forward_claimed','jwt_issued','ticket_consumed','ticket_issued']);
    assert.deepEqual(Object.keys(safeAudit.rows[0] ?? {}).sort(),
      ['credential_epoch','event_id','generation','grant_epoch','phase','recorded_at']);
    const acquire = async (activityId: string, opts: {
      reader?: typeof readerA; raw?: Uint8Array; pool?: ConnectionPool; expires?: Date;
    } = {}) => {
      const value = { ...invocation, activityId };
      const hash = brainInvocationDigest(value);
      const ticket = await run('d2-' + activityId, { activityId, ...opts });
      assert.ok(ticket, 'a fresh invocation must mint a ticket');
      return { ticket, hash, binding: { ...requestBinding, head: await proof(), request_id: uuid(),
        invocation_digest: hash, correlation_id: receiptFor(activityId, value, ref).correlationId,
        deadline: (opts.expires ?? deadline).toISOString() } };
    };
    const mintConsumed = async (activityId: string, reader?: typeof readerA) => {
      const phase = await acquire(activityId, reader && { reader });
      const consumed = (await consume('d2-worker-workload', phase.hash, phase.ticket)).rows[0]?.consume_id;
      assert.ok(typeof consumed === 'string');
      return { ...phase, consumed };
    };

    await suite.test('F-01 consume and Control serialize on the worker roster row', async race => {
      // Observe another login's blocked query while the admin pool has its sole client checked out.
      const observer = db.openLockObserver(race);
      const rebind = `UPDATE v2.brain_read_worker_logins SET environment_id=$1
        WHERE login_name='v2_app_fixture' /* f01-roster-rebind */`;
      try {
        const stale = await acquire('f01-rebind-first', { expires: new Date(Date.now() + 30_000) });
        await withConnection(db.admin, async holder => {
          let pending: ReturnType<typeof consume> | undefined;
          try {
            await holder.query('BEGIN');
            const { rows } = await holder.query('SELECT pg_backend_pid() AS pid');
            assert.equal((await holder.query(rebind, ['other-env'])).rowCount, 1);
            pending = consume('d2-worker-workload', stale.hash, stale.ticket);
            void pending.catch(() => undefined);
            await waitForLock('consume_brain_read_ticket_v2', Number(rows[0]?.pid), observer);
            await holder.query('COMMIT');
            assert.equal((await pending).rowCount, 0, 'consume rechecks the tuple after Control commits');
          } finally {
            await holder.query('ROLLBACK').catch(() => undefined);
            await pending?.catch(() => undefined);
          }
        });
        assert.equal((await inspect(rebind, [environmentId])).rowCount, 1);
        const live = await acquire('f01-consume-first', { expires: new Date(Date.now() + 30_000) });
        const head = await proof();
        let pending: ReturnType<typeof inspect> | undefined;
        try {
          await withConnection(db.brainBroker, holder => transaction(holder, async sql => {
            const { rows } = await sql.query('SELECT pg_backend_pid() AS pid');
            const result = await sql.query(`SELECT consume_id FROM v2.consume_brain_read_ticket_v2($1,'d2-worker-workload',
              'v2_app_fixture',$2,jsonb_populate_record(NULL::v2.brain_read_head,$3))`, [live.ticket, live.hash, head]);
            assert.equal(result.rowCount, 1);
            pending = inspect(rebind, ['other-env']);
            void pending.catch(() => undefined);
            await waitForLock('f01-roster-rebind', Number(rows[0]?.pid), observer);
          }));
          assert.equal((await pending)?.rowCount, 1, 'Control can rebind after consume commits');
        } finally {
          await pending?.catch(() => undefined);
        }
      } finally {
        assert.equal((await inspect(rebind, [environmentId])).rowCount, 1);
      }
    });

    const mintIssued = async (activityId: string, reader?: typeof readerA) => {
      const phase = await mintConsumed(activityId, reader);
      const handle = sha256(randomBytes(32));
      assert.equal((await commit(reader === readerB ? nativeB : native, phase.consumed, handle)).rows[0]?.issued, true);
      return { ...phase, handle };
    };

    const brokerLogin = 'SET LOCAL SESSION AUTHORIZATION v2_brain_broker_fixture';
    const ingressLogin = 'SET LOCAL SESSION AUTHORIZATION v2_brain_ingress_fixture';
    const mutantConsume = async (sql: Sql, ticket: string, digest: string) => {
      await sql.query(brokerLogin);
      const result = await sql.query(`SELECT consume_id FROM v2.consume_brain_read_ticket_v2($1,'d2-worker-workload','v2_app_fixture',$2,
        jsonb_populate_record(NULL::v2.brain_read_head,$3))`, [ticket, digest, await proof()]);
      return result.rowCount === 1;
    };
    const mutantJwt = async (sql: Sql, consumed: unknown) => {
      await sql.query(brokerLogin);
      const result = await sql.query(`SELECT v2.commit_brain_jwt_issue($1,$2,$3,$4,$5,
        jsonb_populate_record(NULL::v2.brain_read_head,$6)) IS NOT NULL AS issued`,
      [consumed, native, fingerprint, new Date(Date.now() + 40_000), sha256(randomBytes(32)), await proof()]);
      return result.rows[0]?.issued === true;
    };

    await suite.test('F-06 PG mutation evidence for binding, generation and phase replay', async mt => {
      const phase = await acquire('mutant-unspent');
      const check = (id: string, assertion: string, guard: ReturnType<typeof functionGuard>, probe: (sql: Sql) => Promise<boolean>) =>
        provePgMutant(mt, db.admin, id, assertion, [guard], probe);
      await check('tenant', 'foreign caller scope receives zero mappings',
        functionGuard('consume_brain_read_ticket_v2', [['AND t.invocation_digest_v1 = invocation_digest', '']]),
        sql => mutantConsume(sql, phase.ticket, brainInvocationDigest({ ...invocation,
          activityId: 'mutant-unspent', callerScopeId: productBScopeId })));
      // F-01 FAIL-before on real PostgreSQL: a peer pinned to another login (a stale pin after the
      // workload moved) presents this workload's valid ticket. Only the 0036 login predicate refuses it.
      await check('peer-login', 'stale peer login receives zero mappings',
        functionGuard('consume_brain_read_ticket_v2', [['AND t.worker_login::text COLLATE "C" = peer_worker_login COLLATE "C"', '']]),
        async sql => {
          await sql.query(brokerLogin);
          const result = await sql.query(`SELECT consume_id FROM v2.consume_brain_read_ticket_v2($1,'d2-worker-workload',
            'v2_stale_pin_fixture',$2,jsonb_populate_record(NULL::v2.brain_read_head,$3))`, [phase.ticket, phase.hash, await proof()]);
          return result.rowCount === 1;
        });
      await check('actor', 'inactive actor receives zero mappings',
        functionGuard('brain_issuance_live', [['AND b.active AND', 'AND']]), async sql => {
          assert.equal((await sql.query("UPDATE v2.identity_bindings SET active=false WHERE channel='worker' AND external_digest=$1",
            [sha256(readerA.externalId)])).rowCount, 1);
          return mutantConsume(sql, phase.ticket, phase.hash);
        });
      await check('live-grant', 'stale grant epoch receives zero mappings',
        functionGuard('brain_registry_target_cohort_authorized', [[
          `AND v2.live_grant(target_brain_scope,target_grant,target_grant_revision,target_grant_epoch,
      target_actor,target_principal,caller_scope,'brain',target_brain,'read','reason')`, '',
        ]]), async sql => {
          assert.equal((await sql.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
            [companyScopeId, ref.grantId])).rowCount, 1);
          return mutantConsume(sql, phase.ticket, phase.hash);
        });

      const expected = await expectation();
      const mutantIssue = async (sql: Sql, activityId: string, generation: number, activeWorker: TenantContext) => {
        const row = { ...invocation, activityId };
        const receipt = receiptFor('mutant-issue-' + activityId, row, ref);
        await sql.query('SET LOCAL SESSION AUTHORIZATION v2_app_fixture');
        await asRole(sql, 'v2_app', activeWorker);
        await writeReceipt(sql, receipt, ref, row);
        const result = await sql.query(`SELECT v2.issue_brain_read_ticket($1,jsonb_populate_record(NULL::v2.brain_read_invocation,$2),
          jsonb_populate_record(NULL::v2.brain_read_expectation,$3),$4,$5) IS NOT NULL AS issued`,
        [receipt.decisionId, brainInvocationRow(row), { ...expected, generation }, sha256(randomBytes(32)), deadline]);
        return result.rows[0]?.issued === true;
      };
      const identity = { ...temporal, activityId: 'mutant-generation' };
      const freshWorker = await principals.resolve(canonicalDigest(identity), gogo);
      await check('generation', 'wrong expected generation receives zero tickets',
        functionGuard('issue_brain_read_ticket', [
          ['SELECT r.endpoint_id,r.provider_instance', 'SELECT r.generation,r.endpoint_id,r.provider_instance'],
          ['expected_binding.generation,expected_binding.dataset_id', 'r.generation,expected_binding.dataset_id'],
          ['t.generation := expected_binding.generation', 't.generation := mapping.generation'],
        ]), sql => mutantIssue(sql, identity.activityId, 2, freshWorker));
      await check('replay-issue', 'spent invocation receives zero new tickets',
        uniqueGuard('brain_read_tickets', 'registry_incarnation'), sql => mutantIssue(sql, temporal.activityId, 3, worker));
      await check('replay-consume', 'spent ticket receives zero new consumptions',
        uniqueGuard('brain_ticket_consumptions', 'ticket_id'), sql => mutantConsume(sql, valid, invocationDigest));
      await check('replay-jwt', 'spent consumption receives zero new issuances',
        uniqueGuard('brain_jwt_issuances', 'consume_id'), sql => mutantJwt(sql, consumeId));
      await withConnection(db.brainIngress, dispatch => transaction(dispatch, async sql => {
        const xid = (await sql.query('SELECT pg_current_xact_id()::text AS xid')).rows[0]?.xid;
        await check('replay-claim', 'spent handle receives zero claims with fresh nonce and dispatch XID',
          uniqueGuard('brain_forward_claims', 'issuance_id'), async probe => {
            await probe.query(ingressLogin);
            return (await probe.query(claimSql, [handle, 'd2-worker-workload', requestBinding, sha256(randomBytes(32)), xid])).rowCount === 1;
          });
      }));
      await check('dispatch-xid', 'different dispatch XID receives no send permission',
        functionGuard('lock_brain_forward', [['f.dispatch_xid = pg_current_xact_id() AND', '']]), async sql => {
          await sql.query(ingressLogin);
          return (await sql.query(lockSql, [claimId, nonce, requestBinding])).rows[0]?.ready === true;
        });
      assert.equal((await consume('d2-worker-workload', phase.hash, phase.ticket)).rowCount, 1);
    });

    await suite.test('F-06 concurrent settle wins before consume and blocks that turn', async () => {
      const activityId = 'settle-wins';
      const phase = await acquire(activityId);
      const holder = await db.app.connect();
      let pending: ReturnType<typeof consume> | undefined;
      try {
        await holder.query('BEGIN');
        await asRole(holder, 'v2_app');
        await holder.query(`INSERT INTO v2.brain_turn_records
          (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id,delivery_attempt_id,outcome,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'none','{"kind":"none"}')`,
        [callerScopeId, invocation.goalId, invocation.workflowId, invocation.runId, activityId,
          invocation.attempt, invocation.participantId, invocation.deliveryAttemptId]);
        pending = consume('d2-worker-workload', phase.hash, phase.ticket);
        void pending.catch(() => undefined);
        await waitForLock('consume_brain_read_ticket_v2');
        await holder.query('COMMIT');
        assert.equal((await pending).rowCount, 0, 'the settled-turn guard is rechecked after acquiring the lock');
      } finally {
        await holder.query('ROLLBACK').catch(() => undefined);
        holder.release();
        await pending?.catch(() => undefined);
      }
      await provePgMutant(suite, db.admin, 'settled-turn', 'settled invocation receives zero mappings', [
        functionGuard('brain_issuance_live', [['WHERE (turn.scope_id', 'WHERE false AND (turn.scope_id']]),
      ], sql => mutantConsume(sql, phase.ticket, phase.hash));
      await mintConsumed('settle-other-turn');
    });

    const origin = 'https://cognee-fixture.invalid';
    const otherOrigin = 'https://second-fixture.invalid';
    const endpointPin = { providerInstance: route3.providerInstance, endpointId: route3.endpointId, origin };
    const requestForIngress = (phase: Awaited<ReturnType<typeof acquire>>, requestOrigin = origin) => ({
      origin: requestOrigin, deadline: Date.parse(phase.binding.deadline), method: 'POST' as const, path: '/api/v1/search' as const,
      correlationId: phase.binding.correlation_id, invocationDigest: phase.hash,
      body: { datasetIds: [route3.datasetId] as [string], searchType: 'CHUNKS', queryText: 'synthetic query', topK: 1 },
    });
    const peerA = { workerLogin: 'v2_app_fixture', workloadId: 'd2-worker-workload' };
    const directory = await mkdtemp('/tmp/v2-dispatch-');
    suite.after(() => rm(directory, { recursive: true, force: true }));
    const journal = fileDispatchJournal(directory);
    const database = (await inspect('SELECT current_database() AS db')).rows[0]?.db;
    assert.equal(typeof database, 'string');
    const scope = { database: String(database), owner: 'v2_brain_ingress_fixture',
      deployId: randomUUID(), runId: randomUUID(), instanceId: randomUUID() };
    const dispatchFor = (pool: ConnectionPool, sink: DispatchJournal = journal,
      options: { maxInFlight?: number; scope?: typeof scope; create?: typeof createPreparedDispatch } = {}) =>
      (options.create ?? createPreparedDispatch)({
        pool, scope: options.scope ?? scope, journal: sink, maxInFlight: options.maxInFlight ?? 2,
        allocateSender: () => {
          const senderId = randomUUID();
          return Promise.resolve({ senderId, cgroup: '/fixture/' + senderId });
        },
      });
    const dispatch = dispatchFor(db.brainIngress);
    // The fixture sender has no native guard. Use one monotonic source for its synthetic clock samples.
    const dispatchClock: DispatchClock = { domain: 'CLOCK_MONOTONIC', nowMs: () => performance.now() };
    await suite.test('D2b-1 process, mTLS Unix socket, PostgreSQL and native HTTPS', { timeout: 90_000 }, async ipc => {
      const password = randomBytes(24).toString('hex');
      await inspect(`CREATE ROLE v2_d2b_other_fixture LOGIN NOINHERIT IN ROLE v2_app PASSWORD '${password}'`);
      const workerUri = new URL(db.brainBrokerUri);
      workerUri.username = 'v2_d2b_other_fixture';
      workerUri.password = password;
      await inspect("INSERT INTO v2.brain_read_worker_logins VALUES ('v2_d2b_other_fixture',$1,'other-workload')", [environmentId]);
      const roster = (await inspect(`SELECT environment_id AS environment, login_name AS "workerLogin", workload_id AS "workloadId"
        FROM v2.brain_read_worker_logins ORDER BY login_name`)).rows.map(row => ({
        environment: String(row.environment), workerLogin: String(row.workerLogin), workloadId: String(row.workloadId),
      }));
      const ipcDeadline = new Date(Date.now() + 100_000);
      const activityId = 'd2b-ipc-positive';
      const committedInvocation = { ...invocation, activityId };
      let reboundPhase: Awaited<ReturnType<typeof acquire>> | undefined;
      await brokerRpcCases(ipc, {
        environment: environmentId, workerLogin: 'v2_app_fixture', roster,
        subject: native, providerInstance: route3.providerInstance, endpointId: route3.endpointId, inventoryDigest: inventory,
        head: await db.journal.head(), postgresUri: db.brainBrokerUri,
        ticket: async (label, raw, expires) => (await acquire('d2b-ipc-' + label, { raw, expires: expires ?? ipcDeadline })).hash,
        rebindTicket: async raw => {
          await withConnection(db.admin, client => transaction(client, async sql => {
            assert.equal((await sql.query("DELETE FROM v2.brain_read_worker_logins WHERE login_name='v2_app_fixture'")).rowCount, 1);
            assert.equal((await sql.query(`UPDATE v2.brain_read_worker_logins SET workload_id='d2-worker-workload'
              WHERE login_name='v2_d2b_other_fixture'`)).rowCount, 1);
          }));
          // Release the last pool slot before claimRebound opens its ingress pool.
          const workerB = postgresPool(workerUri.toString(), 1);
          let phase: Awaited<ReturnType<typeof acquire>>;
          try {
            phase = await acquire('f01-worker-reassignment', { raw, pool: workerB, expires: new Date(Date.now() + 45_000) });
          } finally {
            await workerB.end();
          }
          reboundPhase = phase;
          const { rows } = await inspect('SELECT worker_login::text FROM v2.brain_read_tickets WHERE ticket_digest=$1', [phase.ticket]);
          assert.deepEqual(rows, [{ worker_login: 'v2_d2b_other_fixture' }]);
          return phase.hash;
        },
        restoreRoster: () => withConnection(db.admin, client => transaction(client, async sql => {
          await sql.query("UPDATE v2.brain_read_worker_logins SET workload_id='other-workload' WHERE login_name='v2_d2b_other_fixture'");
          await sql.query(`INSERT INTO v2.brain_read_worker_logins VALUES ('v2_app_fixture',$1,'d2-worker-workload')
            ON CONFLICT (login_name) DO NOTHING`, [environmentId]);
        })),
        claimRebound: async (_phase, material, pki) => {
          const phase = reboundPhase;
          assert.ok(phase);
          const brainClaim = db.openBrainClaim(ipc);
          const peerB = { ...peerA, workerLogin: 'v2_d2b_other_fixture' };
          const path = directory + '/ingress.sock';
          let sends = 0;
          const bearer = 'Bearer ' + material.jwt;
          const forward = createBrainIngress({
            dispatchClock,
            dispatch, claimPool: brainClaim, denials: db.journal, inventoryDigest: inventory, endpoints: [endpointPin],
            prepare: () => Promise.resolve({
              close() {},
              handoff: () => {
                sends++;
                return Promise.resolve({ response: Promise.resolve(new Response(null, { status: 204 })) });
              },
            }),
          });
          const pin = { ...pki.trust, ...pki.wrongBroker, path, environment: environmentId,
            workers: [
              { ...peerA, uri: 'urn:gogo:worker', environment: environmentId, caFingerprint: pki.trust.caFingerprint },
              { ...peerB, uri: 'urn:gogo:other-workload', environment: environmentId, caFingerprint: pki.trust.caFingerprint },
            ],
          };
          const listener = await listenBrainIngress({ pin, openApiPins: [], search: forward });
          const handleDigest = sha256(material.handle);
          const claims = async () => (await inspect(`SELECT f.claim_id FROM v2.brain_forward_claims f
            JOIN v2.brain_jwt_issuances j USING (issuance_id) WHERE j.handle_digest=$1`, [handleDigest])).rowCount;
          const workerClient = (credentials: typeof pki.worker) =>
            createBrainIngressClient({ ...pki.trust, ...credentials, path, ingressUri: 'urn:gogo:ingress' });
          try {
            const request = requestForIngress(phase);
            await assert.rejects(workerClient(pki.worker).search(request, material.handle, bearer, ipc.signal),
              { message: 'brain_read_denied' });
            assert.equal(sends, 0, 'cert A with handle B sends zero searches');
            assert.equal(await claims(), 0, 'cert A with handle B persists zero claims');
            const binding = { ...phase.binding, jwt_fingerprint: sha256(material.jwt) };
            await withConnection(db.brainIngress, client => transaction(client, async sql => {
              const xid = (await sql.query('SELECT pg_current_xact_id()::text AS xid')).rows[0]?.xid;
              await provePgMutant(ipc, db.admin, 'ingress-peer-login', 'stale ingress login receives zero claims', [
                functionGuard('claim_brain_forward_v2', [['AND t.worker_login::text COLLATE "C" = peer_worker_login COLLATE "C"', '']]),
              ], async probe => {
                await probe.query('SET LOCAL SESSION AUTHORIZATION v2_brain_ingress_fixture');
                return (await probe.query(claimSql, [handleDigest, peerA.workloadId, binding, sha256(randomBytes(32)), xid])).rowCount === 1;
              });
            }));
            assert.equal((await workerClient(pki.wrongWorkload).search(request, material.handle, bearer, ipc.signal)).status, 204);
            assert.equal(sends, 1);
            assert.equal(await claims(), 1);
          } finally {
            await listener.close();
          }
        },
        presentPositive: async (phase, client, signal) => {
          const identity = { ...temporal, activityId };
          const ipcWorker = await principals.resolve(canonicalDigest(identity), gogo);
          const receipt = receiptFor('d2b-ipc-positive', committedInvocation, ref);
          const ticket = await engine.run(ipcWorker, reasonRead, async sql => {
            await writeReceipt(sql, receipt, ref, committedInvocation);
            const facts = await readBrainRegistrations(sql, ipcWorker, organization, brainId, signal);
            assert.ok(facts.registry);
            return issueBrainReadTicket(sql, receipt.decisionId, committedInvocation, {
              queryDigest: sha256('synthetic query'), mode: 'CHUNKS', topK: 1, deadline: ipcDeadline.getTime(),
            }, facts.registry, inventory, signal);
          });
          return presentBrainReadTicket(ticket, subject.principalId, signal, (raw, hash) => {
            phase.raw.set(raw);
            phase.hash = hash;
            return client(raw, hash, signal);
          });
        },
        claimTwice: async (phase, material) => {
          const binding = { ...requestBinding, head: await proof(), request_id: uuid(), invocation_digest: phase.hash,
            correlation_id: receiptFor(activityId, committedInvocation, ref).correlationId,
            jwt_fingerprint: sha256(material.jwt), deadline: ipcDeadline.toISOString() };
          await withConnection(db.brainIngress, client => transaction(client, async sql => {
            const xid = (await sql.query('SELECT pg_current_xact_id()::text AS xid')).rows[0]?.xid;
            const once = await claim(xid, binding, sha256(randomBytes(32)), sha256(material.handle));
            assert.equal(once.rowCount, 1);
          }));
          await withConnection(db.brainIngress, client => transaction(client, async sql => {
            const xid = (await sql.query('SELECT pg_current_xact_id()::text AS xid')).rows[0]?.xid;
            const replay = await claim(xid, { ...binding, request_id: uuid() }, sha256(randomBytes(32)), sha256(material.handle));
            assert.equal(replay.rowCount, 0, 'fresh dispatch transaction and nonce cannot reclaim handle');
          }));
        },
        issueCounts: async phase => {
          const { rows } = await inspect(`SELECT count(c.consume_id)::int AS consumed, count(j.issuance_id)::int AS issued
            FROM v2.brain_read_tickets t JOIN v2.brain_ticket_consumptions c USING (ticket_id)
            LEFT JOIN v2.brain_jwt_issuances j USING (consume_id) WHERE t.ticket_digest=$1`, [sha256(phase.raw)]);
          return { consumed: Number(rows[0]?.consumed), issued: Number(rows[0]?.issued) };
        },
      });
    });

    const brainClaim = db.openBrainClaim(suite);
    const payload = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const nativeJwt = (nativeId: string, expiresAt = Math.floor(Date.now() / 1_000) + 45) => [
      payload({ alg: 'HS256' }), payload({ sub: nativeId, aud: 'd2-fixture', exp: expiresAt }), 'fixture',
    ].join('.');
    const brokerFor = (pool: ConnectionPool, login: () => Promise<string>, nativeId = native, afterLogin?: () => Promise<void>) =>
      createBrainCredentialBroker({
        pool, denials: db.journal, inventoryDigest: inventory, authenticate: () => Promise.resolve({ workerLogin: 'v2_app_fixture', workloadId: 'd2-worker-workload' }),
        endpoints: [{ ...endpointPin, audience: 'd2-fixture', login, async self() {
          await afterLogin?.();
          return { id: nativeId, is_superuser: false, is_active: true };
        } }],
      });
    await suite.test('D2 missing deployment approval fences valid SQL material and provider I/O', async () => {
      const raw = randomBytes(32);
      const issued = await acquire('dormant-issued', { raw });
      const consumed = await mintConsumed('dormant-consumed');
      const jwt = await mintIssued('dormant-handle');
      const checkpoint = await counts();
      let logins = 0;
      let sends = 0;
      const broker = brokerFor(db.brainBroker, () => {
        logins++;
        return Promise.resolve(nativeJwt(native));
      });
      const forward = createBrainIngress({
        dispatchClock,
        dispatch, claimPool: brainClaim, denials: db.journal,
        inventoryDigest: inventory, endpoints: [endpointPin],
        prepare: () => {
          sends++;
          return assert.fail('dormant ingress must deny before transport preparation');
        },
      });
      // Supply the real handle preimage for the RPC and direct SQL paths.
      const rawHandle = randomBytes(32);
      const rpc = await mintConsumed('dormant-rpc-handle');
      assert.equal((await commit(native, rpc.consumed, sha256(rawHandle))).rows[0]?.issued, true);
      await inspect('UPDATE v2.recovery_gate SET brain_issuance_proof_id=NULL WHERE singleton');
      try {
        assert.equal(await run('d2-dormant-sql', { activityId: 'dormant-issue', sqlOnly: true }), undefined);
        assert.equal((await consume('d2-worker-workload', issued.hash, issued.ticket)).rowCount, 0);
        assert.equal((await commit(native, consumed.consumed)).rows[0]?.issued, false);
        await withConnection(db.brainIngress, dispatch => transaction(dispatch, async sql => {
          const xid = (await sql.query('SELECT pg_current_xact_id()::text AS xid')).rows[0]?.xid;
          assert.equal((await claim(xid, jwt.binding, sha256(randomBytes(32)), jwt.handle)).rowCount, 0);
        }));
        await assert.rejects(broker(null, raw, issued.hash, suite.signal), { message: 'brain_read_denied' });
        await assert.rejects(forward(peerA, requestForIngress(rpc), rawHandle, 'Bearer ' + fixtureToken, suite.signal),
          { message: 'brain_read_denied' });
        assert.deepEqual([logins, sends], [0, 0]);
        // The fixture created one RPC ticket before pulling deployment approval.
        assert.equal((await counts())?.tickets, Number(checkpoint?.tickets) + 1);
      } finally {
        raw.fill(0);
        rawHandle.fill(0);
        await approveDeployment(acknowledged);
      }
    });

    await suite.test('F-02 same allowlist, two endpoints, wrong pinned origin burns the handle with zero sends', async () => {
      const raw = randomBytes(32);
      const phase = await acquire('pin-mismatch', { raw });
      const broker = brokerFor(db.brainBroker, () => Promise.resolve(nativeJwt(native)));
      const material = await broker(null, raw, phase.hash, suite.signal);
      const forward = createBrainIngress({
        dispatchClock,
        dispatch, claimPool: brainClaim, denials: db.journal, inventoryDigest: inventory,
        endpoints: [endpointPin, { ...endpointPin, endpointId: 'other-endpoint', origin: otherOrigin }],

        prepare: () => assert.fail('zero prepares and zero sends for mismatched pin or replay'),
      });
      await assert.rejects(forward(peerA, requestForIngress(phase, otherOrigin), material.handle, 'Bearer ' + material.jwt, suite.signal),
        { message: 'brain_read_denied' });
      await assert.rejects(forward(peerA, requestForIngress(phase), material.handle, 'Bearer ' + material.jwt, suite.signal),
        { message: 'brain_read_denied' });
    });

    await suite.test('F-04 PG handoff deadline is the shorter ticket or JWT expiry', async () => {
      for (const shorter of ['ticket', 'jwt'] as const) {
        let now = Date.now();
        const callDeadline = new Date(now + 60_000);
        const jwtExpSeconds = Math.floor((now + (shorter === 'jwt' ? 20_000 : 50_000)) / 1_000);
        const raw = randomBytes(32);
        const phase = await acquire('expiry-' + shorter, {
          raw, expires: shorter === 'ticket' ? new Date(now + 20_000) : callDeadline,
        });
        const expiresAt = Math.min(Date.parse(phase.binding.deadline), jwtExpSeconds * 1_000);
        const broker = brokerFor(db.brainBroker, () => Promise.resolve(nativeJwt(native, jwtExpSeconds)));
        const material = await broker(null, raw, phase.hash, suite.signal);
        let queued = 0;
        let sends = 0;
        let passedDeadline: number | undefined;
        const forward = createBrainIngress({
          dispatchClock,
          dispatch, claimPool: brainClaim, denials: db.journal, inventoryDigest: inventory,
          endpoints: [endpointPin], now: () => now,
          prepare: () => Promise.resolve({ close() {}, async handoff(_frame, signal, deadline) {
            passedDeadline = deadline;
            queued++;
            await Promise.resolve();
            now = expiresAt;
            signal.throwIfAborted();
            if (now >= deadline) throw new BrainIssuanceFailure('timeout');
            sends++;
            return { response: Promise.resolve(new Response(null, { status: 204 })) };
          } }),
        });
        await assert.rejects(forward(peerA, requestForIngress(phase), material.handle, 'Bearer ' + material.jwt, suite.signal),
          { message: 'brain_read_timeout' });
        assert.deepEqual({ queued, sends, passedDeadline }, { queued: 1, sends: 0, passedDeadline: expiresAt });
      }
    });

    await suite.test('F-07 two dispatch checkouts cannot starve the reserved claim connection', async () => {
      const phaseMaterial = async (label: string) => {
        const raw = randomBytes(32);
        const phase = await acquire(label, { raw });
        const broker = brokerFor(db.brainBroker, () => Promise.resolve(nativeJwt(native)));
        return { phase, material: await broker(null, raw, phase.hash, suite.signal) };
      };
      const work = await Promise.all([phaseMaterial('capacity-a'), phaseMaterial('capacity-b')]);
      let checkouts = 0;
      let openBarrier!: () => void;
      const barrier = new Promise<void>(resolve => { openBarrier = resolve; });
      const signal = AbortSignal.any([suite.signal, AbortSignal.timeout(5_000)]);
      const dispatchPool: ConnectionPool = {
        end: () => Promise.resolve(),
        async connect() {
          const client = await db.brainIngress.connect();
          return { ...client, async query(statement, params) {
            const result = await client.query(statement, params);
            if (statement.includes('pg_current_xact_id')) {
              if (++checkouts === 2) openBarrier();
              await untilAborted(barrier, signal);
            }
            return result;
          } };
        },
      };
      let sends = 0;
      const forward = createBrainIngress({
        dispatchClock,
        dispatch: dispatchFor(dispatchPool), claimPool: brainClaim, denials: db.journal, inventoryDigest: inventory,
        endpoints: [endpointPin],
        prepare: () => Promise.resolve({ close() {}, handoff: () => {
          sends++;
          return Promise.resolve({ response: Promise.resolve(new Response(null, { status: 204 })) });
        } }),
      });
      const responses = await Promise.all(work.map(({ phase, material }) =>
        forward(peerA, requestForIngress(phase), material.handle, 'Bearer ' + material.jwt, signal)));
      assert.deepEqual(responses.map(response => response.status), [204, 204]);
      assert.deepEqual({ checkouts, sends }, { checkouts: 2, sends: 2 });
    });

    await suite.test('F-08 expired PG ticket reports timeout and produces zero native logins', async () => {
      const raw = randomBytes(32);
      const expires = new Date(Date.now() + 2_000);
      const phase = await acquire('expired-ticket', { raw, expires });
      await inspect('SELECT pg_sleep(GREATEST(0,extract(epoch FROM $1::timestamptz-clock_timestamp())))', [expires]);
      const broker = brokerFor(db.brainBroker, () => assert.fail('zero native logins for expired tickets'));
      await assert.rejects(broker(null, raw, phase.hash, suite.signal), { message: 'brain_read_timeout' });
      assert.equal((await inspect(`SELECT c.consume_id FROM v2.brain_ticket_consumptions c
        JOIN v2.brain_read_tickets t USING (ticket_id) WHERE t.ticket_digest=$1`, [phase.ticket])).rowCount, 0);
    });

    await suite.test('B1 receiver authority reserves once, then A, C and a timely E receipt land once each', async race => {
      const raw = randomBytes(32);
      const phase = await acquire('b1-receiver-authority', { raw });
      const material = await brokerFor(db.brainBroker, () => Promise.resolve(nativeJwt(native)))(null, raw, phase.hash, race.signal);
      let sent: ReceiverFrame | undefined;
      const forward = createBrainIngress({
        dispatchClock, dispatch, claimPool: brainClaim, denials: db.journal, inventoryDigest: inventory, endpoints: [endpointPin],
        prepare: () => Promise.resolve({ close() {}, handoff: (frame: ReceiverFrame) => {
          sent = { ...frame, handle: Buffer.from(frame.handle), body: Buffer.from(frame.body) };
          return Promise.resolve({ response: Promise.resolve(new Response(null, { status: 204 })) });
        } }),
      });
      assert.equal((await forward(peerA, requestForIngress(phase), material.handle, 'Bearer ' + material.jwt, race.signal)).status, 204);
      assert.ok(sent);
      const frame = sent;
      const search = parseSearchBody(frame.body);
      // The process pool budget is full here (postgres.test.ts D1/D2 base + claim), so each login borrows the
      // admin connection under its own session authorization and destroys it on release: session_user is the
      // provisioned fixture login, exactly as for a dedicated pool, and nothing leaks back into the admin pool.
      const asLogin = (login: 'v2_brain_receiver_fixture' | 'v2_brain_gate_fixture'): ConnectionPool => ({
        end: () => Promise.resolve(),
        async connect() {
          const client = await db.admin.connect();
          try {
            await client.query('SET SESSION AUTHORIZATION ' + login);
          } catch (error) {
            client.release(true);
            throw error;
          }
          return { ...client, query: client.query.bind(client), release: () => client.release(true) };
        },
      });
      const authority = createReceiverAuthority({ pool: asLogin('v2_brain_receiver_fixture'), denials: db.journal,
        inventoryDigest: inventory });
      const gatePool = asLogin('v2_brain_gate_fixture');
      const gate = (statement: string, params: unknown[]) =>
        withConnection(gatePool, client => transaction(client, sql => sql.query(statement, params)));
      const input: ReserveInput = {
        handleDigest: sha256(frame.handle), claimId: frame.claimId, dispatchId: frame.dispatchId, ingressPeer: 'urn:gogo:ingress',
        tokenPeerDigest: sha256('b1-backend-client-certificate'), requestDigest: sha256(frame.body), origin,
        jwtFingerprint: sha256(frame.bearer.slice(7)), datasetId: search.datasetIds[0], queryDigest: sha256(search.queryText),
        searchMode: search.searchType, topK: search.topK, deadline: frame.deadline, incarnation: frame.incarnation,
        jtiDigest: jtiDigest(newJti()),
      };
      // Bindings rebuilt from the ticket refuse a different query, origin, mode or deadline: no row, no write.
      for (const changed of [{ queryDigest: sha256('other query') }, { origin: 'https://other.invalid' },
        { searchMode: 'CHUNKS_LEXICAL' as const }, { deadline: frame.deadline + 1 }, { incarnation: frame.incarnation + 1n }]) {
        assert.equal(await authority.reserve({ ...input, ...changed }, race.signal), undefined);
      }
      assert.equal(await authority.ledger(frame.dispatchId, race.signal), undefined);
      // R stores the head it proved as three columns typed like v2.brain_read_head; A re-reads them field by field
      // (PG-A 51780807514 failed when A cast them into one composite value).
      assert.deepEqual((await inspect(`SELECT format_type(a.atttypid, a.atttypmod) AS type FROM pg_attribute a
        WHERE a.attrelid = 'v2.brain_receiver_reservations'::regclass
          AND a.attname = ANY('{proof_watermark,proof_head_hash,proof_inventory_digest}') ORDER BY a.attnum`)).rows,
      [{ type: 'v2.counter' }, { type: 'v2.digest' }, { type: 'v2.digest' }]);
      const won = await authority.reserve(input, race.signal);
      assert.ok(won);
      assert.equal(won.scopeDigest, admissionScopeDigest(won.scope), 'SQL and TS scope digests agree');
      assert.deepEqual([won.deadline, won.tokenExpiresAt], [frame.deadline, Math.floor(frame.deadline / 1_000) * 1_000]);
      // Replaying the frame, with or without a fresh token id, never reserves a second time.
      assert.equal(await authority.reserve(input, race.signal), undefined);
      assert.equal(await authority.reserve({ ...input, jtiDigest: jtiDigest(newJti()) }, race.signal), undefined);
      assert.equal(await authority.mintWindow(won.reservationId, jtiDigest(newJti()), race.signal), undefined);
      assert.equal((await authority.mintWindow(won.reservationId, input.jtiDigest, race.signal))?.timely, true);
      const spend = () => gate('SELECT * FROM v2.spend_brain_admission($1,$2,$3,$4,$5,$6,$7,$8)', [won.reservationId,
        input.jtiDigest, input.requestDigest, input.tokenPeerDigest, won.scopeDigest, search.searchType, search.topK,
        search.datasetIds[0]]);
      // A wrong request digest or peer is no spend; the single winner burns the token.
      assert.equal((await gate('SELECT * FROM v2.spend_brain_admission($1,$2,$3,$4,$5,$6,$7,$8)', [won.reservationId,
        input.jtiDigest, sha256('other bytes'), input.tokenPeerDigest, won.scopeDigest, search.searchType, search.topK,
        search.datasetIds[0]])).rowCount, 0);
      assert.equal((await spend()).rowCount, 1);
      assert.equal((await spend()).rowCount, 0);
      assert.equal((await authority.ledger(frame.dispatchId, race.signal))?.spendOutcome, 'unknown');
      const witness = async () => (await gate('SELECT v2.witness_brain_admission($1,$2) AS outcome',
        [won.reservationId, input.jtiDigest])).rows[0]?.outcome;
      assert.equal(await witness(), 'admitted');
      assert.equal(await witness(), null);
      const check = async () => (await gate('SELECT v2.check_brain_execution($1,$2,$3) AS ok',
        [won.reservationId, input.jtiDigest, search.searchType])).rows[0]?.ok;
      assert.equal(await check(), true);
      assert.equal(await check(), false);
      const result = sha256('b1 seeded result bytes');
      const finish = () => gate('SELECT * FROM v2.finish_brain_execution($1,$2,$3,$4)',
        [won.reservationId, input.jtiDigest, 'ladybug.is_empty:lancedb.vector_search', result]);
      const finished = await finish();
      assert.equal(finished.rows[0]?.outcome, 'timely');
      assert.equal((await finish()).rowCount, 0);
      const ledger = await authority.ledger(frame.dispatchId, race.signal);
      assert.ok(ledger && ledger.executedUpper !== null);
      assert.deepEqual([ledger.reservationId, ledger.spendOutcome, ledger.executionOutcome, ledger.resultDigest,
        ledger.requestDigest, ledger.searchMode, ledger.deadline], [won.reservationId, 'admitted', 'timely', result,
        input.requestDigest, search.searchType, frame.deadline]);
      assert.ok(ledger.executedUpper < ledger.deadline);
      // Each login reaches only its own functions.
      await assert.rejects(gate('SELECT * FROM v2.brain_receiver_mint_window($1,$2)', [won.reservationId, input.jtiDigest]),
        { code: '42501' });
    });

    await suite.test('F-06 lost COMMIT ACK never returns material or sends a second time', async () => {
      const rawIssue = randomBytes(32);
      await assert.rejects(run('d2-issue-ack', { activityId: 'issue-ack', raw: rawIssue, pool: loseCommitAck(db.app) }),
        /fixture_commit_ack_lost/);
      const committedIssue = await inspect('SELECT ticket_id FROM v2.brain_read_tickets WHERE ticket_digest=$1', [sha256(rawIssue)]);
      assert.equal(committedIssue.rowCount, 1);
      assert.equal(await run('d2-issue-ack-replay', { activityId: 'issue-ack' }), undefined);

      for (const [label, nth, expectedLogins] of [['consume-ack', 1, 0], ['jwt-ack', 2, 1]] as const) {
        const raw = randomBytes(32);
        const phase = await acquire(label, { raw });
        let logins = 0;
        const login = () => { logins++; return Promise.resolve(nativeJwt(native)); };
        const lost = brokerFor(loseCommitAck(db.brainBroker, nth), login);
        await assert.rejects(lost(null, raw, phase.hash, suite.signal), { message: 'brain_read_unavailable' });
        const retry = brokerFor(db.brainBroker, login);
        await assert.rejects(retry(null, raw, phase.hash, suite.signal), { message: 'brain_read_denied' });
        assert.equal(logins, expectedLogins);
        const { rows } = await inspect(`SELECT count(DISTINCT c.consume_id)::int AS consumed, count(j.issuance_id)::int AS issued
          FROM v2.brain_read_tickets t JOIN v2.brain_ticket_consumptions c USING (ticket_id)
          LEFT JOIN v2.brain_jwt_issuances j USING (consume_id) WHERE t.ticket_digest=$1`, [phase.ticket]);
        assert.deepEqual(rows, [{ consumed: 1, issued: nth - 1 }]);
      }

      for (const [label, ack, expectedSends] of [['claim-ack', 'claim', 0], ['dispatch-ack', 'dispatch', 1]] as const) {
        const raw = randomBytes(32);
        const phase = await acquire(label, { raw });
        const broker = brokerFor(db.brainBroker, () => Promise.resolve(nativeJwt(native)));
        const material = await broker(null, raw, phase.hash, suite.signal);
        let sends = 0;
        const forward = (loseAck: boolean) => createBrainIngress({
          dispatchClock,
          dispatch: loseAck && ack === 'dispatch' ? dispatchFor(loseCommitAck(db.brainIngress)) : dispatch,
          claimPool: loseAck && ack === 'claim' ? loseCommitAck(brainClaim) : brainClaim,
          denials: db.journal, inventoryDigest: inventory, endpoints: [endpointPin],

          prepare: () => Promise.resolve({ close() {}, handoff: () => {
            sends++;
            return Promise.resolve({ response: Promise.resolve(new Response(null, { status: 204 })) });
          } }),
        });
        const send = (lost: boolean) => forward(lost)(peerA, requestForIngress(phase), material.handle,
          'Bearer ' + material.jwt, suite.signal);
        await assert.rejects(send(true), { message: 'brain_read_unavailable' });
        await assert.rejects(send(false), { message: 'brain_read_denied' });
        assert.equal(sends, expectedSends);
        assert.equal((await inspect(`SELECT f.claim_id FROM v2.brain_forward_claims f
          JOIN v2.brain_jwt_issuances j USING (issuance_id) WHERE j.handle_digest=$1`, [sha256(material.handle)])).rowCount, 1);
      }
    });

    await suite.test('D2b-2 replicas share one PG slot before claiming handles', async replica => {
      const broker = brokerFor(db.brainBroker, () => Promise.resolve(nativeJwt(native)));
      const work: { phase: Awaited<ReturnType<typeof acquire>>; material: Awaited<ReturnType<typeof broker>> }[] = [];
      for (const label of ['holder', 'excess-a', 'excess-b']) {
        const raw = randomBytes(32);
        try {
          const phase = await acquire('dispatch-budget-' + label, { raw });
          const material = await broker(null, raw, phase.hash, replica.signal);
          replica.after(() => { material.handle.fill(0); });
          work.push({ phase, material });
        } finally { raw.fill(0); }
      }
      const signal = AbortSignal.any([replica.signal, AbortSignal.timeout(10_000)]);
      let entered!: () => void;
      let release!: () => void;
      const claimed = new Promise<void>(resolve => { entered = resolve; });
      const pause = new Promise<void>(resolve => { release = resolve; });
      const newReplica = (scopeForReplica: typeof scope, holder: boolean) => createBrainIngress({
        dispatch: dispatchFor(db.brainIngress, journal, { scope: scopeForReplica, maxInFlight: 1 }),
        dispatchClock, claimPool: brainClaim, denials: db.journal, inventoryDigest: inventory, endpoints: [endpointPin],
        async prepare() {
          if (holder) {
            entered();
            await untilAborted(pause, signal);
          }
          return { close() {}, handoff: () => Promise.resolve({ response: Promise.resolve(new Response(null, { status: 204 })) }) };
        },
      });
      const first = newReplica(scope, true);
      const second = newReplica({ ...scope, runId: randomUUID(), instanceId: randomUUID() }, false);
      const send = (forward: typeof first, { phase, material }: (typeof work)[number]) =>
        forward(peerA, requestForIngress(phase), material.handle, 'Bearer ' + material.jwt, signal);
      const [holder, ...excess] = work;
      assert.ok(holder);
      const active = send(first, holder);
      void active.catch(() => undefined);
      try {
        await untilAborted(Promise.race([claimed, active.then(() => assert.fail('claim barrier was bypassed'))]), signal);
        const denied = [];
        for (const attempt of excess) denied.push(await send(second, attempt).catch((error: unknown) => error));
        const { rows } = await inspect(`SELECT j.handle_digest FROM v2.brain_forward_claims f
          JOIN v2.brain_jwt_issuances j USING (issuance_id) WHERE j.handle_digest = ANY($1::text[])`,
        [work.map(({ material }) => sha256(material.handle))]);
        assert.deepEqual(rows, [{ handle_digest: sha256(holder.material.handle) }], 'exactly one handle was claimed across both replicas');
        assert.deepEqual(denied.map(error => error instanceof Error ? error.message : error),
          ['brain_read_unavailable', 'brain_read_unavailable']);
        release();
        assert.equal((await active).status, 204);
        for (const attempt of excess) assert.equal((await send(second, attempt)).status, 204, 'budget denial preserves the handle');
      } finally {
        release();
        await active.catch(() => undefined);
      }
    });

    await suite.test('D2b-2 lost PREPARE ACK releases its PG slot exactly once after recovery', async capacity => {
      const signal = AbortSignal.any([capacity.signal, AbortSignal.timeout(10_000)]);
      let loseAck = true;
      let orphan: string | undefined;
      const loss: ConnectionPool = {
        end: () => Promise.resolve(),
        async connect() {
          const client = await db.brainIngress.connect();
          return { ...client, async query(statement, params) {
            const result = await client.query(statement, params);
            if (loseAck && statement.startsWith('PREPARE TRANSACTION')) {
              loseAck = false;
              throw new Error('fixture_prepare_ack_lost');
            }
            return result;
          } };
        },
      };
      const manager = dispatchFor(loss, { ...journal, async record(row) {
        await journal.record(row);
        orphan ??= row.gid;
      } }, { maxInFlight: 1 });
      const recover = createDispatchRecovery({ scope, journal, pool: brainClaim, fence: {
        confirmSenderDead: row => Promise.resolve(row.gid === orphan),
      } });
      const stage = () => Promise.resolve({ close() {}, arm: () => Promise.resolve('accepted') });
      try {
        await assert.rejects(manager.run(() => Promise.resolve({
          close() {}, arm: () => assert.fail('uncertain PREPARE cannot arm'),
        }), signal), /fixture_prepare_ack_lost/);
        assert.ok(orphan);
        await assert.rejects(manager.run(() => assert.fail('unresolved GID holds the only slot'), signal),
          { message: 'brain_read_unavailable' });
        assert.equal(await recover(orphan, signal), 'resolved');
        assert.equal(await manager.run(async () => {
          assert.ok(orphan);
          assert.equal(await recover(orphan, signal), 'absent');
          await assert.rejects(manager.run(() => assert.fail('repeated recovery cannot free the new reservation'), signal),
            { message: 'brain_read_unavailable' });
          return stage();
        }, signal), 'accepted');
        assert.equal(await manager.run(stage, signal), 'accepted');
      } finally {
        if (orphan) await recover(orphan, capacity.signal);
      }
    });

    await suite.test('D2b-2 PG17 prepared fence survives backend kill and resolves on the ingress login', async pg => {
      async function probe(caseTest: TestContext, outcome: 'commit' | 'prepare-ack-lost', label: string,
        variant: { create?: typeof createPreparedDispatch; recover?: typeof createDispatchRecovery } = {}) {
        const raw = randomBytes(32);
        const phase = await acquire('dispatch-kill-' + label, { raw, expires: new Date(Date.now() + 90_000) });
        const broker = brokerFor(db.brainBroker, () => Promise.resolve(nativeJwt(native)));
        const material = await broker(null, raw, phase.hash, caseTest.signal);
        raw.fill(0);
        const expectedSends = Number(outcome === 'commit');
        let sends = 0;
        let pid = 0;
        let metadata: DispatchMetadata | undefined;
        let senderDead = false;
        let arrive!: () => void;
        let unpause!: () => void;
        const paused = new Promise<void>(resolve => { arrive = resolve; });
        const resume = new Promise<void>(resolve => { unpause = resolve; });
        const loss: ConnectionPool = {
          end: () => Promise.resolve(),
          async connect() {
            const client = await db.brainIngress.connect();
            try {
              pid = Number((await client.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);
              return { ...client, async query(statement, params) {
                if (outcome === 'prepare-ack-lost' && (statement.startsWith('PREPARE TRANSACTION')
                  || statement === 'SELECT 1 /* d2b2-prepare-mutant */')) {
                  await client.query(statement, params);
                  arrive();
                  await resume;
                  throw new Error('fixture_prepare_ack_lost');
                }
                if (outcome === 'commit' && statement.startsWith('COMMIT PREPARED')) {
                  arrive();
                  await resume;
                }
                return await client.query(statement, params);
              } };
            } catch (error) {
              client.release(true);
              throw error;
            }
          },
        };
        const recover = (variant.recover ?? createDispatchRecovery)({ scope, journal, pool: brainClaim, fence: {
          confirmSenderDead: row => Promise.resolve(senderDead && row.senderId === metadata?.senderId),
        } });
        const start = createBrainIngress({
          dispatchClock,
          dispatch: dispatchFor(loss, { ...journal, async record(row) { await journal.record(row); metadata = row; } },
            variant),
          claimPool: brainClaim, denials: db.journal, inventoryDigest: inventory, endpoints: [endpointPin],
          prepare: () => Promise.resolve({
            close() {},
            handoff: () => {
              sends++;
              return Promise.resolve({ response: Promise.resolve(new Response(null, { status: 204 })) });
            },
          }),
        });
        const send = () => start(peerA, requestForIngress(phase), material.handle, 'Bearer ' + material.jwt, caseTest.signal);
        const active = send();
        void active.catch(() => undefined);
        let revocation: Promise<void> | undefined;
        let advisory: Promise<unknown> | undefined;
        const catalog = (gid: string) => inspect(`SELECT database::text,owner::text FROM pg_prepared_xacts WHERE gid=$1`, [gid]);
        try {
          await untilAborted(Promise.race([paused, active.then(() => assert.fail('dispatch finished before barrier'))]),
            AbortSignal.any([caseTest.signal, AbortSignal.timeout(10_000)]));
          const row = metadata;
          assert.ok(row);
          assert.equal(sends, expectedSends, dispatchMutants['dispatch-arm-before-ack'].assertion);
          assert.equal(await recover(row.gid, caseTest.signal), 'held', dispatchMutants['dispatch-missing-sender-fence'].assertion);

          revocation = recovery().apply({ kind: 'revoke_grant', scope: organization, targetId: 'd2b2-unrelated-' + label,
            commandId: 'd2b2-fence-' + label });
          let revokeFinished = false;
          void revocation.then(() => { revokeFinished = true; }, () => undefined);
          await waitForLock('FROM v2.recovery_gate gate WHERE singleton FOR UPDATE');
          advisory = withConnection(brainClaim, sql => sql.query(`SELECT pg_advisory_xact_lock(
            hashtextextended(concat_ws('|',$1::text,$2::text,$3::text,$4::text),0)) /* d2b2-advisory-probe */`,
          [environmentId, callerScopeId, companyScopeId, brainId]));
          let advisoryFinished = false;
          void advisory.then(() => { advisoryFinished = true; }, () => undefined);
          await waitForLock('d2b2-advisory-probe');

          assert.equal((await inspect('SELECT pg_terminate_backend($1,5000) AS killed', [pid])).rows[0]?.killed, true);
          unpause();
          assert.equal((await inspect('SELECT 1 FROM pg_stat_activity WHERE pid=$1', [pid])).rowCount, 0);
          const [gateBlocked, advisoryBlocked] = await Promise.all([
            waitForLock('FROM v2.recovery_gate gate WHERE singleton FOR UPDATE', 0, db.admin, () => revokeFinished),
            waitForLock('d2b2-advisory-probe', 0, db.admin, () => advisoryFinished),
          ]);
          assert.equal(gateBlocked && advisoryBlocked, true, dispatchMutants['dispatch-plain-transaction'].assertion);
          assert.deepEqual((await catalog(row.gid)).rows, [{ database: scope.database, owner: scope.owner }]);
          const preparedLocks = await inspect(`SELECT count(*)::int AS held FROM pg_locks
            WHERE locktype='advisory' AND objsubid=1 AND pid IS NULL AND granted AND mode='ExclusiveLock'
              AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`);
          assert.equal(preparedLocks.rows[0]?.held, 3);
          await assert.rejects(active, { message: 'brain_read_unavailable' });

          for (const command of ['COMMIT PREPARED', 'ROLLBACK PREPARED'] as const) {
            await assert.rejects(withConnection(db.brainBroker, sql => sql.query(preparedStatement(command, row.gid))), { code: '42501' });
          }
          assert.equal((await catalog(row.gid)).rowCount, 1);
          senderDead = true;
          if (outcome === 'commit') {
            await withConnection(db.brainIngress, async sql => {
              const { rows: [login] } = await sql.query(`SELECT pg_backend_pid() AS pid, session_user::text AS login,
                current_user::text AS role, rolsuper FROM pg_roles WHERE rolname=session_user`);
              assert.ok(login && login.pid !== pid);
              assert.deepEqual([login.login, login.role, login.rolsuper], [scope.owner, scope.owner, false]);
              await sql.query(preparedStatement('COMMIT PREPARED', row.gid));
            });
          } else {
            const rollback = createDispatchRecovery({ scope, journal, pool: db.brainIngress, fence: {
              confirmSenderDead: candidate => Promise.resolve(senderDead && candidate.senderId === row.senderId),
            } });
            assert.equal(await rollback(row.gid, caseTest.signal), 'resolved');
            assert.equal(await rollback(row.gid, caseTest.signal), 'absent');
          }
          await Promise.all([revocation, advisory]);
          assert.equal((await catalog(row.gid)).rowCount, 0);
          assert.equal(await recover(row.gid, caseTest.signal), 'absent');
          await assert.rejects(send(), { message: 'brain_read_denied' });
          assert.equal(sends, expectedSends, 'zero resend after backend kill or resolution');
        } finally {
          unpause();
          if (metadata) await withConnection(db.brainIngress, sql => sql.query(
            preparedStatement('ROLLBACK PREPARED', metadata!.gid))).catch(() => undefined);
          await Promise.allSettled([active, revocation, advisory]);
          material.handle.fill(0);
        }
      }

      // S-142-01: the caller aborts while the sender is armed after a certain PREPARE ACK. Resolution
      // must run on the checkout that owns the prepared transaction, not on one the caller signal retired.
      async function callerAbortProbe(caseTest: TestContext, label: string,
        variant: { create?: typeof createPreparedDispatch } = {}) {
        const raw = randomBytes(32);
        const phase = await acquire('dispatch-abort-' + label, { raw, expires: new Date(Date.now() + 90_000) });
        const broker = brokerFor(db.brainBroker, () => Promise.resolve(nativeJwt(native)));
        const material = await broker(null, raw, phase.hash, caseTest.signal);
        raw.fill(0);
        const caller = new AbortController();
        let metadata: DispatchMetadata | undefined;
        let arrive!: () => void;
        const armed = new Promise<void>(resolve => { arrive = resolve; });
        const perturbed: ConnectionPool = {
          end: () => Promise.resolve(),
          async connect() {
            const client = await db.brainIngress.connect();
            return { ...client, async query(statement, params) {
              // Give a retired checkout time to be destroyed before resolution reaches the wire.
              if (statement.startsWith('ROLLBACK PREPARED')) await new Promise(resolve => setTimeout(resolve, 200));
              return await client.query(statement, params);
            } };
          },
        };
        const start = createBrainIngress({
          dispatchClock,
          dispatch: dispatchFor(perturbed, { ...journal, async record(row) { await journal.record(row); metadata = row; } },
            variant),
          claimPool: brainClaim, denials: db.journal, inventoryDigest: inventory, endpoints: [endpointPin],
          prepare: () => Promise.resolve({
            close() {},
            handoff: () => {
              arrive();
              return new Promise<never>(() => undefined);
            },
          }),
        });
        const active = start(peerA, requestForIngress(phase), material.handle, 'Bearer ' + material.jwt,
          AbortSignal.any([caseTest.signal, caller.signal]));
        void active.catch(() => undefined);
        try {
          await untilAborted(armed, AbortSignal.any([caseTest.signal, AbortSignal.timeout(10_000)]));
          assert.ok(metadata);
          caller.abort(new Error('fixture_caller_abort'));
          await assert.rejects(active);
          // The request has settled; a resolution that still had to happen would have run by now.
          await new Promise(resolve => setTimeout(resolve, 500));
          const left = await inspect('SELECT count(*)::int AS left FROM pg_prepared_xacts WHERE gid=$1', [metadata.gid]);
          assert.equal(left.rows[0]?.left, 0, dispatchMutants['dispatch-resolve-on-caller-signal'].assertion);
        } finally {
          if (metadata) await withConnection(db.brainIngress, sql => sql.query(
            preparedStatement('ROLLBACK PREPARED', metadata!.gid))).catch(() => undefined);
          await Promise.allSettled([active]);
          material.handle.fill(0);
        }
      }

      for (const outcome of ['commit', 'prepare-ack-lost', 'caller-abort'] as const) {
        let fixedPassed = false;
        await pg.test(outcome, async caseTest => {
          if (outcome === 'caller-abort') await callerAbortProbe(caseTest, outcome);
          else await probe(caseTest, outcome, outcome);
          fixedPassed = true;
        });
        assert.ok(fixedPassed, `fixed probe did not complete: ${outcome}`);
      }
      for (const id of Object.keys(dispatchMutants) as DispatchMutantId[]) await pg.test(id, async caseTest => {
        const spec = dispatchMutants[id];
        const module = await loadDispatchMutant(directory, id);
        const variant = spec.module === 'prepared-dispatch'
          ? { create: (await import(module.url) as typeof import('../../src/brain/prepared-dispatch.ts')).createPreparedDispatch }
          : { recover: (await import(module.url) as typeof import('../../src/brain/dispatch-recovery.ts')).createDispatchRecovery };
        const run = 'probe' in spec && spec.probe === 'caller-abort'
          ? callerAbortProbe(caseTest, id, variant)
          : probe(caseTest, 'prepare-ack-lost', id, variant);
        await assert.rejects(run, (error: unknown) =>
          error instanceof assert.AssertionError && error.message.split('\n')[0] === spec.assertion
            && error.actual === spec.actual && error.expected === spec.expected);
        caseTest.diagnostic(JSON.stringify({ mutant_id: id, assertion: spec.assertion,
          candidate_sha: process.env.CANDIDATE_SHA ?? null, mutant_sha256: module.mutantDigest, fixed_sha256: module.fixedDigest,
          mutant: 'red', fixed: 'green', actual: spec.actual, expected: spec.expected }));
      });

      const foreignGid = dispatchGid(scope, randomUUID());
      await withConnection(db.brainIngress, async sql => {
        await sql.query('BEGIN');
        await sql.query('SELECT pg_current_xact_id()');
        await sql.query(preparedStatement('PREPARE TRANSACTION', foreignGid));
      });
      try {
        const recover = createDispatchRecovery({ scope, journal, pool: db.brainIngress, fence: {
          confirmSenderDead: () => Promise.resolve(true),
        } });
        assert.equal(await recover(foreignGid, pg.signal), 'held');
        assert.equal((await inspect('SELECT 1 FROM pg_prepared_xacts WHERE gid=$1', [foreignGid])).rowCount, 1);
      } finally {
        await withConnection(db.brainIngress, sql => sql.query(preparedStatement('ROLLBACK PREPARED', foreignGid)));
      }
    });

    await suite.test('F-06 restore fences all four old phases and accepts a new invocation', async () => {
      const issued = await acquire('restore-issued');
      const consumed = await mintConsumed('restore-consumed');
      const jwt = await mintIssued('restore-jwt');
      const claimed = await mintIssued('restore-claimed');
      const restoreNonce = sha256(randomBytes(32));
      await withConnection(db.brainIngress, dispatch => transaction(dispatch, async sql => {
        const xid = (await sql.query('SELECT pg_current_xact_id()::text AS xid')).rows[0]?.xid;
        const openClaim = (phase: typeof jwt, nonce: string, head: Awaited<ReturnType<typeof proof>>) =>
          withConnection(brainClaim, client => client.query(claimSql,
            [phase.handle, 'd2-worker-workload', { ...phase.binding, head }, nonce, xid]));
        const claimId = (await openClaim(claimed, restoreNonce, await proof())).rows[0]?.claim_id;
        assert.ok(typeof claimId === 'string');
        await migrate(db.admin, undefined, latestRecoveryRelease);
        assert.equal((await consume('d2-worker-workload', issued.hash, issued.ticket)).rowCount, 0, 'closed restore gate');
        const replayed = { kind: 'revoke_grant' as const, scope: organization,
          targetId: 'd2-unrelated-restore-grant', commandId: 'd2-restore-journal-suffix' };
        await db.journal.append(replayed, await db.journal.head());
        await assert.rejects(recovery().restore(() => Promise.resolve()), /recovery_inventory_proof_mismatch/);
        await assert.rejects(recovery().restore(() => Promise.resolve(oldVerifierProof)), /recovery_inventory_proof_mismatch/);
        assert.equal((await consume('d2-worker-workload', issued.hash, issued.ticket)).rowCount, 0);
        await assert.rejects(recovery().restore(async request => {
          const proof = await load(request);
          await writeFile(signed.files.testPinPath, JSON.stringify(wrongKey.pin));
          return proof;
        }), /recovery_inventory_pin_changed/);
        assert.equal((await consume('d2-worker-workload', issued.hash, issued.ticket)).rowCount, 0);
        await writeFile(signed.files.testPinPath, JSON.stringify(signed.pin));

        // Same row count and digest column, but a different typed mapping under that digest.
        await inspect("UPDATE v2.brain_first_issuance_inventory SET actor_id='d2-projection-drift' WHERE principal_id=$1",
          [readerB.subject.principalId]);
        try {
          await assert.rejects(recovery().restore(load), /brain_inventory_projection_mismatch/);
          assert.equal((await consume('d2-worker-workload', issued.hash, issued.ticket)).rowCount, 0);
        } finally {
          await inspect('UPDATE v2.brain_first_issuance_inventory SET actor_id=$1 WHERE principal_id=$2',
            [readerB.subject.actorId, readerB.subject.principalId]);
        }

        const added = { ...inventoryRows[0]!, principal_id: 'd2-extra-projection',
          native_subject_digest: sha256('d2-extra-projection') };
        await assert.rejects(recovery().restore(async request => {
          const proof = await load(request);
          await inspect(`INSERT INTO v2.brain_first_issuance_inventory
            SELECT $1,r.* FROM jsonb_populate_record(NULL::v2.brain_inventory_row,$2) r`, [inventory, added]);
          return proof;
        }), /recovery_inventory_proof_mismatch/);
        assert.equal((await consume('d2-worker-workload', issued.hash, issued.ticket)).rowCount, 0);
        await inspect('DELETE FROM v2.brain_first_issuance_inventory WHERE principal_id=$1', [added.principal_id]);

        const missing = inventoryRows.find(row => row.principal_id === readerB.subject.principalId);
        assert.ok(missing);
        await assert.rejects(recovery().restore(async request => {
          const proof = await load(request);
          await inspect('DELETE FROM v2.brain_first_issuance_inventory WHERE principal_id=$1', [missing.principal_id]);
          return proof;
        }), /recovery_inventory_proof_mismatch/);
        assert.equal((await consume('d2-worker-workload', issued.hash, issued.ticket)).rowCount, 0);
        // Repair only the test corruption. Normal fixture commissioning always uses the verifier.
        await inspect(`INSERT INTO v2.brain_first_issuance_inventory
          SELECT $1,r.* FROM jsonb_populate_record(NULL::v2.brain_inventory_row,$2) r`, [inventory, missing]);

        await assert.rejects(recovery(signed.files.testPinPath, loseCommitAck(db.recovery, 3)).restore(load),
          /fixture_commit_ack_lost/);
        assert.deepEqual((await inspect('SELECT is_open,restore_required FROM v2.recovery_gate WHERE singleton')).rows,
          [{ is_open: false, restore_required: true }]);
        assert.equal((await consume('d2-worker-workload', issued.hash, issued.ticket)).rowCount, 0);

        // Rotation signs identical bytes and appends a receipt under the next challenge.
        const rotated = await recovery(wrongKey.files.testPinPath).restore(request => wrongKey.load(db.inventoryVerifier, request));
        await recovery(wrongKey.files.testPinPath).confirmRestore(rotated);
        assert.equal(await run('d2-rotation-still-dormant', { reader: readerB, activityId: 'rotation-dormant', sqlOnly: true }), undefined);
        await approveDeployment(rotated);
        const rotation = await inspect('SELECT count(DISTINCT key_id)::int AS keys FROM v2.brain_inventory_receipts');
        assert.deepEqual(rotation.rows, [{ keys: 2 }]);
        assert.equal((await inspect('SELECT target_id FROM v2.denials WHERE target_id=$1', [replayed.targetId])).rowCount, 1);
        const head = await proof();
        await provePgMutant(suite, db.admin, 'incarnation', 'previous incarnation receives zero mappings', [
          functionGuard('consume_brain_read_ticket_v2', [['t.registry_incarnation = incarnation AND', '']]),
          functionGuard('brain_issuance_live', [['AND g.registry_incarnation = t.registry_incarnation', '']]),
        ], probe => mutantConsume(probe, issued.ticket, issued.hash));
        assert.equal((await consume('d2-worker-workload', issued.hash, issued.ticket)).rowCount, 0, 'old issued ticket');
        assert.equal((await commit(native, consumed.consumed)).rows[0]?.issued, false, 'old consumed ticket');
        assert.equal((await openClaim(jwt, sha256(randomBytes(32)), head)).rowCount, 0, 'old JWT and handle');
        assert.equal((await sql.query(lockSql, [claimId, restoreNonce, { ...claimed.binding, head }])).rows[0]?.ready, false,
          'old claim with the original dispatch XID and nonce');
      }));
      await mintIssued('after-restore-control', readerB);
    });

    await suite.test('F-06 credential A revoked after login before issue, B gets a fresh ticket', async revokeTest => {
      const raw = randomBytes(32);
      const phase = await acquire('revoke-after-login', { raw });
      const waiting = await acquire('revoke-a-unconsumed');
      let logins = 0;
      const broker = brokerFor(db.brainBroker, () => {
        logins++;
        return Promise.resolve(nativeJwt(native));
      }, native, async () => {
        const denial = await registry.revokeCredential(db.owner, {
          ...revocation(command('d2-revoke-a')), generation: 3, ...subject, expectedEpoch: 0, grant: ref,
        });
        assert.equal(denial.kind, 'revoke_brain_principal_credential');
      });
      await assert.rejects(broker(null, raw, phase.hash, revokeTest.signal), { message: 'brain_read_denied' });
      assert.equal(logins, 1);
      const readback = await inspect(`SELECT count(*)::int AS count FROM v2.brain_jwt_issuances
        JOIN v2.brain_ticket_consumptions USING (consume_id)
        JOIN v2.brain_read_tickets USING (ticket_id) WHERE ticket_digest=$1`, [phase.ticket]);
      assert.deepEqual(readback.rows, [{ count: 0 }]);
      const revokedConsumption = (await inspect(`SELECT consume_id FROM v2.brain_ticket_consumptions
        JOIN v2.brain_read_tickets USING (ticket_id) WHERE ticket_digest=$1`, [phase.ticket])).rows[0]?.consume_id;
      assert.equal(typeof revokedConsumption, 'string');
      await provePgMutant(revokeTest, db.admin, 'credential-revoke', 'credential revoked after login receives zero JWT issuances', [
        functionGuard('brain_issuance_live', [
          ["c.status = 'active' AND", ''],
          ['WHERE (denied.environment_id', 'WHERE false AND (denied.environment_id'],
          ['WHERE (debt.environment_id', 'WHERE false AND (debt.environment_id'],
        ]),
      ], sql => mutantJwt(sql, revokedConsumption));
      assert.equal((await consume('d2-worker-workload', waiting.hash, waiting.ticket)).rowCount, 0);
      const epochs = await inspect(`SELECT credential_epoch::int AS epoch, status FROM v2.brain_principal_credentials
        WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation,principal_id)=($1,$2,$3,$4,3,$5)
        ORDER BY credential_epoch`, [environmentId, callerScopeId, companyScopeId, brainId, subject.principalId]);
      assert.deepEqual(epochs.rows, [{ epoch: 0, status: 'revocation_pending' }, { epoch: 1, status: 'revoked' }]);
      const ack = (epoch: number, label: string) => mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(
        'SELECT v2.ack_brain_principal_credential_revocation($1,$2,$3) AS epoch',
        [{ ...binding(3), principalId: subject.principalId }, epoch, command(label)]));
      await assert.rejects(ack(1, 'd2-ack-a-marker'), { message: 'brain_credential_ack_conflict', code: '40001' });
      assert.deepEqual((await ack(0, 'd2-ack-a')).rows, [{ epoch: '0' }]);
      assert.equal(await run('d2-a-after-revoke', { activityId: 'a-after-revoke', sqlOnly: true }), undefined);
      const restored = await recovery(wrongKey.files.testPinPath).restore(request => wrongKey.load(db.inventoryVerifier, request));
      await recovery(wrongKey.files.testPinPath).confirmRestore(restored);
      await approveDeployment(restored);
      assert.equal(await run('d2-a-after-restore', { activityId: 'a-after-restore', sqlOnly: true }), undefined);
      assert.equal((await consume('d2-worker-workload', waiting.hash, waiting.ticket)).rowCount, 0);
      const beforeB = Number((await counts())?.tickets);
      await mintIssued('b-after-a-revoke', readerB);
      assert.equal((await counts())?.tickets, beforeB + 1);
      assert.equal(await run('d2-b-after-restore-replay', { activityId: 'b-after-a-revoke', reader: readerB }), undefined);
    });

    const waiting = await run('d2-unconsumed', { activityId: 'before-revoke', reader: readerB });
    assert.ok(waiting, 'independent pre-revoke invocation obtains a fresh ticket');
    const secondTicket = await run('d2-new-claim-ticket', { activityId: 'revoke-race', reader: readerB });
    assert.ok(secondTicket);
    const secondIdentity = { ...temporal, activityId: 'revoke-race' };
    const secondInvocation = brainInvocationDigest({ ...invocation, ...secondIdentity });
    const secondConsume = (await consume('d2-worker-workload', secondInvocation, secondTicket)).rows[0]?.consume_id;
    assert.ok(typeof secondConsume === 'string');
    const secondHandle = sha256(randomBytes(32));
    assert.equal((await commit(nativeB, secondConsume, secondHandle)).rows[0]?.issued, true, 'equal JWT fingerprints can use distinct handles');
    const secondBinding = { ...requestBinding, head: await proof(), request_id: 'd2-request-revoke-race',
      invocation_digest: secondInvocation, correlation_id: canonicalDigest({ temporal: secondIdentity,
        participantId: invocation.participantId, brain: brainId, brainScope: organization }) };
    const secondNonce = sha256(randomBytes(32));
    await withConnection(db.brainIngress, dispatch => transaction(dispatch, async sql => {
      const xid = (await sql.query('SELECT pg_current_xact_id()::text AS xid')).rows[0]?.xid;
      const claimId = (await withConnection(db.brainIngress, claimSqlClient => claimSqlClient.query(claimSql,
        [secondHandle, 'd2-worker-workload', secondBinding, secondNonce, xid]))).rows[0]?.claim_id;
      assert.ok(typeof claimId === 'string');
      await revokeRoute(3, command('d2-revoke'));
      assert.equal((await sql.query(lockSql, [claimId, secondNonce, { ...secondBinding, head: await proof() }])).rows[0]?.ready,
        false, 'revoke won after committed claim and before the dispatch transaction locked the gate');
    }));
    assert.equal(await run('d2-after-revoke', { sqlOnly: true, activityId: 'after-revoke', reader: readerB }), undefined);
    assert.equal((await withConnection(db.brainBroker, async sql => sql.query(
      'SELECT consume_id FROM v2.consume_brain_read_ticket_v2($1,$2,$3,$4,jsonb_populate_record(NULL::v2.brain_read_head,$5))',
      [waiting, 'd2-worker-workload', 'v2_app_fixture', brainInvocationDigest({ ...invocation, activityId: 'before-revoke' }), await proof()]))).rowCount, 0);
    assert.equal((await consume('d2-worker-workload', invocationDigest)).rowCount, 0);
  });
}
