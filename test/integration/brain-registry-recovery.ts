import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { activateCognee } from '../../src/brain/adapters/cognee.ts';
import { CapabilityManifestSchema } from '../../src/brain/port.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { DenialSchema, FileDenialJournal, Recovery, registryDenial, registryRecoveryCommandId } from '../../src/persistence/journal.ts';
import type { Denial, DenialJournal } from '../../src/persistence/journal.ts';
import { createPolicyPersistence, PolicyAdmin, PolicyDenied, PrincipalBroker } from '../../src/persistence/policy.ts';
import { bindTenantSettings, migrate, migrations, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { gogo, organization } from '../contracts/fixtures.ts';
import { fixtureBroker, fixtureDeployment, fixturePolicyDigest, provision, resolveFixtureIdentity, seedDeployment,
  seedFixtureIdentity, storeGrant } from './pg-fixture.ts';

// A-06 (Refs #15): an acknowledged Brain registry revoke must survive a restore of the whole application DB while the
// Brain grant stays live. The snapshot is a real PostgreSQL copy (CREATE DATABASE ... TEMPLATE) taken before the revoke;
// the denial journal lives in its own temp directory, outside every copy.
//
// One build discriminator: the normal manifest lists 0034. Base 4854514 has no journal path for registry revokes, so the
// revoke runs through the 0033 SQL entry points and the restore assertions are expected RED (route/credential reappear).
// A candidate build must expose the journal writer named in `CANDIDATE_CONTRACT`; a missing or renamed API there is a
// hard failure, never a skip.
export type BrainRegistryRecoveryDb = {
  host: ConnectionPool;
  databaseUri(db: string, login: 'app' | 'runtime_admin' | 'recovery' | 'route_writer' | 'credential_writer'): string;
  pool(db: string, user?: 'app' | 'runtime_admin' | 'recovery' | 'route_writer' | 'credential_writer', max?: number): ConnectionPool;
  close(pool: ConnectionPool): Promise<void>;
  seed(admin: ConnectionPool): Promise<void>;
  // Builds exactly the historical normal ledger through `through` (postgres.test.ts helper).
  applyHistoricalMigrations(db: ConnectionPool, through: typeof migrations[number]): Promise<void>;
  // Unresolved authenticated contexts; this suite binds them in its own database.
  owner: TenantContext;
  companyOwner: TenantContext;
  peer: TenantContext;
};

export const A06_MIGRATION = '0034_brain_registry_recovery.sql';
export const candidateBuild = (migrations as readonly string[]).includes(A06_MIGRATION);

// The journal-backed writer this suite expects from the candidate (design §1), aligned with Sol's in-progress
// `RegistryRecovery` in policy.ts (seen 2026-11-24, uncommitted). DEV/Sol: if the shipped names differ, change only
// this block and say so in the handoff.
export const CANDIDATE_CONTRACT = {
  module: '../../src/persistence/policy.ts',
  exportName: 'RegistryRecovery',
  constructorArgs: '(principals: PrincipalBroker, recovery: Recovery, routeWriter: ConnectionPool, credentialWriter: ConnectionPool)',
  revokeRoute: 'revokeRoute(context, { scope, environmentId, callerScopeId, brainScopeId, brainId, generation, expectedStatus, idempotencyKey, eventId, correlationId, reason })',
  revokeCredential: 'revokeCredential(context, { scope, environmentId, callerScopeId, brainScopeId, brainId, generation, principalId, actorId, expectedEpoch, grant: { grantId, revision, revokeEpoch }, idempotencyKey, eventId, correlationId, reason })',
  recoveryRelease: 'migrate(pool, undefined, "recovery/033")',
} as const;

type RevokeAudit = { scope: TenantContext['principal']['scope']; environmentId: string; callerScopeId: string;
  brainScopeId: string; brainId: string; generation: number; idempotencyKey: string; eventId: string;
  correlationId: string; reason: string };
type RouteRevokeInput = RevokeAudit & { expectedStatus: 'staged' | 'active' | 'quiesced' | 'revoked'; baseline?: true };
type CredentialRevokeInput = RevokeAudit & { principalId: string; actorId: string; expectedEpoch: number;
  grant: { grantId: string; revision: number; revokeEpoch: number }; baseline?: true };
type RegistryAdmin = {
  revokeRoute(context: TenantContext, input: RouteRevokeInput): Promise<unknown>;
  revokeCredential(context: TenantContext, input: CredentialRevokeInput): Promise<unknown>;
};
type RegistryAdminClass = new (principals: PrincipalBroker<unknown>, recovery: Recovery, routeWriter: ConnectionPool, credentialWriter: ConnectionPool) => RegistryAdmin;

async function candidateAdminClass(): Promise<RegistryAdminClass> {
  const loaded = await import('../../src/persistence/policy.ts') as unknown as Record<string, unknown>;
  const constructor = loaded[CANDIDATE_CONTRACT.exportName];
  if (typeof constructor !== 'function') {
    assert.fail(`candidate build lists ${A06_MIGRATION} but ${CANDIDATE_CONTRACT.module} does not export `
      + `${CANDIDATE_CONTRACT.exportName}; align CANDIDATE_CONTRACT with the shipped writer`);
  }
  for (const method of ['revokeRoute', 'revokeCredential'] as const) {
    if (typeof (constructor.prototype as Record<string, unknown>)[method] !== 'function') {
      assert.fail(`${CANDIDATE_CONTRACT.exportName}.${method} missing; expected ${CANDIDATE_CONTRACT[method]}`);
    }
  }
  return constructor as RegistryAdminClass;
}

// recovery/033 does not exist at base; the cast keeps tsc green there and the call is only made on a candidate build.
const migrateRelease = migrate as unknown as (pool: ConnectionPool, keys: undefined, release: string) => Promise<void>;

const environmentId = fixtureDeployment.environmentId;
const callerScopeId = scopeKey(gogo);
const brainScopeId = scopeKey(organization);
const brainId = 'brain';
const R = { environmentId, callerScopeId, brainScopeId, brainId } as const;
const binding = { ...R, generation: 1 };
const early = '2020-01-01T00:00:00Z';
const future = '2999-01-01T00:00:00Z';
const accessControl = { purpose: 'access-control', action: 'read' } as const;
const reasonRead = { purpose: 'reason', action: 'read' } as const;
const deployment = { environmentId, policyDigest: fixturePolicyDigest };
const datasetId = '30000000-0000-4000-8000-000000000001';
const openApiBytes = JSON.stringify({
  info: { version: '1.0.0' }, security: [{ BearerAuth: [] }],
  components: { securitySchemes: { BearerAuth: { type: 'http', scheme: 'bearer' } } },
  paths: { '/api/v1/search': { post: { requestBody: { content: { 'application/json': { schema: { properties: {
    datasetIds: { type: 'array', items: { format: 'uuid' } }, searchType: { enum: ['CHUNKS'] },
    query: { type: 'string' }, topK: { type: 'integer' },
  } } } } } } } },
});
const artifactDigest = sha256(Buffer.from('synthetic artifact'));
let ordinal = 1;
const uuid = () => `00000000-0000-4a06-8000-${String(ordinal++).padStart(12, '0')}`;
const issueCommand = (label: string) => ({ eventId: uuid(), commandId: `a06-${label}`, digest: sha256(`a06:${label}`),
  correlationId: `a06-${label}` });
const revokeCommand = (label: string) => ({ ...issueCommand(label), reason: 'grant_revoked' });

function routeBody(generation = 1, dataset = datasetId) {
  const manifest = CapabilityManifestSchema.parse({
    version: 1, provider: 'cognee', adapterVersion: '1', apiVersion: '1.0.0', generation,
    restrictedSearch: true, principalCredential: true, opaqueDatasetId: true, provenance: true,
    retrievalOnlyModes: ['CHUNKS'], operations: ['retrieve', 'recall'],
  });
  // The attestation window is 20 minutes and the whole suite runs well inside it, so expiry never masks a result.
  const attestedAt = new Date(Date.now() - 60_000).toISOString();
  const attestationExpiresAt = new Date(Date.now() + 20 * 60_000).toISOString();
  return {
    ...R, generation, providerInstance: 'cognee-fixture', endpointId: 'cognee-internal', datasetId: dataset,
    manifest: manifest as Record<string, unknown>, manifestDigest: canonicalDigest(manifest),
    servedOpenApiSha256: sha256(openApiBytes), searchModes: ['CHUNKS'], maxResults: 32, expectedSourceCount: 1,
    attestedAt, attestationExpiresAt,
    probeAttestation: { version: 1, endpointId: 'cognee-internal', datasetId: dataset, generation,
      servedOpenApiSha256: sha256(openApiBytes), anonymousDenied: true, foreignDenied: true, authorizedSucceeded: true,
      attestedAt, expiresAt: attestationExpiresAt },
  };
}

function registrationBody(generation = 1, dataset = datasetId) {
  return {
    ...R, generation, datasetId: dataset, locatorDigest: sha256(generation === 1 ? 'a06-locator' : `a06-locator-${generation}`),
    sourceId: 'source', sourceRevision: 'rev-1', sourceAclRevision: 1,
    documentId: 'document', documentRevision: 1, documentDigest: artifactDigest,
    evidenceId: 'artifact', evidenceRevision: 1, evidenceDigest: artifactDigest,
    scopedEvidence: { scope: organization, brain: brainId, ref: { evidenceId: 'artifact', revision: 1, digest: artifactDigest } },
    provenanceDigest: sha256('a06-provenance'), use: 'factual_evidence', spanStart: 0, spanEnd: 8,
    passageDigest: sha256('a06-passage'), chunkId: uuid(), providerDocumentId: uuid(), chunkIndex: generation,
  };
}

function reasonGrant(issuer: TenantContext, reader: TenantContext, grantId: string): Extract<Grant, { kind: 'direct' }> {
  return {
    version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0,
    policyVersion: 'fixture-policy', grantor: issuer.principal.subject, grantee: reader.principal.subject,
    granteeScope: reader.principal.scope, issuedAt: early, expiresAt: future, delegationAllowed: false,
    capability: { version: 1, capabilityId: 'a06-company-brain-read', action: 'read', purpose: 'reason',
      exportAllowed: false, resource: { scope: organization, kind: 'brain', resourceId: brainId } },
  };
}

type Conn = { name: string; admin: ConnectionPool; app: ConnectionPool; route: ConnectionPool; credential: ConnectionPool; recovery: ConnectionPool };
type Outcome = 'ok' | 'denied';
type Read = 'none' | Record<string, unknown>[];
type Journal = FileDenialJournal;

// Only an authorization/fence refusal counts as "denied"; any other error (SQL bug, bad fixture) fails the test loudly.
const deniedCodes = new Set(['42501', '40001']);
const deniedMessages = /denial_authority_unavailable|journal_unwitnessed_tail|recovery_required|recovery_watermark|restore|fence|incarnation|brain_ticket_|brain_registry_scope_unavailable|brain_credential_|gate/;
function refusal(error: unknown): string | undefined {
  if (error instanceof PolicyDenied) return 'PolicyDenied';
  if (!(error instanceof Error)) return undefined;
  const code = (error as Error & { code?: unknown }).code;
  if (typeof code === 'string' && deniedCodes.has(code)) return `${code}:${error.message}`;
  return deniedMessages.test(error.message) ? error.message : undefined;
}

export async function brainRegistryRecoveryCases(t: TestContext, db: BrainRegistryRecoveryDb) {
  const created: string[] = [];
  const open: ConnectionPool[] = [];
  const temporary = await mkdtemp(join(tmpdir(), 'v2-a06-'));
  const host = (query: string) => withConnection(db.host, sql => sql.query(query));
  t.after(async () => {
    await Promise.allSettled(open.splice(0).map(pool => db.close(pool)));
    for (const name of created.reverse()) await host(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`).catch(() => undefined);
    await rm(temporary, { recursive: true, force: true });
  });
  t.diagnostic(`A-06 build=${candidateBuild ? 'candidate (0034 listed)' : 'base (no 0034; 0033 SQL revoke path)'}`);

  function connect(name: string): Conn {
    // postgresPool caps the process at 16 connections and the main suite holds some: one connection per role,
    // and every copy is disconnected as soon as its phase ends.
    const conn = { name, admin: db.pool(name), app: db.pool(name, 'app', 1), route: db.pool(name, 'route_writer', 1), credential: db.pool(name, 'credential_writer', 1),
      recovery: db.pool(name, 'recovery') };
    open.push(conn.admin, conn.app, conn.route, conn.credential, conn.recovery);
    return conn;
  }
  async function disconnect(conn: Conn) {
    for (const pool of [conn.admin, conn.app, conn.route, conn.credential, conn.recovery]) {
      const index = open.indexOf(pool);
      if (index < 0) continue;
      open.splice(index, 1);
      await db.close(pool);
    }
  }
  // A failed subtest leaves its copies connected; release them so the next subtest stays under the pool cap.
  const releaseStale = () => Promise.allSettled(open.splice(0).map(pool => db.close(pool)));
  async function copy(name: string, template: string) {
    await host(`CREATE DATABASE ${name} TEMPLATE ${template}`);
    created.push(name);
    // Database-level ACLs are not part of the template; the recovery build migrates as v2_owner.
    await host(`GRANT CREATE ON DATABASE ${name} TO v2_owner`);
    return connect(name);
  }
  let journals = 0;
  const journalDirectories = new Map<Journal, string>();
  async function journal(): Promise<Journal> {
    const directory = join(temporary, `journal-${++journals}`);
    await mkdir(join(directory, 'ledger'), { recursive: true, mode: 0o700 });
    await mkdir(join(directory, 'witness'), { mode: 0o700 });
    const file = new FileDenialJournal(join(directory, 'ledger'), join(directory, 'witness', 'head.json'), randomBytes(32));
    await file.initialize();
    journalDirectories.set(file, directory);
    return file;
  }
  const admin = (conn: Conn, query: string, parameters: unknown[] = []) =>
    withConnection(conn.admin, sql => sql.query(query, parameters));
  async function mutate<T>(conn: Conn, authority: DenialJournal, context: TenantContext,
    role: 'v2_registry_route_writer' | 'v2_registry_credential_writer', work: (sql: Sql) => Promise<T>) {
    const head = await authority.head();
    return withConnection(role === 'v2_registry_route_writer' ? conn.route : conn.credential, client => transaction(client, async sql => {
      await sql.query(`SET LOCAL ROLE ${role}`);
      await bindTenantSettings(sql, context, accessControl, head, deployment);
      return work(sql);
    }));
  }
  async function ledgerDigest(conn: Conn) {
    const rows = (await admin(conn, 'SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal')).rows;
    return { rows: rows.length, last: String(rows.at(-1)?.name), digest: canonicalDigest(rows) };
  }

  // ---- Fixture: route active, two credentials active, two unexpired tickets, live Brain grants. ----
  const seedName = 'v2_a06_seed';
  await host(`CREATE DATABASE ${seedName}`);
  created.push(seedName);
  const seeded = connect(seedName);
  await admin(seeded, `GRANT CREATE ON DATABASE ${seedName} TO v2_owner;
    GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`);
  if (candidateBuild) await db.applyHistoricalMigrations(seeded.admin, A06_MIGRATION);
  else await migrate(seeded.admin);
  await seedDeployment(seeded.admin);
  await db.seed(seeded.admin);
  const genesisJournal = await journal();
  await new Recovery(seeded.recovery, genesisJournal).restoreLegacy(() => Promise.resolve());
  const bind = async (context: TenantContext) => {
    await provision(seeded.admin, sql => seedFixtureIdentity(sql, context));
    return resolveFixtureIdentity(seeded.admin, context, genesisJournal);
  };
  const owner = await bind(db.owner);
  const companyOwner = await bind(db.companyOwner);
  const peer = await bind(db.peer);
  const ownerGrant = reasonGrant(companyOwner, owner, 'a06-owner-brain-read');
  const peerGrant = reasonGrant(companyOwner, peer, 'a06-peer-brain-read');
  const peerSubject = peer.principal.subject;
  await provision(seeded.admin, async sql => {
    await storeGrant(sql, ownerGrant, companyOwner);
    await storeGrant(sql, peerGrant, companyOwner);
  });
  // The peer is a second principal of the same caller scope with its own reason purpose and source/document ACL.
  await admin(seeded, `UPDATE v2.memberships SET purposes=array_append(purposes,'reason'::v2.id)
    WHERE scope_id=$1 AND principal_id=$2 AND NOT ('reason'::v2.id = ANY(purposes))`, [callerScopeId, peerSubject.principalId]);
  const aclKey = [brainScopeId, brainId, callerScopeId, peerSubject.principalId, peerSubject.actorId];
  await admin(seeded, "INSERT INTO v2.source_acl VALUES ($1,$2,'source',$3,$4,$5,1,true)", aclKey);
  await admin(seeded, "INSERT INTO v2.document_acl VALUES ($1,$2,'document',$3,$4,$5,1,true)", aclKey);

  const route = routeBody();
  assert.deepEqual((await mutate(seeded, genesisJournal, owner, 'v2_registry_route_writer', sql =>
    sql.query('SELECT v2.stage_brain_route_generation($1,0,$2) AS generation', [route, issueCommand('stage')]))).rows,
  [{ generation: '1' }]);
  await mutate(seeded, genesisJournal, owner, 'v2_registry_route_writer', sql =>
    sql.query('SELECT v2.register_brain_source($1,$2)', [registrationBody(), issueCommand('register')]));
  // Publishes a staged generation through the pinned Cognee adapter (mocked transport), as the D1 suite does.
  async function activateRoute(conn: Conn, authority: DenialJournal, body: ReturnType<typeof routeBody>, expected: number,
    label: string) {
    const endpoint = 'https://cognee-fixture.invalid';
    const transport = t.mock.method(globalThis, 'fetch', (url: string) => {
      assert.equal(url, endpoint + '/openapi.json');
      return Promise.resolve(new Response(openApiBytes));
    });
    try {
      const pin = { endpoint, datasetId: body.datasetId, generation: body.generation, openApiDigest: body.servedOpenApiSha256 };
      const activated = await activateCognee({ ...pin, modes: body.searchModes, attestation: {
        ...pin, anonymous: 401, foreign: 403, authorized: true, expiresAt: Date.parse(body.attestationExpiresAt),
      } }, () => undefined, Date.now() + 5000, new AbortController().signal, () => Promise.resolve(false));
      assert.equal(activated.kind, 'ok');
      const observedManifestDigest = canonicalDigest(activated.adapter.activatedManifest);
      assert.equal(observedManifestDigest, body.manifestDigest);
      await mutate(conn, authority as Journal, owner, 'v2_registry_route_writer', sql =>
        sql.query('SELECT v2.activate_brain_route_generation($1,$2,$3)',
          [{ ...R, generation: body.generation }, expected, { ...issueCommand(label), observedManifestDigest }]));
    } finally {
      transport.mock.restore();
    }
  }
  await activateRoute(seeded, genesisJournal, route, 0, 'activate');
  const credential = (context: TenantContext, grant: typeof ownerGrant, suffix: string) => ({
    principalId: context.principal.subject.principalId, actorId: context.principal.subject.actorId,
    grantId: grant.grantId, grantRevision: grant.revision, grantEpoch: grant.revokeEpoch, credentialEpoch: 0,
    cogneeUserId: `40000000-0000-4000-8000-${suffix.padStart(12, '0')}`, credentialRef: `credref:a06-${suffix}`,
    effectiveAt: early,
  });
  for (const [context, grant, suffix] of [[owner, ownerGrant, '1'], [peer, peerGrant, '2']] as const) {
    assert.deepEqual((await mutate(seeded, genesisJournal, owner, 'v2_registry_credential_writer', sql =>
      sql.query('SELECT v2.advance_brain_credential_epoch($1,-1,$2,$3) AS epoch',
        [binding, credential(context, grant, suffix), issueCommand(`advance-${suffix}`)]))).rows, [{ epoch: '0' }]);
  }
  const decisions = new Map<string, string>();
  for (const context of [owner, peer]) {
    const decisionId = sha256(`a06-decision:${context.principal.subject.principalId}`);
    decisions.set(context.principal.subject.principalId, decisionId);
    await admin(seeded, `INSERT INTO v2.policy_decisions
      (decision_id,scope_id,actor_id,principal_id,role,session_id,channel,environment_id,operation,outcome,code,
        policy_digest,request_digest,target_digest,deny_watermark,correlation_id,binding_kind)
      VALUES ($1,$2,$3,$4,$5,'a06-ticket-session','worker',$6,'brain.retrieve','allow','allowed',$7,$8,$9,0,
        'a06-ticket-correlation','read')`,
    [decisionId, callerScopeId, context.principal.subject.actorId, context.principal.subject.principalId,
      context.principal.role, environmentId, fixturePolicyDigest, sha256('a06-request'), sha256('a06-target')]);
  }
  const ticketFor = (context: TenantContext, label: string) => {
    const grant = context === owner ? ownerGrant : peerGrant;
    return { ...binding, credentialEpoch: 0, principalId: context.principal.subject.principalId,
      actorId: context.principal.subject.actorId, grantId: grant.grantId, grantRevision: grant.revision,
      grantEpoch: grant.revokeEpoch, policyDecisionId: decisions.get(context.principal.subject.principalId)!,
      turnGoalId: 'a06-goal', turnWorkflowId: 'a06-workflow', turnRunId: 'a06-run', turnActivityId: label,
      turnAttempt: 1, turnParticipantId: 'a06-participant', ticketDigest: sha256(`a06-ticket:${label}`),
      issuerWorkloadId: 'a06-workload', expiresAt: new Date(Date.now() + 4 * 60_000).toISOString() };
  };
  type Ticket = ReturnType<typeof ticketFor>;
  const issue = (conn: Conn, authority: Journal, ticket: Ticket) =>
    mutate(conn, authority, owner, 'v2_registry_credential_writer', sql =>
      sql.query('SELECT v2.issue_brain_ticket($1,$2) AS ticket', [ticket, issueCommand(`issue-${ticket.turnActivityId}`)]));
  const consume = (conn: Conn, authority: Journal, ticket: Ticket, label: string) =>
    mutate(conn, authority, owner, 'v2_registry_credential_writer', sql =>
      sql.query('SELECT v2.consume_brain_ticket($1,$2) AS ticket', [ticket, issueCommand(`consume-${label}`)]));
  const ownerTicket = ticketFor(owner, 'owner-snapshot-ticket');
  const peerTicket = ticketFor(peer, 'peer-snapshot-ticket');
  assert.deepEqual((await issue(seeded, genesisJournal, ownerTicket)).rows, [{ ticket: ownerTicket.ticketDigest }]);
  assert.deepEqual((await issue(seeded, genesisJournal, peerTicket)).rows, [{ ticket: peerTicket.ticketDigest }]);
  const ticketDeadline = Date.parse(ownerTicket.expiresAt);

  // ---- Observation through the runtime roles (v2_app reads, credential writer issue/consume). ----
  async function attempt(work: () => Promise<unknown>, notes: string[], label: string): Promise<Outcome> {
    try {
      await work();
      return 'ok';
    } catch (error) {
      const reason = refusal(error);
      if (!reason) throw error;
      notes.push(`${label}: ${reason}`);
      return 'denied';
    }
  }
  async function read(conn: Conn, authority: Journal, context: TenantContext, query: string, notes: string[], label: string): Promise<Read> {
    try {
      const { rows } = await fixtureBroker(conn.app, authority).run(context, reasonRead, sql => sql.query(query));
      return rows.length ? rows : 'none';
    } catch (error) {
      const reason = refusal(error);
      if (!reason) throw error;
      notes.push(`${label}: ${reason}`);
      return 'none';
    }
  }
  const routeQuery = 'SELECT generation,status FROM v2.brain_route_generations ORDER BY generation';
  const credentialQuery = 'SELECT principal_id,credential_epoch,status FROM v2.brain_principal_credentials ORDER BY credential_epoch';
  // `consumeSnapshot=false` keeps the snapshot ticket unconsumed when observing the DB the snapshot is taken from.
  async function observe(conn: Conn, authority: Journal, context: TenantContext, snapshotTicket: Ticket, label: string,
    consumeSnapshot = true) {
    assert.ok(Date.now() < ticketDeadline - 10_000, 'snapshot ticket must still be unexpired when observed');
    const notes: string[] = [];
    const who = context === owner ? 'owner' : 'peer';
    const result = {
      route: await read(conn, authority, context, routeQuery, notes, `${who} route read`),
      credential: await read(conn, authority, context, credentialQuery, notes, `${who} credential read`),
      issueFresh: await attempt(() => issue(conn, authority, ticketFor(context, `${label}-${who}-fresh`)), notes, `${who} issue`),
      consumeSnapshotTicket: consumeSnapshot ? await attempt(() => consume(conn, authority, snapshotTicket, `${label}-${who}`),
        notes, `${who} consume snapshot ticket`) : 'not-attempted',
    };
    t.diagnostic(`A-06 ${conn.name} ${label} ${who}: ${JSON.stringify(result)}${notes.length ? ' | ' + notes.join('; ') : ''}`);
    return result;
  }
  // Superuser readback of the registry rows for R: route status, every credential epoch, and revoke audit events.
  async function registryState(conn: Conn) {
    const where = '(environment_id,caller_scope_id,brain_scope_id,brain_id)=($1,$2,$3,$4)';
    const key = [environmentId, callerScopeId, brainScopeId, brainId];
    return {
      routes: (await admin(conn, `SELECT generation,status FROM v2.brain_route_generations WHERE ${where} ORDER BY generation`, key)).rows,
      credentials: (await admin(conn, `SELECT principal_id,credential_epoch,status FROM v2.brain_principal_credentials
        WHERE ${where} ORDER BY principal_id,credential_epoch`, key)).rows,
      revokeEvents: (await admin(conn, `SELECT event_id,idempotency_key,command_digest,event_type,generation,principal_id,
          credential_epoch FROM v2.brain_provider_events WHERE ${where}
          AND event_type IN ('route_revoked','credential_revoke_requested') ORDER BY event_type,principal_id`, key)).rows,
    };
  }
  async function grantControl(conn: Conn) {
    const rows = (await admin(conn, `SELECT g.grant_id, g.expires_at > now() AS live, e.revoke_epoch
      FROM v2.grants g JOIN v2.grant_epochs e USING (scope_id,grant_id,revision)
      WHERE g.scope_id=$1 AND g.grant_id=ANY($2) ORDER BY g.grant_id`, [brainScopeId, [ownerGrant.grantId, peerGrant.grantId]])).rows;
    assert.deepEqual(rows, [{ grant_id: ownerGrant.grantId, live: true, revoke_epoch: '0' },
      { grant_id: peerGrant.grantId, live: true, revoke_epoch: '0' }], 'Brain grants stay live in every copy');
    return rows;
  }

  // Positive control before the snapshot: route visible, credentials visible, fresh issue succeeds.
  const before = await observe(seeded, genesisJournal, owner, ownerTicket, 'pre-snapshot', false);
  assert.deepEqual(before.route, [{ generation: '1', status: 'active' }]);
  assert.deepEqual(before.issueFresh, 'ok');
  const peerBefore = await read(seeded, genesisJournal, peer, credentialQuery, [], 'peer credential read');
  assert.deepEqual(peerBefore, [{ principal_id: peerSubject.principalId, credential_epoch: '0', status: 'active' }]);
  const snapshotLedger = await ledgerDigest(seeded);
  t.diagnostic(`A-06 snapshot ledger rows=${snapshotLedger.rows} last=${snapshotLedger.last} digest=${snapshotLedger.digest}`);
  t.diagnostic(`A-06 0033 signed sha256 expected 518ec3e762a9db00b59cb7a88b8ca3f8721dcf6279307b6f0319daa32d6d8277`);
  await disconnect(seeded);
  const snapshot = 'v2_a06_snap';
  await host(`CREATE DATABASE ${snapshot} TEMPLATE ${seedName}`);
  created.push(snapshot);

  // ---- Revoke writers: base = 0033 SQL entry points (no journal); candidate = journal-backed writer. ----
  const AdminClass = candidateBuild ? await candidateAdminClass() : undefined;
  const registryAdmin = (Class: RegistryAdminClass, conn: Conn, authority: DenialJournal) => new Class(
    new PrincipalBroker(conn.app, authority, fixtureDeployment, () => Promise.reject(new Error('fixture context already verified'))),
    new Recovery(conn.recovery, authority), conn.route, conn.credential);
  async function revokeRoute(conn: Conn, authority: Journal) {
    if (!AdminClass) {
      await mutate(conn, authority, owner, 'v2_registry_route_writer', sql =>
        sql.query("SELECT v2.revoke_brain_route_generation($1,'active',$2)", [binding, revokeCommand('route-revoke')]));
      return;
    }
    await registryAdmin(AdminClass, conn, authority).revokeRoute(owner, { ...binding, scope: gogo, expectedStatus: 'active',
      idempotencyKey: 'a06-route-revoke', eventId: uuid(), correlationId: 'a06-route-revoke', reason: 'grant_revoked' });
  }
  async function revokeCredential(conn: Conn, authority: Journal, target: TenantContext) {
    const principalId = target.principal.subject.principalId;
    if (!AdminClass) {
      await mutate(conn, authority, owner, 'v2_registry_credential_writer', sql =>
        sql.query('SELECT v2.revoke_brain_principal_credential($1,0,$2)',
          [{ ...binding, principalId }, revokeCommand('credential-revoke')]));
      return;
    }
    const grant = target === owner ? ownerGrant : peerGrant;
    await registryAdmin(AdminClass, conn, authority).revokeCredential(owner, { ...binding, scope: gogo, principalId,
      actorId: target.principal.subject.actorId, expectedEpoch: 0,
      grant: { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch },
      idempotencyKey: 'a06-credential-revoke', eventId: uuid(), correlationId: 'a06-credential-revoke', reason: 'grant_revoked' });
  }
  // The restore path the build offers. Base: Recovery.restore only. Candidate: recovery/033 first, then restore; the
  // fence must hold for every runtime path in between.
  async function restore(conn: Conn, authority: Journal, label: string, between?: () => Promise<void>) {
    if (candidateBuild) {
      await migrateRelease(conn.admin, undefined, 'recovery/033');
      await between?.();
    } else {
      t.diagnostic(`A-06 ${label}: base has no recovery/033 build; the in-between fence check is NOT RUN at base`);
    }
    await new Recovery(conn.recovery, authority).restoreLegacy(() => Promise.resolve());
  }
  const revoked = { route: 'none', credential: 'none', issueFresh: 'denied', consumeSnapshotTicket: 'denied' };

  await t.test('A-06 RED/GREEN route revoke survives a real snapshot restore with the Brain grant live', async () => {
    await releaseStale();
    const authority = await journal();
    const live = await copy('v2_a06_route_live', snapshot);
    await grantControl(live);
    await revokeRoute(live, authority);
    const afterRevoke = await registryState(live);
    assert.deepEqual(afterRevoke.routes, [{ generation: '1', status: 'revoked' }]);
    assert.deepEqual(afterRevoke.credentials.map(row => row.status), ['revocation_pending', 'revocation_pending']);
    assert.equal(afterRevoke.revokeEvents.length, 1);
    // Live positive control: the revoke itself works on the primary.
    assert.deepEqual(await observe(live, authority, owner, ownerTicket, 'live-after-revoke'), revoked);
    t.diagnostic(`A-06 journal head after route revoke: ${JSON.stringify(await authority.head())}`);
    await disconnect(live);

    // Normal restart on the restored copy: no recovery step at all.
    const restarted = await copy('v2_a06_route_restart', snapshot);
    await grantControl(restarted);
    const restartObserved = await observe(restarted, authority, owner, ownerTicket, 'normal-restart');
    await disconnect(restarted);

    // Restore through the build's recovery path, then compare the reopened copy with the primary.
    const restored = await copy('v2_a06_route_restore', snapshot);
    await grantControl(restored);
    let fenced: unknown;
    await restore(restored, authority, 'route', async () => {
      fenced = await observe(restored, authority, owner, ownerTicket, 'before-reconcile');
    });
    const restoredState = await registryState(restored);
    const restoreObserved = await observe(restored, authority, owner, ownerTicket, 'after-restore');
    t.diagnostic(`A-06 route restored ledger ${JSON.stringify(await ledgerDigest(restored))}`);
    await disconnect(restored);

    assert.deepEqual({ normalRestart: restartObserved, afterRestore: restoreObserved, restoredState },
      { normalRestart: revoked, afterRestore: revoked, restoredState: afterRevoke },
      'A-06: a revoked route must stay hidden and unusable on a restored DB (base reappears = RED)');
    if (candidateBuild) assert.deepEqual(fenced, revoked, 'reads/issue/consume are fenced between recovery/033 and reconcile');
  });

  await t.test('A-06 positive control: the same restore with no journaled revoke reopens a usable route', async () => {
    await releaseStale();
    const restored = await copy('v2_a06_route_control', snapshot);
    const empty = await journal();
    await restore(restored, empty, 'control');
    const observed = await observe(restored, empty, owner, ownerTicket, 'control-after-restore');
    await disconnect(restored);
    assert.deepEqual({ route: observed.route, credential: observed.credential, issueFresh: observed.issueFresh },
      { route: [{ generation: '1', status: 'active' }],
        credential: [{ principal_id: owner.principal.subject.principalId, credential_epoch: '0', status: 'active' }],
        issueFresh: 'ok' });
  });

  await t.test('A-06 RED/GREEN credential-only revoke of principal A survives restore; principal B keeps working', async () => {
    await releaseStale();
    const authority = await journal();
    const live = await copy('v2_a06_cred_live', snapshot);
    await grantControl(live);
    await revokeCredential(live, authority, owner);
    const afterRevoke = await registryState(live);
    assert.deepEqual(afterRevoke.routes, [{ generation: '1', status: 'active' }]);
    assert.deepEqual(afterRevoke.credentials.filter(row => row.principal_id === owner.principal.subject.principalId),
      [{ principal_id: owner.principal.subject.principalId, credential_epoch: '0', status: 'revocation_pending' },
        { principal_id: owner.principal.subject.principalId, credential_epoch: '1', status: 'revoked' }]);
    assert.equal(afterRevoke.revokeEvents.length, 1);
    // The route stays active for A; only A's credential, issue and snapshot ticket are gone.
    const ownerRevoked = { ...revoked, route: [{ generation: '1', status: 'active' }] };
    assert.deepEqual(await observe(live, authority, owner, ownerTicket, 'live-after-revoke'), ownerRevoked);
    const peerLive = await observe(live, authority, peer, peerTicket, 'live-after-revoke');
    assert.deepEqual({ credential: peerLive.credential, issueFresh: peerLive.issueFresh },
      { credential: [{ principal_id: peerSubject.principalId, credential_epoch: '0', status: 'active' }], issueFresh: 'ok' });
    await disconnect(live);

    const restarted = await copy('v2_a06_cred_restart', snapshot);
    const restartObserved = await observe(restarted, authority, owner, ownerTicket, 'normal-restart');
    await disconnect(restarted);

    const restored = await copy('v2_a06_cred_restore', snapshot);
    await grantControl(restored);
    await restore(restored, authority, 'credential');
    const restoredState = await registryState(restored);
    const ownerRestored = await observe(restored, authority, owner, ownerTicket, 'after-restore');
    const peerRestored = await observe(restored, authority, peer, peerTicket, 'after-restore');
    const peerFresh = ticketFor(peer, 'after-restore-peer-consumable');
    assert.deepEqual((await issue(restored, authority, peerFresh)).rows, [{ ticket: peerFresh.ticketDigest }]);
    assert.deepEqual((await consume(restored, authority, peerFresh, 'after-restore-peer-consumable')).rows,
      [{ ticket: peerFresh.ticketDigest }], 'B consumes its new ticket after restore');
    await disconnect(restored);
    const peerExpected = { route: [{ generation: '1', status: 'active' }],
      credential: [{ principal_id: peerSubject.principalId, credential_epoch: '0', status: 'active' }],
      issueFresh: 'ok', consumeSnapshotTicket: 'denied' };
    assert.deepEqual({ normalRestart: restartObserved, ownerAfterRestore: ownerRestored, peerAfterRestore: peerRestored,
      // Normal restart before reconcile is fenced for every path (design §4 GREEN), so nothing of A is usable.
      restoredState }, { normalRestart: revoked, ownerAfterRestore: ownerRevoked, peerAfterRestore: peerExpected,
      restoredState: afterRevoke },
    'A-06: principal A stays revoked (marker e+1, pending native revoke, one event); B works with a new ticket; '
      + 'B snapshot ticket dies with the incarnation');
  });

  // ---- Candidate-only: crash points, barrier, witness custody, double recovery and the recovery ledger. ----
  const candidateOnly = { skip: candidateBuild ? false : `base 4854514 has no ${A06_MIGRATION}; journal crash/ledger cases are NOT RUN at base` };
  const routeInput = (key: string) => ({ ...binding, scope: gogo, expectedStatus: 'active' as const, idempotencyKey: key,
    eventId: uuid(), correlationId: key, reason: 'grant_revoked' });
  // Route read plus a fresh issue: the minimum that shows whether runtime paths are open.
  async function probe(conn: Conn, authority: Journal, label: string) {
    const notes: string[] = [];
    const result = {
      route: await read(conn, authority, owner, routeQuery, notes, 'route read'),
      issueFresh: await attempt(() => issue(conn, authority, ticketFor(owner, `${label}-fresh`)), notes, 'issue'),
    };
    t.diagnostic(`A-06 ${conn.name} ${label}: ${JSON.stringify(result)}${notes.length ? ' | ' + notes.join('; ') : ''}`);
    return result;
  }
  const fenced = { route: 'none', issueFresh: 'denied' };
  const usable = { route: [{ generation: '1', status: 'active' }], issueFresh: 'ok' };
  async function gateRow(conn: Conn) {
    return (await admin(conn, `SELECT is_open, restore_required, watermark::int AS watermark,
      registry_incarnation::int AS incarnation, pending->>'kind' AS pending FROM v2.recovery_gate WHERE singleton`)).rows[0];
  }
  async function routeEvents(conn: Conn) {
    return (await admin(conn, `SELECT count(*)::int AS count FROM v2.brain_provider_events WHERE event_type='route_revoked'`)).rows[0]?.count;
  }

  await t.test('A-06 crash after pending / after journal+witness: retry finishes once, gate stays fenced meanwhile', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    for (const point of ['before-journal', 'after-witness'] as const) {
      const authority = await journal();
      const conn = await copy(`v2_a06_crash_${point.replace('-', '_')}`, snapshot);
      const input = routeInput(`a06-crash-${point}`);
      const crashing: DenialJournal = { head: () => authority.head(), read: () => authority.read(),
        append: async (denial, expected) => {
          if (point === 'after-witness') await authority.append(denial, expected);
          throw new Error(`a06_crash_${point}`);
        } };
      await assert.rejects(registryAdmin(Class, conn, crashing).revokeRoute(owner, input), new RegExp(`a06_crash_${point}`));
      const incarnation = (await gateRow(conn))?.incarnation;
      assert.deepEqual(await gateRow(conn), { is_open: false, restore_required: false, watermark: 0, incarnation,
        pending: 'revoke_brain_route_generation' }, `${point}: pending stays closed`);
      assert.deepEqual(await probe(conn, authority, `${point}-pending`), fenced);
      assert.equal((await authority.head()).sequence, point === 'after-witness' ? 1 : 0);
      await registryAdmin(Class, conn, authority).revokeRoute(owner, input);
      await registryAdmin(Class, conn, authority).revokeRoute(owner, input);
      assert.equal((await authority.head()).sequence, 1, `${point}: exactly one journal entry`);
      assert.equal(await routeEvents(conn), 1, `${point}: exactly one audit event`);
      assert.deepEqual(await gateRow(conn), { is_open: true, restore_required: false, watermark: 1, incarnation, pending: null },
        `${point}: a live revoke does not change the incarnation`);
      assert.deepEqual((await registryState(conn)).routes, [{ generation: '1', status: 'revoked' }]);
      await disconnect(conn);
    }
  });

  await t.test('A-06 barrier: a revoke waits for an in-flight issue at the gate, then the issued ticket is dead', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_barrier', snapshot);
    const ticket = ticketFor(owner, 'barrier-ticket');
    const holder = await conn.credential.connect();
    let revoking: Promise<unknown> | undefined;
    try {
      await holder.query('BEGIN');
      const head = await authority.head();
      await holder.query('SET LOCAL ROLE v2_registry_credential_writer');
      await bindTenantSettings(holder, owner, accessControl, head, deployment);
      assert.deepEqual((await holder.query('SELECT v2.issue_brain_ticket($1,$2) AS issued',
        [ticket, issueCommand('barrier-issue')])).rows, [{ issued: ticket.ticketDigest }]);
      revoking = registryAdmin(Class, conn, authority).revokeRoute(owner, routeInput('a06-barrier'));
      revoking.catch(() => undefined);
      for (let attempt = 0; ; attempt++) {
        const waiting = await admin(conn, `SELECT 1 FROM pg_stat_activity WHERE datname=$1 AND wait_event_type='Lock'
          AND query LIKE '%recovery%'`, [conn.name]);
        if (waiting.rowCount) break;
        if (attempt > 300) assert.fail('revoke did not wait at the gate');
        await new Promise(resolve => setTimeout(resolve, 10));
      }
      assert.equal((await authority.head()).sequence, 0, 'nothing journaled while the issue holds the gate');
      await holder.query('COMMIT');
    } finally {
      await holder.query('ROLLBACK').catch(() => undefined);
      holder.release();
    }
    await revoking;
    assert.deepEqual(await attempt(() => consume(conn, authority, ticket, 'barrier'), [], 'consume'), 'denied');
    assert.deepEqual((await registryState(conn)).credentials.map(row => row.status), ['revocation_pending', 'revocation_pending']);
    await disconnect(conn);
  });

  await t.test('A-06 restore: equal heads before reconcile, failed callback, crash after projection, lost witness, second recovery', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    // Equal heads but unreconciled: the recovery build alone fences everything, even with nothing to replay.
    const empty = await journal();
    const quiet = await copy('v2_a06_equal_heads', snapshot);
    assert.deepEqual(await probe(quiet, empty, 'equal-heads-before-build'), usable);
    await migrateRelease(quiet.admin, undefined, 'recovery/033');
    assert.deepEqual(await probe(quiet, empty, 'equal-heads-unreconciled'), fenced);
    await assert.rejects(new Recovery(quiet.recovery, empty).restoreLegacy(() => Promise.reject(new Error('a06_callback_failed'))),
      /a06_callback_failed/);
    assert.deepEqual(await probe(quiet, empty, 'callback-failed'), fenced);
    assert.equal((await gateRow(quiet))?.is_open, false);
    await new Recovery(quiet.recovery, empty).restoreLegacy(() => Promise.resolve());
    assert.deepEqual(await probe(quiet, empty, 'equal-heads-reconciled'), usable);
    await disconnect(quiet);

    // A journaled route revoke, then a restored copy whose replay is interrupted after the projection commit.
    const authority = await journal();
    const live = await copy('v2_a06_restore_live', snapshot);
    await registryAdmin(Class, live, authority).revokeRoute(owner, routeInput('a06-restore-crash'));
    const liveState = await registryState(live);
    await disconnect(live);
    const restored = await copy('v2_a06_restore_crash', snapshot);
    await migrateRelease(restored.admin, undefined, 'recovery/033');
    const incarnation = (await gateRow(restored))?.incarnation;
    await assert.rejects(new Recovery(restored.recovery, authority).restoreLegacy(() => assert.fail('reconciled after crash'), sequence => {
      assert.equal(sequence, 1);
      throw new Error('a06_crash_after_projection');
    }), /a06_crash_after_projection/);
    assert.deepEqual(await probe(restored, authority, 'after-projection-crash'), fenced);
    // Lost witness: the journal cannot prove its head, so restore fails and the target stays fenced.
    const witness = join(journalDirectories.get(authority) ?? assert.fail('journal directory'), 'witness', 'head.json');
    await rename(witness, witness + '.away');
    try {
      await assert.rejects(new Recovery(restored.recovery, authority).restoreLegacy(() => assert.fail('reconciled without witness')), /ENOENT/);
    } finally {
      await rename(witness + '.away', witness);
    }
    // A witness signed with another key is rejected the same way.
    const forged = new FileDenialJournal(join(journalDirectories.get(authority)!, 'ledger'), witness, randomBytes(32));
    await assert.rejects(new Recovery(restored.recovery, forged).restoreLegacy(() => assert.fail('reconciled with forged witness')),
      /journal_integrity_error/);
    assert.deepEqual(await probe(restored, authority, 'witness-rejected'), fenced);
    await new Recovery(restored.recovery, authority).restoreLegacy(() => Promise.resolve());
    assert.deepEqual(await registryState(restored), liveState, 'resumed replay matches the primary exactly once');
    assert.deepEqual(await probe(restored, authority, 'resumed'), fenced);
    // A second recovery on the same target is safe: same state, one event, a newer incarnation.
    await migrateRelease(restored.admin, undefined, 'recovery/033');
    await new Recovery(restored.recovery, authority).restoreLegacy(() => Promise.resolve());
    assert.deepEqual(await registryState(restored), liveState);
    assert.equal(await routeEvents(restored), 1);
    assert.ok(Number((await gateRow(restored))?.incarnation) > Number(incarnation), 'second recovery takes a new incarnation');
    await disconnect(restored);
  });

  await t.test('A-06 requester and target stay distinct: the owner revokes the peer credential across restore', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const live = await copy('v2_a06_peer_live', snapshot);
    await registryAdmin(Class, live, authority).revokeCredential(owner, { ...binding, scope: gogo,
      principalId: peerSubject.principalId, actorId: peerSubject.actorId, expectedEpoch: 0,
      grant: { grantId: peerGrant.grantId, revision: peerGrant.revision, revokeEpoch: peerGrant.revokeEpoch },
      idempotencyKey: 'a06-peer-revoke', eventId: uuid(), correlationId: 'a06-peer-revoke', reason: 'grant_revoked' });
    const liveState = await registryState(live);
    const expectedCredentials = [
      { principal_id: peerSubject.principalId, credential_epoch: '0', status: 'revocation_pending' },
      { principal_id: peerSubject.principalId, credential_epoch: '1', status: 'revoked' },
      { principal_id: owner.principal.subject.principalId, credential_epoch: '0', status: 'active' }];
    assert.deepEqual(liveState.credentials, expectedCredentials);
    assert.deepEqual(liveState.revokeEvents.map(row => row.principal_id), [peerSubject.principalId]);
    await disconnect(live);
    const restored = await copy('v2_a06_peer_restore', snapshot);
    await restore(restored, authority, 'peer');
    assert.deepEqual(await registryState(restored), liveState, 'replay revokes the target principal, never the requester');
    assert.deepEqual(await probe(restored, authority, 'owner-after-peer-revoke'), usable);
    await disconnect(restored);
  });

  await t.test('A-06 a journal head that moves during reconcile keeps the target fenced', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const live = await copy('v2_a06_moving_live', snapshot);
    await registryAdmin(Class, live, authority).revokeRoute(owner, routeInput('a06-moving'));
    await disconnect(live);
    const restored = await copy('v2_a06_moving_restore', snapshot);
    await migrateRelease(restored.admin, undefined, 'recovery/033');
    // Another custody writer appends after replay but before reopen; the independent head read must refuse to open.
    await assert.rejects(new Recovery(restored.recovery, authority).restoreLegacy(async head => {
      assert.equal(head.sequence, 1);
      await authority.append({ kind: 'revoke_grant', scope: organization, targetId: 'a06-unrelated-grant', commandId: 'a06-late-entry' });
    }), /recovery_watermark_mismatch/);
    assert.deepEqual(await gateRow(restored).then(row => [row?.is_open, row?.restore_required]), [false, true]);
    assert.deepEqual(await probe(restored, authority, 'moved-head'), fenced);
    await new Recovery(restored.recovery, authority).restoreLegacy(head => Promise.resolve(assert.equal(head.sequence, 2)));
    assert.deepEqual(await gateRow(restored).then(row => [row?.is_open, row?.watermark]), [true, 2]);
    await disconnect(restored);
  });

  // ---- Review round 1 (Fable S-01..S-05, Astra F-01..F-09): FAIL-before oracles, written before the fixes. ----
  const credentialInput = (target: TenantContext, key: string, expectedEpoch = 0, generation = 1, extra: object = {}) => {
    const grant = target === owner ? ownerGrant : peerGrant;
    return { ...R, generation, scope: gogo, principalId: target.principal.subject.principalId,
      actorId: target.principal.subject.actorId, expectedEpoch,
      grant: { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch },
      idempotencyKey: key, eventId: uuid(), correlationId: key, reason: 'grant_revoked', ...extra };
  };
  const advance = (conn: Conn, authority: DenialJournal, target: TenantContext, epoch: number, expected: number,
    generation = 1, suffix = `${target.principal.subject.principalId}-${generation}-${epoch}`) =>
    mutate(conn, authority, owner, 'v2_registry_credential_writer', sql => sql.query(
      'SELECT v2.advance_brain_credential_epoch($1,$2,$3,$4) AS epoch', [{ ...R, generation }, expected,
        { ...credential(target, target === owner ? ownerGrant : peerGrant, suffix.replace(/[^0-9]/g, '').slice(-12) || '9'),
          credentialEpoch: epoch, credentialRef: `credref:a06-${suffix}` }, issueCommand(`advance-${suffix}`)]));
  const ack = (conn: Conn, authority: DenialJournal, target: TenantContext, pendingEpoch: number, generation = 1) =>
    mutate(conn, authority, owner, 'v2_registry_credential_writer', sql => sql.query(
      'SELECT v2.ack_brain_principal_credential_revocation($1,$2,$3) AS epoch',
      [{ ...R, generation, principalId: target.principal.subject.principalId }, pendingEpoch,
        issueCommand(`ack-${target.principal.subject.principalId}-${generation}-${pendingEpoch}`)]));
  // The gate is never wedged and nothing reached custody: open, no pending, journal and witness bytes unchanged.
  async function custodyUntouched(conn: Conn, authority: Journal, before: { log: string; witness: string; head: unknown }) {
    const directory = journalDirectories.get(authority) ?? assert.fail('journal directory');
    assert.equal(await readFile(join(directory, 'ledger', 'denials.jsonl'), 'utf8'), before.log, 'journal log unchanged');
    assert.equal(await readFile(join(directory, 'witness', 'head.json'), 'utf8'), before.witness, 'witness unchanged');
    assert.deepEqual(await authority.head(), before.head);
    const row = await gateRow(conn);
    assert.deepEqual([row?.is_open, row?.pending, row?.restore_required], [true, null, false], 'gate stays open, no pending');
  }
  async function custodyBytes(authority: Journal) {
    const directory = journalDirectories.get(authority) ?? assert.fail('journal directory');
    return { log: await readFile(join(directory, 'ledger', 'denials.jsonl'), 'utf8'),
      witness: await readFile(join(directory, 'witness', 'head.json'), 'utf8'), head: await authority.head() };
  }
  async function snapshotOf(conn: Conn, name: string) {
    await disconnect(conn);
    await host(`CREATE DATABASE ${name} TEMPLATE ${conn.name}`);
    created.push(name);
    return connect(conn.name);
  }

  await t.test('S-01a/F-06 an eventId already used by a 0033 event cannot journal a denial or wedge the gate', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_s01', snapshot);
    const existing = (await admin(conn, `SELECT event_id::text AS id FROM v2.brain_provider_events
      WHERE event_type='route_staged' LIMIT 1`)).rows[0]?.id as string ?? assert.fail('fixture stage event');
    // (a) eventId of an existing 0033 event.
    const before = await custodyBytes(authority);
    await assert.rejects(registryAdmin(Class, conn, authority).revokeRoute(owner,
      { ...routeInput('a06-s01-a'), eventId: existing }));
    await custodyUntouched(conn, authority, before);
    assert.deepEqual(await probe(conn, authority, 's01-a'), usable);
    await disconnect(conn);
  });

  await t.test('S-01b two revokes of different targets with one eventId: the second never journals', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_s01b', snapshot);
    const shared = uuid();
    await registryAdmin(Class, conn, authority).revokeCredential(owner, { ...credentialInput(peer, 'a06-s01-b1'), eventId: shared });
    const before = await custodyBytes(authority);
    await assert.rejects(registryAdmin(Class, conn, authority).revokeRoute(owner, { ...routeInput('a06-s01-b2'), eventId: shared }));
    await custodyUntouched(conn, authority, before);
    assert.deepEqual(await probe(conn, authority, 's01-b'), usable);
    await disconnect(conn);
  });

  await t.test('S-01c a 0033 command holding the derived command id or the root key blocks the revoke before append', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_s01c', snapshot);
    let before;
    await mutate(conn, authority, owner, 'v2_registry_route_writer', sql => sql.query(
      'SELECT v2.stage_brain_route_generation($1,1,$2)', [routeBody(2, '30000000-0000-4000-8000-000000000002'),
        { ...issueCommand('s01-derived'), commandId: registryRecoveryCommandId({ ...R, idempotencyKey: 'a06-s01-c' }) }]));
    const rootTicket = ticketFor(owner, 's01-root-ticket');
    await mutate(conn, authority, owner, 'v2_registry_credential_writer', sql => sql.query(
      'SELECT v2.issue_brain_ticket($1,$2)', [rootTicket, { ...issueCommand('s01-root'), commandId: 'a06-s01-root' }]));
    for (const [label, key] of [['derived', 'a06-s01-c'], ['root', 'a06-s01-root']] as const) {
      before = await custodyBytes(authority);
      await assert.rejects(registryAdmin(Class, conn, authority).revokeRoute(owner, routeInput(key)), Error, label);
      await custodyUntouched(conn, authority, before);
    }
    assert.deepEqual(await probe(conn, authority, 's01-after'), usable);
    await disconnect(conn);
  });

  await t.test('S-02a restore to a snapshot before stage finishes and keeps the revoked generation tombstoned', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    // (a) before stage: generation 2 is staged and revoked after the snapshot.
    const authorityA = await journal();
    const liveA = await copy('v2_a06_s02a_live', snapshot);
    const gen2 = routeBody(2, '30000000-0000-4000-8000-000000000012');
    await mutate(liveA, authorityA, owner, 'v2_registry_route_writer', sql => sql.query(
      'SELECT v2.stage_brain_route_generation($1,1,$2)', [gen2, issueCommand('s02a-stage')]));
    await registryAdmin(Class, liveA, authorityA).revokeRoute(owner, { ...routeInput('a06-s02a'), generation: 2, expectedStatus: 'staged' });
    await disconnect(liveA);
    const restoredA = await copy('v2_a06_s02a_restore', snapshot);
    await restore(restoredA, authorityA, 's02a');
    assert.deepEqual((await gateRow(restoredA))?.is_open, true, 'restore completes');
    assert.deepEqual(await probe(restoredA, authorityA, 's02a-gen1'), usable);
    await assert.rejects(mutate(restoredA, authorityA, owner, 'v2_registry_route_writer', sql => sql.query(
      'SELECT v2.stage_brain_route_generation($1,1,$2)', [routeBody(2, '30000000-0000-4000-8000-000000000013'),
        issueCommand('s02a-reuse')])), /tombstoned|scope_unavailable|conflict/, 'revoked generation 2 is never reused');
    await disconnect(restoredA);
  });

  await t.test('S-02b restore to a snapshot before activate forces the quiesced-revoked route to revoked', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authorityB = await journal();
    const liveB = await copy('v2_a06_s02b_live', snapshot);
    // 0033 activates a successor only when no credential of another generation is active: retire both first.
    for (const target of [owner, peer]) {
      await registryAdmin(Class, liveB, authorityB).revokeCredential(owner,
        credentialInput(target, `a06-s02b-${target.principal.subject.principalId}`));
      await ack(liveB, authorityB, target, 0);
    }
    const gen2b = routeBody(2, '30000000-0000-4000-8000-000000000022');
    await mutate(liveB, authorityB, owner, 'v2_registry_route_writer', sql => sql.query(
      'SELECT v2.stage_brain_route_generation($1,1,$2)', [gen2b, issueCommand('s02b-stage')]));
    await mutate(liveB, authorityB, owner, 'v2_registry_route_writer', sql => sql.query(
      'SELECT v2.register_brain_source($1,$2)', [registrationBody(2, gen2b.datasetId), issueCommand('s02b-register')]));
    await activateRoute(liveB, authorityB, gen2b, 1, 's02b-activate');
    assert.deepEqual((await registryState(liveB)).routes, [{ generation: '1', status: 'quiesced' }, { generation: '2', status: 'active' }]);
    await registryAdmin(Class, liveB, authorityB).revokeRoute(owner, { ...routeInput('a06-s02b'), expectedStatus: 'quiesced' });
    await disconnect(liveB);
    const restoredB = await copy('v2_a06_s02b_restore', snapshot);
    await restore(restoredB, authorityB, 's02b');
    assert.deepEqual((await registryState(restoredB)).routes, [{ generation: '1', status: 'revoked' }],
      'an older live state is forced to revoked; expectedStatus is only the live CAS');
    assert.deepEqual((await registryState(restoredB)).credentials.filter(row => row.credential_epoch === '0').map(row => row.status),
      ['revocation_pending', 'revocation_pending'], 'the journaled credential revokes replay too; their ACKs were never journaled');
    assert.deepEqual(await probe(restoredB, authorityB, 's02b'), fenced);
    await disconnect(restoredB);
  });

  await t.test('S-02c restore to a snapshot before a regrant keeps the absent epoch as a tombstone', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authorityC = await journal();
    const liveC = await copy('v2_a06_s02c_live', snapshot);
    await registryAdmin(Class, liveC, authorityC).revokeCredential(owner, credentialInput(owner, 'a06-s02c-0'));
    await ack(liveC, authorityC, owner, 0);
    assert.deepEqual((await advance(liveC, authorityC, owner, 2, 1)).rows, [{ epoch: '2' }]);
    await registryAdmin(Class, liveC, authorityC).revokeCredential(owner, credentialInput(owner, 'a06-s02c-2', 2));
    await disconnect(liveC);
    const restoredC = await copy('v2_a06_s02c_restore', snapshot);
    await restore(restoredC, authorityC, 's02c');
    assert.equal((await gateRow(restoredC))?.is_open, true, 'restore completes with epoch 2 absent from the snapshot');
    const ownerRows = (await registryState(restoredC)).credentials.filter(row => row.principal_id === owner.principal.subject.principalId);
    assert.deepEqual(ownerRows, [{ principal_id: owner.principal.subject.principalId, credential_epoch: '0', status: 'revocation_pending' },
      { principal_id: owner.principal.subject.principalId, credential_epoch: '1', status: 'revoked' }]);
    await assert.rejects(advance(restoredC, authorityC, owner, 2, 1, 1, 'owner-regrant'), /tombstoned|native_revocation|conflict/,
      'the orphaned epoch 2 is never reissued');
    await disconnect(restoredC);
  });

  await t.test('F-01 Recovery.apply refuses a registry denial without the writer authorizer', candidateOnly, async () => {
    await releaseStale();
    const authority = await journal();
    const conn = await copy('v2_a06_f01', snapshot);
    const before = await custodyBytes(authority);
    const denial = registryDenial({ ...routeInput('a06-f01'), kind: 'revoke_brain_route_generation',
      requester: owner.principal.subject });
    await assert.rejects(new Recovery(conn.recovery, authority).apply(denial));
    await custodyUntouched(conn, authority, before);
    assert.deepEqual(await probe(conn, authority, 'f01'), usable);
    await disconnect(conn);
  });

  await t.test('F-02/S-04 restore never appends a snapshot pending without its receipt or with a foreign prefix', candidateOnly, async () => {
    await releaseStale();
    const authority = await journal();
    const conn = await copy('v2_a06_f02', snapshot);
    const before = await custodyBytes(authority);
    const denial = registryDenial({ ...routeInput('a06-f02'), kind: 'revoke_brain_route_generation', requester: owner.principal.subject });
    await admin(conn, 'UPDATE v2.recovery_gate SET is_open=false, pending=$1 WHERE singleton', [denial]);
    await migrateRelease(conn.admin, undefined, 'recovery/033');
    await assert.rejects(new Recovery(conn.recovery, authority).restoreLegacy(() => Promise.resolve()));
    const directory = journalDirectories.get(authority)!;
    assert.equal(await readFile(join(directory, 'ledger', 'denials.jsonl'), 'utf8'), before.log, 'no unreceipted append');
    assert.equal(await readFile(join(directory, 'witness', 'head.json'), 'utf8'), before.witness);
    // A pending whose DB head is not a prefix of the journal is refused before any write as well.
    await admin(conn, `UPDATE v2.recovery_gate SET pending=$1, head=$2 WHERE singleton`,
      [{ kind: 'revoke_grant', scope: organization, targetId: 'a06-f02-grant', commandId: 'a06-f02-prefix' }, 'f'.repeat(64)]);
    await assert.rejects(new Recovery(conn.recovery, authority).restoreLegacy(() => Promise.resolve()));
    assert.equal(await readFile(join(directory, 'ledger', 'denials.jsonl'), 'utf8'), before.log, 'no append over a foreign prefix');
    await disconnect(conn);
  });

  await t.test('S-05 the replay helper refuses a forged pending without its writer receipt', candidateOnly, async () => {
    await releaseStale();
    const conn = await copy('v2_a06_s05', snapshot);
    const denial = registryDenial({ ...routeInput('a06-s05'), kind: 'revoke_brain_route_generation',
      requester: owner.principal.subject });
    const hash = sha256('a06-s05-forged-entry');
    // The recovery identity itself closes the gate with a pending and projects a denial row, but holds no receipt.
    await assert.rejects(withConnection(conn.admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_recovery');
      await sql.query('UPDATE v2.recovery_gate SET is_open=false, pending=$1 WHERE singleton', [denial]);
      await sql.query(`INSERT INTO v2.denials (sequence, command_id, scope_id, kind, brain_id, target_id, entry_hash)
        VALUES (1,$1,$2,$3,NULL,$4,$5)`, [denial.commandId, callerScopeId, denial.kind, denial.targetId, hash]);
      await sql.query('SELECT v2.replay_brain_registry_denial(1,$1,$2)', [hash, denial]);
    })), { code: '42501' });
    assert.deepEqual((await registryState(conn)).routes, [{ generation: '1', status: 'active' }], 'no forged revoke applied');
    await disconnect(conn);
  });

  await t.test('F-03 each registry kind is authorized only through its own writer role', candidateOnly, async () => {
    await releaseStale();
    const conn = await copy('v2_a06_f03', snapshot);
    const privilege = async (role: string, fn: string) => (await admin(conn,
      `SELECT has_function_privilege($1::name, p.oid, 'EXECUTE') AS held FROM pg_proc p
       JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='v2' AND p.proname=$2`, [role, fn])).rows.map(row => row.held);
    assert.deepEqual(await privilege('v2_registry_route_writer', 'authorize_brain_route_recovery'), [true]);
    assert.deepEqual(await privilege('v2_registry_route_writer', 'authorize_brain_credential_recovery'), [false]);
    assert.deepEqual(await privilege('v2_registry_credential_writer', 'authorize_brain_credential_recovery'), [true]);
    assert.deepEqual(await privilege('v2_registry_credential_writer', 'authorize_brain_route_recovery'), [false]);
    for (const shared of ['v2_recovery', 'v2_app', 'v2_runtime_admin', 'v2_policy']) {
      assert.deepEqual(await privilege(shared, 'authorize_brain_route_recovery'), [false], shared);
      assert.deepEqual(await privilege(shared, 'authorize_brain_credential_recovery'), [false], shared);
    }
    await disconnect(conn);
  });

  await t.test('F-04 a credential provisioned after the snapshot and closed by a route revoke stays pending native revoke', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    let live = await copy('v2_a06_f04_live', snapshot);
    // Peer moves to epoch 2 after the base snapshot: revoke epoch 0, ACK, snapshot, then grant epoch 2.
    await registryAdmin(Class, live, authority).revokeCredential(owner, credentialInput(peer, 'a06-f04-peer-0'));
    await ack(live, authority, peer, 0);
    live = await snapshotOf(live, 'v2_a06_f04_snap');
    assert.deepEqual((await advance(live, authority, peer, 2, 1)).rows, [{ epoch: '2' }]);
    await registryAdmin(Class, live, authority).revokeRoute(owner, routeInput('a06-f04-route'));
    await disconnect(live);
    const restored = await copy('v2_a06_f04_restore', 'v2_a06_f04_snap');
    await restore(restored, authority, 'f04');
    // A later generation cannot regrant the peer while the closed epoch 2 still needs its native revoke.
    const gen2 = routeBody(2, '30000000-0000-4000-8000-000000000042');
    await mutate(restored, authority, owner, 'v2_registry_route_writer', sql => sql.query(
      'SELECT v2.stage_brain_route_generation($1,1,$2)', [gen2, issueCommand('f04-stage')]));
    await mutate(restored, authority, owner, 'v2_registry_route_writer', sql => sql.query(
      'SELECT v2.register_brain_source($1,$2)', [registrationBody(2, gen2.datasetId), issueCommand('f04-register')]));
    await activateRoute(restored, authority, gen2, 0, 'f04-activate');
    await assert.rejects(advance(restored, authority, peer, 0, -1, 2), /native_revocation|conflict|tombstoned/,
      'no regrant before the lost mapping is natively revoked');
    assert.equal((await admin(restored, 'UPDATE v2.brain_registry_native_revocations SET grant_id=$1 WHERE principal_id=$2 AND credential_epoch=2',
      [ownerGrant.grantId, peerSubject.principalId])).rowCount, 1);
    await migrateRelease(restored.admin, undefined, 'recovery/033');
    await assert.rejects(new Recovery(restored.recovery, authority).restoreLegacy(() => Promise.resolve()), /recovery_registry_effect_mismatch/);
    assert.equal((await gateRow(restored))?.is_open, false, 'wrong grant on native debt cannot discharge the signed obligation');
    await disconnect(restored);
  });

  await t.test('F-05 a typed projection column that drifts from the signed entry blocks reopening', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_f05', snapshot);
    await registryAdmin(Class, conn, authority).revokeCredential(owner, credentialInput(owner, 'a06-f05'));
    // principal_id is what the tombstone trigger keys on; the shape CHECK alone does not tie it to the signed entry.
    const drift = await admin(conn, `UPDATE v2.brain_registry_denials SET principal_id=$1
      WHERE kind='revoke_brain_principal_credential'`, [peerSubject.principalId])
      .then(() => 'updated', (error: unknown) => (error as { code?: string }).code ?? 'error');
    if (drift === 'updated') {
      await migrateRelease(conn.admin, undefined, 'recovery/033');
      await assert.rejects(new Recovery(conn.recovery, authority).restoreLegacy(() => Promise.resolve()), /proof|mismatch/);
      assert.equal((await gateRow(conn))?.is_open, false);
    } else {
      assert.equal(drift, '23514', 'the projection refuses typed columns that differ from the signed denial');
    }
    await disconnect(conn);
  });

  await t.test('F-09 an audit read holds the shared gate, so a revoke waits for it', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_f09', snapshot);
    const reader = await conn.admin.connect();
    let revoking: Promise<unknown> | undefined;
    let waited = false;
    try {
      await reader.query('BEGIN');
      await reader.query('SET LOCAL ROLE v2_registry_audit');
      await bindTenantSettings(reader, owner, { purpose: 'command', action: 'read' }, await authority.head(), deployment);
      await reader.query('SELECT count(*) FROM v2.brain_provider_events');
      revoking = registryAdmin(Class, conn, authority).revokeRoute(owner, routeInput('a06-f09'));
      revoking.catch(() => undefined);
      for (let attempt = 0; attempt < 150 && !waited; attempt++) {
        // Poll through the maintenance connection: the audit reader holds this copy's only admin connection.
        waited = (await withConnection(db.host, sql => sql.query(`SELECT 1 FROM pg_stat_activity WHERE datname=$1
          AND wait_event_type='Lock' AND query LIKE '%recovery%'`, [conn.name]))).rowCount! > 0;
        if (!waited) await new Promise(resolve => setTimeout(resolve, 10));
      }
      await reader.query('COMMIT');
    } finally {
      await reader.query('ROLLBACK').catch(() => undefined);
      reader.release();
    }
    await revoking;
    assert.equal(waited, true, 'the revoke waited at the gate for the audit transaction');
    await disconnect(conn);
  });

  await t.test('A-06 crash after the log fsync but before the witness, and a stale writer lock, finish once', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_tail', snapshot);
    const directory = journalDirectories.get(authority)!;
    const witnessPath = join(directory, 'witness', 'head.json');
    const input = routeInput('a06-tail');
    const tearing: DenialJournal = { head: () => authority.head(), read: () => authority.read(),
      append: async (denial, expected) => {
        const witness = await readFile(witnessPath, 'utf8');
        await authority.append(denial, expected);
        await writeFile(witnessPath, witness);  // the witness rename never happened
        throw new Error('a06_crash_before_witness');
      } };
    await assert.rejects(registryAdmin(Class, conn, tearing).revokeRoute(owner, input), /a06_crash_before_witness/);
    await assert.rejects(authority.read(), /journal_unwitnessed_tail/);
    assert.deepEqual(await probe(conn, authority, 'tail-torn'), fenced);
    await admin(conn, 'UPDATE v2.memberships SET active=false WHERE scope_id=$1 AND principal_id=$2', [callerScopeId, owner.principal.subject.principalId]);
    await assert.rejects(registryAdmin(Class, conn, authority).revokeRoute(owner, input), /brain_registry_revoke_not_authorized/);
    await assert.rejects(authority.head(), /journal_unwitnessed_tail/);
    await admin(conn, 'UPDATE v2.memberships SET active=true WHERE scope_id=$1 AND principal_id=$2', [callerScopeId, owner.principal.subject.principalId]);
    // A crashed writer also left its lock file: the retry fails closed until the custodian clears it.
    await writeFile(join(directory, 'ledger', 'writer.lock'), '');
    await assert.rejects(registryAdmin(Class, conn, authority).revokeRoute(owner, input), /EEXIST/);
    assert.equal((await gateRow(conn))?.is_open, false);
    await rm(join(directory, 'ledger', 'writer.lock'));
    await registryAdmin(Class, conn, authority).revokeRoute(owner, input);
    assert.equal((await authority.head()).sequence, 1);
    assert.equal(await routeEvents(conn), 1);
    assert.equal((await gateRow(conn))?.is_open, true);
    await disconnect(conn);
  });

  await t.test('S-03 a 0033-era revoke without a journal entry is imported as a verified baseline', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const live = await copy('v2_a06_s03_live', snapshot);
    // The pre-journal revoke: only the 0033 function owner can still run it (superuser fixture, rolled into the copy).
    await withConnection(live.admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_registry_controller');
      await bindTenantSettings(sql, owner, accessControl, await authority.head(), deployment);
      await sql.query("SELECT v2.revoke_brain_route_generation($1,'active',$2)", [binding, revokeCommand('s03-legacy-revoke')]);
    }));
    await registryAdmin(Class, live, authority).revokeRoute(owner, { ...routeInput('a06-s03'), expectedStatus: 'revoked', baseline: true });
    assert.equal((await authority.head()).sequence, 1, 'the verified baseline is journaled');
    await disconnect(live);
    const restored = await copy('v2_a06_s03_restore', snapshot);
    await restore(restored, authority, 's03');
    assert.deepEqual((await registryState(restored)).routes, [{ generation: '1', status: 'revoked' }]);
    assert.deepEqual(await probe(restored, authority, 's03'), fenced);
    await disconnect(restored);
    // An import for a route that is still active is refused: baseline means "already revoked, verified".
    const other = await copy('v2_a06_s03_active', snapshot);
    const fresh = await journal();
    await assert.rejects(registryAdmin(Class, other, fresh).revokeRoute(owner,
      { ...routeInput('a06-s03-active'), expectedStatus: 'revoked', baseline: true }));
    assert.equal((await fresh.head()).sequence, 0);
    await disconnect(other);
  });

  await t.test('S-07 the signed route audit survives requester readmission and the next revoke and restore', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const live = await copy('v2_a06_s07_live', snapshot);
    const admit = (conn: Conn) => provision(conn.admin, async sql => {
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,'s07-member','s07-actor','admin',1,ARRAY['access-control']::v2.id[],ARRAY['command'])`, [callerScopeId]);
      await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active,named_by)
        VALUES ('cli',$1,'s07-actor',$2,'s07-member',1,true,$3)`, [sha256('s07-member'), callerScopeId, owner.principal.subject.principalId]);
    });
    await admit(live);
    const member = await new PrincipalBroker(live.app, authority, fixtureDeployment, () => Promise.resolve({
      channel: 'cli', externalId: 's07-member', sessionId: 's07-session' })).resolve('s07-member', gogo);
    await registryAdmin(Class, live, authority).revokeRoute(member, routeInput('s07-revoke'));
    await disconnect(live);
    let restored = await copy('v2_a06_s07_restore', snapshot);
    await restore(restored, authority, 's07-first');
    assert.deepEqual((await admin(restored, "SELECT actor_id,principal_id FROM v2.brain_provider_events WHERE event_type='route_revoked'")).rows,
      [{ actor_id: null, principal_id: null }]);
    await admit(restored);
    await mutate(restored, authority, owner, 'v2_registry_route_writer', sql => sql.query(
      'SELECT v2.stage_brain_route_generation($1,1,$2)', [routeBody(2, '30000000-0000-4000-8000-000000000072'), issueCommand('s07-stage')]));
    restored = await snapshotOf(restored, 'v2_a06_s07_readmitted');
    await registryAdmin(Class, restored, authority).revokeRoute(owner, { ...routeInput('s07-next'), generation: 2, expectedStatus: 'staged' });
    await disconnect(restored);
    restored = await copy('v2_a06_s07_second', 'v2_a06_s07_readmitted');
    await restore(restored, authority, 's07-second');
    assert.deepEqual((await registryState(restored)).routes, [{ generation: '1', status: 'revoked' }, { generation: '2', status: 'revoked' }]);
    assert.equal((await gateRow(restored))?.is_open, true);
    assert.equal((await authority.head()).sequence, 2);
    await disconnect(restored);
  });

  await t.test('S-08 operator restores a torn grant revoke with its receipt after a different correlation retries', candidateOnly, async () => {
    await releaseStale();
    const authority = await journal();
    const conn = await copy('v2_a06_s08', snapshot);
    const path = join(journalDirectories.get(authority)!, 'witness', 'head.json');
    const prior = await readFile(path);
    const torn: DenialJournal = { head: () => authority.head(), read: () => authority.read(), async append(body, expected) {
      await authority.append(body, expected);
      await writeFile(path, prior);
      throw new Error('s08_after_fsync');
    } };
    const principals = new PrincipalBroker(conn.app, authority, fixtureDeployment, () => Promise.reject(new Error('verified')));
    const mutation = db.pool(conn.name, 'runtime_admin', 1);
    open.push(mutation);
    const service = new PolicyAdmin(principals, mutation, new Recovery(conn.recovery, torn));
    const request = { grant: { grantId: ownerGrant.grantId, revision: ownerGrant.revision, revokeEpoch: ownerGrant.revokeEpoch },
      resource: ownerGrant.capability.resource };
    await assert.rejects(service.revoke(companyOwner, request, 's08-original'), /s08_after_fsync/);
    await assert.rejects(service.revoke(companyOwner, request, 's08-new-correlation'), /recovery_required/);
    await assert.rejects(authority.head(), /journal_unwitnessed_tail/);
    assert.deepEqual((await admin(conn, 'SELECT v2.has_pending_revocation_receipt() AS authorized')).rows, [{ authorized: true }]);
    await restore(conn, authority, 's08-operator');
    assert.deepEqual((await admin(conn, 'SELECT command_id,kind,target_id FROM v2.denials')).rows,
      [{ command_id: (await authority.read()).entries[0]?.denial.commandId, kind: 'revoke_grant', target_id: ownerGrant.grantId }]);
    assert.equal((await authority.head()).sequence, 1);
    assert.equal((await gateRow(conn))?.is_open, true);
    await disconnect(conn);
  });

  await t.test('F-02 restore rejects a receipted pending whose next position belongs to another command', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_wrong_slot', snapshot);
    const stopped: DenialJournal = { head: () => authority.head(), read: () => authority.read(),
      append: () => Promise.reject(new Error('stop_before_append')) };
    await assert.rejects(registryAdmin(Class, conn, stopped).revokeRoute(owner, routeInput('sa-slot')), /stop_before_append/);
    await authority.append({ kind: 'tombstone_document', commandId: 'other-slot', scope: organization, brainId, targetId: 'old' });
    const before = await custodyBytes(authority);
    await migrateRelease(conn.admin, undefined, 'recovery/033');
    await assert.rejects(new Recovery(conn.recovery, authority).restoreLegacy(() => Promise.resolve()), /recovery_required/);
    assert.deepEqual(await custodyBytes(authority), before);
    assert.equal((await gateRow(conn))?.is_open, false);
    await disconnect(conn);
  });

  await t.test('S-01 writer and journal canonicalize integral JSON numbers identically', candidateOnly, async () => {
    await releaseStale();
    const authority = await journal();
    const conn = await copy('v2_a06_json_number', snapshot);
    const input = routeInput('sa-json-number');
    const denial = registryDenial({ ...input, kind: 'revoke_brain_route_generation', requester: owner.principal.subject });
    const raw = JSON.stringify(denial).replace('"version":1', '"version":1.0').replace('"generation":1', '"generation":1.00');
    assert.deepEqual(JSON.parse(raw), denial);
    await mutate(conn, authority, owner, 'v2_registry_route_writer', sql =>
      sql.query('SELECT v2.authorize_brain_route_recovery($1,0,$2)', [raw, '0'.repeat(64)]));
    await restore(conn, authority, 'sa-json-number');
    assert.equal((await authority.read()).entries[0]?.denial.commandId, denial.commandId);
    assert.equal((await gateRow(conn))?.is_open, true);
    await disconnect(conn);
  });

  await t.test('S-01 writer SQL refuses unreadable signed bodies before receipt and pending', candidateOnly, async () => {
    await releaseStale();
    const authority = await journal();
    const conn = await copy('v2_a06_schema', snapshot);
    const before = await custodyBytes(authority);
    const valid = registryDenial({ ...routeInput('sa-schema'), kind: 'revoke_brain_route_generation', requester: owner.principal.subject });
    const { commandDigest, ...base } = valid;
    for (const delta of [{ scope: { ...gogo, version: 2 } }, { scope: { ...gogo, extra: 'x' } },
      { scope: { ...gogo, version: undefined } }, { reason: 123 }, { targetId: 12 }, { unknown: true }]) {
      const body = JSON.parse(JSON.stringify({ ...base, ...delta })) as Record<string, unknown>;
      const invalid = { ...body, commandDigest: canonicalDigest(body) };
      assert.notEqual(commandDigest, invalid.commandDigest);
      assert.equal(DenialSchema.safeParse(invalid).success, false);
      await assert.rejects(mutate(conn, authority, owner, 'v2_registry_route_writer', sql =>
        sql.query('SELECT v2.authorize_brain_route_recovery($1,0,$2)', [invalid, before.head.hash])),
      /brain_registry_scope_unavailable/);
      await custodyUntouched(conn, authority, before);
      assert.deepEqual((await admin(conn, 'SELECT command_id FROM v2.brain_registry_recovery_receipts')).rows, []);
    }
    const credential = registryDenial({ ...credentialInput(peer, 'sa-credential-schema'),
      kind: 'revoke_brain_principal_credential', requester: owner.principal.subject });
    assert.equal(credential.kind, 'revoke_brain_principal_credential');
    const { commandDigest: credentialDigest, ...intent } = credential;
    for (const delta of [{ grant: { ...intent.grant, revision: '1' } }, { grant: { ...intent.grant, role: 'admin' } },
      { markerEpoch: 0 }, { expectedEpoch: -1, markerEpoch: 0 }, { expectedEpoch: Number.MAX_SAFE_INTEGER, markerEpoch: 2 ** 53 }]) {
      const body = { ...intent, ...delta };
      const invalid = { ...body, commandDigest: canonicalDigest(body) };
      assert.notEqual(invalid.commandDigest, credentialDigest);
      assert.equal(DenialSchema.safeParse(invalid).success, false);
      await assert.rejects(mutate(conn, authority, owner, 'v2_registry_credential_writer', sql =>
        sql.query('SELECT v2.authorize_brain_credential_recovery($1,0,$2)', [invalid, before.head.hash])), /brain_registry_scope_unavailable/);
      await custodyUntouched(conn, authority, before);
      assert.deepEqual((await admin(conn, 'SELECT command_id FROM v2.brain_registry_recovery_receipts')).rows, []);
    }
    await disconnect(conn);
  });

  await t.test('F-06 earlier non-registry denial reserves its command across all four journal kinds', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_taken', snapshot);
    const input = routeInput('sa-global-key');
    await new Recovery(conn.recovery, authority).apply({ kind: 'tombstone_document', scope: organization, brainId,
      targetId: 'unrelated', commandId: registryRecoveryCommandId(input) });
    const before = await custodyBytes(authority);
    await assert.rejects(registryAdmin(Class, conn, authority).revokeRoute(owner, input), /brain_registry_revoke_not_authorized/);
    await custodyUntouched(conn, authority, before);
    await disconnect(conn);
  });

  await t.test('F-06 later 0033 mutation cannot reuse the root key of a witnessed revoke', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_root', snapshot);
    await registryAdmin(Class, conn, authority).revokeCredential(owner, credentialInput(peer, 'sa-root'));
    const before = await custodyBytes(authority);
    await assert.rejects(mutate(conn, authority, owner, 'v2_registry_route_writer', sql => sql.query(
      'SELECT v2.stage_brain_route_generation($1,1,$2)', [routeBody(2, '30000000-0000-4000-8000-000000000062'),
        { ...issueCommand('sa-stage'), commandId: 'sa-root' }])), /brain_registry_command_conflict/);
    await custodyUntouched(conn, authority, before);
    await disconnect(conn);
  });

  await t.test('F-03 production factory dispatches revokes with separate single-role logins', candidateOnly, async () => {
    await releaseStale();
    const authority = await journal();
    const conn = await copy('v2_a06_factory', snapshot);
    await disconnect(conn);
    const uri = (role: Parameters<typeof db.databaseUri>[1]) => db.databaseUri(conn.name, role);
    const connections = { app: uri('app'), runtimeAdmin: uri('runtime_admin'), recovery: uri('recovery'),
      routeWriter: uri('route_writer'), credentialWriter: uri('credential_writer') };
    const persistence = await createPolicyPersistence({
      connections, deployment: fixtureDeployment, journal: authority, verify: () => Promise.resolve({
        channel: owner.channel, externalId: owner.principal.subject.principalId, sessionId: 'a06-factory' }),
    });
    try {
      const member = await persistence.principals.resolve('a06-owner', gogo);
      await persistence.registry.revokeCredential(member, credentialInput(peer, 'factory-credential'));
      await persistence.registry.revokeRoute(member, routeInput('factory-route'));
      assert.deepEqual((await authority.read()).entries.map(entry => entry.denial.kind),
        ['revoke_brain_principal_credential', 'revoke_brain_route_generation']);
    } finally {
      await persistence.close();
    }
    const result = connect(conn.name);
    assert.equal((await gateRow(result))?.is_open, true);
    assert.equal(await routeEvents(result), 1);
    await disconnect(result);
  });

  await t.test('F-03 writer checks current membership after the gate lock is acquired', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_identity_lock', snapshot);
    const before = await custodyBytes(authority);
    const holder = await conn.admin.connect();
    let rejected: Promise<void> | undefined;
    try {
      await holder.query('BEGIN');
      assert.equal((await holder.query('UPDATE v2.memberships SET active=false WHERE scope_id=$1 AND principal_id=$2',
        [callerScopeId, owner.principal.subject.principalId])).rowCount, 1);
      rejected = assert.rejects(registryAdmin(Class, conn, authority).revokeRoute(owner, routeInput('sa-lock')), /brain_registry_revoke_not_authorized/);
      void rejected.catch(() => undefined);
      for (let attempt = 0; ; attempt++) {
        const waiting = await withConnection(db.host, sql => sql.query(`SELECT 1 FROM pg_stat_activity WHERE datname=$1
          AND wait_event_type='Lock' AND query LIKE '%authorize_brain_route_recovery%'`, [conn.name]));
        if (waiting.rowCount) break;
        if (attempt >= 200) assert.fail('authorizer did not reach the membership change barrier');
        await new Promise(resolve => setTimeout(resolve, 10));
      }
      await holder.query('COMMIT');
    } finally {
      await holder.query('ROLLBACK').catch(() => undefined);
      holder.release();
    }
    await rejected;
    await custodyUntouched(conn, authority, before);
    await disconnect(conn);
  });

  await t.test('S-10 a stale deployment cannot authorize a new writer pending', candidateOnly, async () => {
    await releaseStale();
    const authority = await journal();
    const conn = await copy('v2_a06_deployment', snapshot);
    const before = await custodyBytes(authority);
    const denial = registryDenial({ ...routeInput('sa-deploy'), kind: 'revoke_brain_route_generation', requester: owner.principal.subject });
    await admin(conn, 'UPDATE v2.deployment SET policy_digest=$1', [sha256('new-deployment')]);
    await assert.rejects(mutate(conn, authority, owner, 'v2_registry_route_writer', sql => sql.query(
      'SELECT v2.authorize_brain_route_recovery($1,0,$2)', [denial, before.head.hash])), /brain_registry_scope_unavailable/);
    await custodyUntouched(conn, authority, before);
    await disconnect(conn);
  });

  await t.test('P2 both exact callers complete if a peer reopens the gate between authorize and apply', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_exact', snapshot);
    const input = routeInput('sa-exact');
    const other = registryAdmin(Class, conn, authority);
    class Interleaved extends Recovery {
      override async apply(denial: Denial) {
        await other.revokeRoute(owner, input);
        await super.apply(denial);
      }
    }
    const first = new Class(new PrincipalBroker(conn.app, authority, fixtureDeployment, () => Promise.reject(new Error('verified'))),
      new Interleaved(conn.recovery, authority), conn.route, conn.credential);
    assert.deepEqual(await first.revokeRoute(owner, input), await other.revokeRoute(owner, input));
    assert.equal(await routeEvents(conn), 1);
    assert.equal((await authority.head()).sequence, 1);
    await disconnect(conn);
  });

  await t.test('S-03 credential baseline binds the legacy marker and event to the same grant and command', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_cred_base', snapshot);
    const legacy = revokeCommand('sa-legacy-credential');
    await withConnection(conn.admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_credential_provisioner');
      await bindTenantSettings(sql, owner, accessControl, await authority.head(), deployment);
      await sql.query('SELECT v2.revoke_brain_principal_credential($1,0,$2)', [{ ...binding, principalId: peerSubject.principalId }, legacy]);
    }));
    const input = { ...credentialInput(peer, 'sa-import'), baseline: true as const };
    const before = await custodyBytes(authority);
    // A different existing grant satisfies the FK but is not the signed mapping.
    for (const [table, filter] of [['brain_principal_credentials', "credential_epoch=1 AND status='revoked'"],
      ['brain_provider_events', "event_type='credential_revoke_requested'"]] as const) {
      const update = (grantId: string) => admin(conn, `UPDATE v2.${table} SET grant_id=$1 WHERE ${filter} AND principal_id=$2`,
        [grantId, peerSubject.principalId]);
      assert.equal((await update(ownerGrant.grantId)).rowCount, 1);
      await assert.rejects(registryAdmin(Class, conn, authority).revokeCredential(owner, input), /brain_registry_revoke_not_authorized/);
      await custodyUntouched(conn, authority, before);
      assert.equal((await update(peerGrant.grantId)).rowCount, 1);
    }
    await registryAdmin(Class, conn, authority).revokeCredential(owner, input);
    await disconnect(conn);
    const restored = await copy('v2_a06_cred_base_restore', snapshot);
    await restore(restored, authority, 'sa-credential-import');
    assert.deepEqual((await registryState(restored)).credentials.filter(row => row.principal_id === peerSubject.principalId),
      [{ principal_id: peerSubject.principalId, credential_epoch: '0', status: 'revocation_pending' },
        { principal_id: peerSubject.principalId, credential_epoch: '1', status: 'revoked' }]);
    assert.deepEqual((await admin(restored, `SELECT principal_id,actor_id,grant_id,grant_revision,grant_epoch,credential_epoch
      FROM v2.brain_provider_events WHERE event_id=$1 AND event_type='credential_revoke_requested'`, [input.eventId])).rows,
    [{ principal_id: peerSubject.principalId, actor_id: peerSubject.actorId, grant_id: peerGrant.grantId,
      grant_revision: '1', grant_epoch: '0', credential_epoch: '1' }]);
    assert.equal((await gateRow(restored))?.is_open, true);
    await disconnect(restored);
  });

  await t.test('F-04 route proof rejects a mismapped closed credential and a revoked row without its native ACK', candidateOnly, async () => {
    await releaseStale();
    const Class = AdminClass ?? assert.fail('candidate writer required');
    const authority = await journal();
    const conn = await copy('v2_a06_cohort_proof', snapshot);
    const denial = await registryAdmin(Class, conn, authority).revokeRoute(owner, routeInput('sa-cohort'));
    const proof = async () => (await admin(conn, 'SELECT v2.brain_registry_denial_effective($1) AS effective', [denial])).rows[0]?.effective;
    const changeGrant = (id: string) => admin(conn, 'UPDATE v2.brain_principal_credentials SET grant_id=$1 WHERE principal_id=$2 AND credential_epoch=0',
      [id, peerSubject.principalId]);
    assert.equal(await proof(), true);
    assert.equal((await changeGrant(ownerGrant.grantId)).rowCount, 1);
    assert.equal(await proof(), false);
    await changeGrant(peerGrant.grantId);
    assert.equal(await proof(), true);
    await admin(conn, "UPDATE v2.brain_principal_credentials SET status='revoked',cognee_user_id=NULL,credential_ref=NULL WHERE principal_id=$1",
      [peerSubject.principalId]);
    assert.equal(await proof(), false);
    await disconnect(conn);
  });

  await t.test('F-07 runbook rehearsal: admission withdrawn before restore blocks a normal restart even with equal heads', candidateOnly, async () => {
    await releaseStale();
    const empty = await journal();
    const name = 'v2_a06_admission';
    const restoreId = uuid();
    await host(`CREATE DATABASE ${name} TEMPLATE ${snapshot}`);
    created.push(name);
    // 1. Isolate the target: runtime logins lose CONNECT (admission lives outside the backup); recovery identity keeps it.
    const existing = db.pool(name, 'app', 1);
    open.push(existing);
    const leased = await existing.connect();
    try {
      const pid = Number((await leased.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);
      assert.ok(Number.isSafeInteger(pid));
      await host(`REVOKE CONNECT ON DATABASE ${name} FROM PUBLIC`);
      assert.deepEqual((await leased.query('SELECT 1 AS alive')).rows, [{ alive: 1 }]);
      assert.deepEqual((await host(`SELECT pg_terminate_backend(${pid},5000) AS drained`)).rows, [{ drained: true }]);
      await assert.rejects(leased.query('SELECT 1'), /terminat|connection|closed/i);
      assert.deepEqual((await host(`SELECT pid FROM pg_stat_activity WHERE datname='${name}' AND usename='v2_app_fixture'`)).rows, []);
    } finally {
      leased.release(true);
      open.splice(open.indexOf(existing), 1);
      await db.close(existing);
    }
    await host(`GRANT CONNECT ON DATABASE ${name} TO v2_recovery_fixture`);
    await host(`GRANT CREATE ON DATABASE ${name} TO v2_owner`);
    const appProbe = db.pool(name, 'app', 1);
    open.push(appProbe);
    await assert.rejects(withConnection(appProbe, sql => sql.query('SELECT 1')), /permission denied for database|not have CONNECT/,
      'normal restart with equal heads cannot reach the target while admission is withdrawn');
    open.splice(open.indexOf(appProbe), 1);
    await db.close(appProbe).catch(() => undefined);
    // 2. Recovery build + restore by the recovery identity, then a receipt bound to target, incarnation, head and build.
    const conn = connect(name);
    await migrateRelease(conn.admin, undefined, 'recovery/033');
    await new Recovery(conn.recovery, empty).restoreLegacy(() => Promise.resolve());
    const gate = await gateRow(conn);
    const ledger = await ledgerDigest(conn);
    const receipt = { target: name, restoreId, incarnation: gate?.incarnation, head: await empty.head(), build: ledger.digest };
    assert.equal(gate?.is_open, true);
    const verified = (await admin(conn, 'SELECT head,watermark::int AS sequence, registry_incarnation::int AS incarnation FROM v2.recovery_gate WHERE singleton')).rows[0];
    assert.deepEqual(receipt, { target: name, restoreId, incarnation: verified?.incarnation,
      head: { sequence: verified?.sequence, hash: verified?.head }, build: snapshotLedger.digest });
    t.diagnostic(`A-06 admission receipt ${JSON.stringify(receipt)}`);
    // 3. Only after the receipt checks out does the custodian re-grant admission.
    await host(`GRANT CONNECT ON DATABASE ${name} TO PUBLIC`);
    assert.deepEqual(await probe(conn, empty, 'admission-regranted'), usable);
    await disconnect(conn);
  });

  await t.test('A-06 recovery/033 ledger on real PostgreSQL: 0033 upgrade, rerun, concurrent run, 0032 and fresh 0034', candidateOnly, async () => {
    await releaseStale();
    const history = (pool: ConnectionPool) => withConnection(pool, async sql =>
      (await sql.query('SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal')).rows);
    async function ledgerDb(name: string, through: typeof migrations[number] | 'fresh') {
      await host(`CREATE DATABASE ${name}`);
      created.push(name);
      const pool = db.pool(name);
      open.push(pool);
      await withConnection(pool, sql => sql.query(`GRANT CREATE ON DATABASE ${name} TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      if (through === 'fresh') await db.applyHistoricalMigrations(pool, A06_MIGRATION);
      else await db.applyHistoricalMigrations(pool, through);
      return pool;
    }
    const gate = async (pool: ConnectionPool) => (await withConnection(pool, sql => sql.query(
      'SELECT is_open, restore_required FROM v2.recovery_gate WHERE singleton'))).rows[0];
    const fenceAfterBuild = { is_open: false, restore_required: true };
    // A 0033 deployment: the build appends exactly 0034 and fences the target in the same transaction.
    const upgraded = await ledgerDb('v2_a06_ledger_0033', '0033_brain_provider_bindings.sql');
    assert.equal((await history(upgraded)).length, 31);
    await migrateRelease(upgraded, undefined, 'recovery/033');
    const after = await history(upgraded);
    assert.deepEqual([after.length, after.at(-1)?.name], [32, A06_MIGRATION]);
    assert.deepEqual(await gate(upgraded), fenceAfterBuild);
    await migrateRelease(upgraded, undefined, 'recovery/033');
    assert.deepEqual(await history(upgraded), after, 'rerun is a no-op on the ledger');
    // Two concurrent builds on another 0033 target serialize to one appended row.
    const raced = await ledgerDb('v2_a06_ledger_race', '0033_brain_provider_bindings.sql');
    const settled = await Promise.allSettled([migrateRelease(raced, undefined, 'recovery/033'),
      migrateRelease(raced, undefined, 'recovery/033')]);
    assert.ok(settled.some(result => result.status === 'fulfilled'), JSON.stringify(settled));
    assert.deepEqual(await history(raced), after);
    assert.deepEqual(await gate(raced), fenceAfterBuild);
    // 0032 is outside the manifest: refused before any write.
    const old = await ledgerDb('v2_a06_ledger_0032', '0032_brain_snapshots.sql');
    const before = await history(old);
    await assert.rejects(migrateRelease(old, undefined, 'recovery/033'), /recovery_033_unapproved_prefix/);
    assert.deepEqual(await history(old), before);
    // A failure after 0034's DDL has started rolls back schema, ACL, gate and ledger together (one transaction).
    const rolled = await ledgerDb('v2_a06_ledger_rollback', '0033_brain_provider_bindings.sql');
    const ledgerBefore = await history(rolled);
    const migration = await readFile(new URL(`../../migrations/${A06_MIGRATION}`, import.meta.url), 'utf8');
    await assert.rejects(withConnection(rolled, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_owner');
      await sql.query(migration);
      await sql.query('SELECT 1/0');
    })), { code: '22012' });
    const schema = (await withConnection(rolled, sql => sql.query(`SELECT
        to_regclass('v2.brain_registry_denials') AS projection,
        to_regclass('v2.brain_registry_native_revocations') AS native,
        (SELECT count(*)::int FROM information_schema.columns WHERE table_schema='v2' AND table_name='recovery_gate'
          AND column_name='registry_incarnation') AS incarnation,
        has_function_privilege('v2_registry_route_writer','v2.revoke_brain_route_generation(jsonb,text,jsonb)','EXECUTE') AS legacy_acl`))).rows[0];
    assert.deepEqual(schema, { projection: null, native: null, incarnation: 0, legacy_acl: true });
    assert.deepEqual(await history(rolled), ledgerBefore);
    assert.deepEqual(await gate(rolled), { is_open: false, restore_required: false });
    // A fresh normal build through 0034 is accepted by the recovery build too and fenced.
    const fresh = await ledgerDb('v2_a06_ledger_fresh', 'fresh');
    await migrateRelease(fresh, undefined, 'recovery/033');
    assert.deepEqual(await history(fresh), after);
    assert.deepEqual(await gate(fresh), fenceAfterBuild);
    for (const pool of [upgraded, raced, old, rolled, fresh]) {
      open.splice(open.indexOf(pool), 1);
      await db.close(pool);
    }
  });
  await t.test('D2 recovery/035, /036 and /037 pin their histories and keep admission fenced', async () => {
    await releaseStale();
    const name = 'v2_d2_ledger';
    await host(`CREATE DATABASE ${name}`);
    created.push(name);
    const target = db.pool(name);
    open.push(target);
    await withConnection(target, sql => sql.query(`GRANT CREATE ON DATABASE ${name} TO v2_owner;
      GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
    const history = () => withConnection(target, async sql =>
      (await sql.query('SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal')).rows);
    await db.applyHistoricalMigrations(target, '0033_brain_provider_bindings.sql');
    await assert.rejects(migrateRelease(target, undefined, 'recovery/035'), /recovery_035_unapproved_prefix/);
    await migrateRelease(target, undefined, 'recovery/033');
    const upgraded = await history();
    assert.equal(upgraded.length, 32);
    await assert.rejects(migrateRelease(target, undefined, 'recovery/036'), /recovery_036_unapproved_prefix/);
    assert.deepEqual(await history(), upgraded);
    await db.seed(target);
    const legacyReceipt = sha256('d2-legacy-receipt');
    await withConnection(target, sql => sql.query(`INSERT INTO v2.policy_decisions
      (decision_id,scope_id,actor_id,principal_id,role,session_id,channel,environment_id,operation,outcome,code,
        policy_digest,request_digest,target_digest,deny_watermark,correlation_id,binding_kind)
      VALUES ($1,$2,$3,$4,$5,'d2-legacy-session','worker',$6,'evidence.read','allow','allow',$7,$8,$8,0,
        'd2-legacy-correlation','read')`, [legacyReceipt, callerScopeId, db.owner.principal.subject.actorId,
      db.owner.principal.subject.principalId, db.owner.principal.role, environmentId, fixturePolicyDigest, sha256('d2-legacy-target')]));
    const source = await readFile(new URL('../../migrations/0035_brain_credential_issuance.sql', import.meta.url), 'utf8');
    await assert.rejects(withConnection(target, client => transaction(client, async sql => {
      // Registry audit is granted transitively to v2_owner. It must never inherit a D2 definer itself.
      await sql.query('CREATE ROLE d2_membership_bridge NOLOGIN');
      await sql.query('GRANT v2_brain_receipt_definer TO d2_membership_bridge');
      await sql.query('GRANT d2_membership_bridge TO v2_registry_audit');
      await sql.query('SET LOCAL ROLE v2_owner');
      await sql.query(source);
    })), { code: '42501', message: 'brain_issuance_runtime_membership' });
    assert.deepEqual(await history(), upgraded);
    await assert.rejects(withConnection(target, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_owner');
      await sql.query(source);
      await sql.query('SELECT 1/0');
    })), { code: '22012' });
    assert.deepEqual(await history(), upgraded);
    assert.equal((await withConnection(target, sql => sql.query("SELECT to_regclass('v2.brain_read_tickets') AS relation")))
      .rows[0]?.relation, null);
    const approvals = await Promise.allSettled([migrateRelease(target, undefined, 'recovery/035'),
      migrateRelease(target, undefined, 'recovery/035')]);
    assert.ok(approvals.every(result => result.status === 'fulfilled'));
    const after = await history();
    assert.equal(after.length, 33);
    assert.equal(after.at(-1)?.name, '0035_brain_credential_issuance.sql');
    assert.deepEqual(after.slice(0, 32), upgraded);
    assert.deepEqual((await withConnection(target, sql => sql.query(
      `SELECT p.brain_read_xid,b.invocation_digest_v1
       FROM v2.policy_decisions p LEFT JOIN v2.brain_read_receipt_bindings b USING (decision_id)
       WHERE decision_id=$1`, [legacyReceipt]))).rows, [{ brain_read_xid: null, invocation_digest_v1: null }]);
    await assert.rejects(migrateRelease(target, undefined, 'recovery/033'), /recovery_033_unapproved_prefix/);
    await migrateRelease(target, undefined, 'recovery/035');
    assert.deepEqual(await history(), after);
    const assertFenced = async () => assert.deepEqual((await withConnection(target, sql => sql.query(
      'SELECT is_open,restore_required FROM v2.recovery_gate WHERE singleton'))).rows,
    [{ is_open: false, restore_required: true }]);
    await assertFenced();
    await migrateRelease(target, undefined, 'recovery/036');
    await assertFenced();
    const final = await history();
    const peerBinding = '0036_brain_consume_peer_binding.sql';
    const bytes = await readFile(new URL(`../../migrations/${peerBinding}`, import.meta.url));
    assert.deepEqual(final, [...after, { ordinal: 34, name: peerBinding, digest: sha256(bytes) }]);
    await migrateRelease(target, undefined, 'recovery/036');
    await assertFenced();
    assert.deepEqual(await history(), final);
    await assert.rejects(migrateRelease(target, undefined, 'recovery/035'), /recovery_035_unapproved_prefix/);
    assert.deepEqual((await withConnection(target, sql => sql.query(`SELECT
      has_function_privilege('v2_brain_broker_fixture','v2.consume_brain_read_ticket(v2.digest,v2.id,v2.digest,v2.brain_read_head)','EXECUTE') AS old,
      has_function_privilege('v2_brain_broker_fixture','v2.consume_brain_read_ticket_v2(v2.digest,v2.id,text,v2.digest,v2.brain_read_head)','EXECUTE') AS current,
      has_function_privilege('v2_brain_broker_fixture','v2.lock_brain_worker_binding(name,v2.id,v2.id)','EXECUTE') AS roster_lock`))).rows,
    [{ old: false, current: true, roster_lock: false }]);
    await migrateRelease(target, undefined, 'recovery/037');
    await assertFenced();
    const claimBinding = '0037_brain_claim_peer_binding.sql';
    const claimBytes = await readFile(new URL(`../../migrations/${claimBinding}`, import.meta.url));
    const latest = [...final, { ordinal: 35, name: claimBinding, digest: sha256(claimBytes) }];
    assert.deepEqual(await history(), latest);
    await migrateRelease(target, undefined, 'recovery/037');
    await assertFenced();
    assert.deepEqual(await history(), latest);
    await assert.rejects(migrateRelease(target, undefined, 'recovery/036'), /recovery_036_unapproved_prefix/);
    assert.deepEqual((await withConnection(target, sql => sql.query(`SELECT
      has_function_privilege('v2_brain_ingress_fixture','v2.claim_brain_forward(v2.digest,v2.id,v2.brain_forward_request,v2.digest,xid8)','EXECUTE') AS old,
      has_function_privilege('v2_brain_ingress_fixture','v2.claim_brain_forward_v2(v2.digest,v2.id,text,v2.brain_forward_request,v2.digest,xid8)','EXECUTE') AS current`))).rows,
    [{ old: false, current: true }]);
    open.splice(open.indexOf(target), 1);
    await db.close(target);
  });
}
