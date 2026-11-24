import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rename, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { activateCognee } from '../../src/brain/adapters/cognee.ts';
import { CapabilityManifestSchema } from '../../src/brain/port.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { FileDenialJournal, Recovery } from '../../src/persistence/journal.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { PolicyDenied, PrincipalBroker } from '../../src/persistence/policy.ts';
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
  pool(db: string, user?: 'app' | 'runtime_admin' | 'recovery', max?: number): ConnectionPool;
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
  constructorArgs: '(principals: PrincipalBroker, recovery: Recovery)',
  revokeRoute: 'revokeRoute(context, { scope, environmentId, callerScopeId, brainScopeId, brainId, generation, expectedStatus, idempotencyKey, eventId, correlationId, reason })',
  revokeCredential: 'revokeCredential(context, { scope, environmentId, callerScopeId, brainScopeId, brainId, generation, principalId, actorId, expectedEpoch, grant: { grantId, revision, revokeEpoch }, idempotencyKey, eventId, correlationId, reason })',
  recoveryRelease: 'migrate(pool, undefined, "recovery/033")',
} as const;

type RevokeAudit = { scope: TenantContext['principal']['scope']; environmentId: string; callerScopeId: string;
  brainScopeId: string; brainId: string; generation: number; idempotencyKey: string; eventId: string;
  correlationId: string; reason: string };
type RouteRevokeInput = RevokeAudit & { expectedStatus: 'active' };
type CredentialRevokeInput = RevokeAudit & { principalId: string; actorId: string; expectedEpoch: number;
  grant: { grantId: string; revision: number; revokeEpoch: number } };
type RegistryAdmin = {
  revokeRoute(context: TenantContext, input: RouteRevokeInput): Promise<unknown>;
  revokeCredential(context: TenantContext, input: CredentialRevokeInput): Promise<unknown>;
};
type RegistryAdminClass = new (principals: PrincipalBroker<unknown>, recovery: Recovery) => RegistryAdmin;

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

function routeBody() {
  const manifest = CapabilityManifestSchema.parse({
    version: 1, provider: 'cognee', adapterVersion: '1', apiVersion: '1.0.0', generation: 1,
    restrictedSearch: true, principalCredential: true, opaqueDatasetId: true, provenance: true,
    retrievalOnlyModes: ['CHUNKS'], operations: ['retrieve', 'recall'],
  });
  // The attestation window is 20 minutes and the whole suite runs well inside it, so expiry never masks a result.
  const attestedAt = new Date(Date.now() - 60_000).toISOString();
  const attestationExpiresAt = new Date(Date.now() + 20 * 60_000).toISOString();
  return {
    ...binding, providerInstance: 'cognee-fixture', endpointId: 'cognee-internal', datasetId,
    manifest: manifest as Record<string, unknown>, manifestDigest: canonicalDigest(manifest),
    servedOpenApiSha256: sha256(openApiBytes), searchModes: ['CHUNKS'], maxResults: 32, expectedSourceCount: 1,
    attestedAt, attestationExpiresAt,
    probeAttestation: { version: 1, endpointId: 'cognee-internal', datasetId, generation: 1,
      servedOpenApiSha256: sha256(openApiBytes), anonymousDenied: true, foreignDenied: true, authorizedSucceeded: true,
      attestedAt, expiresAt: attestationExpiresAt },
  };
}

function registrationBody() {
  return {
    ...binding, datasetId, locatorDigest: sha256('a06-locator'),
    sourceId: 'source', sourceRevision: 'rev-1', sourceAclRevision: 1,
    documentId: 'document', documentRevision: 1, documentDigest: artifactDigest,
    evidenceId: 'artifact', evidenceRevision: 1, evidenceDigest: artifactDigest,
    scopedEvidence: { scope: organization, brain: brainId, ref: { evidenceId: 'artifact', revision: 1, digest: artifactDigest } },
    provenanceDigest: sha256('a06-provenance'), use: 'factual_evidence', spanStart: 0, spanEnd: 8,
    passageDigest: sha256('a06-passage'), chunkId: uuid(), providerDocumentId: uuid(), chunkIndex: 1,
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

type Conn = { name: string; admin: ConnectionPool; app: ConnectionPool; mutation: ConnectionPool; recovery: ConnectionPool };
type Outcome = 'ok' | 'denied';
type Read = 'none' | Record<string, unknown>[];
type Journal = FileDenialJournal;

// Only an authorization/fence refusal counts as "denied"; any other error (SQL bug, bad fixture) fails the test loudly.
const deniedCodes = new Set(['42501', '40001']);
const deniedMessages = /denial_authority_unavailable|recovery_required|recovery_watermark|restore|fence|incarnation|brain_ticket_|brain_registry_scope_unavailable|brain_credential_|gate/;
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
    const conn = { name, admin: db.pool(name), app: db.pool(name, 'app', 1), mutation: db.pool(name, 'runtime_admin', 1),
      recovery: db.pool(name, 'recovery') };
    open.push(conn.admin, conn.app, conn.mutation, conn.recovery);
    return conn;
  }
  async function disconnect(conn: Conn) {
    for (const pool of [conn.admin, conn.app, conn.mutation, conn.recovery]) {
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
  async function mutate<T>(conn: Conn, authority: Journal, context: TenantContext,
    role: 'v2_registry_route_writer' | 'v2_registry_credential_writer', work: (sql: Sql) => Promise<T>) {
    const head = await authority.head();
    return withConnection(conn.mutation, client => transaction(client, async sql => {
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
  await migrate(seeded.admin);
  await seedDeployment(seeded.admin);
  await db.seed(seeded.admin);
  const genesisJournal = await journal();
  await new Recovery(seeded.recovery, genesisJournal).restore(() => Promise.resolve());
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
  const endpoint = 'https://cognee-fixture.invalid';
  const transport = t.mock.method(globalThis, 'fetch', (url: string) => {
    assert.equal(url, endpoint + '/openapi.json');
    return Promise.resolve(new Response(openApiBytes));
  });
  try {
    const pin = { endpoint, datasetId, generation: 1, openApiDigest: route.servedOpenApiSha256 };
    const activated = await activateCognee({ ...pin, modes: route.searchModes, attestation: {
      ...pin, anonymous: 401, foreign: 403, authorized: true, expiresAt: Date.parse(route.attestationExpiresAt),
    } }, () => undefined, Date.now() + 5000, new AbortController().signal, () => Promise.resolve(false));
    assert.equal(activated.kind, 'ok');
    const observedManifestDigest = canonicalDigest(activated.adapter.activatedManifest);
    assert.equal(observedManifestDigest, route.manifestDigest);
    await mutate(seeded, genesisJournal, owner, 'v2_registry_route_writer', sql =>
      sql.query('SELECT v2.activate_brain_route_generation($1,0,$2)',
        [binding, { ...issueCommand('activate'), observedManifestDigest }]));
  } finally {
    transport.mock.restore();
  }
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
    new Recovery(conn.recovery, authority));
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
    await new Recovery(conn.recovery, authority).restore(() => Promise.resolve());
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
    const holder = await conn.mutation.connect();
    let revoking: Promise<unknown> | undefined;
    try {
      await holder.query('BEGIN');
      const head = await authority.head();
      assert.deepEqual((await holder.query('SELECT v2.lock_open_gate($1,$2) AS ready', [String(head.sequence), head.hash])).rows,
        [{ ready: true }]);
      await holder.query('SET LOCAL ROLE v2_registry_credential_writer');
      await bindTenantSettings(holder, owner, accessControl, head, deployment);
      await holder.query('SELECT v2.issue_brain_ticket($1,$2)', [ticket, issueCommand('barrier-issue')]);
      revoking = registryAdmin(Class, conn, authority).revokeRoute(owner, routeInput('a06-barrier'));
      revoking.catch(() => undefined);
      for (let attempt = 0; ; attempt++) {
        const waiting = await admin(conn, `SELECT 1 FROM pg_stat_activity WHERE datname=$1 AND wait_event_type='Lock'
          AND query LIKE '%recovery_gate gate WHERE singleton FOR UPDATE%'`, [conn.name]);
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
    await assert.rejects(new Recovery(quiet.recovery, empty).restore(() => Promise.reject(new Error('a06_callback_failed'))),
      /a06_callback_failed/);
    assert.deepEqual(await probe(quiet, empty, 'callback-failed'), fenced);
    assert.equal((await gateRow(quiet))?.is_open, false);
    await new Recovery(quiet.recovery, empty).restore(() => Promise.resolve());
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
    await assert.rejects(new Recovery(restored.recovery, authority).restore(() => assert.fail('reconciled after crash'), sequence => {
      assert.equal(sequence, 1);
      throw new Error('a06_crash_after_projection');
    }), /a06_crash_after_projection/);
    assert.deepEqual(await probe(restored, authority, 'after-projection-crash'), fenced);
    // Lost witness: the journal cannot prove its head, so restore fails and the target stays fenced.
    const witness = join(journalDirectories.get(authority) ?? assert.fail('journal directory'), 'witness', 'head.json');
    await rename(witness, witness + '.away');
    try {
      await assert.rejects(new Recovery(restored.recovery, authority).restore(() => assert.fail('reconciled without witness')), /ENOENT/);
    } finally {
      await rename(witness + '.away', witness);
    }
    // A witness signed with another key is rejected the same way.
    const forged = new FileDenialJournal(join(journalDirectories.get(authority)!, 'ledger'), witness, randomBytes(32));
    await assert.rejects(new Recovery(restored.recovery, forged).restore(() => assert.fail('reconciled with forged witness')),
      /journal_integrity_error/);
    assert.deepEqual(await probe(restored, authority, 'witness-rejected'), fenced);
    await new Recovery(restored.recovery, authority).restore(() => Promise.resolve());
    assert.deepEqual(await registryState(restored), liveState, 'resumed replay matches the primary exactly once');
    assert.deepEqual(await probe(restored, authority, 'resumed'), fenced);
    // A second recovery on the same target is safe: same state, one event, a newer incarnation.
    await migrateRelease(restored.admin, undefined, 'recovery/033');
    await new Recovery(restored.recovery, authority).restore(() => Promise.resolve());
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
    await assert.rejects(new Recovery(restored.recovery, authority).restore(async head => {
      assert.equal(head.sequence, 1);
      await authority.append({ kind: 'revoke_grant', scope: organization, targetId: 'a06-unrelated-grant', commandId: 'a06-late-entry' });
    }), /recovery_watermark_mismatch/);
    assert.deepEqual(await gateRow(restored).then(row => [row?.is_open, row?.restore_required]), [false, true]);
    assert.deepEqual(await probe(restored, authority, 'moved-head'), fenced);
    await new Recovery(restored.recovery, authority).restore(head => Promise.resolve(assert.equal(head.sequence, 2)));
    assert.deepEqual(await gateRow(restored).then(row => [row?.is_open, row?.watermark]), [true, 2]);
    await disconnect(restored);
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
      if (through === 'fresh') await migrate(pool);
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
    // A fresh normal build through 0034 is accepted by the recovery build too and fenced.
    const fresh = await ledgerDb('v2_a06_ledger_fresh', 'fresh');
    await migrateRelease(fresh, undefined, 'recovery/033');
    assert.deepEqual(await history(fresh), after);
    assert.deepEqual(await gate(fresh), fenceAfterBuild);
    for (const pool of [upgraded, raced, old, fresh]) {
      open.splice(open.indexOf(pool), 1);
      await db.close(pool);
    }
  });
}
