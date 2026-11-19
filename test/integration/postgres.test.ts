import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { test } from 'node:test';
import { canonicalDigest, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext, VerifiedSession } from '../../src/contracts/identity.ts';
import type { Brain, Document, Grant, MemoryRecord, Source } from '../../src/contracts/expansion.ts';
import type { Scope } from '../../src/contracts/scope.ts';
import { ApprovalSchema } from '../../src/contracts/domain.ts';
import type { Finding, Goal, PlanVersion, ReplanDecision } from '../../src/contracts/domain.ts';
import type { UsageLedgerRecord } from '../../src/contracts/usage.ts';
import { ConnectionBroker, migrate, postgresPool, scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { Commands, deliverNext } from '../../src/persistence/commands.ts';
import type { Command, CommandAuthority } from '../../src/persistence/commands.ts';
import { ArtifactEncryption, BrainQueries, readArtifact } from '../../src/persistence/brain.ts';
import { FileDenialJournal, Recovery } from '../../src/persistence/journal.ts';
import type { Denial } from '../../src/persistence/journal.ts';
import { Effects } from '../../src/persistence/effects.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import { gogo, organization, personal, productB, planAuthority, model, tool, isolation, args, effectAuthority } from '../contracts/fixtures.ts';

const PGVECTOR_IMAGE = 'pgvector/pgvector:0.8.1-pg17@sha256:3e8b3adfd27b5707128f60956f62a793c3c9326ea8cfaf0eab7adccb5d700b21';
const PG_MEMORY_LIMIT_GIB = 1;
interface PgContainer {
  withDatabase(name: string): PgContainer;
  withResourcesQuota(quota: { cpu: number; memory: number }): PgContainer;
  start(): Promise<{ getConnectionUri(): string; stop(): Promise<unknown> }>;
}

function startPostgres(builder: PgContainer) {
  return builder.withDatabase('test').withResourcesQuota({ cpu: 1, memory: PG_MEMORY_LIMIT_GIB }).start();
}

void test('PostgreSQL container builder receives 1 vCPU and 1 GiB', async () => {
  const quotas: { cpu: number; memory: number }[] = [];
  const builder: PgContainer = {
    withDatabase() { return this; },
    withResourcesQuota(quota) { quotas.push(quota); return this; },
    start() { return Promise.resolve({ getConnectionUri: () => '', stop: () => Promise.resolve() }); },
  };
  await startPostgres(builder);
  assert.deepEqual(quotas, [{ cpu: 1, memory: 1 }]);
});

function driver(value: unknown): value is { PostgreSqlContainer: new (image: string) => PgContainer } {
  return typeof value === 'object' && value !== null && 'PostgreSqlContainer' in value
    && typeof value.PostgreSqlContainer === 'function';
}

const principals = {
  company: { scope: organization, role: 'admin', actorId: 'company-admin', principalId: 'company-admin' },
  gogo: { scope: gogo, role: 'owner', actorId: 'gogo-member', principalId: 'gogo-member' },
  b: { scope: productB, role: 'employee', actorId: 'product-b-member', principalId: 'product-b-member' },
  personal: { scope: personal, role: 'owner', actorId: 'personal-owner', principalId: 'personal-owner' },
} as const;
const epoch = 3;
const early = '2020-01-01T00:00:00Z';
const future = '2999-01-01T00:00:00Z';
const bytes = Buffer.from('synthetic artifact');
const fixtureKeys = new Map(['company-key', 'gogo-key', 'b-key', 'personal-key'].map(key => [key, randomBytes(32)]));
const encryption = new ArtifactEncryption(id => Promise.resolve(fixtureKeys.get(id)));
const evidence = { evidenceId: 'artifact', revision: 1, digest: sha256(bytes) };
const path = { scope: gogo, goalId: 'goal-1' };
const siblingPath = { ...path, goalId: 'sibling-goal' };
const workerCookie = 'gogo-worker';
const authenticate = createTrustedAdapter((name: keyof typeof principals | typeof workerCookie) => {
  const p = principals[name === workerCookie ? 'gogo' : name];
  return { version: 1, channel: name === workerCookie ? 'worker' : 'api', scopeEpoch: epoch, sessionId: name,
    boundScope: p.scope, authenticatedActorId: p.actorId, selectedPrincipal: {
      version: 1, scope: p.scope, role: p.role, subject: { actorId: p.actorId, principalId: p.principalId },
    } } satisfies VerifiedSession;
});
const contexts = { company: authenticate('company'), gogo: authenticate('gogo'),
  b: authenticate('b'), personal: authenticate('personal'), worker: authenticate(workerCookie) };

const goal: Goal = { version: 1, path, environmentId: 'dev-fixture', owner: contexts.gogo.principal.subject,
  phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Copied Goal fixture', createdAt: early };
const basePlan = planAuthority().plan;
const plan: PlanVersion = { ...basePlan, requestedBy: goal.owner, revision: 2 };
const goalKey = [scopeKey(gogo), path.goalId];
const control = { purpose: 'command', action: 'read' } as const;
const read = { purpose: 'knowledge', action: 'read' } as const;
const inspect = (pool: ConnectionPool, work: (sql: Sql) => Promise<unknown>) => withConnection(pool, work);

function commandFields(commandId: string, expectedRevision: number, eventId = commandId) {
  return { path, commandId, eventId, expectedRevision, correlationId: 'copy-trace' };
}

async function bootstrap(admin: ConnectionPool) {
  await inspect(admin, sql => sql.query(`
    CREATE ROLE v2_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_policy NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_provision NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_recovery NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
    GRANT v2_policy,v2_recovery TO v2_owner;
    CREATE ROLE v2_app_fixture LOGIN NOSUPERUSER NOBYPASSRLS IN ROLE v2_app PASSWORD 'v2-app-fixture';
    CREATE ROLE v2_recovery_fixture LOGIN NOSUPERUSER NOBYPASSRLS IN ROLE v2_recovery PASSWORD 'v2-recovery-fixture';
    GRANT CREATE ON DATABASE test TO v2_owner;
    GRANT CREATE ON SCHEMA public TO v2_owner;
    CREATE EXTENSION vector WITH SCHEMA public;
  `));
  await migrate(admin);
  await migrate(admin);
}

async function provision(admin: ConnectionPool, work: (sql: Sql) => Promise<void>) {
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    await work(sql);
  }));
}

async function storeGrant(sql: Sql, grant: Extract<Grant, { kind: 'direct' }>, grantor: TenantContext) {
  const { capability, grantee, granteeScope } = grant;
  const scope = scopeKey(capability.resource.scope);
  await sql.query('INSERT INTO v2.grant_epochs VALUES ($1,$2,$3,$4,$5)',
    [scope, grant.grantId, grant.revision, grant.revokeEpoch, grant.policyVersion]);
  await sql.query(`INSERT INTO v2.grants
    (scope_id,grant_id,revision,revoke_epoch,policy_version,grantor_scope,grantor_actor,grantor_principal,
      grantee_scope,grantee_actor,grantee_principal,capability_id,resource_kind,resource_id,action,purpose,export_allowed,
      delegation_allowed,issued_at,expires_at,body)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
  [scope, grant.grantId, grant.revision, grant.revokeEpoch, grant.policyVersion, scopeKey(grantor.principal.scope),
    grant.grantor.actorId, grant.grantor.principalId, scopeKey(granteeScope), grantee.actorId, grantee.principalId,
    capability.capabilityId, capability.resource.kind, capability.resource.resourceId, capability.action, capability.purpose,
    capability.exportAllowed, grant.delegationAllowed, grant.issuedAt, grant.expiresAt, grant]);
}

function direct(grantId: string, owner: TenantContext, grantee: TenantContext, capability: Grant['capability']): Extract<Grant, { kind: 'direct' }> {
  return { version: 1, kind: 'direct', grantId, grantor: owner.principal.subject, grantee: grantee.principal.subject,
    granteeScope: grantee.principal.scope, capability, issuedAt: early, expiresAt: future,
    revision: 2, revokeEpoch: 4, policyVersion: 'fixture-policy', delegationAllowed: false };
}

const ownerGrant = direct('owner-grant', contexts.gogo, contexts.gogo, {
  version: 1, capabilityId: plan.approvalCapabilityId, action: 'approve', purpose: 'command', exportAllowed: false,
  resource: { ...plan.path, kind: 'approval', resourceId: plan.path.planId, taskId: null },
});
const toolGrant = direct('worker-grant', contexts.gogo, contexts.gogo, plan.tasks[0]!.allowedActions[0]!.capability);
const replanGrant = direct('replan-grant', contexts.gogo, contexts.gogo, {
  version: 1, capabilityId: 'replan-capability', action: 'apply_replan', purpose: 'command', exportAllowed: false,
  resource: { scope: gogo, kind: 'plan', resourceId: plan.path.planId },
});
const grantSnapshot = {
  version: 1 as const, now: early, policyVersion: ownerGrant.policyVersion, denyWatermark: 0,
  replayedDenyWatermark: 0, grants: [ownerGrant, toolGrant, replanGrant], revokedGrantIds: [],
};

async function seedBrain(sql: Sql, brain: Brain, owner: TenantContext, readers: TenantContext[]) {
  const scope = scopeKey(brain.scope);
  const prefix = [scope, brain.brainId];
  const source: Source = { version: 1, scope: brain.scope, brainId: brain.brainId, sourceId: 'source',
    sourceRevision: 'rev-1', aclRevision: 1, collectorPrincipalId: brain.ownerPrincipalId, digest: evidence.digest, observedAt: early };
  const doc: Document = { version: 1, scope: brain.scope, brainId: brain.brainId, documentId: 'document', source,
    digest: evidence.digest, classification: 'private', freshUntil: future };
  const memory: MemoryRecord = { version: 1, brain, memoryId: 'memory', revision: 1, ownerPrincipalId: brain.ownerPrincipalId,
    authorPrincipalId: brain.ownerPrincipalId, kind: 'semantic', classification: 'private', verification: { status: 'unverified' },
    document: doc, lineage: [evidence], contentRef: evidence, recordedAt: early, freshUntil: future, expiresAt: future,
    retentionPolicyId: 'fixture-retention', denyWatermark: 0 };
  await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
    [...prefix, brain.ownerPrincipalId, brain.keyId, brain]);
  await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [...prefix, 'source', 'rev-1', source]);
  await sql.query(`INSERT INTO v2.documents
    (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
    VALUES ($1,$2,$3,$4,$5,1,1,$6,$7,1)`,
    [...prefix, 'document', 'source', 'rev-1', future, doc]);
  for (const reader of [owner, ...readers]) {
    const key = [scopeKey(reader.principal.scope), reader.principal.subject.principalId, reader.principal.subject.actorId];
    await sql.query("INSERT INTO v2.source_acl VALUES ($1,$2,'source',$3,$4,$5,1,true)", [...prefix, ...key]);
    await sql.query("INSERT INTO v2.document_acl VALUES ($1,$2,'document',$3,$4,$5,1,true)", [...prefix, ...key]);
  }
  await sql.query("INSERT INTO v2.memory_identities(scope_id,brain_id,memory_id) VALUES ($1,$2,'memory')", prefix);
  await sql.query(`INSERT INTO v2.memory_versions
    (scope_id,brain_id,memory_id,revision,document_id,expires_at,tombstoned,body,document_revision)
    VALUES ($1,$2,'memory',1,'document',$3,false,$4,1)`, [...prefix, future, memory]);
  await sql.query(`INSERT INTO v2.chunks VALUES ($1,$2,'document',1,$3,0,$3,to_tsvector('simple','fixture'),'[1,0]')`,
    [...prefix, doc.digest]);
  await sql.query("INSERT INTO v2.artifacts VALUES ($1,$2,'artifact',1,$3,$4,$5)",
    [...prefix, evidence.digest, await encryption.seal(brain.keyId, bytes, { scope: brain.scope, brainId: brain.brainId, reference: evidence }), brain.keyId]);
  await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,$2,'artifact',1,$1,$2,'document','rev-1',$3,1)",
    [...prefix, doc.digest]);
}

async function seed(admin: ConnectionPool) {
  await provision(admin, async sql => {
    const scopes: Scope[] = [organization, { ...organization, workspaceId: gogo.workspaceId },
      { ...organization, workspaceId: productB.workspaceId }, gogo, productB, personal];
    for (const scope of scopes) await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(scope));
    for (const p of Object.values(principals)) {
      const permissions = p === principals.gogo
        ? ['read','export','goal_read','command','jobs','dispatch','finance'] : ['read','export','goal_read','command','jobs'];
      await sql.query(`INSERT INTO v2.memberships
        (scope_id,principal_id,actor_id,role,epoch,purposes,privileges) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [scopeKey(p.scope), p.principalId, p.actorId, p.role, epoch, ['command','jobs','dispatch','knowledge'], permissions]);
    }
    await seedBrain(sql, { version: 1, kind: 'company', scope: organization, brainId: 'brain',
      ownerPrincipalId: principals.company.principalId, keyId: 'company-key' }, contexts.company, [contexts.gogo]);
    await seedBrain(sql, { version: 1, kind: 'personal', scope: personal, brainId: 'brain',
      ownerPrincipalId: principals.personal.principalId, keyId: 'personal-key' }, contexts.personal, []);
    await seedBrain(sql, { version: 1, kind: 'product', scope: gogo, brainId: 'brain',
      ownerPrincipalId: principals.gogo.principalId, keyId: 'gogo-key' }, contexts.gogo, []);
    await seedBrain(sql, { version: 1, kind: 'product', scope: productB, brainId: 'brain',
      ownerPrincipalId: principals.b.principalId, keyId: 'b-key' }, contexts.b, []);
    for (const action of ['read', 'export']) await storeGrant(sql, direct('company-' + action, contexts.company, contexts.gogo, {
      version: 1, capabilityId: 'company-standard', action, purpose: 'knowledge', exportAllowed: action === 'export',
      resource: { scope: organization, kind: 'document', resourceId: 'document' },
    }), contexts.company);
    await storeGrant(sql, ownerGrant, contexts.gogo);
    await storeGrant(sql, toolGrant, contexts.gogo);
    await storeGrant(sql, replanGrant, contexts.gogo);
    const key = [scopeKey(gogo), tool.manifestId, tool.manifestVersion];
    await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)', [...key, canonicalDigest(tool), tool]);
    await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)', key);
    await sql.query('INSERT INTO v2.execution_bindings VALUES ($1,$2,$3,$4,$5,$6,$7)',
      [scopeKey(gogo), isolation.queueId, isolation.credentialId, isolation.repositoryId, isolation.worktreeId, isolation.leaseId, isolation]);
  });
}

const optedIn = process.env.V2_PG_IT === '1';
void test('PostgreSQL + pgvector persistence and restore', {
  skip: optedIn ? false : 'Set V2_PG_IT=1 or run npm run test:it on the DEV Docker host',
  timeout: 240_000,
}, async t => {
  const packageExports: unknown = createRequire(import.meta.url)('@testcontainers/postgresql');
  if (!driver(packageExports)) throw new Error('Testcontainers PostgreSQL driver unavailable');
  const container = await startPostgres(new packageExports.PostgreSqlContainer(PGVECTOR_IMAGE));
  const active = new Set<ConnectionPool>();
  async function close(pool: ConnectionPool) {
    await pool.end();
    active.delete(pool);
  }
  t.after(async () => {
    const results = await Promise.allSettled(Array.from(active, close));
    await container.stop();
    const failures = results.filter(result => result.status === 'rejected');
    if (failures.length) {
      throw new AggregateError(failures.map((result): unknown => result.reason), 'PostgreSQL pool teardown failed');
    }
  });
  const temporary = await mkdtemp(join(import.meta.dirname, '.v2-pg-it-'));
  t.after(() => rm(temporary, { recursive: true, force: true }));
  const ledgerDir = join(temporary, 'journal');
  const witnessDir = join(temporary, 'witness');
  await mkdir(ledgerDir, { mode: 0o700 });
  await mkdir(witnessDir, { mode: 0o700 });
  const journal = new FileDenialJournal(ledgerDir, join(witnessDir, 'head.json'), randomBytes(32));
  await journal.initialize();

  function pool(db = 'test', user?: 'app' | 'recovery', max = 1) {
    const url = new URL(container.getConnectionUri());
    url.pathname = '/' + db;
    if (user) {
      url.username = 'v2_' + user + '_fixture';
      url.password = 'v2-' + user + '-fixture';
    }
    const result = postgresPool(url.toString(), max);
    active.add(result);
    return result;
  }
  const host = pool('postgres');
  const admin = pool();
  let app = pool('test', 'app', 2);
  let recoveryPool = pool('test', 'recovery');
  await bootstrap(admin);
  await seed(admin);
  const recovery = () => new Recovery(recoveryPool, journal);
  let broker = new ConnectionBroker(app, journal);
  await recovery().restore(head => Promise.resolve(assert.equal(head.sequence, 0)));

  await t.test('CatalogForcedRLS and MissingContextPoolReuse', async () => {
    await inspect(admin, async sql => {
      const result = await sql.query(`SELECT relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='v2' AND relkind='r' AND relname <> 'recovery_gate'
          AND (NOT relrowsecurity OR NOT relforcerowsecurity OR pg_get_userbyid(relowner) <> 'v2_owner')`);
      assert.deepEqual(result.rows, []);
    });
    const single = pool('test', 'app');
    const one = new ConnectionBroker(single, journal);
    const pid = await one.run(contexts.personal, read, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.documents')).rowCount, 1);
      return (await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid;
    });
    await inspect(single, async sql => {
      assert.equal((await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid, pid);
      assert.equal((await sql.query('SELECT * FROM v2.documents')).rowCount, 0);
      assert.equal((await sql.query('SELECT * FROM v2.audit')).rowCount, 0);
      const identity = (await sql.query(`SELECT rolname,rolsuper,rolbypassrls,
        pg_has_role(current_user,'v2_owner','MEMBER') AS owner_member FROM pg_roles WHERE rolname=current_user`)).rows[0];
      assert.deepEqual(identity, { rolname: 'v2_app_fixture', rolsuper: false, rolbypassrls: false, owner_member: false });
    });
    const sqlDenied = await one.run(contexts.gogo, { ...read, purpose: 'unbound-purpose' },
      sql => sql.query('SELECT * FROM v2.documents'));
    assert.equal(sqlDenied.rowCount, 0);
    const stale = createTrustedAdapter(() => ({
      version: 1, channel: 'api', scopeEpoch: epoch - 1, sessionId: 'expired', boundScope: gogo,
      authenticatedActorId: principals.gogo.actorId, selectedPrincipal: contexts.gogo.principal,
    }))(undefined);
    assert.equal((await one.run(stale, read, sql => sql.query('SELECT * FROM v2.documents'))).rowCount, 0);
    await assert.rejects(one.run({ ...contexts.gogo }, read, async () => {}), /invalid_or_stale_scope/);
    await close(single);
  });

  await t.test('PersonalRowInvisibleToCompanyAdminRole', async () => {
    const raw = (context: TenantContext) => broker.run(context, read, sql =>
      sql.query('SELECT * FROM v2.documents WHERE scope_id=$1', [scopeKey(personal)]));
    assert.equal((await raw(contexts.company)).rowCount, 0);
    assert.equal((await raw(contexts.personal)).rowCount, 1);
  });

  await t.test('F-01 personal share requires the owner as root grantor', async () => {
    const nonOwner = createTrustedAdapter(() => ({
      version: 1, channel: 'api', scopeEpoch: epoch, sessionId: 'personal-other', boundScope: personal,
      authenticatedActorId: 'personal-other', selectedPrincipal: { version: 1, scope: personal, role: 'employee',
        subject: { actorId: 'personal-other', principalId: 'personal-other' } },
    }))(undefined);
    const personalKey = scopeKey(personal);
    const companyKey = scopeKey(organization);
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.memberships VALUES ($1,'personal-other','personal-other','employee',true,$2,
        ARRAY['knowledge']::v2.id[],ARRAY['read'])`, [personalKey, epoch]);
      await sql.query("INSERT INTO v2.source_acl VALUES ($1,'brain','source',$2,'company-admin','company-admin',1,true)", [personalKey, companyKey]);
      await sql.query("INSERT INTO v2.document_acl VALUES ($1,'brain','document',$2,'company-admin','company-admin',1,true)", [personalKey, companyKey]);
    });
    const targets = [
      ['brain', 'brain', 'brains'], ['source', 'source', 'sources'],
      ['document', 'document', 'documents'], ['memory', 'memory', 'memory_versions'],
    ] as const;
    for (const [kind, resourceId] of targets) {
      await provision(admin, sql => storeGrant(sql, direct('non-owner-' + kind, nonOwner, contexts.company, {
        version: 1, capabilityId: 'fixture-share', action: 'read', purpose: 'knowledge', exportAllowed: false,
        resource: { scope: personal, kind, resourceId },
      }), nonOwner));
    }
    for (const [, , table] of targets) {
      const result = await broker.run(contexts.company, read, sql => sql.query('SELECT * FROM v2.' + table + ' WHERE scope_id=$1', [personalKey]));
      assert.equal(result.rowCount, 0, table);
    }
    await provision(admin, sql => storeGrant(sql, direct('personal-owner-share', contexts.personal, contexts.company, {
      version: 1, capabilityId: 'fixture-share', action: 'read', purpose: 'knowledge', exportAllowed: false,
      resource: { scope: personal, kind: 'brain', resourceId: 'brain' },
    }), contexts.personal));
    assert.equal((await broker.run(contexts.company, read,
      sql => sql.query('SELECT * FROM v2.documents WHERE scope_id=$1', [personalKey]))).rowCount, 1);
  });

  await t.test('CrossTenantJoinExportBackgroundJobAndCompositeParents', async () => {
    const api = new BrainQueries(broker);
    assert.deepEqual(await api.documents(contexts.b, 'knowledge', gogo, 'brain'), []);
    await broker.run(contexts.gogo, read, async sql => {
      const data = await sql.query(`SELECT a.scope_id AS a, b.scope_id AS b
        FROM v2.documents a JOIN v2.documents b USING (document_id) WHERE a.scope_id=$1 OR b.scope_id=$1`,
      [scopeKey(productB)]);
      assert.deepEqual(data.rows, []);
    });
    await api.export(contexts.gogo, 'knowledge', organization, 'brain', () => Promise.resolve(true), docs => Promise.resolve(assert.equal(docs.length, 1)));
    await assert.rejects(api.export(contexts.gogo, 'knowledge', organization, 'brain', () => Promise.resolve(false), () => assert.fail('export emitted without consent')), /export_consent_required/);
    await assert.rejects(deliverNext(broker, contexts.b, path, () => assert.fail('foreign job')), /invalid_or_stale_scope/);
    await assert.rejects(provision(admin, async sql => {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)',
        ['organization','foreign-fixture',gogo.workspaceId,gogo.productId]);
    }), { code: '23503' });
    await broker.run(contexts.gogo, read, async sql => {
      const result = await sql.query(`SELECT ordinal FROM v2.chunks WHERE lexical @@ plainto_tsquery('simple','fixture')
        ORDER BY embedding OPERATOR(public.<->) '[1,0]'::public.vector`);
      assert.equal(result.rowCount, 2);
    });
  });

  await t.test('RetentionAndAclEpochProtectDerivedRows', async () => {
    const key = [scopeKey(productB), 'brain', 'document'];
    const expectDerived = (count: number) => broker.run(contexts.b, read, async sql => {
      for (const name of ['documents', 'memory_versions', 'chunks', 'artifacts']) {
        assert.equal((await sql.query('SELECT * FROM v2.' + name)).rowCount, count, name);
      }
    });
    await expectDerived(1);
    await provision(admin, async sql => {
      await sql.query('UPDATE v2.documents SET acl_revision=2 WHERE scope_id=$1 AND brain_id=$2 AND document_id=$3', key);
    });
    await expectDerived(0);
    await assert.rejects(provision(admin, async sql => {
      await sql.query('UPDATE v2.documents SET acl_revision=1 WHERE scope_id=$1 AND brain_id=$2 AND document_id=$3', key);
    }), { code: '23514' });
    await provision(admin, async sql => {
      await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$1,$4,$5,2,true)',
        [...key, principals.b.principalId, principals.b.actorId]);
    });
    await expectDerived(1);
    await provision(admin, async sql => {
      await sql.query('UPDATE v2.documents SET expires_at=$4 WHERE scope_id=$1 AND brain_id=$2 AND document_id=$3', [...key, early]);
    });
    await expectDerived(0);
  });

  const pinnedDigests = {
    effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
    budgetPolicyDigest: plan.budgetPolicyDigest,
  };
  const resolvePlanDigests = () => Promise.resolve(pinnedDigests);
  const authority: CommandAuthority = {
    resolvePlanDigests,
    resolveDecision(_context, _callback, live) {
      return Promise.resolve({
        version: 1, live, expected: { version: 1, callbackId: 'callback-owner', path: live.plan.path, taskId: null,
          executionRunId: null, subject: goal.owner, sessionId: 'gogo', expiresAt: future, action: 'approve',
          planDigest: planDigest(live.plan), scopeEpoch: epoch, expectedRevision: 2 },
        grants: { version: 1, now: early, policyVersion: ownerGrant.policyVersion, denyWatermark: 0,
          replayedDenyWatermark: 0, grants: [ownerGrant], revokedGrantIds: [] },
        authorization: { grant: { grantId: ownerGrant.grantId, revision: 2, revokeEpoch: 4 }, capability: ownerGrant.capability },
        approvalId: 'approval-owner', commandId: 'approval',
      });
    },
    authorizeAdmission(context) {
      assert.equal(context.sessionId, workerCookie);
      return Promise.resolve(ownerGrant);
    },
    resolveCheckpoint(context, checkpointId, live) {
      const checkpoint = {
        version: 1 as const, callbackId: checkpointId, path: live.plan.path, taskId: null, executionRunId: null,
        subject: context.principal.subject, sessionId: context.sessionId, expiresAt: future, action: 'resume',
        planDigest: planDigest(live.plan), scopeEpoch: epoch, expectedRevision: live.revision,
      };
      return Promise.resolve({ state: {
        version: 1, live, now: early, expected: checkpoint,
        checkpoint: checkpointId === 'stale-checkpoint' ? { ...checkpoint, scopeEpoch: epoch - 1 } : checkpoint,
        authorizedEvidence: [], allowedArtifacts: [{ ...evidence, evidenceId: 'missing' }],
      }, artifactBrainId: 'brain', decrypt: encryption.open.bind(encryption) });
    },
    resolveReplan() { throw new Error('no fixture replan authority'); },
  };

  const create: Command = { ...commandFields('create', 0), kind: 'create_goal', goal };
  const publish: Command = { ...commandFields('publish', 1), kind: 'publish_plan', plan };
  const usage: UsageLedgerRecord = { version: 1, kind: 'reservation', recordId: 'planning-reservation', recordedAt: early,
    invocation: { version: 1, scope: gogo, invocationId: 'planning-invocation', costCenterId: 'fixture', brainId: null,
      work: { kind: 'planning', planningWorkId: 'planning-work', goalId: path.goalId }, issueId: '171',
      agentRole: 'planner', phase: 'plan', traceId: 'copy-trace', correlationId: 'copy-trace', requested: model,
      route: 'local', billingAccountId: 'fixture-account', reservedAt: early } };
  const copyInputDigest = canonicalDigest({ goal, plan, usage });

  await t.test('F-04 SQL approval grants are bound to the full Goal, plan and task path', async () => {
    const taskId = plan.tasks[0]!.path.taskId;
    const taskGrant = direct('task-grant', contexts.gogo, contexts.gogo, {
      ...ownerGrant.capability, resource: { ...plan.path, kind: 'approval', resourceId: taskId, taskId },
    });
    await provision(admin, sql => storeGrant(sql, taskGrant, contexts.gogo));
    await broker.run(contexts.gogo, control, async sql => {
      for (const [grant, task] of [[ownerGrant, null], [taskGrant, taskId]] as const) {
        const check = async (goalId: string, planId: string, taskId: string | null) => {
          const { capability, grantee } = grant;
          return (await sql.query(`SELECT v2.control_grant($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) AS allowed`,
            [scopeKey(gogo), grant.grantId, grant.revision, grant.revokeEpoch, grantee.actorId, grantee.principalId,
              capability.resource.kind, capability.resource.resourceId, capability.action, capability.purpose,
              capability.capabilityId, grant.policyVersion, goalId, planId, taskId])).rows[0]?.allowed;
        };
        assert.equal(await check(path.goalId, plan.path.planId, task), true);
        assert.equal(await check('other-goal', plan.path.planId, task), false);
        assert.equal(await check(path.goalId, 'other-plan', task), false);
        assert.equal(await check(path.goalId, plan.path.planId, task === null ? taskId : null), false);
      }
    });
  });

  await t.test('PreCommitAbortDuplicateEventAndCompetingWriters', async () => {
    const commands = new Commands(broker, authority);
    await commands.execute(contexts.gogo, create);
    await assert.rejects(commands.execute(contexts.gogo, { ...publish, eventId: create.eventId }), { code: '23505' });
    await broker.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.plan_versions')).rowCount, 0);
      assert.equal((await sql.query('SELECT * FROM v2.audit')).rowCount, 1);
      assert.equal((await sql.query('SELECT * FROM v2.outbox')).rowCount, 1);
      assert.equal((await sql.query('SELECT * FROM v2.inbox')).rowCount, 1);
      assert.equal((await sql.query('SELECT revision FROM v2.goal_heads')).rows[0]?.revision, '1');
    });
    const competing = await Promise.allSettled([
      commands.execute(contexts.gogo, publish),
      commands.execute(contexts.gogo, { ...publish, ...commandFields('contender', 1) }),
    ]);
    assert.equal(competing.filter(r => r.status === 'fulfilled').length, 1);
    assert.equal(competing.filter(r => r.status === 'rejected').length, 1);
    await broker.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.plan_versions')).rowCount, 1);
      assert.equal((await sql.query('SELECT * FROM v2.outbox')).rowCount, 2);
    });
    await assert.rejects(broker.run(contexts.gogo, control, sql =>
      sql.query("UPDATE v2.plan_versions SET body='{}'")), { code: '42501' });
  });

  await t.test('OwnerApprovalCheckpointMissingArtifactAndAtomicUsage', async () => {
    const commands = new Commands(broker, authority);
    const owner = await authority.resolveDecision(contexts.gogo, 'callback-owner', {
      ...planAuthority(), plan, owner: goal.owner, revision: 2,
    });
    const decision: Command = { ...commandFields('approval', 2), kind: 'record_decision', callback: owner.expected };
    await assert.rejects(commands.execute(contexts.worker, decision), /callback_binding_mismatch/);
    const decided = await commands.execute(contexts.gogo, decision);
    assert.equal(decided.kind, 'approval');
    assert.deepEqual(await commands.execute(contexts.gogo, decision), decided);
    await commands.execute(contexts.worker, { ...commandFields('admit', 3), kind: 'admit_plan', approvalId: 'approval-owner' });
    await commands.execute(contexts.gogo, { ...commandFields('usage', 4), kind: 'append_usage', record: usage });
    await assert.rejects(broker.run(contexts.gogo, control, sql =>
      readArtifact(sql, gogo, 'brain', { ...evidence, evidenceId: 'missing' }, () => assert.fail('missing artifact decrypted'))),
    /artifact_unavailable/);
    await assert.rejects(broker.run(contexts.gogo, control, sql =>
      readArtifact(sql, gogo, 'brain', evidence, () => Promise.resolve(Buffer.from('wrong bytes')))), /artifact_digest_mismatch/);
    await broker.run(contexts.gogo, control, async sql => assert.deepEqual(
      await readArtifact(sql, gogo, 'brain', evidence, encryption.open.bind(encryption)), bytes));
    const lostKey = new ArtifactEncryption(() => Promise.resolve(undefined));
    await assert.rejects(broker.run(contexts.gogo, control, sql =>
      readArtifact(sql, gogo, 'brain', evidence, lostKey.open.bind(lostKey))), /artifact_key_unavailable/);
    const checkpoint = { ...commandFields('checkpoint', 5), kind: 'checkpoint', checkpointId: 'resume-checkpoint',
      graphVersion: 'graph-1', inputDigest: evidence.digest, servedIdentity: model,
      output: { version: 1, outcome: 'candidate', evidence: [], artifact: { ...evidence, evidenceId: 'missing' } },
    };
    await assert.rejects(commands.execute(contexts.gogo, checkpoint), /artifact_unavailable/);
    await assert.rejects(commands.execute(contexts.gogo, { ...checkpoint, checkpointId: 'stale-checkpoint' }), /callback_binding_mismatch/);
    assert.equal((await broker.run(contexts.gogo, control, sql => sql.query('SELECT * FROM v2.checkpoints'))).rowCount, 0);
    await broker.run(contexts.gogo, control, async sql => {
      await sql.query(`INSERT INTO v2.checkpoints
        (scope_id,goal_id,plan_id,checkpoint_id,scope_epoch,graph_version,input_digest,served_identity,artifact_brain_id,body)
        VALUES ($1,$2,$3,'artifact-checkpoint',$4,'graph-1',$5,$6,'brain',$7)`,
      [...goalKey, plan.path.planId, epoch, evidence.digest, model, {
        version: 1, outcome: 'candidate', evidence: [], artifact: evidence, questionId: null,
      }]);
      assert.equal((await sql.query('SELECT * FROM v2.checkpoints')).rowCount, 1);
    });
  });

  await t.test('LostReplyRestartDuplicateCommandAndOrderedOutbox', async () => {
    const pending = { ...commandFields('usage', 4), kind: 'append_usage', record: usage };
    await close(app);
    app = pool('test', 'app', 2);
    broker = new ConnectionBroker(app, journal);
    const replay = await new Commands(broker, authority).execute(contexts.gogo, pending);
    assert.equal(replay.sequence, 5);
    const acked: number[] = [];
    await assert.rejects(deliverNext(broker, contexts.worker, path, event => {
      acked.push(event.sequence);
      throw new Error('reply lost after accept');
    }), /reply lost/);
    for (let i = 0; i < 5; i++) {
      assert.equal(await deliverNext(broker, contexts.worker, path, event => { acked.push(event.sequence); return Promise.resolve(); }), true);
    }
    assert.equal(await deliverNext(broker, contexts.worker, path, () => assert.fail('extra event')), false);
    assert.deepEqual(acked, [1, 1, 2, 3, 4, 5]);
    await broker.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.approvals')).rowCount, 1);
      assert.deepEqual((await sql.query('SELECT command_id, sequence, correlation_id FROM v2.audit ORDER BY sequence')).rows.map(row =>
        [row.sequence, row.correlation_id]), ['1','2','3','4','5'].map(seq => [seq, 'copy-trace']));
      assert.equal((await sql.query("SELECT * FROM v2.usage_ledger WHERE kind='reservation'")).rowCount, 1);
    });
  });

  await t.test('StaleLeaseAndDispatchBoundaries', async () => {
    const fixture = effectAuthority({ ...planAuthority(), plan, owner: goal.owner, revision: 5 }, null);
    const run = fixture.execution.path;
    const subject = contexts.gogo.principal.subject;
    const attempt = { version: 1 as const, path: run, logicalActionId: fixture.recordedIntent.logicalActionId,
      deliveryAttemptId: 'effect-attempt', sequence: 1, recordedAt: early };
    const intent = { ...fixture.recordedIntent, subject };
    const executionUsage: UsageLedgerRecord = { ...usage, recordId: 'effect-reservation', invocation: {
      ...usage.invocation, invocationId: 'effect-invocation', work: { kind: 'execution', run, deliveryAttemptId: attempt.deliveryAttemptId, fixRoundId: null },
    } };
    const runKey = [...goalKey, run.planId, run.taskId, run.executionRunId];
    await broker.run(contexts.gogo, control, async sql => {
      await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)', [...runKey, fixture.execution]);
      const lease = { ...fixture.lease, holder: subject, acquiredAt: '2019-01-01T00:00:00Z', expiresAt: early };
      await sql.query('INSERT INTO v2.leases VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',
        [...runKey, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease]);
      await appendUsage(sql, executionUsage);
      await sql.query('INSERT INTO v2.action_intents VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
        [...runKey, intent.logicalActionId, executionUsage.invocation.invocationId, intent]);
    });
    const effects = new Effects(broker, () => { throw new Error('stale lease reached external resolver'); }, resolvePlanDigests);
    await assert.rejects(effects.dispatch(contexts.gogo, intent, attempt, args, () => assert.fail('stale lease reached remote dispatch')), /stale_lease_or_execution/);
    assert.equal((await broker.run(contexts.gogo, control, sql => sql.query('SELECT * FROM v2.delivery_attempts'))).rowCount, 0);
  });

  async function seedDispatch(label: string) {
    const fixture = effectAuthority({ ...planAuthority(), plan, owner: goal.owner, revision: 5 }, null);
    const run = { ...fixture.execution.path, executionRunId: 'run-' + label };
    const binding = { ...isolation, leaseId: 'lease-' + label, worktreeId: 'tree-' + label };
    const runKey = [...goalKey, run.planId, run.taskId, run.executionRunId];
    const intent = { ...fixture.recordedIntent, path: run, subject: goal.owner, logicalActionId: 'action-' + label };
    const attempt = { version: 1 as const, path: run, logicalActionId: intent.logicalActionId,
      deliveryAttemptId: 'attempt-' + label, sequence: 1, recordedAt: early };
    const executionUsage: UsageLedgerRecord = { ...usage, recordId: 'reservation-' + label, invocation: {
      ...usage.invocation, invocationId: 'invocation-' + label, work: { kind: 'execution', run,
        deliveryAttemptId: attempt.deliveryAttemptId, fixRoundId: intent.fixRoundId },
    } };
    await provision(admin, async sql => {
      await sql.query('INSERT INTO v2.execution_bindings VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [scopeKey(gogo), binding.queueId, binding.credentialId, binding.repositoryId, binding.worktreeId, binding.leaseId, binding]);
    });
    await broker.run(contexts.gogo, control, async sql => {
      const execution = { ...fixture.execution, path: run, isolation: binding, invocationId: executionUsage.invocation.invocationId };
      const lease = { ...fixture.lease, path: run, holder: goal.owner, leaseId: binding.leaseId,
        worktreeId: binding.worktreeId, acquiredAt: early, expiresAt: future };
      await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)', [...runKey, execution]);
      await sql.query('INSERT INTO v2.leases VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',
        [...runKey, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease]);
      await appendUsage(sql, executionUsage);
      await sql.query('INSERT INTO v2.action_intents VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
        [...runKey, intent.logicalActionId, executionUsage.invocation.invocationId, intent]);
    });
    return { intent, attempt, runKey };
  }
  const resolveEffect = () => Promise.resolve({ budgetAuthorized: true, grants: grantSnapshot,
    currentRisk: 'low' as const, currentRepositoryRevision: plan.tasks[0]!.baseRevision });

  await t.test('F-05 dispatch rechecks configuration and budget policy after the attempt commits', async () => {
    for (const key of ['effectiveConfigDigest', 'budgetPolicyDigest'] as const) {
      const { intent, attempt } = await seedDispatch(key);
      let checks = 0;
      let invocations = 0;
      const effects = new Effects(broker, resolveEffect, () => Promise.resolve(++checks === 1
        ? pinnedDigests : { ...pinnedDigests, [key]: 'b'.repeat(64) }));
      await assert.rejects(effects.dispatch(contexts.gogo, intent, attempt, args, () => {
        invocations++;
        return Promise.resolve({ kind: 'response_lost' });
      }), /stale_plan_binding/);
      assert.equal(checks, 2);
      assert.equal(invocations, 0);
      await broker.run(contexts.gogo, control, async sql => {
        assert.equal((await sql.query('SELECT * FROM v2.delivery_attempts WHERE attempt_id=$1',
          [attempt.deliveryAttemptId])).rowCount, 1);
        assert.equal((await sql.query('SELECT * FROM v2.effect_receipts WHERE attempt_id=$1',
          [attempt.deliveryAttemptId])).rowCount, 0);
      });
    }
  });

  await t.test('EffectAttemptIsCommittedBeforeDispatchAndLostReplyRequiresReadback', async effectTest => {
    const { intent, attempt, runKey } = await seedDispatch('remote');
    const effects = new Effects(broker, resolveEffect, resolvePlanDigests);
    await assert.rejects(effects.dispatch(contexts.gogo, intent, attempt, { ...args, path: 'other' },
      () => assert.fail('out-of-plan arguments reached remote')), /outside_approved_plan/);
    let invokes = 0;
    let durableAttemptSeen = false;
    const releaseLease = (sql: Sql) => sql.query(`UPDATE v2.leases
      SET state='released',body=jsonb_set(body,'{state}','"released"')
      WHERE (scope_id,goal_id,plan_id,task_id,run_id) = ($1,$2,$3,$4,$5)`, runKey);
    let result: string | undefined;
    await effectTest.test('F-06 lease release serializes with the final dispatch check', async () => {
      let releaseError: unknown;
      result = await effects.dispatch(contexts.gogo, intent, attempt, args, async () => {
        invokes++;
        // This is a different app pool connection and sees only committed state.
        await broker.run(contexts.gogo, control, async sql => {
          assert.equal((await sql.query('SELECT * FROM v2.delivery_attempts WHERE attempt_id=$1',
            [attempt.deliveryAttemptId])).rowCount, 1);
          durableAttemptSeen = true;
          await sql.query("SET LOCAL lock_timeout = '250ms'");
          await releaseLease(sql);
        }).catch((error: unknown) => { releaseError = error; });
        return { kind: 'response_lost' };
      });
      assert.match(String(releaseError), /lock timeout/);
      assert.equal((await broker.run(contexts.gogo, control, releaseLease)).rowCount, 1);
    });
    assert.equal(result, 'unknown');
    assert.equal(durableAttemptSeen, true);
    await assert.rejects(effects.dispatch(contexts.gogo, intent, attempt, args, () => assert.fail('redispatched')),
      /effect_reconciliation_required/);
    assert.equal(await effects.reconcile(contexts.gogo, attempt, () => Promise.resolve({ kind: 'single_match', receipt: evidence })), 'confirmed');
    assert.equal(invokes, 1);
    await broker.run(contexts.gogo, control, async sql => {
      const receipts = await sql.query('SELECT status FROM v2.effect_receipts ORDER BY sequence');
      assert.deepEqual(receipts.rows.map(row => row.status), ['unknown', 'confirmed']);
    });
  });

  await t.test('MaterialReplanPersistsTaskFenceAndKeepsPriorEvidence', async () => {
    await new Commands(broker).execute(contexts.gogo, { ...commandFields('sibling-create', 0), path: siblingPath,
      kind: 'create_goal', goal: { ...goal, path: siblingPath } });
    const finding: Finding = {
      version: 1, path: plan.path, taskId: plan.tasks[0]!.path.taskId, findingId: 'fixture-finding', severity: 'P1',
      state: 'open', discipline: 'qa', objector: goal.owner, servedModel: model, planDigest: planDigest(plan),
      exactRevision: plan.tasks[0]!.baseRevision, dod: plan.tasks[0]!.dod[0]!, evidence: [evidence],
      previousFindingRevision: null, resolution: null,
    };
    const prior = await broker.run(contexts.gogo, control, async sql => {
      await sql.query('INSERT INTO v2.findings VALUES ($1,$2,$3,$4,$5,1,$6)',
        [...goalKey, plan.path.planId, finding.taskId, finding.findingId, finding]);
      return (await sql.query('SELECT body FROM v2.approvals WHERE approval_id=$1', ['approval-owner'])).rows[0]?.body;
    });
    const replacementPath = { ...plan.path, planId: 'replanned' };
    const decision: ReplanDecision = {
      version: 1, decisionId: 'replan', path: plan.path, beforeDigest: planDigest(plan), scopeEpoch: epoch,
      expectedRevision: 5, affectedTaskIds: [plan.tasks[0]!.path.taskId], evidence: [evidence],
      previousApprovalId: 'approval-owner', findingIds: [finding.findingId],
      impact: 'material', reason: 'contracts', replacementPlanId: replacementPath.planId,
    };
    const replan = new Commands(broker, {
      ...authority, resolveReplan(_context, _decisionId, live) {
        return Promise.resolve({ version: 1, live, trustedDecision: decision, provenEquivalent: [], findings: [finding],
          priorApproval: ApprovalSchema.parse(prior), grants: grantSnapshot,
          authorization: { grant: { grantId: replanGrant.grantId, revision: 2, revokeEpoch: 4 }, capability: replanGrant.capability },
        });
      },
    });
    const replacement = { ...plan, path: replacementPath, revision: 6, scopeEpoch: epoch + 1,
      tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...replacementPath } })),
    };
    await replan.execute(contexts.gogo, { ...commandFields('replan', 5), kind: 'apply_replan', decision, replacement });
    await assert.rejects(replan.execute(contexts.gogo, { ...commandFields('reopen-stale', 6), kind: 'admit_plan',
      approvalId: 'approval-owner' }), /current_owner_approval_required/);
    await broker.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.task_fences')).rowCount, 1);
      assert.equal((await sql.query('SELECT * FROM v2.findings')).rowCount, 1);
      assert.equal((await sql.query('SELECT * FROM v2.approvals')).rowCount, 1);
      assert.deepEqual((await sql.query('SELECT plan_id,scope_epoch,admission_open FROM v2.goal_heads WHERE goal_id=$1', [path.goalId])).rows,
        [{ plan_id: replacementPath.planId, scope_epoch: String(epoch + 1), admission_open: false }]);
    });
  });

  // Snapshot the application database before acknowledged denies, using a separate maintenance DB.
  await close(app);
  await close(recoveryPool);
  await close(admin);
  await inspect(host, sql => sql.query('CREATE DATABASE v2_copy TEMPLATE test'));
  app = pool('test', 'app', 2);
  recoveryPool = pool('test', 'recovery');
  broker = new ConnectionBroker(app, journal);

  await t.test('SharedRowDeniedAfterRevocationWithAppCheckRemoved', async () => {
    const raw = () => broker.run(contexts.gogo, read,
      sql => sql.query('SELECT * FROM v2.documents WHERE scope_id=$1', [scopeKey(organization)]));
    assert.equal((await raw()).rowCount, 1);
    const denyRead: Denial = { kind: 'revoke_grant', scope: organization, targetId: 'company-read', commandId: 'revoke-read' };
    await recovery().apply(denyRead);
    await recovery().apply(denyRead);
    assert.equal((await raw()).rowCount, 0);
    assert.equal((await journal.head()).sequence, 1);
    await recovery().apply({ ...denyRead, commandId: 'revoke-export', targetId: 'company-export' });
    await new BrainQueries(broker).export(contexts.gogo, 'knowledge', organization, 'brain', () => Promise.resolve(true),
      docs => Promise.resolve(assert.deepEqual(docs, [])));
  });

  await t.test('RestoreBeforeTombstoneStillDenies', async () => {
    const tombstone: Denial = { kind: 'tombstone_document', scope: gogo, brainId: 'brain', targetId: 'document', commandId: 'erase' };
    const interrupted = new Recovery(recoveryPool, {
      head: () => journal.head(), read: () => journal.read(),
      append: () => Promise.reject(new Error('journal write unavailable')),
    });
    await assert.rejects(interrupted.apply(tombstone), /journal write unavailable/);
    await assert.rejects(new BrainQueries(broker).documents(contexts.gogo, 'knowledge', gogo, 'brain'),
      /denial_authority_unavailable/);
    await recovery().apply(tombstone);
    const current = new BrainQueries(broker);
    assert.deepEqual(await current.documents(contexts.gogo, 'knowledge', gogo, 'brain'), []);
    await close(app);
    await close(recoveryPool);
    app = pool('v2_copy', 'app');
    recoveryPool = pool('v2_copy', 'recovery');
    const copyAdmin = pool('v2_copy');
    broker = new ConnectionBroker(app, journal);
    const copy = new BrainQueries(broker);
    await assert.rejects(copy.documents(contexts.gogo, 'knowledge', gogo, 'brain'), /denial_authority_unavailable/);
    await assert.rejects(recovery().restore(() => assert.fail('interrupted restore reconciled'), n => {
      assert.equal(n, 1);
      throw new Error('interrupt replay');
    }), /interrupt replay/);
    await assert.rejects(copy.documents(contexts.gogo, 'knowledge', gogo, 'brain'), /denial_authority_unavailable/);
    await assert.rejects(recovery().restore(() => Promise.reject(new Error('missing retained key'))), /missing retained key/);
    await assert.rejects(copy.documents(contexts.gogo, 'knowledge', gogo, 'brain'), /denial_authority_unavailable/);
    await recovery().restore(async head => {
      assert.equal(head.sequence, 3);
      await inspect(copyAdmin, async sql => {
        const state = await sql.query(`SELECT (SELECT count(*) FROM v2.denials) AS denials,
          (SELECT count(*) FROM v2.plan_versions WHERE scope_id=$1 AND goal_id=$2) AS plans,
          (SELECT count(*) FROM v2.approvals WHERE scope_id=$1 AND goal_id=$2) AS decisions,
          (SELECT max(sequence) FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2) AS receipts`, goalKey);
        assert.deepEqual(state.rows[0], { denials: '3', plans: '2', decisions: '1', receipts: '6' });
        await sql.query('REINDEX SCHEMA v2');
      });
    });
    await assert.rejects(new ConnectionBroker(app, { head() { throw new Error('journal unavailable'); } })
      .run(contexts.gogo, read, () => assert.fail('unavailable authority admitted a read')), /journal unavailable/);
    assert.deepEqual(await copy.documents(contexts.gogo, 'knowledge', organization, 'brain'), []);
    assert.deepEqual(await copy.documents(contexts.gogo, 'knowledge', gogo, 'brain'), []);
    await copy.export(contexts.gogo, 'knowledge', gogo, 'brain', () => Promise.resolve(true), rows => Promise.resolve(assert.deepEqual(rows, [])));
    await broker.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.chunks')).rowCount, 0);
      assert.equal((await sql.query('SELECT * FROM v2.memory_versions')).rowCount, 0);
      assert.equal((await sql.query('SELECT * FROM v2.artifacts')).rowCount, 0);
      assert.equal((await sql.query('SELECT * FROM v2.checkpoints')).rowCount, 0);
      const state = (await sql.query(`SELECT g.body AS goal, p.body AS plan, l.body AS usage
        FROM v2.goals g JOIN v2.plan_versions p USING (scope_id,goal_id)
        JOIN v2.usage_ledger l ON g.scope_id=l.scope_id WHERE g.scope_id=$1 AND g.goal_id=$2 AND l.invocation_id='planning-invocation' AND p.plan_id='plan-1'`,
      goalKey)).rows;
      assert.equal(state.length, 1);
      assert.equal(canonicalDigest(state[0]), copyInputDigest);
      assert.deepEqual((await sql.query('SELECT sequence FROM v2.outbox WHERE goal_id=$1 ORDER BY sequence', [path.goalId])).rows.map(row => row.sequence),
        ['1','2','3','4','5','6']);
    });
    await close(app);
    await close(recoveryPool);
    await close(copyAdmin);
    await inspect(host, sql => sql.query('DROP DATABASE v2_copy'));
    const original = pool('test', 'app');
    const reopened = new ConnectionBroker(original, journal);
    await reopened.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.approvals')).rowCount, 1);
      assert.equal((await sql.query("SELECT digest FROM v2.plan_versions WHERE plan_id='plan-1'")).rows[0]?.digest, planDigest(plan));
    });
  });

  await t.test('F-02 a replacement plan takes a fresh decision without changing product membership', async () => {
    const originalBroker = new ConnectionBroker(pool('test', 'app'), journal);
    const replacementPath = { ...plan.path, planId: 'replanned' };
    const replacement = { ...plan, path: replacementPath, revision: 6, scopeEpoch: epoch + 1,
      tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...replacementPath } })),
    };
    const freshGrant = direct('fresh-owner-grant', contexts.gogo, contexts.gogo, {
      ...ownerGrant.capability, resource: { ...replacementPath, kind: 'approval', resourceId: replacementPath.planId, taskId: null },
    });
    await provision(pool(), sql => storeGrant(sql, freshGrant, contexts.gogo));
    const trustedAuthority: CommandAuthority = {
      ...authority,
      async resolveDecision(context, callbackId, live) {
        const previous = await authority.resolveDecision(context, callbackId, live);
        return { ...previous, expected: { ...previous.expected, callbackId, path: replacementPath,
          planDigest: planDigest(replacement), expectedRevision: 6, scopeEpoch: epoch + 1 },
          grants: { ...previous.grants, grants: [freshGrant] },
          authorization: { capability: freshGrant.capability, grant: { grantId: freshGrant.grantId, revision: 2, revokeEpoch: 4 } },
          approvalId: 'fresh-approval',
        };
      },
      authorizeAdmission: () => Promise.resolve(freshGrant),
    };
    const commands = new Commands(originalBroker, trustedAuthority);
    const expected = (await trustedAuthority.resolveDecision(contexts.gogo, 'fresh-callback',
      { ...planAuthority(), plan: replacement })).expected;
    const fresh = { ...commandFields('fresh-decision', 6), kind: 'record_decision', callback: expected } as const;
    await assert.rejects(commands.execute(contexts.gogo, { ...fresh, callback: { ...expected, scopeEpoch: epoch } }), /callback_binding_mismatch/);
    assert.equal((await commands.execute(contexts.gogo, fresh)).scopeEpoch, epoch + 1);
    await commands.execute(contexts.worker, { ...commandFields('fresh-admit', 7), kind: 'admit_plan', approvalId: 'fresh-approval' });
    const siblingPlanPath = { ...plan.path, ...siblingPath };
    const siblingPlan = { ...plan, path: siblingPlanPath,
      tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...siblingPlanPath } })),
    };
    assert.equal((await commands.execute(contexts.gogo,
      { ...commandFields('sibling-publish', 1), path: siblingPath, kind: 'publish_plan', plan: siblingPlan })).scopeEpoch, epoch);
  });

  await t.test('F-15 memory loses verified status when its evidence document is replaced', async () => {
    const db = pool();
    const reader = new ConnectionBroker(pool('test', 'app'), journal);
    const key = [scopeKey(personal), 'brain'];
    const proofBytes = Buffer.from('verification proof');
    const proof = { evidenceId: 'verification-proof', revision: 1, digest: sha256(proofBytes) };
    const verification: MemoryRecord['verification'] = {
      status: 'verified', verifierPrincipalId: principals.personal.principalId, evidence: proof,
    };
    await provision(db, async sql => {
      await sql.query(`INSERT INTO v2.documents
        (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
        SELECT scope_id,brain_id,'proof-doc',source_id,source_revision,source_acl_revision,acl_revision,expires_at,
          body || '{"documentId":"proof-doc"}'::jsonb,1 FROM v2.documents
        WHERE (scope_id,brain_id,document_id)=($1,$2,'document')`, key);
      await sql.query(`INSERT INTO v2.document_acl
        SELECT scope_id,brain_id,'proof-doc',grantee_scope,principal_id,actor_id,acl_revision,export_allowed
        FROM v2.document_acl WHERE (scope_id,brain_id,document_id)=($1,$2,'document')`, key);
      const ciphertext = await encryption.seal('personal-key', proofBytes, { scope: personal, brainId: 'brain', reference: proof });
      await sql.query("INSERT INTO v2.artifacts VALUES ($1,$2,$3,1,$4,$5,'personal-key')",
        [...key, proof.evidenceId, proof.digest, ciphertext]);
      await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,$2,$3,1,$1,$2,'proof-doc','rev-1',$4,1)",
        [...key, proof.evidenceId, evidence.digest]);
      await sql.query(`INSERT INTO v2.memory_versions
        (scope_id,brain_id,memory_id,revision,document_id,expires_at,tombstoned,body,document_revision)
        SELECT scope_id,brain_id,memory_id,2,document_id,expires_at,tombstoned,
          body || jsonb_build_object('revision',2,'verification',$3::jsonb),document_revision
        FROM v2.memory_versions WHERE (scope_id,brain_id,memory_id,revision)=($1,$2,'memory',1)`, [...key, verification]);
    });

    const checkStatus = async (expected: string[]) => {
      for (const action of ['read', 'export'] as const) {
        const result = await reader.run(contexts.personal, { ...read, action }, sql => sql.query(
          `SELECT body#>>'{verification,status}' AS status FROM v2.memory_versions
           WHERE (scope_id,brain_id,memory_id)=($1,$2,'memory') ORDER BY revision`, key));
        assert.deepEqual(result.rows.map(row => row.status), expected, action);
      }
    };
    await checkStatus(['unverified', 'verified']);
    await provision(db, async sql => {
      const result = await sql.query(`UPDATE v2.documents SET document_revision=2,body=jsonb_set(body,'{digest}',to_jsonb($3::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,'proof-doc')`, [...key, sha256('replacement proof document')]);
      assert.equal(result.rowCount, 1);
    });
    await checkStatus(['unverified']);
  });

  await t.test('F-07 artifacts require every contributing document revision for read and export', async () => {
    const personalKey = [scopeKey(personal), 'brain'];
    const extra = 'contributing-document';
    await provision(pool(), async sql => {
      await sql.query(`INSERT INTO v2.sources
        SELECT scope_id,brain_id,'contributing-source','rev-2',acl_revision,
          body || '{"sourceId":"contributing-source","sourceRevision":"rev-2"}'::jsonb FROM v2.sources
        WHERE (scope_id,brain_id,source_id)=($1,$2,'source')`, personalKey);
      await sql.query(`INSERT INTO v2.source_acl
        SELECT scope_id,brain_id,'contributing-source',grantee_scope,principal_id,actor_id,acl_revision,export_allowed FROM v2.source_acl
        WHERE (scope_id,brain_id,source_id)=($1,$2,'source')`, personalKey);
      await sql.query(`INSERT INTO v2.documents
        (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
        SELECT d.scope_id,d.brain_id,$3::v2.id,s.source_id,s.source_revision,s.acl_revision,d.acl_revision,d.expires_at,
          d.body || jsonb_build_object('documentId',$3::v2.id::text,'source',s.body),1 FROM v2.documents d
        JOIN v2.sources s USING (scope_id,brain_id)
        WHERE (d.scope_id,d.brain_id,d.document_id,s.source_id)=($1,$2,'document','contributing-source')`, [...personalKey, extra]);
      await sql.query(`INSERT INTO v2.document_acl
        SELECT scope_id,brain_id,$3,grantee_scope,principal_id,actor_id,acl_revision,export_allowed FROM v2.document_acl
        WHERE (scope_id,brain_id,document_id)=($1,$2,'document')`, [...personalKey, extra]);
      await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,$2,'artifact',1,$1,$2,$3,'rev-2',$4,1)",
        [...personalKey, extra, evidence.digest]);
    });
    const reader = new ConnectionBroker(pool('test', 'app'), journal);
    const recovery = new Recovery(pool('test', 'recovery'), journal);
    const bytesFor = (action: 'read' | 'export', ref = evidence) => reader.run(contexts.personal, { ...read, action },
      sql => readArtifact(sql, personal, 'brain', ref, encryption.open.bind(encryption)));
    for (const action of ['read', 'export'] as const) assert.deepEqual(await bytesFor(action), bytes);
    await provision(pool(), async sql => {
      await sql.query(`UPDATE v2.documents SET document_revision=2,body=jsonb_set(body,'{digest}',to_jsonb($4::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, [...personalKey, extra, 'b'.repeat(64)]);
    });
    for (const action of ['read', 'export'] as const) await assert.rejects(bytesFor(action), /artifact_unavailable/);
    const rebuilt = { ...evidence, revision: 2 };
    await provision(pool(), async sql => {
      await sql.query(`UPDATE v2.documents SET document_revision=3,body=jsonb_set(body,'{digest}',to_jsonb($4::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, [...personalKey, extra, evidence.digest]);
      const ciphertext = await encryption.seal('personal-key', bytes, { scope: personal, brainId: 'brain', reference: rebuilt });
      await sql.query("INSERT INTO v2.artifacts VALUES ($1,$2,'artifact',2,$3,$4,'personal-key')",
        [...personalKey, rebuilt.digest, ciphertext]);
      await sql.query(`INSERT INTO v2.artifact_documents
        SELECT scope_id,brain_id,evidence_id,2,document_scope_id,document_brain_id,document_id,source_revision,
          document_digest,CASE WHEN document_id=$3 THEN 3 ELSE document_revision END
        FROM v2.artifact_documents WHERE (scope_id,brain_id,evidence_id,revision)=($1,$2,'artifact',1)`, [...personalKey, extra]);
    });
    for (const action of ['read', 'export'] as const) {
      await assert.rejects(bytesFor(action), /artifact_unavailable/);
      assert.deepEqual(await bytesFor(action, rebuilt), bytes);
    }
    await recovery.apply({ kind: 'tombstone_document', commandId: 'erase-contributor', scope: personal, brainId: 'brain', targetId: extra });
    assert.equal((await reader.run(contexts.personal, read, sql => sql.query(
      "SELECT document_id FROM v2.documents WHERE document_id='document'"))).rowCount, 1);
    for (const action of ['read', 'export'] as const) await assert.rejects(bytesFor(action, rebuilt), /artifact_unavailable/);
  });

  await t.test('F-12 stale chunks are denied after document replacement', async () => {
    const db = pool();
    const reader = new ConnectionBroker(pool('test', 'app'), journal);
    const brainKey = [scopeKey(organization), 'brain'];
    const key = [...brainKey, 'document'];
    const replacement = sha256('replacement document');
    const actions = ['read', 'export'] as const;
    const checkChunks = async (context: TenantContext, expected: string | null) => {
      for (const action of actions) await reader.run(context, { ...read, action }, async sql => {
        const lexical = await sql.query(`SELECT document_revision,ordinal FROM v2.chunks
          WHERE (scope_id,brain_id,document_id)=($1,$2,$3) AND lexical @@ plainto_tsquery('simple','fixture')
          ORDER BY ts_rank(lexical,plainto_tsquery('simple','fixture')) DESC`, key);
        const vector = await sql.query(`SELECT document_revision,ordinal FROM v2.chunks
          WHERE (scope_id,brain_id,document_id)=($1,$2,$3)
          ORDER BY embedding OPERATOR(public.<->) '[1,0]'::public.vector`, key);
        const rows = expected === null ? [] : [{ document_revision: expected, ordinal: '0' }];
        assert.deepEqual(lexical.rows, rows, `${action} lexical`);
        assert.deepEqual(vector.rows, rows, `${action} vector`);
      });
    };
    await checkChunks(contexts.company, '1');
    await checkChunks(contexts.b, null);

    await assert.rejects(provision(db, async sql => {
      await sql.query(`UPDATE v2.documents SET body=jsonb_set(body,'{digest}',to_jsonb($4::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, [...key, replacement]);
    }), { code: '23514' });
    await provision(db, async sql => {
      await sql.query(`UPDATE v2.documents SET document_revision=2,acl_revision=2,body=jsonb_set(body,'{digest}',to_jsonb($4::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, [...key, replacement]);
      const b = [scopeKey(productB), principals.b.principalId, principals.b.actorId];
      await sql.query("INSERT INTO v2.source_acl VALUES ($1,$2,'source',$3,$4,$5,1,true)", [...brainKey, ...b]);
      await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$4,$5,$6,2,true)', [...key, ...b]);
      for (const action of actions) await storeGrant(sql, direct('replacement-' + action, contexts.company, contexts.b, {
        version: 1, capabilityId: 'replacement-document', action, purpose: 'knowledge', exportAllowed: action === 'export',
        resource: { kind: 'document', scope: organization, resourceId: 'document' },
      }), contexts.company);
    });

    for (const action of actions) await reader.run(contexts.b, { ...read, action }, async sql => {
      assert.deepEqual((await sql.query(`SELECT document_revision,document_digest FROM v2.documents
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, key)).rows, [{ document_revision: '2', document_digest: replacement }]);
      for (const table of ['memory_versions', 'artifacts']) {
        assert.equal((await sql.query('SELECT * FROM v2.' + table + ' WHERE (scope_id,brain_id)=($1,$2)', brainKey)).rowCount, 0);
      }
    });
    for (const context of Object.values(contexts)) await checkChunks(context, null);

    await provision(db, async sql => {
      await sql.query(`INSERT INTO v2.chunks (scope_id,brain_id,document_id,document_revision,document_digest,ordinal,content_digest,lexical,embedding)
        VALUES ($1,$2,$3,2,$4,0,$4,to_tsvector('simple','fixture'),'[0,1]'),
          ($1,$2,$3,2,$5,1,$5,to_tsvector('simple','fixture'),'[1,0]'),
          ($1,$2,$3,1,$4,1,$4,to_tsvector('simple','fixture'),'[1,0]')`, [...key, replacement, evidence.digest]);
    });
    await assert.rejects(provision(db, async sql => {
      await sql.query(`UPDATE v2.documents SET document_revision=1,body=jsonb_set(body,'{digest}',to_jsonb($4::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, [...key, evidence.digest]);
    }), { code: '23514' });
    for (const context of Object.values(contexts)) await checkChunks(context, context === contexts.b ? '2' : null);
  });
});
