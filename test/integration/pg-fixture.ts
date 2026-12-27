import { readFile } from 'node:fs/promises';
import { migrateReasoningContent } from '../../src/reasoning/migrate.ts';
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { OPERATION_REGISTRY, rolePolicyDigest, RolePolicySchema } from '../../src/contracts/policy.ts';
import type { Grant, Resource } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { ConnectionBroker, migrate, migrations, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority, Sql } from '../../src/persistence/postgres.ts';
import { allowsWorkflowDispatch } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import type { CheckWorkflowDispatch, EffectsPolicy } from '../../src/persistence/effects.ts';

// The DB-only suite drives the ordered workflow snapshot through poll/commit.
export function fixtureDispatchCheck(state: Snapshot): CheckWorkflowDispatch {
  return (ref, phase, turn) => Promise.resolve(allowsWorkflowDispatch(state, ref, phase, turn));
}

export const PGVECTOR_IMAGE = 'pgvector/pgvector:0.8.1-pg17@sha256:3e8b3adfd27b5707128f60956f62a793c3c9326ea8cfaf0eab7adccb5d700b21';
// Testcontainers takes memory in GiB.
export const CONTAINER_QUOTA = { cpu: 1, memory: 1 } as const;

export const PG_PREPARED_CAPACITY = 8;

export interface PgContainer {
  withCommand?(command: string[]): PgContainer;
  withDatabase(name: string): PgContainer;
  withResourcesQuota(quota: { cpu: number; memory: number }): PgContainer;
  start(): Promise<{ getConnectionUri(): string; stop(): Promise<unknown> }>;
}

export function startPostgres(builder: PgContainer = postgresBuilder(), prepared = false) {
  const container = builder.withDatabase('test').withResourcesQuota(CONTAINER_QUOTA);
  if (!prepared) return container.start();
  if (!container.withCommand) throw new Error('PostgreSQL fixture cannot configure 2PC');
  return container.withCommand(['postgres', '-c', 'max_prepared_transactions=' + PG_PREPARED_CAPACITY]).start();
}

function driver(value: unknown): value is { PostgreSqlContainer: new (image: string) => PgContainer } {
  return typeof value === 'object' && value !== null && 'PostgreSqlContainer' in value
    && typeof value.PostgreSqlContainer === 'function';
}

function postgresBuilder(): PgContainer {
  const exports: unknown = createRequire(import.meta.url)('@testcontainers/postgresql');
  if (!driver(exports)) throw new Error('Testcontainers PostgreSQL driver unavailable');
  return new exports.PostgreSqlContainer(PGVECTOR_IMAGE);
}

const inspect = (pool: ConnectionPool, work: (sql: Sql) => Promise<unknown>) => withConnection(pool, work);

export const fixtureDeployment = { environmentId: 'dev-fixture',
  rolePolicy: RolePolicySchema.parse({ version: 1, policyId: 'role-policy-1', operations: OPERATION_REGISTRY }) };
export const fixturePolicyDigest = rolePolicyDigest(fixtureDeployment.rolePolicy);

export function fixtureBroker(pool: ConnectionPool, denials: DenialAuthority, assumeAppRole = false) {
  return new ConnectionBroker(pool, denials, assumeAppRole, fixtureDeployment);
}

const fixtureJournal = { head: () => Promise.resolve(genesis) };

type EffectOperation = 'effect.dispatch' | 'effect.preplan_read' | 'effect.reconcile';

export const effectGrantRef = (context: TenantContext, operation: EffectOperation, resource: Resource, purpose: string) => ({
  grantId: 'effect-' + canonicalDigest({ subject: context.principal.subject, operation, resource, purpose }), revision: 1, revokeEpoch: 0,
});

export function fixtureEffectsPolicy(pool: ConnectionPool, journal: DenialAuthority = fixtureJournal): EffectsPolicy {
  const principals = new PrincipalBroker(pool, journal, fixtureDeployment,
    () => Promise.reject(new Error('fixture context already verified')));
  return { gate: new PolicyGate(principals), grant: (context, { operation, resource, purpose }) => Promise.resolve(
    operation === 'effect.dispatch' || operation === 'effect.preplan_read' || operation === 'effect.reconcile'
      ? effectGrantRef(context, operation, resource, purpose) : undefined) };
}

export async function assertPolicyDenial(admin: ConnectionPool, operation: Promise<unknown>, code: string) {
  let decisionId: string | undefined;
  await assert.rejects(operation, (error: unknown) => {
    assert.ok(error instanceof PolicyDenied);
    decisionId = error.decisionId;
    return true;
  });
  const { rows } = await withConnection(admin, sql => sql.query(
    'SELECT outcome,code FROM v2.policy_decisions WHERE decision_id=$1', [decisionId]));
  assert.deepEqual(rows, [{ outcome: 'deny', code }]);
}

export function storeEffectGrant(sql: Sql, issuer: TenantContext, caller: TenantContext,
  operation: EffectOperation, resource: Resource, purpose: string) {
  const ref = effectGrantRef(caller, operation, resource, purpose);
  return storeGrant(sql, { version: 1, kind: 'direct', ...ref, policyVersion: 'policy-1',
    grantor: issuer.principal.subject, grantee: caller.principal.subject, granteeScope: caller.principal.scope,
    capability: { version: 1, capabilityId: ref.grantId, action: operation === 'effect.dispatch' ? 'dispatch' : 'read',
      purpose, resource, exportAllowed: false }, issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z',
    delegationAllowed: false }, issuer, true);
}

export async function seedFixtureIdentity(sql: Sql, context: TenantContext) {
  const { subject, role, scope } = context.principal;
  await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active,named_by)
    VALUES ($1,$2,$3,$4,$5,$6,true,$7) ON CONFLICT DO NOTHING`,
  [context.channel, sha256(context.telegram?.userId ?? subject.principalId), subject.actorId, scopeKey(scope),
    subject.principalId, context.scopeEpoch, role === 'admin' ? 'fixture-owner' : null]);
}

export function resolveFixtureIdentity(pool: ConnectionPool, context: TenantContext, journal: DenialAuthority = fixtureJournal) {
  const { scope, subject } = context.principal;
  const broker = new PrincipalBroker(pool, journal, fixtureDeployment, (externalId: string) => Promise.resolve({
    channel: context.channel, sessionId: context.sessionId, externalId, ...(context.telegram && { telegram: context.telegram }),
  }), 'productId' in scope ? scope : undefined);
  return broker.resolve(context.telegram?.userId ?? subject.principalId, scope);
}

export async function seedDeployment(admin: ConnectionPool) {
  await provision(admin, async sql => {
    await sql.query('INSERT INTO v2.deployment (environment_id,policy_digest) VALUES ($1,$2)',
      [fixtureDeployment.environmentId, fixturePolicyDigest]);
  });
}

// Build exactly the normal history that the historical deployment had on disk.
export async function applyHistoricalMigrations(db: ConnectionPool, through: typeof migrations[number]) {
  await withConnection(db, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_owner');
    await sql.query(`CREATE TABLE IF NOT EXISTS public.v2_migration_history
      (ordinal integer PRIMARY KEY, name text NOT NULL UNIQUE, digest text NOT NULL)`);
    const history = await sql.query('SELECT name FROM public.v2_migration_history ORDER BY ordinal');
    assert.deepEqual(history.rows.map(row => row.name), migrations.slice(0, history.rows.length));
    for (const [index, name] of migrations.slice(0, migrations.indexOf(through) + 1).entries()) {
      if (index < history.rows.length) continue;
      const source = await readFile(new URL(`../../migrations/${name}`, import.meta.url), 'utf8');
      await sql.query(source);
      if (name === '0011_reasoning_recovery.sql') await migrateReasoningContent(sql);
      await sql.query('INSERT INTO public.v2_migration_history VALUES ($1,$2,$3)', [index + 1, name, sha256(source)]);
    }
  }));
}

export async function bootstrap(admin: ConnectionPool) {
  await inspect(admin, sql => sql.query(`
    CREATE ROLE v2_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_policy NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_provision NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_runtime_admin NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_recovery NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_registry_controller NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_credential_provisioner NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_registry_audit NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_registry_route_writer NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_registry_credential_writer NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_brain_receipt_definer NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_brain_issuance_definer NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_brain_inventory_definer NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_brain_inventory_verifier NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_brain_broker NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_brain_ingress NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_planner_adapter NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_planner_verifier NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_planner_supervisor NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_artifact_key_registrar NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_critique_writer NOLOGIN NOSUPERUSER NOBYPASSRLS;
    GRANT v2_brain_receipt_definer,v2_brain_issuance_definer,v2_brain_inventory_definer TO v2_owner;
    GRANT v2_policy,v2_recovery,v2_registry_controller,v2_credential_provisioner,v2_registry_audit TO v2_owner;
    CREATE ROLE g5_check_ingest LOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE v2_app_fixture LOGIN NOSUPERUSER NOBYPASSRLS IN ROLE v2_app PASSWORD 'v2-app-fixture';
    CREATE ROLE v2_runtime_admin_fixture LOGIN NOSUPERUSER NOBYPASSRLS
      IN ROLE v2_app,v2_runtime_admin
      PASSWORD 'v2-runtime_admin-fixture';
    CREATE ROLE v2_route_writer_fixture LOGIN NOSUPERUSER NOBYPASSRLS
      IN ROLE v2_registry_route_writer PASSWORD 'v2-route_writer-fixture';
    CREATE ROLE v2_credential_writer_fixture LOGIN NOSUPERUSER NOBYPASSRLS
      IN ROLE v2_registry_credential_writer PASSWORD 'v2-credential_writer-fixture';
    CREATE ROLE v2_recovery_fixture LOGIN NOSUPERUSER NOBYPASSRLS IN ROLE v2_recovery PASSWORD 'v2-recovery-fixture';
    CREATE ROLE v2_brain_inventory_verifier_fixture LOGIN NOSUPERUSER NOBYPASSRLS
      IN ROLE v2_brain_inventory_verifier PASSWORD 'v2-brain_inventory_verifier-fixture';
    CREATE ROLE v2_brain_broker_fixture LOGIN NOSUPERUSER NOBYPASSRLS
      IN ROLE v2_brain_broker PASSWORD 'v2-brain_broker-fixture';
    CREATE ROLE v2_brain_ingress_fixture LOGIN NOSUPERUSER NOBYPASSRLS
      IN ROLE v2_brain_ingress PASSWORD 'v2-brain_ingress-fixture';
    CREATE ROLE v2_key_registrar_fixture LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS
      IN ROLE v2_artifact_key_registrar PASSWORD 'v2-key_registrar-fixture';
    CREATE ROLE v2_provision_fixture LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS IN ROLE v2_provision PASSWORD 'v2-provision-fixture';
    CREATE ROLE v2_critique_attester_fixture LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS
      IN ROLE v2_app,v2_critique_writer PASSWORD 'v2-critique_attester-fixture';
    GRANT CREATE ON DATABASE test TO v2_owner;
    GRANT CREATE ON SCHEMA public TO v2_owner;
    CREATE EXTENSION vector WITH SCHEMA public;
  `));
  await migrate(admin);
  await migrate(admin);
  await seedDeployment(admin);
}

export async function provision(admin: ConnectionPool, work: (sql: Sql) => Promise<void>) {
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    await work(sql);
  }));
}

export async function storeGrant(sql: Sql, grant: Extract<Grant, { kind: 'direct' }>, grantor: TenantContext, idempotent = false) {
  const { capability, grantee, granteeScope } = grant;
  const scope = scopeKey(capability.resource.scope);
  const onConflict = idempotent ? ' ON CONFLICT DO NOTHING' : '';
  await sql.query(`INSERT INTO v2.grant_epochs VALUES ($1,$2,$3,$4,$5)${onConflict}`,
    [scope, grant.grantId, grant.revision, grant.revokeEpoch, grant.policyVersion]);
  await sql.query(`INSERT INTO v2.grants
    (scope_id,grant_id,revision,revoke_epoch,policy_version,grantor_scope,grantor_actor,grantor_principal,
      grantee_scope,grantee_actor,grantee_principal,capability_id,resource_kind,resource_id,action,purpose,export_allowed,
      delegation_allowed,issued_at,expires_at,body)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)${onConflict}`,
  [scope, grant.grantId, grant.revision, grant.revokeEpoch, grant.policyVersion, scopeKey(grantor.principal.scope),
    grant.grantor.actorId, grant.grantor.principalId, scopeKey(granteeScope), grantee.actorId, grantee.principalId,
    capability.capabilityId, capability.resource.kind, capability.resource.resourceId, capability.action, capability.purpose,
    capability.exportAllowed, grant.delegationAllowed, grant.issuedAt, grant.expiresAt, grant]);
}
