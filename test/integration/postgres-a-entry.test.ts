import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { migrate, migrationsFrom, scopeKey, scopeParts, withConnection, type Sql } from '../../src/persistence/postgres.ts';
import { goalCliReleaseCase, goalCliStartupCases, requestIdentityCliCase, runCheckpointCliCase, withGoalCliDatabase } from './goal-cli.ts';
import { pgPilotCases } from './g5-pilot.ts';
import { ingressOpenApiCases } from './ingress-ipc-fixture.ts';
import { applyHistoricalMigrations, bootstrap, provision, startPostgres, type PgContainer } from './pg-fixture.ts';
import { persistenceGoal as goal, persistencePools, startPersistenceFixture } from './postgres-persistence-fixture.ts';
import { rootlessPublishPortCase } from './rootless-publish-port.ts';
import { withPilotTopology } from './temporal-topology.ts';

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

const optedIn = process.env.V2_PG_IT === '1';
const admissionGuest = process.platform === 'linux' && process.env.HOME === '/home/admission' &&
  process.env.DOCKER_HOST === 'unix:///run/user/1000/docker.sock';
if (optedIn && admissionGuest) {
  void test('#391 RootlessKit publishes PostgreSQL outside the client port range', {
    timeout: 150_000,
  }, rootlessPublishPortCase);
}

void test('#270 Goal release protects the compiled binding and reports private diagnostics', { timeout: 40_000 }, goalCliReleaseCase);
void test('#270 Goal executable requires host binding and explicit scope', { timeout: 20_000 }, goalCliStartupCases);

void test('#244 PG17 blank runtime commission and read-only doctor', {
  skip: !optedIn, timeout: 180_000,
}, t => withPilotTopology(t, ctx => pgPilotCases(t, ctx.admin, ctx.files, ctx.temporal)));

const { g5PilotDispatchCase, slotAPublicationCases } = await import('./g5-pilot-dispatch.ts');
for (const boundary of slotAPublicationCases) {
  void test('#288 G5 publication via worker entry and Owner CLI: ' + boundary, {
    skip: !optedIn, timeout: 240_000,
  }, t => g5PilotDispatchCase(t, false, false, undefined, boundary));
}

void test('PostgreSQL + pgvector admission entry', {
  skip: optedIn ? false : 'Set V2_PG_IT=1 or run npm run test:it on the DEV Docker host',
  timeout: 15 * 60_000,
}, async t => {
  const fixture = await startPersistenceFixture(t);
  await t.test('D2b-2 ingress mTLS Unix socket and IPv4 OpenAPI', { timeout: 30_000 }, ingressOpenApiCases);
  const { databaseUri, pool } = await persistencePools(t, fixture);
  const host = pool('postgres');
  const admin = pool();
  const app = pool('test', 'app', 2);
  const runtimeAdmin = pool('test', 'runtime_admin', 2);
  await bootstrap(admin);
  await t.test('#415/A-01 dispatched pilot turns keep their slot', { timeout: 480_000 }, async t => {
    const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
    await g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'lost', undefined, false, 'A-01');
    await g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'critic-lost', undefined, false, 'A-01');
    await withGoalCliDatabase(host, databaseUri('postgres'), async db => {
      await applyHistoricalMigrations(db, '0076_builder_usage_record_link.sql');
      const history = () => withConnection(db, sql => sql.query('SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal'));
      const before = (await history()).rows;
      await migrate(db);
      const after = (await history()).rows;
      assert.deepEqual(after.slice(0, before.length), before);
      assert.deepEqual(after.slice(before.length).map(row => row.name), [...migrationsFrom('0077_g5_dml_authority.sql')]);
      await migrate(db);
      assert.deepEqual((await history()).rows, after);
    }, true);
  });
  await t.test('#415/A-04 authenticated pre-start readback controls critic retirement', { timeout: 480_000 }, async t => {
    const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
    await g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'critic-final-evidence', undefined, false, 'A-04');
    await g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'critic-prestart-retry');
  });
  await t.test('#441/A-03 transition receipt writes require the pilot provision login', async () => {
    await withGoalCliDatabase(host, databaseUri('postgres'), async db => {
      await applyHistoricalMigrations(db, '0082_g5_pilot_root_grants.sql');
      const deployment = () => withConnection(db, sql => sql.query('SELECT * FROM v2.deployment'));
      const before = (await deployment()).rows;
      await migrate(db);
      assert.deepEqual((await deployment()).rows, before);
      assert.equal(await withConnection(db, async sql => (await sql.query('SELECT 1 FROM v2.deployment_transition_receipts')).rowCount), 0);
    }, true);
    const attempt = (sql: Sql) => sql.query(`INSERT INTO v2.deployment_transition_receipts
      (environment_id,nonce,receipt_id,from_policy_digest,to_policy_digest) VALUES ($1,$2,$3,$4,$5)`,
    ['dev-fixture', 'unauthorized', 'a'.repeat(64), 'b'.repeat(64), 'c'.repeat(64)]);
    await assert.rejects(withConnection(app, attempt), { code: '42501' });
    await assert.rejects(provision(admin, async sql => { await attempt(sql); }), { code: '42501' });
    await assert.rejects(withConnection(app, sql => sql.query('SELECT v2.freeze_deployment_transition_baseline()')), { code: '42501' });
    assert.equal(await withConnection(admin, async sql => (await sql.query('SELECT 1 FROM v2.deployment_transition_receipts')).rowCount), 0);
  });
  await t.test('#350/A-01 Telegram checkpoint baseline requires the pilot provision login', async () => {
    const read = (sql: Sql) => sql.query('SELECT * FROM v2.telegram_transition_checkpoint($1,$2)',
      ['g5-macmini-pilot', 'organization|gogo-labs|agentic-v2|g5-sandbox']);
    const freeze = (sql: Sql) => sql.query('SELECT v2.freeze_telegram_transition_baseline()');
    await assert.rejects(withConnection(app, read), { code: '42501' });
    await assert.rejects(withConnection(app, freeze), { code: '42501' });
    await provision(admin, async sql => { assert.deepEqual((await read(sql)).rows, []); });
    await assert.rejects(provision(admin, async sql => { await freeze(sql); }), { code: '42501' });
  });
  await t.test('#450/A-02 pre-plan close SQL requires the pilot control login', async () => {
    const args = ['pilot/product', 'old-pilot-goal', 'a'.repeat(64)];
    const check = (sql: Sql) => sql.query('SELECT v2.check_preplan_goal_close($1,$2,$3,true) AS allowed', args);
    assert.deepEqual((await withConnection(app, check)).rows, [{ allowed: false }]);
    await assert.rejects(provision(admin, async sql => { await check(sql); }), { code: '42501' });
    await assert.rejects(withConnection(app, sql => sql.query('UPDATE v2.goal_heads SET preplan_close_digest=$1', [args[2]])),
      { code: '42501' });
    const issue = (sql: Sql) => sql.query('SELECT v2.resolve_preplan_close_grant($1,$2,$3,$4,$5,$6,true,NULL) AS grant',
      [args[0], args[1], {}, {}, args[2], 'policy']);
    assert.deepEqual((await withConnection(app, issue)).rows, [{ grant: null }]);
    await assert.rejects(provision(admin, async sql => { await issue(sql); }), { code: '42501' });
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT
      to_regprocedure('v2.resolve_preplan_close_grant(text,text,jsonb,jsonb,v2.digest,text,boolean)') IS NULL AS old_entry_removed,
      has_function_privilege('v2_app','v2.preplan_close_attestation(jsonb,v2.digest)','EXECUTE') AS app_attests,
      has_function_privilege('v2_provision','v2.preplan_close_attestation(jsonb,v2.digest)','EXECUTE') AS provision_attests,
      has_table_privilege('v2_app','v2.preplan_close_attestation_key','SELECT') AS app_reads_key,
      has_table_privilege('v2_provision','v2.preplan_close_attestation_key','SELECT') AS provision_reads_key`));
    assert.deepEqual(rows, [{ old_entry_removed: true, app_attests: false, provision_attests: true,
      app_reads_key: false, provision_reads_key: false }]);
  });
  await t.test('#454/A-01 caller grant receipts require the pilot provision login', async () => {
    const insert = (sql: Sql) => sql.query(`INSERT INTO v2.caller_grant_reissue_receipts
      (environment_id,nonce,scope_id,goal_id,transition_receipt_id,proof_digest,predecessor_control,predecessor_read,body)
      VALUES ('dev-fixture','unauthorized','organization|pilot|work|product','goal',$1,$2,'control','read','{}')`,
    ['a'.repeat(64), 'b'.repeat(64)]);
    await assert.rejects(withConnection(app, insert), { code: '42501' });
    await assert.rejects(provision(admin, async sql => { await insert(sql); }), { code: '42501' });
    await assert.rejects(withConnection(runtimeAdmin, insert), { code: '42501' });
    assert.equal(await withConnection(admin, async sql =>
      (await sql.query('SELECT 1 FROM v2.caller_grant_reissue_receipts')).rowCount), 0);
  });
  await t.test('#454/A-02 create predecessor migration preserves historical caller receipts', async () => {
    await withGoalCliDatabase(host, databaseUri('postgres'), async db => {
      await applyHistoricalMigrations(db, '0087_caller_grant_reissue.sql');
      const query = (statement: string, args: unknown[] = []) => withConnection(db, sql => sql.query(statement, args));
      const scope = scopeKey(goal.path.scope);
      const transition = 'a'.repeat(64);
      await query(`INSERT INTO v2.scopes (root_kind,root_id,workspace,product)
        VALUES ($1,$2,'',''),($1,$2,$3,''),($1,$2,$3,$4)`, scopeParts(goal.path.scope));
      await query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,'owner',1,ARRAY['planning']::v2.id[],ARRAY['command'])`,
      [scope, goal.owner.principalId, goal.owner.actorId]);
      await query('INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)',
        [scope, goal.path.goalId, goal.owner.principalId, goal.owner.actorId, goal]);
      await query(`INSERT INTO v2.deployment_transition_receipts
        (environment_id,nonce,receipt_id,from_policy_digest,to_policy_digest) VALUES ($1,'transition',$2,$3,$4)`,
      [goal.environmentId, transition, 'b'.repeat(64), 'c'.repeat(64)]);
      await query(`INSERT INTO v2.grant_epochs SELECT $1,grant_id,1,0,'policy'
        FROM unnest($2::text[]) AS grant_id`, [scope, ['old-control', 'old-read', 'control', 'read', 'create', 'next-control', 'next-read']]);
      const refs = (create?: string) => ({
        'goal.control.owner': { grantId: 'old-control', revision: 1, revokeEpoch: 0 },
        'goal.read': { grantId: 'old-read', revision: 1, revokeEpoch: 0 },
        ...(create && { 'goal.create': { grantId: create, revision: 1, revokeEpoch: 0 } }),
      });
      const legacy = { claims: { predecessors: refs() }, grants: refs(), successors: refs() };
      await query(`INSERT INTO v2.caller_grant_reissue_receipts
        (environment_id,scope_id,goal_id,transition_receipt_id,nonce,proof_digest,predecessor_control,predecessor_read,body)
        VALUES ($1,$2,$3,$4,'legacy',$5,'old-control','old-read',$6)`,
      [goal.environmentId, scope, goal.path.goalId, transition, 'd'.repeat(64), legacy]);
      const read = () => query('SELECT nonce,body,predecessor_create FROM v2.caller_grant_reissue_receipts ORDER BY nonce');
      await migrate(db);
      assert.deepEqual((await read()).rows, [{ nonce: 'legacy', body: legacy, predecessor_create: null }]);
      const insert = (nonce: string, create: string | null, bodyCreate = create, later = false) => {
        const control = later ? 'next-control' : 'control';
        const read = later ? 'next-read' : 'read';
        const bindings = { ...refs(bodyCreate ?? undefined), 'goal.control.owner': { grantId: control }, 'goal.read': { grantId: read } };
        return query(`INSERT INTO v2.caller_grant_reissue_receipts
          (environment_id,scope_id,goal_id,transition_receipt_id,nonce,proof_digest,predecessor_control,predecessor_read,predecessor_create,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [goal.environmentId, scope, goal.path.goalId, transition, nonce, canonicalDigest(nonce), control, read, create,
          { claims: { predecessors: bindings }, grants: bindings, successors: bindings }]);
      };
      await assert.rejects(insert('unmatched', 'create', null), { code: '23514' });
      await assert.rejects(insert('null-mixed', null, 'create'), { code: '23514' });
      await assert.rejects(insert('missing-epoch', 'missing'), { code: '23503' });
      await insert('current', 'create');
      await assert.rejects(insert('spent-create', 'create', 'create', true), { code: '23505' });
      const mode = 'same-deployment';
      const sameDeployment = { mode, claims: { mode, predecessors: {
        ...refs('create'), 'goal.control.owner': { grantId: 'next-control' }, 'goal.read': { grantId: 'next-read' },
      } }, grants: refs('create'), successors: refs('create') };
      const insertMode = (transitionId: string | null, body: unknown) => query(`INSERT INTO v2.caller_grant_reissue_receipts
        (environment_id,scope_id,goal_id,transition_receipt_id,nonce,proof_digest,predecessor_control,predecessor_read,predecessor_create,body)
        VALUES ($1,$2,$3,$4,'new-mode',$5,'next-control','next-read','create',$6)`,
      [goal.environmentId, scope, goal.path.goalId, transitionId, canonicalDigest('new-mode'), body]);
      await assert.rejects(insertMode(null, { ...sameDeployment, mode: undefined }), { code: '23514' });
      await assert.rejects(insertMode(null, { ...sameDeployment, claims: { ...sameDeployment.claims, transitionReceiptId: transition } }),
        { code: '23514' });
      await assert.rejects(insertMode(transition, sameDeployment), { code: '23514' });
      await migrate(db);
      assert.deepEqual((await read()).rows.map(row => [row.nonce, row.predecessor_create]), [['current', 'create'], ['legacy', null]]);
    }, true);
  });
  await t.test('#376 explicit request identity and legacy migration through Goal CLI', { timeout: 180_000 }, () =>
    withGoalCliDatabase(host, databaseUri('postgres'), async (db, uri) => {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      await requestIdentityCliCase(db, { postgresUri: uri(databaseUri('postgres', 'app')), head: genesis });
    }, true));
  await t.test('#378 verifiable pilot run checkpoints through Goal CLI', { timeout: 180_000 }, () =>
    withGoalCliDatabase(host, databaseUri('postgres'), async (db, uri) => {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      await runCheckpointCliCase(db, { postgresUri: uri(databaseUri('postgres', 'app')), head: genesis });
    }, true));
  await t.test('#381 pilot checkpoint keeps legacy turn refs through attempt migration', { timeout: 180_000 }, () =>
    withGoalCliDatabase(host, databaseUri('postgres'), async (db, uri) => {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      await runCheckpointCliCase(db, { postgresUri: uri(databaseUri('postgres', 'app')), head: genesis }, 'legacy-upgrade');
    }, true));
  await t.test('#383 pilot checkpoint reads both reasoning generations', { timeout: 180_000 }, () =>
    withGoalCliDatabase(host, databaseUri('postgres'), async (db, uri) => {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      await runCheckpointCliCase(db, { postgresUri: uri(databaseUri('postgres', 'app')), head: genesis }, 'successor-generation');
    }, true));
});
