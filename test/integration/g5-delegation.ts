// #246 B1a, design §6 rows 1–4 and review @4825409 F-01..F-10: Owner-signed delegation envelope, reservation, leaf
// issuance and the builder-usage consumer against PostgreSQL. Every negative case first runs its positive control
// through the same entry. Consumer cases go through builderUsage with the worker's real PrincipalBroker and PolicyGate.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, type KeyObject } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { setImmediate, setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import commission from '../../deploy/g5/templates/commission.json' with { type: 'json' };
import { canonicalDigest, canonicalize } from '../../src/contracts/digests.ts';
import type { ExecutionRequest } from '../../src/contracts/execution.ts';
import type { Subject } from '../../src/contracts/scope.ts';
import { builderUsage } from '../../src/execution/internal/builder-usage.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { checkDelegatedUsage, DelegationIssuer, enrollDelegationEnvelope, revokeDelegationEnvelope, type IssuerKey } from '../../src/persistence/delegation.ts';
import { g5OwnerSpkiDigest } from '../../src/persistence/g5-owner-key.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import { GoalDelegation } from '../../src/temporal/delegation.ts';
import type { GoalRef } from '../../src/temporal/workflows/protocol.ts';
import { ConnectionBroker, postgresPool, migrate, scopeKey, transaction, withConnection, type ConnectionPool, type Sql } from '../../src/persistence/postgres.ts';
import { bootstrapPilot, identityResolver, provisionPilot, readPilotSecret, recoverPilot, requireDelegationIssuerLogin, type PilotConfig } from '../../tools/g5-pilot.ts';
import { delegationEnvelope, delegationEnvelopeV2, ownerSigned, revokeDelegation } from '../contracts/delegation-fixtures.ts';
import { pilotFiles } from './g5-pilot.ts';
import { ownerGrant } from '../contracts/fixtures.ts';
import { startPostgres, storeGrant } from './pg-fixture.ts';

const minute = 60_000;
const hour = 60 * minute;
const issuerLogin = 'g5_delegation_issuer';
const goals = ['dlg-1', 'dlg-2', 'dlg-3', 'dlg-4', 'dlg-5', 'dlg-6', 'dlg-path-only'] as const;
type GoalName = typeof goals[number];
const tasks = ['build-task', 'second-task'];
const requested = { provider: 'codex', family: 'gpt', model: 'gpt-6.2-sol' } as const;
// #246 B3: every approved task names these verification checks; the publish guard needs a pass for each.
export const dodChecks = ['check-diff', 'check-tests'] as const;

type QueryResult = ReturnType<Sql['query']>;
function watchConnection(pool: ConnectionPool,
  inspect: (statement: string, pid: number, run: () => QueryResult) => QueryResult): ConnectionPool {
  return {
    ...pool,
    async connect() {
      const connection = await pool.connect();
      const { rows: [backend] } = await connection.query('SELECT pg_backend_pid() AS pid');
      assert.equal(typeof backend?.pid, 'number');
      return { ...connection, query: (statement, parameters) =>
        inspect(statement, backend!.pid as number, () => connection.query(statement, parameters)) };
    },
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

async function waitForBlock(observer: ConnectionPool, waiter: number, holder: number, signal: AbortSignal) {
  const deadline = Date.now() + 5_000;
  while (Date.now() < deadline) {
    signal.throwIfAborted();
    const { rows } = await withConnection(observer, sql => sql.query(
      'SELECT $2::int=ANY(pg_blocking_pids($1)) AS waiting', [waiter, holder]));
    if (rows[0]?.waiting === true) return;
    await setImmediate(undefined, { signal });
  }
  assert.fail('the two transactions did not contend');
}

const settle = <T>(work: Promise<T>) => work.then(value => ({ value }), (error: unknown) => ({ error }));
const keyDigest = (key: IssuerKey) => createHash('sha256').update(key.publicKey.export({ format: 'der', type: 'spki' })).digest('hex');

export async function delegationFixture(t: TestContext, upgrade = false) {
  const pg = await startPostgres();
  const pools: ConnectionPool[] = [];
  t.after(async () => {
    try { await Promise.all(pools.map(pool => pool.end())); }
    finally { await pg.stop(); }
  });
  const open = (dsn: string, size = 1) => {
    const pool = postgresPool(dsn, size);
    pools.push(pool);
    return pool;
  };
  const adminUri = pg.getConnectionUri();
  const admin = open(adminUri);
  // pg_blocking_pids is read on its own connection: a contender may hold admin's only connection while it waits.
  const observer = open(adminUri);
  const files = await pilotFiles(t, adminUri);
  const config = { ...files.config, temporal: commission.temporal };
  const databases = Object.entries(config.database).filter(([name]) => name !== 'bootstrap');
  const urls = Object.fromEntries(await Promise.all(databases.map(async ([name, file]) =>
    [name, new URL(await readFile(file!, 'utf8'))] as const)));
  const issuerUrl = new URL(adminUri);
  issuerUrl.username = issuerLogin;
  issuerUrl.password = randomBytes(24).toString('hex');
  const attestorUrl = new URL(issuerUrl);
  attestorUrl.username = 'g5_delegation_attestor';
  attestorUrl.password = randomBytes(24).toString('hex');
  const passwords = Object.fromEntries(Object.values(urls).map(url => [url.username, decodeURIComponent(url.password)]));
  const optedIn = { ...passwords, [issuerLogin]: issuerUrl.password, [attestorUrl.username]: attestorUrl.password };
  const migrator = open(urls.migrator!.href);
  if (upgrade) {
    // The cluster logins belong to a different commissioned database.
    const other = new URL(adminUri);
    other.pathname = '/postgres';
    await bootstrapPilot(open(other.href), optedIn);
    await bootstrapPilot(admin, passwords);
    await migrate(migrator);
    const noDelegationGrants = async () => {
      const { rows } = await withConnection(admin, sql => sql.query(`SELECT
        has_schema_privilege('g5_delegation_attestor','v2','USAGE') OR
        has_schema_privilege('g5_delegation_issuer','v2','USAGE') OR
        has_function_privilege('g5_delegation_attestor','v2.reserve_delegation(jsonb,jsonb)','EXECUTE') OR
        has_function_privilege('g5_delegation_attestor','v2.issue_delegated_leaves(jsonb,text,jsonb,jsonb)','EXECUTE') OR
        has_function_privilege('g5_delegation_issuer','v2.delegation_issue_context(jsonb)','EXECUTE') OR
        has_function_privilege('g5_delegation_issuer','v2.delegation_environment()','EXECUTE') AS granted`));
      assert.deepEqual(rows, [{ granted: false }]);
    };
    await noDelegationGrants();
    // The restore custodian admits the logins independently of delegation EXECUTE.
    await withConnection(admin, sql => sql.query(`DO $$ BEGIN EXECUTE format(
      'GRANT CONNECT ON DATABASE %I TO g5_delegation_attestor,g5_delegation_issuer', current_database()); END $$`));
    await bootstrapPilot(admin, passwords);
    await noDelegationGrants();
    await bootstrapPilot(admin, optedIn);
  } else {
    await bootstrapPilot(admin, optedIn);
    await migrate(migrator, undefined, undefined, { delegationOptIn: true });
  }
  const provision = open(urls.provision!.href);
  await provisionPilot(provision, config, files.ownerKey.publicKey, files.workerIssuer);
  const recovery = open(urls.recovery!.href);
  await recoverPilot(config, admin, recovery, open(urls.verifier!.href), files.testPinPath);
  const control = open(urls.control!.href);
  const app = open(urls.app!.href, 2);
  const reader = open(issuerUrl.href);
  const issuerPools = [open(attestorUrl.href), open(attestorUrl.href)];
  // F-11: the same login check commission runs for an opted-in issuer DSN.
  await requireDelegationIssuerLogin(reader);
  await assert.rejects(requireDelegationIssuerLogin(app), /delegation_issuer_login/u);
  await requireDelegationIssuerLogin(issuerPools[0]!, true);
  // The real consumer: builderUsage through the worker's PrincipalBroker metering transaction and PolicyGate.
  const journal = new FileDenialJournal(config.custody.directory, config.custody.witness, await readPilotSecret(config.custody.keyFile));
  const worker = await identityResolver(config, app, journal, open(urls.doctor!.href))('worker');
  const owner = await identityResolver(config, app, journal, control)('owner');
  const gate = new PolicyGate(worker.broker);
  const meter: DelegationEnv['meter'] = (grant, request, path) =>
    builderUsage(worker.broker, gate, worker.context, request, requested, { path, billingAccountId: 'pilot',
      costCenterId: 'pilot-builder', grant: { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch } });
  const settlementCheck: DelegationEnv['settlementCheck'] = (grantId, request) => worker.broker.transactions.run(worker.context,
    { purpose: 'metering', action: 'read' }, sql => checkDelegatedUsage(sql, grantId, request, 'settlement'));
  const workerTx: DelegationEnv['workerTx'] = (order, work) => worker.broker.transactions.run(worker.context,
    { purpose: 'execution', action: 'read', ...(order && { order }) }, work);
  // #246 B3: the isolated ingest login, bound to the worker's execution context the way record-verification binds it.
  const ingest = new ConnectionBroker(open(urls.verification!.href), journal, false, config);
  const verificationTx: DelegationEnv['verificationTx'] = work => ingest.run(worker.context,
    { purpose: 'execution', action: 'read' }, work);
  return delegationFixtureOn({ workerTx, verificationTx, ownerContext: owner.context, admin, observer, adminUri, open, app, control, provision, issuerPools, reader, config,
    ownerKey: files.ownerKey, meter, settlementCheck });
}

/** Grant and request shapes the consumer hooks take; the PostgreSQL fixture binds them to the worker's real broker. */
type LeafRef = { grantId: string; revision: number; revokeEpoch: number };
export interface DelegationEnv {
  ownerContext: Awaited<ReturnType<ReturnType<typeof identityResolver>>>['context'];
  workerTx: <T>(order: { lineage: string; sequence: number; token: string } | null, work: (sql: Sql) => Promise<T>) => Promise<T>;
  verificationTx?: <T>(work: (sql: Sql) => Promise<T>) => Promise<T>;
  admin: ConnectionPool; observer: ConnectionPool; adminUri: string; open: (dsn: string, size?: number) => ConnectionPool;
  app: ConnectionPool; control: ConnectionPool; provision: ConnectionPool; issuerPools: ConnectionPool[]; reader: ConnectionPool;
  config: Pick<PilotConfig, 'scope' | 'environmentId' | 'policyDigest' | 'rolePolicy'> & {
    identities: { owner: { subject: Subject }; worker: { subject: Subject } } };
  ownerKey: { publicKey: KeyObject; privateKey: KeyObject };
  meter: (grant: LeafRef, request: ExecutionRequest, path: { scope: PilotConfig['scope']; goalId: string }) => { reserve(): Promise<unknown> };
  settlementCheck: (grantId: string, request: ExecutionRequest) => Promise<unknown>;
}

/** Seeds Goals in the order production writes them, then returns the case helpers over the given logins. */
export async function delegationFixtureOn(env: DelegationEnv) {
  const { admin, observer, adminUri, open, app, control, provision, issuerPools, reader, config, settlementCheck } = env;
  const files = { ownerKey: env.ownerKey };
  const { scope, environmentId, policyDigest } = config;
  const key = scopeKey(scope);
  const owner = config.identities.owner.subject;
  const builder = config.identities.worker.subject;
  const issuer = { actorId: 'g5-delegation-issuer', principalId: 'g5-delegation-issuer' };
  // #246 B3: the independent QA verifier, a service member apart from the builder, issuer and Owner.
  const verifier = { actorId: 'g5-qa-verifier', principalId: 'g5-qa-verifier' };
  const query = (statement: string, values: unknown[] = []) => withConnection(admin, sql => sql.query(statement, values));
  const runs = {} as Record<GoalName, { goal: { scope: typeof scope; goalId: string }; planId: string; planDigest: string;
    approvalId: string; logicalRunId: string; windowId: string }>;
  // One Goal event: the inbox command and its outbox row at the Goal's next sequence (commands.ts appendEvent order).
  const appendEvent = async (tx: Sql, goalId: string, commandId: string, kind: string) => {
    const { rows: [last] } = await tx.query('SELECT COALESCE(max(sequence),0)::int AS n FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)',
      [key, goalId]);
    const sequence = Number(last?.n) + 1;
    const event = { path: { scope, goalId }, kind, eventId: commandId, commandId, sequence };
    await tx.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
      [key, goalId, commandId, owner.actorId, owner.principalId, canonicalDigest(event), event]);
    await tx.query('INSERT INTO v2.outbox(scope_id,goal_id,sequence,command_id,event_id,body) VALUES ($1,$2,$3,$4,$4,$5)',
      [key, goalId, sequence, commandId, event]);
    return sequence;
  };
  const decide = async (tx: Sql, goalId: string, plan: { scope: typeof scope; goalId: string; planId: string }, planDigest: string,
    approvalId: string, decision: 'approve' | 'reject') => {
    // decision_sequence is the approval event's outbox sequence (FK to v2.outbox).
    const sequence = await appendEvent(tx, goalId, approvalId, 'approval');
    const approval = { approvalId, path: plan, taskId: null, decision, planDigest, commandId: approvalId, owner, scopeEpoch: 1,
      authorization: { grantId: 'approve-' + goalId, revision: ownerGrant.revision, revokeEpoch: ownerGrant.revokeEpoch } };
    await tx.query(`INSERT INTO v2.approvals (scope_id,goal_id,plan_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
      VALUES ($1,$2,$3,$4,$4,$4,$5,$6,$7)`, [key, goalId, plan.planId, approvalId, planDigest, sequence, approval]);
    await tx.query('UPDATE v2.goal_heads SET sequence=$3 WHERE (scope_id,goal_id)=($1,$2)', [key, goalId, sequence]);
  };
  const orders = new Map<string, { lineage: string; sequence: number; token: string }>();
  await withConnection(admin, sql => transaction(sql, async tx => {
    await tx.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$3,'service',1,ARRAY['access-control']::v2.id[],ARRAY['command'])`,
    [key, issuer.principalId, issuer.actorId]);
    await tx.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$3,'service',1,ARRAY['verify']::v2.id[],ARRAY['read'])`,
    [key, verifier.principalId, verifier.actorId]);
    await tx.query(`UPDATE v2.memberships SET purposes=ARRAY(SELECT DISTINCT unnest(purposes || ARRAY['metering','execution']::v2.id[])),
      privileges=ARRAY(SELECT DISTINCT unnest(privileges || ARRAY['finance','command','dispatch'])) WHERE (scope_id,principal_id)=($1,$2)`,
    [key, builder.principalId]);
    await tx.query('INSERT INTO v2.budget_accounts VALUES ($1,$2,$3) ON CONFLICT DO NOTHING', ['pilot', 100, 50_000_000]);
    for (const [index, goalId] of goals.entries()) {
      const goal = { scope, goalId };
      const plan = { ...goal, planId: 'plan-' + goalId };
      await storeGrant(tx, { ...ownerGrant, kind: 'direct', grantId: 'approve-' + goalId, grantor: owner, grantee: owner,
        granteeScope: scope, policyVersion: config.rolePolicy.policyId, expiresAt: new Date(Date.now() + 24 * hour).toISOString(),
        issuedAt: new Date(Date.now() - hour).toISOString(),
        capability: { ...ownerGrant.capability, resource: { ...plan, kind: 'approval', resourceId: plan.planId, taskId: null } } },
      env.ownerContext);
      // The path-only plan is what the 4825409 fixture used: a task with no repository or base.
      const planBody = goalId === 'dlg-path-only'
        ? { path: plan, revision: 1, scopeEpoch: 1, approvalCapabilityId: ownerGrant.capability.capabilityId, tasks: tasks.map(taskId => ({ path: { ...plan, taskId } })) }
        : { path: plan, revision: 1, scopeEpoch: 1, approvalCapabilityId: ownerGrant.capability.capabilityId,
          tasks: tasks.map(taskId => ({ path: { ...plan, taskId }, repositoryId: 'repo-1', baseRevision: 'a'.repeat(40),
            dod: dodChecks.map(verificationCheckId => ({ dodId: 'dod-' + verificationCheckId, verificationCheckId })) })),
          planning: { repositories: [{ repositoryId: 'repo-1', installationId: '187497840' }] } };
      const bytes = 'planning' in planBody ? canonicalize(1, planBody) : null;
      const planDigest = canonicalDigest(planBody);
      const approvalId = 'approval-' + goalId;
      const workflow = workflowKey(environmentId, goal);
      // create_goal (commands.ts insertGoal, then the command event, then saveInitialRequest): Goal and head, the
      // create event, and the request binding that budget_window_bindings references.
      await tx.query('INSERT INTO v2.goals VALUES ($1,$2,$3,$4,$5)', [key, goalId, owner.principalId, owner.actorId, { path: goal, owner, environmentId }]);
      await tx.query('INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch,workflow_key) VALUES ($1,$2,1,$3)', [key, goalId, workflow]);
      const create = 'create-' + goalId;
      await appendEvent(tx, goalId, create, 'goal_created');
      await tx.query(`INSERT INTO v2.request_bindings (environment_id,scope_id,request_namespace,request_id,goal_id,create_command_id)
        VALUES ($1,$2,$3,$4,$5,$6)`, [environmentId, key, 'g5-pilot', 'pilot-' + goalId, goalId, create]);
      await tx.query(`INSERT INTO v2.request_revisions
        (environment_id,scope_id,request_namespace,request_id,request_revision,input_digest,command_id) VALUES ($1,$2,$3,$4,1,$5,$6)`,
        [environmentId, key, 'g5-pilot', 'pilot-' + goalId, createHash('sha256').update(goalId).digest('hex'), create]);
      // publish_plan, then the Owner's plan approval.
      await tx.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
        VALUES ($1,$2,$3,1,$4,$5,$6)`, [key, goalId, plan.planId, planDigest, planBody, bytes]);
      for (const taskId of tasks) await tx.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', [key, goalId, plan.planId, taskId]);
      const published = await appendEvent(tx, goalId, 'publish-' + goalId, 'plan_published');
      await tx.query('UPDATE v2.goal_heads SET plan_id=$3, sequence=$4 WHERE (scope_id,goal_id)=($1,$2)', [key, goalId, plan.planId, published]);
      await decide(tx, goalId, plan, planDigest, approvalId, 'approve');
      const order = { lineage: randomUUID(), sequence: published + 1, token: canonicalDigest({ workflow, approvalId }) };
      orders.set(goalId, order);
      await tx.query(`UPDATE v2.goal_heads SET workflow_lineage=$3,workflow_sequence=$4,workflow_token=$5,
        workflow_phase='awaiting_approval',workflow_approval_requested=true WHERE (scope_id,goal_id)=($1,$2)`,
      [key, goalId, order.lineage, order.sequence, order.token]);
      const windowId = 'w-' + goalId;
      const start = Date.now() - (index + 3) * 24 * hour;
      await tx.query(`INSERT INTO v2.reasoning_windows (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
        VALUES ($1,$2,$3,$4,20,5000000,'g3')`, [key, windowId, new Date(start).toISOString(), new Date(start + hour).toISOString()]);
      const logicalRunId = 'goal-' + workflow;
      await tx.query(`INSERT INTO v2.budget_window_bindings (scope_id,window_id,lane,goal_id,logical_run_id,generation,
        predecessor_window_id,authorized_cap_ref,account_id,max_calls,cap_micros,cost_center_id)
        VALUES ($1,$2,'g3',$3,$4,0,NULL,$5,'pilot',20,5000000,'pilot-builder')`,
      [key, windowId, goalId, logicalRunId, createHash('sha256').update(windowId).digest('hex')]);
      runs[goalId] = { goal, planId: plan.planId, planDigest, approvalId, logicalRunId, windowId };
    }
  }));
  const admit = (goalId: GoalName) => env.workerTx(orders.get(goalId)!, async sql => {
    assert.equal((await sql.query(`UPDATE v2.goal_heads SET admission_open=true,workflow_phase='executing'
      WHERE (scope_id,goal_id)=($1,$2)`, [key, goalId])).rowCount, 1);
  });
  for (const goalId of goals) await admit(goalId);
  const bookG3 = async (goalId: GoalName, invocationId: string, micros: number, windowId = runs[goalId].windowId) => {
    const body = { scope, invocationId, billingAccountId: 'pilot', costCenterId: 'pilot-builder', route: 'api' };
    await query('INSERT INTO v2.usage_reservations(scope_id,invocation_id,goal_id,account_id,body) VALUES ($1,$2,$3,$4,$5)',
      [key, invocationId, goalId, 'pilot', body]);
    return env.workerTx(null, async sql => (await sql.query('SELECT v2.reserve_g3($1,$2,$3) AS ok',
      [windowId, invocationId, micros])).rows[0]?.ok);
  };
  // Only one g3 window may cover a moment in a scope: park the others in the past, then open this one.
  const activate = async (goalId: GoalName, endsInMs = 3 * hour) => {
    for (const [index, other] of goals.entries()) {
      const start = Date.now() - (index + 3) * 24 * hour;
      await query('UPDATE v2.reasoning_windows SET starts_at=$3, ends_at=$4 WHERE (scope_id,window_id)=($1,$2)',
        [key, runs[other].windowId, new Date(start).toISOString(), new Date(start + hour).toISOString()]);
    }
    await query('UPDATE v2.reasoning_windows SET starts_at=$3, ends_at=$4 WHERE (scope_id,window_id)=($1,$2)',
      [key, runs[goalId].windowId, new Date(Date.now() - minute).toISOString(), new Date(Date.now() + endsInMs).toISOString()]);
  };
  const ownerKeyDigest = g5OwnerSpkiDigest(files.ownerKey.publicKey);
  const issuerKeys = [generateKeyPairSync('ed25519'), generateKeyPairSync('ed25519')] as const;
  const verifierKeys = [generateKeyPairSync('ed25519'), generateKeyPairSync('ed25519')] as const;
  let envelopeId = 'pilot-delegation';
  const startEnvelope = (name: string) => { envelopeId = name; head = undefined; };
  let head: { revision: number; digest: string } | undefined;
  const envelope = (issuerKey: IssuerKey = issuerKeys[0], limits: Record<string, unknown> = {}) => {
    const claims = delegationEnvelope({ environmentId, policyDigest, rolePolicyId: config.rolePolicy.policyId, ownerKeyDigest,
      scope, issuer, builder, now: Date.now(), issuerKeyDigest: keyDigest(issuerKey) },
    head ? { revision: head.revision + 1, previousDigest: head.digest } : {});
    return { ...claims, envelopeId, limits: { ...claims.limits, totalCap: 200_000_000, ...limits } };
  };
  // #246 B3: the v2 envelope pins the verifier's own qa-verify key next to the builder and issuer.
  const envelopeV2 = (issuerKey: IssuerKey = issuerKeys[0], verifierKey: IssuerKey = verifierKeys[0],
    roles: { verifier?: typeof verifier } = {}) => {
    const claims = delegationEnvelopeV2({ environmentId, policyDigest, rolePolicyId: config.rolePolicy.policyId, ownerKeyDigest,
      scope, issuer, builder, verifier: roles.verifier ?? verifier, now: Date.now(), issuerKeyDigest: keyDigest(issuerKey),
      verifierKeyDigest: keyDigest(verifierKey) }, head ? { revision: head.revision + 1, previousDigest: head.digest } : {});
    return { ...claims, envelopeId, limits: { ...claims.limits, totalCap: 200_000_000 } };
  };
  const signed = <T>(claims: T) => ownerSigned(claims, files.ownerKey.privateKey);
  const enroll = async (claims: unknown, rolePolicy = config.rolePolicy) => {
    const receipt = await enrollDelegationEnvelope(provision, signed(claims), rolePolicy);
    head = { revision: receipt.revision, digest: receipt.digest };
    return receipt;
  };
  const revoke = (expectedEpoch: number, pool = control) => revokeDelegationEnvelope(pool,
    signed(revokeDelegation({ environmentId, activeDigest: head!.digest, expectedEpoch, now: Date.now() }, { envelopeId })));
  const reserveRequest = (goalId: GoalName, generation = 0) =>
    ({ environmentId, envelopeId, logicalRunId: runs[goalId].logicalRunId, windowPurpose: 'run' as const,
      generation, goal: runs[goalId].goal });
  const issueRequest = (goalId: GoalName, taskId: string, claimRequestId: string, leaseEpoch: number, generation = 0) => {
    const reference = { environmentId, envelopeId, logicalRunId: runs[goalId].logicalRunId,
      windowPurpose: 'run' as const, generation, goal: runs[goalId].goal };
    return { ...reference, taskId, claimRequestId, leaseEpoch };
  };
  const claim = (goalId: GoalName, taskId: string, requestId: string, expiresInMs = 30 * minute) => query(
    `INSERT INTO v2.scheduler_claims (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,request_id,expires_at)
     VALUES ($1,$2,$3,$4,$5,1,$6,$7,clock_timestamp() + $8 * interval '1 millisecond')`,
    [key, goalId, runs[goalId].planId, taskId, runs[goalId].planDigest, runs[goalId].approvalId, requestId, expiresInMs]);
  // The lease, execution and claim columns the launch path writes, so the consumer sees a real leased claim.
  const lease = async (goalId: GoalName, taskId: string, requestId: string, leaseId: string, epoch: number) => {
    const runId = 'exec-' + leaseId;
    const path = { scope, goalId, planId: runs[goalId].planId, taskId, executionRunId: runId };
    const expiresAt = new Date(Date.now() + 40 * minute).toISOString();
    await withConnection(admin, sql => transaction(sql, async tx => {
      await tx.query('INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body) VALUES ($1,$2,$3,$4,$5,$6)',
        [key, goalId, path.planId, taskId, runId, { path }]);
      await tx.query(`INSERT INTO v2.leases (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,scope_epoch,state,expires_at,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,1,'held',$9,$10)`, [key, goalId, path.planId, taskId, runId, 'wt-' + leaseId, leaseId, epoch, expiresAt,
        { path, leaseId, worktreeId: 'wt-' + leaseId, state: 'held', expiresAt, epoch, scopeEpoch: 1 }]);
      await tx.query(`UPDATE v2.scheduler_claims SET disposition='leased', run_id=$2, attempt_id=$3, session_id='session-1', lease_id=$4,
        lease_epoch=$5, worktree_id=$6, request_digest=$7 WHERE scope_id=$8 AND request_id=$1`,
      [requestId, runId, 'att-' + leaseId, leaseId, epoch, 'wt-' + leaseId, 'b'.repeat(64), key]);
    }));
  };
  // workspace-leases.ts:83 releases a lease with this statement; no scheduler_claims trigger runs.
  const setLease = (leaseId: string, state: 'held' | 'released') => query(
    `UPDATE v2.leases SET state=$3, body=jsonb_set(body,'{state}',to_jsonb($3::text)) WHERE scope_id=$1 AND lease_id=$2`, [key, leaseId, state]);
  // #246 B3: what PostgreSQL holds after a verified stop and the publisher's prepare (workspace-leases.ts recordStop,
  // reconcile_scheduler_claim, publisher.ts prepare): the lease released by the started attempt, the claim's
  // verified-stop digest, and the attempt's g5_publish delivery at the prepared SHA under the same lease epoch.
  const verifiedStop = (goalId: GoalName, taskId: string, requestId: string, leaseId: string) => withConnection(admin, sql =>
    transaction(sql, async tx => {
      await tx.query(`UPDATE v2.leases SET launch_intent=$3, launch_started=true WHERE scope_id=$1 AND lease_id=$2`,
        [key, leaseId, 'att-' + leaseId]);
      await tx.query(`UPDATE v2.leases SET state='released', body=jsonb_set(body,'{state}','"released"') WHERE scope_id=$1 AND lease_id=$2`,
        [key, leaseId]);
      await tx.query(`UPDATE v2.scheduler_claims SET verified_stop_digest=$4
        WHERE (scope_id,goal_id,task_id,request_id)=($1,$2,$3,$5)`, [key, goalId, taskId, 'c'.repeat(64), requestId]);
    }));
  const prepare = (goalId: GoalName, taskId: string, leaseId: string, epoch: number, sha: string, actionId = 'act-' + sha.slice(0, 8)) => {
    const runId = 'exec-' + leaseId;
    const path = { scope, goalId, planId: runs[goalId].planId, taskId, executionRunId: runId };
    const body = { version: 1, kind: 'g5_publish', intent: 'd'.repeat(64), sha };
    return withConnection(admin, sql => transaction(sql, async tx => {
      await tx.query('INSERT INTO v2.action_intents (scope_id,goal_id,plan_id,task_id,run_id,action_id,body) VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [key, goalId, path.planId, taskId, runId, actionId, { ...body, path, logicalActionId: actionId, state: 'recorded' }]);
      await tx.query(`INSERT INTO v2.delivery_attempts
        (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,body,lease_id,lease_epoch,g5_publish_fenced)
        VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10,false)`, [key, goalId, path.planId, taskId, runId, actionId, 'att-' + leaseId, body, leaseId, epoch]);
    }));
  };
  const expire = (goalId: GoalName) => query(
    "UPDATE v2.delegation_reservations SET window_ends_at = clock_timestamp() - interval '1 minute' WHERE goal_id=$1", [goalId]);
  const execution = (goalId: GoalName, taskId: string, claimRequestId: string, leaseId: string, leaseEpoch: number, invocationId: string,
    overrides: Record<string, unknown> = {}) => ({
    version: 2, path: { scope, goalId, planId: runs[goalId].planId, taskId, executionRunId: 'exec-' + leaseId },
    planDigest: runs[goalId].planDigest, scopeEpoch: 1, approvalId: runs[goalId].approvalId, claimRequestId, invocationId,
    attemptId: 'att-' + leaseId, reservationId: 'res-' + invocationId, provider: 'codex', role: 'builder', sessionId: 'session-1',
    repositoryId: 'repo-1', worktreeId: 'wt-' + leaseId, leaseId, leaseEpoch, operation: 'run', ...overrides,
  }) as unknown as ExecutionRequest;
  const meter = (grant: LeafRef, request: ExecutionRequest, goalId: GoalName) => env.meter(grant, request, runs[goalId].goal);
  // A later Owner decision on the same plan, written the way the approval above was.
  const reject = (goalId: GoalName, approvalId: string) => withConnection(admin, sql => transaction(sql, tx =>
    decide(tx, goalId, { ...runs[goalId].goal, planId: runs[goalId].planId }, runs[goalId].planDigest, approvalId, 'reject')));
  // The approval's Run requirement, then the Owner Run review and its `run` response, each on its own Goal event.
  const requireRun = (goalId: GoalName) => query('INSERT INTO v2.owner_run_requirements VALUES ($1,$2,$3)',
    [key, goalId, runs[goalId].approvalId]);
  const confirmRun = (goalId: GoalName) => withConnection(admin, sql => transaction(sql, async tx => {
    const reviewId = randomUUID();
    const opened = await appendEvent(tx, goalId, 'review-' + reviewId, 'owner_review_opened');
    await tx.query('INSERT INTO v2.owner_reviews (scope_id,goal_id,review_id,sequence,body) VALUES ($1,$2,$3,$4,$5)',
      [key, goalId, reviewId, opened, { approvalId: runs[goalId].approvalId }]);
    const answered = await appendEvent(tx, goalId, 'respond-' + reviewId, 'owner_review_responded');
    await tx.query('INSERT INTO v2.owner_review_responses (scope_id,goal_id,review_id,sequence,body) VALUES ($1,$2,$3,$4,$5)',
      [key, goalId, reviewId, answered, { approvalId: runs[goalId].approvalId, kind: 'run' }]);
  }));
  const outcome = (work: Promise<unknown>) => work.then(() => 'ok', (error: Error) => error.message);
  const epochOf = async (grantId: string) => Number((await query(
    'SELECT revoke_epoch FROM v2.grant_epochs WHERE scope_id=$1 AND grant_id=$2', [key, grantId])).rows[0]?.revoke_epoch);
  let verdict: 'eligible' | 'confirm_run' | 'blocked' | 'queued' = 'eligible';
  const target = { repositoryId: 1476144936, repositoryFullName: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox',
    installationId: 187497840, alias: 'repo-1', baseRef: 'refs/heads/main', baseRevision: 'a'.repeat(40) };
  const setVerdict = (value: typeof verdict) => { verdict = value; };
  return { workerTx: env.workerTx, verificationTx: env.verificationTx, verifier, verifierKeys, envelopeV2, ownerKeyDigest,
    ownerKey: files.ownerKey, provision, target, startEnvelope, admit, bookG3, setVerdict, reader, admin, observer, adminUri, app, control, issuerPools, issuerKeys, key, config, runs, envelope, enroll, revoke,
    reserveRequest, issueRequest, claim, lease, setLease, verifiedStop, prepare, expire, activate, execution, meter, settlementCheck, reject, requireRun, confirmRun,
    outcome, epochOf, query, open,
    issuer: (index = 0, pool = issuerPools[0]!) => new DelegationIssuer(reader, issuerKeys[index]!, pool, goal => {
      const run = runs[goal.goalId as GoalName];
      return Promise.resolve({ approvalId: run.approvalId, planDigest: run.planDigest, executionVerdict: verdict,
        target });
    }) };
}

export type Fixture = Awaited<ReturnType<typeof delegationFixtureOn>>;
/** The cases run on the PostgreSQL fixture; a caller may pass another one built with delegationFixtureOn. */
type FixtureFactory = (t: TestContext) => Promise<Fixture>;
type Issued = Awaited<ReturnType<DelegationIssuer['issue']>>;
const leaf = (result: Issued, kind: 'builder-usage') => {
  assert.ok(result.status === 'issued' || result.status === 'historical', JSON.stringify(result));
  const found = result.receipt.leaves.find(entry => entry.kind === kind);
  assert.ok(found);
  return found.grant;
};

/** Reserves, claims, leases (epoch 1) and issues the build-task leaves of one Goal. */
export async function issuedLeaf(f: Fixture, goalId: GoalName, claimId: string, leaseId: string, issuerIndex = 0) {
  await f.activate(goalId);
  await f.issuer(issuerIndex).reserve(f.reserveRequest(goalId));
  await f.claim(goalId, 'build-task', claimId);
  await f.lease(goalId, 'build-task', claimId, leaseId, 1);
  const issued = await f.issuer(issuerIndex).issue(f.issueRequest(goalId, 'build-task', claimId, 1));
  assert.equal(issued.status, 'issued');
  return { issued, usage: leaf(issued, 'builder-usage') };
}

export async function delegationEnrollScope(t: TestContext, fixture: FixtureFactory = child => delegationFixture(child, true)) {
  const f = await fixture(t);
  // The envelope's rolePolicyId must name the active role policy.
  await assert.rejects(f.enroll(f.envelope(), { ...f.config.rolePolicy, policyId: 'other-role-policy' }), /delegation_role_policy/u);
  const first = f.envelope();
  const enrolled = await f.enroll(first);
  assert.equal(enrolled.digest, canonicalDigest(first));

  await f.activate('dlg-1');
  for (const other of [{ repositoryId: 123 }, { repositoryFullName: 'other/sandbox' }, { baseRef: 'refs/heads/other' }]) {
    const saved = { ...f.target };
    Object.assign(f.target, other);
    await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-1')), /delegation_target_unbound/u);
    Object.assign(f.target, saved);
  }
  const pinned = f.issuerKeys[0].publicKey;
  const badKey = { privateKey: f.issuerKeys[1].privateKey, publicKey: pinned };
  const invalid = new DelegationIssuer(f.reader, badKey, f.issuerPools[0]!, () => Promise.resolve({
    approvalId: f.runs['dlg-1'].approvalId, planDigest: f.runs['dlg-1'].planDigest, executionVerdict: 'eligible', target: f.target }));
  await assert.rejects(invalid.reserve(f.reserveRequest('dlg-1')), /delegation_issuer_key/u);
  assert.equal((await f.query("SELECT count(*)::int AS n FROM v2.delegation_reservations WHERE goal_id='dlg-1'")).rows[0]?.n, 0);
  // Positive control: the claim request ID differs from the logical Run ID; issue after the lease; meter through builderUsage.
  const { issued, usage } = await issuedLeaf(f, 'dlg-1', 'claim-1', 'lease-1');
  assert.equal(issued.receipt.binding.claim.requestId, 'claim-1');
  assert.equal(issued.receipt.binding.logicalRunId, f.runs['dlg-1'].logicalRunId);
  assert.deepEqual([usage.delegationAllowed, usage.capability.exportAllowed], [false, false]);
  assert.deepEqual(issued.receipt.leaves.map(item => item.kind), ['builder-usage']);
  const metered = f.meter(usage, f.execution('dlg-1', 'build-task', 'claim-1', 'lease-1', 1, 'inv-1'), 'dlg-1');
  assert.equal(await f.outcome(metered.reserve()), 'ok', 'the bound request meters');
  assert.deepEqual(await f.issuer().issue(f.issueRequest('dlg-1', 'build-task', 'claim-1', 1)), issued, 'replay reads the receipt');

  await f.query("UPDATE v2.goal_heads SET workflow_fenced=true,admission_open=false WHERE goal_id='dlg-1'");
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-1', 1)), /delegation_run_unbound/u);
  assert.equal((await f.issuer().issue(f.issueRequest('dlg-1', 'build-task', 'claim-1', 1))).status, 'historical');
  await f.claim('dlg-1', 'second-task', 'fenced-claim');
  await assert.rejects(f.issuer().issue(f.issueRequest('dlg-1', 'second-task', 'fenced-claim', 0)), /delegation_approval_stale/u);
  const denied = f.execution('dlg-1', 'build-task', 'claim-1', 'lease-1', 1, 'after-fence');
  assert.match(await f.outcome(f.meter(usage, denied, 'dlg-1').reserve()), /delegation_approval_stale/u);
  assert.equal(await f.outcome(f.settlementCheck(usage.grantId, { ...denied, invocationId: 'inv-1' })), 'ok');
  await f.query("UPDATE v2.goal_heads SET workflow_fenced=false WHERE goal_id='dlg-1'");
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-1', 1)), /delegation_run_unbound/u);
  await f.admit('dlg-1');

  // F-03: the claim is resolved by task; request ID and lease epoch are checked apart; the Run must be the Goal workflow.
  await assert.rejects(f.issuer().issue(f.issueRequest('dlg-1', 'build-task', 'other-request', 1)), /delegation_claim_mismatch/u);
  await assert.rejects(f.issuer().issue(f.issueRequest('dlg-1', 'build-task', 'claim-1', 2)), /delegation_claim_stale/u);
  await f.query("UPDATE v2.budget_window_bindings SET logical_run_id='pilot-dlg-1' WHERE goal_id='dlg-1'");
  await assert.rejects(f.issuer().reserve({ ...f.reserveRequest('dlg-1'), logicalRunId: 'pilot-dlg-1' }), /delegation_run_unbound/u);
  await f.query('UPDATE v2.budget_window_bindings SET logical_run_id=$1 WHERE goal_id=$2', [f.runs['dlg-1'].logicalRunId, 'dlg-1']);

  // F-07: the consumer refuses the leaf for another claim, lease, repository, approval or scope epoch.
  const others: Record<string, unknown>[] = [{ claimRequestId: 'other-claim' }, { leaseEpoch: 2 }, { leaseId: 'lease-other' },
    { repositoryId: 'repo-2' }, { approvalId: 'approval-dlg-2' }, { scopeEpoch: 2 }];
  for (const [index, overrides] of others.entries()) {
    const request = f.execution('dlg-1', 'build-task', 'claim-1', 'lease-1', 1, 'inv-other-' + index, overrides);
    assert.match(await f.outcome(f.meter(usage, request, 'dlg-1').reserve()), /delegation_leaf_other_claim/u, JSON.stringify(overrides));
  }
  // A released lease ends reservation authority; the replay is readback only.
  await f.setLease('lease-1', 'released');
  assert.match(await f.outcome(f.meter(usage, f.execution('dlg-1', 'build-task', 'claim-1', 'lease-1', 1, 'inv-2'), 'dlg-1').reserve()),
    /delegation_lease_inactive/u);
  assert.equal((await f.issuer().issue(f.issueRequest('dlg-1', 'build-task', 'claim-1', 1))).status, 'historical');

  // Stale approval: after a positive control on the held lease, a later reject makes the replay historical and the consumer refuse.
  await f.setLease('lease-1', 'held');
  assert.equal(await f.outcome(f.meter(usage, f.execution('dlg-1', 'build-task', 'claim-1', 'lease-1', 1, 'inv-3'), 'dlg-1').reserve()), 'ok');
  await f.reject('dlg-1', 'reject-dlg-1');
  assert.equal((await f.issuer().issue(f.issueRequest('dlg-1', 'build-task', 'claim-1', 1))).status, 'historical');
  assert.match(await f.outcome(f.meter(usage, f.execution('dlg-1', 'build-task', 'claim-1', 'lease-1', 1, 'inv-4'), 'dlg-1').reserve()),
    /delegation_approval_stale/u);
  // Settlement of the invocation reserved above is binding-only: the delegation check does not block it.
  assert.equal(await f.outcome(f.settlementCheck(usage.grantId, f.execution('dlg-1', 'build-task', 'claim-1', 'lease-1', 1, 'inv-1'))), 'ok');
  assert.match(await f.outcome(f.settlementCheck(usage.grantId,
    f.execution('dlg-1', 'build-task', 'claim-1', 'lease-1', 1, 'inv-1', { claimRequestId: 'other-claim' }))), /delegation_leaf_other_claim/u);

  // F-02: an Owner Run requirement needs its Run response; a task without repository/base binds nothing.
  await f.expire('dlg-1');
  await f.activate('dlg-2');
  for (const verdict of ['confirm_run', 'blocked', 'queued'] as const) {
    f.setVerdict(verdict);
    await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-2')), /delegation_run_unconfirmed/u);
  }
  f.setVerdict('eligible');
  await f.requireRun('dlg-2');
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-2')), /delegation_run_unconfirmed/u);
  await f.confirmRun('dlg-2');
  assert.equal((await f.issuer().reserve(f.reserveRequest('dlg-2'))).runVerdict, 'eligible');
  await f.expire('dlg-2');
  await f.activate('dlg-path-only');
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-path-only')), /delegation_target_unbound/u);

  // Builder and publisher identities cannot reach the issuer entries; the issuer cannot enroll, write its tables or verify.
  for (const pool of [f.app, f.control, f.reader]) {
    await assert.rejects(withConnection(pool, sql => sql.query('SELECT v2.reserve_delegation($1,$2)', [f.reserveRequest('dlg-3'), {}])), { code: '42501' });
    await assert.rejects(withConnection(pool, sql => sql.query('SELECT v2.issue_delegated_leaves($1,$2,$3,$4)',
      [f.issueRequest('dlg-1', 'build-task', 'claim-1', 1), 'a'.repeat(64), usage, {}])), { code: '42501' });
  }
  await assert.rejects(withConnection(f.issuerPools[1]!, sql => sql.query('SELECT v2.enroll_delegation_envelope($1,$2,$3)',
    [first, 'A'.repeat(86), 'a'.repeat(64)])), { code: '42501' });
  await assert.rejects(withConnection(f.issuerPools[1]!, sql => sql.query(
    "INSERT INTO v2.delegation_reservations (environment_id) VALUES ('x')")), { code: '42501' });
  await assert.rejects(withConnection(f.issuerPools[0]!, sql => sql.query('SELECT v2.record_g5_verification($1,$2,$3)',
    [{}, 'A'.repeat(86), 'a'.repeat(64)])), { code: '42501' });
}

export async function delegationTtlAndRenewal(t: TestContext, fixture: FixtureFactory = delegationFixture) {
  const f = await fixture(t);
  await f.enroll(f.envelope());
  // Test the independently pinned window residual, then restore its limits for the renewal cases.
  await f.activate('dlg-6');
  await f.query("UPDATE v2.reasoning_windows SET max_calls=3,calls=1,openrouter_cap_micros=10,reserved_micros=2 WHERE window_id='w-dlg-6'");
  const small = await f.issuer().reserve(f.reserveRequest('dlg-6'));
  assert.deepEqual([small.capAmount, small.calls], [8, 2]);
  await f.claim('dlg-6', 'build-task', 'small-claim');
  await f.lease('dlg-6', 'build-task', 'small-claim', 'small-lease', 1);
  const smallLeaf = leaf(await f.issuer().issue(f.issueRequest('dlg-6', 'build-task', 'small-claim', 1)), 'builder-usage');
  const cli = (invocation: string) => f.meter(smallLeaf,
    f.execution('dlg-6', 'build-task', 'small-claim', 'small-lease', 1, invocation), 'dlg-6').reserve();
  assert.equal(await f.outcome(cli('small-cli')), 'ok');
  assert.equal(await f.outcome(cli('small-cli')), 'ok');
  assert.equal(await f.bookG3('dlg-6', 'small-api', 8), true);
  assert.equal(await f.bookG3('dlg-6', 'extra-api', 0), false);
  assert.match(await f.outcome(cli('extra-cli')), /delegation_cap_exhausted/u);
  await f.expire('dlg-6');
  // A hold on one Run reduces the account headroom visible to G3 on another Run.
  await f.query("UPDATE v2.budget_accounts SET cap_micros=18 WHERE account_id='pilot'");
  await f.query("UPDATE v2.reasoning_windows SET max_calls=20,openrouter_cap_micros=20 WHERE window_id='w-dlg-6'");
  await f.issuer().reserve(f.reserveRequest('dlg-6', 1));
  await f.activate('dlg-3');
  assert.equal(await f.bookG3('dlg-3', 'held-by-other-run', 1), false);
  await f.expire('dlg-6');
  assert.equal(await f.bookG3('dlg-3', 'released-by-other-run', 1), true);
  await f.query("UPDATE v2.budget_accounts SET cap_micros=50000000 WHERE account_id='pilot'");
  // F-04: the reservation ends with the pinned window (12 minutes left) and spends the binding residual.
  await f.activate('dlg-1', 12 * minute);
  const reserved = await f.issuer().reserve(f.reserveRequest('dlg-1'));
  assert.ok(Date.parse(reserved.windowEndsAt) <= Date.now() + 12 * minute + 5_000, reserved.windowEndsAt);
  assert.deepEqual([reserved.capAmount, reserved.calls, reserved.windowId], [5_000_000, 20, f.runs['dlg-1'].windowId]);
  // Leaves stop at that window even with a 40-minute lease and a 30-minute claim.
  await f.claim('dlg-1', 'build-task', 'claim-1');
  await f.lease('dlg-1', 'build-task', 'claim-1', 'lease-1', 1);
  const before = Date.now();
  const issued = await f.issuer().issue(f.issueRequest('dlg-1', 'build-task', 'claim-1', 1));
  {
    const kind = 'builder-usage';
    const expiresAt = Date.parse(leaf(issued, kind).expiresAt);
    assert.ok(expiresAt <= before + 12 * minute + 5_000 && expiresAt > before + 10 * minute, kind);
  }
  await f.expire('dlg-1');
  // A binding with no residual, a closed window and a Run with no binding all refuse.
  await f.activate('dlg-2');
  await f.query("UPDATE v2.budget_window_bindings SET cap_micros = 0 WHERE goal_id='dlg-2'");
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-2')), /delegation_cap_exhausted/u);
  await f.query("UPDATE v2.budget_window_bindings SET cap_micros = 5000000 WHERE goal_id='dlg-2'");
  await f.query(`UPDATE v2.reasoning_windows SET starts_at = clock_timestamp() - interval '2 hours',
    ends_at = clock_timestamp() - interval '1 hour' WHERE window_id='w-dlg-2'`);
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-2')), /delegation_window_closed/u);
  await f.query('DELETE FROM v2.budget_window_bindings WHERE goal_id=$1', ['dlg-path-only']);
  await f.activate('dlg-path-only');
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-path-only')), /delegation_window_unbound/u);

  // F-05: concurrency covers every generation. dlg-2 live blocks dlg-3 generation 0 and a dlg-1 renewal.
  await f.activate('dlg-2');
  await f.issuer().reserve(f.reserveRequest('dlg-2'));
  await f.activate('dlg-3');
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-3')), /delegation_concurrency/u);
  await f.activate('dlg-1');
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-1', 1)), /delegation_concurrency/u);
  await f.expire('dlg-2');
  // Equivalent renewal: same authority, next generation, inside the binding residual; once only.
  const renewal = await f.issuer().reserve(f.reserveRequest('dlg-1', 1));
  assert.equal(renewal.inputDigest, reserved.inputDigest);
  assert.ok(renewal.capAmount <= 5_000_000 && renewal.calls <= 20);
  assert.deepEqual(await f.issuer().reserve(f.reserveRequest('dlg-1', 1)), renewal);
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-1', 2)), /delegation_renewal_exhausted/u);
  // dlg-3 has no generation 0: with its window open, generation 1 has no predecessor to be equivalent to.
  await f.activate('dlg-3');
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-3', 1)), /delegation_renewal_not_equivalent/u);
  // A successor envelope with other authority cannot renew the older lineage.
  await f.expire('dlg-1');
  await f.enroll(f.envelope(undefined, { windowCalls: 39 }));
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-1', 1)), /delegation_reservation_conflict|delegation_renewal_not_equivalent/u);
  // F-12: A spends eight of ten and renews with two. Once that hold expires, B cannot hold eight.
  await f.expire('dlg-1');
  f.startEnvelope('lineage-budget');
  const capped = f.envelope(undefined, { totalCap: 10, windowCap: 10 });
  const expiresAt = new Date(Date.now() + 15_000).toISOString();
  await f.enroll({ ...capped, expiresAt, lifecycle: { ...capped.lifecycle, horizon: expiresAt } });
  await f.activate('dlg-4');
  await f.query("UPDATE v2.budget_window_bindings SET cap_micros=10 WHERE goal_id='dlg-4'");
  assert.equal((await f.issuer().reserve(f.reserveRequest('dlg-4'))).capAmount, 10);
  assert.equal(await f.bookG3('dlg-4', 'api-eight', 8), true);
  assert.equal((await f.issuer().reserve(f.reserveRequest('dlg-4', 1))).capAmount, 2);
  await f.expire('dlg-4');
  await f.activate('dlg-5');
  await f.query("UPDATE v2.budget_window_bindings SET cap_micros=8 WHERE goal_id='dlg-5'");
  await assert.rejects(f.issuer().reserve(f.reserveRequest('dlg-5')), /delegation_cap_exhausted/u);
  await f.query("UPDATE v2.budget_window_bindings SET cap_micros=2 WHERE goal_id='dlg-5'");
  assert.equal((await f.issuer().reserve(f.reserveRequest('dlg-5'))).capAmount, 2);
  assert.equal(await f.bookG3('dlg-4', 'api-over-envelope', 1), false);
  assert.equal(await f.bookG3('dlg-5', 'api-last-two', 2), true);
  // F-14: the same paid booking has headroom in the successor binding both before and after natural expiry.
  await f.query(`UPDATE v2.reasoning_windows SET ends_at=clock_timestamp()
    WHERE scope_id=$1 AND window_id='w-dlg-5'`, [f.key]);
  const successor = 'w-dlg-4-next';
  await f.query(`INSERT INTO v2.reasoning_windows(scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
    VALUES ($1,$2,clock_timestamp(),clock_timestamp()+interval '1 hour',20,10,'g3')`, [f.key, successor]);
  await f.query(`INSERT INTO v2.budget_window_bindings(scope_id,window_id,lane,goal_id,logical_run_id,generation,
    predecessor_window_id,authorized_cap_ref,account_id,max_calls,cap_micros,cost_center_id)
    SELECT scope_id,$2,lane,goal_id,logical_run_id,1,window_id,authorized_cap_ref,account_id,max_calls,cap_micros,cost_center_id
    FROM v2.budget_window_bindings WHERE scope_id=$1 AND window_id='w-dlg-4'`, [f.key, successor]);
  await f.query("INSERT INTO v2.pilot_window_owners(scope_id,window_id,goal_id) VALUES ($1,$2,'dlg-4')", [f.key, successor]);
  assert.equal(await f.bookG3('dlg-4', 'api-successor-live', 1, successor), false);
  assert.ok(Date.now() < Date.parse(expiresAt), 'the envelope still governed the refused booking');
  await delay(Date.parse(expiresAt) - Date.now() + 1, undefined, { signal: t.signal });
  assert.equal(await f.bookG3('dlg-4', 'api-successor-expired', 1, successor), true);
}

type Settled<T> = { value: T } | { error: unknown };

/** Runs `first` until it holds its lock, starts `second`, proves that it waits on `first`, then releases. */
async function contend<A, B>(f: Fixture, signal: AbortSignal, held: Promise<number>, waiting: Promise<number>, release: () => void,
  first: () => Promise<A>, second: () => Promise<B>): Promise<[Settled<A>, Settled<B>]> {
  const one: Promise<Settled<A>> = settle(first());
  let two: Promise<Settled<B>> = Promise.resolve({ error: new Error('second caller not started') });
  try {
    const holder = await Promise.race([held, one.then(() => assert.fail('first caller missed the barrier'))]);
    two = settle(second());
    const waiter = await Promise.race([waiting, two.then(() => assert.fail('second caller missed the barrier'))]);
    await waitForBlock(f.observer, waiter, holder, signal);
  } finally { release(); }
  return [await one, await two];
}

export async function delegationRevokeRace(t: TestContext, fixture: FixtureFactory = delegationFixture) {
  const f = await fixture(t);
  await f.enroll(f.envelope());
  let epoch = 0;
  // F-06: leaves prepared for lease epoch 1 cannot commit after the claim moved to lease epoch 2.
  await f.activate('dlg-1');
  await f.issuer().reserve(f.reserveRequest('dlg-1'));
  await f.claim('dlg-1', 'build-task', 'claim-1');
  await f.lease('dlg-1', 'build-task', 'claim-1', 'lease-1a', 1);
  const stale = await f.issuer().prepareLeaves(f.issueRequest('dlg-1', 'build-task', 'claim-1', 1));
  await f.setLease('lease-1a', 'released');
  await f.lease('dlg-1', 'build-task', 'claim-1', 'lease-1b', 2);
  await assert.rejects(f.issuer().commitLeaves(f.issueRequest('dlg-1', 'build-task', 'claim-1', 2), stale), /delegation_binding_stale/u);
  assert.equal((await f.issuer().issue(f.issueRequest('dlg-1', 'build-task', 'claim-1', 2))).status, 'issued', 'a fresh preparation commits');
  await f.expire('dlg-1');

  // F-01: after the Owner rotates the issuer pin, the old key is refused on reserve and commit; the new key works.
  await f.enroll(f.envelope(f.issuerKeys[1]));
  await f.activate('dlg-2');
  await assert.rejects(f.issuer(0).reserve(f.reserveRequest('dlg-2')), /delegation_issuer_key/u);
  await f.issuer(1).reserve(f.reserveRequest('dlg-2'));
  await f.claim('dlg-2', 'build-task', 'claim-2');
  await f.lease('dlg-2', 'build-task', 'claim-2', 'lease-2', 1);
  const prepared = await f.issuer(1).prepareLeaves(f.issueRequest('dlg-2', 'build-task', 'claim-2', 1));
  await assert.rejects(f.issuer(0).commitLeaves(f.issueRequest('dlg-2', 'build-task', 'claim-2', 1), prepared), /delegation_issuer_key/u);
  const usage = leaf(await f.issuer(1).commitLeaves(f.issueRequest('dlg-2', 'build-task', 'claim-2', 1), prepared), 'builder-usage');
  const use = (invocationId: string, grant = usage) =>
    f.outcome(f.meter(grant, f.execution('dlg-2', 'build-task', 'claim-2', 'lease-2', 1, invocationId), 'dlg-2').reserve());
  assert.equal(await use('inv-2a'), 'ok');
  // A stored signature that does not verify under the pinned key is refused by the consumer.
  const { rows: [stored] } = await f.query('SELECT proof_signature FROM v2.delegation_issuances WHERE scope_id=$1 AND grant_id=$2', [f.key, usage.grantId]);
  await f.query('UPDATE v2.delegation_issuances SET proof_signature=$3 WHERE scope_id=$1 AND goal_id=$2', [f.key, 'dlg-2', 'A'.repeat(86)]);
  assert.match(await use('inv-2b'), /delegation_issuer_proof/u);
  await f.query('UPDATE v2.delegation_issuances SET proof_signature=$3 WHERE scope_id=$1 AND goal_id=$2', [f.key, 'dlg-2', stored?.proof_signature]);

  // F-09: a recovery-gate close fences the reservation and the leaf; after reopen only a new generation works.
  await f.query('UPDATE v2.recovery_gate SET is_open=false');
  await assert.rejects(f.issuer(1).reserve(f.reserveRequest('dlg-2', 1)), /delegation_unavailable/u);
  await f.query('UPDATE v2.recovery_gate SET is_open=true');
  assert.match(await use('inv-2c'), /delegation_leaf_inactive/u);
  await f.claim('dlg-2', 'second-task', 'claim-2b');
  await assert.rejects(f.issuer(1).issue(f.issueRequest('dlg-2', 'second-task', 'claim-2b', 0)), /delegation_reservation_stale/u);
  await f.issuer(1).reserve(f.reserveRequest('dlg-2', 1));
  const renewed = leaf(await f.issuer(1).issue(f.issueRequest('dlg-2', 'build-task', 'claim-2', 1, 1)), 'builder-usage');
  assert.equal(await use('inv-2d', renewed), 'ok', 'reuse after reopen needs the next generation');
  await f.expire('dlg-2');

  // Kill against reserve, both commit orders. Reserve holds the gate FOR SHARE, so the kill either waits for the
  // reservation (which then carries the old kill epoch and is fenced) or runs first (reserve refuses).
  for (const killFirst of [true, false]) {
    const goalId = killFirst ? 'dlg-3' : 'dlg-4';
    await f.activate(goalId);
    const held = deferred<number>();
    const resume = deferred<void>();
    const waiting = deferred<number>();
    const reservePool = watchConnection(f.issuerPools[1]!, (statement, pid, run) => {
      if (statement.includes('v2.reserve_delegation') && killFirst) waiting.resolve(pid);
      if (statement === 'COMMIT' && !killFirst) { held.resolve(pid); return resume.promise.then(run); }
      return run();
    });
    const kill = () => withConnection(f.admin, sql => transaction(sql, async tx => {
      const { rows: [backend] } = await tx.query('SELECT pg_backend_pid() AS pid');
      if (!killFirst) waiting.resolve(backend!.pid as number);
      await tx.query('UPDATE v2.recovery_gate SET is_open=false');
      if (killFirst) { held.resolve(backend!.pid as number); await resume.promise; }
    }));
    const reserve = () => f.issuer(1, reservePool).reserve(f.reserveRequest(goalId));
    const [one, two] = killFirst
      ? await contend(f, t.signal, held.promise, waiting.promise, () => resume.resolve(), kill, reserve)
      : await contend(f, t.signal, held.promise, waiting.promise, () => resume.resolve(), reserve, kill);
    const reserved = killFirst ? two : one;
    await f.query('UPDATE v2.recovery_gate SET is_open=true');
    if (killFirst) {
      assert.ok('error' in reserved);
      assert.match(String(reserved.error), /delegation_unavailable/u);
    } else {
      assert.ok('value' in reserved, JSON.stringify(reserved));
      await f.claim(goalId, 'build-task', 'claim-k');
      await assert.rejects(f.issuer(1).issue(f.issueRequest(goalId, 'build-task', 'claim-k', 0)), /delegation_reservation_stale/u,
        'a reservation committed before the kill is fenced after reopen');
    }
    await f.expire(goalId);
  }

  // Revoke serializes with issuance (both take the gate FOR UPDATE) and the consumer denies reuse.
  for (const revokeFirst of [true, false]) {
    const goalId = revokeFirst ? 'dlg-5' : 'dlg-6';
    const claimId = 'claim-' + goalId;
    const leaseId = 'lease-' + goalId;
    await f.activate(goalId);
    await f.issuer(1).reserve(f.reserveRequest(goalId));
    await f.claim(goalId, 'build-task', claimId);
    await f.lease(goalId, 'build-task', claimId, leaseId, 1);
    const ready = await f.issuer(1).prepareLeaves(f.issueRequest(goalId, 'build-task', claimId, 1));
    const held = deferred<number>();
    const resume = deferred<void>();
    const waiting = deferred<number>();
    const hold = (statement: string, pid: number, run: () => QueryResult, firstCaller: boolean) => {
      if (statement !== 'COMMIT' || !firstCaller) return run();
      held.resolve(pid);
      return resume.promise.then(run);
    };
    const issuerPool = watchConnection(f.issuerPools[1]!, (statement, pid, run) => {
      if (statement.includes('v2.issue_delegated_leaves') && revokeFirst) waiting.resolve(pid);
      return hold(statement, pid, run, !revokeFirst);
    });
    const controlPool = watchConnection(f.control, (statement, pid, run) => {
      if (statement.includes('v2.revoke_delegation_envelope') && !revokeFirst) waiting.resolve(pid);
      return hold(statement, pid, run, revokeFirst);
    });
    const issue = () => f.issuer(1, issuerPool).commitLeaves(f.issueRequest(goalId, 'build-task', claimId, 1), ready);
    const revoke = () => f.revoke(epoch, controlPool);
    if (revokeFirst) {
      const [revoked, refused] = await contend(f, t.signal, held.promise, waiting.promise, () => resume.resolve(), revoke, issue);
      assert.ok('value' in revoked, JSON.stringify(revoked));
      assert.ok('error' in refused);
      assert.match(String(refused.error), /delegation_unavailable/u);
    } else {
      const [committed, revoked] = await contend(f, t.signal, held.promise, waiting.promise, () => resume.resolve(), issue, revoke);
      assert.ok('value' in committed && 'value' in revoked, JSON.stringify([committed, revoked]));
      assert.match(await f.outcome(f.meter(leaf(committed.value, 'builder-usage'),
        f.execution(goalId, 'build-task', claimId, leaseId, 1, 'inv-' + goalId), goalId).reserve()), /delegation_leaf_inactive/u,
      'reuse after revoke is denied at the consumer');
      assert.equal((await f.issuer(1).issue(f.issueRequest(goalId, 'build-task', claimId, 1))).status, 'historical');
    }
    epoch += 1;
    assert.equal((await f.enroll(f.envelope(f.issuerKeys[1]))).revokeEpoch, epoch);
    await f.expire(goalId);
  }
}

export async function delegationConcurrentReservation(t: TestContext, fixture: FixtureFactory = delegationFixture) {
  const f = await fixture(t);
  await f.enroll(f.envelope());
  const [one, two] = f.issuerPools.map(pool => f.issuer(0, pool));
  await f.activate('dlg-1');
  const [a, b] = await Promise.all([one!.reserve(f.reserveRequest('dlg-1')), two!.reserve(f.reserveRequest('dlg-1'))]);
  assert.deepEqual(a, b, 'two activities for the same input share one reservation');
  assert.deepEqual(await one!.reserve(f.reserveRequest('dlg-1')), a, 'lost ACK: the retry reads the committed receipt');
  const count = async () => Number((await f.query('SELECT count(*) AS n FROM v2.delegation_reservations')).rows[0]?.n);
  assert.equal(await count(), 1);
  // Two activities renew the same lineage at once: one generation-1 reservation, inside the residual.
  // (Two lineages cannot race in one scope: reasoning_windows_scope_lane_excl lets one g3 window be current.)
  await f.expire('dlg-1');
  const [r1, r2] = await Promise.all([one!.reserve(f.reserveRequest('dlg-1', 1)), two!.reserve(f.reserveRequest('dlg-1', 1))]);
  assert.deepEqual(r1, r2);
  assert.equal(await count(), 2);
  await f.expire('dlg-1');

  // Both brokers hold the shared gate. The competing launch waits on the first execution insert.
  // At 4825409 the active -> leased trigger then tried to upgrade the first broker's gate lock
  // while retiring the issued grant. The second broker could not release its share until commit.
  await f.activate('dlg-3');
  await one!.reserve(f.reserveRequest('dlg-3'));
  await f.claim('dlg-3', 'build-task', 'claim-3');
  const usage = leaf(await one!.issue(f.issueRequest('dlg-3', 'build-task', 'claim-3', 0)), 'builder-usage');
  const before = await f.epochOf(usage.grantId);
  const held = deferred<number>();
  const resume = deferred<void>();
  const waiting = deferred<number>();
  const writer = (first: boolean) => f.workerTx(null, async tx => {
    const { rows: [backend] } = await tx.query("SELECT pg_backend_pid() AS pid, v2.setting('session') AS session");
    const path = { ...f.runs['dlg-3'].goal, planId: f.runs['dlg-3'].planId, taskId: 'build-task', executionRunId: 'exec-lease-3' };
    const key = [f.key, path.goalId, path.planId, path.taskId, path.executionRunId];
    const isolation = { worktreeId: 'wt-lease-3', leaseId: 'lease-3' };
    if (!first) waiting.resolve(backend!.pid as number);
    const inserted = await tx.query(`INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body)
      VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, [...key, { path, isolation, leaseEpoch: 1,
      state: 'running', sessionId: backend!.session, scopeEpoch: 1, planDigest: f.runs['dlg-3'].planDigest }]);
    if (inserted.rowCount === 1) {
      const expiresAt = new Date(Date.now() + 40 * minute).toISOString();
      await tx.query(`INSERT INTO v2.leases (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,
        scope_epoch,state,expires_at,body,launch_intent) VALUES ($1,$2,$3,$4,$5,'wt-lease-3','lease-3',1,1,'held',$6,$7,'att-lease-3')`,
      [...key, expiresAt, { path, ...isolation, state: 'held', expiresAt, epoch: 1, scopeEpoch: 1 }]);
    }
    if (first) { held.resolve(backend!.pid as number); await resume.promise; }
    return (await tx.query(`SELECT v2.bind_scheduler_claim($1,$2,$3,$4,'claim-3',$6,$5,'att-lease-3',
      'lease-3',1,'wt-lease-3') AS bound`, [...key, 'b'.repeat(64)])).rows[0]?.bound;
  });
  const writers = await contend(f, t.signal, held.promise, waiting.promise, () => resume.resolve(),
    () => writer(true), () => writer(false));
  for (const result of writers) assert.ok('value' in result, JSON.stringify(result));
  assert.deepEqual(writers.map(result => 'value' in result && result.value), [true, false]);
  assert.equal(await f.epochOf(usage.grantId), before, 'no claim writer increments grant_epochs');
  const boundUsage = leaf(await one!.issue(f.issueRequest('dlg-3', 'build-task', 'claim-3', 1)), 'builder-usage');
  assert.equal(await f.outcome(f.meter(boundUsage, f.execution('dlg-3', 'build-task', 'claim-3', 'lease-3', 1, 'inv-3'), 'dlg-3').reserve()), 'ok');

  // F-10: issue waits on the gate while the reservation ends; the deadline is read after the lock.
  await f.expire('dlg-3');
  await f.activate('dlg-4');
  await one!.reserve(f.reserveRequest('dlg-4'));
  await f.claim('dlg-4', 'build-task', 'claim-4');
  await f.lease('dlg-4', 'build-task', 'claim-4', 'lease-4', 1);
  const ready = await one!.prepareLeaves(f.issueRequest('dlg-4', 'build-task', 'claim-4', 1));
  const gateHeld = deferred<number>();
  const release = deferred<void>();
  const issuing = deferred<number>();
  const holder = () => withConnection(f.admin, sql => transaction(sql, async tx => {
    const { rows: [backend] } = await tx.query('SELECT pg_backend_pid() AS pid');
    await tx.query('SELECT 1 FROM v2.recovery_gate WHERE singleton FOR UPDATE');
    gateHeld.resolve(backend!.pid as number);
    await release.promise;
    // The reservation ends while the issue statement waits; it started before this deadline.
    await tx.query(`UPDATE v2.delegation_reservations SET window_ends_at = clock_timestamp() + interval '20 milliseconds'
      WHERE goal_id='dlg-4'`);
    await delay(200);
  }));
  const issue = () => f.issuer(0, watchConnection(f.issuerPools[1]!, (statement, pid, run) => {
    if (statement.includes('v2.issue_delegated_leaves')) issuing.resolve(pid);
    return run();
  })).commitLeaves(f.issueRequest('dlg-4', 'build-task', 'claim-4', 1), ready);
  const [held10, late] = await contend(f, t.signal, gateHeld.promise, issuing.promise, () => release.resolve(), holder, issue);
  assert.ok('value' in held10, JSON.stringify(held10));
  assert.ok('error' in late, JSON.stringify(late));
  assert.match(String(late.error), /delegation_window_closed|delegation_reservation_stale/u);
}

// #246 B1b: the Goal driver's delegation activity (src/temporal/delegation.ts) over the real B1a issuer. The activity
// sends references only; the result before a claim is one reservation in awaiting_claim and nothing else.
async function goalDriverFixture(t: TestContext, fixture: FixtureFactory) {
  const f = await fixture(t);
  await f.enroll(f.envelope());
  const { environmentId, envelopeId } = f.reserveRequest('dlg-1');
  const keys = new Map<string, GoalName>(goals.map(goalId => [workflowKey(environmentId, f.runs[goalId].goal), goalId]));
  // GoalOrder.delegationGoal in production: the Goal behind the workflow key and its logical Run.
  const resolve = (ref: GoalRef) => {
    const goalId = keys.get(ref.goal);
    return Promise.resolve(goalId ? { path: f.runs[goalId].goal, logicalRunId: f.runs[goalId].logicalRunId } : null);
  };
  const driver = () => new GoalDelegation(f.issuer(), { environmentId, envelopeId }, resolve);
  const ref = (goalId: GoalName) => ({ goal: workflowKey(environmentId, f.runs[goalId].goal), lineage: randomUUID() });
  // Every grant row counts: the activity must not add one, whatever its id.
  const count = async () => (await f.query(`SELECT
    (SELECT count(*)::int FROM v2.delegation_reservations) AS reservations,
    (SELECT count(*)::int FROM v2.delegation_issuances) AS issuances,
    (SELECT count(*)::int FROM v2.scheduler_claims) AS claims,
    (SELECT count(*)::int FROM v2.grants) AS grants`)).rows[0] as Record<'reservations' | 'issuances' | 'claims' | 'grants', number>;
  const baseline = await count();
  const effects = async () => {
    const now = await count();
    return { reservations: now.reservations - baseline.reservations, issuances: now.issuances - baseline.issuances,
      claims: now.claims - baseline.claims, leaves: now.grants - baseline.grants };
  };
  return { f, driver, ref, effects };
}

export async function delegationGoalDriverRun(t: TestContext, fixture: FixtureFactory = delegationFixture) {
  const { f, driver, ref, effects } = await goalDriverFixture(t, fixture);
  const none = { reservations: 0, issuances: 0, claims: 0, leaves: 0 };
  await f.activate('dlg-2');
  // Run policy (an Owner Run requirement, as signature_required records it): Duyệt alone opened only the Run card.
  await f.requireRun('dlg-2');
  assert.deepEqual(await driver().reserve(ref('dlg-2')), { status: 'waiting', reason: 'run_unconfirmed' });
  assert.deepEqual(await effects(), none);
  // The second press records the Run response; the activity now reserves.
  await f.confirmRun('dlg-2');
  const first = await driver().reserve(ref('dlg-2'));
  assert.equal(first.status, 'awaiting_claim', JSON.stringify(first));
  assert.equal(first.status === 'awaiting_claim' && first.reservation.logicalRunId, f.runs['dlg-2'].logicalRunId);
  // The same update delivered twice wakes the driver twice: two concurrent activities, then a lost-ACK retry, all read
  // the one committed reservation. No claim, no leaf, no issuance.
  const again = await Promise.all([driver().reserve(ref('dlg-2')), driver().reserve(ref('dlg-2'))]);
  assert.deepEqual([...again, await driver().reserve(ref('dlg-2'))], [first, first, first]);
  assert.deepEqual(await effects(), { ...none, reservations: 1 });
  // Review F-03: once the approval the reservation names changes its input (here the Run verdict), B1a refuses a second
  // generation-0 reservation for the Run; the activity reports conflict and the Goal keeps waiting.
  f.setVerdict('confirm_run');
  assert.deepEqual(await driver().reserve(ref('dlg-2')), { status: 'waiting', reason: 'conflict' });
  f.setVerdict('eligible');
  assert.deepEqual(await effects(), { ...none, reservations: 1 });
  // A Goal the workflow key does not name reserves nothing.
  assert.deepEqual(await driver().reserve({ goal: 'f'.repeat(64), lineage: randomUUID() }), { status: 'waiting', reason: 'goal_unbound' });
  assert.deepEqual(await effects(), { ...none, reservations: 1 });
}

export async function delegationGoalDriverRevoke(t: TestContext, fixture: FixtureFactory = delegationFixture) {
  const { f, driver, ref, effects } = await goalDriverFixture(t, fixture);
  const none = { reservations: 0, issuances: 0, claims: 0, leaves: 0 };
  // A later decision between the callback and the activity: the approval the callback saw is no longer current.
  await f.activate('dlg-4');
  await f.reject('dlg-4', 'reject-dlg-4');
  assert.deepEqual(await driver().reserve(ref('dlg-4')), { status: 'waiting', reason: 'approval_stale' });
  assert.deepEqual(await effects(), none);
  // Positive control on dlg-3 with the same driver, then the Owner revokes (epoch bump) before the next activity.
  await f.activate('dlg-3');
  assert.equal((await driver().reserve(ref('dlg-3'))).status, 'awaiting_claim');
  await f.activate('dlg-5');
  await f.revoke(0);
  assert.deepEqual(await driver().reserve(ref('dlg-5')), { status: 'waiting', reason: 'unavailable' });
  // The reservation committed before the revoke cannot be replayed into authority either.
  assert.deepEqual(await driver().reserve(ref('dlg-3')), { status: 'waiting', reason: 'unavailable' });
  assert.deepEqual(await effects(), { ...none, reservations: 1 });
}
