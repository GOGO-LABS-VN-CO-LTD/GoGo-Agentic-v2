import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Client, WorkflowHandle } from '@temporalio/client';
import { defaultPayloadConverter } from '@temporalio/common';
import { z } from 'zod';
import { canonicalDigest, canonicalize, sha256 } from '../../src/contracts/digests.ts';
import { EventSchema } from '../../src/contracts/domain.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { digest } from '../../src/contracts/scope.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { Commands, goalKey, workflowKey } from '../../src/persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { migrate, postgresPool, scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import { disciplines } from '../../src/planning/critique-ledger.ts';
import { settlement } from '../../src/reasoning/receipt.ts';
import { reasoningApiReserveMicros, ROUTES } from '../../src/reasoning/routes.ts';
import { opaqueWorkflowId, workflowQueues } from '../../src/temporal/wire.ts';
import { WAKE_SIGNAL, WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import { gogo, organization, productB, workspace } from '../contracts/fixtures.ts';
import type { GoalCliFixtureConfig } from './goal-cli-host.ts';
import { applyHistoricalMigrations, fixtureDeployment, provision, seedDeployment, storeGrant } from './pg-fixture.ts';

const repo = fileURLToPath(new URL('../../', import.meta.url));
const path = { scope: productB, goalId: 'goal-cli-product-b' };
const subject = { actorId: 'goal-cli-b-human', principalId: 'goal-cli-b-owner' };
const command = {
  kind: 'create_goal', commandId: 'goal-cli-create', eventId: 'goal-cli-created', correlationId: 'goal-cli-create',
  expectedRevision: 0, path,
  goal: { version: 1, path, environmentId: fixtureDeployment.environmentId, owner: subject, phase: 'intake',
    workflowSequence: 0, projectionLag: 0, objective: 'Create a Product B Goal from the CLI', createdAt: '2026-01-01T00:00:00Z' },
};
const createArgs = ['--scope', JSON.stringify(productB), 'create', JSON.stringify(command)];
const receipt = z.object({ event: EventSchema, delivery: z.enum(['sent', 'pending', 'closed']) });
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const sessions = {
  'fixture-b-ticket': { externalId: 'cli-b-external', sessionId: 'cli-b-session' },
  'fixture-owner-ticket': { externalId: 'gogo-member', sessionId: 'verified-cli-owner' },
} as const;

function sessionProof(ticket: GoalCliFixtureConfig['sessionTicket'], expired = false, environmentId = fixtureDeployment.environmentId) {
  const claims = { ...sessions[ticket], channel: 'cli', environmentId,
    expiresAt: new Date(Date.now() + (expired ? -60_000 : 60_000)).toISOString() };
  const signature = sign(null, Buffer.from(canonicalize(1, claims)), privateKey).toString('base64url');
  return { claims, signature };
}

async function runChild(cwd: string, executable: string, argv: readonly string[], input = '') {
  const child = spawn(executable, argv, {
    cwd, detached: true,
    env: { ...process.env, NODE_OPTIONS: '', npm_config_offline: 'true', npm_config_node_options: '' },
  });
  let stdout = '';
  let stderr = '';
  child.stdout.setEncoding('utf8').on('data', (chunk: string) => { stdout += chunk; });
  child.stderr.setEncoding('utf8').on('data', (chunk: string) => { stderr += chunk; });
  const closed = new Promise<number | null>((resolve, reject) => {
    child.once('error', reject);
    child.once('close', (status, signal) => {
      if (signal) reject(new Error(executable + ' terminated by ' + signal));
      else resolve(status);
    });
  });
  const timeout = setTimeout(() => {
    if (child.pid) {
      try { process.kill(-child.pid, 'SIGKILL'); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ESRCH') throw error; }
    }
  }, 20_000);
  try {
    child.stdin.end(input);
    return { status: await closed, stdout, stderr };
  } finally {
    clearTimeout(timeout);
  }
}

function runNpm(cwd: string, script: string, argv: readonly string[], input = '') {
  return runChild(cwd, 'npm', ['run', script, '--', ...argv], input);
}

function stageGoal(cwd: string) {
  for (const file of ['package.json', 'tsconfig.json', 'tsconfig.build.json', 'src', 'tools/install-goal-binding.ts']) {
    cpSync(join(repo, file), join(cwd, file), { recursive: true });
  }
  symlinkSync(join(repo, 'node_modules'), join(cwd, 'node_modules'), 'dir');
}

async function invoke(argv: readonly string[], config?: GoalCliFixtureConfig, proof?: unknown) {
  const cwd = mkdtempSync(join(tmpdir(), 'v2-goal-cli-'));
  try {
    stageGoal(cwd);
    if (config) {
      const { sessionTicket, postgresUri, ...binding } = config;
      const fixture = new URL('./goal-cli-host.ts', import.meta.url).href;
      const settings = JSON.stringify({ ...binding, sessionPublicKey: publicKey.export({ type: 'spki', format: 'pem' }) });
      const modulePath = join(cwd, 'host-binding.mts');
      const secretFile = join(cwd, 'pg-secret');
      writeFileSync(secretFile, postgresUri, { mode: 0o600 });
      writeFileSync(modulePath,
        `import { fixtureGoalDeployment } from ${JSON.stringify(fixture)};\n`
        + `import { appendFileSync, readFileSync } from "node:fs";\n`
        + `import { channel } from "node:diagnostics_channel";\n`
        + `channel("gogo.goal.failure").subscribe(record => appendFileSync("diagnostics", JSON.stringify(record) + "\\n", { mode: 0o600 }));\n`
        + `export default () => fixtureGoalDeployment({ ...${settings}, postgresUri: readFileSync(${JSON.stringify(secretFile)}, "utf8") });\n`, { mode: 0o600 });
      const install = await runNpm(cwd, 'install:goal-binding', [modulePath]);
      assert.equal(install.status, 0, install.stderr);
      if (proof === undefined) proof = sessionProof(sessionTicket);
    }
    const child = await runNpm(cwd, 'goal', argv, proof ? JSON.stringify(proof) : '');
    const log = join(cwd, 'diagnostics');
    return { ...child, diagnostics: existsSync(log) ? readFileSync(log, 'utf8') : '' };
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

async function succeed(argv: readonly string[], config: GoalCliFixtureConfig): Promise<unknown> {
  const child = await invoke(argv, config);
  assert.equal(child.status, 0, child.stderr + child.diagnostics);
  return JSON.parse(child.stdout.trimEnd().split('\n').at(-1)!);
}

async function refuse(argv: readonly string[], code: string, config?: GoalCliFixtureConfig, proof?: unknown) {
  const child = await invoke(argv, config, proof);
  assert.equal(child.status, 1, child.stderr);
  assert.doesNotMatch(child.stdout, /^\{/m);
  const result = z.object({ error: z.string(), decisionId: digest.optional() })
    .parse(JSON.parse(child.stderr.trimEnd().split('\n').at(-1)!));
  assert.equal(result.error, code);
  return result;
}

export async function goalCliStartupCases() {
  await refuse(createArgs, 'goal_cli_host_unavailable');
  const config = { postgresUri: 'postgresql://127.0.0.1:1/unused', head: genesis,
    sessionTicket: 'fixture-b-ticket', grants: {}, offline: true } as const;
  await refuse(createArgs, 'invalid_principal_binding', config);
  await refuse(createArgs.slice(2), 'explicit_goal_scope_required', config);
  const valid = sessionProof(config.sessionTicket);
  await refuse(createArgs, 'cli_session_required', config,
    { ...valid, claims: { ...valid.claims, externalId: 'forged' } });
  await refuse(createArgs, 'cli_session_required', config, sessionProof(config.sessionTicket, true));
  await refuse(createArgs, 'cli_session_required', config, sessionProof(config.sessionTicket, false, 'different-deployment'));
  await refuse(createArgs, 'cli_session_required', config, null);
}

export async function goalCliReleaseCase() {
  const cwd = mkdtempSync(join(tmpdir(), 'v2-goal-release-'));
  try {
    stageGoal(cwd);
    const secret = 'postgresql://fixture:release-test-password@localhost/fixture';
    const key = publicKey.export({ type: 'spki', format: 'pem' });
    writeFileSync(join(cwd, 'pg-secret'), secret, { mode: 0o600 });
    const modulePath = join(cwd, 'host.mts');
    writeFileSync(modulePath, `
import { readFileSync, appendFileSync } from 'node:fs';
import { channel } from 'node:diagnostics_channel';
import { DatabaseError } from 'pg';
import { openGoalDeployment } from './goal-services.ts';
channel('gogo.goal.failure').subscribe(record => appendFileSync('diagnostics', JSON.stringify(record) + '\\n', { mode: 0o600 }));
export default async function load() {
  const postgresUri = readFileSync('pg-secret', 'utf8');
  const fail = () => { throw Object.assign(new DatabaseError(postgresUri, 0, 'error'), { code: '23505', detail: 'private-param' }); };
  const binding = await openGoalDeployment({
    postgresUri, temporal: { address: 'localhost:1', namespace: 'default' },
    sessionPublicKey: ${JSON.stringify(key)}, deployment: ${JSON.stringify(fixtureDeployment)},
    grant: fail, journal: { head: fail }, intake: { resolve: fail, encryption: { seal: fail }, pool: { connect: fail, end: fail } },
    close: () => { throw new SyntaxError(postgresUri); },
  });
  return { ...binding, pool: { connect: fail, end: fail } };
}
`, { mode: 0o600 });
    const release = await runNpm(cwd, 'release:goal', [modulePath]);
    assert.equal(release.status, 0, release.stdout + release.stderr);
    const compiled = join(cwd, 'dist/production/src/entry/goal-deployment.mjs');
    assert.equal(statSync(compiled).mode & 0o777, 0o600);
    assert.ok(!readFileSync(compiled, 'utf8').includes('release-test-password'));
    const child = await runChild(cwd, process.execPath,
      ['dist/production/src/entry/goal.js', '--scope', JSON.stringify(productB), 'status', 'private-argv'],
      JSON.stringify(sessionProof('fixture-b-ticket')));
    assert.equal(child.status, 1);
    assert.equal(child.stderr.trim(), '{"error":"goal_cli_failed"}');
    const frame = z.string().regex(/^src\/entry\/goal-deployment\.mjs:\d+:\d+$/u);
    const records = readFileSync(join(cwd, 'diagnostics'), 'utf8').trim().split('\n').map(line => JSON.parse(line) as unknown);
    z.tuple([
      z.strictObject({ verb: z.literal('status'), phase: z.literal('command'), type: z.literal('DatabaseError'), frame, sqlstate: z.literal('23505') }),
      z.strictObject({ verb: z.literal('status'), phase: z.literal('close'), type: z.literal('SyntaxError'), frame }),
    ]).parse(records);
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
}

export async function withGoalCliDatabase(host: ConnectionPool, adminUri: string,
  use: (db: ConnectionPool, uri: (base: string) => string) => Promise<void>, historical = false) {
  const database = 'v2_goal_cli';
  const uri = (base: string) => {
    const url = new URL(base);
    url.pathname = '/' + database;
    return url.toString();
  };
  await withConnection(host, sql => sql.query('CREATE DATABASE v2_goal_cli'));
  const db = postgresPool(uri(adminUri), 1);
  try {
    await withConnection(db, sql => sql.query(`GRANT CREATE ON DATABASE v2_goal_cli TO v2_owner;
      GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
    if (historical) await applyHistoricalMigrations(db, '0062_pilot_critic_turns.sql');
    else await migrate(db);
    await seedDeployment(db);
    await use(db, uri);
  } finally {
    await db.end();
    await withConnection(host, sql => sql.query('DROP DATABASE v2_goal_cli'));
  }
}

type BaseConfig = Pick<GoalCliFixtureConfig, 'postgresUri' | 'head'>;

export async function productBGoalCliCase(db: ConnectionPool, base: BaseConfig,
  temporal?: NonNullable<GoalCliFixtureConfig['temporal']> & { client: Client }) {
  const grants = await provisionProductB(db);
  const config: GoalCliFixtureConfig = { ...base, grants, sessionTicket: 'fixture-b-ticket',
    ...(temporal && { temporal: { address: temporal.address, namespace: temporal.namespace } }) };
  const first = receipt.parse(await succeed(createArgs, config));
  assert.deepEqual(first.event.path, path);
  assert.equal(first.event.eventId, command.eventId);
  assert.equal(first.event.commandId, command.commandId);
  assert.equal(first.event.scopeEpoch, 1);
  if (temporal) {
    assert.equal(first.delivery, 'sent');
    const workflowId = opaqueWorkflowId(workflowKey(fixtureDeployment.environmentId, path));
    const history = await temporal.client.workflow.getHandle(workflowId).fetchHistory();
    const start = history.events?.[0]?.workflowExecutionStartedEventAttributes;
    assert.equal(start?.workflowType?.name, WORKFLOW_TYPE);
    assert.equal(start?.taskQueue?.name, workflowQueues(fixtureDeployment.environmentId, productB).control);
    const wake = history.events?.find(row => row.workflowExecutionSignaledEventAttributes?.signalName === WAKE_SIGNAL)
      ?.workflowExecutionSignaledEventAttributes;
    const payload = wake?.input?.payloads?.[0];
    assert.ok(payload, 'the Product B workflow must have received the wake');
    assert.equal(defaultPayloadConverter.fromPayload(payload), first.event.sequence);
    return;
  }

  const replay = receipt.parse(await succeed(createArgs, config));
  assert.deepEqual(replay.event, first.event);
  const status = z.object({ commandRevision: z.number() }).parse(
    await succeed(['--scope', JSON.stringify(productB), 'status', path.goalId], config));
  assert.equal(status.commandRevision, 1);
  await refuse(createArgs.slice(2), 'explicit_goal_scope_required', config);
  const wrongPath = { ...path, scope: gogo };
  const wrongCommand = { ...command, path: wrongPath, goal: { ...command.goal, path: wrongPath } };
  await refuse(['--scope', JSON.stringify(gogo), 'create', JSON.stringify(wrongCommand)], 'invalid_principal_binding', config);

  await withConnection(db, async sql => {
    assert.deepEqual((await sql.query('SELECT scope_id,goal_id FROM v2.goals WHERE goal_id=$1', [path.goalId])).rows,
      [{ scope_id: scopeKey(productB), goal_id: path.goalId }]);
    assert.deepEqual((await sql.query(`SELECT scope_id,actor_id,principal_id,role,session_id FROM v2.policy_decisions
      WHERE operation='goal.create' AND outcome='allow' AND command_id=$1`, [command.commandId])).rows,
    [{ scope_id: scopeKey(productB), actor_id: subject.actorId, principal_id: subject.principalId,
      role: 'owner', session_id: 'cli-b-session' }]);
    const events = await sql.query('SELECT body FROM v2.outbox WHERE goal_id=$1', [path.goalId]);
    assert.deepEqual(events.rows.map(row => EventSchema.parse(row.body)), [first.event]);
  });
}

async function provisionProductB(db: ConnectionPool) {
  return provisionCliOwner(db, productB, subject, 'fixture-b-ticket', [path.goalId], true);
}

async function provisionCliOwner(db: ConnectionPool, scope: GoalPath['scope'], identity: typeof subject,
  ticket: GoalCliFixtureConfig['sessionTicket'], goalIds: readonly string[], defaultGrant = false) {
  const session = sessions[ticket];
  const context = createTrustedAdapter(() => ({
    version: 1, channel: 'cli', authenticatedActorId: identity.actorId, boundScope: scope, scopeEpoch: 1, sessionId: session.sessionId,
    selectedPrincipal: { version: 1, scope, subject: identity, role: 'owner' },
  }))(null);
  const grants: GoalCliFixtureConfig['grants'] = {};
  await provision(db, async sql => {
    for (const candidate of [organization, workspace, gogo, { ...organization, workspaceId: productB.workspaceId }, productB]) {
      await sql.query(`INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)
        ON CONFLICT DO NOTHING`, scopeParts(candidate));
    }
    await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$3,'owner',1,ARRAY['planning','command','execution']::v2.id[],ARRAY['command','goal_read'])`,
    [scopeKey(scope), identity.principalId, identity.actorId]);
    await sql.query(`INSERT INTO v2.identity_bindings(channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('cli',$1,$2,$3,$4,1,true)`, [sha256(session.externalId), identity.actorId, scopeKey(scope), identity.principalId]);
    for (const goalId of goalIds) for (const action of ['create', 'read', 'control'] as const) {
      if (defaultGrant && action === 'control') continue;
      const operation = action === 'control' ? 'goal.control.owner' : 'goal.' + action;
      const ref = { grantId: canonicalDigest({ operation, goalId }), revision: 1, revokeEpoch: 1 };
      const grant: Extract<Grant, { kind: 'direct' }> = { ...ref, version: 1, kind: 'direct', grantor: identity, grantee: identity,
        granteeScope: scope, policyVersion: 'goal-cli-fixture', issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2300-01-01T00:00:00Z',
        delegationAllowed: false, capability: { version: 1, capabilityId: ref.grantId, action, purpose: action === 'control' ? 'execution' : 'planning',
          exportAllowed: false, resource: { kind: 'goal', scope, resourceId: goalId } } };
      await storeGrant(sql, grant, context);
      grants[defaultGrant ? operation : operation + ':' + goalId] = ref;
    }
  });
  return grants;
}

const explicitReceipt = z.object({
  event: EventSchema,
  requestReceipt: z.object({ requestId: z.string(), requestRevision: z.number(), inputDigest: digest,
    parentDigest: digest.nullable(), commandId: z.string() }),
});
const statusReceipt = z.object({ goalId: z.string(), logicalRunId: z.string(), commandRevision: z.number(),
  legacyPilotRunId: z.string().nullable(), temporalRunId: z.uuid().nullable(), claimRequestId: z.string().nullable(),
  attemptId: z.string().nullable() });

export async function requestIdentityCliCase(db: ConnectionPool, base: BaseConfig,
  temporal?: NonNullable<GoalCliFixtureConfig['temporal']> & { client: Client }) {
  const a = { scope: productB, goalId: 'request-a' };
  const retryPath = { ...a, goalId: 'request-a-provisional' };
  const b = { ...a, goalId: 'request-b' };
  const siblingOwner = { actorId: 'request-sibling-human', principalId: 'request-sibling-owner' };
  const sibling = { scope: gogo, goalId: 'request-sibling' };
  const legacy = { ...a, goalId: 'request-legacy' };
  const config: GoalCliFixtureConfig = { ...base, sessionTicket: 'fixture-b-ticket',
    grants: await provisionCliOwner(db, productB, subject, 'fixture-b-ticket', [a.goalId, retryPath.goalId, b.goalId, legacy.goalId]),
    ...(temporal && { temporal: { address: temporal.address, namespace: temporal.namespace } }) };
  const args = (scope: GoalPath['scope'], verb: string, value: unknown) =>
    ['--scope', JSON.stringify(scope), verb, typeof value === 'string' ? value : JSON.stringify(value)];
  const create = (target: GoalPath, delivery: string, owner = subject) => ({
    ...command, commandId: delivery, eventId: delivery, correlationId: delivery, path: target,
    goal: { ...command.goal, path: target, owner },
  });
  const request = { requestNamespace: 'cli', requestId: 'weekly-summary', requestRevision: 1 };
  const explicit = (target: GoalPath, delivery: string, requestId = request.requestId, owner = subject) =>
    ({ ...create(target, delivery, owner), request: { ...request, requestId } });
  const status = async (target: GoalPath) => statusReceipt.parse(await succeed(args(target.scope, 'status', target.goalId), config));
  const logicalId = (target: GoalPath) => opaqueWorkflowId(workflowKey(fixtureDeployment.environmentId, target));

  const withCommands = async <T>(use: (commands: Commands, context: Awaited<ReturnType<PrincipalBroker<undefined>['resolve']>>) => Promise<T>) => {
    const app = postgresPool(base.postgresUri, 1);
    try {
      const principals = new PrincipalBroker(app, { head: () => Promise.resolve(base.head) }, fixtureDeployment,
        () => Promise.resolve({ channel: 'cli' as const, ...sessions['fixture-b-ticket'] }));
      const context = await principals.resolve(undefined, productB);
      const commands = new Commands(principals.transactions, { gate: new PolicyGate(principals),
        grant: (_ctx, req) => Promise.resolve(config.grants[req.operation + ':' + req.resource.resourceId]) }, emptyGoalIntake);
      return await use(commands, context);
    } finally {
      await app.end();
    }
  };

  if (!temporal) {
    const oldGoal = receipt.parse(await succeed(args(productB, 'create', create(legacy, 'legacy-unbound')), config));
    await migrate(db);
    assert.deepEqual(await status(legacy), { goalId: legacy.goalId, logicalRunId: logicalId(legacy), commandRevision: 1,
      legacyPilotRunId: null, temporalRunId: null, claimRequestId: null, attemptId: null });
    assert.deepEqual(receipt.parse(await succeed(args(productB, 'create', create(legacy, 'legacy-unbound')), config)).event, oldGoal.event);
  }

  const [lost, first] = await Promise.all([
    invoke(args(productB, 'create', explicit(a, 'request-delivery-1')), config),
    succeed(args(productB, 'create', explicit(retryPath, 'request-delivery-2')), config).then(value => explicitReceipt.parse(value)),
  ]);
  assert.equal(lost.status, 0, lost.stderr + lost.diagnostics);
  // The first caller discards its ACK. A new process retries with new delivery identifiers.
  const replay = explicitReceipt.parse(await succeed(args(productB, 'create', explicit(a, 'request-delivery-3')), config));
  assert.deepEqual(replay, first);
  const independent = explicitReceipt.parse(await succeed(args(productB, 'create', explicit(b, 'request-delivery-4', 'weekly-summary-again')), config));
  assert.deepEqual(independent.event.path, b);
  assert.notEqual(first.event.path.goalId, independent.event.path.goalId);
  assert.deepEqual(explicitReceipt.parse(await succeed(args(productB, 'create', explicit(b, 'request-delivery-5', 'weekly-summary-again')), config)), independent);
  assert.deepEqual(explicitReceipt.parse(await succeed(args(productB, 'create', explicit(a, 'request-delivery-6')), config)), first);
  assert.notEqual((await status(first.event.path)).logicalRunId, (await status(b)).logicalRunId);
  const counts = () => withConnection(db, async sql => (await sql.query(`SELECT
    (SELECT count(*)::int FROM v2.request_bindings WHERE scope_id=$1 AND request_namespace='cli') AS bindings,
    (SELECT count(*)::int FROM v2.request_revisions WHERE scope_id=$1 AND request_namespace='cli') AS revisions,
    (SELECT count(*)::int FROM v2.goals WHERE scope_id=$1 AND goal_id=ANY($2::text[])) AS goals,
    (SELECT count(*)::int FROM v2.inbox WHERE scope_id=$1 AND goal_id=ANY($2::text[]) AND body->>'sequence'='1') AS created,
    (SELECT count(*)::int FROM v2.outbox WHERE scope_id=$1 AND goal_id=ANY($2::text[]) AND workflow_control->>'kind'='create') AS outbox`,
  [scopeKey(productB), [a.goalId, retryPath.goalId, b.goalId]])).rows[0]);
  assert.deepEqual(await counts(), { bindings: 2, revisions: 2, goals: 2, created: 2, outbox: 2 });

  const original = explicit(a, 'request-conflict');
  const change = { ...original, goal: { ...original.goal, objective: original.goal.objective + ' with a different scope of work' },
    request: { ...original.request, inputDigest: first.requestReceipt.inputDigest } };
  await refuse(args(productB, 'create', change), 'idempotency_conflict', config);
  assert.deepEqual(await counts(), { bindings: 2, revisions: 2, goals: 2, created: 2, outbox: 2 });

  if (temporal) {
    const ids = [logicalId(first.event.path), logicalId(b)];
    for (const workflowId of ids) {
      const handle: WorkflowHandle = temporal.client.workflow.getHandle(workflowId);
      const history = await handle.fetchHistory();
      assert.equal(history.events?.filter(event => event.workflowExecutionStartedEventAttributes).length, 1);
      const { runId } = await handle.describe();
      assert.equal(history.events?.[0]?.workflowExecutionStartedEventAttributes?.firstExecutionRunId, runId);
      assert.equal((await status(workflowId === ids[0] ? first.event.path : b)).logicalRunId, workflowId);
    }
    const discarded = first.event.path.goalId === a.goalId ? retryPath : a;
    await assert.rejects(temporal.client.workflow.getHandle(logicalId(discarded)).describe(), { name: 'WorkflowNotFoundError' });
    return;
  }

  const successor = (name: string) => ({ requestNamespace: request.requestNamespace, requestId: request.requestId, path: first.event.path, commandId: 'revise-' + name,
    expectedRequestRevision: 1, parentDigest: first.requestReceipt.inputDigest, objective: 'Prepare weekly summary for ' + name });
  const proposals = ['engineering', 'operations'].map(successor);
  const contenders = await Promise.all(proposals.map(proposal => invoke(args(productB, 'revise', proposal), config)));
  const winner = contenders.findIndex(result => result.status === 0);
  assert.notEqual(winner, -1, contenders.map(result => result.stderr).join('\n'));
  assert.equal(contenders[1 - winner]?.status, 1);
  assert.match(contenders[1 - winner]!.stderr, /idempotency_conflict/u);
  const accepted = explicitReceipt.parse(JSON.parse(contenders[winner]!.stdout.trimEnd().split('\n').at(-1)!));
  assert.equal(accepted.requestReceipt.requestRevision, 2);
  const revised = { ...proposals[winner]!, commandId: 'revise-retry' };
  assert.deepEqual(explicitReceipt.parse(await succeed(args(productB, 'revise', revised), config)), accepted);
  assert.equal((await status(first.event.path)).commandRevision, 1);
  assert.deepEqual(await counts(), { bindings: 2, revisions: 3, goals: 2, created: 2, outbox: 2 });

  const siblingConfig: GoalCliFixtureConfig = { ...base, sessionTicket: 'fixture-owner-ticket',
    grants: await provisionCliOwner(db, gogo, siblingOwner, 'fixture-owner-ticket', [sibling.goalId, first.event.path.goalId]) };
  const peer = explicitReceipt.parse(await succeed(args(gogo, 'create', explicit(sibling, 'request-sibling-delivery', request.requestId, siblingOwner)), siblingConfig));
  assert.deepEqual(peer.event.path, sibling);
  await refuse(args(gogo, 'status', first.event.path.goalId), 'goal_unavailable', siblingConfig);
  await refuse(args(gogo, 'create', explicit(first.event.path, 'request-cross-create', request.requestId, siblingOwner)), 'invalid_or_stale_scope', siblingConfig);
  await refuse(args(gogo, 'revise', revised), 'invalid_or_stale_scope', siblingConfig);
  assert.deepEqual(await counts(), { bindings: 2, revisions: 3, goals: 2, created: 2, outbox: 2 });

  // A committed Owner cancel is visible in the outbox before the workflow projects it.
  await withCommands((commands, context) => commands.execute(context, {
    kind: 'goal_control', path: b, expectedRevision: 1, commandId: 'cancel-request-b',
    eventId: 'cancel-request-b', correlationId: 'cancel-request-b',
    control: { kind: 'cancel', confirmed: true, reason: independent.event.reference },
  }, fixtureDeployment.environmentId));
  // The workflow-owned completion fence is durable even while projection is pending.
  await withConnection(db, sql => sql.query(`UPDATE v2.goal_heads SET workflow_terminal_pending=true
    WHERE (scope_id,goal_id)=($1,$2)`, [...goalKey(first.event.path)]));
  await refuse(args(productB, 'revise', { ...revised, expectedRequestRevision: 2,
    parentDigest: accepted.requestReceipt.inputDigest, objective: 'A terminal successor' }), 'goal_terminal', config);
  await refuse(args(productB, 'revise', { ...successor('support'), path: b, requestId: independent.requestReceipt.requestId,
    parentDigest: independent.requestReceipt.inputDigest }), 'goal_terminal', config);
  assert.deepEqual(explicitReceipt.parse(await succeed(args(productB, 'revise', revised), config)), accepted);
  assert.deepEqual(await counts(), { bindings: 2, revisions: 3, goals: 2, created: 2, outbox: 2 });
}

const checkpointCliReceipt = z.object({
  digest, manifest: z.looseObject({ goalPath: z.object({ goalId: z.string() }).passthrough(), logicalRunId: z.string(),
    schemaVersion: z.literal(1), requestRevision: z.literal(1), sequence: z.number(), parentDigest: digest.nullable(), cutoff: digest,
    planDigest: digest.nullable(), refs: z.array(z.looseObject({ source: z.string(), key: z.array(z.string()), digest, provenance: digest })) }),
  projection: z.object({ phase: z.string(), firstPendingStep: z.string().nullable(), receipts: z.array(z.object({ key: z.array(z.string()) })),
    budget: z.object({ reservations: z.number(), settlements: z.number(), bookedMicros: z.number(),
      costs: z.array(z.object({ invocationId: z.string(), cost: z.looseObject({ amount: z.string().optional() }) })) }) }),
});

async function seedCheckpointTurns(db: ConnectionPool, target: GoalPath, plan: string, slots: readonly string[], generation = 1) {
  const keys = [...goalKey(target)];
  const reservedAt = '2026-01-01T00:00:00Z';
  const expiresAt = '2026-01-01T00:01:00Z';
  const envelope = [canonicalDigest('pilot envelope'), canonicalDigest('pinned runtime')];
  const worker = ['pilot-worker-actor', 'pilot-worker'];
  const window = 'checkpoint-window';
  const micros = reasoningApiReserveMicros(ROUTES.synthesis);
  await withConnection(db, client => transaction(client, async sql => {
    if (slots.includes('planner')) {
      if (generation === 1) await sql.query(`INSERT INTO v2.reasoning_windows
        (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane,reserved_micros,calls)
        VALUES ($1,$2,$3,$4,5,$5,'g3',$5,1)`, [keys[0], window, reservedAt, expiresAt, micros]);
      await sql.query(`INSERT INTO v2.pilot_planning_envelopes
        (scope_id,goal_id,actor_id,principal_id,revision,envelope_digest,manifest_digest) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [...keys, ...worker, generation, ...envelope]);
    }
    for (const slot of slots) {
      const planner = slot === 'planner';
      const role = planner ? 'synthesis' : 'challenger';
      const route = ROUTES[role];
      const requested = { provider: route.provider, family: route.family, model: route.model };
      const suffix = generation === 1 ? slot : `${generation}-${slot}`;
      const invocationId = 'checkpoint-' + suffix;
      const responseId = 'response-' + suffix;
      const invocation = {
        version: 1, invocationId, scope: target.scope, brainId: null,
        work: { kind: 'planning', goalId: target.goalId, planningWorkId: invocationId },
        agentRole: role, phase: planner ? 'plan' : 'critique', issueId: null, traceId: invocationId,
        correlationId: invocationId, costCenterId: 'checkpoint', billingAccountId: 'checkpoint-account',
        requested, route: route.ledger, reservedAt,
      } as const;
      const usage = settlement(invocation, {
        raw: planner ? { source: 'provider', eventId: responseId, sourceVersion: 'openrouter-chat-v1', usage: {} }
          : { source: 'claude_result', eventId: responseId, usage: {} },
        served: requested, servedSource: 'provider_reported', providerRequestId: planner ? responseId : null,
      }, true, planner ? 0.01 : undefined);
      await appendUsage(sql, { version: 1, kind: 'reservation', invocation,
        recordId: invocationId + '-reservation', recordedAt: reservedAt }, target);
      await sql.query('INSERT INTO v2.g3_reservations VALUES ($1,$2,$3,$4)',
        [keys[0], invocationId, window, planner ? micros : 0]);
      await appendUsage(sql, usage, target);
      const observation = { keyId: 'fixture-key', digest: canonicalDigest(usage), ciphertext: Buffer.from(responseId).toString('base64') };
      const fence = canonicalDigest('planning workflow fence');
      if (planner) {
        const author = { planDigest: plan, outputDigest: canonicalDigest('candidate'),
          observationDigest: observation.digest, invocationId, providerRequestId: responseId };
        await sql.query(`INSERT INTO v2.pilot_planner_turns (scope_id,goal_id,actor_id,principal_id,revision,envelope_digest,
          manifest_digest,invocation_id,lease_id,fence_digest,started_at,lease_expires_at,observation,author)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8,$9,$10,$11,$12,$13)`,
        [...keys, ...worker, generation, ...envelope, invocationId, fence, reservedAt, expiresAt, observation, author]);
        await sql.query(`INSERT INTO v2.pilot_critique_runs (scope_id,goal_id,actor_id,principal_id,revision,
          envelope_digest,manifest_digest,plan_digest) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
        [...keys, ...worker, generation, ...envelope, plan]);
      } else {
        await sql.query(`INSERT INTO v2.pilot_critic_turns (scope_id,goal_id,actor_id,principal_id,plan_digest,slot,
          turn_id,request_digest,invocation_id,lease_id,fence_digest,started_at,lease_expires_at,lease_closed,observation,session_id)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9,$10,$11,$12,true,$13,$14)`,
        [...keys, ...worker, plan, slot, canonicalDigest({ plan, slot }), canonicalDigest({ slot }), invocationId, fence,
          reservedAt, expiresAt, observation, responseId]);
      }
    }
  }));
}

async function seedCheckpointVerdicts(db: ConnectionPool, target: GoalPath, plan: string, slots: readonly string[]) {
  await withConnection(db, client => transaction(client, async sql => {
    for (const slot of slots) {
      await sql.query(`INSERT INTO v2.plan_critique_entries
        (scope_id,goal_id,plan_id,plan_digest,entry_id,attested,body) VALUES ($1,$2,'checkpoint-plan',$3,$4,true,$5)`,
      [...goalKey(target), plan, slot, { kind: 'verdict', slot, sessionId: 'response-' + slot,
        invocationId: 'checkpoint-' + slot, requestDigest: canonicalDigest({ slot }) }]);
    }
  }));
}

async function seedCheckpointAdjustments(db: ConnectionPool, target: GoalPath) {
  await withConnection(db, client => transaction(client, async sql => {
    const charge = UsageLedgerRecordSchema.parse((await sql.query(`SELECT body FROM v2.usage_ledger
      WHERE (scope_id,invocation_id,kind)=($1,'checkpoint-planner','settlement')`, [goalKey(target)[0]])).rows[0]?.body);
    assert.equal(charge.kind, 'settlement');
    for (const [direction, amount] of [['debit', '0.004000000000000001'], ['credit', '0.001']] as const) {
      await appendUsage(sql, { version: 1, invocation: charge.invocation, kind: 'adjustment',
        recordId: 'checkpoint-' + direction, adjustsRecordId: charge.recordId, reconciliationId: 'fixture-reconciliation',
        recordedAt: charge.recordedAt, sourceId: 'fixture-bill', sourceVersion: 'v1', billingPeriod: '2026-01',
        currency: 'USD', direction, amount, revision: 1 }, target);
    }
  }));
}

export async function runCheckpointCliCase(db: ConnectionPool, base: BaseConfig, scenario?: 'legacy-upgrade' | 'successor-generation') {
  const upgradeLegacyTurns = scenario === 'legacy-upgrade';
  const alias = 'pilot-lifecycle-checkpoint';
  const goalId = 'g5-' + canonicalDigest({ scope: productB, runId: alias });
  const target = { scope: productB, goalId };
  const config: GoalCliFixtureConfig = { ...base, sessionTicket: 'fixture-b-ticket',
    grants: await provisionCliOwner(db, productB, subject, 'fixture-b-ticket', [goalId]) };
  const args = ['--scope', JSON.stringify(productB)];
  const created = receipt.parse(await succeed([...args, 'create', JSON.stringify({
    ...command, path: target, goal: { ...command.goal, path: target },
  })], config)).event;
  if (upgradeLegacyTurns) await applyHistoricalMigrations(db, '0068_run_renewal.sql');
  else await migrate(db);
  const status = statusReceipt.parse(await succeed([...args, 'status', goalId], config));
  assert.equal(status.goalId, goalId);
  assert.equal(status.legacyPilotRunId, null);
  const readArgs = [...args, 'checkpoint-read', alias];
  const read = () => succeed(readArgs, config);
  const first = await read();
  const checkpoint = checkpointCliReceipt.parse(first);
  assert.equal(checkpoint.manifest.goalPath.goalId, goalId);
  assert.equal(checkpoint.manifest.logicalRunId, status.logicalRunId);
  assert.equal(checkpoint.manifest.planDigest, null);
  assert.equal(checkpoint.projection.phase, 'intake');
  assert.equal(checkpoint.projection.firstPendingStep, 'planner');

  const env = fixtureDeployment.environmentId;
  const snapshot = () => withConnection(db, async sql => (await sql.query(`SELECT
    (SELECT count(*)::int FROM v2.run_checkpoints) AS checkpoints,
    (SELECT count(*)::int FROM v2.run_checkpoint_outbox) AS checkpoint_receipts,
    (SELECT count(*)::int FROM v2.request_bindings) AS bindings,
    (SELECT count(*)::int FROM v2.request_revisions) AS revisions,
    (SELECT count(*)::int FROM v2.policy_decisions) AS decisions,
    (SELECT jsonb_agg(to_jsonb(h) ORDER BY h.goal_id) FROM v2.goal_heads h) AS heads,
    (SELECT count(*)::int FROM v2.usage_reservations) AS reservations,
    (SELECT count(*)::int FROM v2.usage_ledger) AS ledger,
    (SELECT count(*)::int FROM v2.outbox) AS outbox`)).rows[0]!);
  const before = await snapshot();
  assert.deepEqual(await read(), first);
  assert.deepEqual(await snapshot(), before);
  assert.equal(before.checkpoints, 0);
  assert.equal(before.bindings, 0);

  // Write-side authority uses the real scoped production broker with the app login.
  const { commitRunCheckpoint } = await import('../../src/persistence/run-checkpoint.ts');
  const appPool = postgresPool(base.postgresUri, 2);
  try {
    const principals = new PrincipalBroker(appPool, { head: () => Promise.resolve(base.head) }, fixtureDeployment,
      () => Promise.resolve({ channel: 'cli' as const, ...sessions['fixture-b-ticket'] }));
    const context = await principals.resolve(undefined, productB);
    const policy = { gate: new PolicyGate(principals),
      grant: (_ctx: unknown, req: { operation: string; resource: { resourceId: string } }) =>
        Promise.resolve(config.grants[req.operation + ':' + req.resource.resourceId]) };
    const commit = (input: unknown) => commitRunCheckpoint(principals.transactions, policy, context, env, alias, input);
    const initial = { manifest: checkpoint.manifest, digest: checkpoint.digest };
    assert.deepEqual(await commit(initial), initial);

    const commands = new Commands(principals.transactions, policy, emptyGoalIntake);
    assert.deepEqual(await commands.bindLegacyPilotRequest(context, target, env, alias), created);
    const bound = statusReceipt.parse(await succeed([...args, 'status', goalId], config));
    assert.equal(bound.legacyPilotRunId, alias);
    const plan = canonicalDigest('pilot candidate');
    await seedCheckpointTurns(db, target, plan, ['planner']);
    const ordinaryUsage = () => principals.transactions.run(context, { purpose: 'planning', action: 'read' },
      sql => sql.query('SELECT record_id FROM v2.usage_ledger WHERE invocation_id=$1', ['checkpoint-planner']));
    assert.deepEqual((await ordinaryUsage()).rows, []);
    const planned = checkpointCliReceipt.parse(await read());
    assert.deepEqual((await ordinaryUsage()).rows, []);
    assert.equal(planned.manifest.planDigest, plan);
    assert.equal(planned.projection.phase, 'critiquing');
    assert.equal(planned.projection.firstPendingStep, 'ba');
    assert.equal(planned.projection.receipts.length, 1);

    await seedCheckpointTurns(db, target, plan, ['ba']);
    const baSettled = checkpointCliReceipt.parse(await read());
    assert.equal(baSettled.projection.receipts.length, 2);
    await seedCheckpointVerdicts(db, target, plan, ['ba']);
    const partial = checkpointCliReceipt.parse(await read());
    assert.equal(partial.projection.firstPendingStep, 'architecture');
    assert.equal(partial.projection.receipts.length, 2);
    assert.equal(partial.manifest.parentDigest, initial.digest);
    const next = { manifest: partial.manifest, digest: partial.digest };
    await assert.rejects(commit({ manifest: planned.manifest, digest: planned.digest }), /run_checkpoint_conflict/u);
    assert.deepEqual(await Promise.all([commit(next), commit(next)]), [next, next]);
    assert.deepEqual(await commit(initial), initial);
    assert.equal((await snapshot()).checkpoints, 2);
    assert.equal((await snapshot()).checkpoint_receipts, 2);

    if (upgradeLegacyTurns) {
      const beforeUpgrade = await read();
      await migrate(db);
      assert.deepEqual(await read(), beforeUpgrade);
      assert.deepEqual(await commit(next), next);
      return;
    }

    if (scenario === 'successor-generation') {
      const successor = canonicalDigest('pilot successor candidate');
      await seedCheckpointTurns(db, target, successor, ['planner', 'ba'], 4);
      const latest = checkpointCliReceipt.parse(await read());
      assert.equal(latest.manifest.logicalRunId, partial.manifest.logicalRunId);
      assert.equal(latest.manifest.parentDigest, next.digest);
      assert.equal(latest.manifest.planDigest, successor);
      assert.equal(latest.projection.firstPendingStep, 'ba');
      assert.equal(latest.projection.budget.reservations, 4);
      assert.equal(latest.projection.budget.settlements, 4);
      assert.equal(latest.projection.budget.bookedMicros, 2 * reasoningApiReserveMicros(ROUTES.synthesis));
      for (const ref of partial.manifest.refs.filter(ref => ref.source.startsWith('pilot_') || ref.source === 'usage_ledger')) {
        assert.ok(latest.manifest.refs.some(current => canonicalDigest(current) === canonicalDigest(ref)));
      }
      assert.equal(latest.manifest.refs.filter(ref => ref.source === 'pilot_critic_turns').length, 2);
      assert.deepEqual(await commit({ manifest: latest.manifest, digest: latest.digest }), { manifest: latest.manifest, digest: latest.digest });
      assert.deepEqual(await commit(next), next);
      return;
    }

    await seedCheckpointTurns(db, target, plan, disciplines.slice(1));
    await seedCheckpointVerdicts(db, target, plan, disciplines.slice(1));
    await seedCheckpointAdjustments(db, target);
    const settledBefore = await snapshot();
    const settledRaw = await read();
    const settled = checkpointCliReceipt.parse(settledRaw);
    assert.equal(settled.projection.receipts.length, 5);
    assert.equal(settled.projection.budget.reservations, 5);
    assert.equal(settled.projection.budget.settlements, 5);
    assert.equal(settled.projection.budget.bookedMicros, reasoningApiReserveMicros(ROUTES.synthesis));
    assert.deepEqual(await read(), settledRaw);
    assert.deepEqual(await snapshot(), settledBefore);

    const { schemaVersion, sequence, parentDigest, cutoff, ...source } = settled.manifest;
    assert.equal(canonicalDigest(source), cutoff);
    const runtimePin = source.refs.findIndex(ref => ref.source === 'pilot_planning_envelopes');
    assert.ok(runtimePin >= 0);
    for (const property of ['key', 'digest', 'provenance'] as const) {
      const refs = source.refs.map((ref, i) => i === runtimePin
        ? { ...ref, [property]: property === 'key' ? ['other-pin'] : canonicalDigest('other-pin') } : ref);
      const tampered = { ...source, refs };
      const manifest = { ...tampered, schemaVersion, sequence, parentDigest, cutoff: canonicalDigest(tampered) };
      await assert.rejects(commit({ manifest, digest: canonicalDigest(manifest) }), /run_checkpoint_conflict/u);
    }
    const swapParent = (from: string, to: typeof partial.manifest) =>
      withConnection(db, client => transaction(client, async sql => {
        const keys = [...goalKey(target), partial.manifest.sequence];
        const { rows: [old] } = await sql.query(`DELETE FROM v2.run_checkpoint_outbox
          WHERE (scope_id,goal_id,sequence,manifest_digest)=($1,$2,$3,$4) RETURNING to_jsonb(run_checkpoint_outbox) AS row`,
        [...keys, from]);
        assert.ok(old);
        const changed = canonicalDigest(to);
        await sql.query(`UPDATE v2.run_checkpoints SET manifest=$4,manifest_digest=$5
          WHERE (scope_id,goal_id,sequence)=($1,$2,$3)`, [...keys, to, changed]);
        await sql.query(`INSERT INTO v2.run_checkpoint_outbox SELECT (jsonb_populate_record(NULL::v2.run_checkpoint_outbox,
          $1::jsonb || jsonb_build_object('manifest_digest',$2::text,'source_cutoff',$3::text))).*`, [old.row, changed, to.cutoff]);
      }));
    const { schemaVersion: parentVersion, sequence: parentSequence, parentDigest: prior,
      cutoff: parentCutoff, ...parentState } = partial.manifest;
    assert.equal(canonicalDigest(parentState), parentCutoff);
    const runtimeRef = parentState.refs.find(ref => ref.source === 'pilot_planning_envelopes');
    assert.ok(runtimeRef);
    const parentRefs = parentState.refs.map(ref => ref === runtimeRef
      ? { ...ref, digest: canonicalDigest('wrong runtime pin'), provenance: canonicalDigest('wrong provenance') } : ref);
    assert.ok(parentState.refs.some(ref => ref.source === 'pilot_planner_turns'));
    for (const refs of [parentRefs, parentState.refs.filter(ref => ref !== runtimeRef)]) {
      const altered = { ...parentState, refs };
      const forged = { ...altered, schemaVersion: parentVersion, sequence: parentSequence,
        parentDigest: prior, cutoff: canonicalDigest(altered) };
      await swapParent(partial.digest, forged);
      await refuse(readArgs, 'run_checkpoint_source_mismatch', config);
      await swapParent(canonicalDigest(forged), partial.manifest);
    }

    assert.deepEqual({
      'F-01 settled BA': baSettled.projection.firstPendingStep,
      'F-03 unpublished plan': settled.projection.firstPendingStep,
      'F-04 adjusted cost': settled.projection.budget.costs.find(row => row.invocationId === 'checkpoint-planner')?.cost.amount,
    }, {
      'F-01 settled BA': 'ba',
      'F-03 unpublished plan': 'publish',
      'F-04 adjusted cost': '0.013000000000000001',
    });

    const wrongParent = { ...settled.manifest, parentDigest: initial.digest };
    await assert.rejects(commit({ manifest: wrongParent, digest: canonicalDigest(wrongParent) }), /run_checkpoint_conflict/u);
    const wrongVersion = { ...settled.manifest, schemaVersion: 2 };
    await assert.rejects(commit({ manifest: wrongVersion, digest: canonicalDigest(wrongVersion) }), /run_checkpoint_version_unsupported/u);

    const other: GoalCliFixtureConfig = { ...base, sessionTicket: 'fixture-owner-ticket',
      grants: await provisionCliOwner(db, productB, { actorId: 'other-actor', principalId: 'other-owner' }, 'fixture-owner-ticket', []) };
    const denied = await invoke(readArgs, other);
    assert.equal(denied.status, 1);
    assert.doesNotMatch(denied.stdout, /^\{/m);
    assert.ok(!denied.stderr.includes(goalId) && !denied.stderr.includes(settled.digest));

    // A newer writer can publish a future schema in the same lineage.
    const futureDigest = canonicalDigest(wrongVersion);
    const keys = [...goalKey(target), sequence, futureDigest];
    await withConnection(db, client => transaction(client, async sql => {
      await sql.query(`INSERT INTO v2.run_checkpoints
        (scope_id,goal_id,sequence,manifest_digest,parent_digest,schema_version,manifest)
        VALUES ($1,$2,$3,$4,$5,2,$6)`, [...keys, parentDigest, wrongVersion]);
      await sql.query(`INSERT INTO v2.run_checkpoint_outbox
        (scope_id,goal_id,sequence,manifest_digest,actor_id,principal_id,source_cutoff) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [...keys, subject.actorId, subject.principalId, cutoff]);
    }));
    await refuse(readArgs, 'run_checkpoint_version_unsupported', config);
  } finally {
    await appPool.end();
  }
}

export async function ownerGoalCliCase(db: ConnectionPool, target: GoalPath, expectedDigest: string,
  config: Omit<GoalCliFixtureConfig, 'sessionTicket'>) {
  const ownerConfig: GoalCliFixtureConfig = { ...config, sessionTicket: 'fixture-owner-ticket' };
  const prefix = ['--scope', JSON.stringify(target.scope)];
  const card = z.object({ reviewId: z.uuid(), confirmationDigest: digest, status: z.object({ phase: z.string() }) })
    .parse(await succeed([...prefix, 'review', target.goalId], ownerConfig));
  assert.equal(card.status.phase, 'awaiting_approval');
  assert.equal(card.confirmationDigest, expectedDigest);
  const approveArgs = [...prefix, 'approve', target.goalId, card.reviewId];
  const wrongDigest = sha256(card.confirmationDigest);
  assert.notEqual(wrongDigest, card.confirmationDigest);
  const refusal = await refuse([...approveArgs, wrongDigest], 'denied', ownerConfig);
  const key = [scopeKey(target.scope), target.goalId];
  await withConnection(db, async sql => {
    assert.deepEqual((await sql.query(`SELECT operation,code FROM v2.policy_decisions WHERE decision_id=$1`,
      [refusal.decisionId])).rows, [{ operation: 'owner_review.respond', code: 'policy_sql_recheck_denied' }]);
    assert.deepEqual((await sql.query(`SELECT h.workflow_phase FROM v2.owner_reviews r JOIN v2.goal_heads h USING (scope_id,goal_id)
      LEFT JOIN v2.owner_review_responses s USING (scope_id,goal_id,review_id)
      WHERE (r.scope_id,r.goal_id,r.review_id)=($1,$2,$3) AND s.review_id IS NULL`, [...key, card.reviewId])).rows,
    [{ workflow_phase: 'awaiting_approval' }]);
    assert.equal((await sql.query(`SELECT 1 FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2) AND body->>'kind'='approval'`, key)).rowCount, 0);
  });

  const confirmedArgs = [...approveArgs, card.confirmationDigest];
  const { event } = receipt.parse(await succeed(confirmedArgs, ownerConfig));
  assert.equal(event.kind, 'approval');
  const retry = await refuse(confirmedArgs, 'denied', ownerConfig);
  const approval = await withConnection(db, async sql => {
    assert.deepEqual((await sql.query(`SELECT operation,outcome FROM v2.policy_decisions WHERE decision_id=$1`,
      [retry.decisionId])).rows, [{ operation: 'owner_review.respond', outcome: 'deny' }]);
    assert.equal((await sql.query(`SELECT 1 FROM v2.owner_review_responses
      WHERE (scope_id,goal_id,review_id)=($1,$2,$3)`, [...key, card.reviewId])).rowCount, 1);
    assert.equal((await sql.query(`SELECT 1 FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)`, key)).rowCount, 1);
    const events = await sql.query(`SELECT body FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2) AND body->>'kind'='approval'`, key);
    assert.deepEqual(events.rows.map(row => EventSchema.parse(row.body)), [event]);
    return sql.query(`SELECT a.plan_digest, r.body->>'approvalId' AS approval_id
      FROM v2.approvals a JOIN v2.owner_review_responses r USING (scope_id,goal_id)
      WHERE (a.scope_id,a.goal_id,r.review_id)=($1,$2,$3)`, [...key, card.reviewId]);
  });
  assert.deepEqual(approval.rows, [{ plan_digest: expectedDigest, approval_id: event.reference.evidenceId }]);
}
