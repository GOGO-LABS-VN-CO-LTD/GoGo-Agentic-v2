import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Client } from '@temporalio/client';
import { defaultPayloadConverter } from '@temporalio/common';
import { z } from 'zod';
import { canonicalize, sha256 } from '../../src/contracts/digests.ts';
import { EventSchema } from '../../src/contracts/domain.ts';
import type { Grant, GrantRef } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { digest } from '../../src/contracts/scope.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { migrate, postgresPool, scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { opaqueWorkflowId, workflowQueues } from '../../src/temporal/wire.ts';
import { WAKE_SIGNAL, WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import { gogo, organization, productB, workspace } from '../contracts/fixtures.ts';
import type { GoalCliFixtureConfig } from './goal-cli-host.ts';
import { fixtureDeployment, provision, seedDeployment, storeGrant } from './pg-fixture.ts';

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
  use: (db: ConnectionPool, uri: (base: string) => string) => Promise<void>) {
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
    await migrate(db);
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
  const context = createTrustedAdapter(() => ({
    version: 1, channel: 'cli', authenticatedActorId: subject.actorId, boundScope: productB, scopeEpoch: 1, sessionId: 'cli-b-session',
    selectedPrincipal: { version: 1, scope: productB, subject, role: 'owner' },
  }))(null);
  const grants: Partial<Record<'goal.create' | 'goal.read', GrantRef>> = {};
  await provision(db, async sql => {
    for (const scope of [organization, workspace, gogo, { ...organization, workspaceId: productB.workspaceId }, productB]) {
      await sql.query(`INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)
        ON CONFLICT DO NOTHING`, scopeParts(scope));
    }
    await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$3,'owner',1,ARRAY['planning','command']::v2.id[],ARRAY['command','goal_read'])`,
    [scopeKey(productB), subject.principalId, subject.actorId]);
    await sql.query(`INSERT INTO v2.identity_bindings(channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('cli',$1,$2,$3,$4,1,true)`, [sha256('cli-b-external'), subject.actorId, scopeKey(productB), subject.principalId]);
    for (const action of ['create', 'read'] as const) {
      const ref = { grantId: 'goal-cli-b-' + action, revision: 1, revokeEpoch: 1 };
      const grant: Extract<Grant, { kind: 'direct' }> = { ...ref, version: 1, kind: 'direct', grantor: subject, grantee: subject,
        granteeScope: productB, policyVersion: 'goal-cli-fixture', issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2300-01-01T00:00:00Z',
        delegationAllowed: false, capability: { version: 1, capabilityId: ref.grantId, action, purpose: 'planning',
          exportAllowed: false, resource: { kind: 'goal', scope: productB, resourceId: path.goalId } } };
      await storeGrant(sql, grant, context);
      grants[`goal.${action}`] = ref;
    }
  });
  return grants;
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
