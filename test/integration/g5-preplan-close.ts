import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { sign } from 'node:crypto';
import { access } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { Client, Connection } from '@temporalio/client';
import { msToTs } from '@temporalio/common/time';
import { NativeConnection, Worker } from '@temporalio/worker';
import { canonicalDigest, canonicalize } from '../../src/contracts/digests.ts';
import type { Grant, GrantRef } from '../../src/contracts/expansion.ts';
import { LifecycleRecordSchema } from '../../src/contracts/lifecycle.ts';
import type { PreplanGoalCloseClaims } from '../../src/contracts/preplan-goal-close.ts';
import { Commands, HeadSchema, goalKey, workflowKey } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import { postgresPool, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { goalWorkerOptions } from '../../src/temporal/worker.ts';
import { opaqueWorkflowId, workflowQueues } from '../../src/temporal/wire.ts';
import { STATE_QUERY, WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import { snapshotSchema } from '../../src/temporal/workflows/schema.ts';
import { pilotPlanPath } from '../../tools/g5-pilot-dispatch.ts';
import { identityResolver, readPilotSecret } from '../../tools/g5-pilot.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { evidence } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import type { pilotFiles } from './g5-pilot.ts';
import { provision, storeGrant } from './pg-fixture.ts';
import { withPilotTopology } from './temporal-topology.ts';

const exec = promisify(execFile);
export function assertCrashSignal(error: unknown) {
  assert.ok(error instanceof Error && 'signal' in error);
  assert.equal(error.signal, 'SIGKILL');
}

type DirectGrant = Extract<Grant, { kind: 'direct' }>;
export const preplanOptions = { skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 290_000 };

export async function eventually<T>(signal: AbortSignal, work: () => Promise<T | undefined>, timeout = 30_000): Promise<T> {
  const until = AbortSignal.any([signal, AbortSignal.timeout(timeout)]);
  for (;;) {
    until.throwIfAborted();
    const value = await work();
    if (value !== undefined) return value;
    await delay(75, undefined, { signal: until });
  }
}

export function preplanCase(t: TestContext, work: (fixture: Awaited<ReturnType<typeof preplanFixture>>) => Promise<void>) {
  return withPilotTopology(t, async ({ files, temporal, admin }) => {
    const config = { ...files.config, temporal };
    await files.run('commission', temporal);
    await work(await preplanFixture(t, config, files, admin, true));
  });
}

export async function preplanFixture(t: TestContext, config: PilotConfig, files: Awaited<ReturnType<typeof pilotFiles>>,
  admin: ConnectionPool, registerNamespace = false) {
  const dsn = async (path: string) => (await readPilotSecret(path)).toString();
  const app = postgresPool(await dsn(config.database.app), 4);
  const observer = postgresPool(await dsn(config.database.doctor), 1);
  const connection = Connection.lazy({ address: config.temporal.frontendAddress });
  const namespace = config.dispatch!.namespace;
  t.after(() => Promise.all([app.end(), observer.end(), connection.close()]));
  if (registerNamespace) {
    await connection.withDeadline(Date.now() + 10_000, () => connection.workflowService.registerNamespace({
      namespace, workflowExecutionRetentionPeriod: msToTs('1 day'),
    }));
  }
  const client = new Client({ connection, namespace });
  const journal = new FileDenialJournal(config.custody.directory, config.custody.witness, await readPilotSecret(config.custody.keyFile));
  const resolve = identityResolver(config, app, journal, observer);
  const owner = await resolve('owner');
  const worker = await resolve('worker');
  const subject = owner.context.principal.subject;
  const query = (statement: string, values: unknown[] = []) => withConnection(admin, sql => sql.query(statement, values));
  await query(`UPDATE v2.memberships SET purposes=ARRAY(SELECT DISTINCT unnest(purposes || ARRAY['planning','command','execution']::v2.id[])),
    privileges=ARRAY(SELECT DISTINCT unnest(privileges || ARRAY['command','jobs']::v2.id[]))
    WHERE scope_id=$1 AND actor_id IN ($2,$3)`,
  [goalKey({ scope: config.scope, goalId: 'fixture' })[0], subject.actorId, worker.context.principal.subject.actorId]);
  const grantRefs = new Map<string, GrantRef>();
  const policy: IngressPolicy = {
    gate: new PolicyGate(owner.broker),
    grant: (_context, { operation, resource }) => Promise.resolve(grantRefs.get(operation + '/' + resource.resourceId)),
  };
  const ownerDb = owner.broker.transactions;
  const ingress = new GoalIngress(ownerDb, new Commands(ownerDb, policy, emptyGoalIntake), client, config.environmentId, policy);
  const workerDb = worker.broker.transactions;
  const order = new GoalOrder(workerDb, worker.context, config.scope, new Commands(workerDb, policy, emptyGoalIntake));

  async function withWorker<T>(work: () => Promise<T>) {
    const native = await NativeConnection.connect({ address: config.temporal.frontendAddress });
    try {
      const poller = await Worker.create(goalWorkerOptions({ connection: native, namespace, buildId: 'g5-pilot',
        scope: config.scope, environmentId: config.environmentId, order, notifyWorkflow: () => Promise.resolve() }));
      return await poller.runUntil(work);
    } finally { await native.close(); }
  }

  async function create(runId: string, withControl = true) {
    const current = { ...config, dispatch: { ...config.dispatch!, runId } };
    const { scope, goalId } = pilotPlanPath(current, runId);
    const path = { scope, goalId };
    const keys = [...goalKey(path)];
    const goal = workflowKey(config.environmentId, path);
    const workflowId = opaqueWorkflowId(goal);
    const now = new Date();
    const makeGrant = (action: 'create' | 'control', purpose: 'planning' | 'execution'): DirectGrant => {
      const grantId = canonicalDigest({ path, action });
      return {
        version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0, policyVersion: config.rolePolicy.policyId,
        grantor: subject, grantee: subject, granteeScope: scope, issuedAt: new Date(now.getTime() - 1000).toISOString(),
        expiresAt: new Date(now.getTime() + 600_000).toISOString(), delegationAllowed: false,
        capability: { version: 1, capabilityId: grantId, action, purpose, resource: goalResource(path), exportAllowed: false },
      };
    };
    const createGrant = makeGrant('create', 'planning');
    const controlGrant = makeGrant('control', 'execution');
    await provision(admin, async sql => {
      await storeGrant(sql, createGrant, owner.context);
      if (withControl) await storeGrant(sql, controlGrant, owner.context);
    });
    grantRefs.set('goal.create/' + goalId, { grantId: createGrant.grantId, revision: 1, revokeEpoch: 0 });
    if (withControl) grantRefs.set('goal.control.owner/' + goalId, { grantId: controlGrant.grantId, revision: 1, revokeEpoch: 0 });
    const updateConfig = (value: PilotConfig) => files.file(runId + '.config.json', JSON.stringify(value));
    const configFile = await updateConfig(current);
    const { grantId, revision, revokeEpoch } = controlGrant;
    const grantFile = await files.file(runId + '.grant.json', JSON.stringify({ grantId, revision, revokeEpoch }));
    const handle = client.workflow.getHandle(workflowId);
    const head = async () => HeadSchema.parse((await query('SELECT * FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', keys)).rows[0]);
    const events = async () => (await query(`SELECT o.sequence::int,o.command_id,o.workflow_control,a.correlation_id,a.actor_id,a.principal_id
      FROM v2.outbox o JOIN v2.audit a USING (scope_id,goal_id,sequence,command_id)
      WHERE (o.scope_id,o.goal_id)=($1,$2) ORDER BY o.sequence`, keys)).rows;
    const commandId = canonicalDigest({ path, operation: 'fixture-create' });
    const created = await ingress.submit(owner.context, { kind: 'create_goal', path, expectedRevision: 0, commandId,
      eventId: commandId, correlationId: commandId, goal: { version: 1, path, owner: subject, environmentId: config.environmentId,
        phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Rehearse closing an unused pilot Goal', createdAt: now.toISOString() } });
    assert.equal(created.event.sequence, 1);
    await eventually(t.signal, async () => {
      const state = snapshotSchema.safeParse(await connection.withDeadline(Date.now() + 2_000, () =>
        handle.query<unknown>(STATE_QUERY)).catch(() => null)).data;
      return state?.cursor.sequence === 1 && !state.pending ? true : undefined;
    });
    const initial = await head();
    assert.equal(initial.workflow_sequence, 1);
    assert.ok(initial.workflow_lineage && initial.workflow_token);
    const claims: PreplanGoalCloseClaims = {
      version: 1, action: 'close-preplan-goal', path, owner: subject, environmentId: config.environmentId,
      workflowKey: goal, lineage: initial.workflow_lineage, generation: initial.recovery_generation,
      createCursor: { sequence: 1, token: initial.workflow_token },
      reason: { ...evidence, evidenceId: 'owner-ended-pilot' }, evidence: { ...evidence, evidenceId: 'owner-reviewed-empty-pilot' },
    };
    // Keep the lifecycle regression runnable against the base CLI before either new verb existed.
    const signClaims = (draft: PreplanGoalCloseClaims) =>
      sign(null, Buffer.from(canonicalize(draft.version, draft), 'utf8'), files.ownerKey.privateKey).toString('base64url');
    const proof = { claims, signature: signClaims(claims) };
    const closeFile = await files.file(runId + '.close-proof.json', JSON.stringify(proof));
    const proofDigest = canonicalDigest(proof);
    const makeProof = (overrides: Partial<PreplanGoalCloseClaims>, trusted = true) => {
      const next = { ...claims, ...overrides };
      return files.file(runId + '.modified.json', JSON.stringify({ claims: next, signature: trusted ? signClaims(next) : proof.signature }));
    };
    const launch = (input = closeFile, barrier?: string) => exec(process.execPath, ['--import', 'tsx', '--import',
      './test/integration/fixtures/g5-preplan-close-preload.ts', 'test/integration/g5-pilot-cli.ts',
      files.testPinPath, 'close-preplan-goal', configFile, goalId, input], {
      signal: t.signal, env: { ...process.env, G5_PILOT_WINDOW: undefined, G5_TEST_PREPLAN_GRANT: grantFile,
        G5_TEST_PREPLAN_BARRIER: barrier, G5_TEST_PREPLAN_GOAL: goal },
    });
    const close = async (input?: string) => JSON.parse((await launch(input)).stdout) as unknown;
    const startReasoning = (expectedRevision = 1) => ingress.submit(owner.context, {
      kind: 'goal_control', control: { kind: 'start_reasoning' }, commandId: 'reason-' + goalId,
      eventId: 'reason-' + goalId, correlationId: 'reason-' + goalId, path, expectedRevision,
    });
    const interrupt = async (sequence: number, after: boolean, verify: () => Promise<void>) => {
      const reached = join(files.directory, `${runId}-${sequence}-${after}.reached`);
      const barrier = await files.file(runId + '.barrier.json', JSON.stringify({ sequence, after, reached }));
      const run = launch(closeFile, barrier);
      const outcome = run.then(() => assert.fail('close returned before the activity barrier'), (error: unknown) => error);
      try {
        await eventually(t.signal, async () => {
          await Promise.race([outcome.then(error => { throw error; }), delay(0)]);
          return access(reached).then(() => true, () => undefined);
        });
        await verify();
      } finally {
        run.child.kill('SIGKILL');
        const error = await outcome;
        assertCrashSignal(error);
      }
    };
    const assertClosed = async () => {
      const terminal = { status: 'cancelled', goalId, sequence: 3, lineage: claims.lineage, proofDigest };
      assert.deepEqual(await close(), terminal);
      assert.partialDeepStrictEqual(await head(), { workflow_phase: 'cancelled', workflow_sequence: 3, sequence: 3,
        workflow_terminal_pending: false, preplan_close_digest: proofDigest });
      const completed = await handle.describe();
      assert.equal(completed.status.name, 'COMPLETED');
      assert.equal(completed.runId, claims.lineage);
      const rows = await events();
      assert.deepEqual(rows.map(row => LifecycleRecordSchema.parse(row.workflow_control).kind), ['create', 'cancel', 'finish_cancel']);
      for (const [index, control] of [
        { kind: 'cancel', confirmed: true, reason: claims.reason },
        { kind: 'finish_cancel', evidence: claims.evidence },
      ].entries()) {
        assert.deepEqual(rows[index + 1], { sequence: index + 2, workflow_control: control, correlation_id: proofDigest,
          command_id: canonicalDigest({ proofDigest, operation: control.kind }), actor_id: subject.actorId, principal_id: subject.principalId });
      }
      assert.deepEqual(await close(), terminal);
      assert.deepEqual(await events(), rows);
    };
    const selectEmptyNamespace = async () => {
      const empty = namespace + '-empty';
      await connection.workflowService.registerNamespace({ namespace: empty, workflowExecutionRetentionPeriod: msToTs('1 day') });
      await updateConfig({ ...current, dispatch: { ...current.dispatch, namespace: empty } });
      return new Client({ connection, namespace: empty }).workflow.getHandle(workflowId);
    };
    return { path, keys, workflowId, handle, claims, config: current, updateConfig, head, events, close, launch, makeProof, assertClosed,
      startReasoning, interrupt, selectEmptyNamespace };
  }

  const startReplacement = async (workflowId: string) => {
    const native = await NativeConnection.connect({ address: config.temporal.frontendAddress });
    try {
      const worker = await Worker.create({ connection: native, namespace, taskQueue: workflowQueues(config.environmentId, config.scope).control,
        workflowsPath: fileURLToPath(new URL('./fixtures/g5-preplan-replacement-workflow.ts', import.meta.url)) });
      return await worker.runUntil(async () => {
        const handle = await client.workflow.start(WORKFLOW_TYPE, { taskQueue: workflowQueues(config.environmentId, config.scope).control,
          workflowId, workflowIdReusePolicy: 'ALLOW_DUPLICATE', args: [] });
        await handle.result();
        return handle.firstExecutionRunId;
      });
    } finally { await native.close(); }
  };

  // An intake Goal cannot open admission legitimately. Seed only this inconsistent flag for the denial test.
  const seedOpenAdmission = (keys: string[]) => withConnection(admin, client => transaction(client, async sql => {
    await sql.query('ALTER TABLE v2.goal_heads DISABLE TRIGGER goal_head_admission_guard');
    const result = await sql.query('UPDATE v2.goal_heads SET admission_open=true WHERE (scope_id,goal_id)=($1,$2)', keys);
    assert.equal(result.rowCount, 1);
    await sql.query('ALTER TABLE v2.goal_heads ENABLE TRIGGER goal_head_admission_guard');
  }));

  return { create, withWorker, query, seedOpenAdmission, startReplacement, config, files };
}
