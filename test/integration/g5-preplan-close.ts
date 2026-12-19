import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { sign } from 'node:crypto';
import { access, mkdir, readFile } from 'node:fs/promises';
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
import type { GoalPath } from '../../src/contracts/scope.ts';
import { LifecycleRecordSchema } from '../../src/contracts/lifecycle.ts';
import type { PreplanGoalCloseClaims } from '../../src/contracts/preplan-goal-close.ts';
import { Commands, HeadSchema, goalKey, workflowKey } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import { ConnectionBroker, postgresPool, transaction, withConnection } from '../../src/persistence/postgres.ts';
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
import type { closeExitProbe } from './fixtures/g5-close-exit-probe.ts';
import { provision, storeGrant } from './pg-fixture.ts';
import { withPilotTopology } from './temporal-topology.ts';

const exec = promisify(execFile);

export const productionClosePreload = {
  execArgv: ['--import', './tools/g5-pilot-host-preload.ts'],
  env: {
    G5_DISPATCH_PRELOAD: fileURLToPath(new URL('../../src/entry/g5-pilot-dispatch-preload.ts', import.meta.url)),
    G5_DISPATCH_SERVICES: undefined, G5_DISPATCH_SERVICES_SHA256: undefined, NODE_OPTIONS: undefined, NODE_PATH: undefined,
  },
};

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

export async function interruptAtCloseMarker(signal: AbortSignal, reached: string, run: ReturnType<typeof exec>,
  verify: () => Promise<void>) {
  const outcome = run.then(() => assert.fail('close returned before the activity barrier'), (error: unknown) => error);
  try {
    await eventually(signal, async () => {
      await Promise.race([outcome.then(error => { throw error; }), delay(0)]);
      return access(reached).then(() => true, () => undefined);
    });
    await verify();
  } catch (error) {
    if (run.child.exitCode === null && run.child.signalCode === null) run.child.kill('SIGKILL');
    await Promise.allSettled([outcome]);
    throw error;
  }
  run.child.kill('SIGKILL');
  assertCrashSignal(await outcome);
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

  async function create(runId: string, withControl = true,
    closeGrant?: { from?: string; productionCustody?: true; proofTtlMs?: number }) {
    const current = { ...config, dispatch: { ...config.dispatch!, runId } };
    const { scope, goalId } = pilotPlanPath(current, runId);
    const path = { scope, goalId };
    const keys = [...goalKey(path)];
    const goal = workflowKey(config.environmentId, path);
    const workflowId = opaqueWorkflowId(goal);
    const now = new Date();
    const makeGrant = (action: 'create' | 'control', purpose: 'planning' | 'execution'): DirectGrant => {
      const grantId = canonicalDigest({ path, action });
      const expired = action === 'control' && Boolean(closeGrant);
      return {
        version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0, policyVersion: config.rolePolicy.policyId,
        grantor: subject, grantee: subject, granteeScope: scope, issuedAt: new Date(now.getTime() - (expired ? 120_000 : 1_000)).toISOString(),
        expiresAt: new Date(now.getTime() + (expired ? -60_000 : 600_000)).toISOString(), delegationAllowed: false,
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
    let currentConfig = current;
    const plan = pilotPlanPath(current, runId);
    const noticeInbox = join(files.directory, runId + '-notices');
    if (closeGrant?.productionCustody) await mkdir(noticeInbox, { mode: 0o700 });
    const updateConfig = (value: PilotConfig) => {
      currentConfig = { ...value, dispatch: value.dispatch! };
      return files.file(runId + '.config.json', JSON.stringify(value));
    };
    const configFile = await updateConfig(current);
    const { grantId, revision, revokeEpoch } = controlGrant;
    const grantFile = await files.file(runId + '.grant.json', JSON.stringify({ grantId, revision, revokeEpoch }));
    const handle = client.workflow.getHandle(workflowId);
    const head = async () => HeadSchema.parse((await query('SELECT * FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', keys)).rows[0]);
    const events = async () => (await query(`SELECT o.sequence::int,o.command_id,o.workflow_control,a.correlation_id,a.actor_id,a.principal_id
      FROM v2.outbox o LEFT JOIN v2.audit a USING (scope_id,goal_id,sequence,command_id)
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
      ...(closeGrant && { fromPolicyDigest: closeGrant.from ?? current.policyDigest,
        expiresAt: new Date(Date.now() + (closeGrant.proofTtlMs ?? 15 * 60_000)).toISOString() }),
    };
    // Keep the lifecycle regression runnable against the base CLI before either new verb existed.
    const signClaims = (draft: PreplanGoalCloseClaims) =>
      sign(null, Buffer.from(canonicalize(draft.version, draft), 'utf8'), files.ownerKey.privateKey).toString('base64url');
    const proof = { claims, signature: signClaims(claims) };
    const closeFile = await files.file(runId + '.close-proof.json', JSON.stringify(proof));
    const proofDigest = canonicalDigest(proof);
    const makeProof = (overrides: Partial<PreplanGoalCloseClaims>, trusted = true, legacy = false) => {
      const { fromPolicyDigest, expiresAt, ...legacyClaims } = claims;
      const next = { ...(legacy ? legacyClaims : { ...legacyClaims, fromPolicyDigest, expiresAt }), ...overrides };
      // Omit undefined fields so legacy canonical bytes match the base signer.
      if (next.fromPolicyDigest === undefined) delete next.fromPolicyDigest;
      if (next.expiresAt === undefined) delete next.expiresAt;
      return files.file(runId + '.modified.json', JSON.stringify({ claims: next, signature: trusted ? signClaims(next) : proof.signature }));
    };
    const prepareProductionCustody = async () => {
      const custody = { environmentId: currentConfig.environmentId, policyDigest: currentConfig.policyDigest,
        path: plan, memberships: [], grants: { ['goal.control.owner/' + goalId]: controlGrant } };
      const checksum = canonicalDigest(custody);
      const file = await files.file(runId + '.custody.json', JSON.stringify({ ...custody, planDigest: checksum }));
      return { G5_APPROVED_CUSTODY_PLAN: file, G5_APPROVED_CUSTODY_DIGEST: checksum, G5_OWNER_NOTICE_INBOX: noticeInbox };
    };
    let productionEnv: Awaited<ReturnType<typeof prepareProductionCustody>> | undefined;
    const preload = closeGrant?.productionCustody ? productionClosePreload : {
      execArgv: ['--import', 'tsx', '--import', './test/integration/fixtures/g5-preplan-close-preload.ts'],
      env: {},
    };
    const launch = (input = closeFile, barrier?: string, queryFixture?: string, extraPreload: string[] = []) =>
      exec(process.execPath, [...preload.execArgv, ...extraPreload,
        'test/integration/g5-pilot-cli.ts', files.testPinPath, 'close-preplan-goal', configFile, goalId, input], {
        signal: t.signal, env: { ...process.env, ...preload.env, ...productionEnv, G5_PILOT_WINDOW: undefined,
          G5_TEST_PREPLAN_GRANT: grantFile, G5_TEST_PREPLAN_BARRIER: barrier, G5_TEST_PREPLAN_QUERY: queryFixture, G5_TEST_PREPLAN_GOAL: goal },
      });
    const close = async (input?: string) => JSON.parse((await launch(input)).stdout) as unknown;
    const closeWithDelayedPoll = async ({ releaseAfterMs, mismatchUnderLock, onDenial }: {
      releaseAfterMs?: number; mismatchUnderLock?: boolean; onDenial?: (elapsedMs: number) => void;
    }) => {
      const reached = join(files.directory, runId + '.query-reached');
      const release = releaseAfterMs === undefined ? undefined : join(files.directory, runId + '.poll-release');
      const queryFixture = await files.file(runId + '.query.json', JSON.stringify({ reached, release, mismatchUnderLock }));
      const run = launch(undefined, undefined, queryFixture);
      const outcome = run.then(value => ({ value, at: Date.now() }), (error: unknown) => ({ error, at: Date.now() }));
      let watchdog: ReturnType<typeof setTimeout> | undefined;
      let releaseTimer: ReturnType<typeof setTimeout> | undefined;
      try {
        const first = await eventually(t.signal, async () => {
          const marker = await readFile(reached, 'utf8').then(value => JSON.parse(value) as { at: number; runId: string },
            () => undefined);
          if (marker) return marker;
          await Promise.race([outcome.then(result => { throw 'error' in result ? result.error : new Error('CLI sent no query'); }), delay(0)]);
          return undefined;
        });
        assert.equal(first.runId, claims.lineage);
        watchdog = setTimeout(() => run.child.kill('SIGKILL'), 39_000);
        if (releaseAfterMs !== undefined) {
          releaseTimer = setTimeout(() => {
            void files.file(runId + '.poll-release', '').catch(() => run.child.kill('SIGKILL'));
          }, Math.max(0, first.at + releaseAfterMs - Date.now()));
        }
        const result = await outcome;
        const elapsed = result.at - first.at;
        t.diagnostic(`${runId}: close CLI elapsed ${elapsed} ms from its first goalState query`);
        if ('error' in result) {
          onDenial?.(elapsed);
          throw result.error;
        }
        if (releaseAfterMs !== undefined) assert.ok(elapsed >= releaseAfterMs, 'CLI exited before the workflow poll was released');
        return JSON.parse(result.value.stdout) as unknown;
      } finally {
        clearTimeout(watchdog);
        clearTimeout(releaseTimer);
        if (run.child.exitCode === null && run.child.signalCode === null) run.child.kill('SIGKILL');
        await outcome;
      }
    };
    const issuances = async () => (await query('SELECT * FROM v2.preplan_close_issuances WHERE (scope_id,goal_id)=($1,$2)', keys)).rows;
    const original = async () => (await query('SELECT * FROM v2.grants WHERE scope_id=$1 AND grant_id=$2', [keys[0], grantId])).rows;
    const decisions = async () => (await query(`SELECT operation,outcome,code,grant_id,command_id,correlation_id
      FROM v2.policy_decisions WHERE scope_id=$1 AND correlation_id=$2 ORDER BY recorded_at`, [keys[0], proofDigest])).rows;
    const assertIssuance = async () => {
      const receipts = await issuances();
      assert.equal(receipts.length, 1);
      const receipt = receipts[0]!;
      assert.partialDeepStrictEqual(receipt, { proof_digest: proofDigest, old_grant: { grantId, revision, revokeEpoch }, claims,
        cancel_binding: { commandId: canonicalDigest({ proofDigest, operation: 'cancel' }) },
        finish_binding: { commandId: canonicalDigest({ proofDigest, operation: 'finish_cancel' }) } });
      const { rows } = await query(`SELECT issued_at,expires_at,issued_policy_digest,body FROM v2.grants
        WHERE scope_id=$1 AND grant_id=$2`, [keys[0], receipt.grant_id]);
      assert.equal(rows.length, 1);
      assert.partialDeepStrictEqual(rows[0]!, { issued_at: receipt.issued_at, expires_at: receipt.expires_at,
        issued_policy_digest: claims.fromPolicyDigest, body: { capability: controlGrant.capability, grantee: subject } });
      assert.ok(receipt.expires_at instanceof Date && receipt.issued_at instanceof Date);
      const ttl = receipt.expires_at.getTime() - receipt.issued_at.getTime();
      assert.ok(ttl > 0 && ttl <= 300_000);
      assert.ok(receipt.expires_at.getTime() <= Date.parse(claims.expiresAt!));
      assert.deepEqual(await original(), originalBefore);
      return receipt;
    };
    const originalBefore = await original();
    async function assertReplacementDenied(other: GoalPath) {
      const receipt = await assertIssuance();
      assert.equal(typeof receipt.grant_id, 'string');
      const restrictedPolicy = { gate: policy.gate,
        grant: () => Promise.resolve({ grantId: String(receipt.grant_id), revision: 1, revokeEpoch: 0 }) };
      const pool = postgresPool(await dsn(currentConfig.database.control!), 1);
      try {
        const commands = new Commands(new ConnectionBroker(pool, journal, true, currentConfig), restrictedPolicy, emptyGoalIntake);
        const before = await head();
        const beforeEvents = await events();
        const otherKeys = [...goalKey(other)];
        const otherState = () => query(`SELECT h.*, (SELECT count(*) FROM v2.outbox o
          WHERE (o.scope_id,o.goal_id)=(h.scope_id,h.goal_id)) AS events FROM v2.goal_heads h WHERE (scope_id,goal_id)=($1,$2)`, otherKeys);
        const beforeOther = (await otherState()).rows;
        const reject = (target: GoalPath, commandId: string, control: object, expectedRevision: number) =>
          commands.execute(owner.context, { kind: 'goal_control', path: target, commandId, eventId: commandId,
            correlationId: proofDigest, control, expectedRevision }, config.environmentId);
        await assert.rejects(reject(path, 'close-grant-reuse', { kind: 'start_reasoning' }, before.revision),
          { code: 'preplan_close_grant_binding' });
        await assert.rejects(reject(path, canonicalDigest({ proofDigest, operation: 'finish_cancel' }),
          { kind: 'finish_cancel', evidence: { ...claims.evidence, evidenceId: 'different-close-evidence' } }, 2),
        { code: 'preplan_close_grant_binding' });
        await assert.rejects(reject(other, 'close-grant-other-goal', { kind: 'start_reasoning' }, 1),
          { code: 'grant_invalid_or_expired' });
        assert.deepEqual(await head(), before);
        assert.deepEqual(await events(), beforeEvents);
        assert.deepEqual((await otherState()).rows, beforeOther);
        assert.deepEqual(await issuances(), [receipt]);
      } finally { await pool.end(); }
    }
    const startReasoning = (expectedRevision = 1) => ingress.submit(owner.context, {
      kind: 'goal_control', control: { kind: 'start_reasoning' }, commandId: 'reason-' + goalId,
      eventId: 'reason-' + goalId, correlationId: 'reason-' + goalId, path, expectedRevision,
    });
    const interrupt = async (sequence: number, after: boolean, verify: () => Promise<void>,
      fault?: ReturnType<typeof closeExitProbe>) => {
      const reached = join(files.directory, `${runId}-${sequence}-${after}.reached`);
      const barrier = await files.file(runId + '.barrier.json', JSON.stringify({ sequence, after, reached }));
      const run = launch(closeFile, barrier, undefined, fault?.preload);
      fault?.observe(run.child);
      await interruptAtCloseMarker(t.signal, reached, run, verify);
    };
    const assertClosed = async (initialClose: () => Promise<unknown> = close) => {
      const terminal = { status: 'cancelled', goalId, sequence: 3, lineage: claims.lineage, proofDigest };
      assert.deepEqual(await initialClose(), terminal);
      assert.partialDeepStrictEqual(await head(), { workflow_phase: 'cancelled', workflow_sequence: 3, sequence: 3,
        workflow_terminal_pending: false, preplan_close_digest: proofDigest });
      const completed = await handle.describe();
      assert.equal(completed.status.name, 'COMPLETED');
      assert.equal(completed.runId, claims.lineage);
      assert.deepEqual((await query(`SELECT sequence::int,lineage FROM v2.workflow_steps
        WHERE (scope_id,goal_id)=($1,$2) AND phase='cancelled'`, keys)).rows,
      [{ sequence: 3, lineage: claims.lineage }]);
      const rows = await events();
      assert.deepEqual(rows.map(row => LifecycleRecordSchema.parse(row.workflow_control).kind), ['create', 'cancel', 'finish_cancel']);
      for (const [index, control] of [
        { kind: 'cancel', confirmed: true, reason: claims.reason },
        { kind: 'finish_cancel', evidence: claims.evidence },
      ].entries()) {
        assert.deepEqual(rows[index + 1], { sequence: index + 2, workflow_control: control, correlation_id: proofDigest,
          command_id: canonicalDigest({ proofDigest, operation: control.kind }), actor_id: subject.actorId, principal_id: subject.principalId });
      }
      const issuance = closeGrant && await assertIssuance();
      if (issuance) assert.deepEqual((await decisions()).filter(row => row.outcome === 'allow'), ['cancel', 'finish_cancel'].map(operation => ({
        operation: 'goal.control.owner', outcome: 'allow', code: 'allow', grant_id: issuance.grant_id,
        command_id: canonicalDigest({ proofDigest, operation }), correlation_id: proofDigest,
      })));
      assert.deepEqual(await close(), terminal);
      assert.deepEqual(await events(), rows);
      if (issuance) assert.deepEqual(await issuances(), [issuance]);
    };
    const selectEmptyNamespace = async () => {
      const empty = namespace + '-empty';
      await connection.workflowService.registerNamespace({ namespace: empty, workflowExecutionRetentionPeriod: msToTs('1 day') });
      await updateConfig({ ...current, dispatch: { ...current.dispatch, namespace: empty } });
      return new Client({ connection, namespace: empty }).workflow.getHandle(workflowId);
    };
    return { path, keys, workflowId, handle, claims, config: current, updateConfig, head, events, close, closeWithDelayedPoll, launch, makeProof, assertClosed,
      startReasoning, interrupt, selectEmptyNamespace, issuances, original, assertIssuance, assertReplacementDenied, proofDigest, grantId,
      async configureProductionCustody() { productionEnv = await prepareProductionCustody(); },
    };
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
