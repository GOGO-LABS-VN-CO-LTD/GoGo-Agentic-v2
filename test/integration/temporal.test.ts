import { handoffReassignmentStateCase } from './handoff-reassignment-state.ts';
import { temporalSchedulerClaimCase } from './temporal-scheduler-claim.ts';
import { workerEntryCase, workerEntryStartupCase } from './worker-entry.ts';
import { LegacyGoalIngressFixture as GoalIngress } from '../fixtures/legacy-ingress.ts';
import { assertPolicyDenial, fixtureBroker } from './pg-fixture.ts';
import { productBCliCase } from './s4a-ingress.ts';
import { productBGoalCliCase, requestIdentityCliCase, withGoalCliDatabase } from './goal-cli.ts';
import { negativeE2eCases } from './negative-e2e.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import { provenanceManifest } from '../../src/context/collection.ts';
import { critiqueRequests, PlanCritic } from '../../src/planning/critique.ts';
import { PostgresCritiqueLedger } from '../../src/planning/critique-ledger.ts';
import { launcherEnvironment, launcherFixture } from './g2-regressions.ts';
import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { decodeTimeoutType, defaultPayloadConverter, TimeoutType } from '@temporalio/common';
import type { TestContext } from 'node:test';
import type { TelegramAddress } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import type { Anchor, Snapshot, Step } from '../../src/temporal/workflows/protocol.ts';
import type { WorkflowHandle } from '@temporalio/client';
import type { WorkflowTestTiming } from '../../src/temporal/workflows/timing.ts';
import { goalKey, workflowKey } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { ReviewTicket } from '../../src/planning/owner-review.ts';
import { reconcileReasoning } from '../../src/reasoning/reconcile.ts';
import { Effects } from '../../src/persistence/effects.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { controlActivities, reasoningActivities } from '../../src/temporal/activities.ts';
import { opaqueWorkflowId, workflowQueues } from '../../src/temporal/wire.ts';
import { REASONING_RECONCILIATION_REQUIRED, REDRIVE_SIGNAL, STATE_QUERY, WORKFLOW_TYPE, WAKE_SIGNAL, reduce } from '../../src/temporal/workflows/protocol.ts';
import { gogo, owner, evidence, hash, model, planAuthority, productB, grantAuthority, ownerGrant, planningMetadata } from '../contracts/fixtures.ts';
import { challenger, fixtureAuthor, fixtureReview, fixtureReviewFor, seedPlanCritique } from '../fixtures/critique.ts';
import {
  approvalPath, dependencies, environmentId, fields, fixtureCallback, fixturePlan, goalFor, markers, namespace, scanHistory,
  pathFor, question, retryScope, seedFixture,
} from './temporal-fixture.ts';
import { historyFromJSON, payloadToJSON } from '@temporalio/common/proto-utils';
import { findCallerGrant, goalReadGrants, processedDuplicateWake, replanWorkerCase } from './temporal-replan.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import type { WorkflowNotice } from '../../src/temporal/store.ts';
import { transitionRetry } from '../../src/temporal/workflows/retry.ts';
import { buildSchemaTools, buildTemporalServer, buildTopologyPostgres, withPilotTopology, withTopology } from './temporal-topology.ts';
import type { TemporalTopology } from './temporal-topology.ts';
import { closeWindow, openWindow, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { fastControlRetry, fastPollMs, fastStickyTimeout, fixtureGate, fixtureGateTimeouts, TEST_GOAL_WORKFLOW_TYPE,
  testWorkflowsPath } from '../fixtures/temporal-timing.ts';
import { reasoningCrashTiming, reasoningTimeout } from './fixtures/reasoning-timeout.ts';

for (const [name, build] of [
  ['Temporal server', buildTemporalServer],
  ['Temporal admin-tools', buildSchemaTools],
  ['Temporal topology PostgreSQL', buildTopologyPostgres],
] as const) {
  void test(name + ' container builder receives 1 vCPU and 1 GiB', () => {
    const hostConfig: unknown = Reflect.get(build(), 'hostConfig');
    assert.partialDeepStrictEqual(hostConfig, { NanoCpus: 1_000_000_000, Memory: 1_073_741_824 });
  });
}

// Activity commands and patch markers come from the 8956a1f workflow running in the SDK VM.
// The final idle poll schedules a timer because that workflow lost the approval on stop.
void test('#377 replays pre-patch approve, stop and resume from the HEAD fixture', async () => {
  const file = new URL('./fixtures/ordered-recovery-8956a1f.json', import.meta.url);
  const history = historyFromJSON(JSON.parse(await readFile(file, 'utf8')));
  const events = history.events ?? [];
  const commands = events.flatMap(event => {
    const activity = event.activityTaskScheduledEventAttributes;
    if (activity?.activityType?.name === 'recoveryAdmit') return ['recoveryAdmit'];
    if (activity?.activityType?.name !== 'commit') return [];
    const step = activity.input?.payloads?.[0];
    assert.ok(step);
    return [defaultPayloadConverter.fromPayload<Step>(step).pending.control.kind];
  });
  assert.deepEqual(commands, ['create', 'plan', 'approve', 'recoveryAdmit', 'stop', 'resume']);
  assert.ok(events.at(-2)?.timerStartedEventAttributes);
  const { Worker } = await import('@temporalio/worker');
  const { workflowsPath } = await import('../../src/temporal/worker.ts');
  await Worker.runReplayHistory({ workflowsPath }, history);
});

void test('#377 status and Owner review have distinct purpose-bound goal.read grants', () => {
  const path = pathFor('purpose-bound-reads');
  const grants = goalReadGrants(owner, path);
  const resource = { scope: path.scope, kind: 'goal', resourceId: path.goalId } as const;
  for (const purpose of ['planning', 'owner-review']) {
    assert.equal(findCallerGrant(grants, 'goal.read', resource, purpose)?.capability.purpose, purpose);
  }
  assert.equal(findCallerGrant(grants, 'goal.read', resource, 'execution'), undefined);
  assert.equal(new Set(grants.map(entry => entry.grantId)).size, 2);
});

void test('duplicate wake waits for the Workflow Task consuming the idle poll', () => {
  const result = (kind: string) => ({ payloads: [payloadToJSON(defaultPayloadConverter.toPayload({ kind }))] });
  const { events } = historyFromJSON({ events: [
    { eventId: '5', workflowExecutionSignaledEventAttributes: { signalName: WAKE_SIGNAL } },
    { eventId: '8', workflowTaskCompletedEventAttributes: { startedEventId: '7' } },
    { eventId: '9', activityTaskScheduledEventAttributes: { activityType: { name: 'poll' } } },
    { eventId: '11', activityTaskCompletedEventAttributes: { scheduledEventId: '2', result: result('idle') } },
    { eventId: '14', workflowTaskCompletedEventAttributes: { startedEventId: '13' } },
    { eventId: '15', activityTaskCompletedEventAttributes: { scheduledEventId: '9', result: result('event') } },
    { eventId: '18', workflowTaskCompletedEventAttributes: { startedEventId: '17' } },
    { eventId: '19', activityTaskScheduledEventAttributes: { activityType: { name: 'poll' } } },
    { eventId: '21', activityTaskCompletedEventAttributes: { scheduledEventId: '19', result: result('idle') } },
    { eventId: '24', workflowTaskCompletedEventAttributes: { startedEventId: '23' } },
  ] });
  assert.ok(events);
  for (let count = 0; count < events.length; count++) {
    assert.equal(processedDuplicateWake(events.slice(0, count)), false, 'premature history at length ' + count);
  }
  assert.equal(processedDuplicateWake(events), true);
});

function startProcess(t: TestContext, address: string, db: string, bundlePath: string, buildId: string,
  mode = 'normal', fastHandoff = false) {
  const child = fork(fileURLToPath(new URL('./temporal-worker.ts', import.meta.url)), fastHandoff ? ['--fast-handoff'] : [], {
    execArgv: ['--import', 'tsx'], env: { ...process.env, FIXTURE_APP_DB: db, FIXTURE_TEMPORAL: address,
      FIXTURE_MODE: mode, FIXTURE_BUILD: buildId, FIXTURE_WORKFLOW_BUNDLE: bundlePath },
  });
  const exited = once(child, 'exit');
  const messages: string[] = [];
  child.on('message', (message: unknown) => {
    if (message && typeof message === 'object' && 'event' in message && typeof message.event === 'string') {
      messages.push(message.event);
    }
  });
  const kill = async (signal: 'SIGTERM' | 'SIGKILL') => {
    if (child.exitCode === null && child.signalCode === null) child.kill(signal);
    await exited;
  };
  t.after(() => kill('SIGKILL'));
  return {
    kill, messages,
    releaseReasoning: () => new Promise<void>((resolve, reject) => {
      child.send('release-reasoning', error => { if (error) reject(error); else resolve(); });
    }),
    wait: (name: string) => eventually(t.signal, 'fixture worker event ' + name, () => {
      if (child.exitCode !== null || child.signalCode !== null) assert.fail('fixture worker exited');
      return Promise.resolve(messages.includes(name) ? true : null);
    }),
  };
}

async function eventually<T>(signal: AbortSignal, description: string, read: () => Promise<T | null>,
  timeoutDiagnostic?: () => string): Promise<T> {
  const deadline = Date.now() + 80_000;
  while (Date.now() < deadline) {
    signal.throwIfAborted();
    const result = await read();
    if (result !== null) return result;
    await delay(100, undefined, { signal });
  }
  return assert.fail('Timed out waiting for ' + description + (timeoutDiagnostic ? `; ${timeoutDiagnostic()}` : ''));
}

void test('production reasoning worker entry rejects expired C1 and missing required adapters before connecting',
  { timeout: 15_000 }, workerEntryStartupCase);

void test('#244 Temporal schema resume and frontend readiness', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 180_000,
}, t => withPilotTopology(t, async ({ files, temporal, stopServer }) => {
  await files.run('commission', temporal);
  const ready = await files.run('doctor', temporal);
  assert.deepEqual(ready.temporal, { frontend: 'serving', versions: {
    temporal_persistence: temporal.persistence.version, temporal_visibility: temporal.visibility.version,
  } });
  await stopServer();
  await assert.rejects(files.run('doctor', temporal), /temporal_frontend/u);
  t.diagnostic('PASS-after: both pinned schemas ready; doctor rejects stopped frontend with PostgreSQL healthy');
}));

void test('Temporal 1.32.2 and PostgreSQL durable Goal lifecycle', {
  skip: process.env.V2_TEMPORAL_IT !== '1' ? 'Run on the DEV Docker host with V2_TEMPORAL_IT=1' : false,
  timeout: 420_000,
}, t => withTopology(async topology => {
  const pool = postgresPool(topology.app, 4);
  try { await verifyLifecycle(t, topology, pool); }
  finally { await pool.end(); }
}));

async function verifyLifecycle(t: TestContext, topology: TemporalTopology, pool: ConnectionPool) {
  const [{ Client }, { bundleWorkflowCode, NativeConnection, Runtime, Worker }, { listParkedGoalWorkflows, workflowDispatchCheck },
    { createGoalWorker, goalWorkerOptions, workflowsPath }] = await Promise.all([
    import('@temporalio/client'), import('@temporalio/worker'), import('../../src/temporal/ingress.ts'),
    import('../../src/temporal/worker.ts'),
  ]);
  const bundleDirectory = await mkdtemp(join(tmpdir(), 'temporal-lifecycle-'));
  t.after(() => rm(bundleDirectory, { recursive: true, force: true }));
  const bundlePath = join(bundleDirectory, 'workflows.js');
  const workflowBundle = await bundleWorkflowCode({ workflowsPath: testWorkflowsPath });
  await writeFile(bundlePath, workflowBundle.code);
  const timedControlOptions = (config: Parameters<typeof goalWorkerOptions>[0]) => {
    const options = goalWorkerOptions(config);
    delete options.workflowsPath;
    return { ...options, workflowBundle };
  };
  const { admin, app } = topology;
  const { ownerContext, workerContext } = await seedFixture(admin);
  await negativeE2eCases(t, topology, pool, workerContext);
  await t.test('BR-07 records the reasoning Worker api-turn boundary', st => workerEntryCase(st, topology, pool, 'br07'));
  await t.test('ADR 0007 production reasoning worker restart and Brain audit', st => workerEntryCase(st, topology, pool));
  await t.test('#14 rejects the previous handoff recipient after production worker restart',
    st => workerEntryCase(st, topology, pool, true));
  await t.test('#250 resolves handoff reassignment from scoped state', st => handoffReassignmentStateCase(st, topology, pool));
  const { broker, commands } = dependencies(pool);
  const retryBindings = await seedReasoningScope(admin, retryScope);
  const openCaseWindow = async (st: TestContext, window: string) => {
    await openWindow(admin, retryScope, window);
    st.after(() => closeWindow(admin, retryScope, window));
  };
  let endpoint = topology.first;
  const testTimings = new Map<string, WorkflowTestTiming>();
  const setTiming = (st: TestContext, path: GoalPath, timing: WorkflowTestTiming) => {
    const id = opaqueWorkflowId(workflowKey(environmentId, path));
    testTimings.set(id, timing);
    st.after(() => { testTimings.delete(id); });
  };
  const makeClient = () => new Client({ connection: endpoint.connection, namespace, interceptors: { workflow: [{
    signalWithStart(input, next) {
      const testTiming = testTimings.get(input.options.workflowId);
      if (!testTiming || input.workflowType !== WORKFLOW_TYPE) return next(input);
      const [start] = input.options.args;
      assert.ok(start && typeof start === 'object');
      return next({ ...input, workflowType: TEST_GOAL_WORKFLOW_TYPE,
        options: { ...input.options, args: [{ ...start, testTiming }] } });
    },
    list(input, next) {
      // Keep operator listing coverage for both workflow types on the fixture queues.
      const query = input.query?.replace(`WorkflowType = '${WORKFLOW_TYPE}'`,
        `WorkflowType IN ('${WORKFLOW_TYPE}', '${TEST_GOAL_WORKFLOW_TYPE}')`);
      return next(query === undefined ? input : { ...input, query });
    },
  }] } });
  let client = makeClient();
  let ingress = new GoalIngress(broker, commands, client, environmentId);
  await t.test('S4a R-B-POS-1 CLI credential creates and reads in Product B through Temporal',
    () => productBCliCase(admin, pool, { head: () => Promise.resolve(genesis) }, client));
  await t.test('#270 Goal executable sends the Product B wake to Temporal', () =>
    withGoalCliDatabase(admin, topology.adminUri, async (db, uri) => {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      await productBGoalCliCase(db, { postgresUri: uri(app), head: genesis }, { address: endpoint.address, namespace, client });
    }));
  await t.test('#376 concurrent CLI deliveries start one initial Temporal execution per request', () =>
    withGoalCliDatabase(admin, topology.adminUri, async (db, uri) => {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      await requestIdentityCliCase(db, { postgresUri: uri(app), head: genesis }, { address: endpoint.address, namespace, client });
    }));
  const handle = (path: GoalPath) => client.workflow.getHandle(opaqueWorkflowId(workflowKey(environmentId, path)));
  const stateAt = (handle: WorkflowHandle, match: (state: Snapshot) => boolean, description = 'matching workflow state') => {
    let last: Snapshot | null = null;
    let queryFailures = 0;
    let lastQueryError: string | null = null;
    return eventually(t.signal, description, async () => {
      const state = await endpoint.connection.withAbortSignal(t.signal, () =>
        endpoint.connection.withDeadline(Date.now() + 5_000, () => handle.query<Snapshot>(STATE_QUERY))).catch((error: unknown) => {
        queryFailures++;
        lastQueryError = error instanceof Error ? error.name : typeof error;
        return null;
      });
      last = state;
      return state && match(state) ? state : null;
    }, () => `last=${JSON.stringify(last ? {
      phase: last.phase, cursorSequence: last.cursor.sequence, admission: last.admission, reasoning: last.reasoning,
      fence: last.fence, waitKind: last.wait?.kind ?? null, pendingKind: last.pending?.control.kind ?? null,
      reconciliationPending: last.reconciliationPending ?? false, stallPending: last.stallPending ?? false,
      recoveryKind: last.recovery?.kind ?? null, incidentReason: last.recovery?.incident?.reason ?? null,
      incidentMode: last.recovery?.incident?.mode ?? null, cleanupPending: Boolean(last.recovery?.cleanup),
      reasonOperation: last.recovery?.reasonOperation?.kind ?? null,
    } : null)},queryFailures=${queryFailures},lastQueryError=${lastQueryError ?? 'none'}`);
  };
  const submit = (path: GoalPath, key: string, revision: number, body: object) =>
    ingress.submit(ownerContext, { ...fields(path, key, revision), ...body });
  const create = (path: GoalPath) => submit(path, 'create', 0, { kind: 'create_goal', goal: goalFor(path) });
  const control = (path: GoalPath, key: string, revision: number, command: object) =>
    submit(path, key, revision, { kind: 'goal_control', control: command });
  const inspectHead = async (path: GoalPath) => withConnection(admin, async sql => (
    await sql.query(`SELECT admission_open,workflow_fenced,workflow_sequence,plan_id,revision FROM v2.goal_heads
      WHERE scope_id=$1 AND goal_id=$2`, [...goalKey(path)])).rows[0]);
  const process = (subtest: TestContext, buildId: string, mode?: string, fastHandoff?: boolean) =>
    startProcess(subtest, endpoint.address, app, bundlePath, buildId, mode, fastHandoff);
  const noticesFor = (path: GoalPath) => withConnection(admin, async sql => (await sql.query(`SELECT event_id,delivered_at
    FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND delivery_channel='workflow-notice'`, [...goalKey(path)])).rows);

  const waitPath = pathFor('restart-wait');
  await t.test('Process kill preserves same Goal and Owner wait, duplicate delivery and compatible replay', async st => {
    let worker = process(st, 'fixture-a', 'normal', true);
    await worker.wait('ready');
    const created = await create(waitPath);
    await control(waitPath, 'reason', 1, { kind: 'start_reasoning' });
    const initial = await stateAt(handle(waitPath), s => s.phase === 'waiting_input');
    const runId = (await handle(waitPath).describe()).runId;
    await worker.kill('SIGKILL');
    const started = performance.now();
    const queued = [1, 2, 3].map(i => pathFor(`queued-${i}`));
    for (const path of queued) await create(path);
    worker = process(st, 'fixture-b', 'normal', true);
    await worker.wait('ready');
    for (const path of queued) await stateAt(handle(path), s => s.cursor.sequence === 1);
    const resumed = await stateAt(handle(waitPath), s => s.phase === 'waiting_input');
    st.diagnostic(`Process restart to resumed wait and 3 projected queued Goals: ${Math.round(performance.now() - started)} ms`);
    await st.test('owner cancellation immediately after the first workflow projection reaches cancelled', async () => {
      const path = queued[0]!;
      const cancelled = await control(path, 'early-cancel', 1, { kind: 'cancel', confirmed: true, reason: evidence });
      await stateAt(handle(path), s => s.phase === 'cancelling' && s.cursor.sequence === cancelled.event.sequence);
      const finished = await control(path, 'finish', cancelled.event.sequence, { kind: 'finish_cancel', evidence });
      await handle(path).result();
      assert.partialDeepStrictEqual(await ingress.status(ownerContext, path), {
        phase: 'cancelled', workflowSequence: finished.event.sequence, projectionLag: 0,
      });
    });
    // A real Workflow projection releases the report for the same logical Run.
    const reportPath = pathFor('telegram-terminal');
    const { fixtureDeployment, provision, seedFixtureIdentity, storeGrant } = await import('./pg-fixture.ts');
    const { seedTelegramBinding, seedTelegramPollOperator, seedTelegramReviewGrants } = await import('./telegram-long-poll.ts');
    const { address, replaySession, v1ReviewCallback, v1ReviewCommand, v1ReviewRef } = await import('../fixtures/telegram-review.ts');
    const { LegacyCommandsFixture } = await import('../fixtures/legacy-ingress.ts');
    const { telegramOnce, telegramReport } = await import('../../src/entry/telegram.ts');
    const { emptyGoalIntake } = await import('../fixtures/goal-artifacts.ts');
    const journal = { head: () => Promise.resolve(genesis) };
    const planPath = { ...reportPath, planId: 'telegram-terminal-plan' };
    const reportTasks = fixturePlan.tasks.map(task => ({ ...task, path: { ...planPath, taskId: task.path.taskId } }));
    const reportPlan = { ...fixturePlan, path: planPath, tasks: reportTasks,
      planning: planningMetadata({ ...fixturePlan, tasks: reportTasks }, fixtureDeployment.environmentId) };
    const approvalGrant = { ...ownerGrant, kind: 'direct' as const, grantId: 'telegram-terminal-approval',
      expiresAt: '2999-01-01T00:00:00Z',
      capability: { ...ownerGrant.capability, resource: { ...planPath, kind: 'approval' as const, taskId: null, resourceId: planPath.planId } } };
    const reportAuthority: CommandAuthority = {
      reviewTelegramProduct: gogo,
      verifyReviewTopic: (_context, path, sender: TelegramAddress) =>
        Promise.resolve(path.goalId === reportPath.goalId && canonicalDigest(sender) === canonicalDigest(address)),
      resolvePlanDigests: () => Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash,
        review: fixtureReviewFor(reportPlan) }),
      resolveDecision: () => assert.fail('unexpected direct decision'),
      resolveReplan: () => assert.fail('unexpected replan'),
      authorizeReviewDecision: () => Promise.resolve({
        grants: { ...grantAuthority([approvalGrant]), denyWatermark: 0, replayedDenyWatermark: 0 },
        authorization: { capability: approvalGrant.capability,
          grant: { grantId: approvalGrant.grantId, revision: approvalGrant.revision, revokeEpoch: approvalGrant.revokeEpoch } },
      }),
      authorizeAdmission: () => Promise.resolve(approvalGrant),
      reviewExecution: () => Promise.resolve('eligible'),
      reconcileLifecycle: (_context, path, input) => Promise.resolve(
        path.goalId === reportPath.goalId && input.kind === 'complete' && input.evidence.digest === evidence.digest),
    };
    await provision(admin, async sql => {
      await sql.query("UPDATE v2.memberships SET purposes=array_append(purposes,'owner-review') WHERE scope_id=$1 AND principal_id=$2",
        [scopeKey(gogo), owner.principalId]);
      await seedFixtureIdentity(sql, replaySession(ownerContext, reportPath)(address));
      await seedTelegramPollOperator(sql, ownerContext);
      await seedTelegramBinding(sql, 'terminal-topic', reportPath, v1ReviewRef);
      await storeGrant(sql, approvalGrant, ownerContext);
    });
    const telegramConfig = {
      pool, journal, deployment: { ...fixtureDeployment, telegramProduct: gogo },
      bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
      senderSessionId: replaySession(ownerContext, reportPath)(address).sessionId,
      pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' },
      reportOwner: address, authority: reportAuthority, intake: emptyGoalIntake,
      grant: (_context: unknown, { operation }: { operation: string }) =>
        Promise.resolve({ grantId: 'telegram-long-poll/' + operation, revision: 1, revokeEpoch: 0 }),
    };
    const reportCommands = new LegacyCommandsFixture(broker, reportAuthority);
    const reportIngress = new GoalIngress(broker, reportCommands, client, fixtureDeployment.environmentId);
    const reportOrder = new GoalOrder(broker, workerContext, gogo, reportCommands);
    const connection = await NativeConnection.connect({ address: endpoint.address });
    try {
      const reportWorker = await Worker.create(timedControlOptions({ connection, namespace, environmentId: fixtureDeployment.environmentId,
        scope: gogo, buildId: 'telegram-terminal', order: reportOrder, notifyWorkflow: () => assert.fail('unexpected workflow notice') }));
      await reportWorker.runUntil(async () => {
        const goal = { ...goalFor(reportPath), environmentId: fixtureDeployment.environmentId };
        await reportIngress.submit(ownerContext, { ...fields(reportPath, 'create', 0), kind: 'create_goal', goal });
        const run = client.workflow.getHandle(opaqueWorkflowId(workflowKey(goal.environmentId, reportPath)));
        await stateAt(run, state => state.cursor.sequence === 1);
        const runId = (await run.describe()).runId;
        await seedPlanCritique(admin, ownerContext, reportPlan);
        await reportIngress.submit(ownerContext, { ...fields(reportPath, 'plan', 1), kind: 'publish_plan', plan: reportPlan });
        await seedTelegramReviewGrants(admin, reportPath, reportPlan, ownerContext);
        await stateAt(run, state => state.phase === 'awaiting_approval' && state.cursor.sequence === 2);
        const poll = (update: unknown) => telegramOnce({ ...telegramConfig,
          transportForBot: () => request => {
            assert.equal(request.method, 'getUpdates');
            return Promise.resolve({ status: 200, body: { ok: true, result: [update] } });
          },
        });
        const opened = await poll(v1ReviewCommand);
        assert.equal(opened.dispositions[0]?.disposition, 'command');
        await stateAt(run, state => state.cursor.sequence === 3);
        const { rows: [review] } = await withConnection(admin, sql => sql.query(
          'SELECT body FROM v2.owner_reviews WHERE (scope_id,goal_id,sequence)=($1,$2,3)', [...goalKey(reportPath)]));
        const ticket = ReviewTicket.parse(review?.body);
        assert.equal(ticket.plan?.digest, planDigest(reportPlan));
        const button = ticket.buttons.find(button => button.kind === 'approve');
        assert.ok(button);
        const approved = await poll({ ...v1ReviewCallback, callback_query: { ...v1ReviewCallback.callback_query,
          data: ticket.reviewId + '.' + button.token } });
        assert.equal(approved.dispositions[0]?.disposition, 'command');
        const executing = await stateAt(run, state => state.phase === 'executing');
        const verified = await reportIngress.submit(ownerContext, { ...fields(reportPath, 'verify', executing.cursor.sequence),
          kind: 'goal_control', control: { kind: 'verify' } });
        await stateAt(run, state => state.phase === 'verifying' && state.cursor.sequence === verified.event.sequence);
        const { event } = await reportIngress.submit(ownerContext, { ...fields(reportPath, 'finish', verified.event.sequence),
          kind: 'goal_control', control: { kind: 'complete', evidence } });
        await run.result();
        assert.equal((await run.describe()).runId, runId);
        assert.equal(await telegramReport({ ...telegramConfig,
          transportForBot: () => request => {
            assert.deepEqual(request, { method: 'sendMessage',
              body: { chat_id: address.chatId, message_thread_id: Number(address.topicId), text: 'Goal completed' } });
            return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 509 } } });
          },
        }), true);
        const { rows: [receipt] } = await withConnection(admin, sql => sql.query(`SELECT o.telegram_receipt,s.phase,
          s.lineage = h.workflow_lineage AS same_run FROM v2.outbox o JOIN v2.workflow_steps s USING (scope_id,goal_id,sequence)
          JOIN v2.goal_heads h USING (scope_id,goal_id) WHERE (o.scope_id,o.goal_id,o.event_id)=($1,$2,$3)`,
        [...goalKey(reportPath), event.eventId]));
        assert.deepEqual(receipt, { telegram_receipt: { chatId: address.chatId, topicId: address.topicId, messageId: 509 },
          phase: 'completed', same_run: true });
        st.diagnostic(JSON.stringify({ approvalEventId: approved.dispositions[0]?.eventId,
          terminalEventId: canonicalDigest(event.eventId), messageId: 509 }));
      });
    } finally {
      await connection.close();
    }
    assert.deepEqual(resumed.wait, initial.wait);
    assert.equal((await handle(waitPath).describe()).runId, runId);
    assert.deepEqual((await create(waitPath)).event, created.event);
    const waitingRun = handle(waitPath);
    await waitingRun.signal(WAKE_SIGNAL, created.event.sequence);
    await waitingRun.signal(WAKE_SIGNAL, created.event.sequence);
    const wake = Math.max(resumed.wake, created.event.sequence) + 1;
    await waitingRun.signal(WAKE_SIGNAL, wake);
    const afterDuplicateWakes = await stateAt(waitingRun, s => s.wake >= wake, 'duplicate wakes processed');
    assert.deepEqual(afterDuplicateWakes.wait, initial.wait);
    const waitEpoch = resumed.wait?.epoch ?? assert.fail('missing wait epoch');
    await assert.rejects(control(waitPath, 'stale', 3, { kind: 'answer', wait: question, epoch: waitEpoch - 1, answer: evidence }),
      /stale_goal_wait/);
    await assert.rejects(control(waitPath, 'out-of-scope', 3, {
      kind: 'answer', wait: question, epoch: waitEpoch, answer: { ...evidence, evidenceId: 'other-product-answer' },
    }), /goal_answer_unavailable/);
    const history = await waitingRun.fetchHistory();
    assert.ok(history.events && history.events.length > 10);
    // Keep the Node test runner's SIGTERM watchdog available during replay.
    Runtime.install({ shutdownSignals: [] });
    await Worker.runReplayHistory({ workflowsPath }, history);
    scanHistory(history);
    assert.equal(worker.messages.filter(message => message === 'reasoning').length, 0);
    await worker.kill('SIGTERM');
    const rollback = process(st, 'fixture-a', 'normal', true);
    await rollback.wait('ready');
    assert.deepEqual((await stateAt(handle(waitPath), s => s.phase === 'waiting_input')).wait, initial.wait);
    assert.equal((await handle(waitPath).describe()).runId, runId);
    await rollback.kill('SIGTERM');
  });

  await t.test('#21/1.04 Temporal Activity retries one durable scheduler claim',
    st => temporalSchedulerClaimCase(st, admin, pool, client, endpoint.address));

  for (const [name, scenario] of [
    ['#12/1.02 and #12/1.01 reject A and admit B once after fresh Owner review', 'replan-worker'],
    ['#377 resume after stop orders the existing Owner approval exactly once', 'pending-admission'],
    ['#377 confirmed expiry fences admission, accepts one generation and cancels durably', 'expired-authorization'],
    ['#377 cancel committed after expiry beats the authorization hold', 'expiry-cancel-race'],
    ['#377 a verified terminal failure abandons an open readback and closes the Workflow', 'readback-abandon'],
    ['#377 late resume and wake keep the completed Goal terminal', 'terminal-completion'],
  ] as const) {
    await t.test(name, async st => { await replanWorkerCase(st, admin, pool, client, endpoint.address, stateAt, eventually, scenario); });
  }

  await t.test('Kill after DB transition commit before the response re-drives exactly the recorded turn', async st => {
    const path = pathFor('commit-response');
    const worker = process(st, 'fixture-a', 'kill-after-commit');
    await worker.wait('ready');
    const before = pathFor('before-commit');
    await Promise.all([create(path), create(before)]);
    await Promise.all([worker.wait('committed'), worker.wait('before-commit')]);
    await worker.kill('SIGKILL');
    assert.equal(Number((await inspectHead(path))?.workflow_sequence), 1);
    assert.equal(Number((await inspectHead(before))?.workflow_sequence), 0);
    const replacement = process(st, 'fixture-b');
    await replacement.wait('ready');
    for (const recovered of [before, path]) {
      await stateAt(handle(recovered), s => s.cursor.sequence === 1 && !s.fence);
      const rows = await withConnection(admin, sql => sql.query(
        'SELECT sequence FROM v2.workflow_steps WHERE scope_id=$1 AND goal_id=$2', [...goalKey(recovered)]));
      assert.equal(rows.rowCount, 1);
      assert.deepEqual(await noticesFor(recovered), []);
    }
    await replacement.kill('SIGTERM');
  });

  await t.test('Heartbeat loss pauses for reconciliation and retains the claim without a permanent fence', async st => {
    const path = pathFor('heartbeat-loss');
    const worker = process(st, 'fixture-a', 'heartbeat-loss');
    await worker.wait('ready');
    await create(path);
    await control(path, 'start', 1, { kind: 'start_reasoning' });
    await worker.wait('reasoning');
    const paused = await stateAt(handle(path), s => s.phase === 'paused' || s.fence, 'Goal to pause after heartbeat loss');
    assert.equal(paused.phase, 'paused');
    assert.equal(paused.fence, false);
    assert.equal(paused.blocked, undefined);
    assert.equal(paused.reasoningRetry, undefined);
    const history = await handle(path).fetchHistory();
    assert.ok(history.events?.some(({ activityTaskStartedEventAttributes: started }) =>
      started?.attempt === 2 && decodeTimeoutType(started.lastFailure?.timeoutFailureInfo?.timeoutType) === TimeoutType.HEARTBEAT),
    'reasoning retry must follow a heartbeat timeout');
    assert.equal(worker.messages.filter(message => message === 'reasoning').length, 1);
    const claim = () => withConnection(admin, sql => sql.query(
      'SELECT status FROM v2.reasoning_segments WHERE scope_id=$1 AND goal_id=$2', [...goalKey(path)]));
    assert.deepEqual((await claim()).rows, [{ status: 'running' }]);
    const status = await ingress.status(ownerContext, path);
    await assert.rejects(control(path, 'unsafe-resume', status.commandRevision, {
      kind: 'resume', evidence: question,
    }), /reconciliation_required/);
    await worker.releaseReasoning();
    await worker.wait('reasoning-exit');
    assert.partialDeepStrictEqual(await inspectHead(path), { admission_open: false, workflow_fenced: false });
    const cancelled = await control(path, 'cancel', status.commandRevision, { kind: 'cancel', confirmed: true, reason: evidence });
    await stateAt(handle(path), s => s.phase === 'cancelling');
    await control(path, 'finish', cancelled.event.sequence, { kind: 'finish_cancel', evidence });
    await handle(path).result();
    assert.deepEqual((await claim()).rows, [{ status: 'reconciled' }]);
    await worker.kill('SIGTERM');
  });

  await t.test('R48-01 refused admission parks once, notifies the Owner and waits for a recorded disposition', async st => {
    let disposition = false;
    let checks = 0;
    const fixture = await reasoningFixture(admin, broker, retryBindings, 'admission-reconcile', {
      approved: true, reconcileAdmission: () => { checks++; return Promise.resolve(disposition); },
    });
    const { path } = fixture;
    const connection = await NativeConnection.connect({ address: endpoint.address });
    try {
      const recoveredIngress = new GoalIngress(broker, fixture.commands, client, environmentId);
      const submit = (command: object) => recoveredIngress.submit(fixture.ownerContext, command);
      const delivered: WorkflowNotice[] = [];
      const worker = await createGoalWorker({ connection, namespace, environmentId, scope: retryScope,
        buildId: 'fixture-retry-admission', order: fixture.order,
        notifyWorkflow: notice => { delivered.push(notice); return Promise.resolve(); } });
      await worker.runUntil(async () => {
        await submit(fixture.create);
        await seedPlanCritique(admin, fixture.ownerContext, fixture.plan);
        await submit(fixture.publish);
        // Set the same durable bit a stop or a material replan leaves behind.
        await withConnection(admin, sql => sql.query(`UPDATE v2.goal_heads SET workflow_needs_reconciliation=true
          WHERE scope_id=$1 AND goal_id=$2`, fixture.keys));
        await submit(fixture.approve);
        const run = handle(path);
        const blocked = await stateAt(run, state => !!state.recovery?.incident?.notice);
        const status = await recoveredIngress.status(fixture.ownerContext, path);
        const reason = 'GOAL_ADMISSION_RECONCILIATION_REQUIRED';
        assert.equal(blocked.recovery?.incident?.reason, reason);
        assert.equal(blocked.admission, false);
        assert.equal(status.admissionOpen, false);
        await eventually(st.signal, 'admission notice ACK', async () => {
          const rows = await noticesFor(path);
          return rows[0]?.delivered_at ? rows[0] : null;
        });
        assert.deepEqual(delivered.map(notice => notice.code), [reason]);
        const resume = { ...fields(path, 'resume-admission', status.commandRevision), kind: 'goal_control',
          control: { kind: 'resume_blocked', blockId: blocked.recovery?.incident?.id, evidence } };
        await assert.rejects(submit({ ...resume, control: { ...resume.control, evidence: question } }), /reconciliation_required/);
        disposition = true;
        assert.equal(checks, 1);
        assert.equal((await run.query<Snapshot>(STATE_QUERY)).fence, true);
        const resumed = await submit(resume);
        await stateAt(run, state => state.phase === 'executing' && state.cursor.sequence > resumed.event.sequence);
        assert.equal((await recoveredIngress.status(fixture.ownerContext, path)).admissionOpen, true);
        assert.equal(checks, 2);
        assert.equal((await noticesFor(path)).length, 1);
        await run.terminate();
      });
    } finally { await connection.close(); }
  });

  await t.test('G3-27 ordered admission reports changed evidence in one hard incident', async st => {
    const f = await reasoningFixture(admin, broker, retryBindings, 'g3-stale-admission', { approved: true });
    const ingress = new GoalIngress(broker, f.commands, client, environmentId);
    // Stage approval before starting the control worker so evidence changes strictly between approval and admission.
    await ingress.submit(f.ownerContext, f.create);
    await seedPlanCritique(admin, f.ownerContext, f.plan);
    await ingress.submit(f.ownerContext, f.publish);
    await ingress.submit(f.ownerContext, f.approve);
    const review = fixtureReview(f.plan.path) ?? assert.fail('missing fixture authority');
    let reads = 0;
    review.readEvidence = () => {
      reads++;
      return Promise.resolve({ manifestDigest: canonicalDigest('changed-source'), acceptance: [], contracts: [] });
    };
    const connection = await NativeConnection.connect({ address: endpoint.address });
    try {
      const delivered: WorkflowNotice[] = [];
      const worker = await createGoalWorker({ connection, namespace, environmentId, scope: retryScope, order: f.order,
        buildId: 'g3-stale-admission', notifyWorkflow: notice => { delivered.push(notice); return Promise.resolve(); } });
      await worker.runUntil(async () => {
        const run = handle(f.path);
        const state = await stateAt(run, state => !!state.recovery?.incident?.notice);
        assert.equal(state.recovery?.incident?.mode, 'hard');
        assert.equal(state.recovery?.incident?.reason, 'GOAL_PLAN_REVIEW_REQUIRED');
        assert.equal(reads, 1);
        await eventually(st.signal, 'stale critique notice', () => Promise.resolve(delivered.length === 1 ? true : null));
        assert.deepEqual(delivered.map(item => item.code), ['GOAL_PLAN_REVIEW_REQUIRED']);
        await run.terminate();
      });
    } finally { await connection.close(); }
  });

  await t.test('R48-07 pre-plan final start checks Temporal while the independent DB hold is denied', async st => {
    const fixture = await reasoningFixture(admin, broker, retryBindings, 'preplan-fence-before-hold');
    const { path, sequence, window, workerContext, store } = fixture;
    const turn = await fixture.begin();
    await openCaseWindow(st, window);
    const anchor = fixture.anchor();
    const proof = { trigger: anchor.cursor, generation: 1, incidentId: '45a45832-a84b-4498-9e0f-392bd487c383' };
    const input = { ...anchor, turn: proof };
    assert.equal((await fixture.order.claim(input)).status, 'ready');
    assert.ok(await store.reserve(path, sequence, window, turn, 'fixture-nonce', hash, proof));
    let denyHold = true;
    class FaultyOrder extends GoalOrder {
      override poll(anchor: Anchor): ReturnType<GoalOrder['poll']> {
        if (anchor.ref.goal === input.ref.goal) throw new Error('plan_digest_mismatch');
        return super.poll(anchor);
      }
      override holdRecovery(...args: Parameters<GoalOrder['holdRecovery']>): ReturnType<GoalOrder['holdRecovery']> {
        if (denyHold) throw Object.assign(new Error('denied hold'), { code: '42501' });
        return super.holdRecovery(...args);
      }
    }
    const order = new FaultyOrder(broker, workerContext, retryScope, fixture.commands);
    const connection = await NativeConnection.connect({ address: endpoint.address });
    try {
      const queue = workflowQueues(environmentId, retryScope);
      const worker = await createGoalWorker({ connection, namespace, environmentId, scope: retryScope,
        buildId: 'fixture-preplan-fence', order, notifyWorkflow: () => Promise.resolve() });
      await worker.runUntil(async () => {
        const run = await client.workflow.start(WORKFLOW_TYPE, { workflowId: opaqueWorkflowId(input.ref.goal),
          taskQueue: queue.control, args: [{ goal: input.ref.goal, reasoningQueue: queue.reasoning,
            continuation: { ...fixture.snapshot, reasoningQueue: queue.reasoning, reasoningTrigger: input.cursor,
              recovery: { kind: 'Active', generation: 1, parkGeneration: 0, turn: proof } } }] });
        try {
          const state = await stateAt(run, s => s.recovery?.kind === 'Parked' && s.recovery.operation.kind === 'hold');
          const id = state.recovery?.incident?.id ?? assert.fail('missing recoverable incident');
          assert.equal(state.recovery?.incident?.notice, null);
          assert.partialDeepStrictEqual(await inspectHead(path), { admission_open: false, workflow_fenced: false });
          const effects = new Effects(broker, async (...args) => ({ ...await fixture.resolve(...args),
            reasoning: await store.authorizeStart(path, sequence, window, turn, hash, 'fixture-nonce', args[4], proof),
          }), () => Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash }),
          fixture.effectPolicy, workflowDispatchCheck(client));
          let calls = 0;
          await assert.rejects(effects.dispatch(workerContext, turn.intent, turn.attempt, turn.args, () => {
            calls++;
            return Promise.resolve({ kind: 'response_lost' });
          }, { prePlan: fixture.prePlan }), /workflow_recovery_required/);
          assert.equal(calls, 0);
          const parked = await stateAt(run, s => s.recovery?.kind === 'Parked');
          assert.equal(parked.recovery?.kind === 'Parked' && parked.recovery.failure.reason, 'GOAL_AUTHORITY_REVOKED');
          assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: false, statuses: [] });
          await effects.reconcile(workerContext, turn.attempt, () => Promise.resolve({ kind: 'proven_absence', receipt: evidence }));
          assert.equal(await order.defer(input), 'queued');
          denyHold = false;
          await run.signal(REDRIVE_SIGNAL, { incidentId: id, parkGeneration: parked.recovery?.parkGeneration });
          await stateAt(run, s => !!s.recovery?.incident?.notice);
          await eventually(st.signal, 'pre-plan incident ACK', async () => (await noticesFor(path))[0]?.delivered_at ?? null);
        } finally { await run.terminate(); }
      });
    } finally { await connection.close(); }
  });

  await t.test('R48-02 a worker killed after durable start leaves the claim and reservation for readback', async st => {
    const fixture = await reasoningFixture(admin, broker, retryBindings, 'reasoning-queue-offline');
    const { path, workerContext, store, window, sequence } = fixture;
    setTiming(st, path, { ...reasoningCrashTiming, pollMs: fastPollMs });
    await openCaseWindow(st, window);
    await fixture.execute(fixture.create);
    const turn = await fixture.bindTurn();
    const worker = process(st, 'fixture-reasoning-only', 'reasoning-only');
    await worker.wait('ready');
    const connection = await NativeConnection.connect({ address: endpoint.address });
    try {
      const controls = await Worker.create({ connection, namespace, workflowBundle,
        taskQueue: workflowQueues(environmentId, retryScope).control,
        activities: controlActivities(fixture.order) });
      const testIngress = new GoalIngress(broker, fixture.commands, client, environmentId);
      await controls.runUntil(async () => {
        await testIngress.submit(fixture.ownerContext, fixture.start);
        await worker.wait('reasoning');
        const active = await handle(path).query<Snapshot>(STATE_QUERY);
        const proof = active.recovery?.turn ?? assert.fail('missing live turn proof');
        const pauseInput = { ref: { goal: active.goal, lineage: active.lineage ?? assert.fail('missing lineage') }, cursor: active.cursor };
        const nonce = 'fixture-nonce';
        assert.equal(await store.reserve(path, sequence, window, turn, nonce, hash, proof), true);
        const effects = new Effects(broker, async (...args) => ({
          ...await fixture.resolve(...args),
          reasoning: await store.authorizeStart(path, sequence, window, turn, hash, nonce, args[4], proof),
        }), () => Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash }), fixture.effectPolicy, workflowDispatchCheck(client));
        // Kill the held Activity from the invocation callback, after #43 commits started_at.
        assert.equal(await effects.dispatch(workerContext, turn.intent, turn.attempt, turn.args, async () => {
          assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: [] });
          await worker.kill('SIGKILL');
          return { kind: 'response_lost' };
        }, { prePlan: fixture.prePlan }), 'unknown');
        const run = handle(path);
        const paused = await stateAt(run, state => state.phase === 'paused' || state.fence);
        assert.equal(paused.phase, 'paused');
        assert.equal(paused.fence, false);
        assert.equal(paused.blocked, undefined);
        const history = await run.fetchHistory();
        assert.equal(history.events?.filter(event => event.activityTaskScheduledEventAttributes?.activityType?.name === 'runRecoveryTurn').length, 1);
        assert.equal(worker.messages.filter(event => event === 'reasoning').length, 1);
        const claim = await withConnection(admin, sql => sql.query(`SELECT status FROM v2.reasoning_segments
          WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`, [...fixture.keys, sequence]));
        assert.deepEqual(claim.rows, [{ status: 'running' }]);
        const ledger = await withConnection(admin, sql => sql.query(`SELECT kind FROM v2.usage_ledger
          WHERE scope_id=$1 AND invocation_id=$2`, [fixture.keys[0], turn.invocation.invocationId]));
        assert.deepEqual(ledger.rows, [{ kind: 'reservation' }]);
        assert.deepEqual(await fixture.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['unknown'] });
        await store.notice(path, sequence, turn.attempt.deliveryAttemptId, 'codex', 'reconciliation_required', undefined, proof.incidentId);
        assert.equal(await store.deliverNotice(path, () => assert.fail('duplicate late launcher notice')), false);
        const status = await testIngress.status(fixture.ownerContext, path);
        await stateAt(run, state => state.cursor.sequence === status.commandRevision);
        await assert.rejects(testIngress.submit(fixture.ownerContext, { ...fields(path, 'unsafe-resume', status.commandRevision),
          kind: 'goal_control', control: { kind: 'resume', evidence: question } }), /reconciliation_required/);
        assert.equal(await fixture.order.pauseForReconciliation(pauseInput), 'blocked', 'replayed pause after a lost Activity reply');
        assert.equal((await noticesFor(path)).length, 1, 'R48-08 ordered pause must enqueue one Owner notice');
        // The synthetic invocation made no remote write. Reconcile before freeing the global claim for later cases.
        await effects.reconcile(workerContext, turn.attempt, () => Promise.resolve({ kind: 'proven_absence', receipt: evidence }));
        const cancelled = await testIngress.submit(fixture.ownerContext, { ...fields(path, 'cancel', status.commandRevision),
          kind: 'goal_control', control: { kind: 'cancel', confirmed: true, reason: evidence } });
        await stateAt(run, state => state.phase === 'cancelling');
        await testIngress.submit(fixture.ownerContext, { ...fields(path, 'finish-cancel', cancelled.event.sequence),
          kind: 'goal_control', control: { kind: 'finish_cancel', evidence } });
        await run.result();
      });
      // Restart only the control queue. The reasoning worker is still offline.
      const deliveries: WorkflowNotice[] = [];
      const relay = await Worker.create(timedControlOptions({ connection, namespace, environmentId, scope: retryScope,
        buildId: 'fixture-offline-notice', order: fixture.order, notifyWorkflow: notice => {
          deliveries.push(notice);
          return deliveries.length === 1 ? Promise.reject(new Error('lost Owner ACK')) : Promise.resolve();
        } }));
      await relay.runUntil(async () => {
        const notice = await eventually(st.signal, 'readback notice ACK', async () => {
          const rows = await noticesFor(path);
          assert.equal(rows.length, 1);
          return rows[0]?.delivered_at ? rows[0] : null;
        });
        assert.deepEqual(deliveries.map(({ eventId, code }) => [eventId, code]),
          Array.from({ length: 2 }, () => [notice.event_id, REASONING_RECONCILIATION_REQUIRED]));
        assert.equal(await fixture.order.deliverNotice(path, () => assert.fail('duplicate notice')), false);
      });
    } finally { await connection.close(); }
  });

  for (const scenario of ['ClaimedWorkerDiesBeforeStartedAt', 'PermanentFailureAfterStartedAtRequiresReadback',
    'StallSurvivesUsageCommitRace', 'ResumeAfterReadbackFaultPreservesTurnAndPendingStop',
    'LauncherFirstDiesBeforeAckControlDeliversSameId'] as const) {
    await t.test(scenario, async st => {
      const goalId = 'recovery-' + scenario.toLowerCase();
      const fixture = await reasoningFixture(admin, broker, retryBindings, goalId);
      const { path, order, store, sequence, window } = fixture;
      await openCaseWindow(st, window);
      await fixture.execute(fixture.create);
      const request = await fixture.bindTurn();
      const afterStart = scenario === 'PermanentFailureAfterStartedAtRequiresReadback';
      const launcherFirst = scenario === 'LauncherFirstDiesBeforeAckControlDeliversSameId';
      const beforeStartDeath = scenario === 'ClaimedWorkerDiesBeforeStartedAt';
      const resumeWithFault = scenario === 'ResumeAfterReadbackFaultPreservesTurnAndPendingStop';
      setTiming(st, path, {
        ...reasoningTimeout,
        ...(resumeWithFault && { pollMs: fastPollMs }),
      });
      const queue = workflowQueues(environmentId, retryScope);
      const connection = await NativeConnection.connect({ address: endpoint.address });
      const deliveries: WorkflowNotice[] = [];
      let invokes = 0;
      let lookupDenied = false;
      let stopDenied = resumeWithFault;
      let usageSequence: number | undefined;
      let completedLaunch: (() => void) | undefined;
      let inspectAllowed: (() => void) | undefined;
      const launched = new Promise<void>(resolve => { completedLaunch = resolve; });
      const canInspect = new Promise<void>(resolve => { inspectAllowed = resolve; });
      const inspect = order.inspectTurn.bind(order);
      st.mock.method(order, 'inspectTurn', async (...args: Parameters<typeof inspect>) => {
        await canInspect;
        return inspect(...args);
      });
      if (scenario === 'StallSurvivesUsageCommitRace') {
        const record = order.recordRecovery.bind(order);
        st.mock.method(order, 'recordRecovery', async (...args: Parameters<typeof record>) => {
          if (usageSequence === undefined) usageSequence = (await fixture.appendPlanningUsage(sequence)).sequence;
          return record(...args);
        });
      }
      const commit = order.commit.bind(order);
      st.mock.method(order, 'commit', (...args: Parameters<typeof commit>) => {
        if (stopDenied && args[0].pending.control.kind === 'stop') throw Object.assign(new Error('fixture SQL permission'), { code: '42501' });
        return commit(...args);
      });
      const lookup = order.lookupRecovery.bind(order);
      st.mock.method(order, 'lookupRecovery', (...args: Parameters<typeof lookup>) => {
        if (lookupDenied) throw Object.assign(new Error('fixture SQL permission'), { code: '42501' });
        return lookup(...args);
      });
      const testIngress = new GoalIngress(broker, fixture.commands, client, environmentId);
      const run = handle(path);
      const begun = await (beforeStartDeath ? (async () => {
        const child = process(st, 'fixture-pre-start-crash', 'reasoning-only');
        await child.wait('ready');
        return child;
      })() : Promise.resolve(null));
      try {
        const controls = await Worker.create({ connection, namespace, workflowBundle, taskQueue: queue.control,
          activities: controlActivities(order),
          ...(resumeWithFault && fastStickyTimeout),
        });
        const reasonWorker = begun ? null : await Worker.create({ connection, namespace, taskQueue: queue.reasoning,
          activities: reasoningActivities(order, async input => {
            const proof = input.turn ?? assert.fail('missing claim generation');
            const nonce = 'fixture-readback-nonce';
            assert.equal(await store.reserve(path, sequence, window, request, nonce, hash, proof), true);
            if (afterStart) {
              const effects = new Effects(broker, async (...args) => ({
                ...await fixture.resolve(...args),
                reasoning: await store.authorizeStart(path, sequence, window, request, hash, nonce, args[4], proof),
              }), () => Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash }),
              fixture.effectPolicy, workflowDispatchCheck(client));
              assert.equal(await effects.dispatch(fixture.workerContext, request.intent, request.attempt, request.args, async () => {
                invokes++;
                assert.equal((await fixture.dbState(request.attempt.deliveryAttemptId)).start, true);
                return { kind: 'response_lost' };
              }, { prePlan: fixture.prePlan }), 'unknown');
            }
            if (launcherFirst) await store.notice(path, sequence, request.attempt.deliveryAttemptId,
              'codex', 'reconciliation_required', undefined, proof.incidentId);
            completedLaunch?.();
            if (afterStart) return { kind: 'reasoned', wait: null, checkpoint: { ...evidence, revision: -1 } };
            throw new Error('reasoning_effect_reconciliation_required');
          }, workflowDispatchCheck(client)),
        });
        await controls.runUntil(async () => {
          if (reasonWorker) await reasonWorker.runUntil(async () => {
            await testIngress.submit(fixture.ownerContext, fixture.start);
            await launched;
          });
          else if (begun) {
            await testIngress.submit(fixture.ownerContext, fixture.start);
            await begun.wait('reasoning');
            const snapshot = await run.query<Snapshot>(STATE_QUERY);
            const proof = snapshot.recovery?.turn ?? assert.fail('missing claimed turn');
            assert.equal(await store.reserve(path, sequence, window, request, 'fixture-pre-start-nonce', hash, proof), true);
            assert.equal((await fixture.dbState(request.attempt.deliveryAttemptId)).start, undefined);
            await begun.kill('SIGKILL');
          }
          inspectAllowed?.();
          const paused = await stateAt(run, s => s.phase === 'paused');
          const incident = paused.recovery?.incident ?? assert.fail('missing readback incident');
          assert.equal(incident.mode, 'readback');
          assert.equal(incident.reason, afterStart ? 'GOAL_SCHEMA_MISMATCH' : REASONING_RECONCILIATION_REQUIRED);
          assert.equal(incident.retained?.sequence, sequence);
          assert.equal((await noticesFor(path)).length, 1);
          assert.equal(invokes, afterStart ? 1 : 0);
          assert.equal((await fixture.dbState(request.attempt.deliveryAttemptId)).start, afterStart ? true : undefined);
          const rows = await withConnection(admin, sql => sql.query(`SELECT kind FROM v2.usage_ledger
            WHERE scope_id=$1 AND invocation_id=$2`, [fixture.keys[0], request.invocation.invocationId]));
          assert.deepEqual(rows.rows, [{ kind: 'reservation' }]);
          if (usageSequence !== undefined) assert.ok(paused.cursor.sequence > usageSequence);
          if (stopDenied) {
            const status = await testIngress.status(fixture.ownerContext, path);
            const submitted = await testIngress.submit(fixture.ownerContext, { ...fields(path, 'pending-stop', status.commandRevision),
              kind: 'goal_control', control: { kind: 'stop' } });
            const parked = await stateAt(run, s => s.recovery?.kind === 'Parked' && s.recovery.operation.kind === 'commit');
            assert.equal(parked.pending?.sequence, submitted.event.sequence);
            assert.equal(parked.cursor.sequence, paused.cursor.sequence);
            assert.deepEqual(parked.recovery?.readback?.trigger, incident.turn?.trigger);
            lookupDenied = true;
            stopDenied = false;
            const args = ['redrive', path.goalId, incident.id, String(parked.recovery?.parkGeneration)];
            await assert.rejects(testIngress.operatorCli(fixture.workerContext, args, () => {}), /goal_operator_owner_required/);
            await testIngress.operatorCli(fixture.ownerContext, args, () => {});
            const lookupPark = await stateAt(run, s => s.recovery?.kind === 'Parked' && s.recovery.operation.kind === 'lookup');
            assert.equal(lookupPark.cursor.sequence, submitted.event.sequence);
            assert.equal(lookupPark.pending, null);
            assert.deepEqual(lookupPark.recovery?.readback?.trigger, incident.turn?.trigger);
            const listed = await eventually(st.signal, 'operator sees recorded incident with denied lookup', async () => {
              for await (const entry of listParkedGoalWorkflows(client, environmentId, retryScope)) {
                if (entry.kind === 'parked' && entry.workflowId === run.workflowId && entry.operation === 'lookup') return entry;
              }
              return null;
            });
            assert.equal(listed.incident?.notice, incident.notice);
            lookupDenied = false;
            await testIngress.redrive(fixture.ownerContext, path, { incidentId: incident.id, parkGeneration: lookupPark.recovery?.parkGeneration });
          }
        });
        const relay = await Worker.create(timedControlOptions({ connection, namespace, environmentId, scope: retryScope,
          buildId: 'r48-recovery-matrix', order, notifyWorkflow: notice => {
            deliveries.push(notice);
            return Promise.resolve();
          } }));
        await relay.runUntil(async () => {
          const notice = await eventually(st.signal, 'control-only delivery ACK', async () =>
            (await noticesFor(path)).find(row => row.delivered_at) ?? null);
          assert.deepEqual(deliveries.filter(message => message.path.goalId === path.goalId).map(message => message.eventId), [notice.event_id]);
          const effects = new Effects(broker, fixture.resolve, () => Promise.resolve({
            effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash,
          }), fixture.effectPolicy);
          const denied = new Effects(broker, fixture.resolve, fixture.resolvePlanDigests,
            { ...fixture.effectPolicy, grant: () => Promise.resolve(undefined) });
          const verifyStop = st.mock.fn(() => Promise.resolve(evidence));
          const readback = st.mock.method(store, 'readRecoveryReceipt');
          const recoveryState = () => withConnection(admin, async sql => ({
            ledger: (await sql.query(`SELECT body FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id=$2 ORDER BY kind`,
              [fixture.keys[0], request.invocation.invocationId])).rows,
            retry: (await sql.query(`SELECT body FROM v2.reasoning_turns
              WHERE scope_id=$1 AND goal_id=$2 AND invocation_id=$3 AND stage='retryable'`,
            [...fixture.keys, request.invocation.invocationId])).rows,
          }));
          const before = await recoveryState();
          await assertPolicyDenial(admin, reconcileReasoning(denied, store, path, request, verifyStop), 'grant_invalid_or_expired');
          assert.equal(verifyStop.mock.callCount(), 0);
          assert.equal(readback.mock.callCount(), 0);
          assert.deepEqual(await recoveryState(), before);
          const disposition = await reconcileReasoning(effects, store, path, request, () => Promise.resolve(evidence));
          assert.equal(disposition, afterStart ? 'quarantined' : 'absent');
          const status = await testIngress.status(fixture.ownerContext, path);
          const cancel = await testIngress.submit(fixture.ownerContext, { ...fields(path, 'cancel', status.commandRevision),
            kind: 'goal_control', control: { kind: 'cancel', confirmed: true, reason: evidence } });
          await stateAt(run, s => s.phase === 'cancelling');
          await testIngress.submit(fixture.ownerContext, { ...fields(path, 'finish', cancel.event.sequence),
            kind: 'goal_control', control: { kind: 'finish_cancel', evidence } });
          await run.result();
          const claim = await withConnection(admin, sql => sql.query(`SELECT status FROM v2.reasoning_segments
            WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`, [...fixture.keys, sequence]));
          assert.deepEqual(claim.rows, [{ status: 'reconciled' }]);
        });
      } finally {
        inspectAllowed?.();
        if (await run.describe().then(r => r.status.name === 'RUNNING', () => false)) await run.terminate();
        await connection.close();
      }
    });
  }

  await t.test('CancellationExposesPriorIncidentAndPendingCancelWhileWriteDenied', async st => {
    const fixture = await reasoningFixture(admin, broker, retryBindings, 'r48-cancel-prior-incident');
    const { path, order } = fixture;
    const record = fixture.commands.recordWorkflowBlock.bind(fixture.commands);
    let denied = true;
    const store = st.mock.method(fixture.commands, 'recordWorkflowBlock', (...args: Parameters<typeof record>) => {
      if (denied) throw Object.assign(new Error('fixture write permission'), { code: '42501' });
      return record(...args);
    });
    const commit = order.commit.bind(order);
    st.mock.method(order, 'commit', (step: Parameters<typeof commit>[0]) => {
      if (step.pending.control.kind === 'stop') throw Object.assign(new Error('fixture projection permission'), { code: '42501' });
      return commit(step);
    });
    const connection = await NativeConnection.connect({ address: endpoint.address });
    try {
      const received = new Set<string>();
      const worker = await createGoalWorker({ connection, namespace, environmentId, scope: retryScope,
        buildId: 'r48-prior-cancellation', order, notifyWorkflow: ({ eventId }) => { received.add(eventId); return Promise.resolve(); } });
      const gateway = new GoalIngress(broker, fixture.commands, client, environmentId);
      const run = handle(path);
      await worker.runUntil(async () => {
        await gateway.submit(fixture.ownerContext, fixture.create);
        await stateAt(run, s => s.cursor.sequence === 1);
        const submitted = await gateway.submit(fixture.ownerContext, { ...fields(path, 'stop', 1), kind: 'goal_control',
          control: { kind: 'stop' } });
        const first = await stateAt(run, s => s.recovery?.kind === 'Parked' && s.recovery.operation.kind === 'record');
        const original = first.recovery?.incident ?? assert.fail('missing original incident');
        await run.cancel();
        const closing = await stateAt(run, s => s.recovery?.cancelIntent === true);
        assert.deepEqual(closing.recovery?.incident, original);
        assert.equal(closing.pending?.sequence, submitted.event.sequence);
        assert.equal(closing.cursor.sequence, 1);
        assert.equal((await run.describe()).status.name, 'RUNNING');
        assert.equal(store.mock.callCount(), 1);
        assert.deepEqual(await noticesFor(path), []);
        denied = false;
        await gateway.redrive(fixture.ownerContext, path, {
          incidentId: original.id, parkGeneration: closing.recovery?.parkGeneration,
        });
        await assert.rejects(run.result(), { name: 'WorkflowFailedError' });
        assert.equal((await run.describe()).status.name, 'CANCELLED');
        const notices = await eventually(st.signal, 'two independent cancellation and recovery ACKs', async () => {
          const rows = await noticesFor(path);
          return rows.length === 2 && rows.every(row => row.delivered_at) ? rows : null;
        });
        assert.equal(received.size, 2);
        assert.deepEqual(new Set(notices.map(row => row.event_id)), received);
        const check = await withConnection(admin, sql => sql.query(`SELECT recovery_incident,body->'reference'->>'evidenceId' AS reason
          FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND recovery_incident IS NOT NULL ORDER BY sequence`, fixture.keys));
        assert.deepEqual(check.rows.map(row => row.reason), ['GOAL_AUTHORITY_REVOKED', 'GOAL_WORKFLOW_CANCELLED']);
        assert.equal(check.rows[0]?.recovery_incident, original.id);
        assert.notEqual(check.rows[1]?.recovery_incident, original.id);
      });
    } finally { await connection.close(); }
  });

  await t.test('R48-03 notice write exhaustion holds an executing Goal and recovers without an incident signal', async st => {
    const fixture = await reasoningFixture(admin, broker, retryBindings, 'fence-storage-recovery', { approved: true });
    const { path } = fixture;
    setTiming(st, path, { ...fastControlRetry, control: fixtureGateTimeouts, recoveryProbeMs: 1 });
    const failureCount = 12;
    const probe = fixtureGate();
    let failPoll = false;
    let attempts = 0;
    const record = fixture.commands.recordWorkflowBlock.bind(fixture.commands);
    st.mock.method(fixture.commands, 'recordWorkflowBlock', (...args: Parameters<typeof record>) => {
      attempts++;
      if (attempts <= failureCount) throw Object.assign(new Error('fixture notice storage outage'), { code: '08006' });
      return record(...args);
    });
    class FaultyOrder extends GoalOrder {
      override poll(input: Anchor): ReturnType<GoalOrder['poll']> {
        if (failPoll && input.ref.goal === workflowKey(environmentId, path)) {
          throw new Error('unsupported_reasoning_history');
        }
        return super.poll(input);
      }
    }
    const order = new FaultyOrder(broker, fixture.workerContext, retryScope, fixture.commands);
    const deliveries: WorkflowNotice[] = [];
    const connection = await NativeConnection.connect({ address: endpoint.address });
    try {
      const options = timedControlOptions({ connection, namespace, environmentId, scope: retryScope,
        buildId: 'fixture-retry-fence', order, notifyWorkflow: notice => { deliveries.push(notice); return Promise.resolve(); } });
      const activities = controlActivities(order);
      const worker = await Worker.create({ ...options, activities: { ...activities,
        async recordRecovery(...args: Parameters<typeof activities.recordRecovery>) {
          // Hold the automatic probe before it opens a transaction or attempts a write.
          if (attempts === failureCount) await probe.wait;
          return activities.recordRecovery(...args);
        },
      } });
      const testIngress = new GoalIngress(broker, fixture.commands, client, environmentId);
      await worker.runUntil(async () => {
        try {
          await testIngress.submit(fixture.ownerContext, fixture.create);
          await seedPlanCritique(admin, fixture.ownerContext, fixture.plan);
          await testIngress.submit(fixture.ownerContext, fixture.publish);
          await testIngress.submit(fixture.ownerContext, fixture.approve);
          const run = handle(path);
          const executing = await stateAt(run, state => state.phase === 'executing');
          const ref = { goal: executing.goal, lineage: executing.lineage ?? assert.fail('missing lineage') };
          assert.equal((await inspectHead(path))?.admission_open, true);
          const turn = await fixture.bindTurn();
          failPoll = true;
          await run.signal(WAKE_SIGNAL, executing.wake + 1);
          await eventually(st.signal, 'last fence write attempt', () => Promise.resolve(
            attempts === failureCount ? true : null));
          assert.partialDeepStrictEqual(await inspectHead(path), { admission_open: false, workflow_fenced: true });
          const parked = await eventually(st.signal, 'unrecorded fence in operator listing', async () => {
            for await (const entry of listParkedGoalWorkflows(client, environmentId, retryScope)) {
              if (entry.kind === 'parked' && entry.workflowId === run.workflowId && 'stage' in entry
                  && entry.stage === 'Parked' && entry.operation === 'record' && entry.incident.notice === null) return entry;
            }
            return null;
          });
          assert.equal(await workflowDispatchCheck(client)(ref, 'executing'), false);
          const effects = new Effects(broker, () => assert.fail('dispatch reached the resolver while parked'),
            () => assert.fail('dispatch reached plan authority while parked'), fixture.effectPolicy);
          await assertPolicyDenial(admin, effects.dispatch(fixture.workerContext, turn.intent, turn.attempt, turn.args,
            () => assert.fail('dispatch started an effect while parked'), { prePlan: fixture.prePlan }), 'workflow_recovery_required');
          assert.deepEqual(await noticesFor(path), []);
          const { commandRevision } = await testIngress.status(fixture.ownerContext, path);
          await assert.rejects(testIngress.submit(fixture.ownerContext, { ...fields(path, 'premature-resume', commandRevision),
            kind: 'goal_control', control: { kind: 'resume_blocked', blockId: parked.block.id, evidence } }), /workflow_block_mismatch/);
          failPoll = false;
          probe.release();
          const recorded = await stateAt(run, state => !!state.recovery?.incident?.notice);
          assert.equal(recorded.recovery?.incident?.id, parked.block.id);
          assert.equal(recorded.recovery?.incident?.reason, parked.block.reason);
          assert.equal(recorded.recovery?.fenceProbeUsed, true);
          const notice = await eventually(st.signal, 'recovered notice ACK', async () => {
            const rows = await noticesFor(path);
            assert.equal(rows.length, 1);
            return rows[0]?.delivered_at ? rows[0] : null;
          });
          assert.deepEqual(deliveries.map(({ eventId, code }) => [eventId, code]), [[notice.event_id, parked.block.reason]]);
          const listed = await eventually(st.signal, 'recorded incident in operator listing', async () => {
            for await (const entry of listParkedGoalWorkflows(client, environmentId, retryScope)) {
              if (entry.kind === 'parked' && entry.workflowId === run.workflowId && 'incident' in entry) return entry;
            }
            return null;
          });
          assert.equal(listed.incident?.notice, notice.event_id);
          assert.equal(attempts, failureCount + 1);
          await run.terminate();
        } finally { probe.release(); }
      });
    } finally { await connection.close(); }
  });

  await t.test('V2-R01 permanent and exhausted commits fence, notify and preserve ingress for ordered Owner resume', async st => {
    const permanent = pathFor('permanent-commit');
    const exhausted = pathFor('exhausted-commit');
    for (const path of [permanent, exhausted]) setTiming(st, path, { ...fastControlRetry, pollMs: fastPollMs });
    const failed = new Map([[workflowKey(environmentId, permanent), 0], [workflowKey(environmentId, exhausted), 0]]);
    let repaired = false;
    class FaultyOrder extends GoalOrder {
      override async commit(step: Step) {
        const attempts = failed.get(step.ref.goal);
        if (attempts !== undefined && step.pending.control.kind === 'stop' && !repaired) {
          failed.set(step.ref.goal, attempts + 1);
          if (step.ref.goal === workflowKey(environmentId, permanent)) throw new Error('unsupported_reasoning_history');
          throw Object.assign(new Error('fixture database outage'), { code: '08006' });
        }
        return super.commit(step);
      }
    }
    const order = new FaultyOrder(broker, workerContext, gogo, commands);
    const deliveries: WorkflowNotice[] = [];
    const connection = await NativeConnection.connect({ address: endpoint.address });
    try {
      const controlWorker = await Worker.create(timedControlOptions({
        connection, namespace, environmentId, scope: gogo, buildId: 'fixture-retry-budget', order,
        notifyWorkflow: notice => {
          const duplicate = deliveries.some(event => event.eventId === notice.eventId);
          deliveries.push(notice);
          return notice.path.goalId === permanent.goalId && !duplicate
            ? Promise.reject(new Error('fixture lost response')) : Promise.resolve();
        },
      }));
      await controlWorker.runUntil(async () => {
        await create(permanent);
        await create(exhausted);
        const exercise = async (path: GoalPath, reason: WorkflowNotice['code']) => {
          const run = handle(path);
          await stateAt(run, state => state.cursor.sequence === 1);
          const submitted = await control(path, 'pending', 1, { kind: 'stop' });
          const blocked = await stateAt(run, state => !!state.recovery?.incident?.notice);
          assert.equal(blocked.recovery?.incident?.reason, reason);
          assert.equal(blocked.pending?.sequence, submitted.event.sequence);
          assert.equal(blocked.cursor.sequence, 1);
          const status = await ingress.status(ownerContext, path);
          assert.equal(status.fenced, true);
          assert.equal(status.admissionOpen, false);
          const incident = blocked.recovery?.incident ?? assert.fail('missing incident');
          assert.partialDeepStrictEqual(status.blocked, { id: incident.id, reason: incident.reason, generation: incident.generation });
          const ref = { goal: blocked.goal, lineage: blocked.lineage ?? assert.fail('missing lineage') };
          assert.deepEqual(await order.poll({ ref, cursor: blocked.cursor }), { kind: 'fenced' });
          const receipt = await order.recordRecovery(ref, incident);
          assert.partialDeepStrictEqual(receipt, { kind: 'recorded', eventId: incident.notice }, 'lost fence reply is idempotent');
          const read = () => withConnection(admin, async sql => (await sql.query(`SELECT event_id,sequence,delivered_at
            FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND delivery_channel='workflow-notice'`, [...goalKey(path)])).rows);
          const notice = await eventually(st.signal, 'fence notice ACK', async () => {
            const rows = await read();
            assert.equal(rows.length, 1);
            return rows[0]?.delivered_at ? rows[0] : null;
          });
          assert.deepEqual(deliveries.filter(event => event.path.goalId === path.goalId).map(event => [event.eventId, event.code]),
            Array.from({ length: path === permanent ? 2 : 1 }, () => [notice.event_id, reason]));
          return { blocked, status, run, submitted };
        };
        const [first, last] = await Promise.all([
          exercise(permanent, 'GOAL_UNSUPPORTED_REASONING_HISTORY'), exercise(exhausted, 'GOAL_RETRY_BUDGET_EXHAUSTED'),
        ]);
        assert.equal(failed.get(workflowKey(environmentId, permanent)), 1);
        assert.equal(failed.get(workflowKey(environmentId, exhausted)), transitionRetry.attempts * 3);
        assert.deepEqual((await control(permanent, 'pending', 1, { kind: 'stop' })).event, first.submitted.event);
        const resume = { kind: 'goal_control', control: { kind: 'resume_blocked', blockId: first.blocked.recovery?.incident?.id, evidence },
          ...fields(permanent, 'resume', first.status.commandRevision) };
        await assert.rejects(ingress.submit(workerContext, resume), /goal_owner_required/);
        await assert.rejects(ingress.submit(ownerContext, { ...resume, control: { ...resume.control, evidence: question } }),
          /reconciliation_required/);
        repaired = true;
        // Simulate ingress dying after the Owner command commits but before its wake.
        const resumed = { event: await commands.execute(ownerContext, resume) };
        await ingress.flush(ownerContext, gogo);
        const projected = await stateAt(first.run, state => state.cursor.sequence === resumed.event.sequence);
        assert.equal(projected.phase, 'paused');
        assert.equal(projected.pending, null);
        assert.equal(projected.fence, false);
        assert.deepEqual((await ingress.submit(ownerContext, resume)).event, resumed.event);
        const steps = await withConnection(admin, sql => sql.query(`SELECT sequence,phase FROM v2.workflow_steps
          WHERE scope_id=$1 AND goal_id=$2 ORDER BY sequence`, [...goalKey(permanent)]));
        assert.deepEqual(steps.rows.map(row => [Number(row.sequence), row.phase]),
          [[1, 'intake'], [2, 'paused'], [3, 'paused'], [4, 'paused']]);
        await control(permanent, 'cancel', resumed.event.sequence, { kind: 'cancel', confirmed: true, reason: evidence });
        await stateAt(first.run, state => state.phase === 'cancelling');
        await control(permanent, 'finish', resumed.event.sequence + 1, { kind: 'finish_cancel', evidence });
        await first.run.result();
        await last.run.terminate();
      });
    } finally {
      await connection.close();
    }
  });

  await t.test('Owner approval is ordered, persisted across drain, and stop closes immediately', async st => {
    const worker = process(st, 'fixture-b');
    await worker.wait('ready');
    await create(approvalPath);
    await seedPlanCritique(admin, ownerContext, fixturePlan);
    await submit(approvalPath, 'plan', 1, { kind: 'publish_plan', plan: fixturePlan });
    await stateAt(handle(approvalPath), s => s.phase === 'awaiting_approval');
    const decision = { ...fields(approvalPath, 'approve', 2), kind: 'record_decision', callback: fixtureCallback };
    await assert.rejects(ingress.submit(workerContext, decision), /callback_binding_mismatch|invalid_or_stale_scope/);
    await worker.kill('SIGTERM');
    const approved = await ingress.submit(ownerContext, decision);
    await assert.rejects(commands.execute(workerContext, { ...fields(approvalPath, 'bypass', 3),
      kind: 'admit_plan', approvalId: 'approval-1' }), /workflow_order_required/);
    const replacement = process(st, 'fixture-b');
    await replacement.wait('ready');
    const executed = await stateAt(handle(approvalPath), s => s.phase === 'executing');
    assert.equal((await inspectHead(approvalPath))?.admission_open, true);
    assert.deepEqual((await ingress.submit(ownerContext, decision)).event, approved.event);
    await replacement.kill('SIGTERM');
    await control(approvalPath, 'stop', executed.cursor.sequence, { kind: 'stop' });
    assert.equal((await inspectHead(approvalPath))?.admission_open, false);
    assert.equal((await inspectHead(approvalPath))?.plan_id, fixturePlan.path.planId);
    const status = await ingress.status(ownerContext, approvalPath);
    assert.equal(status.projectionLag, 1);
    assert.equal(status.admissionOpen, false);
    const restart = process(st, 'fixture-c');
    await restart.wait('ready');
    await stateAt(handle(approvalPath), s => s.phase === 'paused');
    assert.deepEqual(await noticesFor(approvalPath), []);
    const cancelled = await control(approvalPath, 'healthy-cancel', status.commandRevision, { kind: 'cancel', confirmed: true, reason: evidence });
    await stateAt(handle(approvalPath), s => s.phase === 'cancelling');
    await control(approvalPath, 'healthy-finish', cancelled.event.sequence, { kind: 'finish_cancel', evidence });
    await handle(approvalPath).result();
    assert.deepEqual(await noticesFor(approvalPath), []);
    await restart.kill('SIGTERM');
  });

  await t.test('Server outage retains ingress and replays the same waiting history on persistent SQL', async st => {
    const previousRun = (await handle(waitPath).describe()).runId;
    await topology.stopServer();
    const newPath = pathFor('outage-queued');
    assert.equal((await create(newPath)).delivery, 'pending');
    endpoint = await topology.startServer();
    client = makeClient();
    ingress = new GoalIngress(broker, commands, client, environmentId);
    await ingress.flush(ownerContext, gogo);
    const worker = process(st, 'fixture-b');
    await worker.wait('ready');
    await stateAt(handle(newPath), s => s.cursor.sequence === 1);
    await stateAt(handle(waitPath), s => s.phase === 'waiting_input');
    assert.equal((await handle(waitPath).describe()).runId, previousRun);
    for (const path of [newPath, waitPath]) assert.deepEqual(await noticesFor(path), []);
    await worker.kill('SIGTERM');
  });

  await t.test('Restore mismatches fence workflow-ahead and database-ahead histories', async st => {
    const temporalAhead = pathFor('temporal-ahead');
    const dbAhead = pathFor('database-ahead');
    for (const path of [temporalAhead, dbAhead]) setTiming(st, path, { pollMs: fastPollMs });
    const firstWorker = process(st, 'fixture-a', 'normal', true);
    await firstWorker.wait('ready');
    await create(temporalAhead);
    await create(dbAhead);
    await stateAt(handle(temporalAhead), s => s.cursor.sequence === 1);
    const snapshot = await stateAt(handle(dbAhead), s => s.cursor.sequence === 1);
    await firstWorker.kill('SIGTERM');
    await withConnection(admin, async sql => {
      await sql.query(`UPDATE v2.goal_heads SET workflow_sequence=0,workflow_token=NULL,workflow_phase=NULL
        WHERE scope_id=$1 AND goal_id=$2`, [...goalKey(temporalAhead)]);
      await sql.query('DELETE FROM v2.workflow_steps WHERE scope_id=$1 AND goal_id=$2', [...goalKey(temporalAhead)]);
    });
    await control(dbAhead, 'stop', 1, { kind: 'stop' });
    const order = new GoalOrder(broker, workerContext, gogo, commands);
    const ref = { goal: snapshot.goal, lineage: snapshot.lineage ?? assert.fail('missing lineage') };
    const pending = await order.poll({ ref, cursor: snapshot.cursor });
    if (pending.kind !== 'event') assert.fail('missing fixture transition');
    const next = reduce(snapshot, pending.control);
    const committed = await order.commit({ ref, before: snapshot.cursor, pending, phase: next.phase,
      wait: next.wait, admission: next.admission });
    assert.equal(committed.kind, 'ok');
    const restart = process(st, 'fixture-b', 'normal', true);
    await restart.wait('ready');
    for (const path of [temporalAhead, dbAhead]) {
      await stateAt(handle(path), s => s.fence);
      const head = await inspectHead(path);
      assert.equal(head?.workflow_fenced, true);
      assert.equal(head?.admission_open, false);
      await assert.rejects(control(path, 'blocked', path === temporalAhead ? 1 : 2, { kind: 'stop' }), /workflow_recovery_required/);
    }
    await st.test('DivergenceIsDiscoverableAndCancelCannotDiscardIt', async sub => {
      for (const path of [temporalAhead, dbAhead]) {
        const run = handle(path);
        const parked = await stateAt(run, s => s.recovery?.kind === 'Parked' && s.recovery.action === 'joint_restore');
        const incident = parked.recovery?.incident ?? assert.fail('missing restore incident');
        assert.equal(incident.reason, 'GOAL_RESTORE_DIVERGENCE');
        assert.equal((await noticesFor(path)).length, 1);
        await run.cancel();
        await stateAt(run, s => s.recovery?.cancelIntent === true && s.recovery?.kind === 'Parked');
        const listed = await eventually(sub.signal, 'pending cancel and divergent receipt', async () => {
          for await (const entry of listParkedGoalWorkflows(client, environmentId, gogo)) {
            if (entry.kind === 'parked' && entry.workflowId === run.workflowId && entry.cancellationPending) return entry;
          }
          return null;
        });
        assert.equal(listed.incident?.id, incident.id);
        assert.equal(listed.permittedAction, 'joint_restore');
        assert.equal((await run.describe()).status.name, 'RUNNING');
        const head = await inspectHead(path);
        await assert.rejects(control(path, 'unverified-resume', Number(head?.revision), {
          kind: 'resume_blocked', blockId: incident.id, evidence,
        }), /workflow_block_mismatch/);
        await run.terminate();
      }
    });
    await restart.kill('SIGTERM');
  });

  await t.test('R49-08 resumed and answered Temporal activities recover the original question from PostgreSQL', async st => {
    const path = pathFor('resume-question');
    const wording = 'Which README passage establishes the second condition?';
    const digest = canonicalDigest(wording);
    const worker = process(st, 'fixture-b', 'resume-question');
    await worker.wait('ready');
    await create(path);
    await control(path, 'start', 1, { kind: 'start_reasoning', question: wording });
    await worker.wait('start_reasoning/' + digest);
    await control(path, 'pause', 2, { kind: 'stop' });
    await stateAt(handle(path), s => s.phase === 'paused');
    await control(path, 'ignored', 3, { kind: 'start_reasoning', question: 'This start was issued while paused.' });
    await stateAt(handle(path), s => s.phase === 'paused' && s.cursor.sequence === 4);
    await control(path, 'resume', 4, { kind: 'resume', evidence });
    const waiting = await stateAt(handle(path), s => s.phase === 'waiting_input');
    assert.ok(worker.messages.includes('resume/' + digest));
    assert.equal(waiting.wait?.epoch, 5);
    await control(path, 'answer', 6, { kind: 'answer', wait: { ...question, revision: 5 }, epoch: 5, answer: evidence });
    await stateAt(handle(path), s => s.phase === 'planning');
    assert.ok(worker.messages.includes('answer/' + digest));
    scanHistory(await handle(path).fetchHistory(), [...markers, wording]);
    await worker.kill('SIGTERM');
  });

  await t.test('Raw provider, CLI, Personal and Company canaries never enter recorded history', async st => {
    const path = pathFor('canaries');
    const worker = process(st, 'fixture-b', 'raw-error');
    await worker.wait('ready');
    await create(path);
    await control(path, 'start', 1, { kind: 'start_reasoning', question: markers.join(' ') });
    await stateAt(handle(path), s => s.phase === 'paused');
    const history = await handle(path).fetchHistory();
    scanHistory(history);
    assert.ok(history.events?.some(event =>
      event.activityTaskFailedEventAttributes?.failure?.applicationFailureInfo?.type === REASONING_RECONCILIATION_REQUIRED));
    scanHistory(await handle(path).describe());
    assert.equal(worker.messages.filter(message => message === 'reasoning').length, 1);
    // The throwing stub has exited without starting an effect. Resolve its retained claim before the next Goal runs.
    const status = await ingress.status(ownerContext, path);
    const cancelled = await control(path, 'cancel', status.commandRevision, { kind: 'cancel', confirmed: true, reason: evidence });
    await stateAt(handle(path), s => s.phase === 'cancelling');
    await control(path, 'finish', cancelled.event.sequence, { kind: 'finish_cancel', evidence });
    await handle(path).result();
    const claim = await withConnection(admin, sql => sql.query(
      'SELECT status FROM v2.reasoning_segments WHERE scope_id=$1 AND goal_id=$2', [...goalKey(path)]));
    assert.deepEqual(claim.rows, [{ status: 'reconciled' }]);
    await worker.kill('SIGTERM');
  });
  const critiqueBindings = await seedReasoningScope(admin, productB);
  for (const variant of ['confirmed', 'missing_context', 'oversize'] as const) {
    await t.test('G3-02/G3-24 Temporal critique ' + variant, async st => {
      const f = await reasoningFixture(admin, broker, critiqueBindings, 'g3-critique-' + variant, { critique: true });
      st.after(f.retireClaim);
      const scoped = [f.input];
      const provenance = await f.collector.use(f.workerContext, f.path, scoped, 'export', st.signal, provenanceManifest);
      const planPath = { ...f.path, planId: 'temporal-g3-draft' };
      const plan = { ...f.plan, path: planPath, pinnedModels: [model, challenger],
        tasks: f.plan.tasks.map(task => ({ ...task, path: { ...task.path, ...planPath }, risk: 'low' as const })),
        risk: 'low' as const, planning: { ...f.plan.planning, author: { ...f.plan.planning.author, servedModel: model }, provenance } };
      if (variant === 'oversize') plan.planning.riskNotes = Array.from({ length: 20 }, () => 'x'.repeat(1500));
      const candidate = { plan, digest: planDigest(plan), canonicalBytes: planBytes(plan) };
      const policy = { effectiveConfigDigest: plan.effectiveConfigDigest, ownerEnabledCompact: true,
        infrastructure: false, securitySensitive: false, skillDigest: plan.skillDigests[0]! };
      const requirements = { acceptance: variant === 'missing_context' ? ['missing-register'] : [], contracts: [] };
      const [request] = critiqueRequests(plan, policy, requirements, scoped, canonicalDigest(provenance));
      const requestDigest = canonicalDigest(request);
      const { home, slots, root } = await launcherEnvironment(st);
      const { launcher, launched } = launcherFixture(home, () => Promise.resolve(0), { critique: true });
      const ledger = new PostgresCritiqueLedger(broker, fixtureBroker(admin, { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) }, true));
      const critic = new PlanCritic(ledger, f.collector, { run: () => assert.fail('expected runtime dispatch'),
        queueAndNotify: () => assert.fail('expected runtime notice') }, () => assert.fail('unexpected closure'));
      const runtime = await f.runtime(launcher, slots, root, { critique: { critic, resolve: (_path, lookup) =>
        Promise.resolve(lookup === requestDigest ? { candidate, authority: {
          live: { ...planAuthority(), owner: plan.requestedBy, plan, revision: plan.revision }, policy, requirements,
          evidence: scoped, readAuthor: () => Promise.resolve(fixtureAuthor(plan)),
        } } : null) } });
      const { NativeConnection } = await import('@temporalio/worker');
      const { createGoalWorker } = await import('../../src/temporal/worker.ts');
      const connection = await NativeConnection.connect({ address: endpoint.address });
      const config = { connection, environmentId, scope: productB, namespace, order: f.order, buildId: 'g3-stub-worker' };
      const controlWorker = await createGoalWorker({ ...config, notifyWorkflow: () => Promise.resolve() });
      const reasonWorker = await createGoalWorker(config, runtime);
      const loops = [controlWorker.run(), reasonWorker.run()];
      st.after(async () => {
        for (const worker of [controlWorker, reasonWorker]) if (worker.getState() === 'RUNNING') worker.shutdown();
        await Promise.all(loops);
        await connection.close();
        await closeWindow(admin, productB, f.window);
      });
      const g3Ingress = new GoalIngress(broker, f.commands, client, environmentId);
      await g3Ingress.submit(f.ownerContext, f.create);
      await stateAt(handle(f.path), state => state.cursor.sequence === 1);
      const turn = await f.bindTurn(0, requestDigest);
      await openWindow(admin, productB, f.window, 'g3');
      await g3Ingress.submit(f.ownerContext, f.start);
      if (variant !== 'confirmed') {
        const state = await stateAt(handle(f.path), state => !!state.recovery?.incident?.notice);
        assert.equal(state.recovery?.incident?.mode, 'hard');
        assert.equal(state.recovery?.incident?.reason, variant === 'oversize' ? 'GOAL_INVALID_INPUT' : 'GOAL_PLAN_REVIEW_REQUIRED');
        assert.deepEqual(await f.dbState(turn.attempt.deliveryAttemptId), { start: undefined, statuses: [] });
        assert.equal(launched.length, 0);
        await handle(f.path).terminate();
        return;
      }
      try {
        await stateAt(handle(f.path), state => state.phase === 'planning' && state.cursor.sequence === 3);
      } catch (error) {
        const [delivery, policyRows, critiqueRows] = await Promise.allSettled([
          f.dbState(turn.attempt.deliveryAttemptId),
          withConnection(admin, sql => sql.query(`SELECT operation FROM v2.policy_decisions
            WHERE scope_id=$1 AND attempt_id=$2 AND outcome='allow'`,
          [scopeKey(f.path.scope), turn.attempt.deliveryAttemptId])),
          ledger.read(f.workerContext, plan),
        ]);
        const deliverySummary = delivery.status === 'fulfilled' ? JSON.stringify(delivery.value) : 'unavailable';
        const policyAllowCount = policyRows.status === 'fulfilled' ? policyRows.value.rows.length : 'unavailable';
        const verdictCount = critiqueRows.status === 'fulfilled'
          ? critiqueRows.value.filter(record => record.entry.kind === 'verdict').length : 'unavailable';
        st.diagnostic(`G3 confirmed timeout delivery=${deliverySummary} policyAllows=${String(policyAllowCount)}`
          + ` verdicts=${String(verdictCount)} launched=${launched.length}`);
        throw error;
      }
      assert.deepEqual(await f.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
      const receipts = await withConnection(admin, sql => sql.query(`SELECT operation,binding_kind,lease_id
        FROM v2.policy_decisions WHERE scope_id=$1 AND attempt_id=$2 AND outcome='allow'`,
      [scopeKey(f.path.scope), turn.attempt.deliveryAttemptId]));
      assert.deepEqual(receipts.rows, [{ operation: 'effect.preplan_read', binding_kind: 'attempt',
        lease_id: turn.attempt.path.executionRunId.replace(/-run$/, '-lease') }]);
      const records = await ledger.read(f.workerContext, plan);
      const verdicts = records.filter(record => record.entry.kind === 'verdict');
      assert.equal(verdicts.length, 1);
      assert.equal(launched.length, 1);
      scanHistory(await handle(f.path).fetchHistory());
      await handle(f.path).terminate();
    });
  }

}
