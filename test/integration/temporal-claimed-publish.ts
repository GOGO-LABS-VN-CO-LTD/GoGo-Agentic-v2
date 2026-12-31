import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { chmod, mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { Context } from '@temporalio/activity';
import { Client } from '@temporalio/client';
import { ApplicationFailure, defaultPayloadConverter } from '@temporalio/common';
import proto from '@temporalio/proto';
import { NativeConnection, Worker } from '@temporalio/worker';
import { z } from 'zod';
import { listenCritiqueAttester } from '../../deploy/g5/host/g5-critique-attester.ts';
import { fileCliJournal } from '../../deploy/g5/host/g5-cli-supervisor.ts';
import type { BrainRoutes } from '../../src/brain/activity.ts';
import type { CredentialProvider } from '../../src/brain/adapter.ts';
import { workerExternalDigest } from '../../src/brain/executions.ts';
import type { GoalArtifactAccess } from '../../src/context/artifacts.ts';
import type { DecisionNeed } from '../../src/context/assessment.ts';
import type { Origin } from '../../src/context/collection.ts';
import { pinTelegramSnapshot, snapshotTarget, telegramSnapshotWriter } from '../../src/context/telegram-snapshot.ts';
import type { SnapshotReader } from '../../src/context/telegram-snapshot.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { GrantRef } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { OPERATION_REGISTRY, rolePolicyDigest } from '../../src/contracts/policy.ts';
import type { PolicyRequest } from '../../src/contracts/policy.ts';
import { EvidenceRefSchema } from '../../src/contracts/scope.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { hostOwnerGateOpen } from '../../src/entry/g5-host-files.ts';
import type { PlannerTurn } from '../../src/entry/production-planning.ts';
import type { ClaimedReasoningWorkerDeployment, OrdinaryReasoningWorkerDeployment } from '../../src/entry/reasoning-worker-config.ts';
import { claimedReasoningRuntime, claimedReasoningWorkerPorts, reasoningRuntime, reasoningWorkerPorts } from '../../src/entry/reasoning-worker-runtime.ts';
import { telegramOnce } from '../../src/entry/telegram.ts';
import { telegramProductionLanes } from '../../src/entry/telegram-production.ts';
import { provisionedGrant, TelegramProductionConfigSchema, telegramProductionRoute } from '../../src/entry/telegram-production-config.ts';
import type { TelegramProductionHost } from '../../src/entry/telegram-production-config.ts';
import { DockerLauncher, dockerClient } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { PostgresBrainAudit } from '../../src/persistence/brain-audit.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../src/persistence/brain.ts';
import { recordOrigin } from '../../src/persistence/brain-snapshots.ts';
import { Commands, workflowKey } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { telegramIntakeGoalPath } from '../../src/persistence/telegram-intake.ts';
import { claimTelegramPlanning } from '../../src/persistence/telegram-planning-claim.ts';
import type { PlanningClaimInput } from '../../src/persistence/telegram-planning-claim.ts';
import { ClaimedCliDispatch, ClaimedPlannerDispatch, ClaimedReceiptVerifier } from '../../src/persistence/telegram-planning-trusted.ts';
import type { CliSpawn, ClaimedDispatch, ProviderRequestReadback } from '../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import { ClaimedCritiqueAttester } from '../../src/planning/claimed-attester.ts';
import { PostgresCritiqueLedger } from '../../src/planning/critique-ledger.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import type { ClaimedStepRunner } from '../../src/temporal/activities.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { opaqueWorkflowId, workflowQueues } from '../../src/temporal/wire.ts';
import { claimedGoalWorkerOptions, createGoalWorker } from '../../src/temporal/worker.ts';
import { STATE_QUERY, WAKE_SIGNAL } from '../../src/temporal/workflows/protocol.ts';
import { claimedAskKey } from '../../src/temporal/workflows/claimed-planning.ts';
import type { ClaimedStepAsk, ClaimedStepReply } from '../../src/temporal/workflows/claimed-planning.ts';
import type { ClaimedActivities, Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { readBrainMaterial, writeBrainMaterial } from '../brain/reasoning-worker-brain-fixture.ts';
import { gogo, grant, hash, owner, worker } from '../contracts/fixtures.ts';
import { critiqueObservationTestRing, testCritiqueObservationOpener, testCritiqueObservationSealer } from '../fixtures/critique-observation-double.ts';
import { pilotPlanningHostIO } from '../fixtures/g5-planning-host.ts';
import { unusedKeyCustody } from '../fixtures/key-custody.ts';
import { planningLauncherManifest, planningTestWindow } from '../fixtures/telegram-planning-manifest.ts';
import { address } from '../fixtures/telegram-review.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import { claimedPlannerDraft, snapshotOnly } from './fixtures/claimed-attempt.ts';
import { telegramText } from './fixtures/telegram-lane.ts';
import { commissionTelegramPlanning } from './fixtures/telegram-planning-lane.ts';
import { effectGrantRef, fixtureBroker, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { openWindow, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { commissionTelegramIntakeEvidence } from './telegram-intake-evidence.ts';
import { seedTelegramPollOperator } from './telegram-long-poll.ts';
import { namespace } from './temporal-fixture.ts';
import { withTopology } from './temporal-topology.ts';
import type { TemporalTopology } from './temporal-topology.ts';

// I6d 5b-2C (#574, tgp1b-i6d5b2b-confirm-2c-shape.md "2C", tgp1b-i6d5b2c-ruling.md): one Temporal + PostgreSQL topology, the
// ordinary and the claimed profile at once in one environment and namespace. The claimed Goal stays on the Telegram Product
// with its signed route window; the ordinary Goal runs on a second Product with its own G3 window (the route window's budget
// is the signed route's, never the ordinary path's). Both Products' `reasoning` and `claimedReasoning` queues are derived, so
// the routing oracle still tells a profile's queue from the other's. The ordinary Goal
// starts reasoning through ingress with real authority; the claimed Goal enters through the production Telegram intake
// behind the Bot API (real gate and Bot identity check over custody files, the signed planning manifest installed by the
// real installer) and plans through the claimed worker. Only the model far ends are faked: the ordinary OpenRouter HTTP
// reply, the claimed planner's reply and its billing readback, and the critic CLI's reply. Dispatch, receipt verification,
// observation sealing, settlement, the Brain gate and audit, the launcher supervisor and its journal, the attester service
// on its socket and login, the critique ledger, Commands, PolicyGate, grants and RLS are the production code's, each
// trusted service on its own login. The case stops at the published plan awaiting the Owner: nothing approves it.
// Two variants, each on its own topology (tgp1b-i6d5b2c-amend.md). `lost-ack`: worker A's production claimed step activity
// commits, then a decorator on that one activity fails it with a transport failure; A drains and exits, and the workflow
// recovers by projecting the plan on the control queue (poll, commit), re-asking nothing, through a natural poll cycle and
// duplicate wakes. `pre-commit`: the transport fails before the commit; the workflow re-asks the same sealed publish after its
// backoff, a fresh worker B (runtime, pool, connection, identity) makes the first commit, and the plan is projected.
// Disclosed test seams: the gate file's root ownership is presented by test/fixtures/g5-planning-host.ts (the real reader
// reads the real bytes); the provider adapter, receipt verifier and launcher supervisor run in process on their own
// logins (their sockets are covered by the *-ipc cases); the attester runs on its real socket.

// Probe switches (CI-only RED branches flip exactly one of these lines; each must stay a unique single line).
const ORDINARY_RUNNER_CALLS_PROVIDER = true;
const CRITIQUE_WAITS_FOR_ATTESTER = true;
const ACK_LOSS_AFTER_PUBLISH_COMMIT = true;
const REPLACE_WORKER_A_FOR_RETRY = true;

const environmentId = fixtureDeployment.environmentId;
const identities = { control: 'claimed-2c-control', ordinaryControl: 'claimed-2c-ordinary-control', ordinary: 'claimed-2c-ordinary',
  a: 'claimed-2c-a', b: 'claimed-2c-b' } as const;
const ordinaryGoalId = 'claimed-2c-ordinary-goal';
// The ordinary Goal's own Product and G3 window (worker-entry.ts pattern); the Telegram Product keeps the signed window-1.
const ordinaryScope = { ...gogo, productId: 'claimed-2c-ordinary-product' };
const ordinaryWindow = 'claimed-2c-ordinary-window';
const claimedTopic = 701;
const keyId = 'claimed-2c-ordinary-key';
const participantId = 'builder:investigator';
const source = 'The retention period requires an Owner decision.';
const decisionRegister = '{"decisionIds":[]}';
const question = { questionId: 'retention', wording: 'Which retention period should we use?', options: [
  { optionId: 'week', wording: 'One week' }, { optionId: 'month', wording: 'One month' },
] };
const purposes = { read: 'reason', export: 'verify' } as const;
const access = { purpose: 'command', action: 'read' } as const;
const snapshotKeyId = 'telegram-snapshot-key';
const pollType = proto.temporal.api.enums.v1.TaskQueueType;
const eventTypes = proto.temporal.api.enums.v1.EventType as unknown as Record<number, string>;
const disciplines = ['ba', 'architecture', 'qa', 'security'];

type Deferred<T> = { promise: Promise<T>; resolve: (value: T) => void; settled: boolean };
function deferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  const value: Deferred<T> = { promise, settled: false, resolve: item => { value.settled = true; resolve(item); } };
  return value;
}

// What a failed blind run needs to be read: the last stage reached (also printed live on stderr, so a hang shows where it
// stopped), errors thrown inside the activity seams, the claimed asks in order, and each Goal's failed activity messages.
// `deadline` bounds the whole case well inside the node test timeout: every wait races its own bound and the deadline.
type Trace = { variant: Variant; seam: string[]; asks: string[]; stage: string; began: number; deadline: AbortSignal; failures: () => Promise<unknown> };
const failureText = (error: unknown) => error instanceof Error ? `${error.name}: ${error.message}` : String(error);
const caseDeadlineMs = 170_000;
const cleanupStepMs = 25_000;
// Every pool of this case waits at most this long for a client: a nested use of one pool fails by name instead of hanging.
const poolConnectMs = 20_000;
function progress(trace: Trace, stage: string) {
  trace.stage = stage;
  process.stderr.write(`[claimed-2c:${trace.variant}] +${Math.round((performance.now() - trace.began) / 1000)}s ${stage}\n`);
}
function dump(trace: Trace, failed: string, failures: unknown) {
  process.stderr.write(`[claimed-2c:${trace.variant}] ${JSON.stringify({ case: 'claimed-2c', variant: trace.variant, failed, stage: trace.stage, seam: trace.seam, asks: trace.asks, failures })}\n`);
}

// Every wait is bounded and names its stage: a RED probe fails on its own assertion, never on a shared timeout.
async function within<T>(trace: Trace, stage: string, work: Promise<T>, ms = 90_000): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  let onAbort: (() => void) | undefined;
  try {
    return await Promise.race([work, new Promise<never>((_resolve, reject) => {
      const fail = (why: string) => reject(new Error(`claimed_2c_stage_timeout:${stage}:${why}`));
      timer = setTimeout(() => fail(`${ms}ms`), ms);
      onAbort = () => fail('case_deadline');
      if (trace.deadline.aborted) onAbort();
      else trace.deadline.addEventListener('abort', onAbort, { once: true });
    })]);
  } finally {
    clearTimeout(timer);
    if (onAbort) trace.deadline.removeEventListener('abort', onAbort);
  }
}
async function until<T>(trace: Trace, stage: string, read: () => Promise<T | null | undefined>, ms = 90_000): Promise<T> {
  progress(trace, stage);
  const ends = performance.now() + ms;
  let last: unknown;
  for (;;) {
    const remaining = ends - performance.now();
    if (remaining <= 0 || trace.deadline.aborted) {
      throw new Error(`claimed_2c_stage_timeout:${stage}:${trace.deadline.aborted ? 'case_deadline' : `${ms}ms`}`, { cause: last });
    }
    try {
      // A read that never settles is bounded too.
      const value = await within(trace, stage, read(), remaining);
      if (value !== null && value !== undefined) return value;
    } catch (error) {
      if (error instanceof Error && error.message.startsWith('claimed_2c_stage_timeout:')) throw new Error(error.message, { cause: last });
      last = error;
    }
    await delay(200, undefined, { signal: trace.deadline }).catch(() => undefined);
  }
}
async function bounded(name: string, work: () => Promise<unknown>) {
  let timer: NodeJS.Timeout | undefined;
  const outcome = await Promise.race([work().then(() => 'done', (error: unknown) => `failed: ${failureText(error)}`),
    new Promise<string>(done => { timer = setTimeout(() => done(`still waiting after ${cleanupStepMs}ms`), cleanupStepMs); })]);
  clearTimeout(timer);
  if (outcome !== 'done') process.stderr.write(`[claimed-2c] cleanup ${name}: ${outcome}\n`);
}

const grantKey = (principalId: string, operation: string, resource: PolicyRequest['resource']) =>
  canonicalDigest({ principalId, operation, resource });

type ActivityRow = { scheduledId: number; closedId: number | null; activityId: string; type: string; queue: string; identity: string | null;
  attempt: number | null; closed: 'completed' | 'failed' | 'timed_out' | null; failureType: string | null; result: unknown; input: unknown;
  ask: { kind: string; sealed?: unknown } | undefined };
// The ordering marks between activities: each started timer (its duration), each fired timer (with its start) and each signal,
// by history event ID.
type Timeline = { rows: ActivityRow[]; timers: { id: number; seconds: number }[]; fired: { id: number; startedId: number }[];
  signals: { id: number; name: string }[] };
// History: each ActivityTaskScheduled joined to its ActivityTaskStarted and close by scheduled event ID, in schedule order.
async function timeline(client: Client, workflowId: string): Promise<Timeline> {
  const events = (await client.workflow.getHandle(workflowId).fetchHistory()).events ?? [];
  const closeOf = (id: string) => events.find(other => String(other.activityTaskCompletedEventAttributes?.scheduledEventId) === id
    || String(other.activityTaskFailedEventAttributes?.scheduledEventId) === id || String(other.activityTaskTimedOutEventAttributes?.scheduledEventId) === id);
  const rows = events.flatMap(event => {
    const scheduled = event.activityTaskScheduledEventAttributes;
    if (!scheduled) return [];
    const id = String(event.eventId);
    const started = events.find(other => String(other.activityTaskStartedEventAttributes?.scheduledEventId) === id)
      ?.activityTaskStartedEventAttributes;
    const close = closeOf(id);
    const completion = close?.activityTaskCompletedEventAttributes;
    const resultPayload = completion?.result?.payloads?.[0];
    const failure = close?.activityTaskFailedEventAttributes?.failure;
    const type = scheduled.activityType?.name ?? '';
    const payload = scheduled.input?.payloads?.[1];
    const ask = type === 'claimedPlanningStep' && payload
      ? z.object({ kind: z.string(), sealed: z.unknown().optional() }).parse(defaultPayloadConverter.fromPayload(payload)) : undefined;
    const first = scheduled.input?.payloads?.[0];
    return [{ scheduledId: Number(event.eventId), closedId: close ? Number(close.eventId) : null, activityId: scheduled.activityId ?? '', type,
      queue: scheduled.taskQueue?.name ?? '', identity: started?.identity ?? null, attempt: started?.attempt ?? null,
      closed: completion ? 'completed' as const : failure ? 'failed' as const : close ? 'timed_out' as const : null,
      failureType: failure?.applicationFailureInfo?.type ?? null,
      result: resultPayload ? defaultPayloadConverter.fromPayload<unknown>(resultPayload) : undefined,
      input: type === 'commit' && first ? defaultPayloadConverter.fromPayload<unknown>(first) : undefined, ask }];
  });
  const timers = events.flatMap(event => event.timerStartedEventAttributes
    ? [{ id: Number(event.eventId), seconds: Number(event.timerStartedEventAttributes.startToFireTimeout?.seconds ?? 0) }] : []);
  const fired = events.flatMap(event => event.timerFiredEventAttributes
    ? [{ id: Number(event.eventId), startedId: Number(event.timerFiredEventAttributes.startedEventId ?? 0) }] : []);
  const signals = events.flatMap(event => event.workflowExecutionSignaledEventAttributes
    ? [{ id: Number(event.eventId), name: event.workflowExecutionSignaledEventAttributes.signalName ?? '' }] : []);
  return { rows, timers, fired, signals };
}
const activityRows = async (client: Client, workflowId: string) => (await timeline(client, workflowId)).rows;

type Cleanup = [name: string, close: () => Promise<unknown>][];

// Two qualification variants of one harness, each on its own topology (tgp1b-i6d5b2c-amend.md 2.4, 2.5), run in order under
// the one case deadline: `lost-ack` (the commit lands, the ACK is lost, the workflow projects the plan on the control queue)
// and `pre-commit` (the transport fails before the commit, the workflow re-asks and a fresh worker B makes the first commit).
type Variant = 'lost-ack' | 'pre-commit';
const variants: readonly Variant[] = ['lost-ack', 'pre-commit'];

export async function claimedPublishQualificationCase(t: TestContext) {
  const began = performance.now();
  const trace: Trace = { variant: variants[0]!, seam: [], asks: [], stage: 'topology-start', began, failures: () => Promise.resolve([]),
    deadline: AbortSignal.any([t.signal, AbortSignal.timeout(caseDeadlineMs)]) };
  // The node test timeout aborts t.signal without settling this function: print where it stood.
  // Node also aborts t.signal once the test function has settled; the listener is removed then, so only a live case dumps.
  const onTestAbort = () => dump(trace, 'node_test_signal_aborted', null);
  t.signal.addEventListener('abort', onTestAbort, { once: true });
  try {
    for (const variant of variants) {
      Object.assign(trace, { variant, seam: [], asks: [], failures: () => Promise.resolve([]) });
      const phaseBegan = performance.now();
      progress(trace, 'topology-start');
      await withTopology(topology => qualify(t, topology, trace, variant));
      progress(trace, 'topology-stopped');
      // The host file seams belong to this variant's custody tree; the next variant installs its own.
      t.mock.restoreAll();
      t.diagnostic(JSON.stringify({ case: 'claimed-2c', variant, durationMs: Math.round(performance.now() - phaseBegan) }));
    }
  } finally {
    t.signal.removeEventListener('abort', onTestAbort);
  }
  t.diagnostic(JSON.stringify({ case: 'claimed-2c', durationMs: Math.round(performance.now() - began) }));
}

async function qualify(t: TestContext, topology: TemporalTopology, trace: Trace, variant: Variant) {
  const cleanup: Cleanup = [];
  const directory = await realpath(await mkdtemp(join(tmpdir(), 'v2-claimed-2c-')));
  cleanup.push(['directory', () => rm(directory, { recursive: true, force: true })]);
  try {
    await qualifyIn(t, topology, directory, cleanup, trace, variant);
  } catch (error) {
    const failures = await within({ ...trace, deadline: new AbortController().signal }, 'failure-history', trace.failures(), 10_000)
      .catch(failureText);
    dump(trace, failureText(error), failures);
    t.diagnostic(JSON.stringify({ case: 'claimed-2c', variant, failed: failureText(error), stage: trace.stage, seam: trace.seam, asks: trace.asks, failures }));
    throw error;
  } finally {
    // Each step bounded and named: a step that does not finish is reported and skipped, never awaited past its bound.
    progress(trace, 'cleanup');
    for (const [name, close] of cleanup.reverse()) await bounded(name, close);
  }
}

async function qualifyIn(t: TestContext, topology: TemporalTopology, directory: string, cleanup: Cleanup, trace: Trace, variant: Variant) {
  const step = <T>(stage: string, work: () => Promise<T>, ms = 60_000) => {
    progress(trace, stage);
    return within(trace, stage, work(), ms);
  };
  // A main-flow wait on a seam's promise: names its own stage, so a failure there is reported there.
  const awaitStage = <T>(stage: string, work: Promise<T>, ms = 90_000) => {
    progress(trace, stage);
    return within(trace, stage, work, ms);
  };
  // The Telegram Product (the claimed Goal, its route and signed window-1) and the ordinary Goal's Product, each with every queue.
  const scope = gogo;
  const scopeId = scopeKey(scope);
  const ordinaryScopeId = scopeKey(ordinaryScope);
  const telegramQueues = workflowQueues(environmentId, scope);
  const ordinaryQueues = workflowQueues(environmentId, ordinaryScope);
  const endpoint = topology.first;
  const client = new Client({ connection: endpoint.connection, namespace });
  const journalDirectory = join(directory, 'journal');
  await mkdir(journalDirectory, { mode: 0o700 });
  const journalKey = randomBytes(32);
  const journal = new FileDenialJournal(journalDirectory, join(journalDirectory, 'witness.json'), journalKey);
  await journal.initialize();

  // Pools, one login per role: the app logins (ordinary, commission, lane, control, workers A and B), the provisioner, the
  // attester and the three trusted planner services (each NOINHERIT, member of its one role only). The independent observer
  // is the topology's admin pool. The process admits 16 reserved connections (src/persistence/postgres.ts
  // applicationPoolCap), the topology's admin holds 1. Each pool opens when its stage starts:
  //   - the Telegram lane needs 2 or more (TelegramPoll holds a session-lock client across its brokered transactions,
  //     src/persistence/telegram-poll.ts #withLock); it gets 4 like temporal-telegram-production.ts and closes right after
  //     the intake, before any worker pool opens;
  //   - the trusted services issue one statement or transaction at a time (1 each);
  //   - app logins whose brokers nest or serve a worker and the main flow at once get 2, the provisioner too (control,
  //     ordinary worker and snapshot barrier share it);
  //   - the two control workers (one per Product) share one pool of 3.
  // Peak 16 (admin 1 + provisioner 2 + ordinary 2 + commission 2 + control 3 + 4 trusted + worker A or B 2); 11 at the
  // intake. Worker A's pool closes after A exits; in `pre-commit` B opens its own only then. Every pool of a variant closes
  // in its cleanup, before the next variant's topology starts.
  const pools: ConnectionPool[] = [];
  const pool = (uri: string, max: number) => {
    const opened = postgresPool(uri, max, { connectionTimeoutMillis: poolConnectMs });
    pools.push(opened);
    return opened;
  };
  cleanup.push(['pools', () => Promise.allSettled(pools.map(opened => opened.end()))]);
  const loginUri = (user: string, password: string) => {
    const url = new URL(topology.adminUri);
    url.username = user;
    url.password = password;
    return url.toString();
  };
  progress(trace, 'setup-logins');
  await withConnection(topology.admin, async sql => {
    for (const role of ['adapter', 'verifier', 'supervisor']) {
      await sql.query(`CREATE ROLE v2_planner_${role}_2c LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS IN ROLE v2_planner_${role}
        PASSWORD 'claimed-2c-${role}'`);
    }
  });
  const observer = topology.admin;
  // The topology's admin pool has no client wait bound of its own: every observer read races one here.
  const observed = <T>(work: (sql: Parameters<Parameters<typeof withConnection>[1]>[0]) => Promise<T>) =>
    within(trace, `observer@${trace.stage}`, withConnection(observer, work), poolConnectMs);
  const one = async (statement: string, values: unknown[] = []) => observed(async sql => (await sql.query(statement, values)).rows[0]);
  const provisioner = pool(topology.provision, 2);
  const commissionApp = pool(topology.app, 2);
  const ordinaryApp = pool(topology.app, 2);

  // The Product's fixture Owner and worker, then the ordinary investigator path (worker-entry.ts) on this Product.
  const seeded = await step('setup-seed', () => seedReasoningScope(topology.admin, scope, journal));
  const ownerContext = seeded.ownerContext;
  const seededOrdinary = await step('setup-seed-ordinary', () => seedReasoningScope(topology.admin, ordinaryScope, journal));
  const ordinaryOwner = seededOrdinary.ownerContext;
  await step('setup-worker-identity', () => provision(topology.admin, async sql => {
    for (const [id, epoch] of [[scopeId, seeded.workerContext.scopeEpoch], [ordinaryScopeId, seededOrdinary.workerContext.scopeEpoch]] as const) {
      await sql.query("UPDATE v2.memberships SET purposes=array_append(purposes,'planning') WHERE scope_id=$1 AND role='owner'", [id]);
      await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
        VALUES ('worker',$1,$2,$3,$4,$5,true)`, [workerExternalDigest(environmentId, worker.principalId), worker.actorId, id,
        worker.principalId, epoch]);
    }
  }));
  const telegramSide = { scope, owner: ownerContext };
  const ordinarySide = { scope: ordinaryScope, owner: ordinaryOwner };
  const grants: Record<string, GrantRef> = {};
  const mapGrant: OrdinaryReasoningWorkerDeployment['grant'] = (context, request) =>
    Promise.resolve(grants[grantKey(context.principal.subject.principalId, request.operation, request.resource)]);
  const addGrant = async (side: typeof telegramSide, context: TenantContext, operation: string, action: string, purpose: string,
    resource: PolicyRequest['resource']) => {
    const subject = context.principal.subject;
    const id = grantKey(subject.principalId, operation, resource);
    const entry = { ...grant(subject, { version: 1, capabilityId: id, action, purpose, exportAllowed: action === 'export', resource }, id, side.scope),
      kind: 'direct' as const, revokeEpoch: 0, expiresAt: '2999-01-01T00:00:00Z' };
    await provision(topology.admin, sql => storeGrant(sql, entry, side.owner));
    grants[id] = { grantId: entry.grantId, revision: entry.revision, revokeEpoch: entry.revokeEpoch };
  };
  const verifyFixture = (externalId: string) => Promise.resolve({
    externalId, channel: externalId === owner.principalId ? 'cli' as const : 'worker' as const, sessionId: 'claimed-2c-integration' });
  const principals = new PrincipalBroker(ordinaryApp, journal, fixtureDeployment, verifyFixture);
  const workerContext = await step('setup-worker-context', () => principals.resolve(worker.principalId, ordinaryScope));
  const telegramWorkerContext = await step('setup-telegram-worker-context', () => principals.resolve(worker.principalId, scope));
  const broker = principals.transactions;
  const policy = { gate: new PolicyGate(principals), grant: mapGrant };
  const key = randomBytes(32);
  const encryption = new ArtifactEncryption(() => Promise.resolve(key));
  const ordinaryCalls: { goalId: string | undefined; workflowId: string; runId: string; activityId: string; identity: string;
    evidence: unknown }[] = [];
  const ordinaryDenials: unknown[] = [];
  const origins = new Map<string, Origin>();
  const recovery: GoalArtifactAccess['recovery'] = { pool: provisioner,
    origin: (_context, path, evidence) => Promise.resolve(path.goalId === ordinaryGoalId ? origins.get(canonicalDigest(evidence)) : undefined) };
  const artifactAccess = { purposes, policy, consent: (_context: TenantContext, path: GoalPath) => Promise.resolve(path.goalId === ordinaryGoalId),
    receipt: (receipt: unknown) => { ordinaryDenials.push(receipt); } };
  const ordinary = await step('setup-ordinary-fixture', () => reasoningFixture(topology.admin, broker, seededOrdinary, ordinaryGoalId, {
    investigator: true, window: ordinaryWindow, production: { artifactAccess, text: source }, workerEntry: { environmentId, encryptionKey: key } }));
  await step('setup-ordinary-window', () => openWindow(topology.admin, ordinaryScope, ordinaryWindow, 'g3'));
  const decisionEvidence = { ...ordinary.input, ref: { evidenceId: 'decision-register', revision: 1, digest: sha256(decisionRegister) } };
  const decisionOrigin: Origin = { kind: 'decision', locator: 'decision-register.json', sourceRevision: ordinary.origin.sourceRevision };
  origins.set(canonicalDigest(ordinary.input), ordinary.origin);
  origins.set(canonicalDigest(decisionEvidence), decisionOrigin);
  const decision: DecisionNeed = { decisionId: question.questionId, recipient: owner, regenerated: question, search: [decisionEvidence] };
  const commandAuthority: CommandAuthority = {
    resolvePlanDigests: () => Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash }),
    resolveDecision: () => Promise.reject(new Error('claimed_2c_approval_unprovisioned')),
    resolveReplan: () => Promise.reject(new Error('claimed_2c_replan_unprovisioned')),
    bindAnswer: () => Promise.resolve(false),
  };
  const goalArtifacts = { pool: provisioner, encryption, resolve: (_context: TenantContext, goal: { path: GoalPath }) =>
    Promise.resolve(goal.path.goalId === ordinaryGoalId ? [ordinary.artifact] : []) };
  const commands = new Commands(broker, policy, goalArtifacts, commandAuthority);
  const ingress = new GoalIngress(broker, commands, client, environmentId, policy);
  const ordinaryGoal = { kind: 'goal' as const, scope: ordinaryScope, resourceId: ordinaryGoalId };
  const ordinaryBrain = { kind: 'brain' as const, scope: ordinaryScope, resourceId: ordinary.input.brain };
  await step('setup-ordinary-grants', async () => {
    await addGrant(ordinarySide, ordinaryOwner, 'goal.create', 'create', 'planning', ordinaryGoal);
    await addGrant(ordinarySide, ordinaryOwner, 'goal.control.owner', 'control', 'execution', ordinaryGoal);
    await addGrant(ordinarySide, workerContext, 'goal.control.worker', 'control', 'execution', ordinaryGoal);
    await addGrant(ordinarySide, workerContext, 'reasoning.notice', 'record', 'reason', ordinaryGoal);
    await addGrant(ordinarySide, workerContext, 'evidence.read', 'read', purposes.read, ordinaryBrain);
    await addGrant(ordinarySide, workerContext, 'evidence.export', 'export', purposes.export, ordinaryBrain);
  });

  // The Telegram production intake: route, Owner binding, poll operator, commissioned intake evidence, and the signed planning
  // manifest of the route installed by the real installer.
  // Custody in its own tree: the gate file sits directly in it, as commissioned; only the bot token is read from it here.
  const custody = await realpath(await mkdtemp(join(tmpdir(), 'v2-claimed-2c-custody-')));
  cleanup.push(['custody', () => rm(custody, { recursive: true, force: true })]);
  await chmod(custody, 0o700);
  const credentialRoot = join(custody, 'credentials');
  const gateFile = join(custody, 'gate');
  const forbidden = join(directory, 'share');
  const tokenRef = '/telegram/project';
  for (const path of [credentialRoot, join(credentialRoot, 'telegram'), forbidden]) await mkdir(path, { mode: 0o700 });
  await writeFile(join(credentialRoot, 'telegram', 'project'), `${address.botId}:claimed-2c-fixture-token\n`, { mode: 0o600 });
  await chmod(join(credentialRoot, 'telegram', 'project'), 0o600);
  const setGate = async (state: 'open' | 'closed') => {
    await writeFile(gateFile, state, { mode: 0o644 });
    await chmod(gateFile, 0o644);
  };
  await setGate('closed');
  // The real gate reader over the real file; only its root ownership is presented (no test can create a root-owned file).
  pilotPlanningHostIO(t.mock, gateFile, custody);
  const config = TelegramProductionConfigSchema.parse({
    profile: 'telegram-production', environmentId, scope, rolePolicy: fixtureDeployment.rolePolicy,
    pins: { policyDigest: rolePolicyDigest(fixtureDeployment.rolePolicy), registryDigest: canonicalDigest(OPERATION_REGISTRY) },
    bot: { botId: address.botId, username: 'ProjectBot', tokenRef },
    intake: { chatId: address.chatId, ownerUserId: address.userId, repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox',
      baseRef: 'main', allowedPaths: ['src', 'test'] },
    senderSessionId: 'tg-intake-owner',
    database: { appDsnFile: join(custody, 'app.dsn'), login: 'gogo_telegram_app', name: 'gogo_production' },
    temporal: { address: endpoint.address, namespace, controlBuildId: 'claimed-2c-control', reasoningBuildId: 'claimed-2c-reasoning' },
    journal: { directory: join(custody, 'journal'), witness: join(custody, 'witness.json'), keyFile: join(custody, 'journal.key') },
    gateFile, credentialRoot, grantsFile: join(custody, 'grants.json'), custodyRoot: custody, g5CustodyRoots: [join(directory, 'g5')],
    forbiddenRoots: [forbidden], pollIntervalMs: 1000, relayIntervalMs: 1000,
  });
  const route = telegramProductionRoute(config);
  await step('setup-intake-route', () => provision(topology.admin, async sql => {
    await seedTelegramPollOperator(sql, ownerContext);
    const { actorId, principalId } = ownerContext.principal.subject;
    await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('gogo_telegram',$1,$2,$3,$4,$5,true) ON CONFLICT DO NOTHING`,
    [sha256(route.ownerUserId), actorId, scopeId, principalId, ownerContext.scopeEpoch]);
    await sql.query(`INSERT INTO v2.telegram_intake_routes
      (route_id,environment_id,bot_id,chat_id,scope_id,owner_user_id,repository,base_ref,allowed_paths) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [route.routeId, environmentId, route.botId, route.chatId, scopeId, route.ownerUserId, route.repository, route.baseRef, route.allowedPaths]);
  }));
  const commission = await step('setup-planning-commission', () => commissionTelegramPlanning(topology.admin, commissionApp, journal, ownerContext, route));
  const claimedGoal = telegramIntakeGoalPath(environmentId, route, String(claimedTopic));
  const claimedGoalResource = { kind: 'goal' as const, scope, resourceId: claimedGoal.goalId };
  await step('setup-claimed-grants', async () => {
    await addGrant(telegramSide, telegramWorkerContext, 'goal.control.worker', 'control', 'execution', claimedGoalResource);
    await addGrant(telegramSide, telegramWorkerContext, 'reasoning.notice', 'record', 'reason', claimedGoalResource);
  });
  let pending: unknown[] = [];
  const sent: unknown[] = [];
  const getMe: unknown[] = [];
  const { telegramHostTransport } = await import('../../src/telegram/host-transport.ts');
  progress(trace, 'setup-bot-transport');
  const credentials = await telegramHostTransport(config.bot, credentialRoot, [forbidden], (_token, method, body) => {
    if (method === 'getMe') {
      getMe.push(body);
      return Promise.resolve({ status: 200, body: { ok: true, result: { id: Number(address.botId), is_bot: true, username: 'ProjectBot' } } });
    }
    if (method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: pending } });
    sent.push(body);
    return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 900 + sent.length } } });
  });
  const gate = async () => {
    if (!await hostOwnerGateOpen(gateFile, [forbidden], 'telegram_gate_closed').catch(() => false)) throw new Error('telegram_gate_closed');
  };
  const laneApp = pool(topology.app, 4);
  const host: TelegramProductionHost = { config, route, bot: config.bot, pool: laneApp, journal, transport: credentials.transport, client,
    grant: provisionedGrant(config, () => Promise.resolve(Buffer.from(JSON.stringify({ version: 1, grants: [] })))),
    verifyBot: credentials.verifyBot, gate, pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' },
    keyCustody: unusedKeyCustody, close: () => Promise.resolve() };
  const intakeCommission = await step('setup-intake-commission',
    () => commissionTelegramIntakeEvidence(topology.admin, scope, ownerContext.principal.subject, 'claimed-2c', route));
  const { once } = telegramProductionLanes(host, { control: intakeCommission.control }, client);
  const poll = (updates: unknown[]) => { pending = updates; return telegramOnce(once); };
  const goalKeys = [scopeId, claimedGoal.goalId];

  // Claimed: the Owner's request through the gate (closed first: refused, nothing created), the Bot identity check and
  // the intake handler; the lane starts the workflow with `planning: 'claimed'`. The lane's pool closes before any
  // worker pool opens; the workflow waits for the control worker.
  assert.equal(await hostOwnerGateOpen(gateFile, [forbidden], 'telegram_gate_closed', 'closed'), true, 'the gate reads closed');
  await assert.rejects(step('intake-gate-closed', () => poll([telegramText(1, '/goal-new@ProjectBot Thêm validation cho input', claimedTopic)])),
    /telegram_gate_closed/u);
  assert.equal(z.int().parse((await one('SELECT count(*)::int AS n FROM v2.goals WHERE scope_id=$1 AND goal_id=$2', goalKeys))?.n), 0);
  await setGate('open');
  assert.equal(await hostOwnerGateOpen(gateFile, [forbidden], 'telegram_gate_closed'), true, 'the gate reads open');
  const intake = await step('intake-gate-open', () => poll([telegramText(1, '/goal-new@ProjectBot Thêm validation cho input', claimedTopic)]));
  assert.deepEqual(intake.dispositions.map(({ disposition }) => disposition), ['reply']);
  await step('intake-lane-pool-close', () => laneApp.end(), 10_000);
  assert.ok(getMe.length >= 1, 'the Bot identity was verified against the Bot API');
  assert.equal(z.int().parse((await one('SELECT count(*)::int AS n FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2', goalKeys))?.n), 1,
    'the intake created the claimed Goal');

  // Control workers: one per Product control queue, each projecting its Product's Goal; one shared pool.
  progress(trace, 'control-worker-start');
  const controlApp = pool(topology.app, 3);
  const controlPrincipals = new PrincipalBroker(controlApp, journal, fixtureDeployment, verifyFixture);
  const controlOrderFor = async (stage: string, product: typeof scope) => {
    const context = await step(stage, () => controlPrincipals.resolve(worker.principalId, product));
    return new GoalOrder(controlPrincipals.transactions, context, product,
      new Commands(controlPrincipals.transactions, { gate: new PolicyGate(controlPrincipals), grant: mapGrant }, goalArtifacts, commandAuthority));
  };
  const controlOrder = await controlOrderFor('control-context', scope);
  const ordinaryControlOrder = await controlOrderFor('ordinary-control-context', ordinaryScope);
  type Running = { worker: Worker; done: Promise<void>; connection: NativeConnection };
  const running: Running[] = [];
  const start = async (create: (connection: NativeConnection) => Promise<Worker>) => {
    const connection = await NativeConnection.connect({ address: endpoint.address });
    const created = await create(connection);
    const entry = { worker: created, connection, done: created.run().finally(() => connection.close()) };
    running.push(entry);
    return entry;
  };
  cleanup.push(['workers', async () => {
    for (const entry of running) if (entry.worker.getState() === 'RUNNING') entry.worker.shutdown();
    const states = await Promise.all(running.map(entry => Promise.race([entry.done.then(() => 'stopped', () => 'failed'),
      delay(cleanupStepMs - 2_000).then(() => `still ${entry.worker.getState()}`)])));
    if (states.some(state => state.startsWith('still'))) throw new Error(`workers_not_stopped:${JSON.stringify(states)}`);
  }]);
  await step('control-worker-run', () => start(connection => createGoalWorker({ connection, namespace, environmentId, scope, buildId: 'claimed-2c-control',
    identity: identities.control, order: controlOrder, notifyWorkflow: () => Promise.resolve() })));
  await step('ordinary-control-worker-run', () => start(connection => createGoalWorker({ connection, namespace, environmentId, scope: ordinaryScope,
    buildId: 'claimed-2c-control', identity: identities.ordinaryControl, order: ordinaryControlOrder, notifyWorkflow: () => Promise.resolve() })));

  // Ordinary worker: reasoningRuntime + createGoalWorker, only OpenRouter's HTTP far end substituted.
  const workflowIdOf = (path: GoalPath) => opaqueWorkflowId(workflowKey(environmentId, path));
  const deliveryAttemptId = `${ordinaryGoalId}-0-attempt`;
  const apiTurn = openRouterTurn('claimed-2c-fixture-key', (_url, init) => {
    // Every call is recorded, including one whose activity context or Goal cannot be read.
    let goalId: string | undefined;
    let workflowId = '';
    let runId = '';
    let activityId = '';
    let evidence: unknown;
    try {
      const { info } = Context.current();
      activityId = info.activityId;
      assert.ok(info.workflowExecution);
      ({ workflowId, runId } = info.workflowExecution);
      goalId = [ordinary.path, claimedGoal].find(path => workflowIdOf(path) === workflowId)?.goalId;
      const request = z.object({ messages: z.array(z.object({ content: z.string() })).min(1) }).parse(JSON.parse(typeof init?.body === 'string' ? init.body : ''));
      evidence = z.object({ evidence: z.array(z.object({ ref: EvidenceRefSchema, text: z.string() })) })
        .parse(JSON.parse(request.messages[0]!.content)).evidence;
    } finally {
      ordinaryCalls.push({ goalId, workflowId, runId, activityId, identity: identities.ordinary, evidence });
    }
    assert.equal(goalId, ordinaryGoalId);
    const reply = { kind: 'question', citations: [ordinary.artifact.evidence.ref], question };
    return Promise.resolve(Response.json({ id: `model-${ordinaryScope.productId}-${deliveryAttemptId}`, model: ROUTES.investigator.model,
      usage: { cost: 0.00042 }, choices: [{ message: { content: JSON.stringify(reply) } }] }));
  });
  const brainDirectory = join(directory, 'brain');
  await mkdir(brainDirectory, { mode: 0o700 });
  writeBrainMaterial(brainDirectory, environmentId);
  const brainMaterial = readBrainMaterial(brainDirectory);
  const unusedBrain = (port: string) => () => Promise.reject(new Error(`claimed_2c_brain_${port}_unused`));
  const brainPorts = { routes: unusedBrain('routes') as unknown as BrainRoutes, credentials: unusedBrain('credentials') as unknown as CredentialProvider };
  const ordinaryRoot = join(directory, 'ordinary');
  await mkdir(ordinaryRoot, { mode: 0o700 });
  const ordinaryDeployment: OrdinaryReasoningWorkerDeployment = {
    policy: fixtureDeployment, journal, scope: ordinaryScope, workerCredential: worker.principalId,
    verifyWorker: credential => Promise.resolve({ channel: 'worker', externalId: credential, sessionId: identities.ordinary }),
    brain: brainMaterial, commands: commandAuthority, grant: mapGrant, goalArtifacts,
    assignments: (path, participant) => Promise.resolve(path.goalId === ordinaryGoalId && participant.kind === 'builder'
      && participant.role === 'investigator' ? worker : undefined),
    reasoning: {
      apiTurn, root: ordinaryRoot, window: ordinaryWindow, keyId, encryption,
      slots: new ProviderSlots(join(ordinaryRoot, 'slots.sqlite')),
      launcher: new DockerLauncher(dockerClient('/usr/bin/docker', 'unix://' + join(ordinaryRoot, 'docker.sock')), {
        image: '', egressImage: '', operatorHome: ordinaryRoot, daemonId: '', egressPrefix: 'claimed-2c',
        credentialState: join(ordinaryRoot, 'credentials') }),
      artifactAccess: { recovery, purposes, consent: artifactAccess.consent, receipt: artifactAccess.receipt },
      effectGrant: (context, { operation, resource, purpose }) => Promise.resolve(
        operation === 'effect.dispatch' || operation === 'effect.preplan_read' || operation === 'effect.reconcile'
          ? effectGrantRef(context, operation, resource, purpose) : undefined),
      resolveEffect: (_context, intent) => intent.path.goalId === ordinaryGoalId ? Promise.resolve(ordinary.effectFacts(0))
        : Promise.reject(new Error('claimed_2c_effect_unexpected')),
      resolvePlanDigests: commandAuthority.resolvePlanDigests,
      requirements: () => Promise.resolve({ acceptance: [], contracts: [] }),
      decision: (path, questionId) => Promise.resolve(path.goalId === ordinaryGoalId && questionId === question.questionId ? decision : undefined),
      recipient: () => worker, v1Permit: () => Promise.resolve(null), notify: () => Promise.resolve(),
    },
  };
  const ordinaryRuntime = await step('ordinary-runtime', () => reasoningRuntime(ordinaryDeployment, reasoningWorkerPorts(ordinaryDeployment, brainPorts), ordinaryApp));
  // Probe 2 seam: an ordinary runner that answers before reaching the provider.
  const ordinaryRunner = ORDINARY_RUNNER_CALLS_PROVIDER ? ordinaryRuntime.runtime : Object.assign(() => Promise.resolve('queued' as const), {});
  await step('ordinary-worker-run', () => start(connection => createGoalWorker({ connection, namespace, environmentId, scope: ordinaryScope, buildId: 'claimed-2c-ordinary',
    identity: identities.ordinary, order: ordinaryRuntime.order }, ordinaryRunner)));

  // Claimed workers: claimedReasoningRuntime + claimedGoalWorkerOptions. Model far ends only: the planner reply and its billing
  // readback (by the request ID the adapter binds), and the critic CLI reply.
  progress(trace, 'claimed-services');
  const adapterPool = pool(loginUri('v2_planner_adapter_2c', 'claimed-2c-adapter'), 1);
  const verifierPool = pool(loginUri('v2_planner_verifier_2c', 'claimed-2c-verifier'), 1);
  const supervisorPool = pool(loginUri('v2_planner_supervisor_2c', 'claimed-2c-supervisor'), 1);
  const attesterPool = pool(loginUri('v2_critique_attester_fixture', 'v2-critique_attester-fixture'), 1);
  const binding = () => ({ ...commission.binding, now: new Date() });
  const snapshotKey = randomBytes(32);
  const snapshots = new ArtifactEncryption(() => Promise.resolve(snapshotKey));
  const snapshotOpen: ArtifactDecryptor = snapshotOnly((id, ciphertext, sealed) => snapshots.open(id, ciphertext, sealed));
  const observationKey = randomBytes(32);
  const observation = { keyId: 'claimed-observation-key', encryption: new ArtifactEncryption(() => Promise.resolve(observationKey)) };
  const plannerPosts: { turnId: string; requestId: string }[] = [];
  const readbacks = new Map<string, Awaited<ReturnType<ProviderRequestReadback>>>();
  const billingPeriod = new Date().toISOString().slice(0, 7);
  const plannerFor = (turn: ClaimedTurn): PlannerTurn => () => {
    const requestId = 'gen-' + turn.turnId.slice(-16);
    plannerPosts.push({ turnId: turn.turnId, requestId });
    const receipt = { raw: { source: 'provider', eventId: requestId, sourceVersion: 'openrouter-chat-v1', usage: { input_tokens: 10, output_tokens: 5 } },
      served: turn.invocation.requested, servedSource: 'provider_reported', providerRequestId: requestId } as const;
    readbacks.set(requestId, { kind: 'terminal', receipt, billedUsd: 0.05,
      billing: { billingPeriod, sessionId: null, evidence: { evidenceId: requestId, revision: 1, digest: canonicalDigest(receipt) } } });
    return Promise.resolve({ ok: true, receipt, proposal: claimedPlannerDraft({ claims: commission.claims, turn }), billedMicros: 50_000 });
  };
  const plannerDispatch: ClaimedDispatch = (turn, leaseId, prompt) =>
    new ClaimedPlannerDispatch(adapterPool, environmentId, plannerFor(turn)).dispatch(turn, leaseId, prompt);
  const receipts = new ClaimedReceiptVerifier(verifierPool, environmentId,
    id => Promise.resolve(readbacks.get(id) ?? { kind: 'missing' as const }));
  const ring = critiqueObservationTestRing();
  const sealer = testCritiqueObservationSealer(ring, 'critique-observation-test-v1', environmentId, commission.claims.scope);
  const opener = testCritiqueObservationOpener(ring, environmentId, commission.claims.scope);
  const cliJournal = await step('cli-journal', () => fileCliJournal(join(directory, 'cli-exits')));
  const criticManifestId = planningLauncherManifest(scope, 'claude').manifestId;
  const criticSessions: { requestDigest: string | undefined; sessionId: string; disciplines: string[] }[] = [];
  const Prompt = z.object({ review: z.array(z.object({ discipline: z.string() })), evidence: z.array(z.object({ ref: z.unknown() })) });
  const criticDispatch: ClaimedDispatch = (turn, leaseId, prompt) => {
    const served = turn.invocation.requested;
    const spawn: CliSpawn = input => {
      const asked = Prompt.parse(JSON.parse(input.prompt));
      criticSessions.push({ requestDigest: turn.requestDigest, sessionId: input.sessionId, disciplines: asked.review.map(item => item.discipline) });
      return Promise.resolve({ receipt: { raw: { source: 'claude_result' as const, eventId: input.sessionId, usage: { input_tokens: 4, output_tokens: 2 } },
        served, servedSource: 'provider_reported' as const, providerRequestId: null, completedTurn: true as const },
      output: { reviews: asked.review.map(({ discipline }) => ({ discipline, verdict: 'clear', citations: [asked.evidence[0]!.ref], objections: [] })) } });
    };
    return new ClaimedCliDispatch(supervisorPool, environmentId, criticManifestId, spawn, cliJournal, [sealer]).dispatch(turn, leaseId, prompt);
  };
  // The attester service on its socket and its own login (v2_app + v2_critique_writer), for its one commissioned worker.
  const socketDirectory = mkdtempSync('/tmp/v2-2c-attester-');
  cleanup.push(['attester-socket-directory', () => Promise.resolve(rmSync(socketDirectory, { recursive: true, force: true }))]);
  const certs = brokerFixtureCertificates(socketDirectory);
  const socketPath = join(socketDirectory, 'rpc.sock');
  const ledger = new PostgresCritiqueLedger(commission.workerBroker.transactions, fixtureBroker(attesterPool, journal, true), 'v2_critique_writer');
  const attesterCore = new ClaimedCritiqueAttester(ledger, binding, opener);
  const service = await step('attester-listen', () => listenCritiqueAttester({ ...certs.trust, ...certs.broker, workerUri: 'urn:gogo:worker', path: socketPath },
    () => Promise.resolve(commission.worker), { schedule: (context, attempt) => attesterCore.schedule(context, attempt),
      verdict: (context, attempt, slot, request) => attesterCore.verdict(context, attempt, slot, request) }), 20_000);
  cleanup.push(['attester-service', () => Promise.resolve(service.close())]);
  const attesterPin = { ...certs.trust, ...certs.worker, attesterUri: 'urn:gogo:broker', path: socketPath };
  const claimedDeployment: ClaimedReasoningWorkerDeployment = {
    mode: 'telegram-claimed', policy: fixtureDeployment, journal, scope, workerCredential: 'planning-worker',
    verifyWorker: credential => Promise.resolve({ channel: 'worker', externalId: credential, sessionId: credential }),
    brain: brainMaterial, claimedPlanning: { binding, open: snapshotOpen },
    claimedSteps: { observation, receipts, plannerDispatch, criticDispatch, attester: attesterPin },
    collector: { open: snapshotOpen },
  };

  // Independent observations, on the observer login.
  const head = async () => z.object({ revision: z.coerce.number(), sequence: z.coerce.number(), plan_id: z.string().nullable(),
    admission_open: z.boolean() }).parse(await one('SELECT revision, sequence, plan_id, admission_open FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2', goalKeys));
  const attemptFilter = `SELECT attempt_id FROM v2.telegram_planning_attempts WHERE scope_id = $1 AND goal_id = $2`;
  const effects = async (commandId: string | null) => z.object({ attempts: z.int(), snapshots: z.int(), synthesisStarts: z.int(),
    criticStarts: z.int(), sessions: z.int(), handoffs: z.int(), verdicts: z.int(), plans: z.int(), inbox: z.int(), planOutbox: z.int(),
    audit: z.int() }).parse(await one(`SELECT
      (SELECT count(*)::int FROM v2.telegram_planning_attempts WHERE scope_id = $1 AND goal_id = $2) AS attempts,
      (SELECT count(*)::int FROM v2.telegram_planning_snapshots WHERE scope_id = $1 AND attempt_id IN (${attemptFilter})) AS snapshots,
      (SELECT count(*)::int FROM v2.telegram_planning_starts st JOIN v2.telegram_planning_turns tu USING (scope_id, turn_id)
        WHERE tu.scope_id = $1 AND tu.slot = 'synthesis' AND tu.attempt_id IN (${attemptFilter})) AS "synthesisStarts",
      (SELECT count(*)::int FROM v2.telegram_planning_starts st JOIN v2.telegram_planning_turns tu USING (scope_id, turn_id)
        WHERE tu.scope_id = $1 AND tu.slot <> 'synthesis' AND tu.attempt_id IN (${attemptFilter})) AS "criticStarts",
      (SELECT count(*)::int FROM v2.telegram_planning_cli_sessions c JOIN v2.telegram_planning_turns tu USING (scope_id, turn_id)
        WHERE tu.scope_id = $1 AND tu.attempt_id IN (${attemptFilter})) AS sessions,
      (SELECT count(*)::int FROM v2.telegram_planning_handoffs WHERE scope_id = $1 AND attempt_id IN (${attemptFilter})) AS handoffs,
      (SELECT count(*)::int FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $2 AND attested AND body->>'kind' = 'verdict') AS verdicts,
      (SELECT count(*)::int FROM v2.plan_versions WHERE scope_id = $1 AND goal_id = $2) AS plans,
      (SELECT count(*)::int FROM v2.inbox WHERE scope_id = $1 AND goal_id = $2 AND command_id = $3) AS inbox,
      (SELECT count(*)::int FROM v2.outbox WHERE scope_id = $1 AND goal_id = $2 AND workflow_control->>'kind' = 'plan') AS "planOutbox",
      (SELECT count(*)::int FROM v2.audit WHERE scope_id = $1 AND goal_id = $2 AND command_id = $3) AS audit`,
  [...goalKeys, commandId ?? '']));
  const verdictDigests = async () => z.array(z.object({ digest: z.string() })).parse((await observed(sql => sql.query(
    `SELECT body->>'requestDigest' AS digest FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $2 AND attested
     AND body->>'kind' = 'verdict' ORDER BY 1`, goalKeys))).rows).map(row => row.digest);
  const receiptOf = async (commandId: string) => {
    const inbox = z.object({ event_id: z.string(), request_hash: z.string(), actor_id: z.string(), principal_id: z.string(), body: z.unknown() })
      .optional().parse(await one('SELECT event_id, request_hash, actor_id, principal_id, body FROM v2.inbox WHERE scope_id=$1 AND goal_id=$2 AND command_id=$3',
        [...goalKeys, commandId]));
    const outbox = z.array(z.object({ sequence: z.coerce.number(), command_id: z.string(), event_id: z.string(), kind: z.string().nullable() }))
      .parse((await observed(sql => sql.query(`SELECT sequence, command_id, event_id, workflow_control->>'kind' AS kind
        FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND command_id=$3`, [...goalKeys, commandId]))).rows);
    const audit = z.array(z.object({ sequence: z.coerce.number(), command_id: z.string() })).parse((await observed(sql => sql.query(
      'SELECT sequence, command_id FROM v2.audit WHERE scope_id=$1 AND goal_id=$2 AND command_id=$3', [...goalKeys, commandId]))).rows);
    return { inbox, outbox, audit };
  };

  // Snapshot barrier, before the first `synthesize` is delegated: with the create cursor the activity resolved and the
  // worker's authority, claim the attempt and pin its snapshot through the trusted writer (real commit and bytes).
  type Barrier = { attempts: number; snapshots: number; starts: number };
  const barrier = deferred<Barrier>();
  const pinSnapshot = async (create: PlanningClaimInput) => {
    const claimed = await claimTelegramPlanning(commission.workerBroker.transactions, commission.worker, create, binding());
    assert.equal(claimed.kind, 'claimed', JSON.stringify(claimed));
    if (claimed.kind !== 'claimed') throw new Error('unreachable');
    const claims = claimed.manifest.claims;
    const brainId = claims.providerGrantPolicy.brainId;
    const subject = commission.worker.principal.subject;
    await within(trace, 'snapshot-brain', provision(observer, sql => sql.query(`INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)
      ON CONFLICT (scope_id,brain_id) DO NOTHING`, [scopeId, brainId, subject.principalId, snapshotKeyId,
      { version: 1, kind: 'product', scope, brainId, ownerPrincipalId: subject.principalId, keyId: snapshotKeyId }]).then(() => undefined)), poolConnectMs);
    const write = telegramSnapshotWriter(provisioner, snapshots, snapshotKeyId,
      [{ scope, principalId: subject.principalId, actorId: subject.actorId, purpose: 'reason', export: true }]);
    const target = snapshotTarget(claims, route);
    // The commissioned repository as a real Git repository: every signed snapshot path committed on the signed base ref, then
    // the working tree changed after the commit, so only a read at the resolved commit yields the committed bytes.
    const repository = join(directory, 'snapshot-repository');
    await mkdir(repository, { mode: 0o700 });
    const git = (...args: string[]) => execFileSync('git', ['-C', repository, '-c', 'user.name=claimed-2c', '-c', 'user.email=claimed-2c@invalid',
      '-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
    git('init', '-q', '-b', target.baseRef);
    const committedBytes = new Map(target.paths.map(path => [path, Buffer.from(`claimed-2c committed ${path}\n`)]));
    for (const [path, bytes] of committedBytes) {
      await mkdir(join(repository, dirname(path)), { recursive: true, mode: 0o700 });
      await writeFile(join(repository, path), bytes);
    }
    git('add', '--', ...target.paths);
    git('commit', '-q', '-m', 'claimed-2c snapshot source');
    for (const path of target.paths) await writeFile(join(repository, path), `claimed-2c uncommitted ${path}\n`);
    // The trusted reader port: resolve the signed ref to one commit, read each signed path's blob at exactly that commit.
    const reader: SnapshotReader = asked => {
      const commit = git('rev-parse', '--verify', `refs/heads/${asked.baseRef}^{commit}`).toString('utf8').trim();
      return Promise.resolve({ commit, files: asked.paths.map(path => ({ path, bytes: new Uint8Array(git('cat-file', 'blob', `${commit}:${path}`)) })) });
    };
    const resolved = git('rev-parse', '--verify', `refs/heads/${target.baseRef}^{commit}`).toString('utf8').trim();
    const stored = await within(trace, 'snapshot-pin-write', pinTelegramSnapshot(reader, write, { path: claimedGoal, attemptId: claimed.receipt.attemptId,
      environmentId, collectorPrincipalId: 'telegram-snapshot-reader', observedAt: claimed.receipt.issuedAt }, claims, route, AbortSignal.timeout(poolConnectMs)),
    poolConnectMs);
    assert.deepEqual([stored.base_ref, stored.commit_id], [target.baseRef, resolved], 'the pin is the resolved commit of the signed ref');
    assert.deepEqual(stored.files.map(file => [file.path, file.digest]), target.paths.map(path => [path, sha256(committedBytes.get(path)!)]),
      'the pinned bytes are the committed bytes');
    const counted = await effects(null);
    barrier.resolve({ attempts: counted.attempts, snapshots: counted.snapshots, starts: counted.synthesisStarts + counted.criticStarts });
  };

  // The first publish's transport failure (tgp1b-i6d5b2c-ruling.md F-B), a decorator on that one activity that fails it once
  // before the SDK sees a result (the pattern of test/temporal/workflow.test.ts:936). `lost-ack`: worker A's production claimed
  // step activity runs to `published` first and an independent connection reads the commit. `pre-commit`: nothing is
  // delegated, the same reads show nothing moved. Then A starts draining and the failure is thrown.
  type Sealed = { claim: { attemptId: string; planId: string }; candidateDigest: string; candidateRevision: number; requestDigests: string[];
    publish: { commandId: string; requestHash: string; expectedRevision: number } };
  type PrePublish = { sealed: Sealed; before: { head: Awaited<ReturnType<typeof head>>; effects: Awaited<ReturnType<typeof effects>>;
    verdicts: string[]; plannerPosts: number; criticSessions: number } };
  type FirstPublish = { reply: ClaimedStepReply | undefined;
    after: { head: Awaited<ReturnType<typeof head>>; effects: Awaited<ReturnType<typeof effects>>; receipt: Awaited<ReturnType<typeof receiptOf>> } };
  // Read before the first publish is delegated, so a missing verdict fails here even if the publish then refuses.
  const prePublish = deferred<PrePublish>();
  const firstPublish = deferred<FirstPublish>();
  const publishReplies: { identity: string; sealed: unknown; reply: ClaimedStepReply }[] = [];
  const asks: { identity: string; kind: string }[] = [];
  const qualified = (identity: string, runner: ClaimedStepRunner): ClaimedStepRunner => async (create, ask: ClaimedStepAsk, signal) => {
    asks.push({ identity, kind: ask.kind });
    trace.asks.push(`${identity}:${ask.kind}`);
    try {
      return await qualifiedStep(identity, runner, create, ask, signal);
    } catch (error) {
      trace.seam.push(`${identity}:${ask.kind}:${failureText(error)}`);
      throw error;
    }
  };
  const qualifiedStep = async (identity: string, runner: ClaimedStepRunner, create: PlanningClaimInput, ask: ClaimedStepAsk,
    signal: AbortSignal): Promise<ClaimedStepReply> => {
    if (ask.kind === 'synthesize' && !barrier.settled) await within(trace, 'snapshot-pin', pinSnapshot(create), 45_000);
    // Probe 3 seam: a critique that answers `reviewed` without the attester's verdicts.
    if (ask.kind === 'critique' && !CRITIQUE_WAITS_FOR_ATTESTER) return { kind: 'reviewed' };
    if (ask.kind !== 'publish') return runner(create, ask, signal);
    const reply = await runner(create, ask, signal);
    publishReplies.push({ identity, sealed: ask.sealed, reply });
    return reply;
  };
  type ClaimedStep = ClaimedActivities['claimedPlanningStep'];
  let lostAsk: ClaimedStepAsk | undefined;
  const loseFirstPublishAck = (identity: string, activity: ClaimedStep): ClaimedStep => async (ref, ask) => {
    if (ask.kind !== 'publish' || prePublish.settled) return activity(ref, ask);
    lostAsk = ask;
    const sealed = ask.sealed as unknown as Sealed;
    prePublish.resolve({ sealed, before: { head: await head(), effects: await effects(sealed.publish.commandId), verdicts: await verdictDigests(),
      plannerPosts: plannerPosts.length, criticSessions: criticSessions.length } });
    let reply: ClaimedStepReply | undefined;
    let refused: Error | undefined;
    // Probe 4 seam (lost-ack): the ACK failure moved before the real publish activity.
    if (variant === 'lost-ack' && ACK_LOSS_AFTER_PUBLISH_COMMIT) {
      try { reply = await activity(ref, ask); } catch (error) { refused = error instanceof Error ? error : new Error(String(error)); }
    }
    const after = { head: await head(), effects: await effects(sealed.publish.commandId), receipt: await receiptOf(sealed.publish.commandId) };
    firstPublish.resolve({ reply, after });
    if (refused) throw refused;
    // lost-ack: A always drains and exits (control stays up). Probe 6 seam (pre-commit): A stays and handles the re-ask.
    if (variant === 'lost-ack' || REPLACE_WORKER_A_FOR_RETRY) workerA.worker.shutdown();
    trace.seam.push(`${identity}:publish:FIXTURE_TRANSPORT`);
    throw ApplicationFailure.nonRetryable('fixture publish ACK lost', 'FIXTURE_TRANSPORT');
  };
  // The production claimed worker options, every registration kept; only `claimedPlanningStep` is decorated.
  const startClaimed = async (identity: string) => {
    const claimedPool = pool(topology.app, 2);
    const runtime = await claimedReasoningRuntime(claimedDeployment, claimedReasoningWorkerPorts(claimedDeployment, brainPorts), claimedPool);
    return { pool: claimedPool, ...await start(connection => {
      const options = claimedGoalWorkerOptions({ connection, namespace, environmentId, scope, buildId: 'claimed-2c-reasoning',
        identity, order: runtime.order, claimed: qualified(identity, runtime.claimed) });
      const activities = options.activities as ClaimedActivities & Record<string, unknown>;
      return Worker.create({ ...options, activities: { ...activities,
        claimedPlanningStep: loseFirstPublishAck(identity, activities.claimedPlanningStep) } });
    }) };
  };
  const workerA = await step('worker-a-start', () => startClaimed(identities.a));

  const pollers = async (name: string, type: typeof pollType[keyof typeof pollType]) => {
    const result = await endpoint.connection.withDeadline(Date.now() + 3_000, () =>
      endpoint.connection.workflowService.describeTaskQueue({ namespace, taskQueue: { name }, taskQueueType: type }));
    return (result.pollers ?? []).map(poller => poller.identity ?? '');
  };
  const activityPollers = (name: string) => pollers(name, pollType.TASK_QUEUE_TYPE_ACTIVITY);
  await until(trace, 'pollers-ready', async () => {
    const [control, ordinaryControl, reasoning, claimed] = await Promise.all([pollers(telegramQueues.control, pollType.TASK_QUEUE_TYPE_WORKFLOW),
      pollers(ordinaryQueues.control, pollType.TASK_QUEUE_TYPE_WORKFLOW), activityPollers(ordinaryQueues.reasoning),
      activityPollers(telegramQueues.claimedReasoning)]);
    return control.includes(identities.control) && ordinaryControl.includes(identities.ordinaryControl) && reasoning.includes(identities.ordinary)
      && claimed.includes(identities.a) ? { control, ordinaryControl, reasoning, claimed } : null;
  });
  for (const name of [telegramQueues.reasoning, ordinaryQueues.reasoning, ordinaryQueues.claimedReasoning]) {
    assert.ok(!(await activityPollers(name)).includes(identities.a), `claimed worker polls only its queue (not ${name})`);
  }
  for (const name of [telegramQueues.claimedReasoning, ordinaryQueues.claimedReasoning, telegramQueues.reasoning]) {
    assert.ok(!(await activityPollers(name)).includes(identities.ordinary), `ordinary worker never polls ${name}`);
  }

  // Ordinary: create, its direct evidence, the bound turn, then start_reasoning through ingress (the claimed Goal is already
  // waiting on the control queue).
  const submit = async (command: Parameters<GoalIngress['submit']>[1]) => {
    const outcome = await ingress.submit(ordinaryOwner, command);
    assert.equal(outcome.delivery, 'sent');
    return outcome.event;
  };
  await step('ordinary-create', () => submit(ordinary.create));
  await step('ordinary-evidence', async () => {
    await broker.run(workerContext, access, sql => recordOrigin(sql, ordinary.path, ordinary.input, 'direct'));
    await ordinary.provisionArtifact({ evidence: decisionEvidence, origin: decisionOrigin, bytes: Buffer.from(decisionRegister) });
    await broker.run(workerContext, access, sql => recordOrigin(sql, ordinary.path, decisionEvidence, 'direct'));
  });
  const ordinaryTurn = await step('ordinary-bind-turn', () => ordinary.bindTurn());
  await step('ordinary-start-reasoning', () => submit(ordinary.start));

  // Routing: each Goal's execution in the configured namespace, on the control queue.
  const rows = (workflowId: string) => within(trace, `history@${trace.stage}`, activityRows(client, workflowId), poolConnectMs);
  const ordinaryWorkflow = workflowIdOf(ordinary.path);
  const claimedWorkflow = workflowIdOf(claimedGoal);
  const failedMessages = async (workflowId: string): Promise<string[]> =>
    ((await client.workflow.getHandle(workflowId).fetchHistory()).events ?? []).flatMap(event =>
      event.activityTaskFailedEventAttributes?.failure?.message ?? event.workflowTaskFailedEventAttributes?.failure?.message ?? []);
  const settle = <T>(work: Promise<T>) => work.catch(failureText);
  trace.failures = async () => ({ ordinary: await failedMessages(ordinaryWorkflow), claimed: await failedMessages(claimedWorkflow),
    // Every ordinary turn's close and decoded reply, every provider call, and the ordinary Goal's durable reasoning state.
    ordinaryTurns: await settle(activityRows(client, ordinaryWorkflow).then(list => list.filter(row => row.type === 'runRecoveryTurn')
      .map(({ activityId, identity, attempt, closed, result }) => ({ activityId, identity, attempt, closed, result })))),
    providerCalls: ordinaryCalls.map(({ goalId, activityId }) => ({ goalId, activityId })),
    head: await settle(one(`SELECT sequence, workflow_sequence, workflow_phase, recovery_generation, workflow_fenced, recovery_readback
      FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2`, [ordinaryScopeId, ordinaryGoalId])),
    segments: await settle(observed(async sql => (await sql.query(`SELECT goal_id, sequence, status, claim_generation
      FROM v2.reasoning_segments WHERE scope_id=$1 ORDER BY goal_id, sequence`, [ordinaryScopeId])).rows)),
    notices: await settle(observed(async sql => (await sql.query(`SELECT code, provider, attempt FROM v2.reasoning_notices
      WHERE scope_id=$1 AND goal_id=$2`, [ordinaryScopeId, ordinaryGoalId])).rows)),
    reservations: await settle(observed(async sql => (await sql.query(`SELECT r.invocation_id, l.record_id FROM v2.usage_reservations r
      LEFT JOIN v2.usage_ledger l ON (r.scope_id,r.invocation_id)=(l.scope_id,l.invocation_id) AND l.kind='settlement'
      WHERE (r.scope_id,r.goal_id)=($1,$2)`, [ordinaryScopeId, ordinaryGoalId])).rows)),
    brainAudit: await settle(new PostgresBrainAudit(broker, workerContext).read(ordinary.path, participantId)),
    // The claimed Goal after its first publish: business head, the workflow's own snapshot, and every event since that publish
    // (activity type, queue, worker, close and reply, timers), so a recovery by re-ask, by projection or a stall is told apart.
    claimedHead: await settle(one(`SELECT revision, sequence, workflow_sequence, workflow_phase, plan_id, admission_open
      FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2`, goalKeys)),
    claimedState: await settle(client.workflow.getHandle(claimedWorkflow).query<Snapshot>(STATE_QUERY).then(state => ({
      phase: state.phase, cursor: state.cursor, pending: state.pending ?? null, wake: state.wake, admission: state.admission,
      claimedPlanning: state.claimedPlanning && { retry: state.claimedPlanning.retry, published: state.claimedPlanning.published,
        park: state.claimedPlanning.park, ended: state.claimedPlanning.ended } }))),
    claimedSincePublish: await settle(client.workflow.getHandle(claimedWorkflow).fetchHistory().then(history => {
      const events = history.events ?? [];
      const firstPublish = events.find(event => event.activityTaskScheduledEventAttributes?.activityType?.name === 'claimedPlanningStep'
        && JSON.stringify(defaultPayloadConverter.fromPayload(event.activityTaskScheduledEventAttributes.input?.payloads?.[1] ?? {})).includes('"publish"'));
      const from = Number(firstPublish?.eventId ?? 0);
      return events.filter(event => Number(event.eventId) >= from).slice(0, 120).map(event => {
        const scheduled = event.activityTaskScheduledEventAttributes;
        const completed = event.activityTaskCompletedEventAttributes?.result?.payloads?.[0];
        return { id: Number(event.eventId), type: eventTypes[event.eventType ?? 0] ?? String(event.eventType),
          ...(scheduled && { activity: scheduled.activityType?.name, queue: scheduled.taskQueue?.name }),
          ...(event.activityTaskStartedEventAttributes && { identity: event.activityTaskStartedEventAttributes.identity }),
          ...(completed && { reply: JSON.stringify(defaultPayloadConverter.fromPayload(completed)).slice(0, 300) }),
          ...(event.activityTaskFailedEventAttributes && { failure: event.activityTaskFailedEventAttributes.failure?.applicationFailureInfo?.type }),
          ...(event.timerStartedEventAttributes && { timerSeconds: Number(event.timerStartedEventAttributes.startToFireTimeout?.seconds ?? 0) }) };
      });
    })),
  });
  const described = async (workflowId: string, controlQueue: string) => {
    const execution = await client.workflow.getHandle(workflowId).describe();
    assert.equal(execution.workflowId, workflowId);
    assert.equal(execution.taskQueue, controlQueue);
    return execution.runId;
  };
  const ordinaryRun = await until(trace, 'ordinary-execution', () => described(ordinaryWorkflow, ordinaryQueues.control));
  const claimedRun = await until(trace, 'claimed-execution', () => described(claimedWorkflow, telegramQueues.control));
  // Probe 1: read the claimed Goal's first scheduled step before anything waits on it.
  const firstStep = await until(trace, 'claimed-first-step-scheduled', async () =>
    (await rows(claimedWorkflow)).find(row => row.type === 'claimedPlanningStep') ?? null);
  assert.equal(firstStep.queue, telegramQueues.claimedReasoning, `claimed step scheduled on ${firstStep.queue}`);
  assert.notEqual(firstStep.queue, telegramQueues.reasoning);
  const atBarrier = await awaitStage('snapshot-barrier', barrier.promise);
  assert.deepEqual(atBarrier, { attempts: 1, snapshots: 1, starts: 0 });

  // Ordinary actually reasons: the activity completed on the reasoning queue by the ordinary worker, the provider received
  // the ordinary Goal's turn, its durable invocation and Brain audit exist, and the Goal has no claimed attempt.
  // A turn that answers `queued` (or `deferred`) completes without a provider call and the workflow schedules the next turn
  // after its poll interval (recovery.ts drive: `nextTurnAt`), so the first closed row is not the reasoning turn. As in
  // worker-entry.ts, wait for the provider call and key the activity by the call's own activity ID.
  // The window covers two poll intervals (POLL_MS 15 s); a runner that never reaches the provider fails ordinary-positive.
  const ordinaryTurnStage = 'ordinary-provider-turn-closed';
  const providerTurn = await until(trace, ordinaryTurnStage, async () => {
    const call = ordinaryCalls.find(entry => entry.goalId === ordinaryGoalId);
    if (!call) return null;
    return (await rows(ordinaryWorkflow)).find(row => row.type === 'runRecoveryTurn' && row.activityId === call.activityId
      && row.closed !== null) ?? null;
  }, 45_000).catch((error: unknown) => {
    if (error instanceof Error && error.message === `claimed_2c_stage_timeout:${ordinaryTurnStage}:45000ms`) return null;
    throw error;
  });
  const ordinaryProvider = ordinaryCalls.filter(call => call.goalId === ordinaryGoalId);
  assert.equal(ordinaryProvider.length, 1, 'ordinary-positive: the provider received the ordinary turn');
  const ordinaryActivity = providerTurn;
  assert.ok(ordinaryActivity, 'ordinary-positive: the provider turn closed');
  assert.equal(ordinaryActivity.queue, ordinaryQueues.reasoning);
  assert.equal(ordinaryActivity.identity, identities.ordinary);
  assert.equal(ordinaryActivity.closed, 'completed');
  assert.deepEqual([ordinaryProvider[0]!.workflowId, ordinaryProvider[0]!.runId], [ordinaryWorkflow, ordinaryRun]);
  assert.deepEqual(ordinaryProvider[0]!.evidence, [{ ref: ordinary.artifact.evidence.ref, text: source }], 'the ordinary prompt carries its artifact');
  progress(trace, 'ordinary-positive-reads');
  const reservations = z.array(z.object({ invocation_id: z.string(), record_id: z.string().nullable() })).parse((await observed(sql =>
    sql.query(`SELECT r.invocation_id, l.record_id FROM v2.usage_reservations r LEFT JOIN v2.usage_ledger l
      ON (r.scope_id,r.invocation_id)=(l.scope_id,l.invocation_id) AND l.kind='settlement' WHERE (r.scope_id,r.goal_id)=($1,$2)`,
    [ordinaryScopeId, ordinaryGoalId]))).rows);
  assert.deepEqual(reservations.map(row => row.invocation_id), [ordinaryTurn.invocation.invocationId], 'ordinary-positive: durable invocation');
  // The G3 booking of the ordinary turn is on the ordinary Product's own window.
  const ordinaryBookings = z.array(z.object({ invocation_id: z.string(), window_id: z.string() })).parse((await observed(sql => sql.query(
    `SELECT invocation_id, window_id FROM v2.g3_reservations WHERE scope_id=$1 ORDER BY invocation_id`, [ordinaryScopeId]))).rows);
  assert.deepEqual(ordinaryBookings, [{ invocation_id: ordinaryTurn.invocation.invocationId, window_id: ordinaryWindow }],
    'ordinary-positive: G3 booking on the ordinary window');
  const brainAudit = await step('ordinary-brain-audit', () => new PostgresBrainAudit(broker, workerContext).read(ordinary.path, participantId), 20_000);
  assert.ok(brainAudit.some(row => row.deliveryAttemptId === ordinaryTurn.attempt.deliveryAttemptId), 'ordinary-positive: Brain audit row');
  assert.equal(z.int().parse((await one(`SELECT count(*)::int AS n FROM v2.telegram_planning_attempts WHERE scope_id=$1 AND goal_id=$2`,
    [ordinaryScopeId, ordinaryGoalId]))?.n), 0);
  assert.deepEqual(ordinaryDenials, []);

  // Claimed, before publish (read at the first publish ask, before it is delegated).
  const first = await awaitStage('first-publish-asked', prePublish.promise, 120_000);
  const { sealed } = first;
  const missing = sealed.requestDigests.filter(digest => !first.before.verdicts.includes(digest));
  assert.deepEqual({ verdicts: first.before.effects.verdicts, missing }, { verdicts: 4, missing: [] }, 'pre-publish: four attested verdicts');
  assert.deepEqual(first.before.effects, { attempts: 1, snapshots: 1, synthesisStarts: 1, criticStarts: 4, sessions: 4, handoffs: 1, verdicts: 4,
    plans: 0, inbox: 0, planOutbox: 0, audit: 0 });
  assert.equal(first.before.plannerPosts, 1);
  assert.equal(first.before.criticSessions, 4);
  assert.deepEqual([...first.before.verdicts].sort(), [...sealed.requestDigests].sort());
  const handoff = z.object({ candidate_digest: z.string(), candidate_revision: z.coerce.number(), critique_requests: z.array(z.object({ requestDigest: z.string() })) })
    .parse(await one(`SELECT candidate_digest, candidate_revision, critique_requests FROM v2.telegram_planning_handoffs WHERE scope_id=$1 AND attempt_id=$2`,
      [scopeId, sealed.claim.attemptId]));
  assert.deepEqual([handoff.candidate_digest, handoff.candidate_revision], [sealed.candidateDigest, sealed.candidateRevision]);
  assert.deepEqual(handoff.critique_requests.map(request => request.requestDigest), sealed.requestDigests);
  assert.deepEqual(criticSessions.flatMap(session => session.disciplines).sort(), [...disciplines].sort());
  assert.equal(sealed.requestDigests.length, 4);
  assert.deepEqual(criticSessions.map(session => session.requestDigest).sort(), [...sealed.requestDigests].sort());
  assert.equal(first.before.head.revision, sealed.candidateRevision - 1);
  // The planner and the four critic starts each booked against the signed window-1 through the claimed Goal's invocation, and
  // these are the Telegram Product's only G3 bookings.
  const claimedBookings = z.array(z.object({ slot: z.string(), turn_window: z.string(), window_id: z.string(), goal_id: z.string() }))
    .parse((await observed(sql => sql.query(`SELECT tu.slot, tu.window_id AS turn_window, r.window_id, u.goal_id
      FROM v2.telegram_planning_turns tu JOIN v2.telegram_planning_starts st USING (scope_id, turn_id)
      JOIN v2.g3_reservations r ON (r.scope_id, r.invocation_id) = (tu.scope_id, tu.invocation_id)
      JOIN v2.usage_reservations u ON (u.scope_id, u.invocation_id) = (tu.scope_id, tu.invocation_id)
      WHERE tu.scope_id = $1 AND tu.attempt_id IN (${attemptFilter}) ORDER BY tu.slot`, goalKeys))).rows);
  assert.deepEqual(claimedBookings.map(row => row.slot === 'synthesis' ? 'synthesis' : 'critique').sort(),
    ['critique', 'critique', 'critique', 'critique', 'synthesis'], 'claimed: planner and four critic bookings');
  assert.ok(claimedBookings.every(row => row.turn_window === planningTestWindow && row.window_id === planningTestWindow
    && row.goal_id === claimedGoal.goalId), JSON.stringify(claimedBookings));
  assert.equal(z.int().parse((await one('SELECT count(*)::int AS n FROM v2.g3_reservations WHERE scope_id=$1', [scopeId]))?.n), 5,
    'the Telegram Product holds only the claimed bookings');
  const claimedRows = await rows(claimedWorkflow);
  const order = ['synthesize', 'seal', 'critique', 'publish'].map(kind => claimedRows.findIndex(row => row.ask?.kind === kind));
  assert.ok(order.every((index, position) => index >= 0 && (position === 0 || index > order[position - 1]!)), JSON.stringify(claimedRows.map(row => row.ask?.kind)));
  const claimedSteps = claimedRows.filter(row => row.type === 'claimedPlanningStep');
  assert.ok(claimedSteps.every(row => row.queue === telegramQueues.claimedReasoning), 'every claimed step on the claimed queue');
  assert.equal(claimedRows.filter(row => row.type === 'runRecoveryTurn').length, 0, 'no ordinary turn for the claimed Goal');
  assert.equal(ordinaryCalls.filter(call => call.goalId === claimedGoal.goalId).length, 0);
  assert.ok(claimedSteps.filter(row => row.closed !== null).every(row => row.identity === identities.a));
  const ordinaryRows = await rows(ordinaryWorkflow);
  assert.equal(ordinaryRows.filter(row => row.type === 'claimedPlanningStep').length, 0, 'no claimed step for the ordinary Goal');
  assert.ok(ordinaryRows.filter(row => row.type === 'runRecoveryTurn').every(row => row.queue === ordinaryQueues.reasoning));

  // The first publish's failure as the history records it: the sealed ask, on the claimed queue, run by A, a transport loss.
  const committed = await awaitStage('first-publish-delegated', firstPublish.promise);
  const { after } = committed;
  const publishRows = async () => (await rows(claimedWorkflow)).filter(row => row.ask?.kind === 'publish');
  const lost = await until(trace, 'first-publish-failed', async () => {
    const publishes = await publishRows();
    return publishes[0]?.closed ? publishes[0] : null;
  });
  assert.deepEqual([lost.queue, lost.identity, lost.closed, lost.failureType],
    [telegramQueues.claimedReasoning, identities.a, 'failed', 'FIXTURE_TRANSPORT'], 'the first publish failed on A as a transport loss');
  assert.equal(canonicalDigest(lost.ask?.sealed ?? null), canonicalDigest(sealed));
  assert.ok(lostAsk, 'the decorator saw the first publish ask');
  const lostKey = claimedAskKey(lostAsk);

  // One committed publication, read independently: one plan, inbox receipt, plan outbox row and audit row for the sealed command.
  const assertCommitted = (label: string, observed: FirstPublish['after']) => {
    assert.deepEqual(observed.effects, { ...first.before.effects, plans: 1, inbox: 1, planOutbox: 1, audit: 1 }, label);
    const inbox = observed.receipt.inbox;
    assert.ok(inbox, `${label}: inbox receipt`);
    assert.equal(inbox.request_hash, sealed.publish.requestHash);
    assert.deepEqual([inbox.actor_id, inbox.principal_id], [commission.worker.principal.subject.actorId, commission.worker.principal.subject.principalId]);
    assert.deepEqual(observed.receipt.outbox.map(row => [row.command_id, row.event_id, row.kind]), [[sealed.publish.commandId, inbox.event_id, 'plan']]);
    assert.deepEqual(observed.receipt.audit.map(row => [row.command_id, row.sequence]), [[sealed.publish.commandId, observed.receipt.outbox[0]!.sequence]]);
    assert.deepEqual([observed.head.sequence, observed.head.plan_id, observed.head.admission_open],
      [first.before.head.sequence + 1, sealed.claim.planId, false]);
    assert.equal(observed.receipt.outbox[0]!.sequence, observed.head.sequence);
    return { commandId: sealed.publish.commandId, eventId: inbox.event_id, receiptDigest: canonicalDigest(inbox.body) };
  };
  const handle = client.workflow.getHandle(claimedWorkflow);
  const stateOf = () => within(trace, `query@${trace.stage}`, handle.query<Snapshot>(STATE_QUERY), poolConnectMs);
  const runIdNow = async () => (await within(trace, `describe@${trace.stage}`, handle.describe(), poolConnectMs)).runId;
  const lines = () => within(trace, `history@${trace.stage}`, timeline(client, claimedWorkflow), poolConnectMs);
  // The workflow's own projection on the Goal head, apart from the business head.
  const projection = async () => z.object({ workflow_sequence: z.coerce.number().nullable(), workflow_phase: z.string().nullable() })
    .parse(await one('SELECT workflow_sequence, workflow_phase FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2', goalKeys));
  const controlPoll = (row: ActivityRow | undefined, label: string) => {
    assert.ok(row, `${label}: a control activity`);
    assert.deepEqual([row.type, row.queue, row.identity, row.closed], ['poll', telegramQueues.control, identities.control, 'completed'], label);
    return row;
  };
  // The control-history oracle (tgp1b-i6d5b2c-amend.md 2.2): in the same run, the two activities right after `from` are the
  // control worker's poll, which returns the plan event at the outbox sequence, and its commit of exactly that pending event.
  const projected = async (stage: string, from: ActivityRow, sequence: number) => {
    const [poll, commit] = await until(trace, stage, async () => {
      const list = await rows(claimedWorkflow);
      const next = list.slice(list.findIndex(row => row.scheduledId === from.scheduledId) + 1);
      return next.length >= 2 && next[1]!.closed !== null ? next : null;
    });
    controlPoll(poll, `${stage}: poll`);
    const event = z.object({ kind: z.literal('event'), sequence: z.number(), control: z.object({ kind: z.string() }) }).parse(poll!.result);
    assert.deepEqual([event.sequence, event.control.kind], [sequence, 'plan'], `${stage}: the poll returns the plan event`);
    assert.deepEqual([commit!.type, commit!.queue, commit!.identity, commit!.closed], ['commit', telegramQueues.control, identities.control, 'completed'],
      `${stage}: commit`);
    assert.deepEqual(z.object({ pending: z.unknown() }).parse(commit!.input).pending, poll!.result, `${stage}: the commit takes the polled event`);
    const reply = z.object({ kind: z.literal('ok'), cursor: z.object({ sequence: z.number(), token: z.string().nullable() }) }).parse(commit!.result);
    assert.equal(reply.cursor.sequence, sequence);
    return { commit: commit!, cursor: reply.cursor };
  };
  const awaitingApproval = (cursor: { sequence: number }) => until(trace, 'claimed-awaiting-approval', async () => {
    const state = await stateOf();
    return state.phase === 'awaiting_approval' && state.cursor.sequence === cursor.sequence ? state : null;
  });
  const unchanged = async (stage: string, settled: FirstPublish['after']) => {
    assert.deepEqual(await head(), settled.head, stage);
    assert.deepEqual(await effects(sealed.publish.commandId), settled.effects, stage);
    assert.deepEqual(await receiptOf(sealed.publish.commandId), settled.receipt, stage);
    assert.equal(plannerPosts.length, 1, stage);
    assert.equal(criticSessions.length, 4, stage);
  };
  const publishAsks = () => asks.filter(entry => entry.kind === 'publish').map(entry => entry.identity);

  if (variant === 'lost-ack') {
    // PostgreSQL after the first commit, read independently before the loss is reported; A's real reply is the receipt.
    // The PostgreSQL commit first, with the measured counts in the message: a RED here tells no receipt and no plan transition
    // at the seam apart from a delegate that committed but lost its return value.
    const measured = `inbox=${after.effects.inbox} plans=${after.effects.plans} planOutbox=${after.effects.planOutbox} audit=${after.effects.audit}`;
    const expectedPublication = assertCommitted(`committed before loss (${measured})`, after);
    assert.equal(committed.reply?.kind, 'published', 'committed before loss: the publish delegate returned');
    assert.deepEqual(committed.reply, { kind: 'published', ...expectedPublication });

    // The workflow recovers by projection: the control queue's poll and commit of the plan event, nothing re-asked.
    const { commit, cursor } = await projected('lost-ack-projected', lost, after.receipt.outbox[0]!.sequence);
    await awaitStage('worker-a-exit', workerA.done);
    await step('worker-a-pool-close', () => workerA.pool.end(), 10_000);
    const reached = await awaitingApproval(cursor);
    assert.deepEqual(reached.cursor, cursor, 'the query cursor is the commit cursor');
    assert.deepEqual(await projection(), { workflow_sequence: after.head.sequence, workflow_phase: 'awaiting_approval' }, 'PostgreSQL projection');
    assert.equal(await runIdNow(), claimedRun);
    // Awaiting the Owner with the lost publish's one transport failure kept and inert: no pending event, admission closed,
    // no park, no recorded publication.
    const quiet = async (stage: string) => {
      const state = await stateOf();
      const claimed = state.claimedPlanning;
      assert.deepEqual({ phase: state.phase, cursor: state.cursor, pending: state.pending ?? null, admission: state.admission, park: claimed?.park,
        published: claimed?.published, retry: [claimed?.retry?.ask, claimed?.retry?.failures, claimed?.retry?.exhausted] },
      { phase: 'awaiting_approval', cursor, pending: null, admission: false, park: null, published: undefined, retry: [lostKey, 1, undefined] }, stage);
      return state;
    };
    const projectedState = await quiet('after projection');
    await step('unchanged-after-projection', () => unchanged('after projection', after));
    // One natural poll cycle after the projection, before any test wake: a fired timer started after the commit closed, then
    // a control poll that finds nothing.
    const natural = await until(trace, 'natural-poll-cycle', async () => {
      const line = await lines();
      const fired = line.fired.find(mark => mark.startedId > (commit.closedId ?? Infinity));
      const poll = fired && line.rows.find(row => row.type === 'poll' && row.scheduledId > fired.id && row.closed !== null);
      return poll ? { poll, started: line.timers.find(timer => timer.id === fired.startedId),
        signals: line.signals.filter(signal => signal.id > (commit.closedId ?? 0)) } : null;
    }, 30_000);
    assert.equal(natural.started?.seconds, 15, 'the natural cycle is the 15 s poll timer started after the commit');
    assert.deepEqual(natural.signals, [], 'no signal between the commit and the natural poll cycle');
    assert.deepEqual(controlPoll(natural.poll, 'natural poll').result, { kind: 'idle' });
    await quiet('after the natural poll cycle');
    // Duplicate wakes of the reached sequence, then a marker past them; consumed, then a control poll after the last signal.
    const wake = Math.max(projectedState.wake, after.head.sequence) + 1;
    await step('duplicate-wakes-signal', async () => {
      await handle.signal(WAKE_SIGNAL, after.head.sequence);
      await handle.signal(WAKE_SIGNAL, after.head.sequence);
      await handle.signal(WAKE_SIGNAL, wake);
    });
    const woken = await until(trace, 'duplicate-wakes-consumed', async () => {
      if ((await stateOf()).wake < wake) return null;
      const line = await lines();
      const fresh = line.signals.filter(signal => signal.id > (natural.poll.closedId ?? Infinity));
      const last = fresh.at(-1);
      const poll = last && fresh.length === 3 && line.rows.find(row => row.type === 'poll' && row.scheduledId > last.id && row.closed !== null);
      return poll ? { poll, line, fresh } : null;
    }, 30_000);
    assert.deepEqual(woken.fresh.map(signal => signal.name), [WAKE_SIGNAL, WAKE_SIGNAL, WAKE_SIGNAL]);
    assert.deepEqual(controlPoll(woken.poll, 'post-wake poll').result, { kind: 'idle' });
    // The driver handles that idle (recovery.ts drive: claimedNext runs only after it) and goes back to waiting: the next
    // timer it starts is the last mark, and no claimed step is scheduled from the lost publish up to it.
    const rested = await until(trace, 'driver-waits-after-wakes', async () => {
      const line = await lines();
      const timer = line.timers.find(started => started.id > (woken.poll.closedId ?? Infinity));
      return timer ? { timer, line } : null;
    }, 30_000);
    assert.deepEqual(rested.line.rows.filter(row => row.type === 'claimedPlanningStep' && row.scheduledId > (lost.closedId ?? 0)
      && row.scheduledId <= rested.timer.id).map(row => row.ask?.kind), [], 'no claimed step scheduled from the lost publish to the last mark');
    assert.equal((await quiet('after the duplicate wakes')).wake, wake);
    assert.equal(await runIdNow(), claimedRun);
    await step('unchanged-after-duplicate-wake', () => unchanged('after duplicate wake', after));
    assert.deepEqual(publishReplies.map(entry => [entry.identity, entry.reply]), [[identities.a, { kind: 'published', ...expectedPublication }]]);
    assert.deepEqual(publishAsks(), [identities.a]);
  } else {
    // Nothing was delegated: no plan, receipt or transition.
    assert.equal(committed.reply, undefined, 'pre-commit: the publish was not delegated');
    assert.deepEqual(after, { head: first.before.head, effects: first.before.effects, receipt: { inbox: undefined, outbox: [], audit: [] } },
      'pre-commit: nothing committed');
    // A real control poll after the failure finds nothing to project.
    const idle = await until(trace, 'pre-commit-control-poll', async () => {
      const list = await rows(claimedWorkflow);
      const next = list[list.findIndex(row => row.scheduledId === lost.scheduledId) + 1];
      return next?.closed ? next : null;
    });
    assert.deepEqual(controlPoll(idle, 'pre-commit poll').result, { kind: 'idle' });
    if (REPLACE_WORKER_A_FOR_RETRY) {
      await awaitStage('worker-a-exit', workerA.done);
      await step('worker-a-pool-close', () => workerA.pool.end(), 10_000);
      await step('worker-b-start', () => startClaimed(identities.b));
      // Pollers linger after shutdown: B must be listed; A's absence is never asserted.
      await until(trace, 'worker-b-polling', async () =>
        (await activityPollers(telegramQueues.claimedReasoning)).includes(identities.b) ? true : null);
    }
    // The workflow re-asks the same sealed publish after its backoff, on a new schedule in the same run; B commits first.
    const retried = await until(trace, 'retry-publish-closed', async () => {
      const publishes = await publishRows();
      return publishes.length >= 2 && publishes[1]!.closed !== null ? publishes : null;
    }, 60_000);
    assert.equal(retried[1]!.identity, identities.b, `the re-asked publish handled by ${String(retried[1]!.identity)}`);
    assert.equal(retried.length, 2);
    assert.deepEqual([retried[1]!.queue, retried[1]!.closed], [telegramQueues.claimedReasoning, 'completed']);
    assert.notEqual(retried[1]!.scheduledId, retried[0]!.scheduledId, 'B received a new schedule');
    assert.ok(retried[1]!.scheduledId > idle.scheduledId, 'the re-ask follows the idle poll');
    assert.equal(canonicalDigest(retried[1]!.ask?.sealed ?? null), canonicalDigest(sealed));
    const settled = { head: await head(), effects: await effects(sealed.publish.commandId), receipt: await receiptOf(sealed.publish.commandId) };
    const expectedPublication = assertCommitted('pre-commit: one effects set', settled);
    assert.deepEqual(retried[1]!.result, { kind: 'published', ...expectedPublication }, 'B returns the first commit receipt');
    assert.deepEqual(publishReplies.map(entry => [entry.identity, entry.reply]), [[identities.b, { kind: 'published', ...expectedPublication }]]);
    assert.deepEqual(publishAsks(), [identities.b]);
    // The publication recorded once, the retry cleared, the plan projected awaiting the Owner, in the same run.
    const { cursor } = await projected('pre-commit-projected', retried[1]!, settled.head.sequence);
    const reached = await awaitingApproval(cursor);
    assert.deepEqual({ cursor: reached.cursor, pending: reached.pending ?? null, admission: reached.admission, park: reached.claimedPlanning?.park,
      published: reached.claimedPlanning?.published, retry: reached.claimedPlanning?.retry },
    { cursor, pending: null, admission: false, park: null, published: expectedPublication, retry: undefined });
    assert.deepEqual(await projection(), { workflow_sequence: settled.head.sequence, workflow_phase: 'awaiting_approval' }, 'PostgreSQL projection');
    assert.equal(await runIdNow(), claimedRun);
    await step('unchanged-after-recovery', () => unchanged('after recovery', settled));
  }
  progress(trace, 'passed');
  assert.equal((await head()).admission_open, false);
  t.diagnostic(JSON.stringify({ variant, claimedAsks: asks.map(entry => `${entry.identity}:${entry.kind}`), sent: sent.length }));
}
