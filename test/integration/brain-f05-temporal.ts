// #576 B1 F-05 commit 4b parent fixture (night/brainb1-4b-design-r2.md, binding fixture decisions). Owns the direct TAP
// cases' evidence: a supervised Temporal topology with a persistent Workflow worker (brain-f05-topology.ts, its own
// process), the production broker and ingress listeners of the chain (UDS + mTLS, this process, observed at the ingress
// boundary), and one independently killable reasoning-worker process per execution (brain-f05-worker.ts) on the
// production reasoning queue. Each execution seeds a distinct eligible Goal through the reasoning fixture (lineage,
// cursor, reasoning request, legacy command history), registers the company seed artifact, records the Goal proof as a
// direct origin, freezes the Brain partition over the seed and starts `f05ReasoningTurn`, which schedules the production
// `runRecoveryTurn(anchor, turn)` with `activityDefaults.reasoning`; production claims the segment. Server evidence
// (pending Activity state, history) comes from the Temporal frontend, worker evidence from the worker's append-only
// observation file, ledger/ticket/BrainRecord evidence from the compose PostgreSQL.
import assert from 'node:assert/strict';
import { fork } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { setTimeout as pause } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { Client, Connection } from '@temporalio/client';
import { optionalTsToMs } from '@temporalio/common/time';
import proto from '@temporalio/proto';
import { listenBrainCredentialBroker } from '../../src/brain/broker-ipc-server.ts';
import { listenBrainIngress } from '../../src/brain/ingress-ipc-server.ts';
import { searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath, Scope } from '../../src/contracts/scope.ts';
import { workerExternalDigest } from '../../src/brain/executions.ts';
import { bindExistingGoalArtifact } from '../../src/context/artifacts.ts';
import { freezePartition, recordOrigin } from '../../src/persistence/brain-snapshots.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { opaqueWorkflowId, workflowQueues } from '../../src/temporal/wire.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { gogo, grant, organization, worker } from '../contracts/fixtures.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import type { F05Chain } from './brain-f05-chain.ts';
import { brainId, d2Peer, environmentId, reasonGrant } from './brain-d2-fixture.ts';
import type { D2Reader } from './brain-d2-fixture.ts';
import type { F05Stack } from './brain-f05-stack.ts';
import { f05PostgresUri } from './brain-f05-stack.ts';
import type { F05TurnInput } from './brain-f05-workflow.ts';
import { f05ControlQueue, f05GrantKey, readObservations } from './brain-f05-worker-wire.ts';
import type { F05Observation, F05WorkerCommand, F05WorkerConfig } from './brain-f05-worker-wire.ts';
import type { TopologyMessage } from './brain-f05-topology.ts';
import { fixtureBroker, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { closeWindow, openWindow, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { namespace } from './temporal-fixture.ts';
import { fixtureKeys } from './tenant-seed-fixture.ts';

const participantId = 'builder:investigator';
const purposes = { read: 'reason', export: 'verify' } as const;
const access = { purpose: 'command', action: 'read' } as const;
/** The seeded unmet context requirement: one acceptance criterion no evidence covers (contextUnknowns). */
export const f05Requirement = 'F-05 qualification: an acceptance criterion the seeded evidence does not cover';
const pollType = proto.temporal.api.enums.v1.TaskQueueType;
const timeoutType = proto.temporal.api.enums.v1.TimeoutType;
/** Bounded waits of the fixture, each labelled; none raises a suite, slot or job timeout. */
const topologyReadyMs = 240_000;
const pollerReadyMs = 60_000;
const settleMs = 120_000;

type Mode = 'CHUNKS' | 'CHUNKS_LEXICAL';
export type F05TemporalReader = Readonly<{ label: string; reader: D2Reader }>;

function forkChild(t: TestContext, file: string, env: NodeJS.ProcessEnv, label: string) {
  const child: ChildProcess = fork(fileURLToPath(new URL(file, import.meta.url)), [], {
    execArgv: ['--import', 'tsx'], env, stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
  });
  let stderr = '';
  child.stderr?.setEncoding('utf8').on('data', (chunk: string) => { stderr = (stderr + chunk).slice(-16_384); });
  child.stdout?.resume();
  const closed = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>(resolve => {
    child.once('close', (code, signal) => resolve({ code, signal }));
  });
  const alive = () => child.exitCode === null && child.signalCode === null;
  const kill = async () => {
    if (alive()) child.kill('SIGKILL');
    return closed;
  };
  t.after(async () => { await kill(); });
  return { child, closed, alive, kill, stderr: () => `${label} stderr: ${stderr}` };
}

export async function startF05Temporal(t: TestContext, stack: F05Stack, chain: F05Chain, config: Readonly<{
  admin: ConnectionPool; imageDigest: string; query: string;
}>) {
  const { admin, query } = config;
  const { db, seed, seedEvidence, seedOrigin } = chain;
  const directory = await mkdtemp('/tmp/v2-f05-t-');
  t.after(() => rm(directory, { recursive: true, force: true }));

  // ---- Temporal: the supervised topology and the persistent Workflow worker, in their own process. ----
  const topology = forkChild(t, './brain-f05-topology.ts', { ...process.env }, 'f05 topology');
  const address = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('f05 topology: not ready in time. ' + topology.stderr())), topologyReadyMs);
    topology.child.on('message', (message: TopologyMessage) => {
      if (message.kind === 'ready') { clearTimeout(timer); resolve(message.address); }
    });
    void topology.closed.then(exit => { clearTimeout(timer); reject(new Error(`f05 topology exited ${JSON.stringify(exit)}. ${topology.stderr()}`)); });
  });
  const stopped = new Promise<TopologyMessage>(resolve => {
    topology.child.on('message', (message: TopologyMessage) => { if (message.kind === 'stopped') resolve(message); });
  });
  const connection = await Connection.connect({ address });
  const client = new Client({ connection, namespace });
  t.after(async () => {
    await connection.close().catch(() => undefined);
    if (topology.alive()) topology.child.send('stop');
    const result = await Promise.race([stopped, topology.closed.then(() => undefined), pause(90_000).then(() => undefined)]);
    if (result && result.kind === 'stopped' && !result.ok) t.diagnostic(`f05 topology teardown: ${result.error ?? 'failed'}`);
    await topology.kill();
  });
  const queues = workflowQueues(environmentId, gogo);
  const reasoningPollers = async () => {
    const result = await connection.withDeadline(Date.now() + 3_000, () => connection.workflowService.describeTaskQueue({
      namespace, taskQueue: { name: queues.reasoning }, taskQueueType: pollType.TASK_QUEUE_TYPE_ACTIVITY }));
    return (result.pollers ?? []).map(poller => poller.identity ?? '');
  };

  // ---- Production broker and ingress listeners of the chain, on a fixture PKI (UDS + mTLS). ----
  const pki = brokerFixtureCertificates(directory);
  const workerPin = { caFingerprint: pki.trust.caFingerprint, uri: 'urn:gogo:worker', environment: environmentId,
    workerLogin: d2Peer.workerLogin, workloadId: d2Peer.workloadId };
  const brokerSocket = join(directory, 'broker.sock');
  const broker = await listenBrainCredentialBroker({
    pin: { ...pki.trust, ...pki.broker, path: brokerSocket, environment: environmentId, workers: [workerPin],
      provisionedLogins: [{ environment: environmentId, workerLogin: d2Peer.workerLogin, workloadId: d2Peer.workloadId }] },
    endpoints: [chain.nativePin], pool: db.brainBroker, denials: chain.journal, inventoryDigest: chain.inventory,
  });
  t.after(() => broker.close().catch(() => undefined));
  /** Ingress-boundary observations (this process): each search the worker sent, its abort and what was returned. */
  type IngressEvent = { at: number; kind: 'arrive' | 'abort' | 'response' | 'error'; status?: number; bytes?: Buffer; deadline?: number;
    error?: string; jwtExp?: number };
  let ingressEvents: IngressEvent[] = [];
  const ingressSocket = join(directory, 'ingress.sock');
  const ingress = await listenBrainIngress({
    pin: { ...pki.trust, ...pki.wrongBroker, path: ingressSocket, environment: environmentId, workers: [workerPin] },
    openApiPins: [{ ca: stack.gateCa, caFingerprint: stack.gateCaFingerprint, origin: stack.frontOrigin, serverIdentity: stack.gateIdentity }],
    search: async (peer, input, handle, bearer, signal) => {
      const events = ingressEvents;
      const deadline = typeof input === 'object' && input !== null && 'deadline' in input && typeof input.deadline === 'number'
        ? input.deadline : undefined;
      // Only the native JWT's `exp` is kept (the D-source oracle), never the token.
      const claims = bearer.startsWith('Bearer ') ? bearer.slice(7).split('.')[1] : undefined;
      let jwtExp: number | undefined;
      try {
        const parsed: unknown = claims ? JSON.parse(Buffer.from(claims, 'base64url').toString('utf8')) : undefined;
        if (parsed && typeof parsed === 'object' && 'exp' in parsed && typeof parsed.exp === 'number') jwtExp = parsed.exp;
      } catch {
        jwtExp = undefined;
      }
      events.push({ at: Date.now(), kind: 'arrive', ...(deadline === undefined ? {} : { deadline }),
        ...(jwtExp === undefined ? {} : { jwtExp }) });
      signal.addEventListener('abort', () => events.push({ at: Date.now(), kind: 'abort' }), { once: true });
      try {
        const response = await chain.forward(peer, input, handle, bearer, signal);
        events.push({ at: Date.now(), kind: 'response', status: response.status, bytes: Buffer.from(await response.clone().arrayBuffer()) });
        return response;
      } catch (error) {
        events.push({ at: Date.now(), kind: 'error', error: error instanceof Error ? (('kind' in error && String(error.kind)) || error.message) : String(error) });
        throw error;
      }
    },
  });
  t.after(() => ingress.close().catch(() => undefined));

  // ---- Reasoning scope: owner and the reasoning service (`worker`, role service), the service's worker binding, its
  // company-Brain ACLs and read grant (assembly reads the cited company artifact as the service). ----
  const bindings = await seedReasoningScope(admin, gogo, chain.journal);
  const serviceContext: TenantContext = bindings.workerContext;
  await provision(admin, async sql => {
    await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('worker',$1,$2,$3,$4,$5,true) ON CONFLICT DO NOTHING`, [workerExternalDigest(environmentId, worker.principalId),
      worker.actorId, scopeKey(gogo), worker.principalId, serviceContext.scopeEpoch]);
  });
  await withConnection(admin, async sql => {
    await sql.query(`INSERT INTO v2.source_acl VALUES ($1,$2,'source',$3,$4,$5,1,true) ON CONFLICT DO NOTHING`,
      [scopeKey(organization), brainId, scopeKey(gogo), worker.principalId, worker.actorId]);
    await sql.query(`INSERT INTO v2.document_acl VALUES ($1,$2,'document',$3,$4,$5,1,true) ON CONFLICT DO NOTHING`,
      [scopeKey(organization), brainId, scopeKey(gogo), worker.principalId, worker.actorId]);
  });
  const grants: F05WorkerConfig['grants'] = {};
  const companyBrain = { scope: organization, kind: 'brain' as const, resourceId: brainId };
  const serviceCompanyGrant = reasonGrant(db.companyOwner, serviceContext, 'f05-t-service-company-read');
  await provision(admin, sql => storeGrant(sql, serviceCompanyGrant, db.companyOwner));
  grants[f05GrantKey(worker.principalId, 'evidence.read', companyBrain, scopeKey(organization))] = {
    grantId: serviceCompanyGrant.grantId, revision: serviceCompanyGrant.revision, revokeEpoch: serviceCompanyGrant.revokeEpoch };
  const readerGrant = (reader: D2Reader) => {
    grants[f05GrantKey(reader.subject.principalId, 'evidence.read', companyBrain, scopeKey(organization))] = reader.ref;
  };
  const addGrant = async (operation: string, action: string, purpose: string,
    resource: { scope: typeof gogo; kind: 'goal' | 'brain'; resourceId: string }) => {
    const id = `f05-t-${resource.kind}-${resource.resourceId}-${operation}`.replaceAll('.', '-');
    const entry = { ...grant(worker, { version: 1, capabilityId: id, action, purpose, exportAllowed: action === 'export', resource }, id, gogo),
      kind: 'direct' as const, revokeEpoch: 0, expiresAt: '2999-01-01T00:00:00Z' };
    await provision(admin, sql => storeGrant(sql, entry, bindings.ownerContext));
    grants[f05GrantKey(worker.principalId, operation, resource, scopeKey(gogo))] = {
      grantId: entry.grantId, revision: entry.revision, revokeEpoch: entry.revokeEpoch };
  };
  // The parent side of the same policy (the fixture's intake and checkpoint reads).
  const gate = new PolicyGate(new PrincipalBroker(db.app, chain.journal, fixtureDeployment,
    () => Promise.reject(new Error('f05: fixture context already verified'))));
  const parentPolicy = { gate, grant: (context: TenantContext, request: { operation: string; resource: { kind: string; resourceId: string; scope: Scope } }) =>
    Promise.resolve(grants[f05GrantKey(context.principal.subject.principalId, request.operation, request.resource, scopeKey(request.resource.scope))]) };
  const services = fixtureBroker(db.app, chain.journal, true);
  const goalKey = randomBytes(32);
  const storedCompanyKey = fixtureKeys.get('company-key');
  assert.ok(storedCompanyKey, 'company artifact key');
  const companyKey: Buffer = storedCompanyKey;

  // The 4a real-U cells leave their own fixture Goals' segment `running` (the database admits one live reasoning
  // segment in total, 0007 one_live_reasoning_segment). Retire them, foreign keys off for those history-less rows only.
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    await sql.query(`UPDATE v2.reasoning_segments SET status='complete' WHERE scope_id=$1 AND goal_id LIKE 'f05-real-u-%'
      AND status='running'`, [scopeKey(gogo)]);
  }));

  type Worker = ReturnType<typeof forkChild> & { readonly identity: string; killedByCase: boolean; readonly release: (goalId: string) => void };
  async function startWorker(identity: string, execution: Readonly<{ goalId: string; reader: D2Reader; keyId: string; window: string;
    observations: string; deadlineMs: number; hold: boolean }>): Promise<Worker> {
    const file = join(directory, identity + '.json');
    const workerConfig: F05WorkerConfig = {
      identity, address, namespace, appDb: f05PostgresUri(stack, 'app'), adminDb: f05PostgresUri(stack, 'admin'),
      journal: { directory: chain.journalFiles.directory, witness: chain.journalFiles.witness, key: chain.journalFiles.key.toString('hex') },
      keys: { goal: goalKey.toString('hex'), company: companyKey.toString('hex') }, keyId: execution.keyId,
      window: execution.window, observations: execution.observations, home: join(directory, identity + '-home'),
      broker: { ca: pki.trust.ca.toString(), caFingerprint: pki.trust.caFingerprint, cert: pki.worker.cert.toString(),
        key: pki.worker.key.toString(), path: brokerSocket, brokerUri: 'urn:gogo:broker' },
      ingress: { ca: pki.trust.ca.toString(), caFingerprint: pki.trust.caFingerprint, cert: pki.worker.cert.toString(),
        key: pki.worker.key.toString(), path: ingressSocket, ingressUri: 'urn:gogo:ingress' },
      route: { pin: pinFor(execution.deadlineMs), imageDigest: config.imageDigest, audience: stack.audience },
      deadlineMs: execution.deadlineMs, inventoryDigest: chain.inventory, service: worker,
      goals: { [execution.goalId]: { reader: execution.reader.subject } }, grants, requirement: f05Requirement,
      hold: execution.hold ? { goalId: execution.goalId } : null,
    };
    await writeFile(file, JSON.stringify(workerConfig), { mode: 0o600 });
    const child = forkChild(t, './brain-f05-worker.ts', { ...process.env, F05_WORKER_CONFIG: file }, identity);
    try {
      await waitLabel(`${identity} reasoning poller`, pollerReadyMs, async () => {
        if (!child.alive()) assert.fail(`${identity} exited before polling. ${child.stderr()}`);
        return (await reasoningPollers()).includes(identity) ? true : undefined;
      });
    } catch (error) {
      await child.kill();
      throw new Error(`${identity}: ${error instanceof Error ? error.message : String(error)}. ${child.stderr()}`, { cause: error });
    }
    return { ...child, identity, killedByCase: false, release: goalId => { child.child.send({ kind: 'release', goalId } satisfies F05WorkerCommand); } };
  }

  /** The ProbePin of the activated route; `deadlineMs` bounds the gateway deadline. */
  const pinFor = (deadlineMs: number) => ({
    providerInstance: chain.pinned.providerInstance, endpointId: chain.pinned.endpointId, endpoint: stack.frontOrigin,
    datasetId: seed.datasetId, generation: chain.pinned.generation, openApiDigest: chain.pinned.servedOpenApiSha256,
    imageDigest: config.imageDigest, audience: stack.audience, anonymous: 401, foreign: 403, authorized: true,
    marker: 'f05-real-temporal', attestedSubject: seed.nativeId, expiresAt: Date.parse(chain.pinned.attestationExpiresAt),
    limits: { deadlineMs, queryBytes: 1_024, responseBytes: 1_048_576 },
  });

  let open: string | undefined;
  /**
   * One execution: a fresh eligible Goal for `reader`, its frozen partition over the seed, a reasoning worker A, the
   * qualification Workflow started on the control queue. Returns handles for the case to observe and drive.
   */
  // Every worker polls the one production reasoning queue, so a failed setup must leave no poller or window behind.
  let setup: { workers: Worker[]; window?: string } = { workers: [] };
  async function execution(label: string, options: Readonly<{ reader: D2Reader; mode: Mode; deadlineMs: number; hold?: boolean }>) {
    assert.equal(open, undefined, `one real-Temporal execution at a time (${open ?? ''} still open)`);
    open = label;
    setup = { workers: [] };
    try {
      return await prepare(label, options);
    } catch (error) {
      await Promise.all(setup.workers.map(running => running.kill()));
      if (setup.window) await closeWindow(admin, gogo, setup.window).catch(() => undefined);
      open = undefined;
      throw error;
    }
  }
  async function prepare(label: string, options: Readonly<{ reader: D2Reader; mode: Mode; deadlineMs: number; hold?: boolean }>) {
    const goalId = 'f05-t-' + label;
    const path: GoalPath = { scope: gogo, goalId };
    const goal = workflowKey(environmentId, path);
    const snapshot: Snapshot = { goal, reasoningQueue: '', lineage: randomUUID(), cursor: { sequence: 0, token: null },
      phase: 'intake', wait: null, admission: false, reasoning: false, pausedFrom: null, fence: false, pending: null, wake: 0 };
    const window = goalId + '-window';
    const fixture = await reasoningFixture(admin, services, bindings, goalId, { investigator: true, window, orderState: snapshot,
      production: { artifactAccess: { purposes, policy: parentPolicy, consent: () => Promise.resolve(true),
        receipt: receipt => t.diagnostic(`f05 ${label} parent evidence denial ${JSON.stringify(receipt)}`) }, evidence: [seedEvidence] },
      // The checkpoint cites the company artifact, which the parent's checkpoint read opens with the company key.
      workerEntry: { environmentId, encryptionKey: goalKey, keys: { 'company-key': companyKey } } });
    const goalResource = { scope: gogo, kind: 'goal' as const, resourceId: goalId };
    const goalBrain = { scope: gogo, kind: 'brain' as const, resourceId: fixture.input.brain };
    await addGrant('goal.control.worker', 'control', 'execution', goalResource);
    await addGrant('reasoning.notice', 'record', 'reason', goalResource);
    await addGrant('evidence.read', 'read', purposes.read, goalBrain);
    await addGrant('evidence.export', 'export', purposes.export, goalBrain);
    readerGrant(options.reader);
    await fixture.begin();
    // The cited company artifact is bound to this Goal the way goal intake binds it (commands.ts #finishIntake): the
    // service's tenant transaction under the read grant's purpose, then bindExistingGoalArtifact, whose v2_provision
    // write passes goal_evidence_provision only with the Goal scope owned and a live company grant (can_artifact).
    // The Goal proof is direct, the seed Brain-derived (frozen).
    await services.run(serviceContext, { purpose: serviceCompanyGrant.capability.purpose, action: 'read' },
      sql => bindExistingGoalArtifact(admin, sql, path, seedEvidence, seedOrigin));
    await services.run(serviceContext, access, sql => recordOrigin(sql, path, fixture.input, 'direct'));
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL session_replication_role = replica');
      await freezePartition(sql, path, { brain: brainId, brainScope: organization, purpose: 'reason',
        search: { text: query, mode: options.mode, limit: 1 }, refs: [seedEvidence] });
    }));
    await openWindow(admin, gogo, window, 'g3');
    setup.window = window;
    const observations = join(directory, label + '.jsonl');
    await writeFile(observations, '', { mode: 0o600 });
    const workerOptions = { goalId, reader: options.reader, keyId: fixture.artifact.keyId, window, observations,
      deadlineMs: options.deadlineMs, hold: options.hold === true };
    const a = await startWorker('f05-a-' + label, workerOptions);
    setup.workers.push(a);
    const anchor = fixture.anchor();
    const turn = { trigger: anchor.cursor, generation: 1, incidentId: randomUUID() };
    ingressEvents = [];
    chain.resetFrame();
    const workflowId = opaqueWorkflowId(goal);
    const input: F05TurnInput = { taskQueue: queues.reasoning, anchor: { ref: anchor.ref, cursor: anchor.cursor }, turn };
    // Started by the case (`start`), once its barriers are in place; the handle follows the Workflow ID.
    const handle = client.workflow.getHandle(workflowId);
    let runId = '';
    let startedAt = 0;
    const start = async () => {
      assert.equal(runId, '', `${label}: started once`);
      startedAt = Date.now();
      const started = await client.workflow.start('f05ReasoningTurn', { taskQueue: f05ControlQueue, workflowId, args: [input] });
      runId = started.firstExecutionRunId;
      return runId;
    };
    const workers: Worker[] = [a];
    const ingressLog = ingressEvents;
    const sealedBody = searchBodyBytes({ datasetIds: [seed.datasetId], searchType: options.mode, queryText: query, topK: 1 });

    const events = () => readObservations(observations);
    // `beforeEnd`: the event can only occur while the Activity runs. Once the worker reports the Activity settled
    // without it, the barrier was missed: fail now with the worker timeline instead of waiting out the bound.
    const waitEvent = (what: string, match: (event: F05Observation) => boolean, ms = settleMs, beforeEnd = false) =>
      waitLabel(`${label}: ${what}`, ms, () => {
        const observed = events();
        const found = observed.find(match);
        if (found) return Promise.resolve(found);
        if (beforeEnd && observed.some(event => event.ev === 'activity-end')) {
          assert.fail(`${label}: ${what} not reached before the Activity settled; worker=${JSON.stringify(observed.map(event =>
            [event.ev, event.attempt ?? null, event.outcome ?? event.error ?? event.failure ?? event.result ?? event.receipt ?? null]))}`);
        }
        for (const running of workers) if (!running.alive() && !running.killedByCase) assert.fail(`${label}: ${running.identity} exited. ${running.stderr()}`);
        return Promise.resolve(undefined);
      });
    const describe = async () => {
      const description = await handle.describe();
      const pending = description.raw.pendingActivities?.[0];
      return { status: description.status.name, pending: pending ? {
        activityId: pending.activityId ?? '', attempt: pending.attempt ?? 0, state: pending.state ?? 0,
        lastHeartbeatMs: optionalTsToMs(pending.lastHeartbeatTime) ?? null,
        lastStartedMs: optionalTsToMs(pending.lastStartedTime) ?? null,
        lastWorkerIdentity: pending.lastWorkerIdentity ?? '',
        heartbeatTimeout: pending.lastFailure?.timeoutFailureInfo?.timeoutType === timeoutType.TIMEOUT_TYPE_HEARTBEAT,
        lastFailure: pending.lastFailure?.message ?? null,
      } : null };
    };
    /** Attempt 1 is pending on worker A and its server heartbeat advances while the case holds a barrier. */
    const heartbeatAdvances = async (identity: string) => {
      const first = await waitLabel(`${label}: server heartbeat on ${identity}`, 20_000, async () => {
        const { pending } = await describe();
        return pending && pending.lastHeartbeatMs !== null && pending.lastWorkerIdentity === identity ? pending : undefined;
      });
      const next = await waitLabel(`${label}: advancing server heartbeat`, 20_000, async () => {
        const { pending } = await describe();
        return pending && pending.lastHeartbeatMs !== null && pending.lastHeartbeatMs > first.lastHeartbeatMs! ? pending : undefined;
      });
      return { first, next };
    };
    const result = (): Promise<string> => handle.result() as Promise<string>;
    const settled = async (): Promise<{ value?: string; error?: unknown }> => {
      try {
        return { value: await withBound(`${label}: Workflow result`, settleMs, result()) };
      } catch (error) {
        return { error };
      }
    };
    const history = async () => {
      const all = (await handle.fetchHistory()).events ?? [];
      const scheduled = all.filter(event => event.activityTaskScheduledEventAttributes);
      const started = all.flatMap(event => event.activityTaskStartedEventAttributes ? [{
        identity: event.activityTaskStartedEventAttributes.identity ?? '', attempt: event.activityTaskStartedEventAttributes.attempt ?? 0,
        scheduledEventId: String(event.activityTaskStartedEventAttributes.scheduledEventId ?? '') }] : []);
      const kinds = all.map(event => proto.temporal.api.enums.v1.EventType[event.eventType ?? 0] ?? String(event.eventType));
      return { scheduled: scheduled.map(event => ({ eventId: String(event.eventId ?? ''),
        activityId: event.activityTaskScheduledEventAttributes?.activityId ?? '' })), started, kinds,
      failure: all.find(event => event.activityTaskFailedEventAttributes)?.activityTaskFailedEventAttributes?.failure ?? null };
    };
    /** The durable BrainRecord rows of this Goal (any attempt). */
    const records = async () => (await withConnection(admin, sql => sql.query(`SELECT run_id, activity_id, attempt, outcome, body
      FROM v2.brain_turn_records WHERE (scope_id,goal_id,workflow_id,participant_id)=($1,$2,$3,$4) ORDER BY attempt`,
    [scopeKey(gogo), goalId, workflowId, participantId]))).rows as { run_id: string; activity_id: string; attempt: number;
      outcome: string; body: { kind: string; receipts?: { outcome: string }[]; evidence?: unknown[]; reason?: string } }[];
    /** The read tickets issued on this Workflow (any run, Activity or attempt). */
    const tickets = async () => (await withConnection(admin, sql => sql.query(`SELECT run_id, activity_id, goal_id, participant_id,
      attempt, search_mode FROM v2.brain_read_tickets WHERE workflow_id=$1 ORDER BY attempt`, [workflowId]))).rows as
      { run_id: string; activity_id: string; goal_id: string; participant_id: string; attempt: number; search_mode: string }[];
    /** This Goal's reasoning segments (status per sequence). */
    const segments = async () => (await withConnection(admin, sql => sql.query(`SELECT sequence, status FROM v2.reasoning_segments
      WHERE (scope_id,goal_id)=($1,$2) ORDER BY sequence`, [scopeKey(gogo), goalId]))).rows as { sequence: string; status: string }[];
    /** The persisted reasoning checkpoint of the latest `reasoned` control, read back through the reasoning store. */
    const checkpoint = async () => {
      const row = (await withConnection(admin, sql => sql.query(`SELECT workflow_control->'checkpoint' AS ref FROM v2.outbox
        WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind'='reasoned' ORDER BY sequence DESC LIMIT 1`,
      [scopeKey(gogo), goalId]))).rows[0] as { ref: Parameters<typeof fixture.store.readCheckpoint>[1] } | undefined;
      if (!row) return undefined;
      const body = await fixture.store.readCheckpoint(path, row.ref, AbortSignal.timeout(10_000));
      return body as unknown as { outcome: { kind: string; code?: string; unknowns?: unknown[] } };
    };
    /** PolicyGate decisions recorded for the reader since `since`. */
    const decisionsSince = async (since: number) => (await withConnection(admin, sql => sql.query(`SELECT outcome, code, operation,
      recorded_at FROM v2.policy_decisions WHERE principal_id=$1 AND recorded_at >= $2 ORDER BY recorded_at`,
    [options.reader.subject.principalId, new Date(since)]))).rows as { outcome: string; code: string | null; recorded_at: Date }[];
    /** Case teardown: workers stopped, the window closed, a segment a failed turn left `running` reconciled. */
    let closed = false;
    const close = async () => {
      if (closed) return;
      closed = true;
      try {
        await Promise.all(workers.map(running => running.kill()));
        const description = await handle.describe().catch(() => undefined);
        if (description?.status.name === 'RUNNING') await handle.terminate('f05 case closed').catch(() => undefined);
        await closeWindow(admin, gogo, window);
        await fixture.retireClaim();
      } finally {
        open = undefined;
      }
    };
    return { label, goalId, path, workflowId, start, get runId() { return runId; }, get startedAt() { return startedAt; }, handle, sealedBody, fixture, workers, ingress: ingressLog,
      events, waitEvent, describe, heartbeatAdvances, settled, history, records, tickets, segments, checkpoint, decisionsSince, close,
      a, release: (worker: Worker = a) => worker.release(goalId),
      async kill(worker: Worker) { worker.killedByCase = true; return worker.kill(); },
      async startB() {
        const b = await startWorker('f05-b-' + label, workerOptions);
        workers.push(b);
        return b;
      },
      deliveredDigest: () => {
        const response = ingressLog.find(event => event.kind === 'response');
        return response?.bytes ? sha256(response.bytes) : undefined;
      } };
  }

  return { execution, client, queues, address, grantsFor: readerGrant, ingressEvents: () => ingressEvents, serviceContext };
}

export type F05Temporal = Awaited<ReturnType<typeof startF05Temporal>>;
export type F05Execution = Awaited<ReturnType<F05Temporal['execution']>>;

async function waitLabel<T>(label: string, ms: number, check: () => Promise<T | undefined>): Promise<T> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await check();
    if (value !== undefined) return value;
    if (Date.now() >= deadline) throw new Error(`f05 temporal: ${label} not reached in ${ms} ms`);
    await pause(200);
  }
}

async function withBound<T>(label: string, ms: number, work: Promise<T>): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([work, new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`f05 temporal: ${label} not settled in ${ms} ms`)), ms);
    })]);
  } finally {
    clearTimeout(timer);
  }
}
