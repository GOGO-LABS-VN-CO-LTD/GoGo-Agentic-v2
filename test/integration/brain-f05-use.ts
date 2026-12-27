// #576 B1 F-05 decision 4 (night/brainb1-oracle-design.md): real U. The production Brain composition runs inside a
// Temporal Activity context (MockActivityEnvironment: the real Context.current(), no server; commit 4b moves it onto a
// worker and workflow). createProductionBrain -> createBrainTurns resolves the invocation identity from
// Context.current() itself and builds its gateway through createActivityBrainCalls, over:
// - executions: createBrainExecutions on a PrincipalBroker with a worker credential issuer (channel `worker`, the D2
//   reader's identity binding, a `running` reasoning segment, the reasoning worker's service context);
// - policy: createBrainAuthority over PolicyGate with the default G8 registrations; its credential mint issues the
//   ticket the production broker consumes;
// - snapshots: PostgresBrainSnapshots over a frozen partition that resolves the registered evidence ref;
// - collector: ContextCollector + ArtifactEvidenceReader on the cited artifact (brain-f05-chain.ts);
// - credentials: createBrainCredentialProvider over the chain's broker (native login through the gate);
// - routes: createCogneeBrainRoutes with a ProbePin matching the activated route, over createBrainIngressClient ->
//   listenBrainIngress (UDS + mTLS) -> the chain's ingress -> receiver -> front -> gate -> Cognee;
// - record: PostgresBrainAudit (the durable receipt before use).
// Oracle observation only, nothing altered: `observeUse` spread onto each activated route, a clone of the response the
// ingress client hands the adapter, the reader's read call, and (one cell) a hold before the gateway's final
// reauthorization, placed in front of the policy call and holding no connection.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import type { TestContext } from 'node:test';
import { MockActivityEnvironment } from '@temporalio/testing';
import { createCogneeBrainRoutes } from '../../src/brain/adapters/cognee.ts';
import type { BrainRoutes, BrainTurn, BrainTurnOutcome } from '../../src/brain/activity.ts';
import { createBrainAuthority } from '../../src/brain/authority.ts';
import { createBrainExecutions, createWorkerCredentialIssuer, reasoningSegmentOrder } from '../../src/brain/executions.ts';
import type { UseObserver } from '../../src/brain/gateway.ts';
import type { CogneeIngressTransport } from '../../src/brain/ingress.ts';
import { createBrainIngressClient } from '../../src/brain/ingress-ipc-client.ts';
import { listenBrainIngress } from '../../src/brain/ingress-ipc-server.ts';
import { createBrainCredentialProvider } from '../../src/brain/issuance.ts';
import { searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import { ContextCollector } from '../../src/context/collection.ts';
import type { DenialReceipt, EvidenceReader } from '../../src/context/collection.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { sameScope } from '../../src/contracts/scope.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { PostgresBrainAudit } from '../../src/persistence/brain-audit.ts';
import { freezePartition, PostgresBrainSnapshots } from '../../src/persistence/brain-snapshots.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import { createProductionBrain } from '../../src/reasoning/root.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { gogo, organization } from '../contracts/fixtures.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import type { F05Chain } from './brain-f05-chain.ts';
import { brainId, d2Peer, environmentId } from './brain-d2-fixture.ts';
import type { F05Stack } from './brain-f05-stack.ts';
import { fixtureBroker, fixtureDeployment, provision, resolveFixtureIdentity, seedFixtureIdentity } from './pg-fixture.ts';
import { tenantContexts } from './tenant-seed-fixture.ts';

const role = 'investigator';
const participantId = 'builder:' + role;
const purpose = 'reason';
/** One Goal per search mode: a frozen partition is keyed by Goal + Brain and carries the query and its mode. */
type Mode = 'CHUNKS' | 'CHUNKS_LEXICAL';

/** What one invocation produced, from the Activity outward. */
export type RealUse = Readonly<{
  outcome: BrainTurnOutcome;
  uses: readonly Parameters<UseObserver>[0][];
  /** What the ingress client returned to the adapter, with the gateway deadline the adapter sealed the search under. */
  responses: readonly { status: number; bytes: Buffer; deadline: number }[];
  sealedBody: Buffer;
  temporal: Readonly<{ workflowId: string; runId: string; activityId: string; attempt: number }>;
  path: GoalPath;
  jwt: string;
  reads: number;
}>;

export type F05Use = Awaited<ReturnType<typeof startF05Use>>;

export async function startF05Use(t: TestContext, stack: F05Stack, chain: F05Chain, config: Readonly<{
  admin: Parameters<typeof provision>[0]; imageDigest: string; query: string;
}>) {
  const { db, reader, seed, seedEvidence, seedOrigin } = chain;
  const { admin, query } = config;

  // The reasoning worker's own service context (channel `worker`, role service): order, snapshots, audit, receipts.
  const admission = tenantContexts().admission;
  await provision(admin, sql => seedFixtureIdentity(sql, admission));
  const service: TenantContext = await resolveFixtureIdentity(admin, admission, db.journal);
  const services = fixtureBroker(db.app, db.journal, true);

  // Goals, each with a reasoning segment (seeded without workflow history, as S6a-1) and one frozen partition. The
  // database admits one live reasoning segment at a time (0007 one_live_reasoning_segment), as production runs one
  // reasoning turn at a time: segments are seeded `complete` and each invocation marks only its own Goal `running`.
  const goals = new Map<Mode, GoalPath>();
  for (const mode of ['CHUNKS', 'CHUNKS_LEXICAL'] as const) {
    const path: GoalPath = { scope: gogo, goalId: 'f05-real-u-' + mode.toLowerCase().replace('_', '-') };
    goals.set(mode, path);
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL session_replication_role = replica');
      await sql.query(`INSERT INTO v2.reasoning_segments (scope_id,goal_id,sequence,status) VALUES ($1,$2,1,'complete')`,
        [scopeKey(path.scope), path.goalId]);
      await freezePartition(sql, path, { brain: brainId, brainScope: organization, purpose,
        search: { text: query, mode, limit: 1 }, refs: [seedEvidence] });
    }));
  }
  const goalIds = new Set([...goals.values()].map(path => path.goalId));
  /** Marks `path`'s segment the one running segment (the others of this fixture first complete, in one transaction). */
  // Same fixture rule as the seed: the segment rows have no workflow history, so the status switch also runs with
  // foreign keys off for these fixture rows only.
  const runSegment = (path: GoalPath) => withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    await sql.query(`UPDATE v2.reasoning_segments SET status='complete' WHERE scope_id=$1 AND goal_id = ANY($2) AND status='running'`,
      [scopeKey(gogo), [...goalIds]]);
    const { rowCount } = await sql.query(`UPDATE v2.reasoning_segments SET status='running'
      WHERE (scope_id,goal_id,sequence)=($1,$2,1)`, [scopeKey(path.scope), path.goalId]);
    assert.equal(rowCount, 1, 'the Goal\'s segment is running');
  }));

  // Executions: the participant's assigned agent is the D2 reader; its `worker` binding resolves through PrincipalBroker.
  const credentials = createWorkerCredentialIssuer();
  const principals = new PrincipalBroker(db.app, db.journal, fixtureDeployment, credentials.verify);
  const executions = createBrainExecutions({ principals, credentials,
    assignments: (path, lookup) => Promise.resolve(sameScope(path.scope, gogo) && goalIds.has(path.goalId)
      && lookup.kind === 'builder' && lookup.role === role ? reader.subject : undefined),
    workerContext: scope => sameScope(scope, service.principal.scope) ? service : undefined,
    order: reasoningSegmentOrder(services, service) });

  // Policy: PolicyGate `evidence.read` with the reader's Company Brain grant; G8 registrations; first-issuance inventory.
  const gate = new PolicyGate(principals);
  const grant = (context: TenantContext, request: Readonly<{ resource: { scope: unknown; kind: string; resourceId: string } }>) =>
    Promise.resolve(context.principal.subject.principalId === reader.subject.principalId && request.resource.kind === 'brain'
      && request.resource.resourceId === brainId && sameScope(request.resource.scope as typeof organization, organization)
      ? reader.ref : undefined);
  const authority = createBrainAuthority({ gate, grant, inventoryDigest: chain.inventory });
  // Observation hooks of the invocation in flight (set by `turn`, read by the wrappers below).
  type Hold = { arrived: (at: number) => void; released: Promise<void>; afterRead: boolean; fired: boolean };
  let active: { reads: number; hold?: Hold } | undefined;
  const policy: typeof authority = async (...args) => {
    const hold = active?.hold;
    // The first Brain policy call after the citation read is the gateway's final reauthorization (the collector's own
    // gate checks do not go through this port). Held here, before PolicyGate opens a transaction.
    if (hold?.afterRead && !hold.fired) {
      hold.fired = true;
      hold.arrived(Date.now());
      await hold.released;
    }
    return authority(...args);
  };

  // Collector: the cited artifact through the production reader; the read call is observed, its bytes untouched.
  const artifacts: EvidenceReader = {
    observe: request => chain.artifactReader.observe(request),
    async read(request) {
      const bytes = await chain.artifactReader.read(request);
      if (active) {
        active.reads++;
        if (active.hold) active.hold.afterRead = true;
      }
      return bytes;
    },
  };
  const denials: DenialReceipt[] = [];
  const collector = new ContextCollector(fixtureBroker(db.app, db.journal, true), { read: purpose, export: purpose },
    (_context, path, item) => Promise.resolve(sameScope(path.scope, gogo) && goalIds.has(path.goalId)
      && canonicalDigest(item) === canonicalDigest(seedEvidence) ? {
        binding: { path: { scope: path.scope, goalId: path.goalId }, evidence: seedEvidence, origin: seedOrigin,
          adapterId: 'postgres-artifact', read: { grant: reader.ref, kind: 'brain' as const, resourceId: brainId }, export: null },
        reader: artifacts,
      } : undefined),
    receipt => denials.push(receipt), { gate, grant });

  // Ingress IPC hop: the worker's real client over UDS + mTLS to listenBrainIngress, whose search is the chain ingress.
  const directory = await mkdtemp('/tmp/v2-f05-use-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const pki = brokerFixtureCertificates(directory);
  const socket = directory + '/ingress.sock';
  const listener = await listenBrainIngress({
    pin: { ...pki.trust, ...pki.wrongBroker, path: socket, environment: environmentId, workers: [{
      caFingerprint: pki.trust.caFingerprint, uri: 'urn:gogo:worker', environment: environmentId,
      workerLogin: d2Peer.workerLogin, workloadId: d2Peer.workloadId }] },
    openApiPins: [{ ca: stack.gateCa, caFingerprint: stack.gateCaFingerprint, origin: stack.frontOrigin,
      serverIdentity: stack.gateIdentity }],
    search: chain.forward,
  });
  t.after(() => listener.close());
  const client = createBrainIngressClient({ ...pki.trust, ...pki.worker, path: socket, ingressUri: 'urn:gogo:ingress' });
  let responses: { status: number; bytes: Buffer; deadline: number }[] = [];
  const transport: CogneeIngressTransport = {
    openApi: (endpoint, signal) => client.openApi(endpoint, signal),
    async search(request, handle, bearer, signal) {
      const response = await client.search(request, handle, bearer, signal);
      // A clone: the adapter reads the original stream; the oracle reads the same bytes.
      responses.push({ status: response.status, bytes: Buffer.from(await response.clone().arrayBuffer()),
        deadline: request.deadline });
      return response;
    },
  };
  let jwt = '';
  const brainCredentials = createBrainCredentialProvider(async (raw, invocationDigest, signal) => {
    const material = await chain.brokerMaterial(raw, invocationDigest, signal);
    jwt = material.jwt;
    return material;
  });
  const audit = new PostgresBrainAudit(services, service);
  const snapshots = new PostgresBrainSnapshots(services, service);

  /** The ProbePin of the activated route; `deadlineMs` bounds the gateway deadline (and so D when below the JWT). */
  const pinFor = (deadlineMs: number) => ({
    providerInstance: chain.pinned.providerInstance, endpointId: chain.pinned.endpointId, endpoint: stack.frontOrigin,
    datasetId: seed.datasetId, generation: chain.pinned.generation, openApiDigest: chain.pinned.servedOpenApiSha256,
    imageDigest: config.imageDigest, audience: stack.audience, anonymous: 401 as const, foreign: 403 as const,
    authorized: true as const, marker: 'f05-real-u', attestedSubject: seed.nativeId,
    expiresAt: Date.parse(chain.pinned.attestationExpiresAt),
    limits: { deadlineMs, queryBytes: 1_024, responseBytes: 1_048_576 },
  });

  /**
   * One reasoning invocation's Brain turn in an Activity context. `hold` parks the invocation right before the
   * gateway's final reauthorization (after the response and the citation read) until `release` is called.
   */
  function turn(label: string, options: Readonly<{ mode: Mode; deadlineMs: number; hold?: boolean }>) {
    assert.equal(active, undefined, 'one real-U invocation at a time');
    const path = goals.get(options.mode);
    assert.ok(path, 'goal for mode');
    const temporal = { workflowId: opaqueWorkflowId(workflowKey(environmentId, path)), runId: randomUUID(),
      activityId: 'f05-u-' + label, attempt: 1 };
    const uses: Parameters<UseObserver>[0][] = [];
    const cognee = createCogneeBrainRoutes({ pins: [pinFor(options.deadlineMs)], imageDigest: config.imageDigest,
      audience: stack.audience, ingress: transport });
    const routes: BrainRoutes = async (...args) => (await cognee(...args)).map(route => ({
      ...route, observeUse: event => { uses.push({ ...event }); } }));
    const turns = createProductionBrain({ executions, policy, snapshots, credentials: brainCredentials, routes },
      collector, audit, { deadlineMs: options.deadlineMs });
    let release = () => {};
    let arrived: Promise<number> | undefined;
    const state: { reads: number; hold?: Hold } = { reads: 0 };
    if (options.hold) {
      let signalArrival!: (at: number) => void;
      arrived = new Promise<number>(resolve => { signalArrival = resolve; });
      const released = new Promise<void>(resolve => { release = resolve; });
      state.hold = { arrived: signalArrival, released, afterRead: false, fired: false };
    }
    active = state;
    responses = [];
    jwt = '';
    chain.resetFrame();
    const input: BrainTurn = { path, role, critiqueRequestDigest: null, deliveryAttemptId: 'f05-delivery-' + label,
      evidence: [seedEvidence] };
    const environment = new MockActivityEnvironment({ workflowExecution: { workflowId: temporal.workflowId, runId: temporal.runId },
      activityId: temporal.activityId, attempt: temporal.attempt });
    const run = runSegment(path).then(() => environment.run<[BrainTurn], BrainTurnOutcome, (value: BrainTurn) => Promise<BrainTurnOutcome>>(
      value => turns(value, t.signal), input));
    const result = run.then((outcome): RealUse => ({
      outcome, uses, responses: [...responses], temporal, path, jwt, reads: state.reads,
      sealedBody: searchBodyBytes({ datasetIds: [seed.datasetId], searchType: options.mode, queryText: query, topK: 1 }),
    })).finally(() => { active = undefined; release(); });
    return { result, arrived, release: () => release(), held: () => state.hold?.fired === true };
  }

  /** The durable BrainRecord row of one invocation (superuser read for the oracle). */
  async function record(use: RealUse) {
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT delivery_attempt_id, outcome, body
      FROM v2.brain_turn_records WHERE (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id)=($1,$2,$3,$4,$5,$6,$7)`,
    [scopeKey(use.path.scope), use.path.goalId, use.temporal.workflowId, use.temporal.runId, use.temporal.activityId,
      use.temporal.attempt, participantId]));
    return rows as { delivery_attempt_id: string; outcome: string; body: BrainTurnOutcome }[];
  }

  /** The tickets issued for one invocation: the identity the ticket binds is the Activity's own. */
  async function tickets(use: RealUse) {
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT goal_id, participant_id, attempt, search_mode
      FROM v2.brain_read_tickets WHERE (workflow_id,run_id,activity_id)=($1,$2,$3)`,
    [use.temporal.workflowId, use.temporal.runId, use.temporal.activityId]));
    return rows as { goal_id: string; participant_id: string; attempt: number; search_mode: string }[];
  }

  /** PolicyGate decisions recorded for the reader since `since` (allow/deny receipts, any correlation). */
  async function decisionsSince(since: Date) {
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT outcome, code, operation, recorded_at
      FROM v2.policy_decisions WHERE principal_id=$1 AND recorded_at >= $2 ORDER BY recorded_at`,
    [reader.subject.principalId, since]));
    return rows as { outcome: string; code: string | null; operation: string; recorded_at: Date }[];
  }

  return { turn, record, tickets, decisionsSince, denials, participantId, goals };
}
