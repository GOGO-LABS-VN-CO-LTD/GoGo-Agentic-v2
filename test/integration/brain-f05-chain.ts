// #576 B1 F-05 seeded chain on the compose stack: the D1 tenants (tenant-seed-fixture.ts), the D2 route, readers,
// signed inventory and issuance (brain-d2-fixture.ts) on the compose PostgreSQL, with the real Cognee origin, dataset,
// native user and a registration exported from the real cognify. The production halves run unmodified: the credential
// broker logs in through the gate with its own leaf (createBrainNativeAuthEndpoint), the ingress dispatches through
// createPreparedBrainForward to a real listenBrainReceiver, which reserves R and dials the gate with the receiver-a
// leaf and the stack's admission key. Only the ingress <-> receiver hop uses a host-local fixture PKI; the gate never
// sees it.
import assert from 'node:assert/strict';
import { createPrivateKey, randomBytes, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { createRequire, syncBuiltinESMExports } from 'node:module';
import type { AddressInfo } from 'node:net';
import type { TestContext } from 'node:test';
import { createBrainNativeAuthEndpoint } from '../../src/brain/broker-native-auth.ts';
import type { BrainNativeAuthPin } from '../../src/brain/broker-native-auth.ts';
import { ArtifactEvidenceReader } from '../../src/context/artifacts.ts';
import type { ScopedEvidence } from '../../src/context/collection.ts';
import { createBrainIngress } from '../../src/brain/ingress.ts';
import type { DispatchClock } from '../../src/brain/ingress.ts';
import { createPreparedBrainForward } from '../../src/brain/prepared-brain-forward.ts';
import type { PreparedBrainForward } from '../../src/brain/ingress.ts';
import { admissionHeader, listenBrainReceiver } from '../../src/brain/receiver.ts';
import type { ControlObservation } from '../../src/brain/receiver-control.ts';
import { createReceiverAuthority } from '../../src/brain/receiver-authority.ts';
import type { ReceiverAuthority } from '../../src/brain/receiver-authority.ts';
import { cogneeSearchResponse, openSealedSearch } from '../../src/brain/adapters/cognee.ts';
import { searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import type { ReceiverFrame } from '../../src/brain/receiver-wire.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { PrincipalBroker, RegistryRecovery } from '../../src/persistence/policy.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import { artifactDigest, brainId, callerScopeId, commissionD2, companyScopeId, d2Broker, d2Dispatch, d2Issuance, d2Readers, d2Registry, command,
  environmentId, provisionD2Logins, reasonGrant, registration, route, signD2Inventory } from './brain-d2-fixture.ts';
import type { D2FixtureDb, D2Search } from './brain-d2-fixture.ts';
import { f05Operations } from './brain-f05-stack.ts';
import type { F05Reader, F05Registration, F05Stack, NativeSeed } from './brain-f05-stack.ts';
import { fixtureBroker, fixtureDeployment, provision, resolveFixtureIdentity, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';
import { encryption, seedTenants, tenantContexts } from './tenant-seed-fixture.ts';
import { gogo, organization } from '../contracts/fixtures.ts';

const generation = 1;
const providerInstance = 'cognee-f05';
const endpointId = 'cognee-f05-gate';
const nativeAudience = 'fastapi-users:auth';
// The protected artifact the registered chunk cites (decision 4): the seed document's exact UTF-8 bytes in the company
// Brain, linked to the D1 document the reader holds ACLs for. The span offsets of the exported chunk are byte offsets
// into it, so the gateway's collector re-verifies the passage against GoGo's copy, never against provider text.
export const f05SeedEvidenceId = 'f05-seed';
const f05SeedOrigin = { kind: 'source', locator: f05SeedEvidenceId, sourceRevision: 'rev-1' } as const;

function fixtureLogin(stack: F05Stack, user: string, max: number) {
  return postgresPool(`postgres://v2_${user}_fixture:v2-${user}-fixture@127.0.0.1:${stack.pgPort}/test`, max,
    { connectionTimeoutMillis: 5_000 });
}

export type F05Chain = Awaited<ReturnType<typeof startF05Chain>>;

/**
 * Oracle observation of the admission tokens receivers send to the gate: wraps node:https `request` (and re-syncs the
 * builtin ESM bindings the receiver imported) to copy the `x-gogo-brain-admission` header and the client leaf, then
 * calls the original with the same arguments. Nothing is altered; `restore` puts the original property back.
 * With `withhold`, the request carrying a token is refused before any byte leaves (the receiver sees a failed
 * forward): the reservation stays minted and unspent, so the oracle can present that exact admission itself (F-05:
 * negatives that differ from an admissible request in one thing only).
 */
export function tapAdmissionTokens({ withhold = false }: { withhold?: boolean } = {}) {
  const https = createRequire(import.meta.url)('node:https') as typeof import('node:https');
  const descriptor = Object.getOwnPropertyDescriptor(https, 'request');
  assert.ok(descriptor && typeof descriptor.value === 'function', 'node:https request');
  const original = descriptor.value as typeof https.request;
  const tokens: { token: string; cert: Buffer; at: number }[] = [];
  const tap = (...args: unknown[]) => {
    for (const arg of args) {
      if (!arg || typeof arg !== 'object' || arg instanceof URL) continue;
      const options = arg as { headers?: Record<string, unknown>; cert?: unknown };
      const token = options.headers?.[admissionHeader];
      if (typeof token === 'string' && Buffer.isBuffer(options.cert)) {
        tokens.push({ token, cert: options.cert, at: Date.now() });
        if (withhold) throw new Error('f05 oracle: admission withheld before any byte was sent');
      }
    }
    return Reflect.apply(original, https, args) as ReturnType<typeof https.request>;
  };
  Object.defineProperty(https, 'request', { ...descriptor, value: tap });
  syncBuiltinESMExports();
  return {
    tokens,
    restore() {
      Object.defineProperty(https, 'request', descriptor);
      syncBuiltinESMExports();
    },
  };
}

/**
 * Builds the whole issuance-to-gate chain once per suite. `registered` is the one exported chunk the route registers
 * (expected_source_count = 1); `openApi` is the exact byte string the gate serves, pinned into the route digest.
 */
export async function startF05Chain(t: TestContext, stack: F05Stack, admin: ConnectionPool, config: Readonly<{
  seed: NativeSeed; registered: F05Registration; openApi: string; servedOpenApi: unknown; imageDigest: string;
  /** The UTF-8 text of the seed document the registered chunk came from (its sourceName). */
  sourceText: string;
  /** 4b: the additional native readers, commissioned in the same one inventory as the seed reader, up front. */
  readers?: readonly F05Reader[];
}>) {
  const { seed, registered } = config;
  const directory = await mkdtemp('/tmp/v2-f05-chain-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  await mkdir(directory + '/ledger', { mode: 0o700 });
  await mkdir(directory + '/witness', { mode: 0o700 });
  // The 4b reasoning-worker processes open the same denial journal read-side, so its location and key are kept.
  const journalFiles = { directory: directory + '/ledger', witness: directory + '/witness/head.json', key: randomBytes(32) };
  const journal = new FileDenialJournal(journalFiles.directory, journalFiles.witness, journalFiles.key);
  await journal.initialize();
  // postgresPool caps a process at 16 connections: admin 1 + these 12 + the reserved claim 1 = 14, like PG-A's D1 path
  // (which borrows admin for the receiver) with one-connection writers, since no cell here holds a writer lock. The
  // barrier holder (brain-f05-barrier.ts) is the 15th; a second, independent receiver for the replica cell the 16th.
  const pools: ConnectionPool[] = [];
  const open = (user: string, max = 2) => { const pool = fixtureLogin(stack, user, max); pools.push(pool); return pool; };
  t.after(() => Promise.all(pools.map(pool => pool.end())));

  // D1: the same tenants PG-A seeds, then the ordinary gate of a fresh, non-restored database (D1 path in PG-A).
  const contexts = tenantContexts();
  await seedTenants(admin, contexts);
  await withConnection(admin, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton AND NOT restore_required'));
  // The cited artifact: sealed with the company key, linked to D1 document `document` (source `source` rev-1).
  const sourceBytes = Buffer.from(config.sourceText, 'utf8');
  assert.equal(sha256(sourceBytes.subarray(registered.spanStart, registered.spanEnd)), registered.passageDigest,
    'the registered span is the chunk passage inside the seed document bytes');
  const seedRef = { evidenceId: f05SeedEvidenceId, revision: 1, digest: sha256(sourceBytes) };
  const seedEvidence: ScopedEvidence = { scope: organization, brain: brainId, ref: seedRef };
  await provision(admin, async sql => {
    await sql.query('INSERT INTO v2.artifacts VALUES ($1,$2,$3,1,$4,$5,$6)', [scopeKey(organization), brainId, f05SeedEvidenceId,
      seedRef.digest, await encryption.seal('company-key', sourceBytes, { scope: organization, brainId, reference: seedRef }),
      'company-key']);
    await sql.query(`INSERT INTO v2.artifact_documents VALUES ($1,$2,$3,1,$1,$2,'document','rev-1',$4,1)`,
      [scopeKey(organization), brainId, f05SeedEvidenceId, artifactDigest]);
  });
  const bound = async (context: TenantContext) => {
    await provision(admin, sql => seedFixtureIdentity(sql, context));
    return resolveFixtureIdentity(admin, context, journal);
  };
  const db: D2FixtureDb = {
    admin, app: open('app'), route: open('route_writer', 1), credential: open('credential_writer', 1), recovery: open('recovery', 1),
    brainBroker: open('brain_broker'), brainIngress: open('brain_ingress'), inventoryVerifier: open('brain_inventory_verifier'),
    journal, owner: await bound(contexts.gogo), companyOwner: await bound(contexts.company),
    openBrainClaim(scope) {
      const claim = fixtureLogin(stack, 'brain_ingress', 1);
      scope.after(() => claim.end());
      return claim;
    },
  };
  await provision(admin, sql => storeGrant(sql, reasonGrant(db.companyOwner, db.owner), db.companyOwner));

  // The provenance the trusted route pins: the observation the collector makes at citation time, read in a bound
  // session of the company Brain owner (v2.context_source_digest is policy-gated; an unbound read sees no document).
  const artifactReader = new ArtifactEvidenceReader(encryption.open.bind(encryption));
  const observation = await fixtureBroker(db.app, journal, true).run(db.companyOwner, { purpose: 'knowledge', action: 'read' },
    sql => artifactReader.observe({ context: db.companyOwner, sql, signal: t.signal,
      binding: { path: { scope: gogo, goalId: 'f05-provenance' }, evidence: seedEvidence, origin: f05SeedOrigin,
        adapterId: 'postgres-artifact', read: null, export: null } }), t.signal);
  const provenanceDigest = canonicalDigest({ ...observation, ref: seedRef, ownershipRoot: organization, brain: brainId });

  // D2: route over the real dataset and served OpenAPI, the exported chunk as the one registration, activation.
  const d2 = d2Registry(t, db, { endpoint: stack.frontOrigin, openApi: config.openApi });
  const pinned = route(generation, seed.datasetId, { providerInstance, endpointId, openApi: config.openApi,
    modes: ['CHUNKS', 'CHUNKS_LEXICAL'] });
  await d2.stage(db.owner, pinned, 0, command('f05-stage'));
  await d2.register({ ...registration(generation, seed.datasetId, 'factual_evidence', {
    passageDigest: registered.passageDigest, chunkId: registered.chunkId, providerDocumentId: registered.providerDocumentId,
    chunkIndex: registered.chunkIndex, spanStart: registered.spanStart, spanEnd: registered.spanEnd,
  }), evidenceId: f05SeedEvidenceId, evidenceDigest: seedRef.digest,
  scopedEvidence: { scope: organization, brain: brainId, ref: seedRef }, provenanceDigest },
  command('f05-register'));
  await d2.activate(generation, 0, command('f05-activate'));
  await provisionD2Logins(d2.inspect);
  // One D1 credential per native user (credential ref `credref:d2-fixture<suffix>`), all in the one inventory signed
  // and commissioned here, before any cell: the seed reader for the decision 3/4 cells, the 4b readers after them.
  const newReader = d2Readers(db, d2, generation);
  const reader = await newReader('', seed.nativeId);
  const extraReaders: (F05Reader & { reader: Awaited<ReturnType<typeof newReader>>; credentialRef: string })[] = [];
  for (const extra of config.readers ?? []) {
    // The 4b readers cite through the production Goal artifact collector, as the assigned investigator of the Goal.
    extraReaders.push({ ...extra, reader: await newReader('-' + extra.label, extra.nativeId, ['read', 'goal_read']),
      credentialRef: 'credref:d2-fixture-' + extra.label });
  }
  const signed = await signD2Inventory(t, db, d2, { datasetId: seed.datasetId,
    readers: [reader, ...extraReaders.map(extra => extra.reader)], generation });
  await commissionD2(d2, signed);
  const inventory = signed.inventory;

  // The production broker endpoint: login and self through the front with the broker leaf. The broker logs in with the
  // consumed ticket's credential ref; each ref is mounted from that native user's own 0400 file.
  // The same pin serves the 4b production broker listener (listenBrainCredentialBroker builds its own endpoint from it).
  const nativePin: BrainNativeAuthPin = {
    ca: stack.gateCa, caFingerprint: stack.gateCaFingerprint, origin: stack.frontOrigin, serverIdentity: stack.gateIdentity,
    providerInstance, endpointId, audience: nativeAudience, imageDigest: config.imageDigest, servedOpenApi: config.servedOpenApi,
    client: stack.broker, credentialMounts: new Map([['credref:d2-fixture', seed.credentialFile],
      ...extraReaders.map(extra => [extra.credentialRef, extra.credentialFile] as [string, string])]),
  };
  const nativeEndpoint = createBrainNativeAuthEndpoint(nativePin);
  assert.ok(nativeEndpoint, 'native auth endpoint');
  const { endpointPin, peerA, dispatchFor } = await d2Dispatch(t, d2, { route: pinned, origin: stack.frontOrigin });
  let lastJwt = '';
  const logins = { count: 0 };
  const broker = d2Broker(t, db, { inventory, endpointPin, native: seed.nativeId, audience: nativeAudience,
    self: async () => await nativeEndpoint.self(lastJwt, AbortSignal.timeout(30_000), Date.now() + 30_000) as
      { id: string; is_superuser: boolean; is_active: boolean } });
  const login = async (credentialRef: string) => {
    logins.count++;
    lastJwt = await nativeEndpoint.login(credentialRef, AbortSignal.timeout(30_000), Date.now() + 30_000);
    return lastJwt;
  };

  // Receiver (real authority on the receiver login) and the ingress -> receiver hop on a host-local fixture PKI.
  // Receivers can be closed (crash) and started again on the same ledger; the ingress always dials the current one.
  const pki = brokerFixtureCertificates(directory);
  const authority = createReceiverAuthority({ pool: open('brain_receiver', 1), denials: journal, inventoryDigest: inventory });
  const receivers = new Set<Awaited<ReturnType<typeof listenBrainReceiver>>>();
  // #576 case 8a: every receiver's dispatch-correlated control outcome (proved, closed, missing, mismatch, ...).
  const controlEvents: ControlObservation[] = [];
  t.after(() => Promise.all([...receivers].map(running => running.close().catch(() => undefined))));
  async function startReceiver(options: { authority?: ReceiverAuthority; backendClient?: { cert: Buffer; key: Buffer } } = {}) {
    const running = await listenBrainReceiver({ observe: event => { controlEvents.push(event); },
      authority: options.authority ?? authority, issuer: { issuer: stack.issuer,
      kid: stack.kid, privateKey: createPrivateKey(stack.admissionKey) }, pin: {
      ...pki.trust, ...pki.broker, host: '127.0.0.1', port: 0, ingressPeers: ['urn:gogo:worker'],
      backend: { ca: stack.gateCa, caFingerprint: stack.gateCaFingerprint, endpointId, origin: stack.frontOrigin,
        serverIdentity: stack.gateIdentity, audience: stack.audience, operations: f05Operations },
      backendClient: options.backendClient ?? stack.receivers[0],
    } });
    receivers.add(running);
    const port = (running.address() as AddressInfo).port;
    return { port, close: async () => { receivers.delete(running); await running.close(); } };
  }
  let receiver = await startReceiver();
  const dispatchClock: DispatchClock = { domain: 'CLOCK_MONOTONIC', nowMs: () => performance.now() };
  /** The worker-side prepared forward to one receiver port (the production sender, fixture PKI). */
  const preparedTo = (port: number) => createPreparedBrainForward({ ...pki.trust, ...pki.worker, receiverUri: 'urn:gogo:broker',
    host: '127.0.0.1', port, origins: [stack.frontOrigin], dispatchClock });
  const sends = { count: 0 };
  // Oracle observation of the one frame the ingress hands off (a copy; the ingress wipes its own buffers), and an
  // optional tee that delivers the same frame to a second receiver at the same moment (replica race).
  let captured: ReceiverFrame | undefined;
  let tee: ((frame: ReceiverFrame) => void) | undefined;
  // Read through a function: the handoff closure sets it, so control-flow narrowing must not pin it to `undefined`.
  const observedFrame = (): ReceiverFrame | undefined => captured;
  const copyFrame = (frame: ReceiverFrame): ReceiverFrame => ({ ...frame, handle: Buffer.from(frame.handle), body: Buffer.from(frame.body) });
  const forward = createBrainIngress({ dispatchClock, dispatch: dispatchFor(db.brainIngress), claimPool: broker.brainClaim,
    denials: journal, inventoryDigest: inventory, endpoints: [endpointPin],
    prepare: async (origin, path, signal, sender) => {
      sends.count++;
      const inner: PreparedBrainForward = await preparedTo(receiver.port)(origin, path, signal, sender);
      return { close: () => inner.close(), handoff(request, handoffSignal, expiresAt, clock) {
        captured = copyFrame(request);
        tee?.(copyFrame(request));
        return inner.handoff(request, handoffSignal, expiresAt, clock);
      } };
    } });

  type Outcome = { kind: 'response'; status: number; bytes: Buffer } | { kind: 'error'; error: string };
  const failureKind = (error: unknown) =>
    error instanceof Error ? (('kind' in error ? String(error.kind) : '') || error.message) : 'error';

  /**
   * The oracle as a second sender: delivers one recorded frame, byte for byte, to a receiver port over the same pinned
   * worker mTLS (a duplicate delivery or a replay; never counted as an ingress send).
   */
  async function sendFrame(port: number, frame: ReceiverFrame): Promise<Outcome> {
    try {
      const signal = AbortSignal.timeout(Math.max(1_000, frame.deadline - Date.now() + 5_000));
      const senderId = randomUUID();
      const prepared = await preparedTo(port)(stack.frontOrigin, '/api/v1/search', signal,
        { senderId, cgroup: '/oracle/' + senderId });
      const beforeMs = dispatchClock.nowMs();
      const { response } = await prepared.handoff(copyFrame(frame), signal, frame.deadline, { domain: dispatchClock.domain,
        beforeMs, afterMs: beforeMs, remainingMicros: Math.max(0, frame.deadline - Date.now()) * 1_000 });
      const upstream = await response;
      return { kind: 'response', status: upstream.status, bytes: Buffer.from(await upstream.arrayBuffer()) };
    } catch (error) {
      return { kind: 'error', error: failureKind(error) };
    }
  }

  /** A second, independent receiver replica: its own receiver login pool (the 16th connection) and backend leaf. */
  async function startReplica(backendClient: { cert: Buffer; key: Buffer }) {
    const replicaAuthority = createReceiverAuthority({ pool: open('brain_receiver', 1), denials: journal, inventoryDigest: inventory });
    return startReceiver({ authority: replicaAuthority, backendClient });
  }
  /**
   * One fresh invocation end to end: ticket, broker material, ingress dispatch. The outcome is what the caller sees
   * (an HTTP status and bytes, or the failure kind); `frame` is the observed handoff (dispatch ID, handle, bytes).
   */
  async function dispatch(label: string, search: D2Search & { query: string }, expires?: Date) {
    const issuance = d2Issuance(t, db, d2, { route: pinned, reader, inventory, search: { ...search, origin: stack.frontOrigin },
      ...(expires ? { deadline: expires } : {}) });
    const raw = randomBytes(32);
    const phase = await issuance.acquire('f05-' + label, { raw, ...(expires ? { expires } : {}) });
    const material = await broker.brokerFor(db.brainBroker, login, seed.nativeId)(null, raw, phase.hash, t.signal);
    const request = issuance.requestForIngress(phase);
    captured = undefined;
    let outcome: Outcome;
    try {
      const response = await forward(peerA, request, material.handle, 'Bearer ' + material.jwt, t.signal);
      outcome = { kind: 'response', status: response.status, bytes: Buffer.from(await response.arrayBuffer()) };
    } catch (error) {
      outcome = { kind: 'error', error: failureKind(error) };
    }
    const mode = search.mode ?? 'CHUNKS';
    const sealedBody = searchBodyBytes({ datasetIds: [seed.datasetId], searchType: mode, queryText: search.query,
      topK: search.topK ?? 1 });
    return { outcome, frame: observedFrame(), sealedBody, mode, deadline: request.deadline, jwt: material.jwt };
  }

  /** The control's shape: a released HTTP response is required (a caller-side failure fails the cell). */
  async function dispatchOnce(label: string, search: D2Search & { query: string }, expires?: Date) {
    const result = await dispatch(label, search, expires);
    if (result.outcome.kind !== 'response') assert.fail(`${label}: caller failure ${result.outcome.error}`);
    const { status, bytes } = result.outcome;
    return { status, bytes, sealedBody: result.sealedBody, mode: result.mode, deadline: result.deadline, jwt: result.jwt,
      frame: result.frame };
  }

  /** The adapter's own sealed-result check plus hit mapping onto the one registered chunk (the U side at the adapter). */
  function openResult(result: Readonly<{ bytes: Buffer; sealedBody: Buffer; mode: 'CHUNKS' | 'CHUNKS_LEXICAL'; deadline: number }>) {
    const opened = openSealedSearch(result.bytes, { body: result.sealedBody, mode: result.mode, deadline: result.deadline,
      maxResponseBytes: 1_048_576 });
    if (typeof opened === 'string') return { kind: opened } as const;
    const parsed = cogneeSearchResponse(result.mode).max(1).parse(opened.value);
    const hits = parsed[0]?.search_result ?? [];
    const verified = hits.filter(hit => hit.id === registered.chunkId && sha256(Buffer.from(hit.text)) === registered.passageDigest);
    return { kind: 'ok', datasetId: parsed[0]?.dataset_id, hits: hits.length, verified: verified.length,
      resultDigest: sha256(opened.body) } as const;
  }

  /** R/A/E straight from the ledger tables (superuser read; RLS bypassed for the oracle only). */
  async function ledger() {
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT r.dispatch_id, r.deadline, r.token_expires_at,
      s.outcome AS spend, s.witnessed_upper, s.spent_at, e.outcome AS execution, e.executed_upper, e.result_digest,
      e.backend_operation, e.checked_at
      FROM v2.brain_receiver_reservations r
      LEFT JOIN v2.brain_admission_spends s USING (reservation_id)
      LEFT JOIN v2.brain_execution_receipts e USING (reservation_id) ORDER BY r.reserved_at`));
    return rows as {
      dispatch_id: string; deadline: Date; token_expires_at: Date; spend: string | null; witnessed_upper: Date | null;
      spent_at: Date | null; execution: string | null; executed_upper: Date | null; result_digest: string | null;
      backend_operation: string | null; checked_at: Date | null;
    }[];
  }

  /** Whole-ledger totals: every R, A (spend row, any outcome) and E receipt row, whatever dispatch it belongs to. */
  async function totals() {
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT
      (SELECT count(*)::int FROM v2.brain_receiver_reservations) AS reservations,
      (SELECT count(*)::int FROM v2.brain_admission_spends) AS spends,
      (SELECT count(*)::int FROM v2.brain_execution_receipts) AS receipts`));
    return rows[0] as { reservations: number; spends: number; receipts: number };
  }

  /**
   * A real revoke of this reader's D1 credential through Recovery.apply (journaled denial; advances the head every
   * R proved, so a spend after it fails the gate lock). Ends the reader: only the last cells of the suite use it.
   */
  const registry = new RegistryRecovery(new PrincipalBroker(db.app, journal, fixtureDeployment,
    () => Promise.reject(new Error('fixture context already verified'))), signed.recovery(), db.route, db.credential);
  async function revokeReaderCredential(label: string, target = reader) {
    const receipt = command(label, { reason: 'grant_revoked' });
    const denial = await registry.revokeCredential(db.owner, { scope: db.owner.principal.scope, environmentId, callerScopeId,
      brainScopeId: companyScopeId, brainId, idempotencyKey: receipt.commandId, eventId: receipt.eventId,
      correlationId: receipt.correlationId, reason: 'grant_revoked', generation, principalId: target.subject.principalId,
      actorId: target.subject.actorId, expectedEpoch: 0,
      grant: { grantId: target.ref.grantId, revision: target.ref.revision, revokeEpoch: target.ref.revokeEpoch } });
    assert.equal(denial.kind, 'revoke_brain_principal_credential');
    return Date.now();
  }

  /** The production broker as the credential provider's `present` (decision 4): ticket -> native JWT + forward handle. */
  const brokerMaterial = async (raw: Uint8Array, invocationDigest: string, signal: AbortSignal) => {
    const material = await broker.brokerFor(db.brainBroker, login, seed.nativeId)(null, raw, invocationDigest, signal);
    return { jwt: material.jwt, handle: material.handle };
  };

  return { db, journal, pinned, reader, inventory, authority, forward, dispatch, dispatchOnce, openResult, ledger, totals,
    logins, sends, registered, revokeReaderCredential, seed, seedEvidence, seedOrigin: f05SeedOrigin, artifactReader,
    brokerMaterial, journalFiles, extraReaders, nativePin,
    /** The native JWT of the most recent broker login (D = JWT exp cells). */
    lastJwt: () => lastJwt,
    /** Forgets the observed frame, so a cell that fails before handoff never reads the previous cell's frame. */
    resetFrame() { captured = undefined; },
    receiver: () => receiver,
    /** The frame of the dispatch in flight (set at handoff, before R), for barrier cells that need its dispatch ID. */
    lastFrame: observedFrame,
    /** Closes the current receiver (a crash from the ingress's view) and starts a fresh one on the same ledger. */
    async restartReceiver() {
      await receiver.close();
      receiver = await startReceiver();
      return receiver;
    },
    /** The receivers' control outcomes for one dispatch, in order. */
    controlOutcomes: (dispatchId: string) => controlEvents.filter(event => event.dispatchId === dispatchId).map(event => event.outcome),
    startReceiver, startReplica, sendFrame, preparedTo, copyFrame, setTee(next: ((frame: ReceiverFrame) => void) | undefined) { tee = next; } };
}
