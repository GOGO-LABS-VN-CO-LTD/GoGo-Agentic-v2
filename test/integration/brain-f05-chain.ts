// #576 B1 F-05 seeded chain on the compose stack: the D1 tenants (tenant-seed-fixture.ts), the D2 route, readers,
// signed inventory and issuance (brain-d2-fixture.ts) on the compose PostgreSQL, with the real Cognee origin, dataset,
// native user and a registration exported from the real cognify. The production halves run unmodified: the credential
// broker logs in through the gate with its own leaf (createBrainNativeAuthEndpoint), the ingress dispatches through
// createPreparedBrainForward to a real listenBrainReceiver, which reserves R and dials the gate with the receiver-a
// leaf and the stack's admission key. Only the ingress <-> receiver hop uses a host-local fixture PKI; the gate never
// sees it.
import assert from 'node:assert/strict';
import { createPrivateKey, randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import type { AddressInfo } from 'node:net';
import type { TestContext } from 'node:test';
import { createBrainNativeAuthEndpoint } from '../../src/brain/broker-native-auth.ts';
import { createBrainIngress } from '../../src/brain/ingress.ts';
import type { DispatchClock } from '../../src/brain/ingress.ts';
import { createPreparedBrainForward } from '../../src/brain/prepared-brain-forward.ts';
import { listenBrainReceiver } from '../../src/brain/receiver.ts';
import { createReceiverAuthority } from '../../src/brain/receiver-authority.ts';
import { cogneeSearchResponse, openSealedSearch } from '../../src/brain/adapters/cognee.ts';
import { searchBodyBytes } from '../../src/brain/receiver-wire.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { postgresPool, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import { commissionD2, d2Broker, d2Dispatch, d2Issuance, d2Readers, d2Registry, command, provisionD2Logins, reasonGrant,
  registration, route, signD2Inventory } from './brain-d2-fixture.ts';
import type { D2FixtureDb, D2Search } from './brain-d2-fixture.ts';
import type { F05Registration, F05Stack, NativeSeed } from './brain-f05-stack.ts';
import { provision, resolveFixtureIdentity, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';
import { seedTenants, tenantContexts } from './tenant-seed-fixture.ts';

const generation = 1;
const providerInstance = 'cognee-f05';
const endpointId = 'cognee-f05-gate';
const nativeAudience = 'fastapi-users:auth';

function fixtureLogin(stack: F05Stack, user: string, max: number) {
  return postgresPool(`postgres://v2_${user}_fixture:v2-${user}-fixture@127.0.0.1:${stack.pgPort}/test`, max,
    { connectionTimeoutMillis: 5_000 });
}

export type F05Chain = Awaited<ReturnType<typeof startF05Chain>>;

/**
 * Builds the whole issuance-to-gate chain once per suite. `registered` is the one exported chunk the route registers
 * (expected_source_count = 1); `openApi` is the exact byte string the gate serves, pinned into the route digest.
 */
export async function startF05Chain(t: TestContext, stack: F05Stack, admin: ConnectionPool, config: Readonly<{
  seed: NativeSeed; registered: F05Registration; openApi: string; servedOpenApi: unknown; imageDigest: string;
}>) {
  const { seed, registered } = config;
  const directory = await mkdtemp('/tmp/v2-f05-chain-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  await mkdir(directory + '/ledger', { mode: 0o700 });
  await mkdir(directory + '/witness', { mode: 0o700 });
  const journal = new FileDenialJournal(directory + '/ledger', directory + '/witness/head.json', randomBytes(32));
  await journal.initialize();
  // postgresPool caps a process at 16 connections: admin 1 + these 13 + the reserved claim 1 = 15, like PG-A's D1 path
  // (which borrows admin for the receiver) with one-connection writers, since no cell here holds a writer lock.
  const pools: ConnectionPool[] = [];
  const open = (user: string, max = 2) => { const pool = fixtureLogin(stack, user, max); pools.push(pool); return pool; };
  t.after(() => Promise.all(pools.map(pool => pool.end())));

  // D1: the same tenants PG-A seeds, then the ordinary gate of a fresh, non-restored database (D1 path in PG-A).
  const contexts = tenantContexts();
  await seedTenants(admin, contexts);
  await withConnection(admin, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton AND NOT restore_required'));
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

  // D2: route over the real dataset and served OpenAPI, the exported chunk as the one registration, activation.
  const d2 = d2Registry(t, db, { endpoint: stack.frontOrigin, openApi: config.openApi });
  const pinned = route(generation, seed.datasetId, { providerInstance, endpointId, openApi: config.openApi,
    modes: ['CHUNKS', 'CHUNKS_LEXICAL'] });
  await d2.stage(db.owner, pinned, 0, command('f05-stage'));
  await d2.register(registration(generation, seed.datasetId, 'factual_evidence', {
    passageDigest: registered.passageDigest, chunkId: registered.chunkId, providerDocumentId: registered.providerDocumentId,
    chunkIndex: registered.chunkIndex, spanStart: registered.spanStart, spanEnd: registered.spanEnd,
  }), command('f05-register'));
  await d2.activate(generation, 0, command('f05-activate'));
  await provisionD2Logins(d2.inspect);
  const reader = await d2Readers(db, d2, generation)('', seed.nativeId);
  const signed = await signD2Inventory(t, db, d2, { datasetId: seed.datasetId, readers: [reader], generation });
  await commissionD2(d2, signed);
  const inventory = signed.inventory;

  // The production broker endpoint: login and self through the front with the broker leaf.
  const nativeEndpoint = createBrainNativeAuthEndpoint({
    ca: stack.gateCa, caFingerprint: stack.gateCaFingerprint, origin: stack.frontOrigin, serverIdentity: stack.gateIdentity,
    providerInstance, endpointId, audience: nativeAudience, imageDigest: config.imageDigest, servedOpenApi: config.servedOpenApi,
    client: stack.broker, credentialMounts: new Map([['credref:f05-native', seed.credentialFile]]),
  });
  assert.ok(nativeEndpoint, 'native auth endpoint');
  const { endpointPin, peerA, dispatchFor } = await d2Dispatch(t, d2, { route: pinned, origin: stack.frontOrigin });
  let lastJwt = '';
  const logins = { count: 0 };
  const broker = d2Broker(t, db, { inventory, endpointPin, native: seed.nativeId, audience: nativeAudience,
    self: async () => await nativeEndpoint.self(lastJwt, AbortSignal.timeout(30_000), Date.now() + 30_000) as
      { id: string; is_superuser: boolean; is_active: boolean } });
  const login = async () => {
    logins.count++;
    lastJwt = await nativeEndpoint.login('credref:f05-native', AbortSignal.timeout(30_000), Date.now() + 30_000);
    return lastJwt;
  };

  // Receiver (real authority on the receiver login) and the ingress -> receiver hop on a host-local fixture PKI.
  const pki = brokerFixtureCertificates(directory);
  const authority = createReceiverAuthority({ pool: open('brain_receiver', 1), denials: journal, inventoryDigest: inventory });
  const receiver = await listenBrainReceiver({ authority, issuer: { issuer: stack.issuer, kid: stack.kid,
    privateKey: createPrivateKey(stack.admissionKey) }, pin: {
    ...pki.trust, ...pki.broker, host: '127.0.0.1', port: 0, ingressPeers: ['urn:gogo:worker'],
    backend: { ca: stack.gateCa, caFingerprint: stack.gateCaFingerprint, endpointId, origin: stack.frontOrigin,
      serverIdentity: stack.gateIdentity, audience: stack.audience },
    backendClient: stack.receivers[0],
  } });
  t.after(() => receiver.close());
  const dispatchClock: DispatchClock = { domain: 'CLOCK_MONOTONIC', nowMs: () => performance.now() };
  const prepare = createPreparedBrainForward({ ...pki.trust, ...pki.worker, receiverUri: 'urn:gogo:broker', host: '127.0.0.1',
    port: (receiver.address() as AddressInfo).port, origins: [stack.frontOrigin], dispatchClock });
  const sends = { count: 0 };
  const forward = createBrainIngress({ dispatchClock, dispatch: dispatchFor(db.brainIngress), claimPool: broker.brainClaim,
    denials: journal, inventoryDigest: inventory, endpoints: [endpointPin],
    prepare: async (origin, path, signal, sender) => { sends.count++; return prepare(origin, path, signal, sender); } });

  /** One fresh invocation end to end: ticket, broker material, ingress dispatch. Returns the HTTP-level result. */
  async function dispatchOnce(label: string, search: D2Search & { query: string }, expires?: Date) {
    const issuance = d2Issuance(t, db, d2, { route: pinned, reader, inventory, search: { ...search, origin: stack.frontOrigin },
      ...(expires ? { deadline: expires } : {}) });
    const raw = randomBytes(32);
    const phase = await issuance.acquire('f05-' + label, { raw, ...(expires ? { expires } : {}) });
    const material = await broker.brokerFor(db.brainBroker, login, seed.nativeId)(null, raw, phase.hash, t.signal);
    const request = issuance.requestForIngress(phase);
    const response = await forward(peerA, request, material.handle, 'Bearer ' + material.jwt, t.signal);
    const bytes = Buffer.from(await response.arrayBuffer());
    const mode = search.mode ?? 'CHUNKS';
    const sealedBody = searchBodyBytes({ datasetIds: [seed.datasetId], searchType: mode, queryText: search.query,
      topK: search.topK ?? 1 });
    return { status: response.status, bytes, sealedBody, mode, deadline: request.deadline, jwt: material.jwt };
  }

  /** The adapter's own sealed-result check plus hit mapping onto the one registered chunk (the U side at the adapter). */
  function openResult(result: Awaited<ReturnType<typeof dispatchOnce>>) {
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
      s.outcome AS spend, s.witnessed_upper, e.outcome AS execution, e.executed_upper, e.result_digest
      FROM v2.brain_receiver_reservations r
      LEFT JOIN v2.brain_admission_spends s USING (reservation_id)
      LEFT JOIN v2.brain_execution_receipts e USING (reservation_id) ORDER BY r.reserved_at`));
    return rows as {
      dispatch_id: string; deadline: Date; token_expires_at: Date; spend: string | null; witnessed_upper: Date | null;
      execution: string | null; executed_upper: Date | null; result_digest: string | null;
    }[];
  }

  return { db, journal, pinned, reader, inventory, authority, receiver, forward, dispatchOnce, openResult, ledger, logins,
    sends, registered };
}
