// D2 issuance fixture shared by the PG-A registry suite (brain-provider-registry.ts) and the #576 B1 F-05 Cognee
// oracle (brain-f05-cognee.test.ts). Every primitive takes its pools and denial journal from the caller, so the same
// route, signed pin, inventory receipt, worker/service logins, ticket acquisition, broker and dispatch wiring run on
// the PG-A test database and on the F-05 compose PostgreSQL. Defaults are the PG-A literals; the F-05 suite passes
// the real Cognee origin, dataset, native subjects and search parameters.
import { randomBytes, randomUUID } from 'node:crypto';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import type { TestContext } from 'node:test';
import { createBrainCredentialBroker } from '../../src/brain/credential-broker.ts';
import { readBrainRegistrations } from '../../src/brain/registrations.ts';
import { brainInvocationDigest, brainInvocationRow } from '../../src/brain/invocation.ts';
import { issuanceHead } from '../../src/brain/issuance.ts';
import { workerExternalId } from '../../src/brain/executions.ts';
import { policyRequestFields } from '../../src/contracts/policy.ts';
import { activateCognee } from '../../src/brain/adapters/cognee.ts';
import { createPreparedDispatch } from '../../src/brain/prepared-dispatch.ts';
import { fileDispatchJournal } from '../../src/brain/dispatch-recovery.ts';
import type { DispatchJournal } from '../../src/brain/dispatch-recovery.ts';
import { CapabilityManifestSchema } from '../../src/brain/port.ts';
import type { InventoryChallenge } from '../../src/persistence/brain-inventory-pin.ts';
import type { InventoryProof } from '../../src/persistence/brain-inventory-pin.ts';
import type { BrainInventoryRow } from '../../src/persistence/brain-inventory-verifier.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { bindTenantSettings, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { Recovery } from '../../src/persistence/journal.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { PrincipalBroker } from '../../src/persistence/policy.ts';
import { signedInventory } from './brain-inventory-fixture.ts';
import { fixtureBroker, fixtureDeployment, fixturePolicyDigest, provision, storeGrant } from './pg-fixture.ts';
import { gogo, organization, personal, productB } from '../contracts/fixtures.ts';

/** The pools and denial journal the D2 primitives run on. */
export type D2FixtureDb = {
  admin: ConnectionPool;
  app: ConnectionPool;
  route: ConnectionPool;
  credential: ConnectionPool;
  recovery: ConnectionPool;
  brainBroker: ConnectionPool;
  brainIngress: ConnectionPool;
  inventoryVerifier: ConnectionPool;
  journal: DenialJournal;
  owner: TenantContext;
  companyOwner: TenantContext;
  openBrainClaim(scope: TestContext): ConnectionPool;
};

export const early = '2020-01-01T00:00:00Z';
export const future = '2999-01-01T00:00:00Z';
export const environmentId = fixtureDeployment.environmentId;
export const callerScopeId = scopeKey(gogo);
export const companyScopeId = scopeKey(organization);
export const personalScopeId = scopeKey(personal);
export const productBScopeId = scopeKey(productB);
export const brainId = 'brain';
export const openApiBytes = JSON.stringify({
  info: { version: '1.0.0' }, security: [{ BearerAuth: [] }],
  components: { securitySchemes: { BearerAuth: { type: 'http', scheme: 'bearer' } } },
  paths: { '/api/v1/search': { post: { requestBody: { content: { 'application/json': { schema: { properties: {
    datasetIds: { type: 'array', items: { format: 'uuid' } }, searchType: { enum: ['CHUNKS'] },
    query: { type: 'string' }, topK: { type: 'integer' },
  } } } } } } } },
});
export const artifactDigest = sha256(Buffer.from('synthetic artifact'));
export const accessControl = { purpose: 'access-control', action: 'read' } as const;
export const reasonRead = { purpose: 'reason', action: 'read' } as const;
export const d2Native = '20000000-0000-4000-8000-000000000303';
export const d2NativeB = '20000000-0000-4000-8000-000000000304';
export const d2Temporal = { workflowId: 'd2-workflow', runId: 'd2-run', activityId: 'd2-activity', attempt: 513 };
export const d2Origin = 'https://cognee-fixture.invalid';
export const d2Peer = { workerLogin: 'v2_app_fixture', workloadId: 'd2-worker-workload' };
// One counter per process: the registry suite and this fixture draw event ids from the same sequence.
let uuidOrdinal = 1;

export function uuid() {
  return `00000000-0000-4000-8000-${String(uuidOrdinal++).padStart(12, '0')}`;
}

export function command(label: string, extra: Record<string, unknown> = {}) {
  return { eventId: uuid(), commandId: `d1-${label}`, digest: sha256(`d1:${label}`),
    correlationId: `d1-${label}`, ...extra };
}

export type RouteOptions = Readonly<{
  modes?: readonly ('CHUNKS' | 'CHUNKS_LEXICAL')[]; providerInstance?: string; endpointId?: string; openApi?: string;
  maxResults?: number;
}>;

export function route(generation: number, datasetId: string, options: RouteOptions = {}) {
  const modes = options.modes ?? ['CHUNKS'];
  const endpointId = options.endpointId ?? 'cognee-internal';
  const served = sha256(options.openApi ?? openApiBytes);
  const manifest = CapabilityManifestSchema.parse({
    version: 1, provider: 'cognee', adapterVersion: '1', apiVersion: '1.0.0', generation,
    restrictedSearch: true, principalCredential: true, opaqueDatasetId: true, provenance: true,
    retrievalOnlyModes: modes, operations: ['retrieve', 'recall'],
  });
  const attestedAt = new Date(Date.now() - 60_000).toISOString();
  const attestationExpiresAt = new Date(Date.now() + 20 * 60_000).toISOString();
  return {
    environmentId, callerScopeId, brainScopeId: companyScopeId, brainId, generation,
    providerInstance: options.providerInstance ?? 'cognee-fixture', endpointId, datasetId,
    manifest: manifest as Record<string, unknown>, manifestDigest: canonicalDigest(manifest),
    servedOpenApiSha256: served, searchModes: [...modes], maxResults: options.maxResults ?? 32, expectedSourceCount: 1,
    attestedAt, attestationExpiresAt,
    probeAttestation: { version: 1, endpointId, datasetId, generation,
      servedOpenApiSha256: served, anonymousDenied: true, foreignDenied: true, authorizedSucceeded: true,
      attestedAt, expiresAt: attestationExpiresAt },
  };
}
export type D2Route = ReturnType<typeof route>;

export function binding(generation: number, brainScopeId = companyScopeId) {
  return { environmentId, callerScopeId, brainScopeId, brainId, generation };
}

export type RegistrationOverrides = Partial<Readonly<{
  passageDigest: string; chunkId: string; providerDocumentId: string; chunkIndex: number; spanStart: number; spanEnd: number;
}>>;

export function registration(generation: number, datasetId: string, use: 'factual_evidence' | 'citation_only' = 'factual_evidence',
  overrides: RegistrationOverrides = {}) {
  return {
    ...binding(generation), datasetId, locatorDigest: sha256(`locator:${generation}`),
    sourceId: 'source', sourceRevision: 'rev-1', sourceAclRevision: 1,
    documentId: 'document', documentRevision: 1, documentDigest: artifactDigest,
    evidenceId: 'artifact', evidenceRevision: 1, evidenceDigest: artifactDigest,
    scopedEvidence: { scope: organization, brain: brainId,
      ref: { evidenceId: 'artifact', revision: 1, digest: artifactDigest } },
    provenanceDigest: sha256(`provenance:${generation}`), use, spanStart: overrides.spanStart ?? 0, spanEnd: overrides.spanEnd ?? 8,
    passageDigest: overrides.passageDigest ?? sha256(`passage:${generation}`), chunkId: overrides.chunkId ?? uuid(),
    providerDocumentId: overrides.providerDocumentId ?? uuid(), chunkIndex: overrides.chunkIndex ?? generation,
  };
}

export function reasonGrant(issuer: TenantContext, reader: TenantContext,
  grantId = 'd1-company-brain-read'): Extract<Grant, { kind: 'direct' }> {
  return {
    version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0,
    policyVersion: 'fixture-policy', grantor: issuer.principal.subject, grantee: reader.principal.subject,
    granteeScope: reader.principal.scope, issuedAt: early, expiresAt: future, delegationAllowed: false,
    capability: { version: 1, capabilityId: 'd1-company-brain-read', action: 'read', purpose: 'reason',
      exportAllowed: false, resource: { scope: organization, kind: 'brain', resourceId: brainId } },
  };
}

/** Registry writers, the activation receipt and the PG lock observer on the caller's pools. */
export function d2Registry(t: TestContext, db: D2FixtureDb, options: Readonly<{ endpoint?: string; openApi?: string }> = {}) {
  const deployment = { environmentId, policyDigest: fixturePolicyDigest };
  async function mutate<T>(context: TenantContext, role: 'v2_registry_route_writer' | 'v2_registry_credential_writer',
    work: (sql: Sql) => Promise<T>) {
    const head = await db.journal.head();
    return withConnection(role === 'v2_registry_route_writer' ? db.route : db.credential, client => transaction(client, async sql => {
      await sql.query(`SET LOCAL ROLE ${role}`);
      await bindTenantSettings(sql, context, accessControl, head, deployment);
      return work(sql);
    }));
  }
  const inspect = (query: string, parameters: unknown[] = []) =>
    withConnection(db.admin, sql => sql.query(query, parameters));
  async function publishReceipt(child: TestContext, generation: number, receipt: ReturnType<typeof command>) {
    const row = (await inspect(`SELECT dataset_id, generation, search_modes, served_openapi_sha256, manifest,
      manifest_digest, attestation_expires_at FROM v2.brain_route_generations
      WHERE (environment_id,caller_scope_id,brain_scope_id,brain_id,generation)=($1,$2,$3,$4,$5)`,
    [environmentId, callerScopeId, companyScopeId, brainId, generation])).rows[0]!;
    const endpoint = options.endpoint ?? 'https://cognee-fixture.invalid';
    const served = options.openApi ?? openApiBytes;
    const transport = child.mock.method(globalThis, 'fetch', (url: string) => {
      assert.equal(url, endpoint + '/openapi.json');
      return Promise.resolve(new Response(served));
    });
    try {
      const pin = { endpoint, datasetId: row.dataset_id, generation: Number(row.generation), openApiDigest: row.served_openapi_sha256 };
      const activated = await activateCognee({ ...pin, modes: row.search_modes, attestation: {
        ...pin, anonymous: 401, foreign: 403, authorized: true, expiresAt: Number(row.attestation_expires_at),
      } }, () => undefined, Date.now() + 5000, new AbortController().signal, () => Promise.resolve(false));
      assert.equal(activated.kind, 'ok');
      const manifest = activated.adapter.activatedManifest;
      assert.deepEqual(manifest, row.manifest);
      const observedManifestDigest = canonicalDigest(manifest);
      assert.equal(observedManifestDigest, row.manifest_digest);
      return { ...receipt, observedManifestDigest };
    } finally {
      transport.mock.restore();
    }
  }
  const stage = (context: TenantContext, value: D2Route, expected: number, receipt: ReturnType<typeof command>) =>
    mutate(context, 'v2_registry_route_writer', sql => sql.query('SELECT v2.stage_brain_route_generation($1,$2,$3) AS generation',
      [value, expected, receipt]));
  const register = (value: ReturnType<typeof registration>, receipt: ReturnType<typeof command>) =>
    mutate(db.owner, 'v2_registry_route_writer', sql => sql.query('SELECT v2.register_brain_source($1,$2) AS locator', [value, receipt]));
  const activate = async (generation: number, expected: number, receipt: ReturnType<typeof command>) => {
    const observed = await publishReceipt(t, generation, receipt);
    return mutate(db.owner, 'v2_registry_route_writer', sql => sql.query('SELECT v2.activate_brain_route_generation($1,$2,$3) AS generation',
      [binding(generation), expected, observed]));
  };
  async function waitForLock(queryFragment: string, blocker: number | null = null, observer = db.admin,
    operationFinished: () => boolean = () => false): Promise<boolean> {
    for (let attempt = 0; attempt < 200; attempt++) {
      const waiting = await withConnection(observer, sql => sql.query(`SELECT 1 FROM pg_stat_activity
        WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%' || $1 || '%'
          AND ($2::int IS NULL OR $2=ANY(pg_blocking_pids(pid)))`, [queryFragment, blocker]));
      if (waiting.rowCount) return true;
      if (operationFinished()) return false;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    assert.fail(`query did not block: ${queryFragment}`);
  }
  return { deployment, mutate, inspect, publishReceipt, stage, register, activate, waitForLock };
}
export type D2Registry = ReturnType<typeof d2Registry>;

/** The D2 worker roster row and the four service logins the issuance definers resolve. */
export async function provisionD2Logins(inspect: D2Registry['inspect']) {
  await inspect(`INSERT INTO v2.brain_read_worker_logins VALUES ('v2_app_fixture',$1,'d2-worker-workload')`, [environmentId]);
  await inspect(`INSERT INTO v2.brain_read_service_logins VALUES
    ('v2_brain_broker_fixture',$1,'v2_brain_broker'), ('v2_brain_ingress_fixture',$1,'v2_brain_ingress'),
    ('v2_brain_receiver_fixture',$1,'v2_brain_receiver'), ('v2_brain_gate_fixture',$1,'v2_brain_gate')`, [environmentId]);
}

/** A specialist worker with a live Company Brain grant and a D1 credential mapping to `nativeId`. */
export function d2Readers(db: D2FixtureDb, registry: D2Registry, generation = 3) {
  const { inspect, mutate } = registry;
  // `privileges` defaults to the direct cases' read-only specialist. A reader that cites through the production Goal
  // artifact collector also needs `goal_read` on the Goal's scope: goal_evidence_read (0038) shows the Goal's evidence
  // binding only to a member owning goal_read, command or dispatch there.
  return async (suffix: string, nativeId: string, privileges: readonly ('read' | 'goal_read')[] = ['read']) => {
    const subject = { actorId: 'd2-worker' + suffix, principalId: 'd2-specialist' + suffix };
    const externalId = workerExternalId(environmentId, subject.principalId);
    await inspect(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$3,'specialist',1,ARRAY['reason']::v2.id[],$4::text[])`,
    [callerScopeId, subject.principalId, subject.actorId, [...privileges]]);
    await inspect(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('worker',$1,$2,$3,$4,1,true)`, [sha256(externalId), subject.actorId, callerScopeId, subject.principalId]);
    await inspect(`INSERT INTO v2.source_acl VALUES ($1,$2,'source',$3,$4,$5,1,true)`,
      [companyScopeId, brainId, callerScopeId, subject.principalId, subject.actorId]);
    await inspect(`INSERT INTO v2.document_acl VALUES ($1,$2,'document',$3,$4,$5,1,true)`,
      [companyScopeId, brainId, callerScopeId, subject.principalId, subject.actorId]);
    const principals = new PrincipalBroker(db.app, db.journal, fixtureDeployment, (sessionId: string) => Promise.resolve({
      channel: 'worker' as const, externalId, sessionId,
    }));
    const worker = await principals.resolve(canonicalDigest(d2Temporal), gogo);
    const grant = reasonGrant(db.companyOwner, worker, 'd2-first-issuance' + suffix);
    await provision(db.admin, sql => storeGrant(sql, grant, db.companyOwner));
    const ref = { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch };
    await mutate(db.owner, 'v2_registry_credential_writer', sql => sql.query(
      'SELECT v2.advance_brain_credential_epoch($1,-1,$2,$3)', [binding(generation), {
        ...subject, credentialEpoch: 0, grantId: ref.grantId, grantRevision: ref.revision, grantEpoch: ref.revokeEpoch,
        cogneeUserId: nativeId, credentialRef: 'credref:d2-fixture' + suffix, effectiveAt: early,
      }, command('d2-provision' + suffix)]));
    return { principals, worker, ref, subject, externalId };
  };
}
export type D2Reader = Awaited<ReturnType<ReturnType<typeof d2Readers>>>;

/** Signs the first-issuance inventory over the readers' live D1 mappings and binds Recovery to its pin. */
export async function signD2Inventory(scope: TestContext, db: D2FixtureDb, registry: D2Registry,
  config: Readonly<{ datasetId: string; readers: readonly D2Reader[]; generation?: number }>) {
  const { inspect } = registry;
  const mappings = await inspect(`SELECT to_jsonb(i) AS body FROM (
    SELECT c.environment_id,c.caller_scope_id,c.brain_scope_id,c.brain_id,c.generation,c.provider_instance,$1::uuid AS dataset_id,
      c.principal_id,c.actor_id,c.credential_epoch,c.grant_id,c.grant_revision,c.grant_epoch,
      c.provision_command_id,c.provision_command_digest,v2.brain_native_subject_digest_v1(c.cognee_user_id) AS native_subject_digest
    FROM v2.brain_principal_credentials c WHERE c.principal_id=ANY($2) AND c.generation=$3
  ) i`, [config.datasetId, config.readers.map(reader => reader.subject.principalId), config.generation ?? 3]);
  assert.equal(mappings.rows.length, config.readers.length);
  const inventoryRows = mappings.rows.map(row => row.body as BrainInventoryRow);
  const signed = await signedInventory(inventoryRows, environmentId);
  scope.after(signed.close);
  const inventory = signed.pin.inventory_digest;
  const recovery = (pin = signed.files.testPinPath, pool = db.recovery) =>
    new Recovery(pool, db.journal, { testInventoryPinPath: pin });
  const load = (request: InventoryChallenge) => signed.load(db.inventoryVerifier, request);
  const inventoryCounts = async () => (await inspect(`SELECT
    (SELECT count(*)::int FROM v2.brain_first_issuance_inventory) AS rows,
    (SELECT count(*)::int FROM v2.brain_inventory_receipts) AS receipts`)).rows[0];
  return { inventoryRows, signed, inventory, recovery, load, inventoryCounts };
}
export type D2Inventory = Awaited<ReturnType<typeof signD2Inventory>>;

/** Restores the signed inventory, confirms it and approves the D2b deployment: the positive-control end state. */
export async function commissionD2(registry: D2Registry, inventory: D2Inventory): Promise<InventoryProof> {
  const acknowledged = await inventory.recovery().restore(inventory.load);
  await inventory.recovery().confirmRestore(acknowledged);
  await registry.inspect('UPDATE v2.recovery_gate SET brain_issuance_proof_id=$1 WHERE singleton', [acknowledged.proofId]);
  return acknowledged;
}

export type D2Search = Readonly<{ query?: string; mode?: 'CHUNKS' | 'CHUNKS_LEXICAL'; topK?: number; origin?: string }>;

/** Receipt, ticket and forward-binding primitives for one route, reader and search shape. */
export function d2Issuance(scope: TestContext, db: D2FixtureDb, registry: D2Registry, config: Readonly<{
  route: D2Route; reader: D2Reader; inventory: string; deadline?: Date; search?: D2Search;
}>) {
  const { inspect } = registry;
  const { route: pinned, reader: readerA, inventory } = config;
  const query = config.search?.query ?? 'synthetic query';
  const mode = config.search?.mode ?? 'CHUNKS';
  const topK = config.search?.topK ?? 1;
  const origin = config.search?.origin ?? d2Origin;
  const temporal = d2Temporal;
  const { ref } = readerA;
  const invocation = { environmentId, callerScopeId, goalId: 'd2-goal', ...temporal, participantId: 'builder:qa',
    deliveryAttemptId: 'd2-delivery', brainScopeId: companyScopeId, brainId };
  const resource = { scope: organization, kind: 'brain' as const, resourceId: brainId };
  const correlationId = canonicalDigest({ temporal, participantId: invocation.participantId, brain: brainId, brainScope: organization });
  const request = { version: 1 as const, operation: 'evidence.read' as const, resource, purpose: 'reason', correlationId, grant: ref };
  const deadline = config.deadline ?? new Date(Date.now() + 240_000);
  const proof = async () => issuanceHead(await db.journal.head(), inventory);
  const expectation = async () => ({
    registry_incarnation: (await inspect('SELECT registry_incarnation FROM v2.recovery_gate WHERE singleton')).rows[0]?.registry_incarnation,
    generation: pinned.generation, credential_epoch: 0, dataset_id: pinned.datasetId, manifest_digest: pinned.manifestDigest,
    endpoint_id: pinned.endpointId, query_digest: sha256(query),
    search_mode: mode, top_k: topK, head: await proof(),
  });
  const counts = async () => (await inspect(`SELECT
    (SELECT count(*)::int FROM v2.policy_decisions WHERE correlation_id=$1 AND outcome='allow') AS allows,
    (SELECT count(*)::int FROM v2.brain_read_receipt_bindings b JOIN v2.policy_decisions p USING (decision_id)
     WHERE p.correlation_id=$1) AS bindings,
    (SELECT count(*)::int FROM v2.brain_read_tickets) AS tickets`, [correlationId])).rows[0];
  const engine = fixtureBroker(db.app, db.journal, true);
  const writeReceipt = (sql: Sql, receipt: object, grantRef: typeof ref, invocationRow: typeof invocation) =>
    sql.query('SELECT v2.record_brain_read_allow($1,$2,jsonb_populate_record(NULL::v2.brain_read_invocation,$3))',
      [receipt, { ...grantRef, scopeId: companyScopeId }, brainInvocationRow(invocationRow)]);
  const receiptFor = (label: string, invocationRow: typeof invocation, grantRef: typeof ref) => {
    const { workflowId, runId, activityId, attempt } = invocationRow;
    const temporal = { workflowId, runId, activityId, attempt };
    const target = { ...resource, resourceId: invocationRow.brainId };
    const correlationId = canonicalDigest({ temporal, participantId: invocationRow.participantId,
      brain: invocationRow.brainId, brainScope: organization });
    return { decisionId: sha256(label), correlationId,
      requestDigest: canonicalDigest(policyRequestFields({ ...request, resource: target, correlationId, grant: grantRef })),
      targetDigest: canonicalDigest(target) };
  };
  const run = async (label: string, opts: {
    delivery?: string; generation?: number; ordinary?: boolean; rollback?: boolean; sqlOnly?: boolean;
    activityId?: string; reader?: D2Reader; raw?: Uint8Array; pool?: ConnectionPool; expires?: Date;
    reuseDecision?: string; inventoryDigest?: string;
  } = {}) => {
    const raw = opts.raw ?? randomBytes(32);
    const ticketDigest = sha256(raw);
    if (!opts.raw) raw.fill(0);
    const expected = await expectation();
    const reader = opts.reader ?? readerA;
    const identity = opts.activityId ? { ...temporal, activityId: opts.activityId } : temporal;
    const binding = { ...invocation, ...identity };
    const activeWorker = opts.activityId ? await reader.principals.resolve(canonicalDigest(identity), gogo) : reader.worker;
    const receipt = receiptFor(label, binding, reader.ref);
    const broker = opts.pool ? fixtureBroker(opts.pool, db.journal, true) : engine;
    return broker.run(activeWorker, reasonRead, async sql => {
      if (opts.ordinary) {
        await sql.query(`SELECT v2.record_policy_allow($1,'evidence.read','read','{"kind":"read"}',$2)`,
          [receipt, { ...reader.ref, scopeId: companyScopeId }]);
      } else if (!opts.reuseDecision) {
        await writeReceipt(sql, receipt, reader.ref, binding);
      }
      if (!opts.sqlOnly) {
        const facts = await readBrainRegistrations(sql, activeWorker, organization, brainId, scope.signal);
        assert.equal(facts.generation, pinned.generation);
        assert.equal(facts.sources.length, 1);
      }
      const { rows } = await sql.query(`SELECT v2.issue_brain_read_ticket($1,
        jsonb_populate_record(NULL::v2.brain_read_invocation,$2),
        jsonb_populate_record(NULL::v2.brain_read_expectation,$3),$4,$5) AS ticket_id`,
      [opts.reuseDecision ?? receipt.decisionId,
        brainInvocationRow({ ...binding, deliveryAttemptId: opts.delivery ?? invocation.deliveryAttemptId }),
        { ...expected, generation: opts.generation ?? expected.generation,
          head: { ...expected.head, inventory_digest: opts.inventoryDigest ?? expected.head.inventory_digest } }, ticketDigest, opts.expires ?? deadline]);
      if (opts.rollback) throw new Error('forced_credential_rollback');
      return rows[0]?.ticket_id ? ticketDigest : undefined;
    });
  };
  // Simulate an independently approved D2b deployment only in the positive controls.
  const approveDeployment = (proof: InventoryProof) =>
    inspect('UPDATE v2.recovery_gate SET brain_issuance_proof_id=$1 WHERE singleton', [proof.proofId]);
  const invocationDigest = brainInvocationDigest(invocation);
  const fixtureToken = randomBytes(32).toString('base64url');
  const fingerprint = sha256(fixtureToken);
  // The claim binding without its head: callers add the head they prove at claim time.
  const forwardRequest = { request_id: 'd2-request', invocation_digest: invocationDigest,
    correlation_id: correlationId, jwt_fingerprint: fingerprint, origin,
    method: 'POST', path: '/api/v1/search', dataset_id: pinned.datasetId, query_digest: sha256(query),
    search_mode: mode, top_k: topK, deadline: deadline.toISOString() };
  const acquire = async (activityId: string, opts: {
    reader?: D2Reader; raw?: Uint8Array; pool?: ConnectionPool; expires?: Date;
  } = {}) => {
    const value = { ...invocation, activityId };
    const hash = brainInvocationDigest(value);
    const ticket = await run('d2-' + activityId, { activityId, ...opts });
    assert.ok(ticket, 'a fresh invocation must mint a ticket');
    return { ticket, hash, binding: { head: await proof(), ...forwardRequest, request_id: uuid(),
      invocation_digest: hash, correlation_id: receiptFor(activityId, value, ref).correlationId,
      deadline: (opts.expires ?? deadline).toISOString() } };
  };
  const requestForIngress = (phase: Awaited<ReturnType<typeof acquire>>, requestOrigin = origin) => ({
    origin: requestOrigin, deadline: Date.parse(phase.binding.deadline), method: 'POST' as const, path: '/api/v1/search' as const,
    correlationId: phase.binding.correlation_id, invocationDigest: phase.hash,
    body: { datasetIds: [pinned.datasetId] as [string], searchType: mode, queryText: query, topK },
  });
  return { temporal, invocation, resource, correlationId, request, deadline, proof, expectation, counts, engine, writeReceipt,
    receiptFor, run, approveDeployment, invocationDigest, fixtureToken, fingerprint, forwardRequest, acquire, requestForIngress };
}
export type D2Issuance = ReturnType<typeof d2Issuance>;
export type D2Phase = Awaited<ReturnType<D2Issuance['acquire']>>;

/** The ingress endpoint pin, worker peer and prepared-dispatch factory on a file journal owned by `scope`. */
export async function d2Dispatch(scope: TestContext, registry: D2Registry, config: Readonly<{
  route: D2Route; origin?: string;
}>) {
  const origin = config.origin ?? d2Origin;
  const endpointPin = { providerInstance: config.route.providerInstance, endpointId: config.route.endpointId, origin };
  const directory = await mkdtemp('/tmp/v2-dispatch-');
  scope.after(() => rm(directory, { recursive: true, force: true }));
  const journal = fileDispatchJournal(directory);
  const database = (await registry.inspect('SELECT current_database() AS db')).rows[0]?.db;
  assert.equal(typeof database, 'string');
  const dispatchScope = { database: String(database), owner: 'v2_brain_ingress_fixture',
    deployId: randomUUID(), runId: randomUUID(), instanceId: randomUUID() };
  const dispatchFor = (pool: ConnectionPool, sink: DispatchJournal = journal,
    options: { maxInFlight?: number; scope?: typeof dispatchScope; create?: typeof createPreparedDispatch } = {}) =>
    (options.create ?? createPreparedDispatch)({
      pool, scope: options.scope ?? dispatchScope, journal: sink, maxInFlight: options.maxInFlight ?? 2,
      allocateSender: () => {
        const senderId = randomUUID();
        return Promise.resolve({ senderId, cgroup: '/fixture/' + senderId });
      },
    });
  return { origin, endpointPin, peerA: d2Peer, directory, journal, scope: dispatchScope, dispatchFor };
}

export type NativeSelf = () => Promise<Readonly<{ id: string; is_superuser: boolean; is_active: boolean }>>;

/** The credential broker on the caller's broker pool, its reserved claim pool and the fixture native JWT shape. */
export function d2Broker(scope: TestContext, db: D2FixtureDb, config: Readonly<{
  inventory: string; endpointPin: Readonly<{ providerInstance: string; endpointId: string; origin: string }>;
  native?: string; audience?: string; self?: NativeSelf;
}>) {
  const native = config.native ?? d2Native;
  const audience = config.audience ?? 'd2-fixture';
  const brainClaim = db.openBrainClaim(scope);
  const payload = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const nativeJwt = (nativeId: string, expiresAt = Math.floor(Date.now() / 1_000) + 45) => [
    payload({ alg: 'HS256' }), payload({ sub: nativeId, aud: audience, exp: expiresAt }), 'fixture',
  ].join('.');
  const brokerFor = (pool: ConnectionPool, login: (credentialRef: string, signal: AbortSignal, expiresAt: number) => Promise<string>,
    nativeId = native, afterLogin?: () => Promise<void>) =>
    createBrainCredentialBroker({
      pool, denials: db.journal, inventoryDigest: config.inventory, authenticate: () => Promise.resolve({ ...d2Peer }),
      endpoints: [{ ...config.endpointPin, audience, login, async self() {
        await afterLogin?.();
        return config.self ? config.self() : { id: nativeId, is_superuser: false, is_active: true };
      } }],
    });
  return { brainClaim, payload, nativeJwt, brokerFor };
}
