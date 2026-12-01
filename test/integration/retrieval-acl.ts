import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import type { BrainAdapter, Candidate } from '../../src/brain/adapter.ts';
import { createBrainAuthority } from '../../src/brain/authority.ts';
import type { RegisteredSource } from '../../src/brain/call.ts';
import { createActivityBrainCalls } from '../../src/brain/gateway.ts';
import type { RouteConfig } from '../../src/brain/gateway.ts';
import { CapabilityManifestSchema } from '../../src/brain/port.ts';
import { ArtifactEvidenceReader } from '../../src/context/artifacts.ts';
import { ContextCollector } from '../../src/context/collection.ts';
import type { EvidenceBinding } from '../../src/context/collection.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Document, Grant, Resource, Source } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { sameScope } from '../../src/contracts/scope.ts';
import type { Scope } from '../../src/contracts/scope.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { FileDenialJournal, Recovery } from '../../src/persistence/journal.ts';
import { PolicyAdmin, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { migrate, scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { gogo, organization, personal, productB } from '../contracts/fixtures.ts';
import { restoreEmptyFixture } from './brain-inventory-fixture.ts';
import {
  fixtureBroker, fixtureDeployment, provision, resolveFixtureIdentity, seedDeployment, seedFixtureIdentity, storeGrant,
} from './pg-fixture.ts';

type FixtureRole = 'app' | 'recovery' | 'brain_inventory_verifier';
type Database = { admin: ConnectionPool; app: ConnectionPool; recovery: ConnectionPool; verifier: ConnectionPool };
const purpose = 'reason';
const brain = 'retrieval-acl';
const path = { scope: gogo, goalId: brain };
const observedAt = '2020-01-01T00:00:00.000Z';
const freshUntil = '2999-01-01T00:00:00.000Z';
const sourceRevision = 'rev-1';
const query = { text: 'decision evidence', mode: 'CHUNKS', limit: 8 };
const manifest = CapabilityManifestSchema.parse({ version: 1, provider: 'cognee', adapterVersion: '1', apiVersion: '1',
  generation: 1, restrictedSearch: true, principalCredential: true, opaqueDatasetId: true, provenance: true,
  retrievalOnlyModes: [query.mode], operations: ['retrieve'] });
const brainResource = { scope: organization, kind: 'brain', resourceId: brain } as const;
const grantRef = (grant: Grant) => ({ grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });

function session(scope: Scope, seat: string) {
  const principalId = 'retrieval-acl-' + seat;
  return createTrustedAdapter(() => ({
    version: 1, channel: 'api', sessionId: principalId, scopeEpoch: 1, boundScope: scope, authenticatedActorId: principalId,
    selectedPrincipal: { version: 1, scope, role: seat === 'a' || seat === 'b' ? 'employee' : 'owner',
      subject: { actorId: principalId, principalId } },
  }))(null);
}

function readGrant(owner: TenantContext, caller: TenantContext, resource: Resource): Extract<Grant, { kind: 'direct' }> {
  const grantId = `${caller.principal.subject.principalId}-${resource.resourceId}`;
  return { version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 1, policyVersion: fixtureDeployment.rolePolicy.policyId,
    grantor: owner.principal.subject, grantee: caller.principal.subject, granteeScope: caller.principal.scope,
    capability: { version: 1, capabilityId: grantId, action: 'read', purpose, exportAllowed: false, resource },
    issuedAt: observedAt, expiresAt: freshUntil, delegationAllowed: false };
}

async function seedEvidence(sql: Sql, encryption: ArtifactEncryption, owner: TenantContext, id: string, score: number,
  readers: readonly TenantContext[]) {
  const { scope, subject } = owner.principal;
  const scopeId = scopeKey(scope);
  const keyId = subject.principalId;
  const bytes = Buffer.from(`decision evidence: ${id}`);
  const ref = { evidenceId: id, revision: 1, digest: sha256(bytes) };
  const evidence = { scope, brain, ref };
  const origin = { kind: 'source', locator: id, sourceRevision } as const;
  const source: Source = { version: 1, scope, brainId: brain, sourceId: id, sourceRevision, aclRevision: 1,
    collectorPrincipalId: subject.principalId, digest: ref.digest, observedAt };
  const document: Document = { version: 1, scope, brainId: brain, documentId: id, source, digest: ref.digest,
    classification: 'private', freshUntil };
  await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [scopeId, brain, id, sourceRevision, source]);
  await sql.query(`INSERT INTO v2.documents
    (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
    VALUES ($1,$2,$3,$3,$4,1,1,$5,$6,1)`, [scopeId, brain, id, sourceRevision, freshUntil, document]);
  for (const { principal } of [owner, ...readers]) {
    const parameters = [scopeId, brain, id, scopeKey(principal.scope), principal.subject.principalId, principal.subject.actorId];
    await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$4,$5,$6,1,false)', parameters);
    await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$4,$5,$6,1,false)', parameters);
  }
  const ciphertext = await encryption.seal(keyId, bytes, { scope, brainId: brain, reference: ref });
  await sql.query('INSERT INTO v2.artifacts VALUES ($1,$2,$3,1,$4,$5,$6)', [scopeId, brain, id, ref.digest, ciphertext, keyId]);
  await sql.query('INSERT INTO v2.artifact_documents VALUES ($1,$2,$3,1,$1,$2,$3,$4,$5,1)',
    [scopeId, brain, id, sourceRevision, ref.digest]);
  const candidate: Candidate = { locatorDigest: canonicalDigest(evidence), sourceRevision, score,
    span: { start: 0, end: query.text.length, digest: sha256(query.text) } };
  return { evidence, origin, candidate };
}

export async function retrievalAclCases(t: TestContext, db: Database, journal: FileDenialJournal) {
  const foreign = { ...productB, organizationId: 'retrieval-acl-foreign' };
  const [company, privateOwner, foreignOwner, a, b] = [
    session(organization, 'company'), session(personal, 'personal'),
    session(foreign, 'foreign'), session(gogo, 'a'), session(gogo, 'b'),
  ] as const;
  const encryptionKey = randomBytes(32);
  const encryption = new ArtifactEncryption(() => Promise.resolve(encryptionKey));
  const grants = new Map<string, Grant>();
  const inputs = await provisionEvidence();
  async function provisionEvidence() {
    const seeded: Awaited<ReturnType<typeof seedEvidence>>[] = [];
    await provision(db.admin, async sql => {
      for (const scope of [organization, { ...organization, workspaceId: gogo.workspaceId }, gogo, personal,
        { ...organization, organizationId: foreign.organizationId },
        { ...organization, organizationId: foreign.organizationId, workspaceId: foreign.workspaceId }, foreign]) {
        await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(scope));
      }
      for (const context of [company, privateOwner, foreignOwner, a, b]) {
        const { scope, role, subject } = context.principal;
        await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
          VALUES ($1,$2,$3,$4,1,$5,$6)`, [scopeKey(scope), subject.principalId, subject.actorId, role,
          [purpose, 'access-control'], role === 'owner' ? ['read', 'command'] : ['read']]);
        await seedFixtureIdentity(sql, context);
      }
      for (const [owner, kind] of [[company, 'company'], [privateOwner, 'personal'], [foreignOwner, 'product']] as const) {
        const { scope, subject } = owner.principal;
        await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$3,$4)',
          [scopeKey(scope), brain, subject.principalId, { version: 1, kind, scope, brainId: brain,
            ownerPrincipalId: subject.principalId, keyId: subject.principalId }]);
      }
      for (const [owner, id, score, readers] of [
        [company, 'control', 0.2, [a, b]], [company, 'revocable', 0.8, [a]], [company, 'restricted-company', 0.99, []],
        [company, 'missing-acl', 0.99, []], [privateOwner, 'restricted-personal', 0.99, []],
        [foreignOwner, 'cross-tenant', 0.99, []],
      ] as const) seeded.push(await seedEvidence(sql, encryption, owner, id, score, readers));
      for (const caller of [a, b]) {
        const resources: Resource[] = [brainResource, { scope: organization, kind: 'document', resourceId: 'control' }];
        if (caller === a) {
          resources.push({ scope: organization, kind: 'document', resourceId: 'revocable' },
            { scope: organization, kind: 'document', resourceId: 'missing-acl' });
        }
        for (const resource of resources) {
          const grant = readGrant(company, caller, resource);
          await storeGrant(sql, grant, company);
          grants.set(grant.grantId, grant);
        }
      }
    });
    return seeded;
  }

  const owner = await resolveFixtureIdentity(db.app, company, journal);
  const primary = await resolveFixtureIdentity(db.app, a, journal);
  const secondary = await resolveFixtureIdentity(db.app, b, journal);
  const principals = new PrincipalBroker(db.app, journal, fixtureDeployment,
    () => assert.fail('fixture sessions are already authenticated'));
  const gate = new PolicyGate(principals);
  const admin = new PolicyAdmin(principals, db.app, new Recovery(db.recovery, journal));
  const broker = fixtureBroker(db.app, journal, true);
  const reader = new ArtifactEvidenceReader(encryption.open.bind(encryption));
  const lookup = (context: TenantContext, resource: Resource) => {
    const grant = grants.get(`${context.principal.subject.principalId}-${resource.resourceId}`);
    return grant && grantRef(grant);
  };
  function binding(context: TenantContext, item: typeof inputs[number]): EvidenceBinding {
    const resource = { scope: item.evidence.scope, kind: 'document', resourceId: item.evidence.ref.evidenceId } as const;
    const grant = lookup(context, resource);
    return { path, evidence: item.evidence, origin: item.origin, adapterId: 'postgres-artifact',
      read: grant ? { grant, kind: 'document', resourceId: resource.resourceId } : null, export: null };
  }
  const denials: string[] = [];
  const collector = new ContextCollector(broker, { read: purpose, export: purpose },
    (context, _path, evidence) => {
      const item = inputs.find(input => canonicalDigest(input.evidence) === canonicalDigest(evidence));
      return Promise.resolve(item && { binding: binding(context, item), reader });
    }, receipt => denials.push(receipt.code), { gate, grant: (context, { resource }) => Promise.resolve(lookup(context, resource)) });

  const registered: RegisteredSource[] = [];
  const companyInputs = inputs.filter(item => sameScope(item.evidence.scope, organization));
  const signal = t.signal;
  for (const item of companyInputs) {
    const request = { context: owner, binding: binding(owner, item), signal };
    // Trusted route pins provisioned provenance, including documents the caller cannot read.
    const observation = await broker.run(owner, { purpose, action: 'read' }, sql => reader.observe({ ...request, sql }));
    registered.push({ locatorDigest: item.candidate.locatorDigest, evidence: item.evidence, use: 'factual_evidence',
      provenanceDigest: canonicalDigest({ ...observation, ref: item.evidence.ref, brain, ownershipRoot: organization }) });
  }
  await broker.run(primary, { purpose, action: 'read' }, async sql => {
    const { rows } = await sql.query(`SELECT current_user AS role, rolbypassrls AS bypass, relforcerowsecurity AS forced
      FROM pg_roles, pg_class WHERE rolname = current_user AND pg_class.oid = 'v2.documents'::regclass`);
    assert.deepEqual(rows, [{ role: 'v2_app', bypass: false, forced: true }]);
    assert.deepEqual((await sql.query('SELECT document_id FROM v2.documents ORDER BY document_id')).rows,
      [{ document_id: 'control' }, { document_id: 'revocable' }]);
  });

  let caller = primary;
  const calls = createActivityBrainCalls({
    resolve: () => Promise.resolve({ context: caller, execution: { path, participantId: 'builder' },
      recordScopeDenial: () => assert.fail('valid fixture Brain scope') }),
    authorize: createBrainAuthority({ gate, grant: (context, { resource }) => Promise.resolve(lookup(context, resource)),
      registrations: () => Promise.resolve({ generation: manifest.generation, sources: registered }) }),
  });
  let searches = 0;
  const adapter: BrainAdapter = { activatedManifest: manifest, async search(request, searchSignal) {
    assert.equal(await calls.verifySearchAuthorization(request, searchSignal, manifest), true);
    assert.deepEqual(request.query, query);
    searches++;
    return Buffer.from(JSON.stringify({ manifest, usage: { status: 'unknown' }, kind: 'ok', complete: true,
      candidates: inputs.map(item => item.candidate) }));
  } };
  const rerankInputs: (readonly string[])[] = [];
  const route: RouteConfig = { adapter, replayCache: true, observeRerank: locators => { rerankInputs.push(locators); },
    binding: { callerScope: gogo, brainScope: organization, brain, manifest, endpoint: 'https://replay.invalid',
      dataset: { kind: 'opaque_id', id: 'retrieval-acl-dataset' },
      limits: { attempts: 1, deadlineMs: 20_000, queryBytes: 1024, responseBytes: 16_384 } } };
  const gateway = calls.createGateway(collector, context => Promise.resolve({
    kind: 'principal', principalId: context.principal.subject.principalId, secret: 'retrieval-replay-credential',
  }), [route]);

  const control = inputs[0]!;
  const revocable = inputs[1]!;
  const revoke = grants.get(`${primary.principal.subject.principalId}-revocable`)!;
  async function retrieve(phase: string, context: TenantContext, includeRevocable: boolean) {
    caller = context;
    const before = searches;
    const inputStart = rerankInputs.length;
    const receiptsStart = denials.length;
    const call = await calls.mint({ brain, brainScope: organization, operation: 'retrieve', purpose, deadline: Date.now() + 30_000,
      correlationId: `retrieval-acl-${phase}`, budget: { requests: 1 } }, signal);
    const result = await gateway.retrieve(call, query, signal);
    const input = rerankInputs.slice(inputStart);
    const output = result.kind === 'ok' ? result.value.map(hit => ({ id: hit.evidence.ref.evidenceId,
      digest: hit.evidence.ref.digest, span: hit.span })) : [];
    const cache = searches === before ? 'hit' : 'miss';
    t.diagnostic(JSON.stringify({ phase, cache, searches: searches - before, input, output, outcome: result.kind,
      denied: denials.slice(receiptsStart), reasons: result.kind === 'ok' ? result.reasons : [] }));
    assert.equal(result.kind, 'ok');
    assert.deepEqual(output.find(item => item.id === control.evidence.ref.evidenceId), {
      id: control.evidence.ref.evidenceId, digest: control.evidence.ref.digest, span: control.candidate.span });
    assert.deepEqual(output.map(item => item.id).sort(), includeRevocable ? ['control', 'revocable'] : ['control']);
    return { cache, input, output };
  }
  const cold = await retrieve('a-cold', primary, true);
  const warm = await retrieve('a-warm', primary, true);
  assert.deepEqual([cold.cache, warm.cache], ['miss', 'hit'], 'same query must reuse candidate references after valid cold and warm citations');
  const both = [[control.candidate.locatorDigest, revocable.candidate.locatorDigest]];
  assert.deepEqual(cold.input, both);
  assert.deepEqual(warm.input, both);
  assert.deepEqual(warm.output.map(item => item.id), ['revocable', 'control'], 'local rerank orders the verified hits by score');
  await admin.revoke(owner, { grant: grantRef(revoke), resource: revoke.capability.resource }, 'retrieval-acl-revoke');
  const revoked = await retrieve('a-after-revoke', primary, false);
  const switched = await retrieve('b-first', secondary, false);
  assert.deepEqual([revoked.cache, switched.cache], ['hit', 'miss']);
  for (const phase of [revoked, switched]) assert.deepEqual(phase.input, [[control.candidate.locatorDigest]]);
}

export async function retrievalAclPostgresSuite(t: TestContext, host: ConnectionPool,
  pool: (name: string, user?: FixtureRole) => ConnectionPool, close: (pool: ConnectionPool) => Promise<void>) {
  const name = 'v2_retrieval_acl';
  await withConnection(host, sql => sql.query('CREATE DATABASE v2_retrieval_acl'));
  const db = { admin: pool(name), app: pool(name, 'app'), recovery: pool(name, 'recovery'),
    verifier: pool(name, 'brain_inventory_verifier') };
  const directory = await mkdtemp(join(tmpdir(), 'v2-retrieval-acl-'));
  t.after(async () => {
    await Promise.all(Object.values(db).map(close));
    await withConnection(host, sql => sql.query('DROP DATABASE v2_retrieval_acl'));
    await rm(directory, { recursive: true, force: true });
  });
  await withConnection(db.admin, sql => sql.query(`GRANT CREATE ON DATABASE v2_retrieval_acl TO v2_owner;
    GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
  await migrate(db.admin);
  await seedDeployment(db.admin);
  await mkdir(join(directory, 'ledger'), { mode: 0o700 });
  await mkdir(join(directory, 'witness'), { mode: 0o700 });
  const journal = new FileDenialJournal(join(directory, 'ledger'), join(directory, 'witness', 'head.json'), randomBytes(32));
  await journal.initialize();
  await restoreEmptyFixture(db.recovery, db.verifier, journal);
  await retrievalAclCases(t, db, journal);
}
