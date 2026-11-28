import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { BrainSchema } from '../../src/contracts/expansion.ts';
import type { Brain, Document, Grant, GrantRef, Source } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { sameScope } from '../../src/contracts/scope.ts';
import type { Scope } from '../../src/contracts/scope.ts';
import { BrainQueries } from '../../src/persistence/brain.ts';
import type { FileDenialJournal } from '../../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import type { PolicyAdmin } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { gogo, organization, personal, productB } from '../contracts/fixtures.ts';
import { fixtureBroker, fixtureDeployment, provision, resolveFixtureIdentity, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';
import type { S5Database } from './s5-policy.ts';

const purpose = 'verify';
const issuedAt = '2020-01-01T00:00:00Z';
const expiresAt = '2999-01-01T00:00:00Z';
const principalId = (name: string) => 'brain-rls-' + name;
const domains = [
  { name: 'Personal', id: 'personal', scope: personal, kind: 'personal', reader: 'personal-owner', role: 'owner' },
  { name: 'GoGo Labs Company', id: 'company', scope: organization, kind: 'company', reader: 'company-specialist', role: 'specialist' },
  { name: 'GoGo Product', id: 'gogo', scope: gogo, kind: 'product', reader: 'gogo-employee', role: 'employee' },
  { name: 'Product B', id: 'product-b', scope: productB, kind: 'product', reader: 'product-b-external', role: 'external_agent' },
] as const satisfies readonly { name: string; id: string; scope: Scope; kind: Brain['kind']; reader: string;
  role: TenantContext['principal']['role'] }[];

type Domain = typeof domains[number];
const brainId = (domain: Domain) => 'brain-rls-' + domain.id;
const documentId = (domain: Domain) => brainId(domain) + '-document';
const resourceFor = (domain: Domain) => ({ scope: domain.scope, kind: 'brain' as const, resourceId: brainId(domain) });
const rowFor = (domain: Domain) => ({ scope_id: scopeKey(domain.scope), brain_id: brainId(domain), document_id: documentId(domain) });

function session(scope: Scope, name: string, role: TenantContext['principal']['role']) {
  const subject = { actorId: principalId(name), principalId: principalId(name) };
  return createTrustedAdapter(() => ({
    version: 1, channel: role === 'specialist' || role === 'external_agent' ? 'worker' : 'api',
    sessionId: 'session-' + subject.principalId, scopeEpoch: 1, boundScope: scope, authenticatedActorId: subject.actorId,
    selectedPrincipal: { version: 1, scope, subject, role },
  }))(null);
}

const ownerSession = (domain: Domain) => session(domain.scope, domain.id + '-owner', 'owner');

async function seedMember(sql: Sql, context: TenantContext) {
  const { scope, subject, role } = context.principal;
  const owner = role === 'owner';
  await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
    VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scopeKey(scope), subject.principalId, subject.actorId, role, context.scopeEpoch,
    owner ? [purpose, 'access-control'] : [purpose], owner ? ['read', 'command'] : ['read']]);
  await seedFixtureIdentity(sql, context);
}

async function seedAcl(sql: Sql, domain: Domain, reader: TenantContext) {
  const { scope, subject } = reader.principal;
  const prefix = [scopeKey(domain.scope), brainId(domain)];
  const grantee = [scopeKey(scope), subject.principalId, subject.actorId];
  await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$4,$5,$6,1,false)', [...prefix, brainId(domain) + '-source', ...grantee]);
  await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$4,$5,$6,1,false)', [...prefix, documentId(domain), ...grantee]);
}

async function seedBrain(sql: Sql, domain: Domain, owner: TenantContext) {
  const { scope, kind } = domain;
  const id = brainId(domain);
  const ownerPrincipalId = owner.principal.subject.principalId;
  const keyId = id + '-key';
  const brain = BrainSchema.parse({ version: 1, kind, scope, brainId: id, ownerPrincipalId, keyId });
  const digest = sha256(documentId(domain));
  const source: Source = { version: 1, scope, brainId: id, sourceId: id + '-source', sourceRevision: 'rev-1', aclRevision: 1,
    collectorPrincipalId: ownerPrincipalId, digest, observedAt: issuedAt };
  const doc: Document = { version: 1, scope, brainId: id, documentId: documentId(domain), source, digest,
    classification: 'private', freshUntil: expiresAt };
  const prefix = [scopeKey(scope), id];
  await sql.query('INSERT INTO v2.brains(scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
    [...prefix, ownerPrincipalId, keyId, brain]);
  await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [...prefix, source.sourceId, source.sourceRevision, source]);
  await sql.query(`INSERT INTO v2.documents
    (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
    VALUES ($1,$2,$3,$4,$5,1,1,$6,$7,1)`, [...prefix, doc.documentId, source.sourceId, source.sourceRevision, expiresAt, doc]);
  await seedAcl(sql, domain, owner);
}

function readGrant(grantId: string, owner: TenantContext, reader: TenantContext, domain: Domain): Extract<Grant, { kind: 'direct' }> {
  // BrainQueries.documents authorizes the Brain. Document RLS still requires both ACLs.
  return { version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 1, policyVersion: 'brain-rls-policy',
    grantor: owner.principal.subject, grantee: reader.principal.subject, granteeScope: reader.principal.scope,
    capability: { version: 1, capabilityId: grantId, resource: resourceFor(domain), action: 'read', purpose, exportAllowed: false },
    issuedAt, expiresAt, delegationAllowed: false };
}

const deny = { outcome: 'deny', code: 'grant_invalid_or_expired' };
const allow = (domain: Domain) => ({ outcome: 'allow', rows: [rowFor(domain)] });

export async function brainRlsCase(t: TestContext, db: S5Database, journal: FileDenialJournal, admin: PolicyAdmin) {
  const [, company, gogoProduct, b] = domains;
  const refs = new Map<string, GrantRef>();
  const grantKey = (context: TenantContext, scope: Scope, id: string) =>
    JSON.stringify([context.principal.subject.principalId, scopeKey(scope), id]);
  async function grantRead(sql: Sql, grantor: TenantContext, reader: TenantContext, domain: Domain, grantId: string) {
    const grant = readGrant(grantId, grantor, reader, domain);
    await storeGrant(sql, grant, grantor);
    const ref = { grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch };
    refs.set(grantKey(reader, domain.scope, brainId(domain)), ref);
  }
  const seats = [];
  for (const domain of domains) {
    const owner = ownerSession(domain);
    const reader = domain.role === 'owner' ? owner : session(domain.scope, domain.reader, domain.role);
    await provision(db.admin, async sql => {
      await seedMember(sql, owner);
      await seedBrain(sql, domain, owner);
      if (reader !== owner) {
        await seedMember(sql, reader);
        await seedAcl(sql, domain, reader);
      }
      await grantRead(sql, owner, reader, domain, brainId(domain) + '-own-read');
    });
    const context = await resolveFixtureIdentity(db.app, reader, journal);
    assert.deepEqual(context.principal, reader.principal);
    seats.push({ domain, context });
  }
  const companyOwner = await resolveFixtureIdentity(db.app, ownerSession(company), journal);
  await provision(db.admin, async sql => {
    await grantRead(sql, companyOwner, companyOwner, company, brainId(company) + '-owner-read');
  });
  const brainIds = domains.map(brainId);
  const ownership = await withConnection(db.admin, async sql => (await sql.query(`
    SELECT scope_id, brain_id, owner_id, body->>'kind' AS kind FROM v2.brains
    WHERE brain_id = ANY($1::text[]) ORDER BY brain_id`, [brainIds])).rows);
  const expectedOwnership = domains.map(domain => ({ scope_id: scopeKey(domain.scope), brain_id: brainId(domain),
    owner_id: principalId(domain.id + '-owner'), kind: domain.kind })).sort((a, b) => a.brain_id.localeCompare(b.brain_id));
  t.diagnostic(JSON.stringify({ ownership, expected: expectedOwnership }));
  assert.deepEqual(ownership, expectedOwnership);

  const principals = new PrincipalBroker(db.app, journal, fixtureDeployment,
    () => Promise.reject(new Error('Brain RLS contexts are already verified')));
  const queries = new BrainQueries({ gate: new PolicyGate(principals), grant: (context, request) =>
    Promise.resolve(request.operation === 'evidence.read' && request.purpose === purpose
      && request.resource.kind === 'brain'
      ? refs.get(grantKey(context, request.resource.scope, request.resource.resourceId)) : undefined) });
  async function read(context: TenantContext, target: Domain, expected: ReturnType<typeof allow> | typeof deny, phase: string) {
    const actual = await queries.documents(context, purpose, target.scope, brainId(target)).then(
      documents => ({ outcome: 'allow', rows: documents.map(doc => ({
        scope_id: scopeKey(doc.scope), brain_id: doc.brainId, document_id: doc.documentId,
      })) }),
      async (error: unknown) => {
        if (!(error instanceof PolicyDenied)) throw error;
        const { rows } = await withConnection(db.admin, sql => sql.query(
          'SELECT outcome,code FROM v2.policy_decisions WHERE decision_id=$1', [error.decisionId]));
        assert.equal(rows.length, 1, 'BrainQueries denial must persist exactly one receipt');
        return rows[0];
      },
    );
    const cell = { phase, principal: context.principal.subject.principalId, role: context.principal.role,
      selectedScope: scopeKey(context.principal.scope), sessionId: context.sessionId, target: target.name,
      grantRef: refs.get(grantKey(context, target.scope, brainId(target))), expected, actual };
    t.diagnostic(JSON.stringify(cell));
    assert.deepEqual(actual, expected, `${phase}: ${cell.principal} -> ${target.name}`);
  }

  // Keep the raw reads on one backend even when a caller denial discards its connection.
  const broker = fixtureBroker(db.single, journal, true);
  let backendPid: unknown;
  async function raw(context: TenantContext, expectedDomains: readonly Domain[], phase: string) {
    await broker.run(context, { purpose, action: 'read' }, async sql => {
      const { rows: [security] } = await sql.query(`SELECT current_user AS role, pg_backend_pid() AS pid,
        c.relowner = r.oid AS owns_table, r.rolbypassrls AS bypass_rls,
        r.rolsuper AS superuser, c.relrowsecurity AS rls, c.relforcerowsecurity AS forced_rls
        FROM pg_class c JOIN pg_roles r ON r.rolname = current_user WHERE c.oid = 'v2.documents'::regclass`);
      assert.equal(typeof security?.pid, 'number');
      backendPid ??= security?.pid;
      assert.deepEqual(security, { role: 'v2_app', pid: backendPid, owns_table: false, bypass_rls: false,
        superuser: false, rls: true, forced_rls: true });
      const { rows } = await sql.query('SELECT scope_id, brain_id, document_id FROM v2.documents');
      // Discard other S5 fixtures only after PostgreSQL has evaluated the unfiltered SELECT.
      const actual = rows.filter(row => brainIds.some(id => row.brain_id === id))
        .sort((a, b) => String(a.brain_id).localeCompare(String(b.brain_id)));
      const expected = expectedDomains.map(rowFor).sort((a, b) => a.brain_id.localeCompare(b.brain_id));
      const cell = { phase, principal: context.principal.subject.principalId, role: context.principal.role,
        selectedScope: scopeKey(context.principal.scope), security, expected, actual };
      t.diagnostic(JSON.stringify(cell));
      assert.deepEqual(actual, expected, `${phase}: unfiltered SELECT for ${cell.principal}`);
    });
  }

  for (const { domain, context } of seats) {
    await read(context, domain, allow(domain), 'own document');
    for (const target of domains) {
      if (target !== domain) await read(context, target, deny, 'before share');
    }
    await raw(context, [domain], 'before share');
  }

  const gogoReader = seats.find(seat => sameScope(seat.context.principal.scope, gogo))!.context;
  const bReader = seats.find(seat => sameScope(seat.context.principal.scope, productB))!.context;
  await provision(db.admin, async sql => {
    await seedAcl(sql, company, gogoReader);
    await grantRead(sql, companyOwner, gogoReader, company, 'brain-rls-company-share-to-gogo');
  });
  const shareRef = refs.get(grantKey(gogoReader, company.scope, brainId(company)));
  assert.ok(shareRef);

  await read(gogoReader, company, allow(company), 'after share');
  await read(bReader, company, deny, 'after share');
  await raw(gogoReader, [gogoProduct, company], 'after share');
  await raw(bReader, [b], 'after share');

  // CI red control: omit only this call. The next assertion must see the exact Company document.
  await admin.revoke(companyOwner, { grant: shareRef, resource: resourceFor(company) }, 'brain-rls-company-revoke');
  await read(gogoReader, company, deny, 'after revoke');
  await raw(gogoReader, [gogoProduct], 'after revoke');
  await read(companyOwner, company, allow(company), 'after revoke');
  await raw(companyOwner, [company], 'after revoke');
}
