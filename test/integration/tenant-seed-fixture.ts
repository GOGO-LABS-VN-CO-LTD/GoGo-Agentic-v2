// D1 tenant seed shared by PG-A (postgres.test.ts) and the F-05 oracle (brain-f05-stack.ts): scopes, memberships,
// four Brains with their sources/documents/memories/chunks/artifacts, the standard grants, the tool manifest and the
// execution binding. Moved verbatim from postgres.test.ts (decision 6, Refs #576); only the tenant contexts became a
// factory so each importer owns the object it later re-binds.
import { randomBytes } from 'node:crypto';
import { persistenceGoal } from './postgres-persistence-fixture.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext, VerifiedSession } from '../../src/contracts/identity.ts';
import type { Brain, Document, Grant, MemoryRecord, Source } from '../../src/contracts/expansion.ts';
import type { Scope } from '../../src/contracts/scope.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import { scopeKey, scopeParts } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { provision, storeGrant } from './pg-fixture.ts';
import { gogo, organization, personal, productB, planAuthority, planningMetadata, tool, isolation } from '../contracts/fixtures.ts';
export const principals = {
  company: { scope: organization, role: 'admin', actorId: 'company-admin', principalId: 'company-admin' },
  gogo: { scope: gogo, role: 'owner', actorId: 'gogo-member', principalId: 'gogo-member' },
  peer: { scope: gogo, role: 'owner', actorId: 'gogo-peer', principalId: 'gogo-peer' },
  admission: { scope: gogo, role: 'service', actorId: 'gogo-admission', principalId: 'gogo-admission' },
  b: { scope: productB, role: 'employee', actorId: 'product-b-member', principalId: 'product-b-member' },
  personal: { scope: personal, role: 'owner', actorId: 'personal-owner', principalId: 'personal-owner' },
} as const;
export const epoch = 3;
export const planningEvidencePurpose = 'planning-evidence';
export const early = '2020-01-01T00:00:00Z';
export const future = '2999-01-01T00:00:00Z';
export const bytes = Buffer.from('synthetic artifact');
export const fixtureKeys = new Map(['company-key', 'gogo-key', 'b-key', 'personal-key'].map(key => [key, randomBytes(32)]));
export const encryption = new ArtifactEncryption(id => Promise.resolve(fixtureKeys.get(id)));
export const evidence = { evidenceId: 'artifact', revision: 1, digest: sha256(bytes) };
export const workerCookie = 'gogo-worker';
export const authenticate = createTrustedAdapter((name: keyof typeof principals | typeof workerCookie) => {
  const p = principals[name === workerCookie ? 'gogo' : name];
  return { version: 1, channel: name === workerCookie || name === 'admission' ? 'worker' : 'api', scopeEpoch: epoch, sessionId: name,
    boundScope: p.scope, authenticatedActorId: p.actorId, selectedPrincipal: {
      version: 1, scope: p.scope, role: p.role, subject: { actorId: p.actorId, principalId: p.principalId },
    } } satisfies VerifiedSession;
});
export function tenantContexts() {
  return { company: authenticate('company'), gogo: authenticate('gogo'),
    b: authenticate('b'), personal: authenticate('personal'), worker: authenticate(workerCookie), admission: authenticate('admission') };
}
export type TenantContexts = ReturnType<typeof tenantContexts>;
// The grants are built from unbound contexts, exactly as before the move.
const contexts = tenantContexts();

const goal = persistenceGoal;
export const basePlan = planAuthority().plan;
export const plan: PlanVersion = { ...basePlan, requestedBy: goal.owner, revision: 2,
  planning: planningMetadata({ ...basePlan, requestedBy: goal.owner }, goal.environmentId) };

export function direct(grantId: string, owner: TenantContext, grantee: TenantContext, capability: Grant['capability']): Extract<Grant, { kind: 'direct' }> {
  return { version: 1, kind: 'direct', grantId, grantor: owner.principal.subject, grantee: grantee.principal.subject,
    granteeScope: grantee.principal.scope, capability, issuedAt: early, expiresAt: future,
    revision: 2, revokeEpoch: 4, policyVersion: 'fixture-policy', delegationAllowed: false };
}

export const ownerGrant = direct('owner-grant', contexts.gogo, contexts.gogo, {
  version: 1, capabilityId: plan.approvalCapabilityId, action: 'approve', purpose: 'command', exportAllowed: false,
  resource: { ...plan.path, kind: 'approval', resourceId: plan.path.planId, taskId: null },
});
export const toolGrant = direct('worker-grant', contexts.gogo, contexts.gogo, plan.tasks[0]!.allowedActions[0]!.capability);
export const replanGrant = direct('replan-grant', contexts.gogo, contexts.gogo, {
  version: 1, capabilityId: 'replan-capability', action: 'apply_replan', purpose: 'command', exportAllowed: false,
  resource: { scope: gogo, kind: 'plan', resourceId: plan.path.planId },
});

export async function seedBrain(sql: Sql, brain: Brain, owner: TenantContext, readers: TenantContext[],
  { sourceId = 'source', documentId = 'document', memoryId = 'memory', content = bytes, revision = 1 } = {}) {
  const scope = scopeKey(brain.scope);
  const prefix = [scope, brain.brainId];
  const reference = { ...evidence, digest: sha256(content) };
  const source: Source = { version: 1, scope: brain.scope, brainId: brain.brainId, sourceId,
    sourceRevision: 'rev-' + revision, aclRevision: 1, collectorPrincipalId: brain.ownerPrincipalId, digest: reference.digest, observedAt: early };
  const doc: Document = { version: 1, scope: brain.scope, brainId: brain.brainId, documentId, source,
    digest: reference.digest, classification: 'private', freshUntil: future };
  const memory: MemoryRecord = { version: 1, brain, memoryId, revision: 1, ownerPrincipalId: brain.ownerPrincipalId,
    authorPrincipalId: brain.ownerPrincipalId, kind: 'semantic', classification: 'private', verification: { status: 'unverified' },
    document: doc, lineage: [reference], contentRef: reference, recordedAt: early, freshUntil: future, expiresAt: future,
    retentionPolicyId: 'fixture-retention', denyWatermark: 0 };
  await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
    [...prefix, brain.ownerPrincipalId, brain.keyId, brain]);
  await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [...prefix, sourceId, source.sourceRevision, source]);
  await sql.query(`INSERT INTO v2.documents
    (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
    VALUES ($1,$2,$3,$4,$5,1,1,$6,$7,$8)`,
    [...prefix, documentId, sourceId, source.sourceRevision, future, doc, revision]);
  for (const reader of [owner, ...readers]) {
    const key = [scopeKey(reader.principal.scope), reader.principal.subject.principalId, reader.principal.subject.actorId];
    await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$4,$5,$6,1,true)', [...prefix, sourceId, ...key]);
    await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$4,$5,$6,1,true)', [...prefix, documentId, ...key]);
  }
  await sql.query('INSERT INTO v2.memory_identities(scope_id,brain_id,memory_id) VALUES ($1,$2,$3)', [...prefix, memoryId]);
  await sql.query(`INSERT INTO v2.memory_versions
    (scope_id,brain_id,memory_id,revision,document_id,expires_at,tombstoned,body,document_revision)
    VALUES ($1,$2,$3,1,$4,$5,false,$6,$7)`, [...prefix, memoryId, documentId, future, memory, revision]);
  await sql.query(`INSERT INTO v2.chunks VALUES ($1,$2,$3,$4,$5,0,$5,to_tsvector('simple','fixture'),'[1,0]')`,
    [...prefix, documentId, revision, doc.digest]);
  await sql.query("INSERT INTO v2.artifacts VALUES ($1,$2,'artifact',1,$3,$4,$5)",
    [...prefix, reference.digest, await encryption.seal(brain.keyId, content, { scope: brain.scope, brainId: brain.brainId, reference }), brain.keyId]);
  await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,$2,'artifact',1,$1,$2,$3,$4,$5,$6)",
    [...prefix, documentId, source.sourceRevision, doc.digest, revision]);
}

export async function seedTenants(admin: ConnectionPool, contexts: TenantContexts) {
  await provision(admin, async sql => {
    const scopes: Scope[] = [organization, { ...organization, workspaceId: gogo.workspaceId },
      { ...organization, workspaceId: productB.workspaceId }, gogo, productB, personal];
    for (const scope of scopes) await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(scope));
    for (const p of Object.values(principals)) {
      const permissions = p === principals.gogo
        ? ['read','export','goal_read','command','jobs','dispatch','finance'] : ['read','export','goal_read','command','jobs'];
      const purposes = ['command', 'jobs', 'dispatch', 'knowledge', 'access-control'];
      if (p === principals.admission) permissions.push('dispatch');
      if (p === principals.gogo) purposes.push(planningEvidencePurpose, 'planning', 'owner-review', 'verify', 'execution', 'reason');
      if (p === principals.personal || p === principals.b) purposes.push('reason');
      if (p === principals.admission) purposes.push('planning', 'execution');
      await sql.query(`INSERT INTO v2.memberships
        (scope_id,principal_id,actor_id,role,epoch,purposes,privileges) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [scopeKey(p.scope), p.principalId, p.actorId, p.role, epoch, purposes, permissions]);
    }
    await seedBrain(sql, { version: 1, kind: 'company', scope: organization, brainId: 'brain',
      ownerPrincipalId: principals.company.principalId, keyId: 'company-key' }, contexts.company, [contexts.gogo]);
    await seedBrain(sql, { version: 1, kind: 'personal', scope: personal, brainId: 'brain',
      ownerPrincipalId: principals.personal.principalId, keyId: 'personal-key' }, contexts.personal, []);
    await seedBrain(sql, { version: 1, kind: 'product', scope: gogo, brainId: 'brain',
      ownerPrincipalId: principals.gogo.principalId, keyId: 'gogo-key' }, contexts.gogo, []);
    await seedBrain(sql, { version: 1, kind: 'product', scope: productB, brainId: 'brain',
      ownerPrincipalId: principals.b.principalId, keyId: 'b-key' }, contexts.b, []);
    for (const action of ['read', 'export']) await storeGrant(sql, direct('company-' + action, contexts.company, contexts.gogo, {
      version: 1, capabilityId: 'company-standard', action, purpose: 'knowledge', exportAllowed: action === 'export',
      resource: { scope: organization, kind: 'document', resourceId: 'document' },
    }), contexts.company);
    await storeGrant(sql, ownerGrant, contexts.gogo);
    await storeGrant(sql, toolGrant, contexts.gogo);
    await storeGrant(sql, replanGrant, contexts.gogo);
    const key = [scopeKey(gogo), tool.manifestId, tool.manifestVersion];
    await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)', [...key, canonicalDigest(tool), tool]);
    await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)', key);
    await sql.query('INSERT INTO v2.execution_bindings VALUES ($1,$2,$3,$4,$5,$6,$7)',
      [scopeKey(gogo), isolation.queueId, isolation.credentialId, isolation.repositoryId, isolation.worktreeId, isolation.leaseId, isolation]);
  });
}
