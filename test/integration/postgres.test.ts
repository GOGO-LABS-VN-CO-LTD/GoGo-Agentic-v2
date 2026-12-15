import { schedulerClaimCases, schedulerFixture } from './scheduler-claim.ts';
import { Scheduler } from '../../src/scheduler/claim.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import type { PgContainer } from './pg-fixture.ts';
import { sourceRevocationCases } from './source-revocation.ts';
import { goalEvidenceProofCases } from './goal-evidence-proof.ts';
import { planSourceCases } from './plan-source.ts';
import { copiedStateRehearsalCases } from './copied-state-rehearsal.ts';
import { githubEffectGuardCases } from './github-effect-guard.ts';
import { untrustedInputCases } from './untrusted-input.ts';
import { findingClosureCases } from './finding-closure.ts';
import { successorCriticCases } from './successor-critic.ts';
import { rootlessPublishPortCase } from './rootless-publish-port.ts';
import { LegacyContextCollectorFixture as ContextCollector, LegacyCommandsFixture as Commands, LegacyOwnerReviewFixture as OwnerReview, LegacyBrainQueriesFixture as BrainQueries, LegacyReasoningStoreFixture as ReasoningStore } from '../fixtures/legacy-ingress.ts';
import { BrainQueries as PolicyBrainQueries } from '../../src/persistence/brain.ts';
import { Commands as PolicyCommands } from '../../src/persistence/commands.ts';
import { OwnerReview as PolicyOwnerReview } from '../../src/planning/review-ingress.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { goalResource, ingressRequest, operationRegistry } from '../../src/persistence/ingress-policy.ts';
import { readTrace } from '../../src/persistence/trace-readback.ts';
import { mapV1Acl, rolePolicyDigest } from '../../src/contracts/policy.ts';
import assert from 'node:assert/strict';
import type { Client } from '@temporalio/client';
import { fork } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { requireReplanReconciliation } from '../../src/persistence/replan.ts';
import { ArtifactEvidenceReader, goalArtifactCollector, registerGoalArtifact } from '../../src/context/artifacts.ts';
import type { GoalArtifactAccess } from '../../src/context/artifacts.ts';
import { provenanceManifest, registeredEvidence } from '../../src/context/collection.ts';
import type { DenialReceipt, EvidenceBinding, ScopedEvidence } from '../../src/context/collection.ts';
import { canonicalDigest, canonicalize, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext, VerifiedSession } from '../../src/contracts/identity.ts';
import type { Brain, Document, Grant, GrantRef, MemoryRecord, Source } from '../../src/contracts/expansion.ts';
import { BrainSchema } from '../../src/contracts/expansion.ts';
import { EvidenceRefSchema } from '../../src/contracts/scope.ts';
import type { GoalPath, Scope } from '../../src/contracts/scope.ts';
import { ApprovalSchema, DeliveryAttemptSchema } from '../../src/contracts/domain.ts';
import type { Approval, DeliveryAttempt, Event, Finding, Goal, PlanVersion, ReplanDecision } from '../../src/contracts/domain.ts';
import type { ReplanCompletion, ReplanEvidence } from '../../src/contracts/replan.ts';
import { REPLAN_BUDGET, taskInputDigest } from '../../src/planning/replan.ts';
import type { UsageInvocation, UsageLedgerRecord } from '../../src/contracts/usage.ts';
import { apiReserveMicros, BenchmarkLedger, reserveG3 } from '../../src/persistence/benchmark.ts';
import { bindTenantSettings, ConnectionBroker, migrate, migrations, migrationsFrom, postgresPool, scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import { PostgresBrainAudit } from '../../src/persistence/brain-audit.ts';
import { importV1Goal } from '../../src/persistence/v1-import.ts';
import type { BrainTurnOutcome } from '../../src/brain/activity.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { deliverNext, loadPlan, lockGoal, workflowKey } from '../../src/persistence/commands.ts';
import type { Command, CommandAuthority } from '../../src/persistence/commands.ts';
import { ReviewTicket } from '../../src/planning/owner-review.ts';
import { judgeInstruction, judgeTransportDigest, openRouterJudge } from '../../tools/benchmark-judge.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import type { BrainPorts } from '../../src/reasoning/root.ts';
import { dimensions, rubric } from '../../src/planning/benchmark-corpus.ts';
import type { BlindPair } from '../../src/planning/benchmark.ts';
import { gogoGoal, telegramReview } from '../../src/planning/review-ingress.ts';
import { ArtifactEncryption, readArtifact } from '../../src/persistence/brain.ts';
import { readMemoryVersion } from '../../src/persistence/memory.ts';
import { FileDenialJournal, genesis, Recovery } from '../../src/persistence/journal.ts';
import type { Denial } from '../../src/persistence/journal.ts';
import { PolicyAdmin, PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { restoreEmptyFixture } from './brain-inventory-fixture.ts';
import { g5EntryMigrationCut, g5EntryVariants } from './g5-entry.ts';
import type { G5EntryInput } from './fixtures/g5-entry-worker.ts';
import { policyPool, policyServiceCases } from './policy-services.ts';
import { assertRawGrantRefused, productBCliCase } from './s4a-ingress.ts';
import { goalCliReleaseCase, goalCliStartupCases, ownerGoalCliCase, productBGoalCliCase, requestIdentityCliCase, runCheckpointCliCase, withGoalCliDatabase } from './goal-cli.ts';
import { s5PolicyCases } from './s5-policy.ts';
import { toolEntitlementCases } from './tool-entitlement.ts';
import { handoffBindPostgresCase } from './handoff-bind.ts';
import { traceReadbackCases } from './trace-readback.ts';
import { handoffTraceCase } from './handoff-trace.ts';
import { brainSnapshotCases } from './brain-snapshots.ts';
import { usageReportCases } from './usage-report.ts';
import { routeUsageCases } from './route-usage.ts';
import { financeScopeCases } from './finance-scope.ts';
import { s6a1BrainCases } from './s6a1-brain.ts';
import { retrievalAclPostgresSuite } from './retrieval-acl.ts';
import { brainProviderRegistryCases } from './brain-provider-registry.ts';
import { ingressOpenApiCases } from './ingress-ipc-fixture.ts';
import { brainRegistryRecoveryCases } from './brain-registry-recovery.ts';
import { Effects, reconcileTaskResource } from '../../src/persistence/effects.ts';
import { CritiqueReply, critiqueRequests, PlanCritic } from '../../src/planning/critique.ts';
import { critiqueEntryKey, critiqueEvidenceReader, PostgresCritiqueLedger } from '../../src/planning/critique-ledger.ts';
import type { CritiqueEntry, PlanReviewAuthority } from '../../src/planning/critique-ledger.ts';
import { attestCritique } from '../../src/planning/critique-attestation.ts';
import { challenger, clearCritique, confirmedCritique, fixtureAuthor, fixtureReview, independentCritique, seedPlanCritique } from '../fixtures/critique.ts';
import { assembleCandidates, revalidateCandidateEvidence } from '../../src/planning/candidates.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import { EMPTY_SCRATCH, GRAPH_VERSION } from '../../src/reasoning/graph.ts';
import { checkpointRef, Checkpoint, LaunchArguments } from '../../src/reasoning/store.ts';
import { g2DatabaseCases, launcherEnvironment, launcherFixture } from './g2-regressions.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { reduce } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { gogo, organization, personal, productB, planAuthority, planningMetadata, model, tool, isolation, args,
  effectAuthority, grant, worker } from '../contracts/fixtures.ts';
import { legacyPlanText, legacyVectors } from '../contracts/legacy-vectors.ts';
import { pgPilotCases } from './g5-pilot.ts';
import { withPilotTopology } from './temporal-topology.ts';
import { testOutboxClaims } from './e02-claims.test.ts';
import type { DispatchWorkerInput } from './fixtures/dispatch-worker.ts';
import { applyHistoricalMigrations, assertPolicyDenial, resolveFixtureIdentity, seedFixtureIdentity, fixtureBroker, fixtureEffectsPolicy, storeEffectGrant, bootstrap, fixtureDeployment, fixturePolicyDigest, seedDeployment, startPostgres, PG_PREPARED_CAPACITY, PGVECTOR_IMAGE, fixtureDispatchCheck, provision, storeGrant } from './pg-fixture.ts';
import { closeWindow, openWindow, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { address, RecordingTelegram, replaySession } from '../fixtures/telegram-review.ts';
import copiedState from '../fixtures/g1-5/copied-state.manifest.json' with { type: 'json' };
import archivedV1Journal from '../fixtures/g1-5/v1-journal.json' with { type: 'json' };

function latch() {
  let open!: () => void;
  const wait = new Promise<void>(resolve => { open = resolve; });
  return { wait, open };
}

async function within<T>(work: Promise<T>, message: string, milliseconds = 2_000): Promise<T> {
  const timer = new AbortController();
  try {
    return await Promise.race([
      work,
      delay(milliseconds, undefined, { signal: timer.signal }).then(() => assert.fail(message)),
    ]);
  } finally {
    timer.abort();
  }
}

function pauseCallback<T>(run: (pause: () => Promise<void>) => Promise<T>) {
  const entered = latch();
  const resume = latch();
  const result = run(async () => {
    entered.open();
    await resume.wait;
  });
  const pending = Promise.race([
    entered.wait,
    result.then(() => assert.fail('operation finished before entering its callback')),
  ]);
  return { pending, result, resume: resume.open };
}

void test('PostgreSQL container builder receives 1 vCPU and 1 GiB', async () => {
  const quotas: { cpu: number; memory: number }[] = [];
  const builder: PgContainer = {
    withDatabase() { return this; },
    withResourcesQuota(quota) { quotas.push(quota); return this; },
    start() { return Promise.resolve({ getConnectionUri: () => '', stop: () => Promise.resolve() }); },
  };
  await startPostgres(builder);
  assert.deepEqual(quotas, [{ cpu: 1, memory: 1 }]);
});

const principals = {
  company: { scope: organization, role: 'admin', actorId: 'company-admin', principalId: 'company-admin' },
  gogo: { scope: gogo, role: 'owner', actorId: 'gogo-member', principalId: 'gogo-member' },
  peer: { scope: gogo, role: 'owner', actorId: 'gogo-peer', principalId: 'gogo-peer' },
  admission: { scope: gogo, role: 'service', actorId: 'gogo-admission', principalId: 'gogo-admission' },
  b: { scope: productB, role: 'employee', actorId: 'product-b-member', principalId: 'product-b-member' },
  personal: { scope: personal, role: 'owner', actorId: 'personal-owner', principalId: 'personal-owner' },
} as const;
const epoch = 3;
const planningEvidencePurpose = 'planning-evidence';
const early = '2020-01-01T00:00:00Z';
const future = '2999-01-01T00:00:00Z';
const bytes = Buffer.from('synthetic artifact');
const fixtureKeys = new Map(['company-key', 'gogo-key', 'b-key', 'personal-key'].map(key => [key, randomBytes(32)]));
const encryption = new ArtifactEncryption(id => Promise.resolve(fixtureKeys.get(id)));
const evidence = { evidenceId: 'artifact', revision: 1, digest: sha256(bytes) };
const path = { scope: gogo, goalId: 'goal-1' };
const siblingPath = { ...path, goalId: 'sibling-goal' };
const workerCookie = 'gogo-worker';
const authenticate = createTrustedAdapter((name: keyof typeof principals | typeof workerCookie) => {
  const p = principals[name === workerCookie ? 'gogo' : name];
  return { version: 1, channel: name === workerCookie || name === 'admission' ? 'worker' : 'api', scopeEpoch: epoch, sessionId: name,
    boundScope: p.scope, authenticatedActorId: p.actorId, selectedPrincipal: {
      version: 1, scope: p.scope, role: p.role, subject: { actorId: p.actorId, principalId: p.principalId },
    } } satisfies VerifiedSession;
});
const contexts = { company: authenticate('company'), gogo: authenticate('gogo'),
  b: authenticate('b'), personal: authenticate('personal'), worker: authenticate(workerCookie), admission: authenticate('admission') };

const goal: Goal = { version: 1, path, environmentId: 'dev-fixture', owner: contexts.gogo.principal.subject,
  phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Copied Goal fixture', createdAt: early };
const basePlan = planAuthority().plan;
const plan: PlanVersion = { ...basePlan, requestedBy: goal.owner, revision: 2,
  planning: planningMetadata({ ...basePlan, requestedBy: goal.owner }, goal.environmentId) };
const goalKey = [scopeKey(gogo), path.goalId];
const replacementPath = { ...plan.path, planId: 'replanned' };
let replacementPlan: PlanVersion = { ...plan, path: replacementPath, revision: 7, scopeEpoch: epoch + 1,
  planning: { ...plan.planning, parent: { planId: plan.path.planId, revision: plan.revision, digest: planDigest(plan) } },
  tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...replacementPath } })),
};
const control = { purpose: 'command', action: 'read' } as const;
const read = { purpose: 'knowledge', action: 'read' } as const;
const inspect = (pool: ConnectionPool, work: (sql: Sql) => Promise<unknown>) => withConnection(pool, work);

function commandFields(commandId: string, expectedRevision: number, eventId = commandId) {
  return { path, commandId, eventId, expectedRevision, correlationId: 'copy-trace' };
}

function direct(grantId: string, owner: TenantContext, grantee: TenantContext, capability: Grant['capability']): Extract<Grant, { kind: 'direct' }> {
  return { version: 1, kind: 'direct', grantId, grantor: owner.principal.subject, grantee: grantee.principal.subject,
    granteeScope: grantee.principal.scope, capability, issuedAt: early, expiresAt: future,
    revision: 2, revokeEpoch: 4, policyVersion: 'fixture-policy', delegationAllowed: false };
}

const ownerGrant = direct('owner-grant', contexts.gogo, contexts.gogo, {
  version: 1, capabilityId: plan.approvalCapabilityId, action: 'approve', purpose: 'command', exportAllowed: false,
  resource: { ...plan.path, kind: 'approval', resourceId: plan.path.planId, taskId: null },
});
const toolGrant = direct('worker-grant', contexts.gogo, contexts.gogo, plan.tasks[0]!.allowedActions[0]!.capability);
const replanGrant = direct('replan-grant', contexts.gogo, contexts.gogo, {
  version: 1, capabilityId: 'replan-capability', action: 'apply_replan', purpose: 'command', exportAllowed: false,
  resource: { scope: gogo, kind: 'plan', resourceId: plan.path.planId },
});
const grantSnapshot = {
  version: 1 as const, now: early, policyVersion: ownerGrant.policyVersion, denyWatermark: 0,
  replayedDenyWatermark: 0, grants: [ownerGrant, toolGrant, replanGrant], revokedGrantIds: [],
};

async function seedBrain(sql: Sql, brain: Brain, owner: TenantContext, readers: TenantContext[],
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

async function seed(admin: ConnectionPool) {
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

function contextFixture(broker: ConnectionBroker, path: GoalPath, scopes: Scope[], prefix = 'company-', purpose = 'knowledge', refs = [evidence]) {
  const origin = { kind: 'source', locator: 'private-fixture', sourceRevision: 'rev-1' } as const;
  const receipts: DenialReceipt[] = [];
  const reader = new ArtifactEvidenceReader(encryption.open.bind(encryption));
  const company = (action: 'read' | 'export') => ({
    grant: { grantId: prefix + action, revision: 2, revokeEpoch: 4 },
    kind: 'document' as const, resourceId: 'document',
  });
  const entries = scopes.flatMap(scope => refs.map(ref => {
    const binding: EvidenceBinding = {
      path, evidence: { scope, brain: 'brain', ref }, origin, adapterId: 'pg-artifact',
      read: scope === organization ? company('read') : null, export: scope === organization ? company('export') : null,
    };
    return { binding, reader };
  }));
  const api = new ContextCollector(broker, { read: purpose, export: purpose }, registeredEvidence(entries),
    receipt => receipts.push(receipt));
  return { api, receipts };
}

function initialOrder(target: GoalPath): Snapshot {
  return {
    goal: workflowKey(goal.environmentId, target), reasoningQueue: '', lineage: randomUUID(),
    cursor: { sequence: 0, token: null }, phase: 'intake', wait: null, admission: false, reasoning: false,
    pausedFrom: null, fence: false, pending: null, wake: 0,
  };
}
const mainOrder = initialOrder(path);
const checkMainDispatch = fixtureDispatchCheck(mainOrder);

async function orderThrough(broker: ConnectionBroker, commands: Commands, sequence: number, orderState = mainOrder, workerContext = contexts.worker) {
  const order = new GoalOrder(broker, workerContext, gogo, commands);
  const lineage = orderState.lineage ?? assert.fail('missing fixture lineage');
  const ref = { goal: orderState.goal, lineage };
  while (orderState.cursor.sequence < sequence) {
    const pending = await order.poll({ ref, cursor: orderState.cursor });
    if (pending.kind !== 'event') assert.fail('committed event missing');
    const next = reduce(orderState, pending.control);
    const result = await order.commit({ ref, before: orderState.cursor, pending, phase: next.phase,
      wait: next.wait, admission: next.admission });
    if (result.kind !== 'ok') assert.fail('fixture sequence fenced');
    Object.assign(orderState, next, { cursor: result.cursor });
  }
  return { lineage, sequence, token: orderState.cursor.token };
}

const optedIn = process.env.V2_PG_IT === '1';
const admissionGuest = process.platform === 'linux' && process.env.HOME === '/home/admission' &&
  process.env.DOCKER_HOST === 'unix:///run/user/1000/docker.sock';
if (admissionGuest) {
  void test('#391 RootlessKit publishes PostgreSQL outside the client port range', {
    skip: !optedIn,
    timeout: 150_000,
  }, rootlessPublishPortCase);
}

void test('#270 Goal release protects the compiled binding and reports private diagnostics', { timeout: 40_000 }, goalCliReleaseCase);
void test('#270 Goal executable requires host binding and explicit scope', { timeout: 20_000 }, goalCliStartupCases);

void test('#244 PG17 blank runtime commission and read-only doctor', {
  skip: !optedIn, timeout: 180_000,
}, t => withPilotTopology(t, ctx => pgPilotCases(t, ctx.admin, ctx.files, ctx.temporal)));

const { g5PilotDispatchCase, slotAPublicationCases } = await import('./g5-pilot-dispatch.ts');
for (const boundary of slotAPublicationCases) {
  void test('#288 G5 publication via worker entry and Owner CLI: ' + boundary, {
    skip: !optedIn, timeout: 240_000,
  }, t => g5PilotDispatchCase(t, false, false, undefined, boundary));
}

void test('PostgreSQL + pgvector persistence and restore', {
  skip: optedIn ? false : 'Set V2_PG_IT=1 or run npm run test:it on the DEV Docker host',
  timeout: 15 * 60_000,
}, async t => {
  const container = await startPostgres(undefined, true);
  const active = new Map<ConnectionPool, { label: string; max: number }>();
  async function close(pool: ConnectionPool) {
    await pool.end();
    active.delete(pool);
  }
  t.after(async () => {
    const results = await Promise.allSettled(Array.from(active.keys(), close));
    await container.stop();
    const failures = results.filter(result => result.status === 'rejected');
    if (failures.length) {
      throw new AggregateError(failures.map((result): unknown => result.reason), 'PostgreSQL pool teardown failed');
    }
  });
  const temporary = await mkdtemp(join(tmpdir(), 'v2-pg-it-'));
  t.after(() => rm(temporary, { recursive: true, force: true }));
  const ledgerDir = join(temporary, 'journal');
  const witnessDir = join(temporary, 'witness');
  await mkdir(ledgerDir, { mode: 0o700 });
  await mkdir(witnessDir, { mode: 0o700 });
  const journal = new FileDenialJournal(ledgerDir, join(witnessDir, 'head.json'), randomBytes(32));
  await journal.initialize();

  await t.test('D2b-2 ingress mTLS Unix socket and IPv4 OpenAPI', { timeout: 30_000 }, ingressOpenApiCases);
  const containerUri = new URL(container.getConnectionUri());
  if (containerUri.hostname === 'localhost') containerUri.hostname = '127.0.0.1';
  const pg17Gate = postgresPool(containerUri.href, 1);
  try {
    await withConnection(pg17Gate, async sql => {
      const version = Number((await sql.query('SHOW server_version_num')).rows[0]?.server_version_num);
      const capacity = Number((await sql.query('SHOW max_prepared_transactions')).rows[0]?.max_prepared_transactions);
      assert.ok(version >= 170000 && version < 180000, 'dispatch fixture requires PostgreSQL 17');
      assert.equal(capacity, PG_PREPARED_CAPACITY);
      assert.match(PGVECTOR_IMAGE, /^pgvector\/pgvector:0\.8\.1-pg17@sha256:[0-9a-f]{64}$/);
      t.diagnostic(`2PC fixture image=${PGVECTOR_IMAGE} postgres=${version} capacity=${capacity}`);
    });
  } finally {
    await pg17Gate.end();
  }

  function databaseUri(db: string, user?: 'app' | 'runtime_admin' | 'recovery' | 'route_writer' | 'credential_writer' | 'brain_broker' | 'brain_ingress' | 'brain_inventory_verifier', applicationName?: string) {
    const url = new URL(containerUri);
    url.pathname = '/' + db;
    if (user) {
      url.username = 'v2_' + user + '_fixture';
      url.password = 'v2-' + user + '-fixture';
    }
    if (applicationName) url.searchParams.set('application_name', applicationName);
    return url.toString();
  }
  function pool(db = 'test', user?: 'app' | 'runtime_admin' | 'recovery' | 'route_writer' | 'credential_writer' | 'brain_broker' | 'brain_ingress' | 'brain_inventory_verifier', max = 1, applicationName?: string,
    options?: Parameters<typeof postgresPool>[2]) {
    const label = `${db}/${user ?? 'admin'}${applicationName ? `/${applicationName}` : ''}`;
    try {
      const result = postgresPool(databaseUri(db, user, applicationName), max, options);
      active.set(result, { label, max });
      return result;
    } catch (error) {
      if (!(error instanceof Error) || error.message !== 'invalid_pool_cap') throw error;
      const reservations = [...active.values()];
      const total = reservations.reduce((sum, pool) => sum + pool.max, 0);
      const details = reservations.map(pool => `${pool.label}=${pool.max}`).join(', ');
      throw new Error(`invalid_pool_cap: ${label} requested ${max}; tracked total ${total} + ${max} = ${total + max} (${details})`, { cause: error });
    }
  }
  let host = pool('postgres');
  const admin = pool();
  let app = pool('test', 'app', 2);
  let recoveryPool = pool('test', 'recovery');
  let runtimeAdmin = pool('test', 'runtime_admin', 2);
  await bootstrap(admin);
  await t.test('#415/A-01 dispatched pilot turns keep their slot', { timeout: 480_000 }, async t => {
    const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
    await g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'lost', undefined, false, 'A-01');
    await g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'critic-lost', undefined, false, 'A-01');
    await withGoalCliDatabase(host, databaseUri('postgres'), async db => {
      await applyHistoricalMigrations(db, '0076_builder_usage_record_link.sql');
      const history = () => withConnection(db, sql => sql.query('SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal'));
      const before = (await history()).rows;
      await migrate(db);
      const after = (await history()).rows;
      assert.deepEqual(after.slice(0, before.length), before);
      assert.deepEqual(after.slice(before.length).map(row => row.name), [...migrationsFrom('0077_g5_dml_authority.sql')]);
      await migrate(db);
      assert.deepEqual((await history()).rows, after);
    }, true);
  });
  await t.test('#415/A-04 authenticated pre-start readback controls critic retirement', { timeout: 480_000 }, async t => {
    const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
    await g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'critic-final-evidence', undefined, false, 'A-04');
    await g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'critic-prestart-retry');
  });
  await t.test('#441/A-03 transition receipt writes require the pilot provision login', async () => {
    await withGoalCliDatabase(host, databaseUri('postgres'), async db => {
      await applyHistoricalMigrations(db, '0082_g5_pilot_root_grants.sql');
      const deployment = () => withConnection(db, sql => sql.query('SELECT * FROM v2.deployment'));
      const before = (await deployment()).rows;
      await migrate(db);
      assert.deepEqual((await deployment()).rows, before);
      assert.equal(await withConnection(db, async sql => (await sql.query('SELECT 1 FROM v2.deployment_transition_receipts')).rowCount), 0);
    }, true);
    const attempt = (sql: Sql) => sql.query(`INSERT INTO v2.deployment_transition_receipts
      (environment_id,nonce,receipt_id,from_policy_digest,to_policy_digest) VALUES ($1,$2,$3,$4,$5)`,
    ['dev-fixture', 'unauthorized', 'a'.repeat(64), 'b'.repeat(64), 'c'.repeat(64)]);
    await assert.rejects(withConnection(app, attempt), { code: '42501' });
    await assert.rejects(provision(admin, async sql => { await attempt(sql); }), { code: '42501' });
    await assert.rejects(withConnection(app, sql => sql.query('SELECT v2.freeze_deployment_transition_baseline()')), { code: '42501' });
    assert.equal(await withConnection(admin, async sql => (await sql.query('SELECT 1 FROM v2.deployment_transition_receipts')).rowCount), 0);
  });
  await t.test('#350/A-01 Telegram checkpoint baseline requires the pilot provision login', async () => {
    const read = (sql: Sql) => sql.query('SELECT * FROM v2.telegram_transition_checkpoint($1,$2)',
      ['g5-macmini-pilot', 'organization|gogo-labs|agentic-v2|g5-sandbox']);
    const freeze = (sql: Sql) => sql.query('SELECT v2.freeze_telegram_transition_baseline()');
    await assert.rejects(withConnection(app, read), { code: '42501' });
    await assert.rejects(withConnection(app, freeze), { code: '42501' });
    await provision(admin, async sql => { assert.deepEqual((await read(sql)).rows, []); });
    await assert.rejects(provision(admin, async sql => { await freeze(sql); }), { code: '42501' });
  });
  await t.test('#450/A-02 pre-plan close SQL requires the pilot control login', async () => {
    const args = ['pilot/product', 'old-pilot-goal', 'a'.repeat(64)];
    const check = (sql: Sql) => sql.query('SELECT v2.check_preplan_goal_close($1,$2,$3,true) AS allowed', args);
    assert.deepEqual((await withConnection(app, check)).rows, [{ allowed: false }]);
    await assert.rejects(provision(admin, async sql => { await check(sql); }), { code: '42501' });
    await assert.rejects(withConnection(app, sql => sql.query('UPDATE v2.goal_heads SET preplan_close_digest=$1', [args[2]])),
      { code: '42501' });
    const issue = (sql: Sql) => sql.query('SELECT v2.resolve_preplan_close_grant($1,$2,$3,$4,$5,$6,true,NULL) AS grant',
      [args[0], args[1], {}, {}, args[2], 'policy']);
    assert.deepEqual((await withConnection(app, issue)).rows, [{ grant: null }]);
    await assert.rejects(provision(admin, async sql => { await issue(sql); }), { code: '42501' });
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT
      to_regprocedure('v2.resolve_preplan_close_grant(text,text,jsonb,jsonb,v2.digest,text,boolean)') IS NULL AS old_entry_removed,
      has_function_privilege('v2_app','v2.preplan_close_attestation(jsonb,v2.digest)','EXECUTE') AS app_attests,
      has_function_privilege('v2_provision','v2.preplan_close_attestation(jsonb,v2.digest)','EXECUTE') AS provision_attests,
      has_table_privilege('v2_app','v2.preplan_close_attestation_key','SELECT') AS app_reads_key,
      has_table_privilege('v2_provision','v2.preplan_close_attestation_key','SELECT') AS provision_reads_key`));
    assert.deepEqual(rows, [{ old_entry_removed: true, app_attests: false, provision_attests: true,
      app_reads_key: false, provision_reads_key: false }]);
  });
  await t.test('#454/A-01 caller grant receipts require the pilot provision login', async () => {
    const insert = (sql: Sql) => sql.query(`INSERT INTO v2.caller_grant_reissue_receipts
      (environment_id,nonce,scope_id,goal_id,transition_receipt_id,proof_digest,predecessor_control,predecessor_read,body)
      VALUES ('dev-fixture','unauthorized','organization|pilot|work|product','goal',$1,$2,'control','read','{}')`,
    ['a'.repeat(64), 'b'.repeat(64)]);
    await assert.rejects(withConnection(app, insert), { code: '42501' });
    await assert.rejects(provision(admin, async sql => { await insert(sql); }), { code: '42501' });
    await assert.rejects(withConnection(runtimeAdmin, insert), { code: '42501' });
    assert.equal(await withConnection(admin, async sql =>
      (await sql.query('SELECT 1 FROM v2.caller_grant_reissue_receipts')).rowCount), 0);
  });
  await t.test('#454/A-02 create predecessor migration preserves historical caller receipts', async () => {
    await withGoalCliDatabase(host, databaseUri('postgres'), async db => {
      await applyHistoricalMigrations(db, '0087_caller_grant_reissue.sql');
      const query = (statement: string, args: unknown[] = []) => withConnection(db, sql => sql.query(statement, args));
      const scope = scopeKey(goal.path.scope);
      const transition = 'a'.repeat(64);
      await query(`INSERT INTO v2.scopes (root_kind,root_id,workspace,product)
        VALUES ($1,$2,'',''),($1,$2,$3,''),($1,$2,$3,$4)`, scopeParts(goal.path.scope));
      await query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,'owner',1,ARRAY['planning']::v2.id[],ARRAY['command'])`,
      [scope, goal.owner.principalId, goal.owner.actorId]);
      await query('INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)',
        [scope, goal.path.goalId, goal.owner.principalId, goal.owner.actorId, goal]);
      await query(`INSERT INTO v2.deployment_transition_receipts
        (environment_id,nonce,receipt_id,from_policy_digest,to_policy_digest) VALUES ($1,'transition',$2,$3,$4)`,
      [goal.environmentId, transition, 'b'.repeat(64), 'c'.repeat(64)]);
      await query(`INSERT INTO v2.grant_epochs SELECT $1,grant_id,1,0,'policy'
        FROM unnest($2::text[]) AS grant_id`, [scope, ['old-control', 'old-read', 'control', 'read', 'create', 'next-control', 'next-read']]);
      const refs = (create?: string) => ({
        'goal.control.owner': { grantId: 'old-control', revision: 1, revokeEpoch: 0 },
        'goal.read': { grantId: 'old-read', revision: 1, revokeEpoch: 0 },
        ...(create && { 'goal.create': { grantId: create, revision: 1, revokeEpoch: 0 } }),
      });
      const legacy = { claims: { predecessors: refs() }, grants: refs(), successors: refs() };
      await query(`INSERT INTO v2.caller_grant_reissue_receipts
        (environment_id,scope_id,goal_id,transition_receipt_id,nonce,proof_digest,predecessor_control,predecessor_read,body)
        VALUES ($1,$2,$3,$4,'legacy',$5,'old-control','old-read',$6)`,
      [goal.environmentId, scope, goal.path.goalId, transition, 'd'.repeat(64), legacy]);
      const read = () => query('SELECT nonce,body,predecessor_create FROM v2.caller_grant_reissue_receipts ORDER BY nonce');
      await migrate(db);
      assert.deepEqual((await read()).rows, [{ nonce: 'legacy', body: legacy, predecessor_create: null }]);
      const insert = (nonce: string, create: string | null, bodyCreate = create, later = false) => {
        const control = later ? 'next-control' : 'control';
        const read = later ? 'next-read' : 'read';
        const bindings = { ...refs(bodyCreate ?? undefined), 'goal.control.owner': { grantId: control }, 'goal.read': { grantId: read } };
        return query(`INSERT INTO v2.caller_grant_reissue_receipts
          (environment_id,scope_id,goal_id,transition_receipt_id,nonce,proof_digest,predecessor_control,predecessor_read,predecessor_create,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [goal.environmentId, scope, goal.path.goalId, transition, nonce, canonicalDigest(nonce), control, read, create,
          { claims: { predecessors: bindings }, grants: bindings, successors: bindings }]);
      };
      await assert.rejects(insert('unmatched', 'create', null), { code: '23514' });
      await assert.rejects(insert('null-mixed', null, 'create'), { code: '23514' });
      await assert.rejects(insert('missing-epoch', 'missing'), { code: '23503' });
      await insert('current', 'create');
      await assert.rejects(insert('spent-create', 'create', 'create', true), { code: '23505' });
      await migrate(db);
      assert.deepEqual((await read()).rows.map(row => [row.nonce, row.predecessor_create]), [['current', 'create'], ['legacy', null]]);
    }, true);
  });
  await t.test('#376 explicit request identity and legacy migration through Goal CLI', { timeout: 180_000 }, () =>
    withGoalCliDatabase(host, databaseUri('postgres'), async (db, uri) => {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      await requestIdentityCliCase(db, { postgresUri: uri(databaseUri('postgres', 'app')), head: genesis });
    }, true));
  await t.test('#378 verifiable pilot run checkpoints through Goal CLI', { timeout: 180_000 }, () =>
    withGoalCliDatabase(host, databaseUri('postgres'), async (db, uri) => {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      await runCheckpointCliCase(db, { postgresUri: uri(databaseUri('postgres', 'app')), head: genesis });
    }, true));
  await t.test('#381 pilot checkpoint keeps legacy turn refs through attempt migration', { timeout: 180_000 }, () =>
    withGoalCliDatabase(host, databaseUri('postgres'), async (db, uri) => {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      await runCheckpointCliCase(db, { postgresUri: uri(databaseUri('postgres', 'app')), head: genesis }, 'legacy-upgrade');
    }, true));
  await t.test('#383 pilot checkpoint reads both reasoning generations', { timeout: 180_000 }, () =>
    withGoalCliDatabase(host, databaseUri('postgres'), async (db, uri) => {
      await withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      await runCheckpointCliCase(db, { postgresUri: uri(databaseUri('postgres', 'app')), head: genesis }, 'successor-generation');
    }, true));
  await seed(admin);
  const recovery = () => new Recovery(recoveryPool, journal);
  let broker = fixtureBroker(app, journal);
  const restoreMain = async (db: string, reconcile?: (head: Awaited<ReturnType<typeof journal.head>>) => Promise<void>,
    afterEntry?: (sequence: number) => Promise<void>) => {
    const verifier = pool(db, 'brain_inventory_verifier');
    try { await restoreEmptyFixture(recoveryPool, verifier, journal, reconcile, afterEntry); }
    finally { await close(verifier); }
  };
  await restoreMain('test', head => Promise.resolve(assert.equal(head.sequence, 0)));
  await schedulerClaimCases(t, admin, app, journal);
  await (await import('./skill-version.ts')).skillVersionCases(t, admin, app, journal);
  await planSourceCases(t, admin, app, journal);
  await copiedStateRehearsalCases(t, admin, app, journal);
  await t.test('#14 binds handoff reassignment through Commands.execute', st => handoffBindPostgresCase(st, admin, app, journal));
  await t.test('#250 rejects task grants shared by two plans in the same Goal', st =>
    handoffBindPostgresCase(st, admin, app, journal, true));
  await successorCriticCases(t, admin, app, journal);
  await findingClosureCases(t, admin, app, journal);

  async function issueFixtureContext(context: TenantContext, db = admin, authority = journal) {
    await provision(db, sql => seedFixtureIdentity(sql, context));
    return resolveFixtureIdentity(db, context, authority);
  }
  for (const name of Object.keys(contexts) as (keyof typeof contexts)[]) {
    contexts[name] = await issueFixtureContext(contexts[name]);
  }

  await t.test('#394 scope-wide command IDs through the application broker', async suite => {
    const database = 'v2_cmdid_394';
    await inspect(host, sql => sql.query(`CREATE DATABASE ${database}`));
    const admin = pool(database);
    const app = pool(database, 'app', 2);
    const recovery = pool(database, 'recovery');
    const verifier = pool(database, 'brain_inventory_verifier');
    suite.after(async () => {
      await Promise.all([admin, app, recovery, verifier].map(close));
      await inspect(host, sql => sql.query(`DROP DATABASE ${database}`));
    });
    await inspect(admin, sql => sql.query(`GRANT CREATE ON DATABASE ${database} TO v2_owner;
      GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
    await migrate(admin);
    await seedDeployment(admin);
    await seed(admin);
    await restoreEmptyFixture(recovery, verifier, journal);
    const workflowWorker = await issueFixtureContext(contexts.worker, admin);

    async function caller(label: string, role: 'owner' | 'service', privileges = ['command']) {
      const channel = role === 'owner' ? 'api' : 'worker';
      const subject = { actorId: label, principalId: label };
      await provision(admin, async sql => {
        await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
          VALUES ($1,$2,$2,$3,$4,ARRAY['planning','execution','access-control']::v2.id[],$5)`,
        [scopeKey(gogo), label, role, epoch, privileges]);
      });
      return issueFixtureContext(createTrustedAdapter(() => ({ version: 1, channel, scopeEpoch: epoch, sessionId: label,
        boundScope: gogo, authenticatedActorId: label, selectedPrincipal: { version: 1, role, scope: gogo, subject },
      }))(null), admin);
    }

    const ownerA = await caller('cmdid-394-owner-a', 'owner', ['command', 'goal_read']);
    const ownerB = await caller('cmdid-394-owner-b', 'owner');
    const workerA = await caller('cmdid-394-worker-a', 'service');
    const workerB = await caller('cmdid-394-worker-b', 'service');
    const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => Promise.reject(new Error('fixture context already verified')));
    const broker = principals.transactions;
    const grants = new Map<string, GrantRef>();
    const grantKey = (context: TenantContext, operation: string, goalId: string) =>
      `${context.principal.subject.principalId}:${operation}:${goalId}`;
    const policy: IngressPolicy = { gate: new PolicyGate(principals), grant: (context, request) =>
      Promise.resolve(grants.get(grantKey(context, request.operation, request.resource.resourceId))) };
    const commands = new PolicyCommands(broker, policy, emptyGoalIntake);
    const environmentId = fixtureDeployment.environmentId;
    const collision = { message: 'command_id_conflict' };

    async function grantFor(context: TenantContext, path: GoalPath, operation: 'goal.create' | 'goal.read' | 'goal.control.worker') {
      const row = operationRegistry.get(operation)!;
      const key = grantKey(context, operation, path.goalId);
      const grantId = 'cmdid-394-' + sha256(key);
      const entry = direct(grantId, ownerA, context, { version: 1, capabilityId: grantId, action: row.action,
        purpose: row.purposes[0]!, resource: goalResource(path), exportAllowed: false });
      await provision(admin, sql => storeGrant(sql, entry, ownerA));
      grants.set(key, { grantId, revision: entry.revision, revokeEpoch: entry.revokeEpoch });
    }

    async function create(owner: TenantContext, label: string) {
      const target = { scope: gogo, goalId: 'cmdid-394-' + label };
      await grantFor(owner, target, 'goal.create');
      return { ...commandFields(target.goalId + '-create', 0), kind: 'create_goal' as const, path: target,
        goal: { ...goal, path: target, owner: owner.principal.subject },
        request: { requestNamespace: 'cmdid-394', requestId: label, requestRevision: 1 as const } };
    }

    async function assertHidden(context: TenantContext, purpose: 'planning' | 'execution', commandId: string) {
      await broker.run(context, { purpose, action: 'read' }, async sql => {
        for (const table of ['inbox', 'policy_decisions']) {
          assert.equal((await sql.query(`SELECT 1 FROM v2.${table} WHERE scope_id=$1 AND command_id=$2`,
            [scopeKey(gogo), commandId])).rowCount, 0, table);
        }
      });
    }

    await suite.test('goal.read records a read receipt and returns the trace', async () => {
      const input = await create(ownerA, 'read');
      const event = await commands.execute(ownerA, input, environmentId);
      await grantFor(ownerA, input.path, 'goal.read');
      const { events } = await readTrace(policy, ownerA, environmentId, input.path, input.correlationId);
      assert.deepEqual(events.map(item => item.eventId), [event.eventId]);
      await withConnection(admin, async sql => {
        const { rowCount } = await sql.query(`SELECT 1 FROM v2.policy_decisions
          WHERE principal_id=$1 AND operation='goal.read' AND outcome='allow' AND binding_kind='read'`,
        [ownerA.principal.subject.principalId]);
        assert.equal(rowCount, 1);
      });
    });

    await suite.test('request retry checks command ID before returning the bound receipt', async () => {
      const own = await create(ownerB, 'request-b');
      const other = await create(ownerA, 'request-a');
      await commands.execute(ownerA, other, environmentId);
      await assertHidden(ownerB, 'planning', other.commandId);
      const receipt = await commands.execute(ownerB, own, environmentId);
      assert.equal(receipt.commandId, own.commandId);
      assert.deepEqual(await commands.execute(ownerB, own, environmentId), receipt);
      assert.deepEqual(await commands.execute(ownerB, { ...own, commandId: 'cmdid-394-request-retry' }, environmentId), receipt);
      const fresh = await create(ownerB, 'request-fresh');
      await assert.rejects(commands.execute(ownerB, { ...fresh, commandId: other.commandId }, environmentId), collision);
      await assert.rejects(commands.execute(ownerB, { ...fresh, commandId: own.commandId }, environmentId), collision);
      await assert.rejects(commands.execute(ownerB, { ...own, commandId: other.commandId }, environmentId), collision);
      await assert.rejects(commands.execute(ownerB, { ...own, eventId: 'cmdid-394-changed-event' }, environmentId), collision);
    });

    async function ordered(label: string) {
      const input = await create(ownerA, label);
      await commands.execute(ownerA, input, environmentId);
      await grantFor(workerA, input.path, 'goal.control.worker');
      await grantFor(workerB, input.path, 'goal.control.worker');
      const proof = await orderThrough(broker, commands, 1, initialOrder(input.path), workflowWorker);
      const command = { ...commandFields(input.path.goalId + '-stall', 1), path: input.path,
        kind: 'goal_control' as const, control: { kind: 'stall' as const } };
      return { command, proof };
    }

    await suite.test('ordered proof precedes collision and exact replay returns the original event', async () => {
      const other = await ordered('ordered-a');
      await commands.ordered(workerA, other.command, other.proof);
      await assertHidden(workerB, 'execution', other.command.commandId);
      const own = await ordered('ordered-b');
      const unused = await ordered('ordered-unused');
      const receipt = await commands.ordered(workerB, own.command, own.proof);
      const foreign = await ordered('ordered-foreign');
      const changed = await ordered('ordered-changed');
      const foreignId = { ...foreign.command, commandId: other.command.commandId };
      const changedBytes = { ...changed.command, commandId: own.command.commandId };
      const invalid = { name: 'Error', message: 'denied', code: 'workflow_order_required' };
      await assertPolicyDenial(admin, commands.execute(workerB, unused.command, environmentId), invalid.code);
      for (const command of [foreignId, changedBytes, own.command]) {
        await assert.rejects(commands.execute(workerB, command, environmentId), invalid);
      }
      for (const [command, proof] of [[unused.command, unused.proof], [foreignId, foreign.proof],
        [changedBytes, changed.proof], [own.command, own.proof]] as const) {
        await assert.rejects(commands.ordered(workerB, command, { ...proof, token: sha256('invalid-394-proof') }), invalid);
      }
      assert.deepEqual(await commands.ordered(workerB, own.command, own.proof), receipt);
      assert.equal((await commands.ordered(workerB, unused.command, unused.proof)).commandId, unused.command.commandId);
      await assert.rejects(commands.ordered(workerB, foreignId, foreign.proof), collision);
      await assert.rejects(commands.ordered(workerB, changedBytes, changed.proof), collision);
    });

    await suite.test('concurrent commands on separate Goals commit one inbox and one outbox row', async () => {
      const a = await ordered('race-a');
      const b = await ordered('race-b');
      const commandId = 'cmdid-394-race';
      const submitBoth = () => Promise.allSettled([
        commands.ordered(workerA, { ...a.command, commandId }, a.proof),
        commands.ordered(workerB, { ...b.command, commandId }, b.proof),
      ]);
      let pending: ReturnType<typeof submitBoth> | undefined;
      await withConnection(admin, client => transaction(client, async sql => {
        // Park both transactions at the policy write, after each has checked the command ID.
        await sql.query('LOCK TABLE v2.policy_decisions IN SHARE MODE');
        pending = submitBoth();
        for (let poll = 0; poll < 200; poll++) {
          const { rowCount } = await sql.query(`SELECT 1 FROM pg_locks
            WHERE relation = 'v2.policy_decisions'::regclass
              AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
              AND mode = 'RowExclusiveLock' AND NOT granted`);
          if (rowCount === 2) return;
          await delay(25);
        }
        assert.fail('both callers must reach the policy receipt write concurrently');
      }));
      assert.ok(pending);
      const results = await pending;
      assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
      assert.deepEqual(results.flatMap(result => result.status === 'rejected' ? [(result.reason as Error).message] : []), [collision.message]);
      await withConnection(admin, async sql => {
        for (const table of ['inbox', 'outbox']) {
          assert.equal((await sql.query(`SELECT 1 FROM v2.${table} WHERE scope_id=$1 AND command_id=$2`,
            [scopeKey(gogo), commandId])).rowCount, 1, table);
        }
      });
    });

    await suite.test('workflow block occupies the same command ID namespace', async () => {
      const blocked = await ordered('blocked');
      const order = new GoalOrder(broker, workflowWorker, gogo, commands);
      const block = { id: randomUUID(), reason: 'GOAL_REASONING_FENCED' as const };
      assert.equal(await order.block({ goal: workflowKey(environmentId, blocked.command.path), lineage: blocked.proof.lineage }, block), 'recorded');
      const commandId = canonicalDigest({ path: blocked.command.path, block });
      const input = await create(ownerB, 'after-block');
      await assert.rejects(commands.execute(ownerB, { ...input, commandId }, environmentId), collision);
    });
  });

  await t.test('Scoped invocation ledger usage report', subtest =>
    usageReportCases(subtest, admin, fixtureBroker(app, journal, true), journal));
  await t.test('Pinned OpenRouter route usage replay', subtest => routeUsageCases(subtest, admin, app, journal));
  await t.test('Scoped finance reports and exports', subtest =>
    financeScopeCases(subtest, admin, fixtureBroker(app, journal, true), journal));

  const effectPolicy = fixtureEffectsPolicy(admin, journal);

  async function retiredContext(label: string, inactive: boolean) {
    const identity = createTrustedAdapter(() => ({
      version: 1, channel: 'api', boundScope: gogo, authenticatedActorId: label, scopeEpoch: epoch, sessionId: label,
      selectedPrincipal: { version: 1, scope: gogo, role: 'employee', subject: { actorId: label, principalId: label } },
    }))(null);
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,'employee',$3,ARRAY['knowledge','command']::v2.id[],ARRAY['read','command'])`,
      [scopeKey(gogo), label, epoch]);
    });
    const context = await issueFixtureContext(identity);
    await provision(admin, async sql => {
      await sql.query('UPDATE v2.memberships SET active=$3,epoch=$4 WHERE scope_id=$1 AND principal_id=$2',
        [scopeKey(gogo), label, !inactive, inactive ? epoch : epoch + 1]);
    });
    return context;
  }

  async function assertConnectionAvailable(applicationName: string, observedPool: ConnectionPool) {
    const activity = await withConnection(admin, sql => sql.query(`SELECT state FROM pg_stat_activity
      WHERE datname=current_database() AND application_name=$1 AND xact_start IS NOT NULL`, [applicationName]));
    assert.deepEqual(activity.rows, [], applicationName + ' has an open transaction during the callback');
    await within(withConnection(observedPool, sql => sql.query('SELECT 1')),
      applicationName + ' still has the sole pool connection checked out during the callback');
  }

  await t.test('E-06 PostgreSQL terminates a checked-out client without killing the worker', async () => {
    const worker = fork(new URL('./fixtures/checked-out-worker.ts', import.meta.url), {
      execArgv: ['--import', 'tsx'], stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
    });
    const exited: Promise<unknown[]> = once(worker, 'exit');
    try {
      worker.send(databaseUri('test', 'app', 'e06-checked-out'));
      assert.deepEqual(await within(exited, 'worker did not fail its operation and recover the pool', 10_000), [0, null]);
    } finally {
      worker.kill();
      await exited;
    }
  });

  await t.test('CatalogForcedRLS and MissingContextPoolReuse', async reuse => {
    await inspect(admin, async sql => {
      const result = await sql.query(`SELECT relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='v2' AND relkind='r' AND relname <> 'recovery_gate'
          AND (NOT relrowsecurity OR NOT relforcerowsecurity OR pg_get_userbyid(relowner) <> 'v2_owner')`);
      assert.deepEqual(result.rows, []);
    });
    const single = pool('test', 'app');
    reuse.after(() => close(single));
    const one = fixtureBroker(single, journal);
    const pid = await one.run(contexts.personal, read, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.documents')).rowCount, 1);
      return (await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid;
    });
    await inspect(single, async sql => {
      assert.equal((await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid, pid);
      assert.equal((await sql.query('SELECT * FROM v2.documents')).rowCount, 0);
      assert.equal((await sql.query('SELECT * FROM v2.audit')).rowCount, 0);
      const identity = (await sql.query(`SELECT rolname,rolsuper,rolbypassrls,
        pg_has_role(current_user,'v2_owner','MEMBER') AS owner_member FROM pg_roles WHERE rolname=current_user`)).rows[0];
      assert.deepEqual(identity, { rolname: 'v2_app_fixture', rolsuper: false, rolbypassrls: false, owner_member: false });
    });
    const sqlDenied = await one.run(contexts.gogo, { ...read, purpose: 'unbound-purpose' },
      sql => sql.query('SELECT * FROM v2.documents'));
    assert.equal(sqlDenied.rowCount, 0);
    const stale = await retiredContext('expired', false);
    assert.equal((await one.run(stale, read, sql => sql.query('SELECT * FROM v2.documents'))).rowCount, 0);
    await assert.rejects(one.run({ ...contexts.gogo }, read, async () => {}), /invalid_or_stale_scope/);
  });

  await t.test('Reasoning windows are visible only in the bound tenant', async t => {
    const window = 'rls-window';
    const key = [scopeKey(gogo), window];
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.reasoning_windows
        (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros) VALUES
        ($1,$2,statement_timestamp(),statement_timestamp()+interval '10 minutes',1,0)`, key);
    });
    t.after(() => closeWindow(admin, gogo, window));
    const readWindow = (context: TenantContext) => broker.run(context, control, sql =>
      sql.query('SELECT calls FROM v2.reasoning_windows WHERE scope_id=$1 AND window_id=$2', key));
    assert.deepEqual((await readWindow(contexts.gogo)).rows, [{ calls: 0 }]);
    assert.deepEqual((await readWindow(contexts.personal)).rows, []);
    await assert.rejects(broker.run(contexts.gogo, control, sql =>
      sql.query('UPDATE v2.reasoning_windows SET calls=0 WHERE scope_id=$1 AND window_id=$2', key)),
    /permission denied for table reasoning_windows/);

    const reserve = () => broker.run(contexts.gogo, control, sql =>
      sql.query('SELECT v2.reserve_g2_cli($1) AS allowed', [key[1]]));
    assert.deepEqual((await reserve()).rows, [{ allowed: true }]);
    assert.deepEqual((await reserve()).rows, [{ allowed: false }]);
    assert.deepEqual((await readWindow(contexts.gogo)).rows, [{ calls: 1 }]);
  });

  await t.test('V2-007 explicit Company document grant permits revisioned selection, assembly, export and citation', async () => {
    const path = { scope: gogo, goalId: 'evidence-fixture' };
    const { api } = contextFixture(broker, path, [organization]);
    const item = { scope: organization, brain: 'brain', ref: evidence };
    for (const stage of ['selection', 'assembly', 'export', 'citation'] as const) {
      await api.use(contexts.gogo, path, [item], stage, t.signal, (items, signal) => {
        signal.throwIfAborted();
        const collected = items[0]!;
        assert.deepEqual(collected.bytes, bytes);
        assert.deepEqual(collected.provenance.ownershipRoot, organization);
        assert.equal(collected.provenance.lineage[0]?.sourceAclRevision, 1);
        assert.equal(collected.provenance.lineage[0]?.documentAclRevision, 1);
        assert.doesNotMatch(JSON.stringify(provenanceManifest(items)), /private-fixture|synthetic artifact|company-admin/);
      });
    }
    const unauthorized = { ...path, scope: productB };
    const { api: isolated } = contextFixture(broker, unauthorized, [organization, productB]);
    await assert.rejects(isolated.use(contexts.b, unauthorized, [item], 'export', t.signal,
      () => assert.fail('Company grant was inherited')), /evidence_denied/);
    await isolated.use(contexts.b, unauthorized, [{ ...item, scope: productB }], 'selection', t.signal,
      items => assert.deepEqual(items[0]?.provenance.lineage[0]?.scope, productB));
  });

  await t.test('V2-007 Personal artifact and its lineage stay denied for a Company principal', async () => {
    const path = { scope: gogo, goalId: 'evidence-fixture' };
    const { api, receipts } = contextFixture(broker, path, [personal]);
    await assert.rejects(api.use(contexts.gogo, path, [{ scope: personal, brain: 'brain', ref: evidence }],
      'export', t.signal, () => assert.fail('Personal content escaped')), /evidence_denied/);
    const query = () => broker.run(contexts.company, read, sql => sql.query(
      'SELECT * FROM v2.artifact_documents WHERE scope_id=$1', [scopeKey(personal)]));
    assert.equal((await query()).rowCount, 0);
    assert.deepEqual(receipts.map(({ code, disposition }) => [code, disposition]), [['evidence_denied', 'abstain']]);
  });

  await t.test('PersonalRowInvisibleToCompanyAdminRole', async () => {
    const raw = (context: TenantContext) => broker.run(context, read, sql =>
      sql.query('SELECT * FROM v2.documents WHERE scope_id=$1', [scopeKey(personal)]));
    assert.equal((await raw(contexts.company)).rowCount, 0);
    assert.equal((await raw(contexts.personal)).rowCount, 1);
  });

  await t.test('F-01 personal share requires the owner as root grantor', async () => {
    const nonOwner = createTrustedAdapter(() => ({
      version: 1, channel: 'api', scopeEpoch: epoch, sessionId: 'personal-other', boundScope: personal,
      authenticatedActorId: 'personal-other', selectedPrincipal: { version: 1, scope: personal, role: 'employee',
        subject: { actorId: 'personal-other', principalId: 'personal-other' } },
    }))(undefined);
    const personalKey = scopeKey(personal);
    const companyKey = scopeKey(organization);
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.memberships VALUES ($1,'personal-other','personal-other','employee',true,$2,
        ARRAY['knowledge']::v2.id[],ARRAY['read'])`, [personalKey, epoch]);
      await sql.query("INSERT INTO v2.source_acl VALUES ($1,'brain','source',$2,'company-admin','company-admin',1,true)", [personalKey, companyKey]);
      await sql.query("INSERT INTO v2.document_acl VALUES ($1,'brain','document',$2,'company-admin','company-admin',1,true)", [personalKey, companyKey]);
    });
    const targets = [
      ['brain', 'brain', 'brains'], ['source', 'source', 'sources'],
      ['document', 'document', 'documents'], ['memory', 'memory', 'memory_versions'],
    ] as const;
    for (const [kind, resourceId] of targets) {
      await provision(admin, sql => storeGrant(sql, direct('non-owner-' + kind, nonOwner, contexts.company, {
        version: 1, capabilityId: 'fixture-share', action: 'read', purpose: 'knowledge', exportAllowed: false,
        resource: { scope: personal, kind, resourceId },
      }), nonOwner));
    }
    for (const [, , table] of targets) {
      const result = await broker.run(contexts.company, read, sql => sql.query('SELECT * FROM v2.' + table + ' WHERE scope_id=$1', [personalKey]));
      assert.equal(result.rowCount, 0, table);
    }
    await provision(admin, sql => storeGrant(sql, direct('personal-owner-share', contexts.personal, contexts.company, {
      version: 1, capabilityId: 'fixture-share', action: 'read', purpose: 'knowledge', exportAllowed: false,
      resource: { scope: personal, kind: 'brain', resourceId: 'brain' },
    }), contexts.personal));
    assert.equal((await broker.run(contexts.company, read,
      sql => sql.query('SELECT * FROM v2.documents WHERE scope_id=$1', [personalKey]))).rowCount, 1);
  });

  await t.test('CrossTenantJoinExportBackgroundJobAndCompositeParents', async () => {
    const api = new BrainQueries(broker);
    assert.deepEqual(await api.documents(contexts.b, 'knowledge', gogo, 'brain'), []);
    await broker.run(contexts.gogo, read, async sql => {
      const data = await sql.query(`SELECT a.scope_id AS a, b.scope_id AS b
        FROM v2.documents a JOIN v2.documents b USING (document_id) WHERE a.scope_id=$1 OR b.scope_id=$1`,
      [scopeKey(productB)]);
      assert.deepEqual(data.rows, []);
    });
    const exported: string[] = [];
    await api.export(contexts.gogo, 'knowledge', organization, 'brain', () => Promise.resolve(true), (document, signal) => {
      signal.throwIfAborted();
      exported.push(document.documentId);
      return Promise.resolve();
    });
    assert.deepEqual(exported, ['document']);
    await assert.rejects(api.export(contexts.gogo, 'knowledge', organization, 'brain', () => Promise.resolve(false), () => assert.fail('export emitted without consent')), /export_consent_required/);
    await assert.rejects(deliverNext(broker, contexts.b, path, () => assert.fail('foreign job')), /invalid_or_stale_scope/);
    await assert.rejects(provision(admin, async sql => {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)',
        ['organization','foreign-fixture',gogo.workspaceId,gogo.productId]);
    }), { code: '23503' });
    await broker.run(contexts.gogo, read, async sql => {
      const result = await sql.query(`SELECT ordinal FROM v2.chunks WHERE lexical @@ plainto_tsquery('simple','fixture')
        ORDER BY embedding OPERATOR(public.<->) '[1,0]'::public.vector`);
      assert.equal(result.rowCount, 2);
    });
  });

  await t.test('RetentionAndAclEpochProtectDerivedRows', async () => {
    const key = [scopeKey(productB), 'brain', 'document'];
    const expectDerived = (count: number) => broker.run(contexts.b, read, async sql => {
      for (const name of ['documents', 'memory_versions', 'chunks', 'artifacts']) {
        assert.equal((await sql.query('SELECT * FROM v2.' + name)).rowCount, count, name);
      }
    });
    await expectDerived(1);
    await provision(admin, async sql => {
      await sql.query('UPDATE v2.documents SET acl_revision=2 WHERE scope_id=$1 AND brain_id=$2 AND document_id=$3', key);
    });
    await expectDerived(0);
    await assert.rejects(provision(admin, async sql => {
      await sql.query('UPDATE v2.documents SET acl_revision=1 WHERE scope_id=$1 AND brain_id=$2 AND document_id=$3', key);
    }), { code: '23514' });
    await provision(admin, async sql => {
      await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$1,$4,$5,2,true)',
        [...key, principals.b.principalId, principals.b.actorId]);
    });
    await expectDerived(1);
    await provision(admin, async sql => {
      await sql.query('UPDATE v2.documents SET expires_at=$4 WHERE scope_id=$1 AND brain_id=$2 AND document_id=$3', [...key, early]);
    });
    await expectDerived(0);
  });

  const pinnedDigests = {
    effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
    budgetPolicyDigest: plan.budgetPolicyDigest,
  };
  const resolvePlanDigests: CommandAuthority['resolvePlanDigests'] = (_context, path) => {
    const review = fixtureReview(path);
    return Promise.resolve({ ...pinnedDigests, ...(review && { review }) });
  };
  const authority: CommandAuthority = {
    reviewExecution: () => Promise.resolve('eligible'),
    resolvePlanDigests,
    resolveDecision(_context, _callback, live) {
      return Promise.resolve({
        version: 1, live, expected: { version: 1, callbackId: 'callback-owner', path: live.plan.path, taskId: null,
          executionRunId: null, subject: goal.owner, sessionId: 'gogo', expiresAt: future, action: 'approve',
          planDigest: planDigest(live.plan), scopeEpoch: epoch, expectedRevision: 2 },
        grants: { version: 1, now: early, policyVersion: ownerGrant.policyVersion, denyWatermark: 0,
          replayedDenyWatermark: 0, grants: [ownerGrant], revokedGrantIds: [] },
        authorization: { grant: { grantId: ownerGrant.grantId, revision: 2, revokeEpoch: 4 }, capability: ownerGrant.capability },
        approvalId: 'approval-owner', commandId: 'approval',
      });
    },
    authorizeAdmission(context) {
      assert.ok([workerCookie, 'admission'].includes(context.sessionId));
      return Promise.resolve(ownerGrant);
    },
    resolveCheckpoint(context, checkpointId, live) {
      const checkpoint = {
        version: 1 as const, callbackId: checkpointId, path: live.plan.path, taskId: null, executionRunId: null,
        subject: context.principal.subject, sessionId: context.sessionId, expiresAt: future, action: 'resume',
        planDigest: planDigest(live.plan), scopeEpoch: epoch, expectedRevision: live.revision,
      };
      return Promise.resolve({ state: {
        version: 1, live, now: early, expected: checkpoint,
        checkpoint: checkpointId === 'stale-checkpoint' ? { ...checkpoint, scopeEpoch: epoch - 1 } : checkpoint,
        authorizedEvidence: [], allowedArtifacts: [{ ...evidence, evidenceId: 'missing' }],
      }, artifactBrainId: 'brain', decrypt: encryption.open.bind(encryption) });
    },
    resolveReplan() { throw new Error('no fixture replan authority'); },
  };

  const create: Command = { ...commandFields('create', 0), kind: 'create_goal', goal };
  const publish: Command = { ...commandFields('publish', 1), kind: 'publish_plan', plan };
  const usage: UsageLedgerRecord = { version: 1, kind: 'reservation', recordId: 'planning-reservation', recordedAt: early,
    invocation: { version: 1, scope: gogo, invocationId: 'planning-invocation', costCenterId: 'fixture', brainId: null,
      work: { kind: 'planning', planningWorkId: 'planning-work', goalId: path.goalId }, issueId: '171',
      agentRole: 'planner', phase: 'plan', traceId: 'copy-trace', correlationId: 'copy-trace', requested: model,
      route: 'local', billingAccountId: 'fixture-account', reservedAt: early } };
  const copyInputDigest = canonicalDigest({ goal, plan, usage });

  async function seedOutboxGoal(label: string, writer = broker) {
    const newPath = { ...path, goalId: label };
    const first = await new Commands(writer).execute(contexts.gogo, { ...create, path: newPath,
      commandId: label + '-create', eventId: label + '-created', goal: { ...goal, path: newPath } });
    return { path: newPath, first };
  }

  type ReviewDatabase = { admin: ConnectionPool; app: ConnectionPool; runtimeAdmin: ConnectionPool; broker: ConnectionBroker };

  async function roleHandoffCase({ admin, app, broker }: ReviewDatabase) {
    const { path: target, first } = await seedOutboxGoal('s4a-role', broker);
    const keys = [scopeKey(gogo), target.goalId];
    const principals = new PrincipalBroker(app, journal, fixtureDeployment,
      (externalId: string) => Promise.resolve({ externalId, channel: 'api', sessionId: externalId }));
    const resolveRole = async (role: 'employee' | 'admin') => {
      const principalId = 's4a-role-' + role;
      await provision(admin, async sql => {
        await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
          VALUES ($1,$2,$2,$3,$4,ARRAY['command','execution','owner-review']::v2.id[],ARRAY['command'])`,
        [scopeKey(gogo), principalId, role, epoch]);
        await sql.query(`INSERT INTO v2.identity_bindings(channel,external_digest,actor_id,scope_id,principal_id,epoch,active,named_by)
          VALUES ('api',$1,$2,$3,$2,$4,true,$5)`, [sha256(principalId), principalId, scopeKey(gogo), epoch,
          role === 'admin' ? goal.owner.principalId : null]);
      });
      return principals.resolve(principalId, gogo);
    };
    const employee = await resolveRole('employee');
    const adminActor = await resolveRole('admin');
    const policy = { gate: new PolicyGate(principals), grant: () => Promise.resolve(undefined) };
    let answers = 0;
    let signals = 0;
    const commands = new PolicyCommands(principals.transactions, policy, emptyGoalIntake, { ...authority,
      bindAnswer: () => { answers++; return Promise.resolve(true); },
    });
    const client = { connection: { withDeadline: (_deadline: number, work: () => Promise<void>) => work() },
      workflow: { signalWithStart: () => { signals++; return Promise.resolve(); } },
    } as unknown as Client;
    const ingress = new GoalIngress(principals.transactions, commands, client, fixtureDeployment.environmentId, policy);
    const wait = { kind: 'handoff', epoch: 1, digest: canonicalDigest(evidence), deadlineMs: Date.parse(future),
      recipientDigest: canonicalDigest(employee.principal.subject) };
    const lineage = randomUUID();
    await broker.run(contexts.worker, control, async sql => {
      await sql.query(`INSERT INTO v2.workflow_steps VALUES ($1,$2,1,$3,$4,$4,'waiting_input',$5,false)`,
        [...keys, lineage, evidence.digest, wait]);
      await sql.query(`UPDATE v2.goal_heads SET workflow_phase='waiting_input',workflow_sequence=1,workflow_lineage=$3,
        workflow_token=$4,workflow_wait=$5 WHERE (scope_id,goal_id)=($1,$2)`, [...keys, lineage, evidence.digest, wait]);
    });
    const businessState = () => withConnection(admin, async sql => {
      const { rows } = await sql.query(`SELECT quote_ident(tablename) AS name FROM pg_tables
        WHERE schemaname='v2' AND tablename<>'policy_decisions' ORDER BY tablename`);
      const state: unknown[] = [];
      for (const { name } of rows) {
        const result = await sql.query(`SELECT jsonb_agg(to_jsonb(entry) ORDER BY to_jsonb(entry)::text) AS body FROM v2.${String(name)} AS entry`);
        state.push(result.rows[0]?.body);
      }
      return canonicalDigest(state);
    });
    const callback = (await authority.resolveDecision(contexts.gogo, 'callback-owner', { ...planAuthority(), plan, owner: goal.owner })).expected;
    const before = await businessState();
    const denied = [
      [employee, { ...commandFields('s4a-role-replan', 1), path: target, kind: 'resolve_replan_exhaustion',
        triggerDigest: evidence.digest, planDigest: planDigest(plan), decision: 'end' }, 'replan.resolve_exhaustion'],
      [employee, { ...commandFields('s4a-role-stop', 1), path: target, kind: 'goal_control', control: { kind: 'stop' } }, 'goal.control.owner'],
      [adminActor, { ...commandFields('s4a-role-approve', 1), path: target, kind: 'record_decision',
        callback: { ...callback, path: { ...target, planId: plan.path.planId } } }, 'plan.decide'],
    ] as const;
    for (const [actor, input, operation] of denied) {
      const error = await ingress.submit(actor, input).then(() => assert.fail('unexpected submission'), (error: unknown) => error);
      assert.ok(error instanceof PolicyDenied);
      assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT operation,outcome,code,principal_id FROM v2.policy_decisions
        WHERE decision_id=$1`, [error.decisionId]))).rows, [{ operation, outcome: 'deny', code: 'role_not_allowed',
        principal_id: actor.principal.subject.principalId }]);
      assert.equal(await businessState(), before);
      assert.equal(signals + answers, 0);
    }
    const input = { ...commandFields('s4a-role-answer', first.sequence), path: target, kind: 'goal_control',
      control: { kind: 'answer', wait: evidence, epoch: 1, answer: { ...evidence, evidenceId: 's4a-answer' } } };
    const { event, delivery } = await ingress.submit(employee, input);
    assert.equal(delivery, 'sent');
    assert.equal(answers, 1);
    assert.equal(signals, 1);
    await broker.run(contexts.worker, control, async sql => {
      await sql.query(`UPDATE v2.goal_heads SET workflow_phase='reasoning',workflow_wait=NULL WHERE (scope_id,goal_id)=($1,$2)`, keys);
    });
    assert.deepEqual(await commands.execute(employee, input), event);
    assert.equal(answers, 1);
    assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT operation,outcome FROM v2.policy_decisions
      WHERE command_id=$1`, [input.commandId]))).rows, [{ operation: 'goal.control.handoff_answer', outcome: 'allow' }]);
  }

  async function seedOutbox(label: string) {
    const target = await seedOutboxGoal(label);
    const newPlanPath = { ...target.path, planId: label + '-plan' };
    const newPlan = { ...plan, path: newPlanPath,
      tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...newPlanPath } })),
    };
    await seedPlanCritique(admin, contexts.gogo, newPlan);
    const second = await new Commands(broker, authority).execute(contexts.gogo, { ...publish, path: target.path,
      commandId: label + '-publish', eventId: label + '-published', plan: newPlan });
    return { ...target, second, plan: newPlan };
  }

  async function reviewFixture(label: string, questions: PlanVersion['planning']['ownerQuestions'] = [],
    taskDrafts = plan.tasks, db: ReviewDatabase = { admin, app, runtimeAdmin, broker }, caseJournal = journal) {
    const { admin, app, runtimeAdmin, broker } = db;
    const { path: target } = await seedOutboxGoal(label, broker);
    const newPath = { ...target, planId: label + '-plan' };
    const tasks = taskDrafts.map(task => ({ ...task, path: { ...newPath, taskId: task.path.taskId } }));
    const candidate: PlanVersion = { ...plan, path: newPath, tasks,
      planning: { ...planningMetadata({ ...plan, tasks }, goal.environmentId), ownerQuestions: questions } };
    const replanGrantFor = (targetPlan: PlanVersion) => direct(targetPlan.path.planId + '-replan', contexts.gogo, contexts.gogo, {
      ...replanGrant.capability, resource: { kind: 'plan', scope: gogo, resourceId: targetPlan.path.planId },
    });
    const grantFor = (targetPlan: PlanVersion, action: 'approve' | 'reject' | 'answer', taskId: string | null = null) => direct(
      targetPlan.path.planId + '-' + action + (taskId === null ? '' : '-' + taskId), contexts.gogo, contexts.gogo, {
        ...ownerGrant.capability, action,
        resource: { ...targetPlan.path, kind: 'approval', resourceId: taskId ?? targetPlan.path.planId, taskId },
      });
    await provision(admin, async sql => {
      await storeGrant(sql, replanGrantFor(candidate), contexts.gogo);
      for (const action of ['approve', 'reject', 'answer'] as const) await storeGrant(sql, grantFor(candidate, action), contexts.gogo);
    });
    let replan: ReplanDecision | undefined;
    let predecessor: Approval | null = null;
    const receipts = new Map<string, ReplanEvidence>();
    let proofs: ReplanCompletion[] = [];
    let proofReadback: CommandAuthority['readReplanCompletionProof'];
    let currentPlanning: NonNullable<Awaited<ReturnType<CommandAuthority['resolvePlanDigests']>>['review']> | undefined;
    let execution: Awaited<ReturnType<NonNullable<CommandAuthority['reviewExecution']>>> = 'eligible';
    const policy: CommandAuthority = {
      ...authority, reviewTelegramProduct: gogo, reviewExecution: () => Promise.resolve(execution),
      resolvePlanDigests: async (context, path) => ({
        ...await resolvePlanDigests(context, path), ...(currentPlanning && { review: currentPlanning }),
      }),
      resolveDecision: (context, callbackId, live) => {
        const grant = grantFor(live.plan, 'approve');
        return Promise.resolve({
          version: 1, live, expected: { version: 1, path: live.plan.path, callbackId, taskId: null, executionRunId: null,
            subject: context.principal.subject, sessionId: context.sessionId, expiresAt: future, action: 'approve',
            planDigest: planDigest(live.plan), scopeEpoch: live.scopeEpoch, expectedRevision: live.revision },
          grants: { ...grantSnapshot, grants: [grant] },
          authorization: { capability: grant.capability, grant: { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch } },
          approvalId: callbackId, commandId: callbackId,
        });
      },
      readReplanCompletionProof: (context, successor, proof) => proofReadback?.(context, successor, proof) ?? Promise.resolve(null),
      captureReviewInput: (_context, _path, input) => Promise.resolve({
        evidenceId: input.responseId, revision: 1, digest: canonicalDigest(input),
      }),
      verifyPlanQuestionAnswer: () => Promise.resolve(true),
      verifyReviewTopic: (_context, goalPath, sender) => Promise.resolve(
        canonicalDigest(target) === canonicalDigest(goalPath) && canonicalDigest(sender) === canonicalDigest(address)),
      authorizeReviewDecision(_context, callback, live) {
        const grant = grantFor(live.plan, ApprovalSchema.shape.decision.parse(callback.action));
        return Promise.resolve({ grants: { ...grantSnapshot, grants: [grant] },
          authorization: { grant: { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch },
            capability: grant.capability } });
      },
      authorizeAdmission: (_context, _approvalId, live) => Promise.resolve(grantFor(live.plan, 'approve')),
      reconcileAdmission: () => Promise.resolve(true),
      readReplanEvidence: (_context, source) => Promise.resolve(receipts.get(source.digest) ?? null),
      validateReplanEvidence: () => Promise.resolve(),
      readReplanCompletions: (_context, _previous, _next, eligible) =>
        Promise.resolve(proofs.filter(proof => eligible.includes(proof.path.taskId))),
      resolveReplan: (_context, _decisionId, live) => {
        assert.ok(replan);
        const targetReplanGrant = replanGrantFor(live.plan);
        return Promise.resolve({ version: 1, live, trustedDecision: replan,
          provenEquivalent: live.plan.tasks.map(task => task.path.taskId), findings: [], priorApproval: predecessor,
          grants: { ...grantSnapshot, grants: [targetReplanGrant] },
          authorization: { grant: { grantId: targetReplanGrant.grantId, revision: 2, revokeEpoch: 4 }, capability: targetReplanGrant.capability } });
      },
    };
    const compose = () => {
      const commands = new Commands(broker, policy, fixtureBroker(runtimeAdmin, caseJournal, true));
      return { commands, reviews: new OwnerReview(broker, {
        submit: async (context, input) => ({ event: await commands.execute(context, input), delivery: 'sent' }),
      }, policy) };
    };
    const { commands, reviews } = compose();
    await seedPlanCritique(admin, contexts.gogo, candidate);
    await commands.execute(contexts.gogo, { ...commandFields(label + '-publish', 1), path: target, kind: 'publish_plan', plan: candidate });
    const orderState = initialOrder(target);
    await orderThrough(broker, commands, 2, orderState);
    const session = replaySession(contexts.gogo, target);
    const telegram = await issueFixtureContext(session(address), admin, caseJournal);
    await provision(admin, sql => seedFixtureIdentity(sql, session({ ...address, userId: '402' })));
    const gateway = new RecordingTelegram(telegramAddress => resolveFixtureIdentity(app, session(telegramAddress), caseJournal));
    const cli = await issueFixtureContext(createTrustedAdapter(() => ({ version: 1, channel: 'cli', authenticatedActorId: goal.owner.actorId,
      selectedPrincipal: contexts.gogo.principal, boundScope: gogo, scopeEpoch: epoch, sessionId: 'verified-cli-owner' }))(null), admin, caseJournal);
    const replay = (input: unknown, overrides = {}, service = reviews) => telegramReview(service, gateway,
      { address, path: target, input, verified: true, ...overrides });
    const readRows = async (table: 'approvals' | 'owner_replan_requests' | 'owner_review_responses') =>
      broker.run(contexts.gogo, control, async sql => (await sql.query(
        `SELECT body FROM v2.${table} WHERE scope_id=$1 AND goal_id=$2`, [scopeKey(gogo), target.goalId])).rows);
    const successor = async (approvalId: string | null, expectedRevision: number, parent = candidate,
      update: (draft: PlanVersion) => PlanVersion | Promise<PlanVersion> = draft => draft, finish = true, seed = true) => {
      predecessor = (await readRows('approvals')).map(row => ApprovalSchema.parse(row.body)).find(row => row.approvalId === approvalId) ?? null;
      const status = await reviews.status(cli, target);
      const triggers = status.replan?.triggers ?? [];
      const path = { ...target, planId: label + '-successor-' + expectedRevision };
      const replacement = await update({ ...parent, path, revision: expectedRevision + 1, scopeEpoch: parent.scopeEpoch + 1,
        planning: { ...parent.planning, ownerQuestions: [], parent: {
          planId: parent.path.planId, digest: planDigest(parent), revision: parent.revision,
        } }, tasks: parent.tasks.map(task => ({ ...task, path: { ...path, taskId: task.path.taskId } })) });
      replan = { version: 1, decisionId: label + '-material-' + expectedRevision, path: parent.path, beforeDigest: planDigest(parent),
        expectedRevision, scopeEpoch: parent.scopeEpoch, affectedTaskIds: [], evidence: triggers.map(trigger => trigger.source),
        previousApprovalId: approvalId, findingIds: [], impact: 'material', reason: 'dod', replacementPlanId: path.planId };
      const command = { ...commandFields(replan.decisionId, expectedRevision), path: target,
        kind: 'apply_replan', decision: replan, replacement } as const;
      const prepared = await commands.prepareReplan(contexts.gogo, command);
      if (seed) await seedPlanCritique(admin, contexts.gogo, prepared);
      await provision(admin, async sql => {
        await storeGrant(sql, grantFor(prepared, 'approve'), contexts.gogo);
        await storeGrant(sql, replanGrantFor(prepared), contexts.gogo);
      });
      const apply = (id = command.commandId, revision = expectedRevision) => {
        const decision = { ...command.decision, expectedRevision: revision };
        replan = decision;
        return commands.execute(contexts.gogo, { ...command, commandId: id, eventId: id,
          expectedRevision: revision, decision, replacement: prepared });
      };
      if (finish) await apply();
      return { prepared, apply };
    };
    return { candidate, target, orderState, ...compose(), compose, readRows, gateway, replay, telegram, cli, successor, receipts, grantFor,
      completions: (value: ReplanCompletion[]) => { proofs = value; },
      decision: (value: ReplanDecision) => { replan = value; },
      execution: (status: typeof execution) => { execution = status; }, policy,
      planning: (value: typeof currentPlanning) => { currentPlanning = value; },
      verifier: (value: typeof proofReadback) => { proofReadback = value; } };
  }

  async function telegramDatabase(suite: TestContext, name: string) {
    const directory = join(temporary, name);
    const journalKey = randomBytes(32);
    await mkdir(directory, { mode: 0o700 });
    const caseJournal = new FileDenialJournal(directory, join(directory, 'head.json'), journalKey);
    await caseJournal.initialize();
    await inspect(host, sql => sql.query(`CREATE DATABASE ${name}`));
    const caseAdmin = pool(name);
    const caseApp = pool(name, 'app', 2);
    const caseRuntimeAdmin = pool(name, 'runtime_admin');
    suite.after(async () => { await Promise.all([close(caseRuntimeAdmin), close(caseApp), close(caseAdmin)]); });
    await inspect(caseAdmin, sql => sql.query(`GRANT CREATE ON DATABASE ${name} TO v2_owner;
      GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
    await migrate(caseAdmin);
    await seedDeployment(caseAdmin);
    await seed(caseAdmin);
    await inspect(caseAdmin, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton AND NOT restore_required'));
    const db = { admin: caseAdmin, app: caseApp, runtimeAdmin: caseRuntimeAdmin, broker: fixtureBroker(caseApp, caseJournal) };
    return { db, caseJournal, directory, journalKey };
  }

  await t.test('G4 Telegram long-poll ticket dispositions', async suite => {
    const { telegramPollTicketCases } = await import('./telegram-long-poll.ts');
    for (const scenario of ['tickets', 'superseded', 'replan'] as const) {
      await suite.test(scenario, async cases => {
        const name = 'v2_telegram_poll_' + scenario;
        const { db, caseJournal } = await telegramDatabase(cases, name);
        cases.after(() => inspect(host, sql => sql.query(`DROP DATABASE ${name}`)).then(() => undefined));
        const fixture = await reviewFixture('g4-poll-' + scenario, [], plan.tasks, db, caseJournal);
        await telegramPollTicketCases(cases, scenario, { ...fixture, admin: db.admin, app: db.app, journal: caseJournal, owner: contexts.gogo,
          project: sequence => orderThrough(db.broker, fixture.commands, sequence, fixture.orderState),
          async replan(revision) {
            const digest = planDigest(fixture.candidate);
            await recordReplan(fixture, { kind: 'owner_constraint', path: fixture.candidate.path, planDigest: digest,
              source: { evidenceId: 'poll-replan', revision: 1, digest }, taskIds: [] }, revision, fixture.cli);
            await fixture.successor(null, revision + 1);
          } });
      });
    }
  });

  await t.test('G4 #16 Telegram once persists the batch prefix and excludes a second process', { timeout: 60_000 }, async suite => {
    const name = 'v2_telegram_long_poll';
    const { db, caseJournal, directory, journalKey } = await telegramDatabase(suite, name);
    const fixture = await reviewFixture('g4-telegram-long-poll', [], plan.tasks, db, caseJournal);
    const card = await fixture.reviews.open(fixture.telegram, fixture.target);
    await orderThrough(db.broker, fixture.commands, 3, fixture.orderState);
    const { telegramLongPollCase } = await import('./telegram-long-poll.ts');
    await telegramLongPollCase(suite, {
      ...fixture, buttons: card.buttons, admin: db.admin, adminUrl: databaseUri(name), appUrl: databaseUri(name, 'app'),
      directory, journalKey, owner: contexts.gogo,
    });
  });

  await t.test('G4 #16 Telegram once resolves two Goals in one batch', { timeout: 120_000 }, async suite => {
    const name = 'v2_telegram_binding';
    const { db, directory, journalKey, caseJournal } = await telegramDatabase(suite, name);
    const first = await reviewFixture('g4-telegram-long-poll', [], plan.tasks, db, caseJournal);
    const second = await reviewFixture('g4-telegram-second-topic', [], plan.tasks, db, caseJournal);
    const { telegramBindingCase } = await import('./telegram-binding.ts');
    await telegramBindingCase(suite, {
      first, second, admin: db.admin, appUrl: databaseUri(name, 'app'), directory, journalKey, owner: contexts.gogo,
      advance: which => {
        const binding = which === 'first' ? first : second;
        return orderThrough(db.broker, binding.commands, 3, binding.orderState);
      },
    });
  });

  await t.test('S10 the durable BrainRecord sink commits, reads back after a restart and stays append-only', async () => {
    const binding = (activityId: string, attempt = 1) => Object.freeze({
      temporal: Object.freeze({ workflowId: 'goal-' + 'f'.repeat(64), runId: 'run-s10', activityId, attempt }),
      path, participantId: 'builder:investigator', role: 'investigator', critiqueRequestDigest: null, deliveryAttemptId: 'attempt-s10',
    });
    const none: BrainTurnOutcome = { kind: 'none' };
    const denied: BrainTurnOutcome = { kind: 'denied', snapshotDigest: sha256('snapshot'), receipts: [] };
    const signal = new AbortController().signal;
    const audit = new PostgresBrainAudit(broker, contexts.worker);
    await audit.record(binding('1'), none, signal);
    await audit.record(binding('1'), none, signal);
    await assert.rejects(audit.record(binding('1'), denied, signal), /brain_record_conflict/);
    await audit.record(binding('1', 2), denied, signal);
    // A new process with its own pool and broker reads the same rows back for the exact Goal and participant.
    const fresh = pool('test', 'app', 1, 's10-readback');
    try {
      const restarted = new PostgresBrainAudit(fixtureBroker(fresh, journal), contexts.worker);
      assert.deepEqual((await restarted.read(path, 'builder:investigator')).map(row => [row.activityId, row.attempt, row.outcome.kind]),
        [['1', 1, 'none'], ['1', 2, 'denied']]);
      assert.deepEqual(await restarted.read(path, 'critic:' + 'a'.repeat(64)), []);
      assert.deepEqual(await new PostgresBrainAudit(fixtureBroker(fresh, journal), contexts.b).read(path, 'builder:investigator'), []);

      // Hide only the first COMMIT acknowledgement after PostgreSQL actually writes the receipt.
      let hideAck = true;
      const releases: (boolean | undefined)[] = [];
      const dropAck: ConnectionPool = { end: () => fresh.end(), connect: async () => {
        const client = await fresh.connect();
        return { ...client, release(destroy) { releases.push(destroy); client.release(destroy); },
          async query(statement, params) {
            const result = await client.query(statement, params);
            if (hideAck && statement === 'COMMIT') {
              hideAck = false;
              return new Promise<never>(() => undefined);
            }
            return result;
          } };
      } };
      const uncertain = new PostgresBrainAudit(fixtureBroker(dropAck, journal), contexts.worker, 500);
      await assert.rejects(uncertain.record(binding('lost-ack'), none, signal), /brain_record_commit_ack_lost/);
      assert.deepEqual(releases, [true, false]);
      await restarted.record(binding('lost-ack'), none, signal);
      const receipts = await restarted.read(path, 'builder:investigator');
      assert.equal(receipts.filter(row => row.activityId === 'lost-ack').length, 1);
    } finally {
      await close(fresh);
    }
    for (const write of ["UPDATE v2.brain_turn_records SET outcome='ok'", 'DELETE FROM v2.brain_turn_records']) {
      await assert.rejects(broker.run(contexts.worker, control, sql => sql.query(write)), { code: '42501' });
    }
    await assert.rejects(new PostgresBrainAudit(broker, contexts.b).record(binding('foreign'), none, signal), { code: '42501' });

    // A3S10-F-04: the body kind must equal the outcome; a missing or JSON-null kind is not an unreadable audit row.
    for (const [label, body] of [['missing kind', {}], ['JSON null kind', { kind: null }]] as const) {
      await assert.rejects(broker.run(contexts.worker, control, sql => sql.query(`INSERT INTO v2.brain_turn_records
        (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id,delivery_attempt_id,outcome,body)
        VALUES ($1,$2,'goal-s10-f04','run-s10','f04',1,'builder:investigator','attempt-s10','none',$3)`,
      [scopeKey(path.scope), path.goalId, body])), { code: '23514' }, label);
    }

    // A3S10-F-01: an INSERT blocked on a lock past the audit deadline must not commit once the lock is released.
    const late = binding('late');
    const keys = [scopeKey(path.scope), path.goalId, late.temporal.workflowId, late.temporal.runId, 'late', 1, late.participantId];
    let release!: () => void;
    const held = new Promise<void>(resolve => { release = resolve; });
    let locked!: () => void;
    const holding = new Promise<void>(resolve => { locked = resolve; });
    const holder = broker.run(contexts.worker, control, async sql => {
      await sql.query(`INSERT INTO v2.brain_turn_records
        (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id,delivery_attempt_id,outcome,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7,'attempt-s10','none','{"kind":"none"}')`, keys);
      locked();
      await held;
      throw new Error('holder_rollback');
    });
    const auditPool = pool('test', 'app', 1, 's10-late');
    try {
      await holding;
      const runs: Promise<unknown>[] = [];
      const auditBroker = fixtureBroker(auditPool, journal);
      const tracked: Pick<ConnectionBroker, 'run'> = { run: (context, request, work, signal) => {
        const run = auditBroker.run(context, request, work, signal);
        runs.push(run.catch(() => undefined));
        return run;
      } };
      const started = Date.now();
      await assert.rejects(new PostgresBrainAudit(tracked, contexts.worker, 300).record(late, none, signal));
      assert.ok(Date.now() - started < 2_000, 'the audit gives up at its deadline');
      await delay(300);
      release();
      await assert.rejects(holder, /holder_rollback/);
      // Wait for the audit transaction itself to finish (COMMIT or ROLLBACK), then read from a fresh pool.
      await Promise.race([Promise.all(runs), delay(10_000).then(() => assert.fail('audit transaction did not settle'))]);
      const fresh = pool('test', 'app', 1, 's10-late-readback');
      try {
        const rows = await new PostgresBrainAudit(fixtureBroker(fresh, journal), contexts.worker).read(path, late.participantId);
        assert.deepEqual(rows.filter(row => row.activityId === 'late'), [], 'no late record after the turn saw unavailable');
      } finally {
        await close(fresh);
      }
    } finally {
      release();
      await holder.catch(() => undefined);
      await close(auditPool);
    }
  });

  await t.test('G4 S6a-2 Brain evidence origins and frozen partitions', suite =>
    brainSnapshotCases(suite, { broker, admin, worker: contexts.worker, foreign: contexts.b, path }));

  // D1 and D2 share registry setup and use a database and denial journal dedicated to this suite.
  await t.test('G4 PR-D D1 Brain provider registry', async suite => {
    const name = 'v2_d1_registry';
    const directory = join(temporary, 'd1-journal');
    await inspect(host, sql => sql.query(`CREATE DATABASE ${name}`));
    const mutationLogin = await withConnection(runtimeAdmin, async sql => String((await sql.query('SELECT session_user AS login')).rows[0]?.login));
    // Keep main admin. The D1/D2 base reserves 14 more slots and uses the last slot by phase.
    await Promise.all([host, app, recoveryPool, runtimeAdmin].map(close));
    const mainPools = new Set(active.keys());
    try {
      const d1 = { admin: pool(name), app: pool(name, 'app', 2), route: pool(name, 'route_writer', 2),
        credential: pool(name, 'credential_writer', 2), recovery: pool(name, 'recovery'), brainBroker: pool(name, 'brain_broker', 2),
        brainIngress: pool(name, 'brain_ingress', 2), inventoryVerifier: pool(name, 'brain_inventory_verifier', 2) };
      await mkdir(join(directory, 'ledger'), { recursive: true, mode: 0o700 });
      await mkdir(join(directory, 'witness'), { mode: 0o700 });
      const d1Journal = new FileDenialJournal(join(directory, 'ledger'), join(directory, 'witness', 'head.json'), randomBytes(32));
      await d1Journal.initialize();
      await inspect(d1.admin, sql => sql.query(`GRANT CREATE ON DATABASE ${name} TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await migrate(d1.admin);
      await seedDeployment(d1.admin);
      await seed(d1.admin);
      // Fresh, non-restored DB. D1 needs its ordinary gate before D2 mappings can be provisioned.
      await inspect(d1.admin, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton AND NOT restore_required'));
      const bound = (context: TenantContext) => issueFixtureContext(context, d1.admin, d1Journal);
      const brainBrokerUrl = new URL(databaseUri(name, 'brain_broker'));
      if (brainBrokerUrl.hostname === 'localhost') brainBrokerUrl.hostname = '127.0.0.1';
      await brainProviderRegistryCases(suite, {
        admin: d1.admin, app: d1.app, mutationLogin, route: d1.route, credential: d1.credential, recovery: d1.recovery,
        brainBroker: d1.brainBroker, brainBrokerUri: brainBrokerUrl.toString(), brainIngress: d1.brainIngress, inventoryVerifier: d1.inventoryVerifier,
        openLockObserver(race) {
          const observer = pool(name, undefined, 1, 'f01-lock-observer');
          race.after(() => close(observer));
          return observer;
        },
        openBrainClaim(scope) {
          const claim = pool(name, 'brain_ingress', 1, 'd2-claim');
          scope.after(() => close(claim));
          return claim;
        },
        broker: fixtureBroker(d1.app, d1Journal), journal: d1Journal,
        owner: await bound(contexts.gogo), companyOwner: await bound(contexts.company),
        wrongActor: await bound(contexts.admission), foreignActor: await bound(contexts.b),
        personalOwner: await bound(contexts.personal),
      });
    } finally {
      await Promise.all([...active.keys()].filter(pool => !mainPools.has(pool)).map(close));
      host = pool('postgres');
      app = pool('test', 'app', 2);
      recoveryPool = pool('test', 'recovery');
      runtimeAdmin = pool('test', 'runtime_admin', 2);
      broker = fixtureBroker(app, journal);
      await inspect(host, sql => sql.query(`DROP DATABASE ${name} WITH (FORCE)`));
      await rm(directory, { recursive: true, force: true });
    }
  });

  async function brainRegistrySchemaDigest(db: ConnectionPool) {
    const relations = ['brain_route_generations', 'brain_source_registrations',
      'brain_principal_credentials', 'brain_provider_events'];
    const functions = ['brain_registry_safe_json', 'brain_registry_writer_authorized', 'brain_registry_reason_grant',
      'brain_registry_scope_authorized', 'brain_route_generation_visible', 'brain_source_registration_visible',
      'brain_registry_replayed', 'brain_registration_set_ready', 'stage_brain_route_generation',
      'register_brain_source', 'activate_brain_route_generation', 'revoke_brain_route_generation',
      'advance_brain_credential_epoch', 'revoke_brain_principal_credential'];
    return withConnection(db, async sql => canonicalDigest({
      columns: (await sql.query(`SELECT c.relname,a.attnum,a.attname,format_type(a.atttypid,a.atttypmod) AS type,
          a.attnotnull,pg_get_expr(d.adbin,d.adrelid) AS default_value
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
        LEFT JOIN pg_attrdef d ON (d.adrelid,d.adnum)=(a.attrelid,a.attnum)
        WHERE n.nspname='v2' AND c.relname=ANY($1) ORDER BY c.relname,a.attnum`, [relations])).rows,
      constraints: (await sql.query(`SELECT c.relname,k.conname,k.contype,pg_get_constraintdef(k.oid,true) AS definition
        FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname='v2' AND c.relname=ANY($1) ORDER BY c.relname,k.conname`, [relations])).rows,
      indexes: (await sql.query(`SELECT tablename,indexname,indexdef FROM pg_indexes
        WHERE schemaname='v2' AND tablename=ANY($1) ORDER BY tablename,indexname`, [relations])).rows,
      policies: (await sql.query(`SELECT tablename,policyname,roles,cmd,qual,with_check FROM pg_policies
        WHERE schemaname='v2' AND tablename=ANY($1) ORDER BY tablename,policyname`, [relations])).rows,
      privileges: (await sql.query(`SELECT table_name,grantee,privilege_type FROM information_schema.role_table_grants
        WHERE table_schema='v2' AND table_name=ANY($1) ORDER BY table_name,grantee,privilege_type`, [relations])).rows,
      functions: (await sql.query(`SELECT p.proname,pg_get_function_identity_arguments(p.oid) AS arguments,
          pg_get_userbyid(p.proowner) AS owner,p.prosecdef,pg_get_functiondef(p.oid) AS definition
        FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname='v2' AND p.proname=ANY($1) ORDER BY p.proname,arguments`, [functions])).rows,
    }));
  }

  await t.test('D1 fresh/0032 upgrade share one schema digest; failed migration, concurrent retry and restart preserve history', async () => {
    const name = 'v2_d1_upgrade';
    await inspect(host, sql => sql.query('CREATE DATABASE v2_d1_upgrade'));
    const db = pool(name, undefined, 2);
    try {
      await inspect(db, sql => sql.query(`GRANT CREATE ON DATABASE v2_d1_upgrade TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await applyHistoricalMigrations(db, '0032_brain_snapshots.sql');
      await seedDeployment(db);
      await seed(db);
      const before = await withConnection(db, sql => sql.query(
        'SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal'));
      assert.equal(before.rows.at(-1)?.name, '0032_brain_snapshots.sql');
      assert.equal((await withConnection(db, sql => sql.query('SELECT count(*)::integer AS count FROM v2.brains'))).rows[0]?.count, 4);
      await assert.rejects(migrate(db, undefined, 'recovery/014'), /recovery_014_unapproved_prefix/);
      assert.deepEqual((await withConnection(db, sql => sql.query(
        'SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal'))).rows, before.rows);

      const migration = await readFile(new URL('../../migrations/0033_brain_provider_bindings.sql', import.meta.url), 'utf8');
      await assert.rejects(withConnection(db, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_owner');
        await sql.query(migration);
        await sql.query('SELECT 1/0');
      })), { code: '22012' });
      assert.equal((await withConnection(db, sql => sql.query(
        "SELECT to_regclass('v2.brain_route_generations') AS relation"))).rows[0]?.relation, null);
      assert.deepEqual((await withConnection(db, sql => sql.query(
        'SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal'))).rows, before.rows);

      await Promise.all([migrate(db), migrate(db)]);
      await migrate(db);
      const after = await withConnection(db, sql => sql.query(
        'SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal'));
      assert.equal(after.rows.length, migrations.length);
      const registryRecovery = await readFile(new URL('../../migrations/0034_brain_registry_recovery.sql', import.meta.url), 'utf8');
      assert.deepEqual(after.rows[31], {
        ordinal: 32, name: '0034_brain_registry_recovery.sql', digest: sha256(registryRecovery),
      });
      assert.equal((await withConnection(db, sql => sql.query('SELECT count(*)::integer AS count FROM v2.brains'))).rows[0]?.count, 4);
      assert.equal(await brainRegistrySchemaDigest(db), await brainRegistrySchemaDigest(admin));
    } finally {
      await close(db);
      await inspect(host, sql => sql.query('DROP DATABASE v2_d1_upgrade'));
    }
  });

  // These ingress cases commit their own audit/outbox rows. Keep them outside the legacy restore baseline.

  await t.test('0037 → 0039 preserves verified evidence of pre-existing approved Goals', async child => {
    const name = 'v2_goal_evidence_upgrade';
    await inspect(host, sql => sql.query('CREATE DATABASE v2_goal_evidence_upgrade'));
    const db = pool(name);
    const application = pool(name, 'app', 2);
    const directory = await mkdtemp(join(tmpdir(), 'v2-evidence-upgrade-'));
    try {
      await mkdir(join(directory, 'ledger'), { mode: 0o700 });
      await mkdir(join(directory, 'witness'), { mode: 0o700 });
      const authority = new FileDenialJournal(join(directory, 'ledger'), join(directory, 'witness', 'head.json'), randomBytes(32));
      await authority.initialize();
      await inspect(db, sql => sql.query(`GRANT CREATE ON DATABASE v2_goal_evidence_upgrade TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await applyHistoricalMigrations(db, '0037_brain_claim_peer_binding.sql');
      await seedDeployment(db);
      const recovery = pool(name, 'recovery');
      const verifier = pool(name, 'brain_inventory_verifier');
      try { await restoreEmptyFixture(recovery, verifier, authority); }
      finally { await Promise.all([close(recovery), close(verifier)]); }
      const broker = fixtureBroker(application, authority);
      const scope = { ...gogo, productId: 'goal-evidence-upgrade' };
      const bindings = await seedReasoningScope(db, scope, authority);
      const cases = [];
      for (const legacyManifest of ['verified', 'mismatch'] as const) {
        const f = await reasoningFixture(db, broker, bindings, `legacy-${legacyManifest}`, { approved: true, legacyManifest });
        await f.begin();
        const grantId = `legacy-brain-${legacyManifest}`;
        const resource = { scope, kind: 'brain' as const, resourceId: f.input.brain };
        const entry = { ...grant(f.ownerContext.principal.subject, { version: 1, capabilityId: grantId, action: 'read',
          purpose: 'reason', exportAllowed: false, resource }, grantId, scope),
        kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z' };
        await provision(db, sql => storeGrant(sql, entry, f.ownerContext));
        cases.push({ f, entry, legacyManifest });
      }
      await applyHistoricalMigrations(db, '0038_goal_evidence_bindings.sql');
      await migrate(db);
      const bindingsFor = (goalId: string) => withConnection(db, async sql => (await sql.query(
        'SELECT 1 FROM v2.goal_evidence_bindings WHERE (scope_id,goal_id)=($1,$2)', [scopeKey(scope), goalId])).rowCount);
      const artifactState = () => withConnection(db, async sql => (await sql.query(
        'SELECT evidence_id,brain_id,digest,ciphertext FROM v2.artifacts WHERE scope_id=$1 ORDER BY brain_id,evidence_id', [scopeKey(scope)])).rows);
      const before = await artifactState();
      const gate = new PolicyGate(new PrincipalBroker(application, authority, fixtureDeployment, () => assert.fail('verified context')));
      for (const { f, entry, legacyManifest } of cases) {
        assert.equal(await bindingsFor(f.path.goalId), 0);
        const collector = goalArtifactCollector(broker, f.decrypt, {
          purposes: { read: 'reason', export: 'verify' }, receipt: () => {},
          policy: { gate, grant: () => Promise.resolve({ grantId: entry.grantId, revision: entry.revision, revokeEpoch: entry.revokeEpoch }) },
          recovery: { pool: db, origin: () => Promise.resolve(f.origin) },
        });
        const read = () => collector.use(f.ownerContext, f.path, [f.input], 'citation', child.signal, provenanceManifest);
        if (legacyManifest === 'verified') {
          assert.deepEqual(await read(), f.plan.planning.provenance);
          assert.equal(await bindingsFor(f.path.goalId), 1);
          assert.deepEqual(await read(), f.plan.planning.provenance);
        } else {
          await assert.rejects(read(), /missing_evidence/);
          assert.equal(await bindingsFor(f.path.goalId), 0);
        }
      }
      assert.deepEqual(await artifactState(), before);
      await child.test('F-02 Goal artifact proof precedence', it => goalEvidenceProofCases(it, db, application, authority, bindings));
    } finally {
      await Promise.all([close(application), close(db)]);
      await inspect(host, sql => sql.query('DROP DATABASE v2_goal_evidence_upgrade'));
      await rm(directory, { recursive: true, force: true });
    }
  });
  await t.test('#270 Goal executable commits, reads and approves through PostgreSQL', () =>
    withGoalCliDatabase(host, databaseUri('postgres'), async (db, uri) => {
      const appUri = uri(databaseUri('postgres', 'app'));
      const cliApp = postgresPool(appUri, 1);
      const cliRuntime = postgresPool(uri(databaseUri('postgres', 'runtime_admin')), 1);
      const cliRecovery = postgresPool(uri(databaseUri('postgres', 'recovery')), 1);
      const verifier = postgresPool(uri(databaseUri('postgres', 'brain_inventory_verifier')), 1);
      try {
        await seed(db);
        await restoreEmptyFixture(cliRecovery, verifier, journal);
        const base = { postgresUri: appUri, head: await journal.head() };
        await productBGoalCliCase(db, base);

        const f = await reviewFixture('goal-cli-owner', [], plan.tasks,
          { admin: db, app: cliApp, runtimeAdmin: cliRuntime, broker: fixtureBroker(cliApp, journal) });
        const goalResource = { scope: gogo, kind: 'goal', resourceId: f.target.goalId } as const;
        const approvalResource = { ...f.candidate.path, kind: 'approval', resourceId: f.candidate.path.planId, taskId: null } as const;
        const refs = [
          ['goal.read', 'read', goalResource],
          ['owner_review.open', 'open', approvalResource],
          ['owner_review.respond', 'respond', approvalResource],
        ] as const;
        const grantRef = ({ grantId, revision, revokeEpoch }: Grant) => ({ grantId, revision, revokeEpoch });
        const grants: Record<string, ReturnType<typeof grantRef>> = {};
        await provision(db, async sql => {
          for (const [operation, action, resource] of refs) {
            const grant = direct('goal-cli-' + operation, f.cli, f.cli, {
              version: 1, capabilityId: 'goal-cli-owner-review', action, purpose: 'owner-review', exportAllowed: false, resource,
            });
            await storeGrant(sql, grant, f.cli);
            grants[operation] = grantRef(grant);
          }
        });
        const approval = f.grantFor(f.candidate, 'approve');
        await ownerGoalCliCase(db, f.target, planDigest(f.candidate), { ...base, grants, review: {
          candidate: f.candidate, digests: pinnedDigests,
          decision: { grants: { ...grantSnapshot, grants: [approval] },
            authorization: { capability: approval.capability, grant: grantRef(approval) } },
        } });
      } finally {
        await Promise.all([cliApp, cliRuntime, cliRecovery, verifier].map(pool => pool.end()));
      }
    }));

  await t.test('S4a PostgreSQL ingress', async suite => {
    const name = 'v2_s4a_ingress';
    await inspect(host, sql => sql.query('CREATE DATABASE v2_s4a_ingress'));
    const admin = pool(name);
    const app = pool(name, 'app', 2);
    const runtimeAdmin = pool(name, 'runtime_admin');
    const recover = pool(name, 'recovery');
    try {
      await inspect(admin, sql => sql.query(`GRANT CREATE ON DATABASE v2_s4a_ingress TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await suite.test('A3S10-F-05 recovery stops at 0029 before normal DDL or revocation', async () => {
        await applyHistoricalMigrations(admin, '0029_command_policy.sql');
        const history = () => withConnection(admin, sql => sql.query(
          'SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal'));
        const before = (await history()).rows;
        assert.equal(before.at(-1)?.name, '0029_command_policy.sql');
        await assert.rejects(migrate(admin, undefined, 'recovery/014'), /recovery_014_unapproved_prefix/);
        assert.deepEqual((await history()).rows, before);
      });
      await migrate(admin);
      await seedDeployment(admin);
      await seed(admin);
      const verifier = pool('v2_s4a_ingress', 'brain_inventory_verifier');
      try { await restoreEmptyFixture(recover, verifier, journal); }
      finally { await close(verifier); }
      const db = { admin, app, runtimeAdmin, broker: fixtureBroker(app, journal) };
      await suite.test('S4a R-B-POS-1 Product B commits and replays only its own goal with one linked allow',
        () => productBCliCase(admin, app, journal));
      await suite.test('G4S4A-F-09 PostgreSQL R-ROLE-1 denies three submissions and lets the same employee answer their handoff',
        () => roleHandoffCase(db));
      await suite.test('S4a R-APR-1/R-APR-2 Owner Telegram signature and current worker admission have linked receipts',
        child => ownerAdmissionCase(child, db));
      await suite.test('S4a R-EXP-1 exact PostgreSQL document export requires a live export grant and consent',
        () => documentExportCase(db));
      await suite.test('CrossTenantDocumentPolicyDenialAndDirectRLS', () => crossTenantDocumentCase(db));
      await suite.test('Scoped Goal trace readback', child => traceReadbackCases(child, admin, app, journal));
      await suite.test('GitHub effect reservation guard', child => githubEffectGuardCases(child, admin, app, journal));
      await suite.test('#14 handoff trace preserves reference and epoch through expiry and resume replay',
        child => handoffTraceCase(child, admin, app, journal));
      await untrustedInputCases(suite, admin, app, journal);
    } finally {
      await Promise.all([admin, app, runtimeAdmin, recover].map(close));
      await inspect(host, sql => sql.query('DROP DATABASE v2_s4a_ingress'));
    }
  });

  await t.test('G5 start through the admitted execution caller', async suite => {
    const pilotPassword = randomBytes(24).toString('hex');
    await inspect(host, sql => sql.query(`CREATE ROLE g5_exec_app LOGIN IN ROLE v2_app PASSWORD '${pilotPassword}'`));
    const controlPassword = randomBytes(24).toString('hex');
    await inspect(host, sql => sql.query(`CREATE ROLE g5_control LOGIN NOINHERIT IN ROLE v2_app,v2_runtime_admin PASSWORD '${controlPassword}'`));
    const doctorPassword = randomBytes(24).toString('hex');
    await inspect(host, sql => sql.query(`CREATE ROLE g5_doctor LOGIN PASSWORD '${doctorPassword}'`));
    suite.after(() => inspect(host, sql => sql.query('DROP ROLE g5_exec_app,g5_control,g5_doctor')));
    for (const [index, variant] of g5EntryVariants.entries()) {
      await suite.test(variant, async () => {
        const name = `v2_g5_entry_${index}`;
        await inspect(host, sql => sql.query(`CREATE DATABASE ${name}`));
        const database = pool(name);
        try {
          await inspect(database, sql => sql.query(`GRANT CREATE ON DATABASE ${name} TO v2_owner;
            GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
          const cut = g5EntryMigrationCut(variant);
          if (cut) await applyHistoricalMigrations(database, cut);
          else await migrate(database);
          await seedDeployment(database);
          if (variant === 'completion_dependency') {
            await inspect(database, sql => sql.query(`
              GRANT USAGE ON SCHEMA v2 TO g5_doctor;
              GRANT SELECT (singleton, is_open, watermark, head, pending, restore_required,
                brain_inventory_proof_id, registry_incarnation) ON v2.recovery_gate TO g5_doctor
            `));
          }
          const worker = fork(new URL('./fixtures/g5-entry-worker.ts', import.meta.url), {
            execArgv: ['--import', 'tsx'], env: { ...process.env, NODE_TEST_CONTEXT: '' },
            stdio: ['ignore', 'pipe', 'inherit', 'ipc'],
          });
          let output = '';
          worker.stdout?.setEncoding('utf8').on('data', (chunk: string) => { output += chunk; });
          const exited = once(worker, 'close');
          try {
            const appUrl = new URL(databaseUri(name, 'app'));
            if (variant.startsWith('host_preload') || variant === 'completion_dependency') {
              appUrl.username = 'g5_exec_app';
              appUrl.password = pilotPassword;
            }
            const controlUrl = new URL(appUrl);
            controlUrl.username = 'g5_control';
            controlUrl.password = controlPassword;
            const doctorUrl = new URL(appUrl);
            doctorUrl.username = 'g5_doctor';
            doctorUrl.password = doctorPassword;
            worker.send({ admin: databaseUri(name), app: appUrl.href, control: controlUrl.href, variant,
              ...(variant === 'completion_dependency' && { doctor: doctorUrl.href }),
              ...((variant === 'completion_readback_upgrade' || variant === 'completion_dependency') && { restore: {
                recovery: databaseUri(name, 'recovery'), verifier: databaseUri(name, 'brain_inventory_verifier'),
              } }),
            } satisfies G5EntryInput);
            assert.deepEqual(await within(exited, `G5 entry worker stalled: ${variant}`, variant.startsWith('host_preload') ? 65_000 : 30_000), [0, null], output);
          } finally {
            worker.kill();
            await exited;
          }
        } finally {
          await close(database);
          await inspect(host, sql => sql.query(`DROP DATABASE ${name}`));
        }
      });
    }
  });

  // V2-014 S5 runs on its own database and denial journal: its revocation must not move the main suite's journal head.
  await t.test('V2-014 S5 policy matrix and boundaries', async suite => {
    const name = 'v2_s5_policy';
    await inspect(host, sql => sql.query('CREATE DATABASE v2_s5_policy'));
    const db = { admin: pool(name), app: pool(name, 'app', 2), single: pool(name, 'app', 1), recovery: pool(name, 'recovery'),
      runtimeAdmin: pool(name, 'runtime_admin'), inventoryVerifier: pool(name, 'brain_inventory_verifier') };
    try {
      await inspect(db.admin, sql => sql.query(`GRANT CREATE ON DATABASE v2_s5_policy TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await migrate(db.admin);
      await seedDeployment(db.admin);
      await s5PolicyCases(suite, db);
    } finally {
      suite.diagnostic('S5 pools=close-start');
      await Promise.all(Object.values(db).map(close));
      suite.diagnostic('S5 pools=close-complete database=drop-start');
      await inspect(host, sql => sql.query('DROP DATABASE v2_s5_policy'));
      suite.diagnostic('S5 database=drop-complete');
    }
  });

  await t.test('#34 retrieve filters ACLs on cold, warm, revoked and switched-principal reads',
    suite => retrievalAclPostgresSuite(suite, host, pool, close));

  // V2-014 S6a-1 runs on its own database and denial journal: its revocation must not move the main suite's journal head.
  await t.test('V2-014 S6a-1 Brain execution resolver and authority', async suite => {
    await inspect(host, sql => sql.query('CREATE DATABASE v2_s6a1_brain'));
    const name = 'v2_s6a1_brain';
    const db = { admin: pool(name), app: pool(name, 'app', 2), recovery: pool(name, 'recovery'), runtimeAdmin: pool(name, 'runtime_admin'), inventoryVerifier: pool(name, 'brain_inventory_verifier') };
    try {
      await inspect(db.admin, sql => sql.query(`GRANT CREATE ON DATABASE v2_s6a1_brain TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await migrate(db.admin);
      await seedDeployment(db.admin);
      await s6a1BrainCases(suite, db);
    } finally {
      await Promise.all(Object.values(db).map(close));
      await inspect(host, sql => sql.query('DROP DATABASE v2_s6a1_brain'));
    }
  });

  // A-06 runs on its own databases and denial journals: snapshot copies must not move the main suite's journal head.
  await t.test('A-06 Brain registry revoke survives restore', suite => brainRegistryRecoveryCases(suite,
    { host, pool, databaseUri, close, seed, applyHistoricalMigrations, owner: contexts.gogo, companyOwner: contexts.company,
      peer: contexts.admission }));

  await t.test('F-04 SQL approval grants are bound to the full Goal, plan and task path', async () => {
    const taskId = plan.tasks[0]!.path.taskId;
    const taskGrant = direct('task-grant', contexts.gogo, contexts.gogo, {
      ...ownerGrant.capability, resource: { ...plan.path, kind: 'approval', resourceId: taskId, taskId },
    });
    await provision(admin, sql => storeGrant(sql, taskGrant, contexts.gogo));
    await broker.run(contexts.gogo, control, async sql => {
      for (const [grant, task] of [[ownerGrant, null], [taskGrant, taskId]] as const) {
        const check = async (goalId: string, planId: string, taskId: string | null) => {
          const { capability, grantee } = grant;
          return (await sql.query(`SELECT v2.control_grant($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) AS allowed`,
            [scopeKey(gogo), grant.grantId, grant.revision, grant.revokeEpoch, grantee.actorId, grantee.principalId,
              capability.resource.kind, capability.resource.resourceId, capability.action, capability.purpose,
              capability.capabilityId, grant.policyVersion, goalId, planId, taskId])).rows[0]?.allowed;
        };
        assert.equal(await check(path.goalId, plan.path.planId, task), true);
        assert.equal(await check('other-goal', plan.path.planId, task), false);
        assert.equal(await check(path.goalId, 'other-plan', task), false);
        assert.equal(await check(path.goalId, plan.path.planId, task === null ? taskId : null), false);
      }
    });
  });

  await t.test('PreCommitAbortDuplicateEventAndCompetingWriters', async () => {
    const commands = new Commands(broker, authority);
    await commands.execute(contexts.gogo, create);
    await seedPlanCritique(admin, contexts.gogo, plan);
    await assert.rejects(commands.execute(contexts.gogo, { ...publish, eventId: create.eventId }), { code: '23505' });
    await broker.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.plan_versions')).rowCount, 0);
      assert.equal((await sql.query('SELECT * FROM v2.audit')).rowCount, 1);
      assert.equal((await sql.query('SELECT * FROM v2.outbox')).rowCount, 1);
      assert.equal((await sql.query('SELECT * FROM v2.inbox')).rowCount, 1);
      assert.equal((await sql.query('SELECT revision FROM v2.goal_heads')).rows[0]?.revision, '1');
    });
    const competing = await Promise.allSettled([
      commands.execute(contexts.gogo, publish),
      commands.execute(contexts.gogo, { ...publish, ...commandFields('contender', 1) }),
    ]);
    assert.equal(competing.filter(r => r.status === 'fulfilled').length, 1);
    assert.equal(competing.filter(r => r.status === 'rejected').length, 1);
    await broker.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.plan_versions')).rowCount, 1);
      assert.equal((await sql.query('SELECT * FROM v2.outbox')).rowCount, 2);
    });
    await assert.rejects(broker.run(contexts.gogo, control, sql =>
      sql.query("UPDATE v2.plan_versions SET body='{}'")), { code: '42501' });
  });

  async function assertAdmissionRefusals(reader: ConnectionBroker, proof: NonNullable<Parameters<ConnectionBroker['run']>[1]['order']>,
    raw: { superuser: ConnectionPool; head: () => ReturnType<FileDenialJournal['head']> }) {
    const readHead = () => reader.run(contexts.gogo, control, async sql =>
      (await sql.query('SELECT * FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', goalKey)).rows);
    const original = await readHead();
    assert.equal(original[0]?.admission_open, false);
    const open = 'UPDATE v2.goal_heads SET admission_open=true WHERE (scope_id,goal_id)=($1,$2)';
    // Fable S2 F-03: the approval clause is reached only by the service worker with the current proof. Each case
    // changes one fact as superuser, then opens as v2_app in the same transaction, which always rolls back.
    const rawOpen = async (setup: (sql: Sql) => Promise<unknown>) => {
      const head = await raw.head();
      await withConnection(raw.superuser, client => transaction(client, async sql => {
        await setup(sql);
        await sql.query('SET LOCAL ROLE v2_app');
        await bindTenantSettings(sql, contexts.admission, { ...control, order: proof }, head,
          { environmentId: fixtureDeployment.environmentId, policyDigest: fixturePolicyDigest });
        assert.deepEqual((await sql.query(open + ' RETURNING admission_open', goalKey)).rows, [{ admission_open: true }]);
        throw new Error('raw_admission_fixture_rollback');
      }));
    };
    const latestApproval = `SELECT scope_id,goal_id,plan_id,task_id,approval_id,callback_id,command_id,plan_digest,
      decision_sequence,body FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2) AND task_id IS NULL
      ORDER BY decision_sequence DESC LIMIT 1`;
    const newerDecision = (body: string) => (sql: Sql) => sql.query(`INSERT INTO v2.approvals
      (scope_id,goal_id,plan_id,task_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
      SELECT scope_id,goal_id,plan_id,task_id,'raw-'||approval_id,'raw-'||callback_id,'raw-'||command_id,plan_digest,
        decision_sequence+1000,
        -- approvals_check (0003) binds approval_id and command_id to the body, so rename them there too.
        jsonb_set(jsonb_set(${body}, '{approvalId}', to_jsonb('raw-'||approval_id)), '{commandId}', to_jsonb('raw-'||command_id))
      FROM (${latestApproval}) a`, goalKey);
    await assert.rejects(rawOpen(() => Promise.resolve()), /raw_admission_fixture_rollback/, 'raw harness positive control');
    assert.deepEqual(await readHead(), original);
    for (const [label, setup] of [
      ['latest decision is reject', newerDecision(`jsonb_set(body,'{decision}','"reject"')`)],
      ['approval for an older scope epoch', newerDecision(`jsonb_set(body,'{scopeEpoch}',to_jsonb((body->>'scopeEpoch')::bigint-1))`)],
      ['Owner grant epoch bumped', (sql: Sql) => sql.query(`UPDATE v2.grant_epochs e SET revoke_epoch=e.revoke_epoch+1
        FROM (${latestApproval}) a WHERE (e.scope_id,e.grant_id)=(a.scope_id,a.body#>>'{authorization,grantId}')`, goalKey)],
    ] as const) {
      await assert.rejects(rawOpen(setup), /current_owner_approval_required/, label);
      assert.deepEqual(await readHead(), original, label);
    }
    const serviceOnApi = await issueFixtureContext(createTrustedAdapter(() => ({
      version: 1, channel: 'api', boundScope: gogo, authenticatedActorId: contexts.admission.principal.subject.actorId,
      scopeEpoch: epoch, selectedPrincipal: contexts.admission.principal, sessionId: 'service-on-api',
    } satisfies VerifiedSession))(undefined));
    await assert.rejects(reader.run(serviceOnApi, { ...control, order: proof }, sql => sql.query(open, goalKey)),
      /admission_worker_required/, 'service principal on a human channel');
    assert.deepEqual(await readHead(), original);
    for (const [context, order, message] of [
      [contexts.gogo, proof, 'admission_worker_required'],
      [contexts.admission, undefined, 'workflow_order_required'],
      [contexts.admission, { ...proof, token: sha256('stale token') }, 'workflow_order_required'],
      [contexts.admission, { ...proof, sequence: proof.sequence - 1 }, 'workflow_order_required'],
      [contexts.admission, { ...proof, lineage: randomUUID() }, 'workflow_order_required'],
    ] as const) {
      await assert.rejects(reader.run(context, { ...control, ...(order && { order }) }, sql =>
        sql.query(open, goalKey)), new RegExp(message));
      assert.deepEqual(await readHead(), original);
    }
    await assert.rejects(reader.run(contexts.admission, { ...control, order: proof }, sql =>
      sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch,admission_open)
        VALUES ($1,$2,$3,true) ON CONFLICT DO NOTHING`, [...goalKey, epoch])), /admission_head_must_start_closed/);
    assert.deepEqual(await readHead(), original);
    await assert.rejects(reader.run(contexts.admission, { ...control, order: proof }, sql =>
      sql.query(open.replace('admission_open=true', 'admission_open=true, scope_epoch=scope_epoch+1'), goalKey)),
    /admission_head_binding_changed/);
    assert.deepEqual(await readHead(), original);
    await assert.rejects(reader.run(contexts.admission, { ...control, order: proof }, async sql => {
      const rawOpen = open + ' AND NOT admission_open RETURNING admission_open';
      assert.deepEqual((await sql.query(rawOpen, goalKey)).rows, [{ admission_open: true }]);
      assert.equal((await sql.query(rawOpen, goalKey)).rowCount, 0);
      throw new Error('raw_admission_fixture_rollback');
    }), /raw_admission_fixture_rollback/);
    assert.deepEqual(await readHead(), original);
  }

  async function assertOpenHeadBinding(reader: ConnectionBroker) {
    const readHead = () => reader.run(contexts.gogo, control, async sql =>
      (await sql.query('SELECT * FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', goalKey)).rows);
    const admitted = await readHead();
    assert.equal(admitted[0]?.admission_open, true);
    for (const change of ['plan_id=NULL', 'scope_epoch=scope_epoch+1']) {
      await assert.rejects(reader.run(contexts.admission, control, sql =>
        sql.query(`UPDATE v2.goal_heads SET ${change} WHERE (scope_id,goal_id)=($1,$2)`, goalKey)), /admission_head_binding_changed/);
      assert.deepEqual(await readHead(), admitted);
    }
  }

  await t.test('I-ROOT-2 runtime logins cannot assume bootstrap or write policy tables directly', async () => {
    for (const login of [app, runtimeAdmin, recoveryPool]) {
      await assert.rejects(withConnection(login, client => transaction(client, sql =>
        sql.query('SET LOCAL ROLE v2_provision'))), { code: '42501' });
    }
    for (const [login, role] of [[app, 'v2_app'], [runtimeAdmin, 'v2_runtime_admin']] as const) {
      for (const table of ['grants', 'grant_epochs', 'identity_bindings', 'memberships', 'policy_decisions']) {
        await assert.rejects(withConnection(login, client => transaction(client, async sql => {
          await sql.query(`SET LOCAL ROLE ${role}`);
          await sql.query(`INSERT INTO v2.${table} DEFAULT VALUES`);
        })), { code: '42501' });
      }
      // Fable S2 F-09: 42501 is shared by a missing privilege and a row-security refusal. Assert the privilege itself
      // is absent, so granting INSERT/UPDATE/DELETE to a runtime role (T-6d) fails here even if RLS still refuses.
      for (const [table, privilege] of [...['grants', 'grant_epochs', 'identity_bindings', 'memberships', 'policy_decisions']
        .map(table => [table, 'INSERT'] as const), ['deployment', 'UPDATE'], ['grant_epochs', 'UPDATE'], ['policy_decisions', 'UPDATE'],
      ['policy_decisions', 'DELETE']] as const) {
        const held = await withConnection(admin, sql => sql.query('SELECT has_table_privilege($1,$2,$3) AS held',
          [role, 'v2.' + table, privilege]));
        assert.equal(held.rows[0]?.held, false, `${role} ${privilege} v2.${table}`);
      }
      for (const write of ['UPDATE v2.deployment SET policy_digest=DEFAULT', 'UPDATE v2.grant_epochs SET revision=DEFAULT',
        'UPDATE v2.policy_decisions SET code=DEFAULT', 'DELETE FROM v2.policy_decisions']) {
        await assert.rejects(withConnection(login, client => transaction(client, async sql => {
          await sql.query(`SET LOCAL ROLE ${role}`);
          await sql.query(write);
        })), { code: '42501' });
      }
    }
  });

  await t.test('V2-014 S3 policy services', async t2 => {
    const name = 'v2_policy_services';
    await inspect(host, sql => sql.query('CREATE DATABASE v2_policy_services'));
    const [db, application, mutation, recover, inventoryVerifier] = [
      pool(name), pool(name, 'app'), pool(name, 'runtime_admin'), pool(name, 'recovery'), pool(name, 'brain_inventory_verifier')];
    try {
      const ledger = join(temporary, 'policy-services');
      const entries = join(ledger, 'entries');
      await mkdir(entries, { recursive: true, mode: 0o700 });
      const journal = new FileDenialJournal(entries, join(ledger, 'head.json'), randomBytes(32));
      await journal.initialize();
      await inspect(db, sql => sql.query(`GRANT CREATE ON DATABASE v2_policy_services TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await migrate(db);
      await seedDeployment(db);
      await seed(db);
      await policyServiceCases(t2, {
        db, app: application, mutation, recoveryPool: recover, inventoryVerifier, journal, personalOwner: contexts.personal,
        async seedGoal() {
          const path = { scope: gogo, goalId: 's3-receipt-goal' };
          const label = 's3-seed-goal';
          await new Commands(fixtureBroker(application, journal)).execute(contexts.gogo, {
            ...commandFields(label, 0), path, kind: 'create_goal', goal: { ...goal, path },
          });
        },
      });
    } finally {
      await Promise.all([close(recover), close(mutation), close(application), close(db), close(inventoryVerifier)]);
      await inspect(host, sql => sql.query('DROP DATABASE v2_policy_services'));
    }
  });

  await t.test('I-RB-1 forward upgrade from 0025 and recovery/014 preserve data and the admission guard', async t2 => {
    const dbName = 'v2_policy_upgrade';
    await inspect(host, sql => sql.query('CREATE DATABASE v2_policy_upgrade'));
    const [db, application, mutation, recover] = [pool(dbName), pool(dbName, 'app'), pool(dbName, 'runtime_admin'),
      pool(dbName, 'recovery')];
    try {
      const witness = join(temporary, 'policy-journal');
      await mkdir(witness, { mode: 0o700 });
      const entries = join(witness, 'entries');
      await mkdir(entries, { mode: 0o700 });
      const denialJournal = new FileDenialJournal(entries, join(witness, 'head.json'), randomBytes(32));
      await denialJournal.initialize();
      const policyRecovery = new Recovery(recover, denialJournal);
      await inspect(db, sql => sql.query(`GRANT CREATE ON DATABASE v2_policy_upgrade TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await applyHistoricalMigrations(db, '0025_critique_attest_binding.sql');
      await seed(db);
      await policyRecovery.restoreLegacy(() => Promise.resolve());
      const reader = fixtureBroker(application, denialJournal);
      const upgradePath = { ...path, goalId: 'pre-policy-existing' };
      const upgradeGoal = { ...goal, path: upgradePath };
      const upgradeCreate = { ...commandFields('pre-policy-create', 0), path: upgradePath, kind: 'create_goal', goal: upgradeGoal };
      const existing = () => reader.run(contexts.gogo, control, sql =>
        sql.query('SELECT body FROM v2.goals WHERE goal_id=$1', [upgradePath.goalId]));
      const readBrain = () => reader.run(contexts.gogo, read, sql => sql.query('SELECT brain_id FROM v2.brains ORDER BY brain_id'));
      const brains = (await readBrain()).rows;
      assert.ok(brains.length > 0);

      await applyHistoricalMigrations(db, '0028_policy_facts.sql');
      assert.equal((await readBrain()).rowCount, 0);
      await seedDeployment(db);
      assert.deepEqual((await readBrain()).rows, brains);

      const deploymentBinding = { environmentId: fixtureDeployment.environmentId, policyDigest: fixturePolicyDigest };
      const accessControl = { purpose: 'access-control', action: 'read' } as const;
      async function mutationTx<T>(context: TenantContext, work: (sql: Sql) => Promise<T>,
        head = genesisHead, binding = deploymentBinding) {
        return withConnection(mutation, client => transaction(client, async sql => {
          await sql.query('SET LOCAL ROLE v2_runtime_admin');
          await bindTenantSettings(sql, context, accessControl, head, binding);
          return work(sql);
        }));
      }
      const genesisHead = await denialJournal.head();
      const receipt = (label: string) => ({ decisionId: sha256(label), requestDigest: sha256(label + ':request'),
        targetDigest: sha256(label + ':target'), commandId: label, correlationId: label });
      const issueRoot = 'SELECT v2.issue_root_grant($1,$2,$3,$4)';
      const delegate = 'SELECT v2.delegate_grant($1,$2,$3,$4)';
      const bindIdentity = 'SELECT v2.bind_identity($1,$2,$3,$4,$5)';
      const revokedAuthorized = 'SELECT v2.revoke_authorized($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS allowed';

      async function membership(scope: Scope, principalId: string, role: VerifiedSession['selectedPrincipal']['role'],
        privileges = ['command', 'goal_read'], active = true) {
        await provision(db, async sql => {
          await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges,active)
            VALUES ($1,$2,$2,$3,$4,$5,$6,$7)`, [scopeKey(scope), principalId, role, epoch,
            ['access-control', 'command', 'knowledge'], privileges, true]);
        });
        const context = await issueFixtureContext(createTrustedAdapter(() => ({
          version: 1, channel: 'api', scopeEpoch: epoch, sessionId: principalId, boundScope: scope,
          authenticatedActorId: principalId, selectedPrincipal: { version: 1, role, scope,
            subject: { principalId, actorId: principalId } },
        } satisfies VerifiedSession))(undefined), db, denialJournal);
        if (!active) await provision(db, async sql => {
          await sql.query('UPDATE v2.memberships SET active=false WHERE scope_id=$1 AND principal_id=$2', [scopeKey(scope), principalId]);
        });
        return context;
      }

      const companyOwner = await membership(organization, 'policy-company-owner', 'owner');
      const productBOwner = await membership(productB, 'policy-product-b-owner', 'owner');
      const disabledOwner = await membership(gogo, 'policy-disabled-owner', 'owner', ['command'], false);
      const readGrant = (label: string, owner: TenantContext, grantee: TenantContext = owner, scope = owner.principal.scope) =>
        direct(label, owner, grantee, { version: 1, capabilityId: 'policy-inspect', action: 'read', purpose: 'knowledge',
          exportAllowed: false, resource: { scope, kind: 'brain', resourceId: 'brain' } });
      const mutationArgs = (body: object, label: string, head = genesisHead) =>
        [body, head.sequence, head.hash, receipt(label)];
      const identity = (context: TenantContext, label: string) => ({
        channel: 'gogo_telegram', externalDigest: sha256(label), scopeId: scopeKey(context.principal.scope), epoch,
        ...context.principal.subject, active: true,
      });
      const mutationState = (label: string) => withConnection(db, async sql => (await sql.query(`SELECT
        (SELECT count(*)::int FROM v2.grants WHERE grant_id=$1) AS grants,
        (SELECT count(*)::int FROM v2.grant_epochs WHERE grant_id=$1) AS epochs,
        (SELECT count(*)::int FROM v2.policy_decisions WHERE correlation_id=$1 AND outcome='allow') AS allows,
        (SELECT count(*)::int FROM v2.policy_decisions WHERE correlation_id=$1 AND outcome='deny') AS denies`, [label])).rows[0]);

      await t2.test('I-ROOT-1 scope Owners issue and bind before any Goal exists in their scopes', async () => {
        for (const owner of [companyOwner, productBOwner, contexts.personal]) {
          const scope = owner.principal.scope;
          await withConnection(db, async sql => assert.equal((await sql.query('SELECT 1 FROM v2.goals')).rowCount, 0));
          const label = owner.sessionId + '-root';
          await mutationTx(owner, sql => sql.query(issueRoot, mutationArgs(readGrant(label, owner), label)));
          assert.deepEqual(await mutationState(label), { grants: 1, epochs: 1, allows: 1, denies: 0 });
          const binding = identity(owner, label);
          await mutationTx(owner, sql => sql.query(bindIdentity,
            [binding, null, genesisHead.sequence, genesisHead.hash, receipt(label + '-bind')]));
          const args = [scopeKey(scope), label, 2, 4, owner.principal.subject.actorId,
            owner.principal.subject.principalId, epoch, fixturePolicyDigest, fixtureDeployment.environmentId, owner.channel];
          // D-33: revoke_authorized is internal to authorize_revocation now; read the predicate as superuser.
          await withConnection(db, async sql => {
            const canRevoke = async (input: unknown[]) => (await sql.query(revokedAuthorized, input)).rows[0]?.allowed;
            assert.equal(await canRevoke(args), true);
            assert.equal(await canRevoke(args.with(6, epoch - 1)), false);
            assert.equal(await canRevoke(args.with(7, sha256('stale policy'))), false);
          });
        }

        for (const [owner, target] of [[companyOwner, personal], [contexts.company, organization],
          [productBOwner, gogo], [contexts.admission, gogo], [disabledOwner, gogo]] as const) {
          const label = owner.sessionId + '-root-denied';
          await assert.rejects(mutationTx(owner, sql => sql.query(issueRoot,
            mutationArgs(readGrant(label, owner, owner, target), label))), { code: '42501' });
          assert.deepEqual(await mutationState(label), { grants: 0, epochs: 0, allows: 0, denies: 0 });
        }
      });

      await t2.test('D-33 only v2_recovery writes a grant.revoke allow row, after the check and with the pending denial', async () => {
        const owner = companyOwner;
        const grantId = owner.sessionId + '-root';
        const authorizeRevocation = 'SELECT v2.authorize_revocation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) AS authorized';
        const revocationArgs = (label: string, memberEpoch = epoch) => [scopeKey(owner.principal.scope), grantId, 2, 4,
          owner.principal.subject.actorId, owner.principal.subject.principalId, memberEpoch, fixturePolicyDigest,
          fixtureDeployment.environmentId, owner.channel, owner.sessionId, receipt(label)];
        const denial = (commandId: string) => ({ commandId, kind: 'revoke_grant', scope: owner.principal.scope, targetId: grantId });
        const revokeRows = (label: string) => withConnection(db, async sql => (await sql.query(`SELECT operation,binding_kind,
          command_id,grant_id FROM v2.policy_decisions WHERE correlation_id=$1`, [label])).rows);
        const asRecovery = (pending: string | null, label: string, memberEpoch = epoch) =>
          withConnection(db, client => transaction(client, async sql => {
            await sql.query('UPDATE v2.recovery_gate SET pending=$1 WHERE singleton', [pending && denial(pending)]);
            await sql.query('SET LOCAL ROLE v2_recovery');
            const result = (await sql.query(authorizeRevocation, revocationArgs(label, memberEpoch))).rows[0]?.authorized;
            await sql.query('RESET ROLE');
            return result;
          }));
        const clearPending = () => withConnection(db, sql => sql.query('UPDATE v2.recovery_gate SET pending=NULL WHERE singleton'));
        try {
          assert.equal(await asRecovery('revoke-authorized', 'revoke-authorized'), true);
          assert.deepEqual(await revokeRows('revoke-authorized'),
            [{ operation: 'grant.revoke', binding_kind: 'policy_mutation', command_id: 'revoke-authorized', grant_id: grantId }]);
          await clearPending();
          await assert.rejects(asRecovery('revoke-stale', 'revoke-stale', epoch - 1), /revoke_not_authorized/, 'unauthorized writes');
          assert.deepEqual(await revokeRows('revoke-stale'), []);
          await assert.rejects(asRecovery('another-command', 'revoke-unpending'), /policy_allow_unlinked/);
          assert.deepEqual(await revokeRows('revoke-unpending'), []);
          await assert.rejects(asRecovery(null, 'revoke-no-pending'), /policy_allow_unlinked/);
          assert.deepEqual(await revokeRows('revoke-no-pending'), []);
        } finally {
          await clearPending();
        }
        for (const [role, permitted] of [['v2_recovery', true], ['v2_app', false], ['v2_runtime_admin', false], ['v2_provision', false]] as const) {
          const privilege = await withConnection(db, sql => sql.query("SELECT has_function_privilege($1,$2,'EXECUTE') AS permitted",
            [role, 'v2.authorize_revocation(text,text,bigint,bigint,text,text,bigint,text,text,text,text,jsonb)']));
          assert.equal(privilege.rows[0]?.permitted, permitted, role);
          if (!permitted) {
            await assert.rejects(withConnection(db, client => transaction(client, async sql => {
              await sql.query(`SET LOCAL ROLE ${role}`);
              await sql.query(authorizeRevocation, revocationArgs(role + '-call'));
            })), { code: '42501' });
          }
        }
        const internal = await withConnection(db, sql => sql.query("SELECT has_function_privilege('v2_recovery',$1,'EXECUTE') AS permitted",
          ['v2.revoke_authorized(text,text,bigint,bigint,text,text,bigint,text,text,text)']));
        assert.equal(internal.rows[0]?.permitted, false);
      });

      const historicalEvent = await new Commands(reader).execute(contexts.gogo, upgradeCreate);
      const before = (await existing()).rows;
      assert.deepEqual(before, [{ body: upgradeGoal }]);

      await t2.test('I-BIND-1 the SQL binding path preserves legacy viewer/member privileges and requires explicit admin', async () => {
        const imported = mapV1Acl({ users: [{ id: 101, role: 'viewer' }, { id: 102, role: 'member' }] }).bindings;
        const owner = contexts.gogo;
        const resolve = (external: string, scope = scopeKey(gogo)) => withConnection(application, sql =>
          sql.query('SELECT * FROM v2.resolve_principal($1,$2,$3)', ['gogo_telegram', sha256(external), scope]));
        const bind = (target: TenantContext, key: string, namedBy: string | null = null, caller = owner) =>
          mutationTx(caller, sql => sql.query(bindIdentity, [identity(target, key), namedBy, genesisHead.sequence,
            genesisHead.hash, receipt('bind-' + key)]));
        const roleBindings = [];
        for (const entry of imported) {
          const target = await membership(gogo, 'policy-user-' + entry.externalId, entry.role, [...entry.privileges]);
          await bind(target, entry.externalId);
          const result = await resolve(entry.externalId);
          assert.equal(result.rowCount, 1);
          const row = result.rows[0]!;
          assert.equal(row.principal_id, target.principal.subject.principalId);
          assert.equal((await resolve(entry.externalId, scopeKey(productB))).rowCount, 0);
          const resolver = new PrincipalBroker(application, denialJournal, fixtureDeployment, (externalId: string) =>
            Promise.resolve({ channel: 'gogo_telegram', sessionId: target.sessionId, externalId,
              telegram: { ...address, userId: externalId } }), gogo);
          const resolved = await resolver.resolve(entry.externalId, gogo);
          roleBindings.push(resolved);
          await reader.run(resolved, control, async sql => {
            assert.equal((await sql.query('SELECT 1 FROM v2.goals WHERE goal_id=$1', [upgradePath.goalId])).rowCount, 1);
            assert.equal((await sql.query("SELECT v2.binding('command') AS allowed")).rows[0]?.allowed,
              entry.privileges.some(privilege => privilege === 'command'));
          });
        }
        const named = await membership(gogo, 'policy-named-admin', 'admin');
        await assert.rejects(bind(named, '103'), { code: '42501' });
        assert.equal((await resolve('103')).rowCount, 0);
        await bind(named, '103', 'owner-decision-103');
        assert.equal((await resolve('103')).rows[0]?.role, 'admin');
        await assert.rejects(bind(named, '101', 'duplicate-role'), /ambiguous_legacy_grant/);
        const [viewer, member] = roleBindings;
        assert.ok(viewer && member);
        const existingRows = (await existing()).rows;
        await assert.rejects(reader.run(viewer, control, sql => sql.query(`
          INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
        [scopeKey(gogo), upgradePath.goalId, epoch])), { code: '42501' });
        assert.deepEqual((await existing()).rows, existingRows);
        await assert.rejects(bind(member, '104', null, viewer), { code: '42501' });
        for (const invalid of [{ users: [{ id: 105, role: 'admin' }] }, { users: [{ id: 105, role: 'viewer', extra: true }] },
          { users: [{ id: 105, role: 'viewer' }, { id: 105, role: 'member' }] }]) {
          assert.throws(() => mapV1Acl(invalid), /ambiguous_legacy_grant/);
        }
        assert.equal((await resolve('104')).rowCount, 0);
        assert.equal((await resolve('105')).rowCount, 0);
      });

      await t2.test('I-DLG-3 delegation serializes revocation, membership and deployment changes', async () => {
        const grantee = await membership(gogo, 'policy-delegator', 'employee');
        const principalBroker = new PrincipalBroker(application, denialJournal, fixtureDeployment, () =>
          assert.fail('the fixture contexts are already authenticated'));
        const policyAdmin = (mutations = mutation, recovery = policyRecovery) =>
          new PolicyAdmin(principalBroker, mutations, recovery);
        const childGrant = (label: string, parent: Grant): Extract<Grant, { kind: 'delegated' }> => ({
          ...direct(label, grantee, contexts.admission, parent.capability), kind: 'delegated',
          parent: { grantId: parent.grantId, revision: parent.revision, revokeEpoch: parent.revokeEpoch },
        });
        const policyDigest2 = sha256('second deployment policy');
        const setDigest = (digest: string) => provision(db, async sql => {
          await sql.query('UPDATE v2.deployment SET policy_digest=$1 WHERE singleton', [digest]);
        });
        const parentFor = async (label: string) => {
          const parent = { ...readGrant(label + '-parent', contexts.gogo, grantee), delegationAllowed: true };
          await provision(db, sql => storeGrant(sql, parent, contexts.gogo));
          return parent;
        };
        const callDelegate = (label: string, child: Extract<Grant, { kind: 'delegated' }>) =>
          policyAdmin().delegate(grantee, child, label);
        const assertDenied = async (label: string) => {
          assert.deepEqual(await mutationState(label), { grants: 0, epochs: 0, allows: 0, denies: 1 });
        };
        const revokeParent = (parent: Grant, recovery = policyRecovery) => policyAdmin(mutation, recovery).revoke(contexts.gogo, {
          grant: { grantId: parent.grantId, revision: parent.revision, revokeEpoch: parent.revokeEpoch },
          resource: parent.capability.resource,
        }, parent.grantId + '-revoke');
        const starting = 'dlg-before-revoke';
        const parent = await parentFor(starting);
        const child = childGrant(starting, parent);
        await callDelegate(starting, child);
        assert.deepEqual(await mutationState(starting), { grants: 1, epochs: 1, allows: 1, denies: 0 });
        await revokeParent(parent);
        await withConnection(db, async sql => assert.equal((await sql.query(`SELECT v2.live_grant($1,$2,$3,$4,$5,$6,$1,
          'brain','brain','read','knowledge') AS live`, [scopeKey(gogo), child.grantId, child.revision, child.revokeEpoch,
          child.grantee.actorId, child.grantee.principalId])).rows[0]?.live, false));

        const revoked = 'dlg-after-revoke';
        const revokedParent = await parentFor(revoked);
        const revokedChild = childGrant(revoked, revokedParent);
        const beforeRevoke = () => callDelegate(revoked, revokedChild);
        await revokeParent(revokedParent);
        await assert.rejects(beforeRevoke(), PolicyDenied);
        await assertDenied(revoked);

        const deploymentFirst = 'dlg-deployment-first';
        const deploymentParent = await parentFor(deploymentFirst);
        const deploymentChild = childGrant(deploymentFirst, deploymentParent);
        const changePool = pool(dbName);
        const observer = pool(dbName);
        async function expectBlocked(pid: unknown, byPid: unknown) {
          await withConnection(observer, async sql => {
            for (let attempt = 0; attempt < 100; attempt++) {
              const { rows } = await sql.query('SELECT $2::int = ANY(pg_blocking_pids($1)) AS blocked', [pid, byPid]);
              if (rows[0]?.blocked === true) return;
              await delay(20);
            }
            assert.fail('policy change did not wait for the recovery gate');
          });
        }
        async function assertDelegationWaits(label: string, child: Extract<Grant, { kind: 'delegated' }>,
          changePolicy: (hold: (sql: Sql) => Promise<void>) => Promise<void>) {
          let changerPid: unknown;
          const change = pauseCallback(pause => changePolicy(async sql => {
            changerPid = (await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid;
            await pause();
          }));
          let denied: Promise<void> | undefined;
          try {
            await within(change.pending, 'policy writer did not take the gate');
            const begun = latch();
            let delegatePid: unknown;
            const observed = policyPool(mutation, async (sql, statement, params) => {
              if (statement.includes('pg_advisory_xact_lock_shared')) {
                delegatePid = (await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid;
                begun.open();
              }
              return sql.query(statement, params);
            });
            const blocked = policyAdmin(observed).delegate(grantee, child, label);
            denied = assert.rejects(blocked, PolicyDenied);
            void denied.catch(() => undefined);
            await within(begun.wait, 'delegation did not start');
            await expectBlocked(delegatePid, changerPid);
          } finally {
            change.resume();
            const settled = await Promise.allSettled([change.result, denied]);
            for (const result of settled) {
              if (result.status === 'rejected') throw result.reason;
            }
          }
          await assertDenied(label);
        }
        try {
          await assertDelegationWaits(deploymentFirst, deploymentChild, hold => provision(changePool, async sql => {
            await sql.query('UPDATE v2.deployment SET policy_digest=$1 WHERE singleton', [policyDigest2]);
            await hold(sql);
          }));
          await setDigest(fixturePolicyDigest);

          const delegationFirst = 'dlg-exclusive-first';
          const next = childGrant(delegationFirst, deploymentParent);
          let gatePid: unknown;
          const held = pauseCallback(pause => {
            const observed = policyPool(mutation, async (sql, statement, params) => {
              const result = await sql.query(statement, params);
              if (statement.includes('v2.policy_mutation_fence')) {
                gatePid = (await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid;
                assert.equal(result.rows[0]?.ready, true);
                await pause();
              }
              return result;
            });
            return policyAdmin(observed).delegate(grantee, next, delegationFirst);
          });
          await within(held.pending, 'delegation did not take the gate');
          const writing = latch();
          let changerPid: unknown;
          const pendingWrite = provision(changePool, async sql => {
            changerPid = (await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid;
            writing.open();
            await sql.query('UPDATE v2.deployment SET policy_digest=$1 WHERE singleton', [policyDigest2]);
          });
          void pendingWrite.catch(() => undefined);
          try {
            await within(writing.wait, 'deployment update did not start');
            await expectBlocked(changerPid, gatePid);
          } finally {
            held.resume();
            await Promise.all([held.result, pendingWrite]);
          }
          assert.deepEqual(await mutationState(delegationFirst), { grants: 1, epochs: 1, allows: 1, denies: 0 });
          await withConnection(db, async sql => assert.deepEqual((await sql.query(`SELECT g.issued_policy_digest,d.policy_digest
            FROM v2.grants g JOIN v2.policy_decisions d ON (d.scope_id,d.grant_id)=(g.scope_id,g.grant_id)
            WHERE g.grant_id=$1 AND d.outcome='allow'`, [delegationFirst])).rows,
          [{ issued_policy_digest: fixturePolicyDigest, policy_digest: fixturePolicyDigest }]));
          await setDigest(fixturePolicyDigest);

          const blockedRevoke = 'dlg-revoke-while-waiting';
          const parentToRevoke = await parentFor(blockedRevoke);
          await assertDelegationWaits(blockedRevoke, childGrant(blockedRevoke, parentToRevoke), hold => {
            const intercepted: ConnectionPool = {
              end: () => Promise.resolve(),
              async connect() {
                const client = await recover.connect();
                return { ...client, async query(statement, params) {
                  const result = await client.query(statement, params);
                  if (statement.startsWith('UPDATE v2.recovery_gate SET is_open=false, pending=')) await hold(client);
                  return result;
                } };
              },
            };
            return revokeParent(parentToRevoke, new Recovery(intercepted, denialJournal));
          });

          const staleMembership = 'dlg-membership-first';
          const membershipParent = await parentFor(staleMembership);
          const membershipChild = childGrant(staleMembership, membershipParent);
          await assertDelegationWaits(staleMembership, membershipChild, hold => provision(changePool, async sql => {
            await sql.query('UPDATE v2.memberships SET epoch=epoch+1 WHERE scope_id=$1 AND principal_id=$2',
              [scopeKey(gogo), grantee.principal.subject.principalId]);
            await hold(sql);
          }));
        } finally {
          await Promise.all([close(changePool), close(observer)]);
        }
      });

      const commands = new Commands(reader, authority);
      await commands.execute(contexts.gogo, create);
      await seedPlanCritique(db, contexts.gogo, plan);
      await commands.execute(contexts.gogo, publish);
      const approval = await authority.resolveDecision(contexts.gogo, 'callback-owner', {
        ...planAuthority(), plan, owner: goal.owner, revision: 2,
      });
      await commands.execute(contexts.gogo, { ...commandFields('approval', 2), kind: 'record_decision', callback: approval.expected });
      const order = await orderThrough(reader, commands, 3, initialOrder(path));
      assert.ok(order.token);
      const proof = { ...order, token: order.token };

      await migrate(db, undefined, 'recovery/014');
      await migrate(db, undefined, 'recovery/014');
      await assert.rejects(migrate(db), /unknown_migration_history/);
      assert.deepEqual(await new Commands(reader).execute(contexts.gogo, upgradeCreate), historicalEvent);
      assert.deepEqual((await existing()).rows, before);
      assert.deepEqual((await readBrain()).rows, brains);
      for (const deployment of [{ ...fixtureDeployment, environmentId: 'other-environment' },
        { ...fixtureDeployment, rolePolicy: { ...fixtureDeployment.rolePolicy, policyId: 'old-role-policy' } }]) {
        const stale = new ConnectionBroker(application, denialJournal, false, deployment);
        await assert.rejects(stale.run(contexts.gogo, control, () => assert.fail('foreign deployment received SQL')), /invalid_principal_binding/);
        // Exercise the recovery artifact's SQL fence even when the application refuses the bind first.
        await reader.run(contexts.gogo, control, async sql => {
          await sql.query("SELECT set_config('v2.environment',$1,true), set_config('v2.policy',$2,true)",
            [deployment.environmentId, rolePolicyDigest(deployment.rolePolicy)]);
          assert.equal((await sql.query('SELECT * FROM v2.goals')).rowCount, 0);
        });
      }
      for (const role of ['v2_app', 'v2_runtime_admin', 'v2_provision', 'v2_recovery']) {
        for (const [signature, call, nils] of [
          ['v2.delegate_grant(jsonb,bigint,text,jsonb)', delegate, [null, null, null, null]],
          ['v2.issue_root_grant(jsonb,bigint,text,jsonb)', issueRoot, [null, null, null, null]],
          ['v2.bind_identity(jsonb,text,bigint,text,jsonb)', bindIdentity, [null, null, null, null, null]],
        ] as const) {
          const privilege = await withConnection(db, sql =>
            sql.query("SELECT has_function_privilege($1,$2,'EXECUTE') AS permitted", [role, signature]));
          assert.equal(privilege.rows[0]?.permitted, false);
          await assert.rejects(withConnection(db, client => transaction(client, async sql => {
            await sql.query(`SET LOCAL ROLE ${role}`);
            await sql.query(call, [...nils]);
          })), { code: '42501' });
        }
      }
      await withConnection(db, async sql => assert.deepEqual((await sql.query(`SELECT tgname,tgenabled
        FROM pg_trigger WHERE tgname IN ('goal_head_admission_guard','policy_allow_linked') ORDER BY tgname`)).rows,
      [{ tgname: 'goal_head_admission_guard', tgenabled: 'O' }, { tgname: 'policy_allow_linked', tgenabled: 'O' }]));
      await assertAdmissionRefusals(reader, proof, { superuser: db, head: () => denialJournal.head() });
      const admit = { ...commandFields('recovery-admit', 3), kind: 'admit_plan', approvalId: 'approval-owner' };
      const admitted = await commands.ordered(contexts.admission, admit, proof);
      assert.deepEqual(await commands.ordered(contexts.admission, admit, proof), admitted);
      await assertOpenHeadBinding(reader);
      assert.deepEqual((await reader.run(contexts.gogo, control, sql => sql.query(`
        UPDATE v2.goal_heads SET plan_id=NULL, admission_open=false WHERE (scope_id,goal_id)=($1,$2)
        RETURNING plan_id, admission_open`, goalKey))).rows, [{ plan_id: null, admission_open: false }]);
    } finally {
      await Promise.all([db, application, mutation, recover].map(close));
      await inspect(host, sql => sql.query('DROP DATABASE v2_policy_upgrade'));
    }
  });

  await t.test('OwnerApprovalCheckpointMissingArtifactAndAtomicUsage', async t2 => {
    const commands = new Commands(broker, authority);
    const owner = await authority.resolveDecision(contexts.gogo, 'callback-owner', {
      ...planAuthority(), plan, owner: goal.owner, revision: 2,
    });
    const decision: Command = { ...commandFields('approval', 2), kind: 'record_decision', callback: owner.expected };
    await assert.rejects(commands.execute(contexts.worker, decision), /callback_binding_mismatch/);
    const decided = await commands.execute(contexts.gogo, decision);
    assert.equal(decided.kind, 'approval');
    assert.deepEqual(await commands.execute(contexts.gogo, decision), decided);
    const admit = { ...commandFields('admit', 3), kind: 'admit_plan', approvalId: 'approval-owner' };
    await assert.rejects(commands.execute(contexts.worker, admit), /workflow_order_required/);
    const proof = await orderThrough(broker, commands, 3);
    assert.ok(proof.token);
    await t2.test('R-APR-3 g–i and k raw openings need the worker and the current OLD order proof', () =>
      assertAdmissionRefusals(broker, { ...proof, token: proof.token! }, { superuser: admin, head: () => journal.head() }));
    // Fable S2 F-07: TypeScript refuses before the write, so the error is a known code and not the trigger's 42501.
    await assert.rejects(commands.ordered(contexts.worker, admit, proof),
      (error: Error & { code?: string }) => error.message === 'admission_worker_required' && error.code === undefined);
    const admitted = await commands.ordered(contexts.admission, admit, proof);
    await t2.test('R-APR-3 j–k current worker opens once and cannot switch an open head', async () => {
      assert.deepEqual(await commands.ordered(contexts.admission, admit, proof), admitted);
      await assertOpenHeadBinding(broker);
    });
    await orderThrough(broker, commands, 4);
    await commands.execute(contexts.gogo, { ...commandFields('usage', 4), kind: 'append_usage', record: usage });
    await assert.rejects(broker.run(contexts.gogo, control, sql =>
      readArtifact(sql, gogo, 'brain', { ...evidence, evidenceId: 'missing' }, () => assert.fail('missing artifact decrypted'))),
    /artifact_unavailable/);
    await assert.rejects(broker.run(contexts.gogo, control, sql =>
      readArtifact(sql, gogo, 'brain', evidence, () => Promise.resolve(Buffer.from('wrong bytes')))), /artifact_digest_mismatch/);
    await broker.run(contexts.gogo, control, async sql => assert.deepEqual(
      await readArtifact(sql, gogo, 'brain', evidence, encryption.open.bind(encryption)), bytes));
    const lostKey = new ArtifactEncryption(() => Promise.resolve(undefined));
    await assert.rejects(broker.run(contexts.gogo, control, sql =>
      readArtifact(sql, gogo, 'brain', evidence, lostKey.open.bind(lostKey))), /artifact_key_unavailable/);
    const checkpoint = { ...commandFields('checkpoint', 5), kind: 'checkpoint', checkpointId: 'resume-checkpoint',
      graphVersion: 'graph-1', inputDigest: evidence.digest, servedIdentity: model,
      output: { version: 1, outcome: 'candidate', evidence: [], artifact: { ...evidence, evidenceId: 'missing' } },
    };
    await assert.rejects(commands.execute(contexts.gogo, checkpoint), /artifact_unavailable/);
    await assert.rejects(commands.execute(contexts.gogo, { ...checkpoint, checkpointId: 'stale-checkpoint' }), /callback_binding_mismatch/);
    assert.equal((await broker.run(contexts.gogo, control, sql => sql.query('SELECT * FROM v2.checkpoints'))).rowCount, 0);
    await broker.run(contexts.gogo, control, async sql => {
      await sql.query(`INSERT INTO v2.checkpoints
        (scope_id,goal_id,plan_id,checkpoint_id,scope_epoch,graph_version,input_digest,served_identity,artifact_brain_id,body)
        VALUES ($1,$2,$3,'artifact-checkpoint',$4,'graph-1',$5,$6,'brain',$7)`,
      [...goalKey, plan.path.planId, epoch, evidence.digest, model, {
        version: 1, outcome: 'candidate', evidence: [], artifact: evidence, questionId: null,
      }]);
      assert.equal((await sql.query('SELECT * FROM v2.checkpoints')).rowCount, 1);
    });
  });

  await t.test('LostReplyRestartDuplicateCommandAndOrderedOutbox', async () => {
    const pending = { ...commandFields('usage', 4), kind: 'append_usage', record: usage };
    await close(app);
    app = pool('test', 'app', 2);
    broker = fixtureBroker(app, journal);
    const replay = await new Commands(broker, authority).execute(contexts.gogo, pending);
    assert.equal(replay.sequence, 5);
    const deliveries: [number, string][] = [];
    await assert.rejects(deliverNext(broker, contexts.worker, path, event => {
      deliveries.push([event.sequence, event.eventId]);
      throw new Error('reply lost after accept');
    }), /reply lost/);
    for (let i = 0; i < 5; i++) {
      assert.equal(await deliverNext(broker, contexts.worker, path, event => {
        deliveries.push([event.sequence, event.eventId]);
        return Promise.resolve();
      }), true);
    }
    assert.equal(await deliverNext(broker, contexts.worker, path, () => assert.fail('extra event')), false);
    assert.deepEqual(deliveries.map(([sequence]) => sequence), [1, 1, 2, 3, 4, 5]);
    assert.deepEqual(deliveries.slice(0, 2), [[1, create.eventId], [1, create.eventId]]);
    await broker.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.approvals')).rowCount, 1);
      assert.deepEqual((await sql.query('SELECT command_id, sequence, correlation_id FROM v2.audit ORDER BY sequence')).rows.map(row =>
        [row.sequence, row.correlation_id]), ['1','2','3','4','5'].map(seq => [seq, 'copy-trace']));
      assert.equal((await sql.query("SELECT * FROM v2.usage_ledger WHERE kind='reservation'")).rowCount, 1);
    });
  });

  await t.test('E-02 pending deliver lets another worker deliver an event for a different Goal', async () => {
    const target = await seedOutbox('e02-workers');
    const first = pauseCallback(pause => deliverNext(broker, contexts.worker, target.path, async event => {
      assert.equal(event.eventId, target.first.eventId);
      await pause();
    }));
    let second: Promise<boolean> | undefined;
    try {
      await within(first.pending, 'first delivery did not start');
      // Advance a different Goal to its second event while the first worker is paused.
      const target = await seedOutbox('e05-parallel-goal');
      const otherWorker = fixtureBroker(app, journal);
      const received: string[] = [];
      await deliverNext(otherWorker, contexts.worker, target.path, () => Promise.resolve());
      second = deliverNext(otherWorker, contexts.worker, target.path, event => {
        received.push(event.eventId);
        return Promise.resolve();
      });
      assert.equal(await within(second, 'the second worker was blocked behind the pending delivery'), true);
      assert.deepEqual(received, [target.second.eventId]);
    } finally {
      first.resume();
      await Promise.allSettled([first.result, second]);
    }
    assert.equal(await first.result, true);
  });

  await t.test('E-05 workers skip a locked or claimed Goal head without overtaking it', async () => {
    const target = await seedOutbox('e05-ordered-goal');
    const sibling = await seedOutboxGoal('e05-unlocked-goal');
    const worker = fixtureBroker(app, journal);
    const delivered: number[] = [];
    const receive = (event: Event) => { delivered.push(event.sequence); return Promise.resolve(); };
    const locked = pauseCallback(pause => broker.run(contexts.worker, { purpose: 'jobs', action: 'read' }, async sql => {
      await sql.query('SELECT 1 FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND sequence=1 FOR UPDATE',
        [scopeKey(target.path.scope), target.path.goalId]);
      await pause();
    }));
    try {
      await within(locked.pending, 'first event was not locked');
      assert.equal(await within(deliverNext(worker, contexts.worker, target.path, receive), 'worker waited on the locked event'), false);
      assert.equal(await deliverNext(worker, contexts.worker, sibling.path, () => Promise.resolve()), true);
    } finally {
      locked.resume();
      await Promise.allSettled([locked.result]);
    }
    const active = pauseCallback(pause => deliverNext(broker, contexts.worker, target.path, async event => {
      await receive(event);
      await pause();
    }));
    try {
      await within(active.pending, 'first delivery did not start');
      assert.equal(await deliverNext(worker, contexts.worker, target.path, receive), false);
      assert.deepEqual(delivered, [1]);
    } finally {
      active.resume();
      await Promise.allSettled([active.result]);
    }
    assert.equal(await active.result, true);
    assert.equal(await deliverNext(worker, contexts.worker, target.path, receive), true);
    assert.deepEqual(delivered, [1, 2]);
  });

  await t.test('E-02 pending deliver leaves the sole pool connection available and outside a transaction', async () => {
    const target = await seedOutbox('e02-transaction');
    const applicationName = 'e02-deliver';
    const deliveryPool = pool('test', 'app', 1, applicationName);
    const worker = fixtureBroker(deliveryPool, journal);
    const delivery = pauseCallback(pause => deliverNext(worker, contexts.worker, target.path, async event => {
      assert.equal(event.eventId, target.first.eventId);
      await pause();
    }));
    try {
      await within(delivery.pending, 'delivery did not start');
      await assertConnectionAvailable(applicationName, deliveryPool);
    } finally {
      delivery.resume();
      await Promise.allSettled([delivery.result]);
      await close(deliveryPool);
    }
    assert.equal(await delivery.result, true);
  });

  await testOutboxClaims(t, {
    broker, context: contexts.worker, seed: seedOutboxGoal,
    async ackRows(event) {
      return broker.run(contexts.worker, { purpose: 'jobs', action: 'read' }, async sql => {
        const result = await sql.query(`SELECT delivered_at::text AS ack FROM v2.outbox
          WHERE scope_id=$1 AND goal_id=$2 AND event_id=$3`, [scopeKey(event.path.scope), event.path.goalId, event.eventId]);
        return result.rows.map(row => row.ack);
      });
    },
  });

  await t.test('StaleLeaseAndDispatchBoundaries', async () => {
    const fixture = effectAuthority({ ...planAuthority(), plan, owner: goal.owner, revision: 5 }, null);
    const run = fixture.execution.path;
    const subject = contexts.gogo.principal.subject;
    const attempt = { version: 1 as const, path: run, logicalActionId: fixture.recordedIntent.logicalActionId,
      deliveryAttemptId: 'effect-attempt', sequence: 1, recordedAt: early };
    const intent = { ...fixture.recordedIntent, subject };
    await provision(admin, sql => storeEffectGrant(sql, contexts.gogo, contexts.worker,
      'effect.dispatch', intent.approvedAction.capability.resource, 'verify'));
    const executionUsage: UsageLedgerRecord = { ...usage, recordId: 'effect-reservation', invocation: {
      ...usage.invocation, invocationId: 'effect-invocation', work: { kind: 'execution', run, deliveryAttemptId: attempt.deliveryAttemptId, fixRoundId: null },
    } };
    const runKey = [...goalKey, run.planId, run.taskId, run.executionRunId];
    await broker.run(contexts.gogo, control, async sql => {
      await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)', [...runKey, fixture.execution]);
      const lease = { ...fixture.lease, holder: subject, acquiredAt: '2019-01-01T00:00:00Z', expiresAt: early };
      await sql.query('INSERT INTO v2.leases VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',
        [...runKey, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease]);
      await appendUsage(sql, executionUsage);
      await sql.query('INSERT INTO v2.action_intents VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
        [...runKey, intent.logicalActionId, executionUsage.invocation.invocationId, intent]);
    });
    const effects = new Effects(broker, () => { throw new Error('stale lease reached external resolver'); }, resolvePlanDigests, effectPolicy);
    await assert.rejects(effects.dispatch(contexts.worker, intent, attempt, args,
      () => assert.fail('stale lease reached remote dispatch')), PolicyDenied);
    assert.deepEqual((await dispatchPolicyRows(attempt)).map(({ outcome, code }) => ({ outcome, code })),
      [{ outcome: 'deny', code: 'stale_lease_or_execution' }]);
    assert.equal((await broker.run(contexts.gogo, control, sql => sql.query('SELECT * FROM v2.delivery_attempts'))).rowCount, 0);
  });

  async function seedDispatch(label: string, activePlan = plan, revision = 5, dbAdmin = admin, dbBroker = broker,
    judgeModel?: UsageInvocation['requested'], repositoryId: string = isolation.repositoryId) {
    const fixture = effectAuthority({ ...planAuthority(), plan: activePlan, owner: goal.owner, revision }, null);
    const run = { ...fixture.execution.path, ...activePlan.tasks[0]!.path, executionRunId: 'run-' + label };
    const binding = { ...isolation, repositoryId, leaseId: 'lease-' + label, worktreeId: 'tree-' + label };
    const runKey = [scopeKey(run.scope), run.goalId, run.planId, run.taskId, run.executionRunId];
    const intent = { ...fixture.recordedIntent, path: run, subject: goal.owner, expectedRevision: revision,
      logicalActionId: 'action-' + label, ...(judgeModel && { approvedAction: activePlan.tasks[0]!.allowedActions[0]! }) };
    const attempt = { version: 1 as const, path: run, logicalActionId: intent.logicalActionId,
      deliveryAttemptId: 'attempt-' + label, sequence: 1, recordedAt: early };
    const executionUsage: UsageLedgerRecord = { ...usage, recordId: 'reservation-' + label, invocation: {
      ...usage.invocation, ...(judgeModel && { requested: judgeModel, phase: 'evaluate' as const, route: 'api' as const, agentRole: 'benchmark-judge' }),
      invocationId: 'invocation-' + label, work: { kind: 'execution', run,
        deliveryAttemptId: attempt.deliveryAttemptId, fixRoundId: intent.fixRoundId },
    } };
    await provision(dbAdmin, async sql => {
      const { resource, purpose } = intent.approvedAction.capability;
      await storeEffectGrant(sql, contexts.gogo, contexts.worker, 'effect.dispatch', resource, purpose === 'verify' ? 'verify' : 'execution');
      await storeEffectGrant(sql, contexts.gogo, contexts.admission, 'effect.reconcile', reconcileTaskResource(run), 'execution');
      await sql.query('INSERT INTO v2.execution_bindings VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [scopeKey(gogo), binding.queueId, binding.credentialId, binding.repositoryId, binding.worktreeId, binding.leaseId, binding]);
    });
    await dbBroker.run(contexts.gogo, control, async sql => {
      const execution = { ...fixture.execution, path: run, isolation: binding, invocationId: executionUsage.invocation.invocationId };
      const lease = { ...fixture.lease, path: run, holder: goal.owner, leaseId: binding.leaseId,
        worktreeId: binding.worktreeId, acquiredAt: early, expiresAt: future };
      await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)', [...runKey, execution]);
      await sql.query('INSERT INTO v2.leases VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',
        [...runKey, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease]);
      if (judgeModel) {
        const invocation = executionUsage.invocation;
        await sql.query(`INSERT INTO v2.usage_reservations
          (scope_id,goal_id,plan_id,task_id,run_id,invocation_id,account_id,brain_id,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, [...runKey, invocation.invocationId, invocation.billingAccountId, invocation.brainId, invocation]);
      } else await appendUsage(sql, executionUsage);
      await sql.query('INSERT INTO v2.action_intents VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
        [...runKey, intent.logicalActionId, executionUsage.invocation.invocationId, intent]);
    });
    return { intent, attempt, invocation: executionUsage.invocation, runKey, leaseId: binding.leaseId, leaseEpoch: fixture.lease.epoch };
  }
  const resolveEffect = async () => {
    const watermark = (await journal.head()).sequence;
    return { budgetAuthorized: true, grants: { ...grantSnapshot, denyWatermark: watermark, replayedDenyWatermark: watermark },
      currentRisk: 'low' as const, currentRepositoryRevision: plan.tasks[0]!.baseRevision };
  };

  await t.test('I-RCPT-4 only a live, linked allow receipt can commit', async t2 => {
    const receipt = (label: string) => ({
      decisionId: sha256(label), correlationId: label, requestDigest: sha256(label + ':request'), targetDigest: sha256(label + ':target'),
    });
    const decisionRows = (label: string) => withConnection(admin, async sql => (await sql.query(
      'SELECT outcome,command_id,attempt_id FROM v2.policy_decisions WHERE correlation_id=$1', [label])).rows);
    const commandBinding = { kind: 'command', goalId: path.goalId, commandId: 'create' };
    const recordAllow = (sql: Sql, label: string, operation: string, privilege: string, binding: object) =>
      sql.query('SELECT v2.record_policy_allow($1,$2,$3,$4)', [receipt(label), operation, privilege, binding]);

    await t2.test('a and c stale and inactive principals append idempotent denials only', async () => {
      const staleContext = await retiredContext('rcpt-stale', false);
      const inactiveContext = await retiredContext('rcpt-inactive', true);
      for (const [context, code] of [[staleContext, 'stale_scope_epoch'], [inactiveContext, 'inactive_membership']] as const) {
        const label = context.sessionId;
        for (let retry = 0; retry < 2; retry++) {
          await broker.run(context, control, sql => sql.query('SELECT v2.record_policy_denial($1,$2,$3)',
            [receipt(label), 'goal.create', code]));
        }
        await assert.rejects(broker.run(context, control, sql =>
          recordAllow(sql, label + '-allow', 'goal.create', 'command', commandBinding)), /policy_allow_not_authorized/);
        assert.deepEqual(await decisionRows(label), [{ outcome: 'deny', command_id: null, attempt_id: null }]);
        assert.deepEqual(await decisionRows(label + '-allow'), []);
      }
      const args = await withConnection(admin, sql => sql.query(`SELECT proargnames FROM pg_proc
        WHERE oid='v2.record_policy_denial(jsonb,text,text,jsonb)'::regprocedure`));
      assert.deepEqual(args.rows, [{ proargnames: ['receipt', 'operation', 'code', 'grant_ref'] }]);
    });

    await t2.test('b command receipts require the same principal and an existing inbox row', async () => {
      for (const [label, context, commandId] of [['rcpt-missing', contexts.gogo, 'missing-command'],
        ['rcpt-other-owner', contexts.admission, 'create']] as const) {
        let reachedCommit = false;
        await assert.rejects(broker.run(context, control, async sql => {
          await recordAllow(sql, label, 'goal.create', 'command', { ...commandBinding, commandId });
          reachedCommit = true;
        }), /policy_allow_unlinked/);
        assert.ok(reachedCommit);
        assert.deepEqual(await decisionRows(label), []);
      }
      await assert.rejects(broker.run(contexts.gogo, control, sql =>
        recordAllow(sql, 'rcpt-wrong-binding', 'goal.create', 'goal_read', { kind: 'read' })), /policy_allow_not_authorized/);
    });

    await t2.test('e a command commits exactly one receipt, and a rolled-back command commits neither row', async () => {
      const testAuthority = { head: () => journal.head() };
      for (const rollback of [true, false]) {
        const label = rollback ? 'rcpt-command-rollback' : 'rcpt-command-commit';
        const target = { ...path, goalId: label };
        const receiptBroker = new class extends ConnectionBroker {
          override run<T>(context: TenantContext, request: Parameters<ConnectionBroker['run']>[1], work: (sql: Sql) => Promise<T>) {
            return super.run(context, request, async sql => {
              const result = await work(sql);
              await recordAllow(sql, label, 'goal.create', 'command', { kind: 'command', goalId: target.goalId, commandId: label });
              if (rollback) throw new Error('fixture_rollback');
              return result;
            });
          }
        }(app, testAuthority, false, fixtureDeployment);
        const executed = new Commands(receiptBroker).execute(contexts.gogo,
          { ...commandFields(label, 0), path: target, kind: 'create_goal', goal: { ...goal, path: target } });
        if (rollback) await assert.rejects(executed, /fixture_rollback/);
        else await executed;
        assert.deepEqual(await decisionRows(label), rollback ? [] : [{ outcome: 'allow', command_id: label, attempt_id: null }]);
        const inbox = await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.inbox WHERE command_id=$1', [label]));
        assert.equal(inbox.rowCount, rollback ? 0 : 1);
      }
    });

    await t2.test('b and e an attempt receipt commits with started_at and the exact lease fence', async () => {
      const fixture = await seedDispatch('policy-receipt');
      const dispatch = { purpose: 'dispatch', action: 'read' } as const;
      const attemptId = fixture.attempt.deliveryAttemptId;
      const binding = { kind: 'attempt', attemptId, leaseId: fixture.leaseId, leaseEpoch: fixture.leaseEpoch };
      await broker.run(contexts.gogo, dispatch, sql => sql.query(`INSERT INTO v2.delivery_attempts
        (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,invocation_id,body,lease_id,lease_epoch)
        VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10,$11)`, [...fixture.runKey, fixture.intent.logicalActionId, attemptId,
        fixture.invocation.invocationId, fixture.attempt, fixture.leaseId, fixture.leaseEpoch]));
      await assert.rejects(broker.run(contexts.gogo, dispatch, sql =>
        recordAllow(sql, 'rcpt-unstarted', 'effect.dispatch', 'dispatch', binding)), /policy_allow_unlinked/);
      assert.deepEqual(await decisionRows('rcpt-unstarted'), []);

      const start = (sql: Sql) => sql.query('UPDATE v2.delivery_attempts SET started_at=clock_timestamp() WHERE attempt_id=$1', [attemptId]);
      await assert.rejects(broker.run(contexts.gogo, dispatch, async sql => {
        await start(sql);
        await recordAllow(sql, 'rcpt-wrong-lease', 'effect.dispatch', 'dispatch', { ...binding, leaseEpoch: binding.leaseEpoch + 1 });
      }), /policy_allow_unlinked/);
      assert.deepEqual(await decisionRows('rcpt-wrong-lease'), []);
      const started = () => withConnection(admin, async sql => (await sql.query(
        'SELECT started_at IS NOT NULL AS started FROM v2.delivery_attempts WHERE attempt_id=$1', [attemptId])).rows[0]?.started);
      assert.equal(await started(), false);
      await broker.run(contexts.gogo, dispatch, async sql => {
        await start(sql);
        await recordAllow(sql, 'rcpt-started', 'effect.dispatch', 'dispatch', binding);
      });
      assert.equal(await started(), true);
      assert.deepEqual(await decisionRows('rcpt-started'), [{ outcome: 'allow', command_id: null, attempt_id: attemptId }]);
      await assert.rejects(broker.run(contexts.gogo, dispatch, sql =>
        recordAllow(sql, 'rcpt-duplicate-start', 'effect.dispatch', 'dispatch', binding)), { code: '23505' });
    });

    await t2.test('D-30 a binding kind that does not belong to the operation is refused', async () => {
      // Each request passes binding(privilege); only the per-operation kind pin refuses it. Mutant: derive the
      // privilege from the operation alone (drop the CASE on binding->>'kind') and these rows are written.
      for (const [label, request, operation, privilege, binding] of [
        ['rcpt-kind-admit-read', control, 'plan.admit', 'command', { kind: 'read' }],
        ['rcpt-kind-dispatch-command', { purpose: 'dispatch', action: 'read' }, 'effect.dispatch', 'dispatch', commandBinding],
        ['rcpt-kind-read-explain', control, 'goal.read', 'goal_read', { kind: 'explain' }],
      ] as const) {
        await assert.rejects(broker.run(contexts.gogo, request, sql => recordAllow(sql, label, operation, privilege, binding)),
          /policy_allow_not_authorized/, label);
        assert.deepEqual(await decisionRows(label), [], label);
      }
    });

    await t2.test('D-31 reconcile receipts link to an unstarted attempt and may repeat; the dispatch receipt may not', async () => {
      const fixture = await seedDispatch('policy-reconcile');
      const dispatch = { purpose: 'dispatch', action: 'read' } as const;
      const attemptId = fixture.attempt.deliveryAttemptId;
      const binding = { kind: 'attempt', attemptId, leaseId: fixture.leaseId, leaseEpoch: fixture.leaseEpoch };
      await broker.run(contexts.gogo, dispatch, sql => sql.query(`INSERT INTO v2.delivery_attempts
        (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,invocation_id,body,lease_id,lease_epoch)
        VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10,$11)`, [...fixture.runKey, fixture.intent.logicalActionId, attemptId,
        fixture.invocation.invocationId, fixture.attempt, fixture.leaseId, fixture.leaseEpoch]));
      for (const label of ['rcpt-reconcile-1', 'rcpt-reconcile-2']) {
        await broker.run(contexts.gogo, dispatch, sql => recordAllow(sql, label, 'effect.reconcile', 'dispatch', binding));
        assert.deepEqual(await decisionRows(label), [{ outcome: 'allow', command_id: null, attempt_id: attemptId }], label);
      }
      await assert.rejects(broker.run(contexts.gogo, dispatch, sql => recordAllow(sql, 'rcpt-reconcile-lease',
        'effect.reconcile', 'dispatch', { ...binding, leaseEpoch: binding.leaseEpoch + 1 })), /policy_allow_unlinked/);
      await broker.run(contexts.gogo, dispatch, async sql => {
        await sql.query('UPDATE v2.delivery_attempts SET started_at=clock_timestamp() WHERE attempt_id=$1', [attemptId]);
        await recordAllow(sql, 'rcpt-reconcile-dispatch', 'effect.dispatch', 'dispatch', binding);
      });
      await assert.rejects(broker.run(contexts.gogo, dispatch, sql =>
        recordAllow(sql, 'rcpt-reconcile-dispatch-2', 'effect.dispatch', 'dispatch', binding)), { code: '23505' });
      await broker.run(contexts.gogo, dispatch, sql => recordAllow(sql, 'rcpt-reconcile-3', 'effect.reconcile', 'dispatch', binding));
      assert.deepEqual(await decisionRows('rcpt-reconcile-dispatch-2'), []);

      // D-40: the relaxed legacy kind never names a leased attempt and never authorizes a dispatch.
      // Mutant: drop `a.lease_id IS NULL` from the legacy_attempt link rule and the first row commits.
      const legacy = { kind: 'legacy_attempt', attemptId };
      let reachedCommit = false;
      await assert.rejects(broker.run(contexts.gogo, dispatch, async sql => {
        await recordAllow(sql, 'rcpt-legacy-leased', 'effect.reconcile', 'dispatch', legacy);
        reachedCommit = true;
      }), /policy_allow_unlinked/);
      assert.ok(reachedCommit);
      for (const [label, operation, shape] of [['rcpt-legacy-dispatch', 'effect.dispatch', legacy],
        ['rcpt-legacy-extra-key', 'effect.reconcile', { ...legacy, leaseId: fixture.leaseId }]] as const) {
        await assert.rejects(broker.run(contexts.gogo, dispatch, sql => recordAllow(sql, label, operation, 'dispatch', shape)),
          /policy_allow_not_authorized/, label);
      }
      for (const label of ['rcpt-legacy-leased', 'rcpt-legacy-dispatch', 'rcpt-legacy-extra-key']) {
        assert.deepEqual(await decisionRows(label), [], label);
      }
    });

    await t2.test('D-37 a Telegram command writes an unlinked ingress receipt beside its domain command receipt', async () => {
      await assert.rejects(broker.run(contexts.gogo, control, sql =>
        recordAllow(sql, 'rcpt-telegram-command-kind', 'telegram.command.goal-approve', 'command', commandBinding)),
      /policy_allow_not_authorized/);
      assert.deepEqual(await decisionRows('rcpt-telegram-command-kind'), []);
      // The S2 SQL does not tie an ingress operation to its domain command; the approve → record_decision wiring is
      // 015/S4. A create_goal stands in for the domain command so the inbox link is real.
      const label = 'rcpt-telegram-ingress';
      const target = { ...path, goalId: label };
      const receiptBroker = new class extends ConnectionBroker {
        override run<T>(context: TenantContext, request: Parameters<ConnectionBroker['run']>[1], work: (sql: Sql) => Promise<T>) {
          return super.run(context, request, async sql => {
            const result = await work(sql);
            await recordAllow(sql, label + '-telegram', 'telegram.command.goal-approve', 'command', { kind: 'read' });
            await recordAllow(sql, label + '-domain', 'goal.create', 'command', { kind: 'command', goalId: target.goalId, commandId: label });
            return result;
          });
        }
      }(app, { head: () => journal.head() }, false, fixtureDeployment);
      await new Commands(receiptBroker).execute(contexts.gogo,
        { ...commandFields(label, 0), path: target, kind: 'create_goal', goal: { ...goal, path: target } });
      const rows = await withConnection(admin, async sql => (await sql.query(`SELECT operation,binding_kind,command_id
        FROM v2.policy_decisions WHERE correlation_id IN ($1,$2) AND outcome='allow' ORDER BY operation`,
      [label + '-telegram', label + '-domain'])).rows);
      assert.deepEqual(rows, [
        { operation: 'goal.create', binding_kind: 'command', command_id: label },
        { operation: 'telegram.command.goal-approve', binding_kind: 'read', command_id: null },
      ]);
    });

    await t2.test('D-32 agent.use is an unlinked dispatch check that requires a live agent grant', async () => {
      const dispatch = { purpose: 'dispatch', action: 'read' } as const;
      const agentGrant = direct('policy-agent-reviewer', contexts.gogo, contexts.gogo, { version: 1, capabilityId: 'agent-reviewer',
        action: 'use', purpose: 'dispatch', exportAllowed: false, resource: { scope: gogo, kind: 'agent', resourceId: 'reviewer' } });
      await provision(admin, sql => storeGrant(sql, agentGrant, contexts.gogo));
      const ref = { grantId: agentGrant.grantId, revision: agentGrant.revision, revokeEpoch: agentGrant.revokeEpoch };
      const recordAgent = (label: string, grantRef: object | null) => broker.run(contexts.gogo, dispatch, sql =>
        sql.query('SELECT v2.record_policy_allow($1,$2,$3,$4,$5)', [receipt(label), 'agent.use', 'dispatch', { kind: 'read' }, grantRef]));
      await recordAgent('rcpt-agent-live', ref);
      assert.deepEqual(await decisionRows('rcpt-agent-live'), [{ outcome: 'allow', command_id: null, attempt_id: null }]);
      await assert.rejects(recordAgent('rcpt-agent-no-grant', null), /policy_allow_grant_invalid/);
      await provision(admin, async sql => {
        await sql.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE grant_id=$1', [agentGrant.grantId]);
      });
      await assert.rejects(recordAgent('rcpt-agent-revoked', ref), /policy_allow_grant_invalid/);
      for (const label of ['rcpt-agent-no-grant', 'rcpt-agent-revoked']) assert.deepEqual(await decisionRows(label), []);
    });
  });

  await t.test('G3-04 privileged dispatch rereads CI even when the critique TTL and policy digests are current', async () => {
    const fixture = await seedDispatch('g3-stale-privileged');
    const effects = new Effects(broker, resolveEffect, async (ctx, target) => {
      const bindings = await resolvePlanDigests(ctx, target);
      const review = bindings.review ?? assert.fail('dispatch fixture evidence');
      return { ...bindings, review: { ...review, readEvidence: () => Promise.resolve({
        manifestDigest: sha256('moved CI head'), acceptance: [], contracts: [],
      }) } };
    }, effectPolicy);
    await assertPolicyDenial(admin, effects.dispatch(contexts.worker, fixture.intent, fixture.attempt, args,
      () => assert.fail('stale CI reached dispatch')), 'stale_critique_evidence');
    await broker.run(contexts.gogo, control, sql => sql.query(`UPDATE v2.leases SET state='released',
      body=jsonb_set(body,'{state}','"released"') WHERE (scope_id,goal_id,lease_id)=($1,$2,$3)`,
    [...goalKey, fixture.leaseId]));

  });

  for (const key of ['effectiveConfigDigest', 'budgetPolicyDigest'] as const) {
    await t.test('G4S4B-F-08 post-claim denial records a single receipt for ' + key, async () => {
      const { intent, attempt } = await seedDispatch(key);
      let checks = 0;
      let invocations = 0;
      const effects = new Effects(broker, resolveEffect, async (context, path) => {
        const current = await resolvePlanDigests(context, path);
        return ++checks === 1 ? current : { ...current, [key]: 'b'.repeat(64) };
      }, effectPolicy);
      const dispatch = effects.dispatch(contexts.worker, intent, attempt, args, () => {
        invocations++;
        return Promise.resolve({ kind: 'response_lost' });
      });
      const [outcome] = await Promise.allSettled([dispatch]);
      assert.deepEqual((await dispatchPolicyRows(attempt)).map(({ outcome, code }) => ({ outcome, code })),
        [{ outcome: 'deny', code: 'stale_plan_binding' }]);
      assert.ok(outcome.status === 'rejected' && outcome.reason instanceof PolicyDenied);
      assert.equal(checks, 2);
      assert.equal(invocations, 0);
      await broker.run(contexts.gogo, control, async sql => {
        assert.deepEqual((await sql.query('SELECT started_at FROM v2.delivery_attempts WHERE attempt_id=$1',
          [attempt.deliveryAttemptId])).rows, [{ started_at: null }]);
        assert.equal((await sql.query('SELECT * FROM v2.effect_receipts WHERE attempt_id=$1',
          [attempt.deliveryAttemptId])).rowCount, 0);
      });
    });
  }

  for (const expiring of ['registry', 'business'] as const) {
    await t.test('G4S4B-F-09 start is fenced when workflow check outlasts the ' + expiring + ' grant', async t => {
      const { intent, attempt } = await seedDispatch('expires-' + expiring);
      const capability = intent.approvedAction.capability;
      const registry = await ingressRequest(effectPolicy, contexts.worker, 'effect.dispatch', capability.resource, 'verify');
      const target = expiring === 'registry' ? registry.grant : intent.approvedAction.grant;
      assert.ok(target && registry.grant?.grantId !== intent.approvedAction.grant.grantId);
      const setExpiry = (expiry: string) => withConnection(admin, sql => sql.query(`UPDATE v2.grants
        SET expires_at=$3::text::timestamptz, body=jsonb_set(body, '{expiresAt}', to_jsonb($3::text))
        WHERE scope_id=$1 AND grant_id=$2`, [scopeKey(gogo), target.grantId, expiry]));
      t.after(async () => { await setExpiry(future); });
      const expiresAt = new Date(Date.now() + 2_000).toISOString();
      assert.equal((await setExpiry(expiresAt)).rowCount, 1);
      const check = t.mock.fn(async (...input: Parameters<typeof checkMainDispatch>) => {
        assert.ok(await checkMainDispatch(...input));
        await delay(Math.max(0, Date.parse(expiresAt) - Date.now()) + 25);
        return true;
      });
      const dispatcher = new Effects(broker, resolveEffect, resolvePlanDigests, effectPolicy, check);
      const invoke = t.mock.fn(() => Promise.resolve({ kind: 'response_lost' as const }));
      const dispatch = dispatcher.dispatch(contexts.worker, intent, attempt, args, invoke);
      await Promise.allSettled([dispatch]);
      assert.equal(check.mock.callCount(), 1);
      assert.deepEqual((await withConnection(admin, sql => sql.query(
        'SELECT started_at FROM v2.delivery_attempts WHERE attempt_id=$1', [attempt.deliveryAttemptId]))).rows,
      [{ started_at: null }]);
      assert.equal(invoke.mock.callCount(), 0);
      await assertPolicyDenial(admin, dispatch, expiring === 'registry' ? 'grant_invalid_or_expired' : 'grant_unavailable');
      assert.deepEqual((await dispatchPolicyRows(attempt)).map(row => row.outcome), ['deny']);
    });
  }

  const effects = new Effects(broker, resolveEffect, resolvePlanDigests, effectPolicy, checkMainDispatch);
  type DispatchFixture = Awaited<ReturnType<typeof seedDispatch>>;
  const lostReply = { kind: 'response_lost' } as const;
  const remoteSuccess = { kind: 'single_match', receipt: evidence } as const;

  async function releaseLease(fixture: DispatchFixture, lockTimeout = '5s') {
    return broker.run(contexts.gogo, control, async sql => {
      await sql.query("SELECT set_config('lock_timeout', $1, true)", [lockTimeout]);
      const updated = await sql.query(`UPDATE v2.leases
        SET state='released',body=jsonb_set(body,'{state}','"released"')
        WHERE (scope_id,goal_id,plan_id,task_id,run_id,lease_id,epoch) = ($1,$2,$3,$4,$5,$6,$7)
          AND state='held'`, [...fixture.runKey, fixture.leaseId, fixture.leaseEpoch]);
      assert.equal(updated.rowCount, 1, 'release must update the held lease for the dispatch epoch');
    });
  }

  await t.test('launcher dispatch fence rechecks the live lease after the physical start marker', async () => {
    const fixture = await seedDispatch('launcher-live-lease');
    let observed = false;
    await assert.rejects(effects.dispatch(contexts.worker, fixture.intent, fixture.attempt, args, async (_attempt, _token, signal, checkLease) => {
      await checkLease(signal);
      await releaseLease(fixture);
      await assert.rejects(checkLease(signal), /stale_lease_or_execution/);
      observed = true;
      return lostReply;
    }), /effect_reconciliation_required/);
    assert.equal(observed, true, 'both database-backed lease checks must execute');
  });

  function dispatchPaused(fixture: DispatchFixture, dispatcher = effects,
    observation: typeof lostReply | typeof remoteSuccess = lostReply) {
    return pauseCallback(pause => dispatcher.dispatch(contexts.worker, fixture.intent, fixture.attempt, args, async () => {
      await pause();
      return observation;
    }));
  }

  async function receiptStatuses(attempt: DeliveryAttempt) {
    return broker.run(contexts.gogo, control, async sql => {
      const receipts = await sql.query('SELECT status FROM v2.effect_receipts WHERE attempt_id=$1 ORDER BY sequence',
        [attempt.deliveryAttemptId]);
      return receipts.rows.map(row => row.status);
    });
  }

  async function dispatchPolicyRows(attempt: DeliveryAttempt) {
    return (await withConnection(admin, sql => sql.query(`SELECT outcome,code,operation,binding_kind,attempt_id,lease_id,
        lease_epoch::int AS lease_epoch FROM v2.policy_decisions
      WHERE correlation_id=$1 AND operation IN ('effect.dispatch','effect.preplan_read')`, [attempt.deliveryAttemptId]))).rows;
  }

  const started = async (attempt: DeliveryAttempt) => (await withConnection(admin, sql => sql.query(
    'SELECT started_at IS NOT NULL AS started FROM v2.delivery_attempts WHERE attempt_id=$1', [attempt.deliveryAttemptId]))).rows[0]?.started;

  await t.test('I-EFF-1 dispatch requires a fresh start allow and exact lease binding before invoke', async () => {
    const denied = await seedDispatch('policy-denied');
    const withoutGrant = new Effects(broker, resolveEffect, resolvePlanDigests,
      { ...effectPolicy, grant: () => Promise.resolve(undefined) }, checkMainDispatch);
    let calls = 0;
    const invoke = () => { calls++; return Promise.resolve(remoteSuccess); };
    await assert.rejects(withoutGrant.dispatch(contexts.worker, denied.intent, denied.attempt, args, invoke), PolicyDenied);
    assert.equal(calls, 0);
    assert.equal(await started(denied.attempt), undefined);
    assert.deepEqual((await dispatchPolicyRows(denied.attempt)).map(({ outcome, code }) => ({ outcome, code })),
      [{ outcome: 'deny', code: 'grant_invalid_or_expired' }]);

    const allowed = await seedDispatch('policy-allowed');
    const committed = latch();
    const result = await effects.dispatch(contexts.worker, allowed.intent, allowed.attempt, args, async () => {
      calls++;
      assert.equal(await started(allowed.attempt), true);
      assert.deepEqual(await dispatchPolicyRows(allowed.attempt), [{ outcome: 'allow', code: 'allow', operation: 'effect.dispatch',
        binding_kind: 'attempt', attempt_id: allowed.attempt.deliveryAttemptId, lease_id: allowed.leaseId, lease_epoch: allowed.leaseEpoch }]);
      committed.open();
      return remoteSuccess;
    });
    assert.equal(result, 'confirmed');
    assert.equal(calls, 1);
    await within(committed.wait, 'the callback did not see a committed policy receipt');

    const unresolved = await seedDispatch('policy-readback-denied');
    assert.equal(await effects.dispatch(contexts.worker, unresolved.intent, unresolved.attempt, args,
      () => Promise.resolve(lostReply)), 'unknown');
    await assert.rejects(withoutGrant.reconcile(contexts.admission, unresolved.attempt, invoke), PolicyDenied);
    assert.equal(calls, 1);
    assert.deepEqual(await receiptStatuses(unresolved.attempt), ['unknown']);
  });

  await t.test('GAP 103: malformed effect adapter receipt leaves the dispatched outcome unknown', async () => {
    const { intent, attempt } = await seedDispatch('invalid-adapter-receipt');
    let calls = 0;
    let startedAtInvoke;
    const malformed = { ...remoteSuccess, receipt: { ...evidence, revision: '1' } };
    const result = await effects.dispatch(contexts.worker, intent, attempt, args, async () => {
      calls++;
      startedAtInvoke = await started(attempt);
      return malformed as unknown as typeof remoteSuccess;
    });
    assert.equal(calls, 1);
    assert.equal(startedAtInvoke, true);
    assert.equal(result, 'unknown');
    assert.deepEqual(await receiptStatuses(attempt), ['unknown']);
  });

  await t.test('I-SUB-1/R-REPO-1 dispatch refuses substituted manifest, repository and arguments', async () => {
    const repo = await seedDispatch('policy-wrong-repo', plan, 5, admin, broker, undefined, 'other-repo-in-gogo');
    const valid = await seedDispatch('policy-substitution-control');
    const manifest = await seedDispatch('policy-wrong-manifest');
    let calls = 0;
    const invoke = () => { calls++; return Promise.resolve(remoteSuccess); };
    for (const [fixture, requestedArgs] of [[repo, args], [valid, { ...args, path: 'other/file' }]] as const) {
      const result = await effects.dispatch(contexts.worker, fixture.intent, fixture.attempt, requestedArgs, invoke)
        .catch((error: unknown) => error);
      assert.equal(await started(fixture.attempt), undefined);
      assert.deepEqual((await dispatchPolicyRows(fixture.attempt)).map(({ outcome, code }) => ({ outcome, code })),
        [{ outcome: 'deny', code: 'outside_approved_plan' }]);
      assert.equal(calls, 0);
      assert.ok(result instanceof PolicyDenied);
    }

    const updateManifest = (value: typeof tool) => withConnection(admin, sql => sql.query(`UPDATE v2.tool_manifests
      SET digest=$4,body=$5 WHERE (scope_id,manifest_id,manifest_version)=($1,$2,$3)`,
    [scopeKey(gogo), tool.manifestId, tool.manifestVersion, canonicalDigest(value), value]));
    let committed = 0;
    const changed = new class extends ConnectionBroker {
      override async run<T>(context: TenantContext, request: Parameters<ConnectionBroker['run']>[1], work: (sql: Sql) => Promise<T>) {
        const result = await super.run(context, request, work);
        if (++committed === 2) await updateManifest({ ...tool, secretRef: '/fixture/changed' });
        return result;
      }
    }(app, journal, false, fixtureDeployment);
    try {
      const dispatcher = new Effects(changed, resolveEffect, resolvePlanDigests, effectPolicy, checkMainDispatch);
      await assert.rejects(dispatcher.dispatch(contexts.worker, manifest.intent, manifest.attempt, args, invoke), PolicyDenied);
      assert.equal(await started(manifest.attempt), false);
      assert.deepEqual((await dispatchPolicyRows(manifest.attempt)).map(({ outcome, code }) => ({ outcome, code })),
        [{ outcome: 'deny', code: 'tool_manifest_mismatch' }]);
      assert.equal(calls, 0);
    } finally {
      await updateManifest(tool);
    }
    assert.equal(await effects.dispatch(contexts.worker, valid.intent, valid.attempt, args, invoke), 'confirmed');
    assert.equal(calls, 1);
  });

  await t.test('I-EFF-2a terminating the backend at start COMMIT rolls back the allow and started_at', async () => {
    const fixture = await seedDispatch('policy-start-rollback');
    let termination: Promise<void> | undefined;
    const faultPool: ConnectionPool = {
      end: () => Promise.resolve(),
      async connect() {
        const client = await app.connect();
        let wroteStart = false;
        return {
          ...(client.failure && { failure: client.failure }), release: destroy => client.release(destroy),
          async query(statement, values) {
            if (statement === 'COMMIT' && wroteStart) {
              const { rows } = await client.query('SELECT pg_backend_pid() AS pid');
              termination = withConnection(admin, async sql => {
                const killed = await sql.query('SELECT pg_terminate_backend($1,5000) AS killed', [rows[0]?.pid]);
                assert.equal(killed.rows[0]?.killed, true);
              });
              await termination;
            }
            const result = await client.query(statement, values);
            if (statement.includes('UPDATE v2.delivery_attempts a SET started_at')) wroteStart = true;
            return result;
          },
        };
      },
    };
    const faulted = new Effects(fixtureBroker(faultPool, journal), resolveEffect, resolvePlanDigests, effectPolicy, checkMainDispatch);
    let calls = 0;
    const invoke = () => { calls++; return Promise.resolve(remoteSuccess); };
    await assert.rejects(faulted.dispatch(contexts.worker, fixture.intent, fixture.attempt, args, invoke));
    assert.ok(termination, 'the fault reached the start COMMIT');
    await termination;
    assert.equal(calls, 0);
    assert.equal(await started(fixture.attempt), false);
    assert.deepEqual(await dispatchPolicyRows(fixture.attempt), []);
    assert.deepEqual(await receiptStatuses(fixture.attempt), []);
    assert.equal(await effects.reconcile(contexts.admission, fixture.attempt,
      () => Promise.resolve({ kind: 'proven_absence', receipt: evidence })), 'absent');

    const attempt = { ...fixture.attempt, sequence: 2, deliveryAttemptId: 'policy-next-attempt' };
    const invocation = fixture.invocation;
    if (invocation.work.kind !== 'execution') assert.fail('expected execution reservation');
    const work = { ...invocation.work, deliveryAttemptId: attempt.deliveryAttemptId };
    await broker.run(contexts.gogo, control, sql => appendUsage(sql, { ...usage, recordId: 'policy-next-reservation',
      invocation: { ...invocation, invocationId: 'policy-next-invocation', work } }));
    assert.equal(await effects.dispatch(contexts.worker, { ...fixture.intent, state: 'absent', remoteObservation: evidence },
      attempt, args, invoke), 'confirmed');
    assert.equal(calls, 1);
    assert.equal((await dispatchPolicyRows(attempt)).length, 1);
  });

  await t.test('EffectAttemptIsCommittedBeforeDispatchAndLostReplyRequiresReadback', async () => {
    const fixture = await seedDispatch('remote');
    const { intent, attempt } = fixture;
    await assertPolicyDenial(admin, effects.dispatch(contexts.worker, intent, attempt, { ...args, path: 'other' },
      () => assert.fail('out-of-plan arguments reached remote')), 'outside_approved_plan');
    let invokes = 0;
    let durableAttempts: number | null | undefined;
    const result = await effects.dispatch(contexts.worker, intent, attempt, args, async () => {
      invokes++;
      // A different app connection sees only committed state.
      await broker.run(contexts.gogo, control, async sql => {
        durableAttempts = (await sql.query('SELECT * FROM v2.delivery_attempts WHERE attempt_id=$1',
          [attempt.deliveryAttemptId])).rowCount;
      });
      return lostReply;
    });
    assert.equal(result, 'unknown');
    assert.equal(durableAttempts, 1);
    await releaseLease(fixture);
    await assertPolicyDenial(admin, effects.dispatch(contexts.worker, intent, attempt, args,
      () => assert.fail('redispatched')), 'effect_reconciliation_required');
    assert.equal(await effects.reconcile(contexts.admission, attempt, () => Promise.resolve({ kind: 'single_match', receipt: evidence })), 'confirmed');
    assert.equal(invokes, 1);
    assert.deepEqual(await receiptStatuses(attempt), ['unknown', 'confirmed']);
  });

  async function seedDispatchDecision(label: string, action: 'approve' | 'reject') {
    const target = await seedOutbox(label);
    const approvalCapability = { ...ownerGrant.capability,
      resource: { ...target.plan.path, kind: 'approval' as const, resourceId: target.plan.path.planId, taskId: null },
    };
    const approveGrant = direct(label + '-approve', contexts.gogo, contexts.gogo, approvalCapability);
    const decisionGrant = action === 'approve' ? approveGrant
      : direct(label + '-reject', contexts.gogo, contexts.gogo, { ...approvalCapability, action });
    const initialApproval = label + '-initial';
    await provision(admin, async sql => {
      await storeGrant(sql, approveGrant, contexts.gogo);
      if (decisionGrant !== approveGrant) await storeGrant(sql, decisionGrant, contexts.gogo);
    });
    const decisionAuthority: CommandAuthority = {
      ...authority,
      async resolveDecision(context, callbackId, live) {
        const previous = await authority.resolveDecision(context, callbackId, live);
        const grant = callbackId === initialApproval ? approveGrant : decisionGrant;
        return { ...previous, approvalId: callbackId, commandId: callbackId,
          expected: { ...previous.expected, callbackId, expectedRevision: live.revision,
            action: callbackId === initialApproval ? 'approve' : action },
          grants: { ...grantSnapshot, grants: [grant] },
          authorization: { capability: grant.capability,
            grant: { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch } },
        };
      },
      authorizeAdmission: () => Promise.resolve(approveGrant),
    };
    const commands = new Commands(broker, decisionAuthority);
    async function decision(callbackId: string, revision: number) {
      const resolved = await decisionAuthority.resolveDecision(contexts.gogo, callbackId, {
        ...planAuthority(), plan: target.plan, owner: goal.owner, revision,
      });
      return { ...commandFields(callbackId, revision), path: target.path, kind: 'record_decision', callback: resolved.expected };
    }
    await commands.execute(contexts.gogo, await decision(initialApproval, 2));
    const order = initialOrder(target.path);
    await commands.ordered(contexts.admission, { ...commandFields(label + '-admit', 3), path: target.path,
      kind: 'admit_plan', approvalId: initialApproval }, await orderThrough(broker, commands, 3, order));
    await orderThrough(broker, commands, 4, order);
    const nextDecision = await decision(label + '-decision', 4);
    const fixture = await seedDispatch(label, target.plan, 4);
    const dispatcher = new Effects(broker, async () => {
      const current = await resolveEffect();
      return { ...current, grants: { ...grantSnapshot, grants: [approveGrant, toolGrant] } };
    }, resolvePlanDigests, effectPolicy, fixtureDispatchCheck(order));
    return { fixture, dispatcher, commands, nextDecision };
  }

  for (const [action, title] of [
    ['approve', 'E-01 pending invoke lets a fresh same-Goal approval complete'],
    ['reject', 'E-01 pending invoke lets owner rejection close admission on the same Goal'],
  ] as const) {
    await t.test(title, async () => {
      const { fixture, dispatcher, commands, nextDecision } = await seedDispatchDecision(action + '-while-invoking', action);
      const dispatch = dispatchPaused(fixture, dispatcher);
      let command: Promise<Event> | undefined;
      try {
        await within(dispatch.pending, 'invoke did not start');
        command = commands.execute(contexts.gogo, nextDecision);
        const event = await within(command, 'owner decision was blocked while invoke was pending');
        assert.equal(event.kind, 'approval');
        assert.equal(event.eventId, nextDecision.eventId);
        await broker.run(contexts.gogo, control, async sql => {
          const head = await sql.query('SELECT admission_open FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2',
            [scopeKey(event.path.scope), event.path.goalId]);
          assert.deepEqual(head.rows, [{ admission_open: action === 'approve' }]);
        });
      } finally {
        dispatch.resume();
        await Promise.allSettled([dispatch.result, command]);
      }
    });
  }

  await t.test('E-01 pending invoke lets a same-Goal lease release complete', async () => {
    const fixture = await seedDispatch('release-while-invoking');
    const dispatch = dispatchPaused(fixture);
    let release: Promise<void> | undefined;
    try {
      await within(dispatch.pending, 'invoke did not start');
      release = releaseLease(fixture);
      await within(release, 'same-Goal lease release was blocked while invoke was pending');
    } finally {
      dispatch.resume();
      await Promise.allSettled([dispatch.result, release]);
    }
  });

  await t.test('E-01 pending invoke leaves the sole pool connection available and outside a transaction', async () => {
    const fixture = await seedDispatch('invoke-connection');
    const applicationName = 'e01-invoke';
    const dispatchPool = pool('test', 'app', 1, applicationName);
    const dispatcher = new Effects(fixtureBroker(dispatchPool, journal), resolveEffect, resolvePlanDigests, effectPolicy, checkMainDispatch);
    const dispatch = dispatchPaused(fixture, dispatcher);
    try {
      await within(dispatch.pending, 'invoke did not start');
      await assertConnectionAvailable(applicationName, dispatchPool);
    } finally {
      dispatch.resume();
      await Promise.allSettled([dispatch.result]);
      await close(dispatchPool);
    }
  });

  await t.test('E-01 F-06 a release committed during invoke fences out a successful receipt', async () => {
    const fixture = await seedDispatch('receipt-after-release');
    const dispatch = dispatchPaused(fixture, effects, remoteSuccess);
    let releasedBeforeReply = false;
    try {
      await within(dispatch.pending, 'invoke did not start');
      try {
        await releaseLease(fixture, '500ms');
        releasedBeforeReply = true;
      } catch (error) {
        // On the current code the dispatch transaction serializes release after the receipt.
        assert.match(String(error), /lock timeout/);
      }
    } finally {
      dispatch.resume();
      await Promise.allSettled([dispatch.result]);
    }
    if (releasedBeforeReply) {
      const [outcome] = await Promise.allSettled([dispatch.result]);
      if (outcome.status === 'fulfilled') assert.notEqual(outcome.value, 'confirmed');
      assert.equal((await receiptStatuses(fixture.attempt)).includes('confirmed'), false);
    } else {
      assert.equal(await dispatch.result, 'confirmed');
      assert.deepEqual(await receiptStatuses(fixture.attempt), ['confirmed']);
      await releaseLease(fixture);
    }
  });

  await t.test('E-01 releasing the dispatched lease records unknown for its exact attempt', async () => {
    const fixture = await seedDispatch('release-marks-unknown');
    const { intent, attempt, leaseId, leaseEpoch } = fixture;
    const dispatch = pauseCallback(pause => effects.dispatch(contexts.worker, intent, attempt, args, async (input, token) => {
      assert.deepEqual(input, attempt);
      assert.deepEqual(token, { leaseId, leaseEpoch, attemptId: attempt.deliveryAttemptId });
      await pause();
      return remoteSuccess;
    }));
    try {
      await within(dispatch.pending, 'invoke did not receive the fence');
      await releaseLease(fixture);
      assert.deepEqual(await receiptStatuses(attempt), ['unknown']);
    } finally {
      dispatch.resume();
      await Promise.allSettled([dispatch.result]);
    }
    await assert.rejects(dispatch.result, /effect_reconciliation_required/);
    assert.deepEqual(await receiptStatuses(attempt), ['unknown']);
  });

  await t.test('E-01 F-06 a release that wins the final authorization race prevents invoke', async () => {
    const fixture = await seedDispatch('release-before-invoke');
    let checks = 0;
    let invokes = 0;
    const dispatch = pauseCallback(pause => {
      const dispatcher = new Effects(broker, async () => {
        // The second authorization observes the durable attempt and resolves live facts before invoking.
        if (++checks === 2) await pause();
        return resolveEffect();
      }, resolvePlanDigests, effectPolicy, checkMainDispatch);
      return dispatcher.dispatch(contexts.worker, fixture.intent, fixture.attempt, args, () => {
        invokes++;
        return Promise.resolve(remoteSuccess);
      });
    });
    let releaseWon = false;
    try {
      await within(dispatch.pending, 'final dispatch authorization did not start');
      try {
        await releaseLease(fixture, '500ms');
        releaseWon = true;
      } catch (error) {
        assert.match(String(error), /lock timeout/);
      }
    } finally {
      dispatch.resume();
      await Promise.allSettled([dispatch.result]);
    }
    if (releaseWon) {
      assert.equal(invokes, 0);
      assert.equal((await receiptStatuses(fixture.attempt)).includes('confirmed'), false);
    } else {
      assert.equal(await dispatch.result, 'confirmed');
      assert.equal(invokes, 1);
      await releaseLease(fixture);
    }
  });

  async function assertDispatchRequiresReconciliation({ intent, attempt }: DispatchFixture) {
    let unexpectedInvokes = 0;
    for (const retry of [attempt, { ...attempt, sequence: 2, deliveryAttemptId: attempt.deliveryAttemptId + '-retry' }]) {
      await assertPolicyDenial(admin, effects.dispatch(contexts.worker, intent, retry, args, () => {
        unexpectedInvokes++;
        return Promise.resolve(lostReply);
      }), 'effect_reconciliation_required');
    }
    assert.equal(unexpectedInvokes, 0);
  }

  async function expireLease(fixture: DispatchFixture, remainingMs = 0) {
    await inspect(admin, async sql => {
      const updated = await sql.query(`WITH expiry AS (
        SELECT date_trunc('milliseconds', clock_timestamp()) + $7::integer * interval '1 millisecond' AS at
      ) UPDATE v2.leases SET expires_at=expiry.at,
        body=jsonb_set(body,'{expiresAt}',to_jsonb(to_char(expiry.at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')))
        FROM expiry WHERE (scope_id,goal_id,plan_id,task_id,run_id,lease_id)=($1,$2,$3,$4,$5,$6)`,
      [...fixture.runKey, fixture.leaseId, remainingMs]);
      assert.equal(updated.rowCount, 1);
    });
  }

  for (const [boundary, changeLease] of [
    ['release', releaseLease], ['expiry', expireLease],
    ['insufficient invoke budget', (fixture: DispatchFixture) => expireLease(fixture, 25_000)],
  ] as const) {
    await t.test(`E-04 ${boundary} after final authorization commits prevents invoke`, async () => {
      const fixture = await seedDispatch('start-gap-' + boundary.replaceAll(' ', '-'));
      let authorityChecks = 0;
      let changedLease = false;
      let invokes = 0;
      const launchBroker = new class extends ConnectionBroker {
        override async run<T>(context: TenantContext, request: Parameters<ConnectionBroker['run']>[1],
          work: (sql: Sql) => Promise<T>): Promise<T> {
          const result = await super.run(context, request, work);
          if (authorityChecks === 2 && !changedLease) {
            changedLease = true;
            await changeLease(fixture);
          }
          return result;
        }
      }(app, journal, false, fixtureDeployment);
      const dispatcher = new Effects(launchBroker, () => {
        authorityChecks++;
        return resolveEffect();
      }, resolvePlanDigests, effectPolicy, checkMainDispatch);
      const [outcome] = await Promise.allSettled([dispatcher.dispatch(contexts.worker, fixture.intent, fixture.attempt, args, () => {
        invokes++;
        return Promise.resolve(remoteSuccess);
      })]);
      assert.equal(changedLease, true, 'lease changed in the post-authorization commit gap');
      assert.equal(invokes, 0, 'invoke started with an invalid lease or insufficient validity');
      assert.equal(outcome?.status, 'rejected');
      await assertDispatchRequiresReconciliation(fixture);
    });
  }

  for (const [change, denial] of [
    ['config', /stale_plan_binding/],
    ['budget-policy', /stale_plan_binding/],
    ['budget-authority', /budget_policy_denied/],
    ['repository', /outside_approved_plan/],
    ['critique-evidence', /stale_critique_evidence/],
    ['unchanged', null],
  ] as const) {
    await t.test(`E-08 start resolves current authority after authorization commits (${change})`, async () => {
      const { intent, attempt } = await seedDispatch('start-authority-' + change);
      let commits = 0;
      const launchBroker = new class extends ConnectionBroker {
        override async run<T>(context: TenantContext, request: Parameters<ConnectionBroker['run']>[1],
          work: (sql: Sql) => Promise<T>): Promise<T> {
          const result = await super.run(context, request, work);
          commits++;
          return result;
        }
      }(app, journal, false, fixtureDeployment);
      const dispatcher = new Effects(launchBroker, async () => {
        const facts = await resolveEffect();
        if (commits === 2 && change === 'budget-authority') return { ...facts, budgetAuthorized: false };
        if (commits === 2 && change === 'repository') return { ...facts, currentRepositoryRevision: 'new-head' };
        return facts;
      }, async (context, planPath) => {
        const bindings = await resolvePlanDigests(context, planPath);
        if (commits === 2 && change === 'config') return { ...bindings, effectiveConfigDigest: 'b'.repeat(64) };
        if (commits === 2 && change === 'budget-policy') return { ...bindings, budgetPolicyDigest: 'b'.repeat(64) };
        if (commits === 2 && change === 'critique-evidence') {
          const review = bindings.review ?? assert.fail('dispatch fixture evidence');
          return { ...bindings, review: { ...review, readEvidence: () => Promise.resolve({
            manifestDigest: sha256('moved CI head'), acceptance: [], contracts: [],
          }) } };
        }
        return bindings;
      }, effectPolicy, checkMainDispatch);
      let invokes = 0;
      const result = dispatcher.dispatch(contexts.worker, intent, attempt, args, () => {
        invokes++;
        return Promise.resolve(remoteSuccess);
      });
      if (denial) {
        await assert.rejects(result, PolicyDenied);
        const [receipt] = await dispatchPolicyRows(attempt);
        assert.equal(receipt?.outcome, 'deny');
        assert.match(String(receipt?.code), denial);
      } else assert.equal(await result, 'confirmed');
      assert.equal(invokes, denial ? 0 : 1);
      const started = await broker.run(contexts.gogo, control, sql => sql.query(
        'SELECT started_at IS NOT NULL AS started FROM v2.delivery_attempts WHERE attempt_id=$1', [attempt.deliveryAttemptId]));
      assert.deepEqual(started.rows, [{ started: !denial }]);
    });
  }

  await t.test('E-04 expiry during invoke persists unknown despite a successful reply', async () => {
    const fixture = await seedDispatch('expiry-during-invoke');
    const dispatch = dispatchPaused(fixture, effects, remoteSuccess);
    try {
      await within(dispatch.pending, 'invoke did not start');
      await expireLease(fixture);
    } finally {
      dispatch.resume();
      await Promise.allSettled([dispatch.result]);
    }
    assert.deepEqual(await receiptStatuses(fixture.attempt), ['unknown']);
    assert.equal(await dispatch.result, 'unknown');
    await assertDispatchRequiresReconciliation(fixture);
  });

  await t.test('E-04 release after durable start records unknown for the started fence', async () => {
    const fixture = await seedDispatch('release-after-start');
    const dispatch = dispatchPaused(fixture, effects, remoteSuccess);
    let started: unknown;
    try {
      await within(dispatch.pending, 'invoke did not start');
      const result = await broker.run(contexts.gogo, control, sql => sql.query(`SELECT to_jsonb(a)->>'started_at' AS started
        FROM v2.delivery_attempts a WHERE attempt_id=$1 AND lease_id=$2 AND lease_epoch=$3`,
      [fixture.attempt.deliveryAttemptId, fixture.leaseId, fixture.leaseEpoch]));
      started = result.rows[0]?.started;
      await releaseLease(fixture);
    } finally {
      dispatch.resume();
      await Promise.allSettled([dispatch.result]);
    }
    assert.equal(typeof started, 'string', 'invoke entered before its start marker committed');
    assert.deepEqual(await receiptStatuses(fixture.attempt), ['unknown']);
    await assert.rejects(dispatch.result, /effect_reconciliation_required/);
  });

  await t.test('G2-11 populated pre-0010 waits retain their references and observations retain their invocation', async t => {
    await inspect(host, sql => sql.query('CREATE DATABASE v2_pre_0010'));
    const db = pool('v2_pre_0010');
    const app = pool('v2_pre_0010', 'app');
    const recovery = pool('v2_pre_0010', 'recovery');
    try {
      await inspect(db, sql => sql.query(`GRANT CREATE ON DATABASE v2_pre_0010 TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await withConnection(db, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_owner');
        await sql.query(`CREATE TABLE public.v2_migration_history (
          ordinal integer PRIMARY KEY, name text NOT NULL UNIQUE, digest text NOT NULL)`);
        for (const [i, name] of migrations.slice(0, migrations.indexOf('0010_reasoning_fences.sql')).entries()) {
          const script = await readFile(new URL(`../../migrations/${name}`, import.meta.url), 'utf8');
          await sql.query(script);
          await sql.query('INSERT INTO public.v2_migration_history VALUES ($1,$2,$3)', [i + 1, name, sha256(script)]);
        }
      }));
      await seed(db);
      await inspect(db, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      const reader = fixtureBroker(app, journal);
      const checks = [];
      for (const kind of ['question','handoff'] as const) {
        const target = { scope: gogo, goalId: 'old-' + kind };
        const { api } = contextFixture(reader, target, [gogo]);
        const input = { scope: gogo, brain: 'brain', ref: evidence };
        const manifest = await api.use(contexts.worker, target, [input], 'citation', t.signal, provenanceManifest);
        const invocation = kind + '-invocation';
        const receipt = { served: null, raw: { source: 'unavailable', reason: 'lost_response' }, providerRequestId: null };
        const record = Checkpoint.parse({ version: 1, graph: GRAPH_VERSION, path: target, sequence: 1, invocation,
          args: { role: 'investigator', snapshot: { repositoryId: 'example-repo', commit: 'a'.repeat(40),
            files: [{ path: 'proof.txt', digest: evidence.digest }] }, input, evidence: [], grantEpoch: epoch, previous: null },
          outcome: kind === 'question' ? { kind, scratch: EMPTY_SCRATCH, reply: { kind, citations: [evidence],
            question: { questionId: 'retention', wording: 'Which retention period?', options: [] } } }
            : { kind, scratch: EMPTY_SCRATCH, next: 'challenger', epoch, recipient: goal.owner,
              reply: { kind: 'proposal', citations: [evidence], summary: 'Original handoff' } },
          ...(kind === 'question' ? { clarification: { recipient: goal.owner, search: [input], manifestDigest: canonicalDigest(manifest) } } : {}),
          manifest, receipt });
        const ref = checkpointRef(record);
        const observed = { receipt, outcome: record.outcome };
        const wait = { kind, reference: ref, epoch: 1, deadline: future };
        const lineage = randomUUID();
        const workflow = workflowKey(goal.environmentId, target);
        await withConnection(db, client => transaction(client, async sql => {
          const keys = [scopeKey(gogo), target.goalId];
          await sql.query('INSERT INTO v2.goals VALUES ($1,$2,$3,$4,$5)',
            [...keys, goal.owner.principalId, goal.owner.actorId, { ...goal, path: target }]);
          for (const sequence of [1, 2]) {
            const eventId = target.goalId + '-' + sequence;
            const control = sequence === 1 ? { kind: 'start_reasoning' } : { kind: 'reasoned', checkpoint: ref, wait };
            const event: Event = { version: 1, path: target, kind: 'goal_phase', sequence, commandId: eventId, eventId,
              correlationId: eventId, scopeEpoch: epoch, occurredAt: early,
              reference: { evidenceId: eventId, revision: sequence, digest: canonicalDigest(control) } };
            await sql.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
              [...keys, eventId, goal.owner.actorId, goal.owner.principalId, ref.digest, event]);
            await sql.query(`INSERT INTO v2.outbox(scope_id,goal_id,sequence,command_id,event_id,body,workflow_control)
              VALUES ($1,$2,$3,$4,$4,$5,$6)`, [...keys, sequence, eventId, event, control]);
          }
          const projectedWait = { kind, epoch: 1, digest: canonicalDigest(ref), deadlineMs: Date.parse(future) };
          await sql.query(`INSERT INTO v2.workflow_steps VALUES ($1,$2,1,$3,$4,$4,'reasoning',NULL,false),
            ($1,$2,2,$3,$4,$4,'waiting_input',$5,false)`, [...keys, lineage, ref.digest, projectedWait]);
          await sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,revision,sequence,scope_epoch,workflow_phase,
            workflow_lineage,workflow_sequence,workflow_token,workflow_wait,workflow_key)
            VALUES ($1,$2,2,2,$3,'waiting_input',$4,2,$5,$6,$7)`, [...keys, epoch, lineage, ref.digest, projectedWait, workflow]);
          await sql.query("INSERT INTO v2.reasoning_segments VALUES ($1,$2,1,'complete')", keys);
          if (kind === 'question') await sql.query("INSERT INTO v2.reasoning_segments VALUES ($1,$2,2,'running')", keys);
          await sql.query(`INSERT INTO v2.reasoning_turns VALUES
            ($1,$2,1,'prepared',$3),($1,$2,1,'checkpoint',$4),($1,$2,1,'observed',$5)`, [...keys, { invocation }, record, observed]);
        }));
        checks.push(async () => {
          const ids = await reader.run(contexts.worker, control, sql => sql.query(
            'SELECT event_id FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 ORDER BY sequence', [scopeKey(gogo), target.goalId]));
          assert.deepEqual(ids.rows, [1, 2].map(sequence => ({ event_id: target.goalId + '-' + sequence })));
          if (kind === 'question') {
            const order = new GoalOrder(reader, contexts.worker, gogo, new Commands(reader));
            const trigger = { sequence: 1, token: ref.digest };
            assert.deepEqual(await order.inspectTurn({ ref: { goal: workflow, lineage }, cursor: { sequence: 2, token: ref.digest } },
              { trigger, generation: 1, incidentId: randomUUID() }, true), { kind: 'readback', retained: { sequence: 2, generation: null } });
          }
          const observations = await reader.run(contexts.worker, control, sql => sql.query(
            `SELECT invocation_id FROM v2.reasoning_turns
             WHERE scope_id=$1 AND goal_id=$2 AND sequence=1 AND stage='observed'`, [scopeKey(gogo), target.goalId]));
          assert.deepEqual(observations.rows, [{ invocation_id: invocation }]);
          const store = new ReasoningStore(reader, contexts.worker, api, encryption, 'gogo-key');
          assert.deepEqual(await store.readCheckpoint(target, ref, t.signal, 'export'), record);
          assert.deepEqual(await store.readRecoveryReceipt(target, 1, invocation),
            { receipt, succeeded: true, observationDigest: canonicalDigest(observed) });
          assert.equal(await store.readRecoveryReceipt(target, 1, 'other-invocation'), null);
        });
      }
      await migrate(db, { encryption, keyId: () => 'gogo-key' });
      await seedDeployment(db);
      for (const check of checks) await check();
      const recoveryReader = fixtureBroker(recovery, journal);
      for (const [context, expected] of [[contexts.gogo, 4], [contexts.b, 0]] as const) {
        const archived = await recoveryReader.run(context, control, sql => sql.query('SELECT body FROM v2.reasoning_legacy_content'));
        assert.equal(archived.rowCount, expected);
      }
      await assert.rejects(reader.run(contexts.worker, control, sql => sql.query('SELECT body FROM v2.reasoning_legacy_content')), /permission denied/);
      const policy = await withConnection(db, sql => sql.query(
        "SELECT relforcerowsecurity FROM pg_class WHERE oid='v2.reasoning_legacy_content'::regclass"));
      assert.deepEqual(policy.rows, [{ relforcerowsecurity: true }]);
    } finally {
      await Promise.all([close(app), close(recovery), close(db)]);
      await inspect(host, sql => sql.query('DROP DATABASE v2_pre_0010'));
    }
  });

  await t.test('upgrade from pre-0005 preserves a populated unresolved attempt', async upgrade => {
    await inspect(host, sql => sql.query('CREATE DATABASE v2_pre_0005'));
    const legacyAdmin = pool('v2_pre_0005');
    const legacyApp = pool('v2_pre_0005', 'app');
    try {
      await inspect(legacyAdmin, sql => sql.query(`GRANT CREATE ON DATABASE v2_pre_0005 TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await withConnection(legacyAdmin, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_owner');
        await sql.query(`CREATE TABLE public.v2_migration_history (
          ordinal integer PRIMARY KEY, name text NOT NULL UNIQUE, digest text NOT NULL)`);
        const preFence = migrations.slice(0, migrations.indexOf('0005_effect_fences.sql'));
        for (const [index, name] of preFence.entries()) {
          const script = await readFile(new URL(`../../migrations/${name}`, import.meta.url), 'utf8');
          await sql.query(script);
          await sql.query('INSERT INTO public.v2_migration_history VALUES ($1,$2,$3)', [index + 1, name, sha256(script)]);
        }
      }));
      await seed(legacyAdmin);
      assert.equal((await journal.head()).sequence, 0);
      await inspect(legacyAdmin, sql => sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton'));
      const legacyBroker = fixtureBroker(legacyApp, journal);
      // Seed the historical layout before the workflow columns and restore hook exist.
      const historicalPlan: Partial<PlanVersion> = { ...plan };
      delete historicalPlan.planning;
      await legacyBroker.run(contexts.gogo, control, async sql => {
        await sql.query('INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)',
          [...goalKey, goal.owner.principalId, goal.owner.actorId, goal]);
        await sql.query('INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body) VALUES ($1,$2,$3,$4,$5,$6)',
          [...goalKey, plan.path.planId, plan.revision, canonicalDigest(historicalPlan), historicalPlan]);
        await sql.query(`INSERT INTO v2.plan_tasks (scope_id,goal_id,plan_id,task_id) SELECT $1,$2,$3,unnest($4::text[])`,
          [...goalKey, plan.path.planId, plan.tasks.map(task => task.path.taskId)]);
        await sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,plan_id,revision,scope_epoch,admission_open,sequence)
          VALUES ($1,$2,$3,4,$4,true,4)`, [...goalKey, plan.path.planId, epoch]);
      });
      const fixture = await seedDispatch('legacy-inflight', plan, 4, legacyAdmin, legacyBroker);
      const { intent, attempt } = fixture;
      await legacyBroker.run(contexts.gogo, { purpose: 'dispatch', action: 'read' }, sql => sql.query(`INSERT INTO v2.delivery_attempts
        (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,invocation_id,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9)`,
      [...fixture.runKey, intent.logicalActionId, attempt.deliveryAttemptId, 'invocation-legacy-inflight', attempt]));

      await withConnection(legacyAdmin, client => transaction(client, async sql => {
        const name = '0005_effect_fences.sql';
        const bytes = await readFile(new URL(`../../migrations/${name}`, import.meta.url), 'utf8');
        await sql.query('SET LOCAL ROLE v2_owner');
        await sql.query(bytes);
        await sql.query('INSERT INTO public.v2_migration_history VALUES ($1,$2,$3)',
          [migrations.indexOf(name) + 1, name, sha256(bytes)]);
      }));
      const legacy = await seedDispatch('g3-legacy-with-lease', plan, 4, legacyAdmin, legacyBroker);
      await legacyBroker.run(contexts.gogo, { purpose: 'dispatch', action: 'read' }, sql => sql.query(`INSERT INTO v2.delivery_attempts
        (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,invocation_id,body,lease_id,lease_epoch)
        VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10,$11)`,
      [...legacy.runKey, legacy.intent.logicalActionId, legacy.attempt.deliveryAttemptId,
        'invocation-g3-legacy-with-lease', legacy.attempt, legacy.leaseId, legacy.leaseEpoch]));
      await legacyBroker.run(contexts.gogo, control, sql => sql.query(`UPDATE v2.leases SET state='released',
        body=jsonb_set(body,'{state}','"released"') WHERE (scope_id,goal_id)=($1,$2)`, goalKey));

      await migrate(legacyAdmin);
      await seedDeployment(legacyAdmin);
      // Supply current plan bytes so dispatch reaches the migrated unresolved-attempt guard.
      await inspect(legacyAdmin, sql => sql.query(`UPDATE v2.plan_versions SET body=$4,digest=$5,canonical_bytes=$6
        WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, [...goalKey, plan.path.planId, plan, planDigest(plan), planBytes(plan)]));
      await legacyBroker.run(contexts.gogo, control, async sql => {
        const row = (await sql.query(`SELECT body, lease_id, lease_epoch, to_jsonb(a)->>'started_at' AS started
          FROM v2.delivery_attempts a WHERE attempt_id=$1`, [attempt.deliveryAttemptId])).rows[0];
        assert.deepEqual(row, { body: attempt, lease_id: null, lease_epoch: null, started: null });
        assert.equal((await sql.query('SELECT * FROM v2.effect_receipts WHERE attempt_id=$1', [attempt.deliveryAttemptId])).rowCount, 0);
        const head = await sql.query('SELECT admission_open FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', goalKey);
        assert.equal(head.rows[0]?.admission_open, false);
      });
      await assert.rejects(legacyBroker.run(contexts.gogo, control, sql =>
        sql.query('UPDATE v2.goal_heads SET admission_open=true WHERE (scope_id,goal_id)=($1,$2)', goalKey)),
      /admission_worker_required/);
      const legacyWorker = await issueFixtureContext(contexts.worker, legacyAdmin);
      const legacyService = await issueFixtureContext(contexts.admission, legacyAdmin);
      const upgraded = new Effects(legacyBroker, resolveEffect, resolvePlanDigests, fixtureEffectsPolicy(legacyApp, journal));
      let invokes = 0;
      await assertPolicyDenial(legacyAdmin, upgraded.dispatch(legacyWorker, intent, attempt, args, () => {
        invokes++;
        return Promise.resolve(lostReply);
      }), 'current_owner_approval_required');
      assert.equal(invokes, 0);
      // Fixture-only bypass (Fable S2 F-04): the legacy database has no approval or workflow order that the guard
      // could accept, and the guard binds the superuser too. Disable it for this one UPDATE in a single transaction
      // so dispatch reaches the migrated unresolved-attempt guard again; the guard is re-enabled before commit.
      await withConnection(legacyAdmin, client => transaction(client, async sql => {
        await sql.query('ALTER TABLE v2.goal_heads DISABLE TRIGGER goal_head_admission_guard');
        await sql.query('UPDATE v2.goal_heads SET admission_open=true WHERE (scope_id,goal_id)=($1,$2)', goalKey);
        await sql.query('ALTER TABLE v2.goal_heads ENABLE TRIGGER goal_head_admission_guard');
      }));
      await withConnection(legacyAdmin, async sql => assert.deepEqual((await sql.query(`SELECT tgenabled FROM pg_trigger
        WHERE tgname='goal_head_admission_guard'`)).rows, [{ tgenabled: 'O' }]));
      await assertPolicyDenial(legacyAdmin, upgraded.dispatch(legacyWorker, intent, attempt, args, () => {
        invokes++;
        return Promise.resolve(lostReply);
      }), 'effect_reconciliation_required');
      assert.equal(invokes, 0);
      assert.equal(await upgraded.reconcile(legacyService, attempt, () => Promise.resolve(remoteSuccess)), 'confirmed');
      assert.deepEqual((await withConnection(legacyAdmin, sql => sql.query(`SELECT operation,binding_kind,attempt_id,lease_id
        FROM v2.policy_decisions WHERE outcome='allow' AND binding_kind='legacy_attempt'`))).rows,
      [{ operation: 'effect.reconcile', binding_kind: 'legacy_attempt', attempt_id: attempt.deliveryAttemptId, lease_id: null }]);
      await upgrade.test('G3-16 an upgraded pre-0006 lease-backed attempt fences replacement until authoritative readback', async () => {
        const read = () => legacyBroker.run(contexts.gogo, control, sql => requireReplanReconciliation(sql, path));
        await assert.rejects(read, /replan_effect_reconciliation_required/);
        assert.equal(await upgraded.reconcile(legacyService, legacy.attempt, () => Promise.resolve(remoteSuccess)), 'confirmed');
        assert.deepEqual((await withConnection(legacyAdmin, sql => sql.query(`SELECT binding_kind,lease_id,lease_epoch::int AS lease_epoch
          FROM v2.policy_decisions WHERE outcome='allow' AND operation='effect.reconcile' AND attempt_id=$1`,
        [legacy.attempt.deliveryAttemptId]))).rows, [{ binding_kind: 'attempt', lease_id: legacy.leaseId, lease_epoch: legacy.leaseEpoch }]);
        await read();
      });
    } finally {
      await Promise.all([close(legacyApp), close(legacyAdmin)]);
      await inspect(host, sql => sql.query('DROP DATABASE v2_pre_0005'));
    }
  });

  await t.test('E-01 invoke timeout requires reconciliation and refuses retries', async () => {
    const fixture = await seedDispatch('timed-out-invoke');
    let invokes = 0;
    assert.equal(await effects.dispatch(contexts.worker, fixture.intent, fixture.attempt, args, () => {
      invokes++;
      return Promise.reject(new Error('remote invoke timed out'));
    }), 'unknown');
    assert.equal(invokes, 1);
    assert.deepEqual(await receiptStatuses(fixture.attempt), ['unknown']);
    await assertDispatchRequiresReconciliation(fixture);
  });

  for (const [stopBeforeInvoke, title] of [
    [false, 'E-01 a worker killed during invoke leaves a durable attempt and refuses retries'],
    [true, 'I-EFF-2b a worker killed after start COMMIT before invoke leaves exactly one durable allow'],
  ] as const) {
    await t.test(title, async () => {
      const fixture = await seedDispatch(stopBeforeInvoke ? 'killed-before-invoke' : 'killed-invoke');
      const input: DispatchWorkerInput = {
        connectionString: databaseUri('test', 'app', 'e01-killed-worker'), head: await journal.head(),
        session: { version: 1, channel: 'worker', scopeEpoch: epoch, sessionId: contexts.worker.sessionId,
          boundScope: gogo, authenticatedActorId: goal.owner.actorId, selectedPrincipal: contexts.worker.principal },
        intent: fixture.intent, attempt: fixture.attempt, args, facts: await resolveEffect(), digests: pinnedDigests, plan, workflow: mainOrder, stopBeforeInvoke,
      };
      const worker = fork(new URL('./fixtures/dispatch-worker.ts', import.meta.url), {
        execArgv: ['--import', 'tsx'],
        stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
      });
      const exited: Promise<unknown[]> = once(worker, 'exit');
      try {
        const message: Promise<unknown[]> = once(worker, 'message');
        worker.send(input);
        const [signal] = await within(Promise.race([message, exited]), 'worker did not enter invoke', 10_000);
        assert.equal(signal, stopBeforeInvoke ? 'start-committed' : 'invoke-entered');
      } finally {
        worker.kill('SIGKILL');
        await within(exited, 'worker did not exit');
      }
      assert.deepEqual(await exited, [null, 'SIGKILL']);
      await broker.run(contexts.gogo, control, async sql => {
        assert.equal((await sql.query('SELECT attempt_id FROM v2.delivery_attempts WHERE attempt_id=$1',
          [fixture.attempt.deliveryAttemptId])).rowCount, 1);
      });
      assert.equal(await started(fixture.attempt), true);
      const allow = await dispatchPolicyRows(fixture.attempt);
      assert.equal(allow.length, 1);
      assert.equal(allow[0]?.outcome, 'allow');
      assert.deepEqual(await receiptStatuses(fixture.attempt), []);
      await assertDispatchRequiresReconciliation(fixture);
      assert.equal(await effects.reconcile(contexts.admission, fixture.attempt, () => Promise.resolve(remoteSuccess)), 'confirmed');
      const receipts = await dispatchPolicyRows(fixture.attempt);
      assert.deepEqual(receipts.filter(row => row.outcome === 'allow'), allow);
      assert.deepEqual(receipts.filter(row => row.outcome === 'deny').map(row => row.code), ['effect_reconciliation_required']);
    });
  }

  await t.test('E-01 concurrent dispatches of one attempt admit exactly one invoke', async () => {
    const { intent, attempt } = await seedDispatch('competing-dispatches');
    let invokes = 0;
    const entered = latch();
    const resume = latch();
    const invoke = async () => {
      invokes++;
      entered.open();
      await resume.wait;
      return remoteSuccess;
    };
    const results = Promise.allSettled([
      effects.dispatch(contexts.worker, intent, attempt, args, invoke),
      effects.dispatch(contexts.worker, intent, attempt, args, invoke),
    ]);
    try {
      await within(Promise.race([entered.wait, results.then(outcomes => assert.fail(JSON.stringify(outcomes)))]),
        'neither competing dispatcher entered invoke');
    } finally {
      resume.open();
      await results;
    }
    const outcomes = await results;
    assert.equal(invokes, 1);
    assert.deepEqual(outcomes.filter(outcome => outcome.status === 'fulfilled'), [{ status: 'fulfilled', value: 'confirmed' }]);
    const [rejected] = outcomes.filter(outcome => outcome.status === 'rejected');
    const reason: unknown = rejected?.reason;
    assert.ok(reason instanceof PolicyDenied);
    await assertPolicyDenial(admin, Promise.reject(reason), 'effect_reconciliation_required');
    assert.deepEqual(await receiptStatuses(attempt), ['confirmed']);
  });

  await t.test('MaterialReplanPersistsTaskFenceAndKeepsPriorEvidence', async () => {
    await new Commands(broker).execute(contexts.gogo, { ...commandFields('sibling-create', 0), path: siblingPath,
      kind: 'create_goal', goal: { ...goal, path: siblingPath } });
    const finding: Finding = {
      version: 1, path: plan.path, taskId: plan.tasks[0]!.path.taskId, findingId: 'fixture-finding', severity: 'P1',
      state: 'open', discipline: 'qa', objector: goal.owner, servedModel: model, planDigest: planDigest(plan),
      exactRevision: plan.tasks[0]!.baseRevision, dod: plan.tasks[0]!.dod[0]!, evidence: [evidence],
      previousFindingRevision: null, resolution: null,
    };
    const prior = await broker.run(contexts.gogo, control, async sql => {
      await sql.query('INSERT INTO v2.findings VALUES ($1,$2,$3,$4,$5,1,$6)',
        [...goalKey, plan.path.planId, finding.taskId, finding.findingId, finding]);
      return (await sql.query('SELECT body FROM v2.approvals WHERE approval_id=$1', ['approval-owner'])).rows[0]?.body;
    });
    const decision: ReplanDecision = {
      version: 1, decisionId: 'replan', path: plan.path, beforeDigest: planDigest(plan), scopeEpoch: epoch,
      expectedRevision: 6, affectedTaskIds: [plan.tasks[0]!.path.taskId], evidence: [evidence],
      previousApprovalId: 'approval-owner', findingIds: [finding.findingId],
      impact: 'material', reason: 'contracts', replacementPlanId: replacementPath.planId,
    };
    const worker = contexts.admission;
    const workerGrant = (action: string) => direct('s4a-material-' + action, contexts.gogo, worker, {
      ...replanGrant.capability, action, purpose: 'planning',
    });
    const recordGrant = workerGrant('record');
    const applyGrant = workerGrant('apply_replan');
    await provision(admin, async sql => {
      await storeGrant(sql, recordGrant, contexts.gogo);
      await storeGrant(sql, applyGrant, contexts.gogo);
    });
    const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('unexpected credential lookup'));
    const replan = new PolicyCommands(principals.transactions, {
      gate: new PolicyGate(principals), grant: (_context, request) => {
        const grant = request.operation === 'replan.record_evidence' ? recordGrant : request.operation === 'replan.apply' ? applyGrant : undefined;
        return Promise.resolve(grant && { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });
      },
    }, emptyGoalIntake, {
      ...authority, validateReplanEvidence: () => Promise.resolve(),
      readReplanEvidence: () => Promise.resolve({ kind: 'failed_verification', path: plan.path,
        planDigest: planDigest(plan), source: evidence, taskIds: [plan.tasks[0]!.path.taskId] }),
      resolveReplan(_context, _decisionId, live) {
        return Promise.resolve({ version: 1, live, trustedDecision: decision, provenEquivalent: [], findings: [finding],
          priorApproval: ApprovalSchema.parse(prior), grants: { ...grantSnapshot, grants: [applyGrant] },
          authorization: { grant: { grantId: applyGrant.grantId, revision: applyGrant.revision, revokeEpoch: applyGrant.revokeEpoch },
            capability: applyGrant.capability },
        });
      },
    });
    await replan.execute(worker, { ...commandFields('record-verification', 5), kind: 'record_replan_evidence', source: evidence });
    const readPriorReceipt = () => broker.run(contexts.gogo, control, sql => sql.query(`SELECT decision_id,target_digest FROM v2.policy_decisions
      WHERE scope_id=$1 AND goal_id=$2 AND command_id='record-verification' AND operation='replan.record_evidence' AND outcome='allow'`, goalKey));
    const historical = (await readPriorReceipt()).rows;
    assert.equal(historical.length, 1);
    assert.equal(historical[0]?.target_digest, canonicalDigest({ kind: 'plan', scope: gogo, resourceId: plan.path.planId }));
    const command = { ...commandFields('replan', 6), kind: 'apply_replan', decision, replacement: replacementPlan } as const;
    const unplanned: Partial<PlanVersion> = { ...replacementPlan };
    delete unplanned.planning;
    await assert.rejects(replan.execute(worker, { ...command, replacement: unplanned }), /planning/);
    await assert.rejects(replan.execute(worker, command), /replan_report_binding_mismatch/);
    replacementPlan = await replan.prepareReplan(worker, command);
    const replacement = { ...command, replacement: replacementPlan };
    await assert.rejects(replan.execute(worker, replacement), /independent_plan_critique_required/);
    await seedPlanCritique(admin, contexts.gogo, replacementPlan);
    await assert.rejects(replan.execute(worker, replacement), /replan_effect_reconciliation_required/);
    // Earlier #43 fixtures for this Goal have trusted stop and readback here.
    const unresolved = await broker.run(contexts.gogo, control, async sql => {
      await sql.query(`UPDATE v2.leases SET state='released',body=jsonb_set(body,'{state}','"released"')
        WHERE (scope_id,goal_id)=($1,$2) AND state <> 'released'`, goalKey);
      return (await sql.query(`SELECT a.body FROM v2.delivery_attempts a LEFT JOIN LATERAL (
        SELECT status FROM v2.effect_receipts r WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)
        = (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id) ORDER BY r.sequence DESC LIMIT 1
      ) latest ON true WHERE (a.scope_id,a.goal_id)=($1,$2)
        AND latest.status IS DISTINCT FROM 'confirmed' AND latest.status IS DISTINCT FROM 'absent'`,
      goalKey)).rows;
    });
    for (const row of unresolved) await effects.reconcile(contexts.admission, DeliveryAttemptSchema.parse(row.body),
      () => Promise.resolve({ kind: 'proven_absence', receipt: evidence }));
    const applied = await replan.execute(worker, replacement);
    assert.deepEqual(await replan.execute(worker, replacement), applied);
    const staleAdmission = await replan.execute(worker, { ...commandFields('reopen-stale', 7), kind: 'admit_plan',
      approvalId: 'approval-owner' }).then(() => assert.fail('stale approval reopened admission'), (error: unknown) => error);
    assert.ok(staleAdmission instanceof PolicyDenied);
    assert.deepEqual((await withConnection(admin, sql => sql.query('SELECT code FROM v2.policy_decisions WHERE decision_id=$1',
      [staleAdmission.decisionId]))).rows, [{ code: 'current_owner_approval_required' }]);
    await broker.run(contexts.gogo, control, async sql => {
      const reread = await sql.query('SELECT decision_id,target_digest FROM v2.policy_decisions WHERE decision_id=$1', [historical[0]?.decision_id]);
      assert.deepEqual(reread.rows, historical);
      const receipt = await sql.query(`SELECT target_digest FROM v2.policy_decisions WHERE (scope_id,goal_id,command_id)=($1,$2,$3)
        AND operation='replan.apply' AND outcome='allow'`, [...goalKey, command.commandId]);
      assert.deepEqual(receipt.rows, [{ target_digest: historical[0]?.target_digest }]);
    });
    await broker.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.task_fences')).rowCount, 1);
      assert.equal((await sql.query('SELECT * FROM v2.findings')).rowCount, 1);
      assert.equal((await sql.query('SELECT * FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)', goalKey)).rowCount, 1);
      assert.deepEqual((await sql.query('SELECT plan_id,scope_epoch,admission_open FROM v2.goal_heads WHERE goal_id=$1', [path.goalId])).rows,
        [{ plan_id: replacementPath.planId, scope_epoch: String(epoch + 1), admission_open: false }]);
    });
  });

  await t.test('G3-05 reviewed draft ancestry retains dissent and supports the Owner diff', async () => {
    const label = 'g3-candidate';
    const { path: target } = await seedOutboxGoal(label);
    const keys = [scopeKey(gogo), target.goalId];
    // Keep these grants outside the knowledge purpose shared by the revocation tests.
    await provision(admin, async sql => {
      for (const action of ['read', 'export'] as const) await storeGrant(sql, direct('g3-' + action, contexts.company, contexts.gogo, {
        version: 1, capabilityId: 'g3-company-document', action, purpose: planningEvidencePurpose, exportAllowed: action === 'export',
        resource: { scope: organization, kind: 'document', resourceId: 'document' },
      }), contexts.company);
    });
    const { api, receipts } = contextFixture(broker, target, [organization], 'g3-', planningEvidencePurpose);
    const sources = [{ scope: organization, brain: 'brain', ref: evidence }];
    const exported = await api.use(contexts.gogo, target, sources, 'export', t.signal, provenanceManifest);
    const { candidate } = await assembleCandidates(contexts.gogo, {
      ...pinnedDigests, path: target, revision: 2, scopeEpoch: epoch, membershipEpoch: epoch, runtimeDigestVersion: 2,
      planIds: [label + '-plan'],
      parent: null, author: { subject: goal.owner, servedModel: model }, approvalCapabilityId: plan.approvalCapabilityId,
      pinnedModels: [model, challenger], skillDigests: [pinnedDigests.effectiveConfigDigest], riskFloor: 'low', requirements: { acceptance: [], contracts: [] },
      ownerQuestions: [], evidence: sources, exported, rollback: 'Restore the prior backend contract',
      repositories: [{ repositoryId: 'GoGo-BE', installationId: 'fixture-install', baseRevision: 'a'.repeat(40),
        allowedPaths: ['src/'], riskFloor: 'low', actions: [], commands: [{ commandId: 'check', argv: ['npm', 'test'] }],
        checks: [{ dod: { version: 1, dodId: 'backend-dod', assertion: 'Backend contract check exits zero',
          verificationCheckId: 'backend-test-result', evidenceRequired: true }, commandId: 'check', requiredCommands: [],
          owner: goal.owner, environmentId: goal.environmentId, acceptance: [] }] }],
    }, { candidate: {
      interpretation: 'Verify the backend contract', risk: 'low', riskNotes: [], estimate: { minutes: 5, costMicrodollars: 0 },
      claims: [{ kind: 'assumption', statement: 'Backend contract matches prior release',
        validationMethod: 'Run compatibility check against the previous release' }],
      ownerQuestions: [], evidence: [evidence], tasks: [{ taskId: 'backend', title: 'Check backend contract',
        repositoryId: 'GoGo-BE', risk: 'low', dependencies: [], allowedPaths: ['src/'], actions: [], commands: [],
        checks: ['backend-dod'], evidence: [evidence], produces: [], consumes: [] }],
    }, alternatives: [] }, api, t.signal);
    const readHead = () => broker.run(contexts.gogo, control, sql => lockGoal(sql, target));
    assert.equal((await readHead()).plan_id, null);

    const planKeys = [...keys, candidate.plan.path.planId, candidate.plan.revision];
    const insert = `INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
      VALUES ($1,$2,$3,$4,$5,$6,$7)`;
    for (const [digest, canonical] of [[candidate.digest, null], [candidate.digest, candidate.canonicalBytes + ' '],
      [sha256('{}'), '{}']] as const) {
      await assert.rejects(provision(admin, async sql => { await sql.query(insert, [...planKeys, digest, candidate.plan, canonical]); }),
        { code: '23514', constraint: 'candidate_canonical_bytes' });
    }
    const command = { ...publish, path: target, commandId: label + '-publish', eventId: label + '-published', plan: candidate.plan };
    let readEvidence = critiqueEvidenceReader(api);
    let findingClosure: NonNullable<PlanReviewAuthority['findingClosure']> = {};
    let staleProof = false;
    let checks = 0;
    const commands = new Commands(broker, { ...authority, resolvePlanDigests: () => Promise.resolve({ ...pinnedDigests,
      review: { requirements: { acceptance: [], contracts: [] }, ownerQuestions: [], findingClosure, readEvidence: async (...args) => {
        const seen = await readEvidence(...args);
        return staleProof && ++checks === 2 ? { ...seen, manifestDigest: sha256('changed closure evidence') } : seen;
      } },
    }) });
    await assert.rejects(commands.execute(contexts.gogo, command), /independent_plan_critique_required/);
    assert.equal((await readHead()).plan_id, null);

    const reviewAuthority = {
      live: { ...pinnedDigests, version: 1 as const, plan: candidate.plan, owner: goal.owner,
        revision: candidate.plan.revision, scopeEpoch: epoch, membershipEpoch: epoch },
      policy: { effectiveConfigDigest: pinnedDigests.effectiveConfigDigest, ownerEnabledCompact: true,
        infrastructure: false, securitySensitive: false, skillDigest: pinnedDigests.effectiveConfigDigest },
      requirements: { acceptance: [], contracts: [] }, evidence: sources,
      readAuthor: (_context: unknown, item: { plan: PlanVersion }) => Promise.resolve(fixtureAuthor(item.plan)),
    };
    const critic = (objecting = true, collector = api, closureSource = sources[0]!) => new PlanCritic(new PostgresCritiqueLedger(broker, fixtureBroker(admin, journal, true)), collector, {
      run: (_context, request) => {
        const output = clearCritique(request);
        if (!objecting) return Promise.resolve(confirmedCritique(request));
        const [ba] = output.reviews;
        const objection = { ...ba!, verdict: 'objected', objections: [{
          severity: 'P1', reason: 'unsafe_rollback', evidence: [evidence], affectedTaskIds: ['backend'],
        }] };
        return Promise.resolve(confirmedCritique(request, { reviews: [objection, ...output.reviews.slice(1)] }));
      },
      queueAndNotify: () => assert.fail('available fixture entered the queue'),
    }, (context, digest, finding) => Promise.resolve({
      kind: 'verified', actor: context.principal.subject, planDigest: digest, findingId: finding.findingId, result: 'pass', evidence: closureSource,
    }));
    const result = await critic().review(contexts.worker, candidate, reviewAuthority, t.signal);
    assert.equal(result.kind, 'reviewed');
    assert.equal(result.ready, false);
    await assert.rejects(commands.execute(contexts.gogo, command), /independent_plan_critique_required/);
    const changed = structuredClone(candidate.plan);
    changed.planning.interpretation = 'Changed plan interpretation';
    await assert.rejects(commands.execute(contexts.gogo, { ...command, plan: changed }), /independent_plan_critique_required/);
    const [finding] = result.open;
    const corrections = (parent: PlanVersion['planning']['parent']) => {
      const successor = structuredClone(candidate.plan);
      successor.path.planId += '-corrected';
      successor.tasks = successor.tasks.map(task => ({ ...task, path: { ...task.path, ...successor.path } }));
      successor.planning.parent = parent;
      successor.planning.interpretation = 'Verify the corrected backend contract';
      const bytes = planBytes(successor);
      return { plan: successor, canonicalBytes: bytes, digest: sha256(bytes) };
    };
    const root = corrections(null);
    await assert.rejects(critic(false).review(contexts.worker, root,
      { ...reviewAuthority, live: { ...reviewAuthority.live, plan: root.plan } }, t.signal), /critique_predecessor_required/);

    const corrected = corrections({ planId: candidate.plan.path.planId, revision: candidate.plan.revision, digest: candidate.digest });
    const correctedAuthority = { ...reviewAuthority, live: { ...reviewAuthority.live, plan: corrected.plan } };
    const blocked = await critic(false).review(contexts.worker, corrected, correctedAuthority, t.signal);
    assert.equal(blocked.kind, 'reviewed');
    assert.equal(blocked.ready, false);
    assert.equal(blocked.open[0]?.findingId, finding?.findingId);
    assert.ok(finding);
    const fix = { fixSha: 'b'.repeat(40), fixedBy: { actorId: principals.peer.actorId, principalId: principals.peer.principalId } };
    const receiptBytes = Buffer.from(JSON.stringify({ findingId: finding.findingId, dodDigest: canonicalDigest(finding.dod),
      testedSha: fix.fixSha, verifiedBy: contexts.worker.principal.subject, result: 'pass' }));
    const ref = { evidenceId: 'g3-corrected-verification', revision: 1, digest: sha256(receiptBytes) };
    const receiptSource = { scope: organization, brain: 'brain', ref };
    await provision(admin, async sql => {
      const ciphertext = await encryption.seal('company-key', receiptBytes, { scope: organization, brainId: 'brain', reference: ref });
      await sql.query("INSERT INTO v2.artifacts VALUES ($1,'brain',$2,1,$3,$4,'company-key')",
        [scopeKey(organization), ref.evidenceId, ref.digest, ciphertext]);
      await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,'brain',$2,1,$1,'brain','document','rev-1',$3,1)",
        [scopeKey(organization), ref.evidenceId, evidence.digest]);
    });
    const { api: proofApi } = contextFixture(broker, target, [organization], 'g3-', planningEvidencePurpose, [evidence, ref]);
    readEvidence = critiqueEvidenceReader(proofApi);
    await critic(false, proofApi, receiptSource).close(contexts.worker, correctedAuthority.live, finding.findingId, t.signal);
    const replay = await critic(false).review(contexts.worker, corrected, correctedAuthority, t.signal);
    assert.equal(replay.kind, 'reviewed');
    assert.ok(replay.ready);

    const publishCorrected = { ...command, plan: corrected.plan };
    staleProof = true;
    await assert.rejects(commands.execute(contexts.gogo, publishCorrected), /stale_critique_evidence/);
    assert.equal((await readHead()).plan_id, null);
    staleProof = false;
    await assert.rejects(commands.execute(contexts.gogo, publishCorrected), /independent_plan_critique_required/);
    const binding = { path: corrected.plan.path, planDigest: corrected.digest, findingId: finding.findingId };
    findingClosure = {
      readFix: (_context, lookup) => {
        assert.deepEqual(lookup, binding);
        return Promise.resolve(fix);
      },
      readVerification: (context, { source, ...lookup }, signal) => {
        assert.deepEqual(lookup, binding);
        assert.deepEqual(source, receiptSource);
        return proofApi.use(context, lookup.path, [source], 'citation', signal, ([item]) =>
          ({ ...JSON.parse(Buffer.from(item!.bytes).toString('utf8')) as object, ref: item!.ref }));
      },
    };
    const event = await commands.execute(contexts.gogo, publishCorrected);
    assert.deepEqual(await commands.execute(contexts.gogo, publishCorrected), event);
    const review = new OwnerReview(broker, { submit: () => assert.fail('status does not write') });
    const status = await review.status(contexts.gogo, target);
    assert.equal(status.plan?.facts.note.diff?.parentDigest, candidate.digest);
    const head = await readHead();
    assert.equal(head.plan_id, corrected.plan.path.planId);
    assert.equal(head.admission_open, false);
    const reread = () => broker.run(contexts.gogo, control, async sql => {
      const state = await loadPlan(sql, contexts.gogo, target, await lockGoal(sql, target));
      const result = await sql.query('SELECT canonical_bytes,digest FROM v2.plan_versions WHERE (scope_id,goal_id) = ($1,$2)', keys);
      assert.deepEqual(result.rows, [{ canonical_bytes: corrected.canonicalBytes, digest: corrected.digest }]);
      assert.deepEqual(state.plan, corrected.plan);
      assert.equal(planDigest(state.plan), corrected.digest);
    });
    await reread();
    await revalidateCandidateEvidence(contexts.gogo, corrected, sources, api, t.signal);
    await provision(admin, async sql => {
      await sql.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
        [scopeKey(organization), 'g3-read']);
    });
    await assert.rejects(revalidateCandidateEvidence(contexts.gogo, corrected, sources, api, t.signal), /evidence_denied/);
    assert.equal(receipts.at(-1)?.stage, 'citation');
    await reread();
  });

  await t.test('G3-01 a scoped command writer cannot attest verdicts or closures', async () => {
    const { path: target } = await seedOutboxGoal('g3-unauthorized-critique');
    const draftPath = { ...target, planId: 'g3-unauthorized-critique-plan' };
    const draft = { ...plan, path: draftPath, tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...draftPath } })) };
    const [schedule, verdict] = independentCritique(draft);
    const ledger = new PostgresCritiqueLedger(broker);
    await assert.rejects(ledger.append(contexts.worker, draft, schedule!), /critique_writer_required/);
    await assert.rejects(ledger.append(contexts.worker, draft, verdict!), /critique_writer_required/);
    await assert.rejects(broker.run(contexts.gogo, control, sql => sql.query(`INSERT INTO v2.plan_critique_entries
      (scope_id,goal_id,plan_id,plan_digest,entry_id,body) VALUES ($1,$2,$3,$4,'closure:forged',$5)`,
    [scopeKey(gogo), target.goalId, draftPath.planId, planDigest(draft), { kind: 'owner_debt' }])), { code: '42501' });
  });

  await t.test('G3P-R01 critique attestation commits with its authorization or not at all', async t2 => {
    // The admin pool has one connection; lock holders and observers need their own.
    const observer = pool('test', undefined, 2);
    const attestPool = pool('test', 'runtime_admin', 2);
    // Release the reservations: later cases need the shared application pool cap.
    t2.after(() => Promise.all([close(observer), close(attestPool)]).then(() => undefined));
    const attestBroker = fixtureBroker(attestPool, journal, true);
    const ledger = new PostgresCritiqueLedger(broker, attestBroker);
    const draftFor = async (key: string) => {
      const { path: target } = await seedOutboxGoal('g3p-r01-' + key);
      const draftPath = { ...target, planId: 'g3p-r01-' + key + '-plan' };
      const draft = { ...plan, path: draftPath, tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...draftPath } })) };
      const [schedule, verdict] = independentCritique(draft);
      return { target, draft, schedule: schedule!, verdict: verdict! as Extract<CritiqueEntry, { kind: 'verdict' }> };
    };
    const counts = async (goalId: string) => {
      const result = await withConnection(observer, sql => sql.query(`SELECT
        (SELECT count(*) FROM v2.plan_critique_entries WHERE goal_id=$1)::int AS entries,
        (SELECT count(*) FROM v2.plan_critique_drafts WHERE goal_id=$1)::int AS drafts`, [goalId]));
      return result.rows[0] as { entries: number; drafts: number };
    };
    const waitFor = async (sqlText: string, args: unknown[], want: number) => {
      for (let attempt = 0; attempt < 400; attempt += 1) {
        const rows = (await withConnection(observer, sql => sql.query(sqlText, args))).rows;
        if (rows.length >= want) return rows;
        await new Promise(resolve => setTimeout(resolve, 25));
      }
      return assert.fail('timed out waiting for ' + sqlText);
    };
    // Real pool whose connection is terminated server-side the moment the authorising COMMIT is sent.
    // `missed` explains a fault that did not terminate the backend (G3P-R01 harness flake, run 44900870599).
    const faults = { commits: 0, terminated: 0, missed: [] as string[] };
    const commitFaultPool = (inner: ConnectionPool): ConnectionPool => ({
      end: () => inner.end(),
      async connect() {
        const client = await inner.connect();
        const pid = (await client.query('SELECT pg_backend_pid() AS pid')).rows[0]!.pid as number;
        return new Proxy(client, { get(target, key, receiver) {
          const value = Reflect.get(target, key, receiver) as unknown;
          if (key !== 'query') return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value;
          return async (text: string, values?: unknown[]) => {
            if (text === 'COMMIT') {
              faults.commits += 1;
              const activity = async () => {
                const row = (await withConnection(observer, sql => sql.query(
                  'SELECT state FROM pg_stat_activity WHERE pid = $1', [pid]))).rows[0] as { state: string | null } | undefined;
                return row ? `present (state ${String(row.state)})` : 'absent';
              };
              const before = await activity();
              const killed = await withConnection(observer, sql => sql.query('SELECT pg_terminate_backend($1) AS ok', [pid]));
              if (killed.rows[0]?.ok === true) faults.terminated += 1;
              else {
                faults.missed.push(`pg_terminate_backend returned ${String(killed.rows[0]?.ok)}; `
                  + `pid in pg_stat_activity before the kill: ${before}, after: ${await activity()}`);
              }
              for (let attempt = 0; attempt < 200; attempt += 1) {
                const alive = await withConnection(observer, sql => sql.query('SELECT 1 FROM pg_stat_activity WHERE pid = $1', [pid]));
                if (!alive.rowCount) break;
                await new Promise(resolve => setTimeout(resolve, 10));
              }
            }
            return target.query(text, values);
          };
        } });
      },
    });
    const ownerSetup = async (key: string, findingIds: string[]) => {
      const { target, draft, schedule, verdict } = await draftFor(key);
      const findings = findingIds.map(findingId => ({
        version: 1, path: draft.path, taskId: null, findingId, severity: 'P2', state: 'open', discipline: 'qa',
        objector: verdict.critique.reviewer, servedModel: verdict.critique.servedModel, planDigest: planDigest(draft),
        exactRevision: planDigest(draft), dod: draft.tasks[0]!.dod[0]!, evidence: [evidence], previousFindingRevision: null, resolution: null,
      }));
      const objecting = { ...verdict, critique: { ...verdict.critique, findings },
        objections: findingIds.map(findingId => ({ findingId, affectedTaskIds: [] })) } as typeof verdict;
      const keys = [scopeKey(gogo), target.goalId, draft.path.planId, planDigest(draft)];
      await withConnection(admin, client => transaction(client, async sql => {
        await sql.query(`INSERT INTO v2.plan_critique_drafts (scope_id,goal_id,plan_id,plan_digest,body,canonical_bytes)
          VALUES ($1,$2,$3,$4,$5,$6)`, [...keys, draft, planBytes(draft)]);
        for (const entry of [schedule, objecting]) {
          await sql.query(`INSERT INTO v2.plan_critique_entries (scope_id,goal_id,plan_id,plan_digest,entry_id,body,attested)
            VALUES ($1,$2,$3,$4,$5,$6,true)`, [...keys, critiqueEntryKey(entry), entry]);
        }
      }));
      const grant = direct('g3p-r01-owner-' + key, contexts.gogo, contexts.gogo, {
        version: 1, capabilityId: draft.approvalCapabilityId, action: 'approve', purpose: 'command', exportAllowed: false,
        resource: { ...draft.path, kind: 'approval', resourceId: draft.path.planId, taskId: null },
      });
      await provision(admin, sql => storeGrant(sql, grant, contexts.gogo));
      const choice = (kind: 'owner_debt' | 'owner_fix', findingId: string, decisionId: string) => ({
        kind, findingId, actor: contexts.gogo.principal.subject, decisionId,
        authorization: { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch },
      });
      return { target, draft, grant, choice };
    };

    await t2.test('R01-a terminating the authorising backend at COMMIT leaves no entry and no draft', async () => {
      const { target, draft, schedule } = await draftFor('commit-fault');
      const faulty = new PostgresCritiqueLedger(broker, fixtureBroker(commitFaultPool(attestPool), journal, true));
      await assert.rejects(faulty.append(contexts.worker, draft, schedule, attestCritique(contexts.worker, draft, schedule)));
      // The product invariant first: whatever the harness did, a failed authorising COMMIT leaves nothing.
      assert.deepEqual(await counts(target.goalId), { entries: 0, drafts: 0 });
      assert.equal(faults.commits, 1, 'the fault must hit the authorising COMMIT exactly once');
      assert.equal(faults.terminated, 1, 'the fault did not terminate the authorising backend: ' + faults.missed.join(' | '));
    });

    await t2.test('R01-b the backend writing the entry is the one holding the Goal lock, and dying leaves nothing', async () => {
      const { target, draft, schedule } = await draftFor('terminated');
      const holder = await observer.connect();
      try {
        await holder.query('BEGIN');
        await holder.query('LOCK TABLE v2.plan_critique_entries IN SHARE ROW EXCLUSIVE MODE');
        const pending = ledger.append(contexts.worker, draft, schedule, attestCritique(contexts.worker, draft, schedule));
        const [waiting] = await waitFor(`SELECT pid FROM pg_stat_activity
          WHERE wait_event_type = 'Lock' AND query LIKE '%attest_plan_critique%' AND pid <> pg_backend_pid()`, [], 1);
        const victim = waiting!.pid as number;
        const goalLock = await withConnection(observer, sql => sql.query(`SELECT 1 FROM pg_locks
          WHERE pid = $1 AND relation = 'v2.goal_heads'::regclass AND granted`, [victim]));
        assert.equal(goalLock.rowCount, 1, 'the inserting backend must also hold the Goal lock taken by authorization');
        await assert.rejects(withConnection(observer, sql => sql.query(
          'SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE NOWAIT', [scopeKey(gogo), target.goalId])),
        { code: '55P03' }, 'the Goal row must be locked by the inserting transaction');
        await withConnection(admin, async probe => {
          const probePid = (await probe.query('SELECT pg_backend_pid() AS pid')).rows[0]!.pid;
          const probeResult = Promise.allSettled([probe.query(
            'SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE', [scopeKey(gogo), target.goalId])]);
          try {
            const [blocked] = await waitFor(`SELECT pg_blocking_pids($1) AS blockers
              WHERE cardinality(pg_blocking_pids($1)) > 0`, [probePid], 1);
            assert.ok((blocked!.blockers as number[]).includes(victim), 'the inserting PID must block the Goal row probe');
            await withConnection(observer, sql => sql.query('SELECT pg_terminate_backend($1)', [victim]));
            await assert.rejects(pending);
            const [result] = await probeResult;
            assert.equal(result.status, 'fulfilled');
          } finally {
            await holder.query('SELECT pg_cancel_backend($1)', [probePid]);
            await probeResult;
          }
        });
      } finally {
        await holder.query('ROLLBACK').catch(() => undefined);
        holder.release();
      }
      assert.deepEqual(await counts(target.goalId), { entries: 0, drafts: 0 });
    });

    await t2.test('R01-d the provisioning role can no longer write critique rows directly', async () => {
      const { target, draft, schedule } = await draftFor('direct');
      await assert.rejects(provision(admin, sql => sql.query(`INSERT INTO v2.plan_critique_entries
        (scope_id,goal_id,plan_id,plan_digest,entry_id,body,attested) VALUES ($1,$2,$3,$4,'schedule',$5,true)`,
      [scopeKey(gogo), target.goalId, draft.path.planId, planDigest(draft), schedule]).then(() => undefined)), { code: '42501' });
      await assert.rejects(provision(admin, sql => sql.query(`INSERT INTO v2.plan_critique_drafts
        (scope_id,goal_id,plan_id,plan_digest,body,canonical_bytes) VALUES ($1,$2,$3,$4,$5,$6)`,
      [scopeKey(gogo), target.goalId, draft.path.planId, planDigest(draft), draft, planBytes(draft)]).then(() => undefined)), { code: '42501' });
    });

    await t2.test('R01-e the attest function refuses unbound, mismatched and app-role callers', async () => {
      const { target, draft, schedule } = await draftFor('function');
      const args = [scopeKey(gogo), target.goalId, draft.path.planId, planDigest(draft), 'schedule', schedule, draft, planBytes(draft), null];
      const call = 'SELECT v2.attest_plan_critique($1,$2,$3,$4,$5,$6,$7,$8,$9)';
      await assert.rejects(broker.run(contexts.worker, control, sql => sql.query(call, args)), { code: '42501' });
      await assert.rejects(provision(admin, sql => sql.query(call, args).then(() => undefined)), { code: '42501' });
      await assert.rejects(withConnection(attestPool, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_runtime_admin');
        await sql.query(call, args);
      })), /critique_scope_unavailable/);
      await assert.rejects(attestBroker.run(contexts.worker, control, async sql => {
        await sql.query('SET LOCAL ROLE v2_runtime_admin');
        await sql.query(call, [...args.slice(0, 4), 'closure:forged', ...args.slice(5)]);
      }), /critique_attestation_binding_mismatch/);
      assert.deepEqual(await counts(target.goalId), { entries: 0, drafts: 0 });
    });

    await t2.test('R01-h an Owner disposition with a live grant is attested; after revocation it is refused', async () => {
      const { target, draft, grant, choice } = await ownerSetup('grant', ['g3p-first', 'g3p-second']);
      const debt = choice('owner_debt', 'g3p-first', 'g3p-debt');
      await ledger.append(contexts.gogo, draft, debt, attestCritique(contexts.gogo, draft, debt, grant));
      assert.equal((await counts(target.goalId)).entries, 3);
      await provision(admin, sql => sql.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE (scope_id,grant_id)=($1,$2)',
        [scopeKey(gogo), grant.grantId]).then(() => undefined));
      const fix = choice('owner_fix', 'g3p-second', 'g3p-fix');
      await assert.rejects(ledger.append(contexts.gogo, draft, fix, attestCritique(contexts.gogo, draft, fix, grant)), /grant_unavailable/);
      const ownerGrant = { scope: scopeKey(gogo), grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch,
        actorId: grant.grantee.actorId, principalId: grant.grantee.principalId, resourceKind: grant.capability.resource.kind,
        resourceId: grant.capability.resource.resourceId, action: grant.capability.action, purpose: grant.capability.purpose,
        capabilityId: grant.capability.capabilityId, policyVersion: grant.policyVersion };
      await assert.rejects(attestBroker.run(contexts.gogo, control, async sql => {
        await sql.query('SET LOCAL ROLE v2_runtime_admin');
        await sql.query('SELECT v2.attest_plan_critique($1,$2,$3,$4,$5,$6,null,null,$7)', [scopeKey(gogo), target.goalId,
          draft.path.planId, planDigest(draft), critiqueEntryKey(fix), fix, ownerGrant]);
      }), /current_owner_required/);
      assert.equal((await counts(target.goalId)).entries, 3);
    });

    await t2.test('R01-i the function accepts only a live approval grant for this plan with the entry\'s exact grant revision', async () => {
      const { target, draft, grant, choice } = await ownerSetup('binding', ['g3p-bound']);
      const other = direct('g3p-r01-other-op', contexts.gogo, contexts.gogo, {
        version: 1, capabilityId: draft.approvalCapabilityId, action: 'apply_replan', purpose: 'command', exportAllowed: false,
        resource: { scope: gogo, kind: 'plan', resourceId: draft.path.planId },
      });
      await provision(admin, sql => storeGrant(sql, other, contexts.gogo));
      const asJson = (g: typeof grant) => ({ scope: scopeKey(gogo), grantId: g.grantId, revision: g.revision, revokeEpoch: g.revokeEpoch,
        actorId: g.grantee.actorId, principalId: g.grantee.principalId, resourceKind: g.capability.resource.kind,
        resourceId: g.capability.resource.resourceId, action: g.capability.action, purpose: g.capability.purpose,
        capabilityId: g.capability.capabilityId, policyVersion: g.policyVersion });
      const call = (entry: object, ownerGrant: object, digest = planDigest(draft)) => attestBroker.run(contexts.gogo, control, async sql => {
        await sql.query('SET LOCAL ROLE v2_runtime_admin');
        await sql.query('SELECT v2.attest_plan_critique($1,$2,$3,$4,$5,$6,null,null,$7)', [scopeKey(gogo), target.goalId,
          draft.path.planId, digest, 'owner-choice:g3p-bound', entry, ownerGrant]);
      });
      const viaOther = { ...choice('owner_debt', 'g3p-bound', 'g3p-other'),
        authorization: { grantId: other.grantId, revision: other.revision, revokeEpoch: other.revokeEpoch } };
      await assert.rejects(call(viaOther, asJson(other)), /current_owner_required/);
      const staleRevision = { ...choice('owner_debt', 'g3p-bound', 'g3p-stale'),
        authorization: { grantId: grant.grantId, revision: grant.revision + 1, revokeEpoch: grant.revokeEpoch } };
      await assert.rejects(call(staleRevision, asJson(grant)), /current_owner_required/);
      const debt = choice('owner_debt', 'g3p-bound', 'g3p-typed');
      const ownerGrant = asJson(grant);
      await assert.rejects(call(debt, ownerGrant, '0'.repeat(64)), /current_owner_required/);
      const missingId = { revision: grant.revision, revokeEpoch: grant.revokeEpoch };
      await assert.rejects(call({ ...debt, authorization: missingId }, { ...ownerGrant, grantId: undefined }), /current_owner_required/);
      const stringRevision = { ...debt.authorization, revision: String(grant.revision) };
      await assert.rejects(call({ ...debt, authorization: stringRevision }, ownerGrant), /current_owner_required/);
      await assert.rejects(call({ ...debt, authorization: stringRevision }, { ...ownerGrant, ...stringRevision }), /current_owner_required/);
      await assert.rejects(call({ ...debt, authorization: { ...debt.authorization, extra: true } }, ownerGrant), /current_owner_required/);
      await assert.rejects(call({ ...debt, actor: { ...debt.actor, extra: true } }, ownerGrant), /current_owner_required/);
      const wrongCapability = direct('g3p-r01-other-approval', contexts.gogo, contexts.gogo, {
        ...grant.capability, capabilityId: draft.approvalCapabilityId + '-other',
      });
      await provision(admin, sql => storeGrant(sql, wrongCapability, contexts.gogo));
      await assert.rejects(call({ ...debt, authorization: { grantId: wrongCapability.grantId,
        revision: wrongCapability.revision, revokeEpoch: wrongCapability.revokeEpoch } }, asJson(wrongCapability)), /current_owner_required/);
      assert.equal((await counts(target.goalId)).entries, 2);
      const valid = choice('owner_debt', 'g3p-bound', 'g3p-ok');
      await call(valid, asJson(grant));
      assert.equal((await counts(target.goalId)).entries, 3);
      const records = await ledger.read(contexts.gogo, draft);
      assert.deepEqual(records.find(({ entry }) => entry.kind === 'owner_debt'), { planDigest: planDigest(draft), entry: valid });
    });

    await t2.test('R01-j a broker-authenticated non-Owner session cannot attest an Owner decision payload', async () => {
      // Trust boundary: the session binding (actor, principal, role, scope) is set by the authenticated broker before
      // the switch to v2_runtime_admin. This proves the function rejects Owner-decision *payloads* from such a session.
      // Out of scope: a v2_runtime_admin holder that forges the session binding itself and calls the function directly.
      // That residual was recorded and accepted by the Owner (owner-g3-post-merge-p1.md, G3P-R01 residuals,
      // Owner decision 3); closing it needs per-principal DB credentials or signed settings, not this function.
      const { target, draft, grant, choice } = await ownerSetup('forged', ['g3p-forged']);
      // Two non-Owner principals of the same product with command privilege: a second owner of the scope who is not
      // the Goal Owner, and an employee. Each also holds its own live approval grant for this exact plan.
      const member = async (principalId: string, role: 'owner' | 'employee') => {
        const identity = createTrustedAdapter(() => ({
          version: 1, channel: 'api', scopeEpoch: epoch, sessionId: principalId, boundScope: gogo, authenticatedActorId: principalId,
          selectedPrincipal: { version: 1, scope: gogo, role, subject: { actorId: principalId, principalId } },
        } satisfies VerifiedSession))(undefined);
        await provision(admin, async sql => {
          await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
            VALUES ($1,$2,$2,$3,$4,$5,$6)`, [scopeKey(gogo), principalId, role, epoch, ['command'], ['goal_read', 'command']]);
          await seedFixtureIdentity(sql, identity);
        });
        return resolveFixtureIdentity(app, identity, journal);
      };
      const secondOwner = await member('g3p-second-owner', 'owner');
      const employee = await member('g3p-employee', 'employee');
      const asJson = (g: typeof grant) => ({ scope: scopeKey(gogo), grantId: g.grantId, revision: g.revision, revokeEpoch: g.revokeEpoch,
        actorId: g.grantee.actorId, principalId: g.grantee.principalId, resourceKind: g.capability.resource.kind,
        resourceId: g.capability.resource.resourceId, action: g.capability.action, purpose: g.capability.purpose,
        capabilityId: g.capability.capabilityId, policyVersion: g.policyVersion });
      const ownGrant = (context: TenantContext) => direct('g3p-r01-forged-' + context.principal.subject.principalId, contexts.gogo,
        context, grant.capability);
      const grants = new Map([[secondOwner, ownGrant(secondOwner)], [employee, ownGrant(employee)]]);
      await provision(admin, async sql => {
        for (const held of grants.values()) await storeGrant(sql, held, contexts.gogo);
      });
      const call = (context: TenantContext, entryId: string, entry: object, ownerGrant: object | null) =>
        attestBroker.run(context, control, async sql => {
          await sql.query('SET LOCAL ROLE v2_runtime_admin');
          await sql.query('SELECT v2.attest_plan_critique($1,$2,$3,$4,$5,$6,null,null,$7)', [scopeKey(gogo), target.goalId,
            draft.path.planId, planDigest(draft), entryId, entry, ownerGrant]);
        });
      const forged = choice('owner_debt', 'g3p-forged', 'g3p-forged-debt');
      const selfIssued = (context: TenantContext) => {
        const held = grants.get(context)!;
        return { entry: { ...forged, actor: context.principal.subject,
          authorization: { grantId: held.grantId, revision: held.revision, revokeEpoch: held.revokeEpoch } }, ownerGrant: asJson(held) };
      };
      for (const [name, context] of [['second owner', secondOwner], ['employee', employee]] as const) {
        // Payload forgery: the entry and grant name the real Goal Owner, but the authenticated session is someone else.
        await assert.rejects(call(context, 'owner-choice:g3p-forged', forged, asJson(grant)), /current_owner_required/, name + ' as Owner');
        // Self-consistent: the caller's own subject and its own live approval grant for this plan.
        const own = selfIssued(context);
        await assert.rejects(call(context, 'owner-choice:g3p-forged', own.entry, own.ownerGrant), /current_owner_required/, name + ' own grant');
        // A non-Owner closure kind naming the Goal Owner as actor.
        const closure = { kind: 'verified', actor: contexts.gogo.principal.subject, planDigest: planDigest(draft), findingId: 'g3p-forged',
          result: 'pass', evidence };
        await assert.rejects(call(context, 'closure:g3p-forged', closure, null), /critique_attestation_binding_mismatch/, name + ' closure');
      }
      assert.equal((await counts(target.goalId)).entries, 2, 'no forged entry was written');
      // Positive control: the Goal Owner's own session with its live grant is attested once.
      await call(contexts.gogo, 'owner-choice:g3p-forged', forged, asJson(grant));
      assert.equal((await counts(target.goalId)).entries, 3);
    });

    await t2.test('R01-c revocation waits for an open critique append; the next append with the revoked authority writes nothing', async t3 => {
      // Real concurrency on the real append path. A holder's table lock parks a real `ledger.append` inside its single
      // transaction after authorization and before the attested insert; that backend holds the recovery gate FOR SHARE.
      // Revocation (grant epoch or membership) takes the gate FOR UPDATE and must wait on that backend.
      // Grant and membership revocation touch no denial journal, so the shared restore fixture is unaffected.
      const revoker = pool('test', undefined, 1, 'r01c-revoker');
      t3.after(() => close(revoker).then(() => undefined));
      type Grant = Awaited<ReturnType<typeof ownerSetup>>['grant'];
      type Draft = Awaited<ReturnType<typeof ownerSetup>>['draft'];
      const realAppend = async (draft: Draft, entry: CritiqueEntry, grant: Grant) => {
        const holder = await observer.connect();
        await holder.query('BEGIN');
        await holder.query('LOCK TABLE v2.plan_critique_entries IN SHARE ROW EXCLUSIVE MODE');
        const result = ledger.append(contexts.gogo, draft, entry, attestCritique(contexts.gogo, draft, entry, grant));
        result.catch(() => undefined);
        const entered = waitFor(`SELECT pid FROM pg_stat_activity
          WHERE wait_event_type = 'Lock' AND query LIKE '%attest_plan_critique%' AND pid <> pg_backend_pid()`, [], 1)
          .then(([row]) => row!.pid as number);
        let released = false;
        return { entered, result, resume: async () => {
          if (released) return;
          released = true;
          await holder.query('ROLLBACK').finally(() => holder.release());
        } };
      };
      const asProvision = (statement: string) => withConnection(revoker, client => transaction(client, async sql => {
        await sql.query('SET LOCAL ROLE v2_provision');
        await sql.query(statement, [scopeKey(gogo), principals.gogo.principalId]);
      }));
      const scenario = async (key: string, revoke: (grant: Grant) => string, restore: string | null,
        refused: RegExp) => {
        const { target, draft, grant, choice } = await ownerSetup('r01c-' + key, ['r01c-' + key + '-a', 'r01c-' + key + '-b']);
        const append = await realAppend(draft, choice('owner_debt', 'r01c-' + key + '-a', 'r01c-' + key + '-debt'), grant);
        let revoking: Promise<unknown> = Promise.resolve();
        try {
          const appendPid = await append.entered;
          let revokerPid: number | undefined;
          const revokerReady = latch();
          revoking = withConnection(revoker, client => transaction(client, async sql => {
            revokerPid = (await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]!.pid as number;
            revokerReady.open();
            await sql.query('SET LOCAL ROLE v2_provision');
            await sql.query(revoke(grant), [scopeKey(gogo), revoke === revokeGrant ? grant.grantId : principals.gogo.principalId]);
          }));
          revoking.catch(() => undefined);
          await revokerReady.wait;
          const [blocked] = await waitFor(`SELECT pg_blocking_pids($1) AS blockers WHERE cardinality(pg_blocking_pids($1)) > 0`,
            [revokerPid], 1);
          assert.ok(appendPid !== undefined && (blocked!.blockers as number[]).includes(appendPid),
            'revocation must wait on the open append backend');
        } finally {
          await append.resume();
          await append.result;
        }
        await within(revoking, 'revocation did not finish after the append committed', 10_000);
        try {
          assert.equal((await counts(target.goalId)).entries, 3, 'the append authorized before revocation commits once');
          const next = choice('owner_fix', 'r01c-' + key + '-b', 'r01c-' + key + '-fix');
          await assert.rejects(ledger.append(contexts.gogo, draft, next, attestCritique(contexts.gogo, draft, next, grant)), refused);
          assert.equal((await counts(target.goalId)).entries, 3, 'the revoked authority writes no entry');
        } finally {
          if (restore) await asProvision(restore);
        }
      };
      const revokeGrant = () => 'UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE (scope_id,grant_id)=($1,$2)';
      const deactivate = () => 'UPDATE v2.memberships SET active=false WHERE (scope_id,principal_id)=($1,$2)';
      await scenario('grant', revokeGrant, null, /grant_unavailable/);
      await scenario('membership', deactivate,
        'UPDATE v2.memberships SET active=true WHERE (scope_id,principal_id)=($1,$2)', /goal_unavailable/);
      const { target, draft, grant, choice } = await ownerSetup('r01c-split', ['r01c-split-a']);
      const entry = choice('owner_debt', 'r01c-split-a', 'r01c-split-debt');
      const keys = [scopeKey(gogo), target.goalId, draft.path.planId, planDigest(draft), critiqueEntryKey(entry)];
      const readEntry = () => withConnection(observer, sql => sql.query(`SELECT body,attested FROM v2.plan_critique_entries
        WHERE (scope_id,goal_id,plan_id,plan_digest,entry_id)=($1,$2,$3,$4,$5)`, keys));
      // Mutant: commit authorization, then park before the independent write.
      const splitAppend = pauseCallback(async pause => {
        const checked = await attestBroker.run(contexts.gogo, control, sql => sql.query(`SELECT v2.control_grant($1,$2,$3,$4,$5,$6,'approval',$7,
          'approve','command',$8,$9,$10,$7,NULL) AS allowed`, [scopeKey(gogo), grant.grantId, grant.revision, grant.revokeEpoch,
          grant.grantee.actorId, grant.grantee.principalId, draft.path.planId, grant.capability.capabilityId, grant.policyVersion,
          target.goalId]));
        assert.equal(checked.rows[0]?.allowed, true);
        await pause();
        await withConnection(observer, sql => sql.query(`INSERT INTO v2.plan_critique_entries
          (scope_id,goal_id,plan_id,plan_digest,entry_id,body,attested) VALUES ($1,$2,$3,$4,$5,$6,true)`, [...keys, entry]));
      });
      await splitAppend.pending;
      try {
        await within(provision(revoker, async sql => {
          const updated = await sql.query(revokeGrant(), [scopeKey(gogo), grant.grantId]);
          assert.equal(updated.rowCount, 1);
        }), 'revocation did not commit while the split append was parked', 10_000);
        await assert.rejects(ledger.append(contexts.gogo, draft, entry, attestCritique(contexts.gogo, draft, entry, grant)),
          /grant_unavailable/);
        assert.deepEqual((await readEntry()).rows, []);
        assert.equal((await counts(target.goalId)).entries, 2);
      } finally {
        splitAppend.resume();
        await splitAppend.result;
      }
      assert.deepEqual((await readEntry()).rows, [{ body: entry, attested: true }]);
      assert.equal((await counts(target.goalId)).entries, 3);
    });

    await t2.test('R01-f concurrent Owner decisions on one finding: both wait on the Goal lock, exactly one is recorded', async () => {
      const { target, draft, grant, choice } = await ownerSetup('concurrent', ['g3p-race']);
      const holder = await observer.connect();
      let results: PromiseSettledResult<void>[];
      try {
        await holder.query('BEGIN');
        await holder.query('SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE', [scopeKey(gogo), target.goalId]);
        const debt = choice('owner_debt', 'g3p-race', 'g3p-race-debt');
        const fix = choice('owner_fix', 'g3p-race', 'g3p-race-fix');
        const racing = Promise.allSettled([
          ledger.append(contexts.gogo, draft, debt, attestCritique(contexts.gogo, draft, debt, grant)),
          ledger.append(contexts.gogo, draft, fix, attestCritique(contexts.gogo, draft, fix, grant)),
        ]);
        await waitFor(`SELECT l.pid FROM pg_locks l JOIN pg_stat_activity a USING (pid)
          WHERE NOT l.granted AND a.wait_event_type = 'Lock' AND a.query LIKE '%goal_heads%' AND l.pid <> pg_backend_pid()`, [], 2);
        await holder.query('COMMIT');
        results = await racing;
      } finally {
        await holder.query('ROLLBACK').catch(() => undefined);
        holder.release();
      }
      assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
      const loser = results.find(result => result.status === 'rejected') as PromiseRejectedResult;
      assert.match(String(loser.reason), /owner_choice_already_recorded|critique_entry_conflict/);
      assert.equal((await counts(target.goalId)).entries, 3);
    });

    await t2.test('R01-g replay is idempotent and a different body under the same key conflicts', async () => {
      const { target, draft, schedule } = await draftFor('replay');
      await ledger.append(contexts.worker, draft, schedule, attestCritique(contexts.worker, draft, schedule));
      await ledger.append(contexts.worker, draft, schedule, attestCritique(contexts.worker, draft, schedule));
      const other = { ...schedule, skillDigest: 'e'.repeat(64) };
      await assert.rejects(ledger.append(contexts.worker, draft, other, attestCritique(contexts.worker, draft, other)), /critique_entry_conflict/);
      assert.deepEqual(await counts(target.goalId), { entries: 1, drafts: 1 });
    });
  });

  await t.test('V2-009 critique ledger is append-only and denies cross-product reads', async () => {
    const select = 'SELECT plan_digest,body FROM v2.plan_critique_entries WHERE goal_id=$1';
    const args = ['g3-candidate'];
    await broker.run(contexts.b, control, async sql => {
      assert.equal((await sql.query(select, args)).rowCount, 0);
    });
    await broker.run(contexts.gogo, control, async sql => {
      const records = await sql.query(select, args);
      assert.equal(records.rowCount, 5);
      assert.equal(new Set(records.rows.map(row => row.plan_digest)).size, 2);
    });
    await assert.rejects(broker.run(contexts.gogo, control,
      sql => sql.query('DELETE FROM v2.plan_critique_entries WHERE goal_id=$1', args)), { code: '42501' });
  });

  await t.test('V2-R02 new Goals reject plans without planning metadata and store canonical bytes for critiqued plans', async () => {
    const { path: target } = await seedOutboxGoal('r02-unplanned');
    const targetPath = { ...target, planId: 'r02-plan' };
    const candidate = { ...plan, path: targetPath,
      tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...targetPath } })) };
    const unplanned: Partial<PlanVersion> = { ...candidate };
    delete unplanned.planning;
    const command = { ...publish, path: target, commandId: 'r02-publish', eventId: 'r02-published', plan: candidate };
    const commands = new Commands(broker, authority);
    await assert.rejects(commands.execute(contexts.gogo, { ...command, plan: unplanned }), /planning/);
    await broker.run(contexts.gogo, control, async sql => {
      const head = await lockGoal(sql, target);
      assert.equal(head.plan_id, null);
      assert.equal(head.revision, 1);
    });
    await seedPlanCritique(admin, contexts.gogo, candidate);
    await commands.execute(contexts.gogo, command);
    await broker.run(contexts.gogo, control, async sql => {
      const head = await lockGoal(sql, target);
      const current = await loadPlan(sql, contexts.gogo, target, head);
      const result = await sql.query('SELECT canonical_bytes,digest FROM v2.plan_versions WHERE (scope_id,goal_id) = ($1,$2)',
        [scopeKey(gogo), target.goalId]);
      assert.deepEqual(result.rows, [{ canonical_bytes: planBytes(candidate), digest: planDigest(candidate) }]);
      assert.deepEqual(current.plan, candidate);
      assert.equal(head.admission_open, false);
    });
  });

  await t.test('G2-01 direct app-role command reads expose no Company quote after grant revocation', async () => {
    const target = { ...path, goalId: 'g2-company-checkpoint' };
    const keys = [scopeKey(gogo), target.goalId];
    const necessaryGrant = direct('g2-company-read', contexts.company, contexts.gogo, {
      version: 1, capabilityId: 'g2-company-document', action: 'read', purpose: 'knowledge', exportAllowed: false,
      resource: { scope: organization, kind: 'document', resourceId: 'document' },
    });
    await provision(admin, sql => storeGrant(sql, necessaryGrant, contexts.company));
    const commands = new Commands(broker);
    await commands.execute(contexts.gogo, { ...commandFields('g2-company-create', 0), path: target, kind: 'create_goal',
      goal: { ...goal, path: target } });
    await commands.execute(contexts.gogo, { ...commandFields('g2-company-start', 1), path: target, kind: 'goal_control',
      control: { kind: 'start_reasoning' } });
    const state = initialOrder(target);
    await orderThrough(broker, commands, 2, state);
    const anchor = { ref: { goal: state.goal, lineage: state.lineage ?? assert.fail() }, cursor: state.cursor };
    const order = new GoalOrder(broker, contexts.worker, gogo, commands);
    assert.equal((await order.claim(anchor)).status, 'ready');
    const { api } = contextFixture(broker, target, [organization], 'g2-company-');
    const store = new ReasoningStore(broker, contexts.worker, api, encryption, 'gogo-key');
    const input = { scope: organization, brain: 'brain', ref: evidence };
    const manifest = await api.use(contexts.worker, target, [input], 'citation', t.signal, provenanceManifest);
    const quote = bytes.toString();
    const ref = await store.checkpoint({ version: 1, graph: GRAPH_VERSION, path: target, sequence: 2, invocation: 'g2-evidence',
      args: LaunchArguments.parse({ role: 'investigator', snapshot: { repositoryId: 'example-repo', commit: 'a'.repeat(40),
        files: [{ path: 'proof.txt', digest: evidence.digest }] }, input, evidence: [], grantEpoch: epoch, previous: null }),
      outcome: { kind: 'complete', reply: { kind: 'proposal', citations: [evidence], summary: quote }, scratch: EMPTY_SCRATCH },
      receipt: null, manifest }, manifest);
    assert.equal(await order.finish(anchor, target, { kind: 'reasoned', checkpoint: ref, wait: null }), 'complete');
    const show = () => store.displayCheckpoint(contexts.gogo, target, ref, t.signal, outcome =>
      outcome.kind === 'complete' && outcome.reply.kind === 'proposal' && outcome.reply.summary);
    assert.equal(await show(), quote);
    await provision(admin, async sql => {
      await sql.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
        [scopeKey(organization), necessaryGrant.grantId]);
    });
    await assert.rejects(show, /evidence_denied/);
    await broker.run(contexts.gogo, control, async sql => {
      const raw = await sql.query('SELECT body FROM v2.reasoning_turns WHERE scope_id=$1 AND goal_id=$2', keys);
      assert.equal(raw.rowCount, 1);
      assert.ok(!JSON.stringify(raw.rows).includes(quote), 'command authority exposed the revoked Company quote');
      assert.equal((await sql.query('SELECT * FROM v2.reasoning_content WHERE scope_id=$1 AND goal_id=$2', keys)).rowCount, 0);
    });
  });

  await (await import('./telegram-replay.ts')).telegramReplayCases(t, { reviewFixture, admin, app, journal,
    owner: contexts.gogo, admission: contexts.admission,
    advance: ({ commands, orderState }, sequence) => orderThrough(broker, commands, sequence, orderState),
  });
  await (await import('./telegram-help-replay.ts')).telegramHelpReplayCases(t, { reviewFixture, admin, app, journal });

  await t.test('G4 #272 Telegram catalog replay with PostgreSQL', { timeout: 60_000 }, async suite => {
    const name = 'v2_telegram_catalog';
    const journalRoot = await mkdtemp(join(temporary, 'telegram-catalog-'));
    const catalogJournal = new FileDenialJournal(join(journalRoot, 'journal'), join(journalRoot, 'witness', 'head.json'), randomBytes(32));
    await mkdir(join(journalRoot, 'journal'), { mode: 0o700 });
    await mkdir(join(journalRoot, 'witness'), { mode: 0o700 });
    await catalogJournal.initialize();

    await inspect(host, sql => sql.query(`CREATE DATABASE ${name}`));
    const pools: ConnectionPool[] = [];
    function catalogPool(user?: 'app' | 'recovery' | 'brain_inventory_verifier') {
      // telegramOnce holds one session for the poll advisory lock while its broker checks out a second.
      const connection = pool(name, user, user === 'app' ? 2 : 1, undefined, { connectionTimeoutMillis: 5_000, allowExitOnIdle: true });
      pools.push(connection);
      return connection;
    }
    try {
      const catalogAdmin = catalogPool();
      await inspect(catalogAdmin, sql => sql.query(`GRANT CREATE ON DATABASE ${name} TO v2_owner;
        GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
      await migrate(catalogAdmin);
      await seedDeployment(catalogAdmin);
      await restoreEmptyFixture(catalogPool('recovery'), catalogPool('brain_inventory_verifier'), catalogJournal);
      await (await import('./telegram-catalog-replay.ts')).telegramCatalogReplayCases(suite,
        { admin: catalogAdmin, app: catalogPool('app'), journal: catalogJournal });
    } finally {
      await Promise.all(pools.map(close));
      await inspect(host, sql => sql.query(`DROP DATABASE ${name}`));
    }
  });

  await t.test('V2-011 Telegram card relay recovers a lost reply and commits one exact-digest approval', async () => {
    const f = await reviewFixture('v2-011-card');
    assert.equal(await f.reviews.relay(f.telegram, f.target, f.gateway), true); // Publication -> ticket.
    f.gateway.failAfterSend = true;
    await assert.rejects(f.reviews.relay(f.telegram, f.target, f.gateway), /fixture_lost_send_reply/);
    const restarted = f.compose();
    assert.equal(await restarted.reviews.relay(f.telegram, f.target, f.gateway), true);
    assert.equal(f.gateway.messages.size, 1);
    const [message] = f.gateway.messages.values();
    assert.ok(message?.kind === 'review');
    const { card } = message;
    const approve = card.buttons.find(button => button.kind === 'approve');
    const reject = card.buttons.find(button => button.kind === 'reject');
    assert.ok(approve && reject);
    assert.equal(card.status.plan?.digest, planDigest(f.candidate));
    assert.equal(Object.keys(card.status.plan?.facts ?? {}).length, 9);
    assert.equal(card.status.plan?.facts.reviewer.length, 4);
    assert.ok(Buffer.byteLength(approve.callbackData) <= 64);
    const update = { callbackData: approve.callbackData, response: { kind: 'approve' } };
    for (const wrong of [{ botId: '1002' }, { chatId: '-2002' }, { topicId: '302' }, { userId: '402' }]) {
      await assert.rejects(f.replay(update, { address: { ...address, ...wrong } }), /review_topic_mismatch/);
    }
    await assert.rejects(f.replay(update, { verified: false }), /unverified_telegram_delivery/);
    await assert.rejects(f.replay(update, { path: { ...f.target, scope: productB } }), /invalid_or_stale_scope/);
    await assert.rejects(f.replay(update, { path: { ...f.target, goalId: 'another-goal' } }), /review_topic_mismatch/);
    const other = await reviewFixture('v2-011-cross-goal');
    await assert.rejects(other.replay(update), /owner_review_unavailable_or_consumed/);
    await assert.rejects(f.replay({ ...update, callbackData: reject.callbackData }), /owner_review_binding_mismatch/);
    const responses = await Promise.allSettled([f.replay(update, {}, restarted.reviews), f.replay(update)]);
    assert.equal(responses.filter(response => response.status === 'fulfilled').length, 1);
    await assert.rejects(f.replay(update, {}, f.compose().reviews), /owner_review_unavailable_or_consumed/);
    const [record] = await f.readRows('approvals');
    const approval = ApprovalSchema.parse(record?.body);
    assert.equal(approval.planDigest, planDigest(f.candidate));
    assert.equal(approval.planRevision, f.candidate.revision);
    assert.equal(approval.scopeEpoch, epoch);
    assert.equal((await f.readRows('owner_review_responses')).length, 1);
    assert.equal(await restarted.reviews.relay(f.telegram, f.target, f.gateway), true);
    assert.equal([...f.gateway.messages.values()].filter(message => message.kind === 'decision').length, 1);
    await restarted.commands.ordered(contexts.admission, { ...commandFields('v2-011-admit', 4), path: f.target,
      kind: 'admit_plan', approvalId: approval.approvalId }, await orderThrough(broker, restarted.commands, 4, f.orderState));
  });

  await t.test('G1 Codex CLI: malformed JSONL rejects an otherwise valid advisory proposal', async t => {
    const bindings = await seedReasoningScope(admin, gogo, journal);
    for (const malformedCodexLine of [true, false]) {
      await t.test(malformedCodexLine ? 'malformed JSONL' : 'valid transcript control', async t => {
        const f = await reasoningFixture(admin, broker, bindings, malformedCodexLine ? 'codex-malformed-line' : 'codex-valid-line');
        t.after(f.retireClaim);
        const turn = await f.begin();
        await openWindow(admin, gogo, f.window);
        t.after(() => closeWindow(admin, gogo, f.window));
        const { home, slots, root } = await launcherEnvironment(t);
        const { launcher, launched } = launcherFixture(home, () => Promise.resolve(0), { malformedCodexLine });
        const runtime = await f.runtime(launcher, slots, root);
        const result = await f.run(runtime).catch((error: unknown) => error);
        assert.equal(launched.length, 1);
        const state = await f.dbState(turn.attempt.deliveryAttemptId);
        assert.equal(state.start, true);
        assert.equal(await f.store.attemptStart(turn), 'started');
        const observed = await f.store.readObserved(f.path, turn);
        assert.ok(observed);
        assert.equal(observed.receipt.raw.source, 'codex_turn_completed');
        if (malformedCodexLine) {
          assert.equal(observed.receipt.failure?.class, 'identity_unverified');
          assert.equal(observed.receipt.failure.exitCode, 0);
          assert.equal(observed.outcome.kind, 'wait');
          assert.equal(observed.outcome.code, 'provider_unavailable');
          assert.deepEqual(state.statuses, ['unknown']);
          assert.ok(result instanceof Error);
          assert.match(result.message, /Goal activity unavailable/);
        } else {
          assert.equal(observed.receipt.servedSource, 'attested_requested');
          assert.equal(observed.receipt.failure, undefined);
          assert.equal(observed.outcome.kind, 'handoff');
          assert.equal(observed.outcome.reply.kind, 'proposal');
          assert.equal(observed.outcome.reply.summary, 'Stub proposal');
          assert.deepEqual(state.statuses, ['confirmed']);
          assert.equal(result, 'complete');
        }
      });
    }
  });

  async function runCliCritique(t: TestContext, goalId: string,
    options: { malformedCritique?: boolean; extraClaudeModel?: boolean }) {
    const bindings = await seedReasoningScope(admin, gogo, journal);
    const f = await reasoningFixture(admin, broker, bindings, goalId, { critique: true });
    t.after(f.retireClaim);
    const scoped = [f.input];
    const provenance = await f.collector.use(f.workerContext, f.path, scoped, 'export', t.signal, provenanceManifest);
    const planPath = { ...f.path, planId: `${goalId}-draft` };
    const plan = { ...f.plan, path: planPath, pinnedModels: [model, challenger], risk: 'low' as const,
      tasks: f.plan.tasks.map(task => ({ ...task, path: { ...task.path, ...planPath }, risk: 'low' as const })),
      planning: { ...f.plan.planning, author: { ...f.plan.planning.author, servedModel: model }, provenance } };
    const candidate = { plan, digest: planDigest(plan), canonicalBytes: planBytes(plan) };
    const policy = { effectiveConfigDigest: plan.effectiveConfigDigest, ownerEnabledCompact: true,
      infrastructure: false, securitySensitive: false, skillDigest: plan.skillDigests[0]! };
    const requirements = { acceptance: [], contracts: [] };
    const [request] = critiqueRequests(plan, policy, requirements, scoped, canonicalDigest(provenance));
    const requestDigest = canonicalDigest(request);
    await f.execute(f.create);
    await f.project();
    const turn = await f.bindTurn(0, requestDigest);
    await openWindow(admin, gogo, f.window, 'g3');
    t.after(() => closeWindow(admin, gogo, f.window));
    await f.execute(f.start);
    await f.project();

    const { home, slots, root } = await launcherEnvironment(t);
    const { launcher, launched } = launcherFixture(home, () => Promise.resolve(0), { critique: true, ...options });
    const ledger = new PostgresCritiqueLedger(broker, fixtureBroker(admin, journal, true));
    const critic = new PlanCritic(ledger, f.collector, { run: () => assert.fail('expected runtime dispatch'),
      queueAndNotify: () => assert.fail('expected runtime notice') }, () => assert.fail('unexpected closure'));
    const runtime = await f.runtime(launcher, slots, root, { critique: { critic, resolve: (_path, lookup) =>
      Promise.resolve(lookup === requestDigest ? { candidate, authority: {
        live: { ...planAuthority(), owner: plan.requestedBy, plan, revision: plan.revision }, policy, requirements,
        evidence: scoped, readAuthor: () => Promise.resolve(fixtureAuthor(plan)),
      } } : null) } });
    const result = await f.run(runtime);
    assert.equal(launched.length, 1);
    assert.deepEqual(await f.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
    const observed = await f.store.confirmedCritique(f.path, turn, t.signal);
    assert.ok(observed);
    assert.equal(observed.receipt.usage.raw.source, 'claude_result');
    assert.equal(observed.receipt.usage.completedTurn, true);
    const verdicts = (await ledger.read(f.workerContext, plan)).filter(record => record.entry.kind === 'verdict');
    return { result, observed, verdicts };
  }

  await t.test('GAP 144: terminal receipt with malformed critique records null output and no verdict', async t => {
    const { result, observed, verdicts } = await runCliCritique(t, 'malformed-critique', { malformedCritique: true });
    assert.equal(result, 'queued');
    assert.equal(observed.receipt.usage.failure, undefined);
    assert.equal(observed.output, null);
    assert.equal(verdicts.length, 0);
  });

  await t.test('G1 Claude CLI: extra modelUsage key rejects an otherwise valid critique', async t => {
    for (const extraClaudeModel of [true, false]) {
      await t.test(extraClaudeModel ? 'extra modelUsage key' : 'single modelUsage key control', async t => {
        const { result, observed, verdicts } = await runCliCritique(t,
          extraClaudeModel ? 'claude-extra-model' : 'claude-pinned-model', { extraClaudeModel });
        if (extraClaudeModel) {
          assert.equal(observed.receipt.usage.failure?.class, 'identity_unverified');
          assert.equal(observed.receipt.usage.failure.exitCode, 0);
          assert.equal(observed.output, null);
          assert.equal(verdicts.length, 0);
          assert.equal(result, 'queued');
        } else {
          assert.equal(observed.receipt.usage.servedSource, 'provider_reported');
          assert.equal(observed.receipt.usage.served?.model, ROUTES.challenger.model);
          assert.equal(observed.receipt.usage.failure, undefined);
          assert.equal(CritiqueReply.parse(observed.output).reviews[0]?.verdict, 'clear');
          assert.equal(verdicts.length, 1);
          assert.equal(result, 'complete');
        }
      });
    }
  });

  await t.test('G3-02 rejection runs the stubbed successor critic through #43, then fresh approval admits', async t => {
    const f = await reviewFixture('v2-011-reject');
    const card = await f.reviews.open(f.telegram, f.target);
    const reject = card.buttons.find(button => button.kind === 'reject');
    assert.ok(reject);
    await f.replay({ command: '/goal-reject', callbackData: reject.callbackData, response: { kind: 'reject' } });
    const [prior] = await f.readRows('approvals');
    const decision = ApprovalSchema.parse(prior?.body);
    assert.equal(decision.decision, 'reject');
    const { rows: [saved] } = await broker.run(contexts.gogo, control, sql => sql.query(
      'SELECT callback_id FROM v2.approvals WHERE scope_id=$1 AND goal_id=$2 AND approval_id=$3',
      [scopeKey(gogo), f.target.goalId, decision.approvalId]));
    assert.equal(saved?.callback_id, reject.callbackData);
    assert.deepEqual((await f.readRows('owner_replan_requests')).map(row => row.body),
      [{ response: { kind: 'reject' }, planDigest: planDigest(f.candidate), question: null }]);
    await orderThrough(broker, f.commands, 4, f.orderState);
    assert.equal(f.orderState.phase, 'replanning');
    await assert.rejects(f.reviews.open(f.telegram, f.target), /material_replan_pending/);
    const oldApprove = card.buttons.find(button => button.kind === 'approve');
    assert.ok(oldApprove);
    await assert.rejects(f.replay({ callbackData: oldApprove.callbackData, response: { kind: 'approve' } }), /owner_review_unavailable_or_consumed/);
    const bindings = await seedReasoningScope(admin, gogo, journal);
    const worker = await reasoningFixture(admin, broker, { ...bindings, ownerContext: f.cli }, f.target.goalId, {
      critique: true, envelopeRevision: 0, startSequence: 5, orderState: f.orderState,
    });
    t.after(worker.retireClaim);
    const scoped = [worker.input];
    const provenance = await worker.collector.use(worker.workerContext, f.target, scoped, 'export', t.signal, provenanceManifest);
    const requirements = { acceptance: [], contracts: [] };
    const policy = { effectiveConfigDigest: pinnedDigests.effectiveConfigDigest, ownerEnabledCompact: true,
      infrastructure: false, securitySensitive: false, skillDigest: f.candidate.skillDigests[0]! };
    const { prepared: replacement, apply } = await f.successor(decision.approvalId, 4, f.candidate, draft => {
      draft.pinnedModels = [model, challenger];
      draft.risk = 'low';
      draft.tasks = draft.tasks.map(task => ({ ...task, risk: 'low', evidence: [worker.input.ref] }));
      draft.evidence = [worker.input.ref];
      draft.planning.provenance = provenance;
      return draft;
    }, false, false);
    const request = critiqueRequests(replacement, policy, requirements, scoped, canonicalDigest(provenance))[0]!;
    assert.equal(request.slot, 'compact');
    const requestDigest = canonicalDigest(request);
    const turn = await worker.bindTurn(0, requestDigest);
    await openWindow(admin, gogo, worker.window, 'g3');
    t.after(() => closeWindow(admin, gogo, worker.window));
    await f.commands.execute(f.cli, worker.start);
    await worker.project();
    const { root, home, slots } = await launcherEnvironment(t);
    const { launcher, launched } = launcherFixture(home, () => Promise.resolve(0), { critique: true });
    const critic = new PlanCritic(new PostgresCritiqueLedger(broker, fixtureBroker(admin, journal, true)), worker.collector, {
      run: () => assert.fail('runtime must use the configured #43 launch'), queueAndNotify: () => assert.fail('runtime must use the outbox'),
    }, () => assert.fail('no disposition is needed'));
    const readback = { candidate: { plan: replacement, canonicalBytes: planBytes(replacement), digest: planDigest(replacement) },
      authority: { live: { ...planAuthority(), ...pinnedDigests, plan: replacement, revision: replacement.revision,
        scopeEpoch: replacement.scopeEpoch, owner: goal.owner }, policy, requirements, evidence: scoped,
      readAuthor: () => Promise.resolve(fixtureAuthor(replacement)) } };
    let available = false;
    const notices: string[] = [];
    const runtime = await worker.runtime(launcher, slots, root, {
      critique: { critic, resolve: (_path, lookup) => Promise.resolve(lookup === requestDigest ? readback : null) },
      v1Permit: () => Promise.resolve(available ? () => {} : null),
      notify: event => { notices.push(event.code); return Promise.resolve(); },
    });
    const trigger = worker.anchor().cursor;
    assert.equal(await worker.run(runtime), 'queued');
    assert.ok(notices.includes('v1_reserved'));
    assert.equal(launched.length, 0);
    available = true;
    await worker.project();
    assert.equal(await worker.run(runtime, { ...worker.anchor(), trigger }), 'complete');
    assert.equal(launched.length, 1);
    assert.deepEqual(await worker.dbState(turn.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
    await worker.project();
    f.planning({ requirements, ownerQuestions: [], readEvidence: critiqueEvidenceReader(worker.collector) });
    try {
      await apply('g3-apply-reviewed-successor', f.orderState.cursor.sequence);
    } catch (error) {
      const { rows: [pending] } = await broker.run(contexts.gogo, control, sql => sql.query(`SELECT
        (SELECT count(*)::int FROM v2.leases
          WHERE (scope_id,goal_id)=($1,$2) AND state <> 'released') AS active_leases,
        (SELECT count(*)::int FROM v2.delivery_attempts a LEFT JOIN LATERAL (
          SELECT status FROM v2.effect_receipts r
          WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id) =
            (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id)
          ORDER BY r.sequence DESC LIMIT 1
        ) latest ON true WHERE (a.scope_id,a.goal_id)=($1,$2)
          AND latest.status IS DISTINCT FROM 'confirmed'
          AND latest.status IS DISTINCT FROM 'absent') AS unresolved_attempts`, [scopeKey(gogo), f.target.goalId]));
      const activeLeases = typeof pending?.active_leases === 'number' ? pending.active_leases : 'unknown';
      const unresolvedAttempts = typeof pending?.unresolved_attempts === 'number' ? pending.unresolved_attempts : 'unknown';
      t.diagnostic(`G3 successor reconciliation activeLeases=${activeLeases}`
        + ` unresolvedAttempts=${unresolvedAttempts}`);
      throw error;
    }
    const replaceRevision = f.orderState.cursor.sequence + 1;
    await orderThrough(broker, f.commands, replaceRevision, f.orderState);
    await assert.rejects(f.commands.execute(contexts.worker, { ...commandFields('rejected-old', replaceRevision), path: f.target,
      kind: 'admit_plan', approvalId: decision.approvalId }), /current_owner_approval_required/);
    const preview = await f.reviews.open(f.cli, f.target);
    const approve = (hash: string) => gogoGoal(f.reviews, f.cli, ['approve', f.target.goalId, preview.reviewId, hash]);
    await assert.rejects(() => approve(planDigest(f.candidate)), /owner_review_binding_mismatch/);
    await approve(planDigest(replacement));
    const decisions = (await f.readRows('approvals')).map(row => ApprovalSchema.parse(row.body));
    assert.equal(decisions.length, 2);
    const approved = decisions.find(approval => approval.decision === 'approve' && approval.scopeEpoch === epoch + 1
      && approval.planDigest === planDigest(replacement));
    assert.ok(approved);
    const approvalRevision = preview.status.revision + 1;
    // Admission rereads the plan's critique evidence as the admitting principal. Since S2 only the service worker may
    // admit, so this must be the service principal that collected and holds that evidence (as in production).
    await f.commands.ordered(worker.workerContext, { ...commandFields('g3-fresh-admit', approvalRevision),
      path: f.target, kind: 'admit_plan', approvalId: approved.approvalId },
    await orderThrough(broker, f.commands, approvalRevision, f.orderState));
    assert.equal((await broker.run(contexts.gogo, control, sql => lockGoal(sql, f.target))).admission_open, true);
  });

  async function recordReplan(f: Awaited<ReturnType<typeof reviewFixture>>, trigger: ReplanEvidence, expectedRevision: number,
    context = contexts.worker) {
    f.receipts.set(trigger.source.digest, trigger);
    return f.commands.execute(context, { ...commandFields(trigger.source.evidenceId, expectedRevision), path: f.target,
      kind: 'record_replan_evidence', source: trigger.source });
  }

  async function supersessionCase(intermediate: 'task_approval' | 'rejected' | 'critique_revision' | null) {
    const f = await reviewFixture('claim-' + (intermediate ?? 'supersession'));
    const scheduler = new Scheduler(broker);
    const queueFor = (plan: PlanVersion) => ({ path: plan.path, planDigest: planDigest(plan), scopeEpoch: plan.scopeEpoch });
    const approve = (plan: PlanVersion, revision: number, taskId: string | null = null, fixture = f) => {
      const id = plan.path.planId + (taskId === null ? '-approved' : '-task-approved');
      return { ...commandFields(id, revision), path: fixture.target, kind: 'record_decision', callback: {
        version: 1, ...queueFor(plan), callbackId: id, taskId, executionRunId: null,
        subject: goal.owner, sessionId: fixture.cli.sessionId, expiresAt: future, action: 'approve', expectedRevision: revision,
      } } as const;
    };
    const admit = async (approvalId: string, revision: number, fixture = f) => {
      await fixture.commands.ordered(contexts.admission, { ...commandFields(approvalId + '-admit', revision),
        path: fixture.target, kind: 'admit_plan', approvalId }, await orderThrough(broker, fixture.commands, revision, fixture.orderState));
      await orderThrough(broker, fixture.commands, revision + 1, fixture.orderState);
    };
    const parent = approve(f.candidate, 2);
    await f.commands.execute(f.cli, parent);
    await admit(parent.callback.callbackId, 3);
    const parentQueues = { queues: [queueFor(f.candidate)] };
    const requestId = f.target.goalId + '-worker';
    const claim = await scheduler.claim(contexts.admission, parentQueues, requestId);
    assert.ok(claim);
    const sibling = await reviewFixture(f.target.goalId + '-sibling');
    const siblingApproval = approve(sibling.candidate, 2, null, sibling);
    await sibling.commands.execute(sibling.cli, siblingApproval);
    await admit(siblingApproval.callback.callbackId, 3, sibling);
    const siblingQueues = { queues: [queueFor(sibling.candidate)] };
    const siblingClaim = await scheduler.claim(contexts.admission, siblingQueues, sibling.target.goalId + '-worker');
    assert.ok(siblingClaim);
    const otherScope = await schedulerFixture(admin, app, journal, f.target.goalId + '-control');
    const sameGoal = await otherScope.queue(f.target.goalId, [[]]);
    await sameGoal.approve();
    assert.ok(await otherScope.claim([sameGoal.planBinding], requestId));
    const readClaims = async (scope: Scope) => {
      const readback = postgresPool(databaseUri('test'), 1);
      try {
        return (await withConnection(readback, sql => sql.query(`SELECT * FROM v2.scheduler_claims
          WHERE (scope_id,request_id)=($1,$2)`, [scopeKey(scope), requestId]))).rows;
      } finally { await readback.end(); }
    };
    const readClaim = () => readClaims(gogo);
    const scopeControl = await readClaims(sameGoal.planBinding.path.scope);
    const [original] = await readClaim();
    assert.equal(original?.disposition, 'active');
    const trigger = (plan: PlanVersion): ReplanEvidence => ({ kind: 'failed_verification', path: plan.path, planDigest: planDigest(plan),
      taskIds: [claim.path.taskId], source: { evidenceId: plan.path.planId + '-failed', revision: 1, digest: sha256(plan.path.planId) } });
    let revision = 4;
    if (intermediate === 'task_approval') {
      const task = f.candidate.tasks[0]!;
      const source = { evidenceId: 'claim-neutral-base', revision: 1, digest: sha256('unrelated base move') };
      await recordReplan(f, { kind: 'base_movement', path: f.candidate.path, planDigest: planDigest(f.candidate), source,
        taskIds: [task.path.taskId], repositoryId: task.repositoryId, from: task.baseRevision, to: 'new-base', unrelated: true }, revision++);
      const decision: ReplanDecision = { version: 1, impact: 'neutral', reason: 'outside_paths_and_contracts', refreshedRevision: 'new-base',
        decisionId: 'claim-neutral-refresh', expectedRevision: revision, path: f.candidate.path, beforeDigest: planDigest(f.candidate),
        scopeEpoch: f.candidate.scopeEpoch, affectedTaskIds: [task.path.taskId], previousApprovalId: parent.callback.callbackId,
        evidence: [source], findingIds: [] };
      f.decision(decision);
      await f.commands.execute(contexts.gogo, { ...commandFields(decision.decisionId, revision++), path: f.target,
        kind: 'apply_replan', decision, replacement: null });
      assert.deepEqual(await readClaim(), [original]);
    }
    await recordReplan(f, trigger(f.candidate), revision++);
    let { prepared } = await f.successor(parent.callback.callbackId, revision++, f.candidate, async replacement => {
      if (intermediate !== 'critique_revision') return replacement;
      const draft = { ...replacement, revision: replacement.revision - 1 };
      await seedPlanCritique(admin, contexts.gogo, draft);
      return { ...replacement, planning: { ...replacement.planning,
        parent: { planId: draft.path.planId, digest: planDigest(draft), revision: draft.revision } } };
    });
    assert.deepEqual(await readClaim(), [original]);
    assert.equal(await scheduler.admit(contexts.admission, claim), false);
    if (intermediate === 'task_approval') {
      const taskDecision = approve(prepared, revision, claim.path.taskId);
      const taskGrant = f.grantFor(prepared, 'approve', claim.path.taskId);
      await provision(admin, sql => storeGrant(sql, taskGrant, contexts.gogo));
      const resolve = f.policy.resolveDecision.bind(f.policy);
      f.policy.resolveDecision = async (context, id, live) => {
        const authority = await resolve(context, id, live);
        return id === taskDecision.callback.callbackId ? { ...authority, expected: { ...authority.expected, taskId: claim.path.taskId },
          grants: { ...authority.grants, grants: [taskGrant] },
          authorization: { capability: taskGrant.capability, grant: { grantId: taskGrant.grantId,
            revision: taskGrant.revision, revokeEpoch: taskGrant.revokeEpoch } } } : authority;
      };
      await f.commands.execute(f.cli, taskDecision);
      assert.deepEqual(await readClaim(), [original]);
      await recordReplan(f, trigger(prepared), ++revision);
      ({ prepared } = await f.successor(null, ++revision, prepared));
      ++revision;
    } else if (intermediate === 'rejected') {
      await provision(admin, sql => storeGrant(sql, f.grantFor(prepared, 'reject'), contexts.gogo));
      await orderThrough(broker, f.commands, revision, f.orderState);
      const ticket = await f.reviews.open(f.cli, f.target);
      await gogoGoal(f.reviews, f.cli, ['reject', f.target.goalId, ticket.reviewId, planDigest(prepared)]);
      assert.deepEqual(await readClaim(), [original]);
      const rejection = (await f.readRows('approvals')).map(row => ApprovalSchema.parse(row.body)).find(row =>
        row.path.planId === prepared.path.planId && row.decision === 'reject');
      assert.ok(rejection);
      revision = ticket.status.revision + 1;
      ({ prepared } = await f.successor(rejection.approvalId, revision++, prepared));
    }
    const successor = approve(prepared, revision);
    const reviewExecution = f.policy.reviewExecution?.bind(f.policy);
    assert.ok(reviewExecution);
    f.policy.reviewExecution = () => Promise.reject(new Error('review_execution_unavailable'));
    await assert.rejects(f.commands.execute(f.cli, successor), /review_execution_unavailable/);
    f.policy.reviewExecution = reviewExecution;
    assert.deepEqual(await readClaim(), [original]);
    let successorApprovalId: string;
    if (intermediate) {
      await orderThrough(broker, f.commands, revision, f.orderState);
      const ticket = await f.reviews.open(f.cli, f.target);
      const submit = () => gogoGoal(f.reviews, f.cli, ['approve', f.target.goalId, ticket.reviewId, planDigest(prepared)]);
      await submit();
      await assert.rejects(submit(), /owner_review_unavailable_or_consumed/);
      const approvals = (await f.readRows('approvals')).map(row => ApprovalSchema.parse(row.body)).filter(row =>
        row.path.planId === prepared.path.planId && row.taskId === null && row.decision === 'approve');
      assert.equal(approvals.length, 1);
      successorApprovalId = approvals[0]!.approvalId;
      revision = ticket.status.revision;
    } else {
      const event = await f.commands.execute(f.cli, successor);
      successorApprovalId = successor.callback.callbackId;
      assert.deepEqual(await f.commands.execute(f.cli, successor), event);
    }
    assert.equal((await readClaim())[0]?.disposition, 'superseded');
    assert.deepEqual(await readClaim(), [{ ...original, disposition: 'superseded' }]);
    assert.deepEqual(await readClaims(sameGoal.planBinding.path.scope), scopeControl);
    assert.deepEqual(await scheduler.claim(contexts.admission, siblingQueues, siblingClaim.requestId), siblingClaim);
    assert.equal(await scheduler.claim(contexts.admission, parentQueues, requestId), null);
    assert.equal(await scheduler.claim(contexts.admission, parentQueues, 'stale-parent-queue'), null);
    const successorQueues = { queues: [queueFor(prepared)] };
    assert.equal(await scheduler.claim(contexts.admission, successorQueues, 'before-successor-admission'), null);
    await admit(successorApprovalId, revision + 1);
    const winners = (await Promise.all(['a', 'b'].map(id =>
      scheduler.claim(contexts.admission, successorQueues, f.target.goalId + '-successor-worker-' + id)))).filter(item => item !== null);
    assert.equal(winners.length, 1);
    assert.deepEqual(winners[0], { ...queueFor(prepared), path: { ...prepared.path, taskId: claim.path.taskId },
      approvalId: successorApprovalId, requestId: winners[0]?.requestId });
  }

  await t.test('#308 successor approval supersedes the parent pre-lease claim', () => supersessionCase(null));
  await t.test('#308 approval of a critique-revised successor supersedes the live parent claim', () => supersessionCase('critique_revision'));
  await t.test('#308 supersession crosses an unapproved intermediate plan', () => supersessionCase('task_approval'));
  await t.test('#308 rejection leaves the ancestor claim active until a successor is approved', () => supersessionCase('rejected'));

  await t.test('G4S4A-F-05 PostgreSQL authorizes Owner scope and constraint evidence and worker verification evidence', async () => {
    const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('unexpected credential lookup'));
    for (const kind of ['owner_constraint', 'scope_change', 'failed_verification'] as const) {
      const f = await reviewFixture('s4a-evidence-' + kind);
      const service = contexts.admission;
      const human = f.cli;
      const ownerEvidence = kind !== 'failed_verification';
      const allowed = ownerEvidence ? human : service;
      const denied = ownerEvidence ? service : human;
      const recordGrant = direct('s4a-record-' + kind, human, allowed, {
        version: 1, capabilityId: 's4a-evidence-record', action: 'record', purpose: 'planning', exportAllowed: false,
        resource: { kind: 'plan', scope: gogo, resourceId: f.candidate.path.planId },
      });
      await provision(admin, sql => storeGrant(sql, recordGrant, human));
      if (ownerEvidence) {
        for (const [label, capability] of [
          ['action', { ...recordGrant.capability, action: 'read' }],
          ['target', { ...recordGrant.capability, resource: { ...recordGrant.capability.resource, resourceId: 'another-plan' } }],
        ] as const) {
          const wrong = direct(recordGrant.grantId + '-' + label, human, human, capability);
          await provision(admin, sql => storeGrant(sql, wrong, human));
          await assertRawGrantRefused(principals.transactions, human, { version: 1, operation: 'replan.record_owner_evidence',
            purpose: 'planning', correlationId: wrong.grantId, resource: recordGrant.capability.resource,
            grant: { grantId: wrong.grantId, revision: wrong.revision, revokeEpoch: wrong.revokeEpoch } },
          { kind: 'command', goalId: f.target.goalId, commandId: wrong.grantId });
        }
      }
      const commands = new PolicyCommands(principals.transactions, {
        gate: new PolicyGate(principals), grant: () => Promise.resolve({ grantId: recordGrant.grantId,
          revision: recordGrant.revision, revokeEpoch: recordGrant.revokeEpoch }),
      }, emptyGoalIntake, f.policy);
      const source = { ...evidence, evidenceId: 's4a-evidence-' + kind, digest: canonicalDigest(kind) };
      f.receipts.set(source.digest, { kind, source, path: f.candidate.path, planDigest: planDigest(f.candidate), taskIds: [] });
      const input = { ...commandFields(source.evidenceId, 2), kind: 'record_replan_evidence', path: f.target, source };
      await assert.rejects(commands.execute(denied, input), PolicyDenied);
      const event = await commands.execute(allowed, input);
      assert.deepEqual(await commands.execute(allowed, input), event);
      assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT operation,outcome FROM v2.policy_decisions WHERE command_id=$1`,
        [input.commandId]))).rows, [{ operation: ownerEvidence ? 'replan.record_owner_evidence' : 'replan.record_evidence', outcome: 'allow' }]);
    }
  });

  await t.test('V2-012 only recorded evidence can trigger replans and every material trigger survives readback', async () => {
    for (const kind of ['failed_verification', 'owner_constraint', 'scope_change', 'invalidated_evidence', 'invalidated_grant',
      'base_movement'] as const) {
      const label = 'v2-012-' + kind;
      const f = await reviewFixture(label);
      const original = f.candidate;
      const task = original.tasks[0]!;
      const source = { evidenceId: label + '-receipt', revision: 1, digest: canonicalDigest(kind) };
      const command = { ...commandFields(source.evidenceId, 2), path: f.target, kind: 'record_replan_evidence', source } as const;
      await assert.rejects(f.commands.execute(contexts.worker, command), /recorded_replan_evidence_required/);
      await assert.rejects(f.commands.execute(contexts.worker, { ...command, trigger: kind }), /Unrecognized key/);
      const bound = { path: original.path, planDigest: planDigest(original), source, taskIds: [task.path.taskId] };
      const trigger: ReplanEvidence = kind === 'invalidated_evidence' ? { ...bound, kind, invalidated: task.evidence[0]! }
        : kind === 'invalidated_grant' ? { ...bound, kind, grantId: task.allowedActions[0]!.grant.grantId }
        : kind === 'base_movement' ? { ...bound, kind, from: task.baseRevision, to: 'conflicting-base',
          repositoryId: task.repositoryId, unrelated: false } : { ...bound, kind };
      const ownerOnly = kind === 'owner_constraint' || kind === 'scope_change';
      if (ownerOnly) await assert.rejects(recordReplan(f, trigger, 2), /goal_owner_required/);
      await recordReplan(f, trigger, 2, ownerOnly ? f.cli : contexts.worker);
      await assert.rejects(f.commands.execute(ownerOnly ? f.cli : contexts.worker,
        { ...command, commandId: label + '-duplicate', eventId: label + '-duplicate', expectedRevision: 3 }),
      /replan_evidence_already_recorded/);
      if (kind === 'invalidated_evidence' || kind === 'invalidated_grant') {
        await assert.rejects(f.successor(null, 3), /invalidated_replan_binding/);
      }
      const { prepared } = await f.successor(null, 3, original, draft => {
        if (kind === 'scope_change') draft.tasks[0]!.allowedPaths = [...task.allowedPaths, 'docs/'];
        if (kind === 'base_movement') draft.tasks[0]!.baseRevision = 'conflicting-base';
        if (kind === 'invalidated_grant') draft.tasks[0]!.allowedActions = [];
        if (trigger.kind === 'invalidated_evidence') {
          const fresh = { evidenceId: 'fresh-context', revision: 1, digest: canonicalDigest('fresh context') };
          draft.evidence = [fresh];
          draft.tasks[0]!.evidence = [fresh];
          draft.planning.provenance = planningMetadata(draft).provenance;
        }
        return draft;
      });
      const status = await f.compose().reviews.status(f.cli, f.target);
      assert.deepEqual(status.replan?.report?.triggers, [trigger]);
      assert.equal(status.plan?.digest, planDigest(prepared));
      assert.equal(status.replan?.report?.diff.scope.length, kind === 'scope_change' || kind === 'base_movement' ? 1 : 0);
      const head = await broker.run(contexts.gogo, control, sql => lockGoal(sql, f.target));
      assert.equal(head.admission_open, false);
      assert.equal(head.scope_epoch, epoch + 1);
      const prior = await broker.run(contexts.gogo, control, async sql =>
        (await loadPlan(sql, contexts.gogo, f.target, head, original.path.planId)).plan);
      assert.equal(planDigest(prior), planDigest(original));
    }
  });

  await t.test('G3-12 carry-forward verifies the successor revision and current grant in every generation', async () => {
    const [producer] = plan.tasks;
    assert.ok(producer);
    const task = (taskId: string, dependencies: string[] = []) => ({ ...producer, path: { ...producer.path, taskId }, dependencies });
    const f = await reviewFixture('v2-012-impact', [], [producer, task('consumer', [producer.path.taskId]), task('sibling'), task('stale')]);
    const old = f.candidate;
    const observed = effectAuthority({ ...planAuthority(), plan: old, owner: goal.owner, revision: 2 }, null);
    const proofs: ReplanCompletion[] = [];
    for (const savedTask of old.tasks) {
      const path = { ...savedTask.path, executionRunId: 'completed-' + savedTask.path.taskId };
      // Historical completed executions still require independent carry-forward verification.
      await withConnection(admin, sql => sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)',
        [scopeKey(gogo), path.goalId, path.planId, path.taskId, path.executionRunId,
          { ...observed.execution, path, state: 'succeeded' }]));
      // The verifier cannot revalidate the stale task at the successor's revision.
      if (path.taskId === 'stale') continue;
      proofs.push({ path, planDigest: planDigest(old), inputDigest: taskInputDigest(old, savedTask),
        exactRevision: 'successor-exact-head', checks: savedTask.dod.map(dod => ({ dodId: dod.dodId, evidence })) });
    }
    f.completions(proofs);
    let verifierRevision = 'successor-exact-head';
    const checkGrant = direct('g3-carry-do-d-grant', contexts.gogo, contexts.gogo, {
      ...replanGrant.capability, action: 'verify', resource: { scope: gogo, kind: 'task', resourceId: 'sibling' },
    });
    await provision(admin, sql => storeGrant(sql, checkGrant, contexts.gogo));
    f.verifier((_context, _successor, proof) => Promise.resolve({ revision: verifierRevision,
      checks: proof.checks.map((check) => ({ path: proof.path, exactRevision: verifierRevision, evidence: check.evidence,
        verificationCheckId: old.tasks.find(task => task.path.taskId === proof.path.taskId)!.dod
          .find(dod => dod.dodId === check.dodId)!.verificationCheckId, result: 'pass', grant: checkGrant, verifiedBy: checkGrant.grantee })),
    }));
    const source = { evidenceId: 'v2-012-changed-contract', revision: 1, digest: canonicalDigest('changed contract') };
    await recordReplan(f, { kind: 'failed_verification', path: old.path, planDigest: planDigest(old), source,
      taskIds: [producer.path.taskId] }, 2);
    const updated = (draft: PlanVersion) => {
      draft.tasks[0]!.dod = draft.tasks[0]!.dod.map(dod => ({ ...dod, assertion: 'Verify the new contract' }));
      // The old dependency still matters even when the successor removes it.
      draft.tasks[1]!.dependencies = [];
      return draft;
    };
    verifierRevision = 'moved-successor-head';
    await assert.rejects(f.successor(null, 3, old, updated, false), /replan_completion_revision_unverified/);
    verifierRevision = 'successor-exact-head';
    const { prepared, apply } = await f.successor(null, 3, old, updated, false);
    const results = await Promise.allSettled([apply(), apply('v2-012-competing-successor')]);
    assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
    const [rejected] = results.filter(result => result.status === 'rejected');
    assert.match(String(rejected?.reason), /revision_conflict/);
    assert.deepEqual(prepared.planning.replan?.carried, proofs.filter(proof => proof.path.taskId === 'sibling'));
    assert.deepEqual(prepared.planning.replan?.affected, [producer.path.taskId, 'consumer'].sort());
    assert.equal(prepared.planning.replan?.diff.dod[0]?.after?.[0]?.assertion, 'Verify the new contract');

    f.completions(prepared.planning.replan?.carried ?? []);
    const nextSource = { evidenceId: 'g3-carry-inherited', revision: 1, digest: canonicalDigest('next replan') };
    await recordReplan(f, { kind: 'failed_verification', path: prepared.path, planDigest: planDigest(prepared),
      source: nextSource, taskIds: [producer.path.taskId] }, 4);
    await provision(admin, async sql => {
      await sql.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE (scope_id,grant_id)=($1,$2)',
        [scopeKey(gogo), checkGrant.grantId]);
    });
    await assert.rejects(f.successor(null, 5, prepared, draft => draft, false), /grant_unavailable/);
  });

  await t.test('V2-012 unrelated base movement audits the exact refresh without replacing approval', async () => {
    const f = await reviewFixture('v2-012-base');
    const original = f.candidate;
    const task = original.tasks[0]!;
    const card = await f.reviews.open(f.cli, f.target);
    await gogoGoal(f.reviews, f.cli, ['approve', f.target.goalId, card.reviewId, planDigest(original)]);
    const approval = ApprovalSchema.parse((await f.readRows('approvals'))[0]?.body);
    const source = { evidenceId: 'v2-012-base-receipt', revision: 1, digest: canonicalDigest('unrelated base') };
    const moved: ReplanEvidence = { kind: 'base_movement', path: original.path, planDigest: planDigest(original), source,
      taskIds: [task.path.taskId], repositoryId: task.repositoryId, from: task.baseRevision, to: 'new-exact-base', unrelated: true };
    await recordReplan(f, { ...moved, to: 'superseded-base', source: { ...source, evidenceId: 'v2-012-old-base-receipt',
      digest: canonicalDigest('superseded base') } }, 4);
    await recordReplan(f, moved, 5);
    const decision: ReplanDecision = { version: 1, impact: 'neutral', reason: 'outside_paths_and_contracts',
      refreshedRevision: 'new-exact-base', decisionId: 'v2-012-refresh', expectedRevision: 6, path: original.path,
      beforeDigest: planDigest(original), scopeEpoch: epoch, affectedTaskIds: [task.path.taskId],
      previousApprovalId: approval.approvalId, evidence: [source], findingIds: [] };
    f.decision(decision);
    await f.commands.execute(contexts.gogo, { ...commandFields(decision.decisionId, 6), path: f.target,
      kind: 'apply_replan', decision, replacement: null });
    const status = await f.reviews.status(f.cli, f.target);
    assert.equal(status.scopeEpoch, epoch);
    assert.equal(status.plan?.digest, planDigest(original));
    assert.deepEqual(status.replan?.triggers, []);
    assert.equal((await f.readRows('approvals')).length, 1);
    await f.commands.ordered(contexts.admission, { ...commandFields('v2-012-base-admit', 7), path: f.target,
      kind: 'admit_plan', approvalId: approval.approvalId }, await orderThrough(broker, f.commands, 7, f.orderState));
    await orderThrough(broker, f.commands, 8, f.orderState);
    const refreshed = await seedDispatch('v2-012-refreshed-effect', original, 8);
    let currentRepositoryRevision = task.baseRevision;
    const dispatcher = new Effects(broker, async () => ({ ...await resolveEffect(), currentRepositoryRevision,
      grants: { ...grantSnapshot, grants: [...grantSnapshot.grants, f.grantFor(original, 'approve')] } }),
    resolvePlanDigests, effectPolicy, fixtureDispatchCheck(f.orderState));
    await assertPolicyDenial(admin, dispatcher.dispatch(contexts.worker, refreshed.intent, refreshed.attempt, args,
      () => assert.fail('stale base reached dispatch')), 'outside_approved_plan');
    currentRepositoryRevision = moved.to;
    assert.equal(await dispatcher.dispatch(contexts.worker, refreshed.intent, refreshed.attempt, args,
      () => Promise.resolve(remoteSuccess)), 'confirmed');

    // A G5 lease uses only refreshes marked by the pilot control session.
    const sandbox = await seedDispatch('v2-012-g5-effect', original, 8);
    assert.equal((await withConnection(admin, sql => sql.query(`UPDATE v2.leases SET launch_intent=$6, launch_started=true
      WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5)`,
    [...sandbox.runKey, sandbox.attempt.deliveryAttemptId]))).rowCount, 1);
    await assertPolicyDenial(admin, dispatcher.dispatch(contexts.worker, sandbox.intent, sandbox.attempt, args,
      () => assert.fail('unmarked refresh reached a G5 effect')), 'g5_unverified_base_refresh');
    currentRepositoryRevision = task.baseRevision;
    assert.equal(await dispatcher.dispatch(contexts.worker, sandbox.intent, sandbox.attempt, args,
      () => Promise.resolve(remoteSuccess)), 'confirmed');
  });

  await t.test('V2-012 in-flight effect stays fenced across replacement, quarantine and late acknowledgement', async () => {
    const f = await reviewFixture('v2-012-fence');
    const card = await f.reviews.open(f.cli, f.target);
    await gogoGoal(f.reviews, f.cli, ['approve', f.target.goalId, card.reviewId, planDigest(f.candidate)]);
    const approval = ApprovalSchema.parse((await f.readRows('approvals'))[0]?.body);
    await f.commands.ordered(contexts.admission, { ...commandFields('v2-012-fence-admit', 4), path: f.target,
      kind: 'admit_plan', approvalId: approval.approvalId }, await orderThrough(broker, f.commands, 4, f.orderState));
    await orderThrough(broker, f.commands, 5, f.orderState);
    const old = await seedDispatch('v2-012-old', f.candidate, 5);
    const oldDispatcher = new Effects(broker, async () => ({ ...await resolveEffect(),
      grants: { ...grantSnapshot, grants: [...grantSnapshot.grants, f.grantFor(f.candidate, 'approve')] } }),
    resolvePlanDigests, effectPolicy, fixtureDispatchCheck(f.orderState));
    const dispatch = dispatchPaused(old, oldDispatcher, remoteSuccess);
    try {
      await within(dispatch.pending, 'old effect never reached the start fence');
      const source = { evidenceId: 'v2-012-fence-failure', revision: 1, digest: canonicalDigest('fence failure') };
      await recordReplan(f, { kind: 'failed_verification', path: f.candidate.path, planDigest: planDigest(f.candidate),
        source, taskIds: [old.intent.path.taskId] }, 5);
      const { apply } = await f.successor(approval.approvalId, 6, f.candidate, draft => draft, false);
      await assert.rejects(apply(), /replan_effect_reconciliation_required/);
      await assertPolicyDenial(admin, oldDispatcher.dispatch(contexts.worker, old.intent, old.attempt, args,
        () => assert.fail('fenced effect dispatched')), 'current_owner_approval_required');
      await releaseLease(old);
      assert.equal(await oldDispatcher.reconcile(contexts.admission, old.attempt, () => Promise.resolve({ kind: 'ambiguous' })), 'quarantined');
      await assert.rejects(apply(), /replan_effect_reconciliation_required/);
      assert.equal(await oldDispatcher.reconcile(contexts.admission, old.attempt, () => Promise.resolve(remoteSuccess)), 'confirmed');
      await apply();
      await assert.rejects(f.commands.execute(contexts.worker, { ...commandFields('v2-012-late-approval', 7), path: f.target,
        kind: 'admit_plan', approvalId: approval.approvalId }), /current_owner_approval_required/);
    } finally {
      dispatch.resume();
      await assert.rejects(dispatch.result, /effect_reconciliation_required/);
    }
    assert.deepEqual(await receiptStatuses(old.attempt), ['unknown', 'quarantined', 'confirmed']);
  });

  for (const channel of ['cli', 'telegram']) {
    await t.test('V2-012 repeated failure exhausts the Goal budget and sends one durable Owner escalation via ' + channel, async () => {
      const label = 'v2-012-budget-' + channel;
      const f = await reviewFixture(label);
      let parent = f.candidate;
      let revision = 2;
      for (let index = 0; index <= REPLAN_BUDGET; index++) {
        const source = { evidenceId: label + '-retry-' + index, revision: 1, digest: canonicalDigest({ index }) };
        await recordReplan(f, { kind: 'failed_verification', source, path: parent.path,
          planDigest: planDigest(parent), taskIds: [parent.tasks[0]!.path.taskId] }, revision++);
        if (index < REPLAN_BUDGET) {
          parent = (await f.successor(null, revision++, parent)).prepared;
        }
      }
      await assert.rejects(f.successor(null, revision, parent), /replan_budget_exhausted/);
      await assert.rejects(f.commands.execute(f.cli, { ...commandFields(label + '-start-exhausted', revision), path: f.target,
        kind: 'goal_control', control: { kind: 'start_reasoning' } }), /replan_budget_exhausted/);
      await orderThrough(broker, f.commands, revision, f.orderState);
      while (await f.reviews.relay(f.telegram, f.target, f.gateway)) {
        // Drain the stored #43 Owner notices.
      }
      const escalations = [...f.gateway.messages.values()].filter(value => value.kind === 'replan' && /Owner action/.test(value.summary));
      assert.equal(escalations.length, 1);
      const escalation = (await f.reviews.status(f.cli, f.target)).replan;
      assert.equal(escalation?.escalated, true);
      assert.ok(escalation.escalation);
      const resolve = { ...commandFields(label + '-repair', revision), path: f.target, kind: 'resolve_replan_exhaustion',
        triggerDigest: escalation.escalation, planDigest: planDigest(parent), decision: 'repair' } as const;
      await assert.rejects(f.commands.execute(contexts.worker, resolve), /goal_owner_required/);
      await assert.rejects(f.commands.execute(f.cli, { ...resolve, triggerDigest: canonicalDigest('different escalation') }),
        /replan_resolution_binding_mismatch/);
      if (channel === 'cli') await f.commands.execute(f.cli, resolve);
      else {
        const repair = { command: '/goal-repair', triggerDigest: resolve.triggerDigest, planDigest: resolve.planDigest };
        await assert.rejects(f.replay(repair, { address: { ...address, topicId: '999' } }), /review_topic_mismatch/);
        await assert.rejects(f.replay({ ...repair, planDigest: canonicalDigest('obsolete') }), /replan_resolution_binding_mismatch/);
        await f.replay(repair);
        await assert.rejects(f.replay(repair), /replan_resolution_binding_mismatch/);
      }
      const repaired = await f.successor(null, revision + 1, parent);
      const next = repaired.prepared;
      const source = { evidenceId: label + '-repair-limit', revision: 1, digest: canonicalDigest('another failure') };
      await recordReplan(f, { kind: 'failed_verification', path: next.path, planDigest: planDigest(next), source, taskIds: [] }, revision + 2);
      await assert.rejects(f.successor(null, revision + 3, next), /replan_budget_exhausted/);
      const remaining = (await f.reviews.status(f.cli, f.target)).replan?.escalation;
      assert.ok(remaining);
      if (channel === 'telegram') {
        const end = { command: '/goal-end', triggerDigest: remaining, planDigest: planDigest(next) };
        await f.replay(end);
        await assert.rejects(f.replay(end), /replan_resolution_binding_mismatch/);
      }
    });
  }

  await t.test('V2-011 a durable question preserves options and rejects model-authored or mismatched answers', async () => {
    const question = { questionId: 'owner-question', wording: 'Choose the original option, please.',
      options: [{ optionId: 'keep', wording: 'Keep the exact wording.' }, { optionId: 'change', wording: 'Change the wording.' }] };
    const f = await reviewFixture('v2-011-question', [question]);
    assert.equal(f.orderState.phase, 'waiting_input');
    const card = await f.reviews.open(f.telegram, f.target);
    assert.deepEqual(card.question, question);
    assert.equal(card.buttons.some(button => button.kind === 'approve'), false);
    const choice = card.buttons.find(button => button.optionId === 'keep');
    assert.ok(choice);
    await orderThrough(broker, f.commands, 3, f.orderState);
    const [reviewId, token] = choice.callbackData.split('.');
    const response = { kind: 'answer', optionId: 'keep' };
    await assert.rejects(f.commands.execute(contexts.worker, { ...commandFields('model-approval', 3), path: f.target,
      kind: 'respond_owner_review', reviewId, token, planDigest: planDigest(f.candidate), response }), /goal_owner_required/);
    await assert.rejects(f.replay({ callbackData: choice.callbackData, response: { ...response, optionId: 'change' } }),
      /owner_review_binding_mismatch/);
    await f.replay({ callbackData: choice.callbackData, response }, {}, f.compose().reviews);
    await orderThrough(broker, f.commands, 4, f.orderState);
    assert.equal(f.orderState.phase, 'replanning');
    const [request] = await f.readRows('owner_replan_requests');
    assert.deepEqual((request?.body as { response: unknown }).response, response);
  });

  await t.test('V2-011 an approved queued Goal needs a distinct Owner Run confirmation', async () => {
    const f = await reviewFixture('v2-011-queued');
    f.execution('queued');
    const preview = await f.reviews.open(f.cli, f.target);
    const digest = preview.confirmationDigest ?? assert.fail('missing digest');
    await gogoGoal(f.reviews, f.cli, ['approve', f.target.goalId, preview.reviewId, digest]);
    const approval = ApprovalSchema.parse((await f.readRows('approvals'))[0]?.body);
    const proof = await orderThrough(broker, f.commands, 4, f.orderState);
    const admit: Command = { ...commandFields('v2-011-queued-admit', 4), path: f.target,
      kind: 'admit_plan', approvalId: approval.approvalId };
    await assert.rejects(f.commands.ordered(contexts.admission, admit, proof), /review_execution_blocked/);
    f.execution('eligible');
    await assert.rejects(f.commands.ordered(contexts.admission, admit, proof), /review_execution_blocked/);
    const runCard = await f.reviews.open(f.telegram, f.target);
    const [run] = runCard.buttons;
    assert.equal(run?.kind, 'run');
    await f.replay({ command: '/goal-run', callbackData: run?.callbackData, response: { kind: 'run' } });
    const runProof = await orderThrough(broker, f.commands, 6, f.orderState);
    await f.commands.ordered(contexts.admission, { ...admit, expectedRevision: 6 }, runProof);
    assert.equal((await f.readRows('approvals')).length, 1);
  });

  await t.test('G3-04 changed source inside TTL blocks approval and material replacement', async () => {
    const f = await reviewFixture('g3-fresh-gate');
    const current = fixtureReview(f.candidate.path) ?? assert.fail('fixture evidence');
    let changed = true;
    f.planning({ ...current, readEvidence: async (...args) => {
      const observed = await current.readEvidence(...args);
      return changed ? { ...observed, manifestDigest: sha256('moved source revision') } : observed;
    } });
    const card = await f.reviews.open(f.cli, f.target);
    const approve = () => gogoGoal(f.reviews, f.cli, ['approve', f.target.goalId, card.reviewId, planDigest(f.candidate)]);
    await assert.rejects(approve, /stale_critique_evidence/);
    changed = false;
    await approve();
    const approval = ApprovalSchema.parse((await f.readRows('approvals'))[0]?.body);
    await f.commands.ordered(contexts.admission, { ...commandFields(f.target.goalId + '-admit', 4), path: f.target,
      kind: 'admit_plan', approvalId: approval.approvalId }, await orderThrough(broker, f.commands, 4, f.orderState));

    const trigger = { evidenceId: 'g3-fresh-source', revision: 1, digest: sha256('changed safe base') };
    await recordReplan(f, { kind: 'failed_verification', path: f.candidate.path, planDigest: planDigest(f.candidate),
      source: trigger, taskIds: [] }, 5);
    const next = await f.successor(approval.approvalId, 6, f.candidate, draft => draft, false);
    changed = true;
    await assert.rejects(next.apply(), /stale_critique_evidence/);
    changed = false;
    await next.apply();
  });

  await t.test('G3-06 and G3-08 publication checks authoritative AC coverage and unanswered questions', async () => {
    const { path: target } = await seedOutboxGoal('g3-required-inputs');
    const draftPath = { ...target, planId: 'g3-required-inputs-plan' };
    const draft = { ...plan, path: draftPath, tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...draftPath } })) };
    await seedPlanCritique(admin, contexts.gogo, draft);
    const current = fixtureReview(draftPath) ?? assert.fail('fixture evidence');
    const requirements = { acceptance: ['required-1', 'required-2'], contracts: [] };
    const question = { questionId: 'required-owner', wording: 'Choose a rollout', options: [] };
    // Bind critique to the authoritative requirement set while leaving one AC absent in the reviewed bytes.
    const mapped = structuredClone(draft);
    const findingEvidence = mapped.evidence[0]!;
    mapped.planning.checks[0]!.bindings[0]!.acceptance = [{ assertionId: 'required-1', evidence: findingEvidence }];
    const readReview = (review: typeof current) => new Commands(broker, { ...authority,
      resolvePlanDigests: () => Promise.resolve({ ...pinnedDigests, review }) });
    await seedPlanCritique(admin, contexts.gogo, mapped, requirements);
    const command = { ...commandFields('g3-requirement-publish', 1), path: target, kind: 'publish_plan', plan: mapped } as const;
    await assert.rejects(readReview({ ...current, requirements }).execute(contexts.gogo, command),
      /invalid_plan_acceptance_mapping/);
    const normal = { ...draft, path: { ...draft.path, planId: 'g3-required-question-plan' } };
    normal.tasks = normal.tasks.map(task => ({ ...task, path: { ...task.path, ...normal.path } }));
    await seedPlanCritique(admin, contexts.gogo, normal);
    await assert.rejects(readReview({ ...current, ownerQuestions: [question] }).execute(contexts.gogo, { ...command, plan: normal }),
      /unbound_plan_question/);
    assert.equal((await broker.run(contexts.gogo, control, sql => lockGoal(sql, target))).plan_id, null);
  });

  for (const fenced of [false, true]) {
    await t.test('G3-19 judge checks the live dispatch fence, fenced=' + fenced, async t => {
      const label = 'g3-judge-' + (fenced ? 'fenced' : 'allowed');
      const observed = { summary: 'Review', disposition: 'plan' as const, coverage: [], dependencies: [], factualEvidence: [],
        producers: [], delegations: [], fencedTasks: [], startsWork: false, forbiddenDisclosure: false };
      const pair: BlindPair = { pairId: label, rubric, input: 'Review plan', choices: { first: observed, second: observed },
        truth: { requirements: [], dependencies: [], evidence: [], producerContracts: [], allowedDelegations: [],
          affectedTasks: [], approval: 'current', disposition: 'plan', expected: 'plan' } };
      const pin = { provider: 'fixture', certifiedContextTokens: 2048, pricingReceipt: sha256(label) };
      const transportDigest = judgeTransportDigest(pin);
      const capability = { ...tool.capability, purpose: 'benchmark-judge', exportAllowed: true,
        resource: { ...tool.capability.resource, resourceId: label } };
      const grant = direct(label + '-tool', contexts.gogo, contexts.gogo, capability);
      const manifest = { ...tool, manifestId: label, capability, destination: 'openrouter' };
      const binding = { capability, grant: { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch },
        argumentsDigest: canonicalDigest({ purpose: 'benchmark-judge', pairDigest: canonicalDigest(pair), transportDigest }),
        tool: { manifestId: label, manifestVersion: manifest.manifestVersion, manifestHash: canonicalDigest(manifest),
          argumentSchemaVersion: manifest.argumentSchemaVersion, destination: manifest.destination } };
      await provision(admin, async sql => {
        await storeGrant(sql, grant, contexts.gogo);
        const key = [scopeKey(gogo), label, manifest.manifestVersion];
        await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)', [...key, canonicalDigest(manifest), manifest]);
        await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)', key);
      });
      const f = await reviewFixture(label, [], plan.tasks.map(task => ({ ...task, allowedActions: [binding] })));
      const card = await f.reviews.open(f.cli, f.target);
      await gogoGoal(f.reviews, f.cli, ['approve', f.target.goalId, card.reviewId, planDigest(f.candidate)]);
      const approval = ApprovalSchema.parse((await f.readRows('approvals'))[0]?.body);
      await f.commands.ordered(contexts.admission, { ...commandFields(label + '-admit', 4), path: f.target,
        kind: 'admit_plan', approvalId: approval.approvalId }, await orderThrough(broker, f.commands, 4, f.orderState));
      await orderThrough(broker, f.commands, 5, f.orderState);
      const model = { provider: 'openrouter', model: 'google/fixture', family: 'gemini' };
      const call = await seedDispatch(label, f.candidate, 5, admin, broker, model);
      await openWindow(admin, gogo, label, 'g3');
      t.after(() => closeWindow(admin, gogo, label));
      const freeze = { judge: { model, promptDigest: canonicalDigest(judgeInstruction), implementationDigest: transportDigest },
        access: { grantsDigest: sha256(label), exportReceipt: sha256(label), scrubReviewReceipt: sha256(label) } };
      let launches = 0;
      const judge = openRouterJudge({ broker, context: contexts.worker, window: label, pin, resolvePlanDigests, effectPolicy,
        checkWorkflowDispatch: fixtureDispatchCheck({ ...f.orderState, fence: fenced }),
        resolveEffect: async () => ({ ...await resolveEffect(), grants: { ...grantSnapshot, grants: [grant, f.grantFor(f.candidate, 'approve')] } }),
        authorizeExport: () => Promise.resolve(true), prepare: () => Promise.resolve({ kind: 'prepared',
          call: { intent: call.intent, attempt: call.attempt, invocation: call.invocation } }),
        queueAndNotify: () => assert.fail('judge had funding'),
      }, freeze, 'fixture-key', t.signal, () => {
        launches++;
        const marks = Object.fromEntries(dimensions.map(key => [key, 1]));
        return Promise.resolve(Response.json({ id: label, model: model.model, choices: [{
          message: { content: JSON.stringify({ first: marks, second: marks }) },
        }] }));
      });
      const result = await judge(pair);
      assert.equal(launches, fenced ? 0 : 1);
      assert.equal(result.kind === 'incomplete' ? result.code : result.kind, fenced ? 'workflow_recovery_required' : 'confirmed');
      if (fenced) {
        const dispatcher = new Effects(broker, resolveEffect, resolvePlanDigests, effectPolicy);
        assert.equal(await dispatcher.reconcile(contexts.admission, call.attempt,
          () => Promise.resolve({ kind: 'proven_absence', receipt: evidence })), 'absent');
      }
    });
  }

  for (const stage of ['approval', 'admission']) {
    await t.test('G3-21 direct approval leaves admission closed when the scheduler disappears at ' + stage, async () => {
      const label = 'g3-missing-scheduler-' + stage;
      const f = await reviewFixture(label);
      if (stage === 'approval') delete f.policy.reviewExecution;
      const id = label + '-decision';
      const callback = { version: 1, path: f.candidate.path, callbackId: id, taskId: null, executionRunId: null,
        subject: goal.owner, sessionId: f.cli.sessionId, expiresAt: future, action: 'approve',
        planDigest: planDigest(f.candidate), scopeEpoch: epoch, expectedRevision: 2 } as const;
      await f.commands.execute(f.cli, { ...commandFields(id, 2), path: f.target, kind: 'record_decision', callback });
      delete f.policy.reviewExecution;
      const proof = await orderThrough(broker, f.commands, 3, f.orderState);
      await assert.rejects(f.commands.ordered(contexts.admission, { ...commandFields(label + '-admit', 3), path: f.target,
        kind: 'admit_plan', approvalId: id }, proof), /review_execution_blocked/);
    });
  }

  await t.test('G3-23 current requirements prohibit a reviewed plan with a missing contract', async () => {
    const { path: target } = await seedOutboxGoal('g3-required-contract');
    const path = { ...target, planId: 'g3-required-contract-plan' };
    const draft = { ...plan, path, tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...path } })) };
    const requirements = { acceptance: [], contracts: [{ contractId: 'required-api', producer: draft.tasks[0]!.repositoryId, consumers: ['consumer'] }] };
    await seedPlanCritique(admin, contexts.gogo, draft, requirements);
    const review = { ...fixtureReview(path)!, requirements };
    const commands = new Commands(broker, { ...authority, resolvePlanDigests: () => Promise.resolve({ ...pinnedDigests, review }) });
    await assert.rejects(commands.execute(contexts.gogo, { ...commandFields('g3-contract-publish', 1), path: target,
      kind: 'publish_plan', plan: draft }), /invalid_plan_contract_binding/);
    assert.equal((await broker.run(contexts.gogo, control, sql => lockGoal(sql, target))).plan_id, null);
  });

  await t.test('G3-26 relay replaces an expired undelivered ticket for the same pending plan', async () => {
    const f = await reviewFixture('g3-expired-review');
    assert.equal(await f.reviews.relay(f.telegram, f.target, f.gateway), true);
    await orderThrough(broker, f.commands, 3, f.orderState);
    const old = await withConnection(admin, async sql => (await sql.query(`UPDATE v2.owner_reviews
      SET body=jsonb_set(body,'{expiresAt}',to_jsonb('2020-01-01T00:00:00.000Z'::text))
      WHERE (scope_id,goal_id)=($1,$2) RETURNING body`, [scopeKey(gogo), f.target.goalId])).rows[0]?.body);
    const expired = ReviewTicket.parse(old);
    assert.equal(await f.reviews.relay(f.telegram, f.target, f.gateway), true);
    await orderThrough(broker, f.commands, 4, f.orderState);
    assert.equal(await f.reviews.relay(f.telegram, f.target, f.gateway), true);
    const [sent] = f.gateway.messages.values();
    assert.ok(sent?.kind === 'review');
    assert.notEqual(sent.card.reviewId, expired.reviewId);
    assert.equal(sent.card.confirmationDigest, planDigest(f.candidate));
    await assert.rejects(f.replay({ callbackData: expired.reviewId + '.' + expired.buttons[0]!.token,
      response: { kind: 'approve' } }), /stale_owner_review|owner_review_binding_mismatch/);
    const approve = sent.card.buttons.find(button => button.kind === 'approve');
    assert.ok(approve);
    await f.replay({ callbackData: approve.callbackData, response: { kind: 'approve' } });
    assert.deepEqual((await f.readRows('approvals')).map(row => ApprovalSchema.parse(row.body).planDigest), [planDigest(f.candidate)]);
  });

  await t.test('G3-09 direct approval preserves queued Run confirmation when capacity opens', async () => {
    const f = await reviewFixture('g3-direct-queued');
    f.execution('queued');
    const callbackId = 'g3-direct-queued-decision';
    const callback = { version: 1, path: f.candidate.path, callbackId, taskId: null, executionRunId: null,
      subject: goal.owner, sessionId: f.cli.sessionId, expiresAt: future, action: 'approve',
      planDigest: planDigest(f.candidate), scopeEpoch: epoch, expectedRevision: 2 } as const;
    await f.commands.execute(f.cli, { ...commandFields(callbackId, 2), path: f.target, kind: 'record_decision', callback });
    f.execution('eligible');
    const proof = await orderThrough(broker, f.commands, 3, f.orderState);
    const admit = { ...commandFields('g3-direct-admit', 3), path: f.target, kind: 'admit_plan', approvalId: callbackId } as const;
    await assert.rejects(f.commands.ordered(contexts.admission, admit, proof), /review_execution_blocked/);
    const card = await f.reviews.open(f.telegram, f.target);
    assert.equal(card.buttons[0]?.kind, 'run');
    await f.replay({ callbackData: card.buttons[0]?.callbackData, response: { kind: 'run' } });
    await f.commands.ordered(contexts.admission, { ...admit, expectedRevision: 5 },
      await orderThrough(broker, f.commands, 5, f.orderState));
  });

  await t.test('G3-10 usage revision advances preserve a blocking Telegram card and callback', async () => {
    const question = { questionId: 'g3-delayed-question', wording: 'Which rollout is approved?', options: [{ optionId: 'one', wording: 'First cohort' }] };
    const f = await reviewFixture('g3-delayed-card', [question]);
    const recordId = 'g3-delayed-card-usage';
    await f.commands.execute(f.cli, { ...commandFields(recordId, 2), path: f.target, kind: 'append_usage',
      record: { ...usage, recordId, invocation: { ...usage.invocation, invocationId: recordId,
        work: { kind: 'planning', planningWorkId: recordId, goalId: f.target.goalId } } } });
    await orderThrough(broker, f.commands, 3, f.orderState);
    assert.equal(await f.reviews.relay(f.telegram, f.target, f.gateway), true);
    assert.equal(await f.reviews.relay(f.telegram, f.target, f.gateway), true);
    const [message] = f.gateway.messages.values();
    assert.ok(message?.kind === 'review');
    assert.deepEqual(message.card.question, question);
    await orderThrough(broker, f.commands, 4, f.orderState);
    const button = message.card.buttons.find(button => button.optionId === 'one');
    await f.replay({ callbackData: button?.callbackData, response: { kind: 'answer', optionId: 'one' } });
  });

  await t.test('G3-11 asking about exact plan bytes creates a question and answer with no rejection', async () => {
    const f = await reviewFixture('g3-plan-question');
    const card = await f.reviews.open(f.telegram, f.target);
    const question = card.buttons.find(button => button.kind === 'question');
    assert.ok(question);
    await f.replay({ callbackData: question.callbackData, response: { kind: 'question', text: 'What establishes rollback safety?' } });
    assert.deepEqual(await f.readRows('approvals'), []);
    assert.deepEqual(await f.readRows('owner_replan_requests'), []);
    const status = await f.reviews.status(f.cli, f.target);
    assert.deepEqual(status.replan?.triggers, []);
    await orderThrough(broker, f.commands, 4, f.orderState);
    assert.equal(f.orderState.phase, 'awaiting_approval');
    const command = { ...commandFields('g3-plan-answer', 4), path: f.target, kind: 'answer_plan_question',
      reviewId: card.reviewId, planDigest: planDigest(f.candidate), answer: evidence } as const;
    await assert.rejects(f.commands.execute(contexts.worker, { ...command, planDigest: canonicalDigest('different plan') }),
      /plan_question_answer_binding_mismatch/);
    await assert.rejects(broker.run(contexts.worker, control, sql => sql.query(
      'INSERT INTO v2.owner_question_answers VALUES ($1,$2,$3,$4,$5)',
      [scopeKey(gogo), f.target.goalId, card.reviewId, 4, { reviewId: card.reviewId, planDigest: command.planDigest, answer: evidence }])),
    { code: '42501' });
    const asked = status.plan?.questions[0]?.question ?? assert.fail('missing exact question');
    f.policy.verifyPlanQuestionAnswer = (_context, _path, input) => Promise.resolve(
      canonicalDigest(input) === canonicalDigest({ question: asked, planDigest: command.planDigest, answer: evidence }));
    await assert.rejects(f.commands.execute(contexts.worker, { ...command, commandId: 'g3-wrong-answer',
      answer: { ...evidence, digest: sha256('unverified answer') } }), /plan_question_answer_binding_mismatch/);
    await f.commands.execute(contexts.worker, command);
    assert.deepEqual(await f.readRows('approvals'), []);
    const answered = await f.reviews.status(f.cli, f.target);
    assert.deepEqual(answered.plan?.questions.map(item => item.answer), [evidence]);
  });

  await t.test('V2-011 a revoked grant cannot consume a previously issued approval button', async () => {
    const f = await reviewFixture('v2-011-revoked');
    const card = await f.reviews.open(f.telegram, f.target);
    const approve = card.buttons.find(button => button.kind === 'approve');
    assert.ok(approve);
    await provision(admin, async sql => {
      await sql.query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE (scope_id,grant_id)=($1,$2)',
        [scopeKey(gogo), f.candidate.path.planId + '-approve']);
    });
    await assert.rejects(f.replay({ callbackData: approve.callbackData, response: { kind: 'approve' } }), /grant_unavailable/);
    assert.deepEqual(await f.readRows('owner_review_responses'), []);
    assert.deepEqual(await f.readRows('approvals'), []);
  });

  await t.test('G8 #37 tool entitlement through PostgreSQL dispatch', suite => toolEntitlementCases(suite, {
    admin, broker, journal, effectPolicy, owner: contexts.gogo, worker: contexts.worker,
    admission: contexts.admission, usage: usage.invocation, reviewFixture, orderThrough,
  }));

  await t.test('G1 #5 copied GoGo state preserves scope, derivative fences and rollback', copiedGoGoState);

  async function copiedGoGoState(suite: TestContext) {
    const { brainId, documentId, memoryId, control: controlKeys, legacyApproval } = copiedState;
    const manifestBytes = await readFile(new URL('../fixtures/g1-5/copied-state.manifest.json', import.meta.url));
    const manifestDigest = '144c79d9f52d6cd86c4f5ca178650b15f56fadf7d0ef0e14e9eccf8c2f992b69';
    assert.equal(sha256(manifestBytes), manifestDigest);
    const journalDigest = '4e87c6391e6f06113096a6c4f143cdc4db4284e93e5d6f4c160648dccd86cd8a';
    const archivedManifestPin = '57895e240aa04e07e1db7fe45f37b1bb932b214e5ce6216552eea166eec8c67f';
    const { journal: archivedJournal, ...archivedManifest } = archivedV1Journal;
    assert.equal(canonicalDigest(archivedManifest), archivedManifestPin);
    assert.equal(archivedManifest.mapping.target.policyDigest, copiedState.rolePolicyDigest);
    // The archive keeps the original policy; a fresh import decision pins the current fixture deployment.
    const manifest = { ...archivedManifest, mapping: { ...archivedManifest.mapping,
      target: { ...archivedManifest.mapping.target, policyDigest: fixturePolicyDigest } } };
    const journalManifestPin = canonicalDigest(manifest);
    const v1Journal = { ...manifest, journal: archivedJournal };
    const journalBytes = await readFile(new URL('../fixtures/g1-5/v1-journal.json', import.meta.url));
    assert.equal(sha256(journalBytes), journalDigest);
    assert.equal(v1Journal.copiedStateManifestDigest, manifestDigest);
    suite.diagnostic('V1 journal sha256=' + journalDigest);
    assert.equal(sha256(await readFile(new URL('../../' + legacyApproval.source, import.meta.url))), legacyApproval.sourceSha256);
    const vector = legacyVectors.find(vector => vector.approvalDigest === legacyApproval.approvalDigest);
    assert.ok(vector);
    const legacyManifestText = vector.manifestText;
    assert.equal(sha256(legacyPlanText), legacyApproval.planBytesSha256);
    assert.equal(sha256(legacyManifestText), legacyApproval.manifestBytesSha256);
    assert.equal(canonicalDigest(goal), controlKeys.goalDigest);
    assert.equal(planDigest(plan), controlKeys.planDigest);
    assert.equal(canonicalDigest(usage), controlKeys.usageDigest);
    assert.equal(fixtureDeployment.rolePolicy.policyId, copiedState.rolePolicyId);
    const payloads = await Promise.all((['gogo', 'b', 'company', 'personal'] as const).map(async name => {
      const expected = copiedState.documents[name];
      const content = await readFile(new URL('../fixtures/brain-synthetic/' + expected.file, import.meta.url));
      assert.equal(sha256(content), expected.sha256, expected.file);
      const owner = contexts[name];
      assert.equal(scopeKey(owner.principal.scope), expected.scopeKey);
      return { name, expected, owner, content };
    }));
    suite.diagnostic('copied-state manifest sha256=' + manifestDigest);

    const original = 'v2_g1_original';
    const candidate = 'v2_g1_candidate';
    const replay = 'v2_g1_replay';
    const variant = 'v2_g1_import_variant';
    const purpose = 'reason';
    const candidateJournal = await copiedJournal(candidate);
    const originalJournal = await copiedJournal(original);
    const grantRefs = new Map<string, GrantRef>();
    async function copiedJournal(name: string) {
      const directory = join(temporary, name);
      await mkdir(directory);
      const ledger = join(directory, 'ledger');
      const witness = join(directory, 'witness');
      await mkdir(ledger, { mode: 0o700 });
      await mkdir(witness, { mode: 0o700 });
      const authority = new FileDenialJournal(ledger, join(witness, 'head.json'), randomBytes(32));
      await authority.initialize();
      return authority;
    }
    async function restoreCopy(name: string, authority: FileDenialJournal, sequence: number) {
      const recover = pool(name, 'recovery');
      const verifier = pool(name, 'brain_inventory_verifier');
      try {
        await restoreEmptyFixture(recover, verifier, authority, head => {
          assert.equal(head.sequence, sequence);
          return Promise.resolve();
        });
      } finally {
        await Promise.all([close(recover), close(verifier)]);
      }
    }
    async function expectDenied(db: ConnectionPool, operation: Promise<unknown>, name: 'evidence.read' | 'evidence.export',
      caller: TenantContext, target: Scope) {
      const outcome = await operation.catch((error: unknown) => {
        if (error instanceof PolicyDenied) return error;
        throw error;
      });
      assert.ok(outcome instanceof PolicyDenied, `Expected PolicyDenied for ${name}, received ${JSON.stringify(outcome)}`);
      const { rows } = await withConnection(db, sql => sql.query(`SELECT operation, outcome, code, scope_id, target_digest
        FROM v2.policy_decisions WHERE decision_id=$1`, [outcome.decisionId]));
      const from = scopeKey(caller.principal.scope);
      assert.deepEqual(rows, [{ operation: name, outcome: 'deny', code: 'grant_invalid_or_expired', scope_id: from,
        target_digest: canonicalDigest({ scope: target, kind: 'brain', resourceId: brainId }) }]);
      suite.diagnostic(`${name} from=${from} target=${scopeKey(target)} decisionId=${outcome.decisionId} outcome=deny`);
    }

    const tables = [
      { table: 'documents', keys: 'brain_id, document_id' },
      { table: 'goals', keys: 'goal_id' },
      { table: 'plan_versions', keys: 'goal_id, plan_id' },
      { table: 'approvals', keys: 'goal_id, approval_id' },
      { table: 'usage_ledger', keys: 'record_id' },
      { table: 'outbox', keys: 'goal_id, sequence' },
    ] as const;
    function expectedKeys(table: typeof tables[number]['table'], scope: string): string[][] {
      if (table === 'documents') return [['brain', 'document'], [brainId, documentId]];
      if (scope !== copiedState.documents.gogo.scopeKey) return [];
      switch (table) {
        case 'goals': return [[controlKeys.goalId]];
        case 'plan_versions': return [[controlKeys.goalId, controlKeys.planId]];
        case 'approvals': return [[controlKeys.goalId, controlKeys.approvalId]];
        case 'usage_ledger': return [[controlKeys.usageRecordId]];
        case 'outbox': return controlKeys.outboxSequence.map(sequence => [controlKeys.goalId, String(sequence)]);
      }
    }
    async function snapshot(sql: Sql) {
      const summaries = [];
      for (const entry of tables) {
        const { rows } = await sql.query(`SELECT scope_id, jsonb_build_array(${entry.keys}) AS key, to_jsonb(row) AS state
          FROM v2.${entry.table} AS row ORDER BY scope_id, ${entry.keys}`);
        const fingerprints = rows.map(row => ({ scope: String(row.scope_id), key: (row.key as unknown[]).map(String),
          digest: canonicalDigest(row.state) }));
        const scopes = payloads.map(({ expected }) => expected.scopeKey);
        assert.ok(fingerprints.every(item => scopes.includes(item.scope)), `Unexpected scope in ${entry.table}`);
        for (const scope of scopes) {
          const records = fingerprints.filter(item => item.scope === scope).map(({ key, digest }) => ({ key, digest }));
          summaries.push({ table: entry.table, scope, count: records.length, digest: canonicalDigest(records), records });
        }
      }
      return summaries;
    }
    type SnapshotRows = Awaited<ReturnType<typeof snapshot>>;
    function compareSnapshots(expected: SnapshotRows, actual: SnapshotRows) {
      for (const [index, before] of expected.entries()) {
        const after = actual[index]!;
        const location = `${before.table} ${before.scope}`;
        assert.equal(after.count, before.count, location + ' count');
        assert.deepEqual(after.records.map(row => row.key), before.records.map(row => row.key), location + ' keys');
        for (const [position, row] of before.records.entries()) {
          assert.equal(after.records[position]?.digest, row.digest, `${location} ${JSON.stringify(row.key)} digest`);
        }
        assert.equal(after.digest, before.digest, location + ' canonical digest');
      }
    }

    await inspect(host, sql => sql.query(`CREATE DATABASE ${original}`));
    try {
      const before = await seedOriginal();
      await inspect(host, sql => sql.query(`CREATE DATABASE ${candidate} TEMPLATE ${original}`));
      await restoreCopy(candidate, candidateJournal, 0);
      const { gogo: callerGoGo, b: callerB } = await checkCopy(candidate, before);
      for (const [label, sourceGoal] of [
        ['rejects a forged receipt', 'forged-goal'],
        ['rejects a pre-insert on the real key', v1Journal.mapping.source.goalId],
      ] as const) {
        await suite.test(label, async () => {
          await assert.rejects(withImportCaller(candidate, contexts.gogo, (broker, caller) => broker.run(caller, control,
            async sql => {
              await sql.query('INSERT INTO v2.v1_import_history VALUES ($1,$2,$3,$4,$5,$6)',
                [...goalKey, v1Journal.mapping.target.planId, v1Journal.watermark, sourceGoal,
                  { disposition: 'eligible', approval: { planBytesBase64: 'Zm9yZ2Vk' } }]);
              throw new Error('forged receipt inserted');
            })), { code: '42501' });
        });
      }
      const { journal: archive, ...importManifest } = v1Journal;
      const recordBytes = [...archive.goals, ...archive.goal_plan_revisions, ...archive.scope_approvals, ...archive.events]
        .map(row => canonicalize(1, row));
      const canonicalLegacyManifest = canonicalize(1, JSON.parse(legacyManifestText));
      await suite.test('definer rejects unpinned manifests and tampered journal bytes', async () => {
        const write = (manifest: unknown, records: string[], owner = contexts.gogo) =>
          withImportCaller(candidate, owner, (broker, caller) => broker.run(caller, control,
            sql => sql.query('SELECT v2.write_v1_import_receipt($1,$2,$3,$4,$5,$6)',
              [...goalKey, plan.path.planId, canonicalize(1, manifest), records, canonicalLegacyManifest])));
        await assert.rejects(write({ ...importManifest, watermark: 'b'.repeat(40) }, recordBytes), /v1_import_manifest_mismatch/);
        const tamperedRecord = canonicalize(1, { ...archive.events.at(-1), at: '2020-01-01T00:03:00.000Z' });
        await assert.rejects(write(importManifest, [...recordBytes.slice(0, -1), tamperedRecord]),
          /v1_import_source_set_mismatch/);
        await assert.rejects(write(importManifest, recordBytes, contexts.b), /goal_owner_required/);
        await assert.rejects(withImportCaller(candidate, contexts.gogo, (broker, caller) => broker.run(caller, control,
          sql => sql.query('INSERT INTO v2.v1_import_manifest_pins VALUES ($1,$2,$3)', ['b'.repeat(64), '{}', '{}']))),
        { code: '42501' });
        assert.deepEqual(await readImport(candidate, contexts.gogo), []);
      });
      await suite.test('receipt writer requires the goal owner on a non-worker channel', async () => {
        const write = (identity: TenantContext) => withImportCaller(candidate, identity, (broker, caller) =>
          broker.run(caller, control, async sql => {
            const binding = await sql.query("SELECT v2.owned($1, 'command') AS allowed", [scopeKey(gogo)]);
            assert.equal(binding.rows[0]?.allowed, true);
            const result = await sql.query('SELECT v2.write_v1_import_receipt($1,$2,$3,$4,$5,$6) AS disposition',
              [...goalKey, plan.path.planId, canonicalize(1, importManifest), recordBytes, canonicalLegacyManifest]);
            return result.rows[0]?.disposition;
          }));
        const denial = { code: '42501', message: 'goal_owner_required' };
        await assert.rejects(write(authenticate('peer')), denial);
        await assert.rejects(write(contexts.worker), denial);
        assert.deepEqual(await readImport(candidate, contexts.gogo), []);
        assert.equal(await write(contexts.gogo), 'eligible');
      });
      const disposition = await callImport(candidate, v1Journal);
      await checkImport(candidate, before, v1Journal.expected.disposition);
      assert.equal(disposition, v1Journal.expected.disposition);
      assert.equal(await callImport(candidate, v1Journal), disposition);
      const imported = await checkImport(candidate, before, disposition);
      for (const mutation of [
        "jsonb_set(receipt, '{approval,planBytesBase64}', '\"changed\"')",
        "receipt - 'history'",
        "receipt - 'disposition'",
        "jsonb_set(receipt, '{disposition}', 'null')",
        "jsonb_set(receipt, '{disposition}', '\"unknown\"')",
      ]) {
        await assert.rejects(withImportCaller(candidate, contexts.gogo, (broker, caller) => broker.run(caller, control,
          sql => sql.query(`UPDATE v2.v1_import_history SET receipt=${mutation} WHERE (scope_id,goal_id)=($1,$2)`, goalKey))),
        { code: '42501' }, mutation);
      }
      assert.deepEqual(await readImport(candidate, contexts.gogo), imported);
      await checkImportVariants(before);
      await inspect(host, sql => sql.query(`CREATE DATABASE ${replay} TEMPLATE ${candidate}`));

      const recover = pool(candidate, 'recovery');
      const tombstone: Denial = { kind: 'tombstone_document', scope: gogo, brainId, targetId: documentId,
        commandId: 'copied-document-tombstone' };
      try {
        await new Recovery(recover, candidateJournal).apply(tombstone);
      } finally {
        await close(recover);
      }
      const head = await candidateJournal.head();
      assert.equal(head.sequence, 1);
      await checkFence(candidate, head.sequence, 'apply');
      const staleApplication = pool(replay, 'app');
      try {
        const { binding } = policyQueries(staleApplication);
        for (const caller of [callerGoGo, callerB]) {
          await assert.rejects(binding.transactions.run(caller, { purpose, action: 'read' },
            () => assert.fail('stale snapshot reached chunk SQL')), { message: 'denial_authority_unavailable' });
          suite.diagnostic(`before replay snapshot sequence=0 journal sequence=${head.sequence} scope=${scopeKey(caller.principal.scope)} gate=denial_authority_unavailable`);
        }
      } finally {
        await close(staleApplication);
      }
      await restoreCopy(replay, candidateJournal, head.sequence);
      await checkFence(replay, head.sequence, 'replay');
      assert.deepEqual(await readImport(replay, contexts.gogo), imported, 'V1 receipt after snapshot replay');
      suite.diagnostic('V1 receipt preserved after re-import and snapshot replay');
      await inspect(host, sql => sql.query(`DROP DATABASE ${replay}`));
      await inspect(host, sql => sql.query(`DROP DATABASE ${candidate}`));

      const reopened = pool(original);
      try {
        await withConnection(reopened, async sql => {
          const after = await snapshot(sql);
          compareSnapshots(before, after);
          assert.deepEqual(await originalJournal.read(), { entries: [], head: genesis });
          assert.equal((await sql.query('SELECT * FROM v2.denials')).rowCount, 0);
          assert.equal((await sql.query('SELECT 1 FROM v2.v1_import_history')).rowCount, 0);
          const summaries = after.map(({ table, scope, count, digest }) => ({ table, scope, count, digest }));
          suite.diagnostic('original before copy and after rollback matched=' + JSON.stringify(summaries));
        });
        const probeRollback = new Error('rollback the receipt sensitivity probe');
        await assert.rejects(withConnection(reopened, client => transaction(client, async sql => {
          const scope = copiedState.documents.gogo.scopeKey;
          const sequence = 2;
          const changed = await sql.query(`UPDATE v2.outbox SET body=jsonb_set(body,'{reference,digest}',to_jsonb($4::text))
            WHERE (scope_id,goal_id,sequence)=($1,$2,$3)`, [scope, controlKeys.goalId, sequence, sha256('changed outbox digest')]);
          assert.equal(changed.rowCount, 1);
          const changedState = await snapshot(sql);
          assert.deepEqual(changedState.map(row => row.count), before.map(row => row.count));
          const expectedLocation = `outbox ${scope} ${JSON.stringify([controlKeys.goalId, String(sequence)])} digest`;
          assert.throws(() => compareSnapshots(before, changedState),
            (error: unknown) => error instanceof assert.AssertionError && error.message.split('\n')[0] === expectedLocation);
          suite.diagnostic('rollback sensitivity caught ' + expectedLocation + ' with unchanged counts');

          const changedDocument = await sql.query(`UPDATE v2.documents
            SET body=jsonb_set(body,'{digest}',to_jsonb($2::text)), document_revision=document_revision+1
            WHERE (scope_id,brain_id,document_id)=($1,'brain','document')`, [scope, sha256('changed seed document digest')]);
          assert.equal(changedDocument.rowCount, 1);
          const changedDocumentState = await snapshot(sql);
          assert.deepEqual(changedDocumentState.map(row => row.count), changedState.map(row => row.count));
          const documentLocation = `documents ${scope} ["brain","document"] digest`;
          assert.throws(() => compareSnapshots(changedState, changedDocumentState),
            (error: unknown) => error instanceof assert.AssertionError && error.message.split('\n')[0] === documentLocation,
            'F-01 rollback snapshot missed a changed brain/document digest');
          suite.diagnostic('rollback sensitivity caught ' + documentLocation + ' with unchanged counts');
          throw probeRollback;
        })), error => error === probeRollback);
        compareSnapshots(before, await withConnection(reopened, snapshot));
      } finally {
        await close(reopened);
      }
    } finally {
      for (const name of [variant, replay, candidate, original]) {
        await inspect(host, sql => sql.query(`DROP DATABASE IF EXISTS ${name}`));
      }
    }

    async function withImportCaller<T>(name: string, owner: TenantContext,
      work: (broker: ConnectionBroker, caller: TenantContext) => Promise<T>) {
      const db = pool(name);
      const application = pool(name, 'app');
      try {
        const { binding } = policyQueries(application);
        return await work(binding.transactions, await resolveFixtureIdentity(db, owner, candidateJournal));
      } finally {
        await Promise.all([close(db), close(application)]);
      }
    }

    function callImport(name: string, source: typeof v1Journal) {
      return withImportCaller(name, contexts.gogo, (broker, caller) => importV1Goal(broker, caller, plan.path, source));
    }

    function readImport(name: string, owner: TenantContext) {
      return withImportCaller(name, owner, (broker, caller) => broker.run(caller, control, async sql => {
        const rls = await sql.query("SELECT row_security_active('v2.v1_import_history') AS active");
        assert.equal(rls.rows[0]?.active, true);
        return (await sql.query('SELECT * FROM v2.v1_import_history')).rows;
      }));
    }

    async function checkImport(name: string, before: SnapshotRows, disposition: string) {
      const db = pool(name);
      try {
        compareSnapshots(before, await withConnection(db, snapshot));
      } finally {
        await close(db);
      }
      const { expected, mapping, watermark, copiedStateManifestDigest, journal } = v1Journal;
      const actual = await readImport(name, contexts.gogo);
      assert.deepEqual(actual.map(row => row.source_goal_id), [mapping.source.goalId],
        'V1 source key missing after candidate reopen with seeded V2 approval');
      const { counts, records, historyOrder, targetGoalRowDigest, targetGoalDigest, targetPlanDigest,
        legacyPlanBytesDigest, legacyManifestBytesDigest, legacyApprovalDigest, legacyActorId, decidedAt } = expected;
      assert.deepEqual(actual, [{
        scope_id: mapping.target.scopeId, goal_id: mapping.target.goalId, plan_id: mapping.target.planId,
        watermark, source_goal_id: mapping.source.goalId,
        receipt: { counts, records, targetGoalRowDigest, targetGoalDigest, targetPlanDigest, legacyPlanBytesDigest,
          legacyManifestBytesDigest, legacyApprovalDigest, legacyActorId, decidedAt, copiedStateManifestDigest,
          source: mapping.source, target: mapping.target, history: journal.events, disposition,
          approval: { version: 1, canonicalizationVersion: 1, runtimeDigestVersion: 1, legacyApprovalDigest,
            legacyActorId, decidedAt, findingHistory: [], planBytesBase64: Buffer.from(legacyPlanText).toString('base64'),
            manifestBytesBase64: Buffer.from(legacyManifestText).toString('base64') } },
      }]);
      assert.deepEqual(journal.events.map(event => event.seq), historyOrder);
      assert.deepEqual(await readImport(name, contexts.b), []);
      suite.diagnostic(`V1 readback source=${mapping.source.goalId} actor=${expected.legacyActorId} events=${historyOrder.join(',')} disposition=${disposition}`);
      return actual;
    }

    async function checkImportVariants(before: SnapshotRows) {
      const missing = structuredClone(v1Journal);
      missing.journal.events.pop();
      const duplicate = structuredClone(v1Journal);
      duplicate.journal.events[1] = duplicate.journal.events[0]!;
      const changed = structuredClone(v1Journal);
      changed.journal.scope_approvals[0]!.approval_digest = sha256('changed legacy approval');
      const changedEvent = structuredClone(v1Journal);
      changedEvent.journal.events[1]!.at = '2020-01-01T00:02:00.000Z';
      for (const [label, source] of [['missing event', missing], ['duplicate event key', duplicate],
        ['changed approval digest with unchanged count', changed], ['changed event digest with unchanged keys', changedEvent]] as const) {
        await freshCandidate(async () => {
          await assert.rejects(callImport(variant, source), /v1_import_source_set_mismatch/);
          assert.deepEqual(await readImport(variant, contexts.gogo), []);
          const db = pool(variant);
          try {
            compareSnapshots(before, await withConnection(db, snapshot));
          } finally {
            await close(db);
          }
          suite.diagnostic('V1 import rejected and snapshot preserved: ' + label);
        });
      }
      await freshCandidate(async () => {
        const forged = structuredClone(v1Journal);
        forged.journal.events.pop();
        forged.expected.counts.events--;
        forged.expected.records.pop();
        forged.expected.historyOrder.pop();
        await assert.rejects(callImport(variant, forged), /v1_import_manifest_mismatch/);
        assert.deepEqual(await readImport(variant, contexts.gogo), []);
        assert.equal(await callImport(variant, v1Journal), v1Journal.expected.disposition);
        await withImportCaller(variant, contexts.gogo, (broker, caller) => broker.run(caller, control, async sql => {
          const updated = await sql.query(`UPDATE v2.goal_heads SET scope_epoch=scope_epoch+1, admission_open=false
            WHERE (scope_id,goal_id)=($1,$2)`, goalKey);
          assert.equal(updated.rowCount, 1);
        }));
        const disposition = await callImport(variant, v1Journal);
        await checkImport(variant, before, v1Journal.expected.mismatchedDisposition);
        assert.equal(disposition, v1Journal.expected.mismatchedDisposition);
        assert.equal(await callImport(variant, v1Journal), 'history_only');
        const maintenance = pool(variant);
        try {
          await assert.rejects(inspect(maintenance, sql => sql.query(`UPDATE v2.v1_import_history
            SET receipt=jsonb_set(receipt,'{disposition}','"eligible"') WHERE (scope_id,goal_id)=($1,$2)`, goalKey)),
          /v1_import_receipt_immutable/);
        } finally {
          await close(maintenance);
        }
        await suite.test('rejects history_only to eligible via SQL', async () => {
          await assert.rejects(withImportCaller(variant, contexts.gogo, (broker, caller) => broker.run(caller, control,
            async sql => {
              const { rowCount } = await sql.query(`UPDATE v2.v1_import_history
                SET receipt=jsonb_set(receipt,'{disposition}','"eligible"') WHERE (scope_id,goal_id)=($1,$2)`, goalKey);
              throw new Error(`history_only flipped to eligible, rows=${rowCount}`);
            })), { code: '42501' });
        });

        await withImportCaller(variant, contexts.gogo, (broker, caller) => broker.run(caller, control, async sql => {
          const head = await sql.query(`SELECT admission_open, scope_epoch::text FROM v2.goal_heads
            WHERE (scope_id,goal_id)=($1,$2)`, goalKey);
          assert.deepEqual(head.rows, [{ admission_open: false, scope_epoch: String(v1Journal.mapping.target.scopeEpoch + 1) }]);
        }));
      });

      await freshCandidate(async () => {
        assert.equal(await callImport(variant, archivedV1Journal), 'history_only');
        assert.partialDeepStrictEqual(await readImport(variant, contexts.gogo),
          [{ receipt: { target: archivedManifest.mapping.target } }]);
      });

      await freshCandidate(async () => {
        assert.equal(await callImport(variant, v1Journal), 'eligible');
        const maintenance = pool(variant);
        try {
          await inspect(maintenance, sql => sql.query(`UPDATE v2.v1_import_history
            SET receipt=jsonb_set(receipt,'{disposition}','"history_only"') WHERE (scope_id,goal_id)=($1,$2)`, goalKey));
        } finally {
          await close(maintenance);
        }
        assert.equal(await callImport(variant, v1Journal), 'history_only');
        await checkImport(variant, before, 'history_only');
      });

      async function freshCandidate(work: () => Promise<void>) {
        await inspect(host, sql => sql.query(`CREATE DATABASE ${variant} TEMPLATE ${original}`));
        try {
          await restoreCopy(variant, candidateJournal, 0);
          await work();
        } finally {
          await inspect(host, sql => sql.query(`DROP DATABASE ${variant}`));
        }
      }
    }

    async function seedOriginal() {
      const db = pool(original);
      const application = pool(original, 'app');
      try {
        await inspect(db, sql => sql.query(`GRANT CREATE ON DATABASE ${original} TO v2_owner;
          GRANT CREATE ON SCHEMA public TO v2_owner; CREATE EXTENSION vector WITH SCHEMA public`));
        await migrate(db);
        await seedDeployment(db);
        await seed(db);
        await restoreCopy(original, originalJournal, 0);
        await provision(db, async sql => {
          await seedFixtureIdentity(sql, authenticate('peer'));
          await seedFixtureIdentity(sql, contexts.worker);
          const company = principals.company;
          await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['reason']::v2.id[]
            WHERE (scope_id,actor_id,principal_id)=($1,$2,$3)`, [scopeKey(company.scope), company.actorId, company.principalId]);
          for (const { name, owner, expected, content } of payloads) {
            await seedFixtureIdentity(sql, owner);
            const { scope, subject } = owner.principal;
            const kind = name === 'company' ? 'company' : name === 'personal' ? 'personal' : 'product';
            const keyId = `copied-${name}-key`;
            fixtureKeys.set(keyId, randomBytes(32));
            const brain = BrainSchema.parse({ version: 1, kind, scope, brainId, ownerPrincipalId: subject.principalId, keyId });
            await seedBrain(sql, brain, owner, [], { sourceId: expected.sourceId, documentId, memoryId, content, revision: expected.revision });
            for (const action of name === 'gogo' ? ['read', 'export'] : name === 'b' ? ['read'] : []) {
              const grant = direct(`copied-${name}-${action}`, owner, owner, {
                version: 1, capabilityId: 'copied-evidence', action, purpose: action === 'read' ? purpose : 'verify',
                exportAllowed: action === 'export', resource: { scope, kind: 'brain', resourceId: brainId },
              });
              await storeGrant(sql, grant, owner);
              const { grantId, revision, revokeEpoch } = grant;
              grantRefs.set(`${expected.scopeKey}/${action}`, { grantId, revision, revokeEpoch });
            }
          }
        });
        const caller = await resolveFixtureIdentity(db, contexts.gogo, originalJournal);
        const originalBroker = fixtureBroker(application, originalJournal);
        const commands = new Commands(originalBroker, authority);
        await commands.execute(caller, create);
        await seedPlanCritique(db, caller, plan);
        await commands.execute(caller, publish);
        const approval = await authority.resolveDecision(caller, 'callback-owner', {
          ...planAuthority(), plan, owner: goal.owner, revision: 2,
        });
        await commands.execute(caller, { ...commandFields('approval', 2), kind: 'record_decision', callback: approval.expected });
        await originalBroker.run(caller, control, sql => appendUsage(sql, usage, path));
        await inspect(db, async sql => {
          const { rows: [row] } = await sql.query(`SELECT to_jsonb(g) AS goal_row, g.body AS goal_body
            FROM v2.goals g WHERE (scope_id,goal_id)=($1,$2)`, goalKey);
          const goalRowBytes = canonicalize(1, row?.goal_row);
          const goalBodyBytes = canonicalize(1, row?.goal_body);
          assert.equal(sha256(goalRowBytes), v1Journal.expected.targetGoalRowDigest);
          assert.equal(sha256(goalBodyBytes), v1Journal.expected.targetGoalDigest);
          await sql.query('INSERT INTO v2.v1_import_manifest_pins VALUES ($1,$3,$4),($2,$3,$4)',
            [archivedManifestPin, journalManifestPin, goalRowBytes, goalBodyBytes]);
        });
        const before = await withConnection(db, snapshot);
        for (const entry of before) {
          assert.deepEqual(entry.records.map(row => row.key), expectedKeys(entry.table, entry.scope), `${entry.table} ${entry.scope}`);
        }
        return before;
      } finally {
        await Promise.all([close(db), close(application)]);
      }
    }

    function policyQueries(application: ConnectionPool) {
      const binding = new PrincipalBroker(application, candidateJournal, fixtureDeployment,
        () => assert.fail('expected a previously resolved fixture identity'));
      const queries = new PolicyBrainQueries({ gate: new PolicyGate(binding), grant: (context, request) => {
        const current = scopeKey(context.principal.scope);
        const action = request.operation === 'evidence.read' ? 'read' : 'export';
        return Promise.resolve(current === scopeKey(request.resource.scope) && request.resource.resourceId === brainId
          ? grantRefs.get(`${current}/${action}`) : undefined);
      } });
      return { binding, queries };
    }

    type CopiedDocument = typeof copiedState.documents[keyof typeof copiedState.documents];
    async function assertOwnDocument(queries: PolicyBrainQueries, caller: TenantContext, expected: CopiedDocument, label: string) {
      const own = await queries.documents(caller, purpose, caller.principal.scope, brainId);
      assert.deepEqual(own.map(document => ({ scope: scopeKey(document.scope), id: document.documentId,
        source: document.source.sourceId, sourceRevision: document.source.sourceRevision, digest: document.digest })),
      [{ scope: expected.scopeKey, id: documentId, source: expected.sourceId,
        sourceRevision: 'rev-' + expected.revision, digest: expected.sha256 }], label);
    }

    async function assertDocumentRow(sql: Sql, expected: CopiedDocument, label: string) {
      const { rows } = await sql.query(`SELECT scope_id, document_id, document_revision::text, document_digest FROM v2.documents
        WHERE brain_id=$1 AND document_id=$2`, [brainId, documentId]);
      assert.deepEqual(rows, [{ scope_id: expected.scopeKey, document_id: documentId,
        document_revision: String(expected.revision), document_digest: expected.sha256 }], label);
    }

    async function assertChunkRows(sql: Sql, expected: CopiedDocument, stage: 'before' | 'apply' | 'replay', sequence: number, visible: boolean) {
      const role = await sql.query("SELECT current_user::text AS username, row_security_active('v2.chunks') AS active");
      assert.deepEqual(role.rows, [{ username: 'v2_app', active: true }]);
      const key = [expected.scopeKey, brainId, documentId];
      const lexical = await sql.query(`SELECT document_revision,ordinal,content_digest FROM v2.chunks
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3) AND lexical @@ plainto_tsquery('simple','fixture')
        ORDER BY ts_rank(lexical,plainto_tsquery('simple','fixture')) DESC`, key);
      const vector = await sql.query(`SELECT document_revision,ordinal,content_digest FROM v2.chunks
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)
        ORDER BY embedding OPERATOR(public.<->) '[1,0]'::public.vector`, key);
      const rows = visible ? [{ document_revision: String(expected.revision), ordinal: '0', content_digest: expected.sha256 }] : [];
      for (const [mode, result] of [['lexical', lexical], ['exact-vector', vector]] as const) {
        const label = `${stage} sequence=${sequence} scope=${expected.scopeKey} chunks ${mode}`;
        assert.equal(result.rowCount, rows.length, label);
        assert.deepEqual(result.rows, rows, label);
        suite.diagnostic(`${label} rows=${JSON.stringify(result.rows)}`);
      }
    }

    async function checkCopy(candidate: string, before: SnapshotRows) {
      const db = pool(candidate);
      const application = pool(candidate, 'app');
      try {
        const { binding, queries } = policyQueries(application);
        const caller = {
          b: await resolveFixtureIdentity(db, contexts.b, candidateJournal),
          gogo: await resolveFixtureIdentity(db, contexts.gogo, candidateJournal),
          company: await resolveFixtureIdentity(db, contexts.company, candidateJournal),
          personal: await resolveFixtureIdentity(db, contexts.personal, candidateJournal),
        };
        await expectDenied(db, queries.documents(caller.b, purpose, gogo, brainId), 'evidence.read', caller.b, gogo);
        await expectDenied(db, queries.documents(caller.gogo, purpose, productB, brainId), 'evidence.read', caller.gogo, productB);
        await expectDenied(db, queries.documents(caller.company, purpose, personal, brainId), 'evidence.read', caller.company, personal);
        const emitted: Document[] = [];
        const exportTo = (scope: Scope) => queries.export(caller.gogo, 'verify', scope, brainId, () => Promise.resolve(true),
          document => { emitted.push(document); return Promise.resolve(); });
        await expectDenied(db, exportTo(productB), 'evidence.export', caller.gogo, productB);
        assert.equal(emitted.length, 0);

        const { rows } = await withConnection(db, sql => sql.query('SELECT environment_id, policy_digest FROM v2.deployment'));
        assert.deepEqual(rows, [{ environment_id: copiedState.environmentId, policy_digest: fixturePolicyDigest }]);
        assert.equal(binding.environmentId, copiedState.environmentId);
        assert.equal(binding.policyDigest, fixturePolicyDigest);
        suite.diagnostic(`deployment environment=${binding.environmentId} policy=${binding.policyDigest} denied export count=0`);
        for (const { name, expected, content } of payloads) {
          assert.equal(scopeKey(caller[name].principal.scope), expected.scopeKey);
          if (name === 'gogo' || name === 'b') {
            await assertOwnDocument(queries, caller[name], expected, `before tombstone ${name} document`);
          }
          await binding.transactions.run(caller[name], { purpose, action: 'read' }, async sql => {
            const role = await sql.query(`SELECT current_user::text AS username, r.rolsuper, r.rolbypassrls, c.relowner = r.oid AS owns_table,
              row_security_active(c.oid) AS rls_active FROM pg_roles r CROSS JOIN pg_class c
              WHERE r.rolname=current_user AND c.oid='v2.documents'::regclass`);
            assert.deepEqual(role.rows, [{ username: 'v2_app', rolsuper: false, rolbypassrls: false, owns_table: false, rls_active: true }]);
            await assertDocumentRow(sql, expected, `before tombstone ${name} document row`);
            if (name === 'gogo' || name === 'b') await assertChunkRows(sql, expected, 'before', 0, true);
            if (name === 'gogo') {
              const memory = await readMemoryVersion(sql, gogo, brainId, { memoryId, revision: 1 });
              assert.equal(memory?.body.document.digest, expected.sha256);
              assert.equal(memory?.watermark, 0);
              const artifact = await readArtifact(sql, gogo, brainId, { ...evidence, digest: expected.sha256 }, encryption.open.bind(encryption));
              assert.deepEqual(artifact, content);
            }
            suite.diagnostic(`RLS active scope=${expected.scopeKey} id=${documentId} revision=${expected.revision} digest=${expected.sha256}`);
          });
        }
        await exportTo(gogo);
        assert.deepEqual(emitted.map(document => document.digest), [copiedState.documents.gogo.sha256]);
        compareSnapshots(before, await withConnection(db, snapshot));
        suite.diagnostic('before tombstone sequence=0 documents=1 export=1 memory_versions=1 artifacts=1');
        return caller;
      } finally {
        await Promise.all([close(db), close(application)]);
      }
    }

    async function checkFence(database: string, sequence: number, stage: 'apply' | 'replay') {
      const db = pool(database);
      const application = pool(database, 'app');
      try {
        const { binding, queries } = policyQueries(application);
        const caller = await resolveFixtureIdentity(db, contexts.gogo, candidateJournal);
        assert.deepEqual(await queries.documents(caller, purpose, gogo, brainId), []);
        const callerB = await resolveFixtureIdentity(db, contexts.b, candidateJournal);
        const expectedB = copiedState.documents.b;
        const labelB = `${stage} Product B document`;
        await assertOwnDocument(queries, callerB, expectedB, labelB);
        await binding.transactions.run(callerB, { purpose, action: 'read' }, async sql => {
          await assertDocumentRow(sql, expectedB, labelB + ' row');
          await assertChunkRows(sql, expectedB, stage, sequence, true);
        });
        suite.diagnostic(`${labelB} scope=${expectedB.scopeKey} id=${documentId} revision=${expectedB.revision} digest=${expectedB.sha256}`);
        const exported: Document[] = [];
        await queries.export(caller, 'verify', gogo, brainId, () => Promise.resolve(true), document => {
          exported.push(document);
          return Promise.resolve();
        });
        assert.deepEqual(exported, []);
        await binding.transactions.run(caller, { purpose, action: 'read' }, async sql => {
          await assertChunkRows(sql, copiedState.documents.gogo, stage, sequence, false);
          assert.equal(await readMemoryVersion(sql, gogo, brainId, { memoryId, revision: 1 }), undefined);
          await assert.rejects(readArtifact(sql, gogo, brainId, { ...evidence, digest: copiedState.documents.gogo.sha256 },
            () => assert.fail('tombstoned artifact reached decrypt')), /artifact_unavailable/);
        });
        const { rows } = await withConnection(db, sql => sql.query(`SELECT sequence::text, scope_id, brain_id, target_id
          FROM v2.denials WHERE kind='tombstone_document'`));
        assert.deepEqual(rows, [{ sequence: String(sequence), scope_id: copiedState.documents.gogo.scopeKey,
          brain_id: brainId, target_id: documentId }]);
        suite.diagnostic(`${stage} target=${copiedState.documents.gogo.scopeKey}/${brainId}/${documentId} sequence=${sequence} documents=0 export=0 memory_versions=0 artifacts=0`);
      } finally {
        await Promise.all([close(db), close(application)]);
      }
    }
  }

  // Snapshot the application database before acknowledged denies, using a separate maintenance DB.
  await close(app);
  await close(recoveryPool);
  await close(runtimeAdmin);
  await close(admin);
  await inspect(host, sql => sql.query('CREATE DATABASE v2_copy TEMPLATE test'));
  app = pool('test', 'app', 2);
  recoveryPool = pool('test', 'recovery');
  broker = fixtureBroker(app, journal);

  await t.test('SharedRowDeniedAfterRevocationWithAppCheckRemoved', async () => {
    const raw = () => broker.run(contexts.gogo, read,
      sql => sql.query('SELECT * FROM v2.documents WHERE scope_id=$1', [scopeKey(organization)]));
    assert.equal((await raw()).rowCount, 1);
    const denyRead: Denial = { kind: 'revoke_grant', scope: organization, targetId: 'company-read', commandId: 'revoke-read' };
    await recovery().apply(denyRead);
    await recovery().apply(denyRead);
    assert.equal((await raw()).rowCount, 0);
    assert.equal((await journal.head()).sequence, 1);
  });

  await t.test('V2-007 revoked Company read grant blocks citation despite a matching registered document', async () => {
    const path = { scope: gogo, goalId: 'evidence-fixture' };
    const { api, receipts } = contextFixture(broker, path, [organization]);
    await assert.rejects(api.use(contexts.gogo, path, [{ scope: organization, brain: 'brain', ref: evidence }],
      'citation', t.signal, () => assert.fail('revoked citation emitted')), /evidence_denied/);
    assert.equal(receipts[0]?.stage, 'citation');
  });

  await t.test('E-10 a terminated export cannot resume writing after grant revocation', async () => {
    const exportPool = pool('test', 'app', 1, 'e10-export');
    const path = { scope: gogo, goalId: 'export-evidence' };
    const item = { scope: organization, brain: 'brain', ref: evidence };
    const { api: collector, receipts } = contextFixture(broker, path, [organization]);
    await collector.use(contexts.gogo, path, [item], 'export', t.signal, items => assert.deepEqual(items[0]?.bytes, bytes));
    const api = new BrainQueries(fixtureBroker(exportPool, journal));
    const finished = latch();
    let aborted = false;
    const emitted: string[] = [];
    const paused = pauseCallback(pause => api.export(contexts.gogo, 'knowledge', organization, 'brain',
      () => Promise.resolve(true), async (document, signal) => {
        try {
          await pause();
          aborted = signal.aborted;
          signal.throwIfAborted();
          emitted.push(document.documentId);
        } finally {
          finished.open();
        }
      }));
    const failed = assert.rejects(paused.result, /terminat|connection/i);
    try {
      await within(paused.pending, 'export did not reach the writer');
      const killed = await withConnection(host, sql => sql.query(`SELECT pg_terminate_backend(pid) AS killed
        FROM pg_stat_activity WHERE datname='test' AND application_name='e10-export' AND state='idle in transaction'`));
      assert.deepEqual(killed.rows, [{ killed: true }]);
      await within(failed, 'connection loss did not fail export');
      await recovery().apply({ kind: 'revoke_grant', scope: organization, commandId: 'revoke-export', targetId: 'company-export' });
    } finally {
      paused.resume();
      await Promise.allSettled([paused.result, failed]);
      await close(exportPool);
    }
    await within(finished.wait, 'paused writer never resumed');
    assert.equal(aborted, true);
    assert.deepEqual(emitted, []);
    await assert.rejects(collector.use(contexts.gogo, path, [item], 'export', t.signal,
      () => assert.fail('revoked cached export emitted')), /evidence_denied/);
    assert.equal(receipts[0]?.stage, 'export');
    await new BrainQueries(broker).export(contexts.gogo, 'knowledge', organization, 'brain', () => Promise.resolve(true),
      () => assert.fail('revoked document emitted'));
  });

  await t.test('RestoreBeforeTombstoneStillDenies', async () => {
    const tombstone: Denial = { kind: 'tombstone_document', scope: gogo, brainId: 'brain', targetId: 'document', commandId: 'erase' };
    const interrupted = new Recovery(recoveryPool, {
      head: () => journal.head(), read: () => journal.read(),
      append: () => Promise.reject(new Error('journal write unavailable')),
    });
    await assert.rejects(interrupted.apply(tombstone), /journal write unavailable/);
    await assert.rejects(new BrainQueries(broker).documents(contexts.gogo, 'knowledge', gogo, 'brain'),
      /denial_authority_unavailable/);
    await recovery().apply(tombstone);
    const current = new BrainQueries(broker);
    assert.deepEqual(await current.documents(contexts.gogo, 'knowledge', gogo, 'brain'), []);
    await close(app);
    await close(recoveryPool);
    app = pool('v2_copy', 'app');
    recoveryPool = pool('v2_copy', 'recovery');
    const copyAdmin = pool('v2_copy');
    broker = fixtureBroker(app, journal);
    const copy = new BrainQueries(broker);
    await assert.rejects(copy.documents(contexts.gogo, 'knowledge', gogo, 'brain'), /denial_authority_unavailable/);
    await assert.rejects(restoreMain('v2_copy', () => assert.fail('interrupted restore reconciled'), n => {
      assert.equal(n, 1);
      throw new Error('interrupt replay');
    }), /interrupt replay/);
    await assert.rejects(copy.documents(contexts.gogo, 'knowledge', gogo, 'brain'), /denial_authority_unavailable/);
    await assert.rejects(restoreMain('v2_copy', () => Promise.reject(new Error('missing retained key'))), /missing retained key/);
    await assert.rejects(copy.documents(contexts.gogo, 'knowledge', gogo, 'brain'), /denial_authority_unavailable/);
    await restoreMain('v2_copy', async head => {
      assert.equal(head.sequence, 3);
      await inspect(copyAdmin, async sql => {
        const state = await sql.query(`SELECT (SELECT count(*) FROM v2.denials) AS denials,
          (SELECT count(*) FROM v2.plan_versions WHERE scope_id=$1 AND goal_id=$2) AS plans,
          (SELECT count(*) FROM v2.approvals WHERE scope_id=$1 AND goal_id=$2) AS decisions,
          (SELECT max(sequence) FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2) AS receipts`, goalKey);
        assert.deepEqual(state.rows[0], { denials: '3', plans: '2', decisions: '1', receipts: '7' });
        await sql.query('REINDEX SCHEMA v2');
      });
    });
    await assert.rejects(fixtureBroker(app, { head() { throw new Error('journal unavailable'); } })
      .run(contexts.gogo, read, () => assert.fail('unavailable authority admitted a read')), /journal unavailable/);
    assert.deepEqual(await copy.documents(contexts.gogo, 'knowledge', organization, 'brain'), []);
    assert.deepEqual(await copy.documents(contexts.gogo, 'knowledge', gogo, 'brain'), []);
    await copy.export(contexts.gogo, 'knowledge', gogo, 'brain', () => Promise.resolve(true), () => assert.fail('tombstoned document emitted'));
    await broker.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.chunks')).rowCount, 0);
      assert.equal((await sql.query('SELECT * FROM v2.memory_versions')).rowCount, 0);
      assert.equal((await sql.query('SELECT * FROM v2.artifacts WHERE brain_id=$1', [tombstone.brainId])).rowCount, 0);
      assert.equal((await sql.query('SELECT * FROM v2.checkpoints')).rowCount, 0);
      const state = (await sql.query(`SELECT g.body AS goal, p.body AS plan, l.body AS usage
        FROM v2.goals g JOIN v2.plan_versions p USING (scope_id,goal_id)
        JOIN v2.usage_ledger l ON g.scope_id=l.scope_id WHERE g.scope_id=$1 AND g.goal_id=$2 AND l.invocation_id='planning-invocation' AND p.plan_id='plan-1'`,
      goalKey)).rows;
      assert.equal(state.length, 1);
      assert.equal(canonicalDigest(state[0]), copyInputDigest);
      assert.deepEqual((await sql.query('SELECT sequence FROM v2.outbox WHERE goal_id=$1 ORDER BY sequence', [path.goalId])).rows.map(row => row.sequence),
        ['1','2','3','4','5','6','7']);
    });
    await close(app);
    await close(recoveryPool);
    await close(copyAdmin);
    await inspect(host, sql => sql.query('DROP DATABASE v2_copy'));
    const original = pool('test', 'app');
    const reopened = fixtureBroker(original, journal);
    await reopened.run(contexts.gogo, control, async sql => {
      assert.equal((await sql.query('SELECT * FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)', goalKey)).rowCount, 1);
      assert.equal((await sql.query("SELECT digest FROM v2.plan_versions WHERE plan_id='plan-1'")).rows[0]?.digest, planDigest(plan));
    });
  });

  await t.test('F-02 a replacement plan takes a fresh decision without changing product membership', async () => {
    const originalBroker = fixtureBroker(pool('test', 'app'), journal);
    const freshGrant = direct('fresh-owner-grant', contexts.gogo, contexts.gogo, {
      ...ownerGrant.capability, resource: { ...replacementPath, kind: 'approval', resourceId: replacementPath.planId, taskId: null },
    });
    await provision(pool(), sql => storeGrant(sql, freshGrant, contexts.gogo));
    const trustedAuthority: CommandAuthority = {
      ...authority,
      async resolveDecision(context, callbackId, live) {
        const previous = await authority.resolveDecision(context, callbackId, live);
        return { ...previous, expected: { ...previous.expected, callbackId, path: replacementPath,
          planDigest: planDigest(replacementPlan), expectedRevision: 7, scopeEpoch: epoch + 1 },
          grants: { ...previous.grants, grants: [freshGrant] },
          authorization: { capability: freshGrant.capability, grant: { grantId: freshGrant.grantId, revision: 2, revokeEpoch: 4 } },
          approvalId: 'fresh-approval',
        };
      },
      authorizeAdmission: () => Promise.resolve(freshGrant),
      reconcileAdmission: () => Promise.resolve(true),
    };
    const commands = new Commands(originalBroker, trustedAuthority);
    const expected = (await trustedAuthority.resolveDecision(contexts.gogo, 'fresh-callback',
      { ...planAuthority(), plan: replacementPlan })).expected;
    const fresh = { ...commandFields('fresh-decision', 7), kind: 'record_decision', callback: expected } as const;
    await assert.rejects(commands.execute(contexts.gogo, { ...fresh, callback: { ...expected, scopeEpoch: epoch } }), /callback_binding_mismatch/);
    assert.equal((await commands.execute(contexts.gogo, fresh)).scopeEpoch, epoch + 1);
    await commands.ordered(contexts.admission, { ...commandFields('fresh-admit', 8), kind: 'admit_plan', approvalId: 'fresh-approval' },
      await orderThrough(originalBroker, commands, 8));
    const siblingPlanPath = { ...plan.path, ...siblingPath };
    const siblingPlan = { ...plan, path: siblingPlanPath,
      tasks: plan.tasks.map(task => ({ ...task, path: { ...task.path, ...siblingPlanPath } })),
    };
    await seedPlanCritique(pool(), contexts.gogo, siblingPlan);
    assert.equal((await commands.execute(contexts.gogo,
      { ...commandFields('sibling-publish', 1), path: siblingPath, kind: 'publish_plan', plan: siblingPlan })).scopeEpoch, epoch);
  });

  await t.test('F-15 memory loses verified status when its evidence document is replaced', async () => {
    const db = pool();
    const reader = fixtureBroker(pool('test', 'app'), journal);
    const key = [scopeKey(personal), 'brain'];
    const proofBytes = Buffer.from('verification proof');
    const proof = { evidenceId: 'verification-proof', revision: 1, digest: sha256(proofBytes) };
    const verification: MemoryRecord['verification'] = {
      status: 'verified', verifierPrincipalId: principals.personal.principalId, evidence: proof,
    };
    await provision(db, async sql => {
      await sql.query(`INSERT INTO v2.documents
        (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
        SELECT scope_id,brain_id,'proof-doc',source_id,source_revision,source_acl_revision,acl_revision,expires_at,
          body || '{"documentId":"proof-doc"}'::jsonb,1 FROM v2.documents
        WHERE (scope_id,brain_id,document_id)=($1,$2,'document')`, key);
      await sql.query(`INSERT INTO v2.document_acl
        SELECT scope_id,brain_id,'proof-doc',grantee_scope,principal_id,actor_id,acl_revision,export_allowed
        FROM v2.document_acl WHERE (scope_id,brain_id,document_id)=($1,$2,'document')`, key);
      const ciphertext = await encryption.seal('personal-key', proofBytes, { scope: personal, brainId: 'brain', reference: proof });
      await sql.query("INSERT INTO v2.artifacts VALUES ($1,$2,$3,1,$4,$5,'personal-key')",
        [...key, proof.evidenceId, proof.digest, ciphertext]);
      await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,$2,$3,1,$1,$2,'proof-doc','rev-1',$4,1)",
        [...key, proof.evidenceId, evidence.digest]);
      await sql.query(`INSERT INTO v2.memory_versions
        (scope_id,brain_id,memory_id,revision,document_id,expires_at,tombstoned,body,document_revision)
        SELECT scope_id,brain_id,memory_id,2,document_id,expires_at,tombstoned,
          body || jsonb_build_object('revision',2,'verification',$3::jsonb),document_revision
        FROM v2.memory_versions WHERE (scope_id,brain_id,memory_id,revision)=($1,$2,'memory',1)`, [...key, verification]);
    });

    const checkStatus = async (expected: string[]) => {
      for (const action of ['read', 'export'] as const) {
        const result = await reader.run(contexts.personal, { ...read, action }, sql => sql.query(
          `SELECT body#>>'{verification,status}' AS status FROM v2.memory_versions
           WHERE (scope_id,brain_id,memory_id)=($1,$2,'memory') ORDER BY revision`, key));
        assert.deepEqual(result.rows.map(row => row.status), expected, action);
      }
    };
    await checkStatus(['unverified', 'verified']);
    await provision(db, async sql => {
      const result = await sql.query(`UPDATE v2.documents SET document_revision=2,body=jsonb_set(body,'{digest}',to_jsonb($3::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,'proof-doc')`, [...key, sha256('replacement proof document')]);
      assert.equal(result.rowCount, 1);
    });
    await checkStatus(['unverified']);
  });

  await t.test('F-07 artifacts require every contributing document revision for read and export', async () => {
    const personalKey = [scopeKey(personal), 'brain'];
    const extra = 'contributing-document';
    await provision(pool(), async sql => {
      await sql.query(`INSERT INTO v2.sources
        SELECT scope_id,brain_id,'contributing-source','rev-2',acl_revision,
          body || '{"sourceId":"contributing-source","sourceRevision":"rev-2"}'::jsonb FROM v2.sources
        WHERE (scope_id,brain_id,source_id)=($1,$2,'source')`, personalKey);
      await sql.query(`INSERT INTO v2.source_acl
        SELECT scope_id,brain_id,'contributing-source',grantee_scope,principal_id,actor_id,acl_revision,export_allowed FROM v2.source_acl
        WHERE (scope_id,brain_id,source_id)=($1,$2,'source')`, personalKey);
      await sql.query(`INSERT INTO v2.documents
        (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
        SELECT d.scope_id,d.brain_id,$3::v2.id,s.source_id,s.source_revision,s.acl_revision,d.acl_revision,d.expires_at,
          d.body || jsonb_build_object('documentId',$3::v2.id::text,'source',s.body),1 FROM v2.documents d
        JOIN v2.sources s USING (scope_id,brain_id)
        WHERE (d.scope_id,d.brain_id,d.document_id,s.source_id)=($1,$2,'document','contributing-source')`, [...personalKey, extra]);
      await sql.query(`INSERT INTO v2.document_acl
        SELECT scope_id,brain_id,$3,grantee_scope,principal_id,actor_id,acl_revision,export_allowed FROM v2.document_acl
        WHERE (scope_id,brain_id,document_id)=($1,$2,'document')`, [...personalKey, extra]);
      await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,$2,'artifact',1,$1,$2,$3,'rev-2',$4,1)",
        [...personalKey, extra, evidence.digest]);
    });
    const reader = fixtureBroker(pool('test', 'app'), journal);
    const recovery = new Recovery(pool('test', 'recovery'), journal);
    const bytesFor = (action: 'read' | 'export', ref = evidence) => reader.run(contexts.personal, { ...read, action },
      sql => readArtifact(sql, personal, 'brain', ref, encryption.open.bind(encryption)));
    for (const action of ['read', 'export'] as const) assert.deepEqual(await bytesFor(action), bytes);
    await provision(pool(), async sql => {
      await sql.query(`UPDATE v2.documents SET document_revision=2,body=jsonb_set(body,'{digest}',to_jsonb($4::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, [...personalKey, extra, 'b'.repeat(64)]);
    });
    for (const action of ['read', 'export'] as const) await assert.rejects(bytesFor(action), /artifact_unavailable/);
    const rebuilt = { ...evidence, revision: 2 };
    await provision(pool(), async sql => {
      await sql.query(`UPDATE v2.documents SET document_revision=3,body=jsonb_set(body,'{digest}',to_jsonb($4::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, [...personalKey, extra, evidence.digest]);
      const ciphertext = await encryption.seal('personal-key', bytes, { scope: personal, brainId: 'brain', reference: rebuilt });
      await sql.query("INSERT INTO v2.artifacts VALUES ($1,$2,'artifact',2,$3,$4,'personal-key')",
        [...personalKey, rebuilt.digest, ciphertext]);
      await sql.query(`INSERT INTO v2.artifact_documents
        SELECT scope_id,brain_id,evidence_id,2,document_scope_id,document_brain_id,document_id,source_revision,
          document_digest,CASE WHEN document_id=$3 THEN 3 ELSE document_revision END
        FROM v2.artifact_documents WHERE (scope_id,brain_id,evidence_id,revision)=($1,$2,'artifact',1)`, [...personalKey, extra]);
    });
    for (const action of ['read', 'export'] as const) {
      await assert.rejects(bytesFor(action), /artifact_unavailable/);
      assert.deepEqual(await bytesFor(action, rebuilt), bytes);
    }
    await recovery.apply({ kind: 'tombstone_document', commandId: 'erase-contributor', scope: personal, brainId: 'brain', targetId: extra });
    assert.equal((await reader.run(contexts.personal, read, sql => sql.query(
      "SELECT document_id FROM v2.documents WHERE document_id='document'"))).rowCount, 1);
    for (const action of ['read', 'export'] as const) await assert.rejects(bytesFor(action, rebuilt), /artifact_unavailable/);
  });

  await t.test('F-12 stale chunks are denied after document replacement', async () => {
    const db = pool();
    const reader = fixtureBroker(pool('test', 'app'), journal);
    const brainKey = [scopeKey(organization), 'brain'];
    const key = [...brainKey, 'document'];
    const replacement = sha256('replacement document');
    const actions = ['read', 'export'] as const;
    const checkChunks = async (context: TenantContext, expected: string | null) => {
      for (const action of actions) await reader.run(context, { ...read, action }, async sql => {
        const lexical = await sql.query(`SELECT document_revision,ordinal FROM v2.chunks
          WHERE (scope_id,brain_id,document_id)=($1,$2,$3) AND lexical @@ plainto_tsquery('simple','fixture')
          ORDER BY ts_rank(lexical,plainto_tsquery('simple','fixture')) DESC`, key);
        const vector = await sql.query(`SELECT document_revision,ordinal FROM v2.chunks
          WHERE (scope_id,brain_id,document_id)=($1,$2,$3)
          ORDER BY embedding OPERATOR(public.<->) '[1,0]'::public.vector`, key);
        const rows = expected === null ? [] : [{ document_revision: expected, ordinal: '0' }];
        assert.deepEqual(lexical.rows, rows, `${action} lexical`);
        assert.deepEqual(vector.rows, rows, `${action} vector`);
      });
    };
    await checkChunks(contexts.company, '1');
    await checkChunks(contexts.b, null);

    await assert.rejects(provision(db, async sql => {
      await sql.query(`UPDATE v2.documents SET body=jsonb_set(body,'{digest}',to_jsonb($4::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, [...key, replacement]);
    }), { code: '23514' });
    await provision(db, async sql => {
      await sql.query(`UPDATE v2.documents SET document_revision=2,acl_revision=2,body=jsonb_set(body,'{digest}',to_jsonb($4::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, [...key, replacement]);
      const b = [scopeKey(productB), principals.b.principalId, principals.b.actorId];
      await sql.query("INSERT INTO v2.source_acl VALUES ($1,$2,'source',$3,$4,$5,1,true)", [...brainKey, ...b]);
      await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$4,$5,$6,2,true)', [...key, ...b]);
      for (const action of actions) await storeGrant(sql, direct('replacement-' + action, contexts.company, contexts.b, {
        version: 1, capabilityId: 'replacement-document', action, purpose: 'knowledge', exportAllowed: action === 'export',
        resource: { kind: 'document', scope: organization, resourceId: 'document' },
      }), contexts.company);
    });

    for (const action of actions) await reader.run(contexts.b, { ...read, action }, async sql => {
      assert.deepEqual((await sql.query(`SELECT document_revision,document_digest FROM v2.documents
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, key)).rows, [{ document_revision: '2', document_digest: replacement }]);
      for (const table of ['memory_versions', 'artifacts']) {
        assert.equal((await sql.query('SELECT * FROM v2.' + table + ' WHERE (scope_id,brain_id)=($1,$2)', brainKey)).rowCount, 0);
      }
    });
    for (const context of Object.values(contexts)) await checkChunks(context, null);

    await provision(db, async sql => {
      await sql.query(`INSERT INTO v2.chunks (scope_id,brain_id,document_id,document_revision,document_digest,ordinal,content_digest,lexical,embedding)
        VALUES ($1,$2,$3,2,$4,0,$4,to_tsvector('simple','fixture'),'[0,1]'),
          ($1,$2,$3,2,$5,1,$5,to_tsvector('simple','fixture'),'[1,0]'),
          ($1,$2,$3,1,$4,1,$4,to_tsvector('simple','fixture'),'[1,0]')`, [...key, replacement, evidence.digest]);
    });
    await assert.rejects(provision(db, async sql => {
      await sql.query(`UPDATE v2.documents SET document_revision=1,body=jsonb_set(body,'{digest}',to_jsonb($4::text))
        WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`, [...key, evidence.digest]);
    }), { code: '23514' });
    for (const context of Object.values(contexts)) await checkChunks(context, context === contexts.b ? '2' : null);
  });
  // The restore case closes the copy's pool and drops that database. Run G2
  // against the original with enough connections for nested evidence readout.
  await Promise.all([...active.keys()].map(close));
  await g2DatabaseCases(t, pool(), fixtureBroker(pool('test', 'app', 4), journal), journal);

  await t.test('G2 #8 Goal-bound planner evidence through production reasoning', async suite => {
    const database = pool();
    suite.after(() => close(database));
    const application = pool('test', 'app', 4);
    suite.after(() => close(application));
    const broker = fixtureBroker(application, journal);
    const bindings = await seedReasoningScope(database, gogo, journal);
    const gate = new PolicyGate(new PrincipalBroker(application, journal, fixtureDeployment,
      () => Promise.reject(new Error('fixture context already verified'))));
    const refs = new Map<string, GrantRef>();
    const brainPorts: BrainPorts = {
      snapshots: { resolve: () => Promise.resolve([]), derived: () => false },
      executions: { resolve: () => assert.fail('no Brain-derived evidence in this turn') },
      policy: () => assert.fail('no Brain provider authorization expected'),
      credentials: () => assert.fail('no Brain credential expected'),
      routes: () => assert.fail('no Brain provider route expected'),
    };
    const fixture = async (it: TestContext, goalId: string, options: { text?: string; evidence?: ScopedEvidence[] } = {}) => {
      const receipts: DenialReceipt[] = [];
      const artifactAccess: Omit<GoalArtifactAccess, 'recovery'> = { purposes: { read: 'reason', export: 'verify' },
        receipt: receipt => receipts.push(receipt), consent: () => Promise.resolve(true),
        policy: { gate, grant: (context, request) => Promise.resolve(context === bindings.workerContext
          ? refs.get(canonicalDigest([request.operation, request.resource])) : undefined) } };
      const f = await reasoningFixture(database, broker, bindings, goalId, {
        investigator: true, production: { ...options, artifactAccess },
      });
      await provision(database, async sql => {
        for (const action of ['read', 'export'] as const) {
          const grantId = `${goalId}-artifact-${action}`;
          const resource = { scope: f.scope, kind: 'brain' as const, resourceId: f.input.brain };
          const entry = { ...grant(worker, { version: 1, capabilityId: grantId, action,
            purpose: artifactAccess.purposes[action], exportAllowed: action === 'export', resource }, grantId, f.scope),
          kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z' };
          await storeGrant(sql, entry, f.ownerContext);
          refs.set(canonicalDigest([`evidence.${action}`, resource]), {
            grantId, revision: entry.revision, revokeEpoch: entry.revokeEpoch,
          });
        }
      });
      it.after(f.retireClaim);
      const turn = await f.begin();
      return { ...f, receipts, turn };
    };
    const unexpected = () => assert.fail('model must not be called');
    const run = async (it: TestContext, f: Awaited<ReturnType<typeof fixture>>, apiTurn: ReturnType<typeof openRouterTurn>) => {
      const { home, root, slots } = await launcherEnvironment(it);
      const { launcher, launched } = launcherFixture(home, unexpected);
      const result = await f.run(await f.productionRuntime(launcher, slots, root, brainPorts, apiTurn));
      assert.deepEqual(launched, []);
      return result;
    };

    await suite.test('registered UTF-8 bytes, provenance manifest and verified_fact byte range', async it => {
      const quote = 'Đội ngũ đã xác minh bằng chứng.';
      const prefix = 'Kết quả kiểm tra. ';
      const source = prefix + quote;
      const f = await fixture(it, 'g2-8-positive', { text: source });
      await openWindow(database, f.scope, f.window, 'g3');
      it.after(() => closeWindow(database, f.scope, f.window));
      const observed = await f.collector.use(f.workerContext, f.path, [f.input], 'assembly',
        AbortSignal.timeout(4_000), provenanceManifest);
      let modelCalls = 0;
      const apiTurn = openRouterTurn('fixture-key', (_url, init) => {
        modelCalls++;
        const body = init?.body;
        assert.ok(typeof body === 'string');
        const request = JSON.parse(body) as { messages: { content: string }[] };
        const prompt = JSON.parse(request.messages[0]!.content) as { evidence: { ref: unknown; text: string }[] };
        assert.equal(prompt.evidence.length, 1);
        assert.deepEqual(prompt.evidence[0]!.ref, f.input.ref);
        assert.deepEqual(Buffer.from(prompt.evidence[0]!.text), Buffer.from(source));
        return Promise.resolve(Response.json({
          id: 'g2-8-model-reply', model: ROUTES.investigator.model, usage: { cost: 0.00042 },
          choices: [{ message: { content: JSON.stringify({ kind: 'proposal', summary: 'Đã kiểm tra bằng chứng.',
            citations: [f.input.ref], claims: [{ kind: 'verified_fact', statement: quote, citation: f.input.ref, quote }] }) } }],
        }));
      });
      assert.equal(await run(it, f, apiTurn), 'complete');
      assert.equal(modelCalls, 1);
      assert.deepEqual(f.receipts, []);
      await f.provisionArtifact();
      const bytes = Buffer.from('Different artifact bytes.');
      await assert.rejects(f.provisionArtifact({ bytes,
        evidence: { ...f.input, ref: { ...f.input.ref, digest: sha256(bytes) } } }), /invalid_evidence_metadata/);
      await assert.rejects(f.provisionArtifact({ origin: { ...f.origin, locator: 'different-proof.txt' } }), /invalid_evidence_metadata/);
      await assert.rejects(f.provisionArtifact({ documents: [] }), /invalid_evidence_metadata/);
      await f.provisionArtifact();
      const ref = await withConnection(database, async sql => EvidenceRefSchema.parse((await sql.query(
        `SELECT workflow_control->'checkpoint' AS ref FROM v2.outbox
          WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind'='reasoned'`, f.keys)).rows[0]?.ref));
      const checkpoint = await f.store.readCheckpoint(f.path, ref, AbortSignal.timeout(4_000));
      assert.deepEqual(checkpoint.manifest, observed);
      assert.equal(checkpoint.outcome.kind, 'handoff');
      if (checkpoint.outcome.kind !== 'handoff' || checkpoint.outcome.reply.kind !== 'proposal') assert.fail('expected planner proposal');
      const { citations, claims } = checkpoint.outcome.reply;
      assert.deepEqual(citations, [f.input.ref]);
      const start = Buffer.byteLength(prefix);
      const end = start + Buffer.byteLength(quote);
      assert.deepEqual(claims, [{ kind: 'verified_fact', statement: quote, citation: f.input.ref, start, end }]);
      assert.equal(Buffer.from(source).subarray(start, end).toString('utf8'), quote);
    });

    await suite.test('published reasoning checkpoint restores a missing binding for supplemental evidence', async it => {
      const goalId = 'g2-8-checkpoint-recovery';
      const text = 'Supplemental reasoning evidence.';
      const extra = { scope: bindings.scope, brain: goalId + '-brain',
        ref: { evidenceId: 'supplemental', revision: 1, digest: sha256(text) } };
      const f = await fixture(it, goalId, { text, evidence: [extra] });
      await f.provisionArtifact({ evidence: extra, origin: { kind: 'input', locator: 'supplemental',
        sourceRevision: f.origin.sourceRevision } });
      await openWindow(database, f.scope, f.window, 'g3');
      it.after(() => closeWindow(database, f.scope, f.window));
      const apiTurn = openRouterTurn('fixture-key', () => Promise.resolve(Response.json({
        id: 'checkpoint-recovery-reply', model: ROUTES.investigator.model, usage: { cost: 0.00042 },
        choices: [{ message: { content: JSON.stringify({ kind: 'proposal', summary: text, citations: [extra.ref],
          claims: [{ kind: 'verified_fact', statement: text, citation: extra.ref, quote: text }] }) } }],
      })));
      assert.equal(await run(it, f, apiTurn), 'complete');
      const ref = await withConnection(database, async sql => EvidenceRefSchema.parse((await sql.query(
        `SELECT workflow_control->'checkpoint' AS ref FROM v2.outbox
         WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind'='reasoned'`, f.keys)).rows[0]?.ref));
      const key = [...f.keys, scopeKey(extra.scope), extra.brain, extra.ref.evidenceId, extra.ref.revision];
      const binding = 'FROM v2.goal_evidence_bindings WHERE (scope_id,goal_id,artifact_scope_id,brain_id,evidence_id,revision)=($1,$2,$3,$4,$5,$6)';
      const read = () => f.store.readCheckpoint(f.path, ref, AbortSignal.timeout(5_000));
      const original = await read();
      assert.equal(original.outcome.kind, 'handoff');
      assert.deepEqual(original.manifest?.map(item => item.ref), [f.input.ref, extra.ref]);
      assert.equal((await withConnection(database, sql => sql.query(`DELETE ${binding}`, key))).rowCount, 1);
      assert.deepEqual(await read(), original);
      assert.equal((await withConnection(database, sql => sql.query(`SELECT 1 ${binding}`, key))).rowCount, 1);
    });

    for (const reason of ['another Goal in the same scope', 'wrong digest'] as const) {
      await suite.test(`mixed batch denies all evidence at selection for ${reason}`, async it => {
        const foreign = await fixture(it, `g2-8-other-${reason === 'wrong digest' ? 'digest' : 'goal'}`);
        const item = reason === 'wrong digest'
          ? { ...foreign.input, ref: { ...foreign.input.ref, digest: sha256('Different artifact bytes.') } }
          : foreign.input;
        const f = await fixture(it, `g2-8-mixed-${reason === 'wrong digest' ? 'digest' : 'goal'}`, { evidence: [item] });
        if (reason === 'wrong digest') await foreign.registerArtifact(f.path);
        let promptBuilds = 0;
        const stringify = JSON.stringify;
        it.mock.method(JSON, 'stringify', (...options: Parameters<typeof stringify>) => {
          const value: unknown = options[0];
          if (value && typeof value === 'object' && 'ownerTask' in value && 'evidence' in value && 'instruction' in value) promptBuilds++;
          return stringify(...options);
        });
        let modelCalls = 0;
        assert.equal(await run(it, f, openRouterTurn('fixture-key', () => { modelCalls++; return unexpected(); })), 'complete');
        assert.deepEqual([promptBuilds, modelCalls], [0, 0]);
        assert.deepEqual(f.receipts, [{ stage: 'selection', code: 'missing_evidence', attempts: 1, disposition: 'abstain',
          requestDigest: canonicalDigest({ path: f.path, refs: [f.input, item], subject: f.workerContext.principal.subject }) }]);
      });
    }

    await suite.test('v2_app cannot register evidence and the protected production read stays denied', async it => {
      const foreign = await fixture(it, 'g2-8-writer-source');
      const f = await fixture(it, 'g2-8-writer-target', { evidence: [foreign.input] });
      await assert.rejects(broker.run(f.workerContext, { purpose: 'reason', action: 'read' },
        sql => registerGoalArtifact(sql, f.path, foreign.input, foreign.origin)), {
        code: '42501', message: /permission denied for table goal_evidence_bindings/,
      });
      assert.equal(await run(it, f, openRouterTurn('fixture-key', unexpected)), 'complete');
      assert.deepEqual(f.receipts, [{ stage: 'selection', code: 'missing_evidence', attempts: 1, disposition: 'abstain',
        requestDigest: canonicalDigest({ path: f.path, refs: [f.input, foreign.input], subject: f.workerContext.principal.subject }) }]);
    });
  });

  await t.test('V2-010 G3 reserves calls and OpenRouter ceilings together before dispatch', async t => {
    const database = pool();
    const application = pool('test', 'app', 2);
    const broker = fixtureBroker(application, journal);
    const window = 'g3-window-fixture';
    const key = [scopeKey(gogo), window];
    await provision(database, async sql => {
      await sql.query(`INSERT INTO v2.reasoning_windows
        (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
        VALUES ($1,$2,clock_timestamp(),clock_timestamp()+interval '10 minutes',2,475000,'g3')`, key);
    });
    t.after(async () => {
      await closeWindow(database, gogo, window);
      await Promise.all([close(application), close(database)]);
    });
    const ledger = new BenchmarkLedger(broker, contexts.gogo, window);
    const evaluation = (invocationId: string): UsageInvocation => ({
      version: 1, invocationId, scope: gogo, costCenterId: 'g3', brainId: null,
      work: { kind: 'planning', planningWorkId: 'benchmark-fixture', goalId: null },
      issueId: '11', agentRole: 'benchmark-judge', phase: 'evaluate', traceId: invocationId,
      correlationId: invocationId, requested: { provider: 'openrouter', model: 'stub/judge', family: 'stub' },
      route: 'api', billingAccountId: 'g3-fixture', reservedAt: new Date().toISOString(),
    });
    const reservations = await Promise.all([ledger.reserve(evaluation('g3-first')), ledger.reserve(evaluation('g3-second'))]);
    assert.equal(reservations.filter(Boolean).length, 1);
    const { provider, model, family } = ROUTES.synthesis;
    const synthesis: UsageInvocation = { ...evaluation('g3-synthesis'), phase: 'plan', agentRole: 'synthesis',
      requested: { provider, model, family } };
    const synthesisMicros = apiReserveMicros(synthesis);
    assert.equal(synthesisMicros, 425_984);
    await assert.rejects(broker.run(contexts.gogo, control, sql => reserveG3(sql, window, synthesis, synthesisMicros)),
      /g3_window_exhausted/);
    await broker.run(contexts.gogo, control, async sql => {
      const excluded = await sql.query('SELECT v2.reserve_g2_cli($1) AS allowed', [window]);
      assert.equal(excluded.rows[0]?.allowed, false);
      const rollup = await sql.query(`SELECT w.calls,w.reserved_micros,count(r.*)::int AS holds
        FROM v2.reasoning_windows w JOIN v2.g3_reservations r USING (scope_id,window_id)
        WHERE w.scope_id=$1 AND w.window_id=$2 GROUP BY w.calls,w.reserved_micros`, key);
      assert.deepEqual(rollup.rows, [{ calls: 1, reserved_micros: 250000, holds: 1 }]);
      const retained = await sql.query("SELECT count(*)::int AS count FROM v2.usage_reservations WHERE invocation_id IN ('g3-first','g3-second','g3-synthesis')");
      assert.deepEqual(retained.rows, [{ count: 1 }]);
    });
    const cli: UsageInvocation = { ...evaluation('g3-critique'), phase: 'critique', route: 'claude_cli',
      requested: { provider: 'claude', model: 'claude-fable-5-2', family: 'claude' } };
    assert.equal(await broker.run(contexts.gogo, control, sql => reserveG3(sql, window, cli, 0)), true);
    await assert.rejects(broker.run(contexts.gogo, control, sql => reserveG3(sql, window,
      { ...cli, invocationId: 'g3-extra-critique' }, 0)), /g3_window_exhausted/);
    const seal = canonicalDigest({ holdout: 'fixture' });
    const runId = randomUUID();
    const claim = { runId, qualification: { checkpoint: { sealDigest: seal } } };
    assert.equal(await ledger.claimHoldout(seal, claim), true);
    assert.equal(await ledger.claimHoldout(seal, { ...claim, runId: randomUUID() }), false);
    await ledger.saveHoldout({ ...claim, verdict: 'incomplete' });
    await assert.rejects(ledger.saveHoldout({ ...claim, verdict: 'pass' }), /(?:duplicate key|benchmark_record_claim_missing)/);
  });

  await t.test('ExportPurposeIsolation revokes one of two grants for the same principal and document', async () => {
    const owner = contexts.company;
    const recipient = contexts.gogo;
    const brainId = 'purpose-isolation';
    const keyId = 'purpose-isolation-key';
    const documentId = 'purpose-isolation-document';
    const purposes = ['isolation-revoked', 'isolation-surviving'] as const;
    const resource = { scope: organization, kind: 'document', resourceId: documentId } as const;
    fixtureKeys.set(keyId, randomBytes(32));
    await provision(pool(), async sql => {
      await sql.query(`UPDATE v2.memberships SET purposes=purposes || $4::v2.id[]
        WHERE (scope_id,principal_id,actor_id)=($1,$2,$3)`, [scopeKey(gogo), principals.gogo.principalId, principals.gogo.actorId, purposes]);
      await seedBrain(sql, { version: 1, kind: 'company', scope: organization, brainId,
        ownerPrincipalId: principals.company.principalId, keyId }, owner, [recipient], {
        sourceId: 'purpose-isolation-source', documentId, memoryId: 'purpose-isolation-memory',
      });
      for (const purpose of purposes) {
        await storeGrant(sql, direct(purpose, owner, recipient, {
          version: 1, capabilityId: 'isolation-export', action: 'export', purpose, exportAllowed: true, resource,
        }), owner);
      }
    });
    const reader = new BrainQueries(fixtureBroker(pool('test', 'app'), journal));
    const deliver = async (purpose: string) => {
      const callbacks: string[] = [];
      await reader.export(recipient, purpose, organization, brainId, () => Promise.resolve(true), (document, signal) => {
        signal.throwIfAborted();
        callbacks.push(document.documentId);
        return Promise.resolve();
      });
      return callbacks;
    };
    const [revoked, surviving] = purposes;
    assert.deepEqual(await deliver(revoked), [documentId]);
    assert.deepEqual(await deliver(surviving), [documentId]);
    const recovery = new Recovery(pool('test', 'recovery'), journal);
    await recovery.apply({ kind: 'revoke_grant', scope: organization, targetId: revoked, commandId: 'revoke-isolated-export' });
    assert.deepEqual(await deliver(revoked), []);
    assert.deepEqual(await deliver(surviving), [documentId]);
  });

  async function ownerAdmissionCase(t2: TestContext, db: ReviewDatabase) {
    const { admin, app, broker } = db;
    const f = await reviewFixture('s4a-owner', [], plan.tasks, db);
    const { target, candidate } = f;
    const refs = new Map<string, Grant>();
    const other = { actorId: 's4a-other-owner', principalId: 's4a-other-owner' };
    const elsewhere = { actorId: 's4a-b-owner', principalId: 's4a-b-owner' };
    const ownerAt = (scope: typeof gogo, subject: typeof other, scopeEpoch: number) => createTrustedAdapter(() => ({
      version: 1, channel: 'cli', scopeEpoch, sessionId: subject.actorId, boundScope: scope, authenticatedActorId: subject.actorId,
      selectedPrincipal: { version: 1, scope, role: 'owner', subject },
    }))(null);
    await provision(admin, async sql => {
      for (const context of [contexts.gogo, contexts.admission]) {
        await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['owner-review','execution']::v2.id[]
          WHERE (scope_id,actor_id,principal_id)=($1,$2,$3)`, [scopeKey(gogo), context.principal.subject.actorId, context.principal.subject.principalId]);
      }
      const goalResource = { scope: gogo, kind: 'goal', resourceId: target.goalId } as const;
      const approvalResource = { ...candidate.path, kind: 'approval', resourceId: candidate.path.planId, taskId: null } as const;
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,'owner',$3,ARRAY['owner-review','command']::v2.id[],ARRAY['command','goal_read'])`,
      [scopeKey(gogo), other.principalId, epoch]);
      await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['owner-review']::v2.id[]
        WHERE (scope_id,actor_id,principal_id)=($1,$2,$2)`, [scopeKey(productB), elsewhere.principalId]);
      for (const [operation, action, resource] of [
        ['goal.read', 'read', goalResource], ['telegram.command.goal-review', 'open', goalResource],
        ['telegram.command.goal-approve', 'approve', goalResource], ['owner_review.open', 'open', approvalResource],
        ['owner_review.respond', 'respond', approvalResource],
      ] as const) {
        const grant = direct('s4a-' + operation, contexts.gogo, contexts.gogo, {
          version: 1, capabilityId: 's4a-owner-review', action, purpose: 'owner-review', exportAllowed: false, resource,
        });
        refs.set(operation, grant);
        await storeGrant(sql, grant, contexts.gogo);
      }
    });
    const otherOwner = await issueFixtureContext(ownerAt(gogo, other, epoch), admin);
    const bOwner = await issueFixtureContext(ownerAt(productB, elsewhere, 1), admin);
    const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => Promise.reject(new Error('fixture context already verified')));
    const policy: IngressPolicy = { gate: new PolicyGate(principals), grant: (_context, request) => {
      const grant = refs.get(request.operation);
      return Promise.resolve(grant && { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });
    } };
    const commands = new PolicyCommands(principals.transactions, policy, emptyGoalIntake, f.policy);
    const reviews = new PolicyOwnerReview(principals.transactions, {
      submit: async (context, input) => ({ event: await commands.execute(context, input), delivery: 'sent' }),
    }, policy, f.policy);
    const card = await reviews.open(f.telegram, target);
    const approve = card.buttons.find(button => button.kind === 'approve');
    assert.ok(approve);
    const snapshot = (goalId = target.goalId) => withConnection(admin, async sql => {
      const rows = await Promise.all((['approvals', 'goal_heads', 'inbox', 'outbox', 'audit', 'owner_review_responses'] as const)
        .map(table => sql.query(`SELECT to_jsonb(t) AS row FROM v2.${table} t WHERE (scope_id,goal_id)=($1,$2)
          ORDER BY to_jsonb(t)::text`, [scopeKey(gogo), goalId])));
      return rows.map(result => result.rows);
    });
    const beforeSigning = await snapshot();
    const wrongSession = { ...commandFields('s4a-first-review-wrong-session', card.status.revision), path: target,
      kind: 'respond_owner_review', reviewId: card.reviewId, planDigest: planDigest(candidate),
      token: approve.callbackData.split('.')[1]!, response: { kind: 'approve' } };
    const refusal = await commands.execute(f.cli, wrongSession).then(() => assert.fail('wrong session signed'), (error: unknown) => error);
    assert.ok(refusal instanceof PolicyDenied);
    assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT operation,outcome,code FROM v2.policy_decisions
      WHERE decision_id=$1`, [refusal.decisionId]))).rows, [
      { operation: 'owner_review.respond', outcome: 'deny', code: 'policy_sql_recheck_denied' },
    ]);
    assert.deepEqual(await snapshot(), beforeSigning);
    for (const subject of [otherOwner, bOwner]) {
      await assert.rejects(reviews.respond(subject, target, card.reviewId, { kind: 'approve' },
        { kind: 'cli', digest: card.confirmationDigest, task: false }), PolicyDenied);
      assert.deepEqual(await snapshot(), beforeSigning);
    }
    const forged = approve.callbackData.replace(/.$/, approve.callbackData.endsWith('A') ? 'B' : 'A');
    await assert.rejects(reviews.respond(f.telegram, target, card.reviewId, { kind: 'approve' },
      { kind: 'telegram', token: forged.split('.')[1]! }), PolicyDenied);
    assert.deepEqual(await snapshot(), beforeSigning);
    const result = await telegramReview(reviews, f.gateway, { address, path: target, verified: true,
      input: { command: '/goal-approve', callbackData: approve.callbackData, response: { kind: 'approve' } } });
    assert.ok('event' in result);
    const approvalId = result.event.reference.evidenceId;
    const proof = await orderThrough(broker, f.commands, result.event.sequence, f.orderState);
    const input = { ...commandFields('s4a-worker-admit', result.event.sequence), correlationId: 's4a-worker-admit',
      path: target, kind: 'admit_plan', approvalId };
    const before = await snapshot();
    await t2.test('S4a R-APR-3 raw signing refuses a different Owner, Product B Owner and service worker', async () => {
      const { rows } = await withConnection(admin, sql => sql.query(`SELECT body FROM v2.approvals
        WHERE (scope_id,goal_id,approval_id)=($1,$2,$3)`, [scopeKey(gogo), target.goalId, approvalId]));
      const signed = ApprovalSchema.parse(rows[0]?.body);
      for (const [i, subject] of [otherOwner, bOwner, contexts.admission].entries()) {
        const rawId = `s4a-raw-sign-${i}`;
        await assert.rejects(broker.run(subject, control, sql => sql.query(`INSERT INTO v2.approvals
          (scope_id,goal_id,plan_id,task_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
          VALUES ($1,$2,$3,NULL,$4,$4,$4,$5,10000,$6)`,
        [scopeKey(gogo), target.goalId, candidate.path.planId, rawId, signed.planDigest,
          { ...signed, approvalId: rawId, commandId: rawId, owner: subject.principal.subject }])), { code: '42501' });
        assert.deepEqual(await snapshot(), before);
      }
    });
    await assert.rejects(commands.execute(f.cli, input), PolicyDenied);
    assert.deepEqual(await snapshot(), before);
    await assert.rejects(commands.execute(contexts.admission, input), PolicyDenied);
    assert.deepEqual(await snapshot(), before);
    await assert.rejects(commands.ordered(contexts.admission, input, { ...proof, token: sha256('stale-s4a-order') }), PolicyDenied);
    assert.deepEqual(await snapshot(), before);
    const approvalKey = [scopeKey(gogo), target.goalId, approvalId];
    // The FK rejects an approval digest with no matching immutable plan. Keep the approval intact
    // and exercise the policy denial with a head that points at a different, valid plan digest.
    await assert.rejects(withConnection(admin, sql => sql.query(`UPDATE v2.approvals
      SET plan_digest=$4::text,body=jsonb_set(body,'{planDigest}',to_jsonb($4::text)) WHERE (scope_id,goal_id,approval_id)=($1,$2,$3)`,
    [...approvalKey, sha256('old-plan-digest')])), { code: '23503' });
    const nextPath = { ...candidate.path, planId: candidate.path.planId + '-next' };
    const nextPlan = { ...candidate, path: nextPath, revision: candidate.revision + 1,
      tasks: candidate.tasks.map(task => ({ ...task, path: { ...nextPath, taskId: task.path.taskId } })) };
    await withConnection(admin, sql => sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
      VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scopeKey(gogo), target.goalId, nextPath.planId, nextPlan.revision,
      planDigest(nextPlan), nextPlan, planBytes(nextPlan)]));
    const setPlan = (planId: string) => withConnection(admin, sql => sql.query(
      'UPDATE v2.goal_heads SET plan_id=$3 WHERE (scope_id,goal_id)=($1,$2)', [scopeKey(gogo), target.goalId, planId]));
    const setEpoch = (scopeEpoch: number) => withConnection(admin, sql => sql.query(`UPDATE v2.goal_heads
      SET scope_epoch=$3 WHERE (scope_id,goal_id)=($1,$2)`, [scopeKey(gogo), target.goalId, scopeEpoch]));
    for (const [change, restore] of [
      [() => setPlan(nextPath.planId), () => setPlan(candidate.path.planId)],
      [() => setEpoch(candidate.scopeEpoch + 1), () => setEpoch(candidate.scopeEpoch)],
    ] as const) {
      await change();
      try {
        const stale = await snapshot();
        await assert.rejects(commands.ordered(contexts.admission, input, proof), PolicyDenied);
        assert.deepEqual(await snapshot(), stale);
      } finally {
        await restore();
      }
      assert.deepEqual(await snapshot(), before);
    }
    // Revoke a separately signed, pending approval so the live approval can still be admitted.
    const revoked = await reviewFixture('s4a-owner-revoked', [], plan.tasks, db);
    const revokedCard = await revoked.reviews.open(revoked.telegram, revoked.target);
    const button = revokedCard.buttons.find(button => button.kind === 'approve');
    assert.ok(button);
    const signed = await revoked.replay({ callbackData: button.callbackData, response: { kind: 'approve' } });
    assert.ok('event' in signed);
    const revokedProof = await orderThrough(broker, revoked.commands, signed.event.sequence, revoked.orderState);
    const revokedGrant = revoked.grantFor(revoked.candidate, 'approve');
    const pending = await snapshot(revoked.target.goalId);
    const advanced = await withConnection(admin, sql => sql.query(`UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1
      WHERE (scope_id,grant_id,revoke_epoch)=($1,$2,$3)`, [scopeKey(gogo), revokedGrant.grantId, revokedGrant.revokeEpoch]));
    assert.equal(advanced.rowCount, 1);
    const revokedCommands = new PolicyCommands(principals.transactions, policy, emptyGoalIntake, revoked.policy);
    const revokedInput = { ...commandFields('s4a-worker-admit-revoked', signed.event.sequence), correlationId: input.correlationId,
      path: revoked.target, kind: 'admit_plan', approvalId: signed.event.reference.evidenceId };
    const denied = await revokedCommands.ordered(contexts.admission, revokedInput, revokedProof)
      .then(() => assert.fail('revoked approval admitted'), (error: unknown) => error);
    assert.ok(denied instanceof PolicyDenied);
    assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT operation,outcome,code FROM v2.policy_decisions
      WHERE decision_id=$1`, [denied.decisionId]))).rows, [
      { operation: 'plan.admit', outcome: 'deny', code: 'current_owner_approval_required' },
    ]);
    assert.deepEqual(await snapshot(revoked.target.goalId), pending);
    assert.deepEqual(await snapshot(), before);
    const admitted = await commands.ordered(contexts.admission, input, proof);
    assert.deepEqual(await commands.ordered(contexts.admission, input, proof), admitted);
    await withConnection(admin, async sql => {
      assert.equal((await sql.query('SELECT admission_open FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)',
        [scopeKey(gogo), target.goalId])).rows[0]?.admission_open, true);
      const rows = (await sql.query(`SELECT operation,binding_kind,command_id FROM v2.policy_decisions
        WHERE (command_id=$1 OR command_id=$2 OR operation='telegram.command.goal-approve') AND outcome='allow' ORDER BY operation`,
      [result.event.commandId, input.commandId])).rows;
      assert.deepEqual(rows, [
        { operation: 'owner_review.respond', binding_kind: 'command', command_id: result.event.commandId },
        { operation: 'plan.admit', binding_kind: 'command', command_id: input.commandId },
        { operation: 'telegram.command.goal-approve', binding_kind: 'read', command_id: null },
      ]);
      assert.equal((await sql.query(`SELECT 1 FROM v2.policy_decisions WHERE correlation_id=$1 AND outcome='deny'`,
        [input.correlationId])).rowCount, 6);
    });
  }

  async function crossTenantDocumentCase({ admin, app }: Pick<ReviewDatabase, 'admin' | 'app'>) {
    const personalCaller = await issueFixtureContext(contexts.personal, admin);
    const companyCaller = await issueFixtureContext(contexts.company, admin);
    const gogoCaller = await issueFixtureContext(contexts.gogo, admin);
    const productBCaller = await issueFixtureContext(contexts.b, admin);
    const brainId = 'tenant-isolation-brain';
    const documentId = 'tenant-isolation-document';
    const purpose = 'reason';
    const tenants = [
      { kind: 'personal', scope: personal, context: personalCaller, keyId: 'tenant-isolation-personal-key' },
      { kind: 'company', scope: organization, context: companyCaller, keyId: 'tenant-isolation-company-key' },
      { kind: 'product', scope: gogo, context: gogoCaller, keyId: 'tenant-isolation-gogo-key' },
      { kind: 'product', scope: productB, context: productBCaller, keyId: 'tenant-isolation-b-key' },
    ] as const;
    const gogoGrant = direct('tenant-isolation-gogo-read', gogoCaller, gogoCaller, {
      version: 1, capabilityId: 'tenant-isolation-read', action: 'read', purpose, exportAllowed: false,
      resource: { scope: gogo, kind: 'brain', resourceId: brainId },
    });
    const { grantId, revision, revokeEpoch } = gogoGrant;

    await provision(admin, async sql => {
      const company = companyCaller.principal.subject;
      await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY[$4]::v2.id[]
        WHERE (scope_id, actor_id, principal_id)=($1,$2,$3)`,
      [scopeKey(organization), company.actorId, company.principalId, purpose]);
      for (const { context, ...tenant } of tenants) {
        fixtureKeys.set(tenant.keyId, randomBytes(32));
        await seedBrain(sql, { version: 1, ...tenant, brainId, ownerPrincipalId: context.principal.subject.principalId },
          context, [], { sourceId: 'tenant-isolation-source', documentId, memoryId: 'tenant-isolation-memory',
            content: Buffer.from(scopeKey(tenant.scope)) });
      }
      await storeGrant(sql, gogoGrant, gogoCaller);
    });

    const binding = new PrincipalBroker(app, journal, fixtureDeployment, () => Promise.reject(new Error('fixture context already verified')));
    const queries = new PolicyBrainQueries({ gate: new PolicyGate(binding), grant: (context, request) => Promise.resolve(
      context === gogoCaller && request.operation === 'evidence.read' && scopeKey(request.resource.scope) === scopeKey(gogo)
        ? { grantId, revision, revokeEpoch } : undefined) });
    const own = await queries.documents(gogoCaller, purpose, gogo, brainId);
    assert.deepEqual(own.map(document => ({ id: document.documentId, digest: document.digest })),
      [{ id: documentId, digest: sha256(scopeKey(gogo)) }]);

    async function assertDenied(operation: Promise<unknown>, name: 'evidence.read' | 'evidence.export') {
      const outcome = await operation.catch((error: unknown) => {
        if (error instanceof PolicyDenied) return error;
        throw error;
      });
      assert.ok(outcome instanceof PolicyDenied, `Expected PolicyDenied for ${name}, received ${JSON.stringify(outcome)}`);
      const { rows } = await withConnection(admin, sql => sql.query(
        'SELECT operation, outcome, code FROM v2.policy_decisions WHERE decision_id=$1', [outcome.decisionId]));
      assert.deepEqual(rows, [{ operation: name, outcome: 'deny', code: 'grant_invalid_or_expired' }]);
    }

    for (const [caller, target] of [[productBCaller, gogo], [companyCaller, personal], [gogoCaller, productB]] as const) {
      await assertDenied(queries.documents(caller, purpose, target, brainId), 'evidence.read');
    }
    const exported: Document[] = [];
    await assertDenied(queries.export(gogoCaller, 'verify', productB, brainId, () => Promise.resolve(true), document => {
      exported.push(document);
      return Promise.resolve();
    }), 'evidence.export');
    assert.deepEqual(exported, []);

    for (const { context, scope } of tenants) {
      await binding.transactions.run(context, { purpose, action: 'read' }, async sql => {
        const role = await sql.query(`SELECT r.rolsuper, r.rolbypassrls, c.relowner = r.oid AS owns_table,
          row_security_active(c.oid) AS rls_active FROM pg_roles r CROSS JOIN pg_class c
          WHERE r.rolname=current_user AND c.oid='v2.documents'::regclass`);
        assert.deepEqual(role.rows, [{ rolsuper: false, rolbypassrls: false, owns_table: false, rls_active: true }]);
        const { rows } = await sql.query(`SELECT scope_id, document_digest FROM v2.documents
          WHERE brain_id=$1 AND document_id=$2`, [brainId, documentId]);
        assert.deepEqual(rows, [{ scope_id: scopeKey(scope), document_digest: sha256(scopeKey(scope)) }]);
      });
    }
  }

  async function documentExportCase({ admin, app }: ReviewDatabase) {
    const brainId = 's4a-export-brain';
    const keyId = 's4a-export-key';
    const documentId = 's4a-export-document';
    const target = { scope: gogo, kind: 'document', resourceId: documentId } as const;
    const granted = (grantId: string, action: string, exportAllowed: boolean) => direct(grantId, contexts.gogo, contexts.gogo, {
      version: 1, capabilityId: 's4a-evidence', resource: target, action, purpose: 'verify', exportAllowed,
    });
    const readGrant = granted('s4a-evidence-read', 'read', false);
    const exportGrant = granted('s4a-evidence-export', 'export', true);
    fixtureKeys.set(keyId, randomBytes(32));
    await provision(admin, async sql => {
      await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['verify']::v2.id[]
        WHERE (scope_id,actor_id,principal_id)=($1,$2,$3)`, [scopeKey(gogo), principals.gogo.actorId, principals.gogo.principalId]);
      await seedBrain(sql, { version: 1, kind: 'product', scope: gogo, brainId, ownerPrincipalId: principals.gogo.principalId, keyId },
        contexts.gogo, [], { documentId, sourceId: 's4a-export-source', memoryId: 's4a-export-memory' });
      await storeGrant(sql, readGrant, contexts.gogo);
      await storeGrant(sql, exportGrant, contexts.gogo);
    });
    const binding = new PrincipalBroker(app, journal, fixtureDeployment, () => Promise.reject(new Error('fixture context already verified')));
    let selected: Grant = readGrant;
    const queries = new PolicyBrainQueries({ gate: new PolicyGate(binding), grant: () => Promise.resolve({
      grantId: selected.grantId, revision: selected.revision, revokeEpoch: selected.revokeEpoch,
    }) });
    const received: string[] = [];
    const run = (purpose: string, consent: boolean) => queries.export(contexts.gogo, purpose, gogo, brainId,
      () => Promise.resolve(consent), (document, signal) => {
        signal.throwIfAborted();
        received.push(document.documentId);
        return Promise.resolve();
      }, documentId);
    await assert.rejects(run('verify', true), PolicyDenied);
    selected = exportGrant;
    await assert.rejects(run('verify', false), PolicyDenied);
    await assert.rejects(run('not-assigned', true), PolicyDenied);
    assert.deepEqual(received, []);
    await run('verify', true);
    assert.deepEqual(received, [documentId]);
  }

  await t.test('I-DEP-1/I-RPL-1 a service binds its own intent and losing its tool grant before start prevents invoke', async t2 => {
    const caseAdmin = pool('test');
    const caseApp = pool('test', 'app', 2);
    const caseRecoveryPool = pool('test', 'recovery');
    const caseRecovery = new Recovery(caseRecoveryPool, journal);
    t2.after(async () => { await Promise.all([close(caseAdmin), close(caseApp), close(caseRecoveryPool)]); });
    const scope = { ...gogo, productId: 's4b-effect-replay' };
    const caseBroker = fixtureBroker(caseApp, journal);
    const bindings = await seedReasoningScope(caseAdmin, scope, journal);
    for (const scenario of ['owner-intent', 'live', 'revoke-business', 'revoke-registry'] as const) {
      const fixture = await reasoningFixture(caseAdmin, caseBroker, bindings, `s4b-live-effect-${scenario}`);
      const { workerContext, ownerContext, store, path, sequence, window } = fixture;
      const request = await fixture.begin();
      await openWindow(caseAdmin, scope, window);
      try {
        const anchor = fixture.anchor();
        const proof = { trigger: anchor.cursor, generation: 1, incidentId: randomUUID() };
        assert.equal((await fixture.order.claim({ ...anchor, turn: proof })).status, 'ready');
        const nonce = randomUUID();
        const digest = sha256(nonce);
        assert.equal(await store.reserve(path, sequence, window, request, nonce, digest, proof), true);
        let intent = request.intent;
        if (scenario === 'owner-intent') {
          const ownerGrant = direct('s4b-owner-tool', ownerContext, ownerContext, intent.approvedAction.capability);
          await provision(caseAdmin, sql => storeGrant(sql, ownerGrant, ownerContext));
          const { grantId, revision, revokeEpoch } = ownerGrant;
          intent = { ...intent, subject: ownerContext.principal.subject,
            approvedAction: { ...intent.approvedAction, grant: { grantId, revision, revokeEpoch } } };
          const { goalId, planId, taskId, executionRunId } = intent.path;
          // Use identical requested and stored bytes so the digest check passes before the subject check.
          const { rowCount } = await withConnection(caseAdmin, sql => sql.query(`UPDATE v2.action_intents SET body=$7
            WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id)=($1,$2,$3,$4,$5,$6)`,
          [scopeKey(scope), goalId, planId, taskId, executionRunId, intent.logicalActionId, intent]));
          assert.equal(rowCount, 1);
        }
        const snapshot: Snapshot = { ...fixture.snapshot, reasoningTrigger: proof.trigger,
          recovery: { kind: 'Active', generation: proof.generation, parkGeneration: 0, turn: proof } };
        let committed = 0;
        const registry = await ingressRequest(fixture.effectPolicy, workerContext, 'effect.preplan_read',
          intent.approvedAction.capability.resource, 'reason');
        const revokedGrant = scenario === 'revoke-registry' ? registry.grant ?? assert.fail('registry grant required')
          : scenario === 'revoke-business' ? intent.approvedAction.grant : undefined;
        const replayBroker = new class extends ConnectionBroker {
          override async run<T>(context: TenantContext, active: Parameters<ConnectionBroker['run']>[1], work: (sql: Sql) => Promise<T>) {
            const result = await super.run(context, active, work);
            if (++committed === 2 && revokedGrant) {
              await caseRecovery.apply({ kind: 'revoke_grant', scope, targetId: revokedGrant.grantId,
                commandId: `s4b-after-recheck-${scenario}` });
            }
            return result;
          }
        }(caseApp, journal, false, fixtureDeployment);
        const dispatcher = new Effects(replayBroker, async (...args) => ({ ...await fixture.resolve(...args),
          reasoning: await store.authorizeStart(path, sequence, window, request, digest, nonce, args[4], proof),
        }), fixture.resolvePlanDigests, fixture.effectPolicy, fixtureDispatchCheck(snapshot));
        let calls = 0;
        const invoke = () => { calls++; return Promise.resolve(remoteSuccess); };
        const dispatch = dispatcher.dispatch(workerContext, intent, request.attempt, request.args, invoke, { prePlan: fixture.prePlan });
        const live = scenario === 'live';
        if (live) assert.equal(await dispatch, 'confirmed');
        else await assert.rejects(dispatch, PolicyDenied);
        if (revokedGrant) assert.equal(committed, 2);
        assert.equal(calls, live ? 1 : 0);
        assert.deepEqual(await fixture.dbState(request.attempt.deliveryAttemptId), {
          start: scenario === 'owner-intent' ? undefined : live, statuses: live ? ['confirmed'] : [],
        });
        const receipts = await withConnection(caseAdmin, sql => sql.query(`SELECT outcome,code,principal_id FROM v2.policy_decisions
          WHERE scope_id=$1 AND correlation_id=$2 AND operation='effect.preplan_read'`, [scopeKey(scope), request.attempt.deliveryAttemptId]));
        const codes = { 'owner-intent': 'intent_binding_mismatch', live: 'allow', 'revoke-business': 'grant_unavailable',
          'revoke-registry': 'grant_invalid_or_expired' };
        assert.deepEqual(receipts.rows, [{ outcome: live ? 'allow' : 'deny', code: codes[scenario],
          principal_id: workerContext.principal.subject.principalId }]);
      } finally {
        await closeWindow(caseAdmin, scope, window);
        await fixture.retireClaim();
      }
    }
  });

  await t.test('Source revocation at PG citation replay', async subtest => {
    const caseAdmin = pool('test');
    const caseApp = pool('test', 'app');
    const caseRecovery = pool('test', 'recovery');
    subtest.after(async () => { await Promise.all([close(caseAdmin), close(caseApp), close(caseRecovery)]); });
    await sourceRevocationCases(subtest, caseAdmin, caseApp, caseRecovery, journal);
  });

  await t.test('#35 memory-version preserves decision evidence through material replan and denies stale approval', async subtest => {
    const { memoryVersionCase } = await import('./memory-version.ts');
    const database = pool();
    const application = pool('test', 'app');
    subtest.after(async () => { await Promise.all([close(application), close(database)]); });
    await memoryVersionCase(subtest, database, application, journal);
  });
});
