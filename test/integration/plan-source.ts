import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import type { TestContext } from 'node:test';
import { goalArtifactCollector, provisionGoalArtifact } from '../../src/context/artifacts.ts';
import type { GoalArtifact, GoalArtifactAccess } from '../../src/context/artifacts.ts';
import { provenanceManifest } from '../../src/context/collection.ts';
import type { ScopedEvidence } from '../../src/context/collection.ts';
import { planDigest, sha256 } from '../../src/contracts/digests.ts';
import type { PlanVersion, ReplanDecision } from '../../src/contracts/domain.ts';
import type { Document, GrantRef } from '../../src/contracts/expansion.ts';
import type { ReplanEvidence } from '../../src/contracts/replan.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { ProductSchema } from '../../src/contracts/scope.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { Commands, lockGoal } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority, Sql } from '../../src/persistence/postgres.ts';
import { gogo, grant, grantAuthority, planAuthority } from '../contracts/fixtures.ts';
import { fixtureReview, seedPlanCritique } from '../fixtures/critique.ts';
import { assumption, checkEnvironment, materialUnknown, sourceBytes, sourceInstallation, sourceRepository, sourceRevision, successorDraft, successorPlanning } from '../fixtures/plan-source.ts';
import { LegacyCommandsFixture } from '../fixtures/legacy-ingress.ts';
import { fixtureBroker, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { seedReasoningScope } from './reasoning-fixture.ts';
import { fields, goalFor } from './temporal-fixture.ts';

export async function planSourceCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  await t.test('plan-source prepares a successor from Goal-bound PM evidence', async () => {
    const scope = { ...gogo, productId: 'plan-source' };
    const { ownerContext } = await seedReasoningScope(admin, scope, journal);
    const owner = ownerContext.principal.subject;
    const target = { scope, goalId: 'plan-source-main' };
    const foreign = { scope, goalId: 'plan-source-foreign' };
    const parentPath = { ...target, planId: 'plan-a' };
    const sample = planAuthority();
    const parent: PlanVersion = { ...sample.plan, path: parentPath, revision: 2,
      tasks: sample.plan.tasks.map(task => ({ ...task, path: { ...parentPath, taskId: task.path.taskId }, allowedActions: [] })) };
    const trigger: ReplanEvidence = {
      kind: 'owner_constraint', path: parentPath, planDigest: planDigest(parent), taskIds: [parent.tasks[0]!.path.taskId],
      source: { evidenceId: 'owner-request', revision: 1, digest: sha256('Require CSV export with UTF-8 encoding') },
    };
    const decision = {
      version: 1, impact: 'material', reason: 'dod', path: parentPath, beforeDigest: planDigest(parent),
      expectedRevision: 3, scopeEpoch: parent.scopeEpoch, decisionId: 'prepare-b', replacementPlanId: 'plan-b',
      affectedTaskIds: trigger.taskIds, evidence: [trigger.source], previousApprovalId: null, findingIds: [],
    } satisfies ReplanDecision;
    const replanGrant = { ...grant(owner, { version: 1, capabilityId: 'prepare-b', action: 'apply_replan',
      purpose: 'planning', exportAllowed: false, resource: { scope, kind: 'plan', resourceId: parentPath.planId } },
    'prepare-b', scope), kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z' };
    const broker = fixtureBroker(app, journal);
    const planning = successorPlanning();
    const createCommands = new LegacyCommandsFixture(broker);
    for (const path of [target, foreign]) {
      await createCommands.execute(ownerContext, { ...fields(path, 'create', 0), kind: 'create_goal', goal: goalFor(path) });
    }

    const otherBytes = Buffer.from('The fallback writer supports plain text only.\n');
    const { artifactAccess, collector, decrypt, refs: [input, other] } = await provisionPlanSources(admin, app, journal, ownerContext, [
      { path: target, evidenceId: 'export-source', bytes: sourceBytes },
      { path: foreign, evidenceId: 'foreign-source', bytes: otherBytes },
    ]);
    assert.ok(input && other);
    await provision(admin, sql => storeGrant(sql, replanGrant, ownerContext));
    const authority: CommandAuthority = {
      resolvePlanDigests: (_context, path) => Promise.resolve({
        effectiveConfigDigest: parent.effectiveConfigDigest, grantSnapshotDigest: parent.grantSnapshotDigest,
        budgetPolicyDigest: parent.budgetPolicyDigest, ...(path.planId === parentPath.planId && { review: fixtureReview(parentPath)! }),
      }),
      resolveDecision: () => assert.fail('no Owner approval'),
      readReplanEvidence: () => Promise.resolve(trigger),
      resolveReplan: (_context, id, live) => {
        assert.equal(id, decision.decisionId);
        return Promise.resolve({
          version: 1, live, trustedDecision: decision, findings: [], priorApproval: null, provenEquivalent: [],
          grants: { ...grantAuthority([replanGrant]), denyWatermark: 0, replayedDenyWatermark: 0 },
          authorization: { capability: replanGrant.capability, grant: {
            grantId: replanGrant.grantId, revision: replanGrant.revision, revokeEpoch: replanGrant.revokeEpoch,
          } },
        });
      },
      resolveSuccessor: (_context, live, id) => {
        assert.deepEqual(live.plan.path, parentPath);
        assert.equal(id, decision.replacementPlanId);
        return Promise.resolve({ planning, artifactAccess, decrypt });
      },
      validateReplanEvidence: () => Promise.resolve(),
    };
    const setup = new LegacyCommandsFixture(broker, authority);
    await seedPlanCritique(admin, ownerContext, parent);
    await setup.execute(ownerContext, { ...fields(target, 'publish', 1), kind: 'publish_plan', plan: parent });
    await setup.execute(ownerContext, { ...fields(target, 'trigger', 2), kind: 'record_replan_evidence', source: trigger.source });

    const commands = new Commands(broker, artifactAccess.policy, emptyGoalIntake, authority);
    const command = { ...fields(target, 'prepare', 3), kind: 'apply_replan', decision, replacement: null };
    const readHead = () => broker.run(ownerContext, { purpose: 'command', action: 'read' }, sql => lockGoal(sql, target));
    const head = await readHead();
    assert.equal(head.plan_id, parentPath.planId);
    assert.equal(head.admission_open, false);
    const prepare = (draft: unknown = successorDraft(input.ref), refs: ScopedEvidence[] = [input]) =>
      commands.prepareReplan(ownerContext, command, { draft, refs });
    const prepared = await prepare();
    assert.deepEqual(prepared.path, { ...target, planId: decision.replacementPlanId });
    assert.equal(prepared.revision, head.revision + 1);
    assert.equal(prepared.scopeEpoch, head.scope_epoch + 1);
    assert.deepEqual(prepared.planning.parent, { planId: parentPath.planId, revision: parent.revision, digest: planDigest(parent) });
    assert.deepEqual(prepared.planning.author, planning.author);
    assert.equal(prepared.planning.interpretation, successorDraft(input.ref).interpretation);
    assert.deepEqual(prepared.evidence, [input.ref]);
    const manifest = await collector.use(ownerContext, target, [input], 'citation', new AbortController().signal, provenanceManifest);
    assert.deepEqual(prepared.planning.provenance, manifest);
    assert.deepEqual(prepared.planning.assumptions, [assumption]);
    assert.deepEqual(prepared.planning.replan?.triggers, [trigger]);
    assert.deepEqual(prepared.tasks.map(({ path, dependencies }) => [path.taskId, dependencies]),
      [['implement-export', []], ['verify-export', ['implement-export']]]);
    for (const task of prepared.tasks) {
      const binding = prepared.planning.checks.find(check => check.taskId === task.path.taskId)!.bindings[0]!;
      const catalog = planning.repositories[0]!;
      const check = catalog.checks.find(check => check.dod.dodId === binding.dodId)!;
      assert.ok(check.dod.assertion);
      assert.equal(check.dod.evidenceRequired, true);
      assert.deepEqual(task.dod, [check.dod]);
      assert.equal(binding.commandId, check.commandId);
      assert.deepEqual(binding.owner, check.owner);
      assert.equal(binding.environmentId, checkEnvironment);
      assert.deepEqual(task.commands, catalog.commands.filter(command => command.commandId === check.commandId));
      assert.ok(task.commands[0]?.argv[0]);
      assert.deepEqual(task.evidence, [input.ref]);
    }
    assert.deepEqual(await commands.prepareReplan(ownerContext, { ...command, replacement: prepared }), prepared);
    assert.deepEqual(await readHead(), head);

    const cycle = successorDraft(input.ref);
    cycle.tasks[0]!.dependencies = ['verify-export'];
    const missingCheck = successorDraft(input.ref);
    missingCheck.tasks[1]!.checks = ['outside-catalog'];
    const unknown = successorDraft(input.ref);
    unknown.claims.push(materialUnknown);
    const wrongDigest = { ...input, ref: { ...input.ref, digest: sha256(otherBytes) } };
    for (const [draft, refs, error] of [
      [{ ...successorDraft(input.ref), tasks: null }, [input], /invalid_planner_output/],
      [cycle, [input], /wrong_task_parent_or_invalid_dag/],
      [missingCheck, [input], /unmeasurable_plan_dod/],
      [unknown, [input], /unresolved_material_plan_input/],
      [successorDraft(input.ref), [other], /missing_evidence/],
      [successorDraft(input.ref), [wrongDigest], /missing_evidence/],
    ] as const) {
      await assert.rejects(prepare(draft, [...refs]), error);
      assert.deepEqual(await readHead(), head);
    }
  });
}

type PlanSource = { path: GoalPath; evidenceId: string; bytes: Buffer };

export async function provisionPlanSources(admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority,
  ownerContext: TenantContext,
  sources: readonly PlanSource[], workerContext?: TenantContext) {
  const { artifacts, encryption, ...fixture } = await preparePlanSources(admin, app, journal, ownerContext, sources, workerContext);
  for (const artifact of artifacts) await provisionGoalArtifact(admin, encryption, artifact);
  return fixture;
}

export async function preparePlanSources(admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority,
  ownerContext: TenantContext,
  sources: readonly PlanSource[], workerContext?: TenantContext) {
  const owner = ownerContext.principal.subject;
  const scope = ProductSchema.parse(ownerContext.principal.scope);
  const brain = { version: 1, kind: 'product', scope, brainId: 'fixture', ownerPrincipalId: owner.principalId,
    keyId: `plan-source-${randomUUID()}` };
  const origin = { kind: 'file', repositoryId: sourceRepository, installationId: sourceInstallation,
    sourceRevision, locator: 'src/export.ts' } as const;
  const gate = new PolicyGate(new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('verified context')));
  const accessGrants = new Map<string, GrantRef>();
  const artifactAccess: GoalArtifactAccess = {
    recovery: { pool: admin, origin: () => Promise.resolve(origin) },
    purposes: { read: 'reason', export: 'verify' }, receipt: () => {}, consent: () => Promise.resolve(true),
    policy: { gate, grant: (context, request) =>
      Promise.resolve(accessGrants.get(context.principal.subject.principalId + '/' + request.operation)) },
  };
  const readers = workerContext ? [ownerContext, workerContext] : [ownerContext];
  const encryptionKey = randomBytes(32);
  const encryption = new ArtifactEncryption(() => Promise.resolve(encryptionKey));
  const bindSources = (sources: readonly PlanSource[]) => sources.map(({ path, evidenceId, bytes }) => {
    const ref = { evidenceId, revision: 1, digest: sha256(bytes) };
    const evidence = { scope: path.scope, brain: brain.brainId, ref };
    const document: Document = {
      version: 1, scope, brainId: brain.brainId, documentId: ref.evidenceId, digest: ref.digest, classification: 'private',
      source: { version: 1, scope, brainId: brain.brainId, sourceId: ref.evidenceId, sourceRevision,
        digest: ref.digest, aclRevision: 1, collectorPrincipalId: owner.principalId, observedAt: '2026-01-01T00:00:00Z' },
      freshUntil: '2999-01-01T00:00:00Z',
    };
    return { path, evidence, bytes, origin, keyId: brain.keyId, document };
  });
  const storeDocuments = async (sql: Sql, bound: ReturnType<typeof bindSources>) => {
    const key = [scopeKey(scope), brain.brainId];
    for (const { document: doc } of bound) {
      await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [...key, doc.source.sourceId, sourceRevision, doc.source]);
      await sql.query(`INSERT INTO v2.documents
        (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
        VALUES ($1,$2,$3,$3,$4,1,1,$5,$6,1)`, [...key, doc.documentId, sourceRevision, doc.freshUntil, doc]);
      for (const { principal: { subject } } of readers) {
        await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$1,$4,$5,1,true)', [...key, doc.source.sourceId, subject.principalId, subject.actorId]);
        await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$1,$4,$5,1,true)', [...key, doc.documentId, subject.principalId, subject.actorId]);
      }
    }
  };
  const preparedArtifacts = (bound: ReturnType<typeof bindSources>) => {
    const artifacts: GoalArtifact[] = bound.map(({ document, ...artifact }) => ({ ...artifact, documents: [{ document, revision: 1 }] }));
    return { artifacts, refs: bound.map(({ evidence }) => evidence) };
  };
  const bound = bindSources(sources);
  await provision(admin, async sql => {
    const key = [scopeKey(scope), brain.brainId];
    await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
      [...key, owner.principalId, brain.keyId, brain]);
    await storeDocuments(sql, bound);
    for (const { principal: { subject } } of readers) {
      for (const action of ['read', 'export'] as const) {
        const grantId = 'plan-source-' + subject.principalId + '-' + action;
        const entry = { ...grant(subject, { version: 1, capabilityId: grantId, action,
          purpose: artifactAccess.purposes[action], exportAllowed: action === 'export',
          resource: { scope, kind: 'brain', resourceId: brain.brainId } }, grantId, scope),
        kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z' };
        await storeGrant(sql, entry, ownerContext);
        accessGrants.set(subject.principalId + '/evidence.' + action,
          { grantId: entry.grantId, revision: entry.revision, revokeEpoch: entry.revokeEpoch });
      }
    }
  });
  const addSources = async (additional: readonly PlanSource[]) => {
    const added = bindSources(additional);
    await provision(admin, sql => storeDocuments(sql, added));
    const { artifacts, refs } = preparedArtifacts(added);
    for (const artifact of artifacts) await provisionGoalArtifact(admin, encryption, artifact);
    return refs;
  };
  const decrypt = encryption.open.bind(encryption);
  return { ...preparedArtifacts(bound), encryption, artifactAccess, addSources,
    collector: goalArtifactCollector(fixtureBroker(app, journal), decrypt, artifactAccess), decrypt };
}
