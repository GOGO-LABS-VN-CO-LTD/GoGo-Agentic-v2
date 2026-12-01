import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { TestContext } from 'node:test';
import { provenanceManifest } from '../../src/context/collection.ts';
import type { ScopedEvidence } from '../../src/context/collection.ts';
import { planDigest } from '../../src/contracts/digests.ts';
import { ApprovalSchema } from '../../src/contracts/domain.ts';
import type { PlanVersion, ReplanDecision } from '../../src/contracts/domain.ts';
import { BrainSchema, DocumentSchema } from '../../src/contracts/expansion.ts';
import type { Capability, MemoryRecord } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { ReplanEvidence } from '../../src/contracts/replan.ts';
import { Commands as PolicyCommands, workflowKey } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { readMemoryVersion } from '../../src/persistence/memory.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { reduce } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { callback, gogo, grant, grantAuthority, planAuthority, planningMetadata } from '../contracts/fixtures.ts';
import { fixtureReview, seedPlanCritique } from '../fixtures/critique.ts';
import { fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { preparePlanSources } from './plan-source.ts';
import { seedReasoningScope } from './reasoning-fixture.ts';
import { fields, goalFor } from './temporal-fixture.ts';

export async function memoryVersionCase(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  const { ownerContext: owner, workerContext: worker } = await seedReasoningScope(admin, gogo, journal);
  const path = { scope: gogo, goalId: 'memory-version' };
  const planAPath = { ...path, planId: 'memory-plan-a' };
  const planBPath = { ...path, planId: 'memory-plan-b' };
  const goalKey = [scopeKey(gogo), path.goalId];
  const goal = { ...goalFor(path), environmentId: fixtureDeployment.environmentId, owner: owner.principal.subject,
    objective: 'Implement UTF-8 CSV export' };
  const memoryId = 'export-decision';
  const approvalId = 'memory-approval-a';
  const expiresAt = '2999-01-01T00:00:00Z';
  const commandFields = (key: string, revision: number) => ({ ...fields(path, key, revision), correlationId: path.goalId });
  const planResource = { scope: gogo, kind: 'plan', resourceId: planAPath.planId } as const;
  const base = planAuthority();
  const makeGrant = (key: string, caller: TenantContext, action: string, purpose: string, resource: Capability['resource'],
    capabilityId = `memory-version-${key}`) => ({
    ...grant(caller.principal.subject, { version: 1, capabilityId, action, purpose, exportAllowed: false, resource },
      `memory-version-${key}`, gogo), kind: 'direct' as const, grantor: owner.principal.subject, expiresAt,
  });
  const grants = {
    'goal.create': makeGrant('create', owner, 'create', 'planning', { scope: gogo, kind: 'goal', resourceId: path.goalId }),
    'plan.publish': makeGrant('publish', worker, 'publish', 'planning', planResource),
    'plan.decide': makeGrant('approve', owner, 'approve', 'owner-review',
      { ...planAPath, kind: 'approval', resourceId: planAPath.planId, taskId: null }, base.plan.approvalCapabilityId),
    'replan.record_evidence': makeGrant('record', worker, 'record', 'planning', planResource),
    'replan.apply': makeGrant('apply', worker, 'apply_replan', 'planning', planResource),
  };
  await provision(admin, async sql => {
    await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['planning','owner-review']::v2.id[]
      WHERE scope_id=$1 AND principal_id IN ($2,$3)`, [goalKey[0], owner.principal.subject.principalId, worker.principal.subject.principalId]);
    for (const entry of Object.values(grants)) await storeGrant(sql, entry, owner);
  });
  const refOf = ({ grantId, revision, revokeEpoch }: typeof grants['plan.decide']) => ({ grantId, revision, revokeEpoch });
  const { sequence: watermark } = await journal.head();
  const permissions = (entry: typeof grants['plan.decide']) => ({
    grants: { ...grantAuthority([entry]), denyWatermark: watermark, replayedDenyWatermark: watermark },
    authorization: { capability: entry.capability, grant: refOf(entry) },
  });
  const { artifacts, encryption, collector, refs: [e1, e2] } = await preparePlanSources(admin, app, journal, owner, [
    { path, evidenceId: 'export-decision-e1', bytes: Buffer.from('The export will use UTF-8 without a byte order mark.\n') },
    { path, evidenceId: 'export-decision-e2', bytes: Buffer.from('Excel verification requires a UTF-8 byte order mark.\n') },
  ]);
  assert.ok(e1 && e2);
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('verified fixture context required'));
  const authority: CommandAuthority = {
    resolvePlanDigests: (_context, planPath) => {
      const review = fixtureReview(planPath);
      return Promise.resolve({ effectiveConfigDigest: base.effectiveConfigDigest,
        grantSnapshotDigest: base.grantSnapshotDigest, budgetPolicyDigest: base.budgetPolicyDigest, ...(review && { review }) });
    },
    resolveDecision: (_context, callbackId, live) => {
      assert.equal(callbackId, expectedApproval.callbackId);
      return Promise.resolve({ version: 1, live, expected: expectedApproval, approvalId,
        commandId: commandFields('approve', 2).commandId, ...permissions(grants['plan.decide']) });
    },
    reviewExecution: () => Promise.resolve('eligible'),
    authorizeAdmission: () => Promise.resolve(grants['plan.decide']),
    readReplanEvidence: () => Promise.resolve(trigger),
    resolveReplan: (_context, id, live) => {
      assert.equal(id, decision.decisionId);
      return Promise.resolve({ version: 1, live, trustedDecision: decision, priorApproval: null,
        findings: [], provenEquivalent: [], ...permissions(grants['replan.apply']) });
    },
    validateReplanEvidence: (_context, replacement) => {
      assert.deepEqual(replacement.evidence, [trigger.source]);
      return Promise.resolve();
    },
  };
  const commands = new PolicyCommands(principals.transactions, {
    gate: new PolicyGate(principals),
    grant: (_context, { operation }) => {
      const entry = grants[operation as keyof typeof grants];
      return Promise.resolve(entry && refOf(entry));
    },
  }, { pool: admin, encryption, resolve: () => Promise.resolve(artifacts) }, authority);
  await commands.execute(owner, { ...commandFields('create', 0), kind: 'create_goal', goal });

  const append = (pin: ScopedEvidence, revision: number) => provision(admin, async sql => {
    const brainKey = [scopeKey(pin.scope), pin.brain];
    const brain = BrainSchema.parse((await sql.query('SELECT body FROM v2.brains WHERE (scope_id,brain_id)=($1,$2)', brainKey)).rows[0]?.body);
    const document = DocumentSchema.parse((await sql.query('SELECT body FROM v2.documents WHERE (scope_id,brain_id,document_id)=($1,$2,$3)',
      [...brainKey, pin.ref.evidenceId])).rows[0]?.body);
    const memory: MemoryRecord = { version: 1, brain, memoryId, revision, ownerPrincipalId: brain.ownerPrincipalId,
      authorPrincipalId: brain.ownerPrincipalId, kind: 'decision', classification: 'private', document, contentRef: pin.ref,
      verification: { status: 'verified', verifierPrincipalId: brain.ownerPrincipalId, evidence: pin.ref }, lineage: [pin.ref],
      recordedAt: goal.createdAt, freshUntil: expiresAt, expiresAt, retentionPolicyId: 'fixture-retention', denyWatermark: watermark };
    if (revision === 1) await sql.query('INSERT INTO v2.memory_identities(scope_id,brain_id,memory_id) VALUES ($1,$2,$3)', [...brainKey, memoryId]);
    await sql.query(`INSERT INTO v2.memory_versions
      (scope_id,brain_id,memory_id,revision,document_id,expires_at,tombstoned,body,document_revision)
      VALUES ($1,$2,$3,$4,$5,$6,false,$7,1)`, [...brainKey, memoryId, revision, document.documentId, expiresAt, memory]);
  });
  const cite = (pin: ScopedEvidence, revision: number) => collector.use(owner, path, [pin], 'citation', t.signal, async (items, _signal, sql) => {
    assert.ok(sql, 'citation must provide a protected transaction');
    assert.deepEqual(items.map(item => item.ref), [pin.ref]);
    const { rows } = await sql.query(`SELECT current_user AS role, row_security_active(oid) AS rls, relforcerowsecurity AS forced
      FROM pg_catalog.pg_class WHERE oid='v2.memory_versions'::regclass`);
    assert.deepEqual(rows, [{ role: 'v2_app_fixture', rls: true, forced: true }]);
    const result = await readMemoryVersion(sql, pin.scope, pin.brain, { memoryId, revision });
    assert.ok(result, 'citation must resolve the pinned decision revision');
    const { body, ...lookup } = result;
    assert.equal(body.kind, 'decision');
    assert.equal(body.revision, revision);
    assert.deepEqual(body.contentRef, pin.ref);
    assert.equal(body.verification.status, 'verified');
    assert.deepEqual(body.verification.evidence, pin.ref);
    return { ...lookup, revision: body.revision, contentRef: body.contentRef, verificationEvidence: body.verification.evidence };
  });
  const makePlan = async (planPath: PlanVersion['path'], pin: ScopedEvidence, revision: number,
    scopeEpoch: number, parent: PlanVersion['planning']['parent'], interpretation: string): Promise<PlanVersion> => {
    const tasks = base.plan.tasks.map(task => ({ ...task, path: { ...planPath, taskId: task.path.taskId },
      evidence: [pin.ref], allowedActions: [] }));
    const candidate = { ...base.plan, path: planPath, revision, scopeEpoch, requestedBy: worker.principal.subject,
      tasks, evidence: [pin.ref] };
    const provenance = await collector.use(owner, path, [pin], 'citation', t.signal, provenanceManifest);
    return { ...candidate, planning: { ...planningMetadata(candidate, goal.environmentId), parent, interpretation, provenance } };
  };

  await append(e1, 1);
  const planA = await makePlan(planAPath, e1, 2, owner.scopeEpoch, null, 'Export CSV without a byte order mark');
  const digestA = planDigest(planA);
  await seedPlanCritique(admin, owner, planA);
  await commands.execute(worker, { ...commandFields('publish', 1), kind: 'publish_plan', plan: planA });
  const expectedApproval = { ...callback({ ...base, plan: planA, revision: 2, scopeEpoch: planA.scopeEpoch }, goal.owner),
    callbackId: approvalId, sessionId: owner.sessionId, expiresAt };
  await commands.execute(owner, { ...commandFields('approve', 2), kind: 'record_decision', callback: expectedApproval });
  const readApproval = () => withConnection(admin, async sql => ApprovalSchema.parse((await sql.query(
    'SELECT body FROM v2.approvals WHERE (scope_id,goal_id,approval_id)=($1,$2,$3)', [...goalKey, approvalId])).rows[0]?.body));
  const approvalA = await readApproval();
  assert.equal(approvalA.decision, 'approve');
  assert.equal(approvalA.planDigest, digestA);
  const initial = await cite(e1, 1);
  assert.equal(initial.superseded, false);

  const taskIds = planA.tasks.map(task => task.path.taskId);
  const trigger: ReplanEvidence = { kind: 'failed_verification', path: planAPath, planDigest: digestA, source: e2.ref, taskIds };
  const recorded = await commands.execute(worker, { ...commandFields('record', 3), kind: 'record_replan_evidence', source: e2.ref });
  const decision: ReplanDecision = { version: 1, decisionId: 'memory-replan', path: planAPath, beforeDigest: digestA, expectedRevision: recorded.sequence,
    scopeEpoch: planA.scopeEpoch, affectedTaskIds: taskIds, evidence: [e2.ref], previousApprovalId: approvalId, findingIds: [],
    impact: 'material', reason: 'dod', replacementPlanId: planBPath.planId };
  const successor = await makePlan(planBPath, e2, recorded.sequence + 1, planA.scopeEpoch + 1,
    { planId: planAPath.planId, revision: planA.revision, digest: digestA }, 'Export CSV with a UTF-8 byte order mark for Excel');
  const apply = { ...commandFields('apply', recorded.sequence), kind: 'apply_replan', decision, replacement: successor };
  const planB = await commands.prepareReplan(worker, apply);
  const digestB = planDigest(planB);
  assert.notEqual(digestB, digestA);
  await seedPlanCritique(admin, owner, planB);
  const applied = await commands.execute(worker, { ...apply, replacement: planB });
  await append(e2, 2);

  const historical = await cite(e1, 1);
  const latest = await cite(e2, 2);
  assert.deepEqual(await readApproval(), approvalA);

  // Project the committed events in PostgreSQL so admission receives a current order proof.
  const ref = { goal: workflowKey(goal.environmentId, path), lineage: randomUUID() };
  const order = new GoalOrder(principals.transactions, worker, gogo, commands);
  let snapshot: Snapshot = { ...ref, reasoningQueue: '', cursor: { sequence: 0, token: null }, phase: 'intake',
    wait: null, admission: false, reasoning: false, pausedFrom: null, fence: false, pending: null, wake: 0 };
  while (snapshot.cursor.sequence < applied.sequence) {
    const pending = await order.poll({ ref, cursor: snapshot.cursor });
    if (pending.kind !== 'event') assert.fail('committed Goal event missing');
    const next = reduce(snapshot, pending.control);
    const committed = await order.commit({ ref, before: snapshot.cursor, pending, phase: next.phase,
      wait: next.wait, admission: next.admission });
    if (committed.kind !== 'ok') assert.fail('Goal projection fenced');
    snapshot = { ...next, cursor: committed.cursor };
  }
  const { sequence, token } = snapshot.cursor;
  assert.ok(token);

  const { rows: [head] } = await withConnection(admin, sql => sql.query(`SELECT revision::int,scope_epoch::int,plan_id,admission_open
    FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, goalKey));
  assert.deepEqual(head, { revision: sequence, scope_epoch: planB.scopeEpoch, plan_id: planBPath.planId, admission_open: false });
  assert.ok(head && typeof head.revision === 'number');
  const denied = await commands.ordered(worker, { ...commandFields('admit-stale', head.revision), kind: 'admit_plan', approvalId },
    { lineage: ref.lineage, sequence, token })
    .then(() => assert.fail('stale approval admitted plan B'), (error: unknown) => error);
  assert.ok(denied instanceof PolicyDenied);
  const { rows: [denyReceipt] } = await withConnection(admin, sql => sql.query(`SELECT operation,outcome,code,correlation_id
    FROM v2.policy_decisions WHERE decision_id=$1`, [denied.decisionId]));
  assert.deepEqual(denyReceipt, { operation: 'plan.admit', outcome: 'deny', code: 'current_owner_approval_required', correlation_id: path.goalId });
  const { rows: [trace] } = await withConnection(admin, sql => sql.query(`SELECT d.body AS report,h.plan_id,h.admission_open,h.revision::int
    FROM v2.replan_decisions d JOIN v2.goal_heads h USING (scope_id,goal_id)
    WHERE (d.scope_id,d.goal_id,d.decision_id)=($1,$2,$3)`, [...goalKey, decision.decisionId]));
  assert.deepEqual(trace, { report: { ...decision, triggerDigests: [e2.ref.digest], replacementDigest: digestB },
    plan_id: planBPath.planId, admission_open: false, revision: head.revision });
  t.diagnostic(JSON.stringify({ goalId: path.goalId, approvalId, digestA, digestB, initial, historical, latest,
    recorded: recorded.reference, applied: applied.reference, denyDecisionId: denied.decisionId, denyReceipt }));
  assert.deepEqual(historical, { revision: 1, currentRevision: 2, superseded: true, watermark,
    contentRef: e1.ref, verificationEvidence: e1.ref });
  assert.deepEqual(latest, { revision: 2, currentRevision: 2, superseded: false, watermark,
    contentRef: e2.ref, verificationEvidence: e2.ref });
  assert.deepEqual(initial, { revision: 1, currentRevision: 1, superseded: false, watermark,
    contentRef: e1.ref, verificationEvidence: e1.ref });
}
