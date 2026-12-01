import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import type { TestContext } from 'node:test';
import { provenanceManifest } from '../../src/context/collection.ts';
import { providerVerifiedModel } from '../../src/contracts/cli.ts';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import { ApprovalSchema } from '../../src/contracts/domain.ts';
import type { PlanVersion, ReplanDecision } from '../../src/contracts/domain.ts';
import type { Grant, Resource } from '../../src/contracts/expansion.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { OperationId } from '../../src/contracts/policy.ts';
import { Commands, goalKey, lockGoal, workflowKey } from '../../src/persistence/commands.ts';
import type { Command, CommandAuthority } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { pendingTriggers } from '../../src/persistence/replan.ts';
import { PlanCritic } from '../../src/planning/critique.ts';
import type { CritiqueAuthority, CritiqueDispatch } from '../../src/planning/critique.ts';
import { critiqueEvidenceReader, critiqueState, disciplines, PostgresCritiqueLedger } from '../../src/planning/critique-ledger.ts';
import { OwnerReview } from '../../src/planning/review-ingress.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { reduce } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { gogo, grant, grantAuthority, ownerGrant, planAuthority, planningMetadata } from '../contracts/fixtures.ts';
import { challenger, clearCritique, confirmedCritique, fixtureAuthor } from '../fixtures/critique.ts';
import { sourceBytes, successorDraft, successorPlanning } from '../fixtures/plan-source.ts';
import { assertPolicyDenial, fixtureBroker, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { preparePlanSources } from './plan-source.ts';
import { seedReasoningScope } from './reasoning-fixture.ts';
import { fields, goalFor } from './temporal-fixture.ts';

const grantRef = ({ grantId, revision, revokeEpoch }: Grant) => ({ grantId, revision, revokeEpoch });
type CritiqueRequest = Parameters<CritiqueDispatch['run']>[1];

export async function successorCriticCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  await t.test('successor critique gates material replan and fresh Owner review', async st => {
    const scope = { ...gogo, productId: 'successor-critic' };
    const path = { scope, goalId: 'csv-export' };
    const parentPath = { ...path, planId: 'plan-a' };
    const successorPath = { ...path, planId: 'plan-b' };
    const keys = [...goalKey(path)];
    const { environmentId } = fixtureDeployment;
    const { ownerContext, workerContext } = await seedReasoningScope(admin, scope, journal);
    const owner = ownerContext.principal.subject;
    const service = workerContext.principal.subject;
    const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('verified fixture context'));
    const broker = principals.transactions;
    const base = planAuthority().plan;
    const pinnedModels = [base.planning.author.servedModel, challenger];
    const digests = { effectiveConfigDigest: base.effectiveConfigDigest, grantSnapshotDigest: base.grantSnapshotDigest,
      budgetPolicyDigest: base.budgetPolicyDigest };
    const planning = { ...successorPlanning(), pinnedModels };
    const planResource = { kind: 'plan', scope, resourceId: parentPath.planId } as const;
    const approvalResource = (plan: typeof parentPath) => ({ ...plan, kind: 'approval', resourceId: plan.planId, taskId: null } as const);
    const direct = (context: TenantContext, operation: OperationId, action: string, purpose: string, resource: Resource) => {
      const id = `${operation}/${resource.resourceId}`;
      return { ...grant(context.principal.subject, { version: 1, capabilityId: id, action, purpose, resource,
        exportAllowed: false }, id, scope), kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z' };
    };
    const replanGrant = direct(workerContext, 'replan.apply', 'apply_replan', 'planning', planResource);
    const callerGrants = [
      direct(ownerContext, 'goal.create', 'create', 'planning', goalResource(path)),
      direct(ownerContext, 'goal.read', 'read', 'owner-review', goalResource(path)),
      direct(workerContext, 'plan.publish', 'publish', 'planning', planResource),
      replanGrant,
      ...[parentPath, successorPath].flatMap(plan => [
        direct(ownerContext, 'owner_review.open', 'open', 'owner-review', approvalResource(plan)),
        direct(ownerContext, 'owner_review.respond', 'respond', 'owner-review', approvalResource(plan)),
      ]),
    ];
    const decisionGrant = (plan: typeof parentPath, action: 'reject' | 'approve') => ({
      ...grant(owner, { ...ownerGrant.capability, action, resource: approvalResource(plan) }, action + '-' + plan.planId, scope),
      kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z',
    });
    const rejectGrant = decisionGrant(parentPath, 'reject');
    const approveGrant = decisionGrant(successorPath, 'approve');
    await provision(admin, async sql => {
      await sql.query("UPDATE v2.memberships SET purposes=purposes || ARRAY['planning','owner-review']::v2.id[] WHERE scope_id=$1", [keys[0]]);
      for (const entry of [...callerGrants, rejectGrant, approveGrant]) await storeGrant(sql, entry, ownerContext);
    });
    const policy: IngressPolicy = {
      gate: new PolicyGate(principals),
      grant: (_context, { operation, resource }) => {
        const entry = callerGrants.find(candidate => candidate.grantId === `${operation}/${resource.resourceId}`);
        return Promise.resolve(entry && grantRef(entry));
      },
    };
    const permissions = (entry: Grant) => ({
      grants: { ...grantAuthority([entry]), denyWatermark: 0, replayedDenyWatermark: 0 },
      authorization: { capability: entry.capability, grant: grantRef(entry) },
    });

    const sources = await preparePlanSources(admin, app, journal, ownerContext, [
      { path, evidenceId: 'export-source', bytes: sourceBytes },
      { path, evidenceId: 'rollback-check', bytes: Buffer.from('The previous CSV writer restores the prior export format.\n') },
    ], workerContext);
    const intake = { pool: admin, encryption: sources.encryption,
      resolve: (_context: TenantContext, goal: ReturnType<typeof goalFor>) => {
        assert.deepEqual(goal.path, path);
        return Promise.resolve(sources.artifacts);
      } };
    const [input, proof] = sources.refs;
    assert.ok(input && proof);
    const reviewAuthority = { requirements: planning.requirements, ownerQuestions: [], readEvidence: critiqueEvidenceReader(sources.collector) };
    const authority: CommandAuthority = {
      resolvePlanDigests: () => Promise.resolve({ ...digests, review: reviewAuthority }),
      resolveDecision: () => assert.fail('expected Owner review'),
      authorizeReviewDecision: (_context, callback) =>
        Promise.resolve(permissions(callback.action === 'reject' ? rejectGrant : approveGrant)),
      resolveReplan: (_context, id, live) => {
        assert.equal(id, decision.decisionId);
        return Promise.resolve({ version: 1, live, trustedDecision: decision, findings: [], priorApproval: null,
          provenEquivalent: [], ...permissions(replanGrant) });
      },
      resolveSuccessor: (_context, live, id) => {
        assert.deepEqual(live.plan.path, parentPath);
        assert.equal(id, successorPath.planId);
        return Promise.resolve({ planning, artifactAccess: sources.artifactAccess, decrypt: sources.decrypt });
      },
      validateReplanEvidence: async (context, candidate) => {
        const observed = await sources.collector.use(context, path, [input], 'citation', st.signal, provenanceManifest);
        assert.deepEqual(candidate.planning.provenance, observed);
      },
    };
    const commands = new Commands(broker, policy, intake, authority);
    const order = new GoalOrder(broker, workerContext, scope, commands);
    const ref = { goal: workflowKey(environmentId, path), lineage: randomUUID() };
    let snapshot: Snapshot = { ...ref, reasoningQueue: '', cursor: { sequence: 0, token: null }, phase: 'intake',
      wait: null, admission: false, reasoning: false, pausedFrom: null, fence: false, pending: null, wake: 0 };
    const project = async (sequence: number) => {
      while (snapshot.cursor.sequence < sequence) {
        const pending = await order.poll({ ref, cursor: snapshot.cursor });
        assert.equal(pending.kind, 'event');
        const next = reduce(snapshot, pending.control);
        const result = await order.commit({ ref, before: snapshot.cursor, pending, phase: next.phase,
          wait: next.wait, admission: next.admission });
        assert.equal(result.kind, 'ok');
        snapshot = { ...next, cursor: result.cursor };
      }
    };
    const reviews = new OwnerReview(broker, {
      submit: async (context, command) => {
        const event = await commands.execute(context, command);
        await project(event.sequence);
        return { event, delivery: 'pending' };
      },
    }, policy);
    const readHead = () => broker.run(ownerContext, { purpose: 'command', action: 'read' }, sql => lockGoal(sql, path));
    const readA = () => broker.run(ownerContext, { purpose: 'command', action: 'read' }, async sql => {
      const { rows } = await sql.query('SELECT digest,canonical_bytes FROM v2.plan_versions WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)',
        [...keys, parentPath.planId]);
      return rows;
    });
    const readApprovals = () => broker.run(ownerContext, { purpose: 'command', action: 'read' }, async sql => {
      const { rows } = await sql.query('SELECT body FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2) ORDER BY decision_sequence', keys);
      return rows.map(row => ApprovalSchema.parse(row.body));
    });

    const created = await commands.execute(ownerContext, {
      ...fields(path, 'create', 0), kind: 'create_goal', goal: { ...goalFor(path), environmentId },
    });
    assert.equal((await readHead()).intake_digest, null);
    await project(created.sequence);
    const provenance = await sources.collector.use(workerContext, path, [input], 'citation', st.signal, provenanceManifest);

    const ledger = new PostgresCritiqueLedger(broker, fixtureBroker(admin, journal, true));
    const review = (plan: PlanVersion, dispatch: CritiqueDispatch['run']) => {
      const live = { ...digests, version: 1 as const, plan, owner, revision: plan.revision, scopeEpoch: plan.scopeEpoch,
        membershipEpoch: workerContext.scopeEpoch };
      const critiqueAuthority: CritiqueAuthority = {
        live, policy: { effectiveConfigDigest: digests.effectiveConfigDigest, ownerEnabledCompact: false,
          infrastructure: false, securitySensitive: false, skillDigest: base.skillDigests[0]! },
        requirements: planning.requirements, evidence: [input],
        readAuthor: (_context, candidate) => Promise.resolve(fixtureAuthor(candidate.plan)),
      };
      const critic = new PlanCritic(ledger, sources.collector, {
        run: dispatch, queueAndNotify: () => assert.fail('expected receipt readback'),
      }, (context, digest, finding) => Promise.resolve({
        kind: 'verified', planDigest: digest, findingId: finding.findingId, actor: context.principal.subject, result: 'pass', evidence: proof,
      }));
      return { run: () => critic.review(workerContext, { plan, digest: planDigest(plan), canonicalBytes: planBytes(plan) },
        critiqueAuthority, st.signal), close: (findingId: string) => critic.close(workerContext, live, findingId, st.signal) };
    };

    const draftA = { ...base, pinnedModels, path: parentPath, requestedBy: service, revision: created.sequence + 1,
      evidence: [input.ref], tasks: base.tasks.map(task => ({ ...task, path: { ...parentPath, taskId: task.path.taskId },
        allowedActions: [], evidence: [input.ref] })) };
    const planA = { ...draftA, planning: { ...planningMetadata(draftA, environmentId), provenance } };
    const digestA = planDigest(planA);
    const receiptsA = new Map<CritiqueRequest['slot'], ReturnType<typeof confirmedCritique>>();
    const critiqueA = await review(planA, (_context, request) => {
      const receipt = confirmedCritique(request);
      receiptsA.set(request.slot, receipt);
      return Promise.resolve(receipt);
    }).run();
    assert.equal(critiqueA.kind, 'reviewed');
    assert.equal(critiqueA.ready, true);
    const published = await commands.execute(workerContext, { ...fields(path, 'publish-a', created.sequence), kind: 'publish_plan', plan: planA });
    await project(published.sequence);
    const savedA = await readA();
    assert.deepEqual(savedA, [{ digest: digestA, canonical_bytes: planBytes(planA) }]);
    const cardA = await reviews.open(ownerContext, path);
    assert.equal(cardA.confirmationDigest, digestA);
    const { event: rejected } = await reviews.respond(ownerContext, path, cardA.reviewId, { kind: 'reject' },
      { kind: 'cli', digest: digestA, task: false });
    const approvalsA = await readApprovals();
    assert.equal(approvalsA.length, 1);
    assert.equal(approvalsA[0]?.decision, 'reject');
    assert.equal(approvalsA[0]?.planDigest, digestA);
    const [trigger] = await broker.run(ownerContext, { purpose: 'command', action: 'read' }, sql => pendingTriggers(sql, parentPath));
    assert.equal(trigger?.kind, 'rejected_approval');
    assert.equal(trigger.source.evidenceId, rejected.reference.evidenceId);
    const decision: ReplanDecision = { version: 1, decisionId: 'material-successor', path: parentPath, beforeDigest: digestA,
      expectedRevision: rejected.sequence, scopeEpoch: planA.scopeEpoch, affectedTaskIds: [], evidence: [trigger.source],
      previousApprovalId: rejected.reference.evidenceId, findingIds: [], impact: 'material', reason: 'dod', replacementPlanId: successorPath.planId };
    const apply = { ...fields(path, 'apply-b', rejected.sequence), kind: 'apply_replan', decision, replacement: null } satisfies Command;
    const planB = await commands.prepareReplan(workerContext, apply, { draft: successorDraft(input.ref), refs: [input], signal: st.signal });
    const digestB = planDigest(planB);
    assert.deepEqual(planB.planning.parent, { planId: parentPath.planId, revision: planA.revision, digest: digestA });
    assert.notEqual(digestB, digestA);
    assert.equal(planB.scopeEpoch, planA.scopeEpoch + 1);
    assert.deepEqual(planB.planning.replan?.diff.added, ['implement-export', 'verify-export']);

    const applyB = () => commands.execute(workerContext, { ...apply, replacement: planB });
    const stateB = async () => critiqueState(planB, await ledger.read(workerContext, planB));
    const blocked = async () => {
      await assert.rejects(applyB(), /independent_plan_critique_required/);
      const head = await readHead();
      assert.equal(head.revision, rejected.sequence);
      assert.equal(head.plan_id, parentPath.planId);
      assert.equal(head.admission_open, false);
      assert.deepEqual(await readA(), savedA);
    };

    const receiptA = receiptsA.get('ba');
    assert.ok(receiptA);
    await assert.rejects(review(planB, (_context, request) => {
      assert.equal(request.slot, 'ba');
      assert.equal(request.planDigest, digestB);
      return Promise.resolve(receiptA);
    }).run(), /invalid_or_dependent_critique/);
    assert.deepEqual((await stateB()).verdicts, []);
    await blocked();
    st.diagnostic('A receipt replay denied and apply_replan rejected before any B verdict');

    const requestsB = new Map<CritiqueRequest['slot'], CritiqueRequest>();
    const waiting = await review(planB, (_context, request) => {
      assert.equal(request.planDigest, digestB);
      requestsB.set(request.slot, request);
      if (request.slot === 'security') return Promise.resolve({ kind: 'unconfirmed' });
      return Promise.resolve(confirmedCritique(request));
    }).run();
    assert.deepEqual(waiting, { kind: 'waiting_readback', slot: 'security' });
    assert.deepEqual([...requestsB.keys()], [...disciplines]);
    const persistedSlots = (await stateB()).verdicts.map(entry => entry.slot).sort();
    assert.deepEqual(persistedSlots, ['architecture', 'ba', 'qa']);
    await blocked();

    await assert.rejects(review(planB, (_context, request) => {
      assert.deepEqual(request, requestsB.get('security'));
      const result = confirmedCritique(request);
      const { provider, model, family } = ROUTES.investigator;
      const usage = {
        raw: { source: 'provider', sourceVersion: 'fixture', eventId: 'gpt-readback', usage: {} },
        servedSource: 'provider_reported', providerRequestId: 'gpt-readback', served: { provider, model, family },
      };
      assert.equal(providerVerifiedModel(usage)?.family, planB.planning.author.servedModel.family);
      return Promise.resolve({ ...result, receipt: { ...result.receipt, usage } });
    }).run(), /invalid_or_dependent_critique/);
    assert.deepEqual((await stateB()).verdicts.map(entry => entry.slot).sort(), persistedSlots);
    await blocked();

    const critiqueB = review(planB, (_context, request) => {
      assert.deepEqual(request, requestsB.get('security'));
      const [security] = clearCritique(request).reviews;
      assert.ok(security);
      return Promise.resolve(confirmedCritique(request, { reviews: [{ ...security, verdict: 'objected', objections: [{
        severity: 'P1', reason: 'unsafe_rollback', evidence: [input.ref], affectedTaskIds: ['implement-export'],
      }] }] }));
    });
    const objected = await critiqueB.run();
    assert.equal(objected.kind, 'reviewed');
    assert.deepEqual(objected.verdicts.map(entry => entry.slot).sort(), [...disciplines].sort());
    assert.equal(new Set(objected.verdicts.map(entry => entry.sessionId)).size, disciplines.length);
    assert.deepEqual(objected.families, [challenger.family]);
    for (const verdict of objected.verdicts) {
      const request = requestsB.get(verdict.slot);
      assert.ok(request);
      assert.equal(verdict.requestDigest, canonicalDigest(request));
      assert.equal(verdict.critique.planDigest, digestB);
      assert.deepEqual(verdict.critique.disciplines, [verdict.slot]);
    }
    const [finding] = objected.open;
    assert.equal(objected.open.length, 1);
    assert.equal(finding?.severity, 'P1');
    assert.equal(finding.planDigest, digestB);
    assert.equal(objected.ready, false);
    await blocked();

    assert.deepEqual(await critiqueB.close(finding.findingId), { kind: 'verified' });
    const closed = await stateB();
    assert.deepEqual(closed.open, []);
    const verification = closed.current.find(entry => entry.kind === 'verified');
    assert.equal(verification?.findingId, finding.findingId);
    assert.deepEqual(verification.evidence, proof.ref);
    assert.equal(closed.ready, true);
    const applied = await applyB();
    await project(applied.sequence);
    const cardB = await reviews.open(ownerContext, path);
    assert.notEqual(cardB.reviewId, cardA.reviewId);
    assert.ok(cardB.buttons.some(button => button.kind === 'approve'));
    assert.equal(cardB.status.phase, 'replanning');
    assert.equal(cardB.status.plan?.digest, digestB);
    assert.equal(cardB.confirmationDigest, digestB);
    assert.equal((await readHead()).plan_id, successorPath.planId);
    assert.equal((await readHead()).admission_open, false);
    await assertPolicyDenial(admin, reviews.respond(ownerContext, path, cardB.reviewId, { kind: 'approve' },
      { kind: 'cli', digest: digestA, task: false }), 'policy_sql_recheck_denied');
    assert.deepEqual(await readApprovals(), approvalsA);
    assert.equal((await readHead()).admission_open, false);
    assert.deepEqual(await readA(), savedA);
  });
}
