import assert from 'node:assert/strict';
import test from 'node:test';
import { recordOwnerDecision, requireCallback, requireEffect, validateReasoningOutput } from '../../src/contracts/admission.ts';
import { normalizeCliUsage } from '../../src/contracts/usage.ts';
import { approvalDigest, planDigest } from '../../src/contracts/digests.ts';
import { createTrustedAdapter, requireContext, requireDelegation, requireGrant } from '../../src/contracts/identity.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import { applyReplan, independentCritiqueFamilies, transitionFinding, validateCritique } from '../../src/contracts/transitions.ts';
import type { Finding, ReplanDecision } from '../../src/contracts/domain.ts';
import {
  args, authenticate, authRevision, callback, capability, critic, decisionAuthority, dod, effectAuthority, end,
  epoch, evidence, gogo, grant, grantAuthority, grantRef, model, now, organization, owner, personal, planAuthority,
  planPath, productB, reviewer, seeded, session, start, task, taskPath, tool, worker, workerGrant, ownerGrant, ownerCapability,
} from './fixtures.ts';

await test('A1 trusted ingress rejects Company admin in Personal and callback Goal, product or epoch changes', () => {
  const live = planAuthority();
  const expected = callback(live);
  const ownerContext = authenticate('owner');
  assert.deepEqual(requireCallback(ownerContext, expected, expected, live, now), expected);
  assert.throws(() => requireCallback(ownerContext, expected, expected, live, end), /callback_binding_mismatch/);
  const company = authenticate('company');
  assert.throws(() => requireContext(company, personal, epoch), /invalid_or_stale_scope/);
  assert.throws(() => requireContext({ ...ownerContext }, gogo, epoch), /invalid_or_stale_scope/);
  assert.throws(() => requireContext(authenticate('b'), gogo, epoch), /invalid_or_stale_scope/);
  assert.throws(() => authenticate('forged'));
  const forged = { ...session(owner, organization, 'admin'), boundScope: personal };
  assert.throws(() => createTrustedAdapter(() => forged)(null), /invalid_principal_binding/);
  assert.throws(() => createTrustedAdapter(() => ({ ...session(owner, personal, 'owner'), channel: 'gogo_telegram' }))(null),
    /invalid_principal_binding/);
  assert.throws(() => createTrustedAdapter(() => ({ ...session(owner, productB, 'owner'), channel: 'gogo_telegram' }), gogo)(null),
    /invalid_principal_binding/);
  assert.deepEqual(createTrustedAdapter(() => ({ ...session(owner, gogo, 'owner'), channel: 'gogo_telegram' }), gogo)(null)
    .principal.scope, gogo);
  assert.throws(() => createTrustedAdapter(() => ({ ...session(owner, gogo, 'owner'), authenticatedActorId: worker.actorId }))(null),
    /invalid_principal_binding/);
  const next = seeded(700);
  for (let i = 0; i < 64; i++) {
    const foreign = 'foreign-' + next();
    for (const input of [
      { ...expected, path: { ...expected.path, goalId: foreign } },
      { ...expected, path: { ...expected.path, scope: productB } },
      { ...expected, path: { ...expected.path, planId: foreign } },
      { ...expected, path: { ...expected.path, scope: { ...gogo, organizationId: foreign } } },
      { ...expected, path: { ...expected.path, scope: undefined } },
      { ...expected, scopeEpoch: epoch - 1 }, { ...expected, expectedRevision: authRevision - 1 },
      { ...expected, taskId: foreign }, { ...expected, action: 'reject' }, { ...expected, sessionId: foreign },
    ]) assert.throws(() => requireCallback(ownerContext, input, expected, live, now));
  }
});

await test('A2 model output cannot set ownership or dereference stale or ungranted evidence', () => {
  const live = planAuthority();
  const checkpoint = { ...callback(live, worker), action: 'reason' };
  const authority = { version: 1, live, checkpoint, expected: checkpoint, authorizedEvidence: [evidence], allowedArtifacts: [evidence], now };
  const valid = { version: 1, outcome: 'candidate', evidence: [evidence], artifact: evidence };
  const context = authenticate('worker');
  assert.deepEqual(validateReasoningOutput(context, valid, authority), valid);
  const next = seeded(3);
  for (let i = 0; i < 64; i++) {
    const foreign = { ...productB, productId: 'tenant-' + next() };
    for (const invalid of [
      { ...valid, tenant: foreign }, { ...valid, scope: personal }, { ...valid, brainId: 'foreign-brain' },
      { ...valid, evidence: [{ ...evidence, revision: evidence.revision + i + 1 }] },
      { ...valid, artifact: { ...evidence, evidenceId: 'other-goal-artifact' } },
      { ...valid, evidence: [{ ...evidence, scope: foreign }] },
      { ...valid, artifact: undefined }, { ...valid, outcome: 'question', question: [] }, null,
    ]) assert.throws(() => validateReasoningOutput(context, invalid, authority));
  }
  assert.throws(() => validateReasoningOutput(context, valid,
    { ...authority, checkpoint: { ...checkpoint, path: { ...checkpoint.path, goalId: 'other-goal' } } }), /callback_binding_mismatch/);
  assert.throws(() => validateReasoningOutput(context, valid,
    { ...authority, live: { ...live, effectiveConfigDigest: 'f'.repeat(64) } }), /stale_plan_binding/);
});

await test('A3 current Owner decision binds effect, scope, grant, manifest, arguments and revision', () => {
  const live = planAuthority();
  const context = authenticate('worker');
  const ownerContext = authenticate('owner');
  const expected = callback(live);
  const approval = recordOwnerDecision(ownerContext, expected, decisionAuthority(live));
  assert.notEqual(approvalDigest(approval), approvalDigest({ ...approval, decision: 'reject' }));
  const state = effectAuthority(live, approval);
  const intent = state.recordedIntent;
  assert.deepEqual(requireEffect(context, intent, args, state), intent);
  const fabricatedOwner = callback(live, worker);
  assert.throws(() => recordOwnerDecision(context, fabricatedOwner, decisionAuthority(live, fabricatedOwner)), /current_owner_required/);
  for (const stale of [
    { ...state, approval: null }, { ...state, approval: { ...approval, decision: 'answer' } },
    { ...state, approval: { ...approval, owner: worker } }, { ...state, approval: { ...approval, decidedAt: end } },
    { ...state, approval: { ...approval, scopeEpoch: epoch - 1 } }, { ...state, budgetReserved: false },
    { ...state, admissionOpen: false }, { ...state, approval: { ...approval, path: { ...planPath, goalId: 'other-goal' } } },
  ]) assert.throws(() => requireEffect(context, intent, args, stale), /current_owner_approval_required/);
  for (const forged of [
    { ...tool, destination: 'other-repo' }, { ...tool, enabled: false }, { ...tool, rateScopeId: 'forged-rate' },
    { ...tool, argumentSchemaVersion: 'args-v2' }, { ...tool, workspace: productB }, null,
  ]) assert.throws(() => requireEffect(context, intent, args, { ...state, registeredTool: forged }));
  assert.throws(() => requireEffect(context, intent, { ...args, path: '../outside' }, state), /outside_approved_plan/);
  assert.throws(() => requireEffect(context, intent, args,
    { ...state, currentRepositoryRevision: 'other-base' }), /outside_approved_plan/);
  assert.throws(() => requireEffect(context, intent, args,
    { ...state, lease: { ...state.lease, expiresAt: now } }), /stale_lease_or_execution/);
  assert.throws(() => requireEffect(context, intent, args,
    { ...state, isolation: { ...state.isolation, scope: productB } }), /stale_lease_or_execution/);
  assert.throws(() => requireEffect(context, intent, args,
    { ...state, isolation: { ...state.isolation, credentialId: 'b-credential' } }), /stale_lease_or_execution/);
  assert.throws(() => requireEffect(context, intent, args,
    { ...state, grants: { ...state.grants, revokedGrantIds: [ownerGrant.grantId] } }), /grant_invalid_or_expired/);
  const risky = { ...state, currentRisk: 'high' };
  assert.throws(() => requireEffect(context, intent, args, risky), /current_owner_approval_required/);
  const taskCapability = { ...ownerCapability, resource: { ...ownerCapability.resource, resourceId: taskPath.taskId, taskId: taskPath.taskId } };
  const taskGrant = grant(owner, taskCapability, 'task-approve-grant');
  const taskCallback = { ...expected, callbackId: 'task-callback', taskId: taskPath.taskId };
  const grants = grantAuthority([ownerGrant, workerGrant, taskGrant]);
  const taskApproval = recordOwnerDecision(ownerContext, taskCallback, { ...decisionAuthority(live, taskCallback),
    grants, approvalId: 'task-approval', commandId: 'task-command',
    authorization: { capability: taskCapability, grant: grantRef(taskGrant.grantId) },
  });
  assert.deepEqual(requireEffect(context, intent, args, { ...risky, grants, taskApproval }), intent);
  assert.throws(() => requireEffect(context, { ...intent, state: 'absent', remoteObservation: evidence }, args, state), /intent_binding_mismatch/);
  const forgedIntent = { ...intent, approvedAction: { ...intent.approvedAction,
    tool: { ...intent.approvedAction.tool, manifestHash: 'b'.repeat(64) } } };
  assert.throws(() => requireEffect(context, forgedIntent, args, { ...state, recordedIntent: forgedIntent }), /outside_approved_plan/);
});

await test('I-DEP-1 the recorded intent subject still has to equal the caller', () => {
  const live = planAuthority();
  const approval = recordOwnerDecision(authenticate('owner'), callback(live), decisionAuthority(live));
  const effect = effectAuthority(live, approval);
  const intent = { ...effect.recordedIntent, subject: owner };
  assert.throws(() => requireEffect(authenticate('worker'), intent, args,
    { ...effect, recordedIntent: intent, lease: { ...effect.lease, holder: owner } }), /intent_binding_mismatch/);
});

await test('I-SUB-1/R-REPO-1 a live effect proof binds manifest hash, repository and arguments independently', () => {
  const live = planAuthority();
  const approval = recordOwnerDecision(authenticate('owner'), callback(live), decisionAuthority(live));
  const effect = effectAuthority(live, approval);
  const caller = authenticate('worker');
  const intent = effect.recordedIntent;
  const isolation = { ...effect.isolation, repositoryId: 'another-repository-in-scope' };
  assert.throws(() => requireEffect(caller, intent, args, { ...effect, isolation, execution: { ...effect.execution, isolation } }),
    /outside_approved_plan/, 'repository');
  assert.throws(() => requireEffect(caller, intent, { ...args, path: 'outside/a.ts' }, effect), /outside_approved_plan/, 'arguments');
  assert.throws(() => requireEffect(caller, intent, args, { ...effect, registeredTool: { ...tool, secretRef: '/fixture/substituted' } }),
    /tool_manifest_mismatch/, 'manifest');
});

await test('F-04 approval grants cannot alias Goals or PlanVersions', () => {
  const context = authenticate('owner');
  const live = planAuthority();
  assert.equal(recordOwnerDecision(context, callback(live), decisionAuthority(live)).decision, 'approve');
  const taskCapability = { ...ownerCapability, resource: { ...ownerCapability.resource, resourceId: taskPath.taskId, taskId: taskPath.taskId } };
  const taskGrant = grant(owner, taskCapability, 'task-approve-grant');
  for (const [path, taskId] of [
    [{ ...live.plan.path, goalId: 'sibling-goal' }, null],
    [{ ...live.plan.path, planId: 'sibling-plan' }, taskPath.taskId],
  ] as const) {
    const target = { ...live, plan: { ...live.plan, path, tasks: live.plan.tasks.map(t => ({ ...t, path: { ...t.path, ...path } })) } };
    const input = { ...callback(target), taskId };
    const authority = decisionAuthority(target, input);
    assert.throws(() => recordOwnerDecision(context, input, taskId === null ? authority : {
      ...authority, grants: grantAuthority([taskGrant]),
      authorization: { capability: taskCapability, grant: grantRef(taskGrant.grantId) },
    }), /current_owner_required/);
  }
});

await test('A4 live grants deny widened delegation, stale grants and unavailable revocation authority', () => {
  const ctx = authenticate('worker');
  const child: Grant = { ...grant(reviewer, capability, 'delegated-grant'), kind: 'delegated',
    grantor: worker, parent: grantRef(workerGrant.grantId), issuedAt: now };
  assert.deepEqual(requireDelegation(ctx, gogo, epoch, grantAuthority(), child), child);
  const current = grantAuthority([workerGrant, child]);
  assert.deepEqual(requireGrant(authenticate('reviewer'), gogo, epoch, current, grantRef(child.grantId), capability), child);
  assert.throws(() => requireDelegation(ctx, gogo, epoch, grantAuthority([{ ...workerGrant, delegationAllowed: false }]), child),
    /delegation_not_attenuated/);
  const next = seeded(202);
  for (let i = 0; i < 64; i++) {
    const foreign = 'foreign-' + next();
    for (const invalid of [
      { ...child, grantor: owner }, { ...child, granteeScope: personal },
      { ...child, capability: { ...capability, action: foreign } },
      { ...child, capability: { ...capability, purpose: foreign } },
      { ...child, capability: { ...capability, exportAllowed: true } },
      { ...child, capability: { ...capability, resource: { ...capability.resource, resourceId: foreign } } },
      { ...child, expiresAt: '2026-01-04T00:00:00Z' },
    ]) assert.throws(() => requireDelegation(ctx, gogo, epoch, grantAuthority(), invalid));
  }
  for (const denied of [
    { ...current, replayedDenyWatermark: 3 }, { ...current, revokedGrantIds: [workerGrant.grantId] },
    { ...current, now: end }, { ...current, grants: [{ ...workerGrant, revision: 3 }, child] },
    { ...current, grants: [{ ...workerGrant, revokeEpoch: 5 }, child] }, null,
  ]) assert.throws(() => requireGrant(authenticate('reviewer'), gogo, epoch, denied, grantRef(child.grantId), capability));
  const shared = { ...capability, resource: { scope: organization, kind: 'document', resourceId: 'company-standard' } } as const;
  const sharedGrant = grant(worker, shared, 'share-1');
  assert.equal(requireGrant(ctx, gogo, epoch, grantAuthority([sharedGrant]), grantRef('share-1'), shared).grantId, 'share-1');
  const privateDoc = { ...shared, resource: { ...shared.resource, scope: personal, resourceId: 'private-doc' } };
  assert.throws(() => requireGrant(authenticate('company'), organization, epoch, grantAuthority([sharedGrant]), grantRef('share-1'), privateDoc));
});

function findingFor(live: ReturnType<typeof planAuthority>): Finding {
  return {
    version: 1, path: planPath, taskId: taskPath.taskId, findingId: 'finding-1', severity: 'P1', state: 'open',
    discipline: 'qa', objector: reviewer, servedModel: critic, planDigest: planDigest(live.plan),
    exactRevision: 'before', dod, evidence: [evidence], previousFindingRevision: null, resolution: null,
  };
}

await test('A5 critique uses actual served family and only the objector closes a finding', () => {
  const live = planAuthority();
  const finding = findingFor(live);
  const input = { version: 1, path: planPath, planDigest: finding.planDigest, reviewer, servedModel: critic, disciplines: ['qa'], findings: [finding] };
  const objector = authenticate('reviewer');
  const raw = [{ source: 'codex_turn_completed', eventId: 'turn', usage: {} }];
  const units = normalizeCliUsage(raw);
  const historical = { version: 1, kind: 'settlement', invocation: {
    version: 1, invocationId: 'inv', scope: gogo, costCenterId: 'gogo', brainId: null, issueId: null,
    work: { kind: 'planning', goalId: planPath.goalId, planningWorkId: 'draft' }, agentRole: 'author', phase: 'plan',
    traceId: 'trace', correlationId: 'corr', requested: model, route: 'codex_cli', billingAccountId: 'account', reservedAt: start,
  }, recordId: 'settled', recordedAt: now, outcome: 'succeeded', served: model, servedSource: 'provider_reported',
  providerRequestId: null, raw, units, cost: { kind: 'cli_without_bill' } };
  const author = { ...historical, invocation: { ...historical.invocation, route: 'api' },
    raw: [{ source: 'provider', eventId: 'api-turn', sourceVersion: 'v1', usage: {} }] };
  const reviewerEvidence = { served: critic, servedSource: 'provider_reported', providerRequestId: null,
    raw: { source: 'claude_result', eventId: 'claude-turn', usage: {} } };
  const valid = validateCritique(objector, input, live, author, reviewerEvidence, [evidence]);
  assert.deepEqual(valid, input);
  const validated = { critique: valid, reviewerEvidence };
  assert.deepEqual(independentCritiqueFamilies(author, [validated, validated]), [critic.family]);
  assert.throws(() => validateCritique(objector, input, live, { ...author, served: { ...model, family: critic.family } }, reviewerEvidence, [evidence]), /invalid_or_dependent_critique/);
  assert.throws(() => validateCritique(objector, { ...input, servedModel: model }, live, author, reviewerEvidence, [evidence]), /invalid_or_dependent_critique/);
  assert.throws(() => validateCritique(objector, input, live, author, reviewerEvidence, []), /invalid_or_dependent_critique/);
  // R49-06: exercise the old ledger row in either seat, including the family-counting shortcut.
  for (const invalid of [historical, model, { ...author, outcome: 'failed' }, { servedSource: 'provider_reported', served: model },
    { ...author, raw: historical.raw }, { ...reviewerEvidence, served: model }]) {
    assert.throws(() => validateCritique(objector, input, live, invalid, reviewerEvidence, [evidence]), /invalid_or_dependent_critique/);
    assert.deepEqual(independentCritiqueFamilies(invalid, [validated]), []);
  }
  const reversed = { ...input, servedModel: model, findings: [{ ...finding, servedModel: model }] };
  assert.deepEqual(validateCritique(objector, reversed, live, reviewerEvidence, author, [evidence]), reversed);
  assert.throws(() => validateCritique(objector, reversed, live, reviewerEvidence, historical, [evidence]), /invalid_or_dependent_critique/);
  assert.deepEqual(independentCritiqueFamilies(reviewerEvidence, [{ critique: { ...valid, servedModel: model }, reviewerEvidence: historical }]), []);
  for (const source of ['attested_requested', null, undefined]) {
    const unverified = { ...author, servedSource: source };
    assert.deepEqual(independentCritiqueFamilies(unverified, [validated]), []);
    assert.deepEqual(independentCritiqueFamilies(author, [{ critique: valid, reviewerEvidence: { ...reviewerEvidence, servedSource: source } }]), []);
    assert.throws(() => validateCritique(objector, input, live, unverified, reviewerEvidence, [evidence]), /invalid_or_dependent_critique/);
    assert.throws(() => validateCritique(objector, input, live, author, { ...reviewerEvidence, servedSource: source }, [evidence]), /invalid_or_dependent_critique/);
  }
  const verifying = { ...finding, state: 'verifying' };
  const verified = { version: 1, findingId: finding.findingId, planDigest: finding.planDigest,
    verifiedBy: reviewer, result: 'pass', evidence, exactRevision: 'after' };
  const resolved = transitionFinding(objector, verifying, 'resolved', live, 'after', verified);
  assert.equal(resolved.state, 'resolved');
  assert.equal(resolved.exactRevision, finding.exactRevision);
  assert.deepEqual(resolved.resolution, { kind: 'verified', exactRevision: 'after', receipt: evidence });
  assert.throws(() => transitionFinding(authenticate('owner'), verifying, 'resolved', live, 'after', verified), /objector_verification_required/);
  assert.throws(() => transitionFinding(objector, verifying, 'resolved', live, 'newer', verified), /objector_verification_required/);
  assert.throws(() => transitionFinding(objector, verifying, 'resolved', live, 'after', { ...verified, result: 'fail' }), /objector_verification_required/);
  assert.throws(() => transitionFinding(objector, verifying, 'debt_confirmed', live, 'after'), /invalid_transition/);
  assert.throws(() => transitionFinding(objector, { ...finding, severity: 'P2', state: 'awaiting_owner' }, 'fixing', live, 'after'),
    /current_owner_required/);
  assert.throws(() => transitionFinding(objector, { ...finding, severity: 'P3' }, 'fixing', live, 'after'), /invalid_severity_disposition/);
});

await test('A6 material replan fences dependent work and retains historical approval and findings', () => {
  const consumer = { ...task, path: { ...taskPath, taskId: 'consumer' }, dependencies: [taskPath.taskId] };
  const independent = { ...task, path: { ...taskPath, taskId: 'independent' } };
  const live = planAuthority([task, consumer, independent]);
  const ownerContext = authenticate('owner');
  const approval = recordOwnerDecision(ownerContext, callback(live), decisionAuthority(live));
  const finding = findingFor(live);
  const decision: ReplanDecision = {
    version: 1, decisionId: 'replan-1', path: planPath, beforeDigest: finding.planDigest,
    scopeEpoch: epoch, expectedRevision: authRevision, previousApprovalId: approval.approvalId, findingIds: [finding.findingId],
    affectedTaskIds: [taskPath.taskId], evidence: [evidence], impact: 'material', reason: 'contracts', replacementPlanId: 'plan-2',
  };
  const replanCapability = { ...capability, action: 'apply_replan', resource: { scope: gogo, kind: 'plan', resourceId: planPath.planId } } as const;
  const replanGrant = grant(owner, replanCapability, 'replan-grant');
  const authority = { version: 1, live, priorApproval: approval, findings: [finding], grants: grantAuthority([replanGrant]),
    authorization: { grant: grantRef(replanGrant.grantId), capability: replanCapability },
    provenEquivalent: ['consumer', 'independent'], trustedDecision: decision };
  const result = applyReplan(ownerContext, decision, authority);
  assert.deepEqual(result.fenceTaskIds, [taskPath.taskId, 'consumer']);
  assert.equal(result.replacementApprovalRequired, true);
  assert.deepEqual(result.retainedApproval, approval);
  assert.deepEqual(result.retainedFindings, [finding]);
  assert.throws(() => applyReplan(ownerContext, { ...decision, findingIds: [] }, authority), /replan_binding_mismatch/);
  assert.throws(() => applyReplan(ownerContext, { ...decision, expectedRevision: 1 }, authority), /replan_binding_mismatch/);
  assert.throws(() => applyReplan(authenticate('worker'), decision, authority), /grant_subject_action_resource_mismatch/);
  const neutral = { ...decision, impact: 'neutral', reason: 'outside_paths_and_contracts', refreshedRevision: 'revision-b' };
  Reflect.deleteProperty(neutral, 'replacementPlanId');
  const refresh = applyReplan(ownerContext, neutral, { ...authority, trustedDecision: neutral });
  assert.equal(refresh.replacementApprovalRequired, false);
  assert.deepEqual(refresh.recheckTaskIds, [taskPath.taskId]);
});

await test('A7 contract-level replay keeps command correlation and holds after remote ambiguity', () => {
  const live = planAuthority();
  const approval = recordOwnerDecision(authenticate('owner'), callback(live), decisionAuthority(live));
  const state = effectAuthority(live, approval);
  const context = authenticate('worker');
  const original = requireEffect(context, state.recordedIntent, args, state);
  const uncertain = { ...original, state: 'unknown' };
  assert.throws(() => requireEffect(context, uncertain, args, { ...state, recordedIntent: uncertain }), /intent_binding_mismatch/);
  assert.throws(() => requireEffect(context, original, args, { ...state, recordedIntent: uncertain }), /intent_binding_mismatch/);
  const absent = { ...original, state: 'absent', remoteObservation: evidence };
  const reconciled = requireEffect(context, absent, args, { ...state, recordedIntent: absent });
  assert.equal(reconciled.logicalActionId, original.logicalActionId);
  assert.equal(reconciled.correlationId, original.correlationId);
  assert.equal(reconciled.path.executionRunId, original.path.executionRunId);
  assert.equal(reconciled.fixRoundId, original.fixRoundId);
  assert.equal(approval.decidedAt, now);
  assert.equal(state.lease.acquiredAt, start);
});
