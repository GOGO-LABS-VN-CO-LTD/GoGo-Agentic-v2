import assert from 'node:assert/strict';
import test from 'node:test';
import { z } from 'zod';
import * as domain from '../../src/contracts/domain.ts';
import * as expansion from '../../src/contracts/expansion.ts';
import * as scope from '../../src/contracts/scope.ts';
import { canonicalize, importDisposition, legacyRuntimeDigest, planDigest, verifyImportedApproval } from '../../src/contracts/digests.ts';
import { endHandoff, reassignHandoff, receiveHandoff, transitionAction, transitionExecution, transitionGoal, transitionLease, transitionTask } from '../../src/contracts/transitions.ts';
import { legacyPlanText, legacyRuntime, legacyVectors } from './legacy-vectors.ts';
import {
  authenticate, authRevision, callback, critic, dod, effectAuthority, end, epoch, evidence, gogo, grant,
  grantAuthority, grantRef, hash, isolation, model, now, organization, owner, personal, planAuthority, planPath,
  productB, reviewer, run, seeded, start, task, taskPath, tool, worker, workerGrant, workspace,
} from './fixtures.ts';

function roundTrip(schema: z.ZodType, value: object): void {
  assert.deepEqual(schema.parse(JSON.parse(JSON.stringify(value))), value);
  assert.equal(schema.safeParse({ ...value, version: 2 }).success, false);
  const withoutVersion = z.looseObject({ version: z.unknown() }).parse(value);
  Reflect.deleteProperty(withoutVersion, "version");
  assert.equal(schema.safeParse(withoutVersion).success, false);
}

await test('W1 seeded wire round trips reject absent or unsupported versions', () => {
  const next = seeded(170);
  const live = planAuthority();
  const effect = effectAuthority(live, null);
  for (let i = 0; i < 64; i++) {
    const suffix = String(next());
    const e = { ...evidence, evidenceId: 'fixture-' + suffix };
    const brain = { version: 1, kind: 'product', scope: gogo, brainId: 'brain-' + suffix,
      ownerPrincipalId: owner.principalId, keyId: 'key-1' };
    const source = { version: 1, scope: gogo, brainId: brain.brainId, sourceId: 'source-1',
      sourceRevision: 'source-revision', aclRevision: 1, collectorPrincipalId: worker.principalId, digest: hash, observedAt: start };
    const document = { version: 1, scope: gogo, brainId: brain.brainId, documentId: 'document-1', source,
      digest: hash, classification: 'internal', freshUntil: now };
    const finding = { version: 1, path: planPath, taskId: taskPath.taskId, findingId: 'finding-' + suffix,
      severity: 'P1', state: 'open', discipline: 'qa', objector: reviewer, servedModel: critic,
      planDigest: planDigest(live.plan), exactRevision: 'revision-a', dod, evidence: [e], previousFindingRevision: null, resolution: null };
    const approval = { version: 1, canonicalizationVersion: 1, approvalId: 'approval-' + suffix, path: planPath, owner,
      taskId: null, authorization: grantRef('owner-grant'),
      decision: 'approve', planDigest: finding.planDigest, effectiveConfigDigest: hash, grantSnapshotDigest: hash,
      scopeEpoch: epoch, planRevision: 1, decidedAt: now, commandId: 'command-1' };
    const wires = new Map<z.ZodType, object>([
      [scope.OrganizationSchema, organization], [scope.WorkspaceSchema, workspace],
      [scope.ProductSchema, productB], [scope.PersonalDomainSchema, personal], [scope.ExecutionIsolationSchema, isolation],
      [expansion.BrainSchema, brain], [expansion.SourceSchema, source], [expansion.DocumentSchema, document],
      [expansion.MemoryRecordSchema, { version: 1, brain, memoryId: 'memory-1', revision: 1,
        ownerPrincipalId: owner.principalId, authorPrincipalId: worker.principalId, kind: 'episodic',
        classification: 'internal', verification: { status: 'unverified' }, document, lineage: [e], contentRef: e,
        recordedAt: start, freshUntil: now, expiresAt: end, retentionPolicyId: 'retention-1', denyWatermark: 1 }],
      [expansion.GrantSchema, workerGrant], [expansion.CapabilitySchema, workerGrant.capability],
      [expansion.ToolManifestSchema, tool],
      [domain.GoalSchema, { version: 1, path: { scope: gogo, goalId: planPath.goalId }, environmentId: 'dev', owner,
        objective: 'Verify example', phase: 'intake', projectionLag: 0, workflowSequence: i, createdAt: start }],
      [domain.PlanVersionSchema, live.plan], [domain.PlanTaskSchema, task], [domain.DoDSchema, dod],
      [domain.AgentSchema, { version: 1, path: { scope: gogo, goalId: planPath.goalId }, agentId: 'agent-1', subject: worker,
        role: 'reviewer', routeId: 'fixture-route', requestedModel: model, skillDigests: [hash] }],
      [domain.AgentExecutionSchema, effect.execution],
      [domain.ApprovalSchema, approval], [domain.CallbackSchema, callback(live)],
      [domain.FindingSchema, finding],
      [domain.CritiqueSchema, { version: 1, path: planPath, planDigest: finding.planDigest, reviewer, servedModel: critic,
        disciplines: ['qa'], findings: [finding] }],
      [domain.ReplanDecisionSchema, { version: 1, decisionId: 'replan-1', path: planPath, beforeDigest: finding.planDigest,
        scopeEpoch: epoch, expectedRevision: authRevision, previousApprovalId: approval.approvalId, findingIds: [finding.findingId],
        affectedTaskIds: [taskPath.taskId], evidence: [e], impact: 'neutral', reason: 'outside_paths_and_contracts', refreshedRevision: 'base-2' }],
      [domain.HandoffSchema, { version: 1, path: taskPath, handoffId: 'handoff-1', from: worker, recipient: reviewer,
        grant: grantRef('handoff-grant'), epoch, scopeEpoch: epoch, planDigest: finding.planDigest, state: 'pending',
        correlationId: 'correlation-1', question: null, evidence: [e], deadline: end }],
      [domain.ActionIntentSchema, effect.recordedIntent],
      [domain.DeliveryAttemptSchema, { version: 1, path: run, logicalActionId: 'action-1', deliveryAttemptId: 'attempt-' + suffix,
        sequence: i + 1, recordedAt: start }],
      [domain.EventSchema, { version: 1, eventId: 'event-' + suffix, path: { scope: gogo, goalId: planPath.goalId },
        kind: 'action', commandId: 'command-1', sequence: i, correlationId: 'correlation-1',
        scopeEpoch: epoch, occurredAt: now, reference: e }],
      [domain.LeaseSchema, effect.lease],
      [domain.ReasoningOutputSchema, { version: 1, outcome: 'candidate', evidence: [e], artifact: e }],
    ]);
    for (const [schema, fixture] of wires) roundTrip(schema, fixture);
    assert.equal(expansion.DocumentSchema.safeParse({ ...document, source: { ...source, scope: personal } }).success, false);
    assert.equal(expansion.MemoryRecordSchema.safeParse({ ...wires.get(expansion.MemoryRecordSchema),
      document: { ...document, brainId: 'foreign-brain', source: { ...source, brainId: 'foreign-brain' } } }).success, false);
    assert.equal(domain.EventSchema.safeParse({ ...wires.get(domain.EventSchema), prompt: 'private canary' }).success, false);
    assert.equal(domain.EventSchema.safeParse({ ...wires.get(domain.EventSchema), correlationId: 'x'.repeat(512) }).success, false);
  }
  assert.equal(expansion.BrainSchema.safeParse({ version: 1, kind: 'personal', scope: organization,
    brainId: 'brain-1', ownerPrincipalId: owner.principalId, keyId: 'key-1' }).success, false);
  for (const [kind, root] of [['company', organization], ['personal', personal], ['product', productB], ['product', gogo]]) {
    roundTrip(expansion.BrainSchema, { version: 1, kind, scope: root,
      brainId: 'brain-1', ownerPrincipalId: owner.principalId, keyId: 'key-1' });
  }
  assert.equal(domain.PlanVersionSchema.safeParse({ ...live.plan, tasks: [{ ...task, path: { ...taskPath, scope: productB } }] }).success, false);
  assert.equal(domain.PlanVersionSchema.safeParse({ ...live.plan, tasks: [{ ...task, dependencies: [taskPath.taskId] }] }).success, false);
  assert.equal(domain.PlanVersionSchema.safeParse({ ...live.plan, evidence: [{ ...evidence, excerpt: 'private' }] }).success, false);
  const seededBindings = ['be', 'cms', 'mobile', 'infra', 'agentic'].map(alias => ({
    ...isolation, repositoryId: 'gogo-import-' + alias, leaseId: 'gogo-lease-' + alias, worktreeId: 'gogo-tree-' + alias,
  }));
  const bBinding = { version: 1, scope: productB, queueId: 'b-queue', credentialId: 'b-credential',
    repositoryId: 'b-repo', worktreeId: 'b-tree', leaseId: 'b-lease' };
  for (const binding of [...seededBindings, bBinding]) roundTrip(scope.ExecutionIsolationSchema, binding);
  assert.equal(domain.AgentExecutionSchema.safeParse({ ...effect.execution, isolation: bBinding }).success, false);
});

await test('W2 lifecycle and recovery reject invalid edges and require reconciliation receipts', () => {
  assert.equal(transitionGoal('executing', 'paused'), 'paused');
  assert.equal(transitionGoal('cancelling', 'cancelled'), 'cancelled');
  assert.throws(() => transitionGoal('completed', 'executing'), /invalid_transition/);
  assert.throws(() => transitionTask('pending', 'running'), /invalid_transition/);
  assert.throws(() => transitionExecution('unconfirmed', 'running'), /invalid_transition/);
  assert.throws(() => transitionExecution('stopping', 'cancelled'));
  assert.equal(transitionExecution('stopping', 'cancelled', evidence), 'cancelled');
  assert.throws(() => transitionLease('stop_unconfirmed', 'released'));
  assert.equal(transitionLease('stop_unconfirmed', 'released', evidence), 'released');
  assert.equal(transitionAction('dispatched', { kind: 'response_lost' }), 'unknown');
  assert.equal(transitionAction('unknown', { kind: 'ambiguous' }), 'quarantined');
  assert.throws(() => transitionAction('quarantined', { kind: 'dispatch' }), /invalid_transition/);
  assert.throws(() => transitionAction('unknown', { kind: 'proven_absence' }));
  assert.equal(transitionAction('unknown', { kind: 'single_match', receipt: evidence }), 'confirmed');
  assert.equal(transitionAction('unknown', { kind: 'proven_absence', receipt: evidence }), 'absent');
  assert.equal(transitionAction('absent', { kind: 'dispatch' }), 'dispatched');
});

await test('W3 scrubbed V1 approval vectors retain bytes, algorithm, actor and finding history', () => {
  function encode(s: string): string { return Buffer.from(s).toString('base64'); }
  for (const v of legacyVectors) {
    assert.equal(legacyRuntimeDigest(legacyRuntime, v.algorithm, v.sourceDigest ?? undefined), v.runtimeDigest);
    const historical = { version: 1, canonicalizationVersion: 1, runtimeDigestVersion: v.algorithm,
      legacyApprovalDigest: v.approvalDigest, legacyActorId: '12345678', decidedAt: now,
      planBytesBase64: encode(legacyPlanText), manifestBytesBase64: encode(v.manifestText), findingHistory: [evidence] };
    const tampered = { ...historical, planBytesBase64: encode(legacyPlanText + ' ') };
    assert.deepEqual(verifyImportedApproval(historical), historical);
    assert.throws(() => verifyImportedApproval(tampered), /legacy_digest_mismatch/);
    const mapped = { version: 1, legacyApprovalDigest: v.approvalDigest, actorDigest: hash,
      tenantDigest: hash, scopeDigest: hash, revisionDigest: hash, riskDigest: hash, policyDigest: hash };
    assert.equal(importDisposition(historical, mapped, mapped), 'eligible');
    assert.throws(() => importDisposition(tampered, mapped, mapped), /legacy_digest_mismatch/);
    for (const key of ['actorDigest', 'tenantDigest', 'scopeDigest', 'revisionDigest', 'riskDigest', 'policyDigest']) {
      assert.equal(importDisposition(historical, mapped, { ...mapped, [key]: 'b'.repeat(64) }), 'history_only');
    }
    assert.equal(importDisposition(historical, null, mapped), 'history_only');
  }
  const topicChange = { ...legacyRuntime, goal_engine: { ...legacyRuntime.goal_engine, topics: { capacity: { enabled: true } } } };
  const executionChange = { ...legacyRuntime, max_review_turns: 99 };
  assert.equal(legacyRuntimeDigest(topicChange, 2), legacyRuntimeDigest(legacyRuntime, 2));
  assert.notEqual(legacyRuntimeDigest(executionChange, 2), legacyRuntimeDigest(legacyRuntime, 2));
  assert.throws(() => legacyRuntimeDigest(legacyRuntime, 3));
  assert.throws(() => canonicalize(2, {}));
  assert.equal(canonicalize(1, { z: [2, 1], a: { y: 1, b: true } }), '{"a":{"b":true,"y":1},"z":[2,1]}');
  assert.equal(canonicalize(1, JSON.parse('{"2":2,"10":10,"zone":2,"__proto__":{"a":1},"constructor":3}')),
    '{"2":2,"10":10,"__proto__":{"a":1},"constructor":3,"zone":2}');
  const cyclic: Record<string, unknown> = {};
  cyclic.self = cyclic;
  assert.throws(() => canonicalize(1, cyclic), /invalid_canonical_json/);
});

await test('W4 handoff receives only the current recipient and preserves the original question', () => {
  const live = planAuthority();
  const capability = { ...workerGrant.capability, action: 'receive_handoff',
    resource: { scope: gogo, kind: 'task', resourceId: taskPath.taskId } } as const;
  const grantRecord = grant(reviewer, capability, 'handoff-grant');
  const handoff = domain.HandoffSchema.parse({
    version: 1, path: taskPath, handoffId: 'handoff-1', from: worker, recipient: reviewer,
    grant: grantRef(grantRecord.grantId), epoch, scopeEpoch: epoch, planDigest: planDigest(live.plan), state: 'pending',
    correlationId: 'correlation-1', question: { questionId: 'question-1', wording: 'Original question?',
      options: [{ optionId: 'wait', wording: 'Wait for CI.' }] }, evidence: [evidence], deadline: end,
  });
  const authority = { version: 1, live, grants: grantAuthority([grantRecord]), capability, handoff };
  const accepted = receiveHandoff(authenticate('reviewer'), authority, epoch, 'accepted');
  assert.deepEqual(accepted.question, handoff.question);
  assert.equal(receiveHandoff(authenticate('reviewer'), { ...authority, handoff: accepted }, epoch, 'answered').state, 'answered');
  assert.throws(() => receiveHandoff(authenticate('worker'), authority, epoch, 'accepted'), /stale_handoff/);
  assert.throws(() => receiveHandoff(authenticate('reviewer'), authority, epoch - 1, 'accepted'), /stale_handoff/);
  assert.throws(() => endHandoff(handoff, 'expired', now), /handoff_deadline_pending/);
  assert.equal(endHandoff(handoff, 'expired', end).state, 'expired');
  const reassign = { ...capability, action: 'reassign_handoff' };
  const reassignmentGrant = grant(owner, reassign, 'reassign-grant');
  const replacement = grant(worker, capability, 'replacement-grant');
  const grants = grantAuthority([reassignmentGrant, replacement]);
  const reassigned = reassignHandoff(authenticate('owner'), authenticate('worker'), {
    version: 1, expectedEpoch: epoch, recipient: worker, grant: grantRef(replacement.grantId),
    authorization: grantRef(reassignmentGrant.grantId),
  }, { ...authority, grants, capability: reassign });
  assert.equal(reassigned.handoffId, handoff.handoffId);
  assert.deepEqual(reassigned.question, handoff.question);
  assert.throws(() => receiveHandoff(authenticate('worker'), { ...authority, handoff: reassigned, grants }, epoch, 'accepted'), /stale_handoff/);
  assert.equal(receiveHandoff(authenticate('worker'), { ...authority, handoff: reassigned, grants }, epoch + 1, 'accepted').state, 'accepted');
});
