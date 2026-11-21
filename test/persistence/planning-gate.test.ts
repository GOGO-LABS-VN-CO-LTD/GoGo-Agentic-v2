import { brokerOwner } from '../fixtures/broker-owner.ts';
import { fixtureBroker } from '../integration/pg-fixture.ts';
import { LegacyCommandsFixture as Commands } from '../fixtures/legacy-ingress.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest, canonicalize } from '../../src/contracts/digests.ts';
import type { Approval, Callback, Goal, ReplanDecision } from '../../src/contracts/domain.ts';
import type { Capability } from '../../src/contracts/expansion.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { genesis } from '../../src/persistence/journal.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { decisionAuthority, end, epoch, evidence, gogo, grant, grantAuthority, grantRef, now, owner,
  ownerGrant, planAuthority, planPath, task } from '../contracts/fixtures.ts';

const path = { scope: gogo, goalId: planPath.goalId };
const context = brokerOwner;
const goal: Goal = { version: 1, path, environmentId: 'fixture', owner, phase: 'intake',
  workflowSequence: 0, projectionLag: 0, objective: 'Test plan publication', createdAt: now };
const live = planAuthority();
const { planning, ...unplanned } = { ...live.plan, revision: 2 };
const fields = (commandId: string, expectedRevision: number) => ({
  path, commandId, eventId: commandId, correlationId: 'planning-gate', expectedRevision,
});

function commandFixture(storedPlan?: object, priorApproval?: Approval, replanAuthority?: CommandAuthority['resolveReplan']) {
  let revision = storedPlan ? 2 : 0;
  const writes: string[] = [];
  const pool: ConnectionPool = {
    connect: () => Promise.resolve({
      query(sql, params = []) {
        let rows: Record<string, unknown>[] = [];
        if (sql.includes(' AS ready')) rows = [{ ready: true }];
        if (sql.includes('FROM v2.goal_heads')) rows = [{ revision, sequence: revision, scope_epoch: epoch,
          plan_id: storedPlan ? planPath.planId : null, admission_open: false }];
        if (sql.includes('FROM v2.plan_versions') && storedPlan) rows = [{ plan: storedPlan, goal,
          digest: canonicalDigest(storedPlan), canonical_bytes: canonicalize(1, storedPlan) }];
        if (sql.includes('FROM v2.approvals') && priorApproval) rows = [{ body: priorApproval }];
        if (sql.includes(' AS allowed')) rows = [{ allowed: true }];
        if (sql.includes('clock_timestamp')) rows = [{ now: new Date(now) }];
        if (sql.startsWith('INSERT INTO v2.') || sql.startsWith('UPDATE v2.')) writes.push(sql);
        if (sql.startsWith('UPDATE v2.goal_heads')) revision = Number(params[2]);
        return Promise.resolve({ rows, rowCount: rows.length || Number(/^(INSERT|UPDATE)/u.test(sql)) });
      },
      release() {},
    }),
    end: () => Promise.resolve(),
  };
  const authority: CommandAuthority = {
    resolvePlanDigests: () => Promise.resolve({ effectiveConfigDigest: live.effectiveConfigDigest,
      grantSnapshotDigest: live.grantSnapshotDigest, budgetPolicyDigest: live.budgetPolicyDigest }),
    resolveDecision: (_context, _id, current) => Promise.resolve(decisionAuthority(current, approvalCallback(current.plan))),
    resolveReplan: replanAuthority ?? (() => assert.fail('unexpected replan')),
  };
  return { commands: new Commands(fixtureBroker(pool, { head: () => Promise.resolve(genesis) }), authority), writes };
}

function approvalCallback(plan: object): Callback {
  return { version: 1, callbackId: 'callback-1', path: planPath, taskId: null, executionRunId: null, subject: owner,
    sessionId: context.sessionId, expiresAt: end, action: 'approve', planDigest: canonicalDigest(plan),
    scopeEpoch: epoch, expectedRevision: 2 };
}

void test('V2-R02 denies publishing a plan without planning metadata on a new Goal', async () => {
  const { commands, writes } = commandFixture();
  await commands.execute(context, { ...fields('create', 0), kind: 'create_goal', goal });
  writes.length = 0;
  await assert.rejects(commands.execute(context, { ...fields('publish', 1), kind: 'publish_plan', plan: unplanned }), /planning/);
  assert.deepEqual(writes, []);
});

void test('V2-R02 denies approving a plan without an independent critique', async () => {
  for (const [plan, denial] of [
    [unplanned, /planning/],
    [{ ...unplanned, planning }, /independent_plan_critique_required/],
  ] as const) {
    const { commands, writes } = commandFixture(plan);
    await assert.rejects(commands.execute(context, { ...fields('approve', 2), kind: 'record_decision',
      callback: approvalCallback(plan) }), denial);
    assert.deepEqual(writes, []);
  }
});

void test('V2-R02 denies replacing a plan with one without planning metadata', async () => {
  const beforeDigest = canonicalDigest(unplanned);
  const prior: Approval = { version: 1, canonicalizationVersion: 1, path: planPath, approvalId: 'approval-1',
    commandId: 'approve', decidedAt: now, owner, decision: 'approve', taskId: null, planDigest: beforeDigest,
    planRevision: unplanned.revision, scopeEpoch: epoch, effectiveConfigDigest: unplanned.effectiveConfigDigest,
    grantSnapshotDigest: unplanned.grantSnapshotDigest, authorization: grantRef(ownerGrant.grantId) };
  const replacementPath = { ...planPath, planId: 'plan-2' };
  const replacement = { ...unplanned, path: replacementPath, revision: 3, scopeEpoch: epoch + 1,
    tasks: [{ ...task, path: { ...replacementPath, taskId: task.path.taskId } }] };
  const decision: ReplanDecision = { version: 1, decisionId: 'replan-1', path: planPath, beforeDigest, scopeEpoch: epoch,
    expectedRevision: 2, affectedTaskIds: [task.path.taskId], evidence: [evidence], previousApprovalId: prior.approvalId,
    findingIds: [], impact: 'material', reason: 'contracts', replacementPlanId: replacementPath.planId };
  const capability: Capability = { version: 1, capabilityId: 'replan', action: 'apply_replan', purpose: 'command',
    resource: { scope: gogo, kind: 'plan', resourceId: planPath.planId }, exportAllowed: false };
  const permission = grant(owner, capability, 'replan-grant');
  const { commands, writes } = commandFixture(unplanned, prior, (_context, _id, current) => Promise.resolve({
    version: 1, live: current, priorApproval: prior, findings: [], provenEquivalent: [], trustedDecision: decision,
    grants: grantAuthority([permission]), authorization: { grant: grantRef(permission.grantId), capability },
  }));
  await assert.rejects(commands.execute(context, { ...fields('replan', 2), kind: 'apply_replan', decision, replacement }), /planning/);
  assert.deepEqual(writes, []);
});
