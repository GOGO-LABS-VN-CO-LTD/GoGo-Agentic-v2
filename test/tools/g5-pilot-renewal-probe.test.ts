import assert from 'node:assert/strict';
import { test } from 'node:test';
import { Connection } from '@temporalio/client';
import { canonicalDigest, canonicalize, planBytes, planDigest } from '../../src/contracts/digests.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import type { PilotPlanningHost } from '../../src/entry/g5-pilot-dispatch-config.ts';
import { createPilotPlanning } from '../../src/entry/g5-pilot-planning.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { renewalPlanBindings } from '../../src/persistence/commands.ts';
import type { ResolvePlanDigests } from '../../src/persistence/commands.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { launcherTool } from '../../src/reasoning/routes.ts';
import { PilotBlocked } from '../../tools/g5-pilot-dispatch.ts';
import { authenticate, gogo, grant, hash, owner, planAuthority, planPath, start, end, worker } from '../contracts/fixtures.ts';
import { agent, approval, fixture, path, plan, ref, repo } from './g5-pilot-dispatch-fixture.ts';

// #584: a read-only probe of the renewal resolver, run with the candidate release's config before activation.

const blocked = (reason: string) => (error: unknown) => error instanceof PilotBlocked && error.message === reason;
const pinned = { effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
  budgetPolicyDigest: plan.budgetPolicyDigest };
const resolvePinned: ResolvePlanDigests = () => Promise.resolve({ ...pinned });
const closedGate = () => Promise.resolve(true);
// Statements that change state, take a Goal lock, reserve budget or record a renewal.
const mutation = /\b(?:INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\b|FOR UPDATE|advisory_lock|record_run_renewal|reserve_|lock_budget|bind_/iu;

void test('#584 renewal probe resolves the committed digests read-only with the planning gate closed', async t => {
  const pilot = fixture(t, 'ordered');
  const temporal = t.mock.method(Connection.prototype, 'ensureConnected', () => assert.fail('the probe touched Temporal'));
  const record = await pilot.probeRenewal({ resolve: resolvePinned, gateClosed: closedGate });
  assert.equal(JSON.stringify(record), canonicalize(1, record), 'printed record is canonical JSON with sorted keys');
  assert.partialDeepStrictEqual(record, {
    probe: 'renewal-resolver', status: 'ok', reasons: [], gateClosed: true, stale: [],
    goalId: path.goalId, planId: path.planId, planDigest: approval.planDigest, approvalId: approval.approvalId,
    scopeEpoch: plan.scopeEpoch, planRevision: plan.revision, budgetLimitRef: plan.budgetPolicyDigest,
    allowedActionsDigest: canonicalDigest(plan.tasks.map(task => task.allowedActions)),
    digests: { pinned, resolved: pinned },
    renewals: { approval: { root: approval.authorization }, agent: { root: ref(agent), tip: ref(agent) },
      repository: { root: ref(repo), tip: ref(repo) } },
  });
  assert.equal(temporal.mock.callCount(), 0);
  const log = pilot.sqlLog();
  const readOnly = log.indexOf('SET LOCAL transaction_read_only = on');
  assert.ok(readOnly >= 0, 'the probe transaction is read-only');
  assert.ok(log.slice(readOnly).some(statement => statement.includes('v2.run_renewal_tip')), log.join('\n'));
  assert.deepEqual(log.filter(statement => mutation.test(statement)), []);
});

void test('#584 renewal probe reports a stale digest by name and exits nonzero, as renew would refuse it', async t => {
  const pilot = fixture(t, 'ordered');
  const changed = { ...pinned, effectiveConfigDigest: 'c'.repeat(64) };
  const record = await pilot.probeRenewal({ resolve: () => Promise.resolve(changed), gateClosed: closedGate });
  assert.partialDeepStrictEqual(record, { status: 'denied', reasons: ['stale_plan_binding:effectiveConfigDigest'],
    stale: ['effectiveConfigDigest'], gateClosed: true, digests: { pinned, resolved: changed } });
  assert.equal(JSON.stringify(record), canonicalize(1, record));
});

void test('#584 renewal probe requires a positive closed read of the planning gate', async t => {
  const pilot = fixture(t, 'ordered');
  assert.partialDeepStrictEqual(await pilot.probeRenewal({ resolve: resolvePinned, gateClosed: () => Promise.resolve(false) }),
    { status: 'denied', reasons: ['planning_gate_not_closed'], gateClosed: false, stale: [] });
  await assert.rejects(pilot.probeRenewal({ resolve: resolvePinned, gateClosed: () => Promise.reject(new Error('custody')) }),
    blocked('planning_gate_reader'));
  await assert.rejects(pilot.probeRenewal({ resolve: resolvePinned }), blocked('planning_gate_reader'));
});

void test('#584 renewal probe fails closed without the renewal resolver or renewal admission', async t => {
  const pilot = fixture(t, 'ordered');
  // The fixture's planning resolver fails the test if called: the probe never falls back to it.
  await assert.rejects(pilot.probeRenewal({ gateClosed: closedGate }), blocked('renewal_authority_unavailable'));
  await assert.rejects(pilot.probeRenewal({ resolve: resolvePinned, gateClosed: closedGate, fenced: true }),
    blocked('renewal_admission'));
  await assert.rejects(pilot.probeRenewal({ resolve: () => Promise.reject(new Error('resolver')), gateClosed: closedGate }));
});

void test('#584 the shared renewal check uses the real resolver with the planning gate closed', async () => {
  const direct = (grantId: string, kind: 'brain' | 'tool' | 'agent', resourceId: string, purpose: string, action: string) => {
    const issued = grant(worker, { version: 1, capabilityId: resourceId, purpose, action,
      resource: { scope: gogo, kind, resourceId }, exportAllowed: kind !== 'agent' }, grantId);
    assert.equal(issued.kind, 'direct');
    return issued satisfies Extract<Grant, { kind: 'direct' }>;
  };
  const runWindow = 'run-' + canonicalDigest('pilot');
  const statements: string[] = [];
  let historical: Record<string, unknown> = {};
  const sql: Sql = { query(statement, args) {
    statements.push(statement);
    const rows = statement.includes('reasoning_windows')
      ? [{ window_id: args?.[1], starts_at: new Date(start), ends_at: new Date(end), max_calls: 1, openrouter_cap_micros: 425984,
        lane: 'g3', ...historical }]
      : statement.includes('control_grant') ? [{ allowed: true }]
      : statement.includes('tool_manifests') ? [{ digest: hash }] : assert.fail(statement);
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  const context = authenticate('owner');
  const host: PilotPlanningHost = {
    scope: gogo, environmentId: 'dev', plan: planPath, builderGrants: [direct('builder', 'agent', 'agent', 'execution', 'use')],
    plannerGrants: { 'effect.preplan_read': direct('planner', 'tool', launcherTool('openrouter', runWindow).manifestId, 'reason', 'read'),
      'evidence.read': direct('brief-read', 'brain', 'g5-pilot-planning', 'reason', 'read'),
      'evidence.export': direct('brief-export', 'brain', 'g5-pilot-planning', 'verify', 'export') },
    brief: { runId: 'pilot', content: 'pilot\n', file: 'g5-proof.txt', baseSha: 'b'.repeat(40), repositoryId: 'repo',
      createdAt: start, expiresAt: end, owner },
    briefCurrent: () => Promise.resolve(true), approvalCurrent: () => Promise.resolve(true),
    grant: () => assert.fail('renewal resolved a caller grant'),
    principal: () => ({ broker: { run: (_caller, _request, work) => work(sql) },
      gate: {} as ReturnType<PilotPlanningHost['principal']>['gate'] }),
  };
  let open = true;
  let config: unknown = {};
  let gateClosedReads = 0;
  const { authority } = createPilotPlanning(host, {
    artifactPool: { connect: () => assert.fail('artifact access'), end: () => Promise.resolve() },
    encryption: new ArtifactEncryption(() => assert.fail('decryption')), keyId: 'pilot-key',
    costCenterId: 'pilot', billingAccountId: 'pilot', skillDigest: hash, credentialFile: '/unused',
    forbiddenCredentialRoots: [], enabled: () => Promise.resolve(open),
    planningGateClosed: () => { gateClosedReads++; return Promise.resolve(!open); },
    effectiveConfig: () => Promise.resolve(config),
  });
  // The committed decision was pinned from an open-gate planning read.
  const digests = await authority.resolvePlanDigests(context, planPath);
  const committed = { ...planAuthority().plan, path: planPath, effectiveConfigDigest: digests.effectiveConfigDigest,
    budgetPolicyDigest: digests.budgetPolicyDigest, grantSnapshotDigest: digests.grantSnapshotDigest,
    pinnedModels: [
      { provider: 'openrouter', model: 'openai/gpt-6.2-astra', family: 'gpt' },
      { provider: 'claude', model: 'claude-fable-5-2', family: 'claude' },
    ] };
  historical = { historical_digest: committed.budgetPolicyDigest, historical_plan: committed,
    historical_plan_bytes: planBytes(committed), historical_plan_digest: planDigest(committed) };

  open = false;
  assert.equal(await authority.planningGateClosed?.(), true);
  assert.equal(gateClosedReads, 1);
  statements.length = 0;
  assert.deepEqual(await renewalPlanBindings(context, committed, authority), { digests: {
    effectiveConfigDigest: committed.effectiveConfigDigest, grantSnapshotDigest: committed.grantSnapshotDigest,
    budgetPolicyDigest: committed.budgetPolicyDigest }, stale: [] });
  assert.ok(statements.length > 0 && statements.every(statement => !/control_grant|reserve|usage_/u.test(statement)), statements.join('\n'));
  // A candidate whose effective config differs is named, exactly what renew refuses as stale_plan_binding.
  config = { image: 'rebuilt' };
  assert.deepEqual((await renewalPlanBindings(context, committed, authority)).stale, ['effectiveConfigDigest']);
  // Planning itself stays gated, and a missing renewal resolver never falls back to it.
  await assert.rejects(authority.resolvePlanDigests(context, planPath), { message: 'pilot_planning_disabled' });
  await assert.rejects(renewalPlanBindings(context, committed, {}), { message: 'renewal_authority_unavailable' });
  await assert.rejects(renewalPlanBindings(context, committed, undefined), { message: 'renewal_authority_unavailable' });
});
