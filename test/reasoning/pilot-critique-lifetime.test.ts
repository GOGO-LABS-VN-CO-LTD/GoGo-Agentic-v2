import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { g5PilotEnvironment } from '../../src/entry/g5-attempt-contracts.ts';
import { configurePilotPlanning, pilotDispatchBinding, pilotTarget } from '../../src/entry/g5-pilot-dispatch-config.ts';
import type { PilotDispatchHost, PilotPlanRequest, PilotPlanningServices } from '../../src/entry/g5-pilot-dispatch-config.ts';
import '../../src/entry/g5-pilot-dispatch-preload.ts';
import type { PlanCandidate } from '../../src/planning/candidates.ts';
import { PlanCritic } from '../../src/planning/critique.ts';
import { authenticate, gogo, planPath } from '../contracts/fixtures.ts';

void test('G5 attestPlan leaves the critic lifetime to the per-turn leases and caller cancellation', async t => {
  const tenantRoot = await realpath(await mkdtemp(join(tmpdir(), 'pilot-critic-lifetime-')));
  t.after(() => rm(tenantRoot, { recursive: true, force: true }));
  execFileSync('/usr/bin/git', ['init', '-q', tenantRoot]);
  execFileSync('/usr/bin/git', ['-C', tenantRoot, 'config', '--local', 'remote.origin.url',
    'https://github.com/' + pilotTarget.owner + '/' + pilotTarget.repo]);

  const custody = { environmentId: g5PilotEnvironment, policyDigest: canonicalDigest('policy'),
    path: planPath, memberships: [], grants: {} };
  const planDigest = canonicalDigest(custody);
  const file = join(tenantRoot, 'custody.json');
  await writeFile(file, JSON.stringify({ ...custody, planDigest }), { mode: 0o600 });
  process.env.G5_APPROVED_CUSTODY_PLAN = file;
  process.env.G5_APPROVED_CUSTODY_DIGEST = planDigest;

  configurePilotPlanning(() => Promise.resolve({
    critique: { collector: {}, dispatch: { run: () => Promise.reject(new Error('unexpected dispatch')) },
      authority: () => Promise.resolve({}) },
  } as unknown as PilotPlanningServices));
  const deployment = pilotDispatchBinding();
  assert.ok(deployment && 'dispatch' in deployment);
  const ports = await deployment.dispatch({
    scope: gogo, environmentId: custody.environmentId, policyDigest: custody.policyDigest, plan: planPath,
    tenantRoot, repository: tenantRoot, worktreeRoot: join(tenantRoot, 'worktrees'),
    planning: {}, critiqueLedger: () => Promise.resolve({ reader: {}, writer: {} }),
  } as unknown as PilotDispatchHost);
  const controller = new AbortController();
  const budget = new AbortController();
  const originalTimeout = AbortSignal.timeout.bind(AbortSignal);
  const artificialDeadline = t.mock.method(AbortSignal, 'timeout', (ms: number) =>
    ms === 120_000 ? budget.signal : originalTimeout(ms));
  t.mock.method(PlanCritic.prototype, 'review', (...[, , , signal]: Parameters<PlanCritic["review"]>) => {
    if (artificialDeadline.mock.callCount() > 0) budget.abort(new Error('critique_over_120_seconds'));
    signal.throwIfAborted();
    assert.equal(signal, controller.signal);
    return Promise.resolve({ kind: 'reviewed', ready: true });
  });
  const context = authenticate('worker');
  assert.ok(context);
  const attest = () => ports.attestPlan(context, {} as PlanCandidate, { signal: controller.signal } as PilotPlanRequest);
  await attest();
  const cancelled = new Error('fixture_caller_cancelled');
  controller.abort(cancelled);
  await assert.rejects(attest(), error => error === cancelled);
});
