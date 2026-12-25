import assert from 'node:assert/strict';
import { test } from 'node:test';
import { lost } from '../../src/reasoning/receipt.ts';
import { claimedEffectsPolicy, expectedLauncher } from '../../src/reasoning/activity.ts';
import type { EffectsPolicy } from '../../src/persistence/effects.ts';
import { launcherTool } from '../../src/reasoning/routes.ts';
import type { LaunchArguments } from '../../src/reasoning/store.ts';
import { gogo, grant, worker } from '../contracts/fixtures.ts';
import { harness } from './reasoning-harness.ts';

// TGP-P1b step 2 (#574, tgp1b-grant.md §4.2): the create-origin synthesis of a claimed production Telegram attempt runs
// through the real reasoning Activity: Brain gate, one reservation, one provider start, one settlement. The effect
// dispatch and provider call are replaced (a real Effects needs PostgreSQL), so these cases observe the Activity's own
// start/settle and retry decisions.
const planningClaim = { attemptId: 'tgp-attempt-' + '1'.repeat(64), planId: 'tgp-plan-' + '2'.repeat(64),
  grantId: 'tgp-publish-' + '3'.repeat(64), grantSetDigest: '4'.repeat(64) };

function port(live = true) {
  const seen = { verify: 0, fence: 0 };
  return { seen, planning: {
    verify: () => { seen.verify++; return live ? Promise.resolve(true) : Promise.reject(new Error('planning_grant_revoked')); },
    fence: () => { seen.fence++; return Promise.resolve(); },
    grantOf: () => Promise.resolve(undefined),
  } };
}

// tgp1b-producer.md §2a/2b: the claimed turn's registry proof uses the attempt's own caller grant for its slot.
void test('#574 TGP-P1b 2b a claimed turn resolves its preplan caller grant by (attempt, binding), never by tool alone', async () => {
  const tool = launcherTool('openrouter', 'window-1');
  const resource = { scope: gogo, kind: 'tool' as const, resourceId: tool.manifestId };
  const callerGrant = { ...grant(worker, { version: 1, capabilityId: 'tgp-grant-' + '5'.repeat(64), purpose: 'reason', action: 'read',
    exportAllowed: true, resource }, 'tgp-grant-' + '5'.repeat(64)), revision: 1, revokeEpoch: 0 };
  const asked: [string, string][] = [];
  const planning = { verify: () => Promise.resolve(true), fence: () => Promise.resolve(),
    grantOf: (claim: { attemptId: string }, binding: string) => { asked.push([claim.attemptId, binding]);
      return Promise.resolve(binding === 'caller_preplan_synthesis' ? callerGrant : undefined); } };
  const fallback: string[] = [];
  const base = { gate: {} as EffectsPolicy['gate'], grant: (_context: unknown, request: { operation: string }) => {
    fallback.push(request.operation); return Promise.resolve(undefined); } } as unknown as EffectsPolicy;
  const args = { role: 'synthesis', planningClaim } as unknown as LaunchArguments;
  const policy = claimedEffectsPolicy(base, planning, args);
  const request = (resourceId: string) => ({ version: 1 as const, operation: 'effect.preplan_read' as const, purpose: 'reason' as const,
    resource: { ...resource, resourceId }, correlationId: 'c' });
  assert.deepEqual(await policy.grant(worker as never, request(tool.manifestId)), { grantId: callerGrant.grantId, revision: 1, revokeEpoch: 0 });
  assert.deepEqual(asked, [[planningClaim.attemptId, 'caller_preplan_synthesis']]);
  // Another tool than the attempt's pinned synthesis launcher: no grant.
  assert.equal(await policy.grant(worker as never, request('reasoning-launcher-claude')), undefined);
  // The challenger slot asks for its own binding.
  await claimedEffectsPolicy(base, planning, { ...args, role: 'challenger' } as unknown as LaunchArguments)
    .grant(worker as never, request(tool.manifestId));
  assert.deepEqual(asked.at(-1), [planningClaim.attemptId, 'caller_preplan_challenger']);
  // Other operations keep the configured port; a claim without a port, or another role, is refused.
  await policy.grant(worker as never, { ...request(tool.manifestId), operation: 'effect.dispatch' });
  assert.deepEqual(fallback, ['effect.dispatch']);
  assert.throws(() => claimedEffectsPolicy(base, undefined, args), { message: 'planning_claim_unverified' });
  assert.throws(() => claimedEffectsPolicy(base, planning, { ...args, role: 'investigator' } as unknown as LaunchArguments),
    { message: 'planning_claim_role' });
});

void test('#574 TGP-P1b an unclaimed synthesis without a checkpoint is still refused before the Brain gate', async t => {
  const h = await harness(t, 'synthesis');
  h.world.state.assignments.set('builder:synthesis', worker);
  await assert.rejects(h.invoke());
  assert.equal(h.world.adapter.calls.length, 0);
  assert.equal(h.calls.reserve, 0);
  assert.equal(h.calls.apiTurn, 0);
});

void test('#574 TGP-P1b a claimed synthesis is verified live, then passes the Brain gate before its one reservation', async t => {
  const { seen, planning } = port();
  const h = await harness(t, 'synthesis', { planningClaim, planning });
  h.world.state.assignments.set('builder:synthesis', worker);
  await h.invoke();
  assert.equal(seen.verify, 1);
  assert.equal(h.world.adapter.calls.length, 1);
  assert.deepEqual(h.outcomes.map(outcome => outcome.kind), ['ok']);
  assert.equal(h.calls.reserve, 1);
  assert.equal(h.calls.apiTurn, 0);
  assert.deepEqual(h.calls.notices, ['budget_exhausted']);
});

void test('#574 TGP-P1b a claimed synthesis whose attempt is no longer live, or with no attempt port, never reaches the Brain', async t => {
  const { planning } = port(false);
  const revoked = await harness(t, 'synthesis', { planningClaim, planning });
  revoked.world.state.assignments.set('builder:synthesis', worker);
  await assert.rejects(revoked.invoke());
  const unported = await harness(t, 'synthesis', { planningClaim });
  unported.world.state.assignments.set('builder:synthesis', worker);
  await assert.rejects(unported.invoke());
  for (const h of [revoked, unported]) {
    assert.equal(h.world.adapter.calls.length, 0);
    assert.equal(h.calls.reserve, 0);
    assert.equal(h.calls.apiTurn, 0);
  }
});

void test('#574 TGP-P1b a lost effect ACK after the provider started settles once and never calls the provider again', async t => {
  const { planning } = port();
  const h = await harness(t, 'synthesis', { planningClaim, planning, reserve: true, attemptStart: 'started',
    apiTurn: () => Promise.resolve({ receipt: { ...lost }, proposal: undefined }),
    // The provider is called inside the dispatch callback; then the effect ACK is lost.
    dispatch: async invoke => {
      const controller = new AbortController();
      await invoke({ version: 1 } as never, { leaseId: 'lease', leaseEpoch: 1, attemptId: 'synthesis-attempt' },
        controller.signal, () => Promise.resolve());
      throw new Error('effect_ack_lost');
    } });
  h.world.state.assignments.set('builder:synthesis', worker);
  await assert.rejects(h.invoke());
  // One reservation, one start, one provider call, one settlement (with the lost receipt), and the attempt is NOT
  // released for a retry: it stops at reconciliation. A later wake finds the durable start through the store and
  // Effects' delivery_attempts sequence, never this path again.
  assert.equal(h.calls.reserve, 1);
  assert.equal(h.calls.dispatch, 1);
  assert.equal(h.calls.apiTurn, 1);
  assert.equal(h.calls.settle, 1);
  assert.equal(h.calls.retryable, 0);
  assert.deepEqual(h.calls.notices, ['reconciliation_required']);
});

void test('#574 TGP-P1b an effect refused before any provider start is released for retry without a provider call', async t => {
  const { planning } = port();
  const h = await harness(t, 'synthesis', { planningClaim, planning, reserve: true, attemptStart: 'absent',
    dispatch: () => Promise.reject(new Error('planning_grant_revoked')) });
  h.world.state.assignments.set('builder:synthesis', worker);
  await h.invoke().catch(() => undefined);
  assert.equal(h.calls.apiTurn, 0);
  assert.equal(h.calls.retryable, 1);
  assert.equal(h.calls.settle, 1);
});

void test('#574 TGP-P1b 2b a claimed turn expects its window-bound launcher; other turns keep the historical identity', () => {
  assert.deepEqual(expectedLauncher('openrouter', { planningClaim }, 'window-1'), launcherTool('openrouter', 'window-1'));
  assert.notEqual(expectedLauncher('openrouter', { planningClaim }, 'window-1').manifestVersion, launcherTool('openrouter').manifestVersion);
  assert.deepEqual(expectedLauncher('openrouter', {}, 'window-1'), launcherTool('openrouter'));
});
