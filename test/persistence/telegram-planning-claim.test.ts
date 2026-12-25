import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { OPERATION_REGISTRY, RolePolicySchema, rolePolicyDigest } from '../../src/contracts/policy.ts';
import { productionCriticRoute, productionPlannerRoute } from '../../src/entry/production-planning.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { claimTelegramPlanning, planningGrantBindings } from '../../src/persistence/telegram-planning-claim.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import { telegramPlanningManifestBytes } from '../../src/planning/telegram-planning-manifest.ts';
import type { SignedTelegramPlanningManifest } from '../../src/planning/telegram-planning-manifest.ts';
import { modelIdentity } from '../../src/reasoning/routes.ts';
import { planningTestClaims, planningTestKey, signPlanningManifest } from '../fixtures/telegram-planning-manifest.ts';
import { gogo } from '../contracts/fixtures.ts';

const environmentId = 'tg-production';
const rolePolicy = RolePolicySchema.parse({ version: 1, policyId: 'role-policy-1', operations: OPERATION_REGISTRY });
const deployment = { environmentId, rolePolicy };
const route = { routeId: telegramIntakeRouteId(environmentId, gogo, '1001', '-2001'), scope: gogo, botId: '1001', chatId: '-2001',
  ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const key = planningTestKey();
const binding = { environmentId, scope: gogo, route, planner: modelIdentity(productionPlannerRoute),
  critic: modelIdentity(productionCriticRoute), now: new Date('2026-12-25T00:00:00.000Z') };
const signed = signPlanningManifest(planningTestClaims({ environmentId, scope: gogo, route, signerKeyId: key.signerKeyId }), key.privateKey);
const manifestDigest = sha256(telegramPlanningManifestBytes(signed.claims));
const path = { scope: gogo, goalId: 'tg-' + 'a'.repeat(64) };
const input = { path, logicalRunId: 'goal-' + 'b'.repeat(64), createCursor: { sequence: 1, token: 'c'.repeat(64) } };
// The seven pins in binding order, as the 0115 definer returns them.
const pins = planningGrantBindings.map((name, index) => ({ binding: name,
  grantId: name === 'publish' ? 'tgp-publish-' + '3'.repeat(64) : 'tgp-grant-' + String(index).repeat(64),
  revision: 1, revokeEpoch: 0, resourceKind: name === 'publish' ? 'plan' : name.startsWith('caller_evidence') ? 'brain' : 'tool',
  resourceId: name === 'publish' ? 'tgp-plan-' + '2'.repeat(64) : name.startsWith('caller_evidence') ? 'planning-brain'
    : name.endsWith('synthesis') ? 'reasoning-launcher-openrouter' : 'reasoning-launcher-claude',
  capabilityDigest: String(index).repeat(64), expiresAt: '2026-12-25T00:30:00.000Z' }));
const receipt = { attemptId: 'tgp-attempt-' + '1'.repeat(64), planId: 'tgp-plan-' + '2'.repeat(64), planRevision: 1,
  grant: { grantId: 'tgp-publish-' + '3'.repeat(64), revision: 1, revokeEpoch: 0 }, grants: pins, grantSetDigest: canonicalDigest(pins),
  manifestRevision: 1, manifestDigest,
  routeId: route.routeId, requestRevision: 1, requestDigest: 'd'.repeat(64), scopeEpoch: 1, membershipEpoch: 1,
  issuedAt: '2026-12-25T00:00:00.000Z', expiresAt: '2026-12-25T00:30:00.000Z' };

type Facts = { gate?: boolean; claim?: unknown; manifest?: SignedTelegramPlanningManifest | null };

// A worker connection that records statement order. PostgreSQL's own checks are the integration case's job.
function fakePool(facts: Facts, log: string[]): ConnectionPool {
  return { end: () => Promise.resolve(), connect: () => Promise.resolve({
    release() {},
    query(statement: string, args: unknown[] = []) {
      const rows: Record<string, unknown>[] = [];
      const step = (name: string) => log.push(name);
      if (statement.includes('pg_advisory_xact_lock_shared(171, 2)')) step('recovery-shared');
      else if (statement.includes('lock_telegram_planning_gate')) { step('gate-exclusive'); rows.push({ ready: facts.gate ?? true }); }
      else if (statement.includes('v2.lock_open_gate')) { step('gate-shared'); rows.push({ ready: true }); }
      else if (statement.includes("set_config('v2.purpose'")) step(`tenant:${String(args[6])}`);
      else if (statement.includes('hashtextextended($1, 0)')) step(`manifest-fence:${String(args[0])}`);
      else if (statement.includes('v2.telegram_planning_manifest(')) {
        step('manifest-read');
        const manifest = facts.manifest === undefined ? signed : facts.manifest;
        if (manifest) rows.push({ revision: manifest.claims.revision, manifest_digest: sha256(telegramPlanningManifestBytes(manifest.claims)),
          signer_digest: manifest.claims.signerKeyId, body: manifest });
      } else if (statement.includes('FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR UPDATE')) {
        step('goal-head');
        rows.push({ revision: 1, sequence: 1, scope_epoch: 1, plan_id: null, admission_open: false });
      } else if (statement.includes('v2.claim_telegram_planning')) {
        step('claim');
        assert.deepEqual(args, [path.goalId, input.logicalRunId, 1, input.createCursor.token]);
        rows.push({ receipt: facts.claim === undefined ? receipt : facts.claim });
      } else if (statement.includes('v2.resolve_principal')) {
        rows.push({ scope_id: scopeKey(gogo), actor_id: 'worker', principal_id: 'worker', role: 'service', epoch: 1 });
      } else if (statement.includes('v2.policy_facts')) {
        rows.push({ environment_id: environmentId, policy_digest: rolePolicyDigest(rolePolicy) });
      }
      return Promise.resolve({ rows, rowCount: rows.length });
    },
  }) };
}

async function claim(facts: Facts = {}) {
  const log: string[] = [];
  const broker = new PrincipalBroker(fakePool(facts, log), { head: () => Promise.resolve({ ...genesis }) }, deployment,
    () => Promise.resolve({ channel: 'worker' as const, externalId: 'worker', sessionId: 'worker' }));
  const worker = await broker.resolve(undefined, gogo);
  log.length = 0;
  return { outcome: await claimTelegramPlanning(broker.transactions, worker, input, binding), log };
}

void test('#574 TGP-P1b the planning claim runs in the recovery lock order and returns the definer receipt', async () => {
  const { outcome, log } = await claim();
  assert.equal(outcome.kind, 'claimed');
  assert.deepEqual(outcome.kind === 'claimed' && outcome.receipt, receipt);
  // Shared recovery lock -> tenant (purpose planning) -> gate exclusively -> manifest/route/binding/pin fence -> Goal head -> claim.
  assert.deepEqual(log, ['recovery-shared', 'tenant:planning', 'gate-exclusive',
    `manifest-fence:telegram-planning-manifest:${environmentId}:${route.routeId}`, `manifest-fence:telegram-intake-binding:${route.botId}`,
    `manifest-fence:telegram-planning-pin:${environmentId}`, 'manifest-read', 'goal-head', 'claim']);
});

void test('#574 TGP-P1b a planning claim the definer refuses, or one pinned to another manifest, parks without a receipt', async () => {
  for (const code of ['unclaimable', 'manifest_unpinned', 'manifest_mismatch', 'attempt_conflict', 'manifest_changed', 'grant_expired',
    'grant_revoked', 'grant_set_mismatch']) {
    assert.deepEqual((await claim({ claim: code })).outcome, { kind: 'parked', code });
  }
  assert.deepEqual((await claim({ claim: { ...receipt, manifestDigest: 'e'.repeat(64) } })).outcome, { kind: 'parked', code: 'manifest_changed' });
  // tgp1b-producer.md §2a: a set digest over other pins, or a publish pin that is not the receipt's grant, parks.
  assert.deepEqual((await claim({ claim: { ...receipt, grantSetDigest: 'e'.repeat(64) } })).outcome, { kind: 'parked', code: 'grant_set_mismatch' });
  const swapped = pins.map(pin => pin.binding === 'publish' ? { ...pin, grantId: 'tgp-publish-' + '4'.repeat(64) } : pin);
  assert.deepEqual((await claim({ claim: { ...receipt, grants: swapped, grantSetDigest: canonicalDigest(swapped) } })).outcome,
    { kind: 'parked', code: 'grant_set_mismatch' });
  // A receipt missing a binding (a publish-only 0114 receipt) or out of order is an error, never a claim.
  await assert.rejects(claim({ claim: { ...receipt, grants: pins.slice(-1), grantSetDigest: canonicalDigest(pins.slice(-1)) } }));
  const reordered = [...pins].reverse();
  await assert.rejects(claim({ claim: { ...receipt, grants: reordered, grantSetDigest: canonicalDigest(reordered) } }));
  // No pinned manifest, or one past its window: the claim never reaches the Goal or the definer.
  for (const [manifest, code] of [[null, 'planning_manifest_unpinned'],
    [signPlanningManifest({ ...signed.claims, notAfter: '2026-12-24T00:00:00.000Z' }, key.privateKey), 'planning_manifest_expired']] as const) {
    const { outcome, log } = await claim({ manifest });
    assert.deepEqual(outcome, { kind: 'parked', code });
    assert.equal(log.includes('claim'), false);
  }
  // A malformed receipt is an error, not a claim.
  await assert.rejects(claim({ claim: { ...receipt, planRevision: 2 } }));
  // The gate refuses: nothing after it runs.
  const closed = await claim({ gate: false }).catch((error: unknown) => error);
  assert.ok(closed instanceof Error);
});
