import assert from 'node:assert/strict';
import { test } from 'node:test';
import { deny } from '../../src/contracts/scope.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { claimedCommandAuthority, resolveClaimedPlanBindings } from '../../src/persistence/telegram-planning-authority.ts';
import { authenticate, gogo } from '../contracts/fixtures.ts';

// TGP-P1b slice B §2 (#574, tgp1b-sliceb-design.md): the claimed resolver's fail-closed edges and its explicit wiring
// into the worker's command authority. The live paths run against PostgreSQL (telegram-planning-cli-dispatch).
const worker = authenticate('worker');
const owner = authenticate('owner');
const claimed = { scope: gogo, goalId: 'tg-' + 'a'.repeat(64), planId: 'tgp-plan-' + '2'.repeat(64) };
const ports = { binding: () => deny('binding_unused'), open: () => Promise.reject(new Error('open_unused')) };
const untouched: Sql = { query: () => Promise.reject(new Error('storage touched')) };
const schema = (attempts: boolean, facts: boolean): Sql => ({
  query: (text: string) => /to_regclass/u.test(text) ? Promise.resolve({ rows: [{ attempts, facts }], rowCount: 1 })
    : Promise.reject(new Error(`unexpected ${text}`)),
});

void test('#574 claimed resolver: a generic plan ID never reaches storage; a claimed one fails closed', async () => {
  assert.equal(await resolveClaimedPlanBindings(untouched, worker, { ...claimed, planId: 'plan-1' }, ports), undefined);
  // Before the claimed planning tables (upgrade cuts) a claimed plan ID still has no generic fallback.
  await assert.rejects(resolveClaimedPlanBindings(schema(false, false), worker, claimed, ports), /claimed_plan_attempt_missing/u);
  await assert.rejects(resolveClaimedPlanBindings(schema(true, false), worker, claimed, ports), /claimed_plan_binding_unavailable/u);
  await assert.rejects(resolveClaimedPlanBindings(schema(true, true), owner, claimed, ports), /claimed_plan_binding_worker/u);
});

void test('#574 claimed command authority: wired explicitly, the installation authority keeps its receiver', async () => {
  assert.equal(claimedCommandAuthority(undefined, undefined), undefined);
  class Installed {
    readonly marker = 'installed';
    resolvePlanDigests() { return Promise.resolve(this.marker as never); }
    resolveDecision() { return deny('unused'); }
    resolveReplan() { return deny('unused'); }
  }
  const installed = new Installed() as unknown as CommandAuthority;
  assert.equal(claimedCommandAuthority(installed, undefined), installed);
  const wired = claimedCommandAuthority(installed, ports);
  assert.ok(wired && 'resolveClaimedPlanBindings' in wired);
  assert.equal(await wired.resolvePlanDigests(worker, claimed), 'installed');
  assert.equal(await wired.resolveClaimedPlanBindings?.(untouched, worker, { ...claimed, planId: 'plan-1' }), undefined);
  const bare = claimedCommandAuthority(undefined, ports);
  await assert.rejects(Promise.resolve().then(() => bare?.resolvePlanDigests(worker, claimed)), /candidate_authority_unavailable/u);
  await assert.rejects(resolveClaimedPlanBindings(schema(true, true), owner, claimed, ports), /claimed_plan_binding_worker/u);
});
