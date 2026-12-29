import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { snapshotTarget, telegramSnapshotWriter } from '../../src/context/telegram-snapshot.ts';
import { productionCriticRoute, productionPlannerRoute } from '../../src/entry/production-planning.ts';
import type { PlannerTurn } from '../../src/entry/production-planning.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../src/persistence/brain.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import type { PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { TelegramPlanningAttempts } from '../../src/persistence/telegram-planning-claim.ts';
import type { PlanningClaimReceipt, PlanningClaimRef } from '../../src/persistence/telegram-planning-claim.ts';
import { ClaimedPlanningStore, ClaimedTurnInProgress, CLAIMED_SYNTHESIS_LEASE_MS, startClaimedPlanningTurn }
  from '../../src/persistence/telegram-planning-start.ts';
import { ClaimedPlannerDispatch, ClaimedProviderRequests, ClaimedReceiptVerifier, ClaimedReconciler } from '../../src/persistence/telegram-planning-trusted.ts';
import type { ProviderRequestReadback } from '../../src/persistence/telegram-planning-trusted.ts';
import { buildClaimedTurn, TelegramPlanningTurns } from '../../src/persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { planningTestTurnContext } from '../fixtures/telegram-planning-manifest.ts';
import { claimedSynthesisReadback } from '../../src/reasoning/claimed-step.ts';
import { prepareClaimedSynthesis as prepareClaimedTurn } from '../../src/reasoning/claimed-evidence.ts';
import { provision } from './pg-fixture.ts';
import { telegramPlanningFenceCases } from './telegram-planning-fence.ts';
import { telegramPlanningCliDispatchCases } from './telegram-planning-cli-dispatch.ts';
import { telegramSnapshotTestKey } from './telegram-planning-turns.ts';
import { telegramPlanningLostRequestCases } from './telegram-planning-lost-request.ts';
import { bindClaimedPrompt, claimedPromptOf } from './fixtures/claimed-prompts.ts';
import { blockedBy, holderPid, holdInTransaction, pending } from './fixtures/lock-barrier.ts';
import { revokeTelegramPlanningDirectInput } from '../../src/persistence/telegram-planning-manifest.ts';
import { listenReceiptVerifier } from '../../deploy/g5/host/g5-planner-verifier.ts';
import type { ClaimedReceiptVerification } from '../../src/persistence/telegram-planning-trusted.ts';
import { createReceiptVerifyClient } from '../../src/reasoning/receipt-verify-client.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;
const denied = (code: string) => (error: unknown) => error instanceof Error && error.message === code;

type Live = { goal: GoalPath; receipt: PlanningClaimReceipt; claimRef: PlanningClaimRef };
type Commissioned = { admin: ConnectionPool; claims: TelegramPlanningClaims; worker: TenantContext;
  workerBroker: PrincipalBroker<unknown>; binding: PlanningClaimsBinding; decrypt?: ArtifactDecryptor;
  // The revoke-vs-dispatch racers' own pool (tgp1b-revoke-cas-design.md); `admin` (one connection) only observes.
  race?: ConnectionPool };

// The canonical synthesis turn of another live attempt, prepared as the turn cases prepare goal(501)'s: snapshot pin
// written by the trusted writer, facts read by the worker, one stored turn.
// I6 custody (tgp1b-snapshot-key-design.md): `custody` replaces the in-process test key with the snapshot reader's
// keyring over its IPC: the trusted writer seals under the pinned active ID, the worker opens through the reader.
// `pin` is the writer's per-attempt active-ID read; `keyId` is the ID the attempt's files are expected to carry.
export type SnapshotCustody = { seal: Pick<ArtifactEncryption, 'seal'>; pin: () => Promise<string>; keyId: string; open: ArtifactDecryptor };
// `beforePrepare`: runs once the snapshot is written and before the turn is prepared (its export pins the lineage).
export async function prepareClaimedSynthesis({ admin, claims, worker, workerBroker, binding }: Commissioned, live: Live,
  custody?: SnapshotCustody, beforePrepare?: () => Promise<void>) {
  const owner = worker.principal.subject;
  const keyId = custody?.keyId ?? 'telegram-snapshot-key';
  const brainId = claims.providerGrantPolicy.brainId;
  await provision(admin, sql => sql.query(`INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)
    ON CONFLICT (scope_id,brain_id) DO NOTHING`, [scopeKey(live.goal.scope), brainId, owner.principalId, keyId,
    { version: 1, kind: 'product', scope: live.goal.scope, brainId, ownerPrincipalId: owner.principalId, keyId }]).then(() => undefined));
  const write = telegramSnapshotWriter(admin, custody?.seal ?? new ArtifactEncryption(() => Promise.resolve(telegramSnapshotTestKey)),
    custody?.pin ?? keyId,
    [{ scope: live.goal.scope, principalId: owner.principalId, actorId: owner.actorId, purpose: 'reason', export: true }]);
  const target = snapshotTarget(claims, binding.route);
  const commit = 'c'.repeat(40);
  await write({ path: live.goal, attemptId: live.receipt.attemptId, environmentId: binding.environmentId,
    collectorPrincipalId: 'telegram-snapshot-reader', observedAt: live.receipt.issuedAt }, claims, target,
  { commit, files: target.paths.map(path => ({ path, bytes: new TextEncoder().encode(`${commit}:${path}`) })) });
  await beforePrepare?.();
  const turns = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  // tgp1b-intake-design.md §1, I2 GREEN on real roles: the claimed path exports the Owner-authorized direct input (0128
  // definer, synthesis use) and the snapshot files (the worker's goal-artifact collector, export/verify grant port), in
  // turn order; builds the prompt from those exact values; binds the evidence manifest and prompt digests into the turn
  // and stores it before any start. Only the snapshot key opens: an intake-key lookup throws.
  const snapshots = new ArtifactEncryption(() => Promise.resolve(telegramSnapshotTestKey));
  const opened: string[] = [];
  const open: ArtifactDecryptor = (keyId, ciphertext, sealed) => {
    opened.push(keyId);
    if (keyId !== keyIdSnapshot) return Promise.reject(new Error('claimed_evidence_key'));
    return custody ? custody.open(keyId, ciphertext, sealed) : snapshots.open(keyId, ciphertext, sealed);
  };
  const keyIdSnapshot = keyId;
  const planning = new TelegramPlanningAttempts(workerBroker.transactions, worker, () => binding);
  const denials: unknown[] = [];
  const prepare = () => prepareClaimedTurn({ broker: workerBroker, worker, binding: () => binding, claims, planning, goal: live.goal,
    open, turns, receipt: live.receipt, route: productionPlannerRoute, signal: new AbortController().signal,
    denials: denial => denials.push(denial) });
  const ready = await prepare();
  assert.equal(ready.kind, 'ready', JSON.stringify({ ready, denials }));
  if (ready.kind !== 'ready') throw new Error('unreachable');
  assert.deepEqual(denials, []);
  assert.ok(opened.length > 0 && opened.every(id => id === keyId));
  const facts = await turns.facts(live.claimRef);
  assert.ok(facts);
  // The stored turn is the canonical turn of those facts with the bound context; the prompt is the one it binds.
  assert.equal(canonicalDigest(ready.turn), canonicalDigest(buildClaimedTurn({ receipt: live.receipt, claims, facts, slot: 'synthesis',
    route: productionPlannerRoute, context: ready.turn.context ?? planningTestTurnContext('missing') })));
  assert.equal(ready.turn.context?.promptDigest, sha256(Buffer.from(ready.prompt, 'utf8')));
  assert.ok(ready.prompt.includes(JSON.stringify(live.goal.goalId)) || ready.prompt.includes(live.goal.goalId));
  // Restart: the same export again returns the stored turn and the same prompt (re-export equality).
  assert.deepEqual(await prepare(), ready);
  bindClaimedPrompt(ready.turn, ready.prompt);
  return { turn: ready.turn, turnDigest: ready.turnDigest };
}

// Move the fixture clock relative to this committed dispatch, preserving its actual lease duration.
export async function ageClaimedLease(admin: ConnectionPool, scope: string, turnId: string, elapsedSeconds: 120 | 180) {
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    const changed = await sql.query(`UPDATE v2.telegram_planning_starts
      SET started_at = statement_timestamp() - $3 * interval '1 second',
          lease_expires_at = statement_timestamp() - $3 * interval '1 second' + (lease_expires_at - started_at)
      WHERE scope_id = $1 AND turn_id = $2 AND dispatch_state = 'dispatched' AND observation IS NULL
        AND lease_expires_at - started_at = interval '180 seconds'`, [scope, turnId, elapsedSeconds]);
    assert.equal(changed.rowCount, 1);
  }));
}

// TGP-P1b budget (#574, tgp1b-budget.md §1, tgp1b-cap.md) against real roles, on two live claimed attempts of one route:
// the worker writes no finance row and runs no trusted definer; a start aborted before the reservation leaves nothing;
// two Goals race the route window's last planner reservation and exactly one start commits; a second start of a
// committed turn never starts again; the settlement comes only from the request the provider adapter bound, read back
// independently (a worker-made receipt or another turn's generation never settles); no plan row is written.
// The commissioned signed window total is 851968: two planner turns for the whole route window (tgp1b-cap.md §1 defaults).
// Rows 3-7 of tgp1b-budget.md: rolled-back probes for every window, account, binding, grant and control boundary; a
// two-connection race for the last reservation; both Goals reserving while the total holds; control before dispatch;
// lost ACK, reconcile and observation ordering; settlement after expiry.
// Returns the revocation case the claim cases run after the second attempt's grant is revoked.
export async function telegramPlanningStartCases(commissioned: Commissioned, first: Live & { turn: ClaimedTurn; turnDigest: string },
  second: Live & { turn: ClaimedTurn; turnDigest: string }) {
  const { admin, claims, worker, workerBroker, binding } = commissioned;
  const scope = scopeKey(first.goal.scope);
  const windowId = claims.budget.windowId;
  const environmentId = binding.environmentId;
  const attempts = new TelegramPlanningAttempts(workerBroker.transactions, worker, () => binding);
  const policy = { gate: new PolicyGate(workerBroker), grant: attempts.grant };
  const invocations = [first.turn.invocation.invocationId, second.turn.invocation.invocationId];
  const ledger = () => withConnection(admin, async sql => z.object({ calls: z.int(), micros: z.int(), reservations: z.int(),
    g3: z.int(), starts: z.int(), reserved: z.int(), settled: z.int(), plans: z.int() }).parse((await sql.query(`SELECT
      (SELECT calls FROM v2.reasoning_windows WHERE scope_id=$1 AND window_id=$2) AS calls,
      (SELECT reserved_micros FROM v2.reasoning_windows WHERE scope_id=$1 AND window_id=$2) AS micros,
      (SELECT count(*)::int FROM v2.usage_reservations WHERE scope_id=$1 AND invocation_id = ANY($3)) AS reservations,
      (SELECT count(*)::int FROM v2.g3_reservations WHERE scope_id=$1 AND invocation_id = ANY($3)) AS g3,
      (SELECT count(*)::int FROM v2.telegram_planning_starts WHERE scope_id=$1 AND invocation_id = ANY($3)) AS starts,
      (SELECT count(*)::int FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id = ANY($3) AND kind='reservation') AS reserved,
      (SELECT count(*)::int FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id = ANY($3) AND kind='settlement') AS settled,
      (SELECT count(*)::int FROM v2.plan_versions WHERE scope_id=$1 AND goal_id = ANY($4)) AS plans`,
    [scope, windowId, invocations, [first.goal.goalId, second.goal.goalId]])).rows[0]));
  const start = (live: { turn: ClaimedTurn; turnDigest: string }, signal = new AbortController().signal) => startClaimedPlanningTurn({
    broker: workerBroker.transactions, policy, context: worker, planning: attempts, turn: live.turn, turnDigest: live.turnDigest,
    route: productionPlannerRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS, signal });
  const empty = { calls: 0, micros: 0, reservations: 0, g3: 0, starts: 0, reserved: 0, settled: 0, plans: 0 };
  assert.deepEqual(await ledger(), empty);

  // The worker writes no finance row, runs no private or trusted definer and reads no trusted table.
  const asWorker = (statement: string) => workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' }, sql => sql.query(statement));
  const turnId = first.turn.turnId;
  for (const statement of [
    `INSERT INTO v2.usage_reservations (scope_id, invocation_id, account_id, body) VALUES ('${scope}', 'x', 'account-1', '{}')`,
    `INSERT INTO v2.usage_ledger (scope_id, invocation_id, account_id, record_id, kind, body) VALUES ('${scope}', 'x', 'a', 'r', 'reservation', '{}')`,
    `INSERT INTO v2.g3_reservations (scope_id, invocation_id, window_id, micros) VALUES ('${scope}', 'x', '${windowId}', 0)`,
    `UPDATE v2.reasoning_windows SET reserved_micros = 0 WHERE window_id = '${windowId}'`,
    `SELECT v2.reserve_claimed_turn('${turnId}', '${first.turnDigest}', '${first.claimRef.grantSetDigest}')`,
    `SELECT v2.record_telegram_planning_provider_request('${turnId}', 'lease', 'gen-forged')`,
    `SELECT v2.claimed_provider_request('${turnId}')`,
    `SELECT v2.record_telegram_planning_receipt('${turnId}', '${'0'.repeat(64)}', '{}'::jsonb)`,
    `SELECT v2.record_telegram_planning_stop_proof('${turnId}', 'p', 'l', NULL::text, 'provider_terminal', '{}'::jsonb)`,
    `SELECT v2.reconcile_claimed_start('${turnId}', 'p')`,
    `SELECT v2.recover_telegram_planning_provider_request('${turnId}', 'lease', 'gen-forged', '{}'::jsonb)`,
    'SELECT v2.raise_claimed_hold_alerts()', 'SELECT count(*) FROM v2.telegram_planning_hold_alerts',
    `SELECT v2.bind_telegram_planning_window('${binding.route.routeId}', 1)`,
    'SELECT count(*) FROM v2.telegram_planning_receipts', 'SELECT count(*) FROM v2.telegram_planning_stop_proofs',
    'SELECT count(*) FROM v2.telegram_planning_provider_requests', 'SELECT count(*) FROM v2.telegram_planning_route_windows']) {
    await assert.rejects(asWorker(statement), (error: unknown) => sqlState(error) === '42501', statement);
  }
  assert.deepEqual(await ledger(), empty);

  // A crash before the commit: the start transaction ran its allow row, debit and start insert, then the process died
  // before COMMIT. Everything rolls back.
  const crashing = { run: <T>(...args: Parameters<typeof workerBroker.transactions.run<T>>) => workerBroker.transactions.run<T>(args[0], args[1],
    async sql => { await args[2](sql); throw new Error('crash_before_commit'); }, args[3]) };
  await assert.rejects(startClaimedPlanningTurn({ broker: crashing, policy, context: worker, planning: attempts, turn: first.turn,
    turnDigest: first.turnDigest, route: productionPlannerRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS, signal: new AbortController().signal }),
  { message: 'crash_before_commit' });
  assert.deepEqual(await ledger(), empty);

  // Probes (tgp1b-budget.md rows 3-5 boundaries): the production start runs to its end in a worker transaction that is
  // then rolled back, so one live turn can be tried against many window, account, binding and grant states. Every
  // fixture write below is the superuser's (no runtime role changes a window, an account cap, a route binding, a grant
  // expiry or a lease), and each is restored before the next.
  class Probed extends Error { constructor(readonly value: unknown) { super('probed'); } }
  const rolledBack = { run: <T>(...args: Parameters<typeof workerBroker.transactions.run<T>>) => workerBroker.transactions.run<T>(args[0],
    args[1], async sql => { throw new Probed(await args[2](sql)); }, args[3]) };
  const probe = async (live: { turn: ClaimedTurn; turnDigest: string }) => {
    try {
      await startClaimedPlanningTurn({ broker: rolledBack, policy, context: worker, planning: attempts, turn: live.turn,
        turnDigest: live.turnDigest, route: productionPlannerRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS, signal: new AbortController().signal });
      return { outcome: 'committed', remainingMs: 0 };
    } catch (error: unknown) {
      if (error instanceof Probed) {
        return { outcome: 'started', remainingMs: z.object({ deadline: z.number() }).parse(error.value).deadline - performance.now() };
      }
      return { outcome: error instanceof Error ? error.message : String(error), remainingMs: 0 };
    }
  };
  const superuser = (statement: string, values: unknown[] = [], replica = false) => withConnection(admin, client => transaction(client,
    async sql => {
      if (replica) await sql.query('SET LOCAL session_replication_role = replica');
      return (await sql.query(statement, values)).rowCount ?? 0;
    }));
  const setWindow = (assignment: string) => superuser(`UPDATE v2.reasoning_windows SET ${assignment}
    WHERE scope_id = $1 AND window_id = $2 AND lane = 'g3'`, [scope, windowId]);
  const opened = z.object({ starts: z.date(), ends: z.date(), max: z.int(), cap: z.coerce.number() }).parse((await withConnection(admin,
    sql => sql.query(`SELECT starts_at AS starts, ends_at AS ends, max_calls AS max, openrouter_cap_micros AS cap
      FROM v2.reasoning_windows WHERE scope_id = $1 AND window_id = $2 AND lane = 'g3'`, [scope, windowId]))).rows[0]);
  const restoreWindow = () => superuser(`UPDATE v2.reasoning_windows SET starts_at = $3, ends_at = $4, max_calls = $5,
    openrouter_cap_micros = $6 WHERE scope_id = $1 AND window_id = $2 AND lane = 'g3'`,
  [scope, windowId, opened.starts, opened.ends, opened.max, opened.cap]);
  // `baseline` is the ledger the fixture write itself left (the window counter the superuser set), unchanged by the probe.
  const expect = async (live: { turn: ClaimedTurn; turnDigest: string }, outcome: string, label: string, baseline = empty) => {
    const result = await probe(live);
    assert.equal(result.outcome, outcome, label);
    assert.deepEqual(await ledger(), baseline, label);
    return result;
  };
  // The signed route total is two planner turns (851968); the provisioned window cap is larger.
  assert.equal(claims.budget.capMicros, 851_968);
  await expect(first, 'started', 'baseline');
  await expect(second, 'started', 'baseline, second Goal');

  // Row 4 boundaries. Window calls: the last call fits, none past it.
  await setWindow('calls = 1, max_calls = 1');
  await expect(first, 'budget_reservation_unavailable', 'window calls exhausted', { ...empty, calls: 1 });
  await setWindow('calls = 0, max_calls = 1');
  await expect(first, 'started', 'last window call');
  await setWindow('calls = 0');
  await restoreWindow();
  // Window micros: a full ceiling fits exactly, one micro less does not.
  await setWindow('openrouter_cap_micros = 425984');
  await expect(first, 'started', 'last window micros');
  await setWindow('openrouter_cap_micros = 425983');
  await expect(first, 'budget_reservation_unavailable', 'window micros one short');
  await restoreWindow();
  // Window time: ended, not yet open, and ending within the lease (the lease is cut at ends_at).
  await setWindow('ends_at = clock_timestamp()');
  await expect(first, 'budget_reservation_unavailable', 'window ended');
  await restoreWindow();
  await setWindow("starts_at = clock_timestamp() + interval '1 minute'");
  await expect(first, 'budget_reservation_unavailable', 'window not open');
  await restoreWindow();
  await setWindow("ends_at = clock_timestamp() + interval '5 seconds'");
  const cut = await expect(first, 'started', 'window ends within the lease');
  assert.ok(cut.remainingMs > 0 && cut.remainingMs <= 5_000, String(cut.remainingMs));
  await restoreWindow();
  // Account cap (the billing account's meter across every scope): the last call and a full ceiling fit, one micro short
  // does not. The account row is restored as found.
  const account = (await withConnection(admin, sql => sql.query(`SELECT max_calls, cap_micros::text AS cap FROM v2.budget_accounts
    WHERE account_id = $1`, [claims.budget.billingAccountId]))).rows[0];
  const meter = z.object({ calls: z.coerce.number(), micros: z.coerce.number() }).parse((await withConnection(admin, sql => sql.query(
    'SELECT account_calls AS calls, account_micros AS micros FROM v2.g3_budget_usage($1,$2,$3)',
    [claims.budget.billingAccountId, scope, first.goal.goalId]))).rows[0]);
  const setAccount = (calls: number, micros: number) => superuser(`INSERT INTO v2.budget_accounts (account_id, max_calls, cap_micros)
    VALUES ($1,$2,$3) ON CONFLICT (account_id) DO UPDATE SET max_calls = EXCLUDED.max_calls, cap_micros = EXCLUDED.cap_micros`,
  [claims.budget.billingAccountId, calls, micros]);
  await setAccount(meter.calls + 1, meter.micros + 425_984);
  await expect(first, 'started', 'last account call and micros');
  await setAccount(meter.calls + 1, meter.micros + 425_983);
  await expect(first, 'budget_reservation_unavailable', 'account micros one short');
  if (meter.calls > 0) {
    await setAccount(meter.calls, meter.micros + 5_000_000);
    await expect(first, 'budget_reservation_unavailable', 'account calls exhausted');
  }
  if (account) await setAccount(z.int().parse(account.max_calls), Number(account.cap));
  else await superuser('DELETE FROM v2.budget_accounts WHERE account_id = $1', [claims.budget.billingAccountId]);

  // Row 3 swaps. The installer's route binding names the window's route, environment, account and cost center: change
  // any of them, or drop the binding, and the window reserves nothing.
  const bound = z.object({ environment_id: z.string(), route_id: z.string(), account_id: z.string(), cost_center_id: z.string() })
    .parse((await withConnection(admin, sql => sql.query(`SELECT environment_id, route_id, account_id, cost_center_id
      FROM v2.telegram_planning_route_windows WHERE scope_id = $1 AND window_id = $2`, [scope, windowId]))).rows[0]);
  for (const [column, value] of [['environment_id', 'other-environment'], ['account_id', 'account-2'],
    ['cost_center_id', 'cost-center-2']] as const) {
    assert.equal(await superuser(`UPDATE v2.telegram_planning_route_windows SET ${column} = $3 WHERE scope_id = $1 AND window_id = $2`,
      [scope, windowId, value]), 1);
    await expect(first, 'budget_reservation_unavailable', `route binding ${column} swapped`);
    await superuser(`UPDATE v2.telegram_planning_route_windows SET ${column} = $3 WHERE scope_id = $1 AND window_id = $2`,
      [scope, windowId, bound[column]]);
  }
  await superuser('DELETE FROM v2.telegram_planning_route_windows WHERE scope_id = $1 AND window_id = $2', [scope, windowId]);
  await expect(first, 'budget_reservation_unavailable', 'unbound window');
  await superuser(`INSERT INTO v2.telegram_planning_route_windows (scope_id, window_id, environment_id, route_id, account_id, cost_center_id)
    VALUES ($1,$2,$3,$4,$5,$6)`, [scope, windowId, bound.environment_id, bound.route_id, bound.account_id, bound.cost_center_id]);
  // A pilot owner never takes the route's window (the owner trigger fires for every role, the superuser included).
  await assert.rejects(withConnection(admin, sql => sql.query('INSERT INTO v2.pilot_window_owners (scope_id, window_id, goal_id) VALUES ($1,$2,$3)',
    [scope, windowId, first.goal.goalId])), (error: unknown) => sqlState(error) === '23514');
  // One attempt's turn carrying the other attempt's grant set or business grant is not the stored turn: refused.
  for (const [label, turn] of [
    ['grant set swapped', { ...first.turn, claim: { ...first.turn.claim, grantSetDigest: second.claimRef.grantSetDigest } }],
    ['business grant swapped', { ...first.turn, businessGrant: second.turn.businessGrant }]] as const) {
    const result = await probe({ turn, turnDigest: canonicalDigest(turn) });
    assert.ok(['planning_grant_set_mismatch', 'claimed_turn_binding'].includes(result.outcome), `${label}: ${result.outcome}`);
    assert.deepEqual(await ledger(), empty, label);
  }

  // Row 5, control before start: an expired grant of the attempt, or a disabled launcher, wins over the start: no debit,
  // no start. Restored after.
  const setGrantExpiry = async (live: Live, expression: string) => {
    const grant = await attempts.grantOf({ attemptId: live.receipt.attemptId }, 'caller_evidence_export');
    assert.ok(grant);
    for (const table of ['grants', 'telegram_planning_attempt_grants']) {
      await superuser(`UPDATE v2.${table} SET expires_at = ${expression} WHERE scope_id = $1 AND grant_id = $2`, [scope, grant.grantId], true);
    }
    return grant;
  };
  const exportGrant = async (live: Live) => {
    const grant = await attempts.grantOf({ attemptId: live.receipt.attemptId }, 'caller_evidence_export');
    assert.ok(grant?.expiresAt);
    return grant.expiresAt;
  };
  const secondExpiry = await exportGrant(second);
  await setGrantExpiry(second, "issued_at + interval '1 millisecond'");
  await expect(second, 'planning_grant_expired', 'grant expired before start');
  await setGrantExpiry(second, `'${secondExpiry}'::timestamptz`);
  const launcher = [scope, first.turn.tool.manifestId, first.turn.tool.manifestVersion];
  await superuser('UPDATE v2.tool_enablement SET enabled = false WHERE scope_id = $1 AND manifest_id = $2 AND manifest_version = $3', launcher);
  await expect(first, 'reasoning_launcher_binding_mismatch', 'launcher disabled before start');
  await superuser('UPDATE v2.tool_enablement SET enabled = true WHERE scope_id = $1 AND manifest_id = $2 AND manifest_version = $3', launcher);
  await expect(first, 'started', 'all restored');

  // Row 4 race: the provisioned window cap leaves room for exactly one more planner reservation. Two Goals race it on two
  // connections: the conditional debit serializes them, exactly one commits, the loser writes nothing.
  await setWindow('openrouter_cap_micros = 851967');
  const raced = await Promise.allSettled([start(first), start(second)]);
  const won = raced.flatMap((result, index) => result.status === 'fulfilled' ? [index] : []);
  // Diagnostics only (no retry, no catch): a lock cycle names its SQLSTATE, detail and statement context.
  const failure = (reason: unknown) => {
    const fields = typeof reason === 'object' && reason !== null ? reason as { code?: unknown; detail?: unknown; where?: unknown } : {};
    return { message: String(reason), code: fields.code, detail: fields.detail, where: fields.where };
  };
  assert.equal(won.length, 1, JSON.stringify(raced.map(result => result.status === 'fulfilled' ? 'fulfilled' : failure(result.reason))));
  const lost = raced.find(result => result.status === 'rejected');
  assert.ok(lost && denied('budget_reservation_unavailable')(lost.reason), JSON.stringify(failure(lost?.reason)));
  const winner = won[0] === 0 ? first : second;
  const loser = won[0] === 0 ? second : first;
  const started = (raced[won[0]!] as PromiseFulfilledResult<Awaited<ReturnType<typeof start>>>).value;
  const once = { ...empty, calls: 1, micros: 425_984, reservations: 1, g3: 1, starts: 1, reserved: 1 };
  assert.deepEqual(await ledger(), once);
  // The loser again: still no room, still nothing written.
  await assert.rejects(start(loser), denied('budget_reservation_unavailable'));
  // A crash after the commit: the retry finds the committed start and never starts again (the lease is live).
  await assert.rejects(start(winner), (error: unknown) => error instanceof ClaimedTurnInProgress && error.retryAfterMs > 0);
  assert.deepEqual(await ledger(), once);

  // Row 3: with the signed total (851968) still holding a planner turn, the other Goal reserves too, on the same window,
  // each invocation attributed to its own Goal. The route total is then spent.
  await restoreWindow();
  const loserStarted = await start(loser);
  const both = { ...empty, calls: 2, micros: 851_968, reservations: 2, g3: 2, starts: 2, reserved: 2 };
  assert.deepEqual(await ledger(), both);
  assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT invocation_id, goal_id FROM v2.usage_reservations
    WHERE scope_id = $1 AND invocation_id = ANY($2) ORDER BY invocation_id`, [scope, invocations]))).rows,
  [first, second].map(live => ({ invocation_id: live.turn.invocation.invocationId, goal_id: live.goal.goalId }))
    .sort((a, b) => a.invocation_id < b.invocation_id ? -1 : 1));
  await assert.rejects(start(loser), (error: unknown) => error instanceof ClaimedTurnInProgress);
  const dispatchState = async (live: { turn: ClaimedTurn }) => z.string().parse((await withConnection(admin, sql => sql.query(
    'SELECT dispatch_state FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = $2', [scope, live.turn.turnId]))).rows[0]?.dispatch_state);

  // tgp1b-3c.md Q3 on the winner's committed pending start (every transaction rolled back): the adapter CAS writes no
  // worker session setting, and the private fence helper agrees with the worker wrapper.
  await telegramPlanningFenceCases({ admin, worker: { run: asWorker }, turn: winner.turn, leaseId: started.leaseId, environmentId });
  assert.deepEqual(await ledger(), both);
  // tgp1b-3c.md Q2 on both committed pending starts (one transaction, rolled back): a lost request ID holds the whole
  // reservation and raises an alert; only an authenticated unique correlation recovers the binding a proof needs.
  await telegramPlanningLostRequestCases({ admin, environmentId, billingAccountId: claims.budget.billingAccountId,
    first: { turn: winner.turn, leaseId: started.leaseId }, second: { turn: loser.turn, leaseId: loserStarted.leaseId } });
  assert.deepEqual(await ledger(), both);
  assert.deepEqual([await dispatchState(winner), await dispatchState(loser)], ['pending', 'pending']);

  // Dispatch through the provider adapter (tgp1b-adapter.md): its compare-and-set pending -> dispatched, one POST, the
  // provider's request ID bound before it answers. The provider here is a counting fake (the worker holds no key).
  const reconciler = new ClaimedReconciler(admin, environmentId);
  const proof = (live: { turn: ClaimedTurn }, tag: string) => 'tgp-proof-' + canonicalDigest([live.turn.turnId, tag]);
  const stopEvidence = { evidenceId: 'tgp-stop-evidence', revision: 1, digest: 'a'.repeat(64) };
  const requestId = 'gen-' + winner.turn.turnId.slice(-16);
  const receipt = { raw: { source: 'provider', eventId: requestId, sourceVersion: 'openrouter-chat-v1', usage: { input_tokens: 10, output_tokens: 5 } },
    served: winner.turn.invocation.requested, servedSource: 'provider_reported', providerRequestId: requestId } as const;
  // TGP-P1b I3: the planner's reply is a real draft over the winner's own evidence (the direct input and one snapshot
  // file), on the route's commissioned command and check, so the CLI cases assemble the candidate from what was sealed.
  const output = { alternatives: [], candidate: {
    interpretation: 'Thêm kiểm tra đầu vào cho tệp nguồn', estimate: { minutes: 10, costMicrodollars: 1000 }, risk: 'medium',
    riskNotes: [], claims: [{ kind: 'assumption', statement: 'The existing unit runner covers the new test',
      validationMethod: 'Run the unit command on the snapshot commit' }], ownerQuestions: [], evidence: [winner.turn.input.ref],
    tasks: [{ taskId: 'task-1', title: 'Thêm kiểm tra đầu vào', repositoryId: claims.repositories[0]!.repositoryId, risk: 'medium',
      dependencies: [], allowedPaths: ['src'], commands: ['unit'], checks: ['unit-green'], actions: [],
      evidence: [winner.turn.evidence[0]!.ref], produces: [], consumes: [] }],
  } };
  let posts = 0;
  const planner: PlannerTurn = async () => {
    posts += 1;
    await new Promise(resolve => setTimeout(resolve, 50));
    return { ok: true, receipt, proposal: output, billedMicros: 50_000 };
  };
  const dispatcher = new ClaimedPlannerDispatch(admin, environmentId, planner);
  // A lease that is not the start's never dispatches.
  assert.deepEqual(await dispatcher.dispatch(winner.turn, 'tgp-lease-' + '0'.repeat(64), claimedPromptOf(winner.turn)), { kind: 'refused' });
  assert.equal(await dispatchState(winner), 'pending');
  // tgp1b-revoke-cas-design.md, API synthesis, both orders, on real production-role connections (v2_provision revoke,
  // v2_planner_adapter CAS). The revoke holds the route-manifest key exclusive through commit; the CAS holds it shared.
  const authorization = [binding.environmentId, binding.route.routeId, 'direct-input-1'];
  const restoreAuthorization = async () => assert.equal(await superuser(`UPDATE v2.telegram_planning_input_authorizations
    SET revoked_at = NULL WHERE (environment_id, route_id, authorization_id) = ($1,$2,$3)`, authorization, true), 1);
  // Every racer runs on `race`; the one-connection `admin` pool only observes, so no racer ever waits for its pool.
  const { race } = commissioned;
  assert.ok(race, 'the revoke-vs-dispatch races need their own pool');
  const raceDispatcher = new ClaimedPlannerDispatch(race, environmentId, planner);
  // Revoke first: paused after its update, before commit. The dispatch blocks on it, then refuses: no POST, still pending.
  const revokeHeld = holdInTransaction('synthesis revoke-first');
  const revoking = pending(revokeTelegramPlanningDirectInput(race, binding, 'direct-input-1', revokeHeld.hook));
  const revokePid = await holderPid(revokeHeld, [revoking]);
  const blockedDispatch = pending(raceDispatcher.dispatch(winner.turn, started.leaseId, claimedPromptOf(winner.turn)));
  assert.equal((await blockedBy(admin, revokeHeld, revokePid, [revoking, blockedDispatch], 'dispatch waits on revoke')).length, 1);
  revokeHeld.release();
  assert.equal(await revoking, true);
  assert.deepEqual(await blockedDispatch, { kind: 'refused' });
  assert.equal(posts, 0);
  assert.equal(await dispatchState(winner), 'pending');
  await restoreAuthorization();
  // CAS first, with Row 6 (two concurrent IPC requests for one start, then a replay of a lost ACK): the winning CAS is
  // paused after its update, before commit. The other request and the revoke both wait on it. The CAS commits: exactly
  // one POST, even though the revoke commits before the POST returns; the replay adds none; and a fresh pending start
  // under the revoked authorization (the other Goal's) refuses, independently of replay protection.
  const casHeld = holdInTransaction('synthesis CAS-first');
  const hooked = new ClaimedPlannerDispatch(race, environmentId, planner, { afterCas: casHeld.hook });
  const winning = pending(hooked.dispatch(winner.turn, started.leaseId, claimedPromptOf(winner.turn)));
  const casPid = await holderPid(casHeld, [winning]);
  const racing = pending(raceDispatcher.dispatch(winner.turn, started.leaseId, claimedPromptOf(winner.turn)));
  // The racing request waits on the start row first, so the revoke queues behind the CAS, not ahead of the racer.
  assert.equal((await blockedBy(admin, casHeld, casPid, [winning, racing], 'racer waits on CAS')).length, 1);
  const revokeAfter = pending(revokeTelegramPlanningDirectInput(race, binding, 'direct-input-1'));
  assert.equal((await blockedBy(admin, casHeld, casPid, [winning, racing, revokeAfter], 'revoke waits on CAS', 2)).length, 2);
  casHeld.release();
  const dispatched = await Promise.all([winning, racing]);
  assert.deepEqual(dispatched.map(outcome => outcome.kind), ['answered', 'refused']);
  assert.equal(await revokeAfter, true);
  assert.deepEqual(await dispatcher.dispatch(winner.turn, started.leaseId, claimedPromptOf(winner.turn)), { kind: 'refused' });
  assert.equal(posts, 1);
  assert.equal(await dispatchState(winner), 'dispatched');
  assert.deepEqual(await dispatcher.dispatch(loser.turn, loserStarted.leaseId, claimedPromptOf(loser.turn)), { kind: 'refused' });
  assert.equal(posts, 1);
  assert.equal(await dispatchState(loser), 'pending');
  await restoreAuthorization();
  // The worker has no dispatch of its own any more, and cannot run the adapter's compare-and-set.
  assert.equal(await workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read', recoveryShared: true }, async sql =>
    (await sql.query('SELECT v2.check_telegram_planning_start($1,$2,$3,true) AS ok',
      [winner.turn.turnId, winner.claimRef.grantSetDigest, started.leaseId])).rows[0]?.ok), false);
  await assert.rejects(asWorker(`SELECT v2.dispatch_claimed_turn('${winner.turn.turnId}', '${started.leaseId}')`),
    (error: unknown) => sqlState(error) === '42501');
  // Row 7: a live lease is never closed by the reconciler.
  assert.equal(await reconciler.reconcile(winner.turn, proof(winner, 'live')), 'in_progress');
  const generations = new Map<string, Awaited<ReturnType<ProviderRequestReadback>>>();
  const readback: ProviderRequestReadback = id => Promise.resolve(generations.get(id) ?? { kind: 'missing' });
  const observationKey = randomBytes(32);
  // I6d slice 2: the worker's verification calls, as the store made them (replayed over the verifier IPC below).
  const verifier = new ClaimedReceiptVerifier(admin, environmentId, readback);
  const verifications: Parameters<ClaimedReceiptVerification['verify']>[] = [];
  const store = new ClaimedPlanningStore(workerBroker.transactions, worker, winner.turn,
    new ArtifactEncryption(() => Promise.resolve(observationKey)), 'claimed-observation-key',
    { verify: (...args) => { verifications.push(args); return verifier.verify(...args); } });
  // I6c-3 step 4 (tgp1b-step3-gaps-decision.md 3, 5): the pre-seal synthesis readback over the same store, on its read-only
  // ports. While the lease is live and nothing is observed: in progress, with the lease's remaining time; no start, no
  // ledger row (one physical start: the start above).
  const synthesisTurns = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  const invocationOf = (live: Live & { turn: ClaimedTurn }) => ({ ...live.claimRef, turnId: live.turn.turnId,
    invocationId: live.turn.invocation.invocationId });
  const readBack = (live: Live & { turn: ClaimedTurn }, liveStore: ClaimedPlanningStore, synthesis = invocationOf(live)) =>
    claimedSynthesisReadback({ planning: attempts, turns: synthesisTurns, synthesis: { store: () => liveStore } }, synthesis);
  // Advance the persisted 180 s lease to the activity timeout boundary, then reopen through worker ports.
  await ageClaimedLease(admin, scope, winner.turn.turnId, 120);
  const inLease = await readBack(winner, store);
  assert.ok(inLease.kind === 'unsettled' && inLease.state === 'in_progress', JSON.stringify(inLease));
  assert.ok(inLease.retryAfterMs > 0 && inLease.retryAfterMs <= 60_000, String(inLease.retryAfterMs));
  assert.deepEqual(inLease.synthesis, invocationOf(winner));
  assert.deepEqual(await ledger(), both);
  // 0133 (NULL-safe digest): an envelope whose digest is missing or JSON null raises 22023 and writes nothing.
  const winnerWrites = async () => (await withConnection(admin, async sql => (await sql.query(`SELECT
    (SELECT count(*)::int FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = $2 AND observation IS NOT NULL) AS observations,
    (SELECT count(*)::int FROM v2.telegram_planning_receipts WHERE scope_id = $1 AND turn_id = $2) AS receipts`,
  [scopeKey(winner.goal.scope), winner.turn.turnId])).rows[0]));
  assert.deepEqual(await winnerWrites(), { observations: 0, receipts: 0 });
  for (const envelope of [{ keyId: 'claimed-observation-key' }, { keyId: 'claimed-observation-key', digest: null }]) {
    await assert.rejects(workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' }, sql => sql.query(
      'SELECT v2.record_telegram_planning_observation($1,$2::jsonb)', [winner.turn.turnId, JSON.stringify(envelope)])),
    (error: unknown) => sqlState(error) === '22023' && error instanceof Error && error.message === 'telegram_planning_observation_invalid',
    JSON.stringify(envelope));
    assert.deepEqual(await winnerWrites(), { observations: 0, receipts: 0 });
  }
  await ageClaimedLease(admin, scope, winner.turn.turnId, 180);
  assert.deepEqual(await readBack(winner, store), { kind: 'unsettled', state: 'reconciliation', synthesis: invocationOf(winner) });
  assert.deepEqual([await dispatchState(winner), posts, await winnerWrites(), await ledger()], ['dispatched', 1, { observations: 0, receipts: 0 }, both]);
  await store.observe({ output, receipt, billedUsd: 0.05 });
  // Row 7, observation first: the sealed observation is the fact; the reconciler never closes the start over it.
  assert.equal(await reconciler.reconcile(winner.turn, proof(winner, 'observed')), 'observed');
  const adapter = new ClaimedProviderRequests(admin, environmentId);
  // The adapter bound the request under the live start's lease, once: another lease or another ID is refused.
  await assert.rejects(adapter.bind(winner.turn, 'tgp-lease-' + '0'.repeat(64), requestId), denied('claimed_planning_provider_request_unbound'));
  await adapter.bind(winner.turn, started.leaseId, requestId);
  await assert.rejects(adapter.bind(winner.turn, started.leaseId, 'gen-other'), (error: unknown) => sqlState(error) === '23505');
  // Row 7: a stop proof for another request than the bound one, or with the CLI's terminal kind on an API turn, is refused.
  await assert.rejects(reconciler.recordStop(winner.turn, { terminal: 'provider_terminal', proofId: proof(winner, 'other-request'),
    launcherManifestId: winner.turn.tool.manifestId, providerRequestId: 'gen-other', evidence: stopEvidence }),
  (error: unknown) => sqlState(error) === '22023');
  await assert.rejects(reconciler.recordStop(winner.turn, { terminal: 'session_ended', proofId: proof(winner, 'session'),
    launcherManifestId: winner.turn.tool.manifestId, evidence: stopEvidence }), (error: unknown) => sqlState(error) === '22023');
  // Bound, but the readback has nothing yet (404), answers with another turn's real generation, or bills another amount
  // or served model than the sealed observation: parked, nothing recorded.
  await assert.rejects(store.settle(), denied('claimed_planning_reconciliation_required'));
  const billing = { billingPeriod: '2026-12', sessionId: null,
    evidence: { evidenceId: requestId, revision: 1, digest: canonicalDigest(receipt) } };
  for (const answer of [{ receipt: { ...receipt, providerRequestId: 'gen-other' }, billedUsd: 0.05 }, { receipt, billedUsd: 0.07 },
    { receipt: { ...receipt, served: { ...receipt.served, model: 'openai/gpt-6.2-mini' } }, billedUsd: 0.05 }]) {
    generations.set(requestId, { kind: 'terminal', billing, ...answer });
    await assert.rejects(store.settle(), denied('claimed_planning_reconciliation_required'));
  }
  assert.deepEqual(await ledger(), both);
  // Dispatched and observed, its provider readback not agreeing yet: the synthesis readback holds it for reconciliation (unsettled,
  // the same invocation), never a terminal park; nothing is started.
  assert.deepEqual(await readBack(winner, store), { kind: 'unsettled', state: 'reconciliation', synthesis: invocationOf(winner) });
  assert.deepEqual(await ledger(), both);
  // The independent readback of the bound request, agreeing with the observation, settles once. Row 5: dispatch won,
  // so the invocation settles even while its attempt's grant has expired (restored after).
  generations.set(requestId, { kind: 'terminal', receipt, billedUsd: 0.05, billing });
  const winnerExpiry = await exportGrant(winner);
  await setGrantExpiry(winner, "issued_at + interval '1 millisecond'");
  const settled = await store.settle();
  await setGrantExpiry(winner, `'${winnerExpiry}'::timestamptz`);
  assert.ok(settled);
  assert.equal(settled.usage.outcome, 'succeeded');
  assert.deepEqual(settled.usage.cost.kind === 'provider_billed' && [settled.usage.cost.amount, settled.usage.providerRequestId], ['0.05', requestId]);
  assert.deepEqual(settled.output, output);
  assert.equal(canonicalDigest((await store.settle())?.usage), canonicalDigest(settled.usage));
  // I6d 5b-2A (tgp1b-i6d5b2a-qab.md Q-A): a restarted worker's store over the narrowed observation capability (seal and
  // open only, bound to the commissioned key ID) reads the stored envelope back and answers the same settlement, never a
  // second one; a capability bound to another key ID cannot open it, and one with another key's bytes fails authentication.
  const narrowed = (keyId: string, key = observationKey): Pick<ArtifactEncryption, 'seal' | 'open'> => {
    const encryption = new ArtifactEncryption(requested => Promise.resolve(requested === keyId ? key : undefined));
    return { seal: (...args) => encryption.seal(...args), open: (...args) => encryption.open(...args) };
  };
  const restarted = (encryption: Pick<ArtifactEncryption, 'seal' | 'open'>) => new ClaimedPlanningStore(workerBroker.transactions,
    worker, winner.turn, encryption, 'claimed-observation-key', { verify: (...args) => verifier.verify(...args) });
  const settlements = await ledger();
  assert.equal(canonicalDigest((await restarted(narrowed('claimed-observation-key')).settle())?.usage), canonicalDigest(settled.usage));
  await assert.rejects(restarted(narrowed('claimed-observation-other')).settle(), denied('artifact_key_unavailable'));
  await assert.rejects(restarted(narrowed('claimed-observation-key', randomBytes(32))).settle(),
    { message: 'Unsupported state or unable to authenticate data' });
  assert.deepEqual(await ledger(), settlements);
  // I6d slice 2 (tgp1b-i6d-design.md row 2): the same verification over the peer-pinned verifier IPC, against the real
  // roles. The commissioned worker's duplicate concurrent calls converge on the one stored receipt (one readback, one
  // record call, both answered ok); another workload under the same CA is dropped before reading; nothing new is written
  // and nothing starts again.
  const ipcDirectory = mkdtempSync(join(tmpdir(), 'tgp-receipt-ipc-'));
  try {
    const certs = brokerFixtureCertificates(ipcDirectory);
    const path = join(ipcDirectory, 'verifier.sock');
    const listener = await listenReceiptVerifier({ ...certs.trust, ...certs.broker, workerUri: 'urn:gogo:worker', path }, verifier,
      [winner.goal.scope]);
    try {
      const agreed = verifications.at(-1);
      assert.ok(agreed);
      const client = createReceiptVerifyClient({ ...certs.trust, ...certs.worker, verifierUri: 'urn:gogo:broker', path });
      await Promise.all([client.verify(...agreed), client.verify(...agreed)]);
      await client.verify(...agreed);
      await assert.rejects(createReceiptVerifyClient({ ...certs.trust, ...certs.wrongWorkload, verifierUri: 'urn:gogo:broker', path })
        .verify(...agreed), denied('claimed_planning_reconciliation_required'));
      assert.deepEqual(await winnerWrites(), { observations: 1, receipts: 1 });
      assert.equal(posts, 1);
      assert.deepEqual(await ledger(), { ...both, settled: 1 });
    } finally { await listener.close(); }
  } finally { rmSync(ipcDirectory, { recursive: true, force: true }); }
  // Row 6: the author is sealed only for a verified served model equal to the pinned route.
  await assert.rejects(store.author(canonicalDigest(output), settled, productionCriticRoute), denied('claimed_planning_author_unavailable'));
  // Revoke after verification and settlement, immediately before entering the real author transaction.
  const fenced = await claimedSynthesisReadback({ planning: attempts, turns: synthesisTurns, synthesis: { store: () => ({
    settle: () => store.settle(), author: async (...args) => {
      assert.equal(await revokeTelegramPlanningDirectInput(race, binding, 'direct-input-1'), true);
      return store.author(...args);
    },
  }) } }, invocationOf(winner));
  assert.deepEqual(fenced, { kind: 'parked', code: 'claimed_planning_author_fenced' });
  assert.equal((await store.settle())?.author, undefined);
  await restoreAuthorization();
  // tgp1b-storage.md commit 2: on the pinned planner route the authorship is sealed (the handoff writer requires it), with
  // the digest of the reply the claimed path seals (runClaimedSynthesis: canonicalDigest of the settled output).
  assert.equal((await store.author(canonicalDigest(output), settled, productionPlannerRoute)).replyDigest, canonicalDigest(output));
  const winnerSettled = { ...both, settled: 1 };
  assert.deepEqual(await ledger(), winnerSettled);
  // Settled: a retry of the start is refused and starts nothing.
  await assert.rejects(start(winner), denied('claimed_planning_started'));
  assert.deepEqual(await ledger(), winnerSettled);
  // The late verified output, read back: the idempotent authorship holds and the attempt advances (twice: a duplicate
  // readback across a continue-as-new). Another invocation than the stored one answers the stored identity and settles
  // nothing. No start, no ledger row.
  for (let read = 0; read < 2; read++) {
    assert.deepEqual(await readBack(winner, store), { kind: 'synthesized', attemptId: winner.claimRef.attemptId });
  }
  const wrongInvocation = { ...invocationOf(winner), invocationId: loser.turn.invocation.invocationId };
  assert.deepEqual(await readBack(winner, store, wrongInvocation), { kind: 'unsettled', state: 'reconciliation', synthesis: invocationOf(winner) });
  assert.deepEqual(await ledger(), winnerSettled);

  // Row 5, start won but control before dispatch: the other Goal's start committed (pending); its attempt's grant then
  // expires, and the dispatch CAS is refused, so no provider call is made. A pending start has no stop proof; the
  // reconciler leaves it alone while its lease runs, and turns it absent once the lease is over (the lease end is the
  // superuser's write). Its settlement (failed, cost unknown, not reported) still runs while the grant is expired.
  const loserExpiry = await exportGrant(loser);
  await setGrantExpiry(loser, "issued_at + interval '1 millisecond'");
  assert.deepEqual(await dispatcher.dispatch(loser.turn, loserStarted.leaseId, claimedPromptOf(loser.turn)), { kind: 'refused' });
  assert.equal(posts, 1);
  assert.equal(await dispatchState(loser), 'pending');
  await assert.rejects(reconciler.recordStop(loser.turn, { terminal: 'provider_terminal', proofId: proof(loser, 'pending'),
    launcherManifestId: loser.turn.tool.manifestId, providerRequestId: 'gen-' + loser.turn.turnId.slice(-16), evidence: stopEvidence }),
  denied('claimed_planning_stop_unverified'));
  assert.equal(await reconciler.reconcile(loser.turn, proof(loser, 'pending')), 'in_progress');
  assert.equal(await superuser(`UPDATE v2.telegram_planning_starts SET lease_expires_at = clock_timestamp()
    WHERE scope_id = $1 AND turn_id = $2`, [scope, loser.turn.turnId], true), 1);
  assert.equal(await reconciler.reconcile(loser.turn, proof(loser, 'pending')), 'absent');
  const loserStore = new ClaimedPlanningStore(workerBroker.transactions, worker, loser.turn,
    new ArtifactEncryption(() => Promise.resolve(observationKey)), 'claimed-observation-key',
    new ClaimedReceiptVerifier(admin, environmentId, readback));
  const absent = await loserStore.settle();
  assert.ok(absent);
  assert.deepEqual([absent.usage.outcome, absent.usage.cost.kind, absent.output], ['failed', 'unknown', null]);
  assert.equal(canonicalDigest((await loserStore.settle())?.usage), canonicalDigest(absent.usage));
  await setGrantExpiry(loser, `'${loserExpiry}'::timestamptz`);
  assert.equal(await dispatchState(loser), 'absent');
  const after = { ...both, settled: 2 };
  assert.deepEqual(await ledger(), after);
  // Proven undispatched after the lease: the synthesis readback's definitive failure (terminal), and it starts nothing.
  assert.deepEqual(await readBack(loser, loserStore), { kind: 'parked', code: 'claimed_synthesis_failed' });
  assert.deepEqual(await ledger(), after);
  // Neither start ever runs again.
  await assert.rejects(start(loser), denied('claimed_planning_started'));
  assert.deepEqual(await ledger(), after);

  // tgp1b-3c.md Q1: critic slots of the winner's attempt as claimed Claude CLI turns, dispatched by the launcher supervisor
  // (one spawn per start, the session bound in the winning transaction). Four slots (three dispatched, one refused under a
  // revoked authorization), one window call each, 0 micros.
  await telegramPlanningCliDispatchCases({ admin, race, claims, worker, workerBroker, binding, policy, planning: attempts, decrypt: commissioned.decrypt,
    live: { goal: winner.goal, receipt: winner.receipt, claimRef: winner.claimRef, turn: winner.turn }, synthesis: store });
  const afterCritique = { ...after, calls: after.calls + 4 };
  assert.deepEqual(await ledger(), afterCritique);

  // Revocation versus start (run by the claim cases after the second attempt's grant is revoked): the second Goal's
  // start is refused by the grant (its caller grant lookup or the live fence) before any budget or start check, and
  // writes no start, reservation or ledger row.
  return async () => {
    await assert.rejects(start(second), (error: unknown) => error instanceof Error
      && ['planning_grant_revoked', 'claimed_planning_grant', 'claimed_planning_started'].includes(error.message));
    assert.deepEqual(await ledger(), afterCritique);
    // Revoked before authorship: the synthesis readback is refused at the live fence (a terminal park with the refusal's
    // code), before any turn or settlement read; it writes nothing.
    const revoked = await readBack(second, second === winner ? store : loserStore);
    assert.ok(revoked.kind === 'parked' && revoked.code !== 'claimed_synthesis_failed', JSON.stringify(revoked));
    assert.deepEqual(await ledger(), afterCritique);
  };
}
