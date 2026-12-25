import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { snapshotTarget, telegramSnapshotWriter } from '../../src/context/telegram-snapshot.ts';
import { productionPlannerRoute } from '../../src/entry/production-planning.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import type { PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { TelegramPlanningAttempts } from '../../src/persistence/telegram-planning-claim.ts';
import type { PlanningClaimReceipt, PlanningClaimRef } from '../../src/persistence/telegram-planning-claim.ts';
import { ClaimedPlanningStore, ClaimedTurnInProgress, CLAIMED_SYNTHESIS_LEASE_MS, startClaimedPlanningTurn }
  from '../../src/persistence/telegram-planning-start.ts';
import { ClaimedProviderRequests, ClaimedReceiptVerifier } from '../../src/persistence/telegram-planning-trusted.ts';
import type { ProviderRequestReadback } from '../../src/persistence/telegram-planning-trusted.ts';
import { buildClaimedTurn, TelegramPlanningTurns } from '../../src/persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { provision } from './pg-fixture.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;
const denied = (code: string) => (error: unknown) => error instanceof Error && error.message === code;

type Live = { goal: GoalPath; receipt: PlanningClaimReceipt; claimRef: PlanningClaimRef };
type Commissioned = { admin: ConnectionPool; claims: TelegramPlanningClaims; worker: TenantContext;
  workerBroker: PrincipalBroker<unknown>; binding: PlanningClaimsBinding };

// The canonical synthesis turn of another live attempt, prepared as the turn cases prepare goal(501)'s: snapshot pin
// written by the trusted writer, facts read by the worker, one stored turn.
export async function prepareClaimedSynthesis({ admin, claims, worker, workerBroker, binding }: Commissioned, live: Live) {
  const owner = worker.principal.subject;
  const keyId = 'telegram-snapshot-key';
  const brainId = claims.providerGrantPolicy.brainId;
  await provision(admin, sql => sql.query(`INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)
    ON CONFLICT (scope_id,brain_id) DO NOTHING`, [scopeKey(live.goal.scope), brainId, owner.principalId, keyId,
    { version: 1, kind: 'product', scope: live.goal.scope, brainId, ownerPrincipalId: owner.principalId, keyId }]).then(() => undefined));
  const key = randomBytes(32);
  const write = telegramSnapshotWriter(admin, new ArtifactEncryption(() => Promise.resolve(key)), keyId,
    [{ scope: live.goal.scope, principalId: owner.principalId, actorId: owner.actorId, purpose: 'reason', export: true }]);
  const target = snapshotTarget(claims, binding.route);
  const commit = 'c'.repeat(40);
  await write({ path: live.goal, attemptId: live.receipt.attemptId, environmentId: binding.environmentId,
    collectorPrincipalId: 'telegram-snapshot-reader', observedAt: live.receipt.issuedAt }, claims, target,
  { commit, files: target.paths.map(path => ({ path, bytes: new TextEncoder().encode(`${commit}:${path}`) })) });
  const turns = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  const facts = await turns.facts(live.claimRef);
  assert.ok(facts);
  const turn = buildClaimedTurn({ receipt: live.receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute });
  const prepared = await turns.prepare(turn);
  assert.equal(prepared.kind, 'prepared');
  return { turn, turnDigest: canonicalDigest(turn) };
}

// TGP-P1b budget (#574, tgp1b-budget.md §1, tgp1b-cap.md) against real roles, on two live claimed attempts of one route:
// the worker writes no finance row and runs no trusted definer; a start aborted before the reservation leaves nothing;
// two Goals race the route window's last planner reservation and exactly one start commits; a second start of a
// committed turn never starts again; the settlement comes only from the request the provider adapter bound, read back
// independently (a worker-made receipt or another turn's generation never settles); no plan row is written.
// The fixture's signed window total is 425984: one planner turn for the whole route window.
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

  // Two Goals race the window's only planner reservation: the conditional debit serializes them, exactly one commits.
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

  // Dispatch, then the worker's sealed observation (its receipt says 0.05 USD on its request).
  await started.checkLease(new AbortController().signal, true);
  const requestId = 'gen-' + winner.turn.turnId.slice(-16);
  const receipt = { raw: { source: 'provider', eventId: requestId, sourceVersion: 'openrouter-chat-v1', usage: { input_tokens: 10, output_tokens: 5 } },
    served: winner.turn.invocation.requested, servedSource: 'provider_reported', providerRequestId: requestId } as const;
  const generations = new Map<string, Awaited<ReturnType<ProviderRequestReadback>>>();
  const readback: ProviderRequestReadback = id => Promise.resolve(generations.get(id) ?? { kind: 'missing' });
  const observationKey = randomBytes(32);
  const store = new ClaimedPlanningStore(workerBroker.transactions, worker, winner.turn,
    new ArtifactEncryption(() => Promise.resolve(observationKey)), 'claimed-observation-key',
    new ClaimedReceiptVerifier(admin, environmentId, readback));
  const output = { candidate: { title: 'Kế hoạch' } };
  await store.observe({ output, receipt, billedUsd: 0.05 });
  // No request bound by the adapter: the worker's own receipt never settles; the reservation stays.
  await assert.rejects(store.settle(), denied('claimed_planning_reconciliation_required'));
  const adapter = new ClaimedProviderRequests(admin, environmentId);
  // The adapter binds only under the live start's lease, once.
  await assert.rejects(adapter.bind(winner.turn, 'tgp-lease-' + '0'.repeat(64), requestId), denied('claimed_planning_provider_request_unbound'));
  await adapter.bind(winner.turn, started.leaseId, requestId);
  await adapter.bind(winner.turn, started.leaseId, requestId);
  await assert.rejects(adapter.bind(winner.turn, started.leaseId, 'gen-other'), (error: unknown) => sqlState(error) === '23505');
  // Bound, but the readback has nothing yet (404), answers with another turn's real generation, or bills another amount
  // or served model than the sealed observation: parked, nothing recorded.
  await assert.rejects(store.settle(), denied('claimed_planning_reconciliation_required'));
  for (const answer of [{ receipt: { ...receipt, providerRequestId: 'gen-other' }, billedUsd: 0.05 }, { receipt, billedUsd: 0.07 },
    { receipt: { ...receipt, served: { ...receipt.served, model: 'openai/gpt-6.2-mini' } }, billedUsd: 0.05 }]) {
    generations.set(requestId, { kind: 'terminal', ...answer });
    await assert.rejects(store.settle(), denied('claimed_planning_reconciliation_required'));
  }
  assert.deepEqual(await ledger(), once);
  // The independent readback of the bound request, agreeing with the observation, settles once.
  generations.set(requestId, { kind: 'terminal', receipt, billedUsd: 0.05 });
  const settled = await store.settle();
  assert.ok(settled);
  assert.equal(settled.usage.outcome, 'succeeded');
  assert.deepEqual(settled.usage.cost.kind === 'provider_billed' && [settled.usage.cost.amount, settled.usage.providerRequestId], ['0.05', requestId]);
  assert.deepEqual(settled.output, output);
  assert.equal(canonicalDigest((await store.settle())?.usage), canonicalDigest(settled.usage));
  const after = { ...once, settled: 1 };
  assert.deepEqual(await ledger(), after);
  // Settled: a retry of the start is refused and starts nothing.
  await assert.rejects(start(winner), denied('claimed_planning_started'));
  assert.deepEqual(await ledger(), after);

  // Revocation versus start (run by the claim cases after the second attempt's grant is revoked): the second Goal's
  // start is refused by the grant (its caller grant lookup or the live fence) before any budget or start check, and
  // writes no start, reservation or ledger row.
  return async () => {
    await assert.rejects(start(second), (error: unknown) => error instanceof Error
      && ['planning_grant_revoked', 'claimed_planning_grant'].includes(error.message));
    assert.deepEqual(await ledger(), after);
  };
}
