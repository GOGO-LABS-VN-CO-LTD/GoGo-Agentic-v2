import assert from 'node:assert/strict';
import { z } from 'zod';
import { lost } from '../../src/reasoning/receipt.ts';
import type { PlannerTurn } from '../../src/entry/production-planning.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { Connection, ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { ClaimedPlannerDispatch, ClaimedReconciler, claimedDispatchCorrelation } from '../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedHoldAlert, ProviderCorrelationReadback } from '../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;
const denied = (code: string) => (error: unknown) => error instanceof Error && error.message === code;
type Started = { turn: ClaimedTurn; leaseId: string };

// TGP-P1b (#574, tgp1b-3c.md Q2) against real roles, on two committed pending starts of one route window, inside one
// transaction rolled back at the end (the trusted classes run on it through savepoints), so both starts are left as found.
// The first turn's adapter dies after its POST and before the bind; the second turn's provider reply carries no request
// ID. After the leases end and a restart: still one POST each, the whole reservation held, nothing settled, and one
// alert per start (turn, lease, billing account, age, micros held). A provider_terminal proof needs the turn's own
// binding: an unbound ID, or another turn's real ID on the same account, is refused. Only the verifier's authenticated
// unique correlation recovers a binding; then one proof gives exactly one reconciliation, replayed, and one settlement
// (lost_response, cost unknown).
export async function telegramPlanningLostRequestCases({ admin, environmentId, billingAccountId, first, second }: {
  admin: ConnectionPool; environmentId: string; billingAccountId: string; first: Started; second: Started;
}) {
  const scope = first.turn.invocation.scope;
  const key = scopeKey(scope);
  await withConnection(admin, async client => {
    await client.query('BEGIN');
    try {
      // The trusted classes open their own transaction: here a savepoint of the outer one (their SET LOCAL ROLE ends with it).
      const nested: Connection = {
        query: async (statement, values) => {
          if (statement === 'BEGIN') return client.query('SAVEPOINT tgp_lost_request');
          if (statement === 'COMMIT') { await client.query('RELEASE SAVEPOINT tgp_lost_request'); return client.query('RESET ROLE'); }
          if (statement === 'ROLLBACK') {
            await client.query('ROLLBACK TO SAVEPOINT tgp_lost_request');
            await client.query('RELEASE SAVEPOINT tgp_lost_request');
            return client.query('RESET ROLE');
          }
          return client.query(statement, values);
        },
        release: () => undefined,
      };
      const pool: ConnectionPool = { connect: () => Promise.resolve(nested), end: () => Promise.resolve() };
      const one = async (statement: string, values: unknown[] = []) => (await client.query(statement, values)).rows[0];
      const facts = async () => z.object({ states: z.array(z.string()), bound: z.int(), settled: z.int(), reservations: z.int(), g3: z.int(),
        micros: z.coerce.number() }).parse(await one(`SELECT
          (SELECT array_agg(dispatch_state ORDER BY turn_id) FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = ANY($2)) AS states,
          (SELECT count(*)::int FROM v2.telegram_planning_provider_requests WHERE scope_id = $1 AND turn_id = ANY($2)) AS bound,
          (SELECT count(*)::int FROM v2.usage_ledger WHERE scope_id = $1 AND invocation_id = ANY($3) AND kind = 'settlement') AS settled,
          (SELECT count(*)::int FROM v2.usage_reservations WHERE scope_id = $1 AND invocation_id = ANY($3)) AS reservations,
          (SELECT count(*)::int FROM v2.g3_reservations WHERE scope_id = $1 AND invocation_id = ANY($3)) AS g3,
          (SELECT reserved_micros FROM v2.reasoning_windows WHERE scope_id = $1 AND window_id = $4) AS micros`,
      [key, [first.turn.turnId, second.turn.turnId], [first.turn.invocation.invocationId, second.turn.invocation.invocationId],
        first.turn.window]));
      const reserved = await facts();
      assert.deepEqual([reserved.states, reserved.bound, reserved.settled, reserved.reservations, reserved.g3],
        [['pending', 'pending'], 0, 0, 2, 2]);

      let posts = 0;
      const crashed: PlannerTurn = () => { posts += 1; return Promise.reject(new Error('adapter_died_after_post')); };
      const noRequestId: PlannerTurn = () => { posts += 1; return Promise.resolve({ ok: true, receipt: lost, proposal: { candidate: {} }, billedMicros: 0 }); };
      const counted: PlannerTurn = () => { posts += 1; return Promise.reject(new Error('unexpected_post')); };
      const reconciler = new ClaimedReconciler(pool, environmentId);
      // Crash after the POST, before the bind; then the other turn's reply without any request ID: the adapter parks it.
      await assert.rejects(new ClaimedPlannerDispatch(pool, environmentId, crashed).dispatch(first.turn, first.leaseId, 'Plan'),
        { message: 'adapter_died_after_post' });
      assert.deepEqual(await new ClaimedPlannerDispatch(pool, environmentId, noRequestId).dispatch(second.turn, second.leaseId, 'Plan'),
        { kind: 'parked' });
      assert.equal(posts, 2);
      const restarted = new ClaimedPlannerDispatch(pool, environmentId, counted);
      for (const started of [first, second]) assert.deepEqual(await restarted.dispatch(started.turn, started.leaseId, 'Plan'), { kind: 'refused' });
      assert.equal(posts, 2);
      assert.deepEqual(await reconciler.holdAlerts(scope), []);
      assert.equal(await reconciler.reconcile(first.turn, 'tgp-proof-lost-live'), 'in_progress');

      // The leases end (superuser), and the adapter restarts: nothing is sent again, the reservation is whole.
      await client.query('SET LOCAL session_replication_role = replica');
      assert.equal((await client.query(`UPDATE v2.telegram_planning_starts SET lease_expires_at = clock_timestamp()
        WHERE scope_id = $1 AND turn_id = ANY($2)`, [key, [first.turn.turnId, second.turn.turnId]])).rowCount, 2);
      await client.query('SET LOCAL session_replication_role = origin');
      for (const started of [first, second]) assert.deepEqual(await restarted.dispatch(started.turn, started.leaseId, 'Plan'), { kind: 'refused' });
      assert.equal(posts, 2);
      assert.deepEqual(await facts(), { ...reserved, states: ['dispatched', 'dispatched'] });
      assert.equal(await reconciler.reconcile(first.turn, 'tgp-proof-lost-unbound'), 'unproven');

      // One alert per held start, the same on every call, with turn, lease, billing account, age and micros held.
      const alerts = await reconciler.holdAlerts(scope);
      const expected = (started: Started) => ({ turnId: started.turn.turnId, leaseId: started.leaseId,
        invocationId: started.turn.invocation.invocationId, billingAccountId, microsHeld: 425_984 });
      const shape = (alert: ClaimedHoldAlert) => ({ turnId: alert.turnId, leaseId: alert.leaseId, invocationId: alert.invocationId,
        billingAccountId: alert.billingAccountId, microsHeld: alert.microsHeld });
      assert.deepEqual(alerts.map(shape), [first, second].map(expected).sort((a, b) => a.turnId < b.turnId ? -1 : 1));
      assert.ok(alerts.every(alert => alert.ageMs >= 0 && Date.parse(alert.raisedAt) >= Date.parse(alert.startedAt)));
      const sent: ClaimedHoldAlert[] = [];
      assert.equal(await reconciler.alertHeld(scope, alert => { sent.push(alert); return Promise.resolve(); }), 2);
      assert.deepEqual(sent.map(alert => [alert.alertId, alert.raisedAt]), alerts.map(alert => [alert.alertId, alert.raisedAt]));

      // provider_terminal needs this turn's binding: an unbound ID is refused.
      const evidence = { evidenceId: 'tgp-lost-request-evidence', revision: 1, digest: 'b'.repeat(64) };
      const firstId = 'gen-lost-' + first.turn.turnId.slice(-16);
      const secondId = 'gen-lost-' + second.turn.turnId.slice(-16);
      const stop = (started: Started, proofId: string, providerRequestId: string) => reconciler.recordStop(started.turn,
        { terminal: 'provider_terminal', proofId, launcherManifestId: started.turn.tool.manifestId, providerRequestId, evidence });
      await assert.rejects(stop(first, 'tgp-proof-lost-unbound', firstId), (error: unknown) => sqlState(error) === '22023');

      // Recovery: the verifier's authenticated correlation of exactly one generation. None or several bind nothing.
      const readback = (answer: Awaited<ReturnType<ProviderCorrelationReadback>>, seen: string[] = []): ProviderCorrelationReadback =>
        correlation => { seen.push(correlation); return Promise.resolve(answer); };
      for (const answer of [{ kind: 'none' }, { kind: 'ambiguous' }] as const) {
        await assert.rejects(reconciler.recoverRequest(first.turn, first.leaseId, readback(answer)), denied('claimed_planning_correlation_unrecovered'));
      }
      const asked: string[] = [];
      await reconciler.recoverRequest(second.turn, second.leaseId, readback({ kind: 'unique', providerRequestId: secondId, evidence }, asked));
      assert.deepEqual(asked, [claimedDispatchCorrelation(second.turn.invocation.invocationId, second.leaseId)]);
      // Another turn's real ID on the same billing account: refused as a proof and as a recovery, the target still unbound.
      await assert.rejects(stop(first, 'tgp-proof-lost-other', secondId), (error: unknown) => sqlState(error) === '22023');
      await assert.rejects(reconciler.recoverRequest(first.turn, first.leaseId, readback({ kind: 'unique', providerRequestId: secondId, evidence })),
        denied('claimed_planning_correlation_unrecovered'));
      // A correlation that is not this dispatch's key is refused by the definer itself.
      await client.query('SAVEPOINT tgp_wrong_correlation');
      await tenant(client, scope, environmentId);
      await assert.rejects(client.query('SELECT v2.recover_telegram_planning_provider_request($1,$2,$3,$4::jsonb)', [first.turn.turnId,
        first.leaseId, firstId, JSON.stringify({ correlation: claimedDispatchCorrelation(second.turn.invocation.invocationId, second.leaseId),
          matches: 1, providerRequestId: firstId, evidence })]), (error: unknown) => sqlState(error) === '22023');
      await client.query('ROLLBACK TO SAVEPOINT tgp_wrong_correlation');
      await client.query('RELEASE SAVEPOINT tgp_wrong_correlation');
      assert.deepEqual((await reconciler.holdAlerts(scope)).map(alert => alert.turnId), [first.turn.turnId]);
      await reconciler.recoverRequest(first.turn, first.leaseId, readback({ kind: 'unique', providerRequestId: firstId, evidence }));
      await reconciler.recoverRequest(first.turn, first.leaseId, readback({ kind: 'unique', providerRequestId: firstId, evidence }));
      assert.deepEqual(await reconciler.holdAlerts(scope), []);

      // The authenticated terminal proof of the recovered binding: exactly one reconciliation, replayed; one settlement.
      await stop(first, 'tgp-proof-lost-recovered', firstId);
      assert.equal(await reconciler.reconcile(first.turn, 'tgp-proof-lost-recovered'), 'reconciled');
      assert.equal(await reconciler.reconcile(first.turn, 'tgp-proof-lost-recovered'), 'reconciled');
      await assert.rejects(reconciler.reconcile(first.turn, 'tgp-proof-lost-unbound'), (error: unknown) => sqlState(error) === '23505');
      assert.deepEqual(await restarted.dispatch(first.turn, first.leaseId, 'Plan'), { kind: 'refused' });
      assert.equal(posts, 2);
      const worker = z.object({ actor_id: z.string(), principal_id: z.string() }).parse(await one(
        'SELECT actor_id, principal_id FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = $2', [key, first.turn.turnId]));
      const settle = async () => {
        await client.query('SAVEPOINT tgp_settle');
        await tenant(client, scope, environmentId, 'v2_app');
        await client.query(`SELECT set_config('v2.actor', $1, true), set_config('v2.principal', $2, true)`, [worker.actor_id, worker.principal_id]);
        const value: unknown = (await client.query('SELECT v2.settle_claimed_turn($1, NULL) AS s', [first.turn.turnId])).rows[0]?.s;
        await client.query('RELEASE SAVEPOINT tgp_settle');
        await client.query('RESET ROLE');
        return z.object({ outcome: z.string(), cost: z.object({ kind: z.string() }), recordId: z.string() }).loose().parse(value);
      };
      const settled = await settle();
      assert.deepEqual([settled.outcome, settled.cost.kind], ['lost_response', 'unknown']);
      assert.equal((await settle()).recordId, settled.recordId);
      assert.deepEqual(await facts(), { ...reserved, states: ['dispatched', 'dispatched'], bound: 2, settled: 1 });
    } finally {
      await client.query('ROLLBACK');
    }
  });
}

async function tenant(sql: Sql, scope: ClaimedTurn['invocation']['scope'], environmentId: string, role: 'v2_provision' | 'v2_app' = 'v2_provision') {
  const [kind, root, workspace, product] = scopeParts(scope);
  await sql.query(`SET LOCAL ROLE ${role}`);
  await sql.query(`SELECT set_config('v2.root_kind', $1, true), set_config('v2.root_id', $2, true),
    set_config('v2.workspace', $3, true), set_config('v2.product', $4, true), set_config('v2.environment', $5, true)`,
  [kind, root, workspace, product, environmentId]);
}
