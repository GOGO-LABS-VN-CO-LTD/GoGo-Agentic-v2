import assert from 'node:assert/strict';
import { z } from 'zod';
import { claimedPromptOf } from './fixtures/claimed-prompts.ts';
import { openRouterCorrelationReadback, openRouterGenerationReadback } from '../../deploy/g5/host/g5-planner-verifier.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import { productionPlannerRoute, verifiedPlannerTurn } from '../../src/entry/production-planning.ts';
import type { PlannerTurn } from '../../src/entry/production-planning.ts';
import { openRouterTurn } from '../../src/reasoning/api-turn.ts';
import { fakeOpenRouter } from '../fixtures/fake-openrouter.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { Connection, ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { ClaimedPlannerDispatch, ClaimedReconcilePoll, ClaimedReconciler, claimedDispatchCorrelation } from '../../src/persistence/telegram-planning-trusted.ts';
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

      // The provider behind a fake OpenRouter HTTP boundary: every POST is recorded with the session_id it carried.
      const provider = fakeOpenRouter();
      const api = verifiedPlannerTurn(openRouterTurn('planner-key', provider.fetcher), productionPlannerRoute, 300_000);
      const posts = () => provider.sessions.length;
      // The adapter dies after its POST reached the provider, before the bind.
      const crashed: PlannerTurn = async (prompt, signal, options) => { await api(prompt, signal, options); throw new Error('adapter_died_after_post'); };
      // The reply carries no request ID (the response was lost on the way back).
      const dropping = fakeOpenRouter({ drop: true });
      const noRequestId: PlannerTurn = async (prompt, signal, options) => {
        const result = await verifiedPlannerTurn(openRouterTurn('planner-key', dropping.fetcher), productionPlannerRoute, 300_000)(prompt, signal, options);
        const [generation] = [...dropping.generations.values()];
        if (generation) provider.generations.set('gen-fake-dropped', { ...generation, id: 'gen-fake-dropped' });
        provider.sessions.push(...dropping.sessions.splice(0));
        return result;
      };
      const counted: PlannerTurn = () => Promise.reject(new Error('unexpected_post'));
      const reconciler = new ClaimedReconciler(pool, environmentId);
      await assert.rejects(new ClaimedPlannerDispatch(pool, environmentId, crashed).dispatch(first.turn, first.leaseId, claimedPromptOf(first.turn)),
        { message: 'adapter_died_after_post' });
      assert.deepEqual(await new ClaimedPlannerDispatch(pool, environmentId, noRequestId).dispatch(second.turn, second.leaseId, claimedPromptOf(second.turn)),
        { kind: 'parked' });
      const firstKey = claimedDispatchCorrelation(first.turn.invocation.invocationId, first.leaseId);
      const secondKey = claimedDispatchCorrelation(second.turn.invocation.invocationId, second.leaseId);
      assert.deepEqual(provider.sessions, [firstKey, secondKey]);
      const restarted = new ClaimedPlannerDispatch(pool, environmentId, counted);
      for (const started of [first, second]) assert.deepEqual(await restarted.dispatch(started.turn, started.leaseId, claimedPromptOf(started.turn)), { kind: 'refused' });
      assert.equal(posts(), 2);
      assert.deepEqual(await reconciler.holdAlerts(scope), []);
      assert.equal(await reconciler.reconcile(first.turn, 'tgp-proof-lost-live'), 'in_progress');

      // The leases end (superuser), and the adapter restarts: nothing is sent again, the reservation is whole.
      await client.query('SET LOCAL session_replication_role = replica');
      assert.equal((await client.query(`UPDATE v2.telegram_planning_starts SET lease_expires_at = clock_timestamp()
        WHERE scope_id = $1 AND turn_id = ANY($2)`, [key, [first.turn.turnId, second.turn.turnId]])).rowCount, 2);
      await client.query('SET LOCAL session_replication_role = origin');
      for (const started of [first, second]) assert.deepEqual(await restarted.dispatch(started.turn, started.leaseId, claimedPromptOf(started.turn)), { kind: 'refused' });
      assert.equal(posts(), 2);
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
      const alertOf = (started: Started) => alerts.find(alert => alert.turnId === started.turn.turnId)!;

      // 0121: a proof stored under 0117 without any binding (written here directly, as before the upgrade) no longer closes
      // the start; malformed evidence (JSON null digest, string revision) is refused at the definer boundary.
      const evidence = { evidenceId: 'tgp-lost-request-evidence', revision: 1, digest: 'b'.repeat(64) };
      await client.query('SET LOCAL session_replication_role = replica');
      await client.query(`INSERT INTO v2.telegram_planning_stop_proofs (scope_id, proof_id, turn_id, invocation_id, lease_id, launcher_manifest_id,
          provider_request_id, terminal_state, evidence) VALUES ($1, 'tgp-proof-legacy', $2, $3, $4, $5, 'gen-legacy', 'provider_terminal', $6)`,
      [key, first.turn.turnId, first.turn.invocation.invocationId, first.leaseId, first.turn.tool.manifestId, JSON.stringify(evidence)]);
      await client.query('SET LOCAL session_replication_role = origin');
      assert.equal(await reconciler.reconcile(first.turn, 'tgp-proof-legacy'), 'unproven');
      const asRole = async <T>(role: string, work: () => Promise<T>) => {
        await client.query('SAVEPOINT tgp_role');
        try { await tenant(client, scope, environmentId, role); return await work(); }
        finally { await client.query('ROLLBACK TO SAVEPOINT tgp_role'); await client.query('RELEASE SAVEPOINT tgp_role'); await client.query('RESET ROLE'); }
      };
      const recoverSql = (evidenceRef: unknown, request: string | null = 'gen-fake-1') => client.query(
        'SELECT v2.recover_telegram_planning_provider_request($1,$2,$3,$4::jsonb)', [first.turn.turnId, first.leaseId, request,
          JSON.stringify({ correlation: firstKey, matches: 1, providerRequestId: request, evidence: evidenceRef })]);
      for (const [label, evidenceRef, request] of [['null digest', { ...evidence, digest: null }, 'gen-fake-1'],
        ['string revision', { ...evidence, revision: '1' }, 'gen-fake-1'], ['extra key', { ...evidence, note: 'x' }, 'gen-fake-1'],
        ['null request', evidence, null]] as const) {
        await assert.rejects(asRole('v2_planner_verifier', () => recoverSql(evidenceRef, request)), (error: unknown) => sqlState(error) === '22023', label);
      }
      await assert.rejects(asRole('v2_planner_verifier', () => client.query('SELECT v2.record_telegram_planning_stop_proof($1,$2,$3,$4,$5,$6::jsonb)',
        [first.turn.turnId, 'tgp-proof-null', first.turn.tool.manifestId, 'gen-fake-1', 'provider_terminal',
          JSON.stringify({ ...evidence, digest: null })])), (error: unknown) => sqlState(error) === '22023');

      // 0121: the adapter, and the old provisioning identity, cannot attest recovery, a stop, a reconciliation or a bill;
      // the verifier cannot dispatch. 0124: neither can the CLI launcher supervisor attest an API turn or dispatch one.
      for (const role of ['v2_provision', 'v2_planner_adapter', 'v2_planner_supervisor']) {
        for (const statement of [`SELECT v2.recover_telegram_planning_provider_request('${first.turn.turnId}', 'l', 'gen-x', '{}'::jsonb)`,
          `SELECT v2.record_telegram_planning_stop_proof('${first.turn.turnId}', 'p', 'l', 'gen-x', 'provider_terminal', '{}'::jsonb)`,
          `SELECT v2.reconcile_claimed_start('${first.turn.turnId}', 'p')`, 'SELECT v2.raise_claimed_hold_alerts()',
          'SELECT v2.claimed_reconcile_queue()', `SELECT v2.adjust_claimed_lost_settlement('${first.turn.turnId}', '{}'::jsonb)`,
          `SELECT v2.record_telegram_planning_receipt('${first.turn.turnId}', '${'0'.repeat(64)}', '{}'::jsonb)`]) {
          await assert.rejects(asRole(role, () => client.query(statement)), (error: unknown) => sqlState(error) === '42501', `${role}: ${statement}`);
        }
      }
      for (const role of ['v2_provision', 'v2_planner_verifier', 'v2_planner_supervisor']) {
        await assert.rejects(asRole(role, () => client.query(`SELECT v2.dispatch_claimed_turn('${first.turn.turnId}', '${first.leaseId}')`)),
          (error: unknown) => sqlState(error) === '42501', role);
      }

      // provider_terminal needs this turn's binding: an unbound ID is refused.
      const stop = (started: Started, proofId: string, providerRequestId: string) => reconciler.recordStop(started.turn,
        { terminal: 'provider_terminal', proofId, launcherManifestId: started.turn.tool.manifestId, providerRequestId, evidence });
      await assert.rejects(stop(first, 'tgp-proof-lost-unbound', 'gen-fake-1'), (error: unknown) => sqlState(error) === '22023');

      // Recovery through the production lookup over the fake provider: Analytics on the management key filtered to the
      // planner key and the exact session, then the sole candidate's readback. Another key's view finds none; two
      // generations in one session are ambiguous; neither binds.
      const credentials = { managementKey: 'management-key', readKey: 'read-key', plannerKeyHash: 'planner-key-hash', fetcher: provider.fetcher };
      const lookup = openRouterCorrelationReadback(credentials);
      await assert.rejects(reconciler.recoverHeld(scope, alertOf(first), openRouterCorrelationReadback({ ...credentials, plannerKeyHash: 'other-key-hash' })),
        denied('claimed_planning_correlation_unrecovered'));
      const twice = fakeOpenRouter();
      for (const id of ['gen-fake-a', 'gen-fake-b']) twice.generations.set(id, { ...provider.generations.get('gen-fake-1')!, id });
      await assert.rejects(reconciler.recoverHeld(scope, alertOf(first), openRouterCorrelationReadback({ ...credentials, fetcher: twice.fetcher })),
        denied('claimed_planning_correlation_unrecovered'));
      // A delivery acknowledged before recovery stays acknowledged after the verifier restarts.
      const secondAlert = alertOf(second);
      await assert.rejects(reconciler.acknowledge(scope, { ...secondAlert, alertId: '0'.repeat(64) }),
        denied('claimed_hold_alert_unacknowledged'));
      await reconciler.acknowledge(scope, secondAlert);
      await reconciler.recoverHeld(scope, secondAlert, lookup);
      // Another turn's real ID on the same billing account: refused as a proof and as a recovery, the target still unbound.
      await assert.rejects(stop(first, 'tgp-proof-lost-other', 'gen-fake-dropped'), (error: unknown) => sqlState(error) === '22023');
      const forged: ProviderCorrelationReadback = () => Promise.resolve({ kind: 'unique', providerRequestId: 'gen-fake-dropped', evidence });
      await assert.rejects(reconciler.recoverHeld(scope, alertOf(first), forged), denied('claimed_planning_correlation_unrecovered'));
      // A correlation that is not this dispatch's key is refused by the definer itself.
      await assert.rejects(asRole('v2_planner_verifier', () => client.query('SELECT v2.recover_telegram_planning_provider_request($1,$2,$3,$4::jsonb)',
        [first.turn.turnId, first.leaseId, 'gen-fake-1', JSON.stringify({ correlation: secondKey, matches: 1, providerRequestId: 'gen-fake-1', evidence })])),
      (error: unknown) => sqlState(error) === '22023');
      assert.deepEqual((await reconciler.holdAlerts(scope)).map(alert => alert.turnId), [first.turn.turnId]);

      // The production poll: the alert reaches the sink once (the first delivery fails and is retried), recovery binds the
      // first turn from the lookup, and the queue closes both bound starts on the authenticated generation readback.
      const sent: string[] = [];
      let down = true;
      const sink = (alert: ClaimedHoldAlert) => {
        if (down) { down = false; return Promise.reject(new Error('recipient_down')); }
        sent.push(alert.alertId);
        return Promise.resolve(alert.alertId);
      };
      const events: string[] = [];
      const startPoll = () => new ClaimedReconcilePoll(reconciler, [scope], sink,
        { correlation: lookup, generation: openRouterGenerationReadback('read-key', provider.fetcher) }, event => events.push(event.code));
      const poll = startPoll();
      await poll.tick();
      assert.deepEqual(sent, []);
      assert.deepEqual(events, ['claimed_hold_alert_undelivered']);
      assert.deepEqual(await facts(), { ...reserved, states: ['dispatched', 'dispatched'], bound: 2 });
      assert.deepEqual(await reconciler.holdAlerts(scope), []);
      const states = z.array(z.object({ turn_id: z.string(), reconciled: z.boolean() })).parse((await client.query(`SELECT turn_id,
        reconciliation IS NOT NULL AS reconciled FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = ANY($2) ORDER BY turn_id`,
      [key, [first.turn.turnId, second.turn.turnId]])).rows);
      assert.ok(states.every(row => row.reconciled), JSON.stringify(states));
      await startPoll().tick();
      await poll.tick();
      assert.deepEqual(sent, [alertOf(first).alertId]);
      const proofId = 'tgp-proof-' + canonicalDigest(['tgp-stop-proof-v1', first.turn.turnId, first.leaseId, 'gen-fake-1']);
      assert.deepEqual(await one(`SELECT superseded_by, evidence FROM v2.telegram_planning_stop_proofs
        WHERE scope_id = $1 AND proof_id = 'tgp-proof-legacy'`, [key]), { superseded_by: proofId, evidence });
      assert.equal(await reconciler.reconcile(first.turn, proofId), 'reconciled');
      await assert.rejects(reconciler.reconcile(first.turn, 'tgp-proof-lost-unbound'), (error: unknown) => sqlState(error) === '23505');
      assert.deepEqual(await restarted.dispatch(first.turn, first.leaseId, claimedPromptOf(first.turn)), { kind: 'refused' });
      assert.equal(posts(), 2);

      // The worker settles each start once: lost_response, cost unknown.
      const settle = async (started: Started) => {
        const worker = z.object({ actor_id: z.string(), principal_id: z.string() }).parse(await one(
          'SELECT actor_id, principal_id FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = $2', [key, started.turn.turnId]));
        await client.query('SAVEPOINT tgp_settle');
        await tenant(client, scope, environmentId, 'v2_app');
        await client.query(`SELECT set_config('v2.actor', $1, true), set_config('v2.principal', $2, true)`, [worker.actor_id, worker.principal_id]);
        const value: unknown = (await client.query('SELECT v2.settle_claimed_turn($1, NULL) AS s', [started.turn.turnId])).rows[0]?.s;
        await client.query('RELEASE SAVEPOINT tgp_settle');
        await client.query('RESET ROLE');
        return z.object({ outcome: z.string(), cost: z.object({ kind: z.string() }), recordId: z.string() }).loose().parse(value);
      };
      const settled = await settle(first);
      assert.deepEqual([settled.outcome, settled.cost.kind], ['lost_response', 'unknown']);
      assert.equal((await settle(first)).recordId, settled.recordId);
      await settle(second);
      assert.deepEqual(await facts(), { ...reserved, states: ['dispatched', 'dispatched'], bound: 2, settled: 2 });

      // Q4: the next tick reads each bill back and appends one adjustment per lost settlement, linked to its record ID and
      // the billing revision; the settlement is unchanged and replays add nothing.
      await poll.tick();
      await poll.tick();
      const ledger = z.array(z.object({ invocation_id: z.string(), kind: z.string(), body: z.unknown() })).parse((await client.query(
        `SELECT invocation_id, kind, body FROM v2.usage_ledger WHERE scope_id = $1 AND invocation_id = $2 ORDER BY kind`,
        [key, first.turn.invocation.invocationId])).rows);
      assert.deepEqual(ledger.map(row => row.kind), ['adjustment', 'reservation', 'settlement']);
      const adjustment = UsageLedgerRecordSchema.parse(ledger[0]!.body);
      const charge = UsageLedgerRecordSchema.parse(ledger[2]!.body);
      assert.ok(adjustment.kind === 'adjustment' && charge.kind === 'settlement');
      assert.deepEqual([adjustment.adjustsRecordId, adjustment.amount, adjustment.sourceId, adjustment.revision, adjustment.billingPeriod,
        adjustment.direction, adjustment.reconciliationId], [charge.recordId, '0.0123', 'gen-fake-1', 1, '2026-12', 'debit', proofId]);
      assert.equal(canonicalDigest(adjustment.invocation), canonicalDigest(charge.invocation));
      assert.deepEqual([charge.outcome, charge.cost.kind], ['lost_response', 'unknown']);
      assert.equal(Number((await one(`SELECT count(*) AS n FROM v2.usage_ledger WHERE scope_id = $1 AND kind = 'adjustment'
        AND invocation_id = ANY($2)`, [key, [first.turn.invocation.invocationId, second.turn.invocation.invocationId]]))?.n), 2);
      await assert.rejects(asRole('v2_planner_verifier', () => client.query('SELECT v2.adjust_claimed_lost_settlement($1,$2::jsonb)',
        [first.turn.turnId, JSON.stringify({ providerRequestId: 'gen-fake-1', amount: '0.0123', billingPeriod: '2026-12',
          evidence: { ...adjustment, evidenceId: 'gen-fake-1', revision: 2, digest: 'c'.repeat(64) } })])),
      (error: unknown) => sqlState(error) === '22023');
      const generation = provider.generations.get('gen-fake-1')!;
      const readGeneration = openRouterGenerationReadback('read-key', provider.fetcher);
      const read = await readGeneration(generation.id, AbortSignal.timeout(1000));
      assert.ok(read.kind === 'terminal' && read.billing);
      assert.equal(adjustment.evidenceDigest, read.billing.evidence.digest);
      const submit = (evidenceId: string, digest: string) => asRole('v2_planner_verifier', () =>
        client.query('SELECT v2.adjust_claimed_lost_settlement($1,$2::jsonb)', [first.turn.turnId,
          JSON.stringify({ providerRequestId: generation.id, amount: '0.0123', billingPeriod: '2026-12',
            evidence: { evidenceId, digest, revision: 1 } })]));
      await assert.rejects(submit('gen-fake-dropped', read.billing.evidence.digest), (error: unknown) => sqlState(error) === '22023');
      await assert.rejects(submit(generation.id, 'c'.repeat(64)), (error: unknown) => sqlState(error) === '23505');
      const adjustQueue = await reconciler.queue(scope);
      assert.deepEqual(adjustQueue.filter(row => row.step !== 'adjust'), []);
      assert.deepEqual(adjustQueue.map(row => row.turnId).sort(), [first.turn.turnId, second.turn.turnId].sort());
      for (const [revision, total] of [[2, 0.009], [3, 0.01]] as const) {
        provider.generations.set(generation.id, { ...generation, billing_revision: revision, total_cost: total });
        await poll.tick();
        await startPoll().tick();
      }
      assert.deepEqual((await client.query(`SELECT body->>'direction' AS direction, body->>'amount' AS amount
        FROM v2.usage_ledger WHERE scope_id = $1 AND invocation_id = $2 AND kind = 'adjustment' ORDER BY (body->>'revision')::bigint`,
      [key, first.turn.invocation.invocationId])).rows, [{ direction: 'debit', amount: '0.0123' },
        { direction: 'credit', amount: '0.0033' }, { direction: 'debit', amount: '0.001' }]);
      await assert.rejects(asRole('v2_planner_verifier', () => client.query('SELECT v2.adjust_claimed_lost_settlement($1,$2::jsonb)',
        [first.turn.turnId, JSON.stringify({ providerRequestId: 'gen-fake-1', amount: '0.0123', billingPeriod: '2026-12',
          evidence: { evidenceId: 'gen-fake-1', revision: 2, digest: 'c'.repeat(64) } })])),
      (error: unknown) => sqlState(error) === '23505');
      const replay = await submit(generation.id, read.billing.evidence.digest);
      assert.deepEqual(replay.rows[0]?.adjust_claimed_lost_settlement, adjustment);
      assert.deepEqual(await reconciler.queue(scope), adjustQueue);
      assert.deepEqual(events, ['claimed_hold_alert_undelivered']);
    } finally {
      await client.query('ROLLBACK');
    }
  });
}

const tenantRoles = ['v2_provision', 'v2_app', 'v2_planner_adapter', 'v2_planner_verifier', 'v2_planner_supervisor'] as const;
async function tenant(sql: Sql, scope: ClaimedTurn['invocation']['scope'], environmentId: string, role: string) {
  const [kind, root, workspace, product] = scopeParts(scope);
  const known = tenantRoles.find(name => name === role) ?? 'v2_provision';
  if (known !== role) throw new Error('tenant_role_unknown');
  await sql.query(`SET LOCAL ROLE ${known}`);
  await sql.query(`SELECT set_config('v2.root_kind', $1, true), set_config('v2.root_id', $2, true),
    set_config('v2.workspace', $3, true), set_config('v2.product', $4, true), set_config('v2.environment', $5, true)`,
  [kind, root, workspace, product, environmentId]);
}
