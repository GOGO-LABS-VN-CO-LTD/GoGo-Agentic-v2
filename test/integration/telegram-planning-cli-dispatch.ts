import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { listenPlannerAdapter } from '../../deploy/g5/host/g5-planner-adapter.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { productionCriticRoute } from '../../src/entry/production-planning.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import type { PlanningClaimReceipt, PlanningClaimRef } from '../../src/persistence/telegram-planning-claim.ts';
import { ClaimedPlanningStore, CLAIMED_SYNTHESIS_LEASE_MS, startClaimedPlanningTurn } from '../../src/persistence/telegram-planning-start.ts';
import type { ClaimedStart } from '../../src/persistence/telegram-planning-start.ts';
import { ClaimedCliDispatch, ClaimedPlannerDispatch, ClaimedReceiptVerifier, ClaimedReconciler, claimedOutputJson }
  from '../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedDispatchOutcome } from '../../src/persistence/telegram-planning-trusted.ts';
import { buildClaimedTurn, TelegramPlanningTurns } from '../../src/persistence/telegram-planning-turns.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { createPlannerDispatchClient } from '../../src/reasoning/planner-ipc-client.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;
const denied = (code: string) => (error: unknown) => error instanceof Error && error.message === code;

// TGP-P1b (#574, tgp1b-3c.md Q1) against real roles: two critic slots of the winner's attempt, each a claimed turn on the
// pinned Claude CLI route, prepared and started by the worker (one call, 0 OpenRouter micros, on the same G3 window) and
// dispatched by the launcher supervisor over its mTLS socket. Two concurrent IPC requests and a replay after a lost ACK
// spawn the CLI once; the session is bound in the winning transaction and the run's facts name it. The lost-ACK turn
// stays parked until the supervisor's session-end proof for the bound session reconciles it; a proof for another session,
// or the verifier's generic `session_ended`, is refused. The answered turn settles from the receipt the supervisor bound.
// The worker, the planner adapter and the verifier cannot call the CLI entry. Commits two critic starts (window calls +2).
export async function telegramPlanningCliDispatchCases(input: {
  admin: ConnectionPool; claims: TelegramPlanningClaims; worker: TenantContext; workerBroker: PrincipalBroker<unknown>;
  binding: PlanningClaimsBinding; policy: ClaimedStart['policy']; planning: ClaimedStart['planning'];
  live: { goal: GoalPath; receipt: PlanningClaimReceipt; claimRef: PlanningClaimRef; turn: ClaimedTurn };
}) {
  const { admin, claims, worker, workerBroker, binding, live } = input;
  const scope = scopeKey(live.goal.scope);
  const environmentId = binding.environmentId;
  const windowId = claims.budget.windowId;
  const one = async (statement: string, values: unknown[] = []) => withConnection(admin, async sql => (await sql.query(statement, values)).rows[0]);
  const asWorker = (statement: string) => workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' }, sql => sql.query(statement));
  const asRole = (role: 'v2_planner_adapter' | 'v2_planner_verifier' | 'v2_planner_supervisor', statement: string, values: unknown[] = []) => {
    const [kind, root, workspace, product] = scopeParts(live.goal.scope);
    return withConnection(admin, client => transaction(client, async sql => {
      await sql.query(`SET LOCAL ROLE ${role}`);
      await sql.query(`SELECT set_config('v2.root_kind', $1, true), set_config('v2.root_id', $2, true),
        set_config('v2.workspace', $3, true), set_config('v2.product', $4, true), set_config('v2.environment', $5, true)`,
      [kind, root, workspace, product, environmentId]);
      return (await sql.query(statement, values)).rows[0];
    }));
  };
  const superuser = (statement: string, values: unknown[] = []) => withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    return (await sql.query(statement, values)).rowCount ?? 0;
  }));

  // The sealed handoff carrying exactly these two critique requests (commit 2's writer is not wired yet: superuser).
  const requests = [sha256('tgp-critique-request-lost-ack'), sha256('tgp-critique-request-answered')];
  await withConnection(admin, sql => sql.query(`INSERT INTO v2.telegram_planning_handoffs (scope_id, attempt_id, candidate_revision,
      planner_turn_id, candidate_digest, candidate, critique_requests, recorded_at)
    VALUES ($1, $2, 2, $3, $4, '{}'::jsonb, $5::jsonb, clock_timestamp())`,
  [scope, live.receipt.attemptId, live.turn.turnId, canonicalDigest({}), JSON.stringify(requests.map(requestDigest => ({ requestDigest })))]));
  const turns = new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding);
  const facts = await turns.facts(live.claimRef);
  assert.ok(facts);
  const critics = requests.map(requestDigest => buildClaimedTurn({ receipt: live.receipt, claims, facts, slot: `critique-${requestDigest}`,
    requestDigest, route: productionCriticRoute }));
  for (const critic of critics) {
    assert.equal(critic.invocation.route, 'claude_cli');
    assert.equal((await turns.prepare(critic)).kind, 'prepared');
  }
  const [lostTurn, answeredTurn] = critics as [ClaimedTurn, ClaimedTurn];

  // One call debit each, 0 OpenRouter micros, on the route's G3 window.
  const window = async () => z.object({ calls: z.int(), micros: z.coerce.number() }).parse(await one(
    'SELECT calls, reserved_micros AS micros FROM v2.reasoning_windows WHERE scope_id = $1 AND window_id = $2', [scope, windowId]));
  const before = await window();
  const start = (turn: ClaimedTurn) => startClaimedPlanningTurn({ broker: workerBroker.transactions, policy: input.policy, context: worker,
    planning: input.planning, turn, turnDigest: canonicalDigest(turn), route: productionCriticRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS,
    signal: new AbortController().signal });
  const lostStart = await start(lostTurn);
  const answeredStart = await start(answeredTurn);
  assert.deepEqual(await window(), { calls: before.calls + 2, micros: before.micros });
  const invocations = critics.map(critic => critic.invocation.invocationId);
  assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT micros::text FROM v2.g3_reservations
    WHERE scope_id = $1 AND invocation_id = ANY($2)`, [scope, invocations]))).rows, [{ micros: '0' }, { micros: '0' }]);

  // Nobody but the supervisor reaches the CLI entry or its facts.
  const session = 'tgp-session-' + 'f'.repeat(32);
  const evidence = JSON.stringify({ evidenceId: session, revision: 1, digest: 'f'.repeat(64) });
  for (const statement of [
    `SELECT v2.dispatch_claimed_cli_turn('${lostTurn.turnId}', '${lostStart.leaseId}', '${lostTurn.tool.manifestId}', '${session}')`,
    `SELECT v2.record_telegram_planning_cli_receipt('${lostTurn.turnId}', '${session}', '${'0'.repeat(64)}', '{}'::jsonb)`,
    `SELECT v2.record_telegram_planning_session_end('${lostTurn.turnId}', 'p', '${session}', '${evidence}'::jsonb)`,
    `SELECT v2.claimed_dispatch_cas('${lostTurn.turnId}', '${lostStart.leaseId}', 'challenger', 'claude_cli')`,
    'SELECT count(*) FROM v2.telegram_planning_cli_sessions']) {
    await assert.rejects(asWorker(statement), (error: unknown) => sqlState(error) === '42501', statement);
    for (const role of ['v2_planner_adapter', 'v2_planner_verifier'] as const) {
      await assert.rejects(asRole(role, statement), (error: unknown) => sqlState(error) === '42501', `${role}: ${statement}`);
    }
  }
  // The adapter's own entry never dispatches a CLI turn: its class refuses it, and its definer returns no winner.
  await assert.rejects(new ClaimedPlannerDispatch(admin, environmentId, () => Promise.reject(new Error('posted')))
    .dispatch(lostTurn, lostStart.leaseId, 'Critique'), denied('claimed_turn_binding'));
  assert.equal((await asRole('v2_planner_adapter', 'SELECT v2.dispatch_claimed_turn($1,$2) AS d', [lostTurn.turnId, lostStart.leaseId]))?.d, null);
  // The supervisor's entry refuses another launcher pin and binds nothing.
  assert.equal((await asRole('v2_planner_supervisor', 'SELECT v2.dispatch_claimed_cli_turn($1,$2,$3,$4) AS d',
    [lostTurn.turnId, lostStart.leaseId, live.turn.tool.manifestId, session]))?.d, null);

  // The supervisor behind its mTLS socket. Its spawn counts sessions and holds until released.
  const directory = mkdtempSync(join(tmpdir(), 'cli-supervisor-'));
  const certs = brokerFixtureCertificates(directory);
  const path = join(directory, 'rpc.sock');
  const sessions: string[] = [];
  let release!: () => void;
  const held = new Promise<void>(resolve => { release = resolve; });
  const output = { findings: [{ severity: 'minor', note: 'Kiểm tra lại thời gian di chuyển' }] };
  const receipt = { raw: { source: 'claude_result' as const, eventId: 'tgp-cli-critic', usage: { input_tokens: 4, output_tokens: 2 } },
    served: null, providerRequestId: null, completedTurn: true as const };
  const supervisor = new ClaimedCliDispatch(admin, environmentId, lostTurn.tool.manifestId, async ({ sessionId }) => {
    sessions.push(sessionId);
    await held;
    return { receipt, output };
  });
  const runs: Promise<unknown>[] = [];
  const server = await listenPlannerAdapter({ ...certs.trust, ...certs.broker, workerUri: 'urn:gogo:worker', path }, {
    dispatch: (turn: ClaimedTurn, leaseId: string, prompt: string) => {
      const run = supervisor.dispatch(turn, leaseId, prompt);
      runs.push(run.catch(() => undefined));
      return run;
    } });
  try {
    const client = createPlannerDispatchClient({ ...certs.trust, ...certs.worker, adapterUri: 'urn:gogo:broker', path });
    // Two concurrent IPC requests for one start: one is refused at once, the other's CLI session runs.
    const calls = [0, 1].map(index => {
      const abort = new AbortController();
      return { abort, reply: client(lostTurn, lostStart.leaseId, 'Critique', abort.signal)
        .then((value: ClaimedDispatchOutcome) => ({ index, value }), (error: unknown) => ({ index, error })) };
    });
    const refused = await Promise.race(calls.map(call => call.reply));
    assert.deepEqual('value' in refused ? refused.value : refused.error, { kind: 'refused' });
    for (let waited = 0; sessions.length === 0 && waited < 10_000; waited += 20) await delay(20);
    assert.equal(sessions.length, 1);
    // The winner's ACK is lost: the worker's connection goes away while the session runs; the run is not cancelled.
    const winner = calls[1 - refused.index]!;
    winner.abort.abort();
    assert.ok('error' in await winner.reply);
    release();
    await Promise.all(runs);
    // A replay after the lost ACK: no session, no spawn.
    assert.deepEqual(await client(lostTurn, lostStart.leaseId, 'Critique', AbortSignal.timeout(30_000)), { kind: 'refused' });
    assert.equal(sessions.length, 1);
    assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT session_id, lease_id, invocation_id FROM v2.telegram_planning_cli_sessions
      WHERE scope_id = $1 AND turn_id = $2`, [scope, lostTurn.turnId]))).rows,
    [{ session_id: sessions[0], lease_id: lostStart.leaseId, invocation_id: lostTurn.invocation.invocationId }]);
    const stop = z.object({ proof_id: z.string(), session_id: z.string(), terminal_state: z.literal('session_ended') }).parse(await one(
      `SELECT proof_id, session_id, terminal_state FROM v2.telegram_planning_stop_proofs
        WHERE scope_id = $1 AND turn_id = $2 AND superseded_by IS NULL`, [scope, lostTurn.turnId]));
    assert.equal(stop.session_id, sessions[0]);
    assert.deepEqual(await window(), { calls: before.calls + 2, micros: before.micros });

    // The worker never saw the answer: parked. Another session's end, or the verifier's generic proof, is refused.
    const observationKey = randomBytes(32);
    const store = (turn: ClaimedTurn) => new ClaimedPlanningStore(workerBroker.transactions, worker, turn,
      new ArtifactEncryption(() => Promise.resolve(observationKey)), 'claimed-observation-key',
      new ClaimedReceiptVerifier(admin, environmentId, () => Promise.resolve({ kind: 'missing' })));
    const reconciler = new ClaimedReconciler(admin, environmentId);
    assert.equal(await superuser(`UPDATE v2.telegram_planning_starts SET lease_expires_at = clock_timestamp()
      WHERE scope_id = $1 AND turn_id = $2`, [scope, lostTurn.turnId]), 1);
    await assert.rejects(store(lostTurn).settle(), denied('claimed_planning_reconciliation_required'));
    await assert.rejects(asRole('v2_planner_supervisor', 'SELECT v2.record_telegram_planning_session_end($1,$2,$3,$4::jsonb)',
      [lostTurn.turnId, 'tgp-proof-other-session', 'tgp-session-' + 'e'.repeat(32), evidence]), (error: unknown) => sqlState(error) === '22023');
    await assert.rejects(asRole('v2_planner_verifier', 'SELECT v2.record_telegram_planning_stop_proof($1,$2,$3,NULL,$4,$5::jsonb)',
      [lostTurn.turnId, 'tgp-proof-generic', lostTurn.tool.manifestId, 'session_ended', evidence]), (error: unknown) => sqlState(error) === '22023');
    assert.equal(await reconciler.reconcile(lostTurn, 'tgp-proof-missing'), 'unproven');
    await assert.rejects(store(lostTurn).settle(), denied('claimed_planning_reconciliation_required'));
    // The supervisor's proof for the bound session: one reconciliation, replayed, then exactly one settlement.
    assert.equal(await reconciler.reconcile(lostTurn, stop.proof_id), 'reconciled');
    assert.equal(await reconciler.reconcile(lostTurn, stop.proof_id), 'reconciled');
    const lostSettled = await store(lostTurn).settle();
    assert.ok(lostSettled);
    assert.deepEqual([lostSettled.usage.outcome, lostSettled.output], ['lost_response', null]);
    assert.equal(canonicalDigest((await store(lostTurn).settle())?.usage), canonicalDigest(lostSettled.usage));

    // The answered turn: the worker seals the observation whose envelope the supervisor bound; it settles from that receipt.
    const answered = await client(answeredTurn, answeredStart.leaseId, 'Critique', AbortSignal.timeout(30_000));
    assert.equal(answered.kind, 'answered');
    assert.ok(answered.kind === 'answered' && answered.result.ok);
    assert.equal(sessions.length, 2);
    await store(answeredTurn).observe({ output: claimedOutputJson(answered.result.proposal), receipt: answered.result.receipt });
    const settled = await store(answeredTurn).settle();
    assert.ok(settled);
    assert.deepEqual([settled.usage.outcome, settled.usage.providerRequestId, settled.output], ['succeeded', null, output]);
    assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT invocation_id, count(*)::int AS n FROM v2.usage_ledger
      WHERE scope_id = $1 AND invocation_id = ANY($2) AND kind = 'settlement' GROUP BY invocation_id ORDER BY invocation_id`,
    [scope, invocations]))).rows, [...invocations].sort().map(invocation_id => ({ invocation_id, n: 1 })));
    assert.deepEqual(await window(), { calls: before.calls + 2, micros: before.micros });
  } finally {
    await server.close();
    rmSync(directory, { recursive: true, force: true });
  }
}
