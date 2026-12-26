import assert from 'node:assert/strict';
import { z } from 'zod';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;
const settings = ['v2.channel', 'v2.role', 'v2.actor', 'v2.principal', 'v2.policy'] as const;

// TGP-P1b (#574, tgp1b-3c.md Q3) against real roles, on a committed pending start before its real dispatch: every
// transaction here is rolled back, so the start is left exactly as found.
// 1. The adapter CAS writes none of the five worker session settings: one fresh connection reads them NULL before
//    and after a refusal, a won CAS, and a won CAS undone by an error and ROLLBACK TO SAVEPOINT (0118 restored a
//    setting that never existed in the session as '').
// 2. The private helper, read from explicit context by the definer owner with no worker setting in the session, gives
//    the worker wrapper's answer for the same snapshot: live, another actor, another policy, an expired grant of the
//    attempt and a control after the create. The worker and the adapter cannot call the helper.
// A physical connection that never ran a statement setting the five names: idle pooled connections that already created
// any of them are destroyed until the pool opens a new one (bounded by the pool cap), and this one is destroyed after.
async function freshConnection<T>(admin: ConnectionPool, work: (sql: Sql) => Promise<T>) {
  for (let attempt = 0; attempt <= 16; attempt += 1) {
    const client = await admin.connect();
    try {
      const values = (await client.query('SELECT count(current_setting(name, true)) AS n FROM unnest($1::text[]) AS s(name)',
        [settings])).rows[0]?.n;
      if (Number(values) !== 0) continue;
      return await work(client);
    } finally { client.release(true); }
  }
  throw new Error('fence_fresh_connection_unavailable');
}

export async function telegramPlanningFenceCases({ admin, worker, turn, leaseId, environmentId }: {
  admin: ConnectionPool; worker: { run: (statement: string) => Promise<unknown> }; turn: ClaimedTurn; leaseId: string;
  environmentId: string;
}) {
  const [kind, root, workspace, product] = scopeParts(turn.invocation.scope);
  const tenant = async (sql: Sql, role: 'v2_provision' | 'v2_planner_adapter' | 'v2_policy') => {
    await sql.query(`SET LOCAL ROLE ${role}`);
    await sql.query(`SELECT set_config('v2.root_kind', $1, true), set_config('v2.root_id', $2, true),
      set_config('v2.workspace', $3, true), set_config('v2.product', $4, true), set_config('v2.environment', $5, true)`,
    [kind, root, workspace, product, environmentId]);
  };
  const rolledBack = <T>(work: (sql: Sql) => Promise<T>) => withConnection(admin, async sql => {
    await sql.query('BEGIN');
    try { return await work(sql); } finally { await sql.query('ROLLBACK'); }
  });
  const snapshot = async (sql: Sql) => JSON.stringify((await sql.query(
    'SELECT name, current_setting(name, true) AS value FROM unnest($1::text[]) WITH ORDINALITY AS s(name, n) ORDER BY n',
    [settings])).rows);
  const state = () => withConnection(admin, async sql => z.string().parse((await sql.query(
    'SELECT dispatch_state FROM v2.telegram_planning_starts WHERE turn_id = $1', [turn.turnId])).rows[0]?.dispatch_state));
  assert.equal(await state(), 'pending');

  // 1. Five settings unchanged across refusal, success and an error rolled back to a savepoint, on one fresh physical
  // connection whose session never created any of them: each must read SQL NULL before, and still NULL after (a pooled
  // connection that ran a tenant transaction already reads '' and would hide the 0118 restore bug).
  const seen = await freshConnection(admin, async sql => {
    assert.equal(await snapshot(sql), JSON.stringify(settings.map(name => ({ name, value: null }))), 'fresh session settings');
    await sql.query('BEGIN');
    try {
      await tenant(sql, 'v2_planner_adapter');
      const before = await snapshot(sql);
      const cas = async (lease: string) => (await sql.query('SELECT v2.dispatch_claimed_turn($1, $2) AS d', [turn.turnId, lease])).rows[0]?.d;
      assert.equal(await cas('tgp-lease-' + '0'.repeat(64)), null);
      const refused = await snapshot(sql);
      await sql.query('SAVEPOINT fence_context');
      assert.notEqual(await cas(leaseId), null);
      const inside = await snapshot(sql);
      await assert.rejects(sql.query('SELECT 1 / (SELECT 0)'), (error: unknown) => sqlState(error) === '22012');
      await sql.query('ROLLBACK TO SAVEPOINT fence_context');
      const restored = await snapshot(sql);
      assert.notEqual(await cas(leaseId), null);
      const won = await snapshot(sql);
      return { before, refused, inside, restored, won };
    } finally { await sql.query('ROLLBACK'); }
  });
  assert.equal(seen.before, JSON.stringify(settings.map(name => ({ name, value: null }))));
  for (const [label, value] of Object.entries(seen)) assert.equal(value, seen.before, `${label}: ${value} (before ${seen.before})`);
  assert.equal(await state(), 'pending');

  // 2. Helper (explicit context, definer owner, no worker setting) and worker wrapper (session identity) agree.
  const attempt = z.object({ attempt_id: z.string(), goal_id: z.string(), create_sequence: z.coerce.number(), worker_actor: z.string(),
    worker_principal: z.string() }).parse((await withConnection(admin, sql => sql.query(`SELECT attempt_id, goal_id, create_sequence,
      worker_actor, worker_principal FROM v2.telegram_planning_attempts WHERE attempt_id = $1`, [turn.claim.attemptId]))).rows[0]);
  const policy = z.string().parse((await withConnection(admin, sql => sql.query(
    'SELECT policy_digest FROM v2.deployment WHERE singleton AND environment_id = $1', [environmentId]))).rows[0]?.policy_digest);
  const digest = turn.claim.grantSetDigest;
  const compare = (label: string, expected: string, context: { actor: string; policy: string }, change?: (sql: Sql) => Promise<unknown>) =>
    rolledBack(async sql => {
      if (change) {
        await sql.query('SET LOCAL session_replication_role = replica');
        await change(sql);
        await sql.query('SET LOCAL session_replication_role = origin');
      }
      await tenant(sql, 'v2_policy');
      const helper = (await sql.query(`SELECT v2.telegram_planning_fence_state($1, $2, a, $3, $4, $5, $6) AS f
        FROM v2.telegram_planning_attempts a WHERE a.attempt_id = $7`,
      [scopeKey(turn.invocation.scope), environmentId, digest, context.actor, attempt.worker_principal, context.policy, attempt.attempt_id])).rows[0]?.f;
      const set = z.array(z.object({ value: z.string().nullable() })).parse(JSON.parse(await snapshot(sql)))
        .filter(row => row.value !== null && row.value !== '');
      assert.deepEqual(set, [], `${label}: the helper ran with no worker setting`);
      await sql.query(`SELECT set_config('v2.channel', 'worker', true), set_config('v2.role', 'service', true), set_config('v2.actor', $1, true),
        set_config('v2.principal', $2, true), set_config('v2.policy', $3, true)`, [context.actor, attempt.worker_principal, context.policy]);
      const wrapper = (await sql.query(`SELECT v2.telegram_planning_fence(a, $1) AS f FROM v2.telegram_planning_attempts a
        WHERE a.attempt_id = $2`, [digest, attempt.attempt_id])).rows[0]?.f;
      assert.deepEqual([helper, wrapper], [expected, expected], label);
    });
  const own = { actor: attempt.worker_actor, policy };
  await compare('live', 'live', own);
  await compare('another actor', 'unclaimable', { ...own, actor: 'telegram-planning-other-worker' });
  await compare('another policy', 'unclaimable', { ...own, policy: 'f'.repeat(64) });
  await compare('grant expired', 'grant_expired', own, async sql => {
    const grant = z.string().parse((await sql.query(`SELECT grant_id FROM v2.telegram_planning_attempt_grants
      WHERE attempt_id = $1 AND binding = 'caller_evidence_export'`, [attempt.attempt_id])).rows[0]?.grant_id);
    for (const table of ['grants', 'telegram_planning_attempt_grants']) {
      assert.equal((await sql.query(`UPDATE v2.${table} SET expires_at = issued_at + interval '1 millisecond' WHERE grant_id = $1`,
        [grant])).rowCount, 1, table);
    }
  });
  await compare('control after the create', 'create_fence_moved', own, async sql => {
    const sequence = attempt.create_sequence + 1000;
    const eventId = 'tgp-fence-event-' + canonicalDigest(['event', turn.turnId]).slice(0, 32);
    const commandId = 'tgp-fence-command-' + canonicalDigest(['command', turn.turnId]).slice(0, 32);
    await sql.query(`CREATE TEMP TABLE fence_control ON COMMIT DROP AS SELECT * FROM v2.outbox WHERE goal_id = $1 AND sequence = $2`,
      [attempt.goal_id, attempt.create_sequence]);
    assert.equal((await sql.query(`UPDATE fence_control SET sequence = $1::bigint, event_id = $2::text, command_id = $3::text,
      workflow_control = '{"kind":"pause"}'::jsonb, body = body || jsonb_build_object('sequence', $1::bigint, 'eventId', $2::text, 'commandId', $3::text)`,
    [sequence, eventId, commandId])).rowCount, 1);
    await sql.query('INSERT INTO v2.outbox SELECT * FROM fence_control');
  });
  // Nobody outside the definer owner calls the helpers.
  for (const statement of [
    `SELECT v2.telegram_planning_live_state('s', 'e', 'a', 'p', 'g', 'd', 'w', 'w', 'p')`,
    `SELECT v2.telegram_planning_fence_state('s', 'e', a, 'd', 'w', 'w', 'p') FROM v2.telegram_planning_attempts a`]) {
    await assert.rejects(worker.run(statement), (error: unknown) => sqlState(error) === '42501', statement);
    for (const role of ['v2_provision', 'v2_planner_adapter'] as const) {
      await assert.rejects(rolledBack(async sql => { await tenant(sql, role); await sql.query(statement); }),
        (error: unknown) => sqlState(error) === '42501', `${role}: ${statement}`);
    }
  }
  assert.equal(await state(), 'pending');
}
