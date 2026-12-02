import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { telegramReviewCommandId } from '../../src/persistence/telegram-poll.ts';
import { address, v1ReviewCommand } from '../fixtures/telegram-review.ts';
import { provision, storeGrant } from './pg-fixture.ts';

const preload = new URL('./fixtures/telegram-once-config.ts', import.meta.url).href;
const botUpdate = { ...v1ReviewCommand, update_id: 97,
  message: { ...v1ReviewCommand.message, from: { id: Number(address.botId), is_bot: true } } };
const ownerUpdate = v1ReviewCommand;
const ownerCommandId = telegramReviewCommandId(address.botId, ownerUpdate.update_id);
const reviewGrantId = 'telegram-long-poll/telegram.command.goal-review';
const success = (...updates: unknown[]) => ({ status: 200, body: { ok: true, result: updates } });

export async function telegramLongPollCase(t: TestContext, fixture: {
  admin: ConnectionPool; adminUrl: string; appUrl: string; directory: string; journalKey: Buffer;
  target: GoalPath; candidate: PlanVersion; owner: TenantContext;
}) {
  const { admin, target, candidate, owner } = fixture;
  const transcript: unknown[] = [];
  const children = new Set<ReturnType<typeof launch>>();
  t.after(async () => {
    for (const child of children) child.kill();
    await Promise.allSettled([...children].map(child => child.done));
  });

  function launch({ pause = false, denyTopic = false } = {}) {
    const child = spawn('npm', ['run', 'telegram', '--', 'once'], {
      detached: true, stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, NODE_OPTIONS: [process.env.NODE_OPTIONS, '--import=tsx', '--import=' + preload].filter(Boolean).join(' '),
        V2_TELEGRAM_TEST_DB: fixture.appUrl,
        V2_TELEGRAM_TEST_JOURNAL: fixture.directory, V2_TELEGRAM_TEST_JOURNAL_KEY: fixture.journalKey.toString('hex'),
        V2_TELEGRAM_TEST_AFTER_COMMIT: pause ? 'pause' : '', V2_TELEGRAM_TEST_DENY_TOPIC: denyTopic ? '1' : '0' },
    });
    child.stderr.resume();
    const send = child.stdin;
    send.on('error', () => undefined);
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const messages: Array<Record<string, unknown>> = [];
    const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code, signal) => resolve({ code, signal }));
    });
    void done.catch(() => undefined);
    const result = {
      done, messages, closeInput: () => send.end(),
      kill() {
        if (child.exitCode !== null || child.signalCode !== null || !child.pid) return;
        try {
          process.kill(-child.pid, 'SIGKILL');
        } catch (error) {
          if (!(error instanceof Error && 'code' in error && error.code === 'ESRCH')) throw error;
        }
      },
      async read() {
        for (;;) {
          const line = await lines.next();
          if (line.done) assert.fail('telegram once exited before emitting the expected message');
          if (!line.value.startsWith('{')) continue;
          const message = JSON.parse(line.value) as Record<string, unknown>;
          messages.push(message);
          return message;
        }
      },
      reply(value: unknown) {
        send.write(JSON.stringify(value) + '\n');
        if (!pause) send.end();
      },
    };
    children.add(result);
    return result;
  }

  async function request(child: ReturnType<typeof launch>, offset: number) {
    const { kind, request } = await child.read();
    assert.equal(kind, 'request');
    const { method, body } = request as { method: string; body: { timeout: number; offset: number } };
    assert.equal(method, 'getUpdates');
    assert.ok(body.timeout > 0);
    assert.deepEqual(body, { offset, timeout: body.timeout });
    transcript.push({ method, body });
  }

  async function blocked(child: ReturnType<typeof launch>, code: string) {
    child.closeInput();
    assert.deepEqual(await child.read(), { status: 'blocked', code });
    assert.equal((await child.done).code, 1);
    assert.equal(child.messages.filter(message => message.kind === 'request').length, 0);
  }

  async function waitForPollLockRelease() {
    for (let attempt = 0; attempt < 100; attempt++) {
      const { rows } = await withConnection(admin, sql => sql.query(
        "SELECT pg_try_advisory_xact_lock(hashtextextended('telegram-poll:' || $1,0)) AS available", [address.botId]));
      if (rows[0]?.available === true) return;
      await delay(10);
    }
    assert.fail('Telegram poll lock still held after process exit');
  }

  async function readback() {
    const independent = postgresPool(fixture.adminUrl, 1);
    try {
      return await withConnection(independent, async sql => {
        const keys = [scopeKey(target.scope), target.goalId, ownerCommandId];
        const { rows: [poll] } = await sql.query(
          'SELECT state,epoch::int,next_offset::int,confirmed_offset::int FROM v2.telegram_polls WHERE bot_id=$1', [address.botId]);
        const { rows: ledger } = await sql.query(`SELECT update_id::int,disposition,goal_id,command_id,event_id
          FROM v2.telegram_updates WHERE bot_id=$1 ORDER BY update_id`, [address.botId]);
        const { rows: [counts] } = await sql.query(`SELECT
          (SELECT count(*)::int FROM v2.owner_reviews WHERE (scope_id,goal_id)=($1,$2)) AS checkpoints,
          (SELECT count(*)::int FROM v2.inbox WHERE (scope_id,goal_id)=($1,$2)) AS inbox,
          (SELECT count(*)::int FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)) AS outbox`, keys.slice(0, 2));
        const { rows: receipts } = await sql.query(`SELECT i.goal_id,i.command_id,i.event_id,i.actor_id,i.principal_id,o.event_id AS outbox_event
          FROM v2.inbox i JOIN v2.outbox o USING (scope_id,goal_id,command_id)
          WHERE (i.scope_id,i.goal_id,i.command_id)=($1,$2,$3)`, keys);
        return { poll, ledger, counts, receipts };
      });
    } finally {
      await independent.end();
    }
  }

  await provision(admin, async sql => {
    const approval = { ...candidate.path, kind: 'approval', taskId: null, resourceId: candidate.path.planId } as const;
    for (const [operation, action, resource] of [
      ['goal.read', 'read', goalResource(target)],
      ['telegram.command.goal-review', 'open', goalResource(target)],
      ['owner_review.open', 'open', approval],
    ] as const) {
      await storeGrant(sql, { version: 1, kind: 'direct', grantId: 'telegram-long-poll/' + operation, revision: 1, revokeEpoch: 0,
        policyVersion: 'policy-1', grantor: owner.principal.subject, grantee: owner.principal.subject, granteeScope: target.scope,
        capability: { version: 1, capabilityId: 'telegram-long-poll', action, resource, purpose: 'owner-review', exportAllowed: false },
        issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z', delegationAllowed: false }, owner);
    }
  });
  const baseline = await readback();
  assert.deepEqual(baseline.counts, { checkpoints: 0, inbox: 2, outbox: 2 });

  const refusedTopic = launch({ denyTopic: true });
  await request(refusedTopic, 0);
  refusedTopic.reply(success(ownerUpdate));
  assert.deepEqual(await refusedTopic.read(), { status: 'blocked', code: 'telegram_once_failed' });
  assert.equal((await refusedTopic.done).code, 1);
  assert.deepEqual(await readback(), { ...baseline, poll: { state: 'ready', epoch: 1, next_offset: 0, confirmed_offset: 0 } });
  await waitForPollLockRelease();

  await withConnection(admin, sql => sql.query(`CREATE FUNCTION v2.telegram_test_fail_commit() RETURNS trigger
    LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture_fail_telegram_commit'; END $$;
    CREATE CONSTRAINT TRIGGER telegram_test_fail_commit AFTER INSERT ON v2.telegram_updates
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.disposition = 'command')
    EXECUTE FUNCTION v2.telegram_test_fail_commit()`));
  const first = launch();
  await request(first, 0);
  first.reply(success(botUpdate, ownerUpdate));
  assert.deepEqual(await first.read(), { kind: 'commit_failed' });
  assert.deepEqual(await first.read(), { status: 'blocked', code: 'telegram_once_failed' });
  assert.equal((await first.done).code, 1);
  const failed = await readback();
  const botReceipt = { update_id: botUpdate.update_id, disposition: 'bot_origin', goal_id: null, command_id: null, event_id: null };
  assert.deepEqual(failed, { poll: { state: 'ready', epoch: 2, next_offset: 98, confirmed_offset: 0 },
    ledger: [botReceipt], counts: baseline.counts, receipts: [] });
  await withConnection(admin, sql => sql.query('DROP TRIGGER telegram_test_fail_commit ON v2.telegram_updates'));
  await waitForPollLockRelease();

  const retry = launch({ pause: true });
  await request(retry, 98);
  retry.reply(success(ownerUpdate));
  assert.deepEqual(await retry.read(), { kind: 'after_commit' });
  const committed = await readback();
  const eventId = committed.receipts[0]?.event_id as string;
  assert.equal(typeof eventId, 'string');
  assert.deepEqual(committed, {
    poll: { state: 'ready', epoch: 3, next_offset: 102, confirmed_offset: 98 },
    ledger: [botReceipt, { update_id: 101, disposition: 'command', goal_id: target.goalId, command_id: ownerCommandId, event_id: eventId }],
    counts: { checkpoints: 1, inbox: 3, outbox: 3 },
    receipts: [{ goal_id: target.goalId, command_id: ownerCommandId, event_id: eventId,
      actor_id: owner.principal.subject.actorId, principal_id: owner.principal.subject.principalId, outbox_event: eventId }],
  });
  retry.kill();
  assert.equal((await retry.done).signal, 'SIGKILL');
  await waitForPollLockRelease();

  const replay = launch();
  await request(replay, 102);
  replay.reply(success(ownerUpdate));
  assert.deepEqual(await replay.read(), { status: 'completed', offset: 102,
    dispositions: [{ updateId: 101, disposition: 'command', eventId }] });
  assert.equal((await replay.done).code, 0);
  const confirmed = await readback();
  assert.deepEqual(confirmed, { ...committed, poll: { ...committed.poll, epoch: 4, confirmed_offset: 102 } });
  await waitForPollLockRelease();

  const revoked = await withConnection(admin, sql => sql.query(`UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1
    WHERE (scope_id,grant_id,revoke_epoch)=($1,$2,0)`, [scopeKey(target.scope), reviewGrantId]));
  assert.equal(revoked.rowCount, 1);
  const revokedReplay = launch();
  await request(revokedReplay, 102);
  revokedReplay.reply(success(ownerUpdate));
  assert.deepEqual(await revokedReplay.read(), { status: 'blocked', code: 'telegram_once_failed' });
  assert.equal((await revokedReplay.done).code, 1);
  const afterRevocation = await readback();
  assert.deepEqual(afterRevocation, { ...confirmed, poll: { ...confirmed.poll, epoch: 5 } });
  await waitForPollLockRelease();

  for (const reply of [
    { status: 409, body: { ok: false, error_code: 409, description: 'Conflict: terminated by other getUpdates request' } },
    { status: 409, body: { ok: false, error_code: 409, description: "Conflict: can't use getUpdates method while webhook is active" } },
  ]) {
    const conflict = launch();
    await request(conflict, 102);
    conflict.reply(reply);
    assert.deepEqual(await conflict.read(), { status: 'blocked', code: 'telegram_poll_conflict' });
    assert.equal((await conflict.done).code, 1);
    assert.equal(conflict.messages.filter(message => message.kind === 'request').length, 1);
    await waitForPollLockRelease();
    await blocked(launch(), 'telegram_poll_unresolved');
    await waitForPollLockRelease();
    const state = await readback();
    assert.equal(state.poll?.state, 'conflict');
    assert.deepEqual({ ...state, poll: { ...state.poll, state: 'ready', epoch: 5 } }, afterRevocation);
    // Isolate the next fault case after proving the entry does not clear conflicts on restart.
    await withConnection(admin, sql => sql.query("UPDATE v2.telegram_polls SET state='ready' WHERE bot_id=$1", [address.botId]));
  }

  const parked = launch();
  await request(parked, 102);
  await blocked(launch(), 'telegram_poll_busy');
  assert.equal(parked.messages.filter(message => message.kind === 'request').length, 1);
  parked.kill();
  assert.equal((await parked.done).signal, 'SIGKILL');
  await waitForPollLockRelease();
  await blocked(launch(), 'telegram_poll_unresolved');
  const unresolved = await readback();
  assert.equal(unresolved.poll?.state, 'open');
  assert.deepEqual({ ...unresolved, poll: { ...unresolved.poll, state: 'ready', epoch: 5 } }, afterRevocation);
  t.diagnostic(JSON.stringify({ requests: transcript, failed, committed, confirmed, unresolved }));
}
