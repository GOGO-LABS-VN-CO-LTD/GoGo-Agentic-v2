import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { spawn } from 'node:child_process';
import { readFileSync, readlinkSync } from 'node:fs';
import { basename } from 'node:path';
import { createInterface } from 'node:readline';
import type { TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { telegramOnce } from '../../src/entry/telegram.ts';
import { planDigest, sha256 } from '../../src/contracts/digests.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { recordTrigger } from '../../src/persistence/replan.ts';
import type { OwnerReview } from '../../src/planning/review-ingress.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { TelegramAddress, TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath, Scope } from '../../src/contracts/scope.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority, Sql } from '../../src/persistence/postgres.ts';
import { telegramReviewCommandId } from '../../src/persistence/telegram-poll.ts';
import { address, replaySession, v1ReviewRef, v1ReviewCallback, v1ReviewCommand } from '../fixtures/telegram-review.ts';
import { fixtureBroker, fixtureDeployment, provision, resolveFixtureIdentity, storeGrant } from './pg-fixture.ts';

const preload = new URL('./fixtures/telegram-once-config.ts', import.meta.url).href;
const botUpdate = { ...v1ReviewCommand, update_id: 97,
  message: { ...v1ReviewCommand.message, from: { id: Number(address.botId), is_bot: true } } };
const ownerUpdate = v1ReviewCommand;
const ownerCommandId = telegramReviewCommandId(address.botId, ownerUpdate.update_id);
const reviewGrantId = 'telegram-long-poll/telegram.command.goal-review';
const success = (...updates: unknown[]) => ({ status: 200, body: { ok: true, result: updates } });

function processGroup(pid: number) {
  const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
  // comm can contain spaces or parentheses. pgrp follows state and ppid.
  const pgid = Number(stat.slice(stat.lastIndexOf(') ') + 2).split(' ')[2]);
  return Number.isSafeInteger(pgid) && pgid > 0 ? pgid : undefined;
}

function nodeChild(pid: number, group: number): { pid: number; pgid: number } | undefined {
  try {
    const children = readFileSync(`/proc/${pid}/task/${pid}/children`, 'utf8').trim();
    for (const entry of children.split(/\s+/)) {
      if (!/^[1-9]\d*$/.test(entry)) continue;
      const child = Number(entry);
      try {
        const pgid = processGroup(child);
        if (pgid !== group) continue;
        if (basename(readlinkSync(`/proc/${child}/exe`)) === 'node') return { pid: child, pgid };
        const found = nodeChild(child, group);
        if (found) return found;
      } catch {
        // A child can exit between the children list and its metadata read.
      }
    }
  } catch {
    // A missing or unreadable process tree remains unobserved.
  }
  return undefined;
}

export function telegramOnceProcess(t: TestContext, fixture: { appUrl: string; directory: string; journalKey: Buffer }) {
  const children = new Set<ReturnType<typeof launch>>();
  t.after(async () => {
    for (const child of children) child.kill();
    await Promise.allSettled([...children].map(child => child.done));
  });

  // report: send the bound Owner's committed notifications (#355). hold keeps stdin open for a sendMessage reply.
  function launch({ pause = false, denyTopic = false, report = false, hold = false, args = ['once'], environment = {} }: {
    pause?: boolean; denyTopic?: boolean; report?: boolean; hold?: boolean; args?: string[]; environment?: NodeJS.ProcessEnv;
  } = {}) {
    const invocation = process.env.V2_TELEGRAM_PROCESS_TRACE === '1' ? randomUUID() : undefined;
    const started = performance.now();
    const trace = (event: string, metadata: Record<string, unknown> = {}) => {
      if (invocation) console.error('telegram process %s', JSON.stringify({
        invocation, elapsed_ms: Math.round(performance.now() - started), event, ...metadata,
      }));
    };
    const child = spawn('npm', ['run', 'telegram', '--', ...args], {
      detached: true, stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env, NODE_OPTIONS: [process.env.NODE_OPTIONS, '--import=tsx', '--import=' + preload].filter(Boolean).join(' '),
        V2_TELEGRAM_TEST_DB: fixture.appUrl,
        V2_TELEGRAM_TEST_JOURNAL: fixture.directory, V2_TELEGRAM_TEST_JOURNAL_KEY: fixture.journalKey.toString('hex'),
        V2_TELEGRAM_TEST_AFTER_COMMIT: pause ? 'pause' : '', V2_TELEGRAM_TEST_DENY_TOPIC: denyTopic ? '1' : '0',
        V2_TELEGRAM_TEST_REPORT: report ? '1' : '0', ...environment },
    });
    if (invocation) {
      let sampledNode: ReturnType<typeof nodeChild>;
      let sampler: ReturnType<typeof setInterval> | undefined;
      const sample = () => {
        if (!child.pid || sampledNode) return;
        sampledNode = nodeChild(child.pid, child.pid);
        if (sampledNode) {
          trace('node_observed', sampledNode);
          clearInterval(sampler);
        }
      };
      child.once('spawn', () => {
        let pgid;
        try { if (child.pid) pgid = processGroup(child.pid); } catch { /* npm may already have exited. */ }
        trace('spawn', { npm_pid: child.pid, npm_pgid: pgid ?? 'unobserved' });
        sampler = setInterval(sample, 100);
        sampler.unref();
        sample();
      });
      child.once('exit', (code, signal) => trace('exit', { code, signal }));
      child.stdout.once('end', () => trace('stdout.end'));
      child.once('close', () => {
        clearInterval(sampler);
        if (!sampledNode) trace('node_unobserved');
      });
    }
    child.stderr.resume();
    const send = child.stdin;
    send.on('error', () => undefined);
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    const messages: Array<Record<string, unknown>> = [];
    let closed = false;
    const done = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
      child.once('error', reject);
      child.once('close', (code, signal) => {
        closed = true;
        resolve({ code, signal });
      });
    });
    const result = {
      done, messages, closeInput: () => send.end(),
      kill(reason: 'watchdog' | 'cleanup' = 'cleanup') {
        if (closed || !child.pid) return;
        try {
          process.kill(-child.pid, 'SIGKILL');
          trace('signal', { reason, signal: 'SIGKILL', pgid: child.pid });
        } catch (error) {
          if (!(error instanceof Error && 'code' in error && error.code === 'ESRCH')) throw error;
          trace('signal_missed', { reason, signal: 'SIGKILL', pgid: child.pid });
        }
      },
      async read() {
        for (;;) {
          const line = await lines.next();
          if (line.done) {
            const identity = invocation ? ` (invocation=${invocation})` : '';
            assert.fail(`telegram once exited before emitting the expected message${identity}`);
          }
          if (!line.value.startsWith('{')) continue;
          const message = JSON.parse(line.value) as Record<string, unknown>;
          messages.push(message);
          return message;
        }
      },
      reply(value: unknown) {
        send.write(JSON.stringify(value) + '\n');
        if (!pause && !hold) send.end();
      },
    };
    const deadline = setTimeout(() => {
      trace('watchdog');
      result.kill('watchdog');
    }, 12_000);
    void done.then(() => clearTimeout(deadline), () => clearTimeout(deadline));
    children.add(result);
    return result;
  }

  return launch;
}

export async function telegramLongPollCase(t: TestContext, fixture: {
  admin: ConnectionPool; adminUrl: string; appUrl: string; directory: string; journalKey: Buffer;
  buttons: { kind: string; callbackData: string }[]; target: GoalPath; candidate: PlanVersion; owner: TenantContext;
  reviews: OwnerReview; telegram: TenantContext; project(sequence: number): Promise<unknown>;
}) {
  const { admin, target, candidate, owner } = fixture;
  const app = postgresPool(fixture.appUrl, 1, { connectionTimeoutMillis: 3_000 });
  t.after(() => app.end());
  const journal = new FileDenialJournal(fixture.directory, fixture.directory + '/head.json', fixture.journalKey);
  const transcript: unknown[] = [];
  const launch = telegramOnceProcess(t, fixture);

  async function request(child: ReturnType<typeof launch>, offset: number) {
    const { kind, request } = await child.read();
    assert.equal(kind, 'request');
    const { method, body } = request as { method: string; body: { timeout: number; offset: number } };
    assert.equal(method, 'getUpdates');
    assert.ok(body.timeout > 0);
    assert.deepEqual(body, { offset, timeout: body.timeout, allowed_updates: ['message', 'callback_query'] });
    transcript.push({ method, body });
  }

  async function blocked(child: ReturnType<typeof launch>, code: string) {
    child.closeInput();
    assert.deepEqual(await child.read(), { status: 'blocked', code });
    assert.equal((await child.done).code, 1);
    assert.equal(child.messages.filter(message => message.kind === 'request').length, 0);
  }

  const reason = 'Telegram cursor recovery fixture';
  const reset = (expected: number, target: number, why = reason) =>
    launch({ args: ['reset', String(expected), String(target), why] });
  async function resetTo(expected: number, target: number, epoch: number) {
    const child = reset(expected, target);
    child.closeInput();
    assert.deepEqual(await child.read(), { status: 'reset', offset: target, epoch: String(epoch) });
    assert.equal((await child.done).code, 0);
    await waitForPollLockRelease();
  }

  async function audit() {
    return (await withConnection(admin, sql => sql.query(`SELECT actor_id,principal_id,reset_at,epoch::int,
      from_offset::int,to_offset::int,reason FROM v2.telegram_poll_resets ORDER BY epoch`))).rows;
  }

  async function asApp(statement: string, context = replaySession(owner, target)(address)) {
    const authenticated = await resolveFixtureIdentity(app, context, journal);
    return fixtureBroker(app, journal).run(authenticated, { purpose: 'owner-review', action: 'read' },
      sql => sql.query(statement, [address.botId]));
  }

  // Issue #355: the Topic outbox, read by an admin connection independent of the sender.
  async function outbox() {
    return (await withConnection(admin, sql => sql.query(`SELECT sequence::int,binding_id,chat_id,topic_id,event_id,kind,state,
      message_id::int FROM v2.telegram_outbox WHERE (scope_id,goal_id)=($1,$2) ORDER BY sequence`,
    [scopeKey(target.scope), target.goalId]))).rows;
  }

  // The card is the persisted ticket of the committed open event: only its approve/reject/request_changes buttons.
  async function expectCard(child: ReturnType<typeof launch>, eventId: string) {
    const { rows: [row] } = await withConnection(admin, sql => sql.query(`SELECT r.body FROM v2.owner_reviews r
      JOIN v2.outbox o ON (o.scope_id,o.goal_id,o.sequence)=(r.scope_id,r.goal_id,r.sequence)
      WHERE (o.scope_id,o.goal_id,o.event_id)=($1,$2,$3)`, [scopeKey(target.scope), target.goalId, eventId]));
    const ticket = row?.body as { reviewId: string; telegram: unknown; buttons: { kind: string; token: string }[] };
    assert.deepEqual(ticket.telegram, address);
    const labels: Record<string, string> = { approve: 'Approve', reject: 'Reject', request_changes: 'Request changes' };
    const keyboard = ['approve', 'reject', 'request_changes'].flatMap(kind => ticket.buttons.filter(button => button.kind === kind)
      .map(button => ({ text: labels[kind], callback_data: ticket.reviewId + '.' + button.token })));
    assert.equal(keyboard.length, 3);
    assert.ok(ticket.buttons.some(button => !(button.kind in labels)), 'the ticket also carries a button the card omits');
    const { kind, request } = await child.read();
    assert.equal(kind, 'request');
    const { method, body } = request as { method: string; body: { text: string } };
    assert.equal(method, 'sendMessage');
    assert.deepEqual(body, { chat_id: address.chatId, message_thread_id: Number(address.topicId), text: body.text,
      reply_markup: { inline_keyboard: [keyboard] } });
    assert.ok(body.text.startsWith('Plan ready for review\n') && body.text.includes('\nReview: ' + ticket.reviewId + '\n'));
    transcript.push({ method, body: { reviewId: ticket.reviewId } });
    return ticket.reviewId;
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
    const independent = postgresPool(fixture.adminUrl, 1, { connectionTimeoutMillis: 3_000 });
    try {
      return await withConnection(independent, async sql => {
        const keys = [scopeKey(target.scope), target.goalId, ownerCommandId];
        const { rows: [poll] } = await sql.query(
          'SELECT state,epoch::int,next_offset::int,confirmed_offset::int FROM v2.telegram_polls WHERE bot_id=$1', [address.botId]);
        const { rows: ledger } = await sql.query(`SELECT update_id::int,disposition,goal_id,command_id,event_id
          FROM v2.telegram_updates WHERE bot_id=$1 ORDER BY generation,update_id`, [address.botId]);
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
    await seedTelegramPollOperator(sql, owner);
    await seedTelegramBinding(sql, 'topic-301', target, v1ReviewRef);
  });
  await seedTelegramReviewGrants(admin, target, candidate, owner);
  const [reviewId] = fixture.buttons[0]!.callbackData.split('.');
  const rejectedUpdates = [
    { update_id: 90, my_chat_member: {} },
    { update_id: 91, message: { ...ownerUpdate.message, text: 'hello' } },
    { update_id: 92, message: { ...ownerUpdate.message, from: { id: 402, is_bot: false } } },
    { update_id: 93, message: { ...ownerUpdate.message, chat: { id: -2002 } } },
    { update_id: 94, message: { ...ownerUpdate.message, message_thread_id: 302 } },
    { ...v1ReviewCallback, update_id: 95, callback_query: { ...v1ReviewCallback.callback_query,
      data: reviewId + '.abcdefghijklmnopqrstuv' } },
    { ...v1ReviewCallback, update_id: 96 },
  ];
  const rejectedDispositions = rejectedUpdates.map(({ update_id }) => ({ updateId: update_id, disposition: 'rejected', eventId: null }));
  const rejectedLedger = rejectedUpdates.map(({ update_id }) => ({
    update_id, disposition: 'rejected', goal_id: null, command_id: null, event_id: null,
  }));
  const callbacks = ['reject', 'request_changes', 'question'].map((kind, index) => {
    const button = fixture.buttons.find(candidate => candidate.kind === kind);
    assert.ok(button, kind);
    return { update_id: 98 + index, callback_query: { ...v1ReviewCallback.callback_query, data: button.callbackData } };
  });
  const callbackLedger = callbacks.map(({ update_id }) => ({ update_id, disposition: 'rejected',
    goal_id: null, command_id: null, event_id: null }));
  const baseline = await readback();
  assert.deepEqual(baseline.counts, { checkpoints: 1, inbox: 3, outbox: 3 });

  const refusedTopic = launch({ denyTopic: true });
  await request(refusedTopic, 0);
  refusedTopic.reply(success({ ...ownerUpdate, update_id: 89 }));
  const topicDenial = { update_id: 89, disposition: 'rejected', goal_id: null, command_id: null, event_id: null };
  assert.deepEqual(await refusedTopic.read(), { status: 'completed', offset: 0,
    dispositions: [{ updateId: 89, disposition: 'rejected', eventId: null }] });
  assert.equal((await refusedTopic.done).code, 0);
  assert.deepEqual(await readback(), { ...baseline, ledger: [topicDenial],
    poll: { state: 'ready', epoch: 1, next_offset: 90, confirmed_offset: 0 } });
  rejectedLedger.unshift(topicDenial);
  await waitForPollLockRelease();

  const rejected = launch();
  await request(rejected, 90);
  rejected.reply(success(...rejectedUpdates));
  assert.deepEqual(await rejected.read(), { status: 'completed', offset: 90, dispositions: rejectedDispositions });
  assert.equal((await rejected.done).code, 0);
  assert.deepEqual(await readback(), { ...baseline, poll: { state: 'ready', epoch: 2, next_offset: 97, confirmed_offset: 90 },
    ledger: rejectedLedger });
  await waitForPollLockRelease();
  await blocked(reset(97, 90), 'telegram_poll_reset_refused');
  assert.deepEqual(await audit(), []);
  await assert.rejects(asApp("UPDATE v2.telegram_polls SET next_offset=96 WHERE bot_id=$1"), { code: '23514' });

  // A database exception whose text matches a domain code still rolls back the command and cursor.
  await withConnection(admin, sql => sql.query(`CREATE FUNCTION v2.telegram_test_fail_commit() RETURNS trigger
    LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'owner_review_binding_mismatch'; END $$;
    CREATE CONSTRAINT TRIGGER telegram_test_fail_commit AFTER INSERT ON v2.telegram_updates
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW WHEN (NEW.disposition = 'command')
    EXECUTE FUNCTION v2.telegram_test_fail_commit()`));
  const first = launch();
  await request(first, 97);
  first.reply(success(rejectedUpdates[0], botUpdate, ownerUpdate));
  assert.deepEqual(await first.read(), { kind: 'commit_failed' });
  assert.deepEqual(await first.read(), { status: 'blocked', code: 'telegram_once_failed' });
  assert.equal((await first.done).code, 1);
  const failed = await readback();
  const botReceipt = { update_id: botUpdate.update_id, disposition: 'bot_origin', goal_id: null, command_id: null, event_id: null };
  assert.deepEqual(failed, { poll: { state: 'ready', epoch: 3, next_offset: 98, confirmed_offset: 97 },
    ledger: [...rejectedLedger, botReceipt], counts: baseline.counts, receipts: [] });
  await withConnection(admin, sql => sql.query('DROP TRIGGER telegram_test_fail_commit ON v2.telegram_updates'));
  await waitForPollLockRelease();

  const retry = launch({ pause: true });
  await request(retry, 98);
  retry.reply(success(...callbacks, ownerUpdate));
  assert.deepEqual(await retry.read(), { kind: 'after_commit' });
  const committed = await readback();
  const eventId = committed.receipts[0]?.event_id as string;
  assert.equal(typeof eventId, 'string');
  assert.deepEqual(committed, {
    poll: { state: 'ready', epoch: 4, next_offset: 102, confirmed_offset: 98 },
    ledger: [...rejectedLedger, botReceipt, ...callbackLedger,
      { update_id: 101, disposition: 'command', goal_id: target.goalId, command_id: ownerCommandId, event_id: eventId }],
    counts: { checkpoints: 2, inbox: 4, outbox: 4 },
    receipts: [{ goal_id: target.goalId, command_id: ownerCommandId, event_id: eventId,
      actor_id: owner.principal.subject.actorId, principal_id: owner.principal.subject.principalId, outbox_event: eventId }],
  });
  retry.kill();
  assert.equal((await retry.done).signal, 'SIGKILL');
  await waitForPollLockRelease();

  // Issue #355: the process died after the review committed and before any card left. The restarted
  // poller relays the committed receipt into one outbox row and sends it to the pinned Topic.
  assert.deepEqual(await outbox(), []);
  const replay = launch({ report: true, hold: true });
  await request(replay, 102);
  replay.reply(success(ownerUpdate));
  await expectCard(replay, eventId);
  assert.deepEqual(await outbox(), [{ sequence: 1, binding_id: 'topic-301', chat_id: address.chatId, topic_id: address.topicId,
    event_id: eventId, kind: 'plan_ready', state: 'sending', message_id: null }]);
  replay.reply({ status: 200, body: { ok: true, result: { message_id: 555 } } });
  replay.closeInput();
  assert.deepEqual(await replay.read(), { status: 'completed', offset: 102,
    dispositions: [{ updateId: 101, disposition: 'command', eventId }] });
  assert.equal((await replay.done).code, 0);
  const delivered = [{ sequence: 1, binding_id: 'topic-301', chat_id: address.chatId, topic_id: address.topicId,
    event_id: eventId, kind: 'plan_ready', state: 'sent', message_id: 555 }];
  assert.deepEqual(await outbox(), delivered);
  const confirmed = await readback();
  assert.deepEqual(confirmed, { ...committed, poll: { ...committed.poll, epoch: 5, confirmed_offset: 102 } });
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
  assert.deepEqual(afterRevocation, { ...confirmed, poll: { ...confirmed.poll, epoch: 6 } });
  await waitForPollLockRelease();

  let epoch = 6;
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
    assert.deepEqual(state, { ...afterRevocation, poll: { ...afterRevocation.poll, state: 'conflict', epoch: ++epoch } });
    await assert.rejects(asApp("UPDATE v2.telegram_polls SET state='open' WHERE bot_id=$1"), { code: '23514' });
    await assert.rejects(asApp("UPDATE v2.telegram_polls SET state='ready' WHERE bot_id=$1"), { code: '23514' });
    await resetTo(102, 102, ++epoch);
  }

  const lower = launch();
  await request(lower, 102);
  lower.reply(success({ update_id: 88, my_chat_member: {} }));
  assert.deepEqual(await lower.read(), { status: 'blocked', code: 'telegram_poll_cursor_conflict' });
  assert.equal((await lower.done).code, 1);
  await waitForPollLockRelease();
  const conflicted = await readback();
  assert.deepEqual(conflicted, { ...afterRevocation, poll: { ...afterRevocation.poll, state: 'conflict', epoch: ++epoch } });
  const previousAudit = await audit();
  assert.equal(previousAudit.length, 2);
  await blocked(reset(101, 89), 'telegram_poll_reset_refused');
  await blocked(reset(102, 89, '  '), 'telegram_poll_reset_arguments');
  const foreignBot = replaySession(owner, target)({ ...address, botId: '1002' });
  assert.deepEqual((await asApp("SELECT v2.reset_telegram_poll($1,102,89,'wrong bot') AS epoch", foreignBot)).rows, [{ epoch: null }]);
  assert.deepEqual(await readback(), conflicted);
  assert.deepEqual(await audit(), previousAudit);
  await resetTo(102, 89, ++epoch);
  const [resetAudit] = (await audit()).slice(2);
  assert.ok(resetAudit?.reset_at instanceof Date);
  assert.deepEqual(resetAudit, {
    actor_id: owner.principal.subject.actorId, principal_id: owner.principal.subject.principalId,
    reset_at: resetAudit.reset_at, epoch, from_offset: 102, to_offset: 89, reason,
  });
  assert.deepEqual(await readback(), { ...afterRevocation,
    poll: { state: 'ready', epoch, next_offset: 89, confirmed_offset: 0 } });

  const reusedId = launch();
  await request(reusedId, 89);
  reusedId.reply(success({ ...botUpdate, update_id: 90 }));
  assert.deepEqual(await reusedId.read(), { status: 'completed', offset: 89,
    dispositions: [{ updateId: 90, disposition: 'bot_origin', eventId: null }] });
  assert.equal((await reusedId.done).code, 0);
  await waitForPollLockRelease();
  const rebased = await readback();
  assert.deepEqual(rebased.poll, { state: 'ready', epoch: ++epoch, next_offset: 91, confirmed_offset: 89 });
  assert.deepEqual(rebased.counts, afterRevocation.counts);
  assert.deepEqual(rebased.ledger, [...afterRevocation.ledger, { ...botReceipt, update_id: 90 }]);

  const parked = launch();
  await request(parked, 91);
  await blocked(launch(), 'telegram_poll_busy');
  await blocked(reset(91, 89), 'telegram_poll_busy');
  assert.equal(parked.messages.filter(message => message.kind === 'request').length, 1);
  await assert.rejects(asApp("UPDATE v2.telegram_polls SET state='ready' WHERE bot_id=$1"), { code: '23514' });
  assert.equal((await asApp("SELECT v2.finish_telegram_poll($1,epoch,91,'wrong','success') AS ok FROM v2.telegram_polls WHERE bot_id=$1")).rows[0]?.ok, false);
  await blocked(reset(91, 91), 'telegram_poll_busy');
  parked.kill();
  assert.equal((await parked.done).signal, 'SIGKILL');
  await waitForPollLockRelease();
  await blocked(launch(), 'telegram_poll_unresolved');
  await blocked(reset(91, 89), 'telegram_poll_reset_refused');
  const unresolved = await readback();
  assert.equal(unresolved.poll?.state, 'open');
  assert.deepEqual(unresolved, { ...rebased, poll: { ...rebased.poll, state: 'open', epoch: epoch + 1 } });
  await resetTo(91, 91, epoch + 2);
  const recovered = await readback();
  assert.deepEqual(recovered, { ...rebased, poll: { ...rebased.poll, epoch: epoch + 2 } });
  assert.equal((await audit()).at(-1)?.epoch, epoch + 2);
  const resumed = launch();
  await request(resumed, 91);
  resumed.reply(success());
  assert.deepEqual(await resumed.read(), { status: 'completed', offset: 91, dispositions: [] });
  assert.equal((await resumed.done).code, 0);
  await waitForPollLockRelease();

  // Issue #355: runs that must send nothing. The delivered card is never sent or queued again.
  async function quiet(label: string, blocked?: { state: string; sequence: number }) {
    const child = launch({ report: true });
    await request(child, 91);
    child.reply(success());
    assert.deepEqual(await child.read(), { status: 'completed', offset: 91, dispositions: [], ...(blocked && { outbox: { blocked } }) },
      label);
    assert.equal((await child.done).code, 0, label);
    assert.equal(child.messages.filter(message => message.kind === 'request').length, 1, label);
    await waitForPollLockRelease();
  }

  // Open a whole-plan ticket (by default for the bound Telegram session) as outbox event `sequence`, then project it.
  async function openCard(sequence: number, context = fixture.telegram) {
    const card = await fixture.reviews.open(context, target);
    await fixture.project(sequence);
    const { rows: [opened] } = await withConnection(admin, sql => sql.query(`SELECT o.event_id FROM v2.owner_reviews r
      JOIN v2.outbox o ON (o.scope_id,o.goal_id,o.sequence)=(r.scope_id,r.goal_id,r.sequence)
      WHERE (r.scope_id,r.goal_id,r.review_id)=($1,$2,$3)`, [scopeKey(target.scope), target.goalId, card.reviewId]));
    return { eventId: opened?.event_id as string, reviewId: card.reviewId };
  }
  await fixture.project(4);
  const { eventId: second } = await openCard(5);

  // A retired route sends nothing and queues nothing for the new card.
  await withConnection(admin, sql => sql.query("UPDATE v2.telegram_bindings SET active=false WHERE binding_id='topic-301'"));
  await quiet('inactive binding');
  assert.deepEqual(await outbox(), delivered);
  await withConnection(admin, sql => sql.query("UPDATE v2.telegram_bindings SET active=true WHERE binding_id='topic-301'"));

  // The request leaves, then the reply is lost with the process.
  const lost = launch({ hold: true, environment: { V2_TELEGRAM_TEST_HOST_GOAL: target.goalId } });
  await request(lost, 91);
  lost.reply(success());
  await expectCard(lost, second);
  const unsent = { binding_id: 'topic-301', chat_id: address.chatId, topic_id: address.topicId, kind: 'plan_ready', message_id: null };
  assert.deepEqual(await outbox(), [...delivered, { ...unsent, sequence: 2, event_id: second, state: 'sending' }]);
  lost.kill();
  assert.equal((await lost.done).signal, 'SIGKILL');
  await waitForPollLockRelease();
  // Only the sender holding the attempt id start returned may finish a claim: another Owner session
  // of the same scope and bot cannot release the dispatched row for a second send.
  const { rows: [foreign] } = await asApp(`SELECT $1::text IS NOT NULL AND v2.finish_telegram_outbox_send('topic-301','${
    scopeKey(target.scope)}','${target.goalId}',2,'released',NULL,gen_random_uuid()) AS finished`);
  assert.equal(foreign?.finished, false);
  assert.deepEqual(await outbox(), [...delivered, { ...unsent, sequence: 2, event_id: second, state: 'sending' }]);

  // The binding pins a ticket issued to the Owner's CLI session (the Mac mini shape): it is queued as
  // a text card with no keyboard, since its tokens cannot decide over Telegram.
  const pinned = await openCard(6, owner);
  await withConnection(admin, sql => sql.query("UPDATE v2.telegram_bindings SET review_ref=$1 WHERE binding_id='topic-301'",
    [pinned.reviewId]));
  // After restart the unconfirmed row is delivery_unknown: no blind retry, no later row overtakes it,
  // and the run reports the row that blocks it.
  await quiet('lost reply', { state: 'delivery_unknown', sequence: 2 });
  assert.deepEqual(await outbox(), [...delivered, { ...unsent, sequence: 2, event_id: second, state: 'delivery_unknown' },
    { ...unsent, sequence: 3, event_id: pinned.eventId, state: 'pending' }]);
  const { rows: [text] } = await withConnection(admin, sql => sql.query(`SELECT payload ? 'reply_markup' AS keyboard,
    payload->>'text' LIKE '%' || $3 || '%' AS names_review FROM v2.telegram_outbox WHERE (scope_id,goal_id,sequence)=($1,$2,3)`,
  [scopeKey(target.scope), target.goalId, pinned.reviewId]));
  assert.deepEqual(text, { keyboard: false, names_review: true });
  t.diagnostic(JSON.stringify({ requests: transcript, failed, committed, confirmed, unresolved }));
}

export async function telegramPollTicketCases(t: TestContext, scenario: 'tickets' | 'superseded' | 'replan', fixture: {
  admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority; owner: TenantContext; telegram: TenantContext;
  target: GoalPath; candidate: PlanVersion; policy: CommandAuthority; reviews: OwnerReview;
  project(sequence: number): Promise<unknown>;
  replan(revision: number): Promise<void>;
}) {
  const { admin, app, journal, owner, telegram, target, candidate, policy, reviews } = fixture;
  const keys = [scopeKey(target.scope), target.goalId];
  const prefix = target.goalId + '/';
  await provision(admin, async sql => {
    await seedTelegramPollOperator(sql, owner);
    await seedTelegramBinding(sql, 'topic-301', target, v1ReviewRef);
  });
  await seedTelegramReviewGrants(admin, target, candidate, owner, target.goalId);
  const grants: string[] = [];
  let missingResponseGrant = false;
  const sent: unknown[] = [];
  const roster = { product: candidate.path.scope, roles: [
    { id: 'backend-engineer', kind: 'specialist' as const, bot: { botId: address.botId, username: 'ProjectBot' } },
    { id: 'delivery-manager', kind: 'specialist' as const },
  ], agentManager: { botId: '1006', username: 'AgentManagerBot' } };
  let roleCatalog = roster;
  const run = (...updates: unknown[]) => telegramOnce({ pool: app, journal,
    deployment: { ...fixtureDeployment, telegramProduct: candidate.path.scope },
    bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    roleCatalog,
    senderSessionId: telegram.sessionId,
    pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' },
    authority: policy, intake: emptyGoalIntake, transportForBot: () => request => {
      if (request.method === 'getUpdates') return Promise.resolve(success(...updates));
      sent.push(request.body);
      return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 123 } } });
    },
    grant: (_context, { operation }) => {
      grants.push(operation);
      if (missingResponseGrant && operation === 'owner_review.respond') return Promise.resolve(undefined);
      return Promise.resolve({ grantId: prefix + operation, revision: 1, revokeEpoch: 0 });
    },
  });
  const callback = (data: string, update_id: number) => ({ update_id, callback_query: { ...v1ReviewCallback.callback_query, data } });
  const open = (update_id: number) => ({ ...ownerUpdate, update_id });
  const cursor = async () => (await withConnection(admin, sql => sql.query(
    'SELECT next_offset::int FROM v2.telegram_polls WHERE bot_id=$1', [address.botId]))).rows[0]?.next_offset;
  let offset = 0;
  async function rejected(label: string, update: unknown, nextApproval?: string) {
    await t.test(label, async () => {
      const next = offset + 1;
      grants.length = 0;
      const disposition = nextApproval ? 'command' : 'bot_origin';
      const eventId = nextApproval ? telegramReviewCommandId(address.botId, next) : null;
      const batch = await run(update, nextApproval ? callback(nextApproval, next) : { ...botUpdate, update_id: next });
      assert.deepEqual(grants, nextApproval ? ['telegram.command.goal-approve', 'owner_review.respond'] : [],
        'only the following command needs grants');
      assert.deepEqual(batch.dispositions, [
        { updateId: offset, disposition: 'rejected', eventId: null }, { updateId: next, disposition, eventId },
      ]);
      const receipts = await withConnection(admin, sql => sql.query(`SELECT update_id::int,disposition,event_id FROM v2.telegram_updates
        WHERE bot_id=$1 AND update_id BETWEEN $2 AND $3 ORDER BY update_id`, [address.botId, offset, next]));
      assert.deepEqual(receipts.rows, [
        { update_id: offset, disposition: 'rejected', event_id: null }, { update_id: next, disposition, event_id: eventId },
      ]);
      offset = next + 1;
      assert.equal(await cursor(), offset);
    });
  }
  async function blocked(update: unknown, error: { message?: string; code?: string }) {
    await assert.rejects(run(update, { ...botUpdate, update_id: offset + 1 }), error);
    assert.equal(await cursor(), offset);
    assert.equal((await withConnection(admin, sql => sql.query(
      'SELECT 1 FROM v2.telegram_updates WHERE bot_id=$1 AND update_id >= $2', [address.botId, offset]))).rowCount, 0);
  }
  const card = await reviews.open(telegram, target);
  const button = (buttons: typeof card.buttons, kind: string) => buttons.find(b => b.kind === kind)!.callbackData;
  const approve = button(card.buttons, 'approve');
  if (scenario === 'superseded') {
    await fixture.project(card.status.revision);
    const fresh = await reviews.open(telegram, target);
    await fixture.project(fresh.status.revision);
    await rejected('unexpired superseded card followed by approval on the current card',
      callback(approve, offset), button(fresh.buttons, 'approve'));
    return;
  }
  if (scenario === 'replan') {
    await fixture.project(card.status.revision);
    await fixture.replan(card.status.revision);
    await rejected('unexpired approve after a material replan', callback(approve, offset));
    return;
  }
  const effects = async () => (await withConnection(admin, sql => sql.query(`SELECT
      (SELECT count(*) FROM v2.inbox) AS inbox, (SELECT count(*) FROM v2.outbox) AS outbox,
      (SELECT count(*) FROM v2.checkpoints) AS checkpoints, (SELECT count(*) FROM v2.action_intents) AS intents,
      (SELECT count(*) FROM v2.effect_receipts) AS effects, (SELECT count(*) FROM v2.delivery_attempts) AS deliveries`))).rows;
  await t.test('catalog rejects an outsider and replies to the bound sender without a domain effect', async () => {
    const before = await effects();
    const message = { ...ownerUpdate.message, text: '/run@ProjectBot' };
    const pending = { update_id: offset + 1, message };
    grants.length = 0;
    const batch = await run({ update_id: offset, message: { ...message, from: { ...message.from, id: message.from.id + 1 } } },
      pending, { ...botUpdate, update_id: offset + 2 });
    assert.deepEqual(batch.dispositions, [
      { updateId: offset, disposition: 'rejected', eventId: null },
      { updateId: offset + 1, disposition: 'reply', eventId: null, reply: { code: 'telegram_command_pending', text: 'chưa hỗ trợ trong V2' } },
      { updateId: offset + 2, disposition: 'bot_origin', eventId: null },
    ]);
    offset += 3;
    assert.equal(await cursor(), offset);
    assert.deepEqual((await run(pending)).dispositions, [{ updateId: pending.update_id, disposition: 'reply', eventId: null }]);
    assert.deepEqual(sent, [{ chat_id: address.chatId, message_thread_id: Number(address.topicId), text: 'chưa hỗ trợ trong V2' }]);
    assert.deepEqual(grants, []);
    assert.deepEqual(await effects(), before);
  });
  for (const [command, expected] of [
    ['status', [`Goal: ${target.goalId}\n`, `Plan: ${candidate.path.planId} · revision ${candidate.revision}`, 'Execution: chưa chạy', 'PR: chưa có']],
    ['team', [`backend-engineer: @ProjectBot (bot ID ${address.botId})`, 'delivery-manager: staffing pending',
      'AgentManager: @AgentManagerBot (bot ID 1006)']],
  ] as const) {
    await t.test(`/${command} replies with bound data through telegramOnce`, async () => {
      const update = { update_id: offset++, message: { ...ownerUpdate.message, text: `/${command}@ProjectBot` } };
      const before = sent.length;
      const beforeEffects = await effects();
      const batch = await run(update);
      assert.equal(await cursor(), offset);
      const reply = batch.dispositions[0];
      assert.ok(reply && 'reply' in reply && reply.reply && 'code' in reply.reply && 'text' in reply.reply);
      assert.equal(reply.reply.code, `telegram_command_${command}`);
      for (const line of expected) assert.ok(reply.reply.text.includes(line), line);
      assert.deepEqual(sent.slice(before), [{ chat_id: address.chatId, message_thread_id: Number(address.topicId), text: reply.reply.text }]);
      assert.deepEqual((await run(update)).dispositions, [{ updateId: update.update_id, disposition: 'reply', eventId: null }]);
      assert.equal(sent.length, before + 1);
      assert.deepEqual(await effects(), beforeEffects);
    });
  }
  for (const command of ['status', 'team']) {
    const update = (text: string, overrides: Partial<typeof ownerUpdate.message> = {}) =>
      ({ update_id: offset, message: { ...ownerUpdate.message, ...overrides, text } });
    const text = `/${command}@ProjectBot`;
    await rejected(`/${command} addressed to a different bot`, update(`/${command}@AnotherBot`));
    await rejected(`/${command} with a Goal argument`, update(text + ' other-goal'));
    await rejected(`/${command} from an outsider`, update(text, { from: { ...ownerUpdate.message.from, id: ownerUpdate.message.from.id + 1 } }));
    await rejected(`/${command} outside the bound topic`, update(text, { message_thread_id: ownerUpdate.message.message_thread_id + 1 }));
    roleCatalog = { ...roster, roles: [{ id: 'backend-engineer', kind: 'specialist' }] };
    await rejected(`/${command} received by a definition-only role`, update(text));
    roleCatalog = roster;
  }
  await rejected('missing ticket', callback(randomUUID() + '.' + approve.split('.')[1]!, offset));
  await rejected('live non-approve button', callback(button(card.buttons, 'reject'), offset));
  await withConnection(admin, sql => sql.query(`UPDATE v2.owner_reviews SET body=jsonb_set(body,'{expiresAt}',to_jsonb($4::text))
    WHERE (scope_id,goal_id,review_id)=($1,$2,$3)`, [...keys, card.reviewId, '2000-01-01T00:00:00Z']));
  await blocked(open(offset), { message: 'workflow_order_required' });
  await fixture.project(3);
  const live = await reviews.open(telegram, target);
  await fixture.project(4);
  const liveApprove = button(live.buttons, 'approve');
  await rejected('expired ticket followed by a live approval', callback(approve, offset), liveApprove);
  const approvedId = offset - 1;
  const replayed = await run(callback(liveApprove, approvedId));
  assert.deepEqual(replayed.dispositions, [{ updateId: approvedId, disposition: 'command',
    eventId: telegramReviewCommandId(address.botId, approvedId) }]);
  await rejected('approve again with a new update ID', callback(liveApprove, offset));
  await rejected('different button on the answered card', callback(button(live.buttons, 'reject'), offset));
  await fixture.project(5);
  const pending = await reviews.open(telegram, target);
  await fixture.project(6);
  missingResponseGrant = true;
  await blocked(callback(button(pending.buttons, 'approve'), offset), { code: 'grant_invalid_or_expired' });
  missingResponseGrant = false;
  const revoked = await withConnection(admin, sql => sql.query(`UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1
    WHERE (scope_id,grant_id)=($1,$2)`, [keys[0], prefix + 'owner_review.respond']));
  assert.equal(revoked.rowCount, 1);
  await blocked(callback(button(pending.buttons, 'approve'), offset), { code: 'grant_invalid_or_expired' });
  const digest = planDigest(candidate);
  await withConnection(admin, sql => recordTrigger(sql, candidate, { kind: 'owner_constraint', path: candidate.path,
    planDigest: digest, source: { evidenceId: 'poll-constraint', revision: 1, digest }, taskIds: [] }, 6));
  await blocked(open(offset), { message: 'material_replan_pending' });
  for (const phase of ['completed', 'cancelled']) {
    await withConnection(admin, sql => sql.query('UPDATE v2.goal_heads SET workflow_phase=$3 WHERE (scope_id,goal_id)=($1,$2)', [...keys, phase]));
    await rejected('/goal-review on ' + phase, open(offset));
  }
}

export async function seedTelegramReviewGrants(admin: ConnectionPool, target: GoalPath, candidate: PlanVersion,
  owner: TenantContext, prefix = 'telegram-long-poll') {
  await provision(admin, async sql => {
    const approval = { ...candidate.path, kind: 'approval', taskId: null, resourceId: candidate.path.planId } as const;
    for (const [operation, action, resource] of [
      ['goal.read', 'read', goalResource(target)],
      ['telegram.command.goal-review', 'open', goalResource(target)],
      ['telegram.command.goal-approve', 'approve', goalResource(target)],
      ['owner_review.open', 'open', approval],
      ['owner_review.respond', 'respond', approval],
    ] as const) {
      await storeGrant(sql, { version: 1, kind: 'direct', grantId: prefix + '/' + operation, revision: 1, revokeEpoch: 0,
        policyVersion: 'policy-1', grantor: owner.principal.subject, grantee: owner.principal.subject, granteeScope: target.scope,
        capability: { version: 1, capabilityId: prefix, action, resource, purpose: 'owner-review', exportAllowed: false },
        issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z', delegationAllowed: false }, owner);
    }
  });
}

export async function seedTelegramPollOperator(sql: Sql, owner: TenantContext) {
  const service = 'telegram-poll-service';
  const scope = scopeKey(owner.principal.scope);
  await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
    VALUES ($1,$2,$2,'service',$3,ARRAY['telegram-poll'],ARRAY['telegram_poll'])`, [scope, service, owner.scopeEpoch]);
  await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
    VALUES ('worker',$1,$2,$3,$2,$4,true)`, [sha256(service), service, scope, owner.scopeEpoch]);
}

export async function seedTelegramBinding(sql: Sql, bindingId: string, target: { scope: Scope; goalId: string },
  ref: string, route: TelegramAddress = address) {
  await sql.query(`INSERT INTO v2.telegram_bindings
    (binding_id,environment_id,bot_id,chat_id,topic_id,scope_id,goal_id,review_ref,allowed_user_ids)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, [bindingId, fixtureDeployment.environmentId,
    route.botId, route.chatId, route.topicId, scopeKey(target.scope), target.goalId, ref, [route.userId]]);
}
