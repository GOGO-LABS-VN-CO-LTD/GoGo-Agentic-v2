import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { chmod, link, mkdir, mkdtemp, readFile, realpath, rm, stat, symlink, unlink, writeFile } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { OPERATION_REGISTRY, RolePolicySchema, rolePolicyDigest, TELEGRAM_CALLBACK_REGISTRY, TELEGRAM_CALLBACK_REGISTRY_ID } from '../../src/contracts/policy.ts';
import { takeTelegramOnceConfig } from '../../src/entry/telegram-config.ts';
import { readLedgerPublication, telegramOnce } from '../../src/entry/telegram.ts';
import { FileDenialJournal, genesis } from '../../src/persistence/journal.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import { sendTopicMessage, sendTopicReply, TelegramSendRejected } from '../../src/telegram/get-updates.ts';
import type { TelegramBotTransport } from '../../src/telegram/get-updates.ts';
import { telegramHostTransport } from '../../src/telegram/host-transport.ts';
import type { TelegramHttps } from '../../src/telegram/host-transport.ts';
import { drainTelegramOutbox, planReadyPayload } from '../../src/telegram/outbox.ts';
import type { TelegramOutboxStore } from '../../src/telegram/outbox.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { publication, pull, writeLedger } from '../fixtures/telegram-goal-publication.ts';
import { launcher, stageTelegramRelease } from '../integration/fixtures/telegram-host-release.ts';
import { fixtureDeployment, fixturePolicyDigest } from '../integration/pg-fixture.ts';
import { gogo, owner, hash, planPath, grant, grantRef, now } from './fixtures.ts';

const bot = { botId: '1001', username: 'AgentManagerBot', tokenRef: '/gogo-agentic/telegram/bots/agent-manager/token' };
const token = '1001:PrivateOfflineToken';

void test('Telegram plist config passes the launcher realpath guard on a macOS-style filesystem', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg4-plist-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const physicalConfig = join(root, 'private/etc/gogo/telegram/config.json');
  await mkdir(dirname(physicalConfig), { recursive: true });
  await writeFile(physicalConfig, '{}');
  await symlink('private/etc', join(root, 'etc'));

  const plist = await readFile(new URL('../../deploy/g5/host/vn.gogo.g5.telegram.plist.example', import.meta.url), 'utf8');
  const configPath = plist.match(/<key>G5_TELEGRAM_CONFIG<\/key>\s*<string>([^<]+)<\/string>/u)?.[1];
  assert.ok(configPath && configPath.startsWith('/'));
  const configured = join(root, configPath);
  assert.equal(await realpath(configured), configured);
});

void test('Telegram preload reuses a journal signed with a 64-byte key', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg4-journal-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const journal = { directory: root, witness: join(root, 'witness.json'), keyFile: join(root, 'journal.key') };
  const key = Buffer.from(Array.from({ length: 64 }, (_, index) => index));
  const existing = new FileDenialJournal(journal.directory, journal.witness, key);
  await existing.initialize();
  const appDsnFile = join(root, 'app.dsn');
  await writeFile(appDsnFile, 'postgres://g5_exec_app:fixture@127.0.0.1/test', { mode: 0o600 });
  const tokenFile = root + bot.tokenRef;
  await mkdir(dirname(tokenFile), { recursive: true, mode: 0o700 });
  await writeFile(tokenFile, token, { mode: 0o600 });
  const ref = { grantId: 'fixture-grant', revision: 1, revokeEpoch: 1 };
  const config = {
    preloadSha256: 'a'.repeat(64), environmentId: 'fixture', runId: 'run', senderSessionId: 'sender',
    scope: { version: 1, kind: 'organization', organizationId: 'pilot', workspaceId: 'work', productId: 'product' },
    rolePolicy: { version: 1, policyId: 'fixture', operations: OPERATION_REGISTRY
      .filter(row => ['goal.read', 'telegram.command.goal-status', 'telegram.command.goal-question'].includes(row.operationId))
      .map(row => ({ ...row, channels: ['gogo_telegram'], roles: ['owner'], resourceKinds: ['goal'], purposes: ['owner-review'] })) },
    bot, route: { chatId: '-2001', topicId: '301', userId: '4001' }, reviewRef: randomUUID(),
    grants: { read: ref, question: ref }, gateFile: join(root, 'gate'), credentialRoot: root,
    forbiddenRoots: [join(root, 'share')], appDsnFile, journal,
  };
  const preloadUrl = new URL('../../src/entry/g5-telegram-preload.ts', import.meta.url);
  const hostFiles = new URL('./g5-host-files.ts', preloadUrl);
  // Replace the host-only gate and PostgreSQL login, keeping credential and journal I/O real.
  const stubs = new Map([
    ['./g5-host-files.ts', `export { readHostCredential } from ${JSON.stringify(hostFiles.href)};
      export const hostOwnerGateOpen = async () => true;`],
    ['./g5-app-login.ts', 'export const requireG5AppLogin = async () => {};'],
  ]);
  const hooks = registerHooks({
    resolve(specifier, context, nextResolve) {
      const source = context.parentURL === preloadUrl.href ? stubs.get(specifier) : undefined;
      return source === undefined ? nextResolve(specifier, context)
        : { url: 'data:text/javascript,' + encodeURIComponent(source), shortCircuit: true };
    },
  });
  const { preloadG5TelegramOnce } = await import('../../src/entry/g5-telegram-preload.ts').finally(() => hooks.deregister());
  const publicationLedgerPath = join(root, 'publish.sqlite');
  const preload = () => preloadG5TelegramOnce(config, join(root, 'release'), () => assert.fail('preload contacted HTTPS'));
  await writeFile(journal.keyFile, key.subarray(0, 31), { mode: 0o600 });
  await assert.rejects(preload(), { message: 'telegram_host_custody' });
  await writeFile(journal.keyFile, key, { mode: 0o600 });
  await preloadG5TelegramOnce({ ...config, publicationLedgerPath }, join(root, 'release'), () => assert.fail('preload contacted HTTPS'));
  const configured = takeTelegramOnceConfig();
  t.after(() => configured.pool.end());
  assert.ok(configured.publicationLedgerPath);
  writeLedger(publicationLedgerPath);
  assert.deepEqual(readLedgerPublication(configured.publicationLedgerPath, publication.actionId, publication.attemptId, publication.intent),
    { conflict: false, receipt: pull });
  assert.ok(configured.journal instanceof FileDenialJournal);
  assert.deepEqual(await configured.journal.read(), await existing.read());
});

void test('Telegram host reads the V1 token ref and verifies getMe identity before polling', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg4-token-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = root + bot.tokenRef;
  await mkdir(dirname(file), { recursive: true, mode: 0o700 });
  await writeFile(file, token + '\n', { mode: 0o600 });
  const calls: string[] = [];
  let identity = { id: 1001, username: bot.username, is_bot: true };
  const https: TelegramHttps = (credential, method, body) => {
    assert.equal(credential === token, true);
    assert.deepEqual(body, {});
    calls.push(method);
    return Promise.resolve({ status: 200, body: { ok: true, result: identity } });
  };
  const bind = () => telegramHostTransport(bot, root, [], https);
  const transport = await bind();
  await transport.verifyBot();
  identity = { ...identity, id: 1002 };
  await assert.rejects(transport.verifyBot(), { message: 'telegram_bot_identity' });
  identity = { ...identity, id: 1001, username: 'OtherBot' };
  await assert.rejects(transport.verifyBot(), { message: 'telegram_bot_identity' });
  await writeFile(file, '1002:PrivateOfflineToken', { mode: 0o600 });
  await assert.rejects(bind(), { message: 'telegram_bot_identity' });
  assert.deepEqual(calls, ['getMe', 'getMe', 'getMe']);
});

void test('Telegram token reader fails closed for wrong mode, symlink, hardlink and a shared root', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg4-custody-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const file = root + bot.tokenRef;
  const target = join(dirname(file), 'other');
  await mkdir(dirname(file), { recursive: true, mode: 0o700 });
  await writeFile(target, token, { mode: 0o644 });
  const https: TelegramHttps = () => assert.fail('token custody contacted HTTPS');
  const refuse = (forbidden: string[] = []) => assert.rejects(
    telegramHostTransport(bot, root, forbidden, https), { message: 'telegram_token_custody' });
  await writeFile(file, token, { mode: 0o644 });
  await refuse();
  await unlink(file);
  await chmod(target, 0o600);
  await symlink(target, file);
  await refuse();
  await unlink(file);
  await link(target, file);
  await refuse();
  await unlink(target);
  await refuse([root]);
});

// Source modes follow the umask of whatever built the artifacts. Neither end may reach the release.
for (const [name, directoryMode, fileMode] of [['group-writable', 0o775, 0o664], ['owner-only', 0o700, 0o600]] as const) {
  void test('Telegram fixture stages a protected release from ' + name + ' CI artifacts', async t => {
    const root = await mkdtemp(join(tmpdir(), 'tg4-stage-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    const compiled = join(root, 'compiled');
    const release = join(root, 'release');
    const preload = 'src/entry/g5-telegram-preload.js';
    const https = 'deploy/g5/host/g5-telegram-https.ts';
    await mkdir(dirname(join(compiled, preload)), { recursive: true });
    await mkdir(dirname(join(root, launcher)), { recursive: true });
    await writeFile(join(compiled, preload), 'pinned bytes');
    await writeFile(join(root, launcher), '');
    await writeFile(join(root, https), '');
    await chmod(join(compiled, preload), fileMode);
    await chmod(join(root, https), fileMode);
    await chmod(join(compiled, 'src/entry'), directoryMode);
    await chmod(join(compiled, 'src'), directoryMode);

    await stageTelegramRelease(release, compiled, root);
    const mode = async (path: string) => (await stat(join(release, path))).mode & 0o7777;
    for (const path of ['', 'dist', 'dist/production', 'dist/production/src', 'dist/production/src/entry', 'deploy/g5/host', launcher]) {
      assert.equal(await mode(path), 0o755, path);
    }
    for (const path of ['dist/production/' + preload, https, 'package.json']) assert.equal(await mode(path), 0o644, path);
    // Every staged entry takes the release root's owner. A foreign source owner needs root and is covered in the PG slot.
    const owner = await stat(release);
    for (const path of ['dist/production/src/entry', 'dist/production/' + preload, launcher, https]) {
      const staged = await stat(join(release, path));
      assert.deepEqual([staged.uid, staged.gid], [owner.uid, owner.gid], path);
    }
    assert.deepEqual(await readFile(join(release, 'dist/production', preload)), await readFile(join(compiled, preload)));
  });
}

// Issue #355: the shared Topic sender returns Telegram's message_id and never retries blindly.
type SendBody = { chat_id: string; message_thread_id: number; text: string; reply_markup?: unknown };
function recordingTransport(replies: Array<{ status: number; body: unknown } | Error>) {
  const sent: SendBody[] = [];
  const transport: TelegramBotTransport = request => {
    assert.equal(request.method, 'sendMessage');
    sent.push(request.body);
    const reply = replies.shift();
    if (!reply) return Promise.reject(new Error('unexpected sendMessage'));
    return reply instanceof Error ? Promise.reject(reply) : Promise.resolve(reply);
  };
  return { sent, transport };
}
const accepted = (messageId: number) => ({ status: 200, body: { ok: true, result: { message_id: messageId } } });

void test('#355 Topic sender returns message_id and separates rejection from an unconfirmed send', async () => {
  const { sent, transport } = recordingTransport([accepted(77), accepted(78),
    { status: 400, body: { ok: false, error_code: 400, description: 'Bad Request: message thread not found' } },
    { status: 500, body: {} }, { status: 200, body: { ok: true, result: {} } }]);
  assert.equal(await sendTopicReply(transport, '-2001', '301', 'status'), 77);
  const keyboard = { inline_keyboard: [[{ text: 'Approve', callback_data: 'review.token' }]] };
  assert.equal(await sendTopicMessage(transport, '-2001', '301', 'card', keyboard), 78);
  await assert.rejects(sendTopicMessage(transport, '-2001', '301', 'card'),
    (error: unknown) => error instanceof TelegramSendRejected && error.status === 400);
  await assert.rejects(sendTopicMessage(transport, '-2001', '301', 'card'), /^Error: telegram_reply_unconfirmed$/u);
  await assert.rejects(sendTopicMessage(transport, '-2001', '301', 'card'), /^Error: telegram_reply_unconfirmed$/u);
  assert.deepEqual(sent[0], { chat_id: '-2001', message_thread_id: 301, text: 'status' });
  assert.deepEqual(sent[1], { chat_id: '-2001', message_thread_id: 301, text: 'card', reply_markup: keyboard });
});

const cardFacts = { title: 'Ship the Telegram card', approvalCode: 'a1b2c3d4e5f6',
  goal: [{ id: 'task-a', title: 'Build A' }, { id: 'task-b', title: 'Build B after A' }] };
function cardWith(kinds: string[], facts = cardFacts) {
  return { reviewId: '00000000-0000-4000-8000-000000000355', expiresAt: '2026-12-23T10:30:00.000Z', status: { plan: { facts } },
    buttons: kinds.map((kind, index) => ({ kind, label: kind + '-label', callbackData: `review.token${index}` })) };
}

void test('#355 plan_ready card keeps only ticket buttons and never synthesizes one', () => {
  const full = planReadyPayload(cardWith(['question', 'request_changes', 'reject', 'approve', 'run']));
  assert.deepEqual(full.reply_markup, { inline_keyboard: [[
    { text: 'approve-label', callback_data: 'review.token3' }, { text: 'reject-label', callback_data: 'review.token2' },
    { text: 'request_changes-label', callback_data: 'review.token1' }]] });
  assert.equal(full.text, ['Plan ready for review', 'Goal: Ship the Telegram card', 'Approval code: a1b2c3d4e5f6', 'Tasks (2):',
    '- task-a: Build A', '- task-b: Build B after A', 'Review: 00000000-0000-4000-8000-000000000355',
    'Expires: 2026-12-23T10:30:00.000Z'].join('\n'));
  assert.deepEqual(planReadyPayload(cardWith(['approve'])).reply_markup, { inline_keyboard: [[{ text: 'approve-label', callback_data: 'review.token0' }]] });
  assert.equal(planReadyPayload(cardWith(['run', 'question'])).reply_markup, undefined);
  // The CLI ticket the binding pins is sent as text only: its tokens cannot decide over Telegram.
  assert.deepEqual(planReadyPayload(cardWith(['approve', 'reject', 'request_changes']), false), { text: full.text });
  const long = planReadyPayload(cardWith(['approve'], { ...cardFacts, title: 'x'.repeat(5000) }));
  assert.equal(long.text.length, 4096);
  assert.throws(() => planReadyPayload({ ...cardWith(['approve']), status: { plan: null } }), /telegram_card_plan_missing/u);
});

// Mirrors the SQL row states of v2.telegram_outbox for the sender state machine.
function memoryOutbox(texts: string[]) {
  const rows = texts.map((text, index) => ({ sequence: index + 1, text, state: 'pending', messageId: null as number | null, stale: false,
    attempt: null as string | null }));
  let attempts = 0;
  const calls: string[] = [];
  const store: TelegramOutboxStore = {
    head() {
      const row = rows.find(candidate => candidate.state !== 'sent' && candidate.state !== 'obsolete');
      if (!row) return Promise.resolve(null);
      if (row.state === 'sending') row.state = 'delivery_unknown';
      if (row.state === 'delivery_unknown') return Promise.resolve({ state: 'delivery_unknown', sequence: row.sequence });
      if (row.stale) return Promise.resolve({ state: 'stale', sequence: row.sequence });
      return Promise.resolve({ state: 'pending', sequence: row.sequence, eventId: 'event-' + row.sequence, payload: { text: row.text } });
    },
    start(sequence) {
      calls.push('start:' + sequence);
      const row = rows.find(candidate => candidate.sequence === sequence);
      const blocked = rows.some(candidate => candidate.sequence < sequence && candidate.state !== 'sent' && candidate.state !== 'obsolete');
      if (!row || row.state !== 'pending' || blocked) return Promise.resolve(null);
      row.state = 'sending';
      row.attempt = `attempt-${++attempts}`;
      return Promise.resolve(row.attempt);
    },
    async canDispatch(_eventId, gate) { await gate(); return true; },
    finish(sequence, attempt, result) {
      calls.push(`finish:${sequence}:${result.kind}`);
      const row = rows.find(candidate => candidate.sequence === sequence);
      assert.equal(row?.state, 'sending');
      assert.equal(row.attempt, attempt);
      if (result.kind === 'released') row.attempt = null;
      row.state = result.kind === 'released' ? 'pending' : result.kind === 'unknown' ? 'delivery_unknown' : result.kind;
      row.messageId = result.kind === 'sent' ? result.messageId : null;
      return Promise.resolve();
    },
  };
  return { rows, calls, store };
}
const route = { chatId: '-2001', topicId: '301' };
const open = () => Promise.resolve();

void test('#355 sender delivers in run sequence and persists each message_id', async () => {
  const { rows, store } = memoryOutbox(['card', 'status', 'completion']);
  const { sent, transport } = recordingTransport([accepted(11), accepted(12), accepted(13)]);
  assert.deepEqual(await drainTelegramOutbox(store, transport, route, open), { sent: [1, 2, 3], halted: null });
  assert.deepEqual(sent.map(body => [body.text, body.chat_id, body.message_thread_id]),
    [['card', '-2001', 301], ['status', '-2001', 301], ['completion', '-2001', 301]]);
  assert.deepEqual(rows.map(row => [row.state, row.messageId]), [['sent', 11], ['sent', 12], ['sent', 13]]);
  assert.deepEqual(await drainTelegramOutbox(store, transport, route, open), { sent: [], halted: null });
  assert.equal(sent.length, 3);
});

void test('#355 a closed gate or stale route sends nothing and claims nothing', async () => {
  const gated = memoryOutbox(['card']);
  const { sent, transport } = recordingTransport([]);
  await assert.rejects(drainTelegramOutbox(gated.store, transport, route, () => Promise.reject(new Error('telegram_gate_closed'))),
    /telegram_gate_closed/u);
  assert.deepEqual([gated.rows[0]?.state, gated.calls, sent.length], ['pending', [], 0]);
  const stale = memoryOutbox(['card', 'status']);
  stale.rows[0]!.stale = true;
  assert.deepEqual(await drainTelegramOutbox(stale.store, transport, route, open), { sent: [], halted: { state: 'stale', sequence: 1 } });
  assert.deepEqual([stale.rows.map(row => row.state), stale.calls, sent.length], [['pending', 'pending'], [], 0]);
});

void test('#355 a gate that closes after the claim stops the request at dispatch', async () => {
  const { rows, calls, store } = memoryOutbox(['card']);
  const { sent, transport } = recordingTransport([accepted(31)]);
  let checks = 0;
  const closing = () => ++checks === 1 ? Promise.resolve() : Promise.reject(new Error('telegram_gate_closed'));
  await assert.rejects(drainTelegramOutbox(store, transport, route, closing), /telegram_gate_closed/u);
  assert.deepEqual([rows[0]?.state, calls, sent.length, checks], ['pending', ['start:1', 'finish:1:released'], 0, 2]);
});

void test('#355 a lost reply becomes delivery_unknown and blocks every later row', async () => {
  const { rows, calls, store } = memoryOutbox(['card', 'status']);
  const { sent, transport } = recordingTransport([new Error('telegram_https_unresolved')]);
  await assert.rejects(drainTelegramOutbox(store, transport, route, open), /^Error: telegram_delivery_unknown$/u);
  assert.deepEqual(calls, ['start:1', 'finish:1:unknown']);
  for (let attempt = 0; attempt < 2; attempt++) {
    assert.deepEqual(await drainTelegramOutbox(store, transport, route, open), { sent: [], halted: { state: 'delivery_unknown', sequence: 1 } });
  }
  assert.deepEqual([rows.map(row => row.state), sent.length], [['delivery_unknown', 'pending'], 1]);
});

void test('#355 an obsolete card lets the next valid card proceed', async () => {
  const { rows, store } = memoryOutbox(['expired', 'current']);
  const { sent, transport } = recordingTransport([accepted(23)]);
  store.canDispatch = async (eventId, gate) => { await gate(); return eventId === 'event-2'; };
  assert.deepEqual(await drainTelegramOutbox(store, transport, route, open), { sent: [2], halted: null });
  assert.deepEqual(rows.map(row => row.state), ['obsolete', 'sent']);
  assert.deepEqual(sent.map(body => body.text), ['current']);
});

void test('#355 an explicit rejection releases the row for a later attempt', async () => {
  const { rows, calls, store } = memoryOutbox(['card']);
  const { sent, transport } = recordingTransport([
    { status: 403, body: { ok: false, error_code: 403, description: 'Forbidden: bot was kicked' } }, accepted(21)]);
  await assert.rejects(drainTelegramOutbox(store, transport, route, open), TelegramSendRejected);
  assert.equal(rows[0]?.state, 'pending');
  assert.deepEqual(await drainTelegramOutbox(store, transport, route, open), { sent: [1], halted: null });
  assert.deepEqual([calls, sent.length, rows[0]?.messageId], [['start:1', 'finish:1:released', 'start:1', 'finish:1:sent'], 2, 21]);
});

void test('#355 a send that never left the process releases its claim', async () => {
  const { rows, calls, store } = memoryOutbox(['card']);
  const { sent, transport } = recordingTransport([]);
  const fenced: TelegramOutboxStore = { ...store, canDispatch: () => Promise.reject(new Error('review_topic_mismatch')) };
  await assert.rejects(drainTelegramOutbox(fenced, transport, route, open), /review_topic_mismatch/u);
  assert.deepEqual([rows[0]?.state, calls, sent.length], ['pending', ['start:1', 'finish:1:released'], 0]);
});

for (const scenario of ['open', 'read revoked', 'expired', 'answered'] as const) {
  void test('#355 host dispatch with two connections: ' + scenario, async t => {
    t.mock.timers.enable({ apis: ['setTimeout'] });
    const address = { ...route, botId: bot.botId, userId: '4001' };
    const reviewRef = randomUUID();
    const path = { scope: gogo, goalId: planPath.goalId };
    const ticket = { reviewId: reviewRef, owner, sessionId: 'cli', membershipEpoch: 3, scopeEpoch: 3,
      commandRevision: 1, telegram: null, question: null, runApprovalId: null, expiresAt: '2099-01-01T00:00:00Z',
      plan: { path: planPath, digest: hash, confirmationDigest: hash, taskId: null, revision: 1, manifestDigest: hash },
      buttons: [{ kind: 'approve', token: 'a'.repeat(22) }] };
    let state = 'pending';
    let connections = 0;
    let sends = 0;
    let connectionsAtSend = 0;
    const attempt = randomUUID();
    let readChecked = false;
    let routeLocked = false;
    // Script only storage results. The poll lease, route lookup, outbox and dispatch use the host entry.
    function rows(statement: string, values: unknown[] = []) {
      if (statement === 'COMMIT' || statement === 'ROLLBACK') routeLocked = false;
      if (/^(BEGIN|COMMIT|ROLLBACK|INSERT INTO v2.telegram_polls|SELECT set_config)/u.test(statement)) return [];
      if (statement === 'SET LOCAL ROLE v2_app') return [];
      if (statement.includes('lock_open_gate')) return [{ ready: true }];
      if (statement.includes('resolve_principal')) return [{ scope_id: scopeKey(gogo), actor_id: owner.actorId,
        principal_id: owner.principalId, epoch: 3, role: values[0] === 'worker' ? 'service' : 'owner' }];
      if (statement.includes('policy_facts')) return [{ environment_id: fixtureDeployment.environmentId, policy_digest: fixturePolicyDigest,
        epoch: 3, role: 'owner', active: true, purposes: ['owner-review'], privileges: ['goal_read', 'command'], now: new Date(now) }];
      if (statement.includes('SELECT owner_actor,owner_id')) return [{ owner_actor: owner.actorId, owner_id: owner.principalId }];
      if (statement.includes('SELECT r.body AS ticket')) return [];
      if (statement.includes('policy_caller_grants')) {
        assert.equal(routeLocked, true);
        assert.equal(values[6], 'goal.read');
        readChecked = true;
        return scenario === 'read revoked' ? [] : [{ body: grant(owner, { version: 1, capabilityId: 'read', action: 'read',
          purpose: 'owner-review', exportAllowed: false, resource: { scope: gogo, kind: 'goal', resourceId: path.goalId } }, 'read') }];
      }
      if (statement.includes('record_policy_allow') || statement.includes('record_policy_denial')) return [];
      if (statement.includes('pg_try_advisory_lock')) return [{ acquired: true }];
      if (statement.includes('telegram_poll_operator')) return [{ allowed: true }];
      if (statement.includes('UPDATE v2.telegram_polls')) return [{ next_offset: 0, epoch: '1', generation: '0' }];
      if (statement.includes('finish_telegram_poll')) return [{ finished: true }];
      if (statement.includes('FROM v2.telegram_bindings')) return [{ binding_id: 'binding', goal_id: path.goalId, review_ref: reviewRef }];
      if (statement.includes('telegram_outbox_events')) return [{ event_id: 'event', kind: 'plan_ready' }];
      if (statement.includes('telegram_outbox_head')) return state === 'pending'
        ? [{ sequence: 1, state, event_id: 'event', payload: { text: 'plan ready' } }] : [];
      if (statement.includes('start_telegram_outbox_send')) { state = 'sending'; return [{ attempt }]; }
      if (statement.includes('lock_telegram_binding')) { routeLocked = true; return [{ active: true }]; }
      if (statement.includes('FROM v2.goal_heads')) return [{ revision: 1, sequence: 1, scope_epoch: 3, plan_id: planPath.planId, admission_open: false }];
      if (statement.includes('FROM v2.owner_reviews')) {
        assert.equal(routeLocked && readChecked, true);
        return [{ body: ticket, review_id: reviewRef, digest: canonicalDigest(ticket), expired: scenario === 'expired', consumed: scenario === 'answered' }];
      }
      if (statement.includes('SELECT 1 FROM v2.outbox')) return [];
      if (statement.includes('finish_telegram_outbox_send')) {
        assert.equal(connections, 2);
        assert.equal(values[6], attempt);
        if (values[4] === 'sent') assert.equal(values[5], 555);
        state = String(values[4]);
        return [{ finished: true }];
      }
      throw new Error('Unexpected SQL: ' + statement);
    }
    const pool = { end: open, connect() {
      if (connections === 2) return Promise.reject(new Error('pool checkout timeout'));
      connections++;
      return Promise.resolve({ query(statement: string, values?: unknown[]) {
        const result = rows(statement, values);
        return Promise.resolve({ rows: result, rowCount: result.length });
      }, release() { connections--; } });
    } };
    const unavailable = () => Promise.reject(new Error('unexpected authority'));
    let failure: unknown;
    try {
      await telegramOnce({ pool, journal: { head: () => Promise.resolve(genesis) }, deployment: { ...fixtureDeployment, telegramProduct: gogo },
        bot, senderSessionId: 'telegram', pollOperator: { externalId: 'worker', sessionId: 'poll' },
        host: { gate: open, verifyBot: open, binding: { address, path, bindingId: 'binding', reviewRef } },
        authority: { reviewTelegramProduct: gogo, verifyReviewTopic: () => Promise.resolve(true),
          resolvePlanDigests: unavailable, resolveDecision: unavailable, resolveReplan: unavailable },
        grant: () => Promise.resolve(grantRef('read')), intake: emptyGoalIntake,
        transportForBot: () => request => {
          if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: [] } });
          sends++;
          connectionsAtSend = connections;
          assert.equal(state, 'sending');
          const ack = new Promise<ReturnType<typeof accepted>>(resolve => setTimeout(() => resolve(accepted(555)), 6_000));
          t.mock.timers.tick(6_000);
          return ack;
        } });
    } catch (error) { failure = error; }
    assert.deepEqual({ sends, state, failure: failure instanceof Error ? failure.message : failure },
      { sends: scenario === 'open' ? 1 : 0, state: scenario === 'open' ? 'sent' : 'obsolete', failure: undefined });
    if (sends) assert.equal(connectionsAtSend, 1, 'only the poll lease may remain during HTTPS');
  });
}

// #246 B1b: the host's callback opt-in. Off (the default), or on with a deployment still pinned to the pre-callback
// registry (review F-02), the pilot refuses every callback before dispatch and records no provenance. On with the
// callback registry, a callback from another Topic is recorded and then refused, and a forward is still refused.
// The accepted decision and its wake() run on PostgreSQL (telegram-callback.ts scenario 'host').
// Storage is scripted; the poll lease, provenance write, sender match and dispatch are the host entry.
for (const scenario of ['opt-out callback', 'opt-in callback on the old registry', 'opt-in other Topic',
  'opt-in forwarded message'] as const) {
  void test('#246/B1b host callback gate: ' + scenario, async () => {
    const address = { ...route, botId: bot.botId, userId: '4001' };
    const reviewRef = randomUUID();
    const path = { scope: gogo, goalId: planPath.goalId };
    const rolePolicy = scenario === 'opt-in callback on the old registry' ? fixtureDeployment.rolePolicy
      : RolePolicySchema.parse({ version: 1, policyId: fixtureDeployment.rolePolicy.policyId,
        registry: TELEGRAM_CALLBACK_REGISTRY_ID, operations: TELEGRAM_CALLBACK_REGISTRY });
    const optIn = scenario !== 'opt-out callback';
    const topicId = scenario === 'opt-in other Topic' ? 302 : 301;
    const message = { message_id: 7, chat: { id: -2001 }, message_thread_id: topicId, is_topic_message: true };
    const update = scenario === 'opt-in forwarded message'
      ? { update_id: 10, message: { ...message, from: { id: 4001, is_bot: false }, text: '/goal-status@AgentManagerBot',
        forward_origin: { type: 'hidden_user', date: 1, sender_user_name: 'x' } } }
      : { update_id: 10, callback_query: { id: 'cb', from: { id: 4001, is_bot: false }, message, data: randomUUID() + '.' + 'a'.repeat(22) } };
    const received: unknown[][] = [];
    const discarded: unknown[] = [];
    const wakes: unknown[] = [];
    let decided = false;
    let closed = false;
    const gate = () => closed ? Promise.reject(new Error('telegram_gate_closed')) : open();
    function rows(statement: string, values: unknown[] = []) {
      if (/^(BEGIN|COMMIT|ROLLBACK|INSERT INTO v2.telegram_polls|SELECT set_config)/u.test(statement)) return [];
      if (statement === 'SET LOCAL ROLE v2_app') return [];
      if (statement.includes('lock_open_gate')) return [{ ready: true }];
      if (statement.includes('resolve_principal')) return [{ scope_id: scopeKey(gogo), actor_id: owner.actorId,
        principal_id: owner.principalId, epoch: 3, role: values[0] === 'worker' ? 'service' : 'owner' }];
      if (statement.includes('policy_facts')) return [{ environment_id: fixtureDeployment.environmentId,
        policy_digest: rolePolicyDigest(rolePolicy), epoch: 3, role: 'owner', active: true, purposes: ['owner-review'],
        privileges: ['goal_read', 'command'], now: new Date(now) }];
      if (statement.includes('pg_try_advisory_lock')) return [{ acquired: true }];
      if (statement.includes('telegram_poll_operator')) return [{ allowed: true }];
      if (statement.includes('UPDATE v2.telegram_polls')) return [{ next_offset: 10, epoch: '1', generation: '0' }];
      if (statement.includes('finish_telegram_poll')) return [{ finished: true }];
      if (statement.includes('FROM v2.telegram_bindings')) {
        return values[3] === route.topicId ? [{ binding_id: 'binding', goal_id: path.goalId, review_ref: reviewRef }] : [];
      }
      if (statement.includes('FROM v2.telegram_updates WHERE')) return [];
      if (statement.startsWith('INSERT INTO v2.telegram_received_updates')) { received.push(values); return []; }
      if (statement.includes('FROM v2.telegram_received_updates')) {
        const [, , , , , command_id, sender_id, chat_id, topic_id, kind, data_digest, reply_to, text_digest] = received.at(-1) ?? [];
        return [{ command_id, sender_id, chat_id, topic_id, kind, data_digest, reply_to, text_digest }];
      }
      if (statement.startsWith('INSERT INTO v2.telegram_updates')) {
        // The update is settled: close the gate so the relay after the batch stops before any send.
        closed = true;
        discarded.push(values[3]);
        return [];
      }
      // Anything past the gate is the existing #356 decision path, which this test does not script.
      decided = true;
      throw new Error('decision path reached');
    }
    const pool = { end: open, connect() {
      return Promise.resolve({ query(statement: string, values?: unknown[]) {
        const result = rows(statement, values);
        return Promise.resolve({ rows: result, rowCount: result.length });
      }, release() {} });
    } };
    const unavailable = () => Promise.reject(new Error('unexpected authority'));
    let failure: unknown;
    try {
      await telegramOnce({ pool, journal: { head: () => Promise.resolve(genesis) },
        deployment: { environmentId: fixtureDeployment.environmentId, rolePolicy, telegramProduct: gogo },
        bot, senderSessionId: 'telegram', pollOperator: { externalId: 'worker', sessionId: 'poll' },
        host: { gate, verifyBot: open, binding: { address, path, bindingId: 'binding', reviewRef },
          ...(optIn && { callbacks: { wake: (target: unknown) => { wakes.push(target); return Promise.resolve(); } } }) },
        authority: { reviewTelegramProduct: gogo, verifyReviewTopic: () => Promise.resolve(true),
          resolvePlanDigests: unavailable, resolveDecision: unavailable, resolveReplan: unavailable },
        grant: () => Promise.resolve(grantRef('read')), intake: emptyGoalIntake,
        transportForBot: () => request => {
          if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: [update] } });
          return Promise.reject(new Error('unexpected send'));
        } });
    } catch (error) { failure = error; }
    const outcome = { received: received.map(values => values[9]), discarded, decided, wakes: wakes.length,
      failure: failure instanceof Error ? failure.message : failure };
    // Refused before any decision: settled as rejected, no domain write and nothing to wake.
    assert.deepEqual(outcome, { received: scenario === 'opt-in other Topic' ? ['callback'] : [], discarded: ['rejected'],
      decided: false, wakes: 0, failure: 'telegram_gate_closed' });
  });
}
