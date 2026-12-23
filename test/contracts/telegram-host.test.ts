import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { chmod, link, mkdir, mkdtemp, readFile, realpath, rm, stat, symlink, unlink, writeFile } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { OPERATION_REGISTRY } from '../../src/contracts/policy.ts';
import { takeTelegramOnceConfig } from '../../src/entry/telegram-config.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { sendTopicMessage, sendTopicReply, TelegramSendRejected } from '../../src/telegram/get-updates.ts';
import type { TelegramBotTransport } from '../../src/telegram/get-updates.ts';
import { telegramHostTransport } from '../../src/telegram/host-transport.ts';
import { drainTelegramOutbox, planReadyPayload } from '../../src/telegram/outbox.ts';
import type { TelegramOutboxStore } from '../../src/telegram/outbox.ts';
import type { TelegramHttps } from '../../src/telegram/host-transport.ts';
import { launcher, stageTelegramRelease } from '../integration/fixtures/telegram-host-release.ts';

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
  const preload = () => preloadG5TelegramOnce(config, join(root, 'release'), () => assert.fail('preload contacted HTTPS'));
  await writeFile(journal.keyFile, key.subarray(0, 31), { mode: 0o600 });
  await assert.rejects(preload(), { message: 'telegram_host_custody' });
  await writeFile(journal.keyFile, key, { mode: 0o600 });
  await preload();
  const configured = takeTelegramOnceConfig();
  t.after(() => configured.pool.end());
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
  await assert.rejects(sendTopicMessage(transport, '-2001', '301', 'card'), TelegramSendRejected);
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
      const row = rows.find(candidate => candidate.state !== 'sent');
      if (!row) return Promise.resolve(null);
      if (row.state === 'sending') row.state = 'delivery_unknown';
      if (row.state === 'delivery_unknown') return Promise.resolve({ state: 'delivery_unknown', sequence: row.sequence });
      if (row.stale) return Promise.resolve({ state: 'stale', sequence: row.sequence });
      return Promise.resolve({ state: 'pending', sequence: row.sequence, payload: { text: row.text } });
    },
    start(sequence) {
      calls.push('start:' + sequence);
      const row = rows.find(candidate => candidate.sequence === sequence);
      const blocked = rows.some(candidate => candidate.sequence < sequence && candidate.state !== 'sent');
      if (!row || row.state !== 'pending' || blocked) return Promise.resolve(null);
      row.state = 'sending';
      row.attempt = `attempt-${++attempts}`;
      return Promise.resolve(row.attempt);
    },
    withRoute: send => send(),
    finish(sequence, attempt, result) {
      calls.push(`finish:${sequence}:${result.kind}`);
      const row = rows.find(candidate => candidate.sequence === sequence);
      assert.equal(row?.state, 'sending');
      assert.equal(row.attempt, attempt);
      if (result.kind === 'released') row.attempt = null;
      row.state = result.kind === 'sent' ? 'sent' : result.kind === 'unknown' ? 'delivery_unknown' : 'pending';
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
  const fenced: TelegramOutboxStore = { ...store, withRoute: () => Promise.reject(new Error('review_topic_mismatch')) };
  await assert.rejects(drainTelegramOutbox(fenced, transport, route, open), /review_topic_mismatch/u);
  assert.deepEqual([rows[0]?.state, calls, sent.length], ['pending', ['start:1', 'finish:1:released'], 0]);
});
