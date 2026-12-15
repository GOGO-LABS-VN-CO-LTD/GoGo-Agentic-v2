import assert from 'node:assert/strict';
import { chmod, link, mkdir, mkdtemp, realpath, rm, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { telegramHostTransport } from '../../src/telegram/host-transport.ts';
import type { TelegramHttps } from '../../src/telegram/host-transport.ts';

const bot = { botId: '1001', username: 'AgentManagerBot', tokenRef: '/gogo-agentic/telegram/bots/agent-manager/token' };
const token = '1001:PrivateOfflineToken';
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
