import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { chmod, link, mkdir, mkdtemp, readFile, realpath, rm, stat, symlink, unlink, writeFile } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { OPERATION_REGISTRY } from '../../src/contracts/policy.ts';
import { readLedgerPublication } from '../../src/entry/telegram.ts';
import { takeTelegramOnceConfig } from '../../src/entry/telegram-config.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { telegramHostTransport } from '../../src/telegram/host-transport.ts';
import type { TelegramHttps } from '../../src/telegram/host-transport.ts';
import { publication, pull, writeLedger } from '../fixtures/telegram-goal-publication.ts';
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
