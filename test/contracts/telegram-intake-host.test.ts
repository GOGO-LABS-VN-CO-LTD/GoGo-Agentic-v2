import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { pilotRolePolicy } from '../../src/contracts/g5-pilot-policy.ts';
import { takeTelegramOnceConfig } from '../../src/entry/telegram-config.ts';
import { requireTelegramPolicyPair } from '../../src/persistence/deployment-transition.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';

const bot = { botId: '1001', username: 'AgentManagerBot', tokenRef: '/gogo-agentic/telegram/bots/agent-manager/token' };

// configureTelegramOnce is single-use per process, so this file holds the one successful intake preload.
void test('#269 A1 Telegram host preload commissions an intake route without a Goal binding', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'tg-intake-preload-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const journal = { directory: root, witness: join(root, 'witness.json'), keyFile: join(root, 'journal.key') };
  const key = Buffer.alloc(32, 7);
  await new FileDenialJournal(journal.directory, journal.witness, key).initialize();
  await writeFile(journal.keyFile, key, { mode: 0o600 });
  const appDsnFile = join(root, 'app.dsn');
  await writeFile(appDsnFile, 'postgres://g5_exec_app:fixture@127.0.0.1/test', { mode: 0o600 });
  const tokenFile = root + bot.tokenRef;
  await mkdir(dirname(tokenFile), { recursive: true, mode: 0o700 });
  await writeFile(tokenFile, '1001:PrivateOfflineToken', { mode: 0o600 });
  const scope = { version: 1, kind: 'organization', organizationId: 'pilot', workspaceId: 'work', productId: 'product' } as const;
  const intake = { chatId: '-2001', ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox',
    baseRef: 'main', allowedPaths: ['src', 'test'] };
  const config = {
    preloadSha256: 'a'.repeat(64), environmentId: 'fixture', senderSessionId: 'sender', scope,
    rolePolicy: pilotRolePolicy('telegram-v4'), bot, intake, gateFile: join(root, 'gate'), credentialRoot: root,
    forbiddenRoots: [join(root, 'share')], appDsnFile, journal,
  };
  const preloadUrl = new URL('../../src/entry/g5-telegram-preload.ts', import.meta.url);
  const hostFiles = new URL('./g5-host-files.ts', preloadUrl);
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
  const preload = (input: unknown) => preloadG5TelegramOnce(input, join(root, 'release'), () => assert.fail('preload contacted HTTPS'));
  // The intake host needs Goal creation for the Owner's Telegram channel; v3 lacks it.
  await assert.rejects(preload({ ...config, rolePolicy: pilotRolePolicy('telegram-v3') }), { message: 'telegram_host_config' });
  // A config cannot be both a Goal-bound host and an intake host.
  await assert.rejects(preload({ ...config, runId: 'run' }), { message: 'telegram_host_config' });
  await assert.rejects(preload({ ...config, intake: { ...intake, repository: 'not a repository' } }), { message: 'telegram_host_config' });
  await preload(config);
  const configured = takeTelegramOnceConfig();
  t.after(() => configured.pool.end());
  assert.deepEqual(configured.host?.intakeRoute, { ...intake, scope, botId: bot.botId,
    routeId: telegramIntakeRouteId('fixture', scope, bot.botId, intake.chatId) });
  assert.equal(configured.host.binding, undefined);
  assert.equal(await configured.grant(undefined as never, undefined as never), undefined);
  // #376 A2: a Telegram request attaches no artifacts, and this host has no Temporal client to wake with.
  assert.deepEqual(await configured.intake.resolve(undefined as never, undefined as never), []);
  assert.ok(!('wake' in configured));
});

void test('#269 A1 F-04 the Owner-signed Telegram policy steps go default -> v3 -> v4 and nowhere else', () => {
  const [base, v3, v4] = [pilotRolePolicy(), pilotRolePolicy('telegram-v3'), pilotRolePolicy('telegram-v4')];
  assert.doesNotThrow(() => requireTelegramPolicyPair(base, v3));
  assert.doesNotThrow(() => requireTelegramPolicyPair(v3, v4));
  for (const [from, to] of [[base, v4], [v4, v3], [v3, base], [v3, v3], [v4, v4]] as const) {
    assert.throws(() => requireTelegramPolicyPair(from, to), /transition_policy_delta/u);
  }
  // A v4 that drifts from the generated profile is not v4.
  const drifted = { ...v4, operations: v4.operations.filter(row => row.operationId !== 'telegram.command.goal-question') };
  assert.throws(() => requireTelegramPolicyPair(v3, drifted), /transition_policy_delta/u);
});

void test('#269 confirm F-08 bot-bound definer requires an active route of the selected scope', async () => {
  const migration = await readFile(new URL('../../migrations/0099_telegram_intake_route.sql', import.meta.url), 'utf8');
  const body = migration.split('CREATE FUNCTION v2.telegram_intake_bot_bound(')[1]?.split('$$;')[0];
  assert.match(body ?? '', /FROM v2\.telegram_intake_routes r\s+WHERE r\.active AND r\.scope_id = v2\.selected_scope\(\)\s+AND r\.environment_id = target_environment AND r\.bot_id = target_bot/u);
});

void test('#376 A2 0100 keeps the intake fence for every binding but its own intake Goals, and gates the definers', async () => {
  const migration = await readFile(new URL('../../migrations/0100_telegram_intake_goal.sql', import.meta.url), 'utf8');
  const bound = migration.split('CREATE OR REPLACE FUNCTION v2.telegram_intake_bot_bound(')[1]?.split('$$;')[0] ?? '';
  assert.match(bound, /FROM v2\.telegram_intake_routes r\s+WHERE r\.active AND r\.scope_id = v2\.selected_scope\(\)\s+AND r\.environment_id = target_environment AND r\.bot_id = target_bot/u);
  assert.match(bound, /AND NOT \(b\.scope_id = v2\.selected_scope\(\) AND b\.binding_id ~ '\^g5-telegram-intake-goal-\[0-9a-f\]\{64\}\$'\)/u);
  const claim = migration.split('CREATE FUNCTION v2.telegram_intake_owner_claim(')[1]?.split('$$;')[0] ?? '';
  for (const guard of [/v2\.setting\('channel'\) = 'gogo_telegram' AND v2\.setting\('role'\) = 'owner'/u, /r\.active/u,
    /c\.goal_id\)\s+= \(v2\.setting\('environment'\), v2\.setting\('telegram_bot'\), received_chat, received_topic, goal_scope, goal\)/u,
    /i\.external_digest = encode\(sha256\(convert_to\(r\.owner_user_id, 'UTF8'\)\), 'hex'\)/u]) assert.match(claim, guard);
  assert.match(migration, /expires_at <= issued_at \+ interval '15 minutes'/u);
  // Lock order of every binding provisioner: Goal key, then Topic key, both on advisory class 351.
  const bind = migration.split('CREATE FUNCTION v2.bind_telegram_intake_goal(')[1]?.split('END $$;')[0] ?? '';
  assert.ok(bind.indexOf('to_json(goal)::text') < bind.indexOf('to_json(claim.topic_id)::text'));
  assert.equal(bind.match(/, 351\)\);/gu)?.length, 2);
  // F-04: every binding ever at this Topic counts, revoked ones included; only the exact replay is alone and active.
  assert.match(bind, /OR \(b\.bot_id, b\.chat_id, b\.topic_id\) = \(claim\.bot_id, claim\.chat_id, claim\.topic_id\)\)/u);
  assert.match(bind, /IF others > 0 THEN RAISE EXCEPTION 'telegram_binding_conflict'/u);
  // F-03: a revocation takes the bot fence the ACK check holds.
  assert.match(migration, /CREATE TRIGGER telegram_intake_binding_revoke_fence BEFORE UPDATE ON v2\.telegram_bindings\s+FOR EACH ROW WHEN \(OLD\.active AND NOT NEW\.active\) EXECUTE FUNCTION v2\.telegram_intake_binding_fence\(\)/u);
});
