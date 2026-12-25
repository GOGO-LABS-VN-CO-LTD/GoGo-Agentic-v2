import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { chmod, chown, link, mkdir, readFile, rename, symlink, unlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { promisify } from 'node:util';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../../../src/contracts/digests.ts';
import { OPERATION_REGISTRY, RolePolicySchema } from '../../../src/contracts/policy.ts';
import { workflowKey } from '../../../src/persistence/commands.ts';
import { postgresPool, scopeKey, scopeParts, transaction, withConnection } from '../../../src/persistence/postgres.ts';
import { ReviewTicket } from '../../../src/planning/owner-review.ts';
import { pilotPlanPath } from '../../../tools/g5-pilot-dispatch.ts';
import { launcher, requireProtectedRelease, stageTelegramRelease } from './telegram-host-release.ts';
import { task } from '../../contracts/fixtures.ts';
import { pull, seedPublication, writeLedger } from '../../fixtures/telegram-goal-publication.ts';
import { pilotFiles } from '../g5-pilot.ts';

const exec = promisify(execFile);
const [scenario, adminDsn] = process.argv.slice(2);
const release = '/opt/tg4-release';
const configFile = '/private/etc/gogo/telegram/config.json';
const configAlias = '/etc/gogo/telegram/config.json';
const gateFile = join(dirname(configFile), 'gate');
const credentialRoot = '/opt/tg4-private';
const tokenRef = '/gogo-agentic/telegram/bots/agent-manager/token';
const tokenFile = credentialRoot + tokenRef;
const token = '1001:PrivateTokenMarker';
const privateUpdate = 'PrivateUpdateMarker';
const botId = '1001';
const route = { chatId: '-2001', topicId: '301', userId: '4001' };
const uid = 1000;
const reviewId = randomUUID();

const policy = RolePolicySchema.parse({ version: 1, policyId: 'g5-macmini-pilot', operations: OPERATION_REGISTRY.flatMap<unknown>(row => {
  if (row.operationId === 'goal.read') return [{ ...row, channels: ['cli', 'gogo_telegram'], roles: ['owner'],
    resourceKinds: ['goal'], purposes: ['owner-review'], sharedRead: false }];
  if (row.operationId === 'telegram.command.goal-status' || row.operationId === 'telegram.command.goal-question') {
    return [{ ...row, channels: ['gogo_telegram'], roles: ['owner'], resourceKinds: ['goal'], purposes: ['owner-review'] }];
  }
  return [];
}) });

function update(updateId: number) {
  return { update_id: updateId, message: {
    text: '/goal-status@AgentManagerBot',
    chat: { id: Number(route.chatId) }, message_thread_id: Number(route.topicId), is_topic_message: true,
    // #353 rejects a /goal-status argument, so the private update marker rides in the sender's display name.
    from: { id: Number(route.userId), is_bot: false, first_name: privateUpdate },
  } };
}

function json(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

async function privateFile(path: string, contents: string | Buffer) {
  await writeFile(path, contents, { mode: 0o600 });
  await chown(path, uid, uid);
}

async function gate(value: 'open' | 'closed', owner = 0) {
  const temporary = gateFile + '.pending';
  await writeFile(temporary, value + '\n', { mode: 0o644, flag: 'wx' });
  await chown(temporary, owner, owner);
  await rename(temporary, gateFile);
}

void test(scenario ?? 'missing scenario', { timeout: 76_000 }, async t => {
  assert.ok(adminDsn);
  const admin = postgresPool(adminDsn, 3);
  t.after(() => admin.end());
  const query = (sql: string, args?: unknown[]) => withConnection(admin, client => client.query(sql, args));

  const files = await pilotFiles(t, adminDsn, 'g5-macmini-pilot', policy);
  const passwordFile = await files.file('unused-temporal.password', 'fixture-password');
  const temporal = {
    serverDbHost: 'pg', serverDbPort: 5432, probeDbHost: '127.0.0.1', probeDbPort: 5432,
    frontendAddress: '127.0.0.1:7233', configFile: join(files.directory, 'temporal.yaml'),
    persistence: { version: '1.19', passwordFile }, visibility: { version: '1.14', passwordFile },
  };
  // Commission renders Temporal config but uses only PostgreSQL in this slice.
  if (scenario === 'custody') await writeFile(files.config.custody.keyFile, randomBytes(64));
  await files.run('commission', temporal);
  const { config } = files;
  const telegram = { botId, chatId: route.chatId, topicId: route.topicId, ownerUserId: route.userId };
  const dispatch = { ...config.dispatch, telegram,
    attempt: { ...config.dispatch.attempt, ledgerPath: join(credentialRoot, 'app', 'publish.sqlite') },
    grantExpiresAt: new Date(Date.now() + 10 * 60_000).toISOString() };
  const path = pilotPlanPath(config, dispatch.runId);
  const scope = scopeKey(path.scope);
  const goal = { scope: path.scope, goalId: path.goalId };
  const owner = config.identities.owner.subject;
  const reviewCommand = 'fixture-cli-review';
  const plan = { path, revision: 1 };
  const digest = canonicalDigest(plan);
  const expiresAt = dispatch.grantExpiresAt;
  const ticket = ReviewTicket.parse({ reviewId, owner, sessionId: 'owner-session', telegram: null,
    membershipEpoch: 1, scopeEpoch: 1, commandRevision: 1, expiresAt, question: null, runApprovalId: null,
    plan: { path, digest, confirmationDigest: digest, taskId: null, revision: 1, manifestDigest: digest },
    buttons: [{ kind: 'approve', token: 'a'.repeat(22) }] });
  const keys = [scope, path.goalId];
  const event = { version: 1, path: goal, sequence: 1, eventId: reviewCommand, commandId: reviewCommand,
    correlationId: reviewCommand, kind: 'goal_phase', scopeEpoch: 1, occurredAt: dispatch.createdAt,
    reference: { evidenceId: reviewId, revision: 1, digest } };
  // Seed only the upstream prepared Goal and CLI review receipt. The Telegram binding,
  // service identity and grants must all come from the actual bind-telegram caller.
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query(`UPDATE v2.memberships SET purposes=ARRAY['g5-readiness','command','owner-review']::v2.id[],
      privileges=ARRAY['goal_read','command'] WHERE scope_id=$1 AND principal_id=$2 AND role='owner'`, [scope, owner.principalId]);
    await sql.query('INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)',
      [...keys, owner.principalId, owner.actorId, { path: goal, owner, environmentId: config.environmentId }]);
    await sql.query('INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body) VALUES ($1,$2,$3,1,$4,$5)',
      [...keys, path.planId, digest, plan]);
    await sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,plan_id,revision,scope_epoch,sequence,workflow_key)
      VALUES ($1,$2,$3,1,1,1,$4)`, [...keys, path.planId, workflowKey(config.environmentId, goal)]);
    await sql.query(`INSERT INTO v2.inbox (scope_id,goal_id,command_id,event_id,actor_id,principal_id,request_hash,body)
      VALUES ($1,$2,$3,$3,$4,$5,$6,$7)`, [...keys, reviewCommand, owner.actorId, owner.principalId, digest, event]);
    await sql.query(`INSERT INTO v2.outbox (scope_id,goal_id,sequence,command_id,event_id,body,delivery_channel)
      VALUES ($1,$2,1,$3,$3,$4,'owner-review')`, [...keys, reviewCommand, event]);
    await sql.query('INSERT INTO v2.owner_reviews (scope_id,goal_id,review_id,sequence,body) VALUES ($1,$2,$3,1,$4)',
      [...keys, reviewId, ticket]);
    // The deferred allow-link trigger reads the inbox as the scope-limited v2_policy role.
    await sql.query(`SELECT set_config('v2.root_kind',$1,true), set_config('v2.root_id',$2,true),
      set_config('v2.workspace',$3,true), set_config('v2.product',$4,true)`, scopeParts(path.scope));
    await sql.query(`INSERT INTO v2.policy_decisions
      (scope_id,goal_id,command_id,actor_id,principal_id,environment_id,policy_digest,decision_id,request_digest,target_digest,
      role,session_id,channel,operation,outcome,code,deny_watermark,correlation_id,binding_kind)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8,$8,'owner','owner-session','cli','owner_review.open','allow','allowed',0,$3,'command')`,
    [...keys, reviewCommand, owner.actorId, owner.principalId, config.environmentId, config.policyDigest, digest]);
  }));
  assert.deepEqual((await query(`SELECT d.command_id FROM v2.policy_decisions d
    JOIN v2.inbox i USING (scope_id,goal_id,command_id,actor_id,principal_id)
    WHERE d.decision_id=$1 AND d.operation='owner_review.open' AND d.binding_kind='command' AND d.outcome='allow'`,
  [digest])).rows, [{ command_id: reviewCommand }]);
  const proposal = { path, environmentId: config.environmentId, policyDigest: config.policyDigest, memberships: [], grants: {},
    telegram: { ...telegram, createdAt: dispatch.createdAt, grantExpiresAt: dispatch.grantExpiresAt } };
  const checksum = canonicalDigest(proposal);
  const custodyPlan = await files.file('telegram-custody.json', JSON.stringify({ ...proposal, planDigest: checksum }));
  const bindingConfig = await files.file('bind-telegram.json', JSON.stringify({ ...config, temporal, dispatch: { ...dispatch, telegram } }));
  const bind = await exec(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
    files.testPinPath, 'bind-telegram', bindingConfig, path.goalId, reviewId, digest], {
    signal: t.signal, env: { ...process.env, G5_APPROVED_CUSTODY_PLAN: custodyPlan, G5_APPROVED_CUSTODY_DIGEST: checksum },
  });
  const refs = z.object({ grants: z.array(z.object({ action: z.enum(['read', 'question']), grantId: z.string(),
    revision: z.number(), revokeEpoch: z.number() })).length(2) }).parse(JSON.parse(bind.stdout)).grants;
  const grants = Object.fromEntries(refs.map(({ action, ...ref }) => [action, ref]));

  const passwd = await readFile('/etc/passwd', 'utf8');
  assert.match(passwd, /^node:[^:]*:1000:1000:/m);
  await writeFile('/etc/passwd', passwd.replace(/^node:/m, 'gogo-runtime:'));
  await stageTelegramRelease(release, '/compiled', '/checkout');
  // Kept in the TAP output so a later launcher refusal can be read against the staged modes.
  for (const row of await requireProtectedRelease(release, '/compiled', uid)) t.diagnostic(row);
  await symlink('/checkout/node_modules', join(release, 'node_modules'));
  await mkdir(dirname(configFile), { recursive: true, mode: 0o755 });
  // The Linux fixture models the macOS /etc alias at the gogo subtree.
  await symlink('/private/etc/gogo', '/etc/gogo');
  await mkdir('/opt/tg4-test-bin');
  await writeFile('/opt/tg4-test-bin/node',
    '#!/bin/sh\nexec /usr/local/bin/node --import /checkout/test/integration/fixtures/telegram-host-https.ts "$@"\n', { mode: 0o755 });
  await mkdir(dirname(tokenFile), { recursive: true, mode: 0o755 });
  await chmod(dirname(tokenFile), 0o700);
  await chown(dirname(tokenFile), uid, uid);
  await privateFile(tokenFile, token);
  const privateState = join(credentialRoot, 'app');
  await mkdir(privateState, { mode: 0o700 });
  await chown(privateState, uid, uid);
  const journal = { directory: privateState, witness: join(privateState, 'witness.json'), keyFile: join(privateState, 'journal.key') };
  await privateFile(journal.keyFile, await readFile(config.custody.keyFile));
  await privateFile(journal.witness, await readFile(config.custody.witness));
  await privateFile(join(privateState, 'denials.jsonl'), await readFile(join(config.custody.directory, 'denials.jsonl')));
  const appDsn = new URL(await readFile(config.database.app, 'utf8'));
  const appDsnFile = join(privateState, 'app.dsn');
  await privateFile(appDsnFile, appDsn.href);
  const pin = sha256(await readFile(join(release, 'dist/production/src/entry/g5-telegram-preload.js')));
  const serviceConfig = {
    preloadSha256: pin, environmentId: config.environmentId, rolePolicy: policy, scope: path.scope,
    runId: dispatch.runId, bot: { botId, username: 'AgentManagerBot', tokenRef }, route,
    reviewRef: reviewId, senderSessionId: 'tg4-owner-session', grants, gateFile, credentialRoot,
    forbiddenRoots: ['/checkout', '/host-share'], appDsnFile, journal, publicationLedgerPath: dispatch.attempt.ledgerPath,
  };
  const configure = (overrides = {}) => writeFile(configFile, JSON.stringify({ ...serviceConfig, ...overrides }), { mode: 0o644 });
  await configure();

  const requests: { method: string; body: unknown }[] = [];
  let unexpectedRequests = 0;
  let bot = { id: 1001, username: 'AgentManagerBot', is_bot: true };
  let redirect = false;
  let send = (res: ServerResponse) => json(res, 200, { ok: true, result: { message_id: 320, text: 'PrivateReplyMarker' } });
  let poll: (response: ServerResponse) => void = () => { assert.fail('unexpected getUpdates'); };
  async function respond(req: IncomingMessage, res: ServerResponse) {
    try {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        assert.ok(Buffer.isBuffer(chunk));
        chunks.push(chunk);
      }
      const method = req.url?.split('/').at(-1);
      assert.ok(method && req.url === '/bot' + token + '/' + method, 'unexpected Telegram API route');
      requests.push({ method, body: JSON.parse(Buffer.concat(chunks).toString()) as unknown });
      if (method === 'getMe') {
        if (redirect) res.writeHead(302, { Location: 'http://127.0.0.1:' + String(port) + '/PrivateHttpsMarker' }).end();
        else json(res, 200, { ok: true, result: bot });
      } else if (method === 'getUpdates') {
        poll(res);
      } else {
        assert.equal(method, 'sendMessage');
        send(res);
      }
    } catch {
      unexpectedRequests++;
      res.destroy();
    }
  }
  const server = createServer((req, res) => { void respond(req, res); });
  t.after(() => { server.closeAllConnections(); server.close(); });
  await new Promise<void>(resolve => { server.listen(0, '127.0.0.1', resolve); });
  const endpoint = server.address();
  assert.ok(endpoint && typeof endpoint !== 'string');
  const { port } = endpoint;
  await writeFile('/opt/tg4-boundary-port', String(port));
  const published = scenario === 'lease';
  if (published) {
    const run = { ...path, taskId: task.path.taskId, executionRunId: path.goalId + '-run' };
    await query('INSERT INTO v2.plan_tasks (scope_id,goal_id,plan_id,task_id) VALUES ($1,$2,$3,$4)',
      [...keys, path.planId, run.taskId]);
    await query('INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body) VALUES ($1,$2,$3,$4,$5,$6)',
      [...keys, path.planId, run.taskId, run.executionRunId, { path: run, agentId: 'builder', planDigest: digest,
        scopeEpoch: 1, leaseEpoch: 1, state: 'running' }]);
    await seedPublication(admin, goal, path.planId);
    writeLedger(dispatch.attempt.ledgerPath);
    await chown(dispatch.attempt.ledgerPath, uid, uid);
  }
  const replyText = [`Goal: ${path.goalId}`, 'Giai đoạn: intake', 'Chặn: không', `Plan: ${path.planId} · revision 1`,
    ...(published ? [`Task ${task.path.taskId}: running · agent builder`, `PR: #${pull.number} ${pull.url} · head ${pull.sha}`] : ['PR: chưa có']),
    'Usage đã settle: chưa có'].join('\n');
  const markers = [token, privateUpdate, 'PrivateReplyMarker', 'PrivateHttpsMarker', 'PrivateConfigMarker',
    replyText, appDsn.password, appDsn.href, 'api.telegram.org/bot', 'Content-Length'];
  function launch(mode = 'once', configPath = configFile) {
    const child = spawn('./' + launcher, [mode], { cwd: release, uid, gid: uid, signal: t.signal,
      stdio: ['ignore', 'pipe', 'pipe'], env: {
        PATH: '/opt/tg4-test-bin:/usr/bin:/bin', G5_TELEGRAM_CONFIG: configPath,
        NODE_OPTIONS: '--import=/PrivateConfigMarker',
      } });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', data => { stdout += data; });
    child.stderr.setEncoding('utf8').on('data', data => { stderr += data; });
    return new Promise<{ code: number | null; output: Record<string, unknown> }>((resolve, reject) => {
      child.once('error', reject);
      child.once('close', code => {
        try {
          assert.ok(markers.every(marker => !(stdout + stderr).includes(marker)), 'host log disclosed private data');
          assert.equal(stderr, '');
          resolve({ code, output: JSON.parse(stdout) as Record<string, unknown> });
        } catch (error) { reject(error instanceof Error ? error : new Error('host capture failed')); }
      });
    });
  }
  async function blocked(job: ReturnType<typeof launch>, expected: string, code = 1) {
    assert.deepEqual(await job, { code, output: { status: 'blocked', code: expected } });
  }
  const pollRequests = () => requests.filter(({ method }) => method === 'getUpdates');
  const sends = () => requests.filter(({ method }) => method === 'sendMessage');
  const cursor = async () => (await query('SELECT state,next_offset::int FROM v2.telegram_polls WHERE bot_id=$1', [botId])).rows;
  const ledger = async () => (await query('SELECT update_id::int,disposition FROM v2.telegram_updates ORDER BY update_id')).rows;
  const effects = async () => (await query(`SELECT (SELECT count(*)::int FROM v2.inbox) AS inbox,
    (SELECT count(*)::int FROM v2.outbox) AS outbox, (SELECT count(*)::int FROM v2.owner_reviews) AS reviews,
    (SELECT count(*)::int FROM v2.owner_review_responses) AS responses`)).rows;
  function hold() {
    let available!: (response: ServerResponse) => void;
    const received = new Promise<ServerResponse>(resolve => { available = resolve; });
    poll = available;
    return () => Promise.race([received, delay(8_000, undefined, { ref: false, signal: t.signal })
      .then(() => assert.fail('getUpdates did not reach HTTPS'))]);
  }
  const success = (res: ServerResponse, ...updates: unknown[]) => json(res, 200, { ok: true, result: updates });
  const baseline = await effects();
  const dispatches = async () => (await query(`SELECT operation,outcome FROM v2.policy_decisions
    WHERE channel='gogo_telegram' ORDER BY recorded_at`)).rows;
  if (scenario === 'lease') {
    await gate('open');
    const received = hold();
    const first = launch();
    const response = await received();
    await blocked(launch(), 'telegram_poll_busy', 75);
    assert.deepEqual(pollRequests().map(({ body }) => body), [{ offset: 0, timeout: 30, allowed_updates: ['message', 'callback_query'] }]);
    success(response, update(101));
    assert.equal((await first).code, 0);
    assert.deepEqual(await cursor(), [{ state: 'ready', next_offset: 102 }]);
    assert.deepEqual(await ledger(), [{ update_id: 101, disposition: 'reply' }]);
    assert.deepEqual(sends().map(({ body }) => body), [{ chat_id: route.chatId, message_thread_id: 301, text: replyText }]);
    poll = res => json(res, 409, { description: 'PrivateHttpsMarker' });
    await blocked(launch('service'), 'telegram_poll_conflict');
    assert.deepEqual(await cursor(), [{ state: 'conflict', next_offset: 102 }]);
    await blocked(launch(), 'telegram_poll_unresolved');
    assert.equal(pollRequests().length, 2);
    assert.deepEqual(await ledger(), [{ update_id: 101, disposition: 'reply' }]);
  } else if (scenario === 'gate') {
    await blocked(launch(), 'telegram_gate_closed');
    await gate('open', uid);
    await blocked(launch(), 'telegram_gate_closed');
    await gate('closed');
    await blocked(launch(), 'telegram_gate_closed');
    assert.equal(pollRequests().length, 0);
    assert.deepEqual(await cursor(), []);

    await gate('open');
    const received = hold();
    const first = launch();
    const response = await received();
    await gate('closed');
    success(response, update(101));
    await blocked(first, 'telegram_gate_closed');
    assert.deepEqual(await cursor(), [{ state: 'ready', next_offset: 0 }]);
    assert.deepEqual(await ledger(), []);
    assert.equal(sends().length, 0);
    assert.deepEqual(await dispatches(), []);
    assert.deepEqual(await effects(), baseline);

    await gate('open');
    poll = res => success(res, update(101));
    assert.equal((await launch()).code, 0);
    assert.deepEqual(await ledger(), [{ update_id: 101, disposition: 'reply' }]);
    // #353: one goal.read for the projection and one for the fence that holds the binding while the reply is sent.
    assert.deepEqual(await dispatches(), [{ operation: 'telegram.command.goal-status', outcome: 'allow' },
      { operation: 'goal.read', outcome: 'allow' }, { operation: 'goal.read', outcome: 'allow' }]);
    assert.deepEqual(pollRequests().map(({ body }) => (body as { offset: number }).offset), [0, 0]);

    const nextRequest = hold();
    const beforeReply = launch();
    const batch = await nextRequest();
    await withConnection(admin, client => transaction(client, async sql => {
      // Hold Owner resolution within dispatch, after the per-update gate check.
      // PostgreSQL's wait record proves we reached that point before closing the gate.
      await sql.query('LOCK TABLE v2.identity_bindings IN ACCESS EXCLUSIVE MODE');
      success(batch, update(102));
      const deadline = Date.now() + 6_000;
      for (;;) {
        const waiting = await query(`SELECT 1 FROM pg_stat_activity WHERE usename='g5_exec_app' AND wait_event_type='Lock'
          AND query LIKE 'SELECT * FROM v2.resolve_principal%'`);
        if (waiting.rowCount === 1) break;
        assert.ok(Date.now() < deadline, 'sender resolution never waited inside dispatch');
        await delay(20, undefined, { signal: t.signal });
      }
      await gate('closed');
    }));
    await blocked(beforeReply, 'telegram_gate_closed');
    assert.equal(sends().length, 1);
    assert.deepEqual(await ledger(), [{ update_id: 101, disposition: 'reply' }]);
    assert.deepEqual(await cursor(), [{ state: 'ready', next_offset: 102 }]);

    await gate('open');
    poll = res => success(res, update(102), update(103));
    const outbound = new Promise<ServerResponse>(resolve => { send = resolve; });
    const pair = launch();
    const sent = await Promise.race([outbound, delay(8_000, undefined, { ref: false, signal: t.signal })
      .then(() => assert.fail('sendMessage did not reach HTTPS'))]);
    await gate('closed');
    json(sent, 200, { ok: true, result: { message_id: 321 } });
    await blocked(pair, 'telegram_gate_closed');
    assert.equal(sends().length, 2, 'closing the gate must stop the second update in the same batch');
    assert.deepEqual(await ledger(), [{ update_id: 101, disposition: 'reply' }, { update_id: 102, disposition: 'reply' }]);
    assert.deepEqual(await cursor(), [{ state: 'ready', next_offset: 103 }]);

    // Astra F-01 (#357): Telegram receives the reply, the response is lost, launchd relaunches.
    // The update is answered at most once: the relaunch polls past it and sends nothing.
    // Its receipt stays reply_pending: the ACK was never confirmed.
    await gate('open');
    const offset = () => (pollRequests().at(-1)?.body as { offset: number }).offset;
    poll = res => { if (offset() <= 103) success(res, update(103)); else success(res); };
    send = res => { res.destroy(); };
    await blocked(launch('service'), 'telegram_https_unresolved');
    assert.equal(sends().length, 3, 'the receiver got the reply before the connection dropped');
    assert.deepEqual(await cursor(), [{ state: 'ready', next_offset: 104 }]);
    send = res => json(res, 200, { ok: true, result: { message_id: 322 } });
    assert.equal((await launch()).code, 0);
    assert.equal(sends().length, 3, 'the relaunch sent the same reply again');
    assert.deepEqual(pollRequests().map(({ body }) => (body as { offset: number }).offset).slice(-2), [103, 104]);
    assert.deepEqual(await ledger(), [{ update_id: 101, disposition: 'reply' }, { update_id: 102, disposition: 'reply' },
      { update_id: 103, disposition: 'reply_pending' }]);

    for (const [id, refusal] of [[104, 'telegram_gate_closed'], [105, 'telegram_host_binding_lost']] as const) {
      await gate('open');
      const received = hold();
      const job = launch();
      const batch = await received();
      const sentBefore = sends().length;
      await withConnection(admin, client => transaction(client, async sql => {
        // SHARE allows prior receipt reads but blocks INSERT after the cursor UPDATE.
        await sql.query('LOCK TABLE v2.telegram_updates IN SHARE MODE');
        success(batch, update(id));
        const deadline = Date.now() + 6_000;
        for (;;) {
          const waiting = await query(`SELECT 1 FROM pg_stat_activity WHERE usename='g5_exec_app'
            AND wait_event_type='Lock' AND query LIKE 'INSERT INTO v2.telegram_updates%'`);
          if (waiting.rowCount === 1) break;
          assert.ok(Date.now() < deadline, 'cursor transaction never waited on its receipt insert');
          await delay(20, undefined, { signal: t.signal });
        }
        if (refusal === 'telegram_gate_closed') await gate('closed');
        else await sql.query('UPDATE v2.telegram_bindings SET active=false');
      }));
      const result = await job;
      assert.equal(sends().length - sentBefore, 0, 'reply sent after host authorization changed');
      assert.deepEqual(result, { code: 1, output: { status: 'blocked', code: refusal } });
      assert.deepEqual(await cursor(), [{ state: 'ready', next_offset: id + 1 }]);
      // The pending receipt committed before the send fence refused it.
      assert.deepEqual((await ledger()).at(-1), { update_id: id, disposition: 'blocked_before_send' });
    }
  } else {
    assert.equal(scenario, 'custody');
    await gate('open');
    await blocked(launch('once', configAlias), 'telegram_host_config');
    assert.equal(requests.length, 0);
    await writeFile(configFile, '{"PrivateConfigMarker":', { mode: 0o644 });
    await blocked(launch(), 'telegram_host_failed');
    await configure({ preloadSha256: '0'.repeat(64), marker: 'PrivateConfigMarker' });
    await blocked(launch('service'), 'telegram_preload_pin');
    await configure();
    await chmod(tokenFile, 0o644);
    await blocked(launch(), 'telegram_token_custody');
    await chmod(tokenFile, 0o600);
    const target = tokenFile + '.target';
    await rename(tokenFile, target);
    await symlink(target, tokenFile);
    await blocked(launch(), 'telegram_token_custody');
    await unlink(tokenFile);
    await link(target, tokenFile);
    await blocked(launch(), 'telegram_token_custody');
    await unlink(target);
    bot = { ...bot, id: 1002 };
    await blocked(launch(), 'telegram_bot_identity');
    bot = { ...bot, id: 1001, username: 'DifferentBot' };
    await blocked(launch(), 'telegram_bot_identity');
    bot = { ...bot, username: 'AgentManagerBot' };
    redirect = true;
    await blocked(launch(), 'telegram_https_unresolved');
    redirect = false;
    await query('UPDATE v2.telegram_bindings SET active=false');
    await blocked(launch('service'), 'telegram_host_binding_lost');
    assert.equal(pollRequests().length, 0);
    await query('UPDATE v2.telegram_bindings SET active=true');
    const { message } = update(101);
    poll = res => success(res,
      { update_id: 98, message: { ...message, sender_chat: { id: Number(route.chatId) } } },
      { update_id: 99, message: { ...message, forward_origin: { type: 'hidden_user', sender_user_name: privateUpdate } } },
      { update_id: 100, callback_query: { from: message.from, message, data: reviewId + '.' + 'a'.repeat(22) } },
      update(101));
    assert.equal((await launch()).code, 0);
    assert.deepEqual(await ledger(), [
      { update_id: 98, disposition: 'rejected' }, { update_id: 99, disposition: 'rejected' },
      { update_id: 100, disposition: 'rejected' }, { update_id: 101, disposition: 'reply' },
    ]);
    assert.equal(sends().length, 1);
    poll = res => res.destroy();
    await blocked(launch('service'), 'telegram_https_unresolved');
    assert.deepEqual(await cursor(), [{ state: 'open', next_offset: 102 }]);
    await blocked(launch(), 'telegram_poll_unresolved');
    assert.equal(pollRequests().length, 2);
  }
  assert.equal(unexpectedRequests, 0);
  assert.deepEqual(await effects(), baseline);
});
