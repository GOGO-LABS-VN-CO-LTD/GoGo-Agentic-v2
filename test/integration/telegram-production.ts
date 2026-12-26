import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import type { Client } from '@temporalio/client';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { GoalSchema } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { OPERATION_REGISTRY, rolePolicyDigest } from '../../src/contracts/policy.ts';
import { telegramIntakeGoalCreatedReply, telegramOnce } from '../../src/entry/telegram.ts';
import { telegramProductionLanes } from '../../src/entry/telegram-production.ts';
import { provisionedGrant, TelegramProductionConfigSchema, telegramProductionRoute } from '../../src/entry/telegram-production-config.ts';
import type { TelegramProductionHost } from '../../src/entry/telegram-production-config.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { telegramIntakeGoalPath } from '../../src/persistence/telegram-intake.ts';
import type { TelegramBotTransport } from '../../src/telegram/get-updates.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { gogo } from '../contracts/fixtures.ts';
import { address } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, provision } from './pg-fixture.ts';
import { commissionTelegramIntakeEvidence, intakeEvidenceCases, intakeEvidenceState } from './telegram-intake-evidence.ts';
import { seedTelegramPollOperator } from './telegram-long-poll.ts';
import { telegramPlanningClaimCases } from './telegram-planning-claim.ts';
import { telegramPlanningCommissionCases } from './telegram-planning-commission.ts';
import { telegramPlanningTurnCases, telegramSnapshotTestKey } from './telegram-planning-turns.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../src/persistence/brain.ts';
import { prepareClaimedSynthesis, telegramPlanningStartCases } from './telegram-planning-start.ts';

const text = (updateId: number, body: string, topicId: number, overrides: Record<string, unknown> = {}) => ({ update_id: updateId,
  message: { message_id: updateId, date: 1_766_448_000 + updateId, text: body, from: { id: Number(address.userId), is_bot: false },
    chat: { id: Number(address.chatId) }, message_thread_id: topicId, is_topic_message: true, ...overrides } });

// TGP-P1 (#574) against real RLS: the production composition polls one bot through its intake route and serves the
// Goal Topics that route created in the same lane. Telegram and Temporal are faked; PostgreSQL, the 0099/0100 definers
// and GoalIngress's durable wake cursor are real.
export async function telegramProductionLaneCase(t: TestContext, { admin, app, journal, owner, race }:
  { admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority; owner: TenantContext; race: ConnectionPool }) {
  const config = TelegramProductionConfigSchema.parse({
    profile: 'telegram-production', environmentId: fixtureDeployment.environmentId, scope: gogo, rolePolicy: fixtureDeployment.rolePolicy,
    pins: { policyDigest: rolePolicyDigest(fixtureDeployment.rolePolicy), registryDigest: canonicalDigest(OPERATION_REGISTRY) },
    bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    intake: { chatId: address.chatId, ownerUserId: address.userId, repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox',
      baseRef: 'main', allowedPaths: ['src', 'test'] },
    senderSessionId: 'tg-intake-owner',
    database: { appDsnFile: '/fixture/custody/app.dsn', login: 'gogo_telegram_app', name: 'gogo_production' },
    temporal: { address: '127.0.0.1:7233', namespace: 'gogo-telegram-production', controlBuildId: 'control-1', reasoningBuildId: 'reasoning-1' },
    journal: { directory: '/fixture/custody/journal', witness: '/fixture/custody/witness.json', keyFile: '/fixture/custody/journal.key' },
    gateFile: '/fixture/custody/gate', credentialRoot: '/fixture/custody/credentials', grantsFile: '/fixture/custody/grants.json',
    custodyRoot: '/fixture/custody', g5CustodyRoots: ['/fixture/g5'], forbiddenRoots: ['/fixture/share'], pollIntervalMs: 1000, relayIntervalMs: 1000,
  });
  const route = telegramProductionRoute(config);
  await provision(admin, async sql => {
    await seedTelegramPollOperator(sql, owner);
    const { actorId, principalId } = owner.principal.subject;
    await sql.query(`INSERT INTO v2.identity_bindings (channel,external_digest,actor_id,scope_id,principal_id,epoch,active)
      VALUES ('gogo_telegram',$1,$2,$3,$4,$5,true) ON CONFLICT DO NOTHING`,
    [sha256(route.ownerUserId), actorId, scopeKey(gogo), principalId, owner.scopeEpoch]);
    await sql.query(`INSERT INTO v2.telegram_intake_routes
      (route_id,environment_id,bot_id,chat_id,scope_id,owner_user_id,repository,base_ref,allowed_paths) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [route.routeId, fixtureDeployment.environmentId, route.botId, route.chatId, scopeKey(gogo), route.ownerUserId, route.repository,
      route.baseRef, route.allowedPaths]);
  });
  let pending: unknown[] = [];
  let temporalDown = true;
  const sent: { message_thread_id: number; text: string }[] = [];
  const starts: string[] = [];
  const transport: TelegramBotTransport = request => {
    if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: pending } });
    sent.push(request.body as { message_thread_id: number; text: string });
    return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 900 + sent.length } } });
  };
  const client = { connection: { withDeadline: (_deadline: number, work: () => Promise<unknown>) => work() },
    workflow: { signalWithStart: (_type: unknown, options: { workflowId: string }) => {
      if (temporalDown) return Promise.reject(new Error('fixture_temporal_unavailable'));
      starts.push(options.workflowId);
      return Promise.resolve();
    } } } as unknown as Client;
  // No provisioned status grant: goal-status is denied for every Goal in this case.
  const grant = provisionedGrant(config, () => Promise.resolve(Buffer.from(JSON.stringify({ version: 1, grants: [] }))));
  const host: TelegramProductionHost = { config, route, bot: config.bot, pool: app, journal, transport, client, grant,
    verifyBot: () => Promise.resolve(), gate: () => Promise.resolve(),
    pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' }, close: () => Promise.resolve() };
  // TGP-P1b: the Product's intake Brain, key and readers are commissioned; the lane writes the evidence itself.
  const commissioned = await commissionTelegramIntakeEvidence(admin, gogo, owner.principal.subject, 'pg-lane');
  const intakeCommission = commissioned;
  const { once, lane } = telegramProductionLanes(host, { control: commissioned.control });
  const run = (updates: unknown[]) => {
    pending = updates;
    return telegramOnce(once);
  };
  const goal = (topic: number) => telegramIntakeGoalPath(fixtureDeployment.environmentId, route, String(topic));
  const workflow = (topic: number) => opaqueWorkflowId(workflowKey(fixtureDeployment.environmentId, goal(topic)));
  const state = () => withConnection(admin, async sql => z.object({ goals: z.int(), bindings: z.int(), behind: z.array(z.string()).nullable() })
    .parse((await sql.query(`SELECT (SELECT count(*)::int FROM v2.goals WHERE goal_id LIKE 'tg-%') AS goals,
      (SELECT count(*)::int FROM v2.telegram_bindings WHERE binding_id ~ '^g5-telegram-intake-goal-') AS bindings,
      (SELECT json_agg(h.goal_id ORDER BY h.goal_id) FROM v2.goal_heads h
        WHERE h.goal_id LIKE 'tg-%' AND h.workflow_wake_sequence < h.sequence) AS behind`)).rows[0]));

  // Temporal is down when the first request commits: the ACK is sent and the Goal stays behind its workflow.
  const first = await run([text(1, '/goal-new@ProjectBot Thêm validation cho input', 501)]);
  assert.deepEqual(first.dispositions.map(({ updateId, disposition }) => [updateId, disposition]), [[1, 'reply']]);
  assert.deepEqual(await state(), { goals: 1, bindings: 1, behind: [goal(501).goalId] });
  assert.deepEqual(starts, []);
  // From an empty manifest to exactly one direct ref: one source, document and artifact, one ACL pair per commissioned
  // reader, the `input` binding and the `direct` origin, an expiry that survives the round trip, intake digest cleared.
  const evidence = { sources: 1, documents: 1, source_acl: 1, document_acl: 1, artifacts: 1, bindings: 1, inputs: 1, directs: 1,
    far: true, pending: 0 };
  assert.deepEqual(await intakeEvidenceState(admin, goal(501)), evidence);

  // One poll: the Owner reads the bound Goal Topic, a foreign sender writes in it, and a new Topic is accepted.
  // goal-status has no provisioned grant for this Goal, so it is denied and recorded without a reply.
  temporalDown = false;
  const second = await run([text(2, '/goal-status@ProjectBot', 501), text(3, 'Bổ sung', 501, { from: { id: 999, is_bot: false } }),
    text(4, 'Thêm regression test cho validation', 503), text(5, 'Wrong chat', 505, { chat: { id: -9999 } })]);
  assert.deepEqual(second.dispositions.map(({ updateId, disposition }) => [updateId, disposition]),
    [[2, 'rejected'], [3, 'rejected'], [4, 'reply'], [5, 'rejected']]);
  assert.deepEqual(sent.map(body => [body.message_thread_id, body.text]),
    [[501, telegramIntakeGoalCreatedReply.text], [503, telegramIntakeGoalCreatedReply.text]]);
  // The new Goal started at intake; the Goal left behind waits for the relay, which needs no Telegram call.
  assert.deepEqual(starts, [workflow(503)]);
  const polled = sent.length;
  assert.deepEqual(await lane.relay(), { checked: 2, woken: 2 });
  assert.equal(sent.length, polled);
  // One workflow per Goal, by its own ID.
  assert.deepEqual([...starts].sort(), [workflow(501), workflow(503)].sort());
  assert.deepEqual(await state(), { goals: 2, bindings: 2, behind: null });
  const decisions = await withConnection(admin, async sql => (await sql.query(`SELECT outcome FROM v2.policy_decisions
    WHERE operation='telegram.command.goal-status'`)).rows);
  assert.deepEqual(decisions, [{ outcome: 'deny' }]);

  // A redelivered batch and an empty poll start nothing again and write no Goal.
  await run([text(4, 'Thêm regression test cho validation', 503)]);
  await lane.relay();
  assert.equal(starts.length, 2);
  assert.deepEqual(await state(), { goals: 2, bindings: 2, behind: null });
  // The duplicate wrote no second evidence row for either Goal.
  assert.deepEqual(await intakeEvidenceState(admin, goal(501)), evidence);
  assert.deepEqual(await intakeEvidenceState(admin, goal(503)), evidence);
  const stored = await withConnection(admin, async sql => GoalSchema.parse((await sql.query(
    'SELECT body FROM v2.goals WHERE scope_id=$1 AND goal_id=$2', [scopeKey(gogo), goal(501).goalId])).rows[0]?.body));
  await intakeEvidenceCases(admin, app, commissioned, stored, route, 1);
  // TGP-P1b step 2: the planning manifest commission and the worker membership, on the same database and Goal.
  const commission = await telegramPlanningCommissionCases({ admin, app, journal, owner, route, goal: goal(501) });
  // Storage commit 1: snapshot pin, canonical synthesis turn and start refusal on the live attempt of goal(501); then the
  // budget cases on both live attempts (goal(501) and goal(503)), whose revocation case runs after goal(503) is revoked.
  await telegramPlanningClaimCases({ admin, goal: goal(501), other: goal(503), owner, commission,
    liveCases: async (receipt, claimRef, claims, other) => {
      const snapshots = new ArtifactEncryption(() => Promise.resolve(telegramSnapshotTestKey));
      const decrypt: ArtifactDecryptor = (keyId, ciphertext, sealed) => keyId === intakeCommission.keyId
        ? intakeCommission.encryption.open(keyId, ciphertext, sealed) : snapshots.open(keyId, ciphertext, sealed);
      const commissioned = { admin, race, claims, worker: commission.worker, workerBroker: commission.workerBroker, binding: commission.binding,
        decrypt };
      const { turn } = await telegramPlanningTurnCases({ ...commissioned, goal: goal(501), receipt, claimRef });
      const second = await prepareClaimedSynthesis(commissioned, { goal: goal(503), ...other });
      return telegramPlanningStartCases(commissioned, { goal: goal(501), receipt, claimRef, turn, turnDigest: canonicalDigest(turn) },
        { goal: goal(503), ...other, ...second });
    } });
  t.diagnostic(JSON.stringify({ starts: starts.length, replies: sent.length }));
}
