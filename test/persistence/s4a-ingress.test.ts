import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Client } from '@temporalio/client';
import { ZodError } from 'zod';
import { ArtifactEvidenceReader, goalArtifactCollector } from '../../src/context/artifacts.ts';
import { ContextCollector, EvidenceFailure, provenanceManifest, registeredEvidence } from '../../src/context/collection.ts';
import { canonicalDigest, canonicalize, sha256, planBytes, planDigest } from '../../src/contracts/digests.ts';
import type { Event } from '../../src/contracts/domain.ts';
import type { Grant, GrantRef, Resource } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { PolicyRequest } from '../../src/contracts/policy.ts';
import { DatabaseError } from 'pg';
import { DomainDenial } from '../../src/contracts/scope.ts';
import { telegramIntakeGoalCreatedReply, telegramIntakeRepoUnclearReply, telegramOnce } from '../../src/entry/telegram.ts';
import { telegramIntakeGoalPath } from '../../src/persistence/telegram-intake.ts';
import { OPERATION_REGISTRY } from '../../src/contracts/policy.ts';
import type { TelegramProductionHost } from '../../src/entry/telegram-production-config.ts';
import type { TelegramBotTransport } from '../../src/telegram/get-updates.ts';
import { ArtifactEncryption, BrainQueries } from '../../src/persistence/brain.ts';
import { Commands, workflowKey } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { genesis } from '../../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { telegramReviewCommandId } from '../../src/persistence/telegram-poll.ts';
import type { ReviewTicket } from '../../src/planning/owner-review.ts';
import { OwnerReview, gogoGoal, telegramReview } from '../../src/planning/review-ingress.ts';
import { createProductionReasoning } from '../../src/reasoning/root.ts';
import { EMPTY_SCRATCH, GRAPH_VERSION } from '../../src/reasoning/graph.ts';
import { migrateReasoningContent } from '../../src/reasoning/migrate.ts';
import { ContentMetadata } from '../../src/reasoning/checkpoint.ts';
import { Checkpoint, checkpointRef, contentBinding, ReasoningStore } from '../../src/reasoning/store.ts';
import { GoalIngress, scopedGoalCli } from '../../src/temporal/ingress.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { callback, evidence, gogo, organization, owner, planAuthority, productB, session } from '../contracts/fixtures.ts';
import { fixtureDeployment, fixturePolicyDigest } from '../integration/pg-fixture.ts';
import { parkedIncident, parkedSnapshot } from '../fixtures/parked-snapshot.ts';
import { address, RecordingTelegram, replaySession, v1ReviewCommand, v1ReviewRef } from '../fixtures/telegram-review.ts';

const path = { scope: gogo, goalId: planAuthority().plan.path.goalId };
const cli = createTrustedAdapter(() => session(owner, gogo, 'owner'))(null);
const command = { path, commandId: 'command-1', eventId: 'event-1', correlationId: 'correlation-1', expectedRevision: 0 };
const roleContext = (role: typeof cli.principal.role, channel: typeof cli.channel = 'cli') => createTrustedAdapter(() => ({
  ...session(owner, gogo, role), channel,
}))(null);

async function harness(context = cli, options: {
  grant?: boolean; grantAction?: string; exportAllowed?: boolean; purposes?: readonly string[];
  temporalDescribe?: (workflowId: string, runId?: string) => Promise<unknown>;
  temporalQuery?: () => unknown; temporalSignal?: () => void;
  intake?: typeof emptyGoalIntake; authority?: CommandAuthority; query?: (statement: string, args: readonly unknown[]) => Record<string, unknown>[] | undefined;
} = {}) {
  const writes: string[] = [];
  const signals: string[] = [];
  const decisions: { outcome: 'allow' | 'deny'; operation: string; value: unknown }[] = [];
  let grant: Grant | undefined;
  const pool: ConnectionPool = {
    end: () => Promise.resolve(),
    connect: () => Promise.resolve({
      release() {},
      query(statement, args = []) {
        const fixtureRows = options.query?.(statement, args);
        if (fixtureRows) {
          if (/^(INSERT|UPDATE|DELETE) /i.test(statement)) writes.push(statement);
          return Promise.resolve({ rows: fixtureRows, rowCount: fixtureRows.length });
        }
        const rows: Record<string, unknown>[] = [];
        if (statement.includes('v2.lock_open_gate')) rows.push({ ready: true });
        else if (statement.includes('v2.resolve_principal') && args[2] === scopeKey(context.principal.scope)) rows.push({
          scope_id: args[2], actor_id: context.principal.subject.actorId, principal_id: context.principal.subject.principalId,
          role: context.principal.role, epoch: context.scopeEpoch,
        });
        else if (statement.includes('v2.policy_facts')) rows.push({
          role: context.principal.role, active: true, epoch: context.scopeEpoch,
          purposes: options.purposes ?? ['command', 'planning', 'execution', 'owner-review', 'reason', 'verify'],
          privileges: ['command', 'goal_read', 'read', 'export'], environment_id: fixtureDeployment.environmentId,
          policy_digest: fixturePolicyDigest, now: new Date('2026-11-21T00:00:00Z'),
        });
        else if (statement.includes('v2.policy_caller_grants') && grant) rows.push({ body: grant });
        else if (statement.includes('v2.record_policy_denial')) decisions.push({ outcome: 'deny', operation: String(args[1]), value: args[2] });
        else if (statement.includes('v2.record_telegram_feedback_allow')) {
          decisions.push({ outcome: 'allow', operation: 'telegram.command.goal-question', value: args[1] });
        } else if (statement.includes('v2.record_policy_allow')) decisions.push({ outcome: 'allow', operation: String(args[1]), value: args[3] });
        else if (statement.includes('SELECT v2.binding')) rows.push({ allowed: true });
        else if (statement.includes('SELECT h.* FROM v2.goal_heads')) rows.push({
          revision: 1, sequence: 1, scope_epoch: context.scopeEpoch, plan_id: null, admission_open: false,
        });
        else if (statement.includes('SELECT body FROM v2.goals')) rows.push({ body: {
          version: 1, path, owner, phase: 'intake', objective: 'S4a Goal fixture', workflowSequence: 0, projectionLag: 0,
          createdAt: '2026-01-01T00:00:00Z', environmentId: fixtureDeployment.environmentId,
        } });
        else if (/^(INSERT|UPDATE|DELETE) /i.test(statement)) writes.push(statement);
        return Promise.resolve({ rows, rowCount: rows.length });
      },
    }),
  };
  const principals = new PrincipalBroker(pool, { head: () => Promise.resolve(genesis) }, fixtureDeployment,
    (credential: string) => Promise.resolve({ channel: context.channel, externalId: context.telegram?.userId ?? credential,
      sessionId: context.sessionId, ...(context.telegram && { telegram: context.telegram }) }), gogo);
  const resolved = await principals.resolve('fixture-credential', context.principal.scope);
  const gate = new PolicyGate(principals);
  const policy = { gate, grant: (_context: typeof cli, request: Readonly<PolicyRequest>): Promise<GrantRef | undefined> => {
    if (options.grant !== true) return Promise.resolve(undefined);
    const action = options.grantAction ?? (request.operation === 'goal.create' ? 'create'
      : request.operation === 'goal.control.owner' ? 'control' : request.operation === 'evidence.export' ? 'export' : 'read');
    grant = direct(request.resource, request.purpose, action, options.exportAllowed === true, context);
    return Promise.resolve({ grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });
  } };
  const commands = new Commands(principals.transactions, policy, options.intake ?? emptyGoalIntake, options.authority, principals.transactions);
  const client = { connection: { withDeadline: (_deadline: number, work: () => Promise<void>) => work() },
    workflow: { signalWithStart: () => { signals.push('wake'); return Promise.resolve(); }, getHandle: (workflowId: string, runId?: string) => ({
      describe: () => options.temporalDescribe?.(workflowId, runId),
      query: () => Promise.resolve(options.temporalQuery ? options.temporalQuery() : parkedSnapshot(fixtureDeployment.environmentId, path)),
      signal: (name: string) => { signals.push(name); options.temporalSignal?.(); return Promise.resolve(); },
    }) } } as unknown as Client;
  const ingress = new GoalIngress(principals.transactions, commands, client, fixtureDeployment.environmentId, policy);
  return { context: resolved, pool, principals, gate, policy, commands, ingress, writes, decisions, signals };
}

function direct(resource: Resource, purpose: string, action: string, exportAllowed: boolean, context: typeof cli): Grant {
  return { version: 1, kind: 'direct', grantId: 's4a-grant', revision: 1, revokeEpoch: 1, policyVersion: 'test-grants',
    grantor: context.principal.subject, grantee: context.principal.subject, granteeScope: context.principal.scope,
    issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2300-01-01T00:00:00Z', delegationAllowed: false,
    capability: { version: 1, capabilityId: 's4a-capability', resource, action, purpose, exportAllowed } };
}

const feedbackRef = '00000000-0000-4000-8000-000000000351';

async function telegramOnceFixture({ committed = false, product = gogo, verify = true, feedback = false }:
  { committed?: boolean; product?: typeof gogo; verify?: boolean | null; feedback?: boolean } = {}) {
  const telegram = replaySession(cli, path)(address);
  const updateId = v1ReviewCommand.update_id;
  const commandId = telegramReviewCommandId(address.botId, updateId);
  const event: Event = { version: 1, kind: 'goal_phase', path, commandId, eventId: commandId, sequence: 2,
    scopeEpoch: telegram.scopeEpoch, reference: evidence, occurredAt: '2026-01-01T00:00:00Z',
    correlationId: canonicalDigest({ path, telegram: address, session: telegram.sessionId, epoch: telegram.scopeEpoch,
      input: { command: '/goal-review' }, commandId }) };
  let epoch = 0;
  const offset = committed ? updateId + 1 : 0;
  let grantActive = true;
  const plan = planAuthority().plan;
  const replies: string[] = [];
  const f = await harness(telegram, { grant: true, grantAction: feedback ? 'question' : 'open', query: (sql, args) => {
    if (sql.includes('v2.resolve_principal') && args[0] === 'worker') return [{
      scope_id: scopeKey(gogo), actor_id: 'poll-service', principal_id: 'poll-service', role: 'service', epoch: telegram.scopeEpoch,
    }];
    if (sql.includes('FROM v2.telegram_bindings')) return [{
      binding_id: 'topic-301', goal_id: path.goalId, review_ref: feedback ? feedbackRef : v1ReviewRef,
    }];
    if (sql.includes('v2.lock_telegram_binding')) return [{ active: true }];
    if (sql.includes('v2.telegram_poll_operator')) return [{ allowed: true }];
    if (sql.includes('pg_try_advisory_lock')) return [{ acquired: true }];
    if (sql.includes("SET state='open'")) return [{ next_offset: offset, epoch: String(++epoch), generation: '0' }];
    if (sql.includes("SET state='conflict'")) return [{}];
    if (sql.includes('v2.finish_telegram_poll')) return [{ finished: true }];
    if (sql.includes('INSERT INTO v2.telegram_polls')) return [{}];
    if (sql.includes('FROM v2.telegram_updates')) return committed ? [{ disposition: 'command', event_id: event.eventId }] : [];
    if (sql.includes('SET next_offset=')) return committed ? [] : [{}];
    if (sql.includes('SELECT owner_actor,owner_id FROM v2.goals')) return [{ owner_actor: owner.actorId, owner_id: owner.principalId }];
    if (feedback && sql.includes('FROM v2.goal_heads')) return [{
      revision: 2, sequence: 2, scope_epoch: telegram.scopeEpoch, plan_id: plan.path.planId, admission_open: false,
    }];
    if (feedback && sql.includes('FROM v2.owner_reviews')) return [{ consumed: null, expired: false, source_sequence: null,
      body: { reviewId: feedbackRef, owner, sessionId: cli.sessionId, telegram: null, commandRevision: 2,
        scopeEpoch: telegram.scopeEpoch, membershipEpoch: telegram.scopeEpoch, expiresAt: '2300-01-01T00:00:00Z',
        plan: { path: plan.path, digest: planDigest(plan), confirmationDigest: planDigest(plan), revision: plan.revision,
          taskId: null, manifestDigest: evidence.digest }, question: null, runApprovalId: null,
        buttons: [{ kind: 'approve', token: 'x'.repeat(22) }] } }];
    if (feedback && sql.includes('FROM v2.plan_versions')) return [{ plan, digest: planDigest(plan), canonical_bytes: planBytes(plan),
      goal: { version: 1, path, owner, phase: 'awaiting_approval', objective: 'S4a Goal fixture', workflowSequence: 0,
        projectionLag: 0, createdAt: '2026-01-01T00:00:00Z', environmentId: fixtureDeployment.environmentId } }];
    if (sql.includes('v2.policy_caller_grants') && !grantActive) return [];
    if (sql.includes('FROM v2.inbox')) return committed ? [{ body: event }] : [];
  } });
  const run = (sessionId = telegram.sessionId, updates = [v1ReviewCommand]) => telegramOnce({
    pool: f.pool, journal: { head: () => Promise.resolve(genesis) }, deployment: { ...fixtureDeployment, telegramProduct: gogo },
    bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    pollOperator: { externalId: 'poll-service', sessionId: 'poll-service' }, senderSessionId: sessionId,
    authority: { reviewTelegramProduct: product, ...(verify !== null && { verifyReviewTopic: () => Promise.resolve(verify) }),
      resolvePlanDigests: () => assert.fail('unexpected plan lookup'), resolveDecision: () => assert.fail('unexpected decision'),
      resolveReplan: () => assert.fail('unexpected replan') },
    grant: f.policy.grant, intake: emptyGoalIntake,
    transportForBot: () => request => {
      if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: updates } });
      assert.equal(request.method, 'sendMessage');
      replies.push(request.body.text);
      return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: 1 } } });
    },
  });
  return { ...f, run, event, updateId, replies, revoke: () => { grantActive = false; } };
}

void test('#354 telegramOnce admits both feedback commands', async () => {
  const f = await telegramOnceFixture({ feedback: true });
  const result = await f.run(undefined, ['goal-question', 'goal-suggest-change'].map((command, index) => ({
    ...v1ReviewCommand, update_id: f.updateId + index,
    message: { ...v1ReviewCommand.message, text: `/${command}@ProjectBot ${feedbackRef} Check the plan` },
  })));
  assert.deepEqual(result.dispositions.map(receipt => receipt.disposition), ['command', 'command']);
  assert.deepEqual(f.replies, ['feedback_recorded', 'feedback_recorded']);
  assert.deepEqual(f.decisions.map(decision => [decision.operation, decision.outcome]),
    Array.from({ length: 2 }, () => ['telegram.command.goal-question', 'allow']));
});

void test('G4A1 F-01 Telegram once rechecks the command grant on ledger redelivery', async () => {
  const f = await telegramOnceFixture({ committed: true });
  assert.deepEqual(await f.run(), { status: 'completed', offset: f.updateId + 1,
    dispositions: [{ updateId: f.updateId, disposition: 'command', eventId: f.event.eventId }] });
  f.revoke();
  await assert.rejects(f.run(), PolicyDenied);
  assert.deepEqual(f.decisions.at(-1), { outcome: 'deny', operation: 'telegram.command.goal-review', value: 'grant_invalid_or_expired' });
});

void test('G4A1 F-01 Telegram once rechecks correlation on ledger redelivery', async () => {
  const f = await telegramOnceFixture({ committed: true });
  await assert.rejects(f.run('other-telegram-session'), /telegram_poll_cursor_conflict/);
  assert.ok(f.writes.some(sql => sql.includes("SET state='conflict'")));
});

void test('G4A1 F-02 Telegram once respects the host topic and product for a fresh command', async () => {
  const refusedTopic = await telegramOnceFixture({ verify: false });
  assert.deepEqual(await refusedTopic.run(), { status: 'completed', offset: 0,
    dispositions: [{ updateId: refusedTopic.updateId, disposition: 'rejected', eventId: null }] });
  assert.deepEqual(refusedTopic.decisions, [{ outcome: 'deny', operation: 'telegram.command.goal-review', value: 'policy_sql_recheck_denied' }]);
  assert.equal(refusedTopic.writes.filter(sql => sql.includes('INSERT INTO v2.telegram_updates')).length, 1);
  assert.deepEqual(refusedTopic.writes.filter(sql => !sql.includes('v2.telegram_polls') && !sql.includes('v2.telegram_updates')), []);

  const f = await telegramOnceFixture({ product: productB });
  await assert.rejects(f.run(), PolicyDenied);
  assert.deepEqual(f.decisions, [{ outcome: 'deny', operation: 'telegram.command.goal-review', value: 'policy_sql_recheck_denied' }]);
  assert.deepEqual(f.writes.filter(sql => !sql.includes('v2.telegram_polls')), []);
});

void test('G4A3 F-02 Telegram once requires a host topic verifier', async () => {
  const f = await telegramOnceFixture({ verify: null });
  await assert.rejects(f.run(), PolicyDenied);
  assert.deepEqual(f.decisions, [{ outcome: 'deny', operation: 'telegram.command.goal-review', value: 'policy_sql_recheck_denied' }]);
  assert.deepEqual(f.writes.filter(sql => !sql.includes('v2.telegram_polls')), []);
});

const intakeRoute = { routeId: 'g5-telegram-intake-fixture', scope: gogo, botId: address.botId, chatId: address.chatId,
  ownerUserId: address.userId, repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const intakeText = (updateId: number, text: string, overrides: Record<string, unknown> = {}) => ({ update_id: updateId, message: {
  message_id: updateId, date: 1_766_448_000 + updateId, text, from: { id: Number(address.userId), is_bot: false },
  chat: { id: Number(address.chatId) }, message_thread_id: 500 + updateId, is_topic_message: true, ...overrides,
} });

type IntakeClaim = { generation: string; update_id: string; message_digest: string; goal_id?: string; reply_state?: string; close_result?: string } | 'foreign';

// #376 A2: committed Goal state behind the intake lane. A transaction that rolls back leaves no trace.
type IntakeGoals = { goals: Map<string, number>; inbox: Map<string, Record<string, unknown>>;
  requests: Map<string, Record<string, unknown>>; bindings: Map<string, string>; wakes: Map<string, number>; keys: Map<string, string> };
const emptyIntakeGoals = (): IntakeGoals => ({ goals: new Map(), inbox: new Map(), requests: new Map(), bindings: new Map(), wakes: new Map(), keys: new Map() });
const copyIntakeGoals = (state: IntakeGoals): IntakeGoals => ({ goals: new Map(state.goals), inbox: new Map(state.inbox),
  requests: new Map(state.requests), bindings: new Map(state.bindings), wakes: new Map(state.wakes), keys: new Map(state.keys) });

type ProductionProvisioning = { statusGrants: string[]; gateOpen?: boolean; onRead?: () => void;
  // Fires once the bound reply row commits, between the two send-fence transactions.
  onReplyPending?: () => void;
  // The next bound reply's sendMessage fails with no answer (an unknown ACK).
  failSend?: boolean; rejectSend?: boolean; failReplyReceipt?: boolean; closeAfterSending?: boolean };

// TGP-P1 (#574): the production composition over the fixture database. Only Telegram and Temporal are faked.
// Loaded on use, so the cases before #574 do not depend on the production modules.
async function productionFixtureHost(pool: ConnectionPool, transport: TelegramBotTransport, client: Client, route: typeof intakeRoute,
  provisioning: ProductionProvisioning): Promise<TelegramProductionHost> {
  const { provisionedGrant, TelegramProductionConfigSchema } = await import('../../src/entry/telegram-production-config.ts');
  const config = TelegramProductionConfigSchema.parse({
    profile: 'telegram-production', environmentId: fixtureDeployment.environmentId, scope: gogo, rolePolicy: fixtureDeployment.rolePolicy,
    pins: { policyDigest: fixturePolicyDigest, registryDigest: canonicalDigest(OPERATION_REGISTRY) },
    bot: { botId: route.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    intake: { chatId: route.chatId, ownerUserId: route.ownerUserId, repository: route.repository, baseRef: route.baseRef,
      allowedPaths: route.allowedPaths },
    senderSessionId: 'tg-intake-owner',
    database: { appDsnFile: '/fixture/custody/app.dsn', login: 'gogo_telegram_app', name: 'gogo_production' },
    temporal: { address: '127.0.0.1:7233', namespace: 'gogo-telegram-production', controlBuildId: 'control-1', reasoningBuildId: 'reasoning-1' },
    journal: { directory: '/fixture/custody/journal', witness: '/fixture/custody/witness.json', keyFile: '/fixture/custody/journal.key' },
    gateFile: '/fixture/custody/gate', credentialRoot: '/fixture/custody/credentials', grantsFile: '/fixture/custody/grants.json',
    custodyRoot: '/fixture/custody', g5CustodyRoots: ['/fixture/g5'], forbiddenRoots: ['/fixture/share'],
    pollIntervalMs: 1000, relayIntervalMs: 1000,
  });
  // The provisioning file, read on every lookup: a test provisions or removes a Goal's grant between polls.
  const grant = provisionedGrant(config, () => {
    provisioning.onRead?.();
    return Promise.resolve(Buffer.from(JSON.stringify({ version: 1, grants: provisioning.statusGrants.flatMap(topic =>
      ['telegram.command.goal-status', 'goal.read'].map(operation => ({ goalId: intakeGoal(Number(topic)).goalId, operation,
        grant: { grantId: 's4a-status-' + topic, revision: 1, revokeEpoch: 1 } }))) })));
  });
  return { config, route, bot: config.bot, pool, journal: { head: () => Promise.resolve(genesis) }, transport,
    verifyBot: () => Promise.resolve(), client, grant,
    gate: () => provisioning.gateOpen === false ? Promise.reject(new Error('telegram_gate_closed')) : Promise.resolve(),
    pollOperator: { externalId: 'poll-service', sessionId: 'poll-service' }, close: () => Promise.resolve() };
}

async function telegramIntakeFixture({ routeRows = true, botBound = false, owner = true, route = intakeRoute,
  claims = new Map<string, IntakeClaim>(), failLedgerOnce = false, afterGate, loseAck = false, grantRef = true,
  closeResponse, replyResponse, bindConflict = false, wake, stopAfterCreate = false, revokeAfterCreate = false, revokeAfterSending = false, bindError,
  production, temporalDown = false }:
  { production?: ProductionProvisioning; temporalDown?: boolean; routeRows?: boolean; botBound?: boolean; owner?: boolean; route?: typeof intakeRoute; claims?: Map<string, IntakeClaim>;
    failLedgerOnce?: boolean; afterGate?: (claims: Map<string, IntakeClaim>, pollStarted: boolean) => boolean; loseAck?: boolean;
    closeResponse?: { status: number; body: unknown }; replyResponse?: { status: number; body: unknown }; grantRef?: boolean; bindConflict?: boolean; wake?: (path: unknown) => Promise<'sent' | 'pending' | 'closed'>;
    stopAfterCreate?: boolean; revokeAfterCreate?: boolean; revokeAfterSending?: boolean; bindError?: Error } = {}) {
  let epoch = 0;
  let fenced = false;
  let checkedUnderFence = false;
  let ledgerFailure = failLedgerOnce;
  let pendingReceipt = false;
  let stopCreate = stopAfterCreate;
  const revoked = new Set<string>();
  const reviewRefs = new Map<string, string>();
  const recorded = new Map<number, string>();
  const requests: { method: string; body: Record<string, unknown> }[] = [];
  let state = emptyIntakeGoals();
  let begun: IntakeGoals | undefined;
  const grantCalls: unknown[][] = [];
  const bindCalls: unknown[][] = [];
  const wakes: unknown[] = [];
  const createGrant = (goalId: string) => ({ ...direct({ scope: gogo, kind: 'goal', resourceId: goalId }, 'planning', 'create', false, cli),
    grantId: 'g5-telegram-intake-create-' + 'c'.repeat(64), revokeEpoch: 0 });
  const f = await harness(cli, { query: (sql, args) => {
    if (sql === 'BEGIN') begun = copyIntakeGoals(state);
    if (sql === 'ROLLBACK' && begun) state = begun;
    if (sql === 'COMMIT' && stopCreate && [...state.goals.keys()].some(goal => !begun?.goals.has(goal))) {
      // The host stops right after the create transaction commits, before wake and ACK.
      stopCreate = false;
      begun = undefined;
      throw Object.assign(new Error('fixture_host_stopped'), { afterCommit: true });
    }
    if (sql === 'COMMIT' && pendingReceipt) {
      pendingReceipt = false;
      production?.onReplyPending?.();
    }
    if (sql === 'COMMIT' && production?.closeAfterSending && [...claims.values()].some(claim =>
      claim !== 'foreign' && claim.reply_state === 'sending')) {
      production.gateOpen = false;
      delete production.closeAfterSending;
    }
    if (sql === 'COMMIT' && revokeAfterSending) {
      for (const [topic, claim] of claims) if (claim !== 'foreign' && claim.reply_state === 'sending') revoked.add(topic);
    }
    if (sql === 'COMMIT' && revokeAfterCreate) for (const topic of state.bindings.keys()) revoked.add(topic);
    if (sql === 'COMMIT' || sql === 'ROLLBACK') begun = undefined;
    if (sql === 'BEGIN' || sql === 'COMMIT' || sql === 'ROLLBACK') { fenced = false; checkedUnderFence = false; }
    // The Owner's create transaction (Commands + the 0100 definers).
    if (sql.includes('v2.telegram_intake_create_grant')) {
      grantCalls.push([...args]);
      return [{ ref: grantRef ? { grantId: createGrant(String(args[1])).grantId, revision: 1, revokeEpoch: 0 } : null }];
    }
    if (sql.includes('v2.policy_caller_grants') && (args[6] === 'telegram.command.goal-status' || args[6] === 'goal.read')) {
      return [{ body: { ...direct({ scope: gogo, kind: 'goal', resourceId: String(args[5]) }, 'owner-review', 'read', false, cli),
        grantId: String(args[1]) } }];
    }
    if (sql.includes('v2.policy_caller_grants')) return [{ body: createGrant(String(args[5])) }];
    if (sql.includes('v2.bind_telegram_intake_goal')) {
      bindCalls.push([...args]);
      if (bindConflict) throw new DatabaseError('telegram_binding_conflict', 0, 'error');
      if (bindError) throw bindError;
      const topic = String(args[3]);
      const existing = state.bindings.get(topic);
      if (existing && existing !== args[1]) throw new DatabaseError('telegram_binding_conflict', 0, 'error');
      state.bindings.set(topic, String(args[1]));
      return [{ binding_id: 'g5-telegram-intake-goal-' + 'b'.repeat(64) }];
    }
    if (sql.includes('SELECT 1 AS bound FROM v2.telegram_bindings')) {
      const topic = String(args[3]);
      return state.bindings.get(topic) === args[5] && !revoked.has(topic) && !reviewRefs.has(topic) ? [{ bound: 1 }] : [];
    }
    // TGP-P1 (#574): the current intake binding, before and after P2 attaches a review to the same row.
    if (sql.includes('SELECT binding_id,review_ref FROM v2.telegram_bindings')) {
      const topic = String(args[3]);
      return state.bindings.get(topic) === args[5] && !revoked.has(topic) ? [{ binding_id: 'g5-telegram-intake-goal-' + 'b'.repeat(64), review_ref: reviewRefs.get(topic) ?? null }] : [];
    }
    if (sql.includes('v2.lock_telegram_binding_for_read') || sql.includes('v2.read_telegram_goal_usage')) {
      const topic = String(args[5]);
      const active = args[0] === 'g5-telegram-intake-goal-' + 'b'.repeat(64) && args[1] === scopeKey(gogo)
        && state.bindings.get(topic) === args[2] && args[3] === route.botId && args[4] === route.chatId
        && args[6] === route.ownerUserId && args[7] === (reviewRefs.get(topic) ?? null) && !revoked.has(topic);
      return sql.includes('v2.read_telegram_goal_usage') ? [{ units: active ? [] : null }] : [{ active }];
    }
    if (sql.includes('FROM v2.request_bindings')) {
      const saved = state.requests.get(String(args[3]));
      return saved ? [saved] : [];
    }
    if (sql.includes('FROM v2.inbox') && sql.includes('WHERE scope_id=$1 AND command_id=$2')) {
      const saved = state.inbox.get(String(args[1]));
      return saved ? [saved] : [];
    }
    if (sql.includes('INSERT INTO v2.inbox')) {
      state.inbox.set(String(args[2]), { body: args[7], request_hash: args[6], actor_id: args[4], principal_id: args[5] });
      return [{}];
    }
    if (sql.includes('INSERT INTO v2.request_bindings')) {
      const saved = state.inbox.get(String(args[5]));
      state.requests.set(String(args[3]), { goal_id: args[4], request_hash: saved?.request_hash, body: saved?.body });
      return [{}];
    }
    if (sql.includes('SELECT 1 FROM v2.goals WHERE (scope_id,goal_id)')) return state.goals.has(String(args[1])) ? [{}] : [];
    if (sql.includes('INSERT INTO v2.goals')) { state.goals.set(String(args[1]), 0); return [{}]; }
    if (sql.includes('SELECT * FROM v2.goal_heads') || sql.includes('SELECT h.* FROM v2.goal_heads')) {
      const sequence = state.goals.get(String(args[1]));
      return sequence === undefined ? [] : [{ revision: sequence, sequence, scope_epoch: cli.scopeEpoch, plan_id: null,
        admission_open: false, intake_digest: null, workflow_terminal_pending: false,
        workflow_wake_sequence: state.wakes.get(String(args[1])) ?? 0, workflow_key: state.keys.get(String(args[1])) ?? null }];
    }
    // TGP-P1 (#574): GoalIngress.wake reads the Goal's environment and records the wake cursor after Temporal accepted it.
    if (sql.includes('AS environment FROM v2.goals')) {
      return state.goals.has(String(args[1])) ? [{ environment: fixtureDeployment.environmentId }] : [];
    }
    if (sql.includes('SET workflow_key=$3')) {
      state.keys.set(String(args[1]), String(args[2]));
      return [{}];
    }
    if (sql.includes('SET workflow_wake_sequence=GREATEST')) {
      state.wakes.set(String(args[1]), Math.max(state.wakes.get(String(args[1])) ?? 0, Number(args[2])));
      return [{}];
    }
    if (sql.includes('SELECT topic_id FROM v2.telegram_intake_topics')) {
      return [...claims].filter(([topic, claim]) => claim !== 'foreign' && topic > String(args[2])
        && ['pending', 'sending', 'sent'].includes(claim.reply_state ?? '')).map(([topic_id]) => ({ topic_id }))
        .sort((a, b) => a.topic_id.localeCompare(b.topic_id)).slice(0, Number(args[3]));
    }
    if (sql.includes('SET revision=$3')) { state.goals.set(String(args[1]), Number(args[3])); return [{}]; }
    if (sql.includes('v2.policy_command_replay')) return [{ linked: true }];
    if (sql.includes('SELECT owner_id,owner_actor')) return [{ owner_id: cli.principal.subject.principalId,
      owner_actor: cli.principal.subject.actorId }];
    // OwnerReview's Goal Owner check behind a bound Topic command.
    if (sql.includes('SELECT owner_actor,owner_id FROM v2.goals')) return state.goals.has(String(args[1])) ? [{
      owner_actor: cli.principal.subject.actorId, owner_id: cli.principal.subject.principalId }] : [];
    if (sql.includes('SELECT clock_timestamp')) return [{ now: new Date('2026-12-23T00:00:00Z') }];
    if (sql.includes("pg_advisory_xact_lock(hashtextextended('telegram-intake-binding:'")) fenced = true;
    if (sql.includes('v2.resolve_principal') && args[0] === 'worker') return [{
      scope_id: scopeKey(gogo), actor_id: 'poll-service', principal_id: 'poll-service', role: 'service', epoch: cli.scopeEpoch,
    }];
    if (sql.includes('v2.resolve_principal') && args[0] === 'gogo_telegram' && !owner) return [];
    if (sql.includes('FROM v2.telegram_intake_routes')) return routeRows ? [{ route_id: intakeRoute.routeId,
      owner_user_id: intakeRoute.ownerUserId, repository: intakeRoute.repository, base_ref: intakeRoute.baseRef,
      allowed_paths: intakeRoute.allowedPaths }] : [];
    if (sql.includes('v2.telegram_intake_bot_bound')) {
      checkedUnderFence = fenced;
      return [{ bound: botBound }];
    }
    if (sql.includes('v2.telegram_intake_topic_taken')) return [{ taken: claims.has(String(args[3])) }];
    if (sql.includes('v2.telegram_intake_can_close')) {
      const topic = String(args[1]);
      return [{ allowed: !state.goals.has(intakeGoal(Number(topic)).goalId) && !state.bindings.has(topic) }];
    }
    if (sql.includes('SELECT topic_id, generation::text')) return [...claims].flatMap(([topic_id, claim]) =>
      claim !== 'foreign' && ['close_pending', 'closing', 'refusal_reply_pending', 'refusal_reply_sending'].includes(claim.reply_state ?? '')
        ? [{ topic_id, ...claim }] : []);
    if (sql.includes('UPDATE v2.telegram_intake_topics SET reply_state=')) {
      const claim = claims.get(String(args[2]));
      if (!claim || claim === 'foreign' || claim.reply_state !== args[5]) return [];
      claim.reply_state = String(args[6]);
      if (typeof args[7] === 'string') claim.close_result = args[7];
      return [{}];
    }
    if (sql.includes('INSERT INTO v2.telegram_intake_topics')) {
      const topic = String(args[3]);
      if (claims.has(topic)) return [];
      claims.set(topic, { reply_state: 'pending', generation: String(args[6]), update_id: String(args[7]), message_digest: String(args[8]),
        goal_id: String(args[9]) });
      return [{ claimed: 1 }];
    }
    if (sql.includes('FROM v2.telegram_intake_topics')) {
      const claim = claims.get(String(args[3]));
      // Another Product's claim is invisible under RLS.
      return claim && claim !== 'foreign' ? [{ ...claim, route_id: intakeRoute.routeId }] : [];
    }
    if (sql.includes('v2.telegram_poll_operator')) return [{ allowed: true }];
    if (sql.includes('pg_try_advisory_lock')) return [{ acquired: true }];
    if (sql.includes("SET state='open'")) return [{ next_offset: 0, epoch: String(++epoch), generation: '0' }];
    if (sql.includes("SET state='conflict'")) return [{}];
    if (sql.includes('v2.finish_telegram_poll')) return [{ finished: true }];
    if (sql.includes('INSERT INTO v2.telegram_polls')) return [{}];
    if (sql.includes('UPDATE v2.telegram_updates SET disposition=')) {
      const key = Number(args[2]);
      if (recorded.get(key) !== 'reply_pending') return [];
      if (args[3] === 'reply' && production?.failReplyReceipt) throw new Error('fixture_receipt_write_failed');
      recorded.set(key, String(args[3]));
      return [{}];
    }
    if (sql.includes('FROM v2.telegram_updates')) {
      const disposition = recorded.get(Number(args[2]));
      return disposition ? [{ disposition, event_id: null }] : [];
    }
    if (sql.includes('SET next_offset=')) {
      assert.ok(checkedUnderFence, 'the cursor transaction must lock and then check the binding');
      return [{}];
    }
    if (sql.includes('INSERT INTO v2.telegram_updates')) {
      // The host stops after Telegram accepted the reply and before the ledger commits.
      if (ledgerFailure) { ledgerFailure = false; throw new Error('fixture_host_stopped'); }
      recorded.set(Number(args[1]), String(args[3]));
      pendingReceipt = args[3] === 'reply_pending';
      return [{}];
    }
  } });
  const starts: unknown[] = [];
  const temporal = { connection: { withDeadline: (_deadline: number, work: () => Promise<unknown>) => work() },
    workflow: { signalWithStart: (...args: unknown[]) => {
      if (temporalDown) return Promise.reject(new Error('fixture_temporal_unavailable'));
      starts.push(args);
      return Promise.resolve();
    } } } as unknown as Client;
  const transport: TelegramBotTransport = request => {
    requests.push(request);
    if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: pending } });
    if (request.method === 'closeForumTopic') {
      assert.ok(fenced);
      assert.equal(recorded.get(Number((claims.get(String(request.body.message_thread_id)) as { update_id: string }).update_id)), 'rejected');
      return Promise.resolve(closeResponse ?? { status: 200, body: { ok: true, result: true } });
    }
    if (request.body.text === telegramIntakeGoalCreatedReply.text) assert.ok(fenced, 'ACK must hold the revocation fence');
    if (loseAck) throw new Error('fixture_ack_lost');
    if (production?.rejectSend) return Promise.resolve({ status: 403, body: { ok: false, error_code: 403, description: 'Forbidden' } });
    if (production?.failSend && request.body.text !== telegramIntakeGoalCreatedReply.text) {
      production.failSend = false;
      return Promise.reject(new Error('fixture_send_unknown'));
    }
    return Promise.resolve(replyResponse ?? { status: 200, body: { ok: true, result: { message_id: 1 } } });
  };
  let pending: unknown[] = [];
  // One long-lived host and lane per fixture, as in the serving process: provisioning changes reach it live.
  let lanes574: Promise<{ once: Parameters<typeof telegramOnce>[0]; lane: { relay(): Promise<{ checked: number; woken: number }> } }> | undefined;
  const production574 = production && (() => lanes574 ??= (async () => {
    const { telegramProductionLanes } = await import('../../src/entry/telegram-production.ts');
    return telegramProductionLanes(await productionFixtureHost(f.pool, transport, temporal, route, production),
      { control: { goalArtifacts: emptyGoalIntake } }, temporal);
  })());
  // The relay runs on its own timer in production: here one pass, with no Telegram call at all.
  const relay = async () => {
    if (!production574) throw new Error('fixture_production_required');
    const before = requests.length;
    const pass = await (await production574()).lane.relay();
    assert.equal(requests.length, before, 'the relay calls no Bot API');
    return pass;
  };
  const run = async (updates: unknown[]) => production574 ? (pending = updates, telegramOnce((await production574()).once)) : telegramOnce({
    pool: f.pool, journal: { head: () => Promise.resolve(genesis) }, deployment: { ...fixtureDeployment, telegramProduct: gogo },
    bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    pollOperator: { externalId: 'poll-service', sessionId: 'poll-service' }, senderSessionId: 'tg-intake-owner',
    host: { gate: () => {
      if (afterGate?.(claims, requests.length > 0)) botBound = true;
      return Promise.resolve();
    }, verifyBot: () => Promise.resolve(), intakeRoute: route },
    authority: { resolvePlanDigests: () => assert.fail('unexpected plan lookup'), resolveDecision: () => assert.fail('unexpected decision'),
      resolveReplan: () => assert.fail('unexpected replan') },
    // Only the 0100 definer supplies the create grant; the configured port has none.
    grant: () => Promise.resolve(undefined), intake: emptyGoalIntake,
    ...(wake && { wake: (_context: unknown, path: unknown) => { wakes.push(path); return wake(path); } }),
    transportForBot: () => request => {
      requests.push(request);
      if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: updates } });
      if (request.method === 'closeForumTopic') {
        assert.ok(fenced);
        assert.equal(recorded.get(Number((claims.get(String(request.body.message_thread_id)) as { update_id: string }).update_id)), 'rejected');
        return Promise.resolve(closeResponse ?? { status: 200, body: { ok: true, result: true } });
      }
      if (request.body.text === telegramIntakeGoalCreatedReply.text) assert.ok(fenced, 'ACK must hold the revocation fence');
      if (loseAck) throw new Error('fixture_ack_lost');
      return Promise.resolve(replyResponse ?? { status: 200, body: { ok: true, result: { message_id: 1 } } });
    },
  });
  // Every write outside the poll cursor and its ledger is a Goal-side effect.
  const goalWrites = () => f.writes.filter(sql => !sql.includes('v2.telegram_polls') && !sql.includes('v2.telegram_updates')
    && !sql.includes('v2.telegram_intake_topics'));
  const ledger = () => f.writes.filter(sql => sql.includes('INSERT INTO v2.telegram_updates'));
  const sent = () => requests.filter(({ method }) => method === 'sendMessage');
  const committed = () => state;
  const revoke = (topic: string) => revoked.add(topic);
  return { ...f, run, requests, goalWrites, ledger, sent, claims, committed, grantCalls, bindCalls, wakes, revoke, starts,
    revived: () => { temporalDown = false; }, stopNextCreate: () => { stopCreate = true; }, relay,
    attachReview: (topic: string, ref: string) => { reviewRefs.set(topic, ref); }, revokeTopic: (topic: string) => { revoked.add(topic); } };
}

const intakeGoal = (topicId: number) => telegramIntakeGoalPath(fixtureDeployment.environmentId, intakeRoute, String(topicId));
const intakeCommandId = (topicId: number) => canonicalDigest({ source: 'telegram-intake-create', goalId: intakeGoal(topicId).goalId });

void test('#269 A1 + #376 A2 Telegram host polls an intake route before any binding and creates one Goal per request', async () => {
  const f = await telegramIntakeFixture();
  const result = await f.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input'),
    intakeText(2, 'repo:GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox Thêm regression test')]);
  assert.deepEqual(result.dispositions.map(({ updateId, disposition, eventId }) => ({ updateId, disposition, eventId })), [
    { updateId: 1, disposition: 'reply', eventId: null }, { updateId: 2, disposition: 'reply', eventId: null }]);
  assert.deepEqual(f.requests.filter(({ method }) => method === 'sendMessage').map(({ body }) => [body.chat_id, body.message_thread_id]),
    [[address.chatId, 501], [address.chatId, 502]]);
  assert.equal(f.ledger().length, 2);
  // Two independent requests, two Goals, each bound to the Topic it arrived in.
  assert.deepEqual([...f.committed().goals.keys()], [intakeGoal(501).goalId, intakeGoal(502).goalId]);
  assert.deepEqual([...f.committed().bindings], [['501', intakeGoal(501).goalId], ['502', intakeGoal(502).goalId]]);
  assert.deepEqual(f.decisions.map(({ outcome, operation }) => [outcome, operation]), [['allow', 'goal.create'], ['allow', 'goal.create']]);
});

void test('#269 A1 Telegram intake rejects forwarded, bot, foreign and claimed-Topic requests with zero Goal', async () => {
  const f = await telegramIntakeFixture({ claims: new Map([['507', { generation: '0', update_id: '99', message_digest: 'a'.repeat(64) }]]) });
  const updates = [
    intakeText(1, 'Forwarded request', { forward_origin: { type: 'hidden_user', sender_user_name: 'x' } }),
    intakeText(2, 'Bot request', { from: { id: Number(address.botId), is_bot: true } }),
    intakeText(3, 'Wrong Owner', { from: { id: 999, is_bot: false } }),
    intakeText(4, 'Wrong chat', { chat: { id: -9999 } }),
    intakeText(5, '/goal-new@ProjectBot repo:other-org/other-repo Do it'),
    intakeText(6, 'General topic', { message_thread_id: undefined, is_topic_message: undefined }),
    intakeText(7, 'Text in a Topic that already carries a request'),
    intakeText(8, '/goal-new@OtherBot Not for this bot'),
    { update_id: 9, callback_query: { id: 'cb', from: { id: Number(address.userId), is_bot: false }, data: 'x',
      message: intakeText(9, 'card').message } },
    intakeText(10, '/goal-status@ProjectBot'),
    intakeText(11, '/goal-new@ProjectBot'),
    intakeText(12, 'Channel post', { sender_chat: { id: Number(address.chatId) } }),
  ];
  const result = await f.run(updates);
  assert.deepEqual(result.dispositions.map(({ updateId, disposition }) => [updateId, disposition]),
    updates.map(({ update_id }) => [update_id, update_id === 2 ? 'bot_origin' : 'rejected']));
  assert.equal(f.requests.filter(({ method }) => method === 'sendMessage').length, 0);
  assert.equal(f.ledger().length, updates.length);
  assert.deepEqual(f.goalWrites(), []);
});

void test('#269 A1 Telegram intake rejects a sender without an Owner binding', async () => {
  const f = await telegramIntakeFixture({ owner: false });
  const result = await f.run([intakeText(1, 'Owner identity revoked')]);
  assert.deepEqual(result.dispositions.map(({ disposition }) => disposition), ['rejected']);
  assert.deepEqual(f.goalWrites(), []);
});

void test('#269 A1 Telegram intake refuses to poll without the commissioned route or Product', async () => {
  const lost = await telegramIntakeFixture({ routeRows: false });
  await assert.rejects(lost.run([intakeText(1, 'x')]), /telegram_host_route_lost/);
  assert.deepEqual(lost.requests, []);
  const product = await telegramIntakeFixture({ route: { ...intakeRoute, scope: productB } });
  await assert.rejects(product.run([intakeText(1, 'x')]), /telegram_host_route_lost/);
  assert.deepEqual(product.requests, []);
  const repository = await telegramIntakeFixture({ route: { ...intakeRoute, repository: 'GOGO-LABS-VN-CO-LTD/other' } });
  await assert.rejects(repository.run([intakeText(1, 'x')]), /telegram_host_route_lost/);
  assert.deepEqual([lost, product, repository].flatMap(f => f.goalWrites()), []);
});

void test('#269 A1 F-01 Telegram intake never consumes updates while a Goal-bound lane exists on the bot', async () => {
  const f = await telegramIntakeFixture({ botBound: true });
  await assert.rejects(f.run([intakeText(1, 'New request'), { update_id: 2, callback_query: { id: 'cb',
    from: { id: Number(address.userId), is_bot: false }, data: 'approve', message: intakeText(2, 'card').message } }]),
  /telegram_intake_bot_bound/);
  assert.deepEqual(f.requests, [], 'no getUpdates: the bound lane keeps its callback');
  assert.deepEqual(f.ledger(), []);
  assert.deepEqual(f.goalWrites(), []);
});

void test('#269 A1 F-02 one request per Topic: later text there is not a second request', async () => {
  const f = await telegramIntakeFixture();
  const result = await f.run([intakeText(1, 'Thêm validation', { message_thread_id: 700 }),
    intakeText(2, 'Bổ sung: cả form đăng ký', { message_thread_id: 700 }), intakeText(3, 'Yêu cầu khác', { message_thread_id: 701 })]);
  assert.deepEqual(result.dispositions.map(({ updateId, disposition }) => [updateId, disposition]),
    [[1, 'reply'], [2, 'rejected'], [3, 'reply']]);
  assert.deepEqual(f.sent().map(({ body }) => body.message_thread_id), [700, 701]);
  assert.deepEqual([...f.claims.keys()], ['700', '701']);
  assert.equal((f.claims.get('700') as { update_id: string }).update_id, '1');
  assert.deepEqual([...f.committed().goals.keys()], [intakeGoal(700).goalId, intakeGoal(701).goalId]);
});

void test('#269 A1 F-03 a Topic claimed under another Product is taken, not empty', async () => {
  const f = await telegramIntakeFixture({ claims: new Map<string, IntakeClaim>([['700', 'foreign']]) });
  const result = await f.run([intakeText(1, 'Text in another Product Topic', { message_thread_id: 700 })]);
  assert.deepEqual(result.dispositions.map(({ disposition }) => disposition), ['rejected']);
  assert.deepEqual(f.sent(), []);
  assert.deepEqual(f.goalWrites(), []);
});

void test('#269 A1 F-05 a restart after a lost ledger write does not send the reply twice', async () => {
  const f = await telegramIntakeFixture({ failLedgerOnce: true });
  const updates = [intakeText(1, 'Thêm validation cho input')];
  await assert.rejects(f.run(updates), /fixture_host_stopped/);
  assert.equal(f.sent().length, 1);
  const result = await f.run(updates);
  assert.deepEqual(result.dispositions.map(({ disposition }) => disposition), ['reply']);
  assert.equal(f.sent().length, 1, 'the replayed claim sends nothing');
  assert.equal(f.ledger().length, 1);
  assert.equal(f.committed().goals.size, 1);
});

void test('#269 confirm F-01 binding activates after the pre-dispatch check', async () => {
  const f = await telegramIntakeFixture({ afterGate: (_, polled) => polled });
  await assert.rejects(f.run([{ update_id: 1, callback_query: { id: 'cb', data: 'approve' } }]), /telegram_intake_bot_bound/);
  assert.deepEqual(f.ledger(), []);
  assert.ok(!f.writes.some(sql => sql.includes('SET next_offset=')));
});

void test('#269 confirm F-02 ambiguous selector in a claimed Topic is rejected', async () => {
  const f = await telegramIntakeFixture({ claims: new Map([['702', 'foreign']]) });
  const result = await f.run([intakeText(1, 'first', { message_thread_id: 701 }),
    intakeText(2, 'repo: other/x', { message_thread_id: 701 }), intakeText(3, 'repo: other/x', { message_thread_id: 702 })]);
  assert.deepEqual(result.dispositions.map(row => row.disposition), ['reply', 'rejected', 'rejected']);
  assert.equal(f.sent().length, 1);
});

void test('#269 confirm F-05 lost ACK for clarification cannot send twice', async () => {
  const f = await telegramIntakeFixture({ loseAck: true });
  const batch = [intakeText(1, 'repo: other/x')];
  await assert.rejects(f.run(batch), /fixture_ack_lost/);
  assert.equal(f.ledger().length, 1);
  await f.run(batch);
  assert.equal(f.sent().length, 1);
});

void test('#269 confirm F-07 restart after committed claim delivers pending reply', async () => {
  let stopped = false;
  const f = await telegramIntakeFixture({ afterGate: claims => {
    if (!stopped && claims.size) { stopped = true; throw new Error('fixture_host_stopped'); }
    return false;
  } });
  const batch = [intakeText(1, 'New request')];
  await assert.rejects(f.run(batch), /fixture_host_stopped/);
  assert.equal(f.sent().length, 0);
  await f.run(batch);
  await f.run(batch);
  assert.equal(f.sent().length, 1);
});

void test('#269 confirm F-07 lost ACK parks the reply across restart', async () => {
  const f = await telegramIntakeFixture({ loseAck: true });
  const batch = [intakeText(1, 'New request')];
  await assert.rejects(f.run(batch), /fixture_ack_lost/);
  await assert.rejects(f.run(batch), /telegram_reply_unconfirmed/);
  assert.equal(f.sent().length, 1);
  assert.deepEqual(f.ledger(), []);
});

void test('#269 A1 F-06 an unclear repo selector asks again instead of using the route repository', async () => {
  const f = await telegramIntakeFixture();
  const updates = [intakeText(1, '/goal-new@ProjectBot repo: other-org/other-repo sửa validation'),
    intakeText(2, 'repo:other-org sửa validation'), intakeText(3, 'REPO : GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox x')];
  const result = await f.run(updates);
  assert.deepEqual(result.dispositions.map(({ disposition, reply }) => [disposition, reply && 'text' in reply ? reply.text : undefined]),
    updates.map(() => ['reply', telegramIntakeRepoUnclearReply.text]));
  assert.equal(f.sent().length, 3);
  assert.equal(f.claims.size, 0, 'an unclear request claims no Topic');
  assert.deepEqual(f.goalWrites(), []);
});

void test('#376 A2 an intake request creates one Goal through the shared request path, binds its Topic, wakes and ACKs', async () => {
  const f = await telegramIntakeFixture({ wake: () => Promise.resolve('sent') });
  const result = await f.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 800 })]);
  const target = intakeGoal(800);
  assert.deepEqual(result.dispositions.map(({ disposition, eventId, reply }) => [disposition, eventId, (reply as { code?: string } | undefined)?.code]),
    [['reply', null, telegramIntakeGoalCreatedReply.code]]);
  assert.deepEqual(f.sent().map(({ body }) => [body.chat_id, body.message_thread_id, body.text]),
    [[address.chatId, 800, telegramIntakeGoalCreatedReply.text]]);
  // One Goal, its request receipt and one Topic binding, all from the same create transaction.
  assert.deepEqual([...f.committed().goals], [[target.goalId, 1]]);
  assert.deepEqual([...f.committed().requests.keys()], [target.goalId]);
  assert.deepEqual([...f.committed().bindings], [['800', target.goalId]]);
  const created = f.committed().inbox.get(intakeCommandId(800))?.body as Event;
  assert.equal(created.sequence, 1);
  assert.deepEqual(created.path, target);
  // SQL resolves the grant and the binding from the claim; TS only names the session's Topic and Goal.
  assert.deepEqual(f.grantCalls, [[JSON.stringify(gogo), target.goalId, address.chatId, '800', fixtureDeployment.rolePolicy.policyId]]);
  assert.deepEqual(f.bindCalls, [[scopeKey(gogo), target.goalId, address.chatId, '800']]);
  assert.deepEqual(f.wakes, [target]);
  assert.equal((f.claims.get('800') as { goal_id: string; reply_state: string }).goal_id, target.goalId);
  assert.equal((f.claims.get('800') as { reply_state: string }).reply_state, 'sent');
  assert.equal(f.ledger().length, 1);
});

void test('#376 A2 a restart between the create commit and the ACK replays the same Goal once', async () => {
  const f = await telegramIntakeFixture({ stopAfterCreate: true, wake: () => Promise.resolve('sent') });
  const batch = [intakeText(1, 'Thêm validation cho input', { message_thread_id: 801 })];
  await assert.rejects(f.run(batch), /fixture_host_stopped/);
  assert.equal(f.committed().goals.size, 1, 'the create committed');
  assert.deepEqual([f.sent().length, f.wakes.length, f.ledger().length], [0, 0, 0], 'no wake, ACK or cursor move yet');
  f.attachReview('801', 'GoGo-BE#907');
  const result = await f.run(batch);
  const again = await f.run(batch);
  assert.deepEqual([...result.dispositions, ...again.dispositions].map(({ disposition, eventId }) => [disposition, eventId]),
    [['reply', null], ['reply', null]], 'first delivery and replay return the same result');
  // The committed binding resumes at the ACK: the create is not authorized again, so an expired grant cannot refuse it.
  assert.equal(f.grantCalls.length, 1);
  assert.deepEqual([...f.committed().goals], [[intakeGoal(801).goalId, 1]], 'the replay found the committed Goal');
  assert.equal(f.writes.filter(sql => sql.includes('INSERT INTO v2.goals')).length, 1);
  assert.equal(f.sent().length, 1);
  assert.deepEqual(f.wakes, [intakeGoal(801)]);
  assert.equal(f.ledger().length, 1);
});

void test('#376 A2 a refused create commits rejected with zero Goal and moves the cursor', async () => {
  for (const options of [{ grantRef: false }, { bindConflict: true }, { owner: false }]) {
    const f = await telegramIntakeFixture({ ...options, wake: () => assert.fail('a refused create wakes nothing') });
    const result = await f.run([intakeText(1, 'Thêm validation cho input', { message_thread_id: 802 })]);
    assert.deepEqual(result.dispositions.map(({ disposition, eventId }) => [disposition, eventId]), [['rejected', null]],
      JSON.stringify(options));
    assert.deepEqual(f.committed(), emptyIntakeGoals(), 'no Goal, request receipt or binding survives the refusal');
    const effects = () => f.requests.filter(request => request.method !== 'getUpdates');
    const expected = options.owner === false ? [] : [
      { method: 'closeForumTopic', body: { chat_id: address.chatId, message_thread_id: 802 } },
      { method: 'sendMessage', body: { chat_id: address.chatId, message_thread_id: 802,
        text: 'Yêu cầu bị từ chối. Vui lòng mở Topic mới để gửi yêu cầu.' } },
    ];
    assert.deepEqual(effects(), expected);
    await f.run([intakeText(1, 'Thêm validation cho input', { message_thread_id: 802 }),
      intakeText(2, 'Bổ sung', { message_thread_id: 802 })]);
    assert.deepEqual(effects(), expected);
    assert.equal(f.ledger().length, 2, 'the refusal commits so the cursor is not pinned');
  }
});

void test('#376 authorization lost after claim rejects only the matching request and closes its empty Topic', async () => {
  const batch = [intakeText(1, 'New request')];
  const claims = new Map<string, IntakeClaim>();
  const first = await telegramIntakeFixture({ claims, bindError: new DomainDenial('denial_authority_unavailable') });
  await assert.rejects(first.run(batch), /denial_authority_unavailable/);
  const resumed = await telegramIntakeFixture({ claims, owner: false });
  assert.equal((await resumed.run(batch)).dispositions[0]?.disposition, 'rejected');
  assert.deepEqual(resumed.requests.map(r => r.method), ['getUpdates', 'closeForumTopic', 'sendMessage']);
});

void test('#376 refusal outbox resumes after close with an empty poll and records Telegram outcomes', async () => {
  for (const [status, description, outcome] of [[403, 'Forbidden', 'forbidden'], [400, 'Bad Request', 'bad_request'],
    [400, 'Bad Request: not enough rights to manage topics', 'insufficient_rights'],
    [400, 'Bad Request: TOPIC_NOT_MODIFIED', 'already_closed'], [502, 'Gateway error', 'unconfirmed']] as const) {
    let stopped = false;
    const f = await telegramIntakeFixture({ grantRef: false, loseAck: status === 502,
      closeResponse: { status, body: { ok: false, error_code: status, description } },
      afterGate: claims => {
        const row = claims.get('501');
        if (!stopped && row && row !== 'foreign' && row.reply_state === 'refusal_reply_pending') {
          stopped = true;
          throw new Error('fixture_host_stopped');
        }
        return false;
      } });
    const batch = [intakeText(1, 'New request')];
    await assert.rejects(f.run(batch), /fixture_host_stopped/);
    assert.equal(f.sent().length, 0);
    await f.run([]);
    await f.run(batch);
    assert.deepEqual(f.requests.filter(r => r.method !== 'getUpdates').map(r => r.method), ['closeForumTopic', 'sendMessage']);
    const claim = f.claims.get('501');
    assert.ok(claim && claim !== 'foreign');
    assert.equal(claim.close_result, outcome);
    assert.equal(claim.reply_state, status === 502 ? 'refusal_reply_unconfirmed' : 'refusal_reply_sent');
  }
});

void test('#376 refusal reply is failed only on a Telegram 400/403; any other rejected status stays unconfirmed', async () => {
  for (const [status, expected] of [[400, 'refusal_reply_failed'], [403, 'refusal_reply_failed'],
    [429, 'refusal_reply_unconfirmed'], [404, 'refusal_reply_unconfirmed']] as const) {
    const f = await telegramIntakeFixture({ grantRef: false,
      replyResponse: { status, body: { ok: false, error_code: status, description: `Telegram ${status}` } } });
    await f.run([intakeText(1, 'New request')]);
    assert.deepEqual(f.requests.filter(r => r.method !== 'getUpdates').map(r => r.method), ['closeForumTopic', 'sendMessage']);
    const claim = f.claims.get('501');
    assert.ok(claim && claim !== 'foreign');
    assert.equal(claim.reply_state, expected, `status ${status}`);
  }
});

void test('#376 restart with an in-flight refusal effect never repeats the uncertain delivery', async () => {
  for (const phase of ['closing', 'refusal_reply_sending']) {
    const f = await telegramIntakeFixture({ grantRef: false, afterGate: claims => {
      const claim = claims.get('501');
      if (claim && claim !== 'foreign' && claim.reply_state === phase) throw new Error('fixture_host_stopped');
      return false;
    } });
    const batch = [intakeText(1, 'Request')];
    await assert.rejects(f.run(batch), /fixture_host_stopped/);
    // Restore just the durable claim in a fresh process. The next offset can return an empty batch.
    const resumed = await telegramIntakeFixture({ claims: f.claims });
    await resumed.run([]);
    await resumed.run([]);
    const claim = f.claims.get('501');
    assert.ok(claim && claim !== 'foreign');
    assert.equal(claim.close_result, phase === 'closing' ? 'unconfirmed' : 'closed');
    assert.equal(claim.reply_state, phase === 'closing' ? 'refusal_reply_sent' : 'refusal_reply_unconfirmed');
    assert.deepEqual(resumed.requests.filter(r => r.method !== 'getUpdates').map(r => r.method),
      phase === 'closing' ? ['sendMessage'] : []);
  }
});

void test('#376 A2 text or a button in an intake Goal Topic is no second request; intake keeps polling other Topics', async () => {
  const f = await telegramIntakeFixture({ claims: new Map<string, IntakeClaim>([['900', { generation: '0', update_id: '50',
    message_digest: 'a'.repeat(64), goal_id: intakeGoal(900).goalId, reply_state: 'sent' }]]) });
  const result = await f.run([intakeText(1, 'Bổ sung: cả form đăng ký', { message_thread_id: 900 }),
    { update_id: 2, callback_query: { id: 'cb', from: { id: Number(address.userId), is_bot: false }, data: 'approve',
      message: intakeText(2, 'card', { message_thread_id: 900 }).message } },
    intakeText(3, 'Yêu cầu mới', { message_thread_id: 901 })]);
  assert.deepEqual(result.dispositions.map(({ updateId, disposition }) => [updateId, disposition]),
    [[1, 'rejected'], [2, 'rejected'], [3, 'reply']]);
  assert.deepEqual([...f.committed().goals.keys()], [intakeGoal(901).goalId]);
  assert.deepEqual(f.sent().map(({ body }) => body.message_thread_id), [901]);
  assert.ok(!f.requests.some(r => r.method === 'closeForumTopic'));
});

void test('#376 A2 F-03 a binding revoked after the create commit gets no ACK and no wake', async () => {
  const f = await telegramIntakeFixture({ revokeAfterCreate: true, wake: () => assert.fail('a revoked Goal Topic wakes nothing') });
  const result = await f.run([intakeText(1, 'Thêm validation', { message_thread_id: 805 })]);
  assert.deepEqual(result.dispositions.map(({ disposition }) => disposition), ['rejected']);
  assert.deepEqual(f.sent(), []);
  assert.equal((f.claims.get('805') as { reply_state: string }).reply_state, 'pending');
  assert.equal(f.ledger().length, 1);
});

void test('#376 SA F-03 revoke between sending commit and ACK suppresses delivery', async () => {
  const f = await telegramIntakeFixture({ revokeAfterSending: true });
  const batch = [intakeText(1, 'Fix validation')];
  for (let attempt = 0; attempt < 2; attempt++) {
    const result = await f.run(batch);
    assert.deepEqual(result.dispositions.map(row => row.disposition), ['rejected']);
  }
  assert.deepEqual([f.sent().length, f.ledger().length, f.committed().goals.size], [0, 1, 1]);
});

for (const boundary of ['F-08 stop during wake', 'F-09 gate closes during wake'] as const) {
  void test('#376 SA ' + boundary + ' keeps the claim retryable', async () => {
    let interrupt = true;
    let gateClosed = false;
    const f = await telegramIntakeFixture({
      wake() {
        if (interrupt && boundary === 'F-08 stop during wake') throw new Error('fixture_host_stopped');
        gateClosed = interrupt;
        return Promise.resolve('sent');
      },
      afterGate() {
        if (gateClosed) throw new Error('fixture_gate_closed');
        return false;
      },
    });
    const batch = [intakeText(1, 'Fix validation', { message_thread_id: 807 })];
    await assert.rejects(f.run(batch), boundary === 'F-08 stop during wake' ? /fixture_host_stopped/u : /fixture_gate_closed/u);
    const claim = f.claims.get('807');
    assert.ok(claim && claim !== 'foreign');
    assert.deepEqual([claim.reply_state, f.sent().length, f.ledger().length], ['pending', 0, 0]);
    interrupt = false;
    gateClosed = false;
    await f.run(batch);
    await f.run(batch);
    assert.deepEqual([claim.reply_state, f.sent().length, f.ledger().length, f.bindCalls.length], ['sent', 1, 1, 1]);
  });
}

void test('#376 A2 F-07 a recovery gate closed for now is not a refusal and keeps the cursor', async () => {
  const f = await telegramIntakeFixture({ bindError: new DomainDenial('denial_authority_unavailable') });
  await assert.rejects(f.run([intakeText(1, 'Thêm validation', { message_thread_id: 806 })]), /denial_authority_unavailable/);
  assert.deepEqual([f.ledger().length, f.sent().length, f.committed().goals.size], [0, 0, 0]);
});

void test('#376 A2 a failed wake leaves the committed Goal flush-eligible and still ACKs', async () => {
  const f = await telegramIntakeFixture({ wake: () => Promise.reject(new Error('temporal_unavailable')) });
  const result = await f.run([intakeText(1, 'Thêm validation', { message_thread_id: 803 })]);
  assert.deepEqual(result.dispositions.map(({ disposition }) => disposition), ['reply']);
  assert.equal(f.committed().goals.size, 1);
  assert.equal(f.sent().length, 1);
});

void test('#376 A2 the Telegram intake request namespace is reserved for the Owner Telegram session', async () => {
  const target = intakeGoal(804);
  const create = { ...command, path: target, kind: 'create_goal', goal: { version: 1, path: target, owner, phase: 'intake',
    objective: 'forged', workflowSequence: 0, projectionLag: 0, createdAt: '2026-12-23T00:00:00Z',
    environmentId: fixtureDeployment.environmentId },
  request: { requestNamespace: 'telegram-intake', requestId: target.goalId, requestRevision: 1 } };
  const f = await harness(cli, { grant: true });
  await assert.rejects(f.commands.execute(f.context, create, fixtureDeployment.environmentId), /invalid_goal_binding/);
  const lines: string[] = [];
  await assert.rejects(f.ingress.operatorCli(f.context, ['create', JSON.stringify(create)], line => lines.push(line)),
    /invalid_goal_cli_command/);
  await assert.rejects(f.commands.reviseRequest(f.context, { requestNamespace: 'telegram-intake', requestId: target.goalId,
    path: target, commandId: 'revise-1', expectedRequestRevision: 1, parentDigest: 'a'.repeat(64), objective: 'x' },
  fixtureDeployment.environmentId), /invalid_goal_cli_command/);
  assert.deepEqual(lines, []);
  assert.ok(!f.writes.some(sql => sql.includes('INSERT INTO v2.goals')));
});

void test('S4a R-ROLE-1 command privilege cannot override the registered role at submit', async () => {
  const cases = [
    [roleContext('employee'), { ...command, kind: 'resolve_replan_exhaustion', triggerDigest: sha256('trigger'),
      planDigest: planDigest(planAuthority().plan), decision: 'end' }, 'replan.resolve_exhaustion'],
    [roleContext('employee'), { ...command, kind: 'goal_control', control: { kind: 'stop' } }, 'goal.control.owner'],
    [roleContext('admin'), { ...command, kind: 'record_decision', callback: callback(planAuthority()) }, 'plan.decide'],
  ] as const;
  for (const [context, input, operation] of cases) {
    const f = await harness(context);
    await assert.rejects(f.ingress.submit(f.context, input), PolicyDenied);
    assert.deepEqual(f.decisions, [{ outcome: 'deny', operation, value: 'role_not_allowed' }]);
    assert.deepEqual(f.writes, []);
  }
});

void test('S4a R-APR-1/R-APR-2 human admission, worker signing and model text are refused', async () => {
  const f = await harness();
  await assert.rejects(f.commands.execute(f.context, { ...command, kind: 'admit_plan', approvalId: 'approval-1' }), PolicyDenied);
  assert.deepEqual(f.decisions, [{ outcome: 'deny', operation: 'plan.admit', value: 'channel_not_allowed' }]);
  const service = roleContext('service', 'worker');
  const worker = await harness(service);
  await assert.rejects(worker.commands.execute(worker.context, { ...command, kind: 'record_decision', callback: callback(planAuthority()) }), PolicyDenied);
  assert.deepEqual(worker.decisions, [{ outcome: 'deny', operation: 'plan.decide', value: 'channel_not_allowed' }]);
  await assert.rejects(worker.commands.execute(worker.context, 'approved'), { name: 'ZodError' });
  assert.deepEqual([...worker.writes, ...f.writes], []);
});

void test('S4a R-APR-2 Telegram delivery needs an ingress receipt before the domain command', async () => {
  const topic = replaySession(cli, path)(address);
  const f = await harness(topic);
  const gateway = new RecordingTelegram(() => f.context);
  const reviews = new OwnerReview(f.principals.transactions, { submit: () => assert.fail('review reached command') }, f.policy);
  await assert.rejects(telegramReview(reviews, gateway, { path, address, verified: true, input: {
    command: '/goal-approve', callbackData: 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2.ABCDEF1234567890123456', response: { kind: 'approve' },
  } }), PolicyDenied);
  assert.deepEqual(f.decisions.map(({ outcome, operation }) => [outcome, operation]), [['deny', 'telegram.command.goal-approve']]);
  assert.deepEqual(f.writes, []);
});

void test('GAP 101: Commands.execute rejects malformed checkpoint output before opening a transaction', async t => {
  const f = await harness();
  const transactions = t.mock.method(f.principals.transactions, 'run');
  await assert.rejects(f.commands.execute(f.context, {
    ...command, kind: 'checkpoint', checkpointId: 'checkpoint-1', graphVersion: 'graph-1',
    inputDigest: evidence.digest, servedIdentity: planAuthority().plan.pinnedModels[0],
    output: { version: 1, outcome: 'candidate', evidence },
  }), error => {
    assert.ok(error instanceof ZodError);
    assert.deepEqual(error.issues.map(issue => issue.path), [['output', 'evidence']]);
    return true;
  });
  assert.equal(transactions.mock.callCount(), 0);
});

void test('S4a R-B-POS-1 B CLI status uses the explicit bound scope and a read receipt', async () => {
  const b = createTrustedAdapter(() => session(owner, productB, 'owner'))(null);
  const f = await harness(b, { grant: true });
  const result: string[] = [];
  const cliArgs = ['status', 'b-goal'];
  const run = (argv: string[]) => scopedGoalCli(f.ingress, f.principals, 'b-credential', argv, line => result.push(line));
  await assert.rejects(run(cliArgs), /explicit_goal_scope_required/);
  await assert.rejects(run(['--scope', JSON.stringify(gogo), ...cliArgs]), /invalid_principal_binding/);
  await run(['--scope', JSON.stringify(productB), ...cliArgs]);
  assert.match(result[0] ?? '', /"commandRevision":1/);
  assert.deepEqual(f.decisions, [{ outcome: 'allow', operation: 'goal.read', value: { kind: 'read' } }]);
  const reviews = new OwnerReview(f.principals.transactions, { submit: () => assert.fail('unexpected dispatch') }, f.policy);
  await assert.rejects(gogoGoal(reviews, f.context, ['status', 'b-goal']), PolicyDenied);
  assert.equal(f.decisions.at(-1)?.value, 'policy_sql_recheck_denied');
  await assert.rejects(reviews.respond(f.context, path, 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2', { kind: 'approve' },
    { kind: 'cli', digest: planDigest(planAuthority().plan), task: false }), PolicyDenied);
  assert.deepEqual(f.decisions.at(-1), { outcome: 'deny', operation: 'owner_review.respond', value: 'cross_scope_resource' });
});

void test('#415 G5 publication uses the Goal workflow key across execution attempts', () => {
  const expected = workflowKey(fixtureDeployment.environmentId, path);
  for (const executionRunId of ['original', 'successor']) {
    const run = { ...path, planId: 'plan', taskId: 'task', executionRunId };
    assert.equal(workflowKey(fixtureDeployment.environmentId, run), expected);
  }
});

void test('#376 status resolves the current Run ID after Continue-As-New', async () => {
  const workflowId = opaqueWorkflowId(workflowKey(fixtureDeployment.environmentId, path));
  const lineage = 'a1111111-1234-4321-a123-123456789012';
  const currentRunId = 'b1111111-1234-4321-a123-123456789012';
  let available = true;
  const f = await harness(cli, { grant: true, query(sql) {
    if (sql.includes('SELECT h.* FROM v2.goal_heads')) return [{
      revision: 1, sequence: 1, scope_epoch: cli.scopeEpoch, plan_id: null, admission_open: false,
      workflow_key: workflowKey(fixtureDeployment.environmentId, path), workflow_lineage: lineage,
    }];
    return undefined;
  }, temporalDescribe: (id, runId) => {
    assert.equal(id, workflowId);
    assert.equal(runId, undefined);
    if (!available) return Promise.reject(new Error('frontend unavailable'));
    return Promise.resolve({ workflowId, runId: currentRunId });
  } });
  assert.equal((await f.ingress.status(f.context, path)).temporalRunId, currentRunId);
  available = false;
  assert.equal((await f.ingress.status(f.context, path)).temporalRunId, null);
});

void test('#270 repeating a confirmed CLI approval never submits twice', async () => {
  const { plan } = planAuthority();
  const confirmationDigest = planDigest(plan);
  const ticket: ReviewTicket = {
    reviewId: 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2', owner, sessionId: cli.sessionId,
    membershipEpoch: cli.scopeEpoch, scopeEpoch: cli.scopeEpoch, commandRevision: 1,
    telegram: null, question: null, runApprovalId: null, expiresAt: '2026-11-21T00:30:00Z',
    plan: { path: plan.path, digest: confirmationDigest, revision: plan.revision, manifestDigest: evidence.digest,
      taskId: null, confirmationDigest },
    buttons: [{ kind: 'approve', token: 'ABCDEF1234567890123456' }],
  };
  const committed: Event[] = [];
  const f = await harness(cli, { query: statement => {
    if (statement.includes('FROM v2.owner_reviews r')) {
      return [{ body: ticket, consumed: committed.length ? ticket.reviewId : null, expired: false }];
    }
    if (statement.includes('SELECT * FROM v2.goal_heads')) {
      return [{ revision: 1, sequence: 1, scope_epoch: cli.scopeEpoch, plan_id: plan.path.planId, admission_open: false }];
    }
    return undefined;
  } });
  const reviews = new OwnerReview(f.principals.transactions, { submit: (_context, input, poll) => {
    assert.equal(poll, undefined);
    assert.partialDeepStrictEqual(input, {
      kind: 'respond_owner_review', reviewId: ticket.reviewId,
      token: ticket.buttons[0]?.token, planDigest: confirmationDigest, response: { kind: 'approve' },
    });
    const event: Event = { version: 1, eventId: 'review-approval', commandId: 'review-response', correlationId: 'review-response',
      path, kind: 'approval', sequence: 2, scopeEpoch: cli.scopeEpoch, occurredAt: '2026-11-21T00:00:00Z', reference: evidence };
    committed.push(event);
    return Promise.resolve({ event, delivery: 'pending' });
  } }, f.policy);
  const approve = () => gogoGoal(reviews, f.context, ['approve', path.goalId, ticket.reviewId, confirmationDigest]);
  await approve();
  await assert.rejects(approve(), PolicyDenied);
  assert.equal(committed.length, 1);
});

void test('S4a operator list and redrive are denied before Temporal without their scoped grants', async () => {
  const f = await harness();
  await assert.rejects(f.ingress.operatorCli(f.context, ['list'], () => assert.fail('unauthorized list')), PolicyDenied);
  await assert.rejects(f.ingress.redrive(f.context, path, { incidentId: 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2', parkGeneration: 1 }), PolicyDenied);
  assert.deepEqual(f.decisions, ['scope.read', 'goal.redrive'].map(operation => ({
    outcome: 'deny', operation, value: 'grant_invalid_or_expired',
  })));
});

void test('G4S4A-F-01 read grants cannot signal redrive; the Goal Owner control grant can', async () => {
  const incident = { incidentId: 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2', parkGeneration: 1 };
  const reader = await harness(cli, { grant: true });
  await assert.rejects(reader.ingress.redrive(reader.context, path, incident), PolicyDenied);
  assert.equal(reader.signals.length, 0);
  assert.deepEqual(reader.decisions.map(({ outcome, operation }) => [outcome, operation]), [['deny', 'goal.redrive']]);
  const operator = await harness(cli, { grant: true, grantAction: 'control' });
  await operator.ingress.redrive(operator.context, path, incident);
  assert.equal(operator.signals.length, 1);
  assert.deepEqual(operator.decisions.map(({ outcome, operation }) => [outcome, operation]), [['allow', 'goal.redrive']]);
});

void test('Product B owner redrives the parked goal returned by the PostgreSQL fixtures', async () => {
  const target = { scope: productB, goalId: 's4a-b-goal' };
  const b = createTrustedAdapter(() => session(owner, productB, 'owner'))(null);
  const f = await harness(b, { grant: true, grantAction: 'control',
    temporalQuery: () => parkedSnapshot(fixtureDeployment.environmentId, target),
  });
  await f.ingress.redrive(f.context, target, parkedIncident);
  assert.deepEqual(f.decisions, [{ outcome: 'allow', operation: 'goal.redrive', value: { kind: 'read' } }]);
  assert.deepEqual(f.signals, ['goalRedrive']);
});

void test('inventory 116: redrive rejects malformed snapshots even when the incident binding matches', async t => {
  const snapshot = parkedSnapshot(fixtureDeployment.environmentId, path);
  const recovery = snapshot.recovery;
  assert.ok(recovery?.incident);
  for (const [name, reply] of [
    ['missing snapshot fields', { recovery }],
    ['malformed nested incident', { ...snapshot, recovery: { ...recovery, incident: { ...recovery.incident, hold: 'false' } } }],
  ] as const) {
    await t.test(name, async () => {
      const f = await harness(cli, { grant: true, grantAction: 'control', temporalQuery: () => reply });
      await f.ingress.redrive(f.context, path, parkedIncident);
      assert.deepEqual(f.signals, [], 'malformed recovery reply triggered a signal');
    });
  }
});

void test('redrive commits its incident receipt before readback and resumes after a lost signal reply', async () => {
  let failCommit = false;
  let committed = false;
  let delivered = false;
  let readbacks = 0;
  const f = await harness(cli, { grant: true, grantAction: 'control', query: (statement, args) => {
    if (statement === 'BEGIN') committed = false;
    if (statement.includes('v2.record_policy_allow')) assert.equal(
      (args[0] as { correlationId: string }).correlationId, parkedIncident.incidentId + '/1');
    if (statement === 'COMMIT') {
      if (failCommit) throw new Error('commit failed');
      committed = true;
    }
  }, temporalQuery: () => {
    assert.ok(committed);
    readbacks++;
    return parkedSnapshot(fixtureDeployment.environmentId, path, delivered ? 2 : 1);
  }, temporalSignal: () => {
    assert.ok(committed);
    delivered = true;
    throw new Error('signal reply lost');
  } });
  const submit = () => f.ingress.redrive(f.context, path, parkedIncident);
  failCommit = true;
  await assert.rejects(submit(), /commit failed/);
  assert.equal(readbacks, 0);
  assert.deepEqual(f.signals, []);
  failCommit = false;
  await assert.rejects(submit(), /signal reply lost/);
  await submit();
  assert.equal(readbacks, 2);
  assert.equal(f.signals.length, 1);
});

void test('G4S4A-F-06 empty evidence reads have no SQL and empty exports are denied', async () => {
  const f = await harness();
  const receipts: string[] = [];
  const collector = new ContextCollector(f.principals.transactions, { read: 'reason', export: 'verify' },
    () => assert.fail('empty batch resolved evidence'), receipt => receipts.push(receipt.code), f.policy,
    () => assert.fail('empty batch asked for evidence consent'));
  const signal = new AbortController().signal;
  await collector.use(f.context, path, [], 'citation', signal, (items, _signal, sql) => {
    assert.deepEqual(items, []);
    assert.equal(sql, undefined);
  });
  await assert.rejects(collector.use(f.context, path, [], 'export', signal, () => assert.fail('empty export emitted')), EvidenceFailure);
  assert.deepEqual(receipts, ['evidence_denied']);
});

void test('G4S4A-F-07 create requires the Goal Owner before writing an allow receipt', async () => {
  const f = await harness(roleContext('employee'), { grant: true, grantAction: 'create' });
  await assert.rejects(f.commands.execute(f.context, { ...command, kind: 'create_goal', goal: {
    version: 1, path, owner, phase: 'intake', objective: 'S4a Goal fixture', workflowSequence: 0, projectionLag: 0,
    createdAt: '2026-01-01T00:00:00Z', environmentId: fixtureDeployment.environmentId,
  } }), PolicyDenied);
  assert.deepEqual(f.decisions, [{ outcome: 'deny', operation: 'goal.create', value: 'policy_sql_recheck_denied' }]);
  assert.deepEqual(f.writes, []);
});

void test('S4a R-EXP-1 export denies before emission without export permission, consent, or purpose', async () => {
  for (const [options, consent, code] of [
    [{ grant: true }, true, 'grant_subject_action_resource_mismatch'],
    [{ grant: true, exportAllowed: true }, false, 'policy_sql_recheck_denied'],
    [{ grant: true, exportAllowed: true, purposes: ['reason'] }, true, 'role_not_allowed'],
  ] as const) {
    const f = await harness(cli, options);
    const brain = new BrainQueries(f.policy);
    const item = { scope: gogo, brain: 'brain', ref: evidence };
    const collector = new ContextCollector(f.principals.transactions, { read: 'reason', export: 'verify' },
      () => Promise.resolve(undefined), () => {}, f.policy, () => Promise.resolve(consent));
    await assert.rejects(brain.export(f.context, 'verify', gogo, 'brain', () => Promise.resolve(consent), () => assert.fail('emitted')), PolicyDenied);
    await assert.rejects(collector.use(f.context, path, [item], 'export', new AbortController().signal, () => assert.fail('readout')),
      (error: unknown) => error instanceof EvidenceFailure && error.code === 'evidence_denied');
    assert.deepEqual(f.decisions, Array.from({ length: 2 }, () => ({ outcome: 'deny', operation: 'evidence.export', value: code })));
  }
});

void test('authorized evidence reports missing and invalid registrations before the reader runs', async t => {
  const f = await harness(cli, { grant: true });
  const item = { scope: gogo, brain: 'brain', ref: evidence };
  const invalid = { binding: { path, evidence: item, adapterId: '', read: null, export: null,
    origin: { kind: 'source' as const, locator: 'fixture', sourceRevision: 'r1' } },
    reader: { observe: () => assert.fail('invalid registration observed'), read: () => assert.fail('invalid registration read') } };
  for (const [registration, code] of [[undefined, 'missing_evidence'], [invalid, 'invalid_evidence_metadata']] as const) {
    const receipts: string[] = [];
    const collector = new ContextCollector(f.principals.transactions, { read: 'reason', export: 'verify' },
      () => Promise.resolve(registration), receipt => receipts.push(receipt.code), f.policy);
    await assert.rejects(collector.use(f.context, path, [item], 'citation', t.signal, () => assert.fail('readout')), { code });
    assert.deepEqual(receipts, [code]);
  }
});

void test('cancelling a batch during authorization stops the next evidence resolution', async () => {
  const f = await harness(cli, { grant: true });
  const item = { scope: gogo, brain: 'brain', ref: evidence };
  const cancel = new AbortController();
  let resolved = 0;
  const collector = new ContextCollector(f.principals.transactions, { read: 'reason', export: 'verify' },
    () => {
      resolved++;
      cancel.abort(new Error('cancel evidence'));
      return Promise.resolve({ binding: { path, evidence: item, adapterId: 'fixture', read: null, export: null,
        origin: { kind: 'source', locator: 'fixture', sourceRevision: 'r1' } },
        reader: { observe: () => assert.fail('cancelled evidence observed'), read: () => assert.fail('cancelled evidence read') } });
    }, () => assert.fail('cancellation recorded as a denial'), f.policy);
  await assert.rejects(collector.use(f.context, path, [item, item], 'citation', cancel.signal, () => assert.fail('readout')), /cancel evidence/);
  assert.equal(resolved, 1);
});

void test('S4a evidence read gate precedes the reader and the export grant exposes only the exact evidence', async () => {
  const bytes = Buffer.from('s4a permitted evidence');
  const digest = sha256(bytes);
  const item = { scope: gogo, brain: 'brain', ref: { ...evidence, digest } };
  const origin = { kind: 'source' as const, locator: 'fixture', sourceRevision: 'source-revision' };
  let reads = 0;
  const resolve = registeredEvidence([{ binding: { path, evidence: item, origin, adapterId: 's4a-adapter', read: null, export: null }, reader: {
    observe: () => Promise.resolve({ origin, collector: 's4a-collector', collectedAt: '2026-11-20T00:00:00Z',
      freshUntil: '2026-11-22T00:00:00Z', corpusRevision: 'corpus-revision', brainAclRevision: digest, contentDigest: digest,
      lineage: [{ scope: gogo, brain: item.brain, documentId: 'document', documentRevision: 1, documentAclRevision: 1,
        sourceId: 'source', sourceRevision: origin.sourceRevision, sourceAclRevision: 1, documentDigest: digest, sourceDigest: digest }],
    }),
    read: () => { reads++; return Promise.resolve(bytes); },
  } }]);
  const denied = await harness();
  const allowed = await harness(cli, { grant: true, exportAllowed: true });
  const collector = (f: typeof denied) => new ContextCollector(f.principals.transactions, { read: 'reason', export: 'verify' },
    resolve, () => {}, f.policy, () => Promise.resolve(true), () => Date.parse('2026-11-21T00:00:00Z'));
  const signal = new AbortController().signal;
  await assert.rejects(new BrainQueries(denied.policy).documents(denied.context, 'reason', gogo, 'brain'), PolicyDenied);
  await assert.rejects(collector(denied).use(denied.context, path, [item], 'assembly', signal, () => assert.fail('ungranted readout')), EvidenceFailure);
  assert.equal(reads, 0);
  assert.deepEqual(denied.decisions, Array.from({ length: 2 }, () => ({ outcome: 'deny', operation: 'evidence.read', value: 'grant_invalid_or_expired' })));
  const collected = await collector(allowed).use(allowed.context, path, [item], 'export', signal, result => result.map(entry => entry.ref));
  assert.equal(reads, 1);
  assert.deepEqual(collected, [item.ref]);
  assert.deepEqual(allowed.decisions, [{ outcome: 'allow', operation: 'evidence.export', value: { kind: 'read' } }]);
});

void test('BrainQueries.documents records malformed query denials before grant lookup or document SQL', async t => {
  for (const [label, purpose, scope] of [
    ['scope', 'reason', { ...gogo, productId: '' }],
    ['purpose', 'invalid purpose', gogo],
  ] as const) {
    await t.test(label, async t => {
      let documentQueries = 0;
      const f = await harness(cli, { grant: true, query: statement => {
        if (statement.includes('FROM v2.documents')) documentQueries++;
        return undefined;
      } });
      const grant = t.mock.method(f.policy, 'grant');
      await assert.rejects(new BrainQueries(f.policy).documents(f.context, purpose, scope, 'brain'), PolicyDenied);
      assert.deepEqual(f.decisions, [{ outcome: 'deny', operation: 'evidence.read', value: 'invalid_policy_request' }]);
      assert.deepEqual({ grantCalls: grant.mock.callCount(), documentQueries }, { grantCalls: 0, documentQueries: 0 });
    });
  }
});

void test('BrainQueries.documents preserves authorized shared reads', async t => {
  const brainId = 'shared-brain';
  const queries: (readonly unknown[])[] = [];
  const f = await harness(cli, { grant: true, query: (statement, args) => {
    if (!statement.includes('FROM v2.documents')) return undefined;
    queries.push(args);
    return [];
  } });
  const grant = t.mock.method(f.policy, 'grant');
  assert.deepEqual(await new BrainQueries(f.policy).documents(f.context, 'verify', productB, brainId), []);
  assert.equal(grant.mock.callCount(), 1);
  assert.deepEqual(grant.mock.calls[0]?.arguments[1].resource, { scope: productB, kind: 'brain', resourceId: brainId });
  assert.deepEqual(queries, [[scopeKey(productB), brainId]]);
});

void test('BrainQueries.export rejects malformed input before resolving the grant', async t => {
  for (const [label, purpose, scope, brain, document] of [
    ['scope', 'verify', { ...gogo, productId: '' }, 'brain', undefined],
    ['purpose', 'invalid purpose', gogo, 'brain', undefined],
    ['brain selector', 'verify', gogo, '', 'document'],
    ['document selector', 'verify', gogo, 'brain', ''],
  ] as const) {
    await t.test(label, async t => {
      const f = await harness(cli, { grant: true, exportAllowed: true, query: statement => {
        if (statement.includes('FROM v2.documents')) assert.fail('queried document SQL');
        return undefined;
      } });
      const grant = t.mock.method(f.policy, 'grant');
      await assert.rejects(new BrainQueries(f.policy).export(f.context, purpose, scope, brain,
        () => assert.fail('checked consent'), () => assert.fail('emitted'), document), PolicyDenied);
      assert.equal(grant.mock.callCount(), 0);
      assert.deepEqual(f.decisions, [{ outcome: 'deny', operation: 'evidence.export', value: 'invalid_policy_request' }]);
    });
  }
});

void test('Goal artifact collector consumes Company evidence with a matching Brain grant', async () => {
  const scope = { version: 1, kind: 'organization', organizationId: gogo.organizationId } as const;
  const bytes = Buffer.from('Company evidence');
  const contentDigest = sha256(bytes);
  const item = { scope, brain: 'company-brain', ref: { ...evidence, digest: contentDigest } };
  const origin = { kind: 'source', locator: 'company-fixture', sourceRevision: 'company-revision' };
  const source = { version: 1, scope, brainId: item.brain, sourceId: 'company-source', sourceRevision: origin.sourceRevision,
    digest: contentDigest, aclRevision: 1, collectorPrincipalId: 'company-owner', observedAt: '2026-01-01T00:00:00Z' };
  const f = await harness(cli, { grant: true, query: statement => {
    if (statement.includes('SELECT b.origin')) return [{ origin }];
    if (statement.includes('v2.evidence_grant')) return [{ allowed: true }];
    if (statement.includes('SELECT d.body')) return [{ body: { version: 1, scope, brainId: item.brain,
      documentId: 'company-doc', digest: contentDigest, classification: 'private', source, freshUntil: '2999-01-01T00:00:00Z' },
    document_revision: '1', acl_revision: '1', expires_at: new Date('2999-01-01T00:00:00Z'), source_digest: contentDigest }];
    if (statement.includes('SELECT key_id, ciphertext')) return [{ key_id: 'key', ciphertext: bytes }];
    return undefined;
  } });
  const collector = goalArtifactCollector(f.principals.transactions, () => Promise.resolve(bytes), {
    purposes: { read: 'reason', export: 'verify' }, receipt: () => {}, policy: f.policy,
    recovery: { pool: emptyGoalIntake.pool, origin: () => assert.fail() },
  });
  const collected = await collector.use(f.context, path, [item], 'assembly', new AbortController().signal, result => result);
  assert.deepEqual(collected.map(value => value.bytes), [bytes]);
});

void test('Company evidence skips an expired or revoked Brain grant and still requires a live document grant', async () => {
  const bytes = Buffer.from('Company document');
  const ref = { ...evidence, digest: sha256(bytes) };
  const item = { scope: organization, brain: 'company-brain', ref };
  const origin = { kind: 'source', locator: 'company-fixture', sourceRevision: 'company-revision' };
  const future = '2999-01-01T00:00:00Z';
  const source = { version: 1, scope: organization, brainId: item.brain, sourceId: 'company-source',
    sourceRevision: origin.sourceRevision, digest: ref.digest, aclRevision: 1,
    collectorPrincipalId: 'company-owner', observedAt: '2026-01-01T00:00:00Z' };
  const document = { version: 1, scope: organization, brainId: item.brain, documentId: 'company-doc',
    digest: ref.digest, classification: 'private', source, freshUntil: future };
  const brain = { ...direct({ scope: organization, kind: 'brain', resourceId: item.brain }, 'reason', 'read', false, cli),
    grantId: 'expired-brain', expiresAt: '2026-01-01T00:00:00Z' };
  const doc = { ...direct({ scope: organization, kind: 'document', resourceId: document.documentId }, 'reason', 'read', false, cli),
    grantId: 'document-grant' };
  let decrypts = 0;
  let activeDocument = true;
  let revokeOnGate = false;
  const f = await harness(cli, { query(statement, args) {
    if (statement.includes('v2.policy_caller_grants')) {
      if (args[1] === doc.grantId && revokeOnGate) activeDocument = false;
      if (args[1] === doc.grantId) return activeDocument ? [{ body: doc }] : [];
      return args[1] === brain.grantId ? [{ body: brain }] : [];
    }
    if (statement.includes('v2.evidence_grant')) return [{ allowed: args[1] === doc.grantId && activeDocument }];
    if (statement.includes('SELECT d.document_id')) return [{ document_id: document.documentId, source_id: source.sourceId }];
    if (statement.includes('SELECT b.origin')) return [{ origin }];
    if (statement.includes('SELECT d.body')) return [{ body: document, document_revision: '1', acl_revision: '1',
      source_digest: ref.digest, expires_at: new Date(future) }];
    if (statement.includes('SELECT key_id, ciphertext')) return [{ key_id: 'key', ciphertext: bytes }];
  } });
  const collector = goalArtifactCollector(f.principals.transactions, () => { decrypts++; return Promise.resolve(bytes); }, {
    purposes: { read: 'reason', export: 'verify' }, receipt: () => {},
    policy: { gate: f.gate, grant: (_context, request) => {
      const grant = request.resource.kind === 'brain' ? brain : request.resource.kind === 'document' ? doc : undefined;
      return Promise.resolve(grant && { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });
    } },
    recovery: { pool: emptyGoalIntake.pool, origin: () => assert.fail() },
  });
  const read = () => collector.use(f.context, path, [item], 'citation', AbortSignal.timeout(5_000), entries => entries[0]?.bytes);
  assert.deepEqual(await read(), bytes);
  brain.expiresAt = future;
  assert.deepEqual(await read(), bytes, 'a revoked Brain grant also permits the live fallback');
  brain.expiresAt = '2026-01-01T00:00:00Z';
  doc.expiresAt = '2026-01-01T00:00:00Z';
  activeDocument = false;
  await assert.rejects(read(), /evidence_denied/);
  doc.expiresAt = future;
  activeDocument = true;
  revokeOnGate = true;
  await assert.rejects(read(), /evidence_denied/);
  assert.equal(decrypts, 1);
  assert.deepEqual(f.decisions.map(({ outcome }) => outcome), ['allow', 'allow', 'deny', 'deny']);
});

void test('owner cancels pending intake after manifest drift', async () => {
  let pending: string | null = null;
  let sequence = 0;
  let terminalPending = false;
  let saved: Record<string, unknown> | undefined;
  const goal = { version: 1, path, owner, phase: 'intake', objective: 'intake test', workflowSequence: 0, projectionLag: 0,
    createdAt: '2026-01-01T00:00:00Z', environmentId: fixtureDeployment.environmentId };
  const create = { ...command, kind: 'create_goal', goal };
  const bytes = Buffer.from('intake');
  const artifact = { evidence: { scope: gogo, brain: 'brain', ref: { ...evidence, digest: sha256(bytes) } },
    origin: { kind: 'source', locator: 'source', sourceRevision: 'rev' } as const, keyId: 'key', bytes, documents: [] };
  let appTransactions = 0;
  let duringSeal: () => Promise<void> = () => Promise.reject(new Error('intake_failed'));
  const intake = { resolve: () => Promise.resolve([artifact]), encryption: { seal: () => {
    assert.equal(appTransactions, 0, 'artifact provisioning must run outside the app transaction');
    return duringSeal().then(() => bytes);
  } }, pool: { end: () => Promise.resolve(), connect: () => Promise.resolve({ release() {}, query: (sql: string) =>
    Promise.resolve({ rows: sql.includes('AS lineage') ? [{ lineage: [] }] : [], rowCount: 1 }) }) } };
  const f = await harness(cli, { grant: true, intake, query(sql, args) {
    if (sql === 'BEGIN') appTransactions++;
    if (sql === 'COMMIT' || sql === 'ROLLBACK') appTransactions--;
    if (sql.includes('v2.policy_command_replay')) return [{ linked: true }];
    if (sql.includes('FROM v2.inbox')) return saved && args[1] === create.commandId ? [saved] : [];
    if (sql.includes('INSERT INTO v2.inbox') && args[2] === create.commandId) saved = inbox(create, args[7] as Event);
    if (sql.includes('SELECT owner_id,owner_actor')) return [{ owner_id: owner.principalId, owner_actor: owner.actorId }];
    if (sql.includes('SELECT clock_timestamp')) return [{ now: new Date() }];
    if (sql.includes('SET revision=$3')) {
      sequence = Number(args[3]);
      terminalPending = args[9] === true;
      return [{}];
    }
    if (sql.includes('SET intake_digest=$3')) { pending = String(args[2]); return [{}]; }
    if (sql.includes('SET intake_digest=NULL')) { pending = null; return [{}]; }
    if (sql.includes('SELECT * FROM v2.goal_heads')) return [{ revision: sequence, sequence, scope_epoch: cli.scopeEpoch,
      plan_id: null, admission_open: false, intake_digest: pending, workflow_terminal_pending: terminalPending }];
    if (sql.includes('AS environment')) return [{ environment: goal.environmentId }];
    return undefined;
  } });
  await assert.rejects(f.commands.execute(f.context, create), /intake_failed/);
  artifact.keyId = 'different-key';
  await assert.rejects(f.commands.execute(f.context, create), /incomplete_goal_intake/);
  assert.equal(await f.ingress.wake(f.context, path), 'pending');
  artifact.keyId = 'key';
  duringSeal = async () => {
    const cancelled = await f.commands.execute(f.context, { ...command, commandId: 'cancel-intake', eventId: 'cancel-intake',
      expectedRevision: 1, kind: 'goal_control', control: { kind: 'cancel', reason: evidence, confirmed: true } });
    assert.equal(cancelled.sequence, 2);
  };
  await assert.rejects(f.commands.execute(f.context, create), /goal_terminal/);
  assert.equal(pending, null);
  assert.equal(await f.ingress.wake(f.context, path), 'closed');
  assert.deepEqual(f.signals, []);
});

void test('#376 a bound pilot retry finishes committed intake before waking the same Goal', async () => {
  const runId = 'pilot-resume-intake';
  const target = { scope: gogo, goalId: 'g5-' + canonicalDigest({ scope: gogo, runId }) };
  const goal = { version: 1, path: target, owner, phase: 'intake', objective: 'pilot intake retry', workflowSequence: 0,
    projectionLag: 0, createdAt: '2026-01-01T00:00:00Z', environmentId: fixtureDeployment.environmentId };
  const created = { ...replayedEvent({ ...command, path: target }), sequence: 1 };
  const bytes = Buffer.from('pilot intake');
  const artifact = { evidence: { scope: gogo, brain: 'brain', ref: { ...evidence, digest: sha256(bytes) } },
    origin: { kind: 'source', locator: 'source', sourceRevision: 'rev' } as const, keyId: 'key', bytes, documents: [] };
  let pending: string | null = canonicalDigest([canonicalDigest({
    evidence: artifact.evidence, origin: artifact.origin, keyId: artifact.keyId, documents: [],
  })]);
  let seals = 0;
  let appTransactions = 0;
  const intake = { resolve: (_context: unknown, saved: unknown) => {
    assert.deepEqual(saved, goal);
    return Promise.resolve([artifact]);
  }, encryption: { seal: () => {
    assert.equal(appTransactions, 0);
    seals++;
    return Promise.resolve(bytes);
  } }, pool: { end: () => Promise.resolve(), connect: () => Promise.resolve({ release() {}, query: (sql: string) =>
    Promise.resolve({ rows: sql.includes('AS lineage') ? [{ lineage: [] }] : [], rowCount: 1 }) }) } };
  const f = await harness(cli, { grant: true, intake, query(sql, args) {
    if (sql === 'BEGIN') appTransactions++;
    if (sql === 'COMMIT' || sql === 'ROLLBACK') appTransactions--;
    if (sql.includes('to_regprocedure')) return [{ available: false }];
    if (sql.includes('v2.policy_command_replay')) return [{ linked: true }];
    if (sql.includes('SELECT b.goal_id, i.request_hash')) return [{ ...inbox(command, created), goal_id: target.goalId }];
    if (sql.includes('SELECT body FROM v2.goals')) return [{ body: goal }];
    if (sql.includes('FROM v2.outbox')) return [];
    if (sql.includes('SELECT * FROM v2.goal_heads') || sql.includes('SELECT h.* FROM v2.goal_heads')) {
      assert.deepEqual(args.slice(0, 2), [scopeKey(gogo), target.goalId]);
      return [{ revision: 1, sequence: 1, scope_epoch: cli.scopeEpoch, plan_id: null, admission_open: false, intake_digest: pending }];
    }
    if (sql.includes('SET intake_digest=NULL')) {
      assert.deepEqual(args, [scopeKey(gogo), target.goalId]);
      pending = null;
      return [{}];
    }
    if (sql.includes('AS environment')) return [{ environment: goal.environmentId }];
    return undefined;
  } });
  assert.equal(await f.ingress.wake(f.context, target, true), 'pending');
  const prepare = async () => {
    const event = await f.commands.bindLegacyPilotRequest(f.context, target, goal.environmentId, runId);
    return { event, delivery: await f.ingress.wake(f.context, event.path, true) };
  };
  assert.deepEqual(await prepare(), { event: created, delivery: 'sent' });
  assert.deepEqual(await prepare(), { event: created, delivery: 'sent' });
  assert.equal(seals, 1);
  assert.equal(pending, null);
  assert.ok(!f.writes.some(sql => sql.startsWith('INSERT INTO v2.request_bindings') || sql.startsWith('INSERT INTO v2.inbox')));
});

void test('#454 only legacy bind can link a create receipt using the successor grant', async () => {
  const runId = 'pilot-reissued-create';
  const target = { scope: gogo, goalId: 'g5-' + canonicalDigest({ scope: gogo, runId }) };
  const goal = { version: 1, path: target, owner, phase: 'intake', objective: 'Resume existing pilot', workflowSequence: 0,
    projectionLag: 0, createdAt: '2026-01-01T00:00:00Z', environmentId: fixtureDeployment.environmentId };
  const create = { ...command, path: target, kind: 'create_goal', goal };
  const created = { ...replayedEvent(create), sequence: 1 };
  const saved = { ...inbox(create, created), goal_id: target.goalId };
  let migrated = false;
  let exactMatch = true;
  const f = await harness(cli, { grant: true, query(sql, args) {
    if (sql.includes('to_regprocedure')) return [{ available: migrated }];
    if (sql.includes('v2.policy_legacy_create_replay') || sql.includes('v2.policy_command_replay')) {
      assert.equal(args[2], saved.request_hash);
      if (sql.includes('v2.policy_legacy_create_replay')) {
        assert.ok(migrated, 'legacy create replay requires migration 0088');
        return [{ linked: true }];
      }
      return [{ linked: exactMatch }];
    }
    if (sql.includes('FROM v2.inbox') || sql.includes('SELECT b.goal_id, i.request_hash')) return [saved];
    if (sql.includes('SELECT body FROM v2.goals')) return [{ body: goal }];
    if (sql.includes('SELECT * FROM v2.goal_heads')) return [{ revision: 1, sequence: 1, scope_epoch: cli.scopeEpoch,
      plan_id: null, admission_open: false }];
    if (sql.includes('AS environment')) return [{ environment: goal.environmentId }];
    return undefined;
  } });
  assert.deepEqual(await f.commands.bindLegacyPilotRequest(f.context, target, goal.environmentId, runId), created);
  exactMatch = false;
  await assert.rejects(f.commands.bindLegacyPilotRequest(f.context, target, goal.environmentId, runId),
    { code: 'policy_command_receipt_mismatch' });
  migrated = true;
  assert.deepEqual(await f.commands.bindLegacyPilotRequest(f.context, target, goal.environmentId, runId), created);
  await assert.rejects(f.commands.execute(f.context, create, goal.environmentId), { code: 'policy_command_receipt_mismatch' });
});

void test('production refuses to start without Goal intake or historical recovery', async t => {
  const f = await harness();
  await t.test('intake', () => {
    assert.throws(() => new Commands(f.principals.transactions, f.policy, undefined as never), /goal_artifact_intake_required/);
  });
  await t.test('recovery', () => {
    assert.throws(() => createProductionReasoning({ artifactAccess: {}, encryption: { open() {} } } as never),
      /goal_artifact_recovery_required/);
  });
});

void test('approved Goal recovery binds only an artifact matching the verified provenance', async () => {
  const bytes = Buffer.from('Previously approved evidence');
  const ref = { ...evidence, digest: sha256(bytes) };
  const item = { scope: gogo, brain: 'old-brain', ref };
  const origin = { kind: 'source', locator: 'old-source', sourceRevision: 'old-rev' } as const;
  const future = '2999-01-01T00:00:00Z';
  const document = { version: 1, scope: gogo, brainId: item.brain, documentId: 'old-doc', digest: ref.digest,
    classification: 'private', freshUntil: future,
    source: { version: 1, scope: gogo, brainId: item.brain, sourceId: 'old-source', sourceRevision: origin.sourceRevision,
      digest: ref.digest, aclRevision: 1, collectorPrincipalId: 'owner', observedAt: '2026-01-01T00:00:00Z' } };
  const documentRow = { body: document, document_revision: '1', acl_revision: '1', source_digest: ref.digest, expires_at: new Date(future) };
  let duringVerify = () => {};
  const decrypt = () => { duringVerify(); return Promise.resolve(bytes); };
  const signal = new AbortController().signal;
  const observed = await new ArtifactEvidenceReader(decrypt).observe({ context: cli, signal,
    binding: { path, evidence: item, origin, adapterId: 'goal-artifact', read: null, export: null },
    sql: { query: () => Promise.resolve({ rows: [documentRow], rowCount: 1 }) },
  });
  const manifest = provenanceManifest([{ ref, bytes, provenance: { ...observed, ownershipRoot: organization, brain: item.brain, ref } }]);
  const plan = planAuthority().plan;
  plan.evidence = [ref];
  plan.tasks = plan.tasks.map(task => ({ ...task, evidence: [ref] }));
  const lineage = [{ document_id: document.documentId }];
  let saved = false;
  let minted = false;
  let matches = false;
  let locked = false;
  let approvedRow: Record<string, unknown> = {};
  const pool: ConnectionPool = { end: () => Promise.resolve(), connect: () => Promise.resolve({ release() {},
    query(statement) {
      if (['BEGIN', 'COMMIT', 'ROLLBACK'].includes(statement)) locked = false;
      if (statement.includes('goal_heads') && statement.includes('FOR UPDATE')) {
        locked = true;
        return Promise.resolve({ rows: [{ goal_id: path.goalId }], rowCount: 1 });
      }
      if (statement.includes('v2.approvals')) {
        assert.ok(locked);
        return Promise.resolve({ rows: [approvedRow], rowCount: 1 });
      }
      if (statement.includes('INSERT INTO v2.artifacts')) minted = true;
      if (statement.includes('INSERT INTO v2.goal_evidence_bindings')) {
        assert.ok(locked);
        saved = true;
        return Promise.resolve({ rows: [], rowCount: 1 });
      }
      return Promise.resolve({ rows: statement.includes('AS lineage') ? [{ lineage }] : [], rowCount: 0 });
    },
  }) };
  const f = await harness(cli, { grant: true, query(statement) {
    if (statement.includes('SELECT b.origin')) return saved ? [{ origin }] : [];
    if (statement.includes('SELECT d.body')) return [documentRow];
    if (statement.includes('SELECT key_id, ciphertext')) return [{ key_id: 'key', ciphertext: bytes }];
    if (statement.includes('AS lineage')) return [{ lineage }];
    if (statement.includes('SELECT p.body AS plan')) {
      plan.planning.provenance = matches ? manifest : [{ ...manifest[0]!, provenanceDigest: sha256('different provenance') }];
      const digest = planDigest(plan);
      approvedRow = { plan, digest, approval: { version: 1, canonicalizationVersion: 1, path: plan.path, taskId: null, owner,
        approvalId: 'old-approval', authorization: { grantId: 'old-grant', revision: 1, revokeEpoch: 1 }, decision: 'approve',
        planDigest: digest, effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
        planRevision: plan.revision, scopeEpoch: plan.scopeEpoch, decidedAt: '2026-06-01T00:00:00Z', commandId: 'old-approve' } };
      return [approvedRow];
    }
    return undefined;
  } });
  const access = { purposes: { read: 'reason', export: 'verify' }, receipt: () => {}, policy: f.policy,
    recovery: { pool, origin: () => Promise.resolve(origin) } };
  const collector = goalArtifactCollector(f.principals.transactions, decrypt, access);
  const read = () => collector.use(f.context, path, [item], 'citation', signal, provenanceManifest);
  await assert.rejects(read(), /missing_evidence/);
  assert.equal(saved, false);
  matches = true;
  for (const change of [{ digest: sha256('successor') }, { approval: { decision: 'reject' } }]) {
    duringVerify = () => { approvedRow = { ...approvedRow, ...change }; };
    await assert.rejects(read(), /source_changed/);
    assert.equal(saved, false);
  }
  duringVerify = () => {};
  assert.deepEqual(await read(), manifest);
  assert.equal(saved, true);
  assert.equal(minted, false);
});

void test('readCheckpoint recovers existing evidence found only in its published clarification manifest', async () => {
  const encryption = new ArtifactEncryption(() => Promise.resolve(Buffer.alloc(32, 5)));
  const keyId = 'checkpoint-key';
  const future = '2999-01-01T00:00:00Z';
  const origin = { kind: 'source', locator: 'checkpoint-source', sourceRevision: 'checkpoint-rev' } as const;
  const artifacts = await Promise.all(['input', 'supplemental', 'sibling'].map(async name => {
    const bytes = Buffer.from(name);
    const ref = { evidenceId: name, revision: 1, digest: sha256(bytes) };
    const item = { scope: gogo, brain: 'checkpoint-brain', ref };
    const source = { version: 1, scope: gogo, brainId: item.brain, sourceId: name, sourceRevision: origin.sourceRevision,
      digest: ref.digest, aclRevision: 1, collectorPrincipalId: 'owner', observedAt: '2026-01-01T00:00:00Z' };
    const document = { version: 1, scope: gogo, brainId: item.brain, documentId: name, digest: ref.digest,
      classification: 'private', source, freshUntil: future };
    const row = { body: document, document_revision: '1', acl_revision: '1', source_digest: ref.digest, expires_at: new Date(future) };
    const ciphertext = await encryption.seal(keyId, bytes, { scope: gogo, brainId: item.brain, reference: ref });
    const observed = await new ArtifactEvidenceReader(encryption.open.bind(encryption)).observe({ context: cli,
      signal: AbortSignal.timeout(5_000), binding: { path, evidence: item, origin, adapterId: 'goal-artifact', read: null, export: null },
      sql: { query: () => Promise.resolve({ rows: [row], rowCount: 1 }) },
    });
    const manifest = provenanceManifest([{ ref, bytes, provenance: { ...observed, ownershipRoot: organization, brain: item.brain, ref } }]);
    return { item, manifest, ciphertext, row, lineage: [{ document_id: name }] };
  }));
  const [input, extra, sibling] = [artifacts[0]!, artifacts[1]!, artifacts[2]!];
  const record = Checkpoint.parse({
    version: 1, graph: GRAPH_VERSION, path, sequence: 4, invocation: 'legacy-invocation',
    args: { role: 'investigator', snapshot: { repositoryId: 'repo', commit: 'a'.repeat(40),
      files: [{ path: 'README.md', digest: evidence.digest }] }, input: input.item, evidence: [], grantEpoch: cli.scopeEpoch, previous: null },
    outcome: { kind: 'question', scratch: EMPTY_SCRATCH, reply: { kind: 'question', citations: [input.item.ref],
      question: { questionId: 'legacy-question', wording: 'Which option should we use?', options: [] } } },
    receipt: null, manifest: input.manifest,
    clarification: { recipient: owner, search: [extra.item, sibling.item],
      manifestDigest: canonicalDigest([...extra.manifest, ...sibling.manifest]) },
  });
  const ref = checkpointRef(record);
  const inputs = artifacts.map(entry => entry.item);
  const manifest = artifacts.flatMap(entry => entry.manifest);
  const metadata = { invocation: record.invocation, keyId, digest: ref.digest, inputs, manifest };
  const seal = (checkpointManifest: typeof manifest) => encryption.seal(keyId, Buffer.from(canonicalize(1, record)),
    contentBinding(path, record.sequence, 'checkpoint', record.invocation, ref.digest, canonicalDigest({ inputs, manifest: checkpointManifest })));
  const sealed = await seal(manifest);
  const bound = new Set<string>();
  let locked = false;
  let published = true;
  let liveExtra = true;
  let unpublishAtLock = false;
  let changePublication = false;
  let checkpointBody = ContentMetadata.parse(metadata);
  let checkpointCiphertext = sealed;
  const pool: ConnectionPool = { end: () => Promise.resolve(), connect: () => Promise.resolve({ release() {},
    query(statement, args = []) {
      if (['BEGIN', 'COMMIT', 'ROLLBACK'].includes(statement)) locked = false;
      if (statement.includes('goal_heads') && statement.includes('FOR UPDATE')) {
        locked = true;
        if (unpublishAtLock) published = false;
      }
      assert.doesNotMatch(statement, /INSERT INTO v2\.artifacts/);
      if (statement.includes('INSERT INTO v2.goal_evidence_bindings')) {
        assert.ok(locked);
        assert.notEqual(args[4], input.item.ref.evidenceId);
        bound.add(String(args[4]));
      }
      const artifact = artifacts.find(entry => entry.item.ref.evidenceId === args[4]);
      return Promise.resolve({ rows: statement.includes('AS lineage') && artifact ? [{ lineage: artifact.lineage }] : [], rowCount: 1 });
    },
  }) };
  const f = await harness(cli, { grant: true, query(statement, args) {
    const artifact = artifacts.find(entry => entry.item.ref.evidenceId === args[2] || entry.item.ref.evidenceId === args[4]);
    if (statement.includes('FROM v2.outbox')) return published && canonicalDigest(args[3]) === canonicalDigest(ref) ? [{}] : [];
    if (statement.includes('FROM v2.reasoning_turns')) return [{ body: checkpointBody }];
    if (statement.includes('FROM v2.reasoning_content')) return [{ ciphertext: checkpointCiphertext }];
    if (statement.includes('SELECT b.origin')) return artifact === input || bound.has(String(args[4])) ? [{ origin }] : [];
    if (statement.includes('SELECT p.body AS plan')) return [];
    if (statement.includes('AS lineage')) return artifact && liveExtra ? [{ lineage: artifact.lineage }] : [];
    if (statement.includes('SELECT d.body')) return artifact && (artifact === input || liveExtra) ? [artifact.row] : [];
    if (statement.includes('SELECT key_id, ciphertext')) {
      if (artifact === extra && changePublication) published = false;
      return artifact && (artifact === input || liveExtra) ? [{ key_id: keyId, ciphertext: artifact.ciphertext }] : [];
    }
  } });
  const collector = goalArtifactCollector(f.principals.transactions, encryption.open.bind(encryption), {
    purposes: { read: 'reason', export: 'verify' }, receipt: () => {}, policy: f.policy,
    recovery: { pool, origin: () => Promise.resolve(origin) },
  });
  const store = new ReasoningStore(f.principals.transactions, f.context, collector, encryption, keyId, f.commands);
  const read = () => store.readCheckpoint(path, ref, AbortSignal.timeout(5_000));
  assert.deepEqual(await read(), record);
  assert.deepEqual([...bound], ['supplemental', 'sibling']);

  bound.clear();
  checkpointBody = { ...metadata, digest: sha256('other checkpoint') };
  await assert.rejects(read(), /missing_evidence/);
  assert.equal(bound.size, 0);
  checkpointBody = { ...metadata, manifest: [...input.manifest, { ...extra.manifest[0]!, provenanceDigest: sha256('forged') }, ...sibling.manifest] };
  await assert.rejects(read(), /policy_unavailable/);
  assert.equal(bound.size, 0);
  checkpointCiphertext = await seal(checkpointBody.manifest);
  await assert.rejects(read(), /missing_evidence/);
  assert.equal(bound.size, 0);
  checkpointCiphertext = sealed;
  checkpointBody = metadata;
  liveExtra = false;
  await assert.rejects(read(), /missing_evidence/);
  assert.equal(bound.size, 0);
  liveExtra = true;
  changePublication = true;
  await assert.rejects(read(), /source_changed|missing_evidence/);
  assert.equal(bound.size, 0);
  changePublication = false;
  published = true;

  // Feed the archived checkpoint through the 0011 resealer and read its actual outputs.
  let fetched = false;
  await migrateReasoningContent({ query(statement, args = []) {
    const rows = statement.startsWith('FETCH') && !fetched ? [{ archived: record, path, scope_id: scopeKey(gogo),
      goal_id: path.goalId, sequence: record.sequence, stage: 'checkpoint' }] : [];
    if (rows.length) fetched = true;
    if (statement.startsWith('UPDATE v2.reasoning_turns SET invocation_id=$5,body=$6')) checkpointBody = ContentMetadata.parse(args[5]);
    if (statement.startsWith('INSERT INTO v2.reasoning_content')) {
      assert.ok(Buffer.isBuffer(args[5]));
      checkpointCiphertext = args[5];
    }
    return Promise.resolve({ rows, rowCount: rows.length });
  } }, { encryption, keyId: () => keyId });
  assert.deepEqual(checkpointBody.manifest, input.manifest);
  assert.equal(checkpointBody.decisionDigest, record.clarification!.manifestDigest);
  assert.deepEqual(await read(), record);
  assert.deepEqual([...bound], ['supplemental', 'sibling']);

  bound.clear();
  sibling.row.acl_revision = '2';
  await assert.rejects(read(), /source_changed/);
  assert.equal(bound.size, 0);
  sibling.row.acl_revision = '1';
  unpublishAtLock = true;
  await assert.rejects(read(), /source_changed|missing_evidence/);
  assert.equal(bound.size, 0);
});

const replayTime = '2026-11-21T00:00:00Z';
const expiresAt = '2300-01-01T00:00:00Z';

function replayedEvent(input: Pick<Event, 'path' | 'commandId' | 'eventId' | 'correlationId'>): Event {
  return { path: input.path, commandId: input.commandId, eventId: input.eventId, correlationId: input.correlationId,
    version: 1, kind: 'goal_phase', sequence: 3, scopeEpoch: cli.scopeEpoch, occurredAt: replayTime, reference: evidence };
}

function inbox(input: object, event: Event) {
  return { body: event, request_hash: canonicalDigest(input), actor_id: owner.actorId, principal_id: owner.principalId };
}

function planRows() {
  const { plan } = planAuthority();
  return [{ plan, digest: planDigest(plan), canonical_bytes: planBytes(plan), goal: {
    version: 1, path, owner, phase: 'intake', objective: 'S4a Goal fixture', workflowSequence: 0, projectionLag: 0,
    createdAt: '2026-01-01T00:00:00Z', environmentId: fixtureDeployment.environmentId,
  } }];
}

void test('G4S4A-F-02 a recorded decision replay needs its callback session, channel and grant', async () => {
  const live = planAuthority();
  const signed = { ...callback(live), expiresAt };
  const input = { ...command, expectedRevision: signed.expectedRevision, kind: 'record_decision', callback: signed };
  const event = replayedEvent(input);
  const grant = direct({ ...live.plan.path, kind: 'approval', taskId: null, resourceId: live.plan.path.planId },
    'owner-review', 'approve', false, cli);
  for (const [context, changedGrant, allowed] of [
    [cli, false, true], [cli, true, false], [replaySession(cli, path)(address), false, false],
    [createTrustedAdapter(() => ({ ...session(owner, gogo, 'owner'), sessionId: 'other-session' }))(null), false, false],
  ] as const) {
    const f = await harness(context, { grant: true, grantAction: 'approve', authority: {
      resolvePlanDigests: () => Promise.resolve({
        effectiveConfigDigest: live.effectiveConfigDigest, grantSnapshotDigest: live.grantSnapshotDigest, budgetPolicyDigest: live.budgetPolicyDigest,
      }),
      resolveDecision: (_context, _callback, resolved) => Promise.resolve({
        version: 1, live: resolved, expected: signed, approvalId: 'approve-1', commandId: input.commandId,
        authorization: { capability: { ...grant.capability, capabilityId: live.plan.approvalCapabilityId },
          grant: { grantId: changedGrant ? 'different-grant' : grant.grantId, revision: 1, revokeEpoch: 1 } },
        grants: { version: 1, now: replayTime, policyVersion: grant.policyVersion, denyWatermark: 0, replayedDenyWatermark: 0,
          revokedGrantIds: [], grants: [{ ...grant, capability: { ...grant.capability, capabilityId: live.plan.approvalCapabilityId } }] },
      }),
      resolveReplan: () => assert.fail('unexpected replan'),
    }, query: (sql) => {
      if (sql.includes('FROM v2.inbox')) return [inbox(input, event)];
      if (sql.includes('FROM v2.goal_heads')) return [{ revision: signed.expectedRevision + 1, sequence: event.sequence,
        scope_epoch: cli.scopeEpoch, plan_id: live.plan.path.planId, admission_open: false }];
      if (sql.includes('FROM v2.plan_versions')) return planRows();
      if (sql.includes('clock_timestamp')) return [{ now: new Date(replayTime) }];
      if (sql.includes('v2.policy_command_replay')) return [{ linked: true }];
      if (sql.includes('v2.record_policy_allow')) throw Object.assign(new Error('duplicate_policy_allow'), { code: '23505' });
    } });
    if (allowed) {
      assert.deepEqual(await f.commands.execute(f.context, input), event);
      assert.deepEqual(f.decisions, []);
    } else {
      await assert.rejects(f.commands.execute(f.context, input), PolicyDenied);
      assert.equal(f.decisions[0]?.outcome, 'deny');
    }
    assert.deepEqual(f.writes, []);
  }
});

void test('G4S4A-F-02 a consumed Owner review ticket still binds its session and Telegram topic', async () => {
  const input = { ...command, expectedRevision: 2, kind: 'respond_owner_review', reviewId: 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2',
    token: 'ABCDEF1234567890123456', planDigest: null, response: { kind: 'question', text: 'How?' } };
  const event = replayedEvent(input);
  const telegram = replaySession(cli, path)(address);
  const ticket = { reviewId: input.reviewId, owner, sessionId: telegram.sessionId, membershipEpoch: cli.scopeEpoch,
    scopeEpoch: cli.scopeEpoch, telegram: address, commandRevision: 2, expiresAt, plan: null, question: null, runApprovalId: null,
    buttons: [{ kind: 'question', token: input.token }] };
  for (const [context, currentTopic, replay, consumed, allowed] of [
    [telegram, true, true, true, true], [telegram, false, true, true, false], [cli, true, true, true, false],
    [telegram, false, false, false, false], [cli, true, false, false, false], [telegram, true, false, true, false],
  ] as const) {
    const f = await harness(context, { grant: true, grantAction: 'respond', authority: {
      reviewTelegramProduct: gogo, verifyReviewTopic: () => Promise.resolve(currentTopic),
      resolvePlanDigests: () => assert.fail('unexpected plan lookup'),
      resolveDecision: () => assert.fail('unexpected decision'),
      resolveReplan: () => assert.fail('unexpected replan'),
    }, query: sql => {
      if (sql.includes('FROM v2.inbox')) return replay ? [inbox(input, event)] : [];
      if (sql.includes('FROM v2.goal_heads')) return [{ revision: 3, sequence: 3, scope_epoch: cli.scopeEpoch,
        plan_id: null, admission_open: false }];
      if (sql.includes('FROM v2.owner_reviews')) return [{ body: ticket, consumed: consumed ? input.reviewId : null }];
      if (sql.includes('clock_timestamp')) return [{ now: new Date(replayTime) }];
      if (sql.includes('v2.policy_command_replay')) return [{ linked: true }];
      if (sql.includes('v2.record_policy_allow')) throw Object.assign(new Error('duplicate_policy_allow'), { code: '23505' });
    } });
    if (allowed) {
      assert.deepEqual(await f.commands.execute(f.context, input), event);
      assert.deepEqual(f.decisions, []);
    } else {
      await assert.rejects(f.commands.execute(f.context, input), PolicyDenied);
      assert.deepEqual(f.decisions, [{ outcome: 'deny', operation: 'owner_review.respond', value: 'policy_sql_recheck_denied' }]);
    }
    assert.deepEqual(f.writes, []);
  }
});

void test('G4S4A-F-03 replay uses the committed wait and requires an exact linked receipt', async () => {
  const input = { ...command, expectedRevision: 2, kind: 'goal_control',
    control: { kind: 'answer', wait: evidence, epoch: 2, answer: { ...evidence, evidenceId: 'answer' } } };
  const event = replayedEvent(input);
  const prior = { kind: 'handoff', epoch: 2, digest: canonicalDigest(evidence), deadlineMs: Date.parse(expiresAt),
    recipientDigest: canonicalDigest(owner) };
  const current = { ...prior, kind: 'question', epoch: 5 };
  for (const historicalOperation of ['goal.control.handoff_answer', 'goal.control.owner', undefined]) {
    const f = await harness(cli, { grant: true, grantAction: 'control', query: (sql, args) => {
      if (sql.includes('FROM v2.inbox')) return [inbox(input, event)];
      if (sql.includes('FROM v2.goal_heads')) return [{ revision: 5, sequence: 5, scope_epoch: cli.scopeEpoch,
        plan_id: null, admission_open: false, workflow_wait: current }];
      if (sql.includes('SELECT wait FROM v2.workflow_steps')) return [{ wait: prior }];
      if (sql.includes('v2.policy_command_replay')) {
        assert.deepEqual(args.slice(0, 4), [path.goalId, input.commandId, canonicalDigest(input), 'goal.control.handoff_answer']);
        return [{ linked: args[3] === historicalOperation }];
      }
      if (sql.includes('v2.record_policy_allow') && historicalOperation) {
        throw Object.assign(new Error('duplicate_policy_allow'), { code: '23505' });
      }
    } });
    if (historicalOperation === 'goal.control.handoff_answer') {
      assert.deepEqual(await f.commands.execute(f.context, input), event);
      assert.deepEqual(f.decisions, []);
    } else {
      await assert.rejects(f.commands.execute(f.context, input), PolicyDenied);
      assert.deepEqual(f.decisions, [{
        outcome: 'deny', operation: 'goal.control.handoff_answer', value: 'policy_command_receipt_mismatch',
      }]);
    }
    assert.deepEqual(f.writes, []);
  }
});

void test('G4S4A-F-04 production plan answer is fail-closed for the Owner and verifier worker', async () => {
  const { plan } = planAuthority();
  for (const [context, reason] of [[cli, 'policy_sql_recheck_denied'], [roleContext('service', 'worker'), 'channel_not_allowed']] as const) {
    const f = await harness(context, { grant: true, grantAction: 'answer', query: sql => sql.includes('FROM v2.goal_heads')
      ? [{ revision: 2, sequence: 2, scope_epoch: cli.scopeEpoch, plan_id: plan.path.planId, admission_open: false }] : undefined });
    await assert.rejects(f.commands.execute(f.context, { ...command, expectedRevision: 2, kind: 'answer_plan_question',
      reviewId: 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2', planDigest: planDigest(plan), answer: evidence }), PolicyDenied);
    assert.deepEqual(f.decisions, [{ outcome: 'deny', operation: 'plan.answer', value: reason }]);
    assert.deepEqual(f.writes, []);
  }
});

void test('G4S4A-F-05 verified evidence selects the Owner or worker operation', async () => {
  const { plan } = planAuthority();
  const service = roleContext('service', 'worker');
  for (const [kind, context, allowed] of [
    ['owner_constraint', cli, true], ['scope_change', cli, true], ['failed_verification', service, true],
    ['owner_constraint', service, false], ['failed_verification', cli, false],
  ] as const) {
    const f = await harness(context, { grant: true, grantAction: 'record', authority: {
      readReplanEvidence: () => Promise.resolve({ kind, path: plan.path, planDigest: planDigest(plan), source: evidence,
        taskIds: [plan.tasks[0]!.path.taskId] }),
      resolvePlanDigests: () => assert.fail('unexpected plan digests'),
      resolveDecision: () => assert.fail('unexpected decision'),
      resolveReplan: () => assert.fail('unexpected replan'),
    }, query: sql => {
      if (sql.includes('FROM v2.goal_heads')) return [{ revision: 2, sequence: 2, scope_epoch: cli.scopeEpoch,
        plan_id: plan.path.planId, admission_open: false }];
      if (sql.includes('FROM v2.plan_versions')) return planRows();
      if (sql.includes('clock_timestamp')) return [{ now: new Date(replayTime) }];
      if (sql.startsWith('INSERT INTO v2.replan_triggers') || sql.startsWith('UPDATE v2.goal_heads')) return [{}];
    } });
    const result = f.commands.execute(f.context, { ...command, expectedRevision: 2, kind: 'record_replan_evidence', source: evidence });
    if (allowed) {
      assert.equal((await result).kind, 'replan');
      assert.equal(f.writes.filter(sql => sql.startsWith('INSERT INTO v2.inbox')).length, 1);
    } else {
      await assert.rejects(result, PolicyDenied);
      assert.deepEqual(f.writes, []);
    }
    assert.deepEqual(f.decisions.map(({ outcome, operation }) => [outcome, operation]),
      [[allowed ? 'allow' : 'deny', kind === 'failed_verification' ? 'replan.record_evidence' : 'replan.record_owner_evidence']]);
  }
});

void test('Goal ingress and command entry points reject malformed payloads before processing', async t => {
  const f = await harness();
  const validCommand = { ...command, kind: 'goal_control', control: { kind: 'stop' } };
  const badCommand = { ...validCommand, kind: 'unknown_command' };
  const emit = () => assert.fail('invalid CLI arguments produced output');
  const cases = {
    submit: () => f.ingress.submit(f.context, badCommand),
    redrive: () => f.ingress.redrive(f.context, path, { ...parkedIncident, parkGeneration: -1 }),
    status: () => f.ingress.status(f.context, { ...path, goalId: '' }),
    cliCreate: () => f.ingress.operatorCli(f.context, ['create', JSON.stringify(badCommand)], emit),
    cliStatus: () => f.ingress.operatorCli(f.context, ['status', ''], emit),
    cliRedrive: () => f.ingress.operatorCli(f.context, ['redrive', path.goalId, 'not-a-uuid', '1'], emit),
    ordered: () => f.commands.ordered(f.context, validCommand, null),
    prepareReplan: () => f.commands.prepareReplan(f.context, badCommand),
  };
  for (const [name, call] of Object.entries(cases)) {
    await t.test(name, async () => {
      await assert.rejects(call, { name: 'ZodError' });
    });
  }
  assert.deepEqual(f.writes, []);
  assert.deepEqual(f.decisions, []);
  assert.deepEqual(f.signals, []);
});

// TGP-P1 (#574): the production composition polls one bot through the intake route and serves its bound Goal Topics in
// the same lane. GoalIngress.wake is real; Temporal records signalWithStart calls and Telegram is faked.
const productionLane = () => ({ production: { statusGrants: ['501'] } });
const lanes = (result: { dispositions: readonly { updateId: number; disposition: string }[] }) =>
  result.dispositions.map(({ updateId, disposition }) => [updateId, disposition]);
const goalStatus = (updateId: number, topicId: number, overrides: Record<string, unknown> = {}) =>
  intakeText(updateId, '/goal-status@ProjectBot', { message_thread_id: topicId, ...overrides });

void test('#574 TGP-P1 one production poll reads a bound Goal Topic and accepts a new Topic', async () => {
  const f = await telegramIntakeFixture(productionLane());
  await f.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 })]);
  const result = await f.run([goalStatus(2, 501), intakeText(3, 'Thêm regression test cho validation', { message_thread_id: 503 })]);
  assert.deepEqual(lanes(result), [[2, 'reply'], [3, 'reply']]);
  const status = result.dispositions[0]?.reply as { code: string; text: string } | undefined;
  assert.ok(status && status.code !== telegramIntakeGoalCreatedReply.code && status.text.length > 0);
  assert.deepEqual(f.sent().map(({ body }) => [body.message_thread_id, body.text]), [
    [501, telegramIntakeGoalCreatedReply.text], [501, status.text], [503, telegramIntakeGoalCreatedReply.text]]);
  assert.deepEqual([...f.committed().goals.keys()], [intakeGoal(501).goalId, intakeGoal(503).goalId]);
  assert.deepEqual(f.decisions.map(({ outcome, operation }) => [outcome, operation]), [['allow', 'goal.create'],
    ['allow', 'telegram.command.goal-status'], ['allow', 'goal.read'], ['allow', 'goal.read'], ['allow', 'goal.create']]);
  // One workflow per Goal, started with the Goal's own workflow ID; a relay pass finds both already notified.
  assert.deepEqual(await f.relay(), { checked: 2, woken: 0 });
  assert.deepEqual(f.starts.map(args => ((args as unknown[])[1] as { workflowId: string }).workflowId),
    [501, 503].map(topic => opaqueWorkflowId(workflowKey(fixtureDeployment.environmentId, intakeGoal(topic)))));
  assert.deepEqual([...f.committed().wakes], [[intakeGoal(501).goalId, 1], [intakeGoal(503).goalId, 1]]);
});

void test('#574 TGP-P1 a duplicate intake update and a later Topic message keep one Goal and one workflow', async () => {
  const f = await telegramIntakeFixture(productionLane());
  const request = intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 });
  await f.run([request]);
  const again = await f.run([request, intakeText(2, 'Thêm validation cho input', { message_thread_id: 501 })]);
  assert.deepEqual(lanes(again), [[1, 'reply'], [2, 'rejected']]);
  assert.equal(f.committed().goals.size, 1);
  assert.equal(f.grantCalls.length, 1);
  assert.equal(f.writes.filter(sql => sql.includes('INSERT INTO v2.goals')).length, 1);
  assert.equal(f.sent().length, 1);
  assert.equal(f.starts.length, 1);
});

void test('#574 TGP-P1 a Goal committed before its workflow started is started once by the relay', async () => {
  // The host stops right after the create commit: no wake, no ACK. The restarted lane relays it with no update at all.
  const stopped = await telegramIntakeFixture({ ...productionLane(), stopAfterCreate: true });
  const request = intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 });
  await assert.rejects(stopped.run([request]), /fixture_host_stopped/);
  assert.deepEqual([stopped.committed().goals.size, stopped.starts.length, stopped.sent().length], [1, 0, 0]);
  // The relay is not tied to a Telegram batch: it starts the Goal with no getUpdates at all.
  await stopped.relay();
  assert.equal(stopped.starts.length, 1);
  // Telegram redelivers the request later: the ACK is sent once and nothing starts again.
  assert.deepEqual(lanes(await stopped.run([request])), [[1, 'reply']]);
  await stopped.relay();
  assert.deepEqual([stopped.starts.length, stopped.sent().length, stopped.grantCalls.length], [1, 1, 1]);
  // Temporal is down when the create commits: the ACK is sent and the Goal stays behind its workflow until the relay.
  const down = await telegramIntakeFixture({ ...productionLane(), temporalDown: true });
  assert.deepEqual(lanes(await down.run([request])), [[1, 'reply']]);
  assert.deepEqual([down.starts.length, down.committed().wakes.size], [0, 0]);
  assert.deepEqual(await down.relay(), { checked: 1, woken: 0 });
  assert.equal(down.starts.length, 0, 'still down: nothing recorded as woken');
  down.revived();
  await down.relay();
  await down.relay();
  assert.equal(down.starts.length, 1);
  assert.deepEqual([...down.committed().wakes], [[intakeGoal(501).goalId, 1]]);
});

void test('#574 TGP-P1 a foreign sender, an unbound Topic, another chat and a callback write nothing', async () => {
  const f = await telegramIntakeFixture({ production: { statusGrants: [] } });
  await f.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 })]);
  const goals = f.goalWrites().length;
  const updates = [
    goalStatus(2, 501, { from: { id: 999, is_bot: false } }),
    goalStatus(3, 777),
    goalStatus(4, 501, { chat: { id: -9999 } }),
    { update_id: 5, callback_query: { id: 'cb', from: { id: Number(address.userId), is_bot: false }, data: 'approve',
      message: goalStatus(5, 501).message } },
    // The Owner in the bound Topic, but no provisioned grant covers this Goal's status: denied, recorded, no reply.
    goalStatus(6, 501),
    intakeText(7, 'Bot echo', { message_thread_id: 501, from: { id: Number(address.botId), is_bot: true } }),
  ];
  const result = await f.run(updates);
  assert.deepEqual(lanes(result), [[2, 'rejected'], [3, 'rejected'], [4, 'rejected'], [5, 'rejected'], [6, 'rejected'], [7, 'bot_origin']]);
  assert.equal(f.sent().length, 1, 'only the first ACK');
  assert.equal(f.goalWrites().length, goals);
  assert.equal(f.committed().goals.size, 1);
  assert.equal(f.starts.length, 1);
  assert.deepEqual(f.decisions.filter(({ operation }) => operation === 'telegram.command.goal-status').map(({ outcome }) => outcome), ['deny']);
  // A lost route stops the production lane before getUpdates.
  const lost = await telegramIntakeFixture({ ...productionLane(), routeRows: false });
  await assert.rejects(lost.run([intakeText(1, 'x')]), /telegram_host_route_lost/);
  assert.deepEqual(lost.requests, []);
});

void test('#574 TGP-P1 the relay starts a committed Goal while getUpdates keeps failing', async () => {
  const f = await telegramIntakeFixture({ ...productionLane(), temporalDown: true });
  await f.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 })]);
  assert.equal(f.starts.length, 0);
  f.revived();
  // Telegram is unreachable from here on; the relay needs no poll and no Bot API call.
  assert.deepEqual(await f.relay(), { checked: 1, woken: 1 });
  assert.deepEqual(f.starts.map(args => ((args as unknown[])[1] as { workflowId: string }).workflowId),
    [opaqueWorkflowId(workflowKey(fixtureDeployment.environmentId, intakeGoal(501)))]);
});

void test('#574 TGP-P1 goal-status follows live provisioning: granted later, refused after removal', async () => {
  const provisioning = { statusGrants: [] as string[] };
  const f = await telegramIntakeFixture({ production: provisioning });
  await f.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 })]);
  assert.deepEqual(lanes(await f.run([goalStatus(2, 501)])), [[2, 'rejected']]);
  // Provisioning grants the new Goal's status read; the running lane picks it up with no restart.
  provisioning.statusGrants.push('501');
  const granted = await f.run([goalStatus(3, 501)]);
  assert.deepEqual(lanes(granted), [[3, 'reply']]);
  const reply = granted.dispositions[0]?.reply as { code: string; text: string };
  assert.equal(reply.code, 'telegram_command_goal_status');
  const sentStatus = f.sent().at(-1)?.body;
  assert.equal(sentStatus?.message_thread_id, 501);
  assert.equal(sentStatus?.text, reply.text);
  assert.deepEqual(reply.text.split('\n').slice(0, 2), ['Goal: ' + intakeGoal(501).goalId, 'Giai đoạn: intake']);
  // Provisioning removes it again: the next read is refused and nothing is sent.
  provisioning.statusGrants.length = 0;
  const sent = f.sent().length;
  assert.deepEqual(lanes(await f.run([goalStatus(4, 501)])), [[4, 'rejected']]);
  assert.equal(f.sent().length, sent);
  assert.deepEqual(f.decisions.filter(({ operation }) => operation === 'telegram.command.goal-status').map(({ outcome }) => outcome),
    ['deny', 'allow', 'deny']);
});

void test('#574 TGP-P1 a review attached to an intake binding keeps its Goal Topic while new Topics are accepted', async () => {
  const f = await telegramIntakeFixture({ ...productionLane(), temporalDown: true });
  await f.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 })]);
  // P2 attaches the first review to the same binding row: the Topic still belongs to its Goal.
  f.attachReview('501', 'GoGo-BE#907');
  const result = await f.run([goalStatus(2, 501), intakeText(3, 'Thêm regression test cho validation', { message_thread_id: 503 })]);
  assert.deepEqual(lanes(result), [[2, 'reply'], [3, 'reply']]);
  assert.deepEqual([...f.committed().goals.keys()], [intakeGoal(501).goalId, intakeGoal(503).goalId]);
  // The relay keeps serving the rotated Goal too.
  f.revived();
  assert.deepEqual(await f.relay(), { checked: 2, woken: 2 });
  assert.deepEqual(await f.relay(), { checked: 2, woken: 0 });
});

void test('#574 TGP-P1 a bound reply is not sent when the binding is revoked or the gate closes before the send', async () => {
  // Revoked while the status read is authorized: the update is refused under the send fence and nothing is sent.
  const provisioning: ProductionProvisioning = { statusGrants: ['501'] };
  const f = await telegramIntakeFixture({ production: provisioning });
  await f.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 })]);
  const sent = f.sent().length;
  provisioning.onRead = () => f.revokeTopic('501');
  assert.deepEqual(lanes(await f.run([goalStatus(2, 501)])), [[2, 'rejected']]);
  assert.equal(f.sent().length, sent);
  // The Owner closes the gate while the read is authorized: the poll stops under the send fence with nothing
  // recorded or sent; after the gate reopens the redelivered update is answered once.
  const gated: ProductionProvisioning = { statusGrants: ['501'] };
  const h = await telegramIntakeFixture({ production: gated });
  await h.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 })]);
  const before = h.sent().length;
  gated.onRead = () => { gated.gateOpen = false; };
  await assert.rejects(h.run([goalStatus(2, 501)]), /telegram_gate_closed/);
  assert.equal(h.sent().length, before);
  delete gated.onRead;
  gated.gateOpen = true;
  assert.deepEqual(lanes(await h.run([goalStatus(2, 501)])), [[2, 'reply']]);
  assert.equal(h.sent().length, before + 1);
});

void test('#574 TGP-P1 the send fence rechecks the binding and the gate after the pending receipt commits', async () => {
  // Revoked after the first transaction reserved the send: the second transaction finds no binding and sends nothing.
  const revoked: ProductionProvisioning = { statusGrants: ['501'] };
  const f = await telegramIntakeFixture({ production: revoked });
  await f.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 })]);
  const sent = f.sent().length;
  revoked.onReplyPending = () => { delete revoked.onReplyPending; f.revokeTopic('501'); };
  assert.deepEqual(lanes(await f.run([goalStatus(2, 501)])), [[2, 'blocked_before_send']]);
  assert.equal(f.sent().length, sent);
  // The gate closes in the same window: the poll stops, nothing is sent, and redelivery reports the blocked attempt.
  const gated: ProductionProvisioning = { statusGrants: ['501'] };
  const g = await telegramIntakeFixture({ production: gated });
  await g.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 })]);
  const before = g.sent().length;
  gated.onReplyPending = () => { delete gated.onReplyPending; gated.gateOpen = false; };
  await assert.rejects(g.run([goalStatus(2, 501)]), /telegram_gate_closed/);
  assert.equal(g.sent().length, before);
  gated.gateOpen = true;
  assert.deepEqual(lanes(await g.run([goalStatus(2, 501)])), [[2, 'blocked_before_send']]);
  assert.equal(g.sent().length, before, 'a blocked send is never retried');
});

void test('#574 TGP-P1 a bound reply whose send fails is not retried on redelivery', async () => {
  const provisioning: ProductionProvisioning = { statusGrants: ['501'] };
  const f = await telegramIntakeFixture({ production: provisioning });
  await f.run([intakeText(1, '/goal-new@ProjectBot Thêm validation cho input', { message_thread_id: 501 })]);
  const before = f.sent().length;
  provisioning.failSend = true;
  assert.deepEqual(lanes(await f.run([goalStatus(2, 501)])), [[2, 'reply_pending']]);
  assert.equal(f.sent().length, before + 1, 'one attempt');
  // Telegram redelivers the same update: the ledger row is the receipt, so no second send.
  assert.deepEqual(lanes(await f.run([goalStatus(2, 501)])), [[2, 'reply_pending']]);
  assert.equal(f.sent().length, before + 1);
});

void test('#574 a gate closed after create ACK reservation suppresses that ACK on redelivery', async () => {
  const production: ProductionProvisioning = { statusGrants: [], closeAfterSending: true };
  const f = await telegramIntakeFixture({ production });
  const batch = [intakeText(1, 'Fix validation', { message_thread_id: 501 })];
  await assert.rejects(f.run(batch), /telegram_gate_closed/);
  production.gateOpen = true;
  assert.deepEqual(lanes(await f.run(batch)), [[1, 'rejected']]);
  assert.deepEqual([f.sent().length, f.committed().goals.size, f.grantCalls.length], [0, 1, 1]);
});

void test('#574 a Telegram refusal finalizes the pending attempt without reporting a reply', async () => {
  const production: ProductionProvisioning = { statusGrants: ['501'] };
  const f = await telegramIntakeFixture({ production });
  await f.run([intakeText(1, 'Fix validation', { message_thread_id: 501 })]);
  production.rejectSend = true;
  const batch = [goalStatus(2, 501)];
  for (let pass = 0; pass < 2; pass++) assert.deepEqual(lanes(await f.run(batch)), [[2, 'send_rejected']]);
  assert.equal(f.sent().length, 2);
});

void test('#574 a crash after the pending receipt commits leaves redelivery unconfirmed', async () => {
  const production: ProductionProvisioning = { statusGrants: ['501'] };
  const f = await telegramIntakeFixture({ production });
  await f.run([intakeText(1, 'Fix validation', { message_thread_id: 501 })]);
  production.onReplyPending = () => { throw Object.assign(new Error('fixture_host_stopped'), { afterCommit: true }); };
  const batch = [goalStatus(2, 501)];
  await assert.rejects(f.run(batch), /fixture_host_stopped/);
  assert.deepEqual(lanes(await f.run(batch)), [[2, 'reply_pending']]);
  assert.equal(f.sent().length, 1);
});

void test('#574 a lost final receipt after a confirmed ACK leaves redelivery pending', async () => {
  const production: ProductionProvisioning = { statusGrants: ['501'], failReplyReceipt: true };
  const f = await telegramIntakeFixture({ production });
  await f.run([intakeText(1, 'Fix validation', { message_thread_id: 501 })]);
  const batch = [goalStatus(2, 501)];
  await assert.rejects(f.run(batch), /fixture_receipt_write_failed/);
  assert.equal(f.sent().length, 2);
  assert.deepEqual(lanes(await f.run(batch)), [[2, 'reply_pending']]);
  assert.equal(f.sent().length, 2);
});

void test('#574 rotating the review after reservation blocks a stale intake projection', async () => {
  const production: ProductionProvisioning = { statusGrants: ['501'] };
  const f = await telegramIntakeFixture({ production });
  await f.run([intakeText(1, 'Fix validation', { message_thread_id: 501 })]);
  production.onReplyPending = () => f.attachReview('501', 'GoGo-BE#907');
  const batch = [goalStatus(2, 501)];
  for (let pass = 0; pass < 2; pass++) assert.deepEqual(lanes(await f.run(batch)), [[2, 'blocked_before_send']]);
  assert.equal(f.sent().length, 1);
});

void test('#574 removing the Goal read grant after reservation blocks delivery', async () => {
  const production: ProductionProvisioning = { statusGrants: ['501'] };
  const f = await telegramIntakeFixture({ production });
  await f.run([intakeText(1, 'Fix validation', { message_thread_id: 501 })]);
  production.onReplyPending = () => { production.statusGrants.length = 0; };
  assert.deepEqual(lanes(await f.run([goalStatus(2, 501)])), [[2, 'blocked_before_send']]);
  assert.equal(f.decisions.at(-1)?.operation, 'goal.read');
  assert.equal(f.decisions.at(-1)?.outcome, 'deny');
  assert.equal(f.sent().length, 1);
});
