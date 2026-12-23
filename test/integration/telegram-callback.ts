import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { telegramOnce } from '../../src/entry/telegram.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { TelegramAddress, TenantContext } from '../../src/contracts/identity.ts';
import { RolePolicySchema, rolePolicyDigest, TELEGRAM_CALLBACK_REGISTRY } from '../../src/contracts/policy.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { TELEGRAM_DECISION_KINDS } from '../../src/persistence/telegram-callback.ts';
import { telegramReviewCommandId } from '../../src/persistence/telegram-poll.ts';
import { OwnerReview } from '../../src/planning/review-ingress.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { address, v1ReviewCallback, v1ReviewCommand, v1ReviewRef } from '../fixtures/telegram-review.ts';
import { fixtureDeployment, fixturePolicyDigest, provision, storeGrant } from './pg-fixture.ts';
import { seedTelegramBinding, seedTelegramPollOperator, seedTelegramReviewGrants } from './telegram-long-poll.ts';

// #356: the versioned registry that adds the Telegram write. The fixture deployment keeps its own digest; each
// `telegram once` below runs with the deployment row pinned to this one, as a commissioned host would.
export const callbackDeployment = { environmentId: fixtureDeployment.environmentId, rolePolicy: RolePolicySchema.parse({
  version: 1, policyId: fixtureDeployment.rolePolicy.policyId, registry: 'telegram-callback-v1', operations: TELEGRAM_CALLBACK_REGISTRY }) };
const callbackDigest = rolePolicyDigest(callbackDeployment.rolePolicy);

export type CallbackScenario = 'approve' | 'reject' | 'changes' | 'run' | 'negatives';

export async function telegramCallbackCases(t: TestContext, scenario: CallbackScenario, fixture: {
  admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority; owner: TenantContext; telegram: TenantContext;
  target: GoalPath; candidate: PlanVersion; policy: CommandAuthority; reviews: OwnerReview;
  project(sequence: number): Promise<unknown>;
  replan(revision: number): Promise<void>;
  execution(status: 'eligible' | 'queued'): void;
  readRows(table: 'approvals' | 'owner_replan_requests' | 'owner_review_responses'): Promise<unknown[]>;
}) {
  const { admin, app, journal, owner, telegram, target, candidate, policy, reviews } = fixture;
  const keys = [scopeKey(target.scope), target.goalId];
  const prefix = target.goalId + '/';
  await provision(admin, async sql => {
    await seedTelegramPollOperator(sql, owner);
    await seedTelegramBinding(sql, 'topic-301', target, v1ReviewRef);
  });
  await seedTelegramReviewGrants(admin, target, candidate, owner, target.goalId);
  const approval = { ...candidate.path, kind: 'approval', taskId: null, resourceId: candidate.path.planId } as const;
  await provision(admin, async sql => {
    for (const [operation, action, resource] of [
      ['telegram.command.goal-reject', 'reject', goalResource(target)],
      ['telegram.command.goal-request-changes', 'request_changes', goalResource(target)],
      ['telegram.command.goal-run', 'run', goalResource(target)],
      ['owner_review.respond_telegram', 'respond', approval],
    ] as const) {
      await storeGrant(sql, { version: 1, kind: 'direct', grantId: prefix + operation, revision: 1, revokeEpoch: 0,
        policyVersion: 'policy-1', grantor: owner.principal.subject, grantee: owner.principal.subject, granteeScope: target.scope,
        capability: { version: 1, capabilityId: target.goalId, action, resource, purpose: 'owner-review', exportAllowed: false },
        issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z', delegationAllowed: false }, owner);
    }
  });
  const grants: string[] = [];
  const sent: { text: string; reply_markup?: unknown; messageId: number }[] = [];
  let messageId = 500;
  const pin = (digest: string) => withConnection(admin, sql => sql.query(
    'UPDATE v2.deployment SET policy_digest=$1 WHERE environment_id=$2', [digest, fixtureDeployment.environmentId]));
  const run = async (...updates: unknown[]) => {
    await pin(callbackDigest);
    try {
      return await telegramOnce({ pool: app, journal, deployment: { ...callbackDeployment, telegramProduct: candidate.path.scope },
        bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
        senderSessionId: telegram.sessionId, reportOwner: address,
        pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' },
        authority: policy, intake: emptyGoalIntake, transportForBot: () => request => {
          if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: updates } });
          sent.push({ ...request.body, messageId: ++messageId });
          return Promise.resolve({ status: 200, body: { ok: true, result: { message_id: messageId } } });
        },
        grant: (_context, { operation }) => {
          grants.push(operation);
          return Promise.resolve({ grantId: prefix + operation, revision: 1, revokeEpoch: 0 });
        },
      });
    } finally {
      await pin(fixturePolicyDigest);
    }
  };
  const callback = (data: string, update_id: number, from = v1ReviewCallback.callback_query.from,
    chat = v1ReviewCallback.callback_query.message) => ({ update_id, callback_query: {
    ...v1ReviewCallback.callback_query, from, data, message: chat } });
  const reply = (replyTo: number, text: string, update_id: number) => ({ update_id, message: {
    ...v1ReviewCommand.message, message_id: 9000 + update_id, text,
    reply_to_message: { message_id: replyTo, from: { id: Number(address.botId), is_bot: true } } } });
  type Effects = { inbox: number; responses: number; approvals: number; triggers: number; prompts: number };
  const effects = async (): Promise<Effects> => (await withConnection(admin, sql => sql.query(`SELECT
    (SELECT count(*)::int FROM v2.inbox WHERE scope_id=$1 AND goal_id=$2) AS inbox,
    (SELECT count(*)::int FROM v2.owner_review_responses WHERE scope_id=$1 AND goal_id=$2) AS responses,
    (SELECT count(*)::int FROM v2.approvals WHERE scope_id=$1 AND goal_id=$2) AS approvals,
    (SELECT count(*)::int FROM v2.replan_triggers WHERE scope_id=$1 AND goal_id=$2) AS triggers,
    (SELECT count(*)::int FROM v2.telegram_change_prompts WHERE scope_id=$1 AND goal_id=$2) AS prompts`, keys))).rows[0] as Effects;
  const card = await reviews.open(telegram, target);
  await fixture.project(card.status.revision);
  const button = (buttons: typeof card.buttons, kind: string) => buttons.find(b => b.kind === kind)?.callbackData
    ?? assert.fail('missing ' + kind);
  let offset = 1;
  const next = () => offset++;

  // Each rejected update leaves no domain effect and is recorded as `rejected`.
  async function rejected(label: string, update: (id: number) => unknown) {
    await t.test(label, async () => {
      const before = await effects();
      const id = next();
      const batch = await run(update(id));
      assert.deepEqual(batch.dispositions, [{ updateId: id, disposition: 'rejected', eventId: null }]);
      assert.deepEqual(await effects(), before);
    });
  }

  if (scenario === 'approve' || scenario === 'reject') {
    await t.test(`#356 ${scenario} button decides the whole plan through telegram once`, async () => {
      const id = next();
      const batch = await run(callback(button(card.buttons, scenario), id));
      const eventId = telegramReviewCommandId(address.botId, id);
      assert.deepEqual(batch.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
      assert.ok(grants.includes(`telegram.command.goal-${scenario}`));
      assert.ok(grants.includes('owner_review.respond_telegram'));
      assert.ok(!grants.includes('owner_review.respond'), 'the Telegram write is its own operation');
      const decisions = await withConnection(admin, sql => sql.query(`SELECT operation,channel,policy_digest FROM v2.policy_decisions
        WHERE scope_id=$1 AND goal_id=$2 AND command_id=$3 AND binding_kind='command' AND outcome='allow'`, [...keys, eventId]));
      assert.deepEqual(decisions.rows, [{ operation: 'owner_review.respond_telegram', channel: 'gogo_telegram', policy_digest: callbackDigest }]);
      assert.equal((await fixture.readRows('owner_review_responses')).length, 1);
      if (scenario === 'approve') assert.equal((await fixture.readRows('approvals')).length, 1);
      // Redelivery of the same update returns the same receipt and adds nothing.
      const before = await effects();
      const again = await run(callback(button(card.buttons, scenario), id));
      assert.deepEqual(again.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
      assert.deepEqual(await effects(), before);
    });
    await rejected(`#356 a second ${scenario} click on the answered card has no effect`,
      id => callback(button(card.buttons, scenario), id));
    return;
  }

  if (scenario === 'changes') {
    let promptMessage = 0;
    await t.test('#356 request_changes click opens one ForceReply prompt and decides nothing', async () => {
      const before = await effects();
      const id = next();
      const batch = await run(callback(button(card.buttons, 'request_changes'), id));
      const receipt = telegramReviewCommandId(address.botId, id);
      assert.deepEqual(batch.dispositions, [{ updateId: id, disposition: 'command', eventId: receipt }]);
      const prompts = sent.filter(body => canonicalDigest(body.reply_markup ?? null) === canonicalDigest({ force_reply: true }));
      assert.equal(prompts.length, 1, 'one ForceReply prompt is sent');
      promptMessage = prompts[0]!.messageId;
      assert.deepEqual(await effects(), { ...before, inbox: before.inbox + 1, prompts: 1 });
      const again = await run(callback(button(card.buttons, 'request_changes'), id));
      assert.deepEqual(again.dispositions, [{ updateId: id, disposition: 'command', eventId: receipt }]);
      assert.deepEqual((await effects()).prompts, 1);
      assert.equal(sent.filter(body => body.messageId === promptMessage).length, 1, 'redelivery sends no second prompt');
    });
    await rejected('#356 a second request_changes click on the same card opens no second prompt',
      id => callback(button(card.buttons, 'request_changes'), id));
    await rejected('#356 a reply to a message that is not the prompt has no effect', id => reply(promptMessage - 1, 'Split task A', id));
    await rejected('#356 a reply from another sender has no effect', id => {
      const update = reply(promptMessage, 'Split task A', id);
      return { ...update, message: { ...update.message, from: { id: Number(address.userId) + 1, is_bot: false } } };
    });
    await t.test('#356 a revoked binding blocks the click and the reply', async () => {
      await withConnection(admin, sql => sql.query('UPDATE v2.telegram_bindings SET active=false WHERE binding_id=$1', ['topic-301']));
      try {
        const before = await effects();
        const click = next();
        const answer = next();
        const batch = await run(callback(button(card.buttons, 'approve'), click), reply(promptMessage, 'Change it', answer));
        assert.deepEqual(batch.dispositions, [
          { updateId: click, disposition: 'rejected', eventId: null }, { updateId: answer, disposition: 'rejected', eventId: null }]);
        assert.deepEqual(await effects(), before);
      } finally {
        await withConnection(admin, sql => sql.query('UPDATE v2.telegram_bindings SET active=true WHERE binding_id=$1', ['topic-301']));
      }
    });
    await t.test('#356 the reply to the prompt requests changes once and starts one replan', async () => {
      const before = await effects();
      const id = next();
      const batch = await run(reply(promptMessage, 'Split task A into two reviewed steps', id));
      const eventId = telegramReviewCommandId(address.botId, id);
      assert.deepEqual(batch.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
      const after = await effects();
      assert.equal(after.responses, before.responses + 1);
      assert.equal(after.triggers, before.triggers + 1);
      // request_changes records one Owner constraint on the reviewed plan and moves the Goal to a material replan.
      const triggers = await withConnection(admin, sql => sql.query(`SELECT body->>'kind' AS kind, body->>'planDigest' AS digest
        FROM v2.replan_triggers WHERE scope_id=$1 AND goal_id=$2`, keys));
      assert.deepEqual(triggers.rows, [{ kind: 'owner_constraint', digest: card.confirmationDigest }]);
      const [response] = await fixture.readRows('owner_review_responses');
      assert.partialDeepStrictEqual(response, { body: { kind: 'request_changes', planDigest: card.confirmationDigest } });
      const again = await run(reply(promptMessage, 'Split task A into two reviewed steps', id));
      assert.deepEqual(again.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
      assert.deepEqual(await effects(), after);
    });
    await rejected('#356 a second reply to the answered prompt has no effect', id => reply(promptMessage, 'Again', id));
    return;
  }

  if (scenario === 'run') {
    await t.test('#356 Run button confirms an approved queued plan once', async () => {
      fixture.execution('queued');
      const approveId = next();
      const approved = await run(callback(button(card.buttons, 'approve'), approveId));
      assert.equal(approved.dispositions[0]?.disposition, 'command');
      fixture.execution('eligible');
      await fixture.project(card.status.revision + 1);
      const runCard = await reviews.open(telegram, target);
      await fixture.project(runCard.status.revision);
      const id = next();
      const before = await effects();
      const batch = await run(callback(button(runCard.buttons, 'run'), id));
      const eventId = telegramReviewCommandId(address.botId, id);
      assert.deepEqual(batch.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
      assert.equal((await effects()).responses, before.responses + 1);
      assert.equal((await fixture.readRows('approvals')).length, 1);
      const again = await run(callback(button(runCard.buttons, 'run'), id));
      assert.deepEqual(again.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
    });
    return;
  }

  // Negatives: every case leaves the domain untouched.
  const approve = button(card.buttons, 'approve');
  await rejected('#356 a click from a sender outside the binding has no effect',
    id => callback(approve, id, { id: Number(address.userId) + 1, is_bot: false }));
  await rejected('#356 a click from another Topic has no effect',
    id => callback(approve, id, undefined, { ...v1ReviewCallback.callback_query.message, message_thread_id: Number(address.topicId) + 1 }));
  const task = await reviews.open(telegram, target, candidate.tasks[0]!.path.taskId);
  await fixture.project(task.status.revision);
  assert.equal(task.taskId, candidate.tasks[0]!.path.taskId);
  const taskApprove = button(task.buttons, 'approve');
  await rejected('#356 a task ticket button cannot decide over Telegram', id => callback(taskApprove, id));
  await t.test('#356 a direct caller without poll authority cannot decide', async () => {
    const before = await effects();
    await pin(callbackDigest);
    try {
      const principals = new PrincipalBroker(app, journal, callbackDeployment, (sender: TelegramAddress) => Promise.resolve({
        channel: 'gogo_telegram' as const, externalId: sender.userId, sessionId: telegram.sessionId, telegram: sender }), candidate.path.scope);
      const context = await principals.resolve(address, candidate.path.scope);
      const direct = new OwnerReview(principals.transactions, { submit: () => Promise.reject(new Error('unexpected_submit')) }, {
        gate: new PolicyGate(principals, code => { throw new Error(code); }),
        grant: (_context, { operation }) => Promise.resolve({ grantId: prefix + operation, revision: 1, revokeEpoch: 0 }),
      }, policy, { decisions: TELEGRAM_DECISION_KINDS });
      const [reviewId = '', token = ''] = approve.split('.');
      await assert.rejects(direct.replayTelegram(context, target, 9001, { callbackData: [reviewId, token] }),
        (error: unknown) => error instanceof Error && /telegram_callback_required|owner_review_binding_mismatch/u.test(
          (error as { code?: string }).code ?? error.message));
    } finally {
      await pin(fixturePolicyDigest);
    }
    assert.deepEqual(await effects(), before);
  });
  await withConnection(admin, sql => sql.query(`UPDATE v2.owner_reviews SET body=jsonb_set(body,'{expiresAt}',to_jsonb($4::text))
    WHERE (scope_id,goal_id,review_id)=($1,$2,$3)`, [...keys, card.reviewId, '2000-01-01T00:00:00Z']));
  await rejected('#356 an expired ticket cannot decide', id => callback(approve, id));
  const live = await reviews.open(telegram, target);
  await fixture.project(live.status.revision);
  await fixture.replan(live.status.revision);
  await rejected('#356 a ticket for a changed plan cannot decide', id => callback(button(live.buttons, 'approve'), id));
}
