import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { telegramOnce } from '../../src/entry/telegram.ts';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import type { PlanVersion } from '../../src/contracts/domain.ts';
import type { TelegramAddress, TenantContext } from '../../src/contracts/identity.ts';
import { RolePolicySchema, rolePolicyDigest, TELEGRAM_CALLBACK_REGISTRY } from '../../src/contracts/policy.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { Commands } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { recordTrigger } from '../../src/persistence/replan.ts';
import { planReadyPayload } from '../../src/telegram/outbox.ts';
import { TELEGRAM_DECISION_KINDS } from '../../src/persistence/telegram-callback.ts';
import { telegramReviewCommandId } from '../../src/persistence/telegram-poll.ts';
import type { TelegramPollUpdate } from '../../src/persistence/telegram-poll.ts';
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

export type CallbackScenario = 'approve' | 'reject' | 'changes' | 'run' | 'material_replan' | 'negatives' | 'sourced' | 'pinned' | 'host';

export async function telegramCallbackCases(t: TestContext, scenario: CallbackScenario, fixture: {
  admin: ConnectionPool; app: ConnectionPool; journal: DenialAuthority; owner: TenantContext; telegram: TenantContext;
  cli: TenantContext; target: GoalPath; candidate: PlanVersion; policy: CommandAuthority; reviews: OwnerReview;
  project(sequence: number): Promise<unknown>;
  replan(revision: number): Promise<void>;
  // The gateway relay: issues the relay-sourced ticket of the next owner-review event (F-02).
  relay(): Promise<unknown>;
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
  // #246 B1b: scenario 'host' runs the same entry as the G5 Telegram host with its callback opt-in; `oldRegistry` keeps
  // the deployment on the pre-callback registry (review F-02).
  let host: NonNullable<Parameters<typeof telegramOnce>[0]['host']> | undefined;
  let oldRegistry = false;
  const run = async (...updates: unknown[]) => {
    const deployment = oldRegistry ? fixtureDeployment : callbackDeployment;
    await pin(oldRegistry ? fixturePolicyDigest : callbackDigest);
    try {
      return await telegramOnce({ pool: app, journal, deployment: { ...deployment, telegramProduct: candidate.path.scope },
        ...(host && { host }),
        bot: { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
        senderSessionId: telegram.sessionId, reportOwner: address,
        pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' },
        authority: policy, intake: emptyGoalIntake, transportForBot: () => request => {
          if (request.method === 'getUpdates') return Promise.resolve({ status: 200, body: { ok: true, result: updates } });
          // This entry never closes an intake Topic; refuse loudly if it ever tries.
          if (request.method === 'closeForumTopic') throw new Error('unexpected_close_forum_topic');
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
  // The poll lane and delivery state a forged update must not move either (F-01).
  type Lane = { nextOffset: number; updates: number; outbox: number; allows: number };
  const lane = async (): Promise<Lane> => (await withConnection(admin, sql => sql.query(`SELECT
    (SELECT next_offset::int FROM v2.telegram_polls WHERE bot_id=$3) AS "nextOffset",
    (SELECT count(*)::int FROM v2.telegram_updates WHERE bot_id=$3) AS updates,
    (SELECT count(*)::int FROM v2.telegram_outbox WHERE scope_id=$1 AND goal_id=$2) AS outbox,
    (SELECT count(*)::int FROM v2.policy_decisions WHERE scope_id=$1 AND goal_id=$2 AND outcome='allow'
      AND binding_kind='command') AS allows`, [...keys, address.botId]))).rows[0] as Lane;
  type Button = { text: string; callback_data: string };
  const keyboard = (body: { reply_markup?: unknown }) =>
    (body.reply_markup as { inline_keyboard?: Button[][] } | undefined)?.inline_keyboard?.flat() ?? [];
  // The callback data of the button the bot actually sent, by its label.
  const sentButton = (bodies: readonly { reply_markup?: unknown }[], label: string) =>
    bodies.flatMap(keyboard).find(b => b.text === label)?.callback_data ?? assert.fail('no sent button ' + label);
  const button = (buttons: readonly { kind: string; callbackData: string }[], kind: string) =>
    buttons.find(b => b.kind === kind)?.callbackData ?? assert.fail('missing ' + kind);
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

  // Request changes from click to reply on a card the bot sent: one prompt, then one response and one replan.
  async function changesFlow(data: () => string, revision: () => string) {
    let promptMessage = 0;
    await t.test(`#356 request_changes click ${revision()} opens one ForceReply prompt and decides nothing`, async () => {
      const before = await effects();
      const id = next();
      const batch = await run(callback(data(), id));
      const receipt = telegramReviewCommandId(address.botId, id);
      assert.deepEqual(batch.dispositions, [{ updateId: id, disposition: 'command', eventId: receipt }]);
      const prompts = sent.filter(body => canonicalDigest(body.reply_markup ?? null) === canonicalDigest({ force_reply: true }));
      assert.equal(prompts.length, 1, 'one ForceReply prompt is sent');
      promptMessage = prompts[0]!.messageId;
      assert.deepEqual(await effects(), { ...before, inbox: before.inbox + 1, prompts: 1 });
    });
    await t.test(`#356 the reply to the prompt ${revision()} requests changes once and starts one replan`, async () => {
      const before = await effects();
      const id = next();
      const batch = await run(reply(promptMessage, 'Split task A into two reviewed steps', id));
      const eventId = telegramReviewCommandId(address.botId, id);
      assert.deepEqual(batch.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
      const after = await effects();
      assert.equal(after.responses, before.responses + 1);
      assert.equal(after.triggers, before.triggers + 1);
      const [response] = await fixture.readRows('owner_review_responses');
      assert.partialDeepStrictEqual(response, { body: { kind: 'request_changes' } });
    });
  }

  if (scenario === 'sourced') {
    // F-02: the gateway relay issues the whole-plan ticket for the publication event (source_sequence set); the poll
    // entry sends its card with every Telegram decision, Request changes included.
    await fixture.relay();
    const { rows: sourced } = await withConnection(admin, sql => sql.query(`SELECT review_id::text AS review_id
      FROM v2.owner_reviews WHERE scope_id=$1 AND goal_id=$2 AND source_sequence IS NOT NULL`, keys));
    assert.equal(sourced.length, 1, 'one relay-sourced ticket');
    const reviewId = String(sourced[0]!.review_id);
    await fixture.project((await reviews.status(telegram, target)).revision);
    let cards: typeof sent = [];
    await t.test('#356 the relay-sourced card is sent with its decision buttons', async () => {
      const from = sent.length;
      const batch = await run();
      assert.deepEqual(batch.dispositions, []);
      cards = sent.slice(from).filter(body => body.text.includes(`Review: ${reviewId}`));
      assert.equal(cards.length, 1);
      assert.ok(sentButton(cards, 'Request changes').startsWith(reviewId + '.'));
    });
    await changesFlow(() => sentButton(cards, 'Request changes'), () => 'on a relay-sourced card');
    return;
  }

  const card = await reviews.open(telegram, target);
  await fixture.project(card.status.revision);

  if (scenario === 'host') {
    const wakes: GoalPath[] = [];
    host = { gate: () => Promise.resolve(), verifyBot: () => Promise.resolve(),
      binding: { address, path: target, bindingId: 'topic-301', reviewRef: v1ReviewRef },
      callbacks: { wake: path => { wakes.push(path); return Promise.resolve(); } } };
    const recorded = async (updateId: number) => Number((await withConnection(admin, sql => sql.query(
      'SELECT count(*)::int AS n FROM v2.telegram_received_updates WHERE bot_id=$1 AND update_id=$2', [address.botId, updateId])))
      .rows[0]?.n);
    await t.test('#246/B1b host opt-in on the pre-callback registry records nothing and decides nothing', async () => {
      oldRegistry = true;
      try {
        const before = await effects();
        const id = next();
        const batch = await run(callback(button(card.buttons, 'approve'), id));
        assert.deepEqual(batch.dispositions, [{ updateId: id, disposition: 'rejected', eventId: null }]);
        assert.equal(await recorded(id), 0, 'no poll provenance without the callback registry');
        assert.deepEqual([await effects(), wakes.length], [before, 0]);
      } finally { oldRegistry = false; }
    });
    await rejected('#246/B1b host opt-in: a click from another Topic has no effect',
      id => callback(button(card.buttons, 'approve'), id, undefined, { ...v1ReviewCallback.callback_query.message, message_thread_id: 302 }));
    assert.equal(wakes.length, 0);
    await t.test('#246/B1b host opt-in: Approve on the bound Topic is recorded, decides once and wakes the Goal', async () => {
      const id = next();
      const batch = await run(callback(button(card.buttons, 'approve'), id));
      const eventId = telegramReviewCommandId(address.botId, id);
      assert.deepEqual(batch.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
      assert.equal(await recorded(id), 1, 'the decision is authorized by its recorded poll update');
      assert.equal((await fixture.readRows('owner_review_responses')).length, 1);
      assert.equal((await fixture.readRows('approvals')).length, 1);
      assert.deepEqual(wakes, [target]);
      // Redelivery of the same update returns the same receipt and records no second decision.
      const before = await effects();
      const again = await run(callback(button(card.buttons, 'approve'), id));
      assert.deepEqual(again.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
      assert.deepEqual(await effects(), before);
      assert.equal((await fixture.readRows('approvals')).length, 1);
    });
    await rejected('#246/B1b host opt-in: the used Approve token has no effect', id => callback(button(card.buttons, 'approve'), id));
    return;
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

  if (scenario === 'run' || scenario === 'material_replan') {
    fixture.execution('queued');
    const approveQueued = async () => {
      const approveId = next();
      const from = sent.length;
      const approved = await run(callback(button(card.buttons, 'approve'), approveId));
      assert.deepEqual(approved.dispositions, [{ updateId: approveId, disposition: 'command',
        eventId: telegramReviewCommandId(address.botId, approveId) }]);
      assert.deepEqual(sent.slice(from).flatMap(keyboard).filter(b => b.text === 'Run'), []);
    };
    if (scenario === 'material_replan') {
      await t.test('#356 a pending material replan leaves Run unissued and sends the queued card', async () => {
        await approveQueued();
        await fixture.project((await reviews.status(telegram, target)).revision);
        fixture.execution('eligible');
        const cli = await reviews.open(fixture.cli, target);
        await fixture.project(cli.status.revision);
        // Seed a still-current pinned card in the queue and a pending material trigger for the approved plan.
        const payload = planReadyPayload(cli, false);
        await withConnection(admin, async sql => {
          await sql.query("UPDATE v2.telegram_bindings SET review_ref=$1 WHERE binding_id='topic-301'", [cli.reviewId]);
          await sql.query(`INSERT INTO v2.telegram_outbox
            (scope_id,goal_id,sequence,binding_id,environment_id,bot_id,chat_id,topic_id,event_id,kind,payload)
            VALUES ($1,$2,1,'topic-301',$3,$4,$5,$6,$7,'plan_ready',$8)`,
          [...keys, fixtureDeployment.environmentId, address.botId, address.chatId, address.topicId, cli.reviewId, payload]);
          const digest = planDigest(candidate);
          await recordTrigger(sql, candidate, { kind: 'owner_constraint', path: candidate.path, planDigest: digest,
            source: { evidenceId: 'pending-change', revision: 1, digest }, taskIds: [] }, cli.status.revision);
        });
        await assert.rejects(reviews.open(fixture.cli, target), { message: 'material_replan_pending' });
        const before = await effects();
        const from = sent.length;
        const grantCount = grants.length;
        await run();
        assert.ok(grants.slice(grantCount).includes('owner_review.open'));
        assert.deepEqual(sent.slice(from).map(body => body.text), [payload.text]);
        assert.deepEqual(await effects(), before);
        const { rows } = await withConnection(admin, sql => sql.query(`SELECT state,message_id::int AS message
          FROM v2.telegram_outbox WHERE (scope_id,goal_id,event_id)=($1,$2,$3)`, [...keys, cli.reviewId]));
        assert.deepEqual(rows, [{ state: 'sent', message: sent[from]!.messageId }]);
      });
      return;
    }
    await t.test('#356 Approve of a queued plan sends no Run card while the plan is not runnable', approveQueued);
    fixture.execution('eligible');
    await fixture.project((await reviews.status(telegram, target)).revision);
    let runCards: typeof sent = [];
    await t.test('#356 the poll entry sends the Run card for the approval once it can run', async () => {
      const from = sent.length;
      const batch = await run();
      assert.deepEqual(batch.dispositions, []);
      runCards = sent.slice(from).filter(body => keyboard(body).some(b => b.text === 'Run'));
      assert.equal(runCards.length, 1, 'one Run card is sent');
      const [reviewId = ''] = sentButton(runCards, 'Run').split('.');
      const [approval] = await fixture.readRows('approvals');
      const approvalId = (approval as { body: { approvalId: string } }).body.approvalId;
      const { rows } = await withConnection(admin, sql => sql.query(`SELECT r.body->>'runApprovalId' AS approval, t.kind, t.state,
          t.message_id::int AS message FROM v2.owner_reviews r JOIN v2.outbox o USING (scope_id,goal_id,sequence)
          JOIN v2.telegram_outbox t ON (t.scope_id,t.goal_id,t.event_id)=(o.scope_id,o.goal_id,o.event_id)
        WHERE (r.scope_id,r.goal_id,r.review_id)=($1,$2,$3)`, [...keys, reviewId]));
      assert.deepEqual(rows, [{ approval: approvalId, kind: 'plan_ready', state: 'sent', message: runCards[0]!.messageId }]);
      // A second run finds the live Run ticket and opens no other.
      const again = await run();
      assert.deepEqual(again.dispositions, []);
      assert.equal(sent.slice(from).filter(body => keyboard(body).some(b => b.text === 'Run')).length, 1);
    });
    await fixture.project((await reviews.status(telegram, target)).revision);
    const oldRun = sentButton(runCards, 'Run');
    await t.test('#356 the next poll replaces a stale Run card for the same approval', async () => {
      const cli = await reviews.open(fixture.cli, target);
      await fixture.project(cli.status.revision);
      const from = sent.length;
      await run();
      runCards = sent.slice(from).filter(body => keyboard(body).some(b => b.text === 'Run'));
      assert.equal(runCards.length, 1);
      const [replacementId] = sentButton(runCards, 'Run').split('.');
      assert.notEqual(replacementId, oldRun.split('.')[0]);
      const { rows } = await withConnection(admin, sql => sql.query(`SELECT r.body->>'runApprovalId' AS approval
        FROM v2.owner_reviews r WHERE (r.scope_id,r.goal_id,r.review_id)=($1,$2,$3)`, [...keys, replacementId]));
      const [approval] = await fixture.readRows('approvals');
      assert.deepEqual(rows, [{ approval: (approval as { body: { approvalId: string } }).body.approvalId }]);
    });
    await fixture.project((await reviews.status(telegram, target)).revision);
    await rejected('#356 the superseded Run button has no effect', id => callback(oldRun, id));
    await t.test('#356 the sent Run button confirms the approved plan once', async () => {
      const id = next();
      const before = await effects();
      const data = sentButton(runCards, 'Run');
      const batch = await run(callback(data, id));
      const eventId = telegramReviewCommandId(address.botId, id);
      assert.deepEqual(batch.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
      assert.equal((await effects()).responses, before.responses + 1);
      assert.equal((await fixture.readRows('approvals')).length, 1);
      const [response] = (await fixture.readRows('owner_review_responses')).filter(row =>
        (row as { body: { kind: string } }).body.kind === 'run');
      assert.ok(response, 'one Run response');
      const confirmed = await effects();
      const again = await run(callback(data, id));
      assert.deepEqual(again.dispositions, [{ updateId: id, disposition: 'command', eventId }]);
      assert.deepEqual(await effects(), confirmed);
    });
    return;
  }

  if (scenario === 'pinned') {
    // F-04: the binding pins a ticket issued to the Owner's CLI session. The bot sends it as a text card; neither its
    // token nor a reply to that card decides anything over Telegram.
    const cli = await reviews.open(owner, target);
    await fixture.project(cli.status.revision);
    await withConnection(admin, sql => sql.query("UPDATE v2.telegram_bindings SET review_ref=$1 WHERE binding_id='topic-301'",
      [cli.reviewId]));
    let textCard = 0;
    await t.test('#356 the CLI-pinned ticket is sent as a text card with no buttons', async () => {
      const from = sent.length;
      await run();
      const cards = sent.slice(from).filter(body => body.text.includes(`Review: ${cli.reviewId}`));
      assert.equal(cards.length, 1);
      assert.deepEqual(keyboard(cards[0]!), []);
      textCard = cards[0]!.messageId;
    });
    await rejected('#356 a click carrying the CLI-pinned ticket token has no effect', id => callback(button(cli.buttons, 'approve'), id));
    await rejected('#356 a request_changes click with the CLI-pinned token has no effect',
      id => callback(button(cli.buttons, 'request_changes'), id));
    await rejected('#356 a reply to the CLI text-only card has no effect', id => reply(textCard, 'Change it', id));
    return;
  }

  // Negatives: every case leaves the domain untouched.
  const approve = button(card.buttons, 'approve');
  const [cardReview = '', approveToken = ''] = approve.split('.');
  const receipts: Record<'sender' | 'topic' | 'token', number> = { sender: 0, topic: 0, token: 0 };
  await rejected('#356 a click from a sender outside the binding has no effect',
    id => callback(approve, receipts.sender = id, { id: Number(address.userId) + 1, is_bot: false }));
  await rejected('#356 a click from another Topic has no effect',
    id => callback(approve, receipts.topic = id, undefined, { ...v1ReviewCallback.callback_query.message, message_thread_id: Number(address.topicId) + 1 }));
  await rejected('#356 a click with a token the card does not carry has no effect',
    id => callback(`${cardReview}.${'A'.repeat(22)}`, receipts.token = id));

  // F-01: a caller holding a valid Telegram Owner context, the real binding, a live token and the lane's current epoch,
  // generation and next offset, but no update the poll operator received for this decision, changes nothing.
  async function forged(label: string, attempt: (tools: { context: TenantContext; commands: Commands; ingress: OwnerReview;
    poll: TelegramPollUpdate; respond: (updateId: number, token: string) => unknown }) => Promise<unknown>) {
    await t.test(label, async () => {
      const before = await effects();
      const state = await lane();
      // Read through the fixture's own deployment digest, before the callback profile is pinned.
      const { revision } = await reviews.status(telegram, target);
      await pin(callbackDigest);
      try {
        const principals = new PrincipalBroker(app, journal, callbackDeployment, (sender: TelegramAddress) => Promise.resolve({
          channel: 'gogo_telegram' as const, externalId: sender.userId, sessionId: telegram.sessionId, telegram: sender }), candidate.path.scope);
        const context = await principals.resolve(address, candidate.path.scope);
        const gate = { gate: new PolicyGate(principals, code => { throw new Error(code); }),
          grant: (_context: TenantContext, { operation }: { operation: string }) =>
            Promise.resolve({ grantId: prefix + operation, revision: 1, revokeEpoch: 0 }) };
        const commands = new Commands(principals.transactions, gate, emptyGoalIntake, policy);
        const ingress = new OwnerReview(principals.transactions, { submit: async (owner, command, poll) => {
          if (!poll) throw new Error('unexpected_submit');
          return { event: await commands.executeTelegramReview(owner, command, poll, fixtureDeployment.environmentId),
            delivery: 'pending' as const };
        } }, gate, policy, { decisions: TELEGRAM_DECISION_KINDS });
        const { rows: [cursor] } = await withConnection(admin, sql => sql.query(
          'SELECT epoch::text AS epoch, generation::text AS generation, next_offset::int AS offset FROM v2.telegram_polls WHERE bot_id=$1',
          [address.botId]));
        const generation = String(cursor?.generation);
        const poll: TelegramPollUpdate = { botId: address.botId, epoch: String(cursor?.epoch), generation, updateId: Number(cursor?.offset),
          binding: { bindingId: 'topic-301', path: target, reviewRef: v1ReviewRef } };
        const respond = (updateId: number, token: string) => {
          const commandId = telegramReviewCommandId(address.botId, updateId, generation);
          return { kind: 'respond_owner_review', path: target, commandId, eventId: commandId, correlationId: commandId,
            expectedRevision: revision, reviewId: cardReview, token, planDigest: card.confirmationDigest, response: { kind: 'approve' } };
        };
        await assert.rejects(attempt({ context, commands, ingress, poll, respond }), (error: unknown) => error instanceof Error
          && /telegram_callback_required/u.test((error as { code?: string }).code ?? error.message));
      } finally {
        await pin(fixturePolicyDigest);
      }
      assert.deepEqual(await effects(), before);
      assert.deepEqual(await lane(), state);
    });
  }
  const requestChanges = button(card.buttons, 'request_changes').split('.');
  await forged('#356 F-01 a forged poll update cannot approve through the review ingress', ({ context, ingress, poll }) =>
    ingress.replayTelegram(context, target, poll.updateId, { callbackData: [cardReview, approveToken] }, poll));
  await forged('#356 F-01 a forged poll update cannot open a request_changes prompt', ({ context, ingress, poll }) =>
    ingress.replayTelegram(context, target, poll.updateId, { callbackData: [requestChanges[0] ?? '', requestChanges[1] ?? ''] }, poll));
  await forged('#356 F-01 a forged poll update cannot reach the Telegram write in the command layer', ({ context, commands, poll, respond }) =>
    commands.executeTelegramReview(context, respond(poll.updateId, approveToken), poll, fixtureDeployment.environmentId));
  for (const [kind, label] of [['token', 'other callback data'], ['topic', 'another Topic'], ['sender', 'another sender']] as const) {
    await forged(`#356 F-01 a received update with ${label} cannot authorize the Approve`, async ({ context, commands, poll, respond }) => {
      const updateId = receipts[kind];
      const { rows } = await withConnection(admin, sql => sql.query(
        'SELECT count(*)::int AS n FROM v2.telegram_received_updates WHERE bot_id=$1 AND update_id=$2', [address.botId, updateId]));
      assert.deepEqual(rows, [{ n: 1 }], 'the poll operator recorded this update');
      return commands.executeTelegramReview(context, respond(updateId, approveToken), { ...poll, updateId }, fixtureDeployment.environmentId);
    });
  }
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
