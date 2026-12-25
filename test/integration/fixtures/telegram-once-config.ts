import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { PlanVersionSchema } from '../../../src/contracts/domain.ts';
import type { Grant } from '../../../src/contracts/expansion.ts';
import { configureTelegramOnce } from '../../../src/entry/telegram-config.ts';
import type { TelegramOnceConfig } from '../../../src/entry/telegram-config.ts';
import { FileDenialJournal } from '../../../src/persistence/journal.ts';
import { postgresPool } from '../../../src/persistence/postgres.ts';
import { planAuthority, gogo } from '../../contracts/fixtures.ts';
import { fixtureReviewFor } from '../../fixtures/critique.ts';
import { inProcessTelegramCritique } from '../../fixtures/telegram-critique.ts';
import { emptyGoalIntake } from '../../fixtures/goal-artifacts.ts';
import { address, v1ReviewRef } from '../../fixtures/telegram-review.ts';
import { fixtureDeployment } from '../pg-fixture.ts';

// NODE_OPTIONS also loads this preload in npm, which only forwards the caller's pipes.
if (process.argv[1] === fileURLToPath(new URL('../../../src/entry/telegram.ts', import.meta.url))) {
  configureTelegramOnce(fixture());
}

function fixture(): TelegramOnceConfig {
  const input = createInterface({ input: process.stdin, terminal: false });
  const messages = input[Symbol.asyncIterator]();
  const send = (message: unknown) => process.stdout.write(JSON.stringify(message) + '\n');
  const db = postgresPool(process.env.V2_TELEGRAM_TEST_DB!, 2, { connectionTimeoutMillis: 3_000 });
  const directory = process.env.V2_TELEGRAM_TEST_JOURNAL!;
  const journal = new FileDenialJournal(directory, directory + '/head.json', Buffer.from(process.env.V2_TELEGRAM_TEST_JOURNAL_KEY!, 'hex'));
  const candidate = planAuthority().plan;
  const reviewPlans = PlanVersionSchema.array().parse(JSON.parse(process.env.V2_TELEGRAM_TEST_REVIEW_PLANS ?? '[]'));
  const unavailable = () => Promise.reject(new Error('telegram_fixture_authority_unavailable'));
  return {
    pool: {
      end: () => db.end(),
      async connect() {
        const connection = await db.connect();
        let committedUpdate = false;
        let lookedUpBinding = false;
        return {
          ...connection,
          async query(statement, params) {
            const result = await connection.query(statement, params).catch((error: unknown) => {
              if (statement === 'COMMIT' && error instanceof Error && error.message === 'owner_review_binding_mismatch') {
                send({ kind: 'commit_failed' });
              }
              throw error;
            });
            if (statement === 'BEGIN') {
              committedUpdate = false;
              lookedUpBinding = false;
            }
            if (statement.startsWith('SELECT binding_id,goal_id,review_ref') && result.rows.length === 1) lookedUpBinding = true;
            if (statement === 'COMMIT' && lookedUpBinding && process.env.V2_TELEGRAM_TEST_PAUSE_BINDING === '1') {
              send({ kind: 'after_binding_lookup' });
              await messages.next();
            }
            if (statement.startsWith('INSERT INTO v2.telegram_updates') && params?.[3] === 'command') committedUpdate = true;
            if (statement.startsWith('SELECT v2.lock_telegram_binding') && result.rows[0]?.active === false
                && process.env.V2_TELEGRAM_TEST_PAUSE_BINDING === '1') {
              send({ kind: 'binding_fence_denied' });
            }
            if (statement.startsWith('SELECT v2.lock_telegram_binding') && result.rows[0]?.active === true
                && process.env.V2_TELEGRAM_TEST_HOLD_FENCE === '1') {
              send({ kind: 'binding_fence_held' });
              await messages.next();
            }
            if (statement === 'COMMIT' && committedUpdate && process.env.V2_TELEGRAM_TEST_AFTER_COMMIT === 'pause') {
              send({ kind: 'after_commit' });
              await messages.next();
            }
            return result;
          },
        };
      },
    },
    journal,
    deployment: { ...fixtureDeployment, telegramProduct: gogo },
    bot: process.env.V2_TELEGRAM_TEST_BOT === 'B'
      ? { botId: '1002', username: 'PartnerBot', tokenRef: '/fixture/telegram/partner' }
      : { botId: address.botId, username: 'ProjectBot', tokenRef: '/fixture/telegram/project' },
    senderSessionId: 'verified-telegram-owner',
    pollOperator: { externalId: 'telegram-poll-service', sessionId: 'telegram-poll-service' },
    resetOwner: address,
    ...(process.env.V2_TELEGRAM_TEST_HOST_GOAL && { host: {
      binding: { bindingId: 'topic-301', address, path: { scope: gogo, goalId: process.env.V2_TELEGRAM_TEST_HOST_GOAL }, reviewRef: v1ReviewRef },
      gate: () => Promise.resolve(), verifyBot: () => Promise.resolve(),
    } }),
    ...(process.env.V2_TELEGRAM_TEST_REPORT === '1' && { reportOwner: address }),
    authority: {
      reviewTelegramProduct: gogo,
      telegramCritique: inProcessTelegramCritique,
      ...(process.env.V2_TELEGRAM_TEST_OMIT_VERIFIER !== '1' && {
        verifyReviewTopic: () => Promise.resolve(process.env.V2_TELEGRAM_TEST_DENY_TOPIC !== '1'),
      }),
      resolvePlanDigests: (_context, path) => {
        const plan = reviewPlans.find(plan => plan.path.goalId === path.goalId && plan.path.planId === path.planId);
        return Promise.resolve({
          effectiveConfigDigest: candidate.effectiveConfigDigest, grantSnapshotDigest: candidate.grantSnapshotDigest,
          budgetPolicyDigest: candidate.budgetPolicyDigest, ...(plan && { review: fixtureReviewFor(plan) }),
        });
      },
      authorizeReviewDecision(context, callback, { plan }) {
        const grant: Extract<Grant, { kind: 'direct' }> = {
          version: 1, kind: 'direct', grantId: plan.path.planId + '-approve', revision: 2, revokeEpoch: 4,
          policyVersion: 'fixture-policy', grantor: context.principal.subject, grantee: context.principal.subject,
          granteeScope: plan.path.scope, delegationAllowed: false,
          issuedAt: '2020-01-01T00:00:00Z', expiresAt: '2999-01-01T00:00:00Z',
          capability: { version: 1, capabilityId: plan.approvalCapabilityId, purpose: 'command',
            action: 'approve', exportAllowed: false, resource: { ...plan.path, kind: 'approval',
              taskId: callback.taskId, resourceId: plan.path.planId } },
        };
        const { grantId, revision, revokeEpoch, capability } = grant;
        return Promise.resolve({
          grants: { version: 1, now: grant.issuedAt, policyVersion: grant.policyVersion,
            denyWatermark: 0, replayedDenyWatermark: 0, grants: [grant], revokedGrantIds: [] },
          authorization: { grant: { grantId, revision, revokeEpoch }, capability },
        });
      },
      resolveDecision: unavailable,
      resolveReplan: unavailable,
    },
    grant: (_context, { operation, resource }) => {
      const goal = resource.kind === 'approval' ? resource.goalId : resource.resourceId;
      const prefix = goal === 'g4-telegram-second-topic' ? 'telegram-topic-302' : 'telegram-long-poll';
      return Promise.resolve({ grantId: prefix + '/' + operation, revision: 1, revokeEpoch: 0 });
    },
    intake: emptyGoalIntake,
    transportForBot(bot) {
      const expected = process.env.V2_TELEGRAM_TEST_BOT === 'B'
        ? ['1002', 'PartnerBot', '/fixture/telegram/partner']
        : [address.botId, 'ProjectBot', '/fixture/telegram/project'];
      if ([bot.botId, bot.username, bot.tokenRef].some((value, index) => value !== expected[index])) {
        throw new Error('telegram_fixture_transport_mismatch');
      }
      return async request => {
        send({ kind: 'request', request });
        const reply = await messages.next();
        if (reply.done) throw new Error('telegram_ipc_response_unresolved');
        return JSON.parse(reply.value) as { status: number; body: unknown };
      };
    },
  };
}
