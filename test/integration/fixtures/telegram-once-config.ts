import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { configureTelegramOnce } from '../../../src/entry/telegram-config.ts';
import type { TelegramOnceConfig } from '../../../src/entry/telegram-config.ts';
import { FileDenialJournal } from '../../../src/persistence/journal.ts';
import { postgresPool } from '../../../src/persistence/postgres.ts';
import { planAuthority, gogo } from '../../contracts/fixtures.ts';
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
  const unavailable = () => Promise.reject(new Error('telegram_fixture_authority_unavailable'));
  return {
    pool: {
      end: () => db.end(),
      async connect() {
        const connection = await db.connect();
        let committedUpdate = false;
        return {
          ...connection,
          async query(statement, params) {
            const result = await connection.query(statement, params).catch((error: unknown) => {
              if (statement === 'COMMIT' && error instanceof Error && error.message === 'owner_review_binding_mismatch') {
                send({ kind: 'commit_failed' });
              }
              throw error;
            });
            if (statement === 'BEGIN') committedUpdate = false;
            if (statement.startsWith('INSERT INTO v2.telegram_updates') && params?.[3] === 'command') committedUpdate = true;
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
    deployment: fixtureDeployment,
    binding: {
      address, botUsername: 'ProjectBot', reviewRef: v1ReviewRef, sessionId: 'verified-telegram-owner',
      path: { scope: gogo, goalId: 'g4-telegram-long-poll' },
    },
    authority: {
      reviewTelegramProduct: gogo,
      verifyReviewTopic: () => Promise.resolve(process.env.V2_TELEGRAM_TEST_DENY_TOPIC !== '1'),
      resolvePlanDigests: () => Promise.resolve({
        effectiveConfigDigest: candidate.effectiveConfigDigest, grantSnapshotDigest: candidate.grantSnapshotDigest,
        budgetPolicyDigest: candidate.budgetPolicyDigest,
      }),
      resolveDecision: unavailable,
      resolveReplan: unavailable,
    },
    grant: (_context, { operation }) => Promise.resolve({
      grantId: 'telegram-long-poll/' + operation, revision: 1, revokeEpoch: 0,
    }),
    intake: emptyGoalIntake,
    async transport(request) {
      send({ kind: 'request', request });
      const reply = await messages.next();
      if (reply.done) throw new Error('telegram_ipc_response_unresolved');
      return JSON.parse(reply.value) as { status: number; body: unknown };
    },
  };
}
