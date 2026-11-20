import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ApplicationFailure } from '@temporalio/activity';
import { z } from 'zod';
import { Commands } from '../../src/persistence/commands.ts';
import { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { controlActivities } from '../../src/temporal/activities.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { gogo } from '../contracts/fixtures.ts';
import { workerContext } from '../integration/temporal-fixture.ts';

void test('V2-R01 Activity failures classify permanent causes and redact diagnostics', async () => {
  const anchor = { ref: { goal: 'a'.repeat(64), lineage: '50acd9c5-395e-46d0-b82d-f729ca9356eb' },
    cursor: { sequence: 0, token: null } };
  const canary = 'provider-token-must-stay-out-of-history';
  let inputError = new Error('uninitialized fixture');
  const broker = new ConnectionBroker({ connect: () => Promise.reject(inputError), end: () => Promise.resolve() },
    { head: () => Promise.resolve({ sequence: 0, hash: '0'.repeat(64) }) });
  const activities = controlActivities(new GoalOrder(broker, workerContext, gogo, new Commands(broker)));
  const validate = (type: string, nonRetryable: boolean) => (error: unknown) => {
    assert.ok(error instanceof ApplicationFailure);
    assert.equal(error.type, type);
    assert.equal(error.nonRetryable, nonRetryable);
    assert.equal(error.cause, undefined);
    assert.equal(error.details?.length ?? 0, 0);
    assert.ok(!error.message.includes(canary));
    return true;
  };
  await assert.rejects(activities.poll({ ...anchor, cursor: { sequence: -1, token: null } }),
    validate('GOAL_INVALID_INPUT', true));
  const badData = z.number().safeParse(canary);
  assert.equal(badData.success, false);
  for (const [cause, type, nonRetryable] of [
    [new Error(`unsupported_reasoning_history: ${canary}`), 'GOAL_UNSUPPORTED_REASONING_HISTORY', true],
    [new Error('grant_unavailable'), 'GOAL_AUTHORITY_REVOKED', true],
    [Object.assign(new Error(canary), { code: '42P01' }), 'GOAL_SCHEMA_MISMATCH', true],
    [badData.error, 'GOAL_SCHEMA_MISMATCH', true],
    [Object.assign(new Error(canary), { code: '08006' }), 'GOAL_ACTIVITY_UNAVAILABLE', false],
  ] as const) {
    inputError = cause;
    await assert.rejects(activities.poll(anchor), validate(type, nonRetryable));
  }
});
