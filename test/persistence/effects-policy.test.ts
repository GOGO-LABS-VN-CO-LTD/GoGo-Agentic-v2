import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { DeliveryAttempt } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { PolicyBinding } from '../../src/contracts/policy.ts';
import { Effects } from '../../src/persistence/effects.ts';
import { ConnectionBroker } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { authenticate, effectAuthority, now, planAuthority } from '../contracts/fixtures.ts';

void test('D-40 reconcile derives the receipt kind from the stored lease before readback', async () => {
  const { recordedIntent, lease } = effectAuthority(planAuthority(), null);
  const attempt: DeliveryAttempt = { version: 1, path: recordedIntent.path, logicalActionId: recordedIntent.logicalActionId,
    deliveryAttemptId: 'd40-attempt', sequence: 1, recordedAt: now };
  const caller = authenticate('worker');
  const unused = () => assert.fail('unexpected port');
  const stopped = new Error('readback denied by the test gate');
  for (const leased of [false, true]) {
    let checks = 0;
    const expected: PolicyBinding = leased
      ? { kind: 'attempt', attemptId: attempt.deliveryAttemptId, leaseId: lease.leaseId, leaseEpoch: lease.epoch }
      : { kind: 'legacy_attempt', attemptId: attempt.deliveryAttemptId };
    const sql: Sql = { query(statement) {
      if (statement.includes('FROM v2.goal_heads')) return Promise.resolve({ rowCount: 1, rows: [
        { revision: 1, sequence: 1, scope_epoch: caller.scopeEpoch, plan_id: attempt.path.planId, admission_open: false },
      ] });
      if (statement.includes('FROM v2.delivery_attempts')) return Promise.resolve({ rowCount: 1, rows: [{
        attempt_id: attempt.deliveryAttemptId, body: attempt, status: 'unknown', receipt_sequence: '1',
        lease_id: leased ? lease.leaseId : null, lease_epoch: leased ? String(lease.epoch) : null,
      }] });
      return assert.fail('unexpected query before readback');
    } };
    const broker = new class extends ConnectionBroker {
      override run<T>(_context: TenantContext, _request: Parameters<ConnectionBroker['run']>[1], work: (sql: Sql) => Promise<T>) {
        return work(sql);
      }
    }({ connect: unused, end: unused }, { head: unused });
    const effects = new Effects(broker, unused, unused, {
      grant: () => Promise.resolve(undefined), gate: {
        authorizeIn: (_sql, _context, _request, binding) => {
          assert.deepEqual(binding, expected);
          checks++;
          return Promise.reject(stopped);
        },
        checkIn: unused, withAuthorizedIn: unused, requireAuthorizedOperation: unused,
      },
    });
    await assert.rejects(effects.reconcile(caller, attempt, unused), stopped);
    assert.equal(checks, 1);
  }
});
