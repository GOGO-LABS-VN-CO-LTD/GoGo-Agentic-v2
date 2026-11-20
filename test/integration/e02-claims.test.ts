import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import type { IntegrationCaseRunner } from './case-ids.ts';
import { setTimeout as delay } from 'node:timers/promises';
import type { Event } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { GoalPath } from '../../src/contracts/scope.ts';
import { ackDelivery, claimNext } from '../../src/persistence/commands.ts';
import type { OutboxClaim } from '../../src/persistence/commands.ts';
import type { ConnectionBroker } from '../../src/persistence/postgres.ts';

type Fixture = {
  broker: ConnectionBroker;
  context: TenantContext;
  seed: (label: string) => Promise<{ path: GoalPath; first: Event }>;
  ackRows: (event: Event) => Promise<unknown[]>;
};

// Registered by postgres.test.ts inside the existing V2_PG_IT PostgreSQL harness.
function outboxClaimFixture({ broker, context }: Fixture) {
  const claim = async (path: GoalPath, workerId: string, leaseMs: number) => {
    const result = await claimNext(broker, context, path, { workerId, leaseMs });
    assert.ok(result, 'worker did not claim the event');
    assert.equal(result.workerId, workerId);
    return result;
  };

  const reclaim = async (path: GoalPath) => {
    const deadline = performance.now() + 5_000;
    while (performance.now() < deadline) {
      const result = await claimNext(broker, context, path, { workerId: 'worker-b', leaseMs: 30_000 });
      if (result) {
        assert.equal(result.workerId, 'worker-b');
        return result;
      }
      await delay(25);
    }
    assert.fail('a replacement worker did not reclaim the unacknowledged event');
  };

  const ack = (delivery: OutboxClaim, workerId = delivery.workerId, fencingToken = delivery.fencingToken) =>
    ackDelivery(broker, context, delivery.event.path, { eventId: delivery.event.eventId, workerId, fencingToken });

  return { claim, reclaim, ack };
}

export async function testOutboxClaims(runCase: IntegrationCaseRunner<Fixture>) {
  await runCase('E-02 worker crash after deliver before ACK redelivers with the same event ID', async (_t, fixture) => {
    const { broker, context, seed, ackRows } = fixture;
    const { claim, reclaim, ack } = outboxClaimFixture(fixture);
    const target = await seed('e02-claim-crash');
    const delivered: string[] = [];
    const first = await claim(target.path, 'worker-a', 500);
    delivered.push(first.event.eventId);
    // Simulate the stopped worker by leaving its delivery unacknowledged.
    assert.deepEqual(await ackRows(first.event), [null]);
    const second = await reclaim(target.path);
    delivered.push(second.event.eventId);
    assert.deepEqual(delivered, [target.first.eventId, target.first.eventId]);
    assert.equal(await ack(second), true);
    assert.equal(await claimNext(broker, context, target.path, { workerId: 'worker-c', leaseMs: 500 }), null);
  });

  await runCase('E-02 duplicate delivery keeps one ACK', async (_t, fixture) => {
    const { broker, context, seed, ackRows } = fixture;
    const { claim, reclaim, ack } = outboxClaimFixture(fixture);
    const target = await seed('e02-claim-duplicate');
    const original = await claim(target.path, 'worker-a', 500);
    const duplicate = await reclaim(target.path);
    assert.equal(original.event.eventId, target.first.eventId);
    assert.equal(duplicate.event.eventId, original.event.eventId);
    assert.equal(await ack(duplicate), true);
    const savedAck = await ackRows(duplicate.event);
    assert.equal(savedAck.length, 1);
    assert.equal(typeof savedAck[0], 'string');
    await ack(duplicate);
    assert.deepEqual(await ackRows(duplicate.event), savedAck);
    assert.equal(await claimNext(broker, context, target.path, { workerId: 'worker-c', leaseMs: 500 }), null);
  });

  await runCase('E-02 stale worker cannot ACK after expiry and reclaim', async (_t, fixture) => {
    const { broker, context, seed, ackRows } = fixture;
    const { claim, reclaim, ack } = outboxClaimFixture(fixture);
    const target = await seed('e02-claim-fence');
    const stale = await claim(target.path, 'worker-a', 1_000);
    assert.equal(await claimNext(broker, context, target.path, { workerId: 'worker-b', leaseMs: 30_000 }), null,
      'a second worker must wait for the first claim to expire');
    const current = await reclaim(target.path);
    assert.equal(current.event.eventId, stale.event.eventId);
    assert.notEqual(current.fencingToken, stale.fencingToken);
    assert.equal(await ack(stale), false);
    assert.equal(await ack(current, stale.workerId), false);
    assert.equal(await ack(current, current.workerId, stale.fencingToken), false);
    assert.deepEqual(await ackRows(current.event), [null]);
    assert.equal(await ack(current), true);
  });
}
