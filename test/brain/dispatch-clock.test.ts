import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import { createDispatchClock } from '../../src/brain/dispatch-clock.ts';

const unavailable = { message: 'brain_read_unavailable' };

// The Linux CI runner exercises the reader; any other kernel must refuse, never fall back to a process clock.
void test('B1 dispatch clock reads the guard kernel clock on the guard boot or refuses', async () => {
  if (process.platform !== 'linux') {
    assert.throws(() => createDispatchClock({ domain: 'CLOCK_MONOTONIC', bootId: randomUUID() }), unavailable);
    assert.throws(() => createDispatchClock({ domain: 'CLOCK_BOOTTIME', bootId: randomUUID() }), unavailable);
    return;
  }
  const bootId = readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
  assert.throws(() => createDispatchClock({ domain: 'CLOCK_MONOTONIC', bootId: randomUUID() }), unavailable);
  // No in-process BOOTTIME reader: a BOOTTIME guard cannot be matched and is refused.
  assert.throws(() => createDispatchClock({ domain: 'CLOCK_BOOTTIME', bootId }), unavailable);
  const clock = createDispatchClock({ domain: 'CLOCK_MONOTONIC', bootId });
  assert.equal(clock.domain, 'CLOCK_MONOTONIC');
  const first = clock.nowMs();
  await delay(50);
  const second = clock.nowMs();
  assert.ok(Number.isFinite(first) && first >= 0);
  assert.ok(second - first >= 45, `${second - first}`);
  assert.ok(second - first < 5_000);
});
