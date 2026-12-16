import { test } from 'node:test';
import { g5PilotDispatchCase } from './g5-pilot-dispatch.ts';

for (const scenario of [
  'critic-concurrent', 'critic-prestart-retry', 'critic-window-expired',
  'critic-final-grant', 'critic-final-evidence', 'critic-cleanup-pending',
  'critic-relay',
] as const) {
  void test('#332 G5 prepare through pinned shell and durable critic fences: ' + scenario, {
    skip: process.env.V2_TEMPORAL_IT !== '1', timeout: scenario === 'critic-concurrent' ? 360_000 : 240_000,
  }, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, scenario));
}

void test('#381 G5 prepare resumes after pending, author and critic process deaths', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 300_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'resume'));
