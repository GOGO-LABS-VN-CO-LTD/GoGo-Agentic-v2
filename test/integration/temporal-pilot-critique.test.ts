import { test } from 'node:test';
import { g5PilotDispatchCase } from './g5-pilot-dispatch.ts';

for (const scenario of [
  'critic-closed', 'critic-pass', 'critic-wrong-model',
  'critic-lost', 'critic-busy', 'critic-grant',
  'critic-evidence', 'critic-kill', 'critic-objection',
  'critic-publish', 'critic-deadline', 'critic-long-run',
] as const) {
  void test('#332 G5 prepare through pinned shell and durable critic fences: ' + scenario, {
    skip: process.env.V2_TEMPORAL_IT !== '1', timeout: scenario === 'critic-long-run' ? 360_000 : 240_000,
  }, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, scenario));
}
