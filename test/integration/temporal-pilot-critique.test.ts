import { test } from 'node:test';
import { g5PilotDispatchCase, pilotCriticCases } from './g5-pilot-dispatch.ts';

for (const scenario of Object.keys(pilotCriticCases) as (keyof typeof pilotCriticCases)[]) {
  void test('#332 G5 prepare through pinned shell and durable critic fences: ' + scenario, {
    skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
  }, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, scenario));
}
