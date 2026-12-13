import { test } from 'node:test';
import { g5PilotDispatchCase } from './g5-pilot-dispatch.ts';

void test('#459 signed Owner route changes are scoped, replayable and used by G5 prepare', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'critic-pass',
  undefined, false, undefined, undefined, undefined, undefined, 'approved'));

void test('#459 G5 Owner route change rejects invalid proofs and serializes competing revisions', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'critic-pass',
  undefined, false, undefined, undefined, undefined, undefined, 'rejected'));
