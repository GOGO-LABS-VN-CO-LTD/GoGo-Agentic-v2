import { test } from 'node:test';
import { g5PilotDispatchCase } from './g5-pilot-dispatch.ts';

void test('#331 G5 prepare binds a loopback planner settlement before critique', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'candidate'));

void test('#331 G5 Owner approval rejects a revoked planner grant snapshot', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'revoked'));

void test('#331 G5 restart retains an ambiguous planner reservation without a second call', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'lost'));

void test('#331 G5 rejects a different served model before candidate custody', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'wrong-model'));

void test('#331 G5 credential and switch refusals happen before provider start', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'preflight'));

void test('#331 G5 restart settles a retained authenticated planner response once', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'observed'));

void test('#374 G5 prepare grants a fresh turn to an old Goal', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 390_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'old-goal'));

// I6d 5b-2C (#574): the helper loads only when the case runs, so the unit run lists the name without opening its imports.
void test('#574 ordinary reasoning and claimed publication survive a lost publish ACK', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, async t => (await import('./temporal-claimed-publish.ts')).claimedPublishQualificationCase(t));
