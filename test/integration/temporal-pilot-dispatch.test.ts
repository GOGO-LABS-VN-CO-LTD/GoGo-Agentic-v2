import { test } from 'node:test';
import { g5PilotAdmissionCase, g5PilotDispatchCase, g5PilotLegacyRequestCase } from './g5-pilot-dispatch.ts';

void test('#245 G5 approved pilot task reaches durable dispatchability', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 480_000,
}, async t => {
  await t.test('single-task pilot', { timeout: 240_000 }, st => g5PilotDispatchCase(st));
  await t.test('pre-upgrade request identity', { timeout: 240_000 }, st => g5PilotLegacyRequestCase(st));
});

void test('#327 production dispatch preload keeps the off-host attempt bound through replay', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 300_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true));

void test('#339 G5 B waits for the 0060 completion commit of A', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, false, false, undefined, false, undefined, undefined, true));

void test('#339 production planner and critique dispatch A before leasing B', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 420_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'critic-pass', undefined, false, undefined, undefined, true));

void test('#382 Temporal replacement worker recovers claim and custody receipts', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 480_000,
}, t => g5PilotAdmissionCase(t, 'claim-successor-restart'));

void test('#384 G5 terminal policy projects abandon and cancellation through the Goal worker', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 480_000,
}, async t => {
  await g5PilotAdmissionCase(t, 'terminal-abandon');
  await g5PilotAdmissionCase(t, 'terminal-cancel');
});

void test('#383 G5 material revision preserves the logical run and requires fresh approval', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 480_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, false, undefined, false, undefined, 'material'));

void test('#383 G5 unrelated base movement preserves the approved revision', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 300_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, false, undefined, false, undefined, 'neutral'));

void test('#383 G5 forged base refresh cannot move the publish base', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 300_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, false, undefined, false, undefined, 'forged'));

void test('F-06 G5 exported manifest denies out-of-scope workload changes', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, true));

void test('G5 worker proof is denied on an upgraded deployment before explicit commission', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 240_000,
}, t => g5PilotDispatchCase(t, false, true));
