import { test } from 'node:test';
import { g5PilotDispatchCase } from './g5-pilot-dispatch.ts';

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
