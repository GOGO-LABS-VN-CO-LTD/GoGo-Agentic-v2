import { test } from 'node:test';
import { g5PilotAdmissionCase, g5PilotDispatchCase } from './g5-pilot-dispatch.ts';

void test('#382 Temporal replacement worker recovers claim and custody receipts', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 480_000,
}, t => g5PilotAdmissionCase(t, 'claim-successor-restart'));

void test('#383 G5 material revision preserves the logical run and requires fresh approval', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 480_000,
}, t => g5PilotDispatchCase(t, false, false, undefined, undefined, true, false, undefined, false, undefined, 'material'));

void test('#497 Owner closes an approved Goal before admission', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 480_000,
}, t => g5PilotAdmissionCase(t, 'close-unadmitted'));
