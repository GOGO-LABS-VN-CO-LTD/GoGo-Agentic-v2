import { test } from 'node:test';
import { g5PilotAdmissionCase } from './g5-pilot-dispatch.ts';

void test('#509 close admission fence rejects an applied retry and committed admission', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 480_000,
}, t => g5PilotAdmissionCase(t, 'close-unadmitted-admit-first'));
