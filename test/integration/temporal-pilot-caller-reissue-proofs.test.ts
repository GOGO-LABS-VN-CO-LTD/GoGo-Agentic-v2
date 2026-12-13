import { test } from 'node:test';
import { g5DeploymentTransitionCase } from './g5-pilot-dispatch.ts';

void test('#454 Owner caller proof rejects drift and concurrent retries share one receipt',
  { skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 300_000 }, t => g5DeploymentTransitionCase(t, 'caller-proofs'));
