import { test } from 'node:test';
import { g5DeploymentTransitionCase } from './g5-pilot-dispatch.ts';

const options = { skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 300_000 };

void test('#441 Owner transition preserves and completes the original pilot RUN', options,
  t => g5DeploymentTransitionCase(t, 'terminal'));

void test('#441 Owner transition rejects drift and serializes receipt commits', options,
  t => g5DeploymentTransitionCase(t, 'denial-race'));
