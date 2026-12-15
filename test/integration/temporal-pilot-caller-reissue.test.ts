import { test } from 'node:test';
import { g5DeploymentTransitionCase } from './g5-pilot-dispatch.ts';

void test('#454 expired Owner callers renew three roots and admit the original RUN successor',
  { skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 300_000 }, t => g5DeploymentTransitionCase(t, 'caller-resume'));
