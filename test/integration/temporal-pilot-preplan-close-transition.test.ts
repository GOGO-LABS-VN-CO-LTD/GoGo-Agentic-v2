import { test } from 'node:test';
import { preplanOptions } from './g5-preplan-close.ts';
import { g5DeploymentTransitionCase } from './g5-pilot-dispatch.ts';

void test('#450 closes the old Goal before transitioning the approved RUN', preplanOptions,
  t => g5DeploymentTransitionCase(t, 'preplan'));
