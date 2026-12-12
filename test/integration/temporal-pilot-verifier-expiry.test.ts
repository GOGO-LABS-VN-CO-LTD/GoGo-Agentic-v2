import { test } from 'node:test';
import { g5VerifierAuthorityCase } from './g5-pilot-dispatch.ts';

void test('#443 G5 publish denies an expired verifier until the same tuple is signed again', {
  skip: process.env.V2_TEMPORAL_IT !== '1', timeout: 300_000,
}, t => g5VerifierAuthorityCase(t, 'expiry'));
