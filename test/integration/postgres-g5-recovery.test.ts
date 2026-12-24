import { test } from 'node:test';
import { registerRecoveryCases } from './postgres-g5-recovery.ts';
import { registerRecoveryResumeCases } from './postgres-g5-recovery-resume.ts';

void test('PostgreSQL G5 recovery', async t => {
  const optedIn = process.env.V2_PG_IT === '1';
  await registerRecoveryCases(t, optedIn);
  await registerRecoveryResumeCases(t, optedIn);
});
