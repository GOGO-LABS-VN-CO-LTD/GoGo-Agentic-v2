import { test } from 'node:test';
import { registerRecoveryResumeCases } from './postgres-g5-recovery-resume.ts';

void test('PostgreSQL G5 recovery resume', async t => {
  const optedIn = process.env.V2_PG_IT === '1';
  await registerRecoveryResumeCases(t, optedIn);
});
