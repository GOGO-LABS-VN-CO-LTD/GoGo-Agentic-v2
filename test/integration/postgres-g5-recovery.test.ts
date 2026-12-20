import { test } from 'node:test';
import { registerRecoveryA, registerRecoveryB } from './postgres-g5-recovery.ts';

void test('PostgreSQL G5 recovery', async t => {
  const optedIn = process.env.V2_PG_IT === '1';
  await registerRecoveryA(t, optedIn);
  await registerRecoveryB(t, optedIn);
});
