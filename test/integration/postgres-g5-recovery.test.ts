import { test } from 'node:test';
import { registerRecoveryCases } from './postgres-g5-recovery.ts';

void test('PostgreSQL G5 recovery', async t => {
  const optedIn = process.env.V2_PG_IT === '1';
  await registerRecoveryCases(t, optedIn);
});
