import { test } from 'node:test';
import { registerRecoveryCases } from './postgres-g5-recovery.ts';

void test('PostgreSQL G5 recovery', async t => {
  const optedIn = process.env.V2_PG_IT === '1';
  await registerRecoveryCases(t, optedIn);
  await t.test('#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { g5EntryDiagnosticCase } = await import('./g5-entry.ts');
      await g5EntryDiagnosticCase(child);
    });
});
