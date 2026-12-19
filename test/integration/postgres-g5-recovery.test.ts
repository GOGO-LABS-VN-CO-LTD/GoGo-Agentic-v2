import { test } from 'node:test';
import { registerRecoveryCases } from './postgres-g5-recovery.ts';

void test('PostgreSQL G5 recovery', async t => {
  const optedIn = process.env.V2_PG_IT === '1';
  await registerRecoveryCases(t, optedIn);
  await t.test('#497 Owner releases a stopped claim after caller grant expiry',
    { skip: !optedIn, timeout: 480_000 }, async child => {
      const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
      await g5PilotDispatchCase(child, false, false, 'release-stopped');
    });
  await t.test('#499 Owner releases pre-publish denials with zero publication effects',
    { skip: !optedIn, timeout: 480_000 }, async child => {
      const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
      await child.test('empty diff', attempt => g5PilotDispatchCase(attempt, false, false, 'release-empty-diff'));
      await child.test('outside allowed path', attempt => g5PilotDispatchCase(attempt, false, false, 'release-outside-path'));
    });
  await t.test('#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { g5EntryDiagnosticCase } = await import('./g5-entry.ts');
      await g5EntryDiagnosticCase(child);
    });
});
