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
  await t.test('#483/A-01 Owner closes the failed G3 window and reuses its scope',
    { skip: !optedIn, timeout: 360_000 }, async child => {
      const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
      await g5PilotDispatchCase(child, false, false, undefined, undefined, true, 'window-close');
    });
  await t.test('#483/A-02 live execution work or unsettled G3 usage blocks close',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { g5WindowCloseCase } = await import('./g5-window-close.ts');
      await g5WindowCloseCase(child, 'A-02');
    });
  await t.test('#483/A-03 signed retries and G3 reservations serialize with close',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { g5WindowCloseCase } = await import('./g5-window-close.ts');
      await g5WindowCloseCase(child, 'A-03');
    });
});
