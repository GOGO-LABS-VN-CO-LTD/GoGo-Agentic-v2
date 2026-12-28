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
  await t.test('#538 G5 resumes the same run after pre-publish denial',
    { skip: !optedIn, timeout: 480_000 }, async child => {
      const { g5PilotAdmissionCase } = await import('./g5-pilot-dispatch.ts');
      await child.test('missing ledger and competing resume callers', t => g5PilotAdmissionCase(t, 'd1-missing-ledger'));
      await child.test('existing empty ledger and conflicting evidence', t => g5PilotAdmissionCase(t, 'd1-empty-ledger'));
      await child.test('revoked repository grant refuses a successor', t => g5PilotAdmissionCase(t, 'd1-revoked-root'));
    });
  await t.test('#545 G5 reissues expired caller grants without a deployment transition',
    { skip: !optedIn, timeout: 480_000 }, async child => {
      const { g5PilotAdmissionCase } = await import('./g5-pilot-dispatch.ts');
      await g5PilotAdmissionCase(child, 'same-deployment-reissue');
    });
  await t.test('#544 G5 resumes a pre-#503 denial with Owner proof', { skip: !optedIn, timeout: 480_000 }, async child => {
    const { g5PilotAdmissionCase } = await import('./g5-pilot-dispatch.ts');
    await g5PilotAdmissionCase(child, 'd1-legacy');
  });
  // #587: the same zero-absence path on the CP2 tuple after all three grants expired and were renewed. Its own protected
  // case (not a child of #544), with the per-case budget the #544 case has.
  await t.test('#587 G5 resumes the CP2 tuple after three renewals', { skip: !optedIn, timeout: 480_000 }, async child => {
    const { g5PilotAdmissionCase } = await import('./g5-pilot-dispatch.ts');
    await g5PilotAdmissionCase(child, 'd1-legacy-renewed');
  });
  await t.test('#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { g5EntryDiagnosticCase } = await import('./g5-entry.ts');
      await g5EntryDiagnosticCase(child);
    });
});
