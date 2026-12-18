import { test } from 'node:test';

const optedIn = process.env.V2_PG_IT === '1';

void test('PostgreSQL G5 ordered pilot admission', async t => {
  const { g5PilotAdmissionCase, g5PilotWindowCase, pilotAdmissionCases } = await import('./g5-pilot-dispatch.ts');
  for (const mode of pilotAdmissionCases) {
    await t.test('#365 production dispatch and planning: ' + mode, { skip: !optedIn, timeout: 240_000 },
      t => g5PilotAdmissionCase(t, mode));
  }
  await t.test('#372 G5 pilot launcher manifests bind each run to its G3 window', { skip: !optedIn, timeout: 240_000 },
    g5PilotWindowCase);
  // Issue #483 window close runs here: the recovery slot has no admission-guest time left for more cases.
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
