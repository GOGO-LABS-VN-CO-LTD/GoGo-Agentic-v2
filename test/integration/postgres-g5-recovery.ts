import type { TestContext } from 'node:test';

export async function registerRecoveryA(t: TestContext, optedIn: boolean, includeFullRecovery = true) {
  const { g5PilotDispatchCase, g5PilotAdmissionCase } = await import('./g5-pilot-dispatch.ts');
  for (const [mode, label] of [
    ['expired', 'all three expired grants renew through SQL completion'],
    ['renewal-admission', 'Temporal authorization fence rejects renewal without writes'],
    ['renewal-revoked', 'root revocation blocks export, claim and SQL completion'],
  ] as const) {
    await t.test('#379 ' + label, { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, mode));
  }
  await t.test('#415/A-02 Owner quarantine resolution requires trusted proof',
    { skip: !optedIn, timeout: 720_000 }, async t => {
      await t.test('Owner decisions keep the no-delivery and legacy fences', t =>
        g5PilotAdmissionCase(t, 'terminal-abandon', 'A-02'));
      await t.test('Independent readback proves both digests before Owner adoption', t =>
        g5PilotDispatchCase(t, false, false, undefined, 'lost-pull-ack', false, false, undefined, false, 'A-02'));
      await t.test('Stopped claim remains fenced after an unverified legacy adoption', t =>
        g5PilotAdmissionCase(t, 'post-lease-successor', 'A-02'));
    });
  if (!includeFullRecovery) return;
  await t.test('#497 Owner releases a stopped claim after caller grant expiry',
    { skip: !optedIn, timeout: 480_000 }, async child => {
      const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
      await g5PilotDispatchCase(child, false, false, 'release-stopped');
    });
  await t.test('#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
    { skip: !optedIn, timeout: 240_000 }, async child => {
      const { g5EntryDiagnosticCase } = await import('./g5-entry.ts');
      await g5EntryDiagnosticCase(child);
    });
}

export async function registerRecoveryB(t: TestContext, optedIn: boolean, includeFullRecovery = true) {
  const { g5PilotDispatchCase, g5PilotAdmissionCase, g5BudgetContinuityCase } = await import('./g5-pilot-dispatch.ts');
  await t.test('#384 G5 lost push acknowledgement runs only the pending pull',
    { skip: !optedIn, timeout: 480_000 }, async t => {
      await t.test('live lease keeps the pending pull on the original attempt',
        { timeout: 240_000 }, t => g5PilotDispatchCase(t, false, false, undefined, 'lost-push-ack'));
      await t.test('expired lease hands the pending pull to one successor',
        { timeout: 240_000 }, t => g5PilotAdmissionCase(t, 'post-push-successor'));
    });
  await t.test('#384 G5 prepare without delivery recovers one successor',
    { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, 'post-lease-successor'));
  await t.test('#380 C07 successor preserves the run budget and late settlement', { skip: !optedIn, timeout: 240_000 },
    t => g5BudgetContinuityCase(t, 'C07'));
  await t.test('#380 C21 overlapping windows and shared account reservations', { skip: !optedIn, timeout: 240_000 },
    t => g5BudgetContinuityCase(t, 'C21'));
  await t.test('#382 G5 pre-lease resume after signed renewal and competing commands',
    { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, 'claim-successor'));
  await t.test('#415/A-05 abandon decision belongs to its Owner command',
    { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, 'terminal-abandon', 'A-05'));
  if (!includeFullRecovery) return;
  await t.test('#499 Owner releases pre-publish denials with zero publication effects',
    { skip: !optedIn, timeout: 480_000 }, async child => {
      const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
      await child.test('empty diff', attempt => g5PilotDispatchCase(attempt, false, false, 'release-empty-diff'));
      await child.test('outside allowed path', attempt => g5PilotDispatchCase(attempt, false, false, 'release-outside-path'));
    });
}

// The historical publication + recovery gate owns only the original ten cases.
export async function registerRecoveryCases(t: TestContext, optedIn: boolean) {
  await registerRecoveryA(t, optedIn, false);
  await registerRecoveryB(t, optedIn, false);
}
