import type { TestContext } from 'node:test';

export async function registerRecoveryCases(t: TestContext, optedIn: boolean) {
  const { g5PilotDispatchCase, g5PilotAdmissionCase } = await import('./g5-pilot-dispatch.ts');
  await t.test('#384 G5 lost push acknowledgement runs only the pending pull',
    { skip: !optedIn, timeout: 480_000 }, async t => {
      await t.test('live lease keeps the pending pull on the original attempt',
        { timeout: 240_000 }, t => g5PilotDispatchCase(t, false, false, undefined, 'lost-push-ack'));
      await t.test('expired lease hands the pending pull to one successor',
        { timeout: 240_000 }, t => g5PilotAdmissionCase(t, 'post-push-successor'));
    });
  await t.test('#384 G5 prepare without delivery recovers one successor',
    { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, 'post-lease-successor'));
  for (const [mode, label] of [
    ['expired', 'all three expired grants renew through SQL completion'],
    ['renewal-admission', 'Temporal authorization fence rejects renewal without writes'],
    ['renewal-revoked', 'root revocation blocks export, claim and SQL completion'],
  ] as const) {
    await t.test('#379 ' + label, { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, mode));
  }
  const { g5BudgetContinuityCase } = await import('./g5-pilot-dispatch.ts');
  await t.test('#380 C07 successor preserves the run budget and late settlement', { skip: !optedIn, timeout: 240_000 },
    t => g5BudgetContinuityCase(t, 'C07'));
  await t.test('#380 C21 overlapping windows and shared account reservations', { skip: !optedIn, timeout: 240_000 },
    t => g5BudgetContinuityCase(t, 'C21'));
  await t.test('#382 G5 pre-lease resume after signed renewal and competing commands',
    { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, 'claim-successor'));
}
