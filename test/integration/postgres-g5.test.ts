import { test } from 'node:test';

const optedIn = process.env.V2_PG_IT === '1';

// These CLI and worker cases use their own databases and Temporal topology.
void test('PostgreSQL G5 cancellation and publication', async t => {
  for (const boundary of ['before_launch', 'running', 'probe_lost', 'publish_dispatched', 'stop_before_cancel'] as const) {
    await t.test('#289 G5 attempt cancellation via Owner CLI and worker entry: ' + boundary, {
      skip: !optedIn, timeout: 240_000,
    }, async t => {
      const { g5PilotDispatchCase } = await import('./g5-pilot-dispatch.ts');
      await g5PilotDispatchCase(t, false, false, boundary);
    });
  }

  const { g5PilotDispatchCase, g5PilotAdmissionCase, slotBPublicationCases } = await import('./g5-pilot-dispatch.ts');
  for (const boundary of slotBPublicationCases) {
    await t.test('#288 G5 publication via worker entry and Owner CLI: ' + boundary, {
      skip: !optedIn, timeout: 240_000,
    }, t => g5PilotDispatchCase(t, false, false, undefined, boundary));
  }
  await t.test('#411 builder usage survives execution worker death before settlement',
    { skip: !optedIn, timeout: 240_000 }, t => g5PilotDispatchCase(t, false, false, undefined, 'usage-crash'));
  await t.test('#384 G5 lost PR acknowledgement reconciles the original attempt',
    { skip: !optedIn, timeout: 240_000 }, t => g5PilotDispatchCase(t, false, false, undefined, 'lost-pull-ack'));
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
  await t.test('#415/A-02 Owner quarantine resolution requires trusted proof',
    { skip: !optedIn, timeout: 720_000 }, async t => {
      await t.test('Owner decisions keep the no-delivery and legacy fences', t =>
        g5PilotAdmissionCase(t, 'terminal-abandon', 'A-02'));
      await t.test('Independent readback proves both digests before Owner adoption', t =>
        g5PilotDispatchCase(t, false, false, undefined, 'lost-pull-ack', false, false, undefined, false, 'A-02'));
      await t.test('Stopped claim remains fenced after an unverified legacy adoption', t =>
        g5PilotAdmissionCase(t, 'post-lease-successor', 'A-02'));
    });
  await t.test('#415/A-03 publication requires a bound publisher',
    { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, 'expired', 'A-03'));
  await t.test('#415/A-05 abandon decision belongs to its Owner command',
    { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, 'terminal-abandon', 'A-05'));
  await t.test('#415/A-06 publication evidence requires the independent reader',
    { skip: !optedIn, timeout: 480_000 }, t => g5PilotAdmissionCase(t, 'post-push-successor', 'A-06'));
});
