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

  const { g5PilotDispatchCase, slotBPublicationCases } = await import('./g5-pilot-dispatch.ts');
  for (const boundary of slotBPublicationCases) {
    await t.test('#288 G5 publication via worker entry and Owner CLI: ' + boundary, {
      skip: !optedIn, timeout: 240_000,
    }, t => g5PilotDispatchCase(t, false, false, undefined, boundary));
  }
  const { g5PilotAdmissionCase } = await import('./g5-pilot-dispatch.ts');
  await t.test('#379 signed renewal resumes expired admission through SQL completion', {
    skip: !optedIn, timeout: 360_000,
  }, t => g5PilotAdmissionCase(t, 'expired'));
});

void test('PostgreSQL G5 ordered pilot admission', async t => {
  const { g5PilotAdmissionCase, g5PilotWindowCase, pilotAdmissionCases } = await import('./g5-pilot-dispatch.ts');
  for (const mode of pilotAdmissionCases) {
    await t.test('#365 production dispatch and planning: ' + mode, { skip: !optedIn, timeout: 240_000 },
      t => g5PilotAdmissionCase(t, mode));
  }
  await t.test('#372 G5 pilot launcher manifests bind each run to its G3 window', { skip: !optedIn, timeout: 240_000 },
    g5PilotWindowCase);
});
