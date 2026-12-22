import { test } from 'node:test';
import { registerTelegramHostPollCases } from './telegram-host-poll.test.ts';

const optedIn = process.env.V2_PG_IT === '1';

void test('PostgreSQL G5 ordered pilot admission', async t => {
  const { g5PilotAdmissionCase, g5PilotWindowCase, pilotAdmissionCases } = await import('./g5-pilot-dispatch.ts');
  for (const mode of pilotAdmissionCases) {
    await t.test('#365 production dispatch and planning: ' + mode, { skip: !optedIn, timeout: 240_000 },
      t => g5PilotAdmissionCase(t, mode));
  }
  await t.test('#372 G5 pilot launcher manifests bind each run to its G3 window', { skip: !optedIn, timeout: 240_000 },
    g5PilotWindowCase);
  await registerTelegramHostPollCases(t, optedIn);
});
