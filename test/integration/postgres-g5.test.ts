import { test } from 'node:test';
import { registerPublicationCases } from './postgres-g5-publication.ts';
import { registerRecoveryCases } from './postgres-g5-recovery.ts';

const optedIn = process.env.V2_PG_IT === '1';

// The protected roster before #420 still runs both groups under this suite title.
void test('PostgreSQL G5 cancellation and publication', async t => {
  await registerPublicationCases(t, optedIn, 'legacy');
  await registerRecoveryCases(t, optedIn);
});
