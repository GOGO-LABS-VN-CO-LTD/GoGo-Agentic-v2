import { fixtureReviewFor } from '../../fixtures/critique.ts';
import { setTimeout as delay } from 'node:timers/promises';
import type { PlanDigests } from '../../../src/contracts/admission.ts';
import type { ActionIntent, DeliveryAttempt, PlanVersion } from '../../../src/contracts/domain.ts';
import { createTrustedAdapter } from '../../../src/contracts/identity.ts';
import type { VerifiedSession } from '../../../src/contracts/identity.ts';
import { Effects } from '../../../src/persistence/effects.ts';
import type { ResolveEffect } from '../../../src/persistence/effects.ts';
import { ConnectionBroker, postgresPool } from '../../../src/persistence/postgres.ts';
import type { JournalHead } from '../../../src/persistence/postgres.ts';
import { fixtureDispatchCheck } from '../pg-fixture.ts';
import type { Snapshot } from '../../../src/temporal/workflows/protocol.ts';

export type DispatchWorkerInput = {
  connectionString: string;
  head: JournalHead;
  session: VerifiedSession;
  intent: ActionIntent;
  attempt: DeliveryAttempt;
  args: unknown;
  facts: Awaited<ReturnType<ResolveEffect>>;
  digests: PlanDigests;
  plan: PlanVersion;
  workflow: Snapshot;
};

async function dispatch(input: DispatchWorkerInput) {
  const context = createTrustedAdapter(() => input.session)(undefined);
  const pool = postgresPool(input.connectionString, 1);
  const broker = new ConnectionBroker(pool, { head: () => Promise.resolve(input.head) });
  const effects = new Effects(broker, () => Promise.resolve(input.facts),
    () => Promise.resolve({ ...input.digests, review: fixtureReviewFor(input.plan) }), fixtureDispatchCheck(input.workflow));
  try {
    await effects.dispatch(context, input.intent, input.attempt, input.args, async () => {
      process.send?.('invoke-entered');
      // The parent kills this process while the remote response is still pending.
      await delay(30_000);
      return { kind: 'response_lost' };
    });
  } finally {
    await pool.end();
  }
}

process.once('message', (input: DispatchWorkerInput) => {
  void dispatch(input).catch((error: unknown) => {
    console.error(error);
    process.exitCode = 1;
  });
});
