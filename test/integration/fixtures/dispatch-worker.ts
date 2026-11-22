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
import { fixtureDeployment, fixtureDispatchCheck, fixtureEffectsPolicy, resolveFixtureIdentity } from '../pg-fixture.ts';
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
  stopBeforeInvoke?: boolean;
};

async function dispatch(input: DispatchWorkerInput) {
  const session = createTrustedAdapter(() => input.session)(undefined);
  const pool = postgresPool(input.connectionString, 1);
  try {
    const journal = { head: () => Promise.resolve(input.head) };
    const context = await resolveFixtureIdentity(pool, session, journal);
    let commits = 0;
    const broker = new class extends ConnectionBroker {
      override async run<T>(...args: Parameters<ConnectionBroker['run']>): Promise<T> {
        const result = await super.run(...args);
        if (++commits === 3 && input.stopBeforeInvoke) {
          process.send?.('start-committed');
          await delay(30_000);
        }
        return result as T;
      }
    }(pool, journal, false, fixtureDeployment);
    const effects = new Effects(broker, () => Promise.resolve(input.facts),
      () => Promise.resolve({ ...input.digests, review: fixtureReviewFor(input.plan) }), fixtureEffectsPolicy(pool, journal), fixtureDispatchCheck(input.workflow));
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
