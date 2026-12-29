import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import type { PolicyDecision } from '../../src/contracts/policy.ts';
import { deny } from '../../src/contracts/scope.ts';
import { ContextCollector } from '../../src/context/collection.ts';
import { BrainQueries } from '../../src/persistence/brain.ts';
import { Commands } from '../../src/persistence/commands.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import type { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { OwnerReview } from '../../src/planning/review-ingress.ts';
import { ReasoningStore } from '../../src/reasoning/store.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';

// Pre-014 tests exercise RLS and domain behavior with the memberships and grants of their original fixtures.
// S4a entry-point tests construct the production handlers with a real PolicyGate.
function legacyPolicy(broker: Pick<ConnectionBroker, 'run'>): IngressPolicy {
  const decision = { epoch: { version: 1, scopeEpoch: 0, denyWatermark: 0, denyHead: '0'.repeat(64),
    rolePolicyDigest: '0'.repeat(64), environmentId: 'legacy-fixture' } } as PolicyDecision;
  return {
    grant: () => Promise.resolve(undefined),
    gate: {
      authorize: (context, request, _binding, work, checks) => broker.run(context, {
        purpose: request.operation === 'goal.read' || request.operation === 'goal.redrive' || request.operation === 'scope.read' || request.operation.startsWith('telegram.command.')
          ? 'command' : request.purpose,
        action: request.operation === 'evidence.export' ? 'export' : 'read',
      }, async sql => {
        if (request.operation === 'evidence.export' && checks?.recheck && !await checks.recheck(sql, decision)) {
          return deny('export_consent_required');
        }
        return work(sql, undefined as never, decision);
      }),
      authorizeIn: () => Promise.resolve(decision),
    },
  };
}

function commandPurpose(broker: ConnectionBroker): ConnectionBroker {
  const run: ConnectionBroker['run'] = (context, request, work) => broker.run(context, { ...request, purpose: 'command' }, work);
  return new Proxy(broker, { get: (target, name): unknown => name === 'run' ? run : Reflect.get(target, name) });
}

export class LegacyCommandsFixture extends Commands {
  constructor(broker: ConnectionBroker, authority?: ConstructorParameters<typeof Commands>[3] & { goalArtifacts?: typeof emptyGoalIntake }, answerBroker?: ConnectionBroker) {
    super(commandPurpose(broker), legacyPolicy(broker), authority?.goalArtifacts ?? emptyGoalIntake, authority, answerBroker && commandPurpose(answerBroker));
  }
}

export class LegacyGoalIngressFixture extends GoalIngress {
  constructor(...[broker, commands, client, environment, options]: [...IngressHead, ConstructorParameters<typeof GoalIngress>[5]?]) {
    super(broker, commands, client, environment, legacyPolicy(broker), options);
  }
}

type OmitLast<T extends readonly unknown[]> = T extends [...infer Head, unknown] ? Head : never;
// GoalIngress's broker, commands, client and environment (its policy and options are the fixture's).
type IngressHead = ConstructorParameters<typeof GoalIngress> extends [infer B, infer C, infer K, infer E, ...unknown[]] ? [B, C, K, E] : never;

export class LegacyOwnerReviewFixture extends OwnerReview {
  constructor(broker: ConnectionBroker, ingress: ConstructorParameters<typeof OwnerReview>[1],
    authority?: ConstructorParameters<typeof OwnerReview>[3]) {
    super(broker, ingress, legacyPolicy(broker), authority);
  }
}

export class LegacyBrainQueriesFixture extends BrainQueries {
  constructor(broker: ConnectionBroker) { super(legacyPolicy(broker)); }
}

type CollectorArgs = ConstructorParameters<typeof ContextCollector>;
export class LegacyContextCollectorFixture extends ContextCollector {
  constructor(broker: CollectorArgs[0], purposes: CollectorArgs[1], resolve: CollectorArgs[2], receipt: CollectorArgs[3], now?: () => number) {
    super(broker, purposes, resolve, receipt, legacyPolicy(broker), undefined, now);
  }
}

export class LegacyReasoningStoreFixture extends ReasoningStore {
  constructor(...args: OmitLast<OmitLast<Required<ConstructorParameters<typeof ReasoningStore>>>>) {
    super(...args, new LegacyCommandsFixture(args[0]));
  }
}
