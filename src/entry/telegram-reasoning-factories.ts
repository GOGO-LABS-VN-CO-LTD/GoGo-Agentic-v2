import type { ClaimedPlanPorts } from '../persistence/telegram-planning-authority.ts';
import type { ClaimedStepDeployment } from '../reasoning/claimed-step.ts';
import { modelIdentity } from '../reasoning/routes.ts';
import { productionCriticRoute, productionPlannerRoute } from './production-planning.ts';
import { telegramProductionRoute } from './telegram-production-config.ts';
import type { TelegramProductionConfig, TelegramReasoningFactoryOutput } from './telegram-production-config.ts';
import { reasoningArtifactCapability } from './telegram-reasoning-custody.ts';
import { telegramReasoningWorkerVerifier } from './telegram-reasoning-worker-proof.ts';

// I6d 5b-2B (tgp1b-i6d5b2-ruling.md live-port table and split; review F-01): the three reasoning release factories the
// managed loader still lacked. Each is built from the commissioned config alone; nothing here reads custody eagerly or
// opens a connection. Keys are read under the full custody checks at each use (reasoningArtifactCapability), and every
// port is live: the claimed-only profile's remaining dispositions (Q5) are refusals inside the runtime, not stand-ins
// here.

// The worker's own process facts: its policy deployment and Product, the signed worker proof verifier under the
// commissioned issuer pin (Q1b, every resolution re-verifies), and the Brain gate collector's `open`, the reasoning
// store key's (as the ordinary root's collector uses its store encryption).
export function telegramReasoningFactory(config: TelegramProductionConfig): TelegramReasoningFactoryOutput {
  const store = reasoningArtifactCapability(config, 'store');
  return {
    policy: { environmentId: config.environmentId, rolePolicy: config.rolePolicy },
    scope: config.scope,
    verifyWorker: telegramReasoningWorkerVerifier(config),
    collector: Object.freeze({ open: store.open }),
  };
}

// The claimed planning binding, built fresh on every call (a fresh manifest clock): this environment, Product, the
// commissioned intake route and the release's planner and critic identities. The claimed readers open only with the
// snapshot key (I4); the intake key is never needed.
export function telegramClaimedPlanningFactory(config: TelegramProductionConfig): ClaimedPlanPorts {
  const route = telegramProductionRoute(config);
  const planner = modelIdentity(productionPlannerRoute);
  const critic = modelIdentity(productionCriticRoute);
  const snapshot = reasoningArtifactCapability(config, 'snapshot');
  return Object.freeze({
    binding: () => ({ environmentId: config.environmentId, scope: config.scope, route, planner, critic, now: new Date() }),
    open: snapshot.open,
  });
}

// Q-A (tgp1b-i6d5b2a-qab.md): the synthesis observation seals and opens under the commissioned observation key only.
export function telegramObservationFactory(config: TelegramProductionConfig): ClaimedStepDeployment['observation'] {
  const observation = reasoningArtifactCapability(config, 'observation');
  return Object.freeze({ keyId: observation.keyId, encryption: Object.freeze({ seal: observation.seal, open: observation.open }) });
}
