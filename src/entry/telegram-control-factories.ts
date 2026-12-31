import { directIntakeProvisioner } from '../context/direct-intake.ts';
import { EvidenceFailure } from '../context/collection.ts';
import type { Goal } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { sameScope, sameSubject } from '../contracts/scope.ts';
import type { ArtifactEncryption } from '../persistence/artifact-encryption.ts';
import type { ConnectionPool } from '../persistence/postgres.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';
import { telegramIntakeArtifact, TelegramIntakeReadersSchema } from '../planning/telegram-intake-evidence.ts';
import type { TelegramIntakeReader } from '../planning/telegram-intake-evidence.ts';
import { readHostCredential } from './g5-host-files.ts';
import { controlIntakeSeal, controlProvisionPool, controlWorkerCredential } from './telegram-control-custody.ts';
import { provisionedGrant, telegramProductionRoute } from './telegram-production-config.ts';
import type { TelegramControlGoalArtifacts, TelegramProductionConfig, TelegramProductionDeployment } from './telegram-production-config.ts';
import { telegramControlWorkerVerifier } from './telegram-reasoning-worker-proof.ts';

// I6d 5c-2 (#574, tgp1b-i6d5c-shape.md "5c-2" rows 1-4): the control process's release factory, registered as the managed
// `control` port. Built from the commissioned config alone: nothing here reads custody or opens a connection when it is
// built. What needs the opened host (the app pool, the resolved worker context, the notice receiver bound to it, the
// bot transport) is bound later by the entry (telegram-production.ts).

// The one live Goal artifact intake of the control process, used by the poll lane's create and the control worker's
// Commands alike. `resolve` builds the Owner's request as the Goal's one direct input, for a Telegram Owner of the
// commissioned Product creating a Goal of that Product and environment, owned by that Owner; anything else is denied.
// `provision` writes the lineage, the commissioned readers' ACLs, the artifact, its `input` binding and the `direct`
// origin in one v2_provision transaction after the create committed (direct-intake.ts). The sealer seals only.
export function telegramControlGoalArtifacts(input: Readonly<{ environmentId: string; route: TelegramIntakeRoute; keyId: string;
  readers: readonly TelegramIntakeReader[]; pool: ConnectionPool; encryption: Pick<ArtifactEncryption, 'seal'> }>): TelegramControlGoalArtifacts {
  const { environmentId, route, keyId, pool } = input;
  const readers = TelegramIntakeReadersSchema.parse(input.readers);
  const source = input.encryption;
  const encryption = Object.freeze({ seal: (...args: Parameters<ArtifactEncryption['seal']>) => source.seal(...args) });
  const resolve = (context: TenantContext, goal: Goal) => {
    if (context.channel !== 'gogo_telegram' || context.principal.role !== 'owner' || !sameScope(context.principal.scope, route.scope)
        || !sameScope(goal.path.scope, route.scope) || goal.environmentId !== environmentId
        || !sameSubject(goal.owner, context.principal.subject)) {
      return Promise.reject(new EvidenceFailure('evidence_denied'));
    }
    return Promise.resolve([telegramIntakeArtifact(goal, route, keyId)]);
  };
  return Object.freeze({ pool, encryption, resolve, provision: directIntakeProvisioner(pool, encryption, readers) });
}

export function telegramControlFactory(config: TelegramProductionConfig): TelegramProductionDeployment['control'] {
  const commission = config.control;
  if (!commission) throw new Error('telegram_production_config');
  const sealer = controlIntakeSeal(config);
  const pool = controlProvisionPool(config);
  const goalArtifacts = telegramControlGoalArtifacts({ environmentId: config.environmentId, route: telegramProductionRoute(config),
    keyId: sealer.keyId, readers: commission.intakeReaders, pool, encryption: { seal: sealer.seal } });
  return Object.freeze({
    readWorkerCredential: controlWorkerCredential(config),
    verifyWorker: telegramControlWorkerVerifier(config),
    // Re-read on every lookup under the same custody checks as the host's own reader; bound to the Owner (R2).
    grant: provisionedGrant(config, () => readHostCredential(config.grantsFile, config.forbiddenRoots, 'telegram_production_grants')),
    goalArtifacts,
    intakeKeyId: commission.intakeKey.keyId,
    intakeReaders: commission.intakeReaders,
    close: () => pool.close(),
  });
}
