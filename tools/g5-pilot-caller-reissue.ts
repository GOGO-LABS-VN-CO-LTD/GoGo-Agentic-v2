import { SignedCallerGrantReissueSchema } from '../src/contracts/caller-grant-reissue.ts';
import { samePlan } from '../src/contracts/scope.ts';
import { g5PilotEnvironment } from '../src/entry/g5-attempt-contracts.ts';
import { CallerGrantReissueDenied, reissueCallerGrants } from '../src/persistence/caller-grant-reissue.ts';
import { pilotPlanPath, PilotBlocked, requirePilot, type Host } from './g5-pilot-dispatch.ts';
import type { PilotConfig } from './g5-pilot.ts';

export async function reissuePilotCallerGrants(config: PilotConfig, host: Host, goalId: string, input: unknown) {
  const runId = config.dispatch?.runId;
  requirePilot(runId && config.environmentId === g5PilotEnvironment, 'caller_reissue_run');
  const path = pilotPlanPath(config, runId);
  const parsed = SignedCallerGrantReissueSchema.safeParse(input);
  requirePilot(parsed.success, 'caller_reissue_proof');
  const { claims } = parsed.data;
  requirePilot(path.goalId === goalId && samePlan(claims.path, path) && claims.runId === runId
    && claims.environmentId === config.environmentId && claims.policyDigest === config.policyDigest, 'caller_reissue_binding');
  const { context } = await host.resolve('owner');
  requirePilot(host.provision, 'caller_reissue_provision');
  try {
    return await reissueCallerGrants(await host.provision(), {
      context, externalId: config.identities.owner.externalId,
      policyVersion: config.rolePolicy.policyId, journalHead: () => host.journal.head(),
    }, parsed.data);
  } catch (error) {
    throw new PilotBlocked(error instanceof CallerGrantReissueDenied ? error.message : 'caller_reissue_failed', { cause: error });
  }
}
