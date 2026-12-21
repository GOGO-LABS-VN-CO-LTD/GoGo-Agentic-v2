import { SignedCallerGrantReissueSchema } from '../src/contracts/caller-grant-reissue.ts';
import { canonicalDigest } from '../src/contracts/digests.ts';
import { samePlan } from '../src/contracts/scope.ts';
import { g5PilotEnvironment } from '../src/entry/g5-attempt-contracts.ts';
import { readPilotCustodyPlan } from '../src/entry/g5-pilot-custody.ts';
import { CallerGrantReissueDenied, reissueCallerGrants } from '../src/persistence/caller-grant-reissue.ts';
import { permitted, pilotPlanPath, PilotBlocked, requirePilot, type Host } from './g5-pilot-dispatch.ts';
import type { PilotConfig } from './g5-pilot.ts';

export async function reissuePilotCallerGrants(config: PilotConfig, host: Host, goalId: string, input: unknown) {
  const settings = config.dispatch;
  requirePilot(settings && config.environmentId === g5PilotEnvironment, 'caller_reissue_run');
  const { runId, tenantRoot, worktreeRoot } = settings;
  const path = pilotPlanPath(config, runId);
  const parsed = SignedCallerGrantReissueSchema.safeParse(input);
  requirePilot(parsed.success, 'caller_reissue_proof');
  const { claims } = parsed.data;
  requirePilot(path.goalId === goalId && samePlan(claims.path, path) && claims.runId === runId
    && claims.environmentId === config.environmentId && claims.policyDigest === config.policyDigest, 'caller_reissue_binding');
  const { context } = await host.resolve('owner');
  requirePilot(host.provision, 'caller_reissue_provision');
  const sourceCustody = 'mode' in claims ? await permitted('caller_reissue_custody', async () => {
    const source = await readPilotCustodyPlan({
      tenantRoot, worktreeRoot, environmentId: config.environmentId, policyDigest: config.policyDigest, plan: path,
    }, 'caller_reissue_custody');
    requirePilot(canonicalDigest(source) === claims.sourceCustodyDigest, 'caller_reissue_custody');
    return source.grants;
  }) : undefined;
  try {
    return await reissueCallerGrants(await host.provision(), {
      context, externalId: config.identities.owner.externalId,
      policyVersion: config.rolePolicy.policyId, journalHead: () => host.journal.head(), ...(sourceCustody && { sourceCustody }),
    }, parsed.data);
  } catch (error) {
    throw new PilotBlocked(error instanceof CallerGrantReissueDenied ? error.message : 'caller_reissue_failed', { cause: error });
  }
}
