import { verifyImportedApproval } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, sameScope } from '../contracts/scope.ts';
import type { PlanPath } from '../contracts/scope.ts';
import { loadPlan, lockGoal } from './commands.ts';
import type { ConnectionBroker } from './postgres.ts';

type V1Journal = {
  goal_plan_revisions: { plan: string }[];
  scope_approvals: { approval_digest: string; manifest: string; owner: string; at: string }[];
};

export async function importV1Goal(broker: ConnectionBroker, caller: TenantContext, target: PlanPath,
  source: { journal: V1Journal }): Promise<void> {
  if (!sameScope(caller.principal.scope, target.scope)) return deny('v1_import_scope_mismatch');
  await broker.run(caller, { purpose: 'command', action: 'read' }, async sql => {
    await loadPlan(sql, caller, target, await lockGoal(sql, target), target.planId);
    const revision = source.journal.goal_plan_revisions[0];
    const approval = source.journal.scope_approvals[0];
    if (!revision || !approval) return deny('v1_import_source_set_mismatch');
    verifyImportedApproval({
      version: 1, canonicalizationVersion: 1, runtimeDigestVersion: 1,
      legacyApprovalDigest: approval.approval_digest, legacyActorId: approval.owner, decidedAt: approval.at,
      planBytesBase64: Buffer.from(revision.plan).toString('base64'),
      manifestBytesBase64: Buffer.from(approval.manifest).toString('base64'),
      findingHistory: [],
    });
    // RED cut: the caller can validate W3, leaving the candidate history empty for the reopened readback.
  });
}
