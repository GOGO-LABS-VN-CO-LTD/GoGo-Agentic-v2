import { z } from 'zod';
import { requireLivePlan } from '../contracts/admission.ts';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import type { Handoff } from '../contracts/domain.ts';
import type { Capability, Grant, GrantRef } from '../contracts/expansion.ts';
import { sameGrant } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { LifecycleRecordSchema } from '../contracts/lifecycle.ts';
import type { OwnerControl } from '../contracts/lifecycle.ts';
import { DomainDenial, sameGoal, samePlan, sameTask } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath } from '../contracts/scope.ts';
import { reassignHandoff } from '../contracts/transitions.ts';
import { parseTurn } from '../reasoning/store.ts';
import { assertControlGrant, databaseTime, goalKey, loadPlan, resolvePlanAuthority } from './commands.ts';
import type { ResolvePlanDigests, lockGoal } from './commands.ts';
import { scopeKey, tenantBinding, transactionIO } from './postgres.ts';
import type { Sql } from './postgres.ts';
import { requirePrincipalOrigin } from './principal-broker.ts';

type Control = Extract<OwnerControl, { kind: 'reassign_handoff' }>;

type HandoffReassignmentBinding = {
  checkpoint: EvidenceRef;
  handoff: Handoff;
  recipient: { context: TenantContext; externalDigest: string };
  capability: Capability;
  authorization: GrantRef;
  grant: GrantRef;
  grants: readonly Grant[];
};

// Existing callers can supply an explicit authority for the active checkpoint.
export type ResolveHandoffReassignment = (context: TenantContext, path: GoalPath, checkpoint: EvidenceRef,
  epoch: number) => Promise<HandoffReassignmentBinding | undefined>;

export async function bindHandoffReassignment(sql: Sql, context: TenantContext, path: GoalPath,
  head: Awaited<ReturnType<typeof lockGoal>>, control: Control, resolvePlanDigests: ResolvePlanDigests,
  resolve?: ResolveHandoffReassignment): Promise<boolean> {
  const wait = head.workflow_wait;
  const tenant = tenantBinding(sql);
  if (wait?.kind !== 'handoff' || !tenant?.deployment) return false;

  const keys = goalKey(path);
  const source = await sql.query(`SELECT workflow_control FROM v2.outbox
    WHERE (scope_id,goal_id)=($1,$2) AND sequence <= $3 AND workflow_control->>'kind' IN ('reasoned','plan','material_replan')
    ORDER BY sequence DESC LIMIT 1`, [...keys, head.workflow_sequence]);
  const record = LifecycleRecordSchema.safeParse(source.rows[0]?.workflow_control).data;
  if (record?.kind !== 'reasoned' || record.wait?.kind !== 'handoff'
      || canonicalDigest(record.checkpoint) !== wait.digest || canonicalDigest(record.wait.reference) !== wait.digest
      || Date.parse(record.wait.deadline) !== wait.deadlineMs) return false;

  try {
    const turn = await sql.query(`WITH requests AS (
      SELECT body FROM v2.reasoning_requests WHERE (scope_id,goal_id,sequence)=($1,$2,$3)
      UNION ALL
      SELECT body FROM v2.reasoning_retries WHERE (scope_id,goal_id,sequence)=($1,$2,$3)
    )
    SELECT requests.body FROM requests JOIN v2.reasoning_turns t ON t.invocation_id=requests.body#>>'{invocation,invocationId}'
    WHERE (t.scope_id,t.goal_id,t.sequence,t.stage)=($1,$2,$3,'checkpoint') AND t.body->>'digest'=$4`,
    [...keys, record.checkpoint.revision, record.checkpoint.digest]);
    if (turn.rows.length !== 1) return false;
    const { intent } = parseTurn(turn.rows[0]?.body);
    if (!sameGoal(intent.path, path)) return false;

    const live = await resolvePlanAuthority(context, await loadPlan(sql, context, path, head, intent.path.planId), resolvePlanDigests);
    if (!resolve) {
      const plan = requireLivePlan(context, live);
      if ((head.plan_id !== null && head.plan_id !== plan.path.planId)
          || !samePlan(intent.path, plan.path) || !plan.tasks.some(task => sameTask(intent.path, task.path))
          || intent.planDigest !== planDigest(plan) || intent.scopeEpoch !== live.scopeEpoch
          || !record.wait.recipientDigest || record.wait.epoch > wait.epoch
          || (record.wait.epoch === wait.epoch && record.wait.recipientDigest !== wait.recipientDigest)) return false;
      // Scope-local task grants must resolve to exactly this Goal and plan, including in plan history.
      const { rows: [authority] } = await sql.query(`SELECT
        clock_timestamp() < to_timestamp($5::double precision / 1000)
        AND (SELECT count(*)=1 AND bool_and((goal_id,plan_id)=($2,$3))
          FROM v2.plan_tasks WHERE scope_id=$1 AND task_id=$4)
        AND v2.handoff_reassignment_grants($1,$4,$6) AS allowed`,
      [...keys, intent.path.planId, intent.path.taskId, wait.deadlineMs, control.recipientDigest]);
      return authority?.allowed === true;
    }

    const binding = await transactionIO(() => resolve(context, path, record.checkpoint, wait.epoch));
    if (!binding) return false;
    const { checkpoint, handoff, recipient: { context: recipient, externalDigest }, capability, authorization, grant, grants } = binding;
    if (canonicalDigest(checkpoint) !== wait.digest || !sameGoal(handoff.path, path)
        || canonicalDigest(handoff.recipient) !== wait.recipientDigest
        || canonicalDigest(recipient.principal.subject) !== control.recipientDigest
        || Date.parse(handoff.deadline) !== wait.deadlineMs) return false;

    requirePrincipalOrigin(recipient, tenant.deployment);
    const { rows: [member] } = await sql.query('SELECT * FROM v2.resolve_principal($1,$2,$3)',
      [recipient.channel, externalDigest, scopeKey(path.scope)]);
    if (member?.actor_id !== recipient.principal.subject.actorId || member.principal_id !== recipient.principal.subject.principalId
        || member.role !== recipient.principal.role || Number(member.epoch) !== recipient.scopeEpoch) return false;

    if (!sameTask(intent.path, handoff.path)
        || intent.planDigest !== handoff.planDigest || intent.scopeEpoch !== handoff.scopeEpoch) return false;

    const ownerGrant = grants.find(entry => sameGrant(entry, authorization));
    const recipientGrant = grants.find(entry => sameGrant(entry, grant));
    if (!ownerGrant || !recipientGrant) return false;
    // ConnectionBroker holds the shared recovery fence through the event commit.
    // Revocations, membership updates and identity changes take the same fence exclusively.
    await assertControlGrant(sql, ownerGrant);
    await assertControlGrant(sql, recipientGrant);
    const now = await databaseTime(sql);
    reassignHandoff(context, recipient, { version: 1, expectedEpoch: wait.epoch, recipient: recipient.principal.subject,
      authorization, grant }, { version: 1, live, capability, handoff, grants: {
      version: 1, now, policyVersion: ownerGrant.policyVersion, denyWatermark: tenant.head.sequence,
      replayedDenyWatermark: tenant.head.sequence, grants, revokedGrantIds: [],
    } });
    return true;
  } catch (error) {
    if (error instanceof z.ZodError || error instanceof DomainDenial) return false;
    throw error;
  }
}
