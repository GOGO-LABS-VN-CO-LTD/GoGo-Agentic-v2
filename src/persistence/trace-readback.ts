import { canonicalDigest } from '../contracts/digests.ts';
import { ApprovalSchema, EventSchema } from '../contracts/domain.ts';
import type { Event } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, GoalPathSchema, id, revision, sameGoal } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { UsageInvocationSchema, UsageLedgerRecordSchema } from '../contracts/usage.ts';
import { goalKey, readGoalHead } from './commands.ts';
import { goalResource, ingressRequest } from './ingress-policy.ts';
import type { IngressPolicy } from './ingress-policy.ts';
import type { Sql } from './postgres.ts';

async function readUsageLink(sql: Sql, event: Event) {
  const { rows } = await sql.query(`SELECT l.body AS record, r.body AS invocation FROM v2.usage_ledger l
    JOIN v2.usage_reservations r USING (scope_id, invocation_id, account_id)
    WHERE (l.scope_id,r.goal_id,l.record_id)=($1,$2,$3)`, [...goalKey(event.path), event.reference.evidenceId]);

  for (const row of rows) {
    const record = UsageLedgerRecordSchema.safeParse(row.record).data;
    if (!record || canonicalDigest(record) !== event.reference.digest) continue;
    const invocation = UsageInvocationSchema.safeParse(row.invocation).data;
    if (!invocation || canonicalDigest(invocation) !== canonicalDigest(record.invocation)) continue;
    return { recordId: record.recordId, invocationId: invocation.invocationId, kind: record.kind, phase: invocation.phase,
      ...(record.kind === 'settlement' && { outcome: record.outcome, ...(record.failure && { code: record.failure.class }) }) };
  }
}

export async function readTrace(policy: IngressPolicy, context: TenantContext, environmentId: string,
  path: GoalPath, correlationId: string) {
  const target = GoalPathSchema.parse(path);
  const correlation = id.parse(correlationId);
  const environment = id.parse(environmentId);
  const request = await ingressRequest(policy, context, 'goal.read', goalResource(target), 'planning');
  return policy.gate.authorize(context, request, { kind: 'read' }, async (sql, _token, authorized) => {
    if (authorized.environmentId !== environment) return deny('goal_unavailable');
    await readGoalHead(sql, target, environment);
    const { rows } = await sql.query(`SELECT a.sequence, a.command_id, a.event_kind, a.reference_digest,
        o.event_id, o.body AS event, d.body AS decision
      FROM v2.audit a
      LEFT JOIN v2.outbox o USING (scope_id, goal_id, sequence, command_id)
      LEFT JOIN v2.approvals d ON a.event_kind='approval'
        AND (d.scope_id,d.goal_id,d.decision_sequence,d.command_id)=(a.scope_id,a.goal_id,a.sequence,a.command_id)
      WHERE (a.scope_id,a.goal_id,a.correlation_id)=($1,$2,$3) ORDER BY a.sequence`, [...goalKey(target), correlation]);

    const events = [];
    for (const row of rows) {
      const sequence = revision.parse(Number(row.sequence));
      const commandId = id.parse(row.command_id);
      const kind = row.event_kind as Event['kind'];
      const candidate = EventSchema.safeParse(row.event).data;
      const event = candidate && sameGoal(candidate.path, target) && candidate.sequence === sequence
        && candidate.commandId === commandId && candidate.eventId === row.event_id && candidate.kind === kind
        && candidate.correlationId === correlation && candidate.reference.digest === row.reference_digest ? candidate : undefined;
      const approval = ApprovalSchema.safeParse(row.decision).data;
      const decision = approval && canonicalDigest(approval) === row.reference_digest
        && (!event || approval.approvalId === event.reference.evidenceId) ? {
          approvalId: approval.approvalId, planId: approval.path.planId, outcome: approval.decision,
          ...(approval.taskId !== null && { taskId: approval.taskId }),
        } : undefined;
      const usage = event?.kind === 'usage' ? await readUsageLink(sql, event) : undefined;
      events.push({ sequence, commandId, kind,
        ...(event && { eventId: event.eventId, referenceId: event.reference.evidenceId }),
        ...(decision && { decision }), ...(usage && { usage }),
      });
    }
    return { events };
  });
}
