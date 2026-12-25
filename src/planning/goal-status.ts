import { z } from 'zod';
import { ExecutionStateSchema } from '../contracts/domain.ts';
import { deny, id, sameSubject } from '../contracts/scope.ts';
import type { GoalPath, Subject } from '../contracts/scope.ts';
import type { TelegramAddress } from '../contracts/identity.ts';
import { UsageUnitSchema, usageSubtotal } from '../contracts/usage.ts';
import { goalKey, intakeCancelled, readGoalHead } from '../persistence/commands.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { Sql } from '../persistence/postgres.ts';
import { TelegramSenderDenied } from '../persistence/telegram-binding.ts';
import type { TelegramReadBinding } from '../persistence/telegram-binding.ts';

// #353: the /goal-status projection of one Goal. Every field is a stored fact of that Goal; the reply composes them.
export type GoalStatusProjection = {
  goalId: string;
  phase: string;
  blockers: string[];
  plan: { planId: string; revision: number; digest: string; scopeEpoch: number } | null;
  tasks: { taskId: string; states: z.infer<typeof ExecutionStateSchema>[]; agents: string[] }[];
  usage: { settled: number; inputTokens: ReturnType<typeof usageSubtotal>; outputTokens: ReturnType<typeof usageSubtotal> };
};

const waitLabels = { question: 'chờ Owner trả lời', approval: 'chờ Owner duyệt', handoff: 'chờ bàn giao', timer: 'chờ hẹn giờ' } as const;
const activeStates = new Set(['running', 'verifying', 'stopping']);
const blockedStates = new Set(['failed', 'unconfirmed']);
const ownerRow = z.object({ owner_actor: id, owner_id: id });
const planRow = z.object({ revision: z.coerce.number().pipe(z.int().positive()), digest: z.string() });
const taskRow = z.object({ task_id: id, state: ExecutionStateSchema.nullable(), agent_id: id.nullable() });
const settledUnits = z.array(z.strictObject({ inputTokens: UsageUnitSchema, outputTokens: UsageUnitSchema })).nullable();
const maxLength = 4096;

// Reads inside the caller's goal.read transaction. Only Goal-owned rows of this Goal are selected.
export async function readGoalStatus(sql: Sql, path: GoalPath, environmentId: string, owner: Subject,
  route: { binding: TelegramReadBinding; address: TelegramAddress }): Promise<GoalStatusProjection> {
  const keys = goalKey(path);
  const { rows: [goal] } = await sql.query(`SELECT owner_actor,owner_id FROM v2.goals
    WHERE (scope_id,goal_id)=($1,$2) AND body->>'environmentId'=$3`, [...keys, environmentId]);
  if (!goal) return deny('goal_unavailable');
  const { owner_actor: actorId, owner_id: principalId } = ownerRow.parse(goal);
  if (!sameSubject({ actorId, principalId }, owner)) return deny('goal_owner_required');
  const head = await readGoalHead(sql, path, environmentId, 'projection');
  const phase = intakeCancelled(head) ? 'cancelled' : head.workflow_phase ?? 'intake';
  const blockers: string[] = [];
  if (head.workflow_block) blockers.push(head.workflow_block.reason);
  if (head.workflow_wait) blockers.push(waitLabels[head.workflow_wait.kind]);
  if (head.workflow_fenced) blockers.push('Goal đang bị fence');
  if (head.workflow_needs_reconciliation) blockers.push('cần đối soát');

  let plan: GoalStatusProjection['plan'] = null;
  const tasks: GoalStatusProjection['tasks'] = [];
  if (head.plan_id) {
    const { rows: [stored] } = await sql.query('SELECT revision,digest FROM v2.plan_versions WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)',
      [...keys, head.plan_id]);
    if (!stored) return deny('plan_unavailable');
    const { revision, digest } = planRow.parse(stored);
    plan = { planId: head.plan_id, revision, digest, scopeEpoch: head.scope_epoch };
    // Same current-run rule as /status: the newest lease epoch per task worktree.
    const { rows } = await sql.query(`WITH live AS (
        SELECT t.task_id,e.run_id,e.body->>'state' AS state,e.body->>'agentId' AS agent_id,l.worktree_id,l.epoch
        FROM v2.plan_tasks t
        LEFT JOIN v2.executions e ON (e.scope_id,e.goal_id,e.plan_id,e.task_id)=(t.scope_id,t.goal_id,t.plan_id,t.task_id)
          AND e.body->>'planDigest'=$4 AND e.body->>'scopeEpoch'=$5::text
        LEFT JOIN v2.leases l ON
          (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id,e.body->>'leaseEpoch',e.body->>'scopeEpoch') =
          (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.epoch::text,l.scope_epoch::text)
        WHERE (t.scope_id,t.goal_id,t.plan_id)=($1,$2,$3)
      )
      SELECT e.task_id,e.state,e.agent_id FROM live e WHERE NOT EXISTS (SELECT 1 FROM live newer
        WHERE (newer.task_id,newer.worktree_id)=(e.task_id,e.worktree_id) AND newer.epoch>e.epoch)
      ORDER BY e.task_id,e.run_id`, [...keys, head.plan_id, digest, head.scope_epoch]);
    for (const row of rows.map(row => taskRow.parse(row))) {
      let task = tasks.at(-1);
      if (task?.taskId !== row.task_id) tasks.push(task = { taskId: row.task_id, states: [], agents: [] });
      if (!row.state) continue;
      if (!task.states.includes(row.state)) task.states.push(row.state);
      if (row.agent_id && activeStates.has(row.state) && !task.agents.includes(row.agent_id)) task.agents.push(row.agent_id);
      if (blockedStates.has(row.state)) blockers.push(`task ${row.task_id} ${row.state}`);
    }
  }

  // Usage stays behind finance RLS. The definer returns this Goal's settlement units only while its binding is active.
  const { binding, address } = route;
  const { rows: [usage] } = await sql.query('SELECT v2.read_telegram_goal_usage($1,$2,$3,$4,$5,$6,$7,$8) AS units',
    [binding.bindingId, scopeKey(path.scope), path.goalId, address.botId, address.chatId, address.topicId, address.userId, binding.reviewRef]);
  const units = settledUnits.parse(usage?.units ?? null);
  if (!units) throw new TelegramSenderDenied();
  return {
    goalId: path.goalId, phase, blockers, plan, tasks,
    usage: { settled: units.length, inputTokens: usageSubtotal(units.map(unit => unit.inputTokens)),
      outputTokens: usageSubtotal(units.map(unit => unit.outputTokens)) },
  };
}

function tokens(label: string, subtotal: ReturnType<typeof usageSubtotal>) {
  if (subtotal.knownSubtotal === null) return `${label} chưa báo`;
  return `${label} ${subtotal.knownSubtotal} token` + (subtotal.missingCount ? ` (${subtotal.missingCount} lượt chưa báo)` : '');
}

// `publication` holds the PR lines of the current plan from the reader /status uses.
export function renderGoalStatus(status: GoalStatusProjection, publication: readonly string[]): string {
  const lines = [`Goal: ${status.goalId}`, `Giai đoạn: ${status.phase}`,
    `Chặn: ${status.blockers.length ? status.blockers.join('; ') : 'không'}`];
  if (!status.plan) lines.push('Plan: chưa có', 'PR: chưa có');
  else {
    lines.push(`Plan: ${status.plan.planId} · revision ${status.plan.revision}`);
    for (const task of status.tasks) {
      const agents = task.agents.length ? ` · agent ${task.agents.join(', ')}` : '';
      lines.push(`Task ${task.taskId}: ${task.states.join(', ') || 'chưa chạy'}${agents}`);
    }
    lines.push(...publication);
  }
  const { usage } = status;
  lines.push(usage.settled
    ? `Usage đã settle: ${usage.settled} lượt · ${tokens('input', usage.inputTokens)} · ${tokens('output', usage.outputTokens)}`
    : 'Usage đã settle: chưa có');
  const reply = lines.join('\n');
  if (reply.length <= maxLength) return reply;
  const usageLine = lines.at(-1) ?? '';
  const head = reply.slice(0, maxLength - usageLine.length - 32);
  return head.slice(0, head.lastIndexOf('\n')) + '\n… Còn task/PR trong Goal này\n' + usageLine;
}
