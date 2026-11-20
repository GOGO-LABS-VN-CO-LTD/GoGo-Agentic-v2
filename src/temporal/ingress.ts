import { WorkflowExecutionAlreadyStartedError } from '@temporalio/client';
import type { Client } from '@temporalio/client';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { id } from '../contracts/scope.ts';
import { CommandSchema, goalKey, lockGoal } from '../persistence/commands.ts';
import type { Commands } from '../persistence/commands.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionBroker } from '../persistence/postgres.ts';
import { bindGoal } from './store.ts';
import { ensureEnvelope, opaqueWorkflowId, workflowQueues } from './wire.ts';
import { WAKE_SIGNAL, WORKFLOW_TYPE } from './workflows/protocol.ts';

const access = { purpose: 'command', action: 'read' } as const;

export class GoalIngress {
  constructor(private readonly broker: ConnectionBroker, private readonly commands: Commands,
    private readonly client: Client, private readonly environmentId: string) {
    id.parse(environmentId);
  }

  async submit(context: TenantContext, input: unknown) {
    const command = CommandSchema.parse(input);
    if (command.kind === 'create_goal' && command.goal.environmentId !== this.environmentId) {
      throw new Error('workflow_environment_mismatch');
    }
    if (command.kind !== 'create_goal') await bindGoal(this.broker, context, command.path, this.environmentId);
    const event = await this.commands.execute(context, command);
    return { event, delivery: await this.wake(context, command.path).catch(() => 'pending' as const) };
  }

  async status(context: TenantContext, path: GoalPath) {
    requireContext(context, path.scope, context.scopeEpoch);
    await bindGoal(this.broker, context, path, this.environmentId);
    return this.broker.run(context, access, async sql => {
      const head = await lockGoal(sql, path, 'metadata');
      return {
        phase: head.workflow_phase ?? 'intake', workflowSequence: head.workflow_sequence,
        projectionLag: head.sequence - head.workflow_sequence, planId: head.plan_id,
        commandRevision: head.revision, admissionOpen: head.admission_open, fenced: head.workflow_fenced,
        blocked: head.workflow_fenced ? head.workflow_block ?? null : null,
      };
    });
  }

  // The gateway invokes this bounded batch on startup and on its relay timer.
  async flush(context: TenantContext, scope: Product): Promise<number> {
    const paths = await this.broker.run(context, access, async sql => {
      const rows = (await sql.query(`SELECT h.goal_id FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
        WHERE h.scope_id=$1 AND g.body->>'environmentId'=$2 AND h.workflow_wake_sequence < h.sequence
        ORDER BY h.workflow_wake_sequence, h.goal_id LIMIT 32`, [scopeKey(scope), this.environmentId])).rows;
      return rows.map(row => ({ scope, goalId: id.parse(row.goal_id) }));
    });
    let sent = 0;
    for (const path of paths) {
      if (await this.wake(context, path) !== 'pending') sent++;
    }
    return sent;
  }

  async wake(context: TenantContext, path: GoalPath): Promise<'sent' | 'pending' | 'closed'> {
    const { goal, sequence, notified } = await bindGoal(this.broker, context, path, this.environmentId);
    if (notified >= sequence) return 'sent';
    const queue = workflowQueues(this.environmentId, path.scope);
    const start = ensureEnvelope({ goal, reasoningQueue: queue.reasoning });
    let status: 'sent' | 'closed' = 'sent';
    try {
      await this.client.connection.withDeadline(Date.now() + 3_000, () => this.client.workflow.signalWithStart(WORKFLOW_TYPE, {
        taskQueue: queue.control, workflowId: opaqueWorkflowId(goal), workflowIdReusePolicy: 'REJECT_DUPLICATE',
        args: [start], signal: WAKE_SIGNAL, signalArgs: [sequence],
      }));
    } catch (error) {
      if (!(error instanceof WorkflowExecutionAlreadyStartedError)) return 'pending';
      status = 'closed';
    }
    await this.broker.run(context, access, sql => sql.query(`UPDATE v2.goal_heads
      SET workflow_wake_sequence=GREATEST(workflow_wake_sequence,$3) WHERE scope_id=$1 AND goal_id=$2`, [...goalKey(path), sequence]));
    return status;
  }
}
