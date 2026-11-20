import { z } from 'zod';
import { WorkflowClient, WorkflowExecutionAlreadyStartedError } from '@temporalio/client';
import type { Client } from '@temporalio/client';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { id, ProductSchema } from '../contracts/scope.ts';
import { CommandSchema, goalKey, lockGoal, workflowKey } from '../persistence/commands.ts';
import type { Commands } from '../persistence/commands.ts';
import type { CheckWorkflowDispatch } from '../persistence/effects.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionBroker } from '../persistence/postgres.ts';
import { bindGoal } from './store.ts';
import { ensureEnvelope, opaqueWorkflowId, workflowQueues } from './wire.ts';
import { allowsWorkflowDispatch, REDRIVE_SIGNAL, STATE_QUERY, WAKE_SIGNAL, WORKFLOW_TYPE } from './workflows/protocol.ts';
import type { Snapshot } from './workflows/protocol.ts';

const access = { purpose: 'command', action: 'read' } as const;

export function workflowDispatchCheck(client: Client): CheckWorkflowDispatch {
  const workflows = new WorkflowClient({ ...client.workflow.options, connection: client.connection,
    queryRejectCondition: 'NOT_OPEN' });
  return async (ref, phase = 'executing', turn) => {
    const state = await client.connection.withDeadline(Date.now() + 2_000, () =>
      workflows.getHandle(opaqueWorkflowId(ref.goal)).query<Snapshot>(STATE_QUERY)).catch(() => null);
    return allowsWorkflowDispatch(state, ref, phase, turn);
  };
}

// For trusted Temporal operators. Visibility locates runs even during an application DB outage.
export async function* listParkedGoalWorkflows(client: Client, environmentId: string, scope: Product) {
  const queue = workflowQueues(environmentId, scope).control;
  const query = `WorkflowType = '${WORKFLOW_TYPE}' AND ExecutionStatus = 'Running' AND TaskQueue = '${queue}'`;
  const runs = client.workflow.list({ query, pageSize: 32 });
  for await (const { workflowId, runId } of runs) {
    const state = await client.connection.withDeadline(Date.now() + 3_000, () =>
      client.workflow.getHandle(workflowId, runId).query<Snapshot>(STATE_QUERY)).catch(() => null);
    if (!state) yield { workflowId, kind: 'unavailable' as const };
    else if (state.recovery?.incident) {
      const recovery = state.recovery;
      const incident = state.recovery.incident;
      const block = { id: incident.id, reason: incident.reason };
      yield { workflowId, kind: 'parked' as const, block, incident, stage: recovery.kind,
        operation: 'operation' in recovery ? recovery.operation.kind : incident.operation,
        parkGeneration: recovery.parkGeneration, pendingSequence: state.pending?.sequence ?? null,
        lastFailure: recovery.kind === 'Parked' ? recovery.failure : null,
        permittedAction: recovery.kind === 'Parked' ? recovery.action : null,
        cancellationPending: recovery.cancelIntent ?? false, priorIncident: recovery.priorIncident ?? null };
    } else if (state.blocked) yield { workflowId, kind: 'parked' as const, block: state.blocked };
  }
}

function requireOperator(context: TenantContext, scope: Product) {
  requireContext(context, scope, context.scopeEpoch);
  if (context.principal.role !== 'owner' || context.channel !== 'cli') throw new Error('goal_operator_owner_required');
}

const redriveSchema = z.strictObject({ incidentId: z.uuid(), parkGeneration: z.int().positive() });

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

  async redrive(context: TenantContext, path: GoalPath, input: unknown): Promise<void> {
    requireOperator(context, path.scope);
    const request = redriveSchema.parse(input);
    const workflowId = opaqueWorkflowId(workflowKey(this.environmentId, path));
    await this.client.connection.withDeadline(Date.now() + 3_000, () =>
      this.client.workflow.getHandle(workflowId).signal(REDRIVE_SIGNAL, request));
  }

  // The CLI host supplies the verified session. Identity and scope never come from argv.
  async operatorCli(context: TenantContext, argv: readonly string[], writeLine: (line: string) => void) {
    const scope = ProductSchema.parse(context.principal.scope);
    requireOperator(context, scope);
    if (argv.length === 1 && argv[0] === 'list') {
      for await (const entry of listParkedGoalWorkflows(this.client, this.environmentId, scope)) writeLine(JSON.stringify(entry));
      return;
    }
    const [, goalId, incidentId, generation] = z.tuple([z.literal('redrive'), id, z.uuid(), z.string().regex(/^[1-9][0-9]*$/)]).parse(argv);
    await this.redrive(context, { scope, goalId }, { incidentId, parkGeneration: Number(generation) });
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
