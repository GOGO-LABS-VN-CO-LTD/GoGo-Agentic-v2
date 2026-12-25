import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import type { Event } from '../contracts/domain.ts';
import { QueryRejectedError, WorkflowClient, WorkflowExecutionAlreadyStartedError, WorkflowNotFoundError } from '@temporalio/client';
import type { Client } from '@temporalio/client';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { deny, GoalPathSchema, id, ProductSchema } from '../contracts/scope.ts';
import { CommandSchema, goalKey, intakeCancelled, pilotRequestNamespace, readGoalHead, readGoalOwner, reservedRequestNamespace, workflowKey } from '../persistence/commands.ts';
import type { TelegramPollUpdate } from '../persistence/telegram-poll.ts';
import type { Commands } from '../persistence/commands.ts';
import { goalResource, ingressRequest } from '../persistence/ingress-policy.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import type { PrincipalBroker } from '../persistence/policy.ts';
import type { CheckWorkflowDispatch } from '../persistence/effects.ts';
import { readRunCheckpoint } from '../persistence/run-checkpoint.ts';
import { scopeKey, untilAborted } from '../persistence/postgres.ts';
import type { ConnectionBroker } from '../persistence/postgres.ts';
import { bindGoal } from './store.ts';
import { ensureEnvelope, opaqueWorkflowId, project, workflowQueues } from './wire.ts';
import { allowsWorkflowDispatch, REDRIVE_SIGNAL, STATE_QUERY, WAKE_SIGNAL, WORKFLOW_TYPE } from './workflows/protocol.ts';
import type { Snapshot } from './workflows/protocol.ts';
import { snapshotSchema } from './workflows/schema.ts';

const visibilityRunSchema = z.object({ workflowId: z.string().min(1), runId: z.uuid() });

const access = { purpose: 'command', action: 'read' } as const;

export function workflowDispatchCheck(client: Client): CheckWorkflowDispatch {
  const workflows = new WorkflowClient({ ...client.workflow.options, connection: client.connection,
    queryRejectCondition: 'NOT_OPEN' });
  return async (ref, phase = 'executing', turn) => {
    const state = await client.connection.withDeadline(Date.now() + 2_000, () =>
      workflows.getHandle(opaqueWorkflowId(ref.goal)).query<unknown>(STATE_QUERY)).catch(() => null);
    const snapshot = snapshotSchema.safeParse(state);
    return snapshot.success && allowsWorkflowDispatch(snapshot.data, ref, phase, turn);
  };
}

// For trusted Temporal operators. Visibility locates runs even during an application DB outage.
export async function* listParkedGoalWorkflows(client: Client, environmentId: string, scope: Product) {
  const queue = workflowQueues(environmentId, scope).control;
  const query = `WorkflowType = '${WORKFLOW_TYPE}' AND ExecutionStatus = 'Running' AND TaskQueue = '${queue}'`;
  const runs = client.workflow.list({ query, pageSize: 32 });
  for await (const row of runs) {
    const run = visibilityRunSchema.safeParse(row);
    if (!run.success) continue;
    const { workflowId, runId } = run.data;
    const reply = await client.connection.withDeadline(Date.now() + 3_000, () =>
      client.workflow.getHandle(workflowId, runId).query<unknown>(STATE_QUERY)).catch(() => null);
    const parsed = snapshotSchema.safeParse(reply);
    if (!parsed.success) {
      yield { workflowId, kind: 'unavailable' as const };
      continue;
    }
    const state = parsed.data;
    if (state.recovery?.incident) {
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
    private readonly client: Client, private readonly environmentId: string, private readonly policy: IngressPolicy,
    // #246 B1b: an opted-in deployment starts new Goal workflows with the delegation reservation step. Default off.
    private readonly options: { delegation?: 'reserve' } = {}) {
    id.parse(environmentId);
  }

  async submit(context: TenantContext, input: unknown, poll?: TelegramPollUpdate) {
    const command = CommandSchema.parse(input);
    const result = !poll && command.kind === 'create_goal' && command.request
      ? await this.commands.executeCreateRequest(context, command, this.environmentId)
      : { event: poll ? await this.commands.executeTelegramReview(context, command, poll, this.environmentId)
        : await this.commands.execute(context, command, this.environmentId) };
    return { ...result, delivery: await this.wake(context, result.event.path, 'requestReceipt' in result).catch(() => 'pending' as const) };
  }

  async renewRunAuthorization(context: TenantContext, path: GoalPath, proof: unknown) {
    const event = await this.commands.renewRunAuthorization(context, path, proof, this.environmentId);
    return { event, delivery: await this.wake(context, event.path).catch(() => 'pending' as const) };
  }

  async redrive(context: TenantContext, path: GoalPath, input: unknown): Promise<void> {
    const request = redriveSchema.parse(input);
    const target = GoalPathSchema.parse(path);
    // The committed receipt identifies the target and the exact parked generation, including after a lost reply.
    const correlationId = request.incidentId + '/' + request.parkGeneration;
    const policyRequest = await ingressRequest(this.policy, context, 'goal.redrive', goalResource(target), 'execution', { correlationId });
    await this.policy.gate.authorize(context, policyRequest, { kind: 'read' }, async sql => {
      await readGoalHead(sql, target, this.environmentId);
    }, { load: async sql => ({ goalOwner: (await readGoalOwner(sql, target)).owner }) });

    const handle = this.client.workflow.getHandle(opaqueWorkflowId(workflowKey(this.environmentId, target)));
    await this.client.connection.withDeadline(Date.now() + 3_000, async () => {
      const snapshot = snapshotSchema.safeParse(await handle.query<unknown>(STATE_QUERY));
      if (!snapshot.success) return;
      const { recovery } = snapshot.data;
      if (recovery?.kind === 'Parked' && recovery.action === 'redrive' && !recovery.redriven
          && recovery.incident?.id === request.incidentId && recovery.parkGeneration === request.parkGeneration) {
        await handle.signal(REDRIVE_SIGNAL, request);
      }
    });
  }

  // The CLI host supplies the verified session. Identity and scope never come from argv.
  async operatorCli(context: TenantContext, argv: readonly string[], writeLine: (line: string) => void) {
    const scope = ProductSchema.parse(context.principal.scope);
    if (context.channel !== 'cli' || (argv.length === 1 && argv[0] === 'list')) {
      const request = await ingressRequest(this.policy, context, 'scope.read',
        { kind: 'product', scope, resourceId: scope.productId }, 'planning');
      await this.policy.gate.authorize(context, request, { kind: 'read' }, () => Promise.resolve(requireOperator(context, scope)),
        { recheck: () => Promise.resolve(context.channel === 'cli' && context.principal.role === 'owner') });
      for await (const entry of listParkedGoalWorkflows(this.client, this.environmentId, scope)) writeLine(JSON.stringify(entry));
      return;
    }
    if (argv[0] === 'create' && argv.length === 2) {
      const command = CommandSchema.parse(parseJson(argv[1]));
      if (command.kind !== 'create_goal' || (command.request && reservedRequestNamespace(command.request.requestNamespace))) {
        return deny('invalid_goal_cli_command');
      }
      writeLine(JSON.stringify(await this.submit(context, command)));
      return;
    }
    if (argv[0] === 'revise' && argv.length === 2) {
      writeLine(JSON.stringify(await this.commands.reviseRequest(context, parseJson(argv[1]), this.environmentId)));
      return;
    }
    if (argv[0] === 'status' && argv.length === 2) {
      writeLine(JSON.stringify(await this.status(context, { scope, goalId: id.parse(argv[1]) })));
      return;
    }
    if (argv[0] === 'checkpoint-read' && argv.length === 2) {
      const receipt = await readRunCheckpoint(this.broker, this.policy, context, this.environmentId, id.parse(argv[1]));
      writeLine(JSON.stringify(receipt));
      return;
    }
    const [, goalId, incidentId, generation] = z.tuple([z.literal('redrive'), id, z.uuid(), z.string().regex(/^[1-9][0-9]*$/)]).parse(argv);
    await this.redrive(context, { scope, goalId }, { incidentId, parkGeneration: Number(generation) });
  }

  async status(context: TenantContext, path: GoalPath) {
    const target = GoalPathSchema.parse(path);
    const request = await ingressRequest(this.policy, context, 'goal.read', goalResource(target), 'planning');
    const { workflowBound, ...status } = await this.policy.gate.authorize(context, request, { kind: 'read' }, async sql => {
      const head = await readGoalHead(sql, target, this.environmentId);
      const cancelled = intakeCancelled(head);
      const authorizationWaiting = head.workflow_fenced && head.workflow_block?.reason === 'GOAL_AUTHORIZATION_EXPIRED'
        && head.workflow_resume_sequence == null;
      const { rows: aliases } = await sql.query(`SELECT request_id FROM v2.request_bindings
        WHERE (environment_id,scope_id,goal_id,request_namespace)=($1,$2,$3,$4)`,
      [this.environmentId, ...goalKey(target), pilotRequestNamespace]);
      const { rows: claims } = head.plan_id === null ? { rows: [] } : await sql.query(`SELECT request_id,attempt_id
        FROM v2.scheduler_claims WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)
        AND disposition IN ('active','leased','succeeded') LIMIT 2`, [...goalKey(target), head.plan_id]);
      const claim = claims.length === 1 ? claims[0] : undefined;
      return {
        goalId: target.goalId, logicalRunId: opaqueWorkflowId(workflowKey(this.environmentId, target)),
        legacyPilotRunId: id.nullable().parse(aliases[0]?.request_id ?? null),
        workflowBound: Boolean(head.workflow_key),
        claimRequestId: id.nullable().parse(claim?.request_id ?? null),
        attemptId: id.nullable().parse(claim?.attempt_id ?? null),
        phase: cancelled ? 'cancelled' : head.workflow_phase ?? 'intake', workflowSequence: head.workflow_sequence,
        projectionLag: cancelled ? 0 : head.sequence - head.workflow_sequence, planId: head.plan_id,
        commandRevision: head.revision, admissionOpen: head.admission_open, fenced: head.workflow_fenced,
        blocked: head.workflow_fenced ? head.workflow_block ?? null : null,
        ...(authorizationWaiting && { authorizationWait: { kind: 'waiting_authorization' as const, generation: head.recovery_generation } }),
      };
    });
    const execution = workflowBound ? await this.client.connection.withDeadline(Date.now() + 2_000, () =>
      this.client.workflow.getHandle(status.logicalRunId).describe()).catch(() => null) : null;
    const run = visibilityRunSchema.safeParse(execution);
    const temporalRunId = run.success && run.data.workflowId === status.logicalRunId ? run.data.runId : null;
    return { ...status, temporalRunId };
  }

  // The gateway invokes this bounded batch on startup and on its relay timer.
  async flush(context: TenantContext, scope: Product): Promise<number> {
    const paths = await this.broker.run(context, access, async sql => {
      const rows = (await sql.query(`SELECT h.goal_id FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
        WHERE h.scope_id=$1 AND g.body->>'environmentId'=$2 AND h.intake_digest IS NULL AND h.workflow_wake_sequence < h.sequence
          AND NOT (h.workflow_terminal_pending AND h.workflow_sequence=0)
        ORDER BY h.workflow_wake_sequence, h.goal_id LIMIT 32`, [scopeKey(scope), this.environmentId])).rows;
      return rows.map(row => ({ scope, goalId: id.parse(row.goal_id) }));
    });
    let sent = 0;
    for (const path of paths) {
      if (await this.wake(context, path) !== 'pending') sent++;
    }
    return sent;
  }

  async wake(context: TenantContext, path: GoalPath, explicitRequest = false): Promise<'sent' | 'pending' | 'closed'> {
    const outcome = await this.wakeIfBehind(context, path, explicitRequest);
    return outcome === 'current' ? 'sent' : outcome;
  }

  async wakeIfBehind(context: TenantContext, path: GoalPath, explicitRequest = false): Promise<'sent' | 'pending' | 'closed' | 'current'> {
    const bound = await bindGoal(this.broker, context, path, this.environmentId, explicitRequest);
    if (bound === 'closed') return bound;
    if (!bound) return 'pending';
    const { goal, sequence, notified, preplanLineage } = bound;
    if (notified >= sequence) return 'current';
    let status: 'sent' | 'closed' = 'sent';
    try {
      if (preplanLineage) {
        // The close command has a durable lineage. A relay may only signal that execution.
        const execution = await describePreplanExecution(this.client, this.environmentId, path, preplanLineage);
        if (execution.status.name === 'RUNNING') {
          await this.client.connection.withDeadline(Date.now() + 3_000, () =>
            this.client.workflow.getHandle(execution.workflowId, execution.runId).signal(WAKE_SIGNAL, sequence));
        } else status = 'closed';
      } else {
        const queue = workflowQueues(this.environmentId, path.scope);
        const start = ensureEnvelope({ goal, reasoningQueue: queue.reasoning,
          ...(this.options.delegation && { delegation: this.options.delegation }) });
        await this.client.connection.withDeadline(Date.now() + 3_000, () => this.client.workflow.signalWithStart(WORKFLOW_TYPE, {
          taskQueue: queue.control, workflowId: opaqueWorkflowId(goal), workflowIdReusePolicy: 'REJECT_DUPLICATE',
          args: [start], signal: WAKE_SIGNAL, signalArgs: [sequence],
        }));
      }
    } catch (error) {
      if (preplanLineage || !(error instanceof WorkflowExecutionAlreadyStartedError)) return 'pending';
      status = 'closed';
    }
    await this.broker.run(context, access, sql => sql.query(`UPDATE v2.goal_heads
      SET workflow_wake_sequence=GREATEST(workflow_wake_sequence,$3) WHERE scope_id=$1 AND goal_id=$2`, [...goalKey(path), sequence]));
    return status;
  }
}

function parseJson(value: string | undefined): unknown {
  if (value === undefined) return deny('invalid_goal_cli_command');
  return JSON.parse(value) as unknown;
}

export async function scopedGoalCli<Credential>(ingress: Pick<GoalIngress, 'operatorCli'>, principals: Pick<PrincipalBroker<Credential>, 'resolve'>,
  credential: Credential, argv: readonly string[], writeLine: (line: string) => void) {
  if (argv[0] !== '--scope' || argv.length < 3) return deny('explicit_goal_scope_required');
  const scope = ProductSchema.parse(parseJson(argv[1]));
  const context = await principals.resolve(credential, scope);
  return ingress.operatorCli(context, argv.slice(2), writeLine);
}

// Check the latest execution, even when closed, before trusting a run in this chain.
export async function describePreplanExecution(client: Client, environmentId: string, path: GoalPath, lineage: string) {
  const workflowId = opaqueWorkflowId(workflowKey(environmentId, path));
  return client.connection.withDeadline(Date.now() + 2_000, async () => {
    const run = await client.workflow.getHandle(workflowId).describe();
    const firstRunId = run.runId === lineage ? run.runId : run.raw.workflowExecutionInfo?.firstRunId ||
      (await client.connection.workflowService.getWorkflowExecutionHistory({
        namespace: client.options.namespace, execution: { workflowId, runId: run.runId }, maximumPageSize: 1,
      })).history?.events?.[0]?.workflowExecutionStartedEventAttributes?.firstExecutionRunId;
    if (firstRunId !== lineage || run.type !== WORKFLOW_TYPE || run.taskQueue !== workflowQueues(environmentId, path.scope).control
        || (run.status.name !== 'RUNNING' && run.status.name !== 'COMPLETED')) return deny('preplan_close_lineage');
    return run;
  });
}

export function preplanWorkflowHasNoRecovery(state: Snapshot, generation: number) {
  const recovery = state.recovery;
  return !state.reasoningRetry && !state.blockRecorded && state.blockRetryAt == null && !state.blockWriteFailure
    && (recovery ? recovery.kind === 'Active' && recovery.generation === generation && !recovery.parkGeneration
      && !recovery.cancelIntent && !recovery.incident && !recovery.priorIncident && !recovery.readback
      && !recovery.through && !recovery.afterNotice && !recovery.turn && !recovery.cleanup
      && !recovery.reasonOperation && !recovery.reasonBudget && !recovery.inspection && !recovery.afterRecording
      : generation === 0);
}

export type PilotFenceResult = 'match' | 'moved' | 'indeterminate';
// The optional deadline uses the caller's monotonic clock (performance.now()).
export type PilotFenceQuery = { signal: AbortSignal; deadline?: number };
export type PilotWorkflowFence = (goal: string, lineage: string, sequence: number, token: string,
  bound: PilotFenceQuery) => Promise<PilotFenceResult>;

const closedWorkflow = Symbol();

async function queryPilotSnapshot(client: Client, query: () => Promise<unknown>, bound: PilotFenceQuery) {
  const { deadline = Infinity, signal } = bound;
  const now = performance.now();
  const end = Math.min(now + 2_000, deadline);
  if (signal.aborted || now >= end) return undefined;
  const result = await untilAborted(client.connection.withAbortSignal(signal, () =>
    client.connection.withDeadline(Date.now() + Math.floor(end - now), query)), signal).catch((error: unknown) =>
    error instanceof QueryRejectedError || error instanceof WorkflowNotFoundError ? closedWorkflow : undefined);
  if (signal.aborted || performance.now() >= end) return undefined;
  return result === closedWorkflow ? closedWorkflow : snapshotSchema.safeParse(result).data;
}

// Fresh-goal planning uses the committed create cursor as its Temporal fence.
export function pilotPlanningFence(client: Client, created: Event, environmentId: string) {
  const workflows = new WorkflowClient({ ...client.workflow.options, connection: client.connection,
    queryRejectCondition: 'NOT_OPEN' });
  const pending = project(created, { kind: 'create' });
  const key = workflowKey(environmentId, created.path);
  return async (goal: string, lineage: string, sequence: number, token: string,
    bound: PilotFenceQuery | { runId: string; generation: number;
      readState: (query: () => Promise<unknown>) => Promise<unknown> }): Promise<PilotFenceResult> => {
    if (goal !== key || sequence !== pending.sequence || sequence !== 1
        || token !== canonicalDigest({ ref: { goal, lineage }, before: { sequence: 0, token: null },
          pending, phase: 'intake', wait: null, admission: false })) return 'moved';
    const preplan = 'readState' in bound ? bound : undefined;
    const query = () => workflows.getHandle(opaqueWorkflowId(goal), preplan?.runId ?? lineage).query<unknown>(STATE_QUERY);
    const state = 'readState' in bound ? snapshotSchema.safeParse(await bound.readState(query)).data
      : await queryPilotSnapshot(client, query, bound);
    if (!state || ('signal' in bound && (bound.signal.aborted || performance.now() >= (bound.deadline ?? Infinity)))) {
      return 'indeterminate';
    }
    if (state === closedWorkflow) return 'moved';
    return state.goal === goal && state.lineage === lineage && state.phase === 'intake'
      && state.cursor.sequence === sequence && state.cursor.token === token && !state.admission && !state.pending
      && !state.fence && !state.blocked && !state.stallPending && !state.reconciliationPending && !state.recoveryThrough
      && !state.wait && !state.reasoning && !state.approvedReasoning && !state.reasoningTrigger
      && (!preplan || preplanWorkflowHasNoRecovery(state, preplan.generation))
      && (!state.recovery || (state.recovery.kind === 'Active' && !state.recovery.cancelIntent && !state.recovery.incident
        && !state.recovery.readback && !state.recovery.through && !state.recovery.afterNotice
        && !state.recovery.turn && !state.recovery.cleanup && !state.recovery.reasonOperation)) ? 'match' : 'moved';
  };
}

export function pilotReplanFence(client: Client, key: string): PilotWorkflowFence {
  const workflows = new WorkflowClient({ ...client.workflow.options, connection: client.connection, queryRejectCondition: 'NOT_OPEN' });
  return async (goal, lineage, sequence, token, bound) => {
    if (goal !== key) return 'moved';
    const state = await queryPilotSnapshot(client,
      () => workflows.getHandle(opaqueWorkflowId(goal), lineage).query<unknown>(STATE_QUERY), bound);
    if (!state || bound.signal.aborted || performance.now() >= (bound.deadline ?? Infinity)) return 'indeterminate';
    if (state === closedWorkflow) return 'moved';
    return state.goal === goal && state.lineage === lineage && state.phase === 'replanning'
      && state.cursor.sequence === sequence && state.cursor.token === token && !state.admission && !state.pending
      && !state.fence && !state.blocked && !state.stallPending && !state.reconciliationPending && !state.recoveryThrough
      && !state.wait && !state.reasoning && !state.approvedReasoning && !state.reasoningTrigger
      && (!state.recovery || (state.recovery.kind === 'Active' && !state.recovery.cancelIntent && !state.recovery.incident
        && !state.recovery.readback && !state.recovery.through && !state.recovery.afterNotice
        && !state.recovery.turn && !state.recovery.cleanup && !state.recovery.reasonOperation)) ? 'match' : 'moved';
  };
}
