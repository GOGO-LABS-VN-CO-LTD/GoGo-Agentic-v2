import { randomUUID, verify } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { status as grpcStatus } from '@grpc/grpc-js';
import { Client, Connection, isGrpcServiceError, QueryRejectedError, ServiceError, WorkflowClient } from '@temporalio/client';
import proto from '@temporalio/proto';
import { canonicalDigest } from '../src/contracts/digests.ts';
import { GrantRefSchema } from '../src/contracts/expansion.ts';
import { EventSchema } from '../src/contracts/domain.ts';
import { LifecycleRecordSchema } from '../src/contracts/lifecycle.ts';
import { preplanGoalCloseBytes, SignedPreplanGoalCloseSchema } from '../src/contracts/preplan-goal-close.ts';
import { digest, sameGoal, sameSubject } from '../src/contracts/scope.ts';
import { assertPilotWindowHint, permitted, PilotBlocked, pilotDispatchBinding, requirePilot } from '../src/entry/g5-pilot-dispatch-config.ts';
import { Commands, CommandSchema, goalKey, readGoalHead, readGoalOwner, workflowKey } from '../src/persistence/commands.ts';
import type { CommandAuthority } from '../src/persistence/commands.ts';
import { readG5OwnerKey } from '../src/persistence/g5-owner-key.ts';
import { PolicyGate } from '../src/persistence/policy.ts';
import { ConnectionBroker, transaction, withConnection } from '../src/persistence/postgres.ts';
import type { Sql } from '../src/persistence/postgres.ts';
import { describePreplanExecution, GoalIngress, pilotPlanningFence, preplanWorkflowHasNoRecovery } from '../src/temporal/ingress.ts';
import { GoalOrder } from '../src/temporal/store.ts';
import { project, workflowQueues } from '../src/temporal/wire.ts';
import { STATE_QUERY } from '../src/temporal/workflows/protocol.ts';
import { snapshotSchema } from '../src/temporal/workflows/schema.ts';
import { pilotPlanPath } from './g5-pilot-dispatch.ts';
import type { Host } from './g5-pilot-dispatch.ts';
import type { PilotConfig } from './g5-pilot.ts';

const read = { purpose: 'execution', action: 'read', snapshot: true } as const;
const phases = ['intake', 'cancelling', 'cancelled'] as const;
const unused = () => Promise.reject(new Error('preplan_close_control_only'));

export async function closePreplanGoal(config: PilotConfig, host: Host, goalId: string, input: unknown, legacyPreplanClose: boolean) {
  const proof = SignedPreplanGoalCloseSchema.safeParse(input).data;
  requirePilot(proof, 'preplan_close_proof');
  const settings = config.dispatch;
  requirePilot(settings, 'dispatch_config');
  assertPilotWindowHint(settings.runId, process.env.G5_PILOT_WINDOW);
  const plan = pilotPlanPath(config, settings.runId);
  const path = { scope: plan.scope, goalId };
  const { claims } = proof;
  requirePilot(goalId === plan.goalId && sameGoal(claims.path, path)
    && claims.environmentId === config.environmentId && claims.workflowKey === workflowKey(config.environmentId, path)
    && sameSubject(claims.owner, config.identities.owner.subject), 'preplan_close_binding');
  requirePilot(claims.fromPolicyDigest === undefined || claims.fromPolicyDigest === config.policyDigest, 'preplan_close_from');
  const key = await withConnection(host.observer, sql => readG5OwnerKey(sql, config.environmentId));
  requirePilot(verify(null, preplanGoalCloseBytes(claims), key, Buffer.from(proof.signature, 'base64url')), 'preplan_close_signature');

  const owner = await host.resolve('owner');
  const deployment = pilotDispatchBinding();
  requirePilot(deployment, 'deployment_adapters');
  const custody = { environmentId: config.environmentId, policyDigest: config.policyDigest, plan,
    repository: settings.repository, tenantRoot: settings.tenantRoot, worktreeRoot: settings.worktreeRoot };
  const grant = 'cancelGrant' in deployment ? await deployment.cancelGrant(custody) : deployment.grant;
  const notifyWorkflow = 'dispatch' in deployment
    ? (event: Parameters<NonNullable<typeof deployment.preplanNotice>>[1]) => deployment.preplanNotice
      ? deployment.preplanNotice(custody, event) : unused()
    : deployment.notifyWorkflow;
  const policy = { gate: new PolicyGate(owner.broker), grant };
  const db = owner.broker.transactions;
  const commandDb = new ConnectionBroker(await host.control(), host.journal, true, {
    ...config, ...(legacyPreplanClose && { legacyPreplanClose: true }),
  });
  const proofDigest = canonicalDigest(proof);
  const cancel = { kind: 'cancel', confirmed: true, reason: claims.reason } as const;
  const finish = { kind: 'finish_cancel', evidence: claims.evidence } as const;
  const command = (control: typeof cancel | typeof finish, expectedRevision: number) => {
    const commandId = canonicalDigest({ proofDigest, operation: control.kind });
    return { kind: 'goal_control', control, path, commandId, eventId: commandId, correlationId: proofDigest, expectedRevision } as const;
  };
  const cancelCommand = command(cancel, 1);
  const finishCommand = command(finish, 2);
  const cancelHash = canonicalDigest(CommandSchema.parse(cancelCommand));
  const finishHash = canonicalDigest(CommandSchema.parse(finishCommand));

  async function baseline(sql: Sql) {
    if (claims.fromPolicyDigest !== undefined) {
      const { rows: [deployment] } = await sql.query('SELECT environment_id,policy_digest FROM v2.policy_facts()');
      requirePilot(deployment?.environment_id === claims.environmentId
        && deployment.policy_digest === claims.fromPolicyDigest, 'preplan_close_from');
    }
    const head = await readGoalHead(sql, path, config.environmentId, 'projection');
    const goal = await readGoalOwner(sql, path);
    requirePilot(sameSubject(goal.owner, claims.owner) && head.workflow_key === claims.workflowKey
      && head.workflow_lineage === claims.lineage && head.recovery_generation === claims.generation, 'preplan_close_binding');
    requirePilot(head.sequence >= 1 && head.sequence <= 3 && head.revision === head.sequence
      && head.workflow_sequence >= 1 && head.workflow_sequence >= head.sequence - 1 && head.workflow_sequence <= head.sequence
      && head.workflow_phase === phases[head.workflow_sequence - 1]
      && !head.plan_id && !head.admission_open && !head.intake_digest && !head.workflow_fenced
      && !head.workflow_block && !head.recovery_readback && head.workflow_resume_sequence == null
      && !head.workflow_wait && !head.workflow_approval_requested
      && head.workflow_terminal_pending === (head.sequence === 3 && head.workflow_sequence === 2)
      && head.workflow_needs_reconciliation === (head.sequence >= 2 && head.workflow_sequence < 3)
      && (head.preplan_close_digest ?? null) === (head.sequence === 1 ? null : proofDigest), 'preplan_close_baseline');
    const { rows } = await sql.query(`SELECT o.body,o.workflow_control,s.token,s.lineage,s.fingerprint,s.phase,s.wait,s.approval_requested
      FROM v2.outbox o LEFT JOIN v2.workflow_steps s USING (scope_id,goal_id,sequence)
      WHERE (o.scope_id,o.goal_id)=($1,$2) ORDER BY o.sequence`, [...goalKey(path)]);
    const created = EventSchema.parse(rows[0]?.body);
    requirePilot(rows.length === head.sequence && created.sequence === 1 && sameGoal(created.path, path)
      && created.kind === 'goal_phase' && created.reference.evidenceId === path.goalId
      && created.reference.digest === canonicalDigest(goal) && LifecycleRecordSchema.safeParse(rows[0]?.workflow_control).data?.kind === 'create'
      && rows[0]?.token === claims.createCursor.token && rows[head.workflow_sequence - 1]?.token === head.workflow_token,
      'preplan_close_chain');
    for (const [index, saved] of [cancelCommand, finishCommand].entries()) {
      const row = rows[index + 1];
      if (!row) continue;
      const event = EventSchema.parse(row.body);
      requirePilot(sameGoal(event.path, path) && event.sequence === index + 2 && event.kind === 'goal_phase'
        && event.commandId === saved.commandId && event.correlationId === proofDigest
        && canonicalDigest(row.workflow_control) === canonicalDigest(saved.control), 'preplan_close_chain');
    }
    let before: { sequence: number; token: string | null } = { sequence: 0, token: null };
    for (const [index, row] of rows.slice(0, head.workflow_sequence).entries()) {
      const phase = phases[index];
      const pending = project(EventSchema.parse(row.body), row.workflow_control);
      const token = canonicalDigest({ ref: { goal: claims.workflowKey, lineage: claims.lineage },
        before, pending, phase, wait: null, admission: false });
      requirePilot(row.phase === phase && row.lineage === claims.lineage && row.fingerprint === pending.fingerprint
        && row.token === token && row.wait === null && row.approval_requested === false, 'preplan_close_chain');
      before = { sequence: index + 1, token };
    }
    return { created, head };
  }

  const connection = Connection.lazy({ address: config.temporal.frontendAddress, connectTimeout: '4 seconds' });
  const client = new Client({ connection, namespace: settings.namespace });
  const openWorkflows = new WorkflowClient({ ...client.workflow.options, connection, queryRejectCondition: 'NOT_OPEN' });
  const describe = () => permitted('preplan_close_lineage', () => describePreplanExecution(client, config.environmentId, path, claims.lineage));

  const workerIdentity = randomUUID();
  const controlQueue = workflowQueues(config.environmentId, path.scope).control;
  let workerSeen = false;
  let readinessDeadline: number | undefined;

  async function waitForPoller(deadline: number) {
    while (!workerSeen) {
      const now = Date.now();
      requirePilot(now < deadline, 'query_timeout');
      try {
        const queue = await connection.withDeadline(Math.min(now + 2_000, deadline), () =>
          connection.workflowService.describeTaskQueue({ namespace: client.options.namespace,
            taskQueue: { name: controlQueue }, taskQueueType: proto.temporal.api.enums.v1.TaskQueueType.TASK_QUEUE_TYPE_WORKFLOW }));
        workerSeen = queue.pollers.some(poller => poller.identity === workerIdentity);
      } catch (error) {
        if (!isGrpcServiceError(error) || (error.code !== grpcStatus.DEADLINE_EXCEEDED && error.code !== grpcStatus.UNAVAILABLE)) {
          throw new PilotBlocked('preplan_close_query', { cause: error });
        }
      }
      if (!workerSeen) await delay(Math.min(150, Math.max(0, deadline - Date.now())));
    }
  }

  async function readState(query: () => Promise<unknown>, retry: boolean) {
    const deadline = readinessDeadline ??= Date.now() + 30_000;
    for (;;) {
      const now = Date.now();
      requirePilot(now < deadline, 'query_timeout');
      const callDeadline = Math.min(deadline, now + 2_000);
      let result: unknown;
      try {
        result = await connection.withDeadline(callDeadline, query);
      } catch (error) {
        const rpc = error instanceof ServiceError ? error.cause : error;
        const status = isGrpcServiceError(rpc) ? rpc : undefined;
        const code = status && Date.now() >= callDeadline ? grpcStatus.DEADLINE_EXCEEDED : status?.code;
        const noPoller = code === grpcStatus.FAILED_PRECONDITION
          && status?.details === 'no poller seen for task queue recently, worker may be down';
        const temporary = code === grpcStatus.DEADLINE_EXCEEDED || code === grpcStatus.UNAVAILABLE || noPoller;
        // A failed first dispatch can race this CLI's first poll on the control queue.
        // Give a fresh poller one attempt after an ambiguous transport cancellation.
        const startup = !workerSeen && code === grpcStatus.CANCELLED && status?.details === 'context canceled';
        if (!retry || !(temporary || startup)) {
          throw new PilotBlocked(code === grpcStatus.DEADLINE_EXCEEDED ? 'query_timeout' : 'preplan_close_query', { cause: error });
        }
        await waitForPoller(deadline);
        const remaining = deadline - Date.now();
        requirePilot(remaining > 0, 'query_timeout');
        await delay(Math.min(150, remaining));
        continue;
      }
      requirePilot(Date.now() < deadline, 'query_timeout');
      const snapshot = snapshotSchema.safeParse(result).data;
      requirePilot(snapshot, 'snapshot_mismatch');
      return snapshot;
    }
  }

  const queryExecution = (execution: Awaited<ReturnType<typeof describe>>, retry: boolean) =>
    readState(() => openWorkflows.getHandle(execution.workflowId, execution.runId).query<unknown>(STATE_QUERY), retry);

  async function readyToFinish(execution: Awaited<ReturnType<typeof describe>>, token: string | null | undefined, retry: boolean) {
    const snapshot = await queryExecution(execution, retry);
    return snapshot.goal === claims.workflowKey && snapshot.lineage === claims.lineage
      && snapshot.phase === 'cancelling' && snapshot.cursor.sequence === 2 && snapshot.cursor.token === token
      && !snapshot.admission && !snapshot.pending && !snapshot.fence && !snapshot.blocked && !snapshot.wait
      && !snapshot.reasoning && !snapshot.approvedReasoning && !snapshot.reasoningTrigger && !snapshot.stallPending
      && !snapshot.reconciliationPending && !snapshot.recoveryThrough && preplanWorkflowHasNoRecovery(snapshot, claims.generation);
  }

  async function guard(sql: Sql, closing: boolean) {
    // Commands already holds the Goal head row lock. SQL reads all six tables,
    // including work that the caller's purpose-specific RLS policies hide.
    const { created, head } = await baseline(sql);
    requirePilot(head.sequence === (closing ? 1 : 2) && head.sequence === head.workflow_sequence, 'snapshot_mismatch');
    const execution = await describe();
    requirePilot(execution.status.name === 'RUNNING', 'preplan_close_lineage');
    if (closing) {
      const matches = await pilotPlanningFence(client, created, config.environmentId)(
        claims.workflowKey, claims.lineage, claims.createCursor.sequence, claims.createCursor.token,
        { runId: execution.runId, generation: claims.generation, readState: query => readState(query, false) });
      requirePilot(matches === 'match', 'snapshot_mismatch');
    } else {
      requirePilot(await readyToFinish(execution, head.workflow_token, false), 'snapshot_mismatch');
    }
    const { rows } = await sql.query('SELECT v2.check_preplan_goal_close($1,$2,$3,$4) AS eligible',
      [...goalKey(path), proofDigest, closing]);
    requirePilot(rows[0]?.eligible === true, 'sql_ineligible');
    return true;
  }

  const resolvePreplanCloseGrant: CommandAuthority['resolvePreplanCloseGrant'] = claims.fromPolicyDigest === undefined
    ? undefined : async (context, candidate, { sql, original, replay }) => {
      if (context !== owner.context) return;
      const hash = canonicalDigest(candidate);
      const closing = hash === cancelHash;
      requirePilot(closing || hash === finishHash, 'preplan_close_binding');
      requirePilot(original, 'preplan_close_original_grant');
      const resolve = async (attestation: string | null) => {
        const { rows } = await sql.query('SELECT v2.resolve_preplan_close_grant($1,$2,$3,$4,$5,$6,$7,$8) AS result', [
          ...goalKey(path), original, claims, proofDigest, config.rolePolicy.policyId, attestation !== null, attestation,
        ]);
        return rows[0]?.result;
      };
      const state = await resolve(null);
      if (state === 'live') return;
      const saved = GrantRefSchema.safeParse(state).data;
      if (saved) return { grant: saved };
      requirePilot(state === 'expired', state === 'proof_expired' ? 'preplan_close_proof_expired' : 'preplan_close_original_grant');
      if (!closing || replay) return;
      await guard(sql, true);
      requirePilot(host.provision, 'preplan_close_provision');
      // Claims and proofDigest come from the proof verified against the Owner pin above.
      // The separate provision login can attest them without holding the Goal lock itself.
      const attestation = await withConnection(await host.provision(), client => transaction(client, async provision => {
        await provision.query('SET LOCAL ROLE v2_provision');
        const { rows } = await provision.query('SELECT v2.preplan_close_attestation($1,$2) AS tag', [claims, proofDigest]);
        const tag = digest.safeParse(rows[0]?.tag).data;
        requirePilot(tag, 'preplan_close_attestation');
        return tag;
      }));
      const replacement = GrantRefSchema.safeParse(await resolve(attestation)).data;
      requirePilot(replacement, 'preplan_close_issuance');
      return { grant: replacement, cancelGuardDone: true };
    };
  const authority = {
    resolvePlanDigests: unused, resolveDecision: unused, resolveReplan: unused,
    ...(resolvePreplanCloseGrant && { resolvePreplanCloseGrant }),
    authorizePreplanCancel: (context, target, control, { sql, commandId }) =>
      context === owner.context && sameGoal(target, path) && commandId === cancelCommand.commandId
      && canonicalDigest(control) === canonicalDigest(cancel) ? guard(sql, true) : Promise.resolve(false),
    reconcileLifecycle: (context, target, control, { sql, commandId }) =>
      context === owner.context && sameGoal(target, path) && commandId === finishCommand.commandId
      && canonicalDigest(control) === canonicalDigest(finish) ? guard(sql, false) : Promise.resolve(false),
  } satisfies CommandAuthority;
  const commands = new Commands(commandDb, policy, undefined, authority);
  const ingress = new GoalIngress(db, commands, client, config.environmentId, policy);
  const submit = (candidate: typeof cancelCommand) => permitted('preplan_' + candidate.control.kind, () => ingress.submit(owner.context, candidate));
  const observe = () => db.run(owner.context, read, baseline);

  try {
    const observed = await observe();
    const initial = await describe();
    const { head } = initial.status.name === 'COMPLETED' ? await observe() : observed;
    requirePilot(initial.status.name === 'RUNNING' || head.workflow_sequence === 3, 'preplan_close_lineage');
    // A signed retry can wake committed work after its grant expires. Issuance and mutations still go through Commands.
    const resume = () => claims.fromPolicyDigest !== undefined && head.sequence >= 2
      ? initial.status.name === 'COMPLETED' ? Promise.resolve() : ingress.wake(owner.context, path)
      : submit(head.sequence === 3 ? finishCommand : cancelCommand);
    if (initial.status.name === 'COMPLETED') await resume();
    else {
      const worker = await host.resolve('worker');
      const [{ NativeConnection }, { createGoalWorker }] = await Promise.all([
        import('@temporalio/worker'), import('../src/temporal/worker.ts'),
      ]);
      const native = await permitted('temporal_control', () => NativeConnection.connect({ address: config.temporal.frontendAddress }));
      try {
        const workerDb = worker.broker.transactions;
        const order = new GoalOrder(workerDb, worker.context, path.scope, new Commands(workerDb, policy, undefined, authority));
        const poller = await createGoalWorker({ connection: native, namespace: settings.namespace, buildId: 'g5-pilot', identity: workerIdentity,
          scope: path.scope, environmentId: config.environmentId, order, notifyWorkflow });
        await poller.runUntil(async () => {
          // Worker readiness can take longer than a Commands transaction.
          if (head.sequence === 1) await queryExecution(initial, true);
          await resume();
          const deadline = Date.now() + 35_000;
          for (;;) {
            const { head: current } = await observe();
            let execution = await describe();
            let wait = 150;
            if (execution.status.name === 'RUNNING' && current.workflow_sequence < current.sequence
                && current.workflow_wake_sequence < current.sequence) {
              await ingress.wake(owner.context, path);
            }
            if (execution.status.name === 'RUNNING' && current.sequence === 2 && current.workflow_sequence === 2) {
              const ready = await readyToFinish(execution, current.workflow_token, true).catch(async (error: unknown) => {
                const cause = error instanceof PilotBlocked ? error.cause : undefined;
                if (!(cause instanceof QueryRejectedError)
                    || cause.status !== proto.temporal.api.enums.v1.WorkflowExecutionStatus.WORKFLOW_EXECUTION_STATUS_COMPLETED) throw error;
                // Another closer may have finished between Describe and the NOT_OPEN query.
                const completed = await describe();
                requirePilot(completed.status.name === 'COMPLETED' && completed.runId === execution.runId, 'preplan_close_lineage');
                return completed;
              });
              if (typeof ready !== 'boolean') execution = ready;
              else if (ready) await submit(finishCommand);
              else if (readinessDeadline !== undefined) {
                const remaining = readinessDeadline - Date.now();
                requirePilot(remaining > 0, 'query_timeout');
                wait = Math.min(wait, remaining);
              }
            }
            if (execution.status.name === 'COMPLETED') {
              const { head: completed } = await observe();
              requirePilot(completed.workflow_sequence === 3, 'preplan_close_projection');
              return;
            }
            requirePilot(Date.now() < deadline, 'preplan_close_pending');
            await delay(wait);
          }
        });
      } finally { await native.close(); }
    }
    const { head: terminal } = await observe();
    requirePilot(terminal.workflow_sequence === 3 && (await describe()).status.name === 'COMPLETED', 'preplan_close_pending');
    return { status: 'cancelled' as const, goalId, lineage: claims.lineage, sequence: terminal.workflow_sequence, proofDigest };
  } finally { await connection.close(); }
}
