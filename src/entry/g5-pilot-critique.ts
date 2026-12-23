import { preLeaseFenceBound, readPilotFence } from '../temporal/pilot-fence.ts';
import { digest, id } from '../contracts/scope.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { PlanPath } from '../contracts/scope.ts';
import type { UsageInvocation } from '../contracts/usage.ts';
import type { Collected } from '../context/collection.ts';
import type { PreparedLaunch } from '../launcher/docker.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionBroker } from '../persistence/postgres.ts';
import { readGoalHead } from '../persistence/commands.ts';
import type { startPilotCritic } from '../persistence/effects.ts';
import { critiqueState, DeferReason, PostgresCritiqueLedger, slotsFor } from '../planning/critique-ledger.ts';
import type { CritiqueDispatch, CritiqueRequest } from '../planning/critique.ts';
import { requirePilotCritiqueRequest } from '../reasoning/critique-dispatch.ts';
import { runPilotCriticActivity } from '../reasoning/activity.ts';
import { buildCritiquePrompt } from '../reasoning/prompt.ts';
import { MAX_PROMPT_BYTES } from '../reasoning/routes.ts';
import { PilotCriticStore } from '../reasoning/store.ts';
import { PilotBlocked, requirePilot } from './g5-pilot-dispatch-config.ts';

export function pilotNoticeId(path: object, turnId: string, reason: string) {
  return canonicalDigest({ path, turnId, reason });
}

export function pilotCritiqueSlot(completed: readonly string[]) {
  const slots: readonly string[] = slotsFor('standard');
  requirePilot(completed.length <= slots.length && completed.every((slot, i) => slot === slots[i]), 'pilot_critique_schedule');
  return slots[completed.length];
}

export async function requirePilotStart(enabled: () => Promise<boolean>, signal: AbortSignal) {
  requirePilot(!signal.aborted, 'pilot_planning_deadline');
  requirePilot(await Promise.resolve().then(enabled).catch(() => false) === true, 'pilot_planning_disabled');
  requirePilot(!signal.aborted, 'pilot_planning_deadline');
}

export type PilotCriticNotice = { path: PlanPath; turnId: string; reason: string; eventId: string };

export async function relayPilotCritiqueNotices(broker: Pick<ConnectionBroker, 'run'>, context: TenantContext,
  path: PlanPath, notify: (notice: PilotCriticNotice) => Promise<void>) {
  const keys = [scopeKey(path.scope), path.goalId];
  const request = { purpose: 'reason', action: 'read' } as const;
  const pending = await broker.run(context, request, async sql => (await sql.query(`SELECT turn_id,reason,event_id,plan_id
    FROM v2.pilot_critique_outbox WHERE (scope_id,goal_id)=($1,$2) AND delivered_at IS NULL ORDER BY event_id`, keys)).rows);
  for (const row of pending) {
    const turnId = digest.parse(row.turn_id);
    const reason = DeferReason.parse(row.reason);
    const eventId = digest.parse(row.event_id);
    const target = { ...path, planId: row.plan_id == null ? path.planId : id.parse(row.plan_id) };
    requirePilot(eventId === pilotNoticeId(target, turnId, reason), 'pilot_critique_notice_conflict');
    await notify({ path: target, turnId, reason, eventId });
    await broker.run(context, request, async sql => {
      await sql.query(`UPDATE v2.pilot_critique_outbox SET delivered_at=clock_timestamp()
        WHERE (scope_id,goal_id,event_id)=($1,$2,$3) AND delivered_at IS NULL`, [...keys, eventId]);
    });
  }
  return pending.length;
}
export class PilotCriticUnavailable extends Error {
  constructor(readonly reason: 'provider_busy' | 'provider_quarantined') { super(reason); }
}
export type PilotCriticOptions = {
  enabled(stage?: 'publish'): Promise<boolean>;
  prepare(context: TenantContext, request: CritiqueRequest, prompt: string, signal: AbortSignal): Promise<PreparedLaunch>;
  reconcile?(signal: AbortSignal): Promise<void>;
  notify(notice: PilotCriticNotice): Promise<void>;
};
type StartInput = Parameters<typeof startPilotCritic>[0];

export function pilotCritiqueDispatch(input: Omit<StartInput, 'invocation' | 'signal'> & {
  path: PlanPath; store: PilotCriticStore; planDigest: string; evidence: readonly Collected[];
  requests: readonly CritiqueRequest[];
  environmentId: string; objective: string; costCenterId: string; billingAccountId: string; options: PilotCriticOptions;
}): CritiqueDispatch & { verify(signal: AbortSignal): Promise<void> } {
  const { path, store, options, context } = input;
  const goal = { scope: path.scope, goalId: path.goalId };
  const beforeStart = (signal: AbortSignal) => requirePilotStart(() => options.enabled(), signal);
  const bind = async (request: CritiqueRequest, signal: AbortSignal) => {
    requirePilotCritiqueRequest(request, path, input.planDigest, input.manifestDigest);
    const { slot, turnId, planDigest } = request;
    const requestDigest = canonicalDigest(request);
    requirePilot(input.requests.some(scheduled => canonicalDigest(scheduled) === requestDigest), 'pilot_critique_schedule');
    const invocationId = canonicalDigest({ path, turnId, phase: 'critique' });
    const checked = await readPilotFence(() => input.broker.run(context, { purpose: 'reason', action: 'read' },
      sql => readGoalHead(sql, goal, input.environmentId), signal), input.check, preLeaseFenceBound(signal, input.projectionDeadline));
    requirePilot(checked.result === 'match', 'pilot_planning_fence');
    const { head } = checked;
    const fenceDigest = canonicalDigest({ key: head.workflow_key, lineage: head.workflow_lineage,
      sequence: head.workflow_sequence, token: head.workflow_token });
    return { slot, turnId, planDigest, requestDigest, invocationId, fenceDigest, route: request.route };
  };
  const ledger = new PostgresCritiqueLedger(input.broker);
  const verifySettled = async (requests: readonly CritiqueRequest[], state: ReturnType<typeof critiqueState>, signal: AbortSignal) => {
    const completed: string[] = [];
    for (const request of requests) {
      requirePilot(request.slot === pilotCritiqueSlot(completed), 'pilot_critique_schedule');
      const verified = await store.readback(await bind(request, signal));
      requirePilot(verified.kind === 'confirmed', 'pilot_planning_reconciliation_required');
      const verdict = state.verdicts.find(value => value.slot === request.slot);
      const { receipt } = verified;
      requirePilot(verdict && verdict.requestDigest === receipt.requestDigest && verdict.invocationId === receipt.invocationId
        && verdict.sessionId === receipt.sessionId && canonicalDigest(verdict.receipt) === canonicalDigest(receipt.receipt)
        && canonicalDigest(verdict.usage) === canonicalDigest(receipt.usage), 'critique_readback_mismatch');
      completed.push(request.slot);
    }
    return completed;
  };
  return {
    async verify(signal) {
      const plan = input.requests[0]?.plan;
      requirePilot(plan, 'pilot_critique_schedule');
      const state = critiqueState(plan, await ledger.read(context, plan));
      requirePilot(state.ready, 'plan_critique');
      requirePilot(pilotCritiqueSlot(await verifySettled(input.requests, state, signal)) === undefined, 'pilot_critique_schedule');
      await requirePilotStart(() => options.enabled('publish'), signal);
    },
    async queueAndNotify(caller, request, reason) {
      requirePilot(caller === context && request.planDigest === input.planDigest, 'pilot_critique_binding');
      const eventId = pilotNoticeId(path, request.turnId, reason);
      await store.queue(request.turnId, reason, eventId);
      await relayPilotCritiqueNotices(input.broker, context, path, notice => options.notify(notice));
    },
    async run(caller, request, signal) {
      requirePilot(caller === context, 'pilot_critique_binding');
      await beforeStart(signal);
      const binding = await bind(request, signal);
      const { invocationId } = binding;
      const existing = await store.readback(binding);
      if (existing.kind === 'unconfirmed') {
        await options.reconcile?.(signal);
        return existing;
      }
      if (existing.kind !== 'missing') return existing;
      const index = input.requests.findIndex(value => value.turnId === request.turnId && value.slot === request.slot);
      requirePilot(index >= 0, 'pilot_critique_schedule');
      const state = critiqueState(request.plan, await ledger.read(context, request.plan));
      await verifySettled(input.requests.slice(0, index), state, signal);
      const prompt = buildCritiquePrompt({ objective: input.objective }, request, input.evidence);
      requirePilot(Buffer.byteLength(prompt) <= MAX_PROMPT_BYTES, 'context_prompt_too_large');
      const invocation: UsageInvocation = {
        version: 1, invocationId, scope: path.scope, costCenterId: input.costCenterId, brainId: null, issueId: '332',
        work: { kind: 'planning', planningWorkId: path.planId, goalId: path.goalId },
        agentRole: 'challenger', phase: 'critique', traceId: invocationId, correlationId: invocationId,
        requested: request.route,
        route: 'claude_cli', billingAccountId: input.billingAccountId, reservedAt: new Date().toISOString(),
      };
      let launch: PreparedLaunch;
      try { launch = await options.prepare(context, request, prompt, signal); }
      catch (error) {
        await beforeStart(signal);
        return { kind: 'unavailable', reason: error instanceof PilotCriticUnavailable ? error.reason : 'provider_unavailable' };
      }
      try {
        const result = await runPilotCriticActivity({
          ...input, invocation, signal,
          beforeStart: async lifetime => {
            await beforeStart(lifetime);
            await input.beforeStart?.(lifetime);
          },
        }, binding, launch, beforeStart);
        if (result.stopped) await store.close(result.lease.attemptId, result.lease.leaseId, result.observation);
        const saved = await store.readback(binding, result.lease.attemptId);
        requirePilot(saved.kind !== 'missing', 'pilot_planning_reconciliation_required');
        if (result.error instanceof PilotBlocked) throw result.error;
        if (result.error instanceof Error && ['pilot_planner_grant', 'grant_unavailable'].includes(result.error.message)) {
          throw new PilotBlocked('pilot_planning_grant');
        }
        await beforeStart(signal);
        return result.error && saved.kind === 'confirmed' ? { kind: 'unconfirmed' } : saved;
      } catch (error) {
        if (error instanceof Error && error.message === 'pilot_planning_deadline') {
          throw new PilotBlocked(error.message);
        }
        if (error instanceof Error && error.message === 'g3_window_exhausted') return { kind: 'unavailable', reason: 'budget_exhausted' };
        throw error;
      }
    },
  };
}
