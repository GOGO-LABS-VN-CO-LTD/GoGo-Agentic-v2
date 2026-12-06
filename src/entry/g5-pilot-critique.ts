import { z } from 'zod';
import { digest } from '../contracts/scope.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import type { PlanPath } from '../contracts/scope.ts';
import type { UsageInvocation } from '../contracts/usage.ts';
import type { Collected } from '../context/collection.ts';
import type { PreparedLaunch } from '../launcher/docker.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionBroker } from '../persistence/postgres.ts';
import { databaseTime, readGoalHead } from '../persistence/commands.ts';
import type { startPilotCritic } from '../persistence/effects.ts';
import { critiqueState, DeferReason, PostgresCritiqueLedger, slotsFor } from '../planning/critique-ledger.ts';
import type { CritiqueDispatch, CritiqueRequest } from '../planning/critique.ts';
import { requirePilotCritiqueRequest } from '../reasoning/critique-dispatch.ts';
import { runPilotCriticActivity } from '../reasoning/activity.ts';
import { buildCritiquePrompt } from '../reasoning/prompt.ts';
import { CLI_ROUTES, MAX_PROMPT_BYTES } from '../reasoning/routes.ts';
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

export async function requirePilotStart(enabled: () => Promise<boolean>, deadline: number, signal: AbortSignal) {
  requirePilot(!signal.aborted && Date.now() < deadline, 'pilot_planning_deadline');
  requirePilot(await Promise.resolve().then(enabled).catch(() => false) === true, 'pilot_planning_disabled');
  requirePilot(!signal.aborted && Date.now() < deadline, 'pilot_planning_deadline');
}

export type PilotCriticNotice = { path: PlanPath; turnId: string; reason: string; eventId: string };

export async function relayPilotCritiqueNotices(broker: Pick<ConnectionBroker, 'run'>, context: TenantContext,
  path: PlanPath, notify: (notice: PilotCriticNotice) => Promise<void>) {
  const keys = [scopeKey(path.scope), path.goalId];
  const request = { purpose: 'reason', action: 'read' } as const;
  const pending = await broker.run(context, request, async sql => (await sql.query(`SELECT turn_id,reason,event_id
    FROM v2.pilot_critique_outbox WHERE (scope_id,goal_id)=($1,$2) AND delivered_at IS NULL ORDER BY event_id`, keys)).rows);
  for (const row of pending) {
    const turnId = digest.parse(row.turn_id);
    const reason = DeferReason.parse(row.reason);
    const eventId = digest.parse(row.event_id);
    requirePilot(eventId === pilotNoticeId(path, turnId, reason), 'pilot_critique_notice_conflict');
    await notify({ path, turnId, reason, eventId });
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
  path: PlanPath; store: PilotCriticStore; planDigest: string; deadline: number; evidence: readonly Collected[];
  environmentId: string; objective: string; costCenterId: string; billingAccountId: string; options: PilotCriticOptions;
}): CritiqueDispatch & { verify(requests: readonly CritiqueRequest[], signal: AbortSignal): Promise<void> } {
  const { path, store, options, context } = input;
  const goal = { scope: path.scope, goalId: path.goalId };
  const route = CLI_ROUTES.challenger;
  const beforeStart = (signal: AbortSignal) => requirePilotStart(() => options.enabled(), input.deadline, signal);
  const bind = async (request: CritiqueRequest, signal: AbortSignal) => {
    requirePilotCritiqueRequest(request, path, input.planDigest, input.manifestDigest);
    const { slot, turnId, planDigest } = request;
    const requestDigest = canonicalDigest(request);
    const invocationId = canonicalDigest({ path, turnId, phase: 'critique' });
    const fenceDigest = await input.broker.run(context, { purpose: 'reason', action: 'read' }, async sql => {
      const head = await readGoalHead(sql, goal, input.environmentId);
      requirePilot(await input.check(head), 'pilot_planning_fence');
      return canonicalDigest({ key: head.workflow_key, lineage: head.workflow_lineage,
        sequence: head.workflow_sequence, token: head.workflow_token });
    }, signal);
    return { slot, turnId, planDigest, requestDigest, invocationId, fenceDigest };
  };
  return {
    async verify(requests, signal) {
      const plan = requests[0]?.plan;
      requirePilot(plan, 'pilot_critique_schedule');
      const state = critiqueState(plan, await new PostgresCritiqueLedger(input.broker).read(context, plan));
      requirePilot(state.ready, 'plan_critique');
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
      requirePilot(pilotCritiqueSlot(completed) === undefined, 'pilot_critique_schedule');
      await requirePilotStart(() => options.enabled('publish'), input.deadline, signal);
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
      const { requestDigest, invocationId, fenceDigest } = binding;
      const existing = await store.readback(binding);
      if (existing.kind === 'unconfirmed') {
        await options.reconcile?.(signal);
        return existing;
      }
      if (existing.kind !== 'missing') return existing;
      const prompt = buildCritiquePrompt({ objective: input.objective }, request, input.evidence);
      requirePilot(Buffer.byteLength(prompt) <= MAX_PROMPT_BYTES, 'context_prompt_too_large');
      const invocation: UsageInvocation = {
        version: 1, invocationId, scope: path.scope, costCenterId: input.costCenterId, brainId: null, issueId: '332',
        work: { kind: 'planning', planningWorkId: path.planId, goalId: path.goalId },
        agentRole: 'challenger', phase: 'critique', traceId: invocationId, correlationId: invocationId,
        requested: { provider: route.provider, model: route.model, family: route.family },
        route: route.ledger, billingAccountId: input.billingAccountId, reservedAt: new Date().toISOString(),
      };
      let launch: PreparedLaunch;
      try { launch = await options.prepare(context, request, prompt, signal); }
      catch (error) {
        await beforeStart(signal);
        return { kind: 'unavailable', reason: error instanceof PilotCriticUnavailable ? error.reason : 'provider_unavailable' };
      }
      try {
        const result = await runPilotCriticActivity({ ...input, invocation, signal, beforeStart: () => beforeStart(signal) },
          binding, launch, async (leaseSignal, dispatch) => {
            await beforeStart(leaseSignal);
            await input.broker.run(context, { purpose: 'reason', action: 'read' }, async sql => {
              const head = await readGoalHead(sql, goal, input.environmentId);
              requirePilot(head.revision === input.revision && head.sequence === input.revision && head.plan_id === null
                && !head.admission_open && !head.intake_digest && !head.workflow_fenced && !head.workflow_block
                && !head.recovery_readback && head.workflow_resume_sequence == null && !head.workflow_needs_reconciliation
                && !head.workflow_terminal_pending && head.scope_epoch === context.scopeEpoch
                && await input.check(head), 'pilot_planning_fence');
              requirePilot(canonicalDigest({ key: head.workflow_key, lineage: head.workflow_lineage,
                sequence: head.workflow_sequence, token: head.workflow_token }) === fenceDigest, 'pilot_planning_fence');
              if (dispatch) await input.recheck(sql, leaseSignal, input.window);
              const row = (await sql.query(`SELECT lease_expires_at FROM v2.pilot_critic_turns WHERE
                (scope_id,goal_id,invocation_id,request_digest,fence_digest)=($1,$2,$3,$4,$5) AND NOT lease_closed`,
              [scopeKey(path.scope), path.goalId, invocationId, requestDigest, fenceDigest])).rows[0];
              requirePilot(z.date().parse(row?.lease_expires_at).getTime() > Date.parse(await databaseTime(sql)), 'pilot_planning_deadline');
            }, leaseSignal);
            if (dispatch) await beforeStart(leaseSignal);
          });
        if (result.stopped) await store.close(invocationId, result.lease.leaseId, result.observation);
        const saved = await store.readback(binding);
        requirePilot(saved.kind !== 'missing', 'pilot_planning_reconciliation_required');
        if (result.error instanceof PilotBlocked) throw result.error;
        await beforeStart(signal);
        return result.error && saved.kind === 'confirmed' ? { kind: 'unconfirmed' } : saved;
      } catch (error) {
        if (error instanceof Error && error.message === 'pilot_planning_deadline') throw new PilotBlocked(error.message);
        if (error instanceof Error && error.message === 'g3_window_exhausted') return { kind: 'unavailable', reason: 'budget_exhausted' };
        throw error;
      }
    },
  };
}
