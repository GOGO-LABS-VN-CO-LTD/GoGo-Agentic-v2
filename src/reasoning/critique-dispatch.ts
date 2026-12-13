import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, id, sameGoal, samePlan } from '../contracts/scope.ts';
import type { Effects } from '../persistence/effects.ts';
import type { CritiqueDispatch } from '../planning/critique.ts';
import { parseTurn } from './store.ts';
import type { PlanPath } from '../contracts/scope.ts';
import { slotsFor } from '../planning/critique-ledger.ts';
import { modelIdentity, pinnedCritic, LAUNCH_MS } from './routes.ts';

type Request = Parameters<CritiqueDispatch['run']>[1];
type Reply = Awaited<ReturnType<CritiqueDispatch['run']>>;
type Readback = Extract<Reply, { kind: 'confirmed' }>;

// G2 preparation owns slot acquisition, the scoped snapshot, usage reservation,
// export rechecks and durable encrypted readback. Recovery returns a confirmed
// readback or waits for reconciliation if a previous attempt may have started.
type Prepare = (context: TenantContext, request: Request, signal: AbortSignal) => Promise<Reply | {
  kind: 'prepared';
  turn: unknown;
  effects: Pick<Effects, 'dispatch'>;
  invoke: Parameters<Effects['dispatch']>[4];
  readback(signal: AbortSignal): Promise<Readback>;
}>;

export function requireCritiqueTurn(request: Request, input: unknown) {
  const turn = parseTurn(input);
  const { args, intent, invocation } = turn;
  const evidence = new Set(request.evidence.map(canonicalDigest));
  const supplied = new Set([args.input, ...args.evidence].map(canonicalDigest));
  if (!sameGoal(intent.path, request.plan.path) || args.critiqueRequestDigest !== canonicalDigest(request)
      || canonicalDigest(invocation.requested) !== canonicalDigest(request.route)
      || invocation.phase !== 'critique' || supplied.size !== evidence.size
      || ![...supplied].every(ref => evidence.has(ref))) return deny('critique_dispatch_binding_mismatch');
  return turn;
}

export function requirePilotCritiqueRequest(request: Request, path: PlanPath, exact: string, manifestDigest: string) {
  const route = pinnedCritic(request.plan.pinnedModels);
  if (!samePlan(request.plan.path, path) || request.planDigest !== exact || planDigest(request.plan) !== exact
      || request.profile !== 'standard' || !slotsFor('standard').some(slot => slot === request.slot)
      || request.review.length !== 1 || request.review[0]?.discipline !== request.slot
      || !request.freshSession || !request.readOnly || request.manifestDigest !== manifestDigest
      || !route || canonicalDigest(request.route) !== canonicalDigest(modelIdentity(route))) return deny('pilot_critique_binding');
}

export function critiqueDispatch(prepare: Prepare, queueAndNotify: CritiqueDispatch['queueAndNotify']): CritiqueDispatch {
  return {
    queueAndNotify,
    async run(context, request, signal) {
      const prepared = await prepare(context, request, signal);
      signal.throwIfAborted();
      if (prepared.kind !== 'prepared') return prepared;
      const { args, intent, attempt, invocation } = requireCritiqueTurn(request, prepared.turn);
      const status = await prepared.effects.dispatch(context, intent, attempt, args,
        (attempt, token, deadline, checkLease) => prepared.invoke(attempt, token, AbortSignal.any([deadline, signal]), checkLease),
        { invokeTimeoutMs: LAUNCH_MS });
      signal.throwIfAborted();
      if (status !== 'confirmed') return { kind: 'unconfirmed' };
      const result = await prepared.readback(signal);
      const binding = z.object({ invocationId: id }).parse(result.receipt);
      if (binding.invocationId !== invocation.invocationId) return deny('critique_readback_mismatch');
      return result;
    },
  };
}
