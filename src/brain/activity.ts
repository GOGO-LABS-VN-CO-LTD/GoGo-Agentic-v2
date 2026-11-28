import { Context } from '@temporalio/activity';
import { z } from 'zod';
import { EvidenceFailure, ScopedEvidence } from '../context/collection.ts';
import type { ContextCollector } from '../context/collection.ts';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { digest, GoalPathSchema, id, sameGoal, sameScope, ScopeSchema } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import type { CredentialProvider } from './adapter.ts';
import type { ActivityBrainAuthority, AuthorizedBrainCall, BrainCallRequest, ResolvedBrainExecution } from './call.ts';
import { brainEvidence } from './context.ts';
import { createActivityBrainCalls } from './gateway.ts';
import type { RouteConfig } from './gateway.ts';
import { CallReceiptSchema, EvidenceQuerySchema, FailureSchema } from './port.ts';
import type { CallReceipt } from './port.ts';

// One frozen Brain partition per entry. The trusted snapshot store binds the
// query and the exact refs to the turn's already-frozen evidence set, so the
// workflow history carries no raw query and Brain output cannot widen it.
export const BrainSnapshotSchema = z.array(z.strictObject({
  brain: id, brainScope: ScopeSchema, purpose: id, search: EvidenceQuerySchema,
  refs: z.array(ScopedEvidence).min(1).max(64),
})).max(8);
export type BrainSnapshot = z.infer<typeof BrainSnapshotSchema>;

const Reason = z.union([FailureSchema, z.enum(['missing_evidence', 'snapshot_changed'])]);
const receipts = z.array(CallReceiptSchema).max(8);
// Only safe IDs, digests and receipts. No query, source text or provider error.
export const BrainTurnOutcomeSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('none') }),
  z.strictObject({ kind: z.literal('ok'), snapshotDigest: digest, evidence: z.array(ScopedEvidence).max(512), receipts }),
  z.strictObject({ kind: z.literal('denied'), snapshotDigest: digest, receipts }),
  z.strictObject({ kind: z.literal('context_recovery_required'), snapshotDigest: digest, reason: Reason, receipts }),
]);
export type BrainTurnOutcome = z.infer<typeof BrainTurnOutcomeSchema>;

export type BrainTurn = Readonly<{
  path: GoalPath; role: string; critiqueRequestDigest: string | null; deliveryAttemptId: string;
  evidence: readonly ScopedEvidence[];
}>;
const ActivityIdentity = z.strictObject({
  workflowId: z.string().min(1).max(256), runId: z.string().min(1).max(256),
  activityId: z.string().min(1).max(256), attempt: z.int().positive(),
});
export type ExecutionBinding = Readonly<{
  temporal: Readonly<z.infer<typeof ActivityIdentity>>; path: GoalPath; participantId: string; role: string;
  critiqueRequestDigest: string | null; deliveryAttemptId: string;
}>;
export interface BrainExecutionResolver {
  // Read the authenticated execution and the current participant assignment on
  // every call (the gateway asks several times per search). Never cache.
  resolve(binding: ExecutionBinding, signal: AbortSignal, mintRequest?: BrainCallRequest): Promise<ResolvedBrainExecution | undefined>;
}
export interface BrainSnapshots {
  // Obligation: return a partition for every Brain-derived ref in `evidence`. A turn whose
  // Brain-derived refs are not all covered is refused, never treated as having no Brain evidence.
  resolve(path: GoalPath, evidence: readonly ScopedEvidence[], signal: AbortSignal): Promise<BrainSnapshot>;
  // Pass the exact snapshot returned by this turn's resolve so overlapping reads can classify the same ref independently.
  derived(ref: ScopedEvidence, resolution: BrainSnapshot): boolean;
}
// The audit sink for each invocation's receipts and snapshot digest (ADR 0004: a receipt per call).
// It runs before the outcome is used; a failed record fails the turn closed.
export type BrainRecord = (binding: ExecutionBinding, outcome: BrainTurnOutcome, signal: AbortSignal) => Promise<void>;
type ActivityCalls = ReturnType<typeof createActivityBrainCalls>;
// Routes are activated for one invocation with that invocation's verifier.
export type BrainRoutes = (mintedCalls: readonly AuthorizedBrainCall[], resolveBound: ActivityCalls['resolveBound'],
  verify: ActivityCalls['verifySearchAuthorization'], signal: AbortSignal) => Promise<readonly RouteConfig[]>;
export type BrainTurns = (turn: BrainTurn, signal: AbortSignal) => Promise<BrainTurnOutcome>;
// The explicit opt-out for a reasoning Activity that runs without any Brain partition. Compared by
// identity, so data (config, env, a request, a Temporal payload) cannot produce it. Only test
// composition uses it; test/brain/no-brain.test.ts pins the application modules that may name it.
// That guard covers this named constant only. The gate accepts any function, so a composition root
// could also opt out with a function such as `async () => ({ kind: 'none' })`; only review of the
// slice that adds the composition root (whose gate must be createBrainTurns) catches that.
export const NO_BRAIN = Object.freeze({ kind: 'no_brain' as const });
export type BrainGate = BrainTurns | typeof NO_BRAIN;

// Authorization verdicts from mint. Anything else (resolver or policy outage, malformed
// policy reply) is an availability failure and is retried, never reported as revocation.
const denials = new Set(['brain_call_denied', 'invalid_or_stale_scope', 'grant_invalid_or_expired',
  'grant_subject_action_resource_mismatch', 'cross_scope_resource', 'delegation_not_attenuated', 'ambiguous_grant_authority']);
const ResolvedExecution = z.object({ path: GoalPathSchema, participantId: id });

const participantOf = (turn: BrainTurn) =>
  id.parse(turn.critiqueRequestDigest ? `critic:${turn.critiqueRequestDigest}` : `builder:${turn.role}`);

// Trusted composition. Each invocation builds its own call registry and gateway
// from the live execution resolver and live policy. Nothing authorizes across invocations.
export function createBrainTurns(config: {
  executions: BrainExecutionResolver; policy: ActivityBrainAuthority['authorize']; snapshots: BrainSnapshots;
  collector: ContextCollector; credentials: CredentialProvider; routes: BrainRoutes; record: BrainRecord;
  deadlineMs?: number; now?: () => number;
}): BrainTurns {
  const now = config.now ?? Date.now;
  const deadlineMs = config.deadlineMs ?? 30_000;
  return Object.freeze(async (turn: BrainTurn, signal: AbortSignal): Promise<BrainTurnOutcome> => {
    // Throws outside a Temporal Activity. The identity is the platform's, not the caller's.
    const { info } = Context.current();
    const temporal = Object.freeze(ActivityIdentity.parse({
      workflowId: info.workflowExecution?.workflowId, runId: info.workflowExecution?.runId,
      activityId: info.activityId, attempt: info.attempt,
    }));
    const participantId = participantOf(turn);
    const path = GoalPathSchema.parse(turn.path);
    Object.freeze(path.scope);
    const binding: ExecutionBinding = Object.freeze({ temporal, path: Object.freeze(path), participantId, role: turn.role,
      critiqueRequestDigest: turn.critiqueRequestDigest, deliveryAttemptId: turn.deliveryAttemptId });
    const resolution = await config.snapshots.resolve(turn.path, turn.evidence, signal);
    const snapshot = BrainSnapshotSchema.parse(resolution);
    signal.throwIfAborted();
    const snapshotDigest = canonicalDigest(snapshot.map(({ brain, brainScope, purpose, search, refs }) => ({
      brain, brainScope, purpose, search: canonicalDigest(search), refs: refs.map(canonicalDigest).sort(),
    })));
    const outcome = (value: BrainTurnOutcome) => BrainTurnOutcomeSchema.parse(value);
    // Every outcome is recorded before it is used, early returns included: `none` is the only
    // evidence that a turn legitimately skipped the port, and `invalid` marks a trusted-store fault.
    // A failed record fails the turn closed.
    const settle = async (value: BrainTurnOutcome) => {
      const result = outcome(value);
      try {
        await config.record(binding, result, signal);
      } catch {
        signal.throwIfAborted();
        return outcome({ kind: 'context_recovery_required', snapshotDigest, reason: 'unavailable', receipts: [] });
      }
      return result;
    };
    const derived = turn.evidence.filter(ref => config.snapshots.derived(ref, resolution));
    if (!snapshot.length && !derived.length) return settle({ kind: 'none' });
    const frozen = new Set(turn.evidence.map(canonicalDigest));
    const partitions = new Set(snapshot.map(item => canonicalDigest([item.brainScope, item.brain])));
    const covered = new Set(snapshot.flatMap(item => item.refs.map(canonicalDigest)));
    if (partitions.size !== snapshot.length || derived.some(ref => !covered.has(canonicalDigest(ref)))
        || snapshot.some(item => item.refs.some(ref => !frozen.has(canonicalDigest(ref))
        || ref.brain !== item.brain || !sameScope(ref.scope, item.brainScope)))) {
      return settle({ kind: 'context_recovery_required', snapshotDigest, reason: 'invalid', receipts: [] });
    }

    // The registry reports a failed re-authorization as "not authorized" whatever the cause.
    // Remember a resolver or policy outage here so it is retried, never reported as revocation.
    let outage = false;
    const live = async <T>(read: () => Promise<T>): Promise<T> => {
      try {
        return await read();
      } catch (error) {
        outage = true;
        throw error;
      }
    };
    const lifetime = new AbortController();
    const invocationSignal = AbortSignal.any([signal, lifetime.signal]);
    try {
      const calls = createActivityBrainCalls({
        async resolve(signal, mintRequest) {
          const current = await live(() => config.executions.resolve(binding, signal, mintRequest));
          // The resolver's answer must be this turn's Goal and participant.
          const execution = ResolvedExecution.safeParse(current?.execution).data;
          return current && execution && sameGoal(execution.path, binding.path) && execution.participantId === participantId
            ? current : undefined;
        },
        authorize: (...args) => live(() => config.policy(...args)),
      }, now);
      // Authorize every partition before any provider I/O, route activation included.
      const deadline = now() + deadlineMs;
      const minted: AuthorizedBrainCall[] = [];
      for (const { brain, brainScope, purpose, search } of snapshot) {
        try {
          minted.push(await calls.mint({ brain, brainScope, operation: 'retrieve', purpose, deadline,
            correlationId: canonicalDigest({ temporal, participantId, brain, brainScope }),
            // One gateway-authorized search per partition per invocation.
            budget: { requests: 1 } }, invocationSignal,
            { mode: search.mode, queryDigest: sha256(search.text), topK: search.limit }));
        } catch (error) {
          signal.throwIfAborted();
          if (error instanceof Error && error.message === 'policy_receipt_unavailable') {
            return settle({ kind: 'context_recovery_required', snapshotDigest, reason: 'unavailable', receipts: [] });
          }
          if (error instanceof Error && denials.has(error.message) && now() < deadline) {
            return settle({ kind: 'denied', snapshotDigest, receipts: [] });
          }
          return settle({ kind: 'context_recovery_required', snapshotDigest,
            reason: now() >= deadline ? 'timeout' : 'unavailable', receipts: [] });
        }
      }
      let routes: readonly RouteConfig[];
      try {
        routes = await config.routes(Object.freeze(minted), calls.resolveBound, calls.verifySearchAuthorization, invocationSignal);
      } catch {
        // A provider that cannot be activated closes the route explicitly.
        signal.throwIfAborted();
        return settle({ kind: 'context_recovery_required', snapshotDigest, reason: 'unavailable', receipts: [] });
      }
      const gateway = calls.createGateway(config.collector, config.credentials, routes);
      const seen: CallReceipt[] = [];
      const evidence: ScopedEvidence[] = [];
      for (const [index, partition] of snapshot.entries()) {
        const call = minted[index];
        if (!call) return settle({ kind: 'denied', snapshotDigest, receipts: seen });
        // An expired deadline is a timeout, not a revocation.
        if (now() >= deadline) return settle({ kind: 'context_recovery_required', snapshotDigest, reason: 'timeout', receipts: seen });
        const result = await brainEvidence(gateway, call, partition.search, true, invocationSignal);
        seen.push(result.receipt);
        if (result.kind !== 'ok') {
          if (result.reason === 'denied' && outage) {
            return settle({ kind: 'context_recovery_required', snapshotDigest, reason: 'unavailable', receipts: seen });
          }
          return settle(result.reason === 'denied' ? { kind: 'denied', snapshotDigest, receipts: seen }
            : { kind: 'context_recovery_required', snapshotDigest, reason: result.reason, receipts: seen });
        }
        // The frozen refs are the only Brain evidence this turn may use. Other verified hits are dropped.
        const returned = new Set(result.evidence.map(canonicalDigest));
        if (partition.refs.some(ref => !returned.has(canonicalDigest(ref)))) {
          return settle(result.reasons.includes('denied') ? { kind: 'denied', snapshotDigest, receipts: seen }
            : { kind: 'context_recovery_required', snapshotDigest, reason: 'snapshot_changed', receipts: seen });
        }
        evidence.push(...partition.refs);
      }
      return settle({ kind: 'ok', snapshotDigest, evidence, receipts: seen });
    } finally {
      lifetime.abort();
    }
  });
}

// Map a Brain outcome onto the collector's existing failure vocabulary.
export function requireBrainEvidence(result: BrainTurnOutcome): void {
  if (result.kind === 'none' || result.kind === 'ok') return;
  if (result.kind === 'denied') throw new EvidenceFailure('evidence_denied');
  switch (result.reason) {
    case 'unavailable': case 'timeout': case 'rate_limited': case 'cancelled':
      throw new EvidenceFailure('policy_unavailable');
    case 'stale':
      throw new EvidenceFailure('stale_evidence');
    case 'snapshot_changed':
      throw new EvidenceFailure('source_changed');
    default:
      throw new EvidenceFailure('missing_evidence');
  }
}
