import type { BrainTurns } from '../brain/activity.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { DomainDenial, deny } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { productionCriticRoute, productionPlannerRoute } from '../entry/production-planning.ts';
import type { Event } from '../contracts/domain.ts';
import { EventSchema } from '../contracts/domain.ts';
import type { Commands } from '../persistence/commands.ts';
import { PolicyGate } from '../persistence/policy.ts';
import type { PrincipalBroker } from '../persistence/policy.ts';
import { scopeKey } from '../persistence/postgres.ts';
import { readClaimedAssemblyFacts } from '../persistence/telegram-claimed-assembly.ts';
import { resolveClaimedPlanBindings } from '../persistence/telegram-planning-authority.ts';
import { claimTelegramPlanning } from '../persistence/telegram-planning-claim.ts';
import type { PlanningClaimInput, PlanningClaimRef, TelegramPlanningAttempts } from '../persistence/telegram-planning-claim.ts';
import { CLAIMED_SYNTHESIS_LEASE_MS, ClaimedTurnInProgress, startClaimedPlanningTurn } from '../persistence/telegram-planning-start.ts';
import { ClaimedPlanningStore } from '../persistence/telegram-planning-start.ts';
import type { ClaimedReceiptVerification } from '../persistence/telegram-planning-trusted.ts';
import type { ArtifactEncryption } from '../persistence/brain.ts';
import { PostgresCritiqueLedger } from '../planning/critique-ledger.ts';
import { createCritiqueAttesterClient } from './critique-attester-client.ts';
import type { CritiqueAttesterClientPin } from './critique-attester-client.ts';
import type { ClaimedDispatch } from '../persistence/telegram-planning-trusted.ts';
import { buildClaimedTurn, criticSlot } from '../persistence/telegram-planning-turns.ts';
import type { ClaimedTurn, TelegramPlanningTurns } from '../persistence/telegram-planning-turns.ts';
import type { PlanningClaimsBinding } from '../planning/telegram-planning-manifest.ts';
import type { CritiqueLedger } from '../planning/critique-ledger.ts';
import { TelegramPlanningAttempts as Attempts } from '../persistence/telegram-planning-claim.ts';
import { TelegramPlanningTurns as Turns } from '../persistence/telegram-planning-turns.ts';
import type { ClaimedCritiqueReply, ClaimedReadbackAsk, ClaimedReadbackReply, ClaimedSealed, ClaimedStepAsk, ClaimedStepReply,
  ClaimedSynthesisRef } from '../temporal/workflows/claimed-planning.ts';
import { claimedReadbackParkCode } from '../temporal/workflows/claimed-planning.ts';
import { assembleClaimedCandidate, claimedCritique, claimedCritiqueRequests } from './claimed-assembly.ts';
import { ClaimedCritic, claimedCritiqueDispatch, claimedPublishCommand, publishClaimedCandidate } from './claimed-critique.ts';
import type { ClaimedCritiqueAttesterPort } from './claimed-critique.ts';
import { prepareClaimedSynthesis } from './claimed-evidence.ts';
import type { ClaimedEvidenceFactory } from './claimed-evidence.ts';
import { completeCritic, runClaimedCritic, runClaimedSynthesis } from './claimed-planning.ts';

// TGP-P1b I6c-3 step 2 (#574, tgp1b-step2-decision.md, option A): the one production module of a claimed attempt, from the
// claim to the publish, over ports. Every Temporal activity of the claimed path is a thin bounded() wrapper of one function
// here, its input the projected create (IDs and digests) and, after the seal, the seal's durable record.
//
// - synthesize: claim (a replay returns the same receipt) → prepare (export, prompt, canonical turn) → the one synthesis
//   start, or the settlement of the one already started (runClaimedSynthesis never calls the provider twice).
// - seal: rebuild the candidate and the ordered critique requests from durable facts only, then record the handoff. The
//   only function that may create the handoff row.
// - critique / readback / publish: only with the seal's record. Rebuild, compare with the record (no write on any
//   difference), then replay the handoff (equality on the existing row: a changed candidate or request raises the named
//   conflict, mapped to a durable `handoff` park), then the step.
// - publish recovers a committed publish by its exact bound command and inbox receipt before any reconstruction.
//
// The rebuild never reruns synthesis: it reads the verified, authored synthesis settlement, the stored turn, the pinned
// manifest and the fenced head, and the claimed evidence readers (turn order for the synthesis export, evidenceId order for
// the critique export). Pins are checked independently of replay equality (tgp1b-step2-decision.md "Pin drift"): the
// prompt by re-preparing the synthesis turn (another rendered prompt or manifest parks `turn_context_changed` before any
// later step), the signed planner and critic models against the live binding (resolveClaimedPlanBindings), the served
// planner model in the settlement (buildClaimedPlanningAuthority). I6d slice 5: every provider turn (the synthesis and each
// critic slot) first passes the worker's one Brain gate (claimedBrainTurn) over the stored turn's own refs; the claimed
// path searches nothing, so the expected outcome is a durably audited `none`, and the worker's startup refuses a missing
// or foreign inventory pin before polling (reasoning-worker-brain).
export type ClaimedStepPorts = Readonly<{
  worker: TenantContext;
  broker: PrincipalBroker<unknown>;
  binding: () => PlanningClaimsBinding;
  evidence: ClaimedEvidenceFactory;
  turns: TelegramPlanningTurns;
  planning: TelegramPlanningAttempts;
  // The synthesis turn's store (observation key, receipt verifier) and the provider adapter's port (planner IPC).
  synthesis: Readonly<{ store: (turn: ClaimedTurn) => Pick<ClaimedPlanningStore, 'observe' | 'settle' | 'author'>; dispatch: ClaimedDispatch }>;
  // A critic turn's store (settleCritic) and the launcher supervisor's port (planner IPC to the supervisor).
  critic: Readonly<{ store: (turn: ClaimedTurn) => Pick<ClaimedPlanningStore, 'settleCritic'>; dispatch: ClaimedDispatch }>;
  // The attester service's client (critique-attester-client.ts).
  attester: ClaimedCritiqueAttesterPort;
  ledger: Pick<CritiqueLedger, 'read'>;
  commands: Pick<Commands, 'execute'>;
  // I6d slice 5: the reasoning Activity's own Brain gate and durable audit (createProductionReasoningRuntime), never a second one.
  brain: BrainTurns;
}>;

// I6d slice 5 (tgp1b-i6d-design.md row 5): the per-turn Brain resolution and durable audit of one claimed provider turn,
// before its start or dispatch (so before any reservation or provider call). The evidence is the stored turn's own refs
// (direct intake input and snapshot files): nothing is exported or opened again here. Only an audited `none` lets the turn
// proceed. A turn the gate answers `context_recovery_required` / `unavailable` (the audit write failed, or a port is
// down) is a retryable failure of the step, never a park; any other outcome (`ok`, `denied`, `invalid`) would mean the
// claimed turn carries Brain evidence it cannot use, and parks for good at `claimed_brain_evidence`.
export class ClaimedBrainUnavailable extends Error {
  constructor() { super('claimed_brain_unavailable'); this.name = 'ClaimedBrainUnavailable'; }
}
export async function claimedBrainTurn(ports: Pick<ClaimedStepPorts, 'brain'>, goal: GoalPath, turn: ClaimedTurn, signal: AbortSignal) {
  const outcome = await ports.brain({ path: goal, role: turn.role, critiqueRequestDigest: turn.requestDigest ?? null,
    deliveryAttemptId: turn.invocation.invocationId, evidence: [turn.input, ...turn.evidence] }, signal);
  signal.throwIfAborted();
  if (outcome.kind === 'none') return;
  if (outcome.kind === 'context_recovery_required' && outcome.reason === 'unavailable') throw new ClaimedBrainUnavailable();
  deny('claimed_brain_evidence');
}

export type ClaimedStepPark = { kind: 'parked'; code: string };
export type ClaimedUnsettled = Extract<ClaimedStepReply, { kind: 'unsettled' }>;
export type ClaimedSynthesized = { kind: 'synthesized'; attemptId: string } | ClaimedStepPark | ClaimedUnsettled;
export type ClaimedSealOutcome = { kind: 'sealed'; sealed: ClaimedSealed } | ClaimedStepPark;
export type ClaimedPublished = { kind: 'published'; commandId: string; eventId: string; receiptDigest: string }
  | { kind: 'parked'; stage: 'handoff' | 'publish'; code: string };

// A lost attester ACK (tgp1b-park-clear-decision.md): the identical call is replayed, a fixed number of times, only on a
// transport failure; a reply (attested or parked) is never retried and exhaustion throws the last failure, never a park.
export const CLAIMED_ATTESTER_ATTEMPTS = 3;
const transportCodes = new Set(['ECONNRESET', 'ECONNREFUSED', 'EPIPE', 'ENOENT', 'ETIMEDOUT']);
export function claimedAttesterTransportFailure(error: unknown) {
  if (error instanceof DomainDenial || !(error instanceof Error)) return false;
  if (error.message === 'claimed_attester_unavailable') return true;
  if (error.name === 'AbortError' || error.name === 'TimeoutError') return true;
  const code = (error as Error & { code?: unknown }).code;
  return typeof code === 'string' && transportCodes.has(code);
}
export function retryingAttester(port: ClaimedCritiqueAttesterPort, attempts = CLAIMED_ATTESTER_ATTEMPTS): ClaimedCritiqueAttesterPort {
  const replay = async <T>(call: () => Promise<T>) => {
    for (let attempt = 1; ; attempt++) {
      try {
        return await call();
      } catch (error) {
        if (attempt >= attempts || !claimedAttesterTransportFailure(error)) throw error;
      }
    }
  };
  return {
    schedule: (context, attemptId) => replay(() => port.schedule(context, attemptId)),
    verdict: (context, attemptId, slot, requestDigest) => replay(() => port.verdict(context, attemptId, slot, requestDigest)),
  };
}

const signalOr = (signal?: AbortSignal) => signal ?? new AbortController().signal;

// I6c-3 step 3: a semantic refusal inside a step (a DomainDenial: a binding, grant, revocation or evidence denial) is the
// step's durable park with its code, never a thrown error the activity would retry into an incident. Any other failure
// (transport, database, timeout) stays a failure: the workflow asks the same step again and the step reads its receipts first.
const refusalCode = /^[a-z][a-z0-9_]{0,127}$/u;
export function claimedRefusal(error: unknown): string | undefined {
  // A live lease is not a refusal (tgp1b-step3-gaps-decision.md 5): never a terminal park. The synthesis steps answer it as
  // `unsettled` (claimedUnsettledOf); anywhere else it stays a failure and the step is asked again within its budget.
  if (!(error instanceof DomainDenial) || error instanceof ClaimedTurnInProgress) return undefined;
  return refusalCode.test(error.message) ? error.message : 'claimed_step_denied';
}
async function refused<T, P>(work: () => Promise<T>, park: (code: string) => P): Promise<T | P> {
  try {
    return await work();
  } catch (error) {
    const code = claimedRefusal(error);
    if (code === undefined) throw error;
    return park(code);
  }
}
const stepPark = (code: string) => ({ kind: 'parked' as const, code });

// I6c-3 step 4 (tgp1b-step3-gaps-decision.md 3, 5): the synthesis invocation whose outcome is not known yet, typed before
// any generic denial mapping. A live lease answers when to check its settlement again (the store's `retryAfterMs`); a
// dispatched start without an observation is held for the trusted reconciler. Either way the same invocation is read back
// later and never started again.
export function claimedUnsettledOf(error: unknown, synthesis: ClaimedSynthesisRef): ClaimedUnsettled | undefined {
  if (error instanceof ClaimedTurnInProgress) {
    return { kind: 'unsettled', state: 'in_progress', retryAfterMs: Math.min(CLAIMED_SYNTHESIS_LEASE_MS, Math.max(1, Math.ceil(error.retryAfterMs))),
      synthesis };
  }
  if (error instanceof DomainDenial && error.message === 'claimed_planning_reconciliation_required') {
    return { kind: 'unsettled', state: 'reconciliation', synthesis };
  }
  return undefined;
}
const synthesisRef = (claim: PlanningClaimRef, turn: ClaimedTurn): ClaimedSynthesisRef => ({ attemptId: claim.attemptId, planId: claim.planId,
  grantId: claim.grantId, grantSetDigest: claim.grantSetDigest, turnId: turn.turnId, invocationId: turn.invocation.invocationId });

async function claimed(ports: ClaimedStepPorts, create: PlanningClaimInput) {
  const outcome = await claimTelegramPlanning(ports.broker.transactions, ports.worker, create, ports.binding());
  if (outcome.kind === 'parked') return outcome;
  const { receipt, manifest } = outcome;
  const claimRef: PlanningClaimRef = { attemptId: receipt.attemptId, planId: receipt.planId, grantId: receipt.grant.grantId,
    grantSetDigest: receipt.grantSetDigest };
  return { kind: 'claimed' as const, receipt, claims: manifest.claims, claimRef, goal: create.path };
}

async function prepared(ports: ClaimedStepPorts, claim: Extract<Awaited<ReturnType<typeof claimed>>, { kind: 'claimed' }>, signal: AbortSignal) {
  const { receipt, claims, claimRef, goal } = claim;
  return prepareClaimedSynthesis({ broker: ports.broker, worker: ports.worker, binding: ports.binding, claims, planning: ports.planning,
    goal, open: () => Promise.reject(new Error('claimed_step_open_unused')), turns: ports.turns, receipt, route: productionPlannerRoute, signal,
    reader: () => ports.evidence.reader({ claim: claimRef, claims, goal, role: 'synthesis', signal }) });
}

const policyOf = (ports: ClaimedStepPorts) => ({ gate: new PolicyGate(ports.broker), grant: ports.planning.grant });

// The one synthesis of the attempt: a started turn is settled, never started again.
export function claimedSynthesize(ports: ClaimedStepPorts, create: PlanningClaimInput, stop?: AbortSignal): Promise<ClaimedSynthesized> {
  return refused(() => synthesize(ports, create, signalOr(stop)), stepPark);
}
async function synthesize(ports: ClaimedStepPorts, create: PlanningClaimInput, signal: AbortSignal): Promise<ClaimedSynthesized> {
  const claim = await claimed(ports, create);
  if (claim.kind === 'parked') return claim;
  const ready = await prepared(ports, claim, signal);
  if (ready.kind === 'parked') return ready;
  await claimedBrainTurn(ports, claim.goal, ready.turn, signal);
  let outcome: Awaited<ReturnType<typeof runClaimedSynthesis>>;
  try {
    outcome = await runClaimedSynthesis({ broker: ports.broker.transactions, policy: policyOf(ports), context: ports.worker,
      planning: ports.planning, turn: ready.turn, turnDigest: ready.turnDigest, route: productionPlannerRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS,
      signal }, { start: startClaimedPlanningTurn, store: ports.synthesis.store(ready.turn), dispatch: ports.synthesis.dispatch }, ready.prompt);
  } catch (error) {
    const unsettled = claimedUnsettledOf(error, synthesisRef(claim.claimRef, ready.turn));
    if (unsettled) return unsettled;
    throw error;
  }
  if (outcome.kind !== 'sealed') return { kind: 'parked', code: 'claimed_synthesis_failed' };
  return { kind: 'synthesized', attemptId: claim.claimRef.attemptId };
}

// I6c-3 step 4 (tgp1b-step3-gaps-decision.md 3, 5): the pre-seal trusted readback of the one synthesis invocation. It
// claims nothing, starts and dispatches nothing and writes no handoff: the attempt's live fence, then the stored synthesis
// turn (another turn or invocation than the one asked moves nothing: its identity is answered back), then its settlement
// from the stored terminal fact. Still in its lease or still unobserved: unsettled again. A verified succeeded settlement
// with output finishes the idempotent authorship and the attempt advances to the seal; a failed or lost-output
// settlement is `claimed_synthesis_failed` (terminal). A refusal (a revoked or expired fence) parks with its code.
// Structurally read-only: the fence check, the stored turn and its store's settlement and idempotent authorship; no claim,
// start, dispatch or handoff port is reachable from here.
export type ClaimedSynthesisReadbackPorts = Readonly<{ planning: Pick<TelegramPlanningAttempts, 'verify'>; turns: Pick<TelegramPlanningTurns, 'read'>;
  synthesis: Readonly<{ store: (turn: ClaimedTurn) => Pick<ClaimedPlanningStore, 'settle' | 'author'> }> }>;
export function claimedSynthesisReadback(ports: ClaimedSynthesisReadbackPorts, synthesis: ClaimedSynthesisRef,
  stop?: AbortSignal): Promise<ClaimedSynthesized> {
  return refused(() => synthesisReadback(ports, synthesis, signalOr(stop)), stepPark);
}
async function synthesisReadback(ports: ClaimedSynthesisReadbackPorts, synthesis: ClaimedSynthesisRef,
  signal: AbortSignal): Promise<ClaimedSynthesized> {
  const claim: PlanningClaimRef = { attemptId: synthesis.attemptId, planId: synthesis.planId, grantId: synthesis.grantId,
    grantSetDigest: synthesis.grantSetDigest };
  await ports.planning.verify(claim, signal);
  const turn = await ports.turns.read(claim, 'synthesis');
  if (!turn) return { kind: 'unsettled', state: 'reconciliation', synthesis };
  const stored = synthesisRef(claim, turn);
  if (stored.turnId !== synthesis.turnId || stored.invocationId !== synthesis.invocationId) {
    return { kind: 'unsettled', state: 'reconciliation', synthesis: stored };
  }
  const store = ports.synthesis.store(turn);
  let settled: Awaited<ReturnType<typeof store.settle>>;
  try {
    settled = await store.settle();
  } catch (error) {
    const unsettled = claimedUnsettledOf(error, synthesis);
    if (unsettled) return unsettled;
    throw error;
  }
  // A missing start row does not prove that an identified invocation was never dispatched.
  if (!settled) return { kind: 'unsettled', state: 'reconciliation', synthesis };
  if (settled.usage.outcome !== 'succeeded' || settled.output === null) return { kind: 'parked', code: 'claimed_synthesis_failed' };
  // The same authorship as the synthesis's own seal (claimed-planning.ts seal): idempotent, refused on another author.
  await store.author(canonicalDigest(settled.output), settled, productionPlannerRoute);
  return { kind: 'synthesized', attemptId: synthesis.attemptId };
}

// The candidate, its critique authority and the ordered critique requests, rebuilt from durable facts only.
export function rebuildClaimedAttempt(ports: ClaimedStepPorts, create: PlanningClaimInput, stop?: AbortSignal) {
  return refused(() => rebuild(ports, create, signalOr(stop)), stepPark);
}
async function rebuild(ports: ClaimedStepPorts, create: PlanningClaimInput, signal: AbortSignal) {
  const claim = await claimed(ports, create);
  if (claim.kind === 'parked') return claim;
  const { receipt, claimRef, goal } = claim;
  // The prompt pin: the synthesis turn prepared again from the live export; another prompt or manifest parks here.
  const ready = await prepared(ports, claim, signal);
  if (ready.kind === 'parked') return ready;
  const settled = await ports.synthesis.store(ready.turn).settle();
  if (!settled) return { kind: 'parked' as const, code: 'claimed_synthesis_unsettled' };
  if (!settled.author || settled.observationDigest === null) return { kind: 'parked' as const, code: 'claimed_synthesis_unauthored' };
  const facts = await readClaimedAssemblyFacts(ports.broker.transactions, ports.worker, ports.binding(), claimRef, goal, signal);
  const path = { ...goal, planId: claimRef.planId };
  const resolved = await ports.broker.transactions.run(ports.worker, { purpose: 'reason', action: 'read' }, sql =>
    resolveClaimedPlanBindings(sql, ports.worker, path, { binding: ports.binding,
      open: () => Promise.reject(new DomainDenial('claimed_step_open_unused')) }), signal) ?? deny('claimed_plan_attempt_missing');
  const reader = (role: 'synthesis' | 'challenger') => ports.evidence.reader({ claim: claimRef, claims: facts.claims, goal, role, signal });
  const assembled = await assembleClaimedCandidate({ claims: facts.claims, manifestDigest: facts.manifestDigest, binding: ports.binding(),
    receipt, request: { revision: receipt.requestRevision, digest: receipt.requestDigest }, goal, head: facts.head,
    worker: ports.worker.principal.subject, membershipEpoch: ports.worker.scopeEpoch, scopeEpoch: ports.worker.scopeEpoch, turn: facts.turn,
    facts: facts.facts, route: productionPlannerRoute, settlement: settled.usage, outputDigest: settled.outputDigest,
    observationDigest: settled.observationDigest, author: settled.author, replyDigest: canonicalDigest(settled.output), ownerQuestions: [],
    digests: { effectiveConfigDigest: resolved.effectiveConfigDigest, grantSnapshotDigest: resolved.grantSnapshotDigest,
      budgetPolicyDigest: resolved.budgetPolicyDigest },
    context: ports.worker, reader: await reader('synthesis'), reply: settled.output, signal });
  if (assembled.kind !== 'assembled') return { kind: 'parked' as const, code: assembled.kind === 'parked' ? assembled.code : 'claimed_assembly_refused' };
  const challenger = await reader('challenger');
  const critique = claimedCritique({ candidate: assembled.candidate, authority: assembled.authority, claims: facts.claims,
    owner: facts.owner, settlement: settled.usage });
  const built = await claimedCritiqueRequests(ports.worker, goal, challenger, critique, facts.claims, signal);
  if (built.kind !== 'ready') return { kind: 'parked' as const, code: 'claimed_critique_requests' };
  return { kind: 'rebuilt' as const, receipt, claimRef, goal, claims: facts.claims, facts: facts.facts, candidate: assembled.candidate,
    critique, requests: built.requests, requestDigests: built.requestDigests, challenger };
}
export type ClaimedRebuilt = Extract<Awaited<ReturnType<typeof rebuild>>, { kind: 'rebuilt' }>;

function sealedOf(rebuilt: ClaimedRebuilt): ClaimedSealed {
  const { command, requestHash } = claimedPublishCommand(rebuilt.claimRef, rebuilt.candidate);
  return { claim: { ...rebuilt.claimRef }, candidateDigest: rebuilt.candidate.digest, candidateRevision: rebuilt.candidate.plan.revision,
    requestDigests: [...rebuilt.requestDigests],
    publish: { commandId: command.commandId, requestHash, expectedRevision: command.expectedRevision } };
}

const conflict = (error: unknown) => error instanceof Error && (error.message === 'telegram_planning_handoff_conflict'
  || error.message === 'telegram_planning_handoff_binding');

async function recordHandoff(ports: ClaimedStepPorts, rebuilt: ClaimedRebuilt, signal: AbortSignal): Promise<ClaimedStepPark | undefined> {
  try {
    const recorded = await ports.turns.handoff(rebuilt.claimRef, rebuilt.candidate.plan, rebuilt.requestDigests, signal);
    if (recorded.kind === 'parked') return recorded;
    return undefined;
  } catch (error) {
    if (conflict(error)) return { kind: 'parked', code: 'claimed_handoff_conflict' };
    const code = claimedRefusal(error);
    if (code !== undefined) return { kind: 'parked', code };
    throw error;
  }
}

// The seal: rebuild, then the one creation of the handoff row (equal values on a restart replay it).
export async function claimedSeal(ports: ClaimedStepPorts, create: PlanningClaimInput, stop?: AbortSignal): Promise<ClaimedSealOutcome> {
  const signal = signalOr(stop);
  const rebuilt = await rebuildClaimedAttempt(ports, create, signal);
  if (rebuilt.kind === 'parked') return rebuilt;
  const parked = await recordHandoff(ports, rebuilt, signal);
  if (parked) return parked;
  return { kind: 'sealed', sealed: sealedOf(rebuilt) };
}

// A downstream step's rebuild, against the seal's record: any difference parks before a write; equal values replay the
// existing handoff row, whose own comparison (0125) raises the named conflict on any other candidate or request.
// `current` is the rebuilt record (default: computed from `rebuilt`).
export async function verifySealed(ports: ClaimedStepPorts, rebuilt: ClaimedRebuilt, sealed: ClaimedSealed | undefined,
  stop?: AbortSignal, current?: ClaimedSealed): Promise<ClaimedStepPark | undefined> {
  if (!sealed) return { kind: 'parked', code: 'claimed_handoff_unsealed' };
  if (canonicalDigest(current ?? sealedOf(rebuilt)) !== canonicalDigest(sealed)) return { kind: 'parked', code: 'claimed_handoff_drift' };
  return recordHandoff(ports, rebuilt, signalOr(stop));
}

async function downstream(ports: ClaimedStepPorts, create: PlanningClaimInput, sealed: ClaimedSealed | undefined, signal: AbortSignal) {
  if (!sealed) return { kind: 'parked' as const, code: 'claimed_handoff_unsealed' };
  const rebuilt = await rebuildClaimedAttempt(ports, create, signal);
  if (rebuilt.kind === 'parked') return rebuilt;
  const parked = await verifySealed(ports, rebuilt, sealed, signal);
  return parked ?? rebuilt;
}

function critic(ports: ClaimedStepPorts, rebuilt: ClaimedRebuilt) {
  const { receipt, claims, facts, requestDigests, challenger, goal } = rebuilt;
  const turn = (requestDigest: string) => buildClaimedTurn({ receipt, claims, facts, slot: criticSlot(requestDigest), requestDigest,
    route: productionCriticRoute });
  const dispatch = claimedCritiqueDispatch({ worker: ports.worker, sealed: requestDigests, reader: challenger, turn,
    prepare: (bound, stop) => ports.turns.prepare(bound, stop),
    critique: async (bound, prompt, stop) => (await claimedBrainTurn(ports, goal, bound, stop), runClaimedCritic({ broker: ports.broker.transactions, policy: policyOf(ports), context: ports.worker,
      planning: ports.planning, turn: bound, turnDigest: canonicalDigest(bound), route: productionCriticRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS,
      signal: stop }, { start: startClaimedPlanningTurn, store: ports.critic.store(bound), dispatch: ports.critic.dispatch }, prompt)),
    settle: async bound => {
      const settled = await ports.critic.store(bound).settleCritic();
      return settled && completeCritic(settled, productionCriticRoute);
    } });
  return new ClaimedCritic({ attester: retryingAttester(ports.attester), ledger: ports.ledger, dispatch });
}

// Critique of the sealed attempt: the attester's schedule, then each sealed slot in order (claimed-critique.ts). The reply
// is status only; whether every verdict is attested is the publish binding's to decide.
export async function claimedCritiqueStep(ports: ClaimedStepPorts, create: PlanningClaimInput, sealed: ClaimedSealed | undefined,
  stop?: AbortSignal): Promise<ClaimedCritiqueReply> {
  const signal = signalOr(stop);
  const rebuilt = await downstream(ports, create, sealed, signal);
  if (rebuilt.kind === 'parked') return { kind: 'parked', stage: 'handoff', code: rebuilt.code };
  // A refusal inside the review names no sealed slot here: it parks at stage `review` (no slot is invented).
  const reviewed = await refused(() => critic(ports, rebuilt).review(ports.worker, rebuilt.claimRef.attemptId, rebuilt.candidate,
    rebuilt.requests, signal), code => ({ kind: 'refused' as const, code }));
  if (reviewed.kind === 'refused') return { kind: 'parked', stage: 'review', code: reviewed.code };
  if (reviewed.kind === 'reviewed') return { kind: 'reviewed' };
  if (reviewed.kind === 'parked') {
    const { kind, ...park } = reviewed;
    void kind;
    return { kind: 'parked', ...park };
  }
  return { kind: 'invalid_input', code: reviewed.code };
}

// The trusted readback of the sealed attempt's reconciliation park.
export async function claimedReadbackStep(ports: ClaimedStepPorts, create: PlanningClaimInput, sealed: ClaimedSealed | undefined,
  ask: ClaimedReadbackAsk, stop?: AbortSignal): Promise<ClaimedReadbackReply | { kind: 'parked'; stage: 'handoff' | 'review'; code: string }> {
  const signal = signalOr(stop);
  const rebuilt = await downstream(ports, create, sealed, signal);
  if (rebuilt.kind === 'parked') return { kind: 'parked', stage: 'handoff', code: rebuilt.code };
  return refused(() => {
    if (ask.attemptId !== rebuilt.claimRef.attemptId) return deny('claimed_readback_attempt');
    return critic(ports, rebuilt).readback(ports.worker, ask.attemptId, rebuilt.requests,
      { stage: 'critic', code: claimedReadbackParkCode, slot: ask.slot, requestDigest: ask.requestDigest }, signal);
  }, code => ({ kind: 'parked' as const, stage: 'review' as const, code }));
}

// The committed publish of this exact command, by its inbox receipt (the worker's own, the same request hash).
async function committedPublish(ports: ClaimedStepPorts, create: PlanningClaimInput, sealed: ClaimedSealed, signal: AbortSignal) {
  return ports.broker.transactions.run(ports.worker, { purpose: 'command', action: 'read', readOnly: true }, async sql => {
    const row = (await sql.query(`SELECT request_hash, body, actor_id, principal_id FROM v2.inbox WHERE scope_id = $1 AND command_id = $2`,
      [scopeKey(create.path.scope), sealed.publish.commandId])).rows[0] as
      { request_hash: string; body: unknown; actor_id: string; principal_id: string } | undefined;
    if (!row) return undefined;
    const subject = ports.worker.principal.subject;
    if (row.request_hash !== sealed.publish.requestHash || row.actor_id !== subject.actorId || row.principal_id !== subject.principalId) {
      return deny('claimed_publish_receipt_conflict');
    }
    return EventSchema.parse(row.body);
  }, signal);
}

const published = (sealed: ClaimedSealed, event: Event): ClaimedPublished => ({ kind: 'published', commandId: sealed.publish.commandId,
  eventId: event.eventId, receiptDigest: canonicalDigest(event) });

// The publish of the sealed attempt. First the exact stored binding again (0126 replays it before the fence) and the
// committed inbox receipt: after commit the Goal head has moved, so a publisher that lost the ACK recovers here, before
// any reconstruction. Otherwise rebuild, verify against the seal and bind/submit the identical command.
// A refusal on the way (a revoked direct input at the publish transaction's review evidence, a receipt of another request)
// parks at stage `publish`, with nothing committed.
export async function claimedPublishStep(ports: ClaimedStepPorts, create: PlanningClaimInput, sealed: ClaimedSealed | undefined,
  stop?: AbortSignal): Promise<ClaimedPublished> {
  const signal = signalOr(stop);
  if (!sealed) return { kind: 'parked', stage: 'handoff', code: 'claimed_handoff_unsealed' };
  return refused(() => publish(ports, create, sealed, signal), code => ({ kind: 'parked' as const, stage: 'publish' as const, code }));
}
async function publish(ports: ClaimedStepPorts, create: PlanningClaimInput, sealed: ClaimedSealed, signal: AbortSignal): Promise<ClaimedPublished> {
  const bound = await ports.turns.bindPublish(sealed.claim, sealed.publish, signal);
  if (bound.kind === 'bound') {
    const committed = await committedPublish(ports, create, sealed, signal);
    if (committed) return published(sealed, committed);
  }
  const rebuilt = await downstream(ports, create, sealed, signal);
  if (rebuilt.kind === 'parked') return { kind: 'parked', stage: 'handoff', code: rebuilt.code };
  const outcome = await publishClaimedCandidate({ worker: ports.worker, turns: ports.turns, commands: ports.commands }, rebuilt.claimRef,
    rebuilt.candidate, signal);
  if (outcome.kind === 'parked') return { kind: 'parked', stage: 'publish', code: outcome.code };
  return published(sealed, outcome.event);
}

// The installation's claimed-step bundle (tgp1b-step2-decision.md): a sibling of `deployment.claimedPlanning`. Absent, the
// claimed path is disabled; present, every member is required and the worker refuses before any connection otherwise.
// Its values are I6d provisioning on the host: the planner IPC client to the provider adapter, the receipt verifier's
// provider readback, the observation key, the supervisor IPC client and the attester service's pin.
export type ClaimedStepDeployment = Readonly<{
  // 5b-2A Q-A: the synthesis observation store seals (observe) and opens its own envelope (settle), both under this keyId.
  observation: Readonly<{ keyId: string; encryption: Pick<ArtifactEncryption, 'seal' | 'open'> }>;
  receipts: ClaimedReceiptVerification;
  plannerDispatch: ClaimedDispatch;
  criticDispatch: ClaimedDispatch;
  attester: CritiqueAttesterClientPin;
}>;

export function checkClaimedStepDeployment(steps: ClaimedStepDeployment | undefined, claimedPlanning: unknown) {
  if (steps === undefined) return;
  if (claimedPlanning === undefined) throw new Error('claimed_step_port_required:claimedPlanning');
  if (typeof steps.observation?.keyId !== 'string' || steps.observation.keyId.length === 0
      || typeof steps.observation.encryption?.seal !== 'function' || typeof steps.observation.encryption.open !== 'function') throw new Error('claimed_step_port_required:observation');
  if (typeof steps.receipts?.verify !== 'function') throw new Error('claimed_step_port_required:receipts');
  if (typeof steps.plannerDispatch !== 'function') throw new Error('claimed_step_port_required:plannerDispatch');
  if (typeof steps.criticDispatch !== 'function') throw new Error('claimed_step_port_required:criticDispatch');
  const pin = steps.attester as Partial<CritiqueAttesterClientPin> | undefined;
  if (!pin || typeof pin.attesterUri !== 'string' || pin.attesterUri.length === 0 || !pin.cert || !pin.key) {
    throw new Error('claimed_step_port_required:attester');
  }
}

// The worker's claimed-step ports, composed once the worker identity is resolved (reasoningRuntime).
export function claimedStepPorts(input: Readonly<{ broker: PrincipalBroker<unknown>; worker: TenantContext;
  binding: () => PlanningClaimsBinding; evidence: ClaimedEvidenceFactory; commands: Pick<Commands, 'execute'>;
  steps: ClaimedStepDeployment; brain: BrainTurns }>): ClaimedStepPorts {
  const { broker, worker, binding, evidence, commands, steps, brain } = input;
  if (typeof brain !== 'function') throw new Error('claimed_step_port_required:brain');
  const store = (turn: ClaimedTurn) => new ClaimedPlanningStore(broker.transactions, worker, turn, steps.observation.encryption,
    steps.observation.keyId, steps.receipts);
  return { worker, broker, binding, evidence, commands, brain, turns: new Turns(broker.transactions, worker, binding),
    planning: new Attempts(broker.transactions, worker, binding),
    synthesis: { store, dispatch: steps.plannerDispatch }, critic: { store, dispatch: steps.criticDispatch },
    attester: createCritiqueAttesterClient(steps.attester, worker), ledger: new PostgresCritiqueLedger(broker.transactions) };
}

// I6c-3 step 3: the claimed planning step activity's body (src/temporal/activities.ts claimedActivities): the asked step of
// the module, its reply in the workflow's shape (claimed-planning.ts ClaimedStepReply). A step before the seal parks at
// stage `handoff` (no critic work has happened).
export async function runClaimedStep(ports: ClaimedStepPorts, create: PlanningClaimInput, ask: ClaimedStepAsk,
  signal: AbortSignal): Promise<ClaimedStepReply> {
  switch (ask.kind) {
    case 'synthesize': {
      const outcome = await claimedSynthesize(ports, create, signal);
      return outcome.kind === 'parked' ? { kind: 'parked', stage: 'handoff', code: outcome.code } : outcome;
    }
    case 'synthesis_readback': {
      const outcome = await claimedSynthesisReadback(ports, ask.synthesis, signal);
      return outcome.kind === 'parked' ? { kind: 'parked', stage: 'handoff', code: outcome.code } : outcome;
    }
    case 'seal': {
      const outcome = await claimedSeal(ports, create, signal);
      return outcome.kind === 'parked' ? { kind: 'parked', stage: 'handoff', code: outcome.code } : outcome;
    }
    case 'critique': return claimedCritiqueStep(ports, create, ask.sealed, signal);
    case 'readback': return claimedReadbackStep(ports, create, ask.sealed, ask.ask, signal);
    case 'publish': return claimedPublishStep(ports, create, ask.sealed, signal);
  }
}
