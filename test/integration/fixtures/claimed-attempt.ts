import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { canonicalDigest } from '../../../src/contracts/digests.ts';
import type { TenantContext } from '../../../src/contracts/identity.ts';
import type { GoalPath } from '../../../src/contracts/scope.ts';
import { productionPlannerRoute } from '../../../src/entry/production-planning.ts';
import type { PlannerTurn } from '../../../src/entry/production-planning.ts';
import { ArtifactEncryption } from '../../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../../src/persistence/brain.ts';
import { PolicyGate } from '../../../src/persistence/policy.ts';
import type { PrincipalBroker } from '../../../src/persistence/policy.ts';
import type { ConnectionPool, Sql } from '../../../src/persistence/postgres.ts';
import { readClaimedAssemblyFacts } from '../../../src/persistence/telegram-claimed-assembly.ts';
import { resolveClaimedPlanBindings } from '../../../src/persistence/telegram-planning-authority.ts';
import { TelegramPlanningAttempts } from '../../../src/persistence/telegram-planning-claim.ts';
import type { PlanningClaimInput, PlanningClaimReceipt, PlanningClaimRef } from '../../../src/persistence/telegram-planning-claim.ts';
import { ClaimedPlanningStore, CLAIMED_SYNTHESIS_LEASE_MS, startClaimedPlanningTurn } from '../../../src/persistence/telegram-planning-start.ts';
import { ClaimedPlannerDispatch, ClaimedProviderRequests, ClaimedReceiptVerifier } from '../../../src/persistence/telegram-planning-trusted.ts';
import type { ProviderRequestReadback } from '../../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedTurn } from '../../../src/persistence/telegram-planning-turns.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../../../src/planning/telegram-planning-manifest.ts';
import { assembleClaimedCandidate, claimedCritique, claimedCritiqueRequests } from '../../../src/reasoning/claimed-assembly.ts';
import { claimedPlanningComposition } from '../../../src/reasoning/claimed-evidence.ts';
import { claimedPromptOf } from './claimed-prompts.ts';
import { join } from 'node:path';
import { z } from 'zod';
import { fileCliJournal } from '../../../deploy/g5/host/g5-cli-supervisor.ts';
import type { ContextCollector } from '../../../src/context/collection.ts';
import { productionCriticRoute } from '../../../src/entry/production-planning.ts';
import type { CommandAuthority } from '../../../src/persistence/commands.ts';
import { ClaimedCliDispatch } from '../../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedDispatchOutcome, CliSpawn } from '../../../src/persistence/telegram-planning-trusted.ts';
import { buildClaimedTurn, criticSlot } from '../../../src/persistence/telegram-planning-turns.ts';
import { TelegramPlanningTurns } from '../../../src/persistence/telegram-planning-turns.ts';
import { deny } from '../../../src/contracts/scope.ts';
import { ClaimedCritiqueAttester } from '../../../src/planning/claimed-attester.ts';
import type { CritiqueAuthority } from '../../../src/planning/critique.ts';
import type { PlanCandidate } from '../../../src/planning/candidates.ts';
import { PostgresCritiqueLedger } from '../../../src/planning/critique-ledger.ts';
import { ClaimedCritic, claimedCritiqueDispatch } from '../../../src/reasoning/claimed-critique.ts';
import type { ClaimedStepPorts } from '../../../src/reasoning/claimed-step.ts';
import type { ClaimedCritiqueAttesterPort } from '../../../src/reasoning/claimed-critique.ts';
import { completeCritic, runClaimedCritic } from '../../../src/reasoning/claimed-planning.ts';
import { critiqueObservationTestRing, testCritiqueObservationOpener, testCritiqueObservationSealer } from '../../fixtures/critique-observation-double.ts';
import type { CritiqueObservationSealer } from '../../../src/planning/critique-observation-port.ts';
import { emptyGoalIntake } from '../../fixtures/goal-artifacts.ts';

// TGP-P1b (#574): one claimed attempt driven down its positive path on real roles, reusable by the publish, I6 and
// Temporal cases. The planner is a counting fake behind the real provider adapter (ClaimedPlannerDispatch), the provider
// readback a fake behind the real receipt verifier; everything stored, settled and authored is the production code's.
export type ClaimedAttempt = Readonly<{
  admin: ConnectionPool; workerBroker: PrincipalBroker<unknown>; worker: TenantContext; binding: PlanningClaimsBinding;
  claims: TelegramPlanningClaims; goal: GoalPath; receipt: PlanningClaimReceipt; claimRef: PlanningClaimRef;
  turn: ClaimedTurn; turnDigest: string; decrypt: ArtifactDecryptor;
  // The projected create (claimTelegramPlanning's input): the claimed step module's input, a replay returns the same receipt.
  create: PlanningClaimInput;
}>;

// Only the snapshot key (the fixture key, or a versioned snapshot keyring ID, I6) opens for the claimed readers (the direct input is rebuilt by the 0128 definer).
export const snapshotOnly = (decrypt: ArtifactDecryptor): ArtifactDecryptor => (keyId, ciphertext, sealed) =>
  keyId === 'telegram-snapshot-key' || /^telegram-snapshot-v[1-9][0-9]{0,8}$/u.test(keyId) ? decrypt(keyId, ciphertext, sealed)
    : Promise.reject(new Error('claimed_evidence_key'));

export function claimedAttemptPorts(attempt: ClaimedAttempt) {
  const planning = new TelegramPlanningAttempts(attempt.workerBroker.transactions, attempt.worker, () => attempt.binding);
  return { planning, policy: { gate: new PolicyGate(attempt.workerBroker), grant: planning.grant } };
}

// The planner's draft over the attempt's own evidence (direct input and first snapshot file) on the route's commissioned
// command and check.
export function claimedPlannerDraft(attempt: Pick<ClaimedAttempt, 'claims' | 'turn'>) {
  return { alternatives: [], candidate: {
    interpretation: 'Thêm kiểm tra đầu vào cho tệp nguồn', estimate: { minutes: 10, costMicrodollars: 1000 }, risk: 'medium',
    riskNotes: [], claims: [{ kind: 'assumption', statement: 'The existing unit runner covers the new test',
      validationMethod: 'Run the unit command on the snapshot commit' }], ownerQuestions: [], evidence: [attempt.turn.input.ref],
    tasks: [{ taskId: 'task-1', title: 'Thêm kiểm tra đầu vào', repositoryId: attempt.claims.repositories[0]!.repositoryId, risk: 'medium',
      dependencies: [], allowedPaths: ['src'], commands: ['unit'], checks: ['unit-green'], actions: [],
      evidence: [attempt.turn.evidence[0]!.ref], produces: [], consumes: [] }],
  } };
}

// Start, adapter dispatch (one POST), sealed observation, bound request ID, independent readback, settlement, authorship.
// `afterStart` (I6c-3 step 4): runs once the start committed, before the dispatch, with the stores' observation key.
export async function settleClaimedSynthesis(attempt: ClaimedAttempt, afterStart?: (observationKey: Buffer) => Promise<void>) {
  const { admin, workerBroker, worker, binding, turn, turnDigest } = attempt;
  const { planning, policy } = claimedAttemptPorts(attempt);
  const observationKey = randomBytes(32);
  const started = await startClaimedPlanningTurn({ broker: workerBroker.transactions, policy, context: worker, planning, turn, turnDigest,
    route: productionPlannerRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS, signal: new AbortController().signal });
  await afterStart?.(observationKey);
  const requestId = 'gen-' + turn.turnId.slice(-16);
  const receipt = { raw: { source: 'provider', eventId: requestId, sourceVersion: 'openrouter-chat-v1', usage: { input_tokens: 10, output_tokens: 5 } },
    served: turn.invocation.requested, servedSource: 'provider_reported', providerRequestId: requestId } as const;
  const output = claimedPlannerDraft(attempt);
  let posts = 0;
  const planner: PlannerTurn = () => { posts += 1; return Promise.resolve({ ok: true, receipt, proposal: output, billedMicros: 50_000 }); };
  const outcome = await new ClaimedPlannerDispatch(admin, binding.environmentId, planner).dispatch(turn, started.leaseId, claimedPromptOf(turn));
  assert.equal(outcome.kind, 'answered');
  const billing = { billingPeriod: '2026-12', sessionId: null,
    evidence: { evidenceId: requestId, revision: 1, digest: canonicalDigest(receipt) } };
  const readback: ProviderRequestReadback = id => Promise.resolve(id === requestId
    ? { kind: 'terminal', receipt, billedUsd: 0.05, billing } : { kind: 'missing' });
  const store = new ClaimedPlanningStore(workerBroker.transactions, worker, turn, new ArtifactEncryption(() => Promise.resolve(observationKey)),
    'claimed-observation-key', new ClaimedReceiptVerifier(admin, binding.environmentId, readback));
  await store.observe({ output, receipt, billedUsd: 0.05 });
  await new ClaimedProviderRequests(admin, binding.environmentId).bind(turn, started.leaseId, requestId);
  const settled = await store.settle();
  assert.ok(settled && settled.usage.outcome === 'succeeded');
  await store.author(canonicalDigest(output), settled, productionPlannerRoute);
  assert.equal(posts, 1);
  return { store, output, observationKey };
}

// The candidate and the exact critique requests, rebuilt from durable inputs only (one worker transaction for the facts,
// the synthesis store's settlement and author, the live resolver's digests). Same inputs, same bytes.
export async function assembleClaimedAttempt(attempt: ClaimedAttempt, store: Pick<ClaimedPlanningStore, 'settle'>) {
  const { workerBroker, worker, binding, goal, claimRef, receipt } = attempt;
  const settled = await store.settle();
  assert.ok(settled?.author && settled.observationDigest);
  const facts = await readClaimedAssemblyFacts(workerBroker.transactions, worker, binding, claimRef, goal);
  const path = { ...goal, planId: claimRef.planId };
  const resolved = await workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' }, sql =>
    resolveClaimedPlanBindings(sql, worker, path, { binding: () => binding, open: () => Promise.reject(new Error('claimed_review_open_unused')) }));
  assert.ok(resolved);
  // TGP-P1b I6c: the readers come from the worker's claimed evidence factory, as the reasoning runtime composes it.
  const { evidence } = claimedWorkerComposition(attempt);
  const reader = (role: 'synthesis' | 'challenger') => evidence.reader({ claim: claimRef, claims: facts.claims, goal, role,
    signal: new AbortController().signal });
  const assembled = await assembleClaimedCandidate({ claims: facts.claims, manifestDigest: facts.manifestDigest, binding, receipt,
    request: { revision: receipt.requestRevision, digest: receipt.requestDigest }, goal, head: facts.head,
    worker: worker.principal.subject, membershipEpoch: worker.scopeEpoch, scopeEpoch: worker.scopeEpoch, turn: facts.turn,
    facts: facts.facts, route: productionPlannerRoute, settlement: settled.usage, outputDigest: settled.outputDigest,
    observationDigest: settled.observationDigest, author: settled.author, replyDigest: canonicalDigest(settled.output), ownerQuestions: [],
    digests: { effectiveConfigDigest: resolved.effectiveConfigDigest, grantSnapshotDigest: resolved.grantSnapshotDigest,
      budgetPolicyDigest: resolved.budgetPolicyDigest },
    context: worker, reader: await reader('synthesis'), reply: settled.output, signal: new AbortController().signal });
  assert.equal(assembled.kind, 'assembled', JSON.stringify(assembled));
  if (assembled.kind !== 'assembled') throw new Error('unreachable');
  const challenger = await reader('challenger');
  const critique = claimedCritique({ candidate: assembled.candidate, authority: assembled.authority, claims: facts.claims,
    owner: facts.owner, settlement: settled.usage });
  const built = await claimedCritiqueRequests(worker, goal, challenger, critique, facts.claims, new AbortController().signal);
  assert.equal(built.kind, 'ready', JSON.stringify(built));
  if (built.kind !== 'ready') throw new Error('unreachable');
  return { candidate: assembled.candidate, critique, requests: built.requests, requestDigests: built.requestDigests, challenger, facts };
}

// The claimed critic of one attempt: the real launcher supervisor (exit records under `directory`) over a fake Claude CLI
// that answers each request's own review disciplines with a clear verdict citing the first supplied evidence ref, on the
// bound session and the pinned model. I6c-2 (0133): the supervisor seals each observation to the attester through the
// seal/open port (TEST DOUBLE ONLY until the libsodium codec lands) and commits it with the session's receipt; the
// worker's ClaimedCritic runs each slot to `observed` and the attester core (ClaimedCritiqueAttester on the `attestor`
// broker, which must be the attester login: v2_app + v2_critique_writer) writes the schedule and every verdict. `compose`
// builds a fresh worker composition each call (a restart); `critic.review` rebuilds the requests from the worker's
// challenger export and refuses any that are not the sealed digests.
export async function claimedCriticHarness(attempt: ClaimedAttempt, { turns, facts, directory, attestor, afterDerive, run, afterLaunch,
  sealers }: {
  turns: TelegramPlanningTurns; facts: NonNullable<Awaited<ReturnType<TelegramPlanningTurns['facts']>>>; directory: string;
  attestor: ConstructorParameters<typeof PostgresCritiqueLedger>[1];
  // The attester's test seam between its derivation and the recheck (claimed-attester.ts).
  afterDerive?: () => Promise<void>;
  // The CLI session's exit in place of the clear reply (a case's unavailable or unreported critic).
  afterLaunch?: () => Promise<void>;
  run?: CliSpawn;
  // The supervisor's sealers in place of the test-double ring's (I6d slice 4: the slice-3 sealed-box sealer, so the
  // commissioned attester's own opener reads the envelopes).
  sealers?: readonly CritiqueObservationSealer[] }) {
  const { admin, workerBroker, worker, binding, claims, receipt } = attempt;
  const { planning, policy } = claimedAttemptPorts(attempt);
  const criticTurn = (requestDigest: string) => buildClaimedTurn({ receipt, claims, facts, slot: criticSlot(requestDigest), requestDigest,
    route: productionCriticRoute });
  const sample = criticTurn('0'.repeat(64));
  const served = sample.invocation.requested;
  const sessions: string[] = [];
  const Prompt = z.object({ review: z.array(z.object({ discipline: z.string() })), evidence: z.array(z.object({ ref: z.unknown() })) });
  const ring = critiqueObservationTestRing();
  const sealer = testCritiqueObservationSealer(ring, 'critique-observation-test-v1', binding.environmentId, claims.scope);
  const opener = testCritiqueObservationOpener(ring, binding.environmentId, claims.scope);
  // The critic's reply: one clear review per asked discipline, citing the first exported item (its own bytes are the
  // canary a journal check looks for: CritiqueReply has no free-text field).
  const spawn: CliSpawn = async input => {
    const { sessionId, prompt } = input;
    sessions.push(sessionId);
    await afterLaunch?.();
    if (run) return run(input);
    const asked = Prompt.parse(JSON.parse(prompt));
    return Promise.resolve({ receipt: { raw: { source: 'claude_result' as const, eventId: sessionId, usage: { input_tokens: 4, output_tokens: 2 } },
      served, servedSource: 'provider_reported' as const, providerRequestId: null, completedTurn: true as const },
    output: { reviews: asked.review.map(({ discipline }) => ({ discipline, verdict: 'clear', citations: [asked.evidence[0]!.ref], objections: [] })) } });
  };
  const supervisor = new ClaimedCliDispatch(admin, binding.environmentId, sample.tool.manifestId, spawn,
    await fileCliJournal(join(directory, 'exits')), sealers ?? [sealer]);
  const observationKey = randomBytes(32);
  const criticStore = (turn: ClaimedTurn) => new ClaimedPlanningStore(workerBroker.transactions, worker, turn,
    new ArtifactEncryption(() => Promise.resolve(observationKey)), 'claimed-observation-key',
    new ClaimedReceiptVerifier(admin, binding.environmentId, () => Promise.resolve({ kind: 'missing' })));
  const ledger = new PostgresCritiqueLedger(workerBroker.transactions, attestor, 'v2_critique_writer');
  const attester = new ClaimedCritiqueAttester(ledger, () => binding, opener, afterDerive);
  // `dispatch`: the worker's transport to a supervisor (default: this harness's supervisor in process; a case may pass
  // the mTLS socket client).
  const compose = (sealed: readonly string[], challenger: Pick<ContextCollector, 'use'>,
    beforePrepare: (turn: ClaimedTurn) => Promise<void> = () => Promise.resolve(),
    transport: (turn: ClaimedTurn, leaseId: string, prompt: string, signal: AbortSignal) => Promise<ClaimedDispatchOutcome> =
    (bound, leaseId, text) => supervisor.dispatch(bound, leaseId, text),
    // The worker's attester port (default: the attester core in process; a case may pass the socket client).
    attesterPort: ClaimedCritiqueAttesterPort = attester) => {
    const dispatch = claimedCritiqueDispatch({ worker, sealed, reader: challenger, turn: criticTurn,
      prepare: async (turn, stop) => { await beforePrepare(turn); return turns.prepare(turn, stop); },
      critique: (turn, prompt, stop) => runClaimedCritic({ broker: workerBroker.transactions, policy, context: worker, planning, turn,
        turnDigest: canonicalDigest(turn), route: productionCriticRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS, signal: stop },
      { start: startClaimedPlanningTurn, store: criticStore(turn), dispatch: transport }, prompt),
      settle: async turn => {
        const settled = await criticStore(turn).settleCritic();
        return settled && completeCritic(settled, productionCriticRoute);
      } });
    const claimed = new ClaimedCritic({ attester: attesterPort, ledger, dispatch });
    const critic = { async review(context: TenantContext, candidate: PlanCandidate, critique: CritiqueAuthority, stop: AbortSignal) {
      const built = await claimedCritiqueRequests(context, attempt.goal, challenger, critique, claims, stop);
      if (built.kind !== 'ready') return built;
      if (built.requestDigests.length !== sealed.length || built.requestDigests.some((value, index) => value !== sealed[index])) {
        return deny('claimed_critique_request');
      }
      return claimed.review(context, attempt.claimRef.attemptId, candidate, built.requests, stop);
    } };
    return { dispatch, critic, claimed };
  };
  const transport = (bound: ClaimedTurn, leaseId: string, text: string) => supervisor.dispatch(bound, leaseId, text);
  return { sessions, criticTurn, compose, ledger, attester, opener, ring, spawn, sealer, manifestId: sample.tool.manifestId, criticStore,
    transport };
}

// The worker's Commands as the reasoning worker composes it: the attempt's publish grant for `plan.publish` and the claimed
// resolver wired into claimedCommandAuthority, its review reading on the publish transaction with the snapshot key only.
// `afterFence`: a test barrier once the publish transaction holds the attempt's fences and Goal head.
export function claimedWorkerCommands(attempt: ClaimedAttempt, afterFence?: (sql: Sql) => Promise<void>) {
  return claimedWorkerComposition(attempt, afterFence).commands;
}

// TGP-P1b I6c (tgp1b-i6c-design.md §2): the worker's claimed composition exactly as reasoningRuntime builds it
// (claimedPlanningComposition): one evidence factory, its ports wired into the worker Commands. Each call is a fresh
// composition (a restart).
export function claimedWorkerComposition(attempt: ClaimedAttempt, afterFence?: (sql: Sql) => Promise<void>,
  authority?: CommandAuthority) {
  const { workerBroker, worker, binding, receipt, decrypt } = attempt;
  const { commands, evidence } = claimedPlanningComposition({ broker: workerBroker, worker, policy: { gate: new PolicyGate(workerBroker),
    grant: (_caller, { operation }) => Promise.resolve(operation === 'plan.publish' ? receipt.grant : undefined) }, intake: emptyGoalIntake,
    authority, ports: { binding: () => binding, open: snapshotOnly(decrypt), ...(afterFence && { afterFence }) } });
  assert.ok(evidence);
  return { commands, evidence };
}

// I6c-3 step 2 (tgp1b-step2-decision.md): the claimed step module's ports for one attempt, as the reasoning runtime composes
// them (claimedStepPorts) except that the stores reuse the synthesis fixture's observation key and the critic side is a
// harness's in-process supervisor and attester core (or a case's socket client). Each call is a fresh worker (a restart).
// Without a harness, a critic or attester call fails the test.
export function claimedStepFixture(attempt: ClaimedAttempt, observationKey: Buffer, harness?: Pick<Awaited<ReturnType<typeof claimedCriticHarness>>,
  'criticStore' | 'transport' | 'ledger'> & { attester: ClaimedCritiqueAttesterPort }, change: Partial<ClaimedStepPorts> = {}): ClaimedStepPorts {
  const { workerBroker, worker, binding, admin } = attempt;
  const { evidence, commands } = claimedWorkerComposition(attempt);
  const store = (turn: ClaimedTurn) => new ClaimedPlanningStore(workerBroker.transactions, worker, turn,
    new ArtifactEncryption(() => Promise.resolve(observationKey)), 'claimed-observation-key',
    new ClaimedReceiptVerifier(admin, binding.environmentId, () => Promise.resolve({ kind: 'missing' })));
  const unused = () => assert.fail('claimed step port unused here');
  return { worker, broker: workerBroker, binding: () => binding, evidence, commands,
    turns: new TelegramPlanningTurns(workerBroker.transactions, worker, () => binding),
    planning: new TelegramPlanningAttempts(workerBroker.transactions, worker, () => binding),
    synthesis: { store, dispatch: () => assert.fail('the rebuild never dispatches synthesis') },
    critic: { store: harness?.criticStore ?? unused, dispatch: harness?.transport ?? unused },
    attester: harness?.attester ?? { schedule: unused, verdict: unused }, ledger: harness?.ledger ?? { read: unused },
    // A `none` Brain stand-in, for cases that run outside a Temporal Activity. The I6d slice 5 assertions in
    // telegram-publish.ts pass `brain` explicitly: the production root's createProductionBrain with the real snapshot
    // resolver and durable audit on the worker's membership, inside a MockActivityEnvironment.
    brain: () => Promise.resolve({ kind: 'none' as const }), ...change };
}
