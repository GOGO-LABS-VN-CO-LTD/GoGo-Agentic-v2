import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { canonicalDigest } from '../../../src/contracts/digests.ts';
import type { TenantContext } from '../../../src/contracts/identity.ts';
import { deny } from '../../../src/contracts/scope.ts';
import type { GoalPath } from '../../../src/contracts/scope.ts';
import { productionPlannerRoute } from '../../../src/entry/production-planning.ts';
import type { PlannerTurn } from '../../../src/entry/production-planning.ts';
import { ArtifactEncryption } from '../../../src/persistence/brain.ts';
import type { ArtifactDecryptor } from '../../../src/persistence/brain.ts';
import { PolicyGate } from '../../../src/persistence/policy.ts';
import type { PrincipalBroker } from '../../../src/persistence/policy.ts';
import type { ConnectionPool } from '../../../src/persistence/postgres.ts';
import { readClaimedAssemblyFacts } from '../../../src/persistence/telegram-claimed-assembly.ts';
import { resolveClaimedPlanBindings } from '../../../src/persistence/telegram-planning-authority.ts';
import { TelegramPlanningAttempts } from '../../../src/persistence/telegram-planning-claim.ts';
import type { PlanningClaimReceipt, PlanningClaimRef } from '../../../src/persistence/telegram-planning-claim.ts';
import { ClaimedPlanningStore, CLAIMED_SYNTHESIS_LEASE_MS, startClaimedPlanningTurn } from '../../../src/persistence/telegram-planning-start.ts';
import { ClaimedPlannerDispatch, ClaimedProviderRequests, ClaimedReceiptVerifier } from '../../../src/persistence/telegram-planning-trusted.ts';
import type { ProviderRequestReadback } from '../../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedTurn } from '../../../src/persistence/telegram-planning-turns.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims } from '../../../src/planning/telegram-planning-manifest.ts';
import { assembleClaimedCandidate, claimedCritique, claimedCritiqueRequests } from '../../../src/reasoning/claimed-assembly.ts';
import { claimedEvidenceReader } from '../../../src/reasoning/claimed-evidence.ts';
import { claimedPromptOf } from './claimed-prompts.ts';

// TGP-P1b (#574): one claimed attempt driven down its positive path on real roles, reusable by the publish, I6 and
// Temporal cases. The planner is a counting fake behind the real provider adapter (ClaimedPlannerDispatch), the provider
// readback a fake behind the real receipt verifier; everything stored, settled and authored is the production code's.
export type ClaimedAttempt = Readonly<{
  admin: ConnectionPool; workerBroker: PrincipalBroker<unknown>; worker: TenantContext; binding: PlanningClaimsBinding;
  claims: TelegramPlanningClaims; goal: GoalPath; receipt: PlanningClaimReceipt; claimRef: PlanningClaimRef;
  turn: ClaimedTurn; turnDigest: string; decrypt: ArtifactDecryptor;
}>;

// Only the snapshot key opens for the claimed readers (the direct input is rebuilt by the 0128 definer).
export const snapshotOnly = (decrypt: ArtifactDecryptor): ArtifactDecryptor => (keyId, ciphertext, sealed) =>
  keyId === 'telegram-snapshot-key' ? decrypt(keyId, ciphertext, sealed) : Promise.reject(new Error('claimed_evidence_key'));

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
export async function settleClaimedSynthesis(attempt: ClaimedAttempt) {
  const { admin, workerBroker, worker, binding, turn, turnDigest } = attempt;
  const { planning, policy } = claimedAttemptPorts(attempt);
  const started = await startClaimedPlanningTurn({ broker: workerBroker.transactions, policy, context: worker, planning, turn, turnDigest,
    route: productionPlannerRoute, leaseMs: CLAIMED_SYNTHESIS_LEASE_MS, signal: new AbortController().signal });
  const requestId = 'gen-' + turn.turnId.slice(-16);
  const receipt = { raw: { source: 'provider', eventId: requestId, sourceVersion: 'openrouter-chat-v1', usage: { input_tokens: 10, output_tokens: 5 } },
    served: turn.invocation.requested, servedSource: 'provider_reported', providerRequestId: requestId } as const;
  const output = claimedPlannerDraft(attempt);
  let posts = 0;
  const planner: PlannerTurn = () => { posts += 1; return Promise.resolve({ ok: true, receipt, proposal: output, billedMicros: 50_000 }); };
  const outcome = await new ClaimedPlannerDispatch(admin, binding.environmentId, planner).dispatch(turn, started.leaseId, claimedPromptOf(turn));
  assert.equal(outcome.kind, 'answered');
  const readback: ProviderRequestReadback = id => Promise.resolve(id === requestId ? { kind: 'terminal', receipt, billedUsd: 0.05 } : { kind: 'missing' });
  const observationKey = randomBytes(32);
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
  const { planning } = claimedAttemptPorts(attempt);
  const settled = await store.settle();
  assert.ok(settled?.author && settled.observationDigest);
  const facts = await readClaimedAssemblyFacts(workerBroker.transactions, worker, binding, claimRef, goal);
  const path = { ...goal, planId: claimRef.planId };
  const resolved = await workerBroker.transactions.run(worker, { purpose: 'reason', action: 'read' }, sql =>
    resolveClaimedPlanBindings(sql, worker, path, { binding: () => binding, reader: () => deny('claimed_review_reader_unused') }));
  assert.ok(resolved);
  const reader = (exportUse: 'synthesis' | 'challenger') => claimedEvidenceReader({ broker: workerBroker, worker, binding: () => binding,
    claims: facts.claims, planning, claim: claimRef, goal, turn: facts.turn, exportUse, open: snapshotOnly(attempt.decrypt) });
  const assembled = await assembleClaimedCandidate({ claims: facts.claims, manifestDigest: facts.manifestDigest, binding, receipt,
    request: { revision: receipt.requestRevision, digest: receipt.requestDigest }, goal, head: facts.head,
    worker: worker.principal.subject, membershipEpoch: worker.scopeEpoch, scopeEpoch: worker.scopeEpoch, turn: facts.turn,
    facts: facts.facts, route: productionPlannerRoute, settlement: settled.usage, outputDigest: settled.outputDigest,
    observationDigest: settled.observationDigest, author: settled.author, replyDigest: canonicalDigest(settled.output), ownerQuestions: [],
    digests: { effectiveConfigDigest: resolved.effectiveConfigDigest, grantSnapshotDigest: resolved.grantSnapshotDigest,
      budgetPolicyDigest: resolved.budgetPolicyDigest },
    context: worker, reader: reader('synthesis'), reply: settled.output, signal: new AbortController().signal });
  assert.equal(assembled.kind, 'assembled', JSON.stringify(assembled));
  if (assembled.kind !== 'assembled') throw new Error('unreachable');
  const challenger = reader('challenger');
  const critique = claimedCritique({ candidate: assembled.candidate, authority: assembled.authority, claims: facts.claims,
    owner: facts.owner, settlement: settled.usage });
  const built = await claimedCritiqueRequests(worker, goal, challenger, critique, facts.claims, new AbortController().signal);
  assert.equal(built.kind, 'ready', JSON.stringify(built));
  if (built.kind !== 'ready') throw new Error('unreachable');
  return { candidate: assembled.candidate, critique, requests: built.requests, requestDigests: built.requestDigests, challenger, facts };
}
