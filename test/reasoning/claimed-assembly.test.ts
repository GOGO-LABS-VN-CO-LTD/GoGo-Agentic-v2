import assert from 'node:assert/strict';
import { test } from 'node:test';
import { provenanceManifest, registeredEvidence } from '../../src/context/collection.ts';
import type { EvidenceBinding, EvidenceReader, Origin } from '../../src/context/collection.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { productionPlannerRoute } from '../../src/entry/production-planning.ts';
import type { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { planningGrantBindings } from '../../src/persistence/telegram-planning-claim.ts';
import type { PlanningClaimReceipt } from '../../src/persistence/telegram-planning-claim.ts';
import { buildClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import { observedSettlement } from '../../src/persistence/telegram-planning-trusted.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import type { ClaimedAuthorityInput } from '../../src/planning/telegram-claimed-authority.ts';
import type { TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { critiqueEvidenceReader } from '../../src/planning/critique-ledger.ts';
import { assembleClaimedCandidate, claimedCritique, claimedCritiqueRequests } from '../../src/reasoning/claimed-assembly.ts';
import { ClaimedCritic, claimedCritiqueDispatch, claimedPublishCommand, publishClaimedCandidate } from '../../src/reasoning/claimed-critique.ts';
import type { ClaimedCriticPorts, ClaimedCriticReply } from '../../src/reasoning/claimed-critique.ts';
import { ClaimedTurnInProgress } from '../../src/persistence/telegram-planning-start.ts';
import { criticSlot } from '../../src/persistence/telegram-planning-turns.ts';
import { productionCriticRoute } from '../../src/entry/production-planning.ts';
import { DomainDenial } from '../../src/contracts/scope.ts';
import { LegacyContextCollectorFixture as ContextCollector } from '../fixtures/legacy-ingress.ts';
import { planningTestClaims, planningTestKey, planningTestNow, planningTestTurnContext } from '../fixtures/telegram-planning-manifest.ts';
import { authenticate, end, epoch, gogo, hash, now, start, worker } from '../contracts/fixtures.ts';

// TGP-P1b I3 (#574, tgp1b-sliceb-design.md §1, tgp1b-intake-design.md §1/§3): claimed assembly, critique requests and
// the publish review read through the per-attempt claimed reader. The reader here is the generic collector over fakes
// (the PG lane composes the real claimed reader); a spy records every stage it is asked for.
const context = authenticate('worker');
const signal = new AbortController().signal;
const environmentId = 'tg-production';
const route = { routeId: telegramIntakeRouteId(environmentId, gogo, '1001', '-2001'), scope: gogo, botId: '1001', chatId: '-2001',
  ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const key = planningTestKey();
const signed = planningTestClaims({ environmentId, scope: gogo, route, signerKeyId: key.signerKeyId, worker });
// Production signs no acceptance requirement the claimed evidence (direct input and snapshot files) cannot meet.
const claims: TelegramPlanningClaims = { ...signed, requirements: { acceptance: [], contracts: [] },
  catalog: { ...signed.catalog, checks: signed.catalog.checks.map(check => ({ ...check, acceptance: [] })) } };
const binding = { environmentId, scope: gogo, route, now: planningTestNow, planner: claims.models.planner,
  critic: claims.models.critic, signerKeyId: key.signerKeyId };
const attemptId = 'tgp-attempt-' + '1'.repeat(64);
const planId = 'tgp-plan-' + '2'.repeat(64);
const pins = planningGrantBindings.map((name, index) => ({ binding: name,
  grantId: name === 'publish' ? 'tgp-publish-' + '3'.repeat(64) : 'tgp-grant-' + String(index).repeat(64),
  revision: 1 as const, revokeEpoch: 0 as const, resourceKind: name === 'publish' ? 'plan' as const : 'tool' as const,
  resourceId: name === 'publish' ? planId : 'reasoning-launcher-openrouter',
  capabilityDigest: String(index).repeat(64), expiresAt: '2026-12-25T00:30:00.000Z' }));
const receipt: PlanningClaimReceipt = { attemptId, planId, planRevision: 1,
  grant: { grantId: 'tgp-publish-' + '3'.repeat(64), revision: 1, revokeEpoch: 0 }, grants: pins,
  grantSetDigest: canonicalDigest(pins), manifestRevision: 1, manifestDigest: 'e'.repeat(64), routeId: route.routeId,
  requestRevision: 1, requestDigest: 'd'.repeat(64), scopeEpoch: epoch, membershipEpoch: epoch,
  issuedAt: '2026-12-25T00:00:00.000Z', expiresAt: '2026-12-25T00:30:00.000Z' };
const commit = 'f'.repeat(40);
const goalId = 'tg-' + 'a'.repeat(64);
const goal = { scope: gogo, goalId };
const repo = claims.repositories[0]!;

function source(brain: string, evidenceId: string, origin: Origin, body: string) {
  const bytes = Buffer.from(body);
  const ref = { evidenceId, revision: 1, digest: sha256(bytes) };
  const evidence = { scope: gogo, brain, ref };
  const entry: EvidenceBinding = { path: goal, evidence, origin, adapterId: 'fixture', export: null,
    read: { kind: 'brain', grant: { grantId: 'planning-read', revision: 1, revokeEpoch: 1 }, resourceId: brain } };
  const reader: EvidenceReader = {
    observe: () => Promise.resolve({ origin, collector: 'context-worker', collectedAt: start, freshUntil: end,
      corpusRevision: 'corpus-1', brainAclRevision: hash, contentDigest: ref.digest,
      lineage: [{ scope: gogo, brain, documentId: evidenceId, documentRevision: 1, documentAclRevision: 1,
        documentDigest: ref.digest, sourceId: evidenceId, sourceRevision: origin.sourceRevision, sourceAclRevision: 1,
        sourceDigest: ref.digest }] }),
    read: () => Promise.resolve(bytes),
  };
  return { binding: entry, reader, evidence };
}
const intake = source('telegram-intake', goalId, { kind: 'input', sourceRevision: 'request-1', locator: 'telegram' },
  'Thêm kiểm tra cho src/index.ts');
const fileSources = repo.snapshotPaths.map((path, index) => source(claims.providerGrantPolicy.brainId, `tgp-file-${index}`,
  { kind: 'file', repositoryId: repo.repositoryId, installationId: repo.installationId, sourceRevision: commit, locator: path },
  `export const file${index} = ${index};\n`));
const facts = { goalId, createCursor: { lineage: '00000000-0000-4000-8000-000000000001', sequence: 1, token: 'c'.repeat(64) },
  snapshot: { repositoryId: repo.repositoryId, commit,
    files: repo.snapshotPaths.map((path, index) => ({ path, digest: fileSources[index]!.evidence.ref.digest })) },
  files: repo.snapshotPaths.map((path, index) => ({ path, digest: fileSources[index]!.evidence.ref.digest,
    evidence: fileSources[index]!.evidence })),
  input: intake.evidence };
const turn = buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
  context: planningTestTurnContext() });
const providerReceipt = { raw: { source: 'provider', eventId: 'gen-1', sourceVersion: 'openrouter-chat-v1',
  usage: { input_tokens: 10, output_tokens: 5 } }, served: turn.invocation.requested, servedSource: 'provider_reported',
  providerRequestId: 'gen-1' } as const;
const draft = {
  interpretation: 'Thêm bài kiểm tra cho tệp nguồn', estimate: { minutes: 10, costMicrodollars: 1000 }, risk: 'medium',
  riskNotes: [], claims: [{ kind: 'assumption', statement: 'The existing unit runner covers the new test',
    validationMethod: 'Run the unit command on the snapshot commit' }],
  ownerQuestions: [], evidence: [intake.evidence.ref], tasks: [{ taskId: 'task-1', title: 'Thêm bài kiểm tra',
    repositoryId: repo.repositoryId, risk: 'medium', dependencies: [], allowedPaths: ['src'], commands: ['unit'],
    checks: ['unit-green'], actions: [], evidence: [fileSources[0]!.evidence.ref], produces: [], consumes: [] }],
};
const reply = { candidate: draft, alternatives: [] };
const output = reply;
const settlement = observedSettlement(turn, { output, receipt: providerReceipt, billedUsd: 0.05 });
const replyDigest = canonicalDigest(reply);
const author = { replyDigest, outputDigest: canonicalDigest(output), observationDigest: 'b'.repeat(64),
  invocationId: turn.invocation.invocationId, providerRequestId: 'gen-1' };
const digests = { effectiveConfigDigest: '1'.repeat(64), grantSnapshotDigest: receipt.grantSetDigest, budgetPolicyDigest: '3'.repeat(64) };

const broker: Pick<ConnectionBroker, 'run'> = {
  run: (_context, _policy, work) => work({ query: () => Promise.resolve({ rows: [{ allowed: true }], rowCount: 1 }) }),
};
const collector = new ContextCollector(broker,
  { read: 'planning', export: 'planning' }, registeredEvidence([intake, ...fileSources]), () => undefined, () => Date.parse(now));
const evidence = [intake.evidence, ...fileSources.map(item => item.evidence)];
const exported = await collector.use(context, goal, evidence, 'export', signal, provenanceManifest);
const base: ClaimedAuthorityInput = { claims, manifestDigest: receipt.manifestDigest, binding, receipt,
  request: { revision: 1, digest: receipt.requestDigest }, goal, head: { revision: 1, planId: null }, worker, membershipEpoch: epoch,
  scopeEpoch: epoch, turn, facts, route: productionPlannerRoute, settlement, outputDigest: author.outputDigest,
  observationDigest: author.observationDigest, author, replyDigest, exported, ownerQuestions: [], digests };

// The turn as the claimed path stores it: the manifest digest of exactly this export, in turn order.
const bound = buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
  context: { ...planningTestTurnContext(), manifestDigest: canonicalDigest(exported) } });
const stages: string[] = [];
type Use = Pick<typeof collector, 'use'>['use'];
const spy = (inner: Pick<typeof collector, 'use'> = collector): Pick<typeof collector, 'use'> => ({
  use: ((...args: Parameters<Use>) => { stages.push(args[3]); return inner.use(...args); }) as Use,
});
const assembly = (change: Partial<Parameters<typeof assembleClaimedCandidate>[0]> = {}) => assembleClaimedCandidate({
  ...base, turn: bound, context, reader: spy(), reply, signal, ...change });

void test('#574 claimed assembly: export equals the bound manifest, then assembly and citation through the one reader', async () => {
  stages.length = 0;
  const first = await assembly();
  assert.equal(first.kind, 'assembled');
  assert.ok(first.kind === 'assembled');
  assert.deepEqual(stages, ['export', 'assembly', 'citation']);
  assert.equal(first.candidate.plan.revision, 2);
  assert.deepEqual(first.candidate.plan.path, { ...goal, planId });
  // Restart: the same durable inputs build the same bytes.
  const again = await assembly();
  assert.ok(again.kind === 'assembled' && again.candidate.canonicalBytes === first.candidate.canonicalBytes);
});

void test('#574 claimed assembly: other evidence than the turn bound parks before assembly; a denying reader denies', async () => {
  stages.length = 0;
  const moved = buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
    context: planningTestTurnContext() });
  assert.deepEqual(await assembly({ turn: moved }), { kind: 'parked', code: 'claimed_evidence_changed' });
  assert.deepEqual(stages, ['export']);
  await assert.rejects(assembly({ turn: { ...bound, context: undefined } }), /claimed_turn_binding/u);
  // RED shape of the generic path: a reader that denies the direct input at assembly never reaches a candidate.
  const denying: Pick<typeof collector, 'use'> = { use: ((...args: Parameters<Use>) =>
    args[3] === 'export' ? collector.use(...args) : Promise.reject(new Error('evidence_denied'))) as Use };
  await assert.rejects(assembly({ reader: denying }), /evidence_denied/u);
});

void test('#574 claimed critique: requests meet the signed minimum profile and digest what PlanCritic builds', async () => {
  // The route's risk floor is medium: every plan gets the dependencies review, above the signed standard minimum.
  const assembled = await assembly();
  assert.ok(assembled.kind === 'assembled');
  const critique = claimedCritique({ candidate: assembled.candidate, authority: assembled.authority, claims, owner: worker, settlement });
  assert.equal(critique.policy.effectiveConfigDigest, digests.effectiveConfigDigest);
  assert.deepEqual(critique.evidence, evidence);
  assert.deepEqual(await critique.readAuthor(context, assembled.candidate, signal), { planDigest: assembled.candidate.digest, usage: settlement });
  stages.length = 0;
  const built = await claimedCritiqueRequests(context, goal, spy(), critique, claims, signal);
  assert.ok(built.kind === 'ready');
  assert.deepEqual(stages, ['export']);
  assert.deepEqual(built.requests.map(request => [request.profile, request.slot]),
    ['ba', 'architecture', 'qa', 'security'].map(slot => ['dependencies', slot]));
  assert.deepEqual(built.requestDigests, built.requests.map(request => canonicalDigest(request)));
  const sorted = [...evidence].sort((a, b) => a.ref.evidenceId < b.ref.evidenceId ? -1 : 1);
  const manifestDigest = canonicalDigest(await collector.use(context, goal, sorted, 'export', signal, provenanceManifest));
  assert.deepEqual(built.requests.map(request => request.manifestDigest), built.requests.map(() => manifestDigest));
  assert.deepEqual(built.requests[0]!.evidence, sorted);
  // tgp1b-i3a-decisions.md 1: signed standard -> computed dependencies is ready (above); signed dependencies -> computed
  // dependencies is ready; signed dependencies -> computed specialist parks (the specialist request drops the dependencies
  // focus); signed specialist -> computed dependencies parks (less review than signed). Every park is before any request.
  const requestsFor = (signedProfile: 'dependencies' | 'specialist', computedAs: TelegramPlanningClaims) =>
    claimedCritiqueRequests(context, goal, spy(), claimedCritique({ candidate: assembled.candidate, authority: assembled.authority,
      claims: computedAs, owner: worker, settlement }), { ...claims, critique: { profile: signedProfile } }, signal);
  assert.equal((await requestsFor('dependencies', claims)).kind, 'ready');
  const securitySensitive = { ...claims, critique: { profile: 'specialist' as const } };
  stages.length = 0;
  assert.deepEqual(await requestsFor('dependencies', securitySensitive), { kind: 'parked', code: 'claimed_critique_profile' });
  assert.deepEqual(await requestsFor('specialist', claims), { kind: 'parked', code: 'claimed_critique_profile' });
  // tgp1b-i3a-decisions.md 2: several signed skill digests name no critic skill: parked before any read or request.
  stages.length = 0;
  assert.deepEqual(await claimedCritiqueRequests(context, goal, spy(), critique, { ...claims, skillDigests: [...claims.skillDigests, 'b'.repeat(64)] },
    signal), { kind: 'parked', code: 'claimed_critique_skill_ambiguous' });
  assert.deepEqual(stages, []);
});

void test('#574 claimed publish review: every read is a citation, whatever stage the caller names', async () => {
  const review = critiqueEvidenceReader(spy(), 'citation');
  stages.length = 0;
  const planPath = { ...goal, planId };
  const read = await review(context, planPath, evidence, signal);
  await review(context, planPath, evidence, signal, 'export');
  assert.deepEqual(stages, ['citation', 'citation']);
  assert.equal(read.manifestDigest, canonicalDigest(exported));
  stages.length = 0;
  await critiqueEvidenceReader(spy())(context, planPath, evidence, signal);
  assert.deepEqual(stages, ['export']);
});

// TGP-P1b I3b (tgp1b-i3a-decisions.md 5): the claimed critic dispatch. Only a sealed request runs, as the canonical critic
// turn of its digest, over the challenger export of that turn's evidence. I6c-2 (0133): the worker's reply is status only
// (`observed`), never the review or its receipt; a restart returns the same status.
void test('#574 claimed critic dispatch: sealed requests only, status-only readback, waits never defer', async () => {
  const assembled = await assembly();
  assert.ok(assembled.kind === 'assembled');
  const critique = claimedCritique({ candidate: assembled.candidate, authority: assembled.authority, claims, owner: worker, settlement });
  const built = await claimedCritiqueRequests(context, goal, collector, critique, claims, signal);
  assert.ok(built.kind === 'ready');
  const [request] = built.requests;
  const [requestDigest] = built.requestDigests;
  assert.ok(request && requestDigest);
  const criticTurn = (digestValue: string) => buildClaimedTurn({ receipt, claims, facts, slot: criticSlot(digestValue),
    requestDigest: digestValue, route: productionCriticRoute });
  const session = '00000000-0000-4000-8000-0000000000aa';
  const review = { reviews: [{ discipline: 'ba', verdict: 'clear', citations: [intake.evidence.ref], objections: [] }] };
  const cliReceipt = (eventId: string) => ({ raw: { source: 'claude_result' as const, eventId, usage: { input_tokens: 4, output_tokens: 2 } },
    served: criticTurn(requestDigest).invocation.requested, servedSource: 'provider_reported' as const, providerRequestId: null,
    completedTurn: true as const });
  const usage = observedSettlement(criticTurn(requestDigest), { output: review, receipt: cliReceipt(session) });
  assert.equal(usage.kind, 'settlement');
  const observationDigest = 'a'.repeat(64);
  const critiqued = { kind: 'observed' as const, observationDigest, usage: usage as never };
  const calls: string[] = [];
  const prompts: string[] = [];
  let outcome: () => Promise<unknown> = () => Promise.resolve(critiqued);
  const ports = (change: Partial<ClaimedCriticPorts> = {}): ClaimedCriticPorts => ({
    worker: context, sealed: built.requestDigests, reader: spy(), turn: criticTurn,
    prepare: (turn) => { calls.push('prepare'); return Promise.resolve({ kind: 'prepared', turnId: turn.turnId, turnDigest: canonicalDigest(turn), turn }); },
    critique: (_turn, prompt) => { calls.push('critique'); prompts.push(prompt); return outcome() as never; },
    settle: () => { calls.push('settle'); return outcome() as never; }, ...change });
  const run = (change: Partial<ClaimedCriticPorts> = {}, caller = context, which = request) =>
    claimedCritiqueDispatch(ports(change)).run(caller, which, signal);
  stages.length = 0;
  const confirmed = await run();
  const turn = criticTurn(requestDigest);
  assert.deepEqual(confirmed, { kind: 'observed' });
  assert.equal(JSON.stringify(confirmed).includes('clear'), false);
  assert.deepEqual([calls, stages], [['prepare', 'critique'], ['export']]);
  // The Owner task is the direct input itself; every evidence item is in the prompt.
  const sent = JSON.parse(prompts[0]!) as { ownerTask: { objective: string }; evidence: { ref: unknown }[] };
  assert.equal(sent.ownerTask.objective, 'Thêm kiểm tra cho src/index.ts');
  assert.deepEqual(sent.evidence.map(item => item.ref), [turn.input, ...turn.evidence].map(item => item.ref));
  // Restart: the settled readback again, the same status.
  assert.deepEqual(await run(), confirmed);
  // Refused before any prepare or critic call: another caller (even an equal copy), a request the handoff did not seal,
  // a turn that is not that request's canonical critic turn.
  calls.length = 0;
  await assert.rejects(run({}, { ...context }), /claimed_critique_binding/u);
  await assert.rejects(run({ sealed: built.requestDigests.slice(1) }), /claimed_critique_request/u);
  await assert.rejects(run({ turn: () => criticTurn(built.requestDigests[1]!) }), /claimed_critique_binding/u);
  await assert.rejects(run({}, context, { ...request, evidence: request.evidence.slice(1) }), /claimed_critique_request/u);
  assert.deepEqual(calls, []);
  // A turn the database parks is never critiqued.
  await assert.rejects(run({ prepare: () => Promise.resolve({ kind: 'parked', code: 'grant_expired' }) }), /claimed_critique_grant_expired/u);
  assert.deepEqual(calls, []);
  // In progress or parked for the reconciler: waiting, never a deferral (PlanCritic then starts no later slot).
  for (const error of [new ClaimedTurnInProgress(1000), new DomainDenial('claimed_planning_reconciliation_required')]) {
    outcome = () => Promise.reject(error);
    assert.deepEqual(await run(), { kind: 'unconfirmed' });
  }
  outcome = () => Promise.reject(new DomainDenial('claimed_planning_dispatch_refused'));
  await assert.rejects(run(), /claimed_planning_dispatch_refused/u);
  // A settlement of another invocation is a readback mismatch.
  outcome = () => Promise.resolve({ ...critiqued, usage: observedSettlement(criticTurn(built.requestDigests[1]!),
    { output: review, receipt: cliReceipt(session) }) });
  await assert.rejects(run(), /critique_readback_mismatch/u);
  // A run with no reported usage defers as unavailable; any other failed settlement is the reply's fault.
  const unavailable = { raw: { source: 'unavailable' as const, reason: 'not_reported' as const }, served: null, providerRequestId: null };
  outcome = () => Promise.resolve({ kind: 'failed', usage: observedSettlement(turn, { output: null, receipt: unavailable }) });
  assert.deepEqual(await run(), { kind: 'unavailable', reason: 'provider_unavailable' });
  outcome = () => Promise.resolve({ kind: 'failed', usage: { ...usage, outcome: 'failed' } });
  assert.deepEqual(await run(), { kind: 'invalid_input', code: 'malformed_plan_critique' });

  // I6c-3 step 1, the trusted readback (tgp1b-park-clear-decision.md): the same binding, then the stored settlement only:
  // never a prepare, an export or a critic start. A slot that never started is not read back.
  const settle = (change: Partial<ClaimedCriticPorts> = {}, caller = context, which = request) =>
    claimedCritiqueDispatch(ports(change)).settle(caller, attempt, which, signal);
  const attempt = criticTurn(requestDigest).attemptId;
  calls.length = 0;
  stages.length = 0;
  outcome = () => Promise.resolve(critiqued);
  assert.deepEqual(await settle(), { kind: 'observed' });
  assert.deepEqual([calls, stages], [['settle'], []]);
  calls.length = 0;
  await assert.rejects(settle({}, { ...context }), /claimed_critique_binding/u);
  await assert.rejects(settle({ sealed: built.requestDigests.slice(1) }), /claimed_critique_request/u);
  await assert.rejects(settle({ turn: () => criticTurn(built.requestDigests[1]!) }), /claimed_critique_binding/u);
  await assert.rejects(claimedCritiqueDispatch(ports()).settle(context, `tgp-attempt-${'9'.repeat(64)}`, request, signal),
    /claimed_critique_binding/u);
  assert.deepEqual(calls, []);
  outcome = () => Promise.resolve(undefined);
  await assert.rejects(settle(), /claimed_critique_not_started/u);
  for (const error of [new ClaimedTurnInProgress(1000), new DomainDenial('claimed_planning_reconciliation_required')]) {
    outcome = () => Promise.reject(error);
    assert.deepEqual(await settle(), { kind: 'unconfirmed' });
  }
  outcome = () => Promise.reject(new DomainDenial('claimed_planning_dispatch_refused'));
  await assert.rejects(settle(), /claimed_planning_dispatch_refused/u);
  outcome = () => Promise.resolve({ kind: 'failed', usage: observedSettlement(turn, { output: null, receipt: unavailable }) });
  assert.deepEqual(await settle(), { kind: 'unavailable', reason: 'provider_unavailable' });
  outcome = () => Promise.resolve({ kind: 'failed', usage: { ...usage, outcome: 'failed' } });
  assert.deepEqual(await settle(), { kind: 'invalid_input', code: 'malformed_plan_critique' });
  assert.deepEqual([calls.filter(call => call !== 'settle'), stages], [[], []]);
});

// I6c-3 step 1 (tgp1b-park-clear-decision.md): the worker's readback of a reconciliation park. Only that park, only a
// sealed request named by its slot and digest; the dispatch's settle-only port (never run); the attester is asked for the
// slot's verdict only when the stored settlement is observed, and once per readback.
void test('#574 claimed critic readback: settle only, verdict only when observed, every outcome mapped', async () => {
  const requests = [{ slot: 'correctness', n: 1 }, { slot: 'security', n: 2 }] as never as Parameters<ClaimedCritic['readback']>[2];
  const [first, second] = requests;
  const attemptId = `tgp-attempt-${'c'.repeat(64)}`;
  const park = { stage: 'critic', code: 'claimed_planning_reconciliation_required', slot: first!.slot, requestDigest: canonicalDigest(first) };
  const calls: string[] = [];
  let settled: () => Promise<ClaimedCriticReply> = () => Promise.resolve({ kind: 'observed' });
  let verdict: () => Promise<{ kind: 'attested'; entryId: string; entryDigest: string } | { kind: 'parked'; code: string }> =
    () => Promise.resolve({ kind: 'attested', entryId: 'entry-1', entryDigest: 'e'.repeat(64) });
  const critic = new ClaimedCritic({ ledger: { read: () => assert.fail('ledger read') },
    attester: { schedule: () => assert.fail('schedule'), verdict: (_context, attempt, slot, digest) => {
      calls.push(`verdict:${attempt}:${slot}:${digest}`);
      return verdict();
    } },
    dispatch: { run: () => assert.fail('run'), settle: (_context, attempt, request) => {
      calls.push(`settle:${attempt}:${request.slot}`);
      return settled();
    } } });
  const readback = (asked: typeof park = park) => critic.readback(context, attemptId, requests, asked, signal);
  // Refused before any read.
  for (const [asked, code] of [[{ ...park, stage: 'verdict' }, 'claimed_readback_park'], [{ ...park, stage: 'schedule' }, 'claimed_readback_park'],
    [{ ...park, code: 'claimed_critic_unavailable' }, 'claimed_readback_park'], [{ ...park, slot: second!.slot }, 'claimed_readback_request'],
    [{ ...park, requestDigest: canonicalDigest(second) }, 'claimed_readback_request']] as const) {
    await assert.rejects(readback(asked), new RegExp(code, 'u'), JSON.stringify(asked));
  }
  assert.deepEqual(calls, []);
  // Observed and attested: resolved; the attester asked once, for this attempt, slot and digest.
  assert.deepEqual(await readback(), { kind: 'resolved', slot: park.slot, requestDigest: park.requestDigest });
  assert.deepEqual(calls, [`settle:${attemptId}:${park.slot}`, `verdict:${attemptId}:${park.slot}:${park.requestDigest}`]);
  // Observed, the attester denies: parked at `verdict` with its code.
  calls.length = 0;
  verdict = () => Promise.resolve({ kind: 'parked', code: 'planning_paused' });
  assert.deepEqual(await readback(), { kind: 'parked', stage: 'verdict', code: 'planning_paused', slot: park.slot, requestDigest: park.requestDigest });
  assert.equal(calls.length, 2);
  // Still unknown, lost/unavailable, malformed: no attester call.
  for (const [reply, expected] of [
    [{ kind: 'unconfirmed' }, { kind: 'parked', ...park }],
    [{ kind: 'unavailable', reason: 'provider_unavailable' }, { kind: 'parked', ...park, code: 'claimed_critic_unavailable' }],
    [{ kind: 'invalid_input', code: 'malformed_plan_critique' }, { kind: 'invalid_input', code: 'malformed_plan_critique' }],
  ] as const) {
    calls.length = 0;
    settled = () => Promise.resolve(reply);
    assert.deepEqual(await readback(), expected, JSON.stringify(reply));
    assert.deepEqual(calls, [`settle:${attemptId}:${park.slot}`]);
  }
  // A failing attester (lost ACK, storage) propagates: no park is invented for it.
  settled = () => Promise.resolve({ kind: 'observed' });
  verdict = () => Promise.reject(new Error('claimed_attester_unavailable'));
  await assert.rejects(readback(), /claimed_attester_unavailable/u);
});

// tgp1b-i3a-decisions.md 3, 5: one deterministic publish envelope per attempt and candidate; bound once at revision - 1
// with the hash Commands computes, then submitted unchanged. A parked bind submits nothing.
void test('#574 claimed publish envelope: deterministic, bound before submission, nothing submitted when parked', async () => {
  const assembled = await assembly();
  assert.ok(assembled.kind === 'assembled');
  const claim = { attemptId, planId, grantId: receipt.grant.grantId, grantSetDigest: receipt.grantSetDigest };
  const first = claimedPublishCommand(claim, assembled.candidate);
  const again = await assembly();
  assert.ok(again.kind === 'assembled');
  assert.deepEqual(claimedPublishCommand(claim, again.candidate), first);
  assert.equal(first.command.expectedRevision, assembled.candidate.plan.revision - 1);
  assert.equal(first.requestHash, canonicalDigest(first.command));
  assert.notEqual(claimedPublishCommand({ attemptId: 'tgp-attempt-' + '9'.repeat(64) }, assembled.candidate).command.commandId,
    first.command.commandId);
  const log: unknown[] = [];
  const turns = (bound: { kind: 'bound'; commandId: string; expectedRevision: number } | { kind: 'parked'; code: 'critique_unattested' }) =>
    ({ bindPublish: (_claim: unknown, command: unknown) => { log.push(['bind', command]); return Promise.resolve(bound); } });
  const commands = { execute: (caller: unknown, command: unknown) => { log.push(['execute', caller === context, command]); return Promise.resolve({ kind: 'goal_phase' } as never); } };
  assert.deepEqual(await publishClaimedCandidate({ worker: context, turns: turns({ kind: 'parked', code: 'critique_unattested' }), commands },
    claim, assembled.candidate), { kind: 'parked', code: 'critique_unattested' });
  assert.deepEqual(log, [['bind', { commandId: first.command.commandId, requestHash: first.requestHash, expectedRevision: first.command.expectedRevision }]]);
  log.length = 0;
  const published = await publishClaimedCandidate({ worker: context, turns: turns({ kind: 'bound', commandId: first.command.commandId,
    expectedRevision: first.command.expectedRevision }), commands }, claim, assembled.candidate);
  assert.equal(published.kind, 'published');
  assert.deepEqual(log, [['bind', { commandId: first.command.commandId, requestHash: first.requestHash, expectedRevision: first.command.expectedRevision }],
    ['execute', true, first.command]]);
});
