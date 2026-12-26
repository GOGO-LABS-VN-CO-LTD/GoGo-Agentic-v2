import assert from 'node:assert/strict';
import { test } from 'node:test';
import { provenanceManifest, registeredEvidence } from '../../src/context/collection.ts';
import type { EvidenceBinding, EvidenceReader, Origin } from '../../src/context/collection.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { productionCriticRoute, productionPlannerRoute } from '../../src/entry/production-planning.ts';
import type { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { planningGrantBindings } from '../../src/persistence/telegram-planning-claim.ts';
import type { PlanningClaimReceipt } from '../../src/persistence/telegram-planning-claim.ts';
import { buildClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import { observedSettlement } from '../../src/persistence/telegram-planning-trusted.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import { assembleCandidates } from '../../src/planning/candidates.ts';
import { buildClaimedPlanningAuthority, claimedRuntimeDigestVersion } from '../../src/planning/telegram-claimed-authority.ts';
import type { ClaimedAuthorityInput } from '../../src/planning/telegram-claimed-authority.ts';
import type { TelegramPlanningClaims } from '../../src/planning/telegram-planning-manifest.ts';
import { modelIdentity } from '../../src/reasoning/routes.ts';
import { LegacyContextCollectorFixture as ContextCollector } from '../fixtures/legacy-ingress.ts';
import { planningTestClaims, planningTestKey, planningTestNow, planningTestTurnContext } from '../fixtures/telegram-planning-manifest.ts';
import { authenticate, end, epoch, gogo, hash, now, start, worker } from '../contracts/fixtures.ts';

// TGP-P1b slice B §1 (#574, tgp1b-sliceb-design.md): the claimed PlanningAuthority binds manifest, receipt, request,
// fenced head, sealed synthesis and export manifest; assembleCandidates then refuses alternatives, paths outside the
// route and signed requirements the claimed evidence cannot meet. Every refusal happens before any handoff.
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

void test('#574 claimed authority: receipt revision 1, head revision 1 -> sealed candidate revision 2, byte-identical on restart', async () => {
  const authority = buildClaimedPlanningAuthority(base);
  assert.equal(receipt.planRevision, 1);
  assert.equal(authority.revision, 2);
  assert.deepEqual(authority.planIds, [planId]);
  assert.equal(authority.parent, null);
  assert.equal(authority.runtimeDigestVersion, claimedRuntimeDigestVersion);
  assert.deepEqual(authority.author, { subject: worker, servedModel: modelIdentity(productionPlannerRoute) });
  assert.deepEqual(authority.evidence, evidence);
  assert.deepEqual(authority.repositories.map(item => [item.repositoryId, item.baseRevision, item.allowedPaths]),
    [[repo.repositoryId, commit, route.allowedPaths]]);
  const { candidate, alternatives } = await assembleCandidates(context, authority, reply, collector, signal);
  assert.equal(candidate.plan.revision, 2);
  assert.deepEqual(candidate.plan.path, { ...goal, planId });
  assert.deepEqual(candidate.plan.requestedBy, worker);
  assert.deepEqual(alternatives, []);
  // Restart: the same durable inputs and a fresh export build the same bytes.
  const again = await collector.use(context, goal, evidence, 'export', signal, provenanceManifest);
  const replay = await assembleCandidates(context, buildClaimedPlanningAuthority({ ...base, exported: again }), reply, collector, signal);
  assert.equal(replay.candidate.canonicalBytes, candidate.canonicalBytes);
  assert.equal(replay.candidate.digest, candidate.digest);
});

void test('#574 claimed authority: every swapped input refuses before assembly', () => {
  const otherReceipt = { ...receipt, attemptId: 'tgp-attempt-' + '7'.repeat(64) };
  const otherTurn = buildClaimedTurn({ receipt: otherReceipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
  context: planningTestTurnContext() });
  const swappedInput = { ...facts, input: { ...facts.input, ref: { ...facts.input.ref, digest: '8'.repeat(64) } } };
  const otherCommit = { ...facts, snapshot: { ...facts.snapshot, commit: 'e'.repeat(40) } };
  const otherLineage = { ...facts, createCursor: { ...facts.createCursor, lineage: '00000000-0000-4000-8000-000000000002' } };
  const failed = observedSettlement(turn, { output: null, receipt: providerReceipt });
  const otherSettlement = observedSettlement(otherTurn, { output, receipt: providerReceipt, billedUsd: 0.05 });
  const cases: [string, Partial<ClaimedAuthorityInput>, RegExp][] = [
    ['manifest digest', { manifestDigest: 'f'.repeat(64) }, /claimed_authority_binding/u],
    ['manifest revision', { claims: { ...claims, revision: 2 } }, /claimed_authority_binding/u],
    ['route', { receipt: { ...receipt, routeId: 'other-route' } }, /claimed_authority_binding/u],
    ['request revision', { request: { revision: 2, digest: receipt.requestDigest } }, /claimed_authority_binding/u],
    ['request digest', { request: { revision: 1, digest: '7'.repeat(64) } }, /claimed_authority_binding/u],
    ['worker', { worker: { actorId: 'other', principalId: 'other' } }, /claimed_authority_binding/u],
    ['membership epoch', { membershipEpoch: epoch + 1 }, /claimed_authority_binding/u],
    ['scope epoch', { scopeEpoch: epoch + 1 }, /claimed_authority_binding/u],
    ['planner route', { route: productionCriticRoute }, /claimed_authority_turn/u],
    ['turn and route both off the planner pin', { route: productionCriticRoute,
      turn: buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionCriticRoute,
  context: planningTestTurnContext() }) }, /claimed_authority_turn/u],
    ['direct input', { facts: swappedInput }, /claimed_authority_turn/u],
    ['snapshot commit', { facts: otherCommit }, /claimed_authority_turn/u],
    ['create lineage', { facts: otherLineage }, /claimed_authority_turn/u],
    ['other attempt turn', { turn: otherTurn }, /claimed_authority_turn/u],
    ['other Goal', { goal: { scope: gogo, goalId: 'tg-' + 'b'.repeat(64) } }, /claimed_authority_turn/u],
    ['head already has a plan', { head: { revision: 1, planId } }, /claimed_authority_head/u],
    ['settlement of another invocation', { settlement: otherSettlement }, /claimed_authority_settlement/u],
    ['failed settlement', { settlement: failed }, /claimed_authority_settlement/u],
    ['failed outcome, otherwise verified', { settlement: { ...settlement, outcome: 'failed' } }, /claimed_authority_settlement/u],
    ['not provider-billed', { settlement: settlement.kind === 'settlement' && settlement.cost.kind === 'provider_billed'
      ? { ...settlement, cost: { ...settlement.cost, kind: 'estimated', tariffVersion: 'tariff-1' } } : settlement },
      /claimed_authority_settlement/u],
    ['other served model', { settlement: { ...settlement, served: modelIdentity(productionCriticRoute),
      invocation: { ...settlement.invocation, requested: modelIdentity(productionCriticRoute) } } },
    /claimed_authority_settlement/u],
    ['author missing', { author: null }, /claimed_authority_author/u],
    ['author reply digest', { replyDigest: 'e'.repeat(64) }, /claimed_authority_author/u],
    ['author observation', { observationDigest: 'c'.repeat(64) }, /claimed_authority_author/u],
    ['base ref', { binding: { ...binding, route: { ...route, baseRef: 'develop' } } }, /claimed_authority_repository/u],
    ['catalog miss', { claims: { ...claims, catalog: { ...claims.catalog, commands: [] } } }, /claimed_authority_catalog/u],
    ['export of fewer refs', { exported: exported.slice(1) }, /claimed_authority_evidence/u],
    ['export of more refs', { exported: [...exported, exported[0]!] }, /claimed_authority_evidence/u],
    ['export of other refs', { exported: exported.map((item, index) => index === 1
      ? { ...item, ref: { ...item.ref, digest: '6'.repeat(64) } } : item) }, /claimed_authority_evidence/u],
    ['export with the input as a file', { exported: exported.map((item, index) => index === 0 ? { ...item, kind: 'file' as const } : item) },
      /claimed_authority_evidence/u],
  ];
  for (const [name, change, code] of cases) {
    assert.throws(() => buildClaimedPlanningAuthority({ ...base, ...change }), code, name);
  }
});

void test('#574 claimed assembly refuses an alternative, a path outside the route and an objective-only acceptance', async () => {
  const authority = buildClaimedPlanningAuthority(base);
  const alternative = { candidate: draft, alternatives: [{ planId: 'tgp-plan-' + '4'.repeat(64), reason: 'Chậm hơn', draft }] };
  await assert.rejects(assembleCandidates(context, authority, alternative, collector, signal), /invalid_candidate_identity/u);
  const outside = { candidate: { ...draft, tasks: [{ ...draft.tasks[0]!, allowedPaths: ['deploy'] }] }, alternatives: [] };
  await assert.rejects(assembleCandidates(context, authority, outside, collector, signal), /unauthorized_plan_path/u);
  // The signed AC-1 has no acceptance register among the claimed evidence: the objective alone supports nothing.
  const required = buildClaimedPlanningAuthority({ ...base, claims: signed });
  await assert.rejects(assembleCandidates(context, required, reply, collector, signal), /unresolved_planning_context/u);
});
