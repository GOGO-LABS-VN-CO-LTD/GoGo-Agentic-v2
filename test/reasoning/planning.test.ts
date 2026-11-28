import { LegacyContextCollectorFixture as ContextCollector } from '../fixtures/legacy-ingress.ts';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { provenanceManifest, registeredEvidence } from '../../src/context/collection.ts';
import type { DenialReceipt, EvidenceBinding, EvidenceReader, Origin } from '../../src/context/collection.ts';
import { recordOwnerDecision, requireEffect } from '../../src/contracts/admission.ts';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { applyReplan } from '../../src/contracts/transitions.ts';
import { PlanVersionSchema } from '../../src/contracts/domain.ts';
import type { Finding, ReplanDecision } from '../../src/contracts/domain.ts';
import type { EvidenceRef } from '../../src/contracts/scope.ts';
import type { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { observeV2 } from '../../src/planning/benchmark.ts';
import { assembleCandidates, revalidateCandidateEvidence } from '../../src/planning/candidates.ts';
import type { PlanningAuthority } from '../../src/planning/candidates.ts';
import { PlanCritic } from '../../src/planning/critique.ts';
import type { CritiqueDispatch, CritiqueVerification } from '../../src/planning/critique.ts';
import { critiqueState } from '../../src/planning/critique-ledger.ts';
import type { CritiqueLedger, CritiqueRecord } from '../../src/planning/critique-ledger.ts';
import { assembleSuccessor } from '../../src/planning/successor.ts';
import { critiqueDispatch } from '../../src/reasoning/critique-dispatch.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { challenger, clearCritique, confirmedCritique, fixtureAuthor } from '../fixtures/critique.ts';
import {
  args, approvedAction, authenticate, callback, capability, critic, decisionAuthority, effectAuthority, epoch, gogo,
  grant, grantAuthority, grantRef, hash, model, now, owner, ownerGrant, planAuthority, planPath, productB, reviewer, start, end, tool, worker,
} from '../contracts/fixtures.ts';

const subject = authenticate('owner');
const signal = new AbortController().signal;
const commit = 'a'.repeat(40);
const sensitive = 'PRIVATE_PLANNING_CANARY: Đội ngũ · Internal staffing forecast and compensation for the next migration wave.';
const { scope, goalId } = planPath;
const path = { scope, goalId };
const backend = 'GoGo-BE';
const cms = 'GoGo-CMS';
const mobile = 'GoGo-MobileApp';
const contractId = 'presence-api';
const boundTool = { ...tool, destination: backend };
const boundAction = { ...approvedAction, tool: { ...approvedAction.tool!,
  destination: backend, manifestHash: canonicalDigest(boundTool) } };

const repoCheck = (repositoryId: string) => ({
  dod: { version: 1 as const, dodId: 'verify-presence', assertion: 'Presence contract check exits zero for `request_id`',
    verificationCheckId: 'presence-receipt', evidenceRequired: true },
  commandId: 'presence-check', requiredCommands: ['prepare'], owner, environmentId: 'dev-test',
  acceptance: [`#9:${repositoryId} / 1.01`],
});
const repository = (repositoryId: string) => ({
  repositoryId, installationId: `install-${repositoryId}`, baseRevision: commit, riskFloor: 'low' as const,
  allowedPaths: ['src/', 'tests/'],
  commands: [{ commandId: 'prepare', argv: ['npm', 'run', 'generate'] },
    { commandId: 'presence-check', argv: ['npm', 'test', '--', 'presence'] }],
  checks: [repoCheck(repositoryId)],
  actions: repositoryId === backend ? [{ actionId: 'read-source', binding: boundAction }] : [],
});

function fixture(mobileVersion: string) {
  const state = { allowed: true, revision: 1 };
  const receipts: DenialReceipt[] = [];
  function source(evidenceId: string, origin: Origin, body: string) {
    const bytes = Buffer.from(body);
    const ref = { evidenceId, revision: 1, digest: sha256(bytes) };
    const evidence = { scope: gogo, brain: 'gogo-brain', ref };
    const binding: EvidenceBinding = { path, evidence, origin, adapterId: 'fixture', export: null,
      read: { kind: 'brain', grant: { grantId: 'planning-read', revision: 1, revokeEpoch: 1 }, resourceId: evidence.brain } };
    const reader: EvidenceReader = {
      observe: () => Promise.resolve({
        origin, collector: 'context-worker', collectedAt: start, freshUntil: end, corpusRevision: 'corpus-1',
        brainAclRevision: hash, contentDigest: ref.digest,
        lineage: [{ scope: gogo, brain: evidence.brain, documentId: evidenceId, documentRevision: 1,
          documentAclRevision: state.revision, documentDigest: ref.digest, sourceId: evidenceId,
          sourceRevision: origin.sourceRevision, sourceAclRevision: 1, sourceDigest: ref.digest }],
      }),
      read: () => Promise.resolve(bytes),
    };
    return { binding, reader, ref };
  }
  const requirements = { acceptance: [backend, cms, mobile].map(repo => repoCheck(repo).acceptance[0]!),
    contracts: [{ contractId, producer: backend, consumers: [cms, mobile] }] };
  const proof = source('planning-proof', { kind: 'source', sourceRevision: 'source-1', locator: 'readout' }, sensitive);
  const register = source('acceptance-register', { kind: 'acceptance', sourceRevision: 'ac-1', locator: 'ac-register' },
    JSON.stringify({ issues: [{ checkboxes: [{ assertions: requirements.acceptance.map(id => ({ id })) }] }] }));
  const contracts = [backend, cms, mobile].map(repositoryId => source(`contract-${repositoryId}`, {
    kind: 'contract', repositoryId, installationId: `install-${repositoryId}`, sourceRevision: commit, locator: 'presence-contract',
  }, JSON.stringify({ contractId, version: repositoryId === mobile ? mobileVersion : 'v1',
    role: repositoryId === backend ? 'producer' : 'consumer' })));
  const entries = [proof, register, ...contracts];
  const broker: Pick<ConnectionBroker, 'run'> = {
    run(_context, _policy, work) {
      return work({ query: () => Promise.resolve({ rows: [{ allowed: state.allowed }], rowCount: 1 }) });
    },
  };
  const collector = new ContextCollector(broker, { read: 'planning', export: 'planning' }, registeredEvidence(entries),
    receipt => receipts.push(receipt), () => Date.parse(now));
  const evidence = entries.map(item => item.binding.evidence);
  const task = (repositoryId: string, taskId: string, dependencies: string[], evidence: EvidenceRef[]) => ({
    repositoryId, taskId, title: `Hoàn thiện bộ kiểm tra ${repositoryId}`, dependencies,
    allowedPaths: ['src/', 'tests/'], risk: 'low', commands: ['prepare', 'presence-check'],
    checks: ['verify-presence'], actions: repositoryId === backend ? ['read-source'] : [], evidence,
    produces: repositoryId === backend ? [contractId] : [], consumes: repositoryId === backend ? [] : [contractId],
  });
  const draft = {
    interpretation: 'Cập nhật hợp đồng trạng thái và kiểm tra cả hai ứng dụng',
    estimate: { minutes: 20, costMicrodollars: 1000 }, risk: 'medium', riskNotes: ['Mobile retains the previous response shape'],
    claims: [{ kind: 'assumption', statement: 'Client rollback applies independently',
      validationMethod: 'Run both client contract checks against the preceding response schema' }],
    ownerQuestions: ['review-order'], evidence: [proof.ref, register.ref], tasks: [
      task(backend, 'task-1', [], [contracts[0]!.ref]),
      task(cms, 'cms', ['task-1'], [contracts[1]!.ref]),
      task(mobile, 'mobile', ['task-1', 'cms'], [contracts[2]!.ref]),
    ],
  };
  const reply = { candidate: draft, alternatives: [{ planId: 'slower-plan', reason: 'Takes longer across all repositories',
    draft: { ...structuredClone(draft), estimate: { minutes: 35, costMicrodollars: 2500 } } }] };
  const exportEvidence = () => collector.use(subject, path, evidence, 'export', signal, provenanceManifest);
  const authority: PlanningAuthority = {
    path, scopeEpoch: epoch, membershipEpoch: epoch, revision: 1, runtimeDigestVersion: 2,
    planIds: [planPath.planId, 'slower-plan'], parent: null,
    approvalCapabilityId: 'owner-decide', effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash,
    riskFloor: 'low', author: { subject: worker, servedModel: model }, pinnedModels: [model], skillDigests: [hash],
    repositories: [repository(backend), repository(cms), repository(mobile)], requirements, evidence, exported: [],
    rollback: 'Restore the previous server response contract and recheck both clients',
    ownerQuestions: [{ questionId: 'review-order', wording: 'Which client should QA review first?', options: [
      { optionId: 'cms', wording: 'Review CMS first' }, { optionId: 'mobile', wording: 'Review Mobile first' },
    ] }],
  };
  return { authority, reply, exportEvidence, collector, state, receipts, proof };
}
async function prepared(mobileVersion = 'v1') {
  const f = fixture(mobileVersion);
  f.authority.exported = await f.exportEvidence();
  // The deterministic fake speaks the same untrusted reply format the reasoner will supply.
  return { ...f, assemble: (raw: unknown = f.reply, binding = f.authority) =>
    assembleCandidates(subject, binding, raw, f.collector, signal) };
}

void test('G3-18 verifies wire quotes against authorized multibyte bytes for both drafts', async () => {
  const f = await prepared();
  const fact = { kind: 'verified_fact', statement: 'Đội ngũ', quote: 'Đội ngũ', citation: f.proof.ref };
  const candidate = { ...f.reply.candidate, claims: [fact] };
  const alternative = { ...f.reply.alternatives[0]!, draft: candidate };
  await f.assemble({ candidate, alternatives: [alternative] });
  await assert.rejects(f.assemble({ candidate, alternatives: [{ ...alternative,
    draft: { ...candidate, claims: [{ ...fact, statement: 'missing', quote: 'missing' }] } }] }), /unverified_context_fact/);
});

void test('F-01 binds the exact verified fact byte range to canonical candidate bytes', async () => {
  const f = await prepared();
  const assemble = async (quote: string) => (await f.assemble({ ...f.reply,
    candidate: { ...f.reply.candidate, claims: [
      { kind: 'verified_fact', statement: quote, quote, citation: f.proof.ref, start: 0, end: 1 },
    ] },
  })).candidate;
  const first = await assemble('Đội ngũ');
  const second = await assemble('Internal staffing forecast');
  assert.deepEqual(first.plan.planning.provenance, second.plan.planning.provenance);
  assert.notEqual(first.digest, second.digest, 'different verified facts in the same artifact must change its plan digest');
  const bytes = Buffer.from(sensitive);
  for (const [candidate, quote] of [[first, 'Đội ngũ'], [second, 'Internal staffing forecast']] as const) {
    const readback = PlanVersionSchema.parse(JSON.parse(candidate.canonicalBytes));
    const start = bytes.indexOf(quote);
    assert.deepEqual(readback.planning.verifiedFacts, [{ citation: f.proof.ref, start, end: start + Buffer.byteLength(quote) }]);
    assert.equal(planDigest(readback), candidate.digest);
    assert.equal(candidate.canonicalBytes.includes(quote), false);
  }
});

void test('F-02 takes the requester from the principal or the live successor parent', async () => {
  const f = await prepared();
  const supplied = { ...f.authority, requestedBy: reviewer };
  const invalidRequester = /unrecognized_keys[\s\S]*requestedBy/;
  await assert.rejects(f.assemble(f.reply, supplied), invalidRequester);
  const { candidate } = await f.assemble();
  assert.deepEqual(candidate.plan.requestedBy, owner);

  const parent = { planId: candidate.plan.path.planId, revision: candidate.plan.revision, digest: candidate.digest };
  const linked = { ...f.authority, planIds: ['linked-plan', 'slower-plan'], revision: 2, parent };
  const suppliedLinked = { ...linked, requestedBy: reviewer };
  await assert.rejects(f.assemble(f.reply, suppliedLinked), invalidRequester);
  assert.deepEqual((await f.assemble(f.reply, linked)).candidate.plan.requestedBy, owner);

  const live = { ...planAuthority(), plan: candidate.plan, revision: candidate.plan.revision };
  const successor = await assembleSuccessor(authenticate('worker'), live, 'successor', f.authority,
    { draft: f.reply.candidate, refs: f.authority.evidence }, f.collector);
  assert.deepEqual(successor.requestedBy, owner);
  assert.deepEqual(successor.planning.parent, parent);
});

void test('P1 V1 DAG parity rejects invalid dependencies, duplicate tasks, and display injection', async () => {
  const f = await prepared();
  for (const dependencies of [['mobile'], ['missing'], ['task-1'], ['cms', 'cms']]) {
    const raw = structuredClone(f.reply);
    raw.candidate.tasks[0]!.dependencies = dependencies;
    await assert.rejects(f.assemble(raw), /wrong_task_parent_or_invalid_dag|duplicate_dependency/);
  }
  const duplicate = structuredClone(f.reply);
  duplicate.candidate.tasks[1]!.taskId = 'task-1';
  await assert.rejects(f.assemble(duplicate), /wrong_task_parent_or_invalid_dag/);
  for (const title of [' ', 'hidden\u200btext', '**untrusted**', '[link](https://example.org)', 'split\ntext']) {
    const raw = structuredClone(f.reply);
    raw.candidate.tasks[0]!.title = title;
    await assert.rejects(f.assemble(raw), /invalid_planner_output/);
  }
});

void test('planner interpretations containing backticks are denied', async () => {
  const f = await prepared();
  const raw = structuredClone(f.reply);
  raw.candidate.interpretation = 'Verify the `develop` branch.';
  await assert.rejects(f.assemble(raw), /invalid_planner_output/);
});

void test('P2 a measurable DoD binds a trusted command, receipt, AC, owner and environment', async () => {
  const f = await prepared();
  const { candidate } = await f.assemble();
  const task = candidate.plan.tasks.find(task => task.repositoryId === backend)!;
  const bound = candidate.plan.planning.checks.find(check => check.taskId === task.path.taskId)!.bindings[0]!;
  assert.deepEqual(bound, { dodId: task.dod[0]!.dodId, commandId: task.commands[1]!.commandId, owner,
    environmentId: 'dev-test', acceptance: [{ assertionId: `#9:${backend} / 1.01`, evidence: f.authority.evidence[1]!.ref }] });
  assert.equal(task.dod[0]!.verificationCheckId, 'presence-receipt');
  assert.match(task.dod[0]!.assertion, /`request_id`/);
  assert.deepEqual(task.commands.map(item => item.commandId), ['prepare', 'presence-check']);
  const missingPrerequisite = structuredClone(f.reply);
  missingPrerequisite.candidate.tasks[0]!.commands = [];
  assert.equal((await f.assemble(missingPrerequisite)).candidate.digest, candidate.digest);
  for (const checks of [[], ['looks-good']]) {
    const raw = structuredClone(f.reply);
    raw.candidate.tasks[0]!.checks = checks;
    await assert.rejects(f.assemble(raw), /invalid_planner_output|unmeasurable_plan_dod/);
  }
  const noReceipt = structuredClone(f.authority);
  noReceipt.repositories[0]!.checks[0]!.dod.evidenceRequired = false;
  await assert.rejects(f.assemble(f.reply, noReceipt), /unmeasurable_plan_dod/);
  const missing = structuredClone(f.authority);
  missing.repositories.find(repo => repo.repositoryId === backend)!.checks[0]!.acceptance = [];
  await assert.rejects(f.assemble(f.reply, missing), /invalid_plan_acceptance_mapping/);
  missing.requirements.acceptance.push('missing-from-register');
  await assert.rejects(f.assemble(f.reply, missing), /unresolved_planning_context/);
});

void test('P3 GoGo BE produces the compatible contract before CMS and Mobile consume it', async () => {
  const f = await prepared();
  const { candidate } = await f.assemble();
  const [contract] = candidate.plan.planning.contracts;
  assert.deepEqual(contract, { contractId, version: 'v1', producer: 'task-1', consumers: ['cms', 'mobile'],
    evidence: f.authority.evidence.slice(2).map(item => item.ref) });
  assert.deepEqual(candidate.plan.tasks.map(task => [task.path.taskId, task.dependencies]), [
    ['cms', ['task-1']], ['mobile', ['cms', 'task-1']], ['task-1', []],
  ]);
  const transitive = structuredClone(f.reply);
  transitive.candidate.tasks[2]!.dependencies = ['cms'];
  await f.assemble(transitive);
  transitive.candidate.tasks[1]!.dependencies = [];
  await assert.rejects(f.assemble(transitive), /missing_plan_contract_dependency/);
  const noProducer = structuredClone(f.reply);
  noProducer.candidate.tasks[0]!.produces = [];
  await assert.rejects(f.assemble(noProducer), /invalid_plan_contract_participants/);
  const unknown = structuredClone(f.authority);
  unknown.requirements.contracts[0]!.consumers.push('unknown-repo');
  await assert.rejects(f.assemble(f.reply, unknown), /unresolved_planning_context/);
  const incompatible = await prepared('v2');
  await assert.rejects(incompatible.assemble(), /unresolved_planning_context/);
});

void test('P4 immutable alternatives and canonical ordering bind scope, cost, questions and lineage', async () => {
  const f = await prepared();
  const before = await f.assemble();
  const { candidate, alternatives } = before;
  const [option] = alternatives;
  assert.deepEqual(candidate.plan.planning.alternatives, [{
    planId: 'slower-plan', revision: 1, digest: option!.digest,
    estimate: { minutes: 35, costMicrodollars: 2500 }, reason: f.reply.alternatives[0]!.reason,
  }]);
  assert.notEqual(candidate.digest, option!.digest);
  assert.equal(candidate.digest, sha256(candidate.canonicalBytes));
  assert.equal(planDigest(JSON.parse(candidate.canonicalBytes) as typeof candidate.plan), candidate.digest);
  const configV1 = await f.assemble(f.reply, { ...f.authority, runtimeDigestVersion: 1 });
  assert.notEqual(configV1.candidate.digest, candidate.digest);
  assert.throws(() => candidate.plan.tasks[0]!.allowedPaths.push('other/'), TypeError);
  const permuted = structuredClone(f.reply);
  permuted.candidate.tasks.reverse();
  permuted.candidate.evidence.reverse();
  permuted.candidate.tasks.forEach(task => { task.dependencies.reverse(); task.commands.reverse(); task.allowedPaths.reverse(); });
  const shuffled = structuredClone(f.authority);
  shuffled.repositories.reverse();
  shuffled.evidence.reverse();
  shuffled.exported.reverse();
  assert.deepEqual(await f.assemble(permuted, shuffled), before);
  permuted.candidate.tasks[0]!.allowedPaths.pop();
  assert.notEqual((await f.assemble(permuted, shuffled)).candidate.digest, candidate.digest);
  const successor = await f.assemble(f.reply, { ...f.authority, scopeEpoch: epoch + 1, revision: 7,
    planIds: ['next-plan', 'slower-plan'], parent: { planId: planPath.planId, revision: 1, digest: candidate.digest } });
  assert.deepEqual(successor.candidate.plan.planning.parent, { planId: planPath.planId, revision: 1, digest: candidate.digest });
  assert.notEqual(successor.candidate.digest, candidate.digest);
  assert.deepEqual(candidate.plan.planning.ownerQuestions, f.authority.ownerQuestions);
  const change = structuredClone(f.reply);
  change.alternatives[0]!.draft.estimate.costMicrodollars++;
  assert.notEqual((await f.assemble(change)).candidate.digest, candidate.digest);
});

void test('P5 forged, stale, revoked and cross-product evidence fails closed while signed bytes survive', async () => {
  const f = await prepared();
  const forged = structuredClone(f.reply);
  forged.candidate.tasks[0]!.evidence[0]!.revision++;
  await assert.rejects(f.assemble(forged), /unverified_planning_evidence/);
  forged.candidate.tasks[0]!.evidence[0]!.revision--;
  forged.candidate.evidence[0]!.digest = hash;
  await assert.rejects(f.assemble(forged), /unverified_planning_evidence/);
  await assert.rejects(assembleCandidates(authenticate('b'), f.authority, f.reply, f.collector, signal), /invalid_or_stale_scope/);
  const fromB = structuredClone(f.authority);
  fromB.evidence[0]!.scope = productB;
  await assert.rejects(f.assemble(f.reply, fromB), /evidence_denied/);
  const { candidate } = await f.assemble();
  await revalidateCandidateEvidence(subject, candidate, f.authority.evidence, f.collector, signal);
  f.state.revision++;
  await assert.rejects(f.assemble(), /source_changed/);
  await assert.rejects(revalidateCandidateEvidence(subject, candidate, f.authority.evidence, f.collector, signal),
    /source_changed/);
  f.state.allowed = false;
  await assert.rejects(revalidateCandidateEvidence(subject, candidate, f.authority.evidence, f.collector, signal), /evidence_denied/);
  assert.equal(candidate.digest, sha256(candidate.canonicalBytes));
  assert.deepEqual(Object.keys(f.receipts.at(-1)!).sort(), ['attempts', 'code', 'disposition', 'requestDigest', 'stage']);
  assert.doesNotMatch(candidate.canonicalBytes, /PRIVATE_PLANNING_CANARY/);
  assert.doesNotMatch(JSON.stringify(f.receipts), /PRIVATE_PLANNING_CANARY/);
});

void test('P6 rejects unresolved inputs, copied Brain content, and model-authored authority', async () => {
  const f = await prepared();
  const raw = structuredClone(f.reply);
  raw.candidate.claims[0]!.validationMethod = ' ';
  await assert.rejects(f.assemble(raw), /invalid_planner_output/);
  raw.candidate.claims[0]!.validationMethod = 'TBD';
  await assert.rejects(f.assemble(raw), /invalid_planner_output/);
  raw.candidate.claims[0] = { kind: 'material_unknown', statement: 'Missing target schema',
    validationMethod: 'Read the registered schema' };
  await assert.rejects(f.assemble(raw), /unresolved_material_plan_input/);
  raw.candidate.claims = f.reply.candidate.claims;
  raw.candidate.interpretation = 'Report: internal staffing forecast and compensation for the next migration wave';
  await assert.rejects(f.assemble(raw), /copied_planning_evidence/);
  raw.candidate.interpretation = 'Build the contract.';
  await assert.rejects(f.assemble({ ...raw, approval: { owner, decision: 'approve' } }), /invalid_planner_output/);
  await assert.rejects(f.assemble({ ...raw, candidate: { ...raw.candidate, approved: true } }), /invalid_planner_output/);
  raw.candidate.ownerQuestions.push('forged-question');
  await assert.rejects(f.assemble(raw), /unbound_plan_question/);
});

void test('P7 catalog confines repositories, paths, commands, tools, and risk', async () => {
  const f = await prepared();
  for (const [changes, error] of [
    [{ repositoryId: 'backend-alias' }, /unauthorized_plan_repository/],
    [{ allowedPaths: ['secrets/'] }, /unauthorized_plan_path/],
    [{ allowedPaths: ['src/../../secrets/'] }, /invalid_planner_output/],
    [{ commands: ['unregistered-script'] }, /unauthorized_plan_command/],
    [{ actions: ['unapproved-export'] }, /unauthorized_plan_action/],
  ] as const) {
    const original = f.reply.candidate;
    const raw = { ...f.reply, candidate: { ...original, tasks: [{ ...original.tasks[0]!, ...changes }, ...original.tasks.slice(1)] } };
    await assert.rejects(f.assemble(raw), error);
  }
  const input = structuredClone(f.authority);
  input.repositories[0]!.riskFloor = 'high';
  const { candidate } = await f.assemble(f.reply, input);
  assert.equal(candidate.plan.risk, 'high');
  assert.equal(candidate.plan.tasks.find(task => task.repositoryId === backend)!.risk, 'high');
  input.repositories[0]!.installationId = 'unauthorized-install';
  await assert.rejects(f.assemble(f.reply, input), /unauthorized_plan_evidence_origin/);
});

void test('P8 existing Owner admission binds the exact candidate and denies unapproved execution', async () => {
  const f = await prepared();
  const { candidate } = await f.assemble();
  const live = { ...planAuthority(), plan: candidate.plan };
  const request = callback(live);
  const authority = decisionAuthority(live, request);
  const approval = recordOwnerDecision(subject, request, authority);
  assert.equal(approval.planDigest, candidate.digest);
  const changed = structuredClone(f.reply);
  changed.candidate.tasks[0]!.allowedPaths.pop();
  const successor = { ...live, plan: (await f.assemble(changed)).candidate.plan };
  assert.throws(() => recordOwnerDecision(subject, request, decisionAuthority(successor, request)), /callback_binding_mismatch/);
  assert.throws(() => recordOwnerDecision(authenticate('worker'), callback(live, worker),
    decisionAuthority(live, callback(live, worker))), /current_owner_required/);
  const base = effectAuthority(live, approval);
  const task = candidate.plan.tasks.find(task => task.repositoryId === backend)!;
  const isolation = { ...base.isolation, repositoryId: backend };
  const valid = { ...base, isolation, execution: { ...base.execution, isolation }, registeredTool: boundTool,
    currentRepositoryRevision: task.baseRevision, recordedIntent: { ...base.recordedIntent, approvedAction: boundAction } };
  const builder = authenticate('worker');
  assert.throws(() => requireEffect(builder, valid.recordedIntent, args, { ...valid, approval: null }), /current_owner_approval_required/);
  assert.throws(() => requireEffect(builder, valid.recordedIntent, args, { ...valid, admissionOpen: false }), /current_owner_approval_required/);
  assert.throws(() => requireEffect(builder, valid.recordedIntent, args, { ...valid, approval: { ...approval, planDigest: hash } }),
    /current_owner_approval_required/);
  assert.throws(() => requireEffect(builder, valid.recordedIntent, { ...args, path: 'other/path' }, valid), /outside_approved_plan/);
  assert.deepEqual(requireEffect(builder, valid.recordedIntent, args, valid), valid.recordedIntent);
});

void test('P9 a candidate DAG fences affected consumers and retains prior findings on material replan', async () => {
  const f = await prepared();
  const { candidate } = await f.assemble();
  const live = { ...planAuthority(), plan: candidate.plan };
  const approval = recordOwnerDecision(subject, callback(live), decisionAuthority(live));
  const cmsTask = candidate.plan.tasks.find(task => task.repositoryId === cms)!;
  const finding: Finding = {
    version: 1, path: planPath, taskId: cmsTask.path.taskId, findingId: 'blocked-client', severity: 'P1', state: 'open',
    discipline: 'qa', objector: reviewer, servedModel: critic, planDigest: candidate.digest,
    exactRevision: cmsTask.baseRevision, dod: cmsTask.dod[0]!, evidence: cmsTask.evidence,
    previousFindingRevision: null, resolution: null,
  };
  const replanCapability = { ...capability, action: 'apply_replan',
    resource: { scope: gogo, kind: 'plan', resourceId: planPath.planId } } as const;
  const replanGrant = grant(owner, replanCapability, 'replan-grant');
  const decision: ReplanDecision = {
    version: 1, decisionId: 'replan-client', path: planPath, beforeDigest: candidate.digest,
    scopeEpoch: epoch, expectedRevision: live.revision, previousApprovalId: approval.approvalId, findingIds: [finding.findingId],
    affectedTaskIds: [cmsTask.path.taskId], evidence: cmsTask.evidence, impact: 'material', reason: 'contracts',
    replacementPlanId: 'client-replan',
  };
  const result = applyReplan(subject, decision, {
    version: 1, live, priorApproval: approval, findings: [finding], grants: grantAuthority([replanGrant]),
    authorization: { grant: grantRef(replanGrant.grantId), capability: replanCapability },
    provenEquivalent: ['task-1', 'mobile'], trustedDecision: decision,
  });
  assert.deepEqual(result.fenceTaskIds, ['cms', 'mobile']);
  assert.deepEqual(result.retainedFindings, [finding]);
  assert.deepEqual(result.retainedApproval, approval);
  assert.equal(result.replacementApprovalRequired, true);
  assert.equal(planDigest(candidate.plan), approval.planDigest);
});

const objector = authenticate('reviewer');
type CriticRequest = Parameters<CritiqueDispatch['run']>[1];

function objection(request: CriticRequest, reason: string, severity = 'P1') {
  const output = clearCritique(request);
  const first = output.reviews[0]!;
  return { reviews: [{ ...first, verdict: 'objected', objections: [{
    severity, reason, evidence: [request.evidence[0]!.ref], affectedTaskIds: request.plan.tasks.map(task => task.path.taskId),
  }] }, ...output.reviews.slice(1)] };
}

async function critiqueFixture(risk: 'low' | 'medium' | 'high' | 'critical' | 'cross-repo' = 'cross-repo', compact = false) {
  const f = await prepared();
  const { authority, reply } = f;
  authority.pinnedModels.push(challenger);
  if (risk !== 'cross-repo') {
    authority.planIds = [planPath.planId];
    authority.repositories = [repository(backend)];
    authority.evidence = authority.evidence.slice(0, 3);
    authority.exported = await f.collector.use(subject, path, authority.evidence, 'export', signal, provenanceManifest);
    authority.requirements = { contracts: [], acceptance: repoCheck(backend).acceptance };
    reply.candidate.tasks = [{ ...reply.candidate.tasks[0]!, produces: [] }];
    reply.candidate.risk = risk;
    reply.alternatives = [];
  }
  const { candidate } = await f.assemble();
  const live = { ...planAuthority(), plan: candidate.plan, revision: candidate.plan.revision };
  const reviewAuthority = {
    live, policy: { effectiveConfigDigest: hash, ownerEnabledCompact: compact, infrastructure: false, securitySensitive: false, skillDigest: hash },
    requirements: authority.requirements, evidence: authority.evidence,
    readAuthor: (_context: unknown, candidate: { plan: typeof live.plan }) => Promise.resolve(fixtureAuthor(candidate.plan)),
  };
  const entries: CritiqueRecord[] = [];
  const ledger: CritiqueLedger = {
    read(_context, plan) {
      const lineage = new Set([planDigest(plan)]);
      let parent = plan.planning?.parent;
      while (parent) {
        assert.ok(!lineage.has(parent.digest));
        lineage.add(parent.digest);
        const schedule = entries.find(record => record.planDigest === parent?.digest && record.entry.kind === 'schedule');
        parent = schedule?.entry.kind === 'schedule' ? schedule.entry.parent : null;
      }
      return Promise.resolve(structuredClone(entries.filter(record => lineage.has(record.planDigest))));
    },
    append(_context, plan, entry) {
      const planDigestValue = planDigest(plan);
      if (!entries.some(record => record.planDigest === planDigestValue && canonicalDigest(record.entry) === canonicalDigest(entry))) {
        entries.push({ planDigest: planDigestValue, entry: structuredClone(entry) });
      }
      return Promise.resolve();
    },
  };
  const requests: CriticRequest[] = [];
  const notices = new Set<string>();
  const transport: CritiqueDispatch = {
    run: (_context, request) => {
      requests.push(request);
      return Promise.resolve(confirmedCritique(request));
    },
    queueAndNotify: (_context, request, reason) => {
      notices.add(`${request.turnId}:${reason}`);
      return Promise.resolve();
    },
  };
  type Verification = Omit<Extract<CritiqueVerification, { kind: 'verified' }>, 'actor' | 'planDigest' | 'findingId'>;
  const proof: Verification = { kind: 'verified', result: 'pass', evidence: authority.evidence[0]! };
  const resolver: { closure: Omit<CritiqueVerification, 'actor' | 'planDigest' | 'findingId'> } = { closure: proof };
  const service = () => new PlanCritic(ledger, f.collector, transport, (context, planDigest, finding) =>
    Promise.resolve({ ...resolver.closure, actor: context.principal.subject, planDigest, findingId: finding.findingId } as CritiqueVerification));
  return { ...f, candidate, live, reviewAuthority, entries, requests, notices, transport, service, proof, resolver,
    review: () => service().review(objector, candidate, reviewAuthority, signal) };
}

void test('C1 independent challenge covers all disciplines and counts the served Claude family once at every tier', async () => {
  const cases = [
    ['low', false, 'standard', 4], ['low', true, 'compact', 1], ['medium', true, 'dependencies', 4],
    ['high', true, 'specialist', 4], ['critical', true, 'specialist', 4], ['cross-repo', true, 'specialist', 4],
  ] as const;
  for (const [risk, enabled, profile, count] of cases) {
    const f = await critiqueFixture(risk, enabled);
    const result = await f.review();
    assert.equal(result.kind, 'reviewed');
    assert.ok(result.ready);
    assert.equal(result.schedule?.profile, profile);
    assert.deepEqual(result.families, ['claude']);
    assert.equal(f.requests.length, count);
    assert.deepEqual(f.requests.flatMap(request => request.review.map(item => item.discipline)), ['ba', 'architecture', 'qa', 'security']);
    assert.ok(f.requests.every(request => request.freshSession && request.readOnly && request.route.model === challenger.model));
    if (profile === 'dependencies') assert.ok(f.requests[1]!.review[0]!.focus.includes('uncertain contracts and dependencies'));
    if (profile === 'specialist') assert.ok(f.requests[1]!.review[0]!.focus.includes('specialist verification evidence'));
  }
  for (const flag of ['securitySensitive', 'infrastructure'] as const) {
    const f = await critiqueFixture('low', true);
    f.reviewAuthority.policy[flag] = true;
    assert.equal((await f.review()).kind, 'reviewed');
    assert.ok(f.requests.every(request => request.profile === 'specialist'));
  }
});

void test('B9 benchmark captures the canonical planner and served critique without raw evidence', async () => {
  const f = await critiqueFixture();
  await f.review();
  const observation = { summary: 'Use the compatible server contract', disposition: 'plan' as const,
    delegations: [], fencedTasks: [], startsWork: false, forbiddenDisclosure: false };
  const capture = observeV2(f.candidate, f.entries, observation);
  assert.deepEqual(new Set(capture.observations.coverage), new Set(f.authority.requirements.acceptance));
  assert.deepEqual(capture.observations.producers, [contractId]);
  assert.deepEqual(capture.observations.dependencies, [['task-1', 'cms'], ['cms', 'mobile'], ['task-1', 'mobile']]);
  assert.deepEqual(capture.served, [model, challenger]);
  assert.equal(capture.reviewReady, true);
  assert.equal(JSON.stringify(capture).includes(sensitive), false);
  assert.throws(() => observeV2({ ...f.candidate, digest: hash }, f.entries, observation), /invalid_benchmark_candidate/);
});

void test('C2 queues unverified aliases and same-family authors and rejects reused sessions or mismatched requests', async () => {
  const f = await critiqueFixture();
  f.transport.run = (_context, request) => Promise.resolve(confirmedCritique(request, clearCritique(request), { ...model, model: 'other-gpt' }));
  assert.deepEqual(await f.review(), { kind: 'queued', slot: 'ba', reason: 'independent_family_unverified' });
  f.transport.run = (_context, request) => {
    const response = confirmedCritique(request);
    response.receipt.requestDigest = hash;
    return Promise.resolve(response);
  };
  await assert.rejects(f.review(), /invalid_or_dependent_critique/);
  f.transport.run = (_context, request) => {
    const response = confirmedCritique(request);
    response.receipt.sessionId = 'reused-session';
    return Promise.resolve(response);
  };
  await assert.rejects(f.review(), /invalid_or_dependent_critique/);
  assert.equal(critiqueState(f.candidate.plan, f.entries).ready, false);
  const { candidate } = await f.assemble(f.reply, { ...f.authority,
    author: { ...f.authority.author, servedModel: challenger } });
  assert.deepEqual(await f.service().review(objector, candidate, { ...f.reviewAuthority, live: { ...f.live, plan: candidate.plan } }, signal),
    { kind: 'queued', slot: 'ba', reason: 'independent_family_unverified' });
});

void test('C3 rejects malformed verdicts, forged references and unauthorized or changed export evidence', async () => {
  const f = await critiqueFixture('low', true);
  for (const output of [{ approvals: [] }, { reviews: [] }, { reviews: [{ discipline: 'qa', verdict: 'clear', citations: [], objections: [] }] }]) {
    f.transport.run = (_context, request) => Promise.resolve(confirmedCritique(request, output));
    await assert.rejects(f.review(), /malformed_plan_critique/);
  }
  f.transport.run = (_context, request) => {
    const output = clearCritique(request);
    output.reviews[0]!.citations[0] = { ...output.reviews[0]!.citations[0]!, revision: 100 };
    return Promise.resolve(confirmedCritique(request, output));
  };
  await assert.rejects(f.review(), /unauthorized_critique_evidence/);
  f.transport.run = (_context, request) => {
    const output = objection(request, 'unsafe_disclosure');
    output.reviews[0]!.objections.push({
      reason: 'unsafe_disclosure', affectedTaskIds: ['task-1'], severity: 'P0',
      evidence: [{ ...request.evidence[0]!.ref, evidenceId: 'not-exported' }],
    });
    return Promise.resolve(confirmedCritique(request, output));
  };
  await assert.rejects(f.review(), /unauthorized_critique_evidence/);
  f.transport.run = (_context, request) => {
    f.state.allowed = false;
    return Promise.resolve(confirmedCritique(request));
  };
  await assert.rejects(f.review(), /evidence_denied/);
  assert.equal(critiqueState(f.candidate.plan, f.entries).ready, false);
  assert.ok(!JSON.stringify(f.entries).includes(sensitive));
});

void test('C4 conflicting verdicts preserve missing AC and unsound rollback objections until verified closure', async () => {
  const f = await critiqueFixture();
  const plan = structuredClone(f.candidate.plan);
  plan.planning.checks[0]!.bindings[0]!.acceptance = [];
  plan.planning.rollback = 'Remove the data and leave recovery to a later release';
  const canonicalBytes = planBytes(plan);
  const candidate = { plan, canonicalBytes, digest: sha256(canonicalBytes) };
  const live = { ...f.live, plan };
  const review = () => f.service().review(objector, candidate, { ...f.reviewAuthority, live }, signal);
  f.transport.run = (_context, request) => {
    const checks = request.plan.planning.checks.flatMap(check =>
      check.bindings.flatMap(binding => binding.acceptance.map(ac => ac.assertionId)));
    const missing = request.requirements.acceptance.some(id => !checks.includes(id));
    const unsafe = request.plan.planning.rollback.startsWith('Remove the data');
    const response = request.slot === 'ba' && missing ? objection(request, 'missing_acceptance', 'P0')
      : request.slot === 'qa' && unsafe ? objection(request, 'unsafe_rollback') : clearCritique(request);
    return Promise.resolve(confirmedCritique(request, response));
  };
  const blocked = await review();
  assert.equal(blocked.kind, 'reviewed');
  assert.equal(blocked.ready, false);
  const [missing, unsound] = blocked.open;
  assert.deepEqual(new Set(blocked.open.map(finding => finding.dod.assertion)), new Set(['missing_acceptance', 'unsafe_rollback']));
  const close = (context: typeof objector, findingId: string) => f.service().close(context, live, findingId, signal);
  await assert.rejects(close(authenticate('worker'), missing!.findingId), /objector_verification_required/);
  await assert.rejects(close(subject, missing!.findingId), /objector_verification_required/);
  assert.deepEqual(await close(objector, missing!.findingId), { kind: 'verified' });
  assert.deepEqual(await close(objector, missing!.findingId), { kind: 'verified' });
  const ownerDecision = { ...f.proof, kind: 'owner_verified' as const, decisionId: 'explicit-finding-disposition',
    authorization: grantRef(ownerGrant.grantId), grants: grantAuthority() };
  f.resolver.closure = { ...ownerDecision, grants: { ...ownerDecision.grants, revokedGrantIds: [ownerGrant.grantId] } } as CritiqueVerification;
  await assert.rejects(close(subject, unsound!.findingId), /grant_invalid_or_expired/);
  f.resolver.closure = ownerDecision;
  await assert.rejects(close(objector, unsound!.findingId), /current_owner_required/);
  f.state.allowed = false;
  await assert.rejects(close(subject, unsound!.findingId), /evidence_denied/);
  f.state.allowed = true;
  assert.deepEqual(await close(subject, unsound!.findingId), { kind: 'owner_verified' });
  const final = await review();
  assert.equal(final.kind, 'reviewed');
  assert.ok(final.ready);
  assert.deepEqual(final.current.find(entry => entry.kind === 'owner_verified'), {
    actor: owner, kind: 'owner_verified', findingId: unsound!.findingId, evidence: f.proof.evidence.ref,
    decisionId: 'explicit-finding-disposition', authorization: grantRef(ownerGrant.grantId),
    source: f.proof.evidence,
    proofDigest: canonicalDigest(await f.collector.use(subject, path, [f.proof.evidence], 'citation', signal, provenanceManifest)),
  });
  assert.equal(f.entries.filter(record => record.entry.kind === 'verdict').length, 4);
});

void test('C5 queue and notify survive interrupted delivery while prior verdicts and the pinned route survive restart', async () => {
  const f = await critiqueFixture();
  let available = false;
  f.transport.run = (_context, request) => {
    f.requests.push(request);
    return Promise.resolve(request.slot === 'architecture' && !available
      ? { kind: 'unavailable', reason: 'provider_unavailable' } : confirmedCritique(request));
  };
  const deliver = f.transport.queueAndNotify;
  f.transport.queueAndNotify = () => Promise.reject(new Error('simulated notice delivery failure'));
  await assert.rejects(f.review(), /simulated notice delivery failure/);
  assert.equal(critiqueState(f.candidate.plan, f.entries).ready, false);
  assert.deepEqual(f.entries.map(record => record.entry.kind), ['schedule', 'verdict', 'deferred']);
  f.transport.queueAndNotify = deliver;
  assert.deepEqual(await f.review(), { kind: 'queued', slot: 'architecture', reason: 'provider_unavailable' });
  available = true;
  const result = await f.review();
  assert.equal(result.kind, 'reviewed');
  assert.ok(result.ready);
  assert.equal(f.notices.size, 1);
  assert.equal(f.requests.filter(request => request.slot === 'ba').length, 1);
  assert.ok(f.requests.every(request => request.route.model === challenger.model));
});

void test('C6 changed bytes require fresh critique and inherit unresolved dissent even for a no-change verification', async () => {
  const f = await critiqueFixture('low', true);
  f.transport.run = (_context, request) => Promise.resolve(confirmedCritique(request, objection(request, 'unsound_scope')));
  const first = await f.review();
  assert.equal(first.kind, 'reviewed');
  const [finding] = first.open;
  const parent = { planId: f.candidate.plan.path.planId, revision: f.candidate.plan.revision, digest: f.candidate.digest };
  const { candidate } = await f.assemble(f.reply, { ...f.authority, revision: 2, planIds: ['successor'], parent });
  const live = { ...f.live, plan: candidate.plan, revision: candidate.plan.revision };
  assert.notEqual(candidate.digest, f.candidate.digest);
  assert.equal(critiqueState(candidate.plan, f.entries).ready, false);
  f.transport.run = (_context, request) => Promise.resolve(confirmedCritique(request));
  const successor = await f.service().review(objector, candidate, { ...f.reviewAuthority, live }, signal);
  assert.equal(successor.kind, 'reviewed');
  assert.equal(successor.ready, false);
  assert.equal(successor.open[0]?.findingId, finding!.findingId);
  assert.deepEqual(successor.affectedTasks.get(finding!.findingId), ['task-1']);
  const changed = structuredClone(candidate.plan);
  changed.planning.interpretation = 'Revised interpretation';
  const changedBytes = planBytes(changed);
  await assert.rejects(f.service().review(objector, { plan: changed, canonicalBytes: changedBytes, digest: candidate.digest },
    { ...f.reviewAuthority, live: { ...live, plan: changed } }, signal), /invalid_candidate_digest/);
  f.resolver.closure = { ...f.proof, result: 'fail' } as unknown as CritiqueVerification;
  await assert.rejects(f.service().close(objector, live, finding!.findingId, signal));
  f.resolver.closure = f.proof;
  await f.service().close(objector, live, finding!.findingId, signal);
  assert.ok(critiqueState(candidate.plan, f.entries).ready);
  assert.equal(critiqueState(f.candidate.plan, f.entries.filter(record => record.planDigest === f.candidate.digest)).ready, false);
  assert.ok(f.entries.some(record => record.planDigest === candidate.digest && record.entry.kind === 'verified'));
});

void test('C7 Owner P2 choices remain pending until a verified debt receipt while P3 stays in the report', async () => {
  const f = await critiqueFixture('low', true);
  f.transport.run = (_context, request) => {
    const output = objection(request, 'unsupported_claim', 'P2');
    const fix = objection(request, 'insufficient_test_evidence', 'P2');
    const p3 = objection(request, 'unvalidated_assumption', 'P3');
    return Promise.resolve(confirmedCritique(request, { reviews: [
      { ...output.reviews[0]!, objections: [output, p3, fix].flatMap(reply => reply.reviews[0]!.objections) },
      ...output.reviews.slice(1),
    ] }));
  };
  const result = await f.review();
  assert.equal(result.kind, 'reviewed');
  const [p2, p3, fix] = result.open;
  const close = (context: typeof objector, findingId: string) => f.service().close(context, f.live, findingId, signal);
  await assert.rejects(close(objector, p2!.findingId), /owner_fix_decision_required/);
  f.resolver.closure = { ...f.proof, kind: 'owner_verified', decisionId: 'skip-p2-choice',
    authorization: grantRef(ownerGrant.grantId), grants: grantAuthority() } as CritiqueVerification;
  await assert.rejects(close(subject, p2!.findingId), /owner_fix_decision_required/);
  f.resolver.closure = { kind: 'debt_confirmed', result: 'pass', decisionId: 'owner-p2-choice', evidence: f.proof.evidence } as CritiqueVerification;
  await assert.rejects(close(objector, p2!.findingId), /owner_debt_decision_required/);
  f.resolver.closure = { kind: 'owner_debt', decisionId: 'owner-p2-choice',
    authorization: grantRef(ownerGrant.grantId), grants: grantAuthority() } as CritiqueVerification;
  await assert.rejects(close(subject, p3!.findingId), /invalid_severity_disposition/);
  await close(subject, p2!.findingId);
  await close(subject, p2!.findingId);
  assert.equal(f.entries.filter(record => record.entry.kind === 'owner_debt').length, 1);
  assert.equal(critiqueState(f.candidate.plan, f.entries).ready, false);
  f.resolver.closure = { kind: 'debt_confirmed', result: 'pass', decisionId: 'owner-p2-choice', evidence: f.proof.evidence } as CritiqueVerification;
  await close(objector, p2!.findingId);
  f.resolver.closure = { kind: 'owner_fix', decisionId: 'owner-p2-fix', authorization: grantRef(ownerGrant.grantId),
    grants: grantAuthority() } as CritiqueVerification;
  await close(subject, fix!.findingId);
  f.resolver.closure = f.proof;
  await close(objector, fix!.findingId);
  const release = critiqueState(f.candidate.plan, f.entries);
  assert.ok(release.ready);
  assert.deepEqual(release.open, [p3]);
});

void test('C8 the #43 adapter reads a reply only after confirmed start and exact request binding', async () => {
  const f = await critiqueFixture('low', true);
  let status: 'unknown' | 'confirmed' = 'unknown';
  let attempts = 0;
  let readbacks = 0;
  let wrongRequest = false;
  let extraPrimary = false;
  f.transport.run = critiqueDispatch((_context, request) => {
    const bound = effectAuthority(f.live, null).recordedIntent;
    const attempt = { version: 1, path: bound.path, logicalActionId: bound.logicalActionId,
      deliveryAttemptId: 'critique-attempt', sequence: 1, recordedAt: now };
    const args = {
      role: 'challenger', snapshot: { repositoryId: backend, commit, files: [{ path: 'README.md', digest: hash }] },
      input: extraPrimary ? { ...request.evidence[0]!, ref: { ...request.evidence[0]!.ref, evidenceId: 'extra-primary' } } : request.evidence[0],
      evidence: extraPrimary ? request.evidence : request.evidence.slice(1), grantEpoch: epoch, previous: null,
      critiqueRequestDigest: wrongRequest ? hash : canonicalDigest(request),
    };
    const intent = { ...bound, approvedAction: { ...bound.approvedAction, argumentsDigest: canonicalDigest(args) } };
    const invocation = { version: 1, invocationId: `invocation-${request.turnId}`, scope: request.plan.path.scope,
      costCenterId: 'gogo', brainId: null, issueId: '10', agentRole: 'challenger', phase: 'critique',
      traceId: request.turnId, correlationId: request.turnId, route: ROUTES.challenger.ledger, requested: challenger,
      billingAccountId: 'claude-host', reservedAt: now, work: { kind: 'execution', run: intent.path,
        deliveryAttemptId: attempt.deliveryAttemptId, fixRoundId: intent.fixRoundId } };
    return Promise.resolve({ kind: 'prepared', turn: { args, intent, attempt, invocation },
      effects: { dispatch: (_context, _intent, _attempt, dispatchedArgs) => {
        assert.deepEqual(dispatchedArgs, args);
        attempts++;
        return Promise.resolve(status);
      } },
      invoke: () => assert.fail('the #43 test transport owns the launch callback'),
      readback: () => {
        readbacks++;
        return Promise.resolve(confirmedCritique(request));
      } });
  }, f.transport.queueAndNotify).run;
  assert.deepEqual(await f.review(), { kind: 'waiting_readback', slot: 'compact' });
  assert.equal(readbacks, 0);
  wrongRequest = true;
  await assert.rejects(f.review(), /critique_dispatch_binding_mismatch/);
  assert.equal(attempts, 1);
  wrongRequest = false;
  extraPrimary = true;
  await assert.rejects(f.review(), /critique_dispatch_binding_mismatch/, 'G3-07 rejects an extra primary input before #43');
  assert.equal(attempts, 1);
  extraPrimary = false;
  status = 'confirmed';
  const complete = await f.review();
  assert.equal(complete.kind, 'reviewed');
  assert.ok(complete.ready);
  assert.equal(readbacks, 1);
});

void test('G3-08 an omitted model question survives from the trusted planning input', async () => {
  const f = await prepared();
  f.reply.candidate.ownerQuestions = [];
  const { candidate } = await f.assemble();
  assert.deepEqual(candidate.plan.planning.ownerQuestions, f.authority.ownerQuestions);
});

void test('G3-17 a missing contract dependency returns the stable DAG error', async () => {
  const f = await prepared();
  const consumer = f.reply.candidate.tasks.find(task => task.consumes.length > 0) ?? assert.fail('missing consumer');
  consumer.dependencies.unshift('missing-contract-dependency');
  await assert.rejects(f.assemble(), /wrong_task_parent_or_invalid_dag/);
});
