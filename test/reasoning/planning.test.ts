import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ContextCollector, provenanceManifest, registeredEvidence } from '../../src/context/collection.ts';
import type { DenialReceipt, EvidenceBinding, EvidenceReader, Origin } from '../../src/context/collection.ts';
import { recordOwnerDecision, requireEffect } from '../../src/contracts/admission.ts';
import { canonicalDigest, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { applyReplan } from '../../src/contracts/transitions.ts';
import type { Finding, ReplanDecision } from '../../src/contracts/domain.ts';
import type { EvidenceRef } from '../../src/contracts/scope.ts';
import type { ConnectionBroker } from '../../src/persistence/postgres.ts';
import { assembleCandidates, revalidateCandidateEvidence } from '../../src/planning/candidates.ts';
import type { PlanningAuthority } from '../../src/planning/candidates.ts';
import {
  args, approvedAction, authenticate, callback, capability, critic, decisionAuthority, effectAuthority, epoch, gogo,
  grant, grantAuthority, grantRef, hash, model, now, owner, planAuthority, planPath, productB, reviewer, start, end, tool, worker,
} from '../contracts/fixtures.ts';

const subject = authenticate('owner');
const signal = new AbortController().signal;
const commit = 'a'.repeat(40);
const sensitive = 'PRIVATE_PLANNING_CANARY: Internal staffing forecast and compensation for the next migration wave.';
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

void test('P2 a measurable DoD binds a trusted command, receipt, AC, owner and environment', async () => {
  const f = await prepared();
  const { candidate } = await f.assemble();
  const task = candidate.plan.tasks.find(task => task.repositoryId === backend)!;
  const bound = candidate.plan.planning!.checks.find(check => check.taskId === task.path.taskId)!.bindings[0]!;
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
  const [contract] = candidate.plan.planning!.contracts;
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
  assert.deepEqual(candidate.plan.planning!.alternatives, [{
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
  assert.deepEqual(successor.candidate.plan.planning!.parent, { planId: planPath.planId, revision: 1, digest: candidate.digest });
  assert.notEqual(successor.candidate.digest, candidate.digest);
  assert.deepEqual(candidate.plan.planning!.ownerQuestions, f.authority.ownerQuestions);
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
