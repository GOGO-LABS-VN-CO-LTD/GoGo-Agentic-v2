import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import type { ReplanCompletion, ReplanEvidence } from '../../src/contracts/replan.ts';
import { ReplanEvidenceSchema, ReplanRecordSchema } from '../../src/contracts/replan.ts';
import { analyzeReplan, carryCompletions, isMaterial, taskInputDigest, validCompletion } from '../../src/planning/replan.ts';
import { planAuthority, planningMetadata, task } from '../contracts/fixtures.ts';

const step = (taskId: string, dependencies: string[] = []) => ({ ...task, path: { ...task.path, taskId }, dependencies });

await test('V2-012 changed contract invalidates its producer, consumers, and downstream work', () => {
  const { plan: before } = planAuthority([step('backend'), step('cms'), step('mobile', ['cms']), step('independent'), step('removed')]);
  before.planning.contracts = [{ contractId: 'bff', version: 'v1', producer: 'backend', consumers: ['cms'],
    evidence: [before.evidence[0]!, before.evidence[0]!] }];
  const after = structuredClone(before);
  after.tasks = [...after.tasks.filter(item => item.path.taskId !== 'removed'), step('added')];
  after.planning.checks = planningMetadata(after).checks;
  after.planning.contracts[0]!.version = 'v2';
  after.tasks[0]!.allowedPaths = ['src/', 'contracts/'];
  after.tasks[1]!.dod = after.tasks[1]!.dod.map(dod => ({ ...dod, assertion: 'Verify the new schema' }));

  const source = { evidenceId: 'contract-proof', revision: 1, digest: canonicalDigest('changed provider contract') };
  const trigger = ReplanEvidenceSchema.parse({ kind: 'failed_verification', path: before.path,
    planDigest: planDigest(before), source, taskIds: ['backend'] });
  const { diff, affected } = analyzeReplan(before, after, [trigger], []);
  assert.deepEqual(diff.added, ['added']);
  assert.deepEqual(diff.removed, ['removed']);
  assert.deepEqual(diff.changed, ['backend', 'cms']);
  assert.deepEqual(affected, ['added', 'backend', 'cms', 'mobile', 'removed']);
  assert.deepEqual(diff.scope.find(delta => delta.taskId === 'backend')?.after?.allowedPaths, ['src/', 'contracts/']);
  assert.equal(diff.dod.find(delta => delta.taskId === 'cms')?.after?.[0]?.assertion, 'Verify the new schema');
  assert.deepEqual(ReplanRecordSchema.parse({ triggers: [trigger], rationale: 'dod', diff, affected, carried: [], findings: [] }).diff, diff);
  assert.throws(() => ReplanEvidenceSchema.parse({ ...trigger, kind: 'model_requested' }));
});

await test('V2-012 completion requires unchanged inputs, all checks, and proof for its prerequisites', () => {
  const { plan } = planAuthority([step('old-input'), step('downstream', ['old-input']), step('sibling')]);
  const after = structuredClone(plan);
  const { expand } = analyzeReplan(plan, after, [], []);
  const proofs: ReplanCompletion[] = plan.tasks.map(task => ({
    path: { ...task.path, executionRunId: 'run-' + task.path.taskId }, planDigest: planDigest(plan),
    inputDigest: taskInputDigest(plan, task), exactRevision: 'verified-head',
    checks: task.dod.map(dod => ({ dodId: dod.dodId, evidence: task.evidence[0]! })),
  }));
  const sibling = plan.tasks[2]!;
  const siblingProof = proofs[2]!;
  assert.equal(validCompletion(siblingProof, sibling, taskInputDigest(after, after.tasks[2]!)), true);
  assert.equal(validCompletion({ ...siblingProof, checks: [] }, sibling, siblingProof.inputDigest), false);
  after.tasks[2]!.baseRevision = 'new-base';
  assert.equal(validCompletion(siblingProof, sibling, taskInputDigest(after, after.tasks[2]!)), false);
  assert.deepEqual(carryCompletions(['old-input', 'downstream', 'sibling'], proofs.slice(1), expand), [siblingProof]);
});

await test('V2-012 unrelated base movement alone is neutral and changed scope expands transitively', () => {
  const { plan } = planAuthority([step('be'), step('cms', ['be'])]);
  const trigger: ReplanEvidence = { kind: 'base_movement', path: plan.path, planDigest: planDigest(plan), taskIds: ['be'],
    source: task.evidence[0]!, repositoryId: task.repositoryId, from: task.baseRevision, to: 'new-base', unrelated: true };
  assert.equal(isMaterial(trigger), false);
  assert.deepEqual(analyzeReplan(plan, plan, [trigger], []).affected, []);
  assert.deepEqual(analyzeReplan(plan, plan, [{ ...trigger, unrelated: false }], []).affected, ['be', 'cms']);
});

await test('V2-012 changed fact range invalidates its task even when the trigger names another task', () => {
  const citation = { evidenceId: 'fact-source', revision: 1, digest: canonicalDigest('two source ranges') };
  const reader = { ...step('reader'), evidence: [citation] };
  const { plan } = planAuthority([reader, step('triggered'), step('independent')]);
  plan.evidence.push(citation);
  plan.planning = planningMetadata(plan);
  plan.planning.verifiedFacts = [{ citation, start: 0, end: 3 }];
  const after = structuredClone(plan);
  after.planning.verifiedFacts = [{ citation, start: 4, end: 10 }];
  const proof: ReplanCompletion = {
    path: { ...reader.path, executionRunId: 'run-reader' }, planDigest: planDigest(plan),
    inputDigest: taskInputDigest(plan, reader), exactRevision: 'verified-head',
    checks: reader.dod.map(dod => ({ dodId: dod.dodId, evidence: citation })),
  };
  const trigger: ReplanEvidence = { kind: 'failed_verification', path: plan.path, planDigest: proof.planDigest,
    source: task.evidence[0]!, taskIds: ['triggered'] };
  const { diff, affected } = analyzeReplan(plan, after, [trigger], []);
  assert.equal(validCompletion(proof, reader, taskInputDigest(after, reader)), false);
  assert.deepEqual(diff.changed, ['reader']);
  assert.deepEqual(diff.bindings, ['evidence']);
  assert.deepEqual(affected, ['reader', 'triggered']);
});
