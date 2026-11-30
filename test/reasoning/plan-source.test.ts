import assert from 'node:assert/strict';
import { test } from 'node:test';
import { provenanceManifest } from '../../src/context/collection.ts';
import type { Collected } from '../../src/context/collection.ts';
import { planDigest, sha256 } from '../../src/contracts/digests.ts';
import type { PlanningCollector } from '../../src/planning/candidates.ts';
import { assembleSuccessor } from '../../src/planning/successor.ts';
import { authenticate, end, gogo, hash, organization, planAuthority, start, worker } from '../contracts/fixtures.ts';
import { assumption, materialUnknown, sourceBytes, sourceInstallation, sourceRepository, sourceRevision,
  successorDraft, successorPlanning } from '../fixtures/plan-source.ts';

function fixture() {
  const live = planAuthority();
  const context = authenticate('worker');
  const { scope, goalId } = live.plan.path;
  const target = { scope, goalId };
  const ref = { evidenceId: 'csv-source', revision: 1, digest: sha256(sourceBytes) };
  const evidence = { scope, brain: 'source-brain', ref };
  const raw: Collected = {
    ref, bytes: sourceBytes,
    provenance: {
      ref, brain: evidence.brain, ownershipRoot: organization,
      origin: { kind: 'file', repositoryId: sourceRepository, installationId: sourceInstallation,
        sourceRevision, locator: 'src/export.ts' },
      collector: worker.principalId, collectedAt: start, freshUntil: end, contentDigest: ref.digest,
      corpusRevision: 'fixture-revision', brainAclRevision: hash, lineage: [{
        scope: gogo, brain: evidence.brain, documentId: 'source-document', documentRevision: 1,
        documentAclRevision: 1, sourceId: 'csv-source', sourceRevision, sourceAclRevision: 1,
        documentDigest: ref.digest, sourceDigest: ref.digest,
      }],
    },
  };
  const stages: string[] = [];
  // This read port supplies fixture bytes. The integration case uses the Goal artifact collector and real RLS.
  const collector: PlanningCollector = {
    async use(caller, path, refs, stage, signal, consume) {
      assert.equal(caller, context);
      assert.deepEqual(path, target);
      assert.deepEqual(refs, [evidence]);
      stages.push(stage);
      return consume([raw], signal);
    },
  };
  const assemble = (draft: unknown) =>
    assembleSuccessor(context, live, 'plan-b', successorPlanning(), { draft, refs: [evidence] }, collector);
  return { assemble, live, raw, stages, target, ref };
}

void test('plan-source preserves trusted identity, fact provenance and assumption validation', async () => {
  const { assemble, live, raw, stages, target, ref } = fixture();
  const plan = await assemble(successorDraft(ref));
  assert.deepEqual(stages, ['export', 'assembly']);
  assert.deepEqual(plan.path, { ...target, planId: 'plan-b' });
  assert.deepEqual(plan.requestedBy, live.plan.requestedBy);
  assert.equal(plan.revision, live.revision + 1);
  assert.equal(plan.scopeEpoch, live.scopeEpoch + 1);
  assert.deepEqual(plan.planning.parent, { planId: live.plan.path.planId, revision: live.plan.revision, digest: planDigest(live.plan) });
  assert.deepEqual(plan.planning.provenance, provenanceManifest([raw]));
  assert.deepEqual(plan.planning.assumptions, [assumption]);
  assert.deepEqual(plan.tasks.map(task => task.commands[0]?.argv), [['npm', 'run', 'typecheck'], ['npm', 'test']]);
});

void test('plan-source rejects a malformed successor draft before assembly', async () => {
  const { assemble, ref, stages } = fixture();
  await assert.rejects(assemble({ ...successorDraft(ref), tasks: null }), { message: 'invalid_planner_output' });
  assert.deepEqual(stages, ['export']);
});

void test('plan-source rejects an unsupported fact, material unknown, cyclic DAG or unchecked task', async () => {
  const { assemble, ref } = fixture();
  const falseFact = successorDraft(ref);
  const bogusQuote = 'CSV export uses UTF-16 encoding';
  falseFact.claims[0] = { kind: 'verified_fact', citation: ref, statement: bogusQuote, quote: bogusQuote };
  await assert.rejects(assemble(falseFact), /unverified_context_fact/);

  const unknown = successorDraft(ref);
  unknown.claims.push(materialUnknown);
  await assert.rejects(assemble(unknown), /unresolved_material_plan_input/);

  const cycle = successorDraft(ref);
  cycle.tasks[0]!.dependencies = ['verify-export'];
  await assert.rejects(assemble(cycle), /wrong_task_parent_or_invalid_dag/);

  const missingCheck = successorDraft(ref);
  missingCheck.tasks[1]!.checks = ['outside-catalog'];
  await assert.rejects(assemble(missingCheck), /unmeasurable_plan_dod/);
});
