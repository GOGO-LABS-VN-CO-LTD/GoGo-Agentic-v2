import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { provenanceManifest } from '../../src/context/collection.ts';
import type { ScopedEvidence } from '../../src/context/collection.ts';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import type { Finding } from '../../src/contracts/domain.ts';
import { PlanCritic } from '../../src/planning/critique.ts';
import { critiqueState, PostgresCritiqueLedger } from '../../src/planning/critique-ledger.ts';
import { FindingClosureReader } from '../../src/planning/finding-closure.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { gogo, grantAuthority, grantRef, model, ownerCapability, ownerGrant, planAuthority, planningMetadata } from '../contracts/fixtures.ts';
import { challenger, clearCritique, confirmedCritique, fixtureAuthor } from '../fixtures/critique.ts';
import { LegacyCommandsFixture } from '../fixtures/legacy-ingress.ts';
import { fixtureBroker, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { provisionPlanSources } from './plan-source.ts';
import { seedReasoningScope } from './reasoning-fixture.ts';
import { fields, goalFor } from './temporal-fixture.ts';

const testedSha = 'a'.repeat(40);
const fixSha = 'b'.repeat(40);
const scenarios = [
  { reason: 'insufficient_test_evidence', name: 'stays open when verification tested SHA A and the fix is SHA B', testedSha, mismatch: 'testedSha' },
  { reason: 'missing_acceptance', name: 'stays open without a verification receipt' },
  { reason: 'incorrect_contract', name: 'stays open when the fixer verifies their own fix', testedSha: fixSha, mismatch: 'verifier' },
  { reason: 'unsafe_rollback', name: 'resolves with an independent PASS receipt for SHA B', testedSha: fixSha },
] as const;
const severities = ['P0', 'P1'] as const;
const p2Reasons = ['unvalidated_assumption', 'missing_dependency'] as const;

export async function findingClosureCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  const scope = { ...gogo, productId: 'finding-closure' };
  const { ownerContext, workerContext } = await seedReasoningScope(admin, scope, journal);
  const target = { scope, goalId: 'finding-closure' };
  const path = { ...target, planId: 'reviewed-plan' };
  const broker = fixtureBroker(app, journal);
  const owner = ownerContext.principal.subject;
  const verifier = workerContext.principal.subject;
  await new LegacyCommandsFixture(broker).execute(ownerContext, {
    ...fields(target, 'create', 0), kind: 'create_goal', goal: {
      ...goalFor(target), owner, objective: 'Verify the export fixes', environmentId: fixtureDeployment.environmentId,
    },
  });

  const cases = severities.flatMap(severity => scenarios.map(scenario => ({
    severity, scenario, receiptId: `${severity}-${scenario.reason}`,
  })));
  const { collector, refs: [input, currentFix, selfVerifiedFix, ...readbacks] } = await provisionPlanSources(admin, app, journal, ownerContext, [
    { path: target, evidenceId: 'export-spec', bytes: Buffer.from('Export all rows and preserve column headers.') },
    { path: target, evidenceId: 'current-fix', bytes: Buffer.from(JSON.stringify({ fixSha, fixedBy: owner })) },
    { path: target, evidenceId: 'current-fix-by-verifier', bytes: Buffer.from(JSON.stringify({ fixSha, fixedBy: verifier })) },
    ...cases.flatMap(({ severity, scenario, receiptId }) => 'testedSha' in scenario ? [{
      path: target, evidenceId: receiptId, bytes: Buffer.from(JSON.stringify({
        severity, assertion: scenario.reason, testedSha: scenario.testedSha, verifiedBy: verifier, result: 'pass',
      })),
    }] : []),
  ], workerContext);
  assert.ok(input && currentFix && selfVerifiedFix);
  const receiptSources = new Map(readbacks.map(source => [source.ref.evidenceId, source]));
  const provenance = await collector.use(workerContext, target, [input], 'export', t.signal, provenanceManifest);
  const sample = planAuthority();
  const tasks = sample.plan.tasks.map(task => ({
    ...task, path: { ...path, taskId: task.path.taskId }, allowedActions: [], evidence: [input.ref],
  }));
  const plan = {
    ...sample.plan, path, requestedBy: owner, tasks, evidence: [input.ref], pinnedModels: [model, challenger],
    planning: { ...planningMetadata({ requestedBy: owner, tasks, evidence: [input.ref] }, fixtureDeployment.environmentId), provenance },
  };
  const digest = planDigest(plan);
  const live = { ...sample, plan, owner, revision: plan.revision };
  const ledger = new PostgresCritiqueLedger(broker, fixtureBroker(admin, journal, true));
  const readerLedger = new PostgresCritiqueLedger(broker);
  const approvalGrant = { ...ownerGrant, kind: 'direct' as const, granteeScope: scope, expiresAt: '2999-01-01T00:00:00Z',
    capability: { ...ownerCapability, purpose: 'command', resource: { ...ownerCapability.resource, ...path, resourceId: path.planId } } };
  await provision(admin, sql => storeGrant(sql, approvalGrant, ownerContext));

  const critic = new PlanCritic(ledger, collector, {
    run: (_context, request) => {
      const [ba, ...rest] = clearCritique(request).reviews;
      const objections = [
        ...cases.map(({ severity, scenario }) => ({ severity, reason: scenario.reason })),
        ...p2Reasons.map(reason => ({ severity: 'P2', reason })),
      ].map(objection => ({ ...objection, evidence: [input.ref], affectedTaskIds: [tasks[0]!.path.taskId] }));
      return Promise.resolve(confirmedCritique(request, { reviews: [{ ...ba!, verdict: 'objected', objections }, ...rest] }));
    },
    queueAndNotify: () => assert.fail('confirmed critique should not queue'),
  }, (context, boundDigest, finding) => {
    const binding = { planDigest: boundDigest, findingId: finding.findingId, actor: context.principal.subject };
    if (finding.severity === 'P2') {
      return Promise.resolve({ ...binding, kind: 'owner_debt', decisionId: 'debt-' + finding.dod.assertion,
        authorization: grantRef(approvalGrant.grantId), grants: grantAuthority([approvalGrant]) });
    }
    const receipt = receiptSources.get(`${finding.severity}-${finding.dod.assertion}`);
    // The legacy caller accepts a citation digest, even when the citation isn't a verification receipt.
    return Promise.resolve({ ...binding, kind: 'verified', result: 'pass', evidence: receipt ?? input });
  });
  const reviewed = await critic.review(workerContext, { plan, digest, canonicalBytes: planBytes(plan) }, {
    live, policy: { effectiveConfigDigest: plan.effectiveConfigDigest, skillDigest: plan.skillDigests[0]!,
      ownerEnabledCompact: true, infrastructure: false, securitySensitive: false },
    requirements: { acceptance: [], contracts: [] }, evidence: [input], readAuthor: () => Promise.resolve(fixtureAuthor(plan)),
  }, t.signal);
  assert.equal(reviewed.kind, 'reviewed');
  const find = (severity: Finding['severity'], assertion: string) => {
    const finding = reviewed.open.find(item => item.severity === severity && item.dod.assertion === assertion);
    assert.ok(finding?.dod.evidenceRequired);
    return finding;
  };

  // Fixture adapters provide controlled source observations. Receipt bytes are read back through the scoped collector.
  const readReceipt = (context: typeof ownerContext, source: ScopedEvidence, signal: AbortSignal) =>
    collector.use(context, target, [source], 'citation', signal, ([item]) => JSON.parse(Buffer.from(item!.bytes).toString('utf8')) as {
      severity: Finding['severity']; assertion: string; testedSha: string; verifiedBy: Finding['objector']; result: string;
    });
  const reader = new FindingClosureReader(readerLedger, {
    readFix: (context, lookup, signal) => {
      const finding = reviewed.open.find(item => item.findingId === lookup.findingId);
      assert.ok(finding);
      const source = finding.dod.assertion === 'incorrect_contract' ? selfVerifiedFix : currentFix;
      return collector.use(context, lookup.path, [source], 'citation', signal,
        ([item]) => JSON.parse(Buffer.from(item!.bytes).toString('utf8')) as unknown);
    },
    readVerification: async (context, lookup, signal) => {
      if (!receiptSources.has(lookup.source.ref.evidenceId)) return undefined;
      const { severity, assertion, ...receipt } = await readReceipt(context, lookup.source, signal);
      const binding = find(severity, assertion);
      return { ...receipt, ref: lookup.source.ref, findingId: binding.findingId, dodDigest: canonicalDigest(binding.dod) };
    },
  });

  for (const { severity, scenario, receiptId } of cases) {
    await t.test(`#22/1.01–02 ${severity} ${scenario.name}`, async child => {
      const finding = find(severity, scenario.reason);
      assert.deepEqual(await critic.close(workerContext, live, finding.findingId, child.signal), { kind: 'verified' });
      if (scenario.reason === 'insufficient_test_evidence') {
        const records = await readerLedger.read(ownerContext, plan);
        const disposition = records.find(({ entry }) => entry.kind === 'verified' && entry.findingId === finding.findingId);
        assert.ok(disposition?.entry.kind === 'verified');
        assert.equal(disposition.planDigest, digest);
        assert.deepEqual(disposition.entry.evidence, receiptSources.get(receiptId)?.ref);
        assert.equal(critiqueState(plan, records).open.some(item => item.findingId === finding.findingId), false);
      }
      const result = await reader.read(ownerContext, plan, finding.findingId, child.signal);
      assert.ok(result);
      assert.equal(result.findingId, finding.findingId);
      assert.equal(result.severity, severity);
      assert.deepEqual(result.dod, finding.dod);
      assert.deepEqual(result.evidence, [input.ref]);
      assert.equal('fixSha' in result && result.fixSha, fixSha);
      assert.deepEqual(result.missing, 'testedSha' in scenario ? [] : ['verificationReceipt']);
      assert.deepEqual(result.mismatches, 'mismatch' in scenario ? [scenario.mismatch] : []);
      assert.equal(result.state, scenario.reason === 'unsafe_rollback' ? 'resolved' : 'open');
      if ('testedSha' in scenario) {
        assert.ok('verificationReceipt' in result && result.verificationReceipt);
        assert.deepEqual(result.verificationReceipt, { ref: receiptSources.get(receiptId)?.ref,
          testedSha: scenario.testedSha, verifiedBy: verifier, result: 'pass' });
      }
    });
  }

  const readDebt = (finding: Finding, signal: AbortSignal) => reader.read(ownerContext, plan, finding.findingId, signal);
  const targetDebt = find('P2', p2Reasons[0]);
  await t.test('#22/1.03 P2 stays open without an Owner debt decision', async child => {
    const result = await readDebt(targetDebt, child.signal);
    assert.equal(result?.state, 'open');
    assert.deepEqual(result.missing, ['ownerDebtDecision']);
  });
  await t.test('#22/1.03 P2 stays open when the Owner decision belongs to another finding', async child => {
    const otherDebt = find('P2', p2Reasons[1]);
    assert.deepEqual(await critic.close(ownerContext, live, otherDebt.findingId, child.signal), { kind: 'owner_debt' });
    const other = await readDebt(otherDebt, child.signal);
    assert.equal(other?.state, 'debt_pending');
    assert.equal(other.decisionId, 'debt-' + otherDebt.dod.assertion);
    const result = await readDebt(targetDebt, child.signal);
    assert.equal(result?.state, 'open');
    assert.deepEqual(result.missing, ['ownerDebtDecision']);
  });
  await t.test('#22/1.03 P2 debt stays pending without a matching GitHub issue readback', async child => {
    assert.deepEqual(await critic.close(ownerContext, live, targetDebt.findingId, child.signal), { kind: 'owner_debt' });
    const result = await readDebt(targetDebt, child.signal);
    assert.equal(result?.state, 'debt_pending');
    assert.equal(result.decisionId, 'debt-' + targetDebt.dod.assertion);
    assert.deepEqual(result.missing, ['issueReadback']);
  });
}
