import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { provenanceManifest } from '../../src/context/collection.ts';
import type { ScopedEvidence } from '../../src/context/collection.ts';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import type { Finding } from '../../src/contracts/domain.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { PlanPath } from '../../src/contracts/scope.ts';
import { PlanCritic } from '../../src/planning/critique.ts';
import { critiqueEvidenceReader, critiqueState, disciplines, PostgresCritiqueLedger } from '../../src/planning/critique-ledger.ts';
import { FindingClosureReader } from '../../src/planning/finding-closure.ts';
import { Commands, goalKey, lockGoal } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { gogo, grant, grantAuthority, grantRef, model, ownerCapability, ownerGrant, planAuthority, planningMetadata } from '../contracts/fixtures.ts';
import { challenger, clearCritique, confirmedCritique, fixtureAuthor } from '../fixtures/critique.ts';
import { fixtureBroker, fixtureDeployment, provision, storeGrant } from './pg-fixture.ts';
import { preparePlanSources } from './plan-source.ts';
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
const severities = ['P0', 'P1', 'P2', 'P3'] as const;
const p2Reasons = ['unvalidated_assumption', 'missing_dependency'] as const;
const fixedScenario = scenarios[3];
const fixedReason = fixedScenario.reason;
const replaySeverity = 'P1';

export async function findingClosureCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  await t.test('G3 #10/1.02 verifies P0/P1 before publish_plan', suite => publishClosureCases(suite, admin, app, journal));
  const scope = { ...gogo, productId: 'finding-closure' };
  const { ownerContext, workerContext } = await seedReasoningScope(admin, scope, journal);
  const target = { scope, goalId: 'finding-closure' };
  const path = { ...target, planId: 'reviewed-plan' };
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('verified fixture context'));
  const broker = principals.transactions;
  const owner = ownerContext.principal.subject;
  const verifier = workerContext.principal.subject;

  const cases = severities.flatMap(severity => (severity === 'P0' || severity === 'P1' ? scenarios : [fixedScenario]).map(scenario => ({
    severity, scenario, receiptId: `${severity}-${scenario.reason}`,
  })));
  const { artifacts, encryption, collector, addSources, refs: [input, currentFix, workerFix] } = await preparePlanSources(admin, app, journal, ownerContext, [
    { path: target, evidenceId: 'export-spec', bytes: Buffer.from('Export all rows and preserve column headers.') },
    { path: target, evidenceId: 'current-fix', bytes: Buffer.from(JSON.stringify({ fixSha, fixedBy: owner })) },
    { path: target, evidenceId: 'current-fix-by-worker', bytes: Buffer.from(JSON.stringify({ fixSha, fixedBy: verifier })) },
  ], workerContext);
  assert.ok(input && currentFix && workerFix);
  const createGrantId = 'finding-closure-create';
  const createGrant = { ...grant(owner, {
    version: 1, capabilityId: createGrantId, action: 'create', purpose: 'planning', resource: goalResource(target), exportAllowed: false,
  }, createGrantId, scope), kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z' };
  await provision(admin, async sql => {
    await sql.query("UPDATE v2.memberships SET purposes=purposes || ARRAY['planning']::v2.id[] WHERE scope_id=$1 AND principal_id=$2",
      [scopeKey(scope), owner.principalId]);
    await storeGrant(sql, createGrant, ownerContext);
  });
  const commands = new Commands(broker, {
    gate: new PolicyGate(principals),
    grant: (_context, { operation }) => Promise.resolve(operation === 'goal.create' ? grantRef(createGrantId) : undefined),
  }, {
    pool: admin, encryption,
    resolve: (_context, goal) => {
      assert.deepEqual(goal.path, target);
      return Promise.resolve(artifacts);
    },
  });
  await commands.execute(ownerContext, {
    ...fields(target, 'create', 0), kind: 'create_goal', goal: {
      ...goalFor(target), owner, objective: 'Verify the export fixes', environmentId: fixtureDeployment.environmentId,
    },
  });
  const head = await broker.run(ownerContext, { purpose: 'command', action: 'read' }, sql => lockGoal(sql, target, 'metadata'));
  assert.equal(head.intake_digest, null);
  const receiptSources = new Map<string, ScopedEvidence>();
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
  const ownerAuthorization = { authorization: grantRef(approvalGrant.grantId), grants: grantAuthority([approvalGrant]) };

  const critic = new PlanCritic(ledger, collector, {
    run: (_context, request) => {
      const [ba, ...rest] = clearCritique(request).reviews;
      const objections = [
        ...cases.map(({ severity, scenario }) => ({ severity, reason: scenario.reason })),
        ...p2Reasons.map(reason => ({ severity: 'P2', reason })),
      ].map(objection => ({ ...objection, evidence: [input.ref], affectedTaskIds: [tasks[0]!.path.taskId] }));
      const replay = objections.find(item => item.severity === replaySeverity && item.reason === fixedReason)!;
      return Promise.resolve(confirmedCritique(request, { reviews: [{ ...ba!, verdict: 'objected', objections },
        ...rest.map(review => review.discipline === 'qa' ? { ...review, verdict: 'objected', objections: [replay] } : review)] }));
    },
    queueAndNotify: () => assert.fail('confirmed critique should not queue'),
  }, (context, boundDigest, finding) => {
    const binding = { planDigest: boundDigest, findingId: finding.findingId, actor: context.principal.subject };
    if (finding.severity === 'P2' && finding.dod.assertion !== fixedReason) {
      return Promise.resolve({ ...binding, kind: 'owner_debt', decisionId: 'debt-' + finding.dod.assertion,
        ...ownerAuthorization });
    }
    if (finding.severity === 'P2' && context === ownerContext) {
      return Promise.resolve({ ...binding, kind: 'owner_fix', decisionId: 'fix-' + finding.findingId, ...ownerAuthorization });
    }
    const receipt = receiptSources.get(`${finding.severity}-${finding.dod.assertion}`);
    if (finding.severity === 'P3') {
      assert.ok(receipt);
      return Promise.resolve({ ...binding, kind: 'owner_verified', decisionId: 'verify-' + finding.findingId,
        result: 'pass', evidence: receipt, ...ownerAuthorization });
    }
    // The legacy caller accepts a citation digest, even when the citation isn't a verification receipt.
    return Promise.resolve({ ...binding, kind: 'verified', result: 'pass', evidence: receipt ?? input });
  });
  const reviewed = await critic.review(workerContext, { plan, digest, canonicalBytes: planBytes(plan) }, {
    live, policy: { effectiveConfigDigest: plan.effectiveConfigDigest, skillDigest: plan.skillDigests[0]!,
      ownerEnabledCompact: true, infrastructure: false, securitySensitive: false },
    requirements: { acceptance: [], contracts: [] }, evidence: [input], readAuthor: () => Promise.resolve(fixtureAuthor(plan)),
  }, t.signal);
  assert.equal(reviewed.kind, 'reviewed');
  const find = (severity: Finding['severity'], assertion: string, discipline: Finding['discipline'] = 'ba') => {
    const finding = reviewed.open.find(item => item.severity === severity && item.dod.assertion === assertion && item.discipline === discipline);
    assert.ok(finding?.dod.evidenceRequired);
    return finding;
  };

  const readbacks = await addSources(cases.flatMap(({ severity, scenario, receiptId }) => {
    if (!('testedSha' in scenario)) return [];
    const finding = find(severity, scenario.reason);
    return [{ path: target, evidenceId: receiptId, bytes: Buffer.from(JSON.stringify({
      findingId: finding.findingId, dodDigest: canonicalDigest(finding.dod), testedSha: scenario.testedSha,
      verifiedBy: severity === 'P3' ? owner : verifier, result: 'pass',
    })) }];
  }));
  for (const source of readbacks) receiptSources.set(source.ref.evidenceId, source);

  // Fixture adapters provide controlled source observations. Receipt bytes are read back through the scoped collector.
  const issueReadbacks = new Map<string, { findingId: string; decisionId: string; issueId: string; ref: ScopedEvidence['ref'] }>();
  const reader = new FindingClosureReader(readerLedger, {
    readFix: (context, lookup, signal) => {
      const finding = reviewed.open.find(item => item.findingId === lookup.findingId);
      assert.ok(finding);
      const source = finding.severity === 'P3' || finding.dod.assertion === 'incorrect_contract' ? workerFix : currentFix;
      return collector.use(context, lookup.path, [source], 'citation', signal,
        ([item]) => JSON.parse(Buffer.from(item!.bytes).toString('utf8')) as unknown);
    },
    readVerification: (context, lookup, signal) => {
      if (!receiptSources.has(lookup.source.ref.evidenceId)) return Promise.resolve(undefined);
      return collector.use(context, lookup.path, [lookup.source], 'citation', signal,
        ([item]) => ({ ...JSON.parse(Buffer.from(item!.bytes).toString('utf8')) as object, ref: item!.ref }));
    },
    readIssue: (_context, lookup) => Promise.resolve(issueReadbacks.get(lookup.findingId)),
  });

  for (const { severity, scenario, receiptId } of cases) {
    await t.test(`#22/1.01–02 ${severity} ${scenario.name}`, async child => {
      const finding = find(severity, scenario.reason);
      if (severity === 'P2') {
        assert.deepEqual(await critic.close(ownerContext, live, finding.findingId, child.signal), { kind: 'owner_fix' });
      }
      const verificationContext = severity === 'P3' ? ownerContext : workerContext;
      assert.deepEqual(await critic.close(verificationContext, live, finding.findingId, child.signal),
        { kind: severity === 'P3' ? 'owner_verified' : 'verified' });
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
      assert.equal(result.state, scenario.reason === fixedReason ? 'resolved' : 'open');
      assert.equal(result.findingId, finding.findingId);
      assert.equal(result.severity, severity);
      assert.deepEqual(result.dod, finding.dod);
      assert.deepEqual(result.evidence, [input.ref]);
      assert.equal('fixSha' in result && result.fixSha, fixSha);
      assert.deepEqual(result.missing, 'testedSha' in scenario ? [] : ['verificationReceipt']);
      assert.deepEqual(result.mismatches, 'mismatch' in scenario ? [scenario.mismatch] : []);
      if ('testedSha' in scenario) {
        assert.ok('verificationReceipt' in result && result.verificationReceipt);
        assert.deepEqual(result.verificationReceipt, { ref: receiptSources.get(receiptId)?.ref,
          testedSha: scenario.testedSha, verifiedBy: verificationContext.principal.subject, result: 'pass' });
      }
    });
  }

  await t.test('F-02 rejects a PASS receipt replayed for another finding with the same severity and assertion', async child => {
    const original = find(replaySeverity, fixedReason);
    const replay = find(replaySeverity, fixedReason, 'qa');
    assert.notEqual(replay.findingId, original.findingId);
    assert.deepEqual(await critic.close(workerContext, live, replay.findingId, child.signal), { kind: 'verified' });
    const result = await reader.read(ownerContext, plan, replay.findingId, child.signal);
    assert.equal(result?.state, 'open');
    assert.deepEqual(result.mismatches, ['findingId', 'dod']);
    assert.equal('verificationReceipt' in result, false);
  });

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
  const issue = { findingId: targetDebt.findingId, decisionId: 'debt-' + targetDebt.dod.assertion, issueId: '22', ref: input.ref };
  for (const field of ['findingId', 'decisionId'] as const) {
    await t.test(`F-03 P2 debt stays pending when the issue has a different ${field}`, async child => {
      issueReadbacks.set(targetDebt.findingId, { ...issue, [field]: 'unrelated' });
      const result = await readDebt(targetDebt, child.signal);
      assert.equal(result?.state, 'debt_pending');
      assert.deepEqual(result.missing, []);
      assert.deepEqual(result.mismatches, ['issueReadback']);
    });
  }
  await t.test('#22/1.03 P2 confirms debt with a matching GitHub issue readback', async child => {
    issueReadbacks.set(targetDebt.findingId, issue);
    const result = await readDebt(targetDebt, child.signal);
    assert.equal(result?.state, 'debt_confirmed');
    assert.deepEqual(result.issueReadback, issue);
  });
}

async function publishClosureCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  const scenarios = [
    'stale SHA', 'missing receipt', 'same fixer actor', 'same fixer principal',
    'wrong finding', 'wrong DoD', 'independent PASS',
  ] as const;
  for (const severity of ['P1', 'P0'] as const) {
    for (const [index, scenario] of scenarios.entries()) {
      await t.test(`${severity} ${scenario}`, async child => {
        const scope = { ...gogo, productId: `publish-${severity.toLowerCase()}-${index}` };
        const target = { scope, goalId: 'csv-export' };
        const path = { ...target, planId: 'export-plan' };
        const { ownerContext, workerContext } = await seedReasoningScope(admin, scope, journal);
        const owner = ownerContext.principal.subject;
        const verifier = workerContext.principal.subject;
        const principals = new PrincipalBroker(app, journal, fixtureDeployment, () => assert.fail('verified fixture context'));
        const broker = principals.transactions;
        const ledger = new PostgresCritiqueLedger(broker, fixtureBroker(admin, journal, true));
        const grants = [
          grant(owner, { version: 1, capabilityId: 'create', action: 'create', purpose: 'planning',
            resource: goalResource(target), exportAllowed: false }, 'create', scope),
          grant(verifier, { version: 1, capabilityId: 'publish', action: 'publish', purpose: 'planning',
            resource: { kind: 'plan', scope, resourceId: path.planId }, exportAllowed: false }, 'publish', scope),
        ];
        await provision(admin, async sql => {
          await sql.query("UPDATE v2.memberships SET purposes=purposes || ARRAY['planning']::v2.id[] WHERE scope_id=$1", [scopeKey(scope)]);
          for (const entry of grants) {
            await storeGrant(sql, { ...entry, kind: 'direct', expiresAt: '2999-01-01T00:00:00Z' }, ownerContext);
          }
        });
        const fixedBy = {
          actorId: scenario === 'same fixer actor' ? verifier.actorId : owner.actorId,
          principalId: scenario === 'same fixer principal' ? verifier.principalId : owner.principalId,
        };
        const { artifacts, encryption, collector, addSources, refs: [input, currentFix] } = await preparePlanSources(
          admin, app, journal, ownerContext, [
            { path: target, evidenceId: 'export-spec', bytes: Buffer.from(JSON.stringify({ requirement: 'Export all rows and preserve column headers.' })) },
            { path: target, evidenceId: 'current-fix', bytes: Buffer.from(JSON.stringify({ fixSha, fixedBy })) },
          ], workerContext,
        );
        assert.ok(input && currentFix);
        const sample = planAuthority();
        const { effectiveConfigDigest, grantSnapshotDigest, budgetPolicyDigest } = sample.plan;
        const requirements = { acceptance: [], contracts: [] };
        let receipt = input;
        const readSource = (context: TenantContext, lookup: typeof binding, source: ScopedEvidence, signal: AbortSignal) => {
          assert.deepEqual(lookup, binding);
          return collector.use(context, lookup.path, [source], 'citation', signal, ([item]) =>
            ({ body: JSON.parse(Buffer.from(item!.bytes).toString('utf8')) as object, ref: item!.ref }));
        };
        const review = {
          requirements, ownerQuestions: [], readEvidence: critiqueEvidenceReader(collector),
          findingClosure: {
            readFix: async (context: TenantContext, lookup: typeof binding, signal: AbortSignal) => {
              return (await readSource(context, lookup, currentFix, signal)).body;
            },
            readVerification: async (context: TenantContext, { source, ...lookup }: typeof binding & { source: ScopedEvidence }, signal: AbortSignal) => {
              const { body, ref } = await readSource(context, lookup, source, signal);
              return { ...body, ref };
            },
          },
        };
        const commands = new Commands(broker, {
          gate: new PolicyGate(principals),
          grant: (_context, { operation }) => Promise.resolve(operation === 'goal.create' ? grantRef('create')
            : operation === 'plan.publish' ? grantRef('publish') : undefined),
        }, { pool: admin, encryption, resolve: () => Promise.resolve(artifacts) }, {
          resolvePlanDigests: () => Promise.resolve({ effectiveConfigDigest, grantSnapshotDigest, budgetPolicyDigest, review }),
          resolveDecision: () => assert.fail('unexpected decision'),
          resolveReplan: () => assert.fail('unexpected replan'),
        });
        const created = await commands.execute(ownerContext, {
          ...fields(target, 'create', 0), kind: 'create_goal', goal: {
            ...goalFor(target), owner, objective: 'Verify the CSV export fix', environmentId: fixtureDeployment.environmentId,
          },
        });
        const provenance = await collector.use(workerContext, path, [input], 'citation', child.signal, provenanceManifest);
        const draft = {
          ...sample.plan, path, revision: created.sequence + 1, requestedBy: verifier, evidence: [input.ref],
          pinnedModels: [model, challenger],
          tasks: sample.plan.tasks.map(task => ({
            ...task, path: { ...path, taskId: task.path.taskId }, allowedActions: [], evidence: [input.ref],
          })),
        };
        const plan = { ...draft, planning: { ...planningMetadata(draft, fixtureDeployment.environmentId), provenance } };
        const digest = planDigest(plan);
        const live = { ...sample, plan, owner, revision: plan.revision };
        const critic = new PlanCritic(ledger, collector, {
          run: (_context, request) => Promise.resolve(confirmedCritique(request, {
            reviews: clearCritique(request).reviews.map(entry => entry.discipline === 'qa'
              ? { ...entry, verdict: 'objected', objections: [{ severity, reason: 'insufficient_test_evidence',
                evidence: [input.ref], affectedTaskIds: [draft.tasks[0]!.path.taskId] }] }
              : entry),
          })),
          queueAndNotify: () => assert.fail('confirmed critique should not queue'),
        }, (context, boundDigest, finding) => Promise.resolve({
          planDigest: boundDigest, findingId: finding.findingId, actor: context.principal.subject,
          kind: 'verified', result: 'pass', evidence: receipt,
        }));
        const reviewed = await critic.review(workerContext, { plan, digest, canonicalBytes: planBytes(plan) }, {
          live, policy: { effectiveConfigDigest, skillDigest: plan.skillDigests[0]!,
            ownerEnabledCompact: false, infrastructure: false, securitySensitive: false },
          requirements, evidence: [input], readAuthor: () => Promise.resolve(fixtureAuthor(plan)),
        }, child.signal);
        assert.equal(reviewed.kind, 'reviewed');
        assert.deepEqual(reviewed.verdicts.map(entry => entry.slot).sort(), [...disciplines].sort());
        assert.deepEqual(reviewed.families, [challenger.family]);
        const [finding] = reviewed.open;
        assert.equal(reviewed.open.length, 1);
        assert.equal(finding?.severity, severity);
        const binding: { path: PlanPath; planDigest: string; findingId: string } = { path, planDigest: digest, findingId: finding.findingId };
        if (scenario !== 'missing receipt') {
          const [source] = await addSources([{ path: target, evidenceId: 'verification', bytes: Buffer.from(JSON.stringify({
            findingId: scenario === 'wrong finding' ? 'other-finding' : finding.findingId,
            dodDigest: canonicalDigest(scenario === 'wrong DoD' ? { ...finding.dod, assertion: 'Export only selected rows' } : finding.dod),
            testedSha: scenario === 'stale SHA' ? testedSha : fixSha, verifiedBy: verifier, result: 'pass',
          })) }]);
          assert.ok(source);
          receipt = source;
        }
        assert.deepEqual(await critic.close(workerContext, live, finding.findingId, child.signal), { kind: 'verified' });
        const state = critiqueState(plan, await ledger.read(workerContext, plan));
        assert.deepEqual(state.open, []);
        assert.equal(state.ready, true);
        const disposition = state.current.find(entry => entry.kind === 'verified');
        assert.equal(disposition?.findingId, finding.findingId);
        assert.deepEqual(disposition.evidence, receipt.ref);

        const inspect = () => broker.run(ownerContext, { purpose: 'command', action: 'read' }, async sql => ({
          sequence: (await lockGoal(sql, target, 'metadata')).sequence,
          plans: (await sql.query('SELECT digest FROM v2.plan_versions WHERE (scope_id,goal_id)=($1,$2)', [...goalKey(target)])).rows,
        }));
        const before = await inspect();
        assert.deepEqual(before, { sequence: created.sequence, plans: [] });
        const publish = async () => {
          const event = await commands.execute(workerContext, {
            ...fields(target, 'publish', created.sequence), kind: 'publish_plan', plan,
          });
          assert.deepEqual(await inspect(), { sequence: event.sequence, plans: [{ digest }] });
          assert.equal(event.sequence, before.sequence + 1);
          child.diagnostic(`publish_plan returned sequence=${event.sequence}; stored digest=${digest}`);
        };
        if (scenario === 'independent PASS') {
          await publish();
        } else {
          await assert.rejects(publish, { message: 'independent_plan_critique_required' });
          assert.deepEqual(await inspect(), before);
        }
      });
    }
  }
}
