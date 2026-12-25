import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { integrationShards, v2UnitShard, v2UnitShards, v2Shards } from '../../tools/ci-shards.ts';
import { findCiReceipt } from '../../tools/find-ci-receipt.ts';
import { failureReceiptSchema, gateCommand, hash, policyPath, policySchema, rosterDigest, schemaVersion, selectRoster } from '../../tools/trusted-admission/contract.ts';
import type { Context, Evidence, RequestManifest, ResultManifest } from '../../tools/trusted-admission/contract.ts';
import { guestResult, observeSuite } from '../../tools/trusted-admission/gate.ts';
import { critiqueASlot, critiqueBSlot, dispatchPlannerSlot, pilotNamesFor, pilotReportsFor, pilotSlots, pilotTap, transitionCloseSlot } from './temporal-tap-fixtures.ts';
import { unitTap } from './unit-tap-fixtures.ts';
import { verifyReceipt } from '../../tools/trusted-admission/verify.ts';

const root = resolve(import.meta.dirname, '../..');
const baseline = process.env.TA_FIXTURE_BASELINE === '1';
const sha = (digit: string) => digit.repeat(40);
const digest = (digit: string) => digit.repeat(64);

function fixture(scope: Context['binding']['scope'] = 'full', policy = policySchema.parse(
  JSON.parse(readFileSync(join(root, policyPath), 'utf8')),
)) {
  const roster = selectRoster(policy, scope);
  const binding: Context['binding'] = {
    repositoryId: 900, pullRequest: 82, target: 'develop', baseSha: sha('1'), mergeBaseSha: sha('2'),
    candidateSha: sha('3'), policySha: sha('4'), policyVersion: policy.version, policyDigest: digest('5'),
    targetDigest: digest('5'), proposedDigest: digest('5'), policyChanged: false,
    scope, rosterDigest: rosterDigest(roster),
  };
  const controller = { runId: 200, attempt: 2, workflow: {
    id: 40, path: '.github/workflows/controller.yml', ref: 'refs/heads/develop', revision: sha('4'), blob: sha('a'),
  } };
  const executor = { runId: 201, attempt: 3, workflow: {
    id: 41, path: '.github/workflows/ci.yml', ref: 'refs/heads/develop', revision: sha('4'), blob: sha('b'),
  } };
  const slots = Object.fromEntries(roster.map(({ slot }, index) => [slot, { jobId: 1000 + index, gateStep: 4 }]));
  const context: Context = {
    binding: structuredClone(binding), policy, controller: structuredClone(controller),
    executor: structuredClone(executor), slots,
  };
  const request: RequestManifest = {
    schemaVersion, binding, roster: structuredClone(roster),
    controller: { runId: controller.runId, attempt: controller.attempt }, nonce: digest('6'),
  };
  const payload = (record: RequestManifest | ResultManifest, artifact: Omit<Evidence['request']['artifact'], 'contentDigest'>) => {
    const text = JSON.stringify(record);
    return { artifact: { ...artifact, contentDigest: hash(text) }, text };
  };
  const requestPayload = payload(request, { ...request.controller, artifactId: 500 });
  const executorAttempt = { runId: executor.runId, attempt: executor.attempt };
  const result: ResultManifest = {
    schemaVersion, controllerArtifact: requestPayload.artifact, nonce: request.nonce, executor: executorAttempt,
    proofs: roster.map((gate, index) => {
      const unit = v2UnitShard(gate.slot);
      const pilot = pilotNamesFor(gate.slot);
      const tap = unit && gate.kind === 'tap'
        ? unitTap({ ...unit, skipped: gate.skipped ?? unit.skipped, conditionalCases: gate.conditionalCases ?? unit.conditionalCases })
        : pilot ? pilotTap(pilot) : undefined;
      return {
        ...executorAttempt, slot: gate.slot, jobId: 1000 + index, gateStep: 4, gateVersion: policy.gateVersion,
        inputDigest: requestPayload.artifact.contentDigest, measuredSha: binding.candidateSha,
        executed: true, exitCode: 0, gateConclusion: 'success',
        observation: gate.kind === 'check' ? { kind: 'check', script: gateCommand(gate, roster), checkPassed: true, buildPassed: true } :
          tap !== undefined
            ? guestResult(binding.candidateSha, gate, `admission-v1 ${binding.candidateSha} 0\n`, tap)
            : {
              kind: 'tap', script: gate.script, title: gate.title, minimum: gate.minimum,
              suiteCount: 1, suitePassed: true,
              tests: gate.minimum + 2, directPassed: gate.minimum,
              failed: 0, skipped: 0, todo: 0,
              ...(gate.requiredCase ? { requiredCase: gate.requiredCase } : {}),
              ...(gate.requiredCases && { requiredCases: gate.requiredCases }),
            },
      };
    }),
  };
  const successfulRun = { repositoryId: binding.repositoryId, status: 'completed', conclusion: 'success' };
  const jobs = result.proofs.map(proof => ({
    id: proof.jobId, ...executorAttempt, status: 'completed', conclusion: 'success',
    steps: [{ number: 3, status: 'completed', conclusion: 'success' },
      { number: proof.gateStep, status: 'completed', conclusion: 'success' }],
  }));
  const jobPages = Array.from({ length: Math.max(1, Math.ceil(jobs.length / 100)) }, (_, index) => ({
    ...executorAttempt, page: index + 1, totalCount: jobs.length, jobs: jobs.slice(index * 100, (index + 1) * 100),
  }));
  const evidence: Evidence = {
    controller: { ...controller, ...successfulRun, event: 'pull_request_target' },
    executor: { ...executor, ...successfulRun, event: 'workflow_run' },
    request: requestPayload, result: payload(result, { ...executorAttempt, artifactId: 501 }), jobPages,
  };
  function repackResult() {
    evidence.result = payload(result, evidence.result.artifact);
  }
  function repackRequest() {
    evidence.request = payload(request, evidence.request.artifact);
    result.controllerArtifact = evidence.request.artifact;
    for (const proof of result.proofs) proof.inputDigest = evidence.request.artifact.contentDigest;
    repackResult();
  }
  return { context, evidence, request, result, repackResult, repackRequest, jobs };
}

type Fixture = ReturnType<typeof fixture>;

function retainEvidenceJobs(f: Fixture, slots: readonly string[]) {
  f.result.proofs = f.result.proofs.filter(proof => slots.includes(proof.slot));
  const jobs = f.jobs.filter(job => f.result.proofs.some(proof => proof.jobId === job.id));
  const page = f.evidence.jobPages[0];
  assert.ok(page);
  page.jobs = jobs;
  page.totalCount = jobs.length;
  f.repackResult();
}

async function legacyLookup(f: Fixture, shard?: string): Promise<number | null> {
  const candidate = f.context.binding.candidateSha;
  const gate = [...v2Shards, ...integrationShards].find(entry => entry.name === shard)?.gate ?? 'Verify and build V2';
  // The fixture only projects display labels to the old API contract. Numeric
  // job/step bindings, checkout measurement and wrapper results are unavailable there.
  const mockFetch: typeof fetch = input => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.pathname.endsWith('/runs')) {
      return Promise.resolve(Response.json({ workflow_runs: [{
        id: f.evidence.executor.runId, run_attempt: f.evidence.executor.attempt, path: f.evidence.executor.workflow.path,
        head_sha: candidate, status: f.evidence.executor.status, conclusion: f.evidence.executor.conclusion,
        event: f.evidence.executor.event, workflow_id: f.evidence.executor.workflow.id,
      }] }));
    }
    assert.match(url.pathname, /\/attempts\/\d+\/jobs$/);
    const jobs = f.evidence.jobPages.flatMap(page => page.jobs).flatMap(job => {
      const proof = f.result.proofs.find(proof => proof.jobId === job.id && proof.slot === (shard ?? 'v2'));
      if (!proof) return [];
      return [{
        run_attempt: job.attempt, name: proof.slot, conclusion: job.conclusion,
        steps: job.steps.map(step => ({
          name: step.number === proof.gateStep ? `${gate} (${candidate})` : 'Setup',
          conclusion: step.conclusion,
        })),
      }];
    });
    return Promise.resolve(Response.json({ jobs }));
  };
  return findCiReceipt('https://api.example.invalid', 'example/fixture', 'fixture', candidate, mockFetch, shard);
}

async function expectDenied(t: TestContext, f: Fixture, reason: RegExp, shard?: string) {
  const evidence = `fixture=${hash(JSON.stringify(f.evidence))} candidate=${f.context.binding.candidateSha} executor=${f.evidence.executor.runId}/${f.evidence.executor.attempt}`;
  if (baseline) {
    const receipt = await legacyLookup(f, shard);
    t.diagnostic(`${evidence} legacyReceipt=${receipt}`);
    assert.equal(receipt, null, 'Safety assertion: legacy lookup must reject this fixture');
  } else {
    assert.throws(() => verifyReceipt(f.context, f.evidence), reason);
    t.diagnostic(`${evidence} verifier=denied`);
  }
}

void test('C4 rejects same-path workflow from another revision', async t => {
  const f = fixture();
  f.evidence.executor.workflow.revision = sha('f');
  await expectDenied(t, f, /producer/);
});

void test('C4 rejects a branch push claiming the requested candidate', async t => {
  const f = fixture();
  f.evidence.executor.event = 'push';
  await expectDenied(t, f, /producer/);
});

void test('C4 rejects a familiar display label with a stale measured checkout', async t => {
  const f = fixture();
  const proof = f.result.proofs[0];
  assert.ok(proof);
  proof.measuredSha = sha('f');
  f.repackResult();
  await expectDenied(t, f, /Execution proof binding mismatch/);
});

void test('C4 denies wrong repo, ID, ref, path, blob or latest attempt before considering success', () => {
  const changes: ((f: Fixture) => void)[] = [
    f => { f.evidence.controller.repositoryId++; },
    f => { f.evidence.controller.workflow.id++; },
    f => { f.evidence.executor.workflow.ref = 'refs/heads/master'; },
    f => { f.evidence.executor.workflow.ref = 'refs/tags/develop'; },
    f => { f.evidence.executor.workflow.path = '.github/workflows/other.yml'; },
    f => { f.evidence.executor.workflow.blob = sha('f'); },
    f => { f.evidence.executor.attempt++; f.evidence.executor.conclusion = 'failure'; },
    f => { f.evidence.executor.conclusion = 'failure'; },
  ];
  for (const change of changes) {
    const f = fixture();
    change(f);
    assert.throws(() => verifyReceipt(f.context, f.evidence), /producer|workflow.*ref/s);
  }
});

void test('C4 binds the current PR target/base, candidate, policy, roster and both artifacts', () => {
  const changes: ((f: Fixture) => void)[] = [
    f => { f.context.binding.pullRequest++; },
    f => { f.context.binding.target = 'master'; f.evidence.controller.event = 'workflow_dispatch'; },
    f => { f.context.binding.baseSha = sha('f'); },
    f => { f.context.binding.candidateSha = sha('f'); },
    f => { f.context.binding.policyDigest = digest('f'); },
    f => { f.context.binding.policySha = sha('f'); },
    f => { f.context.binding.rosterDigest = digest('f'); },
    f => { f.request.roster.pop(); f.repackRequest(); },
    f => { f.request.controller.attempt++; f.repackRequest(); },
    f => { f.result.nonce = digest('f'); f.repackResult(); },
    f => { f.result.controllerArtifact = { ...f.result.controllerArtifact, artifactId: 503 }; f.repackResult(); },
    f => { f.evidence.request.text += ' '; },
    f => { f.evidence.result.artifact.runId++; },
  ];
  for (const change of changes) {
    const f = fixture();
    change(f);
    assert.throws(() => verifyReceipt(f.context, f.evidence), /request|digest mismatch|policy or roster/i);
  }
});

void test('TA1-F-01 reviewed policy matches the integration shard registry', () => {
  const gates = fixture().context.policy.roster.filter(gate => gate.kind === 'tap');
  const shards = [...v2UnitShards, ...integrationShards];
  assert.deepEqual(gates.map(({ slot }) => slot), shards.map(({ name }) => name));
  for (const shard of shards) {
    if (shard.kind === 'launcher') continue;
    const { pilotCases, ...gate } = gates.find(({ slot }) => slot === shard.name)!;
    assert.deepEqual(pilotCases?.toSorted(), pilotNamesFor(shard.name)?.toSorted());
    assert.deepEqual(gate, {
      slot: shard.name, kind: 'tap', script: shard.script, title: shard.title, minimum: shard.minimum,
      ...(shard.kind === 'unit' ? { skipped: shard.skipped, conditionalCases: shard.conditionalCases } : {}),
      ...('requiredCase' in shard ? { requiredCase: shard.requiredCase } : {}),
      ...('requiredCases' in shard ? { requiredCases: shard.requiredCases } : {}),
    });
  }
});

void test('TA1-F-01 rejects a full run missing a PostgreSQL, Brain, lifecycle or pilot slot', t => {
  for (const missing of ['integration-postgres-a-entry', 'integration-postgres-a', 'integration-postgres-b-publication',
    'integration-postgres-b-publication-reconcile', 'integration-postgres-b-recovery', 'integration-postgres-b-recovery-resume',
    'integration-postgres-c', 'integration-temporal-brain',
    'integration-temporal-lifecycle', ...pilotSlots]) {
    const f = fixture();
    const successfulSlots = f.request.roster.filter(({ slot }) => slot !== missing).map(({ slot }) => slot);
    retainEvidenceJobs(f, successfulSlots);
    assert.deepEqual(f.result.proofs.map(({ slot }) => slot), successfulSlots);
    t.diagnostic(`missingSlot=${missing}`);
    assert.throws(() => verifyReceipt(f.context, f.evidence), /roster size/);

    const missingProof = fixture();
    missingProof.result.proofs = missingProof.result.proofs.filter(proof => proof.slot !== missing);
    missingProof.repackResult();
    assert.throws(() => verifyReceipt(missingProof.context, missingProof.evidence), /proof count/);
  }
});

void test('TA1-F-04 rejects a one-shard matrix accepted by the legacy integration aggregate', t => {
  const f = fixture();
  const matrix = integrationShards.filter(shard => shard.name === 'integration-postgres-a');
  assert.equal(matrix.length, 1);
  const slots = matrix.map(({ name }) => name);
  retainEvidenceJobs(f, ['v2', ...slots]);
  const jobs = f.evidence.jobPages.flatMap(page => page.jobs);
  assert.equal(jobs.length, 2);
  const integrationResult = slots.every(slot => {
    const proof = f.result.proofs.find(proof => proof.slot === slot);
    const job = jobs.find(({ id }) => id === proof?.jobId);
    return job?.status === 'completed' && job.conclusion === 'success';
  }) ? 'success' : 'failure';
  assert.equal(integrationResult, 'success');

  // Replay the Verify integration result step from ci.yml on develop (41dcfa7).
  const condition = '[[ "$INTEGRATION_RESULT" == success ||\n' +
    '   ( "$INTEGRATION_RESULT" == skipped && "$SKIPPED_BY_SCOPE" == true ) ]]';
  const legacy = spawnSync('bash', ['-c', condition], {
    env: { ...process.env, INTEGRATION_RESULT: integrationResult, SKIPPED_BY_SCOPE: 'false' }, encoding: 'utf8',
  });
  assert.ifError(legacy.error);
  t.diagnostic(`jobs=${hash(JSON.stringify(jobs))} matrix=${slots.join(',')} aggregateResult=${integrationResult} legacyStatus=${legacy.status}`);
  if (baseline) {
    assert.notEqual(legacy.status, 0, 'The legacy integration aggregate should reject an incomplete matrix');
    return;
  }
  assert.equal(legacy.status, 0, legacy.stderr);
  assert.throws(() => verifyReceipt(f.context, f.evidence), /roster size/);
  t.diagnostic('verifyReceipt rejected the same job evidence for roster size');
});

void test('M1 rejects missing v2, duplicate slot or job, extra slot, cancellation and mixed attempts', () => {
  const changes: ((f: Fixture) => void)[] = [
    f => { f.result.proofs.shift(); },
    f => { f.result.proofs[1] = { ...f.result.proofs[2]! }; },
    f => { f.result.proofs[1]!.jobId = f.result.proofs[2]!.jobId; },
    f => { f.result.proofs[1]!.slot = 'integration-extra'; },
    f => { f.result.proofs[1]!.attempt--; },
    f => { f.evidence.jobPages[0]!.jobs[1]!.conclusion = 'cancelled'; },
    f => { f.evidence.jobPages[0]!.jobs[1]!.conclusion = 'neutral'; },
    f => { f.evidence.jobPages[0]!.jobs[1]!.attempt--; },
    f => { f.evidence.jobPages[0]!.jobs[1]!.id = f.evidence.jobPages[0]!.jobs[0]!.id; },
  ];
  for (const change of changes) {
    const f = fixture();
    change(f);
    f.repackResult();
    assert.throws(() => verifyReceipt(f.context, f.evidence), /proof|job/i);
  }
});

void test('M1 pagination verifies all pages and rejects missing final pages or duplicate page numbers', () => {
  const policy = fixture().context.policy;
  for (let index = 0; index < 98; index++) {
    policy.roster.push({ slot: `integration-fixture-${index}`, kind: 'tap', script: 'test:fixture',
      title: 'Fixture suite', minimum: 1 });
  }
  const f = fixture('full', policy);
  assert.equal(verifyReceipt(f.context, f.evidence).verifiedJobs.length, policy.roster.length);
  const [first, second] = f.evidence.jobPages;
  assert.ok(first && second);
  assert.throws(() => verifyReceipt(f.context, { ...f.evidence, jobPages: [first] }), /pagination/);
  assert.throws(() => verifyReceipt(f.context, { ...f.evidence, jobPages: [first, { ...second, page: 1 }] }), /job pages/);
});

void test('M2 rejects a successful display step without the policy minimum', async t => {
  const f = fixture();
  const observation = f.result.proofs.find(proof => proof.slot === 'integration-postgres-a')?.observation;
  assert.ok(observation?.kind === 'tap');
  observation.directPassed = 41;
  f.repackResult();
  await expectDenied(t, f, /Suite observation/, 'integration-postgres-a');
});

void test('M2 requires the assigned job and step, actual execution, correct suite and combined launcher case', () => {
  const changes: ((f: Fixture) => void)[] = [
    f => { [f.result.proofs[1]!.jobId, f.result.proofs[2]!.jobId] = [f.result.proofs[2]!.jobId, f.result.proofs[1]!.jobId]; },
    f => { f.result.proofs[1]!.gateStep = 3; },
    f => { f.evidence.jobPages[0]!.jobs[1]!.steps.pop(); },
    f => { f.evidence.jobPages[0]!.jobs[1]!.steps[1]!.conclusion = 'skipped'; },
    f => { f.result.proofs[1]!.executed = false; },
    f => { f.result.proofs[1]!.exitCode = 1; },
    f => { f.result.proofs[1]!.gateConclusion = 'skipped'; },
    f => {
      const unit = v2UnitShards[1];
      const gate = f.request.roster.find(gate => gate.slot === unit.name);
      const proof = f.result.proofs.find(proof => proof.slot === unit.name);
      assert.ok(gate && proof);
      proof.observation = observeSuite(gate, unitTap(unit, 0));
    },
    f => {
      const observation = f.result.proofs[1]?.observation;
      assert.ok(observation?.kind === 'tap');
      observation.title = 'Builder suite';
    },
    f => {
      const observation = f.result.proofs.at(-1)?.observation;
      assert.ok(observation?.kind === 'tap');
      delete observation.requiredCase;
    },
    f => {
      const observation = f.result.proofs[0]?.observation;
      assert.ok(observation?.kind === 'check');
      observation.buildPassed = false;
    },
  ];
  for (const change of changes) {
    const f = fixture();
    change(f);
    f.repackResult();
    assert.throws(() => verifyReceipt(f.context, f.evidence), /execution proof|gate|observation|build/i);
  }
});

void test('TA1-F-01 full runs require v2 plus all shards, with reduced rosters for v2 and none', () => {
  const f = fixture();
  const { verifiedJobs } = verifyReceipt(f.context, f.evidence);
  assert.deepEqual(verifiedJobs.map(({ slot }) => slot), [
    'v2', 'integration-v2-unit-a', 'integration-v2-unit-b', 'integration-postgres-a-entry', 'integration-postgres-a', 'integration-postgres-b-publication',
    'integration-postgres-b-publication-reconcile', 'integration-postgres-b-recovery', 'integration-postgres-b-recovery-resume',
    'integration-postgres-c', 'integration-temporal-lifecycle', dispatchPlannerSlot, transitionCloseSlot, critiqueASlot, critiqueBSlot, 'integration-temporal-workflow',
    'integration-temporal-brain', 'integration-temporal-br20', 'integration-cognee', 'integration-launcher', 'integration-g5-stop',
    'integration-g5-workspace',
  ]);
  assert.equal(new Set(verifiedJobs.map(({ jobId }) => jobId)).size, verifiedJobs.length);
  for (const [scope, expected] of [['v2', ['v2', 'integration-v2-unit-a', 'integration-v2-unit-b']], ['none', []]] as const) {
    const reduced = fixture(scope);
    assert.deepEqual(verifyReceipt(reduced.context, reduced.evidence).verifiedJobs.map(({ slot }) => slot), expected);
  }

  const [unit] = v2UnitShards;
  const policy = policySchema.parse({ ...f.context.policy, roster: f.context.policy.roster.map(gate =>
    gate.slot === unit.name ? { ...gate, skipped: unit.skipped + 3, conditionalCases: [] } : gate) });
  const changed = fixture('v2', policy);
  assert.equal(verifyReceipt(changed.context, changed.evidence).verifiedJobs.length, 3);
  const gate = changed.request.roster.find(entry => entry.slot === unit.name)!;
  const proof = changed.result.proofs.find(entry => entry.slot === unit.name)!;
  proof.observation = observeSuite(gate, unitTap(unit));
  changed.repackResult();
  assert.throws(() => verifyReceipt(changed.context, changed.evidence), /skipped/);
});

for (const slot of ['integration-postgres-a-entry', 'integration-postgres-a', 'integration-postgres-b-publication-reconcile',
  'integration-postgres-b-recovery', 'integration-postgres-b-recovery-resume', dispatchPlannerSlot, transitionCloseSlot]) {
  void test(`#426 verifyReceipt requires the exact roster minimum for ${slot}`, () => {
    const f = fixture();
    const gate = f.request.roster.find(entry => entry.slot === slot);
    assert.ok(gate?.kind === 'tap');
    const { minimum } = gate;
    const observation = f.result.proofs.find(proof => proof.slot === slot)?.observation;
    assert.ok(observation?.kind === 'tap');
    assert.equal(observation.directPassed, minimum);
    assert.ok(verifyReceipt(f.context, f.evidence).verifiedJobs.some(job => job.slot === slot));
    observation.directPassed++;
    observation.tests++;
    f.repackResult();
    assert.throws(() => verifyReceipt(f.context, f.evidence), new RegExp(`raise ${slot} minimum ${minimum} -> ${minimum + 1}`));
  });
}

void test('#408/#420/#426 pilot guest results bind every direct pass to a protected name', async t => {
  for (const slot of pilotSlots) {
    for (const report of pilotReportsFor(slot)) {
      await t.test(`${slot}: ${report.label}`, () => {
        const f = fixture();
        const gate = f.request.roster.find(entry => entry.slot === slot);
        const proof = f.result.proofs.find(entry => entry.slot === slot);
        assert.ok(gate?.kind === 'tap' && proof);
        const head = f.request.binding.candidateSha;
        const observe = () => guestResult(head, gate, `admission-v1 ${head} 0\n`, report.log);
        if (!report.passes) {
          assert.throws(observe, report.expectedError ?? /Temporal pilot TAP/);
          return;
        }
        proof.observation = observe();
        assert.deepEqual(proof.observation, {
          kind: 'tap', script: gate.script, title: gate.title, minimum: gate.minimum,
          suiteCount: 0, suitePassed: false, tests: report.tests, directPassed: report.directPassed,
          failed: 0, skipped: 0, todo: 0,
        });
        f.repackResult();
        assert.ok(verifyReceipt(f.context, f.evidence).verifiedJobs.some(job => job.slot === slot));
      });
    }
  }
});

void test('#409 a PostgreSQL C receipt requires eleven direct passes and the exact candidate SHA', () => {
  const slot = 'integration-postgres-c';
  for (const [reason, mutate] of [
    [/Suite observation.*integration-postgres-c/, (proof: ResultManifest['proofs'][number]) => {
      assert.ok(proof.observation.kind === 'tap');
      assert.equal(proof.observation.directPassed, 11);
      proof.observation.directPassed = 10;
    }],
    [/Execution proof binding mismatch.*integration-postgres-c/, (proof: ResultManifest['proofs'][number]) => {
      proof.measuredSha = sha('f');
    }],
  ] as const) {
    const f = fixture();
    const proof = f.result.proofs.find(proof => proof.slot === slot);
    assert.ok(proof);
    mutate(proof);
    f.repackResult();
    assert.throws(() => verifyReceipt(f.context, f.evidence), reason);
  }
});

void test('#405 verifyReceipt enforces slot-specific Temporal observations', () => {
  for (const [slot, mutate] of [
    ['integration-temporal-lifecycle', (observation: { directPassed: number }) => { observation.directPassed = 38; }],
    [dispatchPlannerSlot, (observation: { directPassed: number }) => { observation.directPassed = 12; }],
    [transitionCloseSlot, (observation: { directPassed: number }) => { observation.directPassed = 11; }],
    [critiqueASlot, (observation: { directPassed: number }) => { observation.directPassed = 11; }],
    ...pilotSlots.map(slot => [slot, (observation: { suiteCount: number }) => { observation.suiteCount = 1; }] as const),
  ] as const) {
    const f = fixture();
    const observation = f.result.proofs.find(proof => proof.slot === slot)?.observation;
    assert.ok(observation?.kind === 'tap');
    mutate(observation);
    f.repackResult();
    assert.throws(() => verifyReceipt(f.context, f.evidence), new RegExp(`Suite observation.*${slot}`));
  }
});

void test('verify CLI emits receipt evidence and rejects malformed manifests without stdout', t => {
  const f = fixture();
  const directory = mkdtempSync(join(tmpdir(), 'admission-receipt-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const contextFile = join(directory, 'context.json');
  const evidenceFile = join(directory, 'evidence.json');
  writeFileSync(contextFile, JSON.stringify(f.context));
  writeFileSync(evidenceFile, JSON.stringify(f.evidence));
  const invoke = () => spawnSync(process.execPath, [
    '--import', 'tsx', 'tools/trusted-admission.ts', 'verify', contextFile, evidenceFile,
  ], { cwd: root, encoding: 'utf8' });
  const verified = invoke();
  assert.equal(verified.status, 0, verified.stderr);
  assert.match(verified.stdout, /"verifiedJobs": \[/);

  const unsupportedManifest = JSON.stringify({ ...f.result, schemaVersion: 2 });
  f.evidence.result.text = unsupportedManifest;
  f.evidence.result.artifact.contentDigest = hash(unsupportedManifest);
  writeFileSync(evidenceFile, JSON.stringify(f.evidence));
  const rejected = invoke();
  assert.equal(rejected.status, 1);
  assert.equal(rejected.stdout, '');
  assert.match(rejected.stderr, /schemaVersion/);
});

void test('S2 DoD 3 rejects a validly bound envelope with a suite measured on another SHA', () => {
  const f = fixture();
  const brain = f.result.proofs.find(proof => proof.slot === 'integration-temporal-brain');
  assert.ok(brain);
  brain.measuredSha = sha('e');
  f.repackResult();
  assert.throws(() => verifyReceipt(f.context, f.evidence), /binding mismatch for integration-temporal-brain/);
});

void test('S2 keeps S1 receipts without a declared minimum valid and rejects a conflicting declared minimum', () => {
  const f = fixture();
  const observation = f.result.proofs.find(proof => proof.slot === 'integration-temporal-brain')?.observation;
  assert.ok(observation?.kind === 'tap');
  delete observation.minimum;
  f.repackResult();
  assert.equal(verifyReceipt(f.context, f.evidence).verifiedJobs.length, f.context.policy.roster.length);
  const gate = f.context.policy.roster.find(entry => entry.slot === 'integration-temporal-brain');
  assert.ok(gate?.kind === 'tap');
  observation.minimum = gate.minimum + 1;
  f.repackResult();
  assert.throws(() => verifyReceipt(f.context, f.evidence), /Suite observation/);
});

void test('S4 master requires dispatch by the protected controller, with the master base bound in the receipt', () => {
  const f = fixture('none');
  f.context.binding.target = f.request.binding.target = 'master';
  f.repackRequest();
  f.evidence.controller.event = 'workflow_dispatch';
  assert.deepEqual(verifyReceipt(f.context, f.evidence).binding, f.request.binding);

  f.evidence.controller.event = 'pull_request_target';
  assert.throws(() => verifyReceipt(f.context, f.evidence), /workflow_dispatch producer/);
  f.evidence.controller.event = 'workflow_dispatch';
  f.context.binding.baseSha = sha('b');
  assert.throws(() => verifyReceipt(f.context, f.evidence), /does not match/);
});


void test('#320 a bound guest failure receipt cannot substitute for a success manifest', () => {
  const f = fixture();
  const failure = failureReceiptSchema.parse({
    schemaVersion, executor: f.result.executor, requestArtifact: f.result.controllerArtifact, nonce: f.request.nonce,
    checkRunId: 12, measuredSha: f.request.binding.candidateSha,
    diagnostic: { slot: 'integration-postgres-b-publication', step: 'gate', exit: 1, ordinal: 2, name: 'unknown',
      failureType: 'testCodeFailure', pass: 0, fail: 2, skip: 0, tapBytes: 500 },
  });
  assert.doesNotThrow(() => verifyReceipt(f.context, f.evidence));
  const text = JSON.stringify(failure);
  f.evidence.result = { text, artifact: { ...f.evidence.result.artifact, contentDigest: hash(text) } };
  assert.throws(() => verifyReceipt(f.context, f.evidence), /proofs/);
});

void test('#489 V2-only receipts reject absent, duplicated and legacy proofs', () => {
  const full = fixture('v2');
  assert.equal(verifyReceipt(full.context, full.evidence).verifiedJobs.length, 3);
  for (const change of [
    (result: ResultManifest) => { result.proofs.pop(); },
    (result: ResultManifest) => { result.proofs[2] = result.proofs[1]!; },
    (result: ResultManifest) => { result.proofs[0]!.observation.script = 'check'; },
  ]) {
    const f = fixture('v2');
    change(f.result);
    f.repackResult();
    assert.throws(() => verifyReceipt(f.context, f.evidence), /proof count|observation differs/i);
  }
});

void test('#489 CI receipt reuse binds the V2 shard, candidate SHA, attempt and successful gate', async () => {
  const candidate = sha('3');
  for (const shard of v2Shards) {
    const gate = { name: `${shard.gate} (${candidate})`, conclusion: 'success' };
    const job = { name: String(shard.name), run_attempt: 2, conclusion: 'success', steps: [gate] };
    const lookup = (jobs: (typeof job)[], head = candidate) =>
      findCiReceipt('https://api.example.invalid', 'example/repo', 'fixture', candidate, input => {
        const url = new URL(input instanceof Request ? input.url : input);
        if (url.pathname.endsWith('/runs')) {
          return Promise.resolve(Response.json({ workflow_runs: [{
            id: 200, run_attempt: 2, path: '.github/workflows/ci.yml', head_sha: head,
            status: 'completed', conclusion: 'success',
          }] }));
        }
        assert.match(url.pathname, /\/attempts\/2\/jobs$/);
        return Promise.resolve(Response.json({ jobs }));
      }, shard.name);
    assert.equal(await lookup([job]), 200);
    assert.equal(await lookup([job, job]), null);
    assert.equal(await lookup([job], sha('4')), null);
    assert.equal(await lookup([{ ...job, run_attempt: 1 }]), null);
    assert.equal(await lookup([{ ...job, steps: [{ ...gate, conclusion: 'skipped' }] }]), null);
    assert.equal(await lookup([{ ...job, name: 'v2', steps: [{ ...gate, name: `Verify and build V2 (${candidate})` }] }]), null);
    assert.equal(await lookup([{ ...job, steps: [{ ...gate, name: `${shard.gate} (${sha('4')})` }] }]), null);
  }
});
