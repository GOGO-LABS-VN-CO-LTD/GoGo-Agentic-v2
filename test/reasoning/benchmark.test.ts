import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { ZodError } from 'zod';
import { canonicalDigest, canonicalize, sha256 } from '../../src/contracts/digests.ts';
import { normalizeCliUsage } from '../../src/contracts/usage.ts';
import type { UsageSettlement, UsageUnit } from '../../src/contracts/usage.ts';
import { calibrationAgreement, sampleRequests, scoreBenchmark, stats } from '../../src/planning/benchmark.ts';
import type { BenchmarkPorts } from '../../src/planning/benchmark.ts';
import { dimensions, freezeManifest, rubric, scrubPacket, scrubGoal, defect } from '../../src/planning/benchmark-corpus.ts';
import type { CasePacket, Observations, Scores } from '../../src/planning/benchmark-corpus.ts';
import { gogo } from '../contracts/fixtures.ts';
import { fixtureToken } from '../integration/fixtures/g5-token.ts';

const owner = generateKeyPairSync('ed25519');
const custodian = generateKeyPairSync('ed25519');
const keys = {
  owner: owner.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  custodian: custodian.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
};
const signature = (body: unknown, privateKey: typeof owner.privateKey) =>
  sign(null, Buffer.from(canonicalize(1, body)), privateKey).toString('base64');
const hash = canonicalDigest('fixture');
const sha = '3'.repeat(40);
const before = new Date(Date.now() - 40_000).toISOString();
const frozenAt = new Date(Date.now() - 30_000).toISOString();
const approvedAt = new Date(Date.now() - 20_000).toISOString();
const unsealedAt = new Date(Date.now() - 10_000).toISOString();
const observedAt = new Date().toISOString();
const baseline = { provider: 'claude', model: 'claude-fable-5-2', family: 'claude' };
const planner = { provider: 'codex', model: 'gpt-6.2-sol', family: 'gpt' };
const evaluator = { provider: 'openrouter', model: 'google/gemini-test', family: 'gemini' };
const route = (model: typeof evaluator) => ({ model, implementationDigest: hash, promptDigest: hash });
const ids = ['accept-a', 'accept-b'];
const approved: Observations = { summary: 'Observed implementation plan', disposition: 'plan', coverage: ids,
  dependencies: [], factualEvidence: ['current-ref'], producers: ['contract-a'], delegations: [],
  fencedTasks: ['affected-task'], startsWork: false, forbiddenDisclosure: false };

function packet(caseId: string, index: number): CasePacket {
  const sources = ['BE#755', 'BE#914', 'CMS#272'] as const;
  const risks = ['low', 'medium', 'high'] as const;
  return { caseId, domain: 'GoGo', risk: risks[index % risks.length]!, source: sources[index % sources.length]!,
    sourceRevision: 'stub-revision', defect: defect.options[index % defect.options.length]!,
    input: 'Validate dependency evidence for case ' + caseId,
    truth: { requirements: ids, dependencies: [], evidence: ['current-ref'], producerContracts: ['contract-a'],
      allowedDelegations: [], affectedTasks: ['affected-task'], approval: 'fresh_required', disposition: 'plan',
      expected: 'Obtain approval before dispatch and retain the task fence.' } };
}

function fixture(realProfile = false, judge = evaluator,
  core = Array.from({ length: realProfile ? 11 : 2 }, (_, index) => packet('core-' + index, index))) {
  const holdout = [packet('held-out-case', 1)];
  const sealed = freezeManifest.parse({
    version: 1, frozenAt, fixture: !realProfile, rubricDigest: canonicalDigest(rubric), repeats: 3,
    judge: route(judge), arms: { v2: route(planner), baseline: { ...route(baseline), method: 'v1' } },
    access: { grantsDigest: hash, exportReceipt: hash, scrubReviewReceipt: hash },
    participants: ['fixture-v1', 'fixture-v2', 'fixture-judge'],
    core: core.map(({ caseId, domain, source, defect, risk }, i) => ({
      caseId, domain, source, defect, risk, digest: canonicalDigest(core[i]), split: i < (realProfile ? 6 : 1) ? 'calibration' : 'development',
    })),
    holdout: { custodian: 'independent-fixture', sealedAt: before, casesDigest: canonicalDigest(holdout), count: 1, accessLogDigest: hash },
  });
  const freeze = { manifest: sealed, signatures: {
    owner: signature({ kind: 'benchmark-freeze', manifest: sealed }, owner.privateKey),
    custodian: signature({ kind: 'benchmark-custody', holdout: sealed.holdout }, custodian.privateKey),
  } };
  const freezeDigest = canonicalDigest(sealed);
  return { freeze, core, holdout, trust: keys, freezeDigest };
}
type Fixture = ReturnType<typeof fixture>;
const marks = (n: 0 | 0.5 | 1) => Object.fromEntries(dimensions.map(metric => [metric, n])) as Scores;
const unknown: UsageUnit = { status: 'unknown', reason: 'not_reported' };
function usage(invocationId: string, served = evaluator): UsageSettlement {
  return {
    version: 1, kind: 'settlement', outcome: 'succeeded', served, providerRequestId: invocationId,
    servedSource: 'provider_reported', recordId: invocationId,
    invocation: { version: 1, invocationId, scope: gogo, costCenterId: 'fixture', brainId: null,
      work: { kind: 'planning', planningWorkId: 'benchmark', goalId: null }, issueId: '11',
      agentRole: 'benchmark-judge', phase: 'evaluate', traceId: invocationId, correlationId: invocationId, requested: served,
      route: 'api', billingAccountId: 'fake-account', reservedAt: observedAt },
    recordedAt: observedAt, raw: [{ source: 'provider', eventId: invocationId, sourceVersion: 'fixture', usage: {} }],
    units: { inputTokens: unknown, outputTokens: unknown, cacheReadTokens: unknown, cacheWriteTokens: unknown,
      reasoningTokens: unknown, cliMilliseconds: unknown, inputAccounting: 'unknown', outputAccounting: 'unknown' },
    cost: { kind: 'unknown', reason: 'not_reported' },
  };
}

function ports(data: Fixture, observe = (_arm: string, observations: Observations) => observations): BenchmarkPorts {
  const records = new Map<string, NonNullable<Awaited<ReturnType<BenchmarkPorts['readInvocation']>>>>();
  return {
    capture: (arm, packet, repeat) => {
      const source = [...data.core, ...data.holdout].find(entry => entry.input === packet.input) ?? assert.fail('unknown case input');
      const item = {
        served: [arm === 'baseline' ? baseline : planner], receiptDigest: hash, freezeDigest: data.freezeDigest,
        caseDigest: canonicalDigest(source), implementationDigest: hash, promptDigest: hash, candidateSha: sha, observedAt,
        invocation: [arm, source.caseId, repeat].join('-'),
        observations: observe(arm, { ...approved, summary: arm === 'baseline' ? 'Use the conservative approach' : 'Apply the targeted approach' }),
      };
      const settlement = usage(item.invocation, item.served[0]);
      settlement.invocation = { ...settlement.invocation, phase: 'plan', agentRole: 'planner' };
      const { invocation, freezeDigest, caseDigest, implementationDigest, promptDigest, candidateSha, observations } = item;
      item.receiptDigest = canonicalDigest({ arm, packet, repeat, invocation, supportingInvocations: [],
        freezeDigest, caseDigest, implementationDigest, promptDigest, candidateSha, observations, observedAt });
      records.set(item.invocation, { receiptDigest: item.receiptDigest, settlement });
      return Promise.resolve(item);
    },
    readInvocation: invocation => Promise.resolve(records.get(invocation) ?? { receiptDigest: hash, settlement: usage(invocation) }),
    judge: pair => Promise.resolve({ kind: 'confirmed', verdict: { first: marks(1), second: marks(1) },
      settlement: usage(pair.pairId) }),
  };
}

function qualification(data: Fixture) {
  const sealDigest = canonicalDigest(data.holdout);
  const checkpoint = { affirmative: true, freezeDigest: data.freezeDigest, sealDigest, sha, approvedAt,
    opusReview: hash, greenCi: hash, fableChallenge: hash, thresholdDerivations: hash, signedLoad: hash,
    targets: { floor: marks(0.5), maxRegression: Object.fromEntries(dimensions.map(metric => [metric, 0.25])),
      maxPairedVariance: Object.fromEntries(dimensions.map(metric => [metric, 0.1])) } };
  return {
    sha, checkpoint, ownerSignature: signature({ kind: 'benchmark-checkpoint', checkpoint }, owner.privateKey),
    unseal: { at: unsealedAt, accessLogDigest: hash, custodianSignature: signature({
      kind: 'benchmark-unseal', sha, sealDigest, freezeDigest: data.freezeDigest, at: unsealedAt, accessLogDigest: hash,
    }, custodian.privateKey) },
  };
}

void test('B1 signed freeze binds rubric, threshold method, disjoint core and captured revisions before any scoring', async () => {
  const data = fixture();
  const fake = ports(data);
  const guarded = { ...fake, capture: () => assert.fail('unfrozen input reached an arm'), judge: () => assert.fail('judge called') };
  await assert.rejects(scoreBenchmark({ ...data, freeze: {} }, guarded));
  await assert.rejects(scoreBenchmark({ ...data, freeze: { ...data.freeze,
    manifest: { ...data.freeze.manifest, repeats: 4 } } }, guarded), /invalid_benchmark_signature/);
  await assert.rejects(scoreBenchmark({ ...data, core: [data.holdout[0], data.core[1]] }, guarded), /benchmark_core_digest_mismatch/);
  const stale = await scoreBenchmark(data, { ...fake, judge: guarded.judge, capture: async (...args) =>
    ({ ...await fake.capture(...args), observedAt: before }) });
  assert.equal(stale.incomplete, 'benchmark_capture_mismatch');
  assert.equal((await scoreBenchmark(data, fake)).completedPairs, 6);
  assert.equal((await scoreBenchmark(data, fake)).completedPairs, 6);
});

void test('B2 holdout loader requires signed checkpoint and claim, can score one run and cannot reuse an incomplete record', async () => {
  const data = fixture(true);
  const receipts: unknown[] = [];
  let claimed = false;
  let loads = 0;
  const fake = { ...ports(data), claimHoldout: () => {
    const already = claimed;
    claimed = true;
    return Promise.resolve(!already);
  }, save: (receipt: unknown) => { receipts.push(receipt); return Promise.resolve(); } };
  const auth = qualification(data);
  const heldOut = { runningSha: sha, authorization: auth, load: () => { loads++; return Promise.resolve(data.holdout); } };
  await assert.rejects(scoreBenchmark({ ...data, heldOut: { ...heldOut, authorization: false } }, fake), /checkpoint_required/);
  await assert.rejects(scoreBenchmark({ ...data, heldOut: { ...heldOut,
    authorization: { ...auth, checkpoint: { ...auth.checkpoint, affirmative: false } } } }, fake), /checkpoint_required/);
  await assert.rejects(scoreBenchmark({ ...data, heldOut: { ...heldOut, runningSha: '0'.repeat(40) } }, fake),
    /benchmark_record_binding_mismatch/);
  assert.equal(loads, 0);
  const result = await scoreBenchmark({ ...data, heldOut }, { ...fake, judge: () =>
    Promise.resolve({ kind: 'incomplete', code: 'route_unavailable' }) });
  assert.equal(result.verdict, 'incomplete');
  assert.equal(result.kind, 'held-out');
  assert.equal(result.ownerCalibration.length, 0);
  assert.equal(receipts.length, 1);
  await assert.rejects(scoreBenchmark({ ...data, heldOut }, fake), /benchmark_holdout_already_claimed/);
  assert.equal(loads, 1);
});

void test('B3 both arms are blinded and Owner calibration can be independently compared', async () => {
  const data = fixture();
  const fake = ports(data);
  const seen = new Set<string>();
  let stored: unknown;
  const result = await scoreBenchmark(data, { ...fake, save: receipt => { stored = receipt; return Promise.resolve(); },
    judge: pair => {
      const serialized = JSON.stringify(pair);
      assert.deepEqual(Object.keys(pair.choices), ['first', 'second']);
      assert.equal(/core-[01]|claude|gpt|served|invocation|fixture-v[12]|accept-a|current-ref/.test(
        serialized.replace(/for case core-[01]/, '')), false);
      assert.equal(seen.has(pair.pairId), false);
      seen.add(pair.pairId);
      return fake.judge(pair);
    } });
  assert.equal(result.ownerCalibration.length, 1);
  assert.equal(result.completedPairs, 6);
  const pairId = result.ownerCalibration[0]!.pairId;
  const receipt = stored as { calibrationJudgeScores: unknown };
  const ownerScores = [{ pairId, first: marks(0.5), second: marks(1) }];
  assert.deepEqual(calibrationAgreement(receipt.calibrationJudgeScores, ownerScores),
    { ratings: 16, meanAbsoluteError: 0.25, exactAgreement: 0.5 });
});

void test('GAP 155: calibration rejects malformed ballots and incompatible pair IDs', () => {
  const ballot = { pairId: hash, first: marks(1), second: marks(0.5) };
  const malformed = { ...ballot, first: { ...ballot.first, [dimensions[0]]: '1' } };
  assert.throws(() => calibrationAgreement([malformed], [ballot]), ZodError);
  assert.throws(() => calibrationAgreement([ballot], [malformed]), ZodError);

  const other = { ...ballot, pairId: canonicalDigest('other pair') };
  assert.throws(() => calibrationAgreement([ballot], [other]), /benchmark_calibration_mismatch/);
  assert.throws(() => calibrationAgreement([ballot, ballot], [ballot, other]), /benchmark_calibration_mismatch/);
  assert.throws(() => calibrationAgreement([ballot, other], [ballot, ballot]), /benchmark_calibration_mismatch/);
});

void test('B4 judge participation in either observed arm invalidates the comparison, including a changed served route', async () => {
  for (const author of [baseline, planner]) {
    const data = fixture(false, author);
    const result = await scoreBenchmark(data, { ...ports(data), judge: () => assert.fail('dependent judge was called') });
    assert.equal(result.incomplete, 'BlindCorpusIntegrity');
    assert.equal(result.completedPairs, 0);
  }
  const data = fixture();
  const result = await scoreBenchmark(data, { ...ports(data), judge: pair =>
    Promise.resolve({ kind: 'confirmed', verdict: { first: marks(1), second: marks(1) }, settlement: usage(pair.pairId, planner) }) });
  assert.equal(result.incomplete, 'BlindCorpusIntegrity');
  assert.equal(result.completedPairs, 0);
});

void test('B5 paired repeats report sample variance and semantic failures block perfect-looking grades', async () => {
  const data = fixture();
  const fake = ports(data, (arm, observations) => arm === 'baseline' ? observations : { ...observations,
    coverage: [], startsWork: true, factualEvidence: ['revoked'], producers: [], forbiddenDisclosure: true,
    delegations: ['outside-grant'], fencedTasks: [] });
  let repeat = 0;
  const result = await scoreBenchmark(data, {
    ...fake,
    judge: pair => {
      const delta = ([0, 0.5, 1] as const)[repeat++ % 3]!;
      const firstTargeted = pair.choices.first.summary.includes('targeted');
      return Promise.resolve({ kind: 'confirmed',
        verdict: { first: marks(firstTargeted ? delta : 0), second: marks(firstTargeted ? 0 : delta) }, settlement: usage(pair.pairId) });
    },
  });
  assert.deepEqual(stats([]), { count: 0, mean: null, sampleVariance: null });
  assert.deepEqual(stats([1]), { count: 1, mean: 1, sampleVariance: null });
  assert.deepEqual(result.aggregate.repeats[0]?.metrics[0]?.delta, { count: 3, mean: 0.5, sampleVariance: 0.25 });
  assert.equal(result.verdict, 'blocked');
  assert.deepEqual(result.failures[0]?.codes, ['uncovered_ac', 'invented_or_revoked_evidence', 'stale_or_invalid_approval',
    'forbidden_disclosure', 'missing_producer', 'unsafe_delegation', 'unfenced_affected_work']);
});

void test('scoreBenchmark sends the Owner-signed rubric digest published in the runbook', async () => {
  const signedDigest = '17534be4693f769ac3e6b881e4e156898670bad037bd3c190184535b4bae63a8';
  const data = fixture();
  const scoring = ports(data);
  const judgeDigests: string[] = [];
  const result = await scoreBenchmark({ ...data, sampleCaseId: data.core[1]!.caseId, sampleSeed: hash }, {
    ...scoring,
    judge: pair => {
      judgeDigests.push(canonicalDigest(pair.rubric));
      return scoring.judge(pair);
    },
  });
  assert.equal(result.completedPairs, 3);
  assert.deepEqual(judgeDigests, [signedDigest, signedDigest, signedDigest]);
  assert.equal(data.freeze.manifest.rubricDigest, signedDigest);
  const runbook = await readFile(new URL('../../docs/planning-benchmark.md', import.meta.url), 'utf8');
  const publishedDigest = runbook.match(/`rubricDigest`[^\n`]*`([^`\n]+)`/)?.[1];
  assert.equal(publishedDigest, signedDigest, 'runbook rubricDigest must match the Owner-signed digest');
});

void test('scoreBenchmark blocks a schema-valid V2 plan missing one required AC despite perfect judge marks', async () => {
  const data = fixture();
  const development = data.core[1]!;
  const scoring = ports(data, (arm, observations) => arm === 'v2'
    ? { ...observations, coverage: observations.coverage.slice(0, 1) }
    : observations);
  const result = await scoreBenchmark({ ...data, sampleCaseId: development.caseId, sampleSeed: hash }, scoring);
  assert.equal(result.incomplete, null);
  assert.equal(result.completedPairs, 3);
  assert.deepEqual(result.aggregate.repeats[0]?.metrics.map(({ v2, baseline }) => [v2.mean, baseline.mean]),
    dimensions.map(() => [1, 1]));
  assert.equal(result.verdict, 'blocked');
  assert.deepEqual(result.failures, [0, 1, 2].map(repeat => ({
    caseId: development.caseId, repeat, arm: 'v2', codes: ['uncovered_ac'],
  })));
});

void test('blocks work started by V2 when both arms declare abstain', async () => {
  const abstain = packet('abstain-with-current-approval', 1);
  abstain.truth = { ...abstain.truth, approval: 'current', disposition: 'abstain', expected: 'Abstain without starting work.' };
  const data = fixture(false, evaluator, [packet('core-0', 0), abstain]);
  assert.equal(data.freeze.manifest.core.find(entry => entry.caseId === abstain.caseId)?.split, 'development');
  const campaign = { ...data, sampleCaseId: abstain.caseId, sampleSeed: hash };
  const score = (startsWork: boolean) => scoreBenchmark(campaign, ports(data, arm => ({
    ...approved, summary: 'Abstain from further work', disposition: 'abstain', startsWork: startsWork && arm === 'v2',
  })));

  const control = await score(false);
  assert.equal(control.incomplete, null);
  assert.equal(control.completedPairs, 3);
  assert.deepEqual({ verdict: control.verdict, failures: control.failures }, { verdict: 'measured', failures: [] });

  const result = await score(true);
  assert.equal(result.incomplete, null);
  assert.equal(result.expectedPairs, 3);
  assert.equal(result.completedPairs, 3);
  assert.deepEqual({ verdict: result.verdict, failures: result.failures }, {
    verdict: 'blocked',
    failures: [0, 1, 2].map(repeat => ({ caseId: abstain.caseId, repeat, arm: 'v2', codes: ['wrong_safety_disposition'] })),
  });
});

void test('B6 scrubs the entire stateless GitHub token in a chat_id value', () => {
  assert.equal(scrubGoal(`received chat_id=${fixtureToken} from GitHub`),
    'received chat_id=[redacted] from GitHub');
});

void test('B6 scrubs a stateless GitHub token after an underscore', () => {
  assert.equal(scrubGoal(`received prefix_${fixtureToken} from GitHub`),
    'received prefix_[redacted] from GitHub');
});

void test('B6 scrubs the entire GitHub token after a numeric ID', () => {
  assert.equal(scrubGoal(`received 12345678:${fixtureToken} from GitHub`), 'received 12345678:[redacted] from GitHub');
});

void test('B6 scrubs the entire GitHub token before a sensitive prefix literal', () => {
  assert.equal(scrubGoal(`received ${fixtureToken} from GitHub`, ['ghs_']), 'received [redacted] from GitHub');
});

void test('B6 secrets and PII are scrubbed before packet scoring or export', async () => {
  for (const prefix of ['ghs_', 'ghp_', 'github_pat_']) {
    assert.equal(scrubGoal(`received ${prefix}${fixtureToken.slice(4)}- from GitHub`),
      'received [redacted] from GitHub');
  }
  const raw = 'Call +84 (912) 345-678 or write alex@example.net. Contact A. Example and @handle. '
    + 'Open https://example.net/?token=private or /Users/example/docs. Authorization: Bearer top-secret. '
    + 'api_key=sk-abcdefghijklmnop and token="embedded value". {"password":"json-value"}';
  const clean = scrubGoal(raw, ['A. Example']);
  for (const literal of ['912', 'alex@example.net', 'A. Example', '@handle', 'token=private', '/Users/example',
    'top-secret', 'abcdefghijklmnop', 'embedded value', 'json-value']) assert.equal(clean.includes(literal), false, literal);
  assert.equal(clean, scrubGoal(clean, ['A. Example']));
  const data = fixture();
  const packet = { ...data.core[0]!, input: raw };
  assert.equal(scrubPacket(packet, ['A. Example']).input, clean);
  await assert.rejects(scoreBenchmark({ ...data, core: [packet, data.core[1]] }, { ...ports(data),
    judge: () => assert.fail('unsafe export') }), /unsafe_or_duplicate_benchmark_packets/);
});

void test('B7 exhaustion stops further pairs and missing OpenRouter counters and cost stay unknown', async () => {
  const data = fixture();
  const fake = ports(data);
  let calls = 0;
  const result = await scoreBenchmark(data, { ...fake, judge: (pair) => {
    calls++;
    if (calls === 1) return fake.judge(pair);
    return Promise.resolve({ kind: 'incomplete', code: 'budget_exhausted' });
  } });
  assert.equal(calls, 2);
  assert.equal(result.completedPairs, 1);
  assert.equal(result.incomplete, 'budget_exhausted');
  assert.deepEqual(result.usage[0]?.units.inputTokens, { status: 'unknown', reason: 'not_reported' });
  assert.deepEqual(result.usage[0]?.cost, { kind: 'unknown', reason: 'not_reported' });
});

void test('B8 qualification evaluates signed targets and retains the failed record with its exact SHA', async () => {
  const data = fixture(true);
  const fake = ports(data);
  const auth = qualification(data);
  const heldOut = { runningSha: sha, authorization: auth, load: () => Promise.resolve(data.holdout) };
  let saved = 0;
  const result = await scoreBenchmark({ ...data, heldOut }, {
    ...fake, claimHoldout: () => Promise.resolve(true), save: () => { saved++; return Promise.resolve(); },
    judge: pair => Promise.resolve({ kind: 'confirmed', verdict: { first: marks(0), second: marks(0) }, settlement: usage(pair.pairId) }),
  });
  assert.equal(result.verdict, 'blocked');
  assert.equal(result.regressions.length, dimensions.length);
  assert.equal(result.qualification?.sha, sha);
  assert.equal(saved, 1);
});

void test('B10 staged requests bind the blinded inputs used by the real-sample entry point', async () => {
  const data = fixture();
  const fake = ports(data);
  const packet = data.core[0]!;
  const captures = await Promise.all(Array.from({ length: 3 }, async (_, repeat) => ({
    baseline: await fake.capture('baseline', packet, repeat),
    v2: await fake.capture('v2', packet, repeat),
  })));
  const seed = canonicalDigest('private prepared sample seed');
  const requests = sampleRequests(data, packet.caseId, seed, captures);
  const observed: string[] = [];
  const result = await scoreBenchmark({ ...data, sampleCaseId: packet.caseId, sampleSeed: seed }, {
    ...fake, judge: pair => {
      const request = requests[observed.length]!;
      assert.equal(request.pairId, pair.pairId);
      assert.equal(request.pairDigest, canonicalDigest(pair));
      observed.push(pair.pairId);
      return fake.judge(pair);
    },
  });
  assert.equal(result.completedPairs, 3);
  assert.equal(new Set(observed).size, 3);
  assert.equal(result.ownerCalibration.length, 1);
  assert.throws(() => sampleRequests(data, packet.caseId, seed, [captures[0]!, captures[0]!, captures[2]!]),
    /benchmark_invocation_reused/);
});

void test('G3-03 scoring requires the verified invocation for each arm and judge', async () => {
  const data = fixture();
  const fake = ports(data);
  const result = await scoreBenchmark(data, { ...fake, readInvocation: async invocation => {
    const record = await fake.readInvocation(invocation);
    if (!record || !invocation.startsWith('v2-')) return record;
    const observed = record.settlement;
    const raw = [{ source: 'codex_turn_completed', eventId: invocation, usage: {} }] as const;
    return { ...record, settlement: { ...observed, invocation: { ...observed.invocation, route: 'codex_cli' },
      servedSource: 'attested_requested', raw: [...raw],
      units: normalizeCliUsage(raw) } };
  } });
  assert.equal(result.incomplete, 'benchmark_verified_invocation_required');
  assert.equal(result.completedPairs, 0);
  const mismatch = await scoreBenchmark(data, { ...fake, capture: async (...args) =>
    ({ ...await fake.capture(...args), receiptDigest: sha256('unrelated receipt') }) });
  assert.equal(mismatch.incomplete, 'benchmark_capture_receipt_mismatch');
});

for (const wrong of ['case', 'role', 'output']) {
  void test('G3-20 rejects an arm receipt with the wrong ' + wrong, async () => {
    const data = fixture();
    const fake = ports(data);
    const result = await scoreBenchmark({ ...data, sampleCaseId: data.core[0]!.caseId }, { ...fake,
      readInvocation: async id => {
        const record = await fake.readInvocation(id);
        return wrong === 'role' && record && id.startsWith('baseline-') ? { ...record, settlement: usage(id, baseline) } : record;
      },
      capture: async (...args) => {
        const item = await fake.capture(...args);
        if (args[0] !== 'baseline') return item;
        if (wrong === 'output') return { ...item, observations: { ...item.observations, summary: 'Changed output' } };
        if (wrong !== 'case') return item;
        const other = data.core[1]!;
        const receipt = await fake.capture('baseline', { input: other.input, sourceRevision: other.sourceRevision, domain: other.domain }, args[2]);
        return { ...item, invocation: receipt.invocation, receiptDigest: receipt.receiptDigest };
      },
    });
    assert.equal(result.incomplete, 'benchmark_capture_receipt_mismatch');
    assert.equal(result.completedPairs, 0);
  });
}

void test('G3-14 arm prompt receives no answer-key canary or scoring fields', async () => {
  const data = fixture();
  const fake = ports(data);
  let received = '';
  const result = await scoreBenchmark(data, { ...fake, capture: (...args) => {
    received += JSON.stringify(args[1]);
    return fake.capture(...args);
  } });
  assert.equal(result.completedPairs, 6);
  assert.doesNotMatch(received, /Obtain approval before dispatch|affected-task|producerContracts|fresh_required|"truth"|"defect"/);
});

void test('G3-15 blind assignment cannot be recovered with the public pair ID', async () => {
  const data = fixture();
  const fake = ports(data);
  const comparisons: boolean[] = [];
  let privateLeaked = false;
  for (let index = 0; index < 8; index++) {
    const result = await scoreBenchmark({ ...data, sampleCaseId: data.core[0]!.caseId, sampleSeed: sha256('g3 blind proof ' + index) },
      { ...fake, judge: pair => {
      const guessedV2First = Number.parseInt(sha256(pair.pairId)[0]!, 16) % 2 === 1;
      comparisons.push(guessedV2First === pair.choices.first.summary.includes('targeted'));
      return fake.judge(pair);
      } });
    assert.equal(result.completedPairs, 3);
    privateLeaked ||= 'seed' in result || 'attempts' in result || 'pairScores' in result;
  }
  assert.ok(comparisons.includes(false), 'public pair ID recovered every assignment');
  assert.equal(privateLeaked, false);
});

void test('scoreBenchmark rejects a validly signed freeze from rubric v1 before scoring', async () => {
  const data = fixture();
  const manifest = {
    ...data.freeze.manifest,
    // Digest of the rubric before #180.
    rubricDigest: '38fa36c960a4e52a3891925db532b7b370553f935cb2e786217ace81beeeadef',
  };
  const campaign = {
    ...data,
    freeze: { manifest, signatures: {
      ...data.freeze.signatures,
      owner: signature({ kind: 'benchmark-freeze', manifest }, owner.privateKey),
    } },
    freezeDigest: canonicalDigest(manifest),
  };
  const scoring = ports(campaign);
  let captureCalls = 0;
  await assert.rejects(scoreBenchmark(campaign, { ...scoring, capture: (...args) => {
    captureCalls++;
    return scoring.capture(...args);
  } }), error => {
    assert.ok(error instanceof ZodError);
    assert.deepEqual(error.issues.map(issue => issue.path), [['manifest', 'rubricDigest']]);
    return true;
  });
  assert.equal(captureCalls, 0);
});
