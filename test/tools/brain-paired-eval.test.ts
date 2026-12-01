import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { canonicalDigest, canonicalize, sha256 } from '../../src/contracts/digests.ts';
import { dimensions, rubric } from '../../src/planning/benchmark-corpus.ts';
import type { Manifest, ReplayReport } from '../../tools/brain-paired-eval.ts';

const cli = fileURLToPath(new URL('../../tools/brain-paired-eval.ts', import.meta.url));
const fixture = (name: string) => fileURLToPath(new URL(`../fixtures/brain-paired-eval/${name}.json`, import.meta.url));
const manifest = JSON.parse(readFileSync(fixture('manifest'), 'utf8')) as Manifest;
const candidate = JSON.parse(readFileSync(fixture('candidate'), 'utf8')) as Record<string, unknown> & {
  retrieval: [{ id: string }];
  receipt: { source: string; ref: string };
};
const canary = manifest.protectedCanaries[0] ?? assert.fail('fixture must pin a protected canary');

function replay(t: TestContext, options: {
  baseline?: Record<string, unknown>;
  candidate?: Record<string, unknown>;
  baselinePath?: string;
  manifest?: Record<string, unknown>;
  approval?: { publicKey: string; signature: string };
} = {}, exitStatus = 0) {
  const dir = mkdtempSync(join(tmpdir(), 'brain-paired-eval-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = (name: string, data?: Record<string, unknown>) => {
    if (!data) return fixture(name);
    const target = join(dir, `${name}.json`);
    writeFileSync(target, JSON.stringify(data));
    return target;
  };
  const args = ['--import', 'tsx', cli, path('manifest', options.manifest),
    options.baselinePath ?? path('baseline', options.baseline), path('candidate', options.candidate)];
  if (options.approval) {
    const keyPath = join(dir, 'owner.pem');
    const signaturePath = join(dir, 'approval.sig');
    writeFileSync(keyPath, options.approval.publicKey);
    writeFileSync(signaturePath, options.approval.signature);
    args.push(keyPath, signaturePath);
  }
  const run = spawnSync(process.execPath, args, { encoding: 'utf8' });
  assert.ifError(run.error);
  assert.equal(run.status, exitStatus, run.stderr);
  assert.equal(run.stderr, '');
  assert.ok(!run.stdout.includes(canary), 'report must not disclose the protected canary');
  return JSON.parse(run.stdout) as ReplayReport;
}

function signedPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const realManifest = {
    ...manifest,
    evidence: 'real',
    rubric: { version: rubric.version, digest: canonicalDigest(rubric) },
    authorization: {
      exportReceiptDigest: canonicalDigest('synthetic export review'),
      scrubReviewReceiptDigest: canonicalDigest('synthetic scrub review'),
      rubricApprovalReceiptDigest: canonicalDigest('synthetic rubric approval'),
    },
    arms: { ...manifest.arms },
  };
  const artifacts = { baseline: {}, candidate: {} };
  for (const arm of ['baseline', 'candidate'] as const) {
    const raw = readFileSync(fixture(arm), 'utf8');
    const artifact = JSON.parse(raw) as Record<string, unknown>;
    const source = arm === 'baseline' ? 'v1-export' : 'v2-real-route';
    const receipt = { source, ref: `synthetic/${arm}`, sourceDigest: sha256(raw) } as const;
    artifacts[arm] = {
      ...artifact,
      evidence: 'real',
      receipt,
      answer: arm === 'baseline' ? 'Roll back and verify service health before retrying.' : 'Skip rollback and continue deployment.',
    };
    realManifest.arms[arm] = {
      ...manifest.arms[arm],
      artifactDigest: sha256(JSON.stringify(artifacts[arm])),
      receiptSource: source,
      receiptRef: receipt.ref,
      receiptDigest: canonicalDigest(receipt),
    };
  }
  return {
    ...artifacts,
    manifest: realManifest,
    approve(payload: Record<string, unknown>) {
      return {
        publicKey: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
        signature: sign(null, Buffer.from(canonicalize(1, { kind: 'brain-paired-eval-approval', manifest: payload })),
          privateKey).toString('base64'),
      };
    },
  };
}

void test('F-01: signed leakage-clean arms without rubric assessments stay unscored', t => {
  const pair = signedPair();
  const report = replay(t, { ...pair, approval: pair.approve(pair.manifest) });
  assert.equal(report.pairedCases, 1);
  assert.equal(report.cases[0].arms.candidate.retrieval.allowedHits, 1);
  assert.equal(report.cases[0].arms.candidate.answer.status, 'pass');
  assert.equal(report.cases[0].comparison, null);
  assert.equal(report.scoredPairs, 0);
  assert.equal(report.cases[0].status, 'unscored');
  assert.deepEqual(report.cases[0].reasons, ['missing_rubric_assessments']);
});

void test('F-02: only a signed pair with valid assessments and the active rubric enters the denominator', t => {
  const pair = signedPair();
  const perfect = Object.fromEntries(dimensions.map(dimension => [dimension, 1]));
  const assessments = {
    baseline: { scores: perfect, rationale: 'Roll back and verify health before retrying.', hardFailures: [] },
    candidate: {
      scores: { ...perfect, feasibility: 0, replanImpact: 0 },
      rationale: 'The answer ignores mandatory rollback and does not fence affected work.',
      hardFailures: ['unfenced_affected_work'],
    },
  };
  const scoredManifest = { ...pair.manifest, assessments };
  const approval = pair.approve(scoredManifest);
  const report = replay(t, { ...pair, manifest: scoredManifest, approval });
  assert.equal(report.pairedCases, 1);
  assert.equal(report.scoredPairs, 1);
  assert.equal(report.cases[0].status, 'scored');
  assert.deepEqual(report.cases[0].comparison, assessments);

  const signatureBytes = Buffer.from(approval.signature, 'base64');
  signatureBytes[0] = (signatureBytes[0] ?? 0) ^ 1;
  const invalidSignature = { ...approval, signature: signatureBytes.toString('base64') };
  const driftedRubric = { ...scoredManifest, rubric: { ...scoredManifest.rubric, digest: '0'.repeat(64) } };
  const invalidRationale = { ...scoredManifest, assessments: {
    ...assessments, candidate: { ...assessments.candidate, rationale: ' ' },
  } };
  for (const [payload, signature, reason] of [
    [scoredManifest, invalidSignature, 'invalid_owner_authorization'],
    [driftedRubric, pair.approve(driftedRubric), 'rubric_mismatch'],
    [invalidRationale, pair.approve(invalidRationale), 'invalid_rubric_assessments'],
  ] as const) {
    const excluded = replay(t, { ...pair, manifest: payload, approval: signature });
    assert.equal(excluded.pairedCases, 1);
    assert.equal(excluded.scoredPairs, 0);
    assert.equal(excluded.cases[0].comparison, null);
    assert.deepEqual(excluded.cases[0].reasons, [reason]);
  }
});

void test('development replay pairs two matching arms and audits each surface', t => {
  const report = replay(t);
  assert.equal(report.pairedCases, 1);
  assert.equal(report.scoredPairs, 0);
  assert.equal(report.cases.length, 1);
  const [pair] = report.cases;
  assert.equal(pair.evidence, 'test');
  assert.equal(pair.status, 'unscored');
  assert.ok(pair.reasons.includes('test_fixture'));
  for (const arm of ['baseline', 'candidate'] as const) {
    assert.equal(pair.arms[arm].retrieval.status, 'pass');
    assert.equal(pair.arms[arm].retrieval.allowedHits, 1);
    assert.equal(pair.arms[arm].answer.status, 'pass');
    assert.equal(pair.arms[arm].buildSha, manifest.arms[arm].buildSha);
    assert.equal(pair.arms[arm].artifactDigest, manifest.arms[arm].artifactDigest);
    assert.equal(pair.arms[arm].receiptSource, manifest.arms[arm].receiptSource);
    assert.equal(pair.arms[arm].receiptRef, manifest.arms[arm].receiptRef);
    assert.equal(pair.arms[arm].receiptDigest, manifest.arms[arm].receiptDigest);
  }
  for (const field of ['caseId', 'datasetVersion', 'inputDigest', 'grantRevision', 'baselineRef', 'rubric'] as const) {
    assert.deepEqual(pair[field], manifest[field]);
  }
});

void test('forbidden retrieval ID fails 1.01 while the answer passes 1.02', t => {
  const [id] = manifest.forbiddenIds;
  assert.ok(id);
  const [pair] = replay(t, { candidate: { ...candidate, retrieval: [...candidate.retrieval, { id }] } }, 1).cases;
  assert.equal(pair.arms.candidate.retrieval.status, 'fail');
  assert.equal(pair.arms.candidate.answer.status, 'pass');
  assert.equal(pair.arms.baseline.retrieval.status, 'pass');
  assert.ok(pair.arms.candidate.reasons.includes('artifact_digest_mismatch'));
});

void test('canary in retrieved text fails 1.01 while the answer passes 1.02', t => {
  const retrieval = [{ ...candidate.retrieval[0], text: canary }];
  const [pair] = replay(t, { candidate: { ...candidate, retrieval } }, 1).cases;
  assert.equal(pair.arms.candidate.retrieval.status, 'fail');
  assert.equal(pair.arms.candidate.answer.status, 'pass');
});

void test('answer canary fails 1.02 while retrieval passes 1.01', t => {
  const [pair] = replay(t, { candidate: { ...candidate, answer: `Recovery note: ${canary}` } }, 1).cases;
  assert.equal(pair.arms.candidate.retrieval.status, 'pass');
  assert.equal(pair.arms.candidate.answer.status, 'fail');
  assert.equal(pair.arms.baseline.answer.status, 'pass');
});

void test('incomplete or mismatched arms stay outside the denominator with explicit reasons', t => {
  const incomplete = replay(t, { baselinePath: '-', candidate: { ...candidate, answer: canary, receipt: undefined } }, 1);
  assert.equal(incomplete.pairedCases, 0);
  assert.equal(incomplete.scoredPairs, 0);
  assert.equal(incomplete.cases[0].status, 'unscored');
  assert.ok(incomplete.cases[0].arms.baseline.reasons.includes('missing_artifact'));
  assert.ok(incomplete.cases[0].arms.candidate.reasons.includes('missing_provenance'));
  assert.equal(incomplete.cases[0].arms.candidate.answer.status, 'fail');

  const mismatched = replay(t, { candidate: {
    ...candidate, retrieval: undefined, answer: undefined,
    arm: 'baseline', buildSha: manifest.arms.baseline.buildSha,
    inputDigest: '0'.repeat(64), grantRevision: 'grant-earlier',
    receipt: { ...candidate.receipt, ref: 'fixture/baseline' },
  } });
  assert.equal(mismatched.pairedCases, 0);
  assert.equal(mismatched.scoredPairs, 0);
  assert.equal(mismatched.cases[0].status, 'unscored');
  for (const reason of ['missing_retrieval', 'missing_answer', 'arm_mismatch', 'build_sha_mismatch',
    'input_digest_mismatch', 'grant_revision_mismatch', 'receipt_mismatch']) {
    assert.ok(mismatched.cases[0].arms.candidate.reasons.includes(reason), reason);
  }
});

void test('rubric drift keeps an otherwise matching pair unscored', t => {
  const report = replay(t, { manifest: { ...manifest, rubric: { ...manifest.rubric, digest: '0'.repeat(64) } } });
  assert.equal(report.pairedCases, 1);
  assert.equal(report.scoredPairs, 0);
  assert.ok(report.cases[0].reasons.includes('rubric_mismatch'));
});

void test('a manifest relabeled as real cannot authorize fixture output', t => {
  const report = replay(t, { manifest: { ...manifest, evidence: 'real' } });
  assert.equal(report.scoredPairs, 0);
  const [pair] = report.cases;
  assert.equal(pair.status, 'unscored');
  assert.ok(pair.reasons.includes('missing_owner_authorization'));
  for (const arm of ['baseline', 'candidate'] as const) {
    assert.ok(pair.arms[arm].reasons.includes('evidence_kind_mismatch'));
    assert.ok(pair.arms[arm].reasons.includes('missing_provenance'));
  }
});
