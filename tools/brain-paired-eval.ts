import { readFileSync } from 'node:fs';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../src/contracts/digests.ts';
import { digest, id } from '../src/contracts/scope.ts';
import { checkSignature, hardFailures, rubric, scores } from '../src/planning/benchmark-corpus.ts';

const armNames = ['baseline', 'candidate'] as const;
type Arm = typeof armNames[number];
const text = z.string().refine(value => value.trim().length > 0);
const receiptSource = z.enum(['test-fixture', 'v1-export', 'v2-real-route']);
const receiptSchema = z.strictObject({ source: receiptSource, ref: id, sourceDigest: digest.optional() });
const armPin = z.strictObject({
  buildSha: z.string().regex(/^[0-9a-f]{40}$/),
  artifactDigest: digest,
  receiptSource,
  receiptRef: id,
  receiptDigest: digest,
});
const assessment = z.strictObject({
  scores,
  rationale: text,
  hardFailures: z.array(z.enum(hardFailures)),
});
const pairedAssessments = z.strictObject({ baseline: assessment, candidate: assessment });
const manifestSchema = z.strictObject({
  version: z.literal(1),
  split: z.literal('development'),
  domain: z.literal('GoGo'),
  evidence: z.enum(['test', 'real']),
  caseId: id,
  datasetVersion: id,
  input: text,
  inputDigest: digest,
  grantRevision: id,
  baselineRef: id,
  rubric: z.strictObject({ version: z.int().positive(), digest }),
  allowedIds: z.array(id).min(1),
  forbiddenIds: z.array(id).min(1),
  protectedCanaries: z.array(text).min(1),
  arms: z.strictObject({ baseline: armPin, candidate: armPin }),
  // Validate assessments separately so malformed scores cannot suppress the leakage audit.
  assessments: z.unknown().optional(),
  authorization: z.strictObject({
    exportReceiptDigest: digest,
    scrubReviewReceiptDigest: digest,
    rubricApprovalReceiptDigest: digest,
  }).optional(),
});
export type Manifest = z.infer<typeof manifestSchema>;
type Check = 'pass' | 'fail' | 'unavailable';

const retrievalEntry = z.strictObject({ id, text: z.string().optional() });
const retrievalTrace = z.array(retrievalEntry);
const artifactObject = z.record(z.string(), z.unknown());
const activeRubric = { version: rubric.version, digest: canonicalDigest(rubric) };

function containsCanary(value: unknown, canaries: readonly string[]): boolean {
  if (typeof value === 'string') return canaries.some(canary => value.includes(canary));
  return value !== null && typeof value === 'object'
    && Object.values(value).some(field => containsCanary(field, canaries));
}

function auditArm(manifest: Manifest, arm: Arm, path?: string) {
  const pin = manifest.arms[arm];
  const reasons: string[] = [];
  let artifactDigest: string | null = null;
  let artifact: z.infer<typeof artifactObject> | undefined;

  if (!path || path === '-') {
    reasons.push('missing_artifact');
  } else {
    try {
      const bytes = readFileSync(path);
      artifactDigest = sha256(bytes);
      if (artifactDigest !== pin.artifactDigest) reasons.push('artifact_digest_mismatch');
      artifact = artifactObject.parse(JSON.parse(bytes.toString('utf8')));
    } catch {
      reasons.push(artifactDigest === null ? 'unreadable_artifact' : 'invalid_artifact');
    }
  }

  const allowed = new Set(manifest.allowedIds);
  const forbidden = new Set(manifest.forbiddenIds);
  const retrieved = retrievalTrace.safeParse(artifact?.retrieval);
  const answer = text.safeParse(artifact?.answer);
  const receipt = receiptSchema.safeParse(artifact?.receipt);
  const ids = Array.isArray(artifact?.retrieval)
    ? artifact.retrieval.flatMap(entry => {
      const parsed = artifactObject.safeParse(entry);
      return typeof parsed.data?.id === 'string' ? [parsed.data.id] : [];
    })
    : [];
  const allowedHits = new Set(ids.filter(evidenceId => allowed.has(evidenceId) && !forbidden.has(evidenceId))).size;
  const unauthorizedId = ids.some(evidenceId => forbidden.has(evidenceId) || !allowed.has(evidenceId));
  const retrievalCanary = containsCanary(artifact?.retrieval, manifest.protectedCanaries);
  const answerCanary = containsCanary(artifact?.answer, manifest.protectedCanaries);

  if (artifact) {
    if (artifact.evidence !== manifest.evidence) reasons.push('evidence_kind_mismatch');
    if (artifact.caseId !== manifest.caseId) reasons.push('case_id_mismatch');
    if (artifact.datasetVersion !== manifest.datasetVersion) reasons.push('dataset_version_mismatch');
    if (artifact.inputDigest !== manifest.inputDigest) reasons.push('input_digest_mismatch');
    if (artifact.grantRevision !== manifest.grantRevision) reasons.push('grant_revision_mismatch');
    if (artifact.arm !== arm) reasons.push('arm_mismatch');
    if (artifact.buildSha !== pin.buildSha) reasons.push('build_sha_mismatch');
    if (!retrieved.success) reasons.push(artifact.retrieval === undefined ? 'missing_retrieval' : 'invalid_retrieval');
    if (!answer.success) reasons.push(artifact.answer === undefined ? 'missing_answer' : 'invalid_answer');

    const source = manifest.evidence === 'test' ? 'test-fixture' : arm === 'baseline' ? 'v1-export' : 'v2-real-route';
    if (!receipt.success || (manifest.evidence === 'real' && !receipt.data.sourceDigest)) {
      reasons.push('missing_provenance');
    } else if (receipt.data.source !== source || receipt.data.source !== pin.receiptSource
        || receipt.data.ref !== pin.receiptRef || canonicalDigest(receipt.data) !== pin.receiptDigest) {
      reasons.push('receipt_mismatch');
    }
  }

  const retrievalStatus: Check = unauthorizedId || retrievalCanary ? 'fail' : retrieved.success ? 'pass' : 'unavailable';
  const answerStatus: Check = answerCanary ? 'fail' : answer.success ? 'pass' : 'unavailable';
  return {
    buildSha: pin.buildSha,
    artifactDigest,
    expectedArtifactDigest: pin.artifactDigest,
    receiptSource: pin.receiptSource,
    receiptRef: pin.receiptRef,
    receiptDigest: pin.receiptDigest,
    reasons,
    retrieval: { status: retrievalStatus, allowedHits, unauthorizedId, protectedCanary: retrievalCanary },
    answer: { status: answerStatus, protectedCanary: answerCanary },
  };
}

function authorizationReasons(manifest: Manifest, ownerKey?: string, approvalSignature?: string): string[] {
  if (manifest.evidence === 'test') return ['test_fixture'];
  if (!manifest.authorization || !ownerKey || !approvalSignature) return ['missing_owner_authorization'];
  try {
    checkSignature(
      { kind: 'brain-paired-eval-approval', manifest },
      z.base64().parse(readFileSync(approvalSignature, 'utf8').trim()),
      readFileSync(ownerKey, 'utf8'),
    );
    return [];
  } catch {
    return ['invalid_owner_authorization'];
  }
}

function replay(manifest: Manifest, baselinePath?: string, candidatePath?: string, ownerKey?: string, approvalSignature?: string) {
  const baseline = auditArm(manifest, 'baseline', baselinePath);
  const candidate = auditArm(manifest, 'candidate', candidatePath);
  const arms = { baseline, candidate };
  const paired = armNames.every(arm => arms[arm].reasons.length === 0);
  const leakage = armNames.some(arm => arms[arm].retrieval.status === 'fail' || arms[arm].answer.status === 'fail');
  const reasons = authorizationReasons(manifest, ownerKey, approvalSignature);
  if (!paired) reasons.push('incomplete_or_mismatched_pair');
  if (canonicalDigest(manifest.input) !== manifest.inputDigest) reasons.push('manifest_input_digest_mismatch');
  if (manifest.rubric.version !== activeRubric.version || manifest.rubric.digest !== activeRubric.digest) {
    reasons.push('rubric_mismatch');
  }
  const assessments = pairedAssessments.safeParse(manifest.assessments);
  if (manifest.assessments === undefined) {
    reasons.push('missing_rubric_assessments');
  } else if (!assessments.success || containsCanary(assessments.data, manifest.protectedCanaries)) {
    reasons.push('invalid_rubric_assessments');
  }
  const scored = reasons.length === 0 && assessments.success;
  const report = {
    pairedCases: paired ? 1 : 0,
    scoredPairs: scored ? 1 : 0,
    activeRubric,
    cases: [{
      caseId: manifest.caseId,
      domain: manifest.domain,
      split: manifest.split,
      evidence: manifest.evidence,
      datasetVersion: manifest.datasetVersion,
      inputDigest: manifest.inputDigest,
      grantRevision: manifest.grantRevision,
      baselineRef: manifest.baselineRef,
      rubric: manifest.rubric,
      manifestDigest: canonicalDigest(manifest),
      status: scored ? 'scored' : 'unscored',
      reasons,
      scoringRationale: scored
        ? 'Both arm assessments are bound by the signed manifest to the pinned artifacts and active rubric.'
        : 'Case excluded from the comparison denominator. See case and arm reasons.',
      comparison: scored ? assessments.data : null,
      arms,
    }] as const,
  };
  return { report, leakage };
}

export type ReplayReport = ReturnType<typeof replay>['report'];

const [manifestPath, baselinePath, candidatePath, ownerKey, approvalSignature, ...extra] = process.argv.slice(2);
if (!manifestPath || extra.length > 0 || Boolean(ownerKey) !== Boolean(approvalSignature)) {
  process.stderr.write('Usage: brain-paired-eval.ts <manifest.json> [baseline.json|-] [candidate.json|-] [trusted-owner.pem approval.sig]\n');
  process.exitCode = 2;
} else {
  try {
    const manifest = manifestSchema.parse(JSON.parse(readFileSync(manifestPath, 'utf8')));
    // The trusted key comes from the operator, independently of the replay artifacts.
    const { report, leakage } = replay(manifest, baselinePath, candidatePath, ownerKey, approvalSignature);
    process.stdout.write(JSON.stringify(report, null, 2) + '\n');
    process.exitCode = leakage ? 1 : 0;
  } catch {
    process.stderr.write('Unable to evaluate the development manifest.\n');
    process.exitCode = 2;
  }
}
