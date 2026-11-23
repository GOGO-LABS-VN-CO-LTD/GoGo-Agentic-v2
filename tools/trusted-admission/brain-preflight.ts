import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { z } from 'zod';
import { RestChecks } from './app.ts';
import { evaluationSchema, hash, sha } from './contract.ts';
import type { Evaluation } from './contract.ts';
import * as control from './control.ts';
import { git, GitHub, numericId } from './github.ts';
import {
  approvalPolicyPath, approvalPolicySchema, currentApproval, ledgerName, readLedger,
} from './ledger.ts';
import type { ApprovalPolicy, Entry, Subject } from './ledger.ts';

const treeOid = z.string().regex(/^[0-9a-f]{40}$/);
const instant = z.iso.datetime({ offset: false, precision: 3 });
const harnessSchema = z.strictObject({
  tree: z.string().regex(/^[0-9a-f]{40}:[0-9a-f]{40}$/),
  trees: z.strictObject({ testBrainReal: treeOid, deployCognee: treeOid }),
  digest: z.string().regex(/^[0-9a-f]{64}$/),
  source: z.enum(['develop', 'candidate-approved']),
  qualificationEligible: z.boolean(),
});
export type Harness = z.infer<typeof harnessSchema>;

export const authorizationReceiptSchema = z.strictObject({
  schemaVersion: z.literal(1),
  authorization: z.enum(['granted', 'denied']),
  reason: z.string().min(1).max(200),
  repositoryId: numericId,
  target: z.literal('develop'),
  candidateSha: sha,
  pullRequest: numericId.nullable(),
  evaluation: evaluationSchema.nullable(),
  approval: z.strictObject({ approvalId: z.string().regex(/^[0-9a-f]{32}$/), expiresAt: instant }).nullable(),
  harness: harnessSchema.nullable(),
  checkedAt: instant,
});
export type AuthorizationReceipt = z.infer<typeof authorizationReceiptSchema>;

function entry(directory: string, revision: string, path: string, mode: string, type: string): string {
  const line = git(directory, ['ls-tree', sha.parse(revision), '--', path]).toString().trimEnd();
  const match = new RegExp(`^${mode} ${type} ([0-9a-f]{40})\\t${path.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`).exec(line);
  if (!match?.[1]) throw new Error(`Missing protected harness entry: ${path}`);
  return treeOid.parse(match[1]);
}

/** Hash and tree identity are read from committed Git objects, never from mutable checkout files. */
export function harnessAt(directory: string, revision: string): Omit<Harness, 'source' | 'qualificationEligible'> {
  const testBrainReal = entry(directory, revision, 'test/brain-real', '040000', 'tree');
  const deployCognee = entry(directory, revision, 'deploy/cognee', '040000', 'tree');
  const matrix = entry(directory, revision, 'test/brain-real/matrix.test.ts', '100644', 'blob');
  const bytes = git(directory, ['cat-file', 'blob', matrix], { maxBuffer: 16 * 1024 * 1024 });
  return {
    tree: `${testBrainReal}:${deployCognee}`,
    trees: { testBrainReal, deployCognee },
    digest: hash(bytes),
  };
}

export function authorizeBrain(
  evaluation: Evaluation, entries: Entry[], policy: ApprovalPolicy, subject: Subject,
  candidateHarness: Omit<Harness, 'source' | 'qualificationEligible'>,
  developHarness: Omit<Harness, 'source' | 'qualificationEligible'>, now: Date,
): Pick<AuthorizationReceipt, 'authorization' | 'reason' | 'approval' | 'harness'> {
  const source = candidateHarness.tree === developHarness.tree && evaluation.proposedDigest === evaluation.policyDigest
    ? 'develop' : 'candidate-approved';
  const harness = harnessSchema.parse({ ...candidateHarness, source, qualificationEligible: source === 'develop' });
  const verdict = currentApproval(entries, evaluation, policy, subject, 'brain-real', now);
  if (!verdict.valid) return { authorization: 'denied', reason: verdict.reason, approval: null, harness };
  // inspect.ts includes both harness directories in proposedDigest. Keep an explicit invariant so
  // a future policy-path regression cannot turn a changed harness into an unchanged proposal.
  if (source === 'candidate-approved' && evaluation.proposedDigest === evaluation.policyDigest) {
    return { authorization: 'denied', reason: 'candidate harness is not covered by the proposed digest', approval: null, harness };
  }
  return {
    authorization: 'granted', reason: source === 'develop' ? 'Owner approved exact SHA with protected harness' :
      'Owner approved exact SHA and candidate harness digest',
    approval: { approvalId: verdict.approval.approvalId, expiresAt: verdict.approval.expiresAt }, harness,
  };
}

export async function candidateEvaluation(gh: GitHub, candidate: string, revision: string) {
  const tip = await control.currentDevelop(gh);
  if (candidate === tip) return { ...(await control.targetEvaluation(gh, candidate, revision)), pullRequest: null };
  const associated = z.array(z.object({
    number: numericId, state: z.string(),
    base: z.object({ ref: z.string(), repo: z.object({ id: numericId }) }), head: z.object({ sha }),
  })).max(100).parse(await gh.json(`commits/${candidate}/pulls?per_page=100`));
  const pulls = associated.filter(pull => pull.state === 'open' && pull.base.ref === 'develop' &&
    pull.base.repo.id === gh.context.id && pull.head.sha === candidate);
  if (pulls.length !== 1) throw new Error('Candidate must be the develop tip or the head of exactly one open develop PR');
  const pull = pulls[0];
  if (!pull) throw new Error('Open develop PR disappeared');
  return { ...(await control.evaluation(gh, pull.number, candidate, revision)), pullRequest: pull.number };
}

type Inspection = { evaluation: Evaluation; pullRequest: number | null };
type ProtectedHarness = Omit<Harness, 'source' | 'qualificationEligible'>;

export type BrainPreflightDependencies = {
  inspect: () => Promise<Inspection>;
  entries: (inspection: Inspection) => Promise<Entry[]>;
  candidateHarness: () => ProtectedHarness;
  developHarness: () => ProtectedHarness;
  now?: () => Date;
};

/** Build one receipt at the decision boundary; callers persist it before propagating an unavailable preflight. */
export async function preflightReceipt(
  repositoryId: number, candidate: string, policy: ApprovalPolicy, subject: Subject,
  dependencies: BrainPreflightDependencies,
): Promise<{ receipt: AuthorizationReceipt; error: Error | null }> {
  let inspected: Inspection | null = null;
  const now = dependencies.now ?? (() => new Date());
  try {
    inspected = await dependencies.inspect();
    const entries = await dependencies.entries(inspected);
    const candidateHarness = dependencies.candidateHarness();
    const developHarness = dependencies.developHarness();
    const checkedAt = now();
    return {
      receipt: authorizationReceiptSchema.parse({
        schemaVersion: 1, repositoryId, target: 'develop', candidateSha: candidate,
        pullRequest: inspected.pullRequest, evaluation: inspected.evaluation, checkedAt: checkedAt.toISOString(),
        ...authorizeBrain(inspected.evaluation, entries, policy, subject, candidateHarness, developHarness, checkedAt),
      }),
      error: null,
    };
  } catch (error) {
    const failure = error instanceof Error ? error : new Error('Unknown brain preflight failure');
    return {
      receipt: authorizationReceiptSchema.parse({
        schemaVersion: 1, repositoryId, target: 'develop', candidateSha: candidate,
        pullRequest: inspected?.pullRequest ?? null, evaluation: inspected?.evaluation ?? null,
        authorization: 'denied', reason: 'preflight unavailable', approval: null, harness: null,
        checkedAt: now().toISOString(),
      }),
      error: failure,
    };
  }
}

function writeReceipt(directory: string, receipt: AuthorizationReceipt) {
  mkdirSync(directory, { recursive: true });
  const staging = mkdtempSync(resolve(directory, '.receipt-'));
  try {
    const staged = resolve(staging, 'manifest.json');
    writeFileSync(staged, JSON.stringify(authorizationReceiptSchema.parse(receipt)), { flag: 'wx' });
    renameSync(staged, resolve(directory, 'manifest.json'));
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
  const output = z.string().min(1).parse(process.env.GITHUB_OUTPUT);
  const values = {
    authorization: receipt.authorization,
    approval_id: receipt.approval?.approvalId ?? '',
    expires_at: receipt.approval?.expiresAt ?? '',
    harness_tree: receipt.harness?.tree ?? '',
    harness_digest: receipt.harness?.digest ?? '',
    harness_source: receipt.harness?.source ?? '',
  };
  for (const [name, value] of Object.entries(values)) appendFileSync(output, `${name}=${value}\n`);
  const summary = process.env.GITHUB_STEP_SUMMARY;
  if (summary) appendFileSync(summary, `Brain authorization: ${receipt.authorization} (${receipt.reason})\n`);
}

export async function main(candidateDirectory: string, receiptDirectory: string) {
  const revision = control.runtime('brain-real.yml');
  const candidate = sha.parse(process.env.BRAIN_REAL_CANDIDATE_SHA);
  const gh = new GitHub();
  const policy = approvalPolicySchema.parse(JSON.parse(readFileSync(approvalPolicyPath, 'utf8')));
  const subject: Subject = { repositoryId: gh.context.id, target: 'develop', candidateSha: candidate };
  const checks = new RestChecks(fetch, gh.context.repository, policy.appId,
    z.string().min(1).parse(process.env.GH_TOKEN), null);
  const result = await preflightReceipt(gh.context.id, candidate, policy, subject, {
    inspect: () => candidateEvaluation(gh, candidate, revision),
    entries: async () => readLedger(await checks.list(candidate, ledgerName('develop')), policy, subject, checks.repoApi),
    candidateHarness: () => harnessAt(resolve(candidateDirectory), candidate),
    developHarness: () => harnessAt(process.cwd(), revision),
  });
  writeReceipt(resolve(receiptDirectory), result.receipt);
  if (result.error) throw result.error;
}

if (import.meta.main) {
  const [candidateDirectory, receiptDirectory] = process.argv.slice(2);
  if (!candidateDirectory || !receiptDirectory) throw new Error('Usage: brain-preflight.ts <candidate> <receipt-dir>');
  main(candidateDirectory, receiptDirectory).catch(error => {
    console.error('Brain preflight error:', error instanceof Error ? error.message : 'unknown error');
    process.exitCode = 1;
  });
}
