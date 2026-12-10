import { isDeepStrictEqual } from 'node:util';
import { z } from 'zod';
import { digest, evaluationSchema, guestFailureSchema, policyUnchanged, scopeSchema, sha, target } from './contract.ts';
import type { Evaluation, GuestFailure } from './contract.ts';

/**
 * Phase 1 approval ledger (design §3, O-4, O-8): every approval and revoke tombstone is an
 * append-only App check run on the candidate SHA. The canonical `trusted-admission/<target>`
 * check is recomputed from the full ledger on every invocation, never from a triggering event.
 */
export const approvalPolicyPath = 'tools/trusted-admission/approval-policy.json';
export const ledgerSchemaVersion = 1;
export const hour = 60 * 60 * 1000;
const id = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const instant = z.iso.datetime({ offset: false, precision: 3 });
const label = z.string().min(1).max(200);

export const approvalPolicySchema = z.strictObject({
  version: id,
  // Numeric App ID pinned for every read; never the variable that mints the JWT.
  appId: id,
  // Numeric GitHub user IDs. null until the Owner pins them: approve/revoke fail closed.
  ownerIds: z.array(id).min(1).max(8).nullable(),
  // Raising the epoch invalidates every approval issued under an older one.
  approverEpoch: id,
  maxTtlHours: z.number().int().positive().max(168),
  // The invalidator lowers a success this long before its deadline (fail early is allowed).
  invalidateMarginMinutes: z.number().int().nonnegative().max(24 * 60),
});
export type ApprovalPolicy = z.infer<typeof approvalPolicySchema>;

export const approvalKind = z.enum(['ci-policy', 'brain-real']);
export const approvalSchema = z.strictObject({
  schemaVersion: z.literal(ledgerSchemaVersion),
  type: z.literal('approval'),
  approvalId: z.string().regex(/^[0-9a-f]{32}$/),
  repositoryId: id,
  target,
  candidateSha: sha,
  kind: approvalKind,
  scope: scopeSchema,
  policySha: sha,
  policyVersion: id,
  policyDigest: digest,
  proposedDigest: digest,
  approvalPolicyVersion: id,
  approverEpoch: id,
  approverId: id,
  reviewRef: z.string().regex(/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/(?:pull|issues)\/\d+(?:#[\w-]+)?$/).max(300),
  reviewedSha: sha,
  issuedAt: instant,
  expiresAt: instant,
  // TA3-F-07: the approval this one replaces (the newest earlier one for subject and kind), or null.
  supersedes: z.string().regex(/^[0-9a-f]{32}$/).nullable(),
});
export const revocationSchema = z.strictObject({
  schemaVersion: z.literal(ledgerSchemaVersion),
  type: z.literal('revoke'),
  approvalId: z.string().regex(/^[0-9a-f]{32}$/),
  repositoryId: id,
  target,
  candidateSha: sha,
  revokerId: id,
  revokedAt: instant,
});
export const entrySchema = z.discriminatedUnion('type', [approvalSchema, revocationSchema]);
export type Approval = z.infer<typeof approvalSchema>;
export type Revocation = z.infer<typeof revocationSchema>;
export type Entry = z.infer<typeof entrySchema>;

const attempt = z.strictObject({ runId: id, attempt: id });
export const decisionSchema = z.strictObject({
  schemaVersion: z.literal(ledgerSchemaVersion),
  generation: id,
  admit: z.boolean(),
  guestFailure: guestFailureSchema.optional(),
  reason: label,
  repositoryId: id,
  target,
  candidateSha: sha,
  approvalPolicyVersion: id,
  // TA3-F-04/F-08: the PR and the protected controller request this decision belongs to.
  pullRequest: id.nullable(),
  request: attempt.nullable(),
  // Everything the invalidator needs without re-verifying expired artifacts.
  evaluation: evaluationSchema.nullable(),
  executor: attempt.nullable(),
  proofJobIds: z.array(id).max(256),
  approval: z.strictObject({ approvalId: z.string().regex(/^[0-9a-f]{32}$/), approverEpoch: id, expiresAt: instant })
    .nullable(),
  invalidateBy: instant.nullable(),
  decidedAt: instant,
}).refine(decision => !decision.guestFailure || !decision.admit);
export type Decision = z.infer<typeof decisionSchema>;

export const canonicalName = (name: z.infer<typeof target>) => `trusted-admission/${name}`;
export const ledgerName = (name: z.infer<typeof target>) => `trusted-admission-ledger/${name}`;
export const approvalExternalId = (approvalId: string) => `approve:${approvalId}`;
export const revocationExternalId = (approvalId: string) => `revoke:${approvalId}`;

export type Subject = { repositoryId: number; target: z.infer<typeof target>; candidateSha: string };

/** Check-run fields every reader authenticates before trusting a payload. */
export const checkRunSchema = z.object({
  id,
  name: z.string(),
  head_sha: z.string(),
  external_id: z.string().nullable(),
  status: z.string(),
  conclusion: z.string().nullable(),
  url: z.string(),
  app: z.object({ id }).nullable(),
  output: z.object({ title: z.string().nullable(), summary: z.string().nullable() }),
});
export type CheckRun = z.infer<typeof checkRunSchema>;

export const canonicalExternalId = 'canonical';
export const draftPending = 'PR is a draft; waiting for ready_for_review';

export function parseDecision(summary: string | null): Decision | null {
  try {
    return decisionSchema.parse(JSON.parse(summary ?? ''));
  } catch {
    return null;
  }
}

export function canonicalBody(decision: Decision) {
  const waiting = decision.reason === draftPending;
  return {
    name: canonicalName(decision.target), external_id: canonicalExternalId,
    conclusion: decision.admit ? 'success' as const : waiting ? null : 'failure' as const,
    title: decision.admit ? 'Admitted' : waiting ? 'Waiting for ready for review' : 'Denied',
    summary: JSON.stringify(decisionSchema.parse(decision)),
  };
}

export function canonicalRun(repoApi: string, appId: number, id: number, decision: Decision): CheckRun {
  const { name, external_id, conclusion, title, summary } = canonicalBody(decision);
  return { id, url: `${repoApi}/check-runs/${id}`, app: { id: appId }, name, external_id, conclusion,
    head_sha: decision.candidateSha, status: conclusion === null ? 'queued' : 'completed', output: { title, summary } };
}

/** Match the full canonical envelope and Decision while ignoring JSON formatting. */
export function canonicalDifferences(expected: CheckRun, observed: CheckRun): string[] {
  const differences: string[] = (['id', 'url', 'name', 'head_sha', 'external_id', 'status', 'conclusion'] as const)
    .filter(field => expected[field] !== observed[field]);
  if (expected.app?.id !== observed.app?.id) differences.push('app.id');
  if (expected.output.title !== observed.output.title) differences.push('output.title');
  const before = parseDecision(expected.output.summary);
  const after = parseDecision(observed.output.summary);
  if (!before || !after) differences.push('output.summary');
  else {
    for (const field of Object.keys(before) as (keyof Decision)[]) {
      if (!isDeepStrictEqual(before[field], after[field])) differences.push(`decision.${field}`);
    }
  }
  return differences;
}

/** Reject anything not produced by the pinned App for exactly this repository, SHA and name. */
export function authenticCheck(run: CheckRun, appId: number, subject: Subject, name: string, repoApi: string): boolean {
  return run.app?.id === appId && run.head_sha === subject.candidateSha && run.name === name &&
    run.url.startsWith(`${repoApi}/check-runs/`);
}

function sameSubject(entry: Subject, subject: Subject): boolean {
  return entry.repositoryId === subject.repositoryId && entry.target === subject.target &&
    entry.candidateSha === subject.candidateSha;
}

/**
 * Parse every ledger check of the pinned App for one subject. Anything malformed, mis-bound
 * or duplicated from our own App means the ledger cannot be trusted: throw and stay denied.
 */
export function readLedger(runs: CheckRun[], policy: ApprovalPolicy, subject: Subject, repoApi: string): Entry[] {
  const name = ledgerName(subject.target);
  const entries: Entry[] = [];
  const seen = new Set<string>();
  // Creation order (check-run IDs) is the ledger order; supersession is judged in this order.
  for (const run of [...runs].sort((a, b) => a.id - b.id)) {
    if (run.app?.id !== policy.appId || run.name !== name) continue; // forged or unrelated: ignore
    if (!authenticCheck(run, policy.appId, subject, name, repoApi)) throw new Error('Ledger check is bound elsewhere');
    const entry = entrySchema.parse(JSON.parse(run.output.summary ?? ''));
    const external = entry.type === 'approval' ? approvalExternalId(entry.approvalId) : revocationExternalId(entry.approvalId);
    if (!sameSubject(entry, subject) || run.external_id !== external || seen.has(external)) {
      throw new Error('Ledger entry is mis-bound or duplicated');
    }
    seen.add(external);
    entries.push(entry);
  }
  return entries;
}

export type Verdict = { valid: true; approval: Approval } | { valid: false; reason: string };

/** O-4: one approval is valid only for the exact SHA, scope, policy, identity and live window. */
export function checkApproval(
  approval: Approval, entries: Entry[], evaluation: Evaluation, policy: ApprovalPolicy, subject: Subject,
  kind: z.infer<typeof approvalKind>, now: Date,
): Verdict {
  const deny = (reason: string): Verdict => ({ valid: false, reason });
  const issued = Date.parse(approval.issuedAt);
  const expires = Date.parse(approval.expiresAt);
  if (!sameSubject(approval, subject) || approval.candidateSha !== evaluation.candidateSha) return deny('wrong SHA');
  if (approval.reviewedSha !== approval.candidateSha) return deny('review SHA differs');
  if (approval.kind !== kind) return deny('wrong approval kind');
  if (approval.scope !== evaluation.scope) return deny('wrong scope');
  // A brain-real approval remains bound to the policy content, but not to the controller commit:
  // an unrelated develop push may move policySha without changing the reviewed policy digest.
  if ((kind === 'ci-policy' && approval.policySha !== evaluation.policySha) ||
      approval.policyVersion !== evaluation.policyVersion || approval.policyDigest !== evaluation.policyDigest) {
    return deny('active policy changed');
  }
  if (approval.proposedDigest !== evaluation.proposedDigest) return deny('proposed policy differs');
  if (approval.approvalPolicyVersion !== policy.version) return deny('approval policy version changed');
  if (approval.approverEpoch !== policy.approverEpoch) return deny('approver epoch changed');
  if (!policy.ownerIds?.includes(approval.approverId)) return deny('approver is not an Owner');
  if (!(expires > issued) || expires - issued > policy.maxTtlHours * hour) return deny('TTL exceeds the limit');
  if (issued > now.getTime()) return deny('approval issued in the future');
  if (!(now.getTime() < expires)) return deny('approval expired');
  if (entries.some(entry => entry.type === 'revoke' && entry.approvalId === approval.approvalId)) {
    return deny('approval revoked');
  }
  return { valid: true, approval };
}

/**
 * TA3-F-07: only the newest approval for the subject and kind counts. Revoking or expiring it
 * never falls back to an older approval; the Owner must decide again. The newest must name
 * the previous one in `supersedes`, so two concurrent approvals deny until the Owner re-approves.
 */
export function latestApproval(entries: Entry[], kind: z.infer<typeof approvalKind>): Approval | undefined {
  return entries.filter((entry): entry is Approval => entry.type === 'approval' && entry.kind === kind).at(-1);
}

export function currentApproval(
  entries: Entry[], evaluation: Evaluation, policy: ApprovalPolicy, subject: Subject,
  kind: z.infer<typeof approvalKind>, now: Date,
): Verdict {
  const approvals = entries.filter((entry): entry is Approval => entry.type === 'approval' && entry.kind === kind);
  const newest = approvals.at(-1);
  if (!newest) return { valid: false, reason: 'no Owner approval' };
  if (newest.supersedes !== (approvals.at(-2)?.approvalId ?? null)) return { valid: false, reason: 'approval chain broken' };
  return checkApproval(newest, entries, evaluation, policy, subject, kind, now);
}

export type Attempt = z.infer<typeof attempt>;
export type Receipt = {
  binding: Evaluation & { repositoryId: number; pullRequest: number };
  controllerArtifact: { runId: number; attempt: number };
  executorArtifact: { runId: number; attempt: number };
  verifiedJobs: { jobId: number }[];
};

/** Lexicographic (runId, attempt) order of protected controller requests. */
export function newerRequest(a: Attempt | null | undefined, b: Attempt | null | undefined): boolean {
  if (!a) return false;
  if (!b) return true;
  return a.runId > b.runId || (a.runId === b.runId && a.attempt > b.attempt);
}

export type DecideOptions = {
  denial?: string;
  guestFailure?: GuestFailure;
  // Newest controller request recorded for the subject (pending marks and earlier decisions).
  latestRequest?: Attempt | null;
  request?: Attempt | null;
  pullRequest?: number | null;
};

/** The decision the publisher wants on the canonical check, before a generation is assigned. */
export function decide(
  receipt: Receipt | null, entries: Entry[], policy: ApprovalPolicy, subject: Subject, now: Date,
  options: DecideOptions = {},
): Omit<Decision, 'generation'> {
  const { denial, latestRequest = null } = options;
  const request = receipt ? { runId: receipt.controllerArtifact.runId, attempt: receipt.controllerArtifact.attempt }
    : options.request ?? null;
  const base = {
    schemaVersion: ledgerSchemaVersion, repositoryId: subject.repositoryId, target: subject.target,
    candidateSha: subject.candidateSha, approvalPolicyVersion: policy.version,
    pullRequest: receipt?.binding.pullRequest ?? options.pullRequest ?? null, request, decidedAt: now.toISOString(),
  } as const;
  // A denial after verification keeps the executor so a later Owner approval can re-verify it.
  const executor = receipt ? { runId: receipt.executorArtifact.runId, attempt: receipt.executorArtifact.attempt } : null;
  const deny = (reason: string, evaluation: Evaluation | null = null) => ({
    ...base, admit: false, reason, evaluation, executor: evaluation ? executor : null, proofJobIds: [],
    approval: null, invalidateBy: null,
  });
  if (denial) return { ...deny(denial), ...(options.guestFailure ? { guestFailure: options.guestFailure } : {}) };
  if (!receipt) return deny('no verified receipt');
  const evaluation = evaluationSchema.parse(Object.fromEntries(
    Object.entries(receipt.binding).filter(([key]) => key !== 'repositoryId' && key !== 'pullRequest')));
  if (receipt.binding.repositoryId !== subject.repositoryId || evaluation.target !== subject.target ||
      evaluation.candidateSha !== subject.candidateSha) return deny('receipt is bound to another subject');
  // TA3-F-04: only the current request may finish admission; an older run cannot re-raise.
  if (newerRequest(latestRequest, request)) return deny('superseded by a newer admission request', evaluation);
  if (evaluation.targetDigest !== evaluation.policyDigest) return deny('target policy differs from protected', evaluation);
  const admitted = {
    ...base, admit: true, evaluation, executor, proofJobIds: receipt.verifiedJobs.map(job => job.jobId),
  };
  if (policyUnchanged(evaluation)) {
    return { ...admitted, reason: 'verified receipt, policy unchanged', approval: null, invalidateBy: null };
  }
  const verdict = currentApproval(entries, evaluation, policy, subject, 'ci-policy', now);
  if (!verdict.valid) return deny(`policy change: ${verdict.reason}`, evaluation);
  const { approval } = verdict;
  const invalidateBy = new Date(Date.parse(approval.expiresAt) - policy.invalidateMarginMinutes * 60_000);
  // TA3-F-05: inside the invalidation margin a success is never (re)written.
  if (now.getTime() >= invalidateBy.getTime()) return deny('policy change: approval deadline reached', evaluation);
  return {
    ...admitted, reason: 'verified receipt, Owner approved the proposed policy',
    approval: { approvalId: approval.approvalId, approverEpoch: approval.approverEpoch, expiresAt: approval.expiresAt },
    invalidateBy: invalidateBy.toISOString(),
  };
}

export function effectiveApprovalDeadline(expiresAt: string, invalidateBy: string, policy: ApprovalPolicy): number {
  return Math.min(Date.parse(invalidateBy), Date.parse(expiresAt) - policy.invalidateMarginMinutes * 60_000);
}

/**
 * Re-check a published success against the current ledger and policy without re-verifying the
 * receipt. Used before raising, after raising, and by the expiry sweep.
 */
export function stillValid(
  decision: Decision, entries: Entry[], policy: ApprovalPolicy, activePolicyDigest: string, now: Date,
): { valid: boolean; reason: string } {
  if (!decision.admit) return { valid: false, reason: decision.reason };
  if (decision.approvalPolicyVersion !== policy.version) return { valid: false, reason: 'approval policy version changed' };
  if (!decision.evaluation || decision.evaluation.policyDigest !== activePolicyDigest) {
    return { valid: false, reason: 'protected policy changed' };
  }
  if (!decision.approval) return { valid: true, reason: 'policy unchanged' };
  if (!decision.invalidateBy ||
      now.getTime() >= effectiveApprovalDeadline(decision.approval.expiresAt, decision.invalidateBy, policy)) {
    return { valid: false, reason: 'approval deadline reached' };
  }
  const subject = { repositoryId: decision.repositoryId, target: decision.target, candidateSha: decision.candidateSha };
  const verdict = currentApproval(entries, decision.evaluation, policy, subject, 'ci-policy', now);
  if (!verdict.valid) return verdict;
  return verdict.approval.approvalId === decision.approval.approvalId
    ? { valid: true, reason: 'approval live' } : { valid: false, reason: 'approval superseded' };
}

/** Projection-relevant part of a decision in schema order; equal projections make a retry a no-op. */
export function projection(decision: Omit<Decision, 'generation'> | Decision): string {
  return JSON.stringify(decisionSchema.parse({ ...decision, generation: 1, decidedAt: new Date(0).toISOString() }));
}
