import { createHash } from 'node:crypto';
import { z } from 'zod';

export const schemaVersion = 1;
export const policyPath = 'tools/trusted-admission/policy.json';
export const sha = z.string().regex(/^[0-9a-f]{40}$/).refine(value => value !== '0'.repeat(40));
export const target = z.enum(['develop', 'master']);
export function controllerEvent(branch: z.infer<typeof target>) {
  return branch === 'develop' ? 'pull_request_target' : 'workflow_dispatch';
}
export const digest = z.string().regex(/^[0-9a-f]{64}$/);
const id = z.number().int().positive();
const count = z.number().int().nonnegative();
const label = z.string().min(1).max(200);
const slot = z.string().regex(/^(?:v2|integration-[a-z0-9]+(?:-[a-z0-9]+)*)$/).max(80);
const script = z.string().regex(/^[a-z][a-z0-9:-]*$/).max(80);

const checkGate = z.strictObject({
  slot: z.literal('v2'), kind: z.literal('check'), script: z.literal('check'),
});
const tapGate = z.strictObject({
  slot: slot.refine(value => value !== 'v2'), kind: z.literal('tap'), script,
  title: label, minimum: id, requiredCase: label.optional(),
});
const gate = z.discriminatedUnion('kind', [checkGate, tapGate]);
export const policySchema = z.strictObject({
  version: id,
  gateVersion: id,
  roster: z.array(gate).min(2).max(256).refine(
    roster => roster[0]?.slot === 'v2' && new Set(roster.map(entry => entry.slot)).size === roster.length,
    'Policy requires v2 first and unique slot IDs',
  ),
});

export const scopeSchema = z.enum(['none', 'v2', 'full']);
export const evaluationSchema = z.strictObject({
  target,
  baseSha: sha,
  mergeBaseSha: sha,
  candidateSha: sha,
  policySha: sha,
  policyVersion: id,
  policyDigest: digest,
  targetDigest: digest,
  proposedDigest: digest,
  policyChanged: z.boolean(),
  scope: scopeSchema,
  rosterDigest: digest,
});

const attempt = z.strictObject({ runId: id, attempt: id });
const artifact = attempt.extend({ artifactId: id, contentDigest: digest });
const requestBinding = evaluationSchema.extend({ repositoryId: id, pullRequest: id });
export const requestManifestSchema = z.strictObject({
  schemaVersion: z.literal(schemaVersion),
  binding: requestBinding,
  roster: z.array(gate).max(256),
  controller: attempt,
  nonce: digest,
});
export const observationSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('check'), script, checkPassed: z.boolean(), buildPassed: z.boolean() }),
  z.strictObject({
    kind: z.literal('tap'), script, title: label, minimum: id.optional(), suiteCount: count, suitePassed: z.boolean(),
    tests: count, directPassed: count, failed: count, skipped: count, todo: count,
    requiredCase: label.optional(),
  }),
]);
const proof = attempt.extend({
  slot, jobId: id, gateStep: id, gateVersion: id, inputDigest: digest,
  measuredSha: sha, executed: z.boolean(), exitCode: count, gateConclusion: label,
  observation: observationSchema,
});
export const resultManifestSchema = z.strictObject({
  schemaVersion: z.literal(schemaVersion),
  controllerArtifact: artifact,
  nonce: digest,
  executor: attempt,
  proofs: z.array(proof).max(256),
  coordinatorCheckRunIds: z.array(id).min(2).max(3).optional(),
});

const workflow = z.strictObject({
  id,
  path: z.string().regex(/^\.github\/workflows\/[a-zA-Z0-9_.-]+\.ya?ml$/),
  ref: z.string().regex(/^refs\/heads\/(?:develop|master)$/),
  revision: sha,
  blob: sha,
});
const expectedRun = attempt.extend({ workflow });
const observedRun = expectedRun.extend({
  repositoryId: id, event: label, status: label, conclusion: label.nullable(),
});
const job = attempt.extend({
  id,
  status: label,
  conclusion: label.nullable(),
  steps: z.array(z.strictObject({ number: id, status: label, conclusion: label.nullable() })).max(256),
});
const payload = z.strictObject({
  // Digest of the exact UTF-8 manifest file, after authenticating the artifact download.
  artifact,
  text: z.string().max(1024 * 1024),
});

export const contextSchema = z.strictObject({
  // Resolved from the current protected policy, PR and bound execution request.
  binding: requestBinding,
  policy: policySchema,
  controller: expectedRun,
  executor: expectedRun,
  // Protected scheduler assignment for this attempt. Job/step display names carry no identity.
  slots: z.record(slot, z.strictObject({ jobId: id, gateStep: id })),
});
export const evidenceSchema = z.strictObject({
  // Run snapshots are the latest from the authenticated provider, including
  // unsuccessful attempts. Job pages are fetched for the exact requested attempt.
  controller: observedRun,
  executor: observedRun,
  request: payload,
  result: payload,
  jobPages: z.array(attempt.extend({
    page: id, totalCount: count, jobs: z.array(job).max(100),
  })).min(1).max(3),
});

export type Policy = z.infer<typeof policySchema>;
export type Evaluation = z.infer<typeof evaluationSchema>;
export type Context = z.infer<typeof contextSchema>;
export type Evidence = z.infer<typeof evidenceSchema>;
export type RequestManifest = z.infer<typeof requestManifestSchema>;
export type ResultManifest = z.infer<typeof resultManifestSchema>;

export function hash(bytes: string | Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex');
}

export function selectRoster(policy: Policy, scope: Evaluation['scope']): Policy['roster'] {
  if (scope === 'none') return [];
  return scope === 'v2' ? policy.roster.slice(0, 1) : policy.roster;
}

export function rosterDigest(roster: Policy['roster']): string {
  // The schema fixes property order. Roster order is part of the execution contract.
  return hash(JSON.stringify(z.array(gate).parse(roster)));
}

/** Hard reject: the target tip must carry exactly the protected policy that runs the chain. */
export function requireProtectedPolicy(evaluation: Pick<Evaluation, 'targetDigest' | 'policyDigest'>): void {
  if (evaluation.targetDigest !== evaluation.policyDigest) {
    throw new Error('Admission policy differs from protected develop');
  }
}

/**
 * A candidate that proposes a policy change still runs the protected roster. Only the S3
 * publisher may admit it, and only with an Owner approval bound to the exact proposed digest.
 */
export function policyUnchanged(evaluation: Evaluation): boolean {
  return !evaluation.policyChanged && evaluation.proposedDigest === evaluation.policyDigest;
}

export function requireUnchangedPolicy(evaluation: Evaluation): void {
  requireProtectedPolicy(evaluation);
  if (!policyUnchanged(evaluation)) {
    throw new Error('Admission policy changed; an Owner approval of the proposed digest is required');
  }
}
