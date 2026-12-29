import { createHash } from 'node:crypto';
import { z } from 'zod';
import { v2UnitShard, verificationShard } from '../ci-shards.ts';
import { pilotCasesBySlot, temporalPilotCritiqueASlot, temporalPilotCritiqueBSlot, temporalPilotCritiqueSlot, temporalPilotDispatchPlannerSlot, temporalPilotSlot,
  temporalPilotTransitionCloseSlot } from './temporal-pilot.ts';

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
  title: label, minimum: id, requiredCase: label.optional(), requiredCases: z.array(label).min(1).optional(),
  skipped: count.optional(),
  conditionalCases: z.array(label).refine(names => new Set(names).size === names.length, 'Duplicate conditional case').optional(),
  pilotCases: z.array(label).min(1).refine(names => new Set(names).size === names.length, 'Duplicate pilot case').optional(),
  // #578: derived only by the protected retirement rule (retirement.ts), never read from a policy file.
  retiredCases: z.array(z.string().min(1).max(4096)).min(1)
    .refine(names => new Set(names).size === names.length, 'Duplicate retired case').optional(),
  retirement: z.strictObject({ from: id, to: id, count: id, measurementDigest: z.string().regex(/^[0-9a-f]{64}$/),
    proofDigest: z.string().regex(/^[0-9a-f]{64}$/) }).optional(),
}).refine(({ slot, skipped, conditionalCases, pilotCases }) =>
  (skipped === undefined && conditionalCases === undefined) ||
  (v2UnitShard(slot) !== undefined && skipped !== undefined && conditionalCases !== undefined &&
    skipped >= conditionalCases.length && pilotCases === undefined),
  'Unit skip expectations require both skipped and conditionalCases on a V2 unit slot')
  .refine(({ skipped, conditionalCases, retiredCases, retirement }) => (retiredCases === undefined && retirement === undefined) ||
    (skipped !== undefined && conditionalCases !== undefined &&
      (retiredCases ?? []).every(name => !conditionalCases.includes(name))),
  'Retired cases require unit skip expectations and cannot name a conditional case')
  .refine(({ minimum, retirement }) => retirement === undefined ||
    (retirement.to === minimum && retirement.to < retirement.from && retirement.from - retirement.count <= retirement.to),
  'A retirement must lower the minimum by at most its counted cases');
const gate = z.discriminatedUnion('kind', [checkGate, tapGate]);
/** The policy the protected checkout enforces, including gate fields only protected code derives. */
export const effectivePolicySchema = z.strictObject({
  version: id,
  gateVersion: id,
  roster: z.array(gate).min(2).max(256).refine(
    roster => roster[0]?.slot === 'v2' && new Set(roster.map(entry => entry.slot)).size === roster.length,
    'Policy requires v2 first and unique slot IDs',
  ),
});
/** A policy file. A candidate cannot declare retired cases. */
export const policySchema = effectivePolicySchema.refine(
  policy => policy.roster.every(entry => entry.kind !== 'tap' || (entry.retiredCases === undefined && entry.retirement === undefined)),
  'Retired cases come only from the protected retirement rule',
);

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
    requiredCase: label.optional(), requiredCases: z.array(label).optional(), conditionalPassed: count.optional(),
  }),
]);
export const supervisorStep = z.enum([
  'start', 'port', 'seed', 'checkout', 'tree', 'toolchain', 'install', 'verify', 'fixture', 'gate', 'residue', 'report',
]);
export const testFailureType = z.enum(['testCodeFailure', 'hookFailed', 'testTimeoutFailure', 'subtestsFailed', 'cancelledByParent']);
export const unknownEvidence = 'unknown';
const unknown = z.literal(unknownEvidence);
// Protected case labels. A candidate can select a label by exact match, never supply its text.
const cancellationCases = ['before_launch', 'running', 'probe_lost', 'publish_dispatched', 'stop_before_cancel']
  .map(boundary => `#289 G5 attempt cancellation via Owner CLI and worker entry: ${boundary}`);
const publicationCases = ['two-workers', 'cancel-before-push', 'cancel-before-pull', 'revoke-before-push', 'revoke-before-pull', 'read-after-push']
  .map(boundary => `#288 G5 publication via worker entry and Owner CLI: ${boundary}`);
const caseLabels = {
  'integration-postgres-a-entry': [
    '#381 pilot checkpoint keeps legacy turn refs through attempt migration',
    '#415/A-01 dispatched pilot turns keep their slot',
    '#415/A-04 authenticated pre-start readback controls critic retirement',
    '#441/A-03 transition receipt writes require the pilot provision login',
    '#350/A-01 Telegram checkpoint baseline requires the pilot provision login',
    '#450/A-02 pre-plan close SQL requires the pilot control login',
    '#454/A-01 caller grant receipts require the pilot provision login',
    '#454/A-02 create predecessor migration preserves historical caller receipts',
  ],
  'integration-postgres-a': ['G4 #272 Telegram catalog replay with PostgreSQL'],
  // Stored schema-v1 canonical decisions still carry this slot.
  'integration-postgres-b': [...cancellationCases, ...publicationCases],
  'integration-postgres-b-publication': [
    '#415/A-03 publication requires a bound publisher',
    '#415/A-06 publication evidence requires the independent reader',
    '#443/A1 provisioning login cannot write verifier receipts',
    '#443/A1 signed verifier proof binds the receipt and conflicts preserve the original',
    '#443/A1 verifier ingest serializes with production revoke',
    '#504 P06 saved work binds P07 publication input',
    ...publicationCases,
  ],
  'integration-postgres-b-publication-reconcile': [
    '#351 G5 CLI Telegram binding and concurrent run conflict',
    '#351 G5 CLI Telegram binding and concurrent topic conflict',
    ...cancellationCases,
    '#411 builder usage survives execution worker death before settlement',
    '#384 G5 lost PR acknowledgement reconciles the original attempt',
    '#506 P08 independent readback binds the original publication receipt',
  ],
  'integration-postgres-b-recovery': [
    '#415/A-02 Owner quarantine resolution requires trusted proof',
    '#415/A-05 abandon decision belongs to its Owner command',
    '#384 G5 lost push acknowledgement runs only the pending pull',
    '#384 G5 prepare without delivery recovers one successor',
    '#379 all three expired grants renew through SQL completion',
    '#379 Temporal authorization fence rejects renewal without writes',
    '#379 root revocation blocks export, claim and SQL completion',
    '#380 C07 successor preserves the run budget and late settlement',
    '#380 C21 overlapping windows and shared account reservations',
    '#382 G5 pre-lease resume after signed renewal and competing commands',
  ],
  'integration-postgres-b-recovery-resume': [
    '#473 execution entry diagnostics preserve PostgreSQL and SQLite boundaries',
    '#497 Owner releases a stopped claim after caller grant expiry',
    '#499 Owner releases pre-publish denials with zero publication effects',
    '#538 G5 resumes the same run after pre-publish denial',
    '#545 G5 reissues expired caller grants without a deployment transition',
    '#544 G5 resumes a pre-#503 denial with Owner proof',
    '#587 G5 resumes the CP2 tuple after three renewals',
  ],
  'integration-postgres-c': [
    ...['ready', 'queued', 'revoked', 'fenced'].map(mode => `#365 production dispatch and planning: ${mode}`),
    '#372 G5 pilot launcher manifests bind each run to its G3 window',
    '#352 Telegram host lease and conflict stop',
    '#352 Telegram host gate fences dispatch and reply',
    '#352 Telegram host release pin, bot custody and log redaction',
    '#354 feedback records both note types',
    '#354 feedback replay and rollback are atomic',
    '#354 feedback rejects stale and unbound reviews',
  ],
  'integration-temporal-lifecycle': [
    'production reasoning worker entry refuses missing Brain config, credential binding and required adapters before connecting',
    '#244 Temporal schema resume and frontend readiness',
    'owner cancellation immediately after the first workflow projection reaches cancelled',
  ],
  ...pilotCasesBySlot,
  'integration-launcher': ['G2-02 combined Temporal to #43 to Docker launcher with stub credentials'],
  'integration-g5-stop': ['VerifiedStopUnder20ContendedRuns'],
  'integration-g5-workspace': ['FixRoundResumesSameSessionAndTree', 'G4 #272 Telegram catalog poll and publication replay'],
} satisfies Record<string, readonly string[]>;
/** Any label of the protected case registry, in any slot (pilot lists included). */
export function isProtectedCaseLabel(name: string): boolean {
  return Object.values(caseLabels).some(labels => (labels as readonly string[]).includes(name));
}
export function protectedCaseLabel(gateSlot: string, name: string) {
  return Object.entries(caseLabels).find(([key]) => key === gateSlot)?.[1].find(label => label === name) ?? unknownEvidence;
}

const transitionCloseFiles = [
  'temporal-pilot-deployment-transition.test.ts',
  'temporal-pilot-verifier-revoke.test.ts',
  'temporal-pilot-verifier-expiry.test.ts',
  'temporal-pilot-preplan-close-proof.test.ts',
  'temporal-pilot-preplan-close-race.test.ts',
  'temporal-pilot-preplan-close-retry-cancel.test.ts',
  'temporal-pilot-preplan-close-retry-finish.test.ts',
  'temporal-pilot-preplan-close-transition.test.ts',
  'temporal-pilot-preplan-close-work.test.ts',
  'temporal-pilot-preplan-close-readiness.test.ts',
];

const fileLabels = {
  'integration-postgres-a-entry': ['postgres-a-entry.test.ts', 'postgres-persistence-fixture.ts'],
  'integration-postgres-a': ['postgres.test.ts', 'postgres-persistence-fixture.ts'],
  'integration-postgres-b': ['postgres-g5.test.ts'],
  'integration-postgres-b-publication': ['postgres-g5-publication.test.ts', 'postgres-g5-publication.ts'],
  'integration-postgres-b-publication-reconcile': ['postgres-g5-publication-reconcile.test.ts', 'postgres-g5-publication.ts'],
  'integration-postgres-b-recovery': ['postgres-g5-recovery.test.ts', 'postgres-g5-recovery.ts'],
  'integration-postgres-b-recovery-resume': ['postgres-g5-recovery-resume.test.ts', 'postgres-g5-recovery-resume.ts'],
  'integration-postgres-c': ['postgres-g5-admission.test.ts', 'telegram-host-poll.test.ts'],
  'integration-temporal-lifecycle': ['temporal.test.ts'],
  [temporalPilotSlot]: [
    'temporal-pilot-dispatch.test.ts', 'temporal-pilot-dispatch-policy.test.ts', 'temporal-pilot-dispatch-recovery.test.ts', 'temporal-pilot-planner.test.ts',
    ...transitionCloseFiles, 'temporal-pilot-telegram-policy-transition.test.ts',
    'temporal-pilot-caller-reissue.test.ts', 'temporal-pilot-caller-reissue-proofs.test.ts',
    'temporal-pilot-caller-reissue-legacy.test.ts', 'temporal-pilot-critique.test.ts', 'temporal-pilot-critique-recovery.test.ts',
  ],
  [temporalPilotDispatchPlannerSlot]: [
    'temporal-pilot-dispatch.test.ts', 'temporal-pilot-dispatch-policy.test.ts', 'temporal-pilot-dispatch-recovery.test.ts',
    'temporal-pilot-planner.test.ts', ...transitionCloseFiles,
  ],
  [temporalPilotTransitionCloseSlot]: [...transitionCloseFiles, 'temporal-pilot-telegram-policy-transition.test.ts'],
  [temporalPilotCritiqueASlot]: ['temporal-pilot-critique.test.ts'],
  [temporalPilotCritiqueBSlot]: [
    'temporal-pilot-critique-recovery.test.ts', 'temporal-pilot-role-routes.test.ts',
    'temporal-pilot-caller-reissue.test.ts', 'temporal-pilot-caller-reissue-proofs.test.ts',
    'temporal-pilot-caller-reissue-legacy.test.ts',
  ],
  [temporalPilotCritiqueSlot]: [
    'temporal-pilot-critique.test.ts', 'temporal-pilot-critique-recovery.test.ts',
    'temporal-pilot-caller-reissue.test.ts', 'temporal-pilot-caller-reissue-proofs.test.ts',
    'temporal-pilot-caller-reissue-legacy.test.ts',
  ],
  'integration-temporal-workflow': ['workflow.test.ts'],
  'integration-temporal-brain': ['brain.test.ts'],
  'integration-temporal-br20': ['br20-stock.test.ts'],
  'integration-cognee': ['brain-f05-cognee.test.ts', 'brain-receiver-ledger.ts', 'postgres-persistence-fixture.ts',
    'brain-f05-temporal-cases.ts', 'brain-f05-temporal.ts'],
  'integration-launcher': ['launcher.test.ts'],
  'integration-g5-stop': ['execution-stop.test.ts'],
  'integration-g5-workspace': ['workspace-leases.test.ts'],
} satisfies Record<string, readonly string[]>;
export function protectedFileLabel(gateSlot: string, name: string) {
  return Object.entries(fileLabels).find(([key]) => key === gateSlot)?.[1].find(label => label === name) ?? unknownEvidence;
}

const failureDiagnostic = z.strictObject({
  slot, step: supervisorStep, exit: id.max(255), ordinal: id.or(unknown),
  file: z.enum(Object.values(fileLabels).flat()).or(unknown).optional(),
  name: z.enum([...Object.values(caseLabels).flat(), ...Object.values(fileLabels).flat()]).or(unknown),
  failureType: testFailureType.or(unknown),
  pass: count.or(unknown), fail: count.or(unknown), skip: count.or(unknown),
  tapBytes: count.max(8 * 1024 * 1024).or(unknown),
});
function currentFailureLabel({ slot, file, name }: z.infer<typeof failureDiagnostic>) {
  return (file === undefined || protectedFileLabel(slot, file) === file) &&
    (protectedCaseLabel(slot, name) === name || name === file);
}
const guestFailure = z.strictObject({
  executor: attempt, checkRunId: id, diagnostic: failureDiagnostic.refine(currentFailureLabel),
});
export const guestFailureSchema = guestFailure.extend({
  // Stored canonical decisions issued before #480 still carry the original slot labels.
  diagnostic: failureDiagnostic.refine(diagnostic => {
    if (currentFailureLabel(diagnostic)) return true;
    const { slot, name, file } = diagnostic;
    if (slot === 'integration-postgres-a') {
      return (file === undefined || file === unknownEvidence || file === 'postgres.test.ts') &&
        protectedCaseLabel('integration-postgres-a-entry', name) === name;
    }
    // Decisions issued before the #558 cut-over report the resume cases under the recovery slot, through the
    // recovery entry or (during the transition) the shared resume registrar.
    const companion = new Map([['integration-postgres-b-publication', 'integration-postgres-b-publication-reconcile'],
      ['integration-postgres-b-recovery', 'integration-postgres-b-recovery-resume']]).get(slot);
    const transitionFile = slot === 'integration-postgres-b-recovery' && file === 'postgres-g5-recovery-resume.ts';
    return companion !== undefined &&
      (file === undefined || protectedFileLabel(slot, file) === file || transitionFile) &&
      protectedCaseLabel(companion, name) === name;
  }),
});
const hostRejection = z.strictObject({
  slot, kind: z.literal('host-rejection'), reason: z.enum(['tap', 'observation', 'postgres-case-multiset']),
  counts: z.strictObject({ directPassed: count, skipped: count, conditionalPassed: count, failed: count, todo: count }).optional(),
});
export const failureReceiptSchema = guestFailure.extend({
  diagnostic: z.union([failureDiagnostic.refine(currentFailureLabel), hostRejection]),
  schemaVersion: z.literal(schemaVersion), requestArtifact: artifact, nonce: digest, measuredSha: sha,
});
export type GuestFailure = z.infer<typeof guestFailureSchema>;
export type FailureReceipt = z.infer<typeof failureReceiptSchema>;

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
  policy: effectivePolicySchema,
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

export function unitExpectation(gate: Extract<Policy['roster'][number], { kind: 'tap' }>) {
  const legacy = v2UnitShard(gate.slot);
  if (!legacy) return undefined;
  // Legacy request and policy blobs retain their original digest during rollout.
  return { skipped: gate.skipped ?? legacy.skipped, conditionalCases: gate.conditionalCases ?? legacy.conditionalCases };
}

export function selectRoster(policy: Policy, scope: Evaluation['scope']): Policy['roster'] {
  if (scope === 'none') return [];
  return scope === 'v2' ? policy.roster.filter(gate => gate.kind === 'check' || v2UnitShard(gate.slot)) : policy.roster;
}

/** Only the protected roster can opt into split dispatch. The base still calls the full check. */
export function gateCommand(gate: Policy['roster'][number], roster: Policy['roster']): string {
  return gate.kind === 'check' && roster.some(entry => v2UnitShard(entry.slot)) ? verificationShard.script : gate.script;
}

export function executorRequest(binding: RequestManifest['binding'], policy: Policy,
  controller: RequestManifest['controller'], nonce: string): RequestManifest {
  return requestManifestSchema.parse({
    schemaVersion, binding, roster: selectRoster(policy, binding.scope), controller, nonce,
  });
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
 * A candidate that proposes a policy change runs protected commands with guarded proposed TAP expectations. Only the S3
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
