import { z } from 'zod';
import { canonicalDigest } from './digests.ts';
import { digest, EvidenceRefSchema, id, revision, RunPathSchema, timestamp, version } from './scope.ts';
import type { EvidenceRef } from './scope.ts';

// G5 / V2-017 contracts.
export const ExecutionProviderSchema = z.enum(['codex', 'claude']);
export type ExecutionProvider = z.infer<typeof ExecutionProviderSchema>;
export const ExecutionRoleSchema = z.enum(['builder', 'fixer', 'reviewer']);
export const ExecutionOperationSchema = z.enum(['claim_lease', 'create_worktree', 'restore_artifact', 'grant_mount', 'start']);
export type ExecutionOperation = z.infer<typeof ExecutionOperationSchema>;

export const ExecutionWriteSchema = z.strictObject({
  key: id, baseSha: z.string().regex(/^[0-9a-f]{40}$/u),
  baseRef: z.string().regex(/^refs\/heads\/[A-Za-z0-9][A-Za-z0-9._/-]*$/u),
  file: z.string().min(1).max(512).regex(/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/u)
    .refine(file => !file.split('/').some(part => ['.', '..', '.git'].includes(part.toLowerCase()))),
});
export type ExecutionWrite = z.infer<typeof ExecutionWriteSchema>;

export function publishDeliveryKey(action: string, attemptId: string) {
  return canonicalDigest({ action, attemptId });
}

// One rule for every reader of the host publish ledger: a recorded readback conflict voids the action's receipts.
export function hasLocalPublishConflict(db: { prepare(statement: string): { get(...parameters: string[]): unknown } },
  actionId: string): boolean {
  // Older ledgers only have g5_publish. The control reader opens them read-only.
  return !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='g5_publish_conflicts'").get()
    && !!db.prepare('SELECT 1 FROM g5_publish_conflicts WHERE action_id=?').get(actionId);
}

export function sandboxPublishArguments(write: ExecutionWrite, repositoryId: number): string {
  return canonicalDigest({ repositoryId, file: write.file, baseSha: write.baseSha, baseRef: write.baseRef,
    headPrefix: 'refs/heads/g5/' });
}

export const ExecutionRequestSchema = z.strictObject({
  version: z.literal(2), path: RunPathSchema, planDigest: digest, scopeEpoch: revision, approvalId: id,
  // Claim IDs are bearer credentials within the worker's scope. The caller must use its own claim ID.
  claimRequestId: id, invocationId: id,
  attemptId: id, reservationId: id, provider: ExecutionProviderSchema, role: ExecutionRoleSchema, sessionId: id,
  repositoryId: id, worktreeId: id, leaseId: id, leaseEpoch: revision, operation: ExecutionOperationSchema, write: ExecutionWriteSchema.optional(),
});
export type ExecutionRequest = z.infer<typeof ExecutionRequestSchema>;

export const containerIdSchema = z.string().regex(/^[a-f0-9]{64}$/);
export const imageIdSchema = z.string().regex(/^sha256:[a-f0-9]{64}$/);
export const daemonIdSchema = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9:-]{0,127}$/);
// Linux /proc/<pid>/stat field 22: start time in clock ticks since boot. Unique with boot ID and PID.
export const processStartSchema = z.string().regex(/^[0-9]{1,20}$/);

export const ProcessIdentitySchema = z.strictObject({
  version, path: RunPathSchema, provider: ExecutionProviderSchema, slotNonce: z.uuid(), invocationId: id,
  attemptId: id, sessionId: id, hostId: id, bootId: z.uuid(), daemonId: daemonIdSchema, containerId: containerIdSchema,
  imageId: imageIdSchema, startedAt: timestamp, pid: z.int().positive(), pgid: z.int().positive(), processStart: processStartSchema,
});
export type ProcessIdentity = z.infer<typeof ProcessIdentitySchema>;

// What the stop protocol asked for and what it could confirm are recorded separately.
export const RequestedSignalSchema = z.enum(['none', 'INT', 'TERM']);
export const SignalDeliverySchema = z.enum(['not_requested', 'confirmed', 'group_gone', 'unconfirmed']);
export const StopUnconfirmedReasonSchema = z.enum([
  'create_unknown', 'start_unknown', 'identity_mismatch', 'daemon_mismatch', 'daemon_unavailable', 'signal_unconfirmed',
  'exit_unconfirmed', 'removal_unconfirmed', 'readiness_timeout', 'release_failed', 'descendants_remaining',
  'descendants_unobservable',
]);
export type StopUnconfirmedReason = z.infer<typeof StopUnconfirmedReasonSchema>;
export const ContainerStateSchema = z.enum(['absent', 'created', 'running', 'exited', 'unknown']);
export const ProcessInventorySchema = z.strictObject({
  containerId: containerIdSchema.nullable(), containerState: ContainerStateSchema,
  processes: z.array(z.strictObject({ pid: z.int().positive(), pgid: z.int().positive(), processStart: processStartSchema })).max(256),
});
export type ProcessInventory = z.infer<typeof ProcessInventorySchema>;

// Evidence binds the observation to one attempt and slot nonce. hostProcesses is the host-side
// count of processes in the container's cgroup after removal (null: not observed).
export const StopObservationSchema = z.strictObject({
  attemptId: id, slotNonce: z.uuid(), daemonId: daemonIdSchema, containerId: containerIdSchema.nullable(),
  exited: z.boolean(), removed: z.boolean(), everStarted: z.boolean(), exitCode: z.int().min(0).max(255).nullable(),
  hostProcesses: z.int().nonnegative().nullable(),
});
export type StopObservation = z.infer<typeof StopObservationSchema>;

export function stopEvidence(observation: StopObservation): EvidenceRef {
  const parsed = StopObservationSchema.parse(observation);
  return { evidenceId: `stop:${parsed.attemptId}`, revision: 0, digest: canonicalDigest(parsed) };
}

const neverStarted = z.strictObject({
  version, outcome: z.literal('never_started'), path: RunPathSchema, attemptId: id, slotNonce: z.uuid(),
  observation: StopObservationSchema, evidence: EvidenceRefSchema, recordedAt: timestamp,
});
const verifiedStopped = z.strictObject({
  version, outcome: z.literal('verified_stopped'), identity: ProcessIdentitySchema, requestedSignal: RequestedSignalSchema,
  signalDelivery: SignalDeliverySchema, killed: z.boolean(), observation: StopObservationSchema, evidence: EvidenceRefSchema,
  recordedAt: timestamp,
});
const stopUnconfirmed = z.strictObject({
  version, outcome: z.literal('stop_unconfirmed'), path: RunPathSchema, attemptId: id, slotNonce: z.uuid(),
  reason: StopUnconfirmedReasonSchema, identity: ProcessIdentitySchema.nullable(), inventory: ProcessInventorySchema,
  recordedAt: timestamp,
});

function sameEvidence(evidence: EvidenceRef, observation: StopObservation) {
  const expected = stopEvidence(observation);
  return evidence.evidenceId === expected.evidenceId && evidence.revision === expected.revision && evidence.digest === expected.digest;
}

export const StopResultSchema = z.discriminatedUnion('outcome', [neverStarted, verifiedStopped, stopUnconfirmed]).superRefine((result, context) => {
  if (result.outcome === 'stop_unconfirmed') return;
  const { observation } = result;
  const attemptId = result.outcome === 'never_started' ? result.attemptId : result.identity.attemptId;
  const slotNonce = result.outcome === 'never_started' ? result.slotNonce : result.identity.slotNonce;
  const proven = observation.attemptId === attemptId && observation.slotNonce === slotNonce && observation.removed
    && sameEvidence(result.evidence, observation)
    && (result.outcome === 'never_started'
      ? !observation.everStarted
      : observation.exited && observation.everStarted && observation.hostProcesses === 0
        && observation.exitCode !== null && observation.containerId === result.identity.containerId
        && observation.daemonId === result.identity.daemonId
        && (result.requestedSignal === 'none') === (result.signalDelivery === 'not_requested'));
  if (!proven) context.addIssue({ code: 'custom', message: 'stop_evidence_not_bound_to_attempt' });
});
export type StopResult = z.infer<typeof StopResultSchema>;

export const ExecutionDenialReasonSchema = z.enum(['policy_unavailable', 'invalid_request', 'approval_required', 'g5_unverified_base_refresh']);
export type ExecutionDenialReason = z.infer<typeof ExecutionDenialReasonSchema>;
