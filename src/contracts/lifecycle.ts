import { z } from 'zod';
import { REASONING_RECONCILIATION_REQUIRED } from '../temporal/workflows/protocol.ts';
import { digest, EvidenceRefSchema, id, revision, text, timestamp } from './scope.ts';

export const WaitSchema = z.strictObject({
  kind: z.enum(['question', 'handoff', 'approval', 'timer']),
  reference: EvidenceRefSchema,
  epoch: revision,
  deadline: timestamp,
  recipientDigest: digest.optional(),
});
export type GoalWait = z.infer<typeof WaitSchema>;

// These are application commands. Only the safe projection in temporal/wire.ts
// crosses the Temporal boundary.
export const OwnerControlSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('start_reasoning'), question: text.optional() }),
  z.strictObject({ kind: z.literal('start_approved_reasoning') }),
  z.strictObject({ kind: z.literal('reassign_handoff'), wait: EvidenceRefSchema, epoch: revision, recipientDigest: digest }),
  z.strictObject({ kind: z.literal('answer'), wait: EvidenceRefSchema, epoch: revision, answer: EvidenceRefSchema }),
  z.strictObject({ kind: z.literal('stop') }),
  z.strictObject({ kind: z.literal('cancel'), reason: EvidenceRefSchema, confirmed: z.literal(true) }),
  z.strictObject({ kind: z.literal('resume'), evidence: EvidenceRefSchema }),
  z.strictObject({ kind: z.literal('resume_blocked'), blockId: z.uuid(), expectedGeneration: revision.optional(), evidence: EvidenceRefSchema }),
  z.strictObject({ kind: z.literal('finish_cancel'), evidence: EvidenceRefSchema }),
  z.strictObject({ kind: z.literal('critique') }),
  z.strictObject({ kind: z.literal('verify') }),
  z.strictObject({ kind: z.literal('complete'), evidence: EvidenceRefSchema }),
  z.strictObject({ kind: z.literal('abandon'), reason: EvidenceRefSchema, evidence: EvidenceRefSchema }),
]);
export const WorkerControlSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('reasoned'), checkpoint: EvidenceRefSchema, wait: WaitSchema.nullable() }),
  z.strictObject({ kind: z.literal('expire'), wait: EvidenceRefSchema, epoch: revision }),
  z.strictObject({ kind: z.literal('stall'), reason: z.literal(REASONING_RECONCILIATION_REQUIRED).optional(),
    reasoningSequence: revision.optional() }),
]);

export const LifecycleRecordSchema = z.discriminatedUnion('kind', [
  ...OwnerControlSchema.options,
  ...WorkerControlSchema.options,
  z.strictObject({ kind: z.literal('resume_admission'), evidence: EvidenceRefSchema }),
  z.strictObject({ kind: z.literal('create') }),
  z.strictObject({ kind: z.literal('plan'), wait: WaitSchema.optional() }),
  z.strictObject({ kind: z.literal('approve'), approvalId: id }),
  z.strictObject({ kind: z.literal('admitted'), approvalId: id }),
  z.strictObject({ kind: z.literal('reject') }),
  z.strictObject({ kind: z.literal('material_replan'), wait: WaitSchema.optional() }),
  z.strictObject({ kind: z.literal('other') }),
]);
export type LifecycleRecord = z.infer<typeof LifecycleRecordSchema>;
export type OwnerControl = z.infer<typeof OwnerControlSchema>;
export type WorkerControl = z.infer<typeof WorkerControlSchema>;
