import { z } from 'zod';
import { digest, EvidenceRefSchema, id, PlanPathSchema, RunPathSchema } from './scope.ts';

const base = { path: PlanPathSchema, planDigest: digest, source: EvidenceRefSchema, taskIds: z.array(id).max(128) };
export const ReplanEvidenceSchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...base, kind: z.enum(['failed_verification', 'rejected_approval', 'owner_constraint', 'scope_change']) }),
  z.strictObject({ ...base, kind: z.literal('invalidated_evidence'), invalidated: EvidenceRefSchema }),
  z.strictObject({ ...base, kind: z.literal('invalidated_grant'), grantId: id }),
  z.strictObject({ ...base, kind: z.literal('base_movement'), repositoryId: id, from: id, to: id,
    // The source resolver has verified exact-head checks and independent review for these tasks.
    unrelated: z.boolean(), reuseProof: z.strictObject({ revision: id, checkReceipt: digest,
      independentReviewReceipt: digest }).optional() }),
]);
export type ReplanEvidence = z.infer<typeof ReplanEvidenceSchema>;

const ids = z.array(id);
const taskScope = z.strictObject({ repositoryId: id, baseRevision: id, allowedPaths: z.array(z.string().max(512)) });
const delta = <T extends z.ZodType>(binding: T) => z.strictObject({ taskId: id,
  before: binding.nullable(), after: binding.nullable() });
const dod = z.array(z.strictObject({ dodId: id, assertion: z.string(), verificationCheckId: id, evidenceRequired: z.boolean() }));

export const ReplanCompletionSchema = z.strictObject({
  path: RunPathSchema, planDigest: digest, inputDigest: digest, exactRevision: id,
  checks: z.array(z.strictObject({ dodId: id, evidence: EvidenceRefSchema })).min(1).max(128),
});
export type ReplanCompletion = z.infer<typeof ReplanCompletionSchema>;

export const ReplanRecordSchema = z.strictObject({
  triggers: z.array(ReplanEvidenceSchema).min(1),
  rationale: id,
  diff: z.strictObject({ added: ids, removed: ids, changed: ids, bindings: ids,
    scope: z.array(delta(taskScope)), dod: z.array(delta(dod)) }),
  affected: ids,
  carried: z.array(ReplanCompletionSchema),
  findings: z.array(EvidenceRefSchema),
});
export type ReplanRecord = z.infer<typeof ReplanRecordSchema>;
