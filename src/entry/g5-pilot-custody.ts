import { z } from 'zod';
import { PlanVersionSchema, ReplanDecisionSchema } from '../contracts/domain.ts';
import { GrantSchema } from '../contracts/expansion.ts';
import { ReplanCompletionSchema, ReplanEvidenceSchema } from '../contracts/replan.ts';
import { digest, EvidenceRefSchema, id, PlanPathSchema, revision, SubjectSchema } from '../contracts/scope.ts';
import { CompletionReadback } from '../persistence/replan.ts';

export const PilotCustodyPlanSchema = z.strictObject({
  environmentId: id, policyDigest: digest, path: PlanPathSchema, planDigest: digest,
  memberships: z.array(z.strictObject({
    name: z.enum(['owner', 'worker']), role: z.enum(['owner', 'service']), subject: SubjectSchema,
    epoch: revision, purposes: z.array(id), privileges: z.array(id),
  })),
  grants: z.record(z.string(), GrantSchema.refine(grant => grant.kind === 'direct')),
  baseReviewer: z.strictObject({ subject: SubjectSchema, publicKey: z.string().max(512) }).optional(),
  replans: z.array(z.strictObject({
    decision: ReplanDecisionSchema,
    evidence: ReplanEvidenceSchema.array().min(1),
    candidate: PlanVersionSchema.optional(),
    completions: z.array(z.strictObject({ proof: ReplanCompletionSchema, receipt: EvidenceRefSchema, readback: CompletionReadback })).max(128).optional(),
    baseReviewSignature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u).optional(),
  })).max(8).optional(),
});
