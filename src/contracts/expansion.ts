import { z } from 'zod';
import {
  digest, EvidenceRefSchema, expiresAfter, id, OrganizationSchema, OwnershipRootSchema, PersonalDomainSchema, ProductSchema,
  revision, sameScope, ScopeSchema, SubjectSchema, timestamp, version,
} from './scope.ts';
import type { PlanPath } from './scope.ts';

export const BrainSchema = z.discriminatedUnion('kind', [
  z.strictObject({ version, kind: z.literal('personal'), scope: PersonalDomainSchema,
    brainId: id, ownerPrincipalId: id, keyId: id }),
  z.strictObject({ version, kind: z.literal('company'), scope: OrganizationSchema,
    brainId: id, ownerPrincipalId: id, keyId: id }),
  z.strictObject({ version, kind: z.literal('product'), scope: ProductSchema,
    brainId: id, ownerPrincipalId: id, keyId: id }),
]);
export type Brain = z.infer<typeof BrainSchema>;
const brainParent = { scope: z.union([ProductSchema, OwnershipRootSchema]), brainId: id };
export const SourceSchema = z.strictObject({
  version, ...brainParent, sourceId: id, sourceRevision: id, aclRevision: revision,
  collectorPrincipalId: id, digest, observedAt: timestamp,
});
export type Source = z.infer<typeof SourceSchema>;
const ClassificationSchema = z.enum(['public', 'internal', 'confidential', 'private']);
export const DocumentSchema = z.strictObject({
  version, ...brainParent, documentId: id, source: SourceSchema, digest,
  classification: ClassificationSchema, freshUntil: timestamp,
}).refine(row => row.brainId === row.source.brainId && sameScope(row.scope, row.source.scope), 'wrong_source_parent');
export type Document = z.infer<typeof DocumentSchema>;
export const MemoryRecordSchema = z.strictObject({
  version, brain: BrainSchema, memoryId: id, revision, ownerPrincipalId: id, authorPrincipalId: id,
  kind: z.enum(['semantic', 'episodic', 'procedural', 'decision']), classification: ClassificationSchema,
  verification: z.discriminatedUnion('status', [
    z.strictObject({ status: z.literal('unverified') }),
    z.strictObject({ status: z.literal('verified'), verifierPrincipalId: id, evidence: EvidenceRefSchema }),
  ]),
  document: DocumentSchema, lineage: z.array(EvidenceRefSchema).max(128), contentRef: EvidenceRefSchema,
  recordedAt: timestamp, freshUntil: timestamp, expiresAt: timestamp, retentionPolicyId: id,
  denyWatermark: revision, tombstone: z.strictObject({ deniedAt: timestamp, watermark: revision }).optional(),
}).refine(row => row.brain.brainId === row.document.brainId && sameScope(row.brain.scope, row.document.scope)
  && row.ownerPrincipalId === row.brain.ownerPrincipalId
  && expiresAfter(row.recordedAt, row.expiresAt)
  && Date.parse(row.recordedAt) <= Date.parse(row.freshUntil)
  && Date.parse(row.freshUntil) <= Date.parse(row.expiresAt)
  && (!row.tombstone || row.tombstone.watermark <= row.denyWatermark), 'wrong_memory_parent_or_lifetime');
export type MemoryRecord = z.infer<typeof MemoryRecordSchema>;

const ApprovalResourceSchema = z.strictObject({
  scope: ProductSchema, kind: z.literal('approval'), resourceId: id, goalId: id, planId: id, taskId: id.nullable(),
});
export const ResourceSchema = z.union([ApprovalResourceSchema, z.strictObject({
  scope: ScopeSchema,
  kind: z.enum(['organization', 'personal_domain', 'workspace', 'product', 'goal', 'plan', 'task',
    'brain', 'source', 'document', 'memory', 'agent', 'tool', 'repository', 'usage']),
  resourceId: id,
})]).refine(r => r.kind !== 'approval' || r.resourceId === (r.taskId ?? r.planId), 'wrong_approval_target');
export type Resource = z.infer<typeof ResourceSchema>;
export function sameResource(a: Resource, b: Resource): boolean {
  return sameScope(a.scope, b.scope) && a.kind === b.kind && a.resourceId === b.resourceId
    && (a.kind !== 'approval' || (b.kind === 'approval' && a.goalId === b.goalId && a.planId === b.planId && a.taskId === b.taskId));
}
export function matchesApprovalResource(resource: Resource, path: PlanPath, taskId: string | null): boolean {
  return resource.kind === 'approval' && sameScope(resource.scope, path.scope)
    && resource.goalId === path.goalId && resource.planId === path.planId && resource.taskId === taskId
    && resource.resourceId === (taskId ?? path.planId);
}
export const CapabilitySchema = z.strictObject({
  version, capabilityId: id, action: id, resource: ResourceSchema, purpose: id, exportAllowed: z.boolean(),
});
export type Capability = z.infer<typeof CapabilitySchema>;
export const GrantRefSchema = z.strictObject({ grantId: id, revision, revokeEpoch: revision });
export type GrantRef = z.infer<typeof GrantRefSchema>;
const grant = {
  version, grantId: id, revision, revokeEpoch: revision, policyVersion: id, grantor: SubjectSchema,
  grantee: SubjectSchema, granteeScope: ScopeSchema, capability: CapabilitySchema,
  issuedAt: timestamp, expiresAt: timestamp, delegationAllowed: z.boolean(),
};
export const GrantSchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...grant, kind: z.literal('direct') }),
  z.strictObject({ ...grant, kind: z.literal('delegated'), parent: GrantRefSchema }),
]).refine(g => expiresAfter(g.issuedAt, g.expiresAt), 'invalid_grant_lifetime');
export type Grant = z.infer<typeof GrantSchema>;

export const ToolManifestSchema = z.strictObject({
  version, manifestId: id, manifestVersion: id, workspace: ProductSchema, enabled: z.boolean(),
  capability: CapabilitySchema, destination: id, argumentSchemaVersion: id,
  approvalClass: z.enum(['read_only', 'owner_approval']), rateScopeId: id, budgetScopeId: id,
  secretRef: z.string().regex(/^\/(?:[A-Za-z0-9_-]+\/)*[A-Za-z0-9_-]+$/).max(512),
}).refine(m => m.capability.resource.kind === 'tool' && sameScope(m.workspace, m.capability.resource.scope),
  'wrong_tool_parent');
export type ToolManifest = z.infer<typeof ToolManifestSchema>;
export const ToolBindingSchema = z.strictObject({
  manifestId: id, manifestVersion: id, manifestHash: digest, destination: id, argumentSchemaVersion: id,
});
export type ToolBinding = z.infer<typeof ToolBindingSchema>;
