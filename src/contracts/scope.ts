import { z } from 'zod';

export const version = z.literal(1);
export const id = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$/);
export const digest = z.string().regex(/^[0-9a-f]{64}$/);
export const revision = z.int().nonnegative();
export const timestamp = z.iso.datetime();
export const expiresAfter = (start: string, end: string) => Date.parse(start) < Date.parse(end);
export const text = z.string().min(1).max(4096);
export class DomainDenial extends Error {
  constructor(readonly code: string) { super(code); }
}
export const deny = (code: string): never => { throw new DomainDenial(code); };

export const OrganizationSchema = z.strictObject({ version, kind: z.literal('organization'), organizationId: id });
export const PersonalDomainSchema = z.strictObject({ version, kind: z.literal('personal_domain'), personalDomainId: id });
export const OwnershipRootSchema = z.discriminatedUnion('kind', [OrganizationSchema, PersonalDomainSchema]);
export const WorkspaceSchema = OrganizationSchema.extend({ workspaceId: id });
export const ProductSchema = WorkspaceSchema.extend({ productId: id });
export const ScopeSchema = z.union([ProductSchema, WorkspaceSchema, OwnershipRootSchema]);
export type Organization = z.infer<typeof OrganizationSchema>;
export type PersonalDomain = z.infer<typeof PersonalDomainSchema>;
export type OwnershipRoot = z.infer<typeof OwnershipRootSchema>;
export type Workspace = z.infer<typeof WorkspaceSchema>;
export type Product = z.infer<typeof ProductSchema>;
export type Scope = z.infer<typeof ScopeSchema>;

export function sameScope(a: Scope, b: Scope): boolean {
  if (a.kind === 'personal_domain') return b.kind === a.kind && a.personalDomainId === b.personalDomainId;
  return b.kind === a.kind && a.organizationId === b.organizationId
    && ('workspaceId' in a ? a.workspaceId : undefined) === ('workspaceId' in b ? b.workspaceId : undefined)
    && ('productId' in a ? a.productId : undefined) === ('productId' in b ? b.productId : undefined);
}

export const GoalPathSchema = z.strictObject({ scope: ProductSchema, goalId: id });
export const PlanPathSchema = GoalPathSchema.extend({ planId: id });
export const TaskPathSchema = PlanPathSchema.extend({ taskId: id });
export const RunPathSchema = TaskPathSchema.extend({ executionRunId: id });
export const ExecutionIsolationSchema = z.strictObject({
  version, scope: ProductSchema, queueId: id, credentialId: id, repositoryId: id, worktreeId: id, leaseId: id,
});
export type GoalPath = z.infer<typeof GoalPathSchema>;
export type PlanPath = z.infer<typeof PlanPathSchema>;
export type TaskPath = z.infer<typeof TaskPathSchema>;
export type RunPath = z.infer<typeof RunPathSchema>;
export type ExecutionIsolation = z.infer<typeof ExecutionIsolationSchema>;

export function sameGoal(a: GoalPath, b: GoalPath): boolean {
  return sameScope(a.scope, b.scope) && a.goalId === b.goalId;
}
export function samePlan(a: PlanPath, b: PlanPath): boolean {
  return sameGoal(a, b) && a.planId === b.planId;
}
export function sameTask(a: TaskPath, b: TaskPath): boolean {
  return samePlan(a, b) && a.taskId === b.taskId;
}
export function sameRun(a: RunPath, b: RunPath): boolean {
  return sameTask(a, b) && a.executionRunId === b.executionRunId;
}

export const EvidenceRefSchema = z.strictObject({ evidenceId: id, revision, digest });
export type EvidenceRef = z.infer<typeof EvidenceRefSchema>;
export const ModelIdentitySchema = z.strictObject({
  provider: id, model: id, family: id.refine(family => family === family.toLowerCase(), 'canonical_family_id_required'),
});
export type ModelIdentity = z.infer<typeof ModelIdentitySchema>;
export const SubjectSchema = z.strictObject({ actorId: id, principalId: id });
export type Subject = z.infer<typeof SubjectSchema>;
export const PrincipalSchema = z.strictObject({
  version, subject: SubjectSchema, scope: ScopeSchema,
  role: z.enum(['owner', 'admin', 'employee', 'specialist', 'external_agent', 'service']),
});
export type Principal = z.infer<typeof PrincipalSchema>;
export function sameSubject(a: Subject, b: Subject): boolean {
  return a.actorId === b.actorId && a.principalId === b.principalId;
}
