import { z } from 'zod';
import { ProposedClaims, ContextRequirements, SafeQuestion, acceptanceEvidence, contextUnknowns, contractEvidence, verifyClaims } from '../context/assessment.ts';
import { EvidenceFailure, ScopedEvidence, commitId, provenanceManifest } from '../context/collection.ts';
import type { Collected, ContextCollector } from '../context/collection.ts';
import { PlanDigestsSchema } from '../contracts/admission.ts';
import type { PlanAuthority } from '../contracts/admission.ts';
import {
  ApprovedActionSchema, DoDSchema, EvidenceManifestSchema, PlanEstimateSchema, PlanParentSchema, PlanTaskSchema,
  PlanVersionSchema, RiskSchema, runtimeDigestVersion,
} from '../contracts/domain.ts';
import type { PlanTask, PlanVersion } from '../contracts/domain.ts';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../contracts/digests.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, EvidenceRefSchema, GoalPathSchema, id, ModelIdentitySchema, revision, SubjectSchema, text } from '../contracts/scope.ts';
import type { EvidenceRef, Subject } from '../contracts/scope.ts';

const unsafeDisplay = {
  control_characters: /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u,
  angle_brackets: /[<>]/u,
  markdown: /\*\*|__|~~|!?\[[^\]]*\]\(|(?:^|\s)(?:#{1,6}|[-+*])\s|\*[^*]+\*/u,
};
const unsafePlanCopy = {
  ...unsafeDisplay,
  backticks: /`/u,
  braces: /[{}]/u,
  underscore_emphasis: /_[^_]+_/u,
};

export function planCopyFailures(value: string): string[] {
  const failures = Object.entries(unsafePlanCopy).flatMap(([rule, pattern]) => pattern.test(value) ? [rule] : []);
  if (!text.safeParse(value).success) failures.push('length');
  if (!value.trim()) failures.push('blank');
  return failures;
}

export function isPlanCopy(value: string): boolean {
  return planCopyFailures(value).length === 0;
}

const copy = text.refine(isPlanCopy, 'unsafe_plan_copy');
const dodCopy = text.refine(value => !!value.trim() && !Object.values(unsafeDisplay).some(pattern => pattern.test(value))
  && !/(?<![\p{L}\p{N}_])_[^_]+_|_[^_]+_(?![\p{L}\p{N}_])|```|[a-z][a-z\d+.-]*:\/\/[^/?#\s]*@/iu.test(value), 'unsafe_plan_dod');
const ids = z.array(id).max(128);
const refs = z.array(EvidenceRefSchema).max(64);
const paths = z.array(z.string().regex(/^[^/\\\p{Cc}\p{Cf}][^\\\p{Cc}\p{Cf}]*$/u).max(512)
  .refine(path => !path.split('/').some(part => part === '.' || part === '..'), 'unsafe_plan_path')).min(1).max(128);

const Repository = z.strictObject({
  repositoryId: id, installationId: id, baseRevision: commitId, allowedPaths: paths, riskFloor: RiskSchema,
  commands: PlanTaskSchema.shape.commands,
  checks: z.array(z.strictObject({
    dod: DoDSchema, commandId: id, requiredCommands: ids, owner: SubjectSchema, environmentId: id,
    acceptance: ContextRequirements.shape.acceptance,
  })).min(1).max(128),
  actions: z.array(z.strictObject({ actionId: id, binding: ApprovedActionSchema })).max(128),
});

// The composition root resolves this binding from the Goal, config, scoped
// evidence export and the reasoning receipt. The planner selects within it.
const PlanningAuthority = PlanDigestsSchema.extend({
  path: GoalPathSchema, membershipEpoch: revision, scopeEpoch: revision, revision: revision.positive(),
  runtimeDigestVersion,
  planIds: ids.min(1).max(9), parent: PlanParentSchema.nullable(), approvalCapabilityId: id,
  author: z.strictObject({ subject: SubjectSchema, servedModel: ModelIdentitySchema }),
  pinnedModels: PlanVersionSchema.shape.pinnedModels, skillDigests: PlanVersionSchema.shape.skillDigests,
  riskFloor: RiskSchema, repositories: z.array(Repository).min(1).max(128),
  requirements: ContextRequirements, ownerQuestions: z.array(SafeQuestion).max(32),
  evidence: z.array(ScopedEvidence).min(1).max(64), exported: EvidenceManifestSchema,
  rollback: copy,
});
export type PlanningAuthority = z.infer<typeof PlanningAuthority>;

const TaskDraft = z.strictObject({
  taskId: id, title: copy.max(120), repositoryId: id, risk: RiskSchema, dependencies: ids, allowedPaths: paths,
  commands: ids, checks: ids.min(1), actions: ids, evidence: refs, produces: ids, consumes: ids,
});
const Draft = z.strictObject({
  interpretation: copy, estimate: PlanEstimateSchema, risk: RiskSchema, riskNotes: z.array(copy).max(32),
  claims: ProposedClaims.min(1), ownerQuestions: ids.max(32), evidence: refs.min(1),
  tasks: z.array(TaskDraft).min(1).max(128),
});
const PlannerReply = z.strictObject({
  candidate: Draft,
  alternatives: z.array(z.strictObject({ planId: id, reason: copy, draft: Draft })).max(8),
});
const PilotPlannerReply = PlannerReply.extend({ alternatives: z.tuple([]) });

export function parsePilotDraft(input: unknown) {
  const parsed = PilotPlannerReply.safeParse(input);
  if (!parsed.success) return deny('invalid_planner_output');
  return parsed.data;
}

type Draft = z.infer<typeof Draft>;
type Repository = z.infer<typeof Repository>;
type Manifest = z.infer<typeof EvidenceManifestSchema>;
type Planning = PlanVersion['planning'];

function byKey<T>(key: (item: T) => string) {
  return (a: T, b: T) => {
    const left = key(a);
    const right = key(b);
    return left < right ? -1 : left > right ? 1 : 0;
  };
}

function indexed<T>(items: readonly T[], key: (item: T) => string, code: string) {
  const result = new Map(items.map(item => [key(item), item]));
  if (result.size !== items.length) deny(code);
  return result;
}

function select<T>(catalog: ReadonlyMap<string, T>, keys: readonly string[], code: string): T[] {
  return [...indexed(keys, key => key, code).keys()].sort().map(key => catalog.get(key) ?? deny(code));
}

const sortedManifest = (manifest: Manifest) => [...manifest].sort(byKey(item => item.ref.evidenceId));

function authorizedRefs(catalog: ReadonlyMap<string, EvidenceRef>, values: readonly EvidenceRef[]) {
  return select(catalog, values.map(canonicalDigest), 'unverified_planning_evidence')
    .sort(byKey(ref => ref.evidenceId));
}

function highestRisk(...values: PlanVersion['risk'][]): PlanVersion['risk'] {
  return RiskSchema.options[Math.max(...values.map(value => RiskSchema.options.indexOf(value)))]!;
}

function resolveTask(task: z.infer<typeof TaskDraft>, repo: Repository, path: PlanVersion['path'],
  evidence: ReadonlyMap<string, EvidenceRef>, acceptanceEvidence: ReadonlyMap<string, EvidenceRef>) {
  const commandIds = indexed(repo.commands, value => value.commandId, 'ambiguous_planning_authority');
  const checks = select(indexed(repo.checks, value => value.dod.dodId, 'ambiguous_planning_authority'),
    task.checks, 'unmeasurable_plan_dod');
  if (checks.some(({ dod, commandId, requiredCommands }) => !dod.evidenceRequired || !dodCopy.safeParse(dod.assertion).success
      || [commandId, ...requiredCommands].some(key => !commandIds.get(key)?.argv[0]?.trim()))) return deny('unmeasurable_plan_dod');
  const chosenCommands = new Set([...select(commandIds, task.commands, 'unauthorized_plan_command').map(command => command.commandId),
    ...checks.flatMap(check => [...check.requiredCommands, check.commandId])]);
  const actions = select(indexed(repo.actions, value => value.actionId, 'ambiguous_planning_authority'),
    task.actions, 'unauthorized_plan_action');
  const resolved: PlanTask = {
    version: 1, path: { ...path, taskId: task.taskId }, title: task.title, repositoryId: repo.repositoryId,
    baseRevision: repo.baseRevision, risk: highestRisk(repo.riskFloor, task.risk),
    dependencies: [...indexed(task.dependencies, value => value, 'duplicate_dependency').keys()].sort(),
    allowedPaths: select(indexed(repo.allowedPaths, value => value, 'ambiguous_planning_authority'),
      task.allowedPaths, 'unauthorized_plan_path'),
    commands: repo.commands.filter(command => chosenCommands.has(command.commandId)),
    dod: checks.map(check => check.dod), allowedActions: actions.map(action => action.binding),
    evidence: authorizedRefs(evidence, task.evidence),
  };
  const bindings = checks.map(({ dod, commandId, owner, environmentId, acceptance }) => ({
    dodId: dod.dodId, commandId, owner, environmentId,
    acceptance: [...new Set(acceptance)].sort().map(assertionId => ({
      assertionId, evidence: acceptanceEvidence.get(assertionId) ?? deny('invalid_plan_acceptance_mapping'),
    })),
  }));
  return { task: resolved, checks: { taskId: task.taskId, bindings } };
}

function contractBindings(draft: Draft, requirements: ContextRequirements, collected: readonly Collected[]) {
  const definitions = indexed(requirements.contracts, value => value.contractId, 'ambiguous_planning_authority');
  const evidence = contractEvidence(collected);
  const tasks = new Map(draft.tasks.map(task => [task.taskId, task]));
  for (const task of draft.tasks) {
    select(definitions, task.produces, 'unknown_plan_contract');
    select(definitions, task.consumes, 'unknown_plan_contract');
  }
  return [...definitions.values()].sort(byKey(value => value.contractId)).map(({ contractId, producer, consumers }) => {
    const producing = draft.tasks.filter(task => task.produces.includes(contractId));
    const consuming = draft.tasks.filter(task => task.consumes.includes(contractId));
    const source = producing[0];
    if (producing.length !== 1 || !source || source.repositoryId !== producer
        || consumers.some(repo => !consuming.some(task => task.repositoryId === repo))
        || consuming.some(task => !consumers.includes(task.repositoryId))) return deny('invalid_plan_contract_participants');
    const requiresProducer = (taskId: string, visited: Set<string>): boolean => {
      if (visited.has(taskId)) return false;
      visited.add(taskId);
      const task = tasks.get(taskId) ?? deny('wrong_task_parent_or_invalid_dag');
      return task.dependencies.some(dep => dep === source.taskId || requiresProducer(dep, visited));
    };
    if (consuming.some(task => !requiresProducer(task.taskId, new Set()))) return deny('missing_plan_contract_dependency');
    const bindings = evidence.filter(item => item.contractId === contractId
      && (item.role === 'producer' ? item.repositoryId === producer : consumers.some(repo => repo === item.repositoryId)));
    return { contractId, version: bindings[0]!.version, producer: source.taskId,
      consumers: consuming.map(task => task.taskId).sort(), evidence: bindings.map(item => item.ref).sort(byKey(ref => ref.evidenceId)) };
  });
}

function buildPlan(requestedBy: Subject, input: PlanningAuthority, draft: Draft, planId: string,
  repositories: ReadonlyMap<string, Repository>, collected: readonly Collected[]): PlanVersion {
  const path = { ...input.path, planId };
  const manifest = sortedManifest(provenanceManifest(collected));
  const evidence = new Map(manifest.map(item => [canonicalDigest(item.ref), item.ref]));
  const requiredAc = new Set(input.requirements.acceptance);
  const acceptance = indexed(acceptanceEvidence(collected).filter(item => requiredAc.has(item.assertionId)),
    item => item.assertionId, 'ambiguous_plan_acceptance_evidence');
  const acceptanceRefs = new Map([...acceptance].map(([assertionId, item]) => [assertionId, item.ref]));
  const citations = authorizedRefs(evidence, draft.evidence);
  const claims = verifyClaims(draft.claims, collected);
  if (claims.some(claim => claim.kind === 'material_unknown')) return deny('unresolved_material_plan_input');
  const assumptions = claims.filter(claim => claim.kind === 'assumption');
  if (assumptions.some(item => !copy.safeParse(item.statement).success || !copy.safeParse(item.validationMethod).success
      || /^(?:tbd|todo|unknown|none|n\/?a)[.!]?$/iu.test(item.validationMethod))) {
    return deny('invalid_planner_output');
  }
  const verifiedFacts = claims.filter(claim => claim.kind === 'verified_fact').map(({ citation, start, end }) =>
    ({ citation, start, end })).sort(byKey(canonicalDigest));
  if (verifiedFacts.some(({ citation }) => !citations.some(ref => canonicalDigest(ref) === canonicalDigest(citation)))) {
    return deny('unverified_planning_evidence');
  }
  const resolved = draft.tasks.map(task => resolveTask(task,
    repositories.get(task.repositoryId) ?? deny('unauthorized_plan_repository'), path, evidence, acceptanceRefs))
    .sort(byKey(result => result.task.path.taskId));
  const tasks = resolved.map(result => result.task);
  const checks = resolved.map(result => result.checks);
  const mapped = new Set(checks.flatMap(check => check.bindings.flatMap(binding => binding.acceptance.map(item => item.assertionId))));
  if (requiredAc.size !== mapped.size) return deny('invalid_plan_acceptance_mapping');
  const questions = indexed(input.ownerQuestions, item => item.questionId, 'ambiguous_planning_authority');
  select(questions, draft.ownerQuestions, 'unbound_plan_question');
  const ownerQuestions = [...questions.values()];
  const contracts = contractBindings(draft, input.requirements, collected);
  const cited = new Set([...citations, ...tasks.flatMap(task => task.evidence), ...contracts.flatMap(contract => contract.evidence),
    ...acceptanceRefs.values()].map(canonicalDigest));
  const provenance = manifest.filter(item => cited.has(canonicalDigest(item.ref)));
  const planning: Planning = {
    parent: input.parent, author: input.author, interpretation: draft.interpretation, estimate: draft.estimate,
    runtimeDigestVersion: input.runtimeDigestVersion,
    assumptions: assumptions.sort(byKey(canonicalDigest)), ownerQuestions,
    riskNotes: [...draft.riskNotes].sort(), provenance, rollback: input.rollback, checks, contracts, alternatives: [],
    ...(verifiedFacts.length ? { verifiedFacts } : {}),
    repositories: [...new Set(tasks.map(task => task.repositoryId))].sort().map(repositoryId =>
      ({ repositoryId, installationId: repositories.get(repositoryId)!.installationId })),
  };
  return PlanVersionSchema.parse({
    version: 1, canonicalizationVersion: 1, path, revision: input.revision, scopeEpoch: input.scopeEpoch,
    requestedBy, approvalCapabilityId: input.approvalCapabilityId,
    effectiveConfigDigest: input.effectiveConfigDigest, grantSnapshotDigest: input.grantSnapshotDigest,
    budgetPolicyDigest: input.budgetPolicyDigest, risk: highestRisk(input.riskFloor, draft.risk, ...tasks.map(task => task.risk)),
    pinnedModels: [...input.pinnedModels].sort(byKey(canonicalDigest)), skillDigests: [...input.skillDigests].sort(),
    tasks, evidence: provenance.map(item => item.ref), planning,
  });
}

// The artifact admits references and safe control copy. Match full source
// lines and long verbatim passages even when the model changes spacing/case.
function rejectCopiedEvidence(plans: readonly PlanVersion[], collected: readonly Collected[]) {
  const decode = new TextDecoder('utf-8');
  const normalize = (value: string) => value.normalize('NFKC').toLowerCase().trim().replace(/\s+/gu, ' ');
  const words = (value: string) => value.match(/[\p{L}\p{N}_-]+/gu) ?? [];
  const passages = new Map<number, Set<string>>();
  const remember = (tokens: string[]) => {
    const group = passages.get(tokens.length) ?? new Set<string>();
    group.add(tokens.join(' '));
    passages.set(tokens.length, group);
  };
  const lines = new Set<string>();
  for (const item of collected) {
    const content = decode.decode(item.bytes);
    for (const line of content.split(/\r?\n/u).map(normalize).filter(Boolean)) {
      lines.add(line);
      const tokens = words(line);
      if (line.length >= 16 && tokens.length > 0 && tokens.length < 8) remember(tokens);
    }
    const tokens = words(normalize(content));
    for (let index = 0; index + 8 <= tokens.length; index++) remember(tokens.slice(index, index + 8));
  }
  const copied = (field: string) => {
    if (lines.has(field)) return true;
    const tokens = words(field);
    return [...passages].some(([width, fragments]) => tokens.some((_token, index) =>
      index + width <= tokens.length && fragments.has(tokens.slice(index, index + width).join(' '))));
  };
  const fields = new Set<string>();
  function collectFields(value: unknown) {
    if (typeof value === 'string') fields.add(normalize(value));
    else if (value && typeof value === 'object') Object.values(value).forEach(collectFields);
  }
  collectFields(plans);
  if ([...fields].some(copied)) return deny('copied_planning_evidence');
}

function freeze<T>(value: T): Readonly<T> {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

function artifact(plan: PlanVersion) {
  const version = PlanVersionSchema.parse(plan);
  const canonicalBytes = planBytes(version);
  return freeze({ plan: version, canonicalBytes, digest: sha256(canonicalBytes) });
}

export type PlanCandidate = ReturnType<typeof artifact>;
export type PlanningCollector = Pick<ContextCollector, 'use'>;

// The reasoning node supplies only its untrusted reply. This step does not
// invoke a model, publish the plan, set the active pointer or admit effects.
export async function assembleCandidates(context: TenantContext, authority: PlanningAuthority, raw: unknown,
  collector: PlanningCollector, signal: AbortSignal) {
  return assemble(context, authority, raw, collector, signal, context.principal.subject);
}

export type SuccessorSource = Readonly<{ draft: unknown; refs: readonly ScopedEvidence[]; signal?: AbortSignal }>;
export type SuccessorPlanning = Omit<PlanningAuthority,
  'path' | 'membershipEpoch' | 'scopeEpoch' | 'revision' | 'planIds' | 'parent' | 'evidence' | 'exported'>;

export async function assembleSuccessor(context: TenantContext, live: PlanAuthority, replacementPlanId: string,
  planning: SuccessorPlanning, source: SuccessorSource, collector: PlanningCollector) {
  const parent = live.plan;
  const { scope, goalId, planId } = parent.path;
  const path = { scope, goalId };
  const signal = source.signal ?? new AbortController().signal;
  const evidence = [...source.refs];
  const exported = await collector.use(context, path, evidence, 'export', signal, provenanceManifest);
  const { candidate } = await assemble(context, {
    ...planning, path, membershipEpoch: live.membershipEpoch, scopeEpoch: live.scopeEpoch + 1, revision: live.revision + 1,
    planIds: [replacementPlanId], parent: { planId, revision: parent.revision, digest: planDigest(parent) }, evidence, exported,
  }, { candidate: source.draft, alternatives: [] }, collector, signal, parent.requestedBy);
  return candidate.plan;
}

async function assemble(context: TenantContext, authority: PlanningAuthority, raw: unknown,
  collector: PlanningCollector, signal: AbortSignal, requestedBy: Subject) {
  const input = PlanningAuthority.parse(authority);
  requireContext(context, input.path.scope, input.membershipEpoch);
  const parsed = PlannerReply.safeParse(raw);
  if (!parsed.success) return deny('invalid_planner_output');
  const { candidate, alternatives } = parsed.data;
  const assigned = new Set(input.planIds.slice(1));
  if (input.planIds.length !== 1 + alternatives.length || new Set(input.planIds).size !== input.planIds.length
      || alternatives.some(option => !assigned.delete(option.planId))
      || (input.parent && (input.planIds.includes(input.parent.planId) || input.parent.revision > input.revision))) {
    return deny('invalid_candidate_identity');
  }
  if (!input.pinnedModels.some(model => canonicalDigest(model) === canonicalDigest(input.author.servedModel))) {
    return deny('unpinned_plan_author');
  }
  const repositories = indexed(input.repositories, repo => repo.repositoryId, 'ambiguous_planning_authority');
  indexed(input.evidence, item => item.ref.evidenceId, 'ambiguous_planning_evidence');
  return collector.use(context, input.path, input.evidence, 'assembly', signal, collected => {
    if (canonicalDigest(sortedManifest(provenanceManifest(collected))) !== canonicalDigest(sortedManifest(input.exported))) {
      throw new EvidenceFailure('source_changed');
    }
    for (const { provenance: { origin } } of collected) {
      if ('repositoryId' in origin && origin.repositoryId) {
        const repo = repositories.get(origin.repositoryId);
        if (!repo || origin.installationId !== repo.installationId
            || (origin.kind === 'file' && origin.sourceRevision !== repo.baseRevision)) return deny('unauthorized_plan_evidence_origin');
      }
    }
    if (contextUnknowns(collected, input.requirements).length) return deny('unresolved_planning_context');
    const rejected = alternatives.map(({ draft, reason, planId }) =>
      ({ plan: buildPlan(requestedBy, input, draft, planId, repositories, collected), reason }));
    const primary = buildPlan(requestedBy, input, candidate, input.planIds[0]!, repositories, collected);
    const options = rejected.map(({ plan, reason }) => ({ candidate: artifact(plan), reason }))
      .sort(byKey(item => item.candidate.plan.path.planId));
    primary.planning.alternatives = options.map(({ candidate: option, reason }) => ({
      planId: option.plan.path.planId, revision: option.plan.revision, digest: option.digest,
      estimate: option.plan.planning.estimate, reason,
    }));
    rejectCopiedEvidence([primary, ...rejected.map(item => item.plan)], collected);
    return freeze({ candidate: artifact(primary), alternatives: options.map(item => item.candidate) });
  });
}

// Signed bytes remain readable after erasure. Dereference always uses the
// current principal and grant, and the exact provenance fixed at synthesis.
export async function revalidateCandidateEvidence(context: TenantContext, candidate: PlanCandidate,
  registered: readonly ScopedEvidence[], collector: PlanningCollector, signal: AbortSignal): Promise<void> {
  const verified = artifact(candidate.plan);
  const planning = verified.plan.planning;
  if (verified.canonicalBytes !== candidate.canonicalBytes || verified.digest !== candidate.digest) {
    return deny('invalid_candidate_digest');
  }
  const references = select(indexed(registered, item => canonicalDigest(item.ref), 'ambiguous_planning_evidence'),
    planning.provenance.map(item => canonicalDigest(item.ref)), 'unverified_planning_evidence');
  return collector.use(context, verified.plan.path, references, 'citation', signal, collected => {
    if (canonicalDigest(sortedManifest(provenanceManifest(collected))) !== canonicalDigest(planning.provenance)) {
      throw new EvidenceFailure('source_changed');
    }
  });
}
