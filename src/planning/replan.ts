import { canonicalDigest } from '../contracts/digests.ts';
import type { PlanTask, PlanVersion } from '../contracts/domain.ts';
import type { ReplanCompletion, ReplanEvidence, ReplanRecord } from '../contracts/replan.ts';
import type { EvidenceRef } from '../contracts/scope.ts';

// Core guardrail pending the Owner's OD-7 decision.
export const REPLAN_BUDGET = 3;
export const isMaterial = (evidence: ReplanEvidence) => evidence.kind !== 'base_movement' || !evidence.unrelated;

const same = (before: unknown, after: unknown) => canonicalDigest(before) === canonicalDigest(after);
const byTask = (plan: PlanVersion) => new Map(plan.tasks.map(task => [task.path.taskId, task]));
const taskScope = ({ repositoryId, baseRevision, allowedPaths }: PlanTask) => ({ repositoryId, baseRevision, allowedPaths });
const planBindings = (plan: PlanVersion) => ({
  authority: [plan.requestedBy, plan.approvalCapabilityId, plan.effectiveConfigDigest, plan.grantSnapshotDigest],
  runtime: [plan.planning.runtimeDigestVersion, plan.pinnedModels, plan.skillDigests],
  budget: [plan.budgetPolicyDigest, plan.planning.estimate],
  risk: [plan.risk, plan.planning.riskNotes],
  requirements: [plan.planning.interpretation, plan.planning.assumptions],
  questions: plan.planning.ownerQuestions,
  repositories: plan.planning.repositories,
  contracts: plan.planning.contracts,
  rollback: plan.planning.rollback,
  evidence: { provenance: plan.planning.provenance, verifiedFacts: plan.planning.verifiedFacts ?? [] },
});

export function taskInputDigest(plan: PlanVersion, task: PlanTask) {
  const taskId = task.path.taskId;
  const checks = plan.planning.checks.find(entry => entry.taskId === taskId)?.bindings ?? [];
  const contracts = plan.planning.contracts.filter(entry => entry.producer === taskId || entry.consumers.includes(taskId));
  const refs = new Set([
    ...task.evidence, ...checks.flatMap(check => check.acceptance.map(item => item.evidence)),
    ...contracts.flatMap(contract => contract.evidence),
  ].map(canonicalDigest));
  const provenance = plan.planning.provenance.filter(item => refs.has(canonicalDigest(item.ref)))
    .map(({ ref, provenanceDigest, kind }) => ({ ref, provenanceDigest, kind }));
  const verifiedFacts = plan.planning.verifiedFacts?.filter(fact => refs.has(canonicalDigest(fact.citation)));
  return canonicalDigest({
    task: { ...task, path: taskId }, checks, contracts, provenance,
    ...(verifiedFacts?.length ? { verifiedFacts } : {}),
    installation: plan.planning.repositories.find(repo => repo.repositoryId === task.repositoryId) ?? null,
  });
}

export function analyzeReplan(before: PlanVersion, after: PlanVersion, triggers: ReplanEvidence[], explicitlyAffected: readonly string[]) {
  const oldTasks = byTask(before);
  const newTasks = byTask(after);
  const taskIds = [...new Set([...oldTasks.keys(), ...newTasks.keys()])].sort();
  const added = taskIds.filter(key => !oldTasks.has(key));
  const removed = taskIds.filter(key => !newTasks.has(key));
  const changed = taskIds.filter(key => {
    const oldTask = oldTasks.get(key);
    const newTask = newTasks.get(key);
    return oldTask && newTask && taskInputDigest(before, oldTask) !== taskInputDigest(after, newTask);
  });
  const oldBindings = planBindings(before);
  const newBindings = planBindings(after);
  const bindings = (Object.keys(oldBindings) as Array<keyof typeof oldBindings>)
    .filter(key => !same(oldBindings[key], newBindings[key]));
  const affected = new Set([...added, ...removed, ...changed, ...explicitlyAffected]);
  const affectAll = () => taskIds.forEach(key => affected.add(key));
  // Plan-wide authority, requirements, cost and runtime changes require new proof for every task.
  if (bindings.some(key => !['contracts', 'repositories', 'questions', 'evidence'].includes(key))) affectAll();
  for (const trigger of triggers.filter(isMaterial)) {
    if (trigger.taskIds.length) trigger.taskIds.forEach(key => affected.add(key));
    else affectAll();
  }

  // Include material contract edges even when an older DAG omitted an explicit dependency.
  const dependents = new Map<string, Set<string>>();
  for (const plan of [before, after]) {
    const edges = [
      ...plan.tasks.flatMap(task => task.dependencies.map(dep => [dep, task.path.taskId] as const)),
      ...plan.planning.contracts.flatMap(contract => contract.consumers.map(consumer => [contract.producer, consumer] as const)),
    ];
    for (const [producer, consumer] of edges) {
      const tasks = dependents.get(producer) ?? new Set<string>();
      tasks.add(consumer);
      dependents.set(producer, tasks);
    }
  }
  const expand = (seeds: Set<string>) => {
    for (const key of seeds) for (const task of dependents.get(key) ?? []) seeds.add(task);
    return seeds;
  };
  const deltas = <T>(read: (task: PlanTask) => T) => taskIds.flatMap(taskId => {
    const old = oldTasks.get(taskId);
    const next = newTasks.get(taskId);
    const previous = old ? read(old) : null;
    const current = next ? read(next) : null;
    return same(previous, current) ? [] : [{ taskId, before: previous, after: current }];
  });
  const dod = deltas(task => task.dod.map(({ dodId, assertion, verificationCheckId, evidenceRequired }) =>
    ({ dodId, assertion, verificationCheckId, evidenceRequired })));
  const diff: ReplanRecord['diff'] = { added, removed, changed, bindings, scope: deltas(taskScope), dod };
  return { diff, affected: [...expand(affected)].sort(), expand };
}

export function validCompletion(proof: ReplanCompletion, task: PlanTask, inputDigest: string) {
  const checks = new Set(proof.checks.map(check => check.dodId));
  return proof.inputDigest === inputDigest && proof.checks.length === checks.size
    && task.dod.length === checks.size && task.dod.every(dod => checks.has(dod.dodId));
}

export function carryCompletions(eligible: readonly string[], proofs: ReplanCompletion[], expand: (seeds: Set<string>) => Set<string>) {
  const proved = new Set(proofs.map(proof => proof.path.taskId));
  const unverified = expand(new Set(eligible.filter(taskId => !proved.has(taskId))));
  return proofs.filter(proof => !unverified.has(proof.path.taskId)).sort(
    (a, b) => a.path.taskId.localeCompare(b.path.taskId));
}

export function replacementUsesInvalidatedEvidence(plan: PlanVersion, trigger: ReplanEvidence) {
  if (trigger.kind !== 'invalidated_evidence') return false;
  const invalidated = trigger.invalidated;
  return [...plan.evidence, ...(plan.planning.replan?.carried.flatMap(proof => proof.checks.map(check => check.evidence)) ?? [])]
    .some(ref => same(ref, invalidated));
}

export function triggerReferences(triggers: readonly ReplanEvidence[]): EvidenceRef[] {
  return [...new Map(triggers.map(({ source }) => [canonicalDigest(source), source])).values()];
}
