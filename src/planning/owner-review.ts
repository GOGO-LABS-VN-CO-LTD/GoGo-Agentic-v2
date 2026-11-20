import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import type { Goal, PlanVersion, Question, Critique } from '../contracts/domain.ts';
import { TelegramAddressSchema } from '../contracts/identity.ts';
import { WaitSchema } from '../contracts/lifecycle.ts';
import { digest, id, PlanPathSchema, revision, SubjectSchema, text, timestamp } from '../contracts/scope.ts';

export const ReviewResponse = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.enum(['approve', 'reject', 'run']) }),
  z.strictObject({ kind: z.enum(['request_changes', 'question']), text }),
  z.strictObject({ kind: z.literal('answer'), optionId: id }),
  z.strictObject({ kind: z.literal('answer_text'), text }),
]);
export type ReviewResponse = z.infer<typeof ReviewResponse>;
export const ReviewToken = z.string().regex(/^[A-Za-z0-9_-]{22}$/);
const Button = z.strictObject({ token: ReviewToken,
  kind: z.enum(['approve', 'reject', 'request_changes', 'question', 'answer', 'answer_text', 'run']), optionId: id.optional() });
export const ReviewTicket = z.strictObject({
  reviewId: z.uuid(), owner: SubjectSchema, sessionId: id, membershipEpoch: revision,
  telegram: TelegramAddressSchema.nullable(), commandRevision: revision, scopeEpoch: revision, expiresAt: timestamp,
  plan: z.strictObject({ path: PlanPathSchema, digest, revision, manifestDigest: digest, taskId: id.nullable(),
    confirmationDigest: digest }).nullable(),
  question: z.strictObject({ wait: WaitSchema, digest, source: z.enum(['plan', 'reasoning']) }).nullable(),
  runApprovalId: id.nullable(),
  buttons: z.array(Button).min(1).max(24),
});
export type ReviewTicket = z.infer<typeof ReviewTicket>;

const lifetimeMs = 30 * 60_000;
export const reviewDeadline = (now: string) => new Date(Date.parse(now) + lifetimeMs).toISOString();
export const planQuestion = (plan: PlanVersion) => plan.planning.ownerQuestions[0];
export function planQuestionReference(plan: PlanVersion, question: Question) {
  return { evidenceId: question.questionId, revision: plan.revision, digest: canonicalDigest({
    plan: planDigest(plan), question,
  }) };
}

export function sameResponse(button: z.infer<typeof Button>, response: ReviewResponse) {
  return button.kind === response.kind && button.optionId === ('optionId' in response ? response.optionId : undefined);
}

export function reviewButtons(question: Question | undefined, taskId: string | null, runApprovalId: string | null,
  planBlocked: boolean): ReviewTicket['buttons'] {
  const replan: Omit<z.infer<typeof Button>, 'token'>[] = [{ kind: 'reject' }, { kind: 'request_changes' }, { kind: 'question' }];
  const choices: Omit<z.infer<typeof Button>, 'token'>[] = runApprovalId ? [{ kind: 'run' }] : question
    ? [{ kind: 'answer_text' }, ...question.options.map(({ optionId }) => ({ kind: 'answer' as const, optionId })),
      ...(planBlocked ? replan : [])]
    : planBlocked ? replan : [{ kind: 'approve' }, ...(taskId ? [] : replan)];
  return choices.map(choice => ({ ...choice, token: randomBytes(16).toString('base64url') }));
}

function planDiff(plan: PlanVersion, prior: PlanVersion | null) {
  if (!prior) return null;
  const oldTasks = new Map(prior.tasks.map(task => [task.path.taskId, task]));
  const newTasks = new Map(plan.tasks.map(task => [task.path.taskId, task]));
  const content = (task: PlanVersion['tasks'][number]) => canonicalDigest({ ...task, path: task.path.taskId });
  return {
    parentDigest: planDigest(prior),
    added: [...newTasks.keys()].filter(key => !oldTasks.has(key)),
    removed: [...oldTasks.keys()].filter(key => !newTasks.has(key)),
    changed: [...newTasks].flatMap(([key, task]) => {
      const old = oldTasks.get(key);
      return old && content(old) !== content(task) ? [key] : [];
    }),
    changedBindings: ([
      'effectiveConfigDigest', 'grantSnapshotDigest', 'budgetPolicyDigest', 'pinnedModels', 'skillDigests',
    ] as const).filter(key => canonicalDigest(plan[key]) !== canonicalDigest(prior[key])),
  };
}

export function reviewFacts(goal: Goal, plan: PlanVersion, prior: PlanVersion | null, critiques: readonly Critique[]) {
  const exactDigest = planDigest(plan);
  return {
    title: goal.objective,
    repository: plan.planning.repositories.map(repo => repo.repositoryId),
    branch: plan.tasks.map(task => ({ repositoryId: task.repositoryId, baseRevision: task.baseRevision })),
    pic: plan.requestedBy,
    reviewer: critiques.map(({ reviewer, servedModel }) => ({ reviewer, servedModel })),
    description: plan.planning.interpretation,
    goal: plan.tasks.map(task => ({ id: task.path.taskId, title: task.title, dod: task.dod.map(dod => dod.assertion) })),
    note: {
      diff: planDiff(plan, prior), rollback: plan.planning.rollback, estimate: plan.planning.estimate,
      risks: plan.tasks.map(task => ({ id: task.path.taskId, level: task.risk })),
      riskNotes: plan.planning.riskNotes, assumptions: plan.planning.assumptions, questions: plan.planning.ownerQuestions,
    },
    approvalCode: exactDigest.slice(0, 12),
  };
}
