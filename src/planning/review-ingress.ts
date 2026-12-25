import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { EventSchema, ExecutionStateSchema, QuestionSchema } from '../contracts/domain.ts';
import type { Event } from '../contracts/domain.ts';
import type { ReplanEvidence } from '../contracts/replan.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext, TelegramAddress } from '../contracts/identity.ts';
import type { OperationId } from '../contracts/policy.ts';
import { DomainDenial, deny, digest, EvidenceRefSchema, GoalPathSchema, id, ProductSchema, sameGoal, samePlan, sameScope, sameSubject, text } from '../contracts/scope.ts';
import type { GoalPath, PlanPath } from '../contracts/scope.ts';
import { deliverNext, findGoalHead, goalKey, intakeCancelled, latestPlanDecision, loadPlan, lockGoal, readGoalHead, readGoalOwner, requestGoalClosed, reviewRevisionCurrent, reviewSourceCurrent, runConfirmation } from '../persistence/commands.ts';
import type { Command, CommandAuthority } from '../persistence/commands.ts';
import { readAdoptedPublishReceipt } from '../persistence/g5-verification.ts';
import { goalResource, ingressRequest } from '../persistence/ingress-policy.ts';
import type { IngressPolicy } from '../persistence/ingress-policy.ts';
import { tenantBinding, transactionIO } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';
import { openReplanEscalation, pendingTriggers } from '../persistence/replan.ts';
import { lockTelegramBinding, TelegramSenderDenied } from '../persistence/telegram-binding.ts';
import type { TelegramBinding, TelegramReadBinding } from '../persistence/telegram-binding.ts';
import { enqueueChangePrompt, isTelegramDecision, telegramCallbackEvidence, telegramPromptForReply } from '../persistence/telegram-callback.ts';
import type { TelegramDecisionKind, TelegramUpdateDecision } from '../persistence/telegram-callback.ts';
import { recordTelegramUpdate, telegramReviewCommandId, TelegramTicketDenied } from '../persistence/telegram-poll.ts';
import type { TelegramPollUpdate } from '../persistence/telegram-poll.ts';
import type { GoalIngress } from '../temporal/ingress.ts';
import { readCritiqueDraft, readPlanCritique } from './critique-ledger.ts';
import { readGoalStatus, renderGoalStatus } from './goal-status.ts';
import { ReviewResponse, ReviewTicket, ReviewToken, reviewFacts, sameResponse } from './owner-review.ts';
import { REPLAN_BUDGET } from './replan.ts';
import { ReplanEvidenceSchema } from '../contracts/replan.ts';

const access = { purpose: 'command', action: 'read' } as const;
const callbackData = z.string().max(64).transform((value, ctx) => {
  const [reviewId, token, ...extra] = value.split('.');
  const parts = z.tuple([z.uuid(), ReviewToken]).safeParse([reviewId, token]);
  if (!parts.success || extra.length) {
    ctx.addIssue({ code: 'custom', message: 'invalid_review_callback' });
    return z.NEVER;
  }
  return parts.data;
});
const responseKind = z.enum(['approve', 'reject', 'request_changes', 'question', 'answer', 'answer_text', 'run']);
const notice = z.object({ kind: responseKind });

export interface TelegramReviewGateway<Delivery> {
  // Verify transport provenance, sender and the configured Goal topic before
  // returning an update and server-issued TenantContext for that same delivery.
  verify(delivery: Delivery): Promise<{ context: TenantContext; path: GoalPath; input: unknown; updateId?: number }>;
  // Deduplicate a committed intent by eventId, including after a lost send reply.
  send(address: TelegramAddress, eventId: string, message: ReviewMessage): Promise<void>;
}

type PlanStatus = Awaited<ReturnType<OwnerReview['status']>>;
type Card = {
  reviewId: string;
  taskId: string | null;
  confirmationDigest: string | null;
  expiresAt: string;
  status: PlanStatus;
  question: z.infer<typeof QuestionSchema> | null;
  buttons: Array<{ label: string; callbackData: string; kind: ReviewResponse['kind']; optionId?: string | undefined }>;
};
export type ReviewMessage = { kind: 'review'; card: Card }
  | { kind: 'decision'; decision: ReviewResponse['kind']; receiptId: string }
  | { kind: 'question_answer'; planDigest: string; answer: z.infer<typeof EvidenceRefSchema> }
  | { kind: 'replan'; summary: string; evidence: ReplanEvidence['source'][]; successorDigest: string | null; resolution?: { triggerDigest: string; planDigest: string } };

const triggerLabels: Record<ReplanEvidence['kind'], string> = {
  failed_verification: 'Verification failed', rejected_approval: 'The Owner rejected the plan',
  owner_constraint: 'The Owner supplied a new constraint', scope_change: 'The Owner changed the scope',
  invalidated_evidence: 'Planning evidence became invalid', invalidated_grant: 'A grant became invalid',
  base_movement: 'The repository base moved',
};

const replayReviewInput = z.union([
  z.strictObject({ command: z.literal('/goal-review') }),
  z.strictObject({ callbackData }),
  // #356: the Owner's text reply to the ForceReply prompt a Request changes click opened.
  z.strictObject({ replyTo: z.int().positive().max(Number.MAX_SAFE_INTEGER), text }),
]);
type ReplayReviewInput = z.infer<typeof replayReviewInput>;
export type ReviewFeedback = { reviewRef: string; subtype: 'question' | 'change_suggestion'; text: string; messageDigest: string };
const feedbackOperation = 'telegram.command.goal-question';
const feedbackReceipt = z.strictObject({ code: z.literal('feedback_recorded'), receiptId: id, decisionId: id });
const promptOperation = 'telegram.command.goal-request-changes';
const promptReceipt = z.strictObject({ code: z.literal('change_prompt_opened'), receiptId: id, decisionId: id });
export type ChangePromptReceipt = z.infer<typeof promptReceipt>;
const telegramDecisionOperation = {
  approve: 'telegram.command.goal-approve', reject: 'telegram.command.goal-reject',
  request_changes: 'telegram.command.goal-request-changes', run: 'telegram.command.goal-run',
} as const satisfies Record<TelegramDecisionKind, OperationId>;
// Which ticket buttons a Telegram poll may act on. Before the callback profile only approve was wired.
// `runIssuer` is how the trusted poll entry opens the Run ticket of an approval that waits for Run (F-03); it is the
// only command that entry submits without a poll update.
export type TelegramReviewOptions = {
  decisions?: readonly TelegramDecisionKind[];
  runIssuer?: (context: TenantContext, command: Extract<Command, { kind: 'open_owner_review' }>) => Promise<unknown>;
};

const publishedPull = z.strictObject({ status: z.literal('published'), number: z.int().positive(),
  url: z.string().regex(/^https:\/\/github\.com\/[A-Za-z0-9-]{1,39}\/[A-Za-z0-9_.-]{1,100}\/pull\/[1-9][0-9]*$/u),
  sha: z.string().regex(/^[a-f0-9]{40}$/u) }).refine(pull => pull.url.endsWith('/' + pull.number));
const publicationAttempt = z.object({ action_id: digest, attempt_id: id, intent: digest });

// The host publish ledger's answer for one delivery. A conflict voids every receipt of the action.
// dispatchedSha is the prepared head of a dispatched delivery whose receipt the ledger never stored.
export type LedgerPublication = { conflict: true } | { conflict: false; receipt?: unknown; dispatchedSha?: string };
export type ReadLedgerPublication = (actionId: string, attemptId: string, intent: string) => LedgerPublication | undefined;
type TelegramCatalogRead = {
  environmentId: string;
  binding: TelegramBinding | undefined;
  readPublication?: ReadLedgerPublication;
};

export class OwnerReview {
  readonly #decisions: ReadonlySet<TelegramDecisionKind>;
  readonly #runIssuer: TelegramReviewOptions['runIssuer'];

  constructor(private readonly broker: ConnectionBroker, private readonly ingress: Pick<GoalIngress, 'submit'>,
    private readonly policy: IngressPolicy,
    private readonly authority: Pick<CommandAuthority, 'reviewTelegramProduct' | 'verifyReviewTopic' | 'resolveReviewQuestion' | 'reviewExecution'> = {},
    telegram: TelegramReviewOptions = {}) {
    this.#decisions = new Set(telegram.decisions ?? ['approve']);
    this.#runIssuer = telegram.runIssuer;
  }

  // The decisions this deployment's poll entry acts on, intersected with the four whole-plan kinds.
  get telegramDecisions(): readonly TelegramDecisionKind[] {
    return [...this.#decisions];
  }

  async #requireOwner(context: TenantContext, path: GoalPath) {
    requireContext(context, path.scope, context.scopeEpoch);
    if (context.channel === 'worker' || context.principal.role !== 'owner') return deny('goal_owner_required');
    const product = this.authority.reviewTelegramProduct;
    if (context.channel === 'gogo_telegram' && (!product || !sameScope(product, path.scope) || !context.telegram
        || !await this.authority.verifyReviewTopic?.(context, path, context.telegram))) return deny('review_topic_mismatch');
  }

  status(context: TenantContext, path: GoalPath) {
    return this.#readStatus(context, path, sql => this.#status(sql, context, path));
  }

  async #readStatus<T>(context: TenantContext, path: GoalPath, read: (sql: Sql) => Promise<T>) {
    const request = await ingressRequest(this.policy, context, 'goal.read', goalResource(path), 'owner-review');
    return this.policy.gate.authorize(context, request, { kind: 'read' }, read, {
      recheck: async sql => await transactionIO(() => this.#allowedOwner(context, path))
        && await this.#matchesGoalOwner(sql, context, path),
    });
  }

  telegramCatalog(context: TenantContext, path: GoalPath, source: TelegramCatalogRead, teamText?: string) {
    return this.#readStatus(context, path, async sql => {
      const goal = await readGoalOwner(sql, path);
      if (!context.telegram || !sameGoal(goal.path, path) || goal.environmentId !== source.environmentId
          || goal.environmentId !== tenantBinding(sql)?.deployment?.environmentId) throw new TelegramSenderDenied();
      if (!sameSubject(goal.owner, context.principal.subject)) return deny('goal_owner_required');
      if (source.binding) await lockTelegramBinding(sql, source.binding, context.telegram, path, 'read');
      const head = await readGoalHead(sql, path, source.environmentId);
      if (teamText !== undefined) return teamText;

      const phase = intakeCancelled(head) ? 'cancelled' : head.workflow_phase ?? 'intake';
      const summary = `Goal: ${path.goalId}\nGiai đoạn: ${phase}`;
      if (!head.plan_id) return summary + '\nPlan: chưa có\nExecution: chưa chạy\nPR: chưa có';
      const { plan } = await loadPlan(sql, context, path, head);
      if (!samePlan(plan.path, { ...path, planId: head.plan_id })) return deny('plan_digest_mismatch');
      const execution = await this.#telegramExecution(sql, plan.path, planDigest(plan), head.scope_epoch, source.readPublication);
      const reply = `${summary}\nPlan: ${plan.path.planId} · revision ${plan.revision}\n${execution.states}\n${execution.publication.join('\n')}`;
      return reply.length <= 4096 ? reply : reply.slice(0, reply.lastIndexOf('\n', 4048)) + '\n… Còn PR trong Goal này';
    });
  }

  async #telegramExecution(sql: Sql, path: PlanPath, planHash: string, epoch: number,
    readPublication: TelegramCatalogRead['readPublication']) {
    const { rows } = await sql.query(`WITH live AS (
        SELECT e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id,e.body->>'state' AS state,
          l.worktree_id,l.epoch,l.lease_id,l.launch_intent,l.launch_started
        FROM v2.executions e LEFT JOIN v2.leases l ON
          (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id,e.body->>'leaseEpoch',e.body->>'scopeEpoch') =
          (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.epoch::text,l.scope_epoch::text)
        WHERE (e.scope_id,e.goal_id,e.plan_id)=($1,$2,$3) AND e.body->>'planDigest'=$4
          AND e.body->>'scopeEpoch'=$5::text
      ), current_runs AS (
        SELECT e.* FROM live e WHERE NOT EXISTS (SELECT 1 FROM live newer
          WHERE (newer.task_id,newer.worktree_id)=(e.task_id,e.worktree_id) AND newer.epoch>e.epoch)
      )
      SELECT e.task_id,e.run_id,e.state,e.launch_started,
        count(*) OVER (PARTITION BY e.task_id) AS candidates,
        a.action_id,a.attempt_id,a.body->>'intent' AS intent,a.body->>'sha' AS sha,r.status,r.evidence_digest
      FROM current_runs e LEFT JOIN v2.delivery_attempts a ON
        (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.lease_id,a.lease_epoch,a.attempt_id)=
        (e.scope_id,e.goal_id,e.plan_id,e.task_id,e.run_id,e.lease_id,e.epoch,e.launch_intent)
        AND a.body->>'kind'='g5_publish'
      LEFT JOIN LATERAL (SELECT status,evidence_digest FROM v2.effect_receipts r
        WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
          (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id)
        ORDER BY sequence DESC LIMIT 1) r ON true
      ORDER BY e.task_id,e.run_id,a.action_id`, [...goalKey(path), path.planId, planHash, epoch]);
    const states = [...new Set(rows.map(row => ExecutionStateSchema.parse(row.state)))];
    const pulls = new Set<string>();
    let unverified = false;
    for (const row of rows) {
      if (!row.action_id || row.status === 'absent') continue;
      const attempt = publicationAttempt.safeParse(row).data;
      if (attempt && row.launch_started && Number(row.candidates) === 1 && row.status === 'confirmed') {
        const local = readPublication?.(attempt.action_id, attempt.attempt_id, attempt.intent);
        // Same order as the Owner CLI: a local conflict voids the receipt; the adopted receipt only fills a missing one.
        const stored = !local || local.conflict ? undefined
          : local.receipt !== undefined || local.dispatchedSha !== row.sha ? local.receipt
            : await readAdoptedPublishReceipt(sql, [...goalKey(path), path.planId, row.task_id, row.run_id],
              attempt.action_id, attempt.attempt_id, row.evidence_digest);
        const receipt = publishedPull.safeParse(stored);
        if (receipt.success && receipt.data.sha === row.sha && canonicalDigest(receipt.data) === row.evidence_digest) {
          pulls.add(`PR: #${receipt.data.number} ${receipt.data.url} · head ${receipt.data.sha}`);
          continue;
        }
      }
      unverified = true;
    }
    const publication = [...pulls];
    if (unverified) publication.push('PR: publication chưa xác minh');
    if (!publication.length) publication.push('PR: chưa có');
    return { states: `Execution: ${states.join(', ') || 'chưa chạy'}`, publication };
  }

  // #353: /goal-status reads the bound Goal only while its exact Topic binding stays active in this transaction.
  telegramGoalStatus(context: TenantContext, path: GoalPath, source: Pick<TelegramCatalogRead, 'readPublication'> & { binding: TelegramReadBinding }) {
    return this.#readStatus(context, path, async sql => {
      const environmentId = tenantBinding(sql)?.deployment?.environmentId;
      if (!context.telegram || !environmentId) throw new TelegramSenderDenied();
      await lockTelegramBinding(sql, source.binding, context.telegram, path, 'read');
      const status = await readGoalStatus(sql, path, environmentId, context.principal.subject,
        { binding: source.binding, address: context.telegram });
      const { plan } = status;
      const execution = plan && await this.#telegramExecution(sql, { ...path, planId: plan.planId }, plan.digest,
        plan.scopeEpoch, source.readPublication);
      return renderGoalStatus(status, execution?.publication ?? []);
    });
  }

  // #353: the read commits before the reply is sent. The send runs inside a new goal.read transaction that holds the
  // same binding FOR SHARE, so a rebind of the Topic waits for the send, and a rebind before it stops the send.
  telegramReplyFence(context: TenantContext, path: GoalPath, binding: TelegramReadBinding, send: () => Promise<void>) {
    return this.#readStatus(context, path, async sql => {
      if (!context.telegram) return false;
      try { await lockTelegramBinding(sql, binding, context.telegram, path, 'read'); }
      catch (error) {
        if (error instanceof TelegramSenderDenied) return false;
        throw error;
      }
      await send();
      return true;
    });
  }

  async #allowedOwner(context: TenantContext, path: GoalPath) {
    try {
      await this.#requireOwner(context, path);
      return true;
    } catch (error) {
      if (error instanceof DomainDenial && ['goal_owner_required', 'review_topic_mismatch'].includes(error.message)) return false;
      throw error;
    }
  }

  async #matchesGoalOwner(sql: Sql, context: TenantContext, path: GoalPath) {
    const { rows } = await sql.query('SELECT owner_actor,owner_id FROM v2.goals WHERE (scope_id,goal_id)=($1,$2)', [...goalKey(path)]);
    return rows[0]?.owner_actor === context.principal.subject.actorId && rows[0]?.owner_id === context.principal.subject.principalId;
  }

  // A received poll update supplies the evidence a `telegram_owner_callback` gate requires, for the decision it names.
  // Direct callers, and an update the poll operator did not record, have none. The allow is recorded under the command
  // id the update derives, so the Telegram write that follows can prove this gate passed for it.
  async authorizeTelegram(context: TenantContext, path: GoalPath, operation: Extract<OperationId, `telegram.command.${string}`>,
    poll?: TelegramPollUpdate, decision?: TelegramUpdateDecision) {
    const callback = this.policy.gate.operation?.(operation)?.approvalClass === 'telegram_owner_callback';
    const request = await ingressRequest(this.policy, context, operation, goalResource(path), 'owner-review',
      callback && poll ? { correlationId: telegramReviewCommandId(poll.botId, poll.updateId, poll.generation) } : {});
    await this.policy.gate.authorize(context, request, { kind: 'read' }, () => Promise.resolve(), {
      load: async sql => ({ goalOwner: await this.#matchesGoalOwner(sql, context, path) ? context.principal.subject : undefined,
        ...(callback && poll?.binding && decision && { telegramCallback: await telegramCallbackEvidence(sql, context, path, poll, decision) }) }),
      recheck: async sql => await transactionIO(() => this.#allowedOwner(context, path))
        && await this.#matchesGoalOwner(sql, context, path),
    });
  }

  async recordTelegramFeedback(context: TenantContext, path: GoalPath, note: ReviewFeedback, poll: TelegramPollUpdate) {
    const { telegram } = context;
    const { binding } = poll;
    if (context.channel !== 'gogo_telegram' || !telegram || !binding || binding.reviewRef !== note.reviewRef
        || telegram.botId !== poll.botId || canonicalDigest(binding.path) !== canonicalDigest(path)) {
      return deny('telegram_poll_binding_mismatch');
    }
    const commandId = telegramReviewCommandId(poll.botId, poll.updateId, poll.generation);
    const requestHash = canonicalDigest({ path, bindingId: binding.bindingId, telegram, note });
    const purpose = 'owner-review';
    const request = await ingressRequest(this.policy, context, feedbackOperation, goalResource(path), purpose,
      { correlationId: commandId });
    try {
      return await this.broker.run(context, { purpose, action: 'read' }, async sql => {
        const head = await lockGoal(sql, path);
        const keys = goalKey(path);
        const prior = (await sql.query('SELECT body,request_hash FROM v2.inbox WHERE scope_id=$1 AND command_id=$2',
          [keys[0], commandId])).rows[0];
        const saved = feedbackReceipt.safeParse(prior?.body).data;
        if ((prior && (prior.request_hash !== requestHash || saved?.receiptId !== commandId)) || (poll.redelivery && !saved)) {
          return deny('telegram_replay_binding_mismatch');
        }
        const decision = await this.policy.gate.authorizeIn(sql, context, request,
          { kind: 'command', goalId: path.goalId, commandId }, {
            recheck: async () => await this.#matchesGoalOwner(sql, context, path)
              && await transactionIO(() => this.#allowedOwner(context, path)),
            ...(saved && { commandReplay: { requestHash } }),
          });
        const receipt = saved ?? { code: 'feedback_recorded' as const, receiptId: commandId, decisionId: decision.decisionId };
        if (!saved) {
          const ticket = await this.#currentFeedbackTicket(sql, context, path, head, note.reviewRef);
          await lockTelegramBinding(sql, binding, telegram, path);
          await sql.query(`SELECT set_config('v2.telegram_feedback_binding', $1, true),
            set_config('v2.telegram_chat', $2, true), set_config('v2.telegram_topic', $3, true)`,
          [binding.bindingId, telegram.chatId, telegram.topicId]);
          const { actorId, principalId } = context.principal.subject;
          await sql.query(`INSERT INTO v2.inbox (scope_id,goal_id,command_id,event_id,actor_id,principal_id,request_hash,body)
            VALUES ($1,$2,$3,$3,$4,$5,$6,$7)`, [...keys, commandId, actorId, principalId, requestHash, receipt]);
          await sql.query(`INSERT INTO v2.telegram_review_feedback
            (scope_id,goal_id,command_id,review_id,plan_digest,review_revision,sender_id,subtype,note_text)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
          [...keys, commandId, ticket.reviewId, ticket.plan.digest, ticket.commandRevision, telegram.userId, note.subtype, note.text]);
        }
        await recordTelegramUpdate(sql, context, poll, { path, commandId, eventId: receipt.receiptId });
        return receipt;
      });
    } catch (error) {
      if (error instanceof TelegramTicketDenied && !poll.redelivery) return null;
      throw error;
    }
  }

  async #currentFeedbackTicket(sql: Sql, context: TenantContext, path: GoalPath,
    head: Awaited<ReturnType<typeof lockGoal>>, reviewRef: string) {
    const stale = () => new TelegramTicketDenied('telegram_review_stale');
    if (!head.plan_id || await requestGoalClosed(sql, path, head)) throw stale();
    const row = await this.#ticketRow(sql, path, reviewRef);
    if (!row || row.consumed || row.expired || row.source_sequence !== null) throw stale();
    const ticket = ReviewTicket.parse(row.body);
    const { plan } = await loadPlan(sql, context, path, head);
    if (ticket.reviewId !== reviewRef || ticket.telegram !== null || !sameSubject(ticket.owner, context.principal.subject)
        || ticket.membershipEpoch !== context.scopeEpoch || ticket.scopeEpoch !== head.scope_epoch
        || ticket.plan?.taskId !== null || !samePlan(ticket.plan.path, plan.path)
        || ticket.plan.revision !== plan.revision || ticket.plan.digest !== planDigest(plan)
        || ticket.plan.confirmationDigest !== ticket.plan.digest
        || !await reviewRevisionCurrent(sql, path, ticket.commandRevision, head.revision)) throw stale();
    return { ...ticket, plan: ticket.plan };
  }

  async #ownedGoal(sql: Sql, context: TenantContext, path: GoalPath) {
    await this.#requireOwner(context, path);
    const head = await lockGoal(sql, path);
    const goal = await readGoalOwner(sql, path);
    if (!sameSubject(goal.owner, context.principal.subject)) return deny('goal_owner_required');
    return { head, goal };
  }

  async #status(sql: Sql, context: TenantContext, path: GoalPath) {
    const { head, goal } = await this.#ownedGoal(sql, context, path);
    const phase = intakeCancelled(head) ? 'cancelled' : head.workflow_phase ?? 'intake';
    if (!head.plan_id) return { phase, revision: head.revision, scopeEpoch: head.scope_epoch, plan: null };
    const { plan } = await loadPlan(sql, context, path, head);
    const lineage = plan.planning.parent;
    const prior = lineage && ((await readCritiqueDraft(sql, plan.path, lineage))
      ?? (await loadPlan(sql, context, path, head, lineage.planId)).plan);
    if (prior && planDigest(prior) !== lineage?.digest) return deny('plan_digest_mismatch');
    const { schedule, verdicts } = await readPlanCritique(sql, plan);
    const escalation = await openReplanEscalation(sql, path);
    const triggers = await pendingTriggers(sql, plan.path);
    const exactDigest = planDigest(plan);
    const { rows } = await sql.query(`SELECT q.body->'questionRef' AS question, a.body->'answer' AS answer
      FROM v2.owner_review_responses q LEFT JOIN v2.owner_question_answers a USING (scope_id,goal_id,review_id)
      WHERE (q.scope_id,q.goal_id)=($1,$2) AND q.body->>'kind'='question' AND q.body->>'planDigest'=$3
      ORDER BY q.sequence`, [...goalKey(path), exactDigest]);
    const questions = rows.map(row => ({
      question: EvidenceRefSchema.parse(row.question), answer: EvidenceRefSchema.nullable().parse(row.answer),
    }));
    return { phase, revision: head.revision, scopeEpoch: head.scope_epoch,
      replan: { escalated: Boolean(escalation), escalation: escalation?.triggerDigest ?? null, triggers, report: plan.planning.replan ?? null }, plan: {
      path: plan.path, revision: plan.revision, digest: exactDigest, manifestDigest: schedule?.manifestDigest ?? null, questions,
      facts: reviewFacts(goal, plan, prior, verdicts.toSorted((a, b) => a.slot.localeCompare(b.slot)).map(entry => entry.critique)),
    } };
  }

  #fields(path: GoalPath, expectedRevision: number, commandId: string = randomUUID()) {
    return { path, expectedRevision, commandId, eventId: commandId, correlationId: commandId };
  }

  async open(context: TenantContext, path: GoalPath, taskId: string | null = null) {
    const reviewId = randomUUID();
    const { event } = await this.#issueReview(context, path, taskId, reviewId);
    return this.#card(context, path, await this.#ticket(context, path, reviewId), event.reference.digest);
  }

  async #issueReview(context: TenantContext, path: GoalPath, taskId: string | null, reviewId: string,
    identity?: { commandId: string; correlationId: string; poll?: TelegramPollUpdate }) {
    const { revision } = await this.status(context, path);
    return this.ingress.submit(context, { ...this.#fields(path, revision, identity?.commandId ?? reviewId),
      ...(identity && { correlationId: identity.correlationId }),
      kind: 'open_owner_review', reviewId, taskId } satisfies Command, identity?.poll);
  }

  // Only these facts about a fresh poll update are terminal. A missing, answered or stale ticket, a button this
  // deployment does not decide over Telegram, a task ticket, a ticket issued to another session (the CLI ticket the
  // binding pins), a reply that answers no prompt, and opening a completed or cancelled Goal can be discarded.
  // Authorization and command failures propagate.
  async #pollReview(context: TenantContext, path: GoalPath, input: ReplayReviewInput, commandId: string, poll: TelegramPollUpdate):
    Promise<{ ignored: 'rejected' } | { ticket: ReviewTicket; kind: TelegramDecisionKind; token: string } | null> {
    // Leave owner/topic failures to the gate so its denial receipt is preserved.
    if (!await this.#allowedOwner(context, path)) return null;
    // The Topic outbox is readable only under the owner-review purpose, so the prompt a reply names is resolved in its
    // own read. The commit transaction resolves it again under the binding lock before anything is decided.
    const { binding } = poll;
    const prompt = 'replyTo' in input && this.#decisions.has('request_changes') && binding
      ? await this.broker.run(context, { purpose: 'owner-review', action: 'read' },
        sql => telegramPromptForReply(sql, context, binding, path, input.replyTo)) : null;
    return this.broker.run(context, access, async sql => {
      if (!await this.#matchesGoalOwner(sql, context, path)) return null;
      // Serialize the inbox and ticket reads with a concurrent review command.
      // A committed update must still pass replay authorization and correlation.
      const head = await findGoalHead(sql, path);
      if (!head) return null;
      const existing = await sql.query('SELECT 1 FROM v2.inbox WHERE scope_id=$1 AND command_id=$2', [goalKey(path)[0], commandId]);
      if (existing.rowCount) return null;
      if ('command' in input) {
        return intakeCancelled(head) || head.workflow_phase === 'completed' || head.workflow_phase === 'cancelled'
          ? { ignored: 'rejected' } : null;
      }
      let reviewId: string;
      let token: string;
      if ('replyTo' in input) {
        if (!prompt) return { ignored: 'rejected' };
        ({ reviewId, token } = prompt);
      } else {
        [reviewId, token] = input.callbackData;
      }
      const row = await this.#ticketRow(sql, path, reviewId);
      if (!row || row.consumed || row.expired) return { ignored: 'rejected' };
      const ticket = ReviewTicket.parse(row.body);
      const kind = ticket.buttons.find(button => button.token === token)?.kind;
      if (!kind || !isTelegramDecision(kind) || !this.#decisions.has(kind) || ('replyTo' in input && kind !== 'request_changes')
          || ticket.telegram === null || !this.#ticketBound(context, ticket) || ticket.scopeEpoch !== head.scope_epoch
          || (ticket.plan?.path.planId ?? null) !== head.plan_id || (ticket.plan !== null && ticket.plan.taskId !== null)
          || !await reviewRevisionCurrent(sql, path, ticket.commandRevision, head.revision)) return { ignored: 'rejected' };
      const digest = head.plan_id ? planDigest((await loadPlan(sql, context, path, head)).plan) : null;
      return digest === (ticket.plan?.digest ?? null) ? { ticket, kind, token } : { ignored: 'rejected' };
    });
  }

  // The decision a redelivered update named, read from the ticket it was issued on even after it was consumed.
  async #decisionKind(context: TenantContext, path: GoalPath, input: Exclude<ReplayReviewInput, { command: string }>,
    poll: TelegramPollUpdate): Promise<TelegramDecisionKind> {
    if ('replyTo' in input) return 'request_changes';
    const [reviewId, token] = input.callbackData;
    const kind = await this.broker.run(context, access, async sql => {
      const row = await this.#ticketRow(sql, path, reviewId);
      const ticket = row && ReviewTicket.safeParse(row.body).data;
      return ticket && this.#ticketBound(context, ticket) && poll.binding
        ? ticket.buttons.find(button => button.token === token)?.kind : undefined;
    });
    return kind && isTelegramDecision(kind) && this.#decisions.has(kind) ? kind : deny('telegram_replay_binding_mismatch');
  }

  #promptHash(path: GoalPath, poll: TelegramPollUpdate, telegram: TelegramAddress, reviewId: string, token: string) {
    return canonicalDigest({ path, bindingId: poll.binding?.bindingId ?? null, telegram, reviewId, token, operation: promptOperation });
  }

  async replayTelegram(context: TenantContext, path: GoalPath, updateId: number,
    input: ReplayReviewInput, poll?: TelegramPollUpdate): Promise<{ ignored: 'rejected' } | { prompt: ChangePromptReceipt } |
      { event: Event; card?: Card; delivery?: Awaited<ReturnType<GoalIngress['submit']>>['delivery'] }> {
    const telegram = context.telegram ?? deny('review_topic_mismatch');
    const opening = 'command' in input;
    const commandId = telegramReviewCommandId(telegram.botId, updateId, poll?.generation);
    const correlationId = canonicalDigest({ path, telegram, session: context.sessionId, epoch: context.scopeEpoch, input, commandId });
    const candidate = poll && !poll.redelivery ? await this.#pollReview(context, path, input, commandId, poll) : null;
    if (candidate && 'ignored' in candidate) return candidate;
    if ('replyTo' in input && !poll) return deny('owner_review_binding_mismatch');
    // A direct caller without poll authority keeps the approve-only path; its callback gate has no binding evidence.
    const kind = opening ? undefined : candidate?.kind ?? (poll ? await this.#decisionKind(context, path, input, poll) : 'approve');
    const decision = kind && poll ? { kind, reviewId: 'callbackData' in input ? z.uuid().safeParse(input.callbackData[0]).data ?? null
      : candidate?.ticket.reviewId ?? null, ...('replyTo' in input && { text: input.text }) } : undefined;
    await this.authorizeTelegram(context, path, kind ? telegramDecisionOperation[kind] : 'telegram.command.goal-review', poll, decision);
    const saved = () => this.broker.run(context, access, async sql => {
      if (!await this.#matchesGoalOwner(sql, context, path)) return deny('goal_owner_required');
      const row = (await sql.query('SELECT body,request_hash FROM v2.inbox WHERE scope_id=$1 AND command_id=$2',
        [goalKey(path)[0], commandId])).rows[0];
      if (!row) return null;
      if (feedbackReceipt.safeParse(row.body).success) return deny('telegram_replay_binding_mismatch');
      const prompt = promptReceipt.safeParse(row.body).data;
      if (prompt) {
        if (!poll || !('callbackData' in input) || kind !== 'request_changes' || prompt.receiptId !== commandId
            || row.request_hash !== this.#promptHash(path, poll, telegram, ...input.callbackData)) {
          return deny('telegram_replay_binding_mismatch');
        }
        await recordTelegramUpdate(sql, context, poll, { path, commandId, eventId: prompt.receiptId });
        return { prompt };
      }
      const event = EventSchema.parse(row.body);
      if (event.correlationId !== correlationId) return deny('telegram_replay_binding_mismatch');
      if (poll) await recordTelegramUpdate(sql, context, poll, event);
      return { event };
    });
    const prior = await saved();
    if (prior) return prior;
    if (poll?.redelivery) return deny('telegram_replay_binding_mismatch');
    let ticket: ReviewTicket | undefined;
    let responseValidated = false;
    try {
      if (opening) {
        // The command ID fences redelivery at commit, including concurrent callers.
        const reviewId = randomUUID();
        const { event } = await this.#issueReview(context, path, null, reviewId, { commandId, correlationId, ...(poll && { poll }) });
        const card = await this.#card(context, path, await this.#ticket(context, path, reviewId), event.reference.digest);
        return { event, card };
      }
      if ('replyTo' in input) {
        // #pollReview resolved the prompt this reply answers; the commit transaction resolves it again.
        const target = candidate ?? deny('owner_review_binding_mismatch');
        ticket = target.ticket;
        responseValidated = true;
        return await this.#submitResponse(context, path, ticket, target.token, { kind: 'request_changes', text: input.text },
          { commandId, correlationId, ...(poll && { poll: { ...poll, replyTo: input.replyTo } }) });
      }
      const [reviewId, token] = input.callbackData;
      ticket = candidate?.ticket ?? await this.#ticket(context, path, reviewId);
      const button = ticket.buttons.find(candidate => candidate.token === token);
      if (!button || button.kind !== kind || !isTelegramDecision(button.kind) || !this.#decisions.has(button.kind)
          || (!poll && button.kind !== 'approve')) return deny('owner_review_binding_mismatch');
      responseValidated = true;
      if (button.kind === 'request_changes') {
        if (!poll) return deny('owner_review_binding_mismatch');
        return { prompt: await this.#openChangePrompt(context, path, ticket, token, commandId, poll) };
      }
      return await this.#submitResponse(context, path, ticket, token, { kind: button.kind }, { commandId, correlationId, ...(poll && { poll }) });
    } catch (error) {
      const committed = await saved();
      if (committed) return committed;
      if (poll && !poll.redelivery && !opening && error instanceof DomainDenial
          && (error instanceof TelegramTicketDenied || ['owner_review_unavailable_or_consumed', 'owner_review_binding_mismatch']
            .includes(error.message))) return { ignored: 'rejected' };
      if (!poll && !opening && !responseValidated) return this.#rejectResponse(error, context, path, ticket);
      throw error;
    }
  }

  // #356: a Request changes click records one prompt for its ticket and queues the ForceReply in the same transaction.
  // The ticket stays open: only the Owner's reply to the acknowledged prompt message decides.
  async #openChangePrompt(context: TenantContext, path: GoalPath, ticket: ReviewTicket, token: string, commandId: string,
    poll: TelegramPollUpdate): Promise<ChangePromptReceipt> {
    const { telegram } = context;
    const { binding } = poll;
    if (context.channel !== 'gogo_telegram' || !telegram || !binding || telegram.botId !== poll.botId
        || canonicalDigest(binding.path) !== canonicalDigest(path)) return deny('telegram_poll_binding_mismatch');
    const requestHash = this.#promptHash(path, poll, telegram, ticket.reviewId, token);
    const purpose = 'owner-review';
    const request = await ingressRequest(this.policy, context, promptOperation, goalResource(path), purpose, { correlationId: commandId });
    return this.broker.run(context, { purpose, action: 'read' }, async sql => {
      const head = await lockGoal(sql, path);
      const keys = goalKey(path);
      const prior = (await sql.query('SELECT body,request_hash FROM v2.inbox WHERE scope_id=$1 AND command_id=$2',
        [keys[0], commandId])).rows[0];
      if (prior) return deny('telegram_replay_binding_mismatch');
      const decision = await this.policy.gate.authorizeIn(sql, context, request,
        { kind: 'command', goalId: path.goalId, commandId }, {
          load: async () => ({
            goalOwner: await this.#matchesGoalOwner(sql, context, path) ? context.principal.subject : undefined,
            telegramCallback: await telegramCallbackEvidence(sql, context, path, poll,
              { kind: 'request_changes', reviewId: ticket.reviewId }),
          }),
          recheck: async () => await this.#matchesGoalOwner(sql, context, path)
            && await transactionIO(() => this.#allowedOwner(context, path)),
        });
      const current = await this.#currentPromptTicket(sql, context, path, head, ticket.reviewId, token);
      const receipt = { code: 'change_prompt_opened' as const, receiptId: commandId, decisionId: decision.decisionId };
      await sql.query(`SELECT set_config('v2.telegram_chat', $1, true), set_config('v2.telegram_topic', $2, true),
        set_config('v2.telegram_review_ref', $3, true)`, [telegram.chatId, telegram.topicId, binding.reviewRef]);
      const { actorId, principalId } = context.principal.subject;
      await sql.query(`INSERT INTO v2.inbox (scope_id,goal_id,command_id,event_id,actor_id,principal_id,request_hash,body)
        VALUES ($1,$2,$3,$3,$4,$5,$6,$7)`, [...keys, commandId, actorId, principalId, requestHash, receipt]);
      // The table's own policy rechecks the ticket, binding, token and digest under the head and binding locks.
      const inserted = await sql.query(`INSERT INTO v2.telegram_change_prompts
        (scope_id,goal_id,command_id,review_id,token,binding_id,sender_id,plan_digest,review_revision)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (scope_id,goal_id,review_id) DO NOTHING`,
      [...keys, commandId, current.reviewId, token, binding.bindingId, telegram.userId, current.plan.digest, current.commandRevision]);
      // A second click on the same ticket finds its prompt already open.
      if (inserted.rowCount !== 1) throw new TelegramTicketDenied('telegram_prompt_already_open');
      await enqueueChangePrompt(sql, context, binding, path, commandId);
      await recordTelegramUpdate(sql, context, poll, { path, commandId, eventId: receipt.receiptId });
      return receipt;
    });
  }

  async #currentPromptTicket(sql: Sql, context: TenantContext, path: GoalPath,
    head: Awaited<ReturnType<typeof lockGoal>>, reviewId: string, token: string) {
    const stale = () => new TelegramTicketDenied('telegram_review_stale');
    if (!head.plan_id || await requestGoalClosed(sql, path, head)) throw stale();
    const row = await this.#ticketRow(sql, path, reviewId);
    // A relay-sourced ticket (source_sequence set) decides like any other ticket issued to this session (F-02): the
    // revision check below is the same currency check the Approve path applies to it.
    if (!row || row.consumed || row.expired) throw stale();
    const ticket = ReviewTicket.parse(row.body);
    const { plan } = await loadPlan(sql, context, path, head);
    if (!this.#ticketBound(context, ticket) || ticket.telegram === null || ticket.scopeEpoch !== head.scope_epoch
        || ticket.plan?.taskId !== null || !samePlan(ticket.plan.path, plan.path)
        || ticket.plan.revision !== plan.revision || ticket.plan.digest !== planDigest(plan)
        || !ticket.buttons.some(button => button.kind === 'request_changes' && button.token === token)
        || !await reviewRevisionCurrent(sql, path, ticket.commandRevision, head.revision)) throw stale();
    return { ...ticket, plan: ticket.plan };
  }

  async #ticketRow(sql: Sql, path: GoalPath, reviewId: string) {
    return (await sql.query(`SELECT r.body, r.source_sequence, s.review_id AS consumed,
      (r.body->>'expiresAt')::timestamptz <= clock_timestamp() AS expired FROM v2.owner_reviews r
        LEFT JOIN v2.owner_review_responses s USING (scope_id,goal_id,review_id)
        WHERE (r.scope_id,r.goal_id,r.review_id)=($1,$2,$3)`, [...goalKey(path), z.uuid().parse(reviewId)])).rows[0];
  }

  async #ticket(context: TenantContext, path: GoalPath, reviewId: string) {
    await this.#requireOwner(context, path);
    return this.broker.run(context, access, async sql => {
      const row = await this.#ticketRow(sql, path, reviewId);
      if (!row || row.consumed) return deny('owner_review_unavailable_or_consumed');
      const ticket = ReviewTicket.parse(row.body);
      return this.#ticketBound(context, ticket) ? ticket : deny('owner_review_binding_mismatch');
    });
  }

  #ticketBound(context: TenantContext, ticket: ReviewTicket) {
    return sameSubject(ticket.owner, context.principal.subject) && ticket.sessionId === context.sessionId
      && ticket.membershipEpoch === context.scopeEpoch
      && canonicalDigest(ticket.telegram) === canonicalDigest(context.telegram ?? null);
  }

  async #card(context: TenantContext, path: GoalPath, ticket: ReviewTicket, referenceDigest: string): Promise<Card> {
    if (canonicalDigest(ticket) !== referenceDigest) return deny('owner_review_binding_mismatch');
    const status = await this.status(context, path);
    const current = await this.broker.run(context, access, sql =>
      reviewRevisionCurrent(sql, path, ticket.commandRevision, status.revision));
    if (!current || status.scopeEpoch !== ticket.scopeEpoch
        || (status.plan?.digest ?? null) !== (ticket.plan?.digest ?? null)
        || (status.plan?.manifestDigest ?? null) !== (ticket.plan?.manifestDigest ?? null)) return deny('stale_owner_review');
    let question = null;
    if (ticket.question) {
      const resolve = this.authority.resolveReviewQuestion;
      question = ticket.question.source === 'plan' ? status.plan?.facts.note.questions[0]
        : await resolve?.(context, path, ticket.question.wait.reference);
      question = QuestionSchema.parse(question);
      if (canonicalDigest(question) !== ticket.question.digest) return deny('owner_review_binding_mismatch');
    }
    const labels = { approve: ticket.plan?.taskId ? 'Approve high-risk task' : 'Approve', reject: 'Reject',
      request_changes: 'Request changes', question: 'Ask a question', answer: 'Answer', answer_text: 'Reply', run: 'Run' };
    return { reviewId: ticket.reviewId, taskId: ticket.plan?.taskId ?? null,
      confirmationDigest: ticket.plan?.confirmationDigest ?? null, expiresAt: ticket.expiresAt, status, question,
      buttons: ticket.buttons.map(button => ({
      kind: button.kind, ...(button.optionId && { optionId: button.optionId }),
      label: question?.options.find(option => option.optionId === button.optionId)?.wording ?? labels[button.kind],
      callbackData: `${ticket.reviewId}.${button.token}`,
    })) };
  }

  async telegramCardCurrent(sql: Sql, context: TenantContext, path: GoalPath, reviewRef: string, eventId: string) {
    // Responses serialize on the Goal head. Check the grant and DB time after any lock wait.
    const head = await lockGoal(sql, path, 'metadata');
    const request = await ingressRequest(this.policy, context, 'goal.read', goalResource(path), 'owner-review');
    await this.policy.gate.authorizeIn(sql, context, request, { kind: 'read' }, {
      recheck: async () => await transactionIO(() => this.#allowedOwner(context, path)) && await this.#matchesGoalOwner(sql, context, path),
    });
    const { rows: [row] } = await sql.query(`SELECT r.body, r.review_id, o.body#>>'{reference,digest}' AS digest,
        (r.body->>'expiresAt')::timestamptz <= clock_timestamp() AS expired, s.review_id IS NOT NULL AS consumed
      FROM v2.owner_reviews r JOIN v2.outbox o USING (scope_id,goal_id,sequence)
      LEFT JOIN v2.owner_review_responses s USING (scope_id,goal_id,review_id)
      WHERE (r.scope_id,r.goal_id,o.event_id)=($1,$2,$3)`, [...goalKey(path), eventId]);
    if (!row) return this.#promptCurrent(sql, context, path, head, eventId);
    if (row.expired !== false || row.consumed !== false) return false;
    const ticket = ReviewTicket.parse(row.body);
    return ticket.reviewId === row.review_id && canonicalDigest(ticket) === row.digest
      && (this.#ticketBound(context, ticket) || (ticket.telegram === null && ticket.reviewId === reviewRef
        && sameSubject(ticket.owner, context.principal.subject) && ticket.membershipEpoch === context.scopeEpoch))
      && ticket.scopeEpoch === head.scope_epoch && ticket.plan?.taskId === null && ticket.plan.path.planId === head.plan_id
      && await reviewRevisionCurrent(sql, path, ticket.commandRevision, head.revision);
  }

  // #356: a queued ForceReply prompt is sent only while the ticket its click named is still open, unconsumed and
  // bound to this Telegram session for the current plan. The caller holds the binding lock and the head lock.
  async #promptCurrent(sql: Sql, context: TenantContext, path: GoalPath, head: Awaited<ReturnType<typeof lockGoal>>, eventId: string) {
    if (!this.#decisions.has('request_changes')) return false;
    const { rows: [prompt] } = await sql.query(`SELECT review_id::text AS review_id, token, plan_digest, review_revision::text AS revision
      FROM v2.telegram_change_prompts WHERE (scope_id,goal_id,command_id)=($1,$2,$3)`, [...goalKey(path), eventId]);
    if (!prompt) return false;
    const row = await this.#ticketRow(sql, path, z.uuid().parse(prompt.review_id));
    if (!row || row.consumed || row.expired) return false;
    const ticket = ReviewTicket.parse(row.body);
    return this.#ticketBound(context, ticket) && ticket.telegram !== null && ticket.scopeEpoch === head.scope_epoch
      && ticket.plan?.taskId === null && ticket.plan.path.planId === head.plan_id && ticket.plan.digest === prompt.plan_digest
      && String(ticket.commandRevision) === prompt.revision
      && ticket.buttons.some(button => button.kind === 'request_changes' && button.token === prompt.token)
      && await reviewRevisionCurrent(sql, path, ticket.commandRevision, head.revision);
  }

  // After a whole-plan Approve, issue a Run ticket when this Telegram session needs a current one.
  async telegramRunTicket(context: TenantContext, path: GoalPath): Promise<boolean> {
    const issue = this.#runIssuer;
    const telegram = context.telegram;
    if (!issue || !telegram || !this.#decisions.has('run') || !await this.#allowedOwner(context, path)) return false;
    const due = await this.broker.run(context, access, async sql => {
      if (!await this.#matchesGoalOwner(sql, context, path)) return null;
      const head = await lockGoal(sql, path, 'metadata');
      if (!head.plan_id || head.admission_open || await requestGoalClosed(sql, path, head)) return null;
      const { plan } = await loadPlan(sql, context, path, head);
      const approval = await latestPlanDecision(sql, plan.path);
      if (approval?.decision !== 'approve' || approval.taskId !== null || approval.planDigest !== planDigest(plan)) return null;
      const run = await runConfirmation(sql, approval);
      if (run.confirmed) return null;
      const { rows: [latest] } = await sql.query(`SELECT r.body->'commandRevision' AS revision
        FROM v2.owner_reviews r WHERE (r.scope_id,r.goal_id)=($1,$2)
          AND r.body->>'runApprovalId'=$3 AND r.body->'telegram'=$4::jsonb AND r.body->>'sessionId'=$5
          AND (r.body->>'expiresAt')::timestamptz > clock_timestamp()
          AND NOT EXISTS (SELECT 1 FROM v2.owner_review_responses s WHERE (s.scope_id,s.goal_id,s.review_id)=(r.scope_id,r.goal_id,r.review_id))
        ORDER BY r.sequence DESC LIMIT 1`,
      [...goalKey(path), approval.approvalId, JSON.stringify(telegram), context.sessionId]);
      if (latest && await reviewRevisionCurrent(sql, path, ReviewTicket.shape.commandRevision.parse(latest.revision), head.revision)) return null;
      return { plan, approval, required: run.required, revision: head.revision };
    });
    if (!due) return false;
    const execution = await this.authority.reviewExecution?.(path, due.plan, due.approval) ?? 'blocked';
    if (execution !== 'confirm_run' && !(execution === 'eligible' && due.required)) return false;
    const reviewId = randomUUID();
    try {
      await issue(context, { ...this.#fields(path, due.revision, reviewId), kind: 'open_owner_review', reviewId, taskId: null });
    } catch (error) {
      // Retry issuance on the next poll while allowing queued deliveries to proceed on this one.
      if (error instanceof DomainDenial && ['workflow_order_required', 'owner_review_unavailable', 'goal_terminal',
        'revision_conflict', 'material_replan_pending'].includes(error.message)) return false;
      throw error;
    }
    return true;
  }

  // Issue #355: committed whole-plan tickets issued to this exact Telegram session, plus the ticket the
  // binding pins (`reviewRef`, issued to the Owner's CLI session), with the open event that carries
  // them. Each card is rendered from the persisted ticket; a stale ticket yields no card. Only a ticket
  // bound to this Telegram session carries a keyboard: the pinned ticket's tokens decide only on the CLI.
  async telegramCards(context: TenantContext, path: GoalPath, reviewRef: string, queued: ReadonlySet<string>) {
    const telegram = context.telegram ?? deny('review_topic_mismatch');
    await this.#requireOwner(context, path);
    const rows = await this.broker.run(context, access, async sql => {
      if (!await this.#matchesGoalOwner(sql, context, path)) return deny('goal_owner_required');
      return (await sql.query(`SELECT r.body AS ticket, o.event_id, o.body AS event FROM v2.owner_reviews r
        JOIN v2.outbox o ON (o.scope_id,o.goal_id,o.sequence)=(r.scope_id,r.goal_id,r.sequence)
        WHERE (r.scope_id,r.goal_id)=($1,$2) AND r.body#>'{plan,taskId}'='null'::jsonb
          AND (r.body->'telegram'=$3::jsonb OR (r.review_id::text=$4 AND r.body->'telegram'='null'::jsonb))
          AND (r.body->>'expiresAt')::timestamptz > clock_timestamp()
          AND NOT EXISTS (SELECT 1 FROM v2.owner_review_responses s WHERE (s.scope_id,s.goal_id,s.review_id)=(r.scope_id,r.goal_id,r.review_id))
        ORDER BY r.sequence`, [...goalKey(path), JSON.stringify(telegram), reviewRef])).rows;
    });
    const cards: { eventId: string; card: Card; keyboard: boolean }[] = [];
    for (const row of rows) {
      // A row that does not parse as a ticket and its open event yields no card (fail closed, no send).
      const ticket = ReviewTicket.safeParse(row.ticket).data;
      const event = EventSchema.safeParse(row.event).data;
      if (!ticket || !event) continue;
      const keyboard = this.#ticketBound(context, ticket);
      const pinned = ticket.reviewId === reviewRef && ticket.telegram === null
        && sameSubject(ticket.owner, context.principal.subject) && ticket.membershipEpoch === context.scopeEpoch;
      if (queued.has('plan_ready:' + event.eventId) || event.eventId !== row.event_id
          || event.reference.evidenceId !== ticket.reviewId || !(keyboard || pinned)) continue;
      try {
        cards.push({ eventId: event.eventId, card: await this.#card(context, path, ticket, event.reference.digest), keyboard });
      } catch (error) {
        // A stale ticket, or one whose open event does not carry its digest, is not sent.
        if (error instanceof Error && ['stale_owner_review', 'owner_review_binding_mismatch'].includes(error.message)) continue;
        throw error;
      }
    }
    return cards;
  }

  async respond(context: TenantContext, path: GoalPath, reviewId: string, response: ReviewResponse, confirmation: ReviewConfirmation) {
    let ticket: ReviewTicket | undefined;
    let token: string;
    try {
      ticket = await this.#ticket(context, path, reviewId);
      if ((context.channel === 'gogo_telegram') !== (confirmation.kind === 'telegram')) return deny('owner_review_binding_mismatch');
      const button = ticket.buttons.find(candidate => sameResponse(candidate, response)
        && (confirmation.kind === 'cli' || confirmation.token === candidate.token));
      if (!button || (confirmation.kind === 'cli' && (confirmation.digest !== (ticket.plan?.confirmationDigest ?? null)
          || confirmation.task !== Boolean(ticket.plan?.taskId)))) return deny('owner_review_binding_mismatch');
      token = button.token;
    } catch (error) {
      return this.#rejectResponse(error, context, path, ticket);
    }
    if (confirmation.kind === 'cli') await confirmation.verify?.(ticket.reviewId);
    return this.#submitResponse(context, path, ticket, token, response);
  }

  async #submitResponse(context: TenantContext, path: GoalPath, ticket: ReviewTicket, token: string, response: ReviewResponse,
    identity?: { commandId: string; correlationId: string; poll?: TelegramPollUpdate }) {
    const { revision } = await this.broker.run(context, access, sql => lockGoal(sql, path, 'metadata'));
    return this.ingress.submit(context, { ...this.#fields(path, revision, identity?.commandId),
      ...(identity && { correlationId: identity.correlationId }), kind: 'respond_owner_review',
      reviewId: ticket.reviewId, token, planDigest: ticket.plan?.digest ?? null, response } satisfies Command, identity?.poll);
  }

  async #rejectResponse(error: unknown, context: TenantContext, path: GoalPath, ticket?: ReviewTicket): Promise<never> {
    if (!(error instanceof DomainDenial && ['invalid_or_stale_scope', 'goal_owner_required', 'review_topic_mismatch',
      'owner_review_binding_mismatch', 'owner_review_unavailable_or_consumed'].includes(error.message))) throw error;
    const purpose = 'owner-review';
    const planId = ticket?.plan?.path.planId ?? path.goalId;
    const taskId = ticket?.plan?.taskId ?? null;
    const request = await ingressRequest(this.policy, context, 'owner_review.respond', {
      kind: 'approval', scope: path.scope, goalId: path.goalId, planId, taskId, resourceId: taskId ?? planId,
    }, purpose);
    // A failed transport/session binding is never an allow, even when the subject holds the operation grant.
    await this.broker.run(context, { purpose, action: 'read' }, sql => this.policy.gate.authorizeIn(sql, context, request,
      { kind: 'command', goalId: path.goalId, commandId: request.correlationId }, {
        load: async sql => ({ goalOwner: await this.#matchesGoalOwner(sql, context, path) ? context.principal.subject : undefined }),
        recheck: () => Promise.resolve(false),
      }));
    throw error;
  }

  async resolveExhaustion(context: TenantContext, path: GoalPath, triggerDigest: string, planDigest: string, decision: 'repair' | 'end') {
    const { revision } = await this.status(context, path);
    return this.ingress.submit(context, { ...this.#fields(path, revision), kind: 'resolve_replan_exhaustion',
      triggerDigest, planDigest, decision } satisfies Command);
  }

  async relay<Delivery>(context: TenantContext, path: GoalPath, gateway: TelegramReviewGateway<Delivery>) {
    await this.#requireOwner(context, path);
    const address = context.telegram ?? deny('review_topic_mismatch');
    return deliverNext(this.broker, context, path, async event => {
      const replan = await this.broker.run(context, access, async sql => {
        const goal = await readGoalOwner(sql, path);
        if (!sameSubject(goal.owner, context.principal.subject)) return deny('goal_owner_required');
        const keys = [...goalKey(path)];
        const { rows } = await sql.query(`SELECT body,escalated,trigger_digest FROM v2.replan_triggers
          WHERE (scope_id,goal_id,sequence)=($1,$2,$3) ORDER BY trigger_digest`, [...keys, event.sequence]);
        if (rows.length) {
          const escalation = rows.find(row => row.escalated === true);
          return { triggers: rows.map(row => ReplanEvidenceSchema.parse(row.body)),
            resolution: escalation && { triggerDigest: digest.parse(escalation.trigger_digest),
              planDigest: ReplanEvidenceSchema.parse(escalation.body).planDigest }, successorDigest: null };
        }
        if (event.kind !== 'replan') return null;
        const decision = (await sql.query(`SELECT body FROM v2.replan_decisions WHERE (scope_id,goal_id,decision_id)=($1,$2,$3)`,
          [...keys, event.reference.evidenceId])).rows[0];
        if (!decision || canonicalDigest(decision.body) !== event.reference.digest) return null;
        const report = z.object({ replacementDigest: digest, triggerDigests: z.array(digest) }).safeParse(decision.body);
        if (!report.success) return null;
        const saved = await sql.query(`SELECT body FROM v2.replan_triggers
          WHERE (scope_id,goal_id)=($1,$2) AND trigger_digest=ANY($3::text[]) AND plan_id=$4 ORDER BY sequence,trigger_digest`,
        [...keys, report.data.triggerDigests, z.object({ path: z.object({ planId: id }) }).parse(decision.body).path.planId]);
        return { triggers: saved.rows.map(row => ReplanEvidenceSchema.parse(row.body)),
          resolution: undefined, successorDigest: report.data.replacementDigest };
      });
      if (replan) {
        const reasons = [...new Set(replan.triggers.map(trigger => triggerLabels[trigger.kind]))].join('. ');
        const next = replan.resolution ? `The replan limit of ${REPLAN_BUDGET} was reached. Owner action is required.`
          : replan.successorDigest ? 'The successor needs fresh Owner approval.' : 'Admission is closed while the change is assessed.';
        await gateway.send(address, event.eventId, { kind: 'replan', summary: `${reasons}. ${next}`,
          evidence: replan.triggers.map(trigger => trigger.source), successorDigest: replan.successorDigest, ...(replan.resolution && { resolution: replan.resolution }) });
        if (!replan.successorDigest) return;
      }
      const row = await this.broker.run(context, access, async sql => (await sql.query(`SELECT r.body AS ticket, r.source_sequence, (r.body->>'expiresAt')::timestamptz <= clock_timestamp() AS expired, s.body AS response
        FROM v2.owner_reviews r LEFT JOIN v2.owner_review_responses s USING (scope_id,goal_id,review_id)
        WHERE (r.scope_id,r.goal_id)=($1,$2) AND (r.sequence=$3 OR s.sequence=$3)`,
      [...goalKey(path), event.sequence])).rows[0]);
      if (!row) {
        const next = await this.broker.run(context, access, async sql => {
          const head = await lockGoal(sql, path);
          if (head.workflow_sequence < event.sequence) return deny('owner_review_source_not_projected');
          const issued = await sql.query(`SELECT 1 FROM v2.owner_reviews
            WHERE (scope_id,goal_id,source_sequence)=($1,$2,$3)`, [...goalKey(path), event.sequence]);
          if (issued.rowCount) return null;
          const answer = (await sql.query(`SELECT body FROM v2.owner_question_answers
            WHERE (scope_id,goal_id,sequence)=($1,$2,$3)`, [...goalKey(path), event.sequence])).rows[0];
          if (answer) return { answer: z.object({ planDigest: digest, answer: EvidenceRefSchema }).parse(answer.body) };
          const plan = head.plan_id ? (await loadPlan(sql, context, path, head)).plan : undefined;
          return await reviewSourceCurrent(sql, path, head, event.sequence, plan) ? { revision: head.revision } : null;
        });
        if (next && 'answer' in next) {
          await gateway.send(address, event.eventId, { kind: 'question_answer', ...next.answer });
        } else if (next) {
          const reviewId = randomUUID();
          try {
            await this.ingress.submit(context, { ...this.#fields(path, next.revision, reviewId),
              kind: 'open_owner_review', sourceSequence: event.sequence, reviewId, taskId: null } satisfies Command);
          } catch (error) {
            if (!(error instanceof Error) || error.message !== 'owner_review_source_superseded') throw error;
          }
        }
        return;
      }
      const ticket = ReviewTicket.parse(row.ticket);
      // A historical address is never used to route a delivery after rebinding.
      if ((ticket.telegram && canonicalDigest(ticket.telegram) !== canonicalDigest(address))
          || ticket.membershipEpoch !== context.scopeEpoch
          || !sameSubject(ticket.owner, context.principal.subject)) return;
      if (event.reference.evidenceId !== ticket.reviewId) {
        const response = notice.parse(row.response);
        await gateway.send(address, event.eventId, { kind: 'decision', decision: response.kind, receiptId: event.reference.evidenceId });
        return;
      }
      if (!ticket.telegram || row.response) return;
      if (row.expired === true) {
        // A question ticket lives until the underlying wait deadline.
        if (ticket.question && Date.parse(ticket.question.wait.deadline) <= Date.parse(ticket.expiresAt)) return;
        const { revision } = await this.status(context, path);
        const reviewId = randomUUID();
        try {
          await this.ingress.submit(context, { ...this.#fields(path, revision, reviewId), kind: 'open_owner_review',
            reviewId, replacesReview: ticket.reviewId, taskId: ticket.plan?.taskId ?? null,
            ...(row.source_sequence != null && { sourceSequence: Number(row.source_sequence) }) } satisfies Command);
        } catch (error) {
          if (!(error instanceof Error) || !['owner_review_source_superseded', 'goal_terminal'].includes(error.message)) throw error;
        }
        return;
      }
      let card: Card;
      try {
        card = await this.#card(context, path, ticket, event.reference.digest);
      } catch (error) {
        if (error instanceof Error && error.message === 'stale_owner_review') return;
        throw error;
      }
      await gateway.send(address, event.eventId, { kind: 'review', card });
    }, 'owner-review');
  }
}

// The command layer receives only the checked Goal binding and a verified context.
type ReviewIngress = Pick<OwnerReview, 'open' | 'status' | 'respond'> & Partial<Pick<OwnerReview, 'resolveExhaustion'>>;
type TelegramIngress = ReviewIngress & Pick<OwnerReview, 'authorizeTelegram'>;
type TelegramVerifier<Delivery> = Pick<TelegramReviewGateway<Delivery>, 'verify'>;
type TelegramReplayVerifier<Delivery> = {
  verify(delivery: Delivery): Promise<{ context: TenantContext; path: GoalPath; input: unknown; updateId: number }>;
};

const telegramReviewOperation = {
  '/goal-review': 'telegram.command.goal-review',
  '/goal-review-node': 'telegram.command.goal-review-node',
  '/goal-status': 'telegram.command.goal-status',
} as const;

const telegramResponseOperation = {
  approve: 'telegram.command.goal-approve', reject: 'telegram.command.goal-reject',
  request_changes: 'telegram.command.goal-request-changes', question: 'telegram.command.goal-question',
  answer: 'telegram.command.goal-answer', answer_text: 'telegram.command.goal-answer', run: 'telegram.command.goal-run',
} as const;

export async function telegramReviewReplay<Delivery>(reviews: OwnerReview, gateway: TelegramReplayVerifier<Delivery>,
  delivery: Delivery, poll?: TelegramPollUpdate): ReturnType<OwnerReview['replayTelegram']> {
  const { context, path: unparsedPath, input, updateId } = await gateway.verify(delivery);
  const path = GoalPathSchema.parse(unparsedPath);
  if (context.channel !== 'gogo_telegram' || !context.telegram) return deny('review_topic_mismatch');
  return reviews.replayTelegram(context, path, z.int().nonnegative().parse(updateId), replayReviewInput.parse(input), poll);
}

export async function telegramReview<Delivery>(reviews: TelegramIngress, gateway: TelegramVerifier<Delivery>,
  delivery: Delivery): Promise<Card | PlanStatus | Awaited<ReturnType<OwnerReview['respond' | 'resolveExhaustion']>>> {
  const { context, path: unparsedPath, input } = await gateway.verify(delivery);
  const path = GoalPathSchema.parse(unparsedPath);
  if (context.channel !== 'gogo_telegram' || !context.telegram) return deny('review_topic_mismatch');
  const update = z.union([
    z.strictObject({ command: z.enum(['/goal-review', '/goal-status']) }),
    z.strictObject({ command: z.literal('/goal-review-node'), taskId: id }),
    z.strictObject({ command: z.enum(['/goal-repair', '/goal-end']), triggerDigest: digest, planDigest: digest }),
    z.strictObject({ callbackData, response: ReviewResponse }),
    z.strictObject({ command: z.enum(['/goal-approve', '/goal-reject', '/goal-request-changes', '/goal-question', '/goal-answer', '/goal-run']),
      callbackData, response: ReviewResponse }),
  ]).parse(input);
  if ('triggerDigest' in update) {
    await reviews.authorizeTelegram(context, path, update.command === '/goal-repair' ? 'telegram.command.goal-repair' : 'telegram.command.goal-end');
    if (!reviews.resolveExhaustion) return deny('replan_resolution_unavailable');
    return reviews.resolveExhaustion(context, path, update.triggerDigest, update.planDigest, update.command === '/goal-repair' ? 'repair' : 'end');
  }
  if (!('callbackData' in update)) {
    await reviews.authorizeTelegram(context, path, telegramReviewOperation[update.command]);
    if (update.command === '/goal-review-node') return reviews.open(context, path, update.taskId);
    return update.command === '/goal-review' ? reviews.open(context, path) : reviews.status(context, path);
  }
  const command = update.response.kind === 'answer_text' || update.response.kind === 'answer' ? '/goal-answer'
    : '/goal-' + update.response.kind.replace('_', '-');
  if ('command' in update && update.command !== command) return deny('owner_review_binding_mismatch');
  await reviews.authorizeTelegram(context, path, telegramResponseOperation[update.response.kind]);
  const [reviewId, token] = update.callbackData;
  return reviews.respond(context, path, reviewId, update.response, { kind: 'telegram', token });
}

type ReviewConfirmation =
  | { kind: 'cli'; digest: string | null; task: boolean; verify?: (reviewId: string) => Promise<void> }
  | { kind: 'telegram'; token: string };

// The CLI host resolves its authenticated OS/session identity before parsing argv.
export function gogoGoal(reviews: ReviewIngress, context: TenantContext, argv: readonly string[]) {
  if (context.channel !== 'cli') return deny('cli_session_required');
  const [verb, goalId, reviewId, confirmation, value, ...extra] = argv;
  const path = { scope: ProductSchema.parse(context.principal.scope), goalId: id.parse(goalId) };
  if ((verb === 'repair' || verb === 'end') && argv.length === 4 && reviews.resolveExhaustion) {
    return reviews.resolveExhaustion(context, path, digest.parse(reviewId), digest.parse(confirmation), verb);
  }
  if (verb === 'status' && argv.length === 2) return reviews.status(context, path);
  if (verb === 'review' && argv.length === 2) return reviews.open(context, path);
  if (verb === 'review-node' && argv.length === 3) return reviews.open(context, path, id.parse(reviewId));
  if (extra.length || !reviewId) return deny('invalid_owner_review_command');
  const normalized = verb === 'approve-node' ? 'approve' : verb?.replaceAll('-', '_');
  const kind = responseKind.parse(normalized);
  const body = kind === 'answer' ? { kind, optionId: value } : value !== undefined ? { kind, text: value } : { kind };
  const response = ReviewResponse.parse(body);
  const exactDigest = confirmation === '-' && (kind === 'answer' || kind === 'answer_text') ? null : digest.parse(confirmation);
  return reviews.respond(context, path, reviewId, response, { kind: 'cli', digest: exactDigest, task: verb === 'approve-node' });
}

export { callbackData as telegramReviewCallbackData };
