import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import type { PolicyAuthority } from '../contracts/policy.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { digest, id } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { requireTransaction, scopeKey } from './postgres.ts';
import type { Sql } from './postgres.ts';
import { lockTelegramBinding } from './telegram-binding.ts';
import type { TelegramBinding } from './telegram-binding.ts';
import { telegramReviewCommandId } from './telegram-poll.ts';
import type { TelegramPollUpdate } from './telegram-poll.ts';

// Issues #12/#356 (decision 2026-12-22): the only review responses a Telegram button may decide. Task approval,
// question and answer keep their own channels.
export const TELEGRAM_DECISION_KINDS = Object.freeze(['approve', 'reject', 'request_changes', 'run'] as const);
export type TelegramDecisionKind = typeof TELEGRAM_DECISION_KINDS[number];
export const isTelegramDecision = (kind: string): kind is TelegramDecisionKind =>
  (TELEGRAM_DECISION_KINDS as readonly string[]).includes(kind);

// The decision a poll update names, derived by the caller from the command or ticket it is about to act on. A reply
// names its text; a redelivered reply may not know its ticket yet (the received prompt resolves it).
export type TelegramUpdateDecision = { kind: TelegramDecisionKind; reviewId: string | null; text?: string };

// The server-read evidence a `telegram_owner_callback` gate requires. The poll operator must have recorded this exact
// update as received for this sender, carrying this decision (F-01): an update object the caller merely holds is not
// evidence. The exact active binding is then locked FOR SHARE for this sender inside the decision transaction, so a
// revoke commits either before (no evidence) or after the effect. No evidence means the gate denies.
export async function telegramCallbackEvidence(sql: Sql, context: TenantContext, path: GoalPath,
  update: TelegramPollUpdate, decision: TelegramUpdateDecision): Promise<PolicyAuthority['telegramCallback']> {
  requireTransaction(sql);
  const address = context.telegram;
  if (context.channel !== 'gogo_telegram' || !address || !update.binding || address.botId !== update.botId
      || update.binding.path.goalId !== path.goalId || scopeKey(update.binding.path.scope) !== scopeKey(path.scope)) {
    throw new Error('telegram_poll_binding_mismatch');
  }
  const commandId = telegramReviewCommandId(update.botId, update.updateId, update.generation);
  const textDigest = decision.text === undefined ? null : sha256(decision.text);
  const { rows } = await sql.query('SELECT v2.telegram_update_received($1,$2,$3,$4,$5,$6,$7) AS received',
    [commandId, path.goalId, update.generation, update.updateId, decision.reviewId, decision.kind, textDigest]);
  if (rows[0]?.received !== true) return undefined;
  await lockTelegramBinding(sql, update.binding, address, path);
  return { bindingId: update.binding.bindingId, address, sessionId: context.sessionId, goalId: path.goalId,
    updateId: update.updateId, generation: update.generation, commandId, reviewId: decision.reviewId, kind: decision.kind,
    textDigest };
}

const promptRow = z.object({ command_id: id, review_id: z.uuid(), token: z.string(), plan_digest: digest,
  review_revision: z.coerce.number().pipe(z.int().nonnegative()) });
export type TelegramChangePrompt = { commandId: string; reviewId: string; token: string; planDigest: string; reviewRevision: number };

function route(binding: TelegramBinding, context: TenantContext, path: GoalPath) {
  const address = context.telegram;
  if (context.channel !== 'gogo_telegram' || !address) throw new Error('telegram_poll_binding_mismatch');
  return [binding.bindingId, scopeKey(path.scope), path.goalId, address.chatId, address.topicId, address.userId, binding.reviewRef];
}

// The prompt a reply completes: Telegram acknowledged exactly this message id for it, on this binding and Topic,
// and this sender opened it. Any other message, including the Topic's own service message, names no prompt.
export async function telegramPromptForReply(sql: Sql, context: TenantContext, binding: TelegramBinding, path: GoalPath,
  messageId: number | undefined): Promise<TelegramChangePrompt | null> {
  requireTransaction(sql);
  if (messageId === undefined || !Number.isSafeInteger(messageId) || messageId <= 0) return null;
  const { rows } = await sql.query('SELECT * FROM v2.telegram_change_prompt_for_reply($1,$2,$3,$4,$5,$6,$7,$8)',
    [...route(binding, context, path), messageId]);
  if (rows.length !== 1) return null;
  const row = promptRow.parse(rows[0]);
  return { commandId: row.command_id, reviewId: row.review_id, token: row.token, planDigest: row.plan_digest,
    reviewRevision: row.review_revision };
}

// Queue the ForceReply prompt for a recorded click in the same transaction. SQL builds the payload.
export async function enqueueChangePrompt(sql: Sql, context: TenantContext, binding: TelegramBinding, path: GoalPath,
  commandId: string) {
  requireTransaction(sql);
  const { rows } = await sql.query('SELECT v2.enqueue_telegram_change_prompt($1,$2,$3,$4,$5,$6,$7,$8)::text AS sequence',
    [...route(binding, context, path), commandId]);
  if (rows[0]?.sequence == null) throw new Error('telegram_poll_binding_mismatch');
}
