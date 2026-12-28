import { z } from 'zod';
import { CliReceipt } from '../contracts/cli.ts';
import { plannerRefusals } from '../entry/production-planning.ts';
import { ClaimedObservation, claudeSessionId } from '../persistence/telegram-planning-trusted.ts';
import type { ClaimedDispatchOutcome } from '../persistence/telegram-planning-trusted.ts';
import { ClaimedTurnSchema } from '../persistence/telegram-planning-turns.ts';
import { MAX_PROMPT_BYTES } from './routes.ts';

// tgp1b-adapter.md: the worker <-> provider adapter wire (mTLS over a Unix socket, the broker-ipc-wire framing). One
// request per connection: opcode 1 then the JSON request; the reply is one status byte, then (status ok) the JSON
// outcome. The adapter keeps the provider key; the worker never sees it.
export const plannerAdapterSocketPath = '/run/gogo-planner/adapter/rpc.sock';
// tgp1b-3c.md Q1: the launcher supervisor answers the worker's critic dispatch on the same wire, its own socket and certificate.
export const cliSupervisorSocketPath = '/run/gogo-planner/supervisor/rpc.sock';
export const plannerDispatchOpcode = 1;
export const plannerRequestCap = 1 + MAX_PROMPT_BYTES + 256 * 1024;
export const plannerReplyCap = 1 + 4 * 1024 * 1024;

export const PlannerDispatchRequest = z.strictObject({
  turn: ClaimedTurnSchema,
  leaseId: z.string().min(1).max(256),
  prompt: z.string().min(1),
});

const PlannerResultSchema = z.union([
  z.strictObject({ ok: z.literal(true), receipt: CliReceipt, proposal: z.unknown(), billedMicros: z.number().int().nonnegative() }),
  z.strictObject({ ok: z.literal(false), code: z.enum(plannerRefusals), receipt: CliReceipt }),
]);

export const PlannerDispatchReply: z.ZodType<ClaimedDispatchOutcome> = z.union([
  z.strictObject({ kind: z.literal('refused') }),
  z.strictObject({ kind: z.literal('parked') }),
  z.strictObject({ kind: z.literal('answered'), result: PlannerResultSchema }),
  // A critic turn (0133): status and IDs only, never a review.
  z.strictObject({ kind: z.literal('observed'), turnId: z.string().min(1).max(256), sessionId: claudeSessionId }),
]);

// I6d slice 2 (tgp1b-i6d-design.md row 2): the worker <-> receipt verifier wire, on the same framing with the verifier's
// own socket, certificate and opcode. One request per connection: opcode 2 then the JSON `{ turn, envelopeDigest,
// observation }` the worker would have passed in process. The reply is one status byte; a refusal carries one code from
// the closed set below and nothing else: no receipt, generation or billing fact ever goes back to the worker.
export const plannerVerifierSocketPath = '/run/gogo-planner/verifier/rpc.sock';
export const receiptVerifyOpcode = 2;
// The sealed observation is the planner reply the adapter returned (at most `plannerReplyCap`), plus the turn.
export const receiptVerifyRequestCap = plannerReplyCap + 256 * 1024;
export const receiptVerifyReplyCap = 1 + 128;
export const receiptVerifyRefusals = ['artifact_digest_mismatch', 'claimed_planning_reconciliation_required'] as const;
export const ReceiptVerifyRequest = z.strictObject({
  turn: ClaimedTurnSchema,
  envelopeDigest: z.string().regex(/^[0-9a-f]{64}$/u),
  observation: ClaimedObservation,
});
