import { PolicyDenied } from '../persistence/policy.ts';
import { TelegramSendRejected } from '../telegram/get-updates.ts';

type ReplyOutcome = 'reply' | 'send_rejected' | 'reply_pending';
type FenceOutcome = ReplyOutcome | 'blocked_before_send' | 'gate_closed';

// The caller has committed reply_pending. Only the transport runs under the Owner's read lock.
// Finalization belongs to the poll operator after the Owner transaction releases its connection.
export async function sendFencedReply(fence: (send: () => Promise<void>) => Promise<boolean>,
  gate: () => Promise<void>, send: () => Promise<unknown>): Promise<FenceOutcome> {
  let started = false;
  let outcome: ReplyOutcome = 'reply_pending';
  try {
    const allowed = await fence(async () => {
      await gate();
      started = true;
      try {
        await send();
        outcome = 'reply';
      } catch (error) {
        if (error instanceof TelegramSendRejected) outcome = 'send_rejected';
      }
    });
    return allowed ? outcome : 'blocked_before_send';
  } catch (error) {
    if (!started && error instanceof Error && error.message === 'telegram_gate_closed') return 'gate_closed';
    if (!started && error instanceof PolicyDenied
        && !['grant_authority_unavailable', 'denial_authority_unavailable', 'invalid_policy_authority'].includes(error.code ?? '')) {
      return 'blocked_before_send';
    }
    throw error;
  }
}
