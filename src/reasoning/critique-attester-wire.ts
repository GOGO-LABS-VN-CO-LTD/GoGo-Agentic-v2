import { z } from 'zod';
import { digest, id } from '../contracts/scope.ts';

// TGP-P1b I6c slice 3 (#574, tgp1b-i6c-design.md §1, tgp1b-i6c2-schedule.md §1): the worker <-> critique attester wire,
// on the broker-ipc-wire framing over pinned mTLS on a Unix socket (as the snapshot reader). One request per connection:
// opcode 1, then the strict JSON request; the reply is one status byte, then (status ok) the JSON result. The request
// carries lookup keys only: the attester derives the Goal, run, worker, plan, revision and every fact itself, for the one
// worker it was commissioned for. The result is `attested(entryId, entryDigest)` or `parked(code)`, never a review.
export const critiqueAttesterSocketPath = '/run/gogo-planner/attester/rpc.sock';
export const critiqueAttesterOpcode = 1;
export const critiqueAttesterRequestCap = 1 + 1024;
export const critiqueAttesterReplyCap = 1 + 1024;

export const CritiqueAttesterRequest = z.discriminatedUnion('op', [
  z.strictObject({ version: z.literal(1), op: z.literal('attestClaimedSchedule'), attemptId: id }),
  z.strictObject({ version: z.literal(1), op: z.literal('attestClaimedCritique'), attemptId: id, slot: z.string().min(1).max(64),
    requestDigest: digest }),
]);
export type CritiqueAttesterRequest = z.infer<typeof CritiqueAttesterRequest>;

export const CritiqueAttesterReply = z.union([
  z.strictObject({ kind: z.literal('attested'), entryId: id, entryDigest: digest }),
  z.strictObject({ kind: z.literal('parked'), code: z.string().regex(/^[a-z][a-z0-9_]{0,127}$/u) }),
]);
