import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { LifecycleRecordSchema, WorkerControlSchema } from '../contracts/lifecycle.ts';
import type { EvidenceRef, Product } from '../contracts/scope.ts';
import { digest, id } from '../contracts/scope.ts';
import type { Event } from '../contracts/domain.ts';
import { ENVELOPE_BYTES } from './workflows/protocol.ts';
import type { Control, Pending } from './workflows/protocol.ts';

import { pendingSchema } from './workflows/schema.ts';
export { anchorSchema, cursorSchema, goalRefSchema, readbackSchema, reasoningAnchorSchema, stepSchema, turnSchema,
  waitRefSchema } from './workflows/schema.ts';
export const reasoningResultSchema = z.union([
  WorkerControlSchema.refine(result => result.kind === 'reasoned'),
  z.strictObject({ kind: z.literal('invalid_input'), code: z.string() }),
  z.enum(['queued', 'rejected', 'reconciliation_required']),
]);

export function ensureEnvelope<T>(value: T): T {
  if (new TextEncoder().encode((JSON.stringify(value) ?? '')).length > ENVELOPE_BYTES) throw new Error('workflow_envelope_too_large');
  return value;
}

export const waitDigest = (reference: EvidenceRef) => canonicalDigest(reference);
export const opaqueWorkflowId = (goal: string) => `goal-${digest.parse(goal)}`;
// I6d 5b-2A review F-15: a claimed Goal's reasoning activities go to their own queue. Only the claimed-only poller
// polls it and it never polls the ordinary reasoning queue, so an ordinary Goal is never refused by the claimed profile
// and a claimed Goal's ordinary trigger never reaches an ordinary worker, whatever runs in the namespace.
export const workflowQueues = (environmentId: string, scope: Product) => {
  const namespaceKey = canonicalDigest({ environmentId: id.parse(environmentId), scope });
  return { control: `v2-${namespaceKey}-goal-v1`, reasoning: `v2-${namespaceKey}-reasoning-v1`,
    claimedReasoning: `v2-${namespaceKey}-reasoning-claimed-v1` };
};
export const reasoningQueueFor = (environmentId: string, scope: Product, planning: 'claimed' | undefined) => {
  const queues = workflowQueues(environmentId, scope);
  return planning === 'claimed' ? queues.claimedReasoning : queues.reasoning;
};

export function project(event: Event, record: unknown): Pending {
  const saved = record === null || record === undefined ? { kind: 'other' } as const : LifecycleRecordSchema.parse(record);
  let control: Control;
  switch (saved.kind) {
    case 'reasoned':
    case 'plan':
    case 'material_replan': {
      const { wait } = saved;
      const ref = wait && { kind: wait.kind, digest: waitDigest(wait.reference), epoch: wait.epoch,
        deadlineMs: Date.parse(wait.deadline), ...(wait.recipientDigest ? { recipientDigest: wait.recipientDigest } : {}) };
      control = saved.kind === 'reasoned' ? { kind: saved.kind, wait: ref ?? null }
        : { kind: saved.kind, ...(ref && { wait: ref }) };
      break;
    }
    case 'reassign_handoff':
      control = { kind: saved.kind, digest: waitDigest(saved.wait), epoch: saved.epoch, recipientDigest: saved.recipientDigest };
      break;
    case 'answer':
    case 'expire':
      control = { kind: saved.kind, digest: waitDigest(saved.wait), epoch: saved.epoch };
      break;
    default:
      control = { kind: saved.kind };
  }
  return ensureEnvelope(pendingSchema.parse({ kind: 'event', sequence: event.sequence,
    fingerprint: canonicalDigest({ event, saved }), control }));
}
