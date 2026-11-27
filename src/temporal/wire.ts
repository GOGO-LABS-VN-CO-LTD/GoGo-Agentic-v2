import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { LifecycleRecordSchema, WorkerControlSchema } from '../contracts/lifecycle.ts';
import type { EvidenceRef, Product } from '../contracts/scope.ts';
import { digest, id, revision } from '../contracts/scope.ts';
import type { Event } from '../contracts/domain.ts';
import { GoalStateSchema } from '../contracts/domain.ts';
import { ENVELOPE_BYTES } from './workflows/protocol.ts';
import type { Control, Pending } from './workflows/protocol.ts';

export const cursorSchema = z.strictObject({ sequence: revision, token: digest.nullable() }).refine(
  cursor => (cursor.sequence === 0) === (cursor.token === null), 'invalid_cursor');
export const goalRefSchema = z.strictObject({ goal: digest, lineage: z.uuid() });
export const anchorSchema = z.strictObject({ ref: goalRefSchema, cursor: cursorSchema });
export const turnSchema = z.strictObject({ trigger: cursorSchema, generation: revision.min(1), incidentId: z.uuid() });
export const readbackSchema = z.strictObject({ sequence: revision, generation: revision.nullable() });
export const reasoningAnchorSchema = anchorSchema.extend({ trigger: cursorSchema.optional(), turn: turnSchema.optional() }).refine(
  ({ cursor, trigger, turn }) => !turn || (turn.trigger.sequence === (trigger ?? cursor).sequence
    && turn.trigger.token === (trigger ?? cursor).token), 'reasoning_trigger_mismatch');
export const reasoningResultSchema = z.union([
  WorkerControlSchema.refine(result => result.kind === 'reasoned'),
  z.strictObject({ kind: z.literal('invalid_input'), code: z.string() }),
  z.enum(['queued', 'rejected', 'reconciliation_required']),
]);
export const waitRefSchema = z.strictObject({
  kind: z.enum(['question', 'handoff', 'approval', 'timer']), digest, epoch: revision, deadlineMs: revision, recipientDigest: digest.optional(),
});
const simpleKinds = z.enum(['create', 'approve', 'admitted', 'reject', 'other',
  'start_reasoning', 'start_approved_reasoning', 'stop', 'cancel', 'resume', 'resume_blocked', 'finish_cancel', 'critique', 'verify', 'complete', 'stall']);
const controlSchema = z.union([
  z.strictObject({ kind: simpleKinds }),
  z.strictObject({ kind: z.literal('reasoned'), wait: waitRefSchema.nullable() }),
  z.strictObject({ kind: z.enum(['plan', 'material_replan']), wait: waitRefSchema.optional() }),
  z.strictObject({ kind: z.literal('reassign_handoff'), digest, epoch: revision, recipientDigest: digest }),
  z.strictObject({ kind: z.enum(['answer', 'expire']), digest, epoch: revision }),
]);
const pendingSchema = z.strictObject({ kind: z.literal('event'), sequence: revision, fingerprint: digest, control: controlSchema });
export const stepSchema = z.strictObject({ ref: goalRefSchema, before: cursorSchema, pending: pendingSchema, phase: GoalStateSchema,
  wait: waitRefSchema.nullable(), admission: z.boolean() });

export function ensureEnvelope<T>(value: T): T {
  if (new TextEncoder().encode((JSON.stringify(value) ?? '')).length > ENVELOPE_BYTES) throw new Error('workflow_envelope_too_large');
  return value;
}

export const waitDigest = (reference: EvidenceRef) => canonicalDigest(reference);
export const opaqueWorkflowId = (goal: string) => `goal-${digest.parse(goal)}`;
export const workflowQueues = (environmentId: string, scope: Product) => {
  const namespaceKey = canonicalDigest({ environmentId: id.parse(environmentId), scope });
  return { control: `v2-${namespaceKey}-goal-v1`, reasoning: `v2-${namespaceKey}-reasoning-v1` };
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
