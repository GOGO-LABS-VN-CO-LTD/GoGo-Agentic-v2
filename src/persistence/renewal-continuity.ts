// #587: a claim checkpoint (CP2) pins the whole Goal head row. A run renewal after CP2 moves `revision` and
// `sequence`, its workflow projection moves `workflow_sequence` and `workflow_token`, and the ingress wake after it moves the
// `workflow_wake_sequence` delivery bookmark; nothing else. This proves,
// inside the caller's transaction, that every step from the checkpoint cutoff to the current head is such a renewal of
// the same scope, Goal, logical run, generation, plan, approval and request revision, on the predecessor→successor chain
// of the plan's own renewal roots, and that the head rebuilt at the cutoff hashes to the checkpointed digest.
// Anything it cannot prove returns false: the caller stays fail-closed.
import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { EventSchema } from '../contracts/domain.ts';
import type { Approval, PlanVersion } from '../contracts/domain.ts';
import { GrantSchema } from '../contracts/expansion.ts';
import { sameGrant } from '../contracts/identity.ts';
import { SignedRunRenewalSchema } from '../contracts/run-renewal.ts';
import { digest, id, revision, sameGoal } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { opaqueWorkflowId, project, stepSchema } from '../temporal/wire.ts';
import { goalKey, HeadSchema, runRenewalRoots, workflowKey } from './commands.ts';
import { scopeKey } from './postgres.ts';
import type { Sql } from './postgres.ts';
import { goalHeadDigest } from './run-checkpoint.ts';

// One re-renewal is three steps. A longer gap is not a pause, it is a different run.
export const MAX_RENEWAL_STEPS = 256;

const counter = z.coerce.number().pipe(revision);
const evidenceRow = z.object({
  step: counter, audit_command: id, audit_kind: z.string(), audit_reference: digest, inbox_body: z.unknown(),
  renewal_environment: id.nullable(), renewal_goal: id.nullable(), renewal_plan: digest.nullable(), renewal_approval: id.nullable(),
  predecessor_id: id.nullable(), predecessor_revision: counter.nullable(), predecessor_epoch: counter.nullable(),
  successor_id: id.nullable(), successor_revision: counter.nullable(), successor_epoch: counter.nullable(),
  renewal_proof: z.unknown(),
});
const outboxRow = z.object({ sequence: counter, command_id: id, body: z.unknown(), workflow_control: z.unknown() });
const stepRow = z.object({ sequence: counter, lineage: z.string(), token: z.string(), fingerprint: z.string(), phase: z.string(),
  wait: z.unknown(), approval_requested: z.boolean() });

export type RenewalBinding = {
  path: GoalPath; environmentId: string; logicalRunId: string; requestRevision: number; scopeEpoch: number;
  generation: number; plan: PlanVersion; approval: Approval;
};

export type RenewalEdge = { commandId: string; sequence: number; predecessor: z.infer<typeof edgeRef>; successor: z.infer<typeof edgeRef> };
const edgeRef = z.strictObject({ grantId: id, revision, revokeEpoch: revision });

// Each renewal root of the decided plan, resolved to its current tip through `v2.run_renewal_tip`: the product's own
// walk of the signed chain, which checks scope, Goal, plan, approval, environment, policy, scope epoch, request
// revision, logical run, generation, issuer, denials and the unchanged grant body on every edge.
export async function renewalTips(sql: Sql, binding: Pick<RenewalBinding, 'path' | 'plan' | 'approval'>) {
  const roots = [...new Map(runRenewalRoots(binding.plan, binding.approval)
    .map(root => [canonicalDigest(root.ref), root])).values()];
  const tips = [];
  for (const root of roots) {
    const { rows } = await sql.query('SELECT v2.run_renewal_tip($1,$2,$3,$4,$5,$6,$7) AS body',
      [...goalKey(binding.path), binding.approval.planDigest, binding.approval.approvalId, root.ref.grantId,
        root.ref.revision, root.ref.revokeEpoch]);
    const tip = rows.length === 1 ? GrantSchema.safeParse(rows[0]?.body).data : undefined;
    tips.push({ kind: root.kind, root: root.ref, tip });
  }
  return tips;
}

// Returns the post-cutoff renewal edges, oldest first, or null when the head is not provably the checkpointed head
// advanced by renewals alone.
export async function proveRenewalContinuity(sql: Sql, binding: RenewalBinding, current: Record<string, unknown>,
  original: string): Promise<RenewalEdge[] | null> {
  const parsed = HeadSchema.safeParse(current);
  if (!parsed.success) return null;
  const head = parsed.data;
  const { path, environmentId, plan, approval } = binding;
  const keys = [...goalKey(path)];
  // A resumable head has projected every event; a renewal changes nothing the dispatch gate reads.
  // The ingress wakes the workflow after each renewal commit (GoalIngress.wake): GREATEST(wake, head sequence), a delivery
  // bookmark that never runs ahead of the head.
  const wake = counter.safeParse(current.workflow_wake_sequence).data;
  if (wake === undefined || wake > head.sequence) return null;
  if (head.sequence !== head.workflow_sequence || !head.workflow_token || !head.workflow_lineage
      || head.plan_id !== plan.path.planId || head.scope_epoch !== binding.scopeEpoch
      || head.recovery_generation !== binding.generation || head.workflow_key !== workflowKey(environmentId, path)
      || approval.planDigest !== planDigest(plan) || binding.logicalRunId !== opaqueWorkflowId(workflowKey(environmentId, path))) {
    return null;
  }
  const floor = Math.max(0, head.sequence - MAX_RENEWAL_STEPS);
  const outbox = new Map((await sql.query(`SELECT sequence,command_id,body,workflow_control FROM v2.outbox
    WHERE (scope_id,goal_id)=($1,$2) AND sequence > $3 AND sequence <= $4`, [...keys, floor, head.sequence])).rows
    .map(raw => outboxRow.parse(raw)).map(row => [row.sequence, row]));
  const steps = new Map((await sql.query(`SELECT sequence,lineage,token,fingerprint,phase,wait,approval_requested
    FROM v2.workflow_steps WHERE (scope_id,goal_id)=($1,$2) AND sequence >= $3 AND sequence <= $4`,
  [...keys, floor, head.sequence])).rows.map(raw => stepRow.parse(raw)).map(row => [row.sequence, row]));
  const evidence = new Map((await sql.query('SELECT * FROM v2.claim_checkpoint_renewals($1,$2,$3,$4)',
    [...keys, floor, head.sequence])).rows.map(raw => evidenceRow.parse(raw)).map(row => [row.step, row]));
  if (steps.get(head.sequence)?.token !== head.workflow_token) return null;

  const allowedActionsDigest = canonicalDigest(plan.tasks.map(task => task.allowedActions));
  const edges: RenewalEdge[] = [];
  for (let n = 1; n <= head.sequence - floor; n += 1) {
    // Step `sequence` is the n-th renewal back from the head; it committed revision `revision`.
    const sequence = head.sequence - n + 1;
    const committedRevision = head.revision - n + 1;
    const previous = sequence - 1 === 0 ? null : steps.get(sequence - 1)?.token;
    if (previous === undefined) return null;
    const edge = renewalStep(binding, head, sequence, committedRevision, allowedActionsDigest,
      outbox.get(sequence), evidence.get(sequence), steps.get(sequence), previous);
    if (!edge) return null;
    edges.unshift(edge);
    const cutoff = sequence - 1;
    const token = cutoff === 0 ? null : steps.get(cutoff)?.token;
    if (token === undefined || head.revision < n) return null;
    // At or below the cutoff the wake bookmark is the checkpointed one. Above it, only a post-cutoff renewal's own wake (every
    // step above the cutoff is a proven renewal) can have moved it, from a value that was at most the cutoff: a resumable CP2
    // head has woken the workflow through its last event. A bookmark that lagged at CP2 does not rebuild and fails closed.
    const rebuilt = { ...current, revision: head.revision - n, sequence: cutoff, workflow_sequence: cutoff, workflow_token: token,
      workflow_wake_sequence: Math.min(wake, cutoff) };
    if (goalHeadDigest(rebuilt) !== original) continue;
    return await onRootChains(sql, binding, edges) ? edges : null;
  }
  return null;
}

function renewalStep(binding: RenewalBinding, head: z.infer<typeof HeadSchema>, sequence: number, committedRevision: number,
  allowedActionsDigest: string, row: z.infer<typeof outboxRow> | undefined, evidence: z.infer<typeof evidenceRow> | undefined,
  step: z.infer<typeof stepRow> | undefined, previousToken: string | null): RenewalEdge | null {
  const { path, environmentId, plan, approval } = binding;
  if (!row || !evidence || !step || row.workflow_control !== null) return null;
  const event = EventSchema.safeParse(row.body).data;
  const signed = SignedRunRenewalSchema.safeParse(evidence.renewal_proof).data;
  if (!event || !signed) return null;
  const commandId = row.command_id;
  const claims = signed.claims;
  const proofDigest = canonicalDigest(signed);
  const predecessor = edgeRef.safeParse({ grantId: evidence.predecessor_id, revision: evidence.predecessor_revision,
    revokeEpoch: evidence.predecessor_epoch }).data;
  const successor = edgeRef.safeParse({ grantId: evidence.successor_id, revision: evidence.successor_revision,
    revokeEpoch: evidence.successor_epoch }).data;
  if (!predecessor || !successor) return null;
  // The projection writer's own token (GoalOrder.commit): the digest of the whole step, chained to the previous
  // token. Checked at every step, so no intermediate receipt can be swapped while both ends still match.
  const projected = stepSchema.safeParse({ ref: { goal: head.workflow_key, lineage: head.workflow_lineage },
    before: { sequence: sequence - 1, token: previousToken }, pending: project(event, row.workflow_control),
    phase: step.phase, wait: step.wait ?? null, admission: step.approval_requested }).data;
  if (!projected || step.token !== canonicalDigest(projected)) return null;
  const ok = event.sequence === sequence && event.kind === 'goal_phase' && sameGoal(event.path, path)
    && event.commandId === commandId && event.eventId === commandId && event.correlationId === commandId
    && event.scopeEpoch === binding.scopeEpoch
    && event.reference.evidenceId === commandId && event.reference.revision === committedRevision
    && event.reference.digest === proofDigest
    // Audit and inbox are written in the renewal's own transaction.
    && evidence.audit_command === commandId && evidence.audit_kind === 'goal_phase' && evidence.audit_reference === proofDigest
    && canonicalDigest(evidence.inbox_body ?? null) === canonicalDigest(row.body)
    // The signed edge belongs to this run, decision and plan, and names exactly the stored predecessor/successor.
    && evidence.renewal_environment === environmentId && evidence.renewal_goal === path.goalId
    && evidence.renewal_plan === approval.planDigest && evidence.renewal_approval === approval.approvalId
    && claims.commandId === commandId && claims.environmentId === environmentId && claims.scopeId === scopeKey(path.scope)
    && claims.logicalRunId === binding.logicalRunId && claims.requestRevision === binding.requestRevision
    && claims.planDigest === approval.planDigest && claims.approvalId === approval.approvalId
    && claims.scopeEpoch === binding.scopeEpoch && claims.expectedGeneration === binding.generation
    && claims.budgetLimitRef === plan.budgetPolicyDigest && claims.allowedActionsDigest === allowedActionsDigest
    && sameGrant(claims.predecessorGrantRef, predecessor) && sameGrant(claims.successorGrantRef, successor)
    // The workflow projected exactly this event and stayed in the head's own state.
    && step.lineage === head.workflow_lineage && step.phase === head.workflow_phase
    && canonicalDigest(step.wait ?? null) === canonicalDigest(head.workflow_wait ?? null)
    && step.approval_requested === head.workflow_approval_requested
    && step.fingerprint === project(event, row.workflow_control).fingerprint;
  return ok ? { commandId, sequence, predecessor, successor } : null;
}

// Every post-cutoff edge lies on the current chain of exactly one renewal root of the decided plan.
async function onRootChains(sql: Sql, binding: RenewalBinding, edges: RenewalEdge[]) {
  const bySuccessor = new Map(edges.map(edge => [edge.successor.grantId, edge]));
  if (bySuccessor.size !== edges.length) return false;
  const consumed = new Set<string>();
  for (const { tip } of await renewalTips(sql, binding)) {
    if (!tip) return false;
    let cursor: z.infer<typeof edgeRef> = { grantId: tip.grantId, revision: tip.revision, revokeEpoch: tip.revokeEpoch };
    for (let edge = bySuccessor.get(cursor.grantId); edge; edge = bySuccessor.get(cursor.grantId)) {
      if (!sameGrant(edge.successor, cursor) || consumed.has(edge.commandId)) return false;
      consumed.add(edge.commandId);
      cursor = edge.predecessor;
    }
  }
  return consumed.size === edges.length;
}
