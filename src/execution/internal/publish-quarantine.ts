import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import type { GrantRef } from '../../contracts/expansion.ts';
import type { TenantContext } from '../../contracts/identity.ts';
import { digest, id } from '../../contracts/scope.ts';
import type { Sql } from '../../persistence/postgres.ts';

// A quarantine row aliased as q is open while no resolution names its evidence.
// Every reader uses this predicate, so a resolution it cannot see leaves the quarantine open.
export const openPublishQuarantine = `NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
  WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest)=
    (q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest))`;

export async function publishQuarantined(sql: Sql, task: readonly unknown[], actionId: string) {
  return (await sql.query(`SELECT 1 FROM v2.g5_publish_quarantines q
    WHERE (q.scope_id,q.goal_id,q.task_id,q.action_id)=($1,$2,$3,$4) AND ${openPublishQuarantine}`,
  [task[0], task[1], task[3], actionId])).rowCount !== 0;
}

// A later rejection of the same quarantine withdraws its adoption.
const notWithdrawn = `NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions s
  WHERE (s.scope_id,s.goal_id,s.task_id,s.action_id,s.evidence_digest,s.disposition)=
    (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest,'reject'))`;

// An adoption is confirmed only by a receipt written after the quarantined receipt it resolves, on the same
// delivery. A confirmation from before the quarantine proves nothing about the adoption.
// The boundary check resolves SQL statically, so the two aliases are written out.
const confirmedAdoptionR = `EXISTS (SELECT 1 FROM v2.effect_receipts c JOIN v2.effect_receipts w
  USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
  WHERE (c.scope_id,c.goal_id,c.task_id,c.action_id,c.status,c.evidence_digest)=
    (r.scope_id,r.goal_id,r.task_id,r.action_id,'confirmed',r.receipt_digest)
    AND (w.status,w.evidence_digest)=('quarantined',r.evidence_digest) AND c.sequence>w.sequence)`;
const confirmedAdoptionA = `EXISTS (SELECT 1 FROM v2.effect_receipts c JOIN v2.effect_receipts w
  USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
  WHERE (c.scope_id,c.goal_id,c.task_id,c.action_id,c.status,c.evidence_digest)=
    (a.scope_id,a.goal_id,a.task_id,a.action_id,'confirmed',a.receipt_digest)
    AND (w.status,w.evidence_digest)=('quarantined',a.evidence_digest) AND c.sequence>w.sequence)`;

// A delivery aliased as d with its latest receipt aliased as latest is settled as not ours only when the Owner
// rejected that receipt's own evidence. A delivery without a receipt stays outstanding. So does one whose action
// has an adoption that is neither confirmed nor withdrawn. dispose_g5_terminal_claims repeats this text.
export const rejectedPublishDelivery = `(latest.status IS NOT DISTINCT FROM 'quarantined'
  AND EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
    WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest,r.disposition)=
      (d.scope_id,d.goal_id,d.task_id,d.action_id,latest.evidence_digest,'reject'))
  AND NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions a
    WHERE (a.scope_id,a.goal_id,a.task_id,a.action_id,a.disposition)=
      (d.scope_id,d.goal_id,d.task_id,d.action_id,'adopt')
      AND NOT EXISTS (SELECT 1 FROM v2.g5_publish_quarantine_resolutions s
        WHERE (s.scope_id,s.goal_id,s.task_id,s.action_id,s.evidence_digest,s.disposition)=
          (a.scope_id,a.goal_id,a.task_id,a.action_id,a.evidence_digest,'reject'))
      AND NOT ${confirmedAdoptionA}))`;

// The Owner adopted the remote effect with exactly this receipt. Reconciliation may then confirm the delivery.
export async function publishAdopted(sql: Sql, task: readonly unknown[], actionId: string, receiptDigest: string) {
  return (await sql.query(`SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
    WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.disposition,r.receipt_digest)=($1,$2,$3,$4,'adopt',$5)
      AND ${notWithdrawn}`, [task[0], task[1], task[3], actionId, receiptDigest])).rowCount !== 0;
}

export async function publishAdoptionPending(sql: Sql, task: readonly unknown[], actionId: string) {
  return (await sql.query(`SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
    WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.disposition)=($1,$2,$3,$4,'adopt')
      AND ${notWithdrawn}`, [task[0], task[1], task[3], actionId])).rowCount !== 0;
}

export const QuarantineDispositionSchema = z.enum(['adopt', 'reject']);
export const QuarantineProofSchema = z.strictObject({ taskId: id, actionId: id, readbackDigest: digest, receiptDigest: digest });
const reasonSchema = z.string().trim().min(1).max(512);
const savedSchema = z.object({
  task_id: id, action_id: id, disposition: QuarantineDispositionSchema, command_id: id, reason_digest: digest,
  readback_digest: digest.nullable(), receipt_digest: digest.nullable(),
});

export type QuarantineResolutionReason = 'quarantine_owner_required' | 'quarantine_goal_binding' | 'quarantine_not_found'
  | 'quarantine_resolution_conflict' | 'command_id_conflict' | 'quarantine_adopt_unproven';
export class QuarantineResolutionDenied extends Error {
  constructor(readonly reason: QuarantineResolutionReason) { super(reason); }
}
const deny = (reason: QuarantineResolutionReason): never => { throw new QuarantineResolutionDenied(reason); };

export type QuarantineCommand = {
  goal: readonly [scopeId: string, goalId: string];
  evidenceDigest: string;
  disposition: z.infer<typeof QuarantineDispositionSchema>;
  commandId: string;
  reason: string;
};
type Saved = z.infer<typeof savedSchema>;

function receipt(command: QuarantineCommand, saved: Saved, withdrawn?: Saved) {
  return {
    status: saved.disposition === 'adopt' ? 'adopted' as const : 'rejected' as const,
    goalId: command.goal[1], taskId: saved.task_id, actionId: saved.action_id, evidenceDigest: command.evidenceDigest,
    commandId: saved.command_id, reasonDigest: saved.reason_digest,
    ...(saved.readback_digest && saved.receipt_digest
      && { readbackDigest: saved.readback_digest, receiptDigest: saved.receipt_digest }),
    ...(withdrawn && { withdrawnAdoption: withdrawn.command_id }),
  };
}

function requireOwner(context: TenantContext) {
  if (context.channel !== 'cli' || context.principal.role !== 'owner') deny('quarantine_owner_required');
}

// At most one adoption and one rejection exist for a quarantine.
const readSaved = async (sql: Sql, command: QuarantineCommand) => {
  const { rows } = await sql.query(`SELECT task_id,action_id,disposition,command_id,reason_digest,readback_digest,receipt_digest
    FROM v2.g5_publish_quarantine_resolutions WHERE (scope_id,goal_id,evidence_digest)=($1,$2,$3)`,
  [...command.goal, command.evidenceDigest]);
  const saved = rows.map(row => savedSchema.parse(row));
  const adopted = saved.filter(row => row.disposition === 'adopt');
  const rejected = saved.filter(row => row.disposition === 'reject');
  if (adopted.length > 1 || rejected.length > 1) deny('quarantine_resolution_conflict');
  return { adopted: adopted[0], rejected: rejected[0] };
};

// A resubmitted command returns its first receipt. A rejection is final, and a withdrawn adoption cannot replay.
function replay(command: QuarantineCommand, saved: Awaited<ReturnType<typeof readSaved>>) {
  const { adopted, rejected } = saved;
  const same = command.disposition === 'adopt' ? adopted : rejected;
  if (!same) return undefined;
  if (same.command_id !== command.commandId || same.reason_digest !== canonicalDigest(reasonSchema.parse(command.reason))
      || command.disposition === 'adopt' && rejected) return deny('quarantine_resolution_conflict');
  return receipt(command, same, command.disposition === 'reject' ? adopted : undefined);
}

export async function readQuarantineResolution(sql: Sql, context: TenantContext, command: QuarantineCommand) {
  requireOwner(context);
  const saved = await readSaved(sql, command);
  if (command.disposition === 'adopt' && saved.rejected) return deny('quarantine_resolution_conflict');
  return replay(command, saved);
}

// Open quarantines need a decision. An adoption stays listed until its receipt is confirmed, so the Owner can
// still reject it when reconciliation cannot finish.
export async function listOpenQuarantines(sql: Sql, context: TenantContext, goal: QuarantineCommand['goal']) {
  requireOwner(context);
  const { rows } = await sql.query(`SELECT q.task_id,q.action_id,q.evidence_digest,'open' AS status FROM v2.g5_publish_quarantines q
    WHERE (q.scope_id,q.goal_id)=($1,$2) AND ${openPublishQuarantine}
    UNION ALL SELECT r.task_id,r.action_id,r.evidence_digest,'adopted' AS status FROM v2.g5_publish_quarantine_resolutions r
    WHERE (r.scope_id,r.goal_id,r.disposition)=($1,$2,'adopt') AND ${notWithdrawn} AND NOT ${confirmedAdoptionR}
    ORDER BY 1,2,3`, [...goal]);
  return rows.map(row => ({ taskId: id.parse(row.task_id), actionId: id.parse(row.action_id),
    evidenceDigest: digest.parse(row.evidence_digest), status: z.enum(['open', 'adopted']).parse(row.status) }));
}

// The caller has already passed the Owner policy gate in this transaction.
export async function resolvePublishQuarantine(sql: Sql, context: TenantContext, command: QuarantineCommand, grant: GrantRef,
  proof?: z.infer<typeof QuarantineProofSchema>) {
  requireOwner(context);
  const reason = reasonSchema.parse(command.reason);
  const commandId = id.parse(command.commandId);
  const evidenceDigest = digest.parse(command.evidenceDigest);
  const { actorId, principalId } = context.principal.subject;
  // Reconciliation confirms an adoption under this same Goal lock.
  const locked = await sql.query(`SELECT 1 FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
    WHERE (h.scope_id,h.goal_id,g.owner_actor,g.owner_id)=($1,$2,$3,$4) FOR UPDATE OF h`, [...command.goal, actorId, principalId]);
  if (locked.rowCount !== 1) deny('quarantine_goal_binding');

  const saved = await readSaved(sql, command);
  const replayed = replay(command, saved);
  if (replayed) return replayed;
  // Nothing follows a rejection.
  if (saved.rejected) deny('quarantine_resolution_conflict');
  const { rows: quarantines } = await sql.query(`SELECT task_id,action_id FROM v2.g5_publish_quarantines
    WHERE (scope_id,goal_id,evidence_digest)=($1,$2,$3)`, [...command.goal, evidenceDigest]);
  if (quarantines.length !== 1) deny('quarantine_not_found');
  const taskId = id.parse(quarantines[0]?.task_id);
  const actionId = id.parse(quarantines[0]?.action_id);
  const used = await sql.query(`SELECT 1 FROM v2.g5_publish_quarantine_resolutions
    WHERE (scope_id,goal_id,command_id)=($1,$2,$3)`, [...command.goal, commandId]);
  if (used.rowCount !== 0) deny('command_id_conflict');

  if (saved.adopted) {
    // Only a rejection reaches here. It withdraws the adoption unless its receipt is already confirmed.
    const confirmed = await sql.query(`SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
      WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest,r.disposition)=($1,$2,$3,$4,$5,'adopt')
        AND ${confirmedAdoptionR}`, [...command.goal, taskId, actionId, evidenceDigest]);
    if (confirmed.rowCount !== 0) deny('quarantine_resolution_conflict');
  }
  // Adoption needs a fresh readback of this exact logical effect. A rejection records only the Owner's reason.
  const adopted = command.disposition === 'adopt' ? QuarantineProofSchema.safeParse(proof).data : undefined;
  if (command.disposition === 'adopt' && (!adopted || adopted.taskId !== taskId || adopted.actionId !== actionId)) {
    deny('quarantine_adopt_unproven');
  }
  const inserted = await sql.query(`INSERT INTO v2.g5_publish_quarantine_resolutions
    (scope_id,goal_id,task_id,action_id,evidence_digest,disposition,command_id,reason_digest,reason,
     readback_digest,receipt_digest,actor_id,principal_id,grant_id,grant_revision,grant_epoch)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
  [...command.goal, taskId, actionId, evidenceDigest, command.disposition, commandId, canonicalDigest(reason), reason,
    adopted?.readbackDigest ?? null, adopted?.receiptDigest ?? null, actorId, principalId,
    grant.grantId, grant.revision, grant.revokeEpoch]);
  if (inserted.rowCount !== 1) deny('quarantine_resolution_conflict');
  return receipt(command, savedSchema.parse({ task_id: taskId, action_id: actionId, disposition: command.disposition,
    command_id: commandId, reason_digest: canonicalDigest(reason),
    readback_digest: adopted?.readbackDigest ?? null, receipt_digest: adopted?.receiptDigest ?? null }), saved.adopted);
}
