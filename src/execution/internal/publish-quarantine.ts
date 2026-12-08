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

// The Owner adopted the remote effect with exactly this receipt. Reconciliation may then confirm the delivery.
export async function publishAdopted(sql: Sql, task: readonly unknown[], actionId: string, receiptDigest: string) {
  return (await sql.query(`SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
    WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.disposition,r.receipt_digest)=($1,$2,$3,$4,'adopt',$5)`,
  [task[0], task[1], task[3], actionId, receiptDigest])).rowCount !== 0;
}

export async function publishAdoptionPending(sql: Sql, task: readonly unknown[], actionId: string) {
  return (await sql.query(`SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
    WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.disposition)=($1,$2,$3,$4,'adopt')`,
  [task[0], task[1], task[3], actionId])).rowCount !== 0;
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

function receipt(command: QuarantineCommand, saved: z.infer<typeof savedSchema>) {
  return {
    status: saved.disposition === 'adopt' ? 'adopted' as const : 'rejected' as const,
    goalId: command.goal[1], taskId: saved.task_id, actionId: saved.action_id, evidenceDigest: command.evidenceDigest,
    commandId: saved.command_id, reasonDigest: saved.reason_digest,
    ...(saved.readback_digest && saved.receipt_digest
      && { readbackDigest: saved.readback_digest, receiptDigest: saved.receipt_digest }),
  };
}

function requireOwner(context: TenantContext) {
  if (context.channel !== 'cli' || context.principal.role !== 'owner') deny('quarantine_owner_required');
}

const readSaved = async (sql: Sql, command: QuarantineCommand) => {
  const { rows } = await sql.query(`SELECT task_id,action_id,disposition,command_id,reason_digest,readback_digest,receipt_digest
    FROM v2.g5_publish_quarantine_resolutions WHERE (scope_id,goal_id,evidence_digest)=($1,$2,$3)`,
  [...command.goal, command.evidenceDigest]);
  if (rows.length > 1) deny('quarantine_resolution_conflict');
  return rows[0] && savedSchema.parse(rows[0]);
};

// A resubmitted command returns its first receipt. Any other decision on a resolved quarantine is a conflict.
function replay(command: QuarantineCommand, saved: z.infer<typeof savedSchema>) {
  if (saved.command_id !== command.commandId || saved.disposition !== command.disposition
      || saved.reason_digest !== canonicalDigest(reasonSchema.parse(command.reason))) return deny('quarantine_resolution_conflict');
  return receipt(command, saved);
}

export async function readQuarantineResolution(sql: Sql, context: TenantContext, command: QuarantineCommand) {
  requireOwner(context);
  const saved = await readSaved(sql, command);
  return saved && replay(command, saved);
}

export async function listOpenQuarantines(sql: Sql, context: TenantContext, goal: QuarantineCommand['goal']) {
  requireOwner(context);
  const { rows } = await sql.query(`SELECT q.task_id,q.action_id,q.evidence_digest FROM v2.g5_publish_quarantines q
    WHERE (q.scope_id,q.goal_id)=($1,$2) AND ${openPublishQuarantine} ORDER BY q.task_id,q.action_id,q.evidence_digest`, [...goal]);
  return rows.map(row => ({ taskId: id.parse(row.task_id), actionId: id.parse(row.action_id),
    evidenceDigest: digest.parse(row.evidence_digest) }));
}

// The caller has already passed the Owner policy gate in this transaction.
export async function resolvePublishQuarantine(sql: Sql, context: TenantContext, command: QuarantineCommand, grant: GrantRef,
  proof?: z.infer<typeof QuarantineProofSchema>) {
  requireOwner(context);
  const reason = reasonSchema.parse(command.reason);
  const commandId = id.parse(command.commandId);
  const evidenceDigest = digest.parse(command.evidenceDigest);
  const { actorId, principalId } = context.principal.subject;
  const locked = await sql.query(`SELECT 1 FROM v2.goal_heads h JOIN v2.goals g USING (scope_id,goal_id)
    WHERE (h.scope_id,h.goal_id,g.owner_actor,g.owner_id)=($1,$2,$3,$4) FOR UPDATE OF h`, [...command.goal, actorId, principalId]);
  if (locked.rowCount !== 1) deny('quarantine_goal_binding');

  const saved = await readSaved(sql, command);
  if (saved) return replay(command, saved);
  const { rows: quarantines } = await sql.query(`SELECT task_id,action_id FROM v2.g5_publish_quarantines
    WHERE (scope_id,goal_id,evidence_digest)=($1,$2,$3)`, [...command.goal, evidenceDigest]);
  if (quarantines.length !== 1) deny('quarantine_not_found');
  const taskId = id.parse(quarantines[0]?.task_id);
  const actionId = id.parse(quarantines[0]?.action_id);
  const used = await sql.query(`SELECT 1 FROM v2.g5_publish_quarantine_resolutions
    WHERE (scope_id,goal_id,command_id)=($1,$2,$3)`, [...command.goal, commandId]);
  if (used.rowCount !== 0) deny('command_id_conflict');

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
    readback_digest: adopted?.readbackDigest ?? null, receipt_digest: adopted?.receiptDigest ?? null }));
}
