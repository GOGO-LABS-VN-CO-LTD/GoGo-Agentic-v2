import { z } from 'zod';
import { BrainTurnOutcomeSchema } from '../brain/activity.ts';
import type { BrainRecord, BrainTurnOutcome } from '../brain/activity.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, id } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { scopeKey } from './postgres.ts';
import type { ConnectionBroker } from './postgres.ts';

const access = { purpose: 'command', action: 'read' } as const;
const RecordRow = z.object({
  workflow_id: z.string(), run_id: z.string(), activity_id: z.string(), attempt: z.int().positive(),
  participant_id: id, delivery_attempt_id: id, body: BrainTurnOutcomeSchema,
});
export type BrainTurnRecord = Readonly<{
  workflowId: string; runId: string; activityId: string; attempt: number; participantId: string; deliveryAttemptId: string;
  outcome: BrainTurnOutcome;
}>;

// The durable BrainRecord sink. It writes through the reasoning worker's own broker and database, so it is exactly
// as available as the reasoning path: when PostgreSQL is down the turn cannot run either. `record` resolves only
// after the row has committed. Any failure, including a hung database past `timeoutMs`, rejects, and
// createBrainTurns then fails the turn closed (`context_recovery_required` / `unavailable`). A rejection before the
// callback returned is never followed by a commit: the transaction carries the remaining budget as lock_timeout
// and statement_timeout, and the callback rolls back if the deadline passed while a statement ran.
export class PostgresBrainAudit {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly context: TenantContext,
    private readonly timeoutMs = 5_000) {
    Object.freeze(this);
  }

  readonly record: BrainRecord = (binding, input, signal) => {
    const outcome = BrainTurnOutcomeSchema.parse(input);
    const { temporal, path, participantId, deliveryAttemptId } = binding;
    const keys = [scopeKey(path.scope), path.goalId, temporal.workflowId, temporal.runId, temporal.activityId,
      temporal.attempt, participantId];
    const deadline = Date.now() + this.timeoutMs;
    const expired = new AbortController();
    const timer = setTimeout(() => expired.abort(new Error('brain_record_timeout')), this.timeoutMs);
    const stop = AbortSignal.any([expired.signal, signal]);
    // The deadline reaches the transaction. PostgreSQL itself cancels a lock wait or statement at the remaining
    // budget, and the callback re-checks the deadline as its last step, so a write that returns late rolls back
    // instead of committing after the turn has already failed closed.
    let committing = false;
    const write = this.broker.run(this.context, access, async sql => {
      stop.throwIfAborted();
      const budget = String(Math.max(1, deadline - Date.now()));
      await sql.query(`SELECT set_config('lock_timeout', $1, true), set_config('statement_timeout', $1, true)`, [budget]);
      stop.throwIfAborted();
      const inserted = await sql.query(`INSERT INTO v2.brain_turn_records
        (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id,delivery_attempt_id,outcome,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`, [...keys, deliveryAttemptId, outcome.kind, outcome]);
      stop.throwIfAborted();
      if (inserted.rowCount !== 1) {
        // A replay of the same invocation is idempotent. A different outcome for it is an audit conflict.
        const saved = await sql.query(`SELECT delivery_attempt_id, body FROM v2.brain_turn_records
          WHERE (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id)=($1,$2,$3,$4,$5,$6,$7)`, keys);
        stop.throwIfAborted();
        const row = saved.rows[0];
        if (!row || row.delivery_attempt_id !== deliveryAttemptId || canonicalDigest(row.body) !== canonicalDigest(outcome)) {
          return deny('brain_record_conflict');
        }
      }
      // Synchronous with the last check: from here only the COMMIT result decides the outcome.
      committing = true;
    });
    return new Promise<void>((resolve, reject) => {
      const abandon = () => {
        if (!committing) reject(stop.reason instanceof Error ? stop.reason : new Error('brain_record_timeout'));
      };
      stop.addEventListener('abort', abandon, { once: true });
      if (stop.aborted) abandon();
      // A broker that resolves without running the callback to its end has not committed this row.
      write.then(() => committing ? resolve() : reject(new Error('brain_record_not_committed')), reject).finally(() => {
        clearTimeout(timer);
        stop.removeEventListener('abort', abandon);
      }).catch(() => undefined);
    });
  };

  // Read back the durable audit for an exact Goal and participant, for example after a restart.
  async read(path: GoalPath, participantId: string): Promise<BrainTurnRecord[]> {
    const rows = await this.broker.run(this.context, access, async sql => (await sql.query(`SELECT workflow_id, run_id,
      activity_id, attempt, participant_id, delivery_attempt_id, body FROM v2.brain_turn_records
      WHERE (scope_id,goal_id,participant_id)=($1,$2,$3) ORDER BY recorded_at, workflow_id, run_id, activity_id, attempt`,
    [scopeKey(path.scope), path.goalId, id.parse(participantId)])).rows);
    return rows.map(value => {
      const row = RecordRow.parse(value);
      return Object.freeze({ workflowId: row.workflow_id, runId: row.run_id, activityId: row.activity_id, attempt: row.attempt,
        participantId: row.participant_id, deliveryAttemptId: row.delivery_attempt_id, outcome: row.body });
    });
  }
}

