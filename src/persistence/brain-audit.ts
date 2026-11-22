import { z } from 'zod';
import { BrainTurnOutcomeSchema } from '../brain/activity.ts';
import type { BrainRecord, BrainTurnOutcome } from '../brain/activity.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, id } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { scopeKey, untilAborted, withTimeout } from './postgres.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';

const access = { purpose: 'command', action: 'read' } as const;
const RecordRow = z.object({
  workflow_id: z.string(), run_id: z.string(), activity_id: z.string(), attempt: z.int().positive(),
  participant_id: id, delivery_attempt_id: id, body: BrainTurnOutcomeSchema,
});
export type BrainTurnRecord = Readonly<{
  workflowId: string; runId: string; activityId: string; attempt: number; participantId: string; deliveryAttemptId: string;
  outcome: BrainTurnOutcome;
}>;

// The primary key identifies the invocation. Delivery and outcome are immutable receipt content.
async function receiptStatus(sql: Sql, keys: unknown[], deliveryAttemptId: string, outcome: BrainTurnOutcome) {
  const saved = await sql.query(`SELECT delivery_attempt_id, body FROM v2.brain_turn_records
    WHERE (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id)=($1,$2,$3,$4,$5,$6,$7)`, keys);
  const row = saved.rows[0];
  if (!row) return 'absent';
  return row.delivery_attempt_id === deliveryAttemptId && canonicalDigest(row.body) === canonicalDigest(outcome)
    ? 'matched' : 'conflict';
}

// A turn can use the outcome only after its audit transaction is acknowledged.
export class PostgresBrainAudit {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly context: TenantContext,
    private readonly timeoutMs = 5_000) {
    Object.freeze(this);
  }

  readonly record: BrainRecord = async (binding, input, signal) => {
    const outcome = BrainTurnOutcomeSchema.parse(input);
    const { temporal, path, participantId, deliveryAttemptId } = binding;
    const keys = [scopeKey(path.scope), path.goalId, temporal.workflowId, temporal.runId, temporal.activityId,
      temporal.attempt, participantId];
    signal.throwIfAborted();
    const deadline = performance.now() + this.timeoutMs;
    const connection = new AbortController();
    let committing = false;
    const timer = setTimeout(() => connection.abort(new Error(
      committing ? 'brain_record_commit_ack_timeout' : 'brain_record_timeout')), this.timeoutMs);
    // Cancellation before COMMIT can roll back. Once sent, allow the remaining budget for its ACK.
    const cancel = () => { if (!committing) connection.abort(signal.reason); };
    signal.addEventListener('abort', cancel, { once: true });
    try {
      const write = this.broker.run(this.context, access, async sql => {
        connection.signal.throwIfAborted();
        const budget = String(Math.max(1, Math.ceil(deadline - performance.now())));
        await sql.query(`SELECT set_config('lock_timeout', $1, true), set_config('statement_timeout', $1, true)`, [budget]);
        connection.signal.throwIfAborted();
        const inserted = await sql.query(`INSERT INTO v2.brain_turn_records
          (scope_id,goal_id,workflow_id,run_id,activity_id,attempt,participant_id,delivery_attempt_id,outcome,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING`, [...keys, deliveryAttemptId, outcome.kind, outcome]);
        if (inserted.rowCount !== 1 && await receiptStatus(sql, keys, deliveryAttemptId, outcome) !== 'matched') {
          return deny('brain_record_conflict');
        }
        connection.signal.throwIfAborted();
        if (performance.now() >= deadline) return deny('brain_record_timeout');
        committing = true;
      }, connection.signal);
      await untilAborted(write, connection.signal);
      if (!committing) return deny('brain_record_not_committed');
    } catch (error) {
      if (!committing) throw error;
      // The write may already be durable. Use a separate checkout and bounded read, never replay the INSERT here.
      const status = await withTimeout(readSignal => this.broker.run(this.context, access,
        sql => receiptStatus(sql, keys, deliveryAttemptId, outcome), readSignal),
      this.timeoutMs, 'brain_record_reconciliation_timeout').catch(() => 'unavailable');
      if (status === 'matched') throw new Error('brain_record_commit_ack_lost', { cause: error });
      if (status === 'conflict') throw new Error('brain_record_conflict', { cause: error });
      throw new Error('brain_record_commit_unknown', { cause: error });
    } finally {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
    }
    signal.throwIfAborted();
    // The ACK can win the promise race while the event loop is too busy to deliver the timer.
    if (performance.now() >= deadline) return deny('brain_record_commit_ack_late');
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

