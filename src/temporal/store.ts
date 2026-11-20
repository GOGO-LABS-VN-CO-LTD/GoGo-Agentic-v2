import { transitionGoal } from '../contracts/transitions.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { ApprovalSchema, EventSchema } from '../contracts/domain.ts';
import { LifecycleRecordSchema } from '../contracts/lifecycle.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, GoalPathSchema } from '../contracts/scope.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { Commands, currentOrder, goalKey, lockGoal, reasoningTrigger, workflowKey } from '../persistence/commands.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';
import { anchorSchema, goalRefSchema, project, reasoningAnchorSchema, stepSchema, waitDigest, waitRefSchema } from './wire.ts';
import type { Anchor, ControlActivities, Cursor, GoalRef, Poll, ReasoningActivities, ReasoningAnchor, Step, WaitRef } from './workflows/protocol.ts';
import type { WorkerControl } from '../contracts/lifecycle.ts';

type Head = Awaited<ReturnType<typeof lockGoal>>;
type Reasoned = Extract<WorkerControl, { kind: 'reasoned' }>;
type Claim = { status: 'ready'; path: GoalPath } | { status: 'busy' | 'uncertain' | 'superseded' };
const request = { purpose: 'command', action: 'read' } as const;
const lockedProof = (anchor: Anchor) => ({ lineage: anchor.ref.lineage, sequence: anchor.cursor.sequence, token: anchor.cursor.token ?? '' });

async function eventAt(sql: Sql, path: GoalPath, sequence: number) {
  const row = (await sql.query(`SELECT body,workflow_control FROM v2.outbox
    WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`, [...goalKey(path), sequence])).rows[0];
  if (!row) return null;
  try {
    return project(EventSchema.parse(row.body), row.workflow_control);
  } catch {
    return null;
  }
}

async function fence(sql: Sql, path: GoalPath) {
  await sql.query(`UPDATE v2.goal_heads SET workflow_fenced=true,admission_open=false
    WHERE scope_id=$1 AND goal_id=$2`, [...goalKey(path)]);
  return { kind: 'fenced' } as const;
}

async function sameProjection(sql: Sql, path: GoalPath, head: Head, ref: GoalRef, cursor: Cursor) {
  if (head.workflow_fenced || head.workflow_lineage !== ref.lineage || head.workflow_sequence !== cursor.sequence
      || (head.workflow_token ?? null) !== cursor.token) return false;
  if (cursor.sequence === 0) return true;
  const receipt = (await sql.query(`SELECT token,lineage,phase,fingerprint,wait,approval_requested FROM v2.workflow_steps
    WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`, [...goalKey(path), cursor.sequence])).rows[0];
  return receipt?.token === cursor.token && receipt.lineage === ref.lineage && receipt.phase === head.workflow_phase
    && canonicalDigest(receipt.wait) === canonicalDigest(head.workflow_wait ?? null)
    && receipt.approval_requested === head.workflow_approval_requested
    && (await eventAt(sql, path, cursor.sequence))?.fingerprint === receipt.fingerprint;
}

export class GoalOrder {
  constructor(private readonly broker: ConnectionBroker, private readonly worker: TenantContext,
    private readonly scope: Product, private readonly commands: Commands) {
    requireContext(worker, scope, worker.scopeEpoch);
    if (worker.channel !== 'worker') deny('workflow_worker_required');
  }

  async #run<T>(input: GoalRef, work: (sql: Sql, path: GoalPath, head: Head) => Promise<T>, missing: () => T): Promise<T> {
    const ref = goalRefSchema.parse(input);
    return this.broker.run(this.worker, request, async sql => {
      const row = (await sql.query('SELECT goal_id FROM v2.goal_heads WHERE scope_id=$1 AND workflow_key=$2',
        [scopeKey(this.scope), ref.goal])).rows[0];
      if (!row) return missing();
      const path = GoalPathSchema.parse({ scope: this.scope, goalId: row.goal_id });
      return work(sql, path, await lockGoal(sql, path));
    });
  }

  async verifyRestoredCursor(input: Anchor): Promise<boolean> {
    const { ref, cursor } = anchorSchema.parse(input);
    return this.#run(ref, async (sql, path, head) => {
      const matches = await sameProjection(sql, path, head, ref, cursor);
      if (!matches) await fence(sql, path);
      return matches;
    }, () => false);
  }

  async poll(input: Anchor): Promise<Poll> {
    const { ref, cursor } = anchorSchema.parse(input);
    return this.#run(ref, async (sql, path, head) => {
      if (!head.workflow_lineage && !head.workflow_fenced && cursor.sequence === 0 && head.workflow_sequence === 0) {
        await sql.query('UPDATE v2.goal_heads SET workflow_lineage=$3 WHERE scope_id=$1 AND goal_id=$2', [...goalKey(path), ref.lineage]);
        head.workflow_lineage = ref.lineage;
      }
      if (!await sameProjection(sql, path, head, ref, cursor)) return fence(sql, path);
      if (head.sequence === cursor.sequence) return { kind: 'idle' };
      return (await eventAt(sql, path, cursor.sequence + 1)) ?? fence(sql, path);
    }, () => ({ kind: 'fenced' }));
  }

  async commit(input: Step): ReturnType<ControlActivities['commit']> {
    const step = stepSchema.parse(input);
    const { ref, before, pending, phase } = step;
    return this.#run(ref, async (sql, path, head) => {
      if (head.workflow_fenced || pending.sequence !== before.sequence + 1) return fence(sql, path);
      const actual = await eventAt(sql, path, pending.sequence);
      if (!actual || canonicalDigest(actual) !== canonicalDigest(pending)) return fence(sql, path);
      const token = canonicalDigest(step);
      const cursor = { sequence: pending.sequence, token };
      // A scheduled Activity may have committed before its completion reached Temporal.
      if (head.workflow_sequence === cursor.sequence && await sameProjection(sql, path, head, ref, cursor)) {
        return { kind: 'ok', cursor };
      }
      if (!await sameProjection(sql, path, head, ref, before)) return fence(sql, path);
      if (phase !== (head.workflow_phase ?? 'intake')) transitionGoal(head.workflow_phase ?? 'intake', phase);
      const keys = [...goalKey(path), pending.sequence];
      await sql.query(`INSERT INTO v2.workflow_steps (scope_id,goal_id,sequence,lineage,token,fingerprint,phase,wait,approval_requested)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, [...keys, ref.lineage, token, pending.fingerprint, phase, step.wait, step.admission]);
      await sql.query(`UPDATE v2.goal_heads SET workflow_sequence=$3,workflow_token=$4,workflow_phase=$5,workflow_wait=$6,workflow_approval_requested=$7
        WHERE scope_id=$1 AND goal_id=$2`, [...keys, token, phase, step.wait, step.admission]);
      return { kind: 'ok', cursor };
    }, () => ({ kind: 'fenced' }));
  }

  async #ordered(input: Anchor, operation: 'admit' | 'timer' | 'stall', wait?: WaitRef): Promise<'ok' | 'blocked'> {
    const anchor = anchorSchema.parse(input);
    const proof = lockedProof(anchor);
    if (!proof.token) return 'blocked';
    // Check the admission trigger and build the command from local DB facts under
    // the lock. Commands.ordered rechecks the exact revision when writing.
    const candidate = await this.#run(anchor.ref, async (sql, path, head) => {
      if (!currentOrder(head, proof)) return null;
      const id = canonicalDigest({ anchor, operation });
      const fields = { path, commandId: id, eventId: id, correlationId: id, expectedRevision: anchor.cursor.sequence };
      if (operation === 'stall') return { ...fields, kind: 'goal_control', control: { kind: 'stall' } };
      if (operation === 'timer') {
        // Resolve the reference from DB, never reconstruct it from a history digest.
        const rows = (await sql.query(`SELECT workflow_control FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2
          AND sequence <= $3 AND workflow_control->>'kind' IN ('reasoned','plan','material_replan')
          AND workflow_control->'wait'->>'kind' IS NOT NULL ORDER BY sequence DESC LIMIT 1`,
        [...goalKey(path), proof.sequence])).rows;
        const record = LifecycleRecordSchema.safeParse(rows[0]?.workflow_control);
        if (!wait || !record.success || !['reasoned','plan','material_replan'].includes(record.data.kind)
          || !('wait' in record.data) || !record.data.wait || !('reference' in record.data.wait)
          || wait.epoch < record.data.wait.epoch || wait.digest !== waitDigest(record.data.wait.reference)) return null;
        return { ...fields, kind: 'goal_control', control: { kind: 'expire', wait: record.data.wait.reference, epoch: wait.epoch } };
      }
      const row = (await sql.query(`SELECT body FROM v2.approvals WHERE scope_id=$1 AND goal_id=$2 AND plan_id=$3
        AND task_id IS NULL AND body->>'decision' IN ('approve','reject') ORDER BY decision_sequence DESC LIMIT 1`,
      [...goalKey(path), head.plan_id])).rows[0];
      if (!row) return null;
      const approval = ApprovalSchema.parse(row.body);
      return { ...fields, kind: 'admit_plan', approvalId: approval.approvalId };
    }, () => null);
    if (!candidate) return 'blocked';
    try {
      await this.commands.ordered(this.worker, candidate, proof);
      return 'ok';
    } catch (error) {
      if (error instanceof Error && ['current_owner_approval_required', 'workflow_order_required', 'revision_conflict',
        'stale_plan_binding', 'grant_unavailable', 'workflow_recovery_required', 'reconciliation_required', 'review_execution_blocked',
        'goal_wait_not_due', 'stale_goal_wait'].includes(error.message)) return 'blocked';
      throw error;
    }
  }

  admit(anchor: Anchor) { return this.#ordered(anchor, 'admit'); }
  timer(anchor: Anchor, wait: WaitRef) { return this.#ordered(anchor, 'timer', waitRefSchema.parse(wait)); }
  async stall(anchor: Anchor) { await this.#ordered(anchor, 'stall'); }
  async fence(ref: GoalRef) {
    await this.#run(ref, async (sql, path) => { await fence(sql, path); }, () => undefined);
  }

  #eligible(input: ReasoningAnchor) {
    const anchor = reasoningAnchorSchema.parse(input);
    return async (sql: Sql, path: GoalPath, head: Head) => {
      if (!currentOrder(head, lockedProof(anchor))
          || (head.workflow_phase === 'executing' && !head.admission_open)) return false;
      const trigger = anchor.trigger ?? anchor.cursor;
      return (await reasoningTrigger(sql, path, trigger.sequence, head))?.token === trigger.token;
    };
  }

  candidate(input: ReasoningAnchor): Promise<Claim> {
    const eligible = this.#eligible(input);
    return this.#run<Claim>(input.ref, async (sql, path, head) => {
      if (!await eligible(sql, path, head)) return { status: 'superseded' };
      const existing = await sql.query(`SELECT 1 FROM v2.reasoning_segments
        WHERE scope_id=$1 AND goal_id=$2 AND status='running'`, [...goalKey(path)]);
      return existing.rowCount ? { status: 'uncertain' } : { status: 'ready', path };
    }, () => ({ status: 'superseded' }));
  }

  async claim(input: ReasoningAnchor): Promise<Claim> {
    const eligible = this.#eligible(input);
    return this.#run<Claim>(input.ref, async (sql, path, head) => {
      if (!await eligible(sql, path, head)) return { status: 'superseded' };
      const keys = [...goalKey(path), (input.trigger ?? input.cursor).sequence];
      const inserted = await sql.query(`INSERT INTO v2.reasoning_segments VALUES ($1,$2,$3,'running')
        ON CONFLICT DO NOTHING`, keys);
      if (inserted.rowCount === 1) return { status: 'ready', path };
      const existing = (await sql.query(`SELECT status FROM v2.reasoning_segments
        WHERE scope_id=$1 AND goal_id=$2 AND (sequence=$3 OR status='running')
        ORDER BY (status='running') DESC LIMIT 1`, keys)).rows[0];
      if (existing?.status === 'queued') {
        // Re-enter the same immutable turn after a confirmed unavailable attempt.
        await sql.query(`SAVEPOINT reasoning_claim`);
        try {
          await sql.query(`UPDATE v2.reasoning_segments SET status='running'
            WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3 AND status='queued'`, keys);
          return { status: 'ready', path };
        } catch (error) {
          if (!(error instanceof Error && 'code' in error && error.code === '23505'
              && 'constraint' in error && error.constraint === 'one_live_reasoning_segment')) throw error;
          await sql.query(`ROLLBACK TO SAVEPOINT reasoning_claim`);
          return { status: 'busy' };
        }
      }
      return { status: existing?.status === 'running' ? 'uncertain' : existing ? 'superseded' : 'busy' };
    }, () => ({ status: 'superseded' }));
  }

  async defer(input: ReasoningAnchor): Promise<'queued' | 'superseded'> {
    return this.#run<'queued' | 'superseded'>(input.ref, async (sql, path) => {
      const updated = await sql.query(`UPDATE v2.reasoning_segments SET status='queued'
        WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3 AND status='running'`,
      [...goalKey(path), (input.trigger ?? input.cursor).sequence]);
      return updated.rowCount === 1 ? 'queued' : 'superseded';
    }, () => 'superseded');
  }

  async finish(input: ReasoningAnchor, path: GoalPath, control: Reasoned): ReturnType<ReasoningActivities['reason']> {
    return await this.commands.finishReasoning(this.worker, path, lockedProof({ ref: input.ref, cursor: input.trigger ?? input.cursor }), control) ? 'complete' : 'superseded';
  }
}

// Resolves a persisted Goal, including pre-migration rows. The environment is
// taken from the DB and checked against the calling composition root.
export async function bindGoal(broker: ConnectionBroker, context: TenantContext, path: GoalPath, environmentId: string) {
  return broker.run(context, request, async sql => {
    const head = await lockGoal(sql, path);
    const row = (await sql.query('SELECT body->>\'environmentId\' AS environment FROM v2.goals WHERE scope_id=$1 AND goal_id=$2',
      [...goalKey(path)])).rows[0];
    if (row?.environment !== environmentId) return deny('workflow_environment_mismatch');
    const goal = workflowKey(environmentId, path);
    if (head.workflow_key && head.workflow_key !== goal) return deny('workflow_identity_mismatch');
    if (!head.workflow_key) await sql.query('UPDATE v2.goal_heads SET workflow_key=$3 WHERE scope_id=$1 AND goal_id=$2', [...goalKey(path), goal]);
    return { goal, sequence: head.sequence, notified: head.workflow_wake_sequence };
  });
}
