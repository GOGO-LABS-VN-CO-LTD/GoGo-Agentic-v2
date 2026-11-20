import { transitionGoal } from '../contracts/transitions.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { ApprovalSchema, EventSchema } from '../contracts/domain.ts';
import { LifecycleRecordSchema } from '../contracts/lifecycle.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, GoalPathSchema } from '../contracts/scope.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { BlockReasonSchema, Commands, currentOrder, deliverNext, goalKey, lockGoal, reasoningTrigger, workflowKey } from '../persistence/commands.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';
import { anchorSchema, goalRefSchema, project, reasoningAnchorSchema, stepSchema, waitDigest, waitRefSchema } from './wire.ts';
import { REASONING_RECONCILIATION_REQUIRED } from './workflows/protocol.ts';
import type { Anchor, BlockReason, ControlActivities, Cursor, GoalRef, Poll, ReasoningActivities, ReasoningAnchor, Step, WaitRef, WorkflowBlock } from './workflows/protocol.ts';
import type { WorkerControl } from '../contracts/lifecycle.ts';

type Head = Awaited<ReturnType<typeof lockGoal>>;
type Reasoned = Extract<WorkerControl, { kind: 'reasoned' }>;
type Claim = { status: 'ready'; path: GoalPath } | { status: 'busy' | 'uncertain' | 'superseded' };
const request = { purpose: 'command', action: 'read' } as const;
const lockedProof = (anchor: Anchor) => ({ lineage: anchor.ref.lineage, sequence: anchor.cursor.sequence, token: anchor.cursor.token ?? '' });
export type WorkflowNotice = { path: GoalPath; eventId: string; code: BlockReason };

async function eventAt(sql: Sql, path: GoalPath, sequence: number) {
  const row = (await sql.query(`SELECT body,workflow_control FROM v2.outbox
    WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`, [...goalKey(path), sequence])).rows[0];
  return row ? project(EventSchema.parse(row.body), row.workflow_control) : null;
}

async function fence(sql: Sql, path: GoalPath) {
  await sql.query(`UPDATE v2.goal_heads SET workflow_fenced=true,admission_open=false,workflow_block=NULL,workflow_resume_sequence=NULL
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

  async #run<T>(input: GoalRef, work: (sql: Sql, path: GoalPath, head: Head) => Promise<T>, missing: () => T,
    read: 'projection' | 'metadata' = 'projection'): Promise<T> {
    const ref = goalRefSchema.parse(input);
    return this.broker.run(this.worker, request, async sql => {
      const row = (await sql.query('SELECT goal_id FROM v2.goal_heads WHERE scope_id=$1 AND workflow_key=$2',
        [scopeKey(this.scope), ref.goal])).rows[0];
      if (!row) return missing();
      const path = GoalPathSchema.parse({ scope: this.scope, goalId: row.goal_id });
      return work(sql, path, await lockGoal(sql, path, read));
    });
  }

  async verifyRestoredCursor(input: Anchor): Promise<boolean> {
    const { ref, cursor } = anchorSchema.parse(input);
    return this.#run(ref, async (sql, path, head) => {
      if (head.workflow_fenced) return false;
      const matches = await sameProjection(sql, path, head, ref, cursor);
      if (!matches) await fence(sql, path);
      return matches;
    }, () => false);
  }

  async poll(input: Anchor): Promise<Poll> {
    const { ref, cursor } = anchorSchema.parse(input);
    return this.#run(ref, async (sql, path, head) => {
      if (head.workflow_fenced) return { kind: 'fenced' };
      if (!head.workflow_lineage && cursor.sequence === 0 && head.workflow_sequence === 0) {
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
      if (head.workflow_fenced) return { kind: 'fenced' };
      if (pending.sequence !== before.sequence + 1) return fence(sql, path);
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

  async #ordered(input: Anchor, operation: 'admit' | 'timer' | 'stall' | 'reconcile', wait?: WaitRef): Promise<'ok' | 'blocked'> {
    const anchor = anchorSchema.parse(input);
    const proof = lockedProof(anchor);
    if (!proof.token) return 'blocked';
    // Check the admission trigger and build the command from local DB facts under
    // the lock. Commands.ordered rechecks the exact revision when writing.
    const candidate = await this.#run(anchor.ref, async (sql, path, head) => {
      if (!currentOrder(head, proof)) return null;
      const id = canonicalDigest({ anchor, operation });
      const fields = { path, commandId: id, eventId: id, correlationId: id, expectedRevision: anchor.cursor.sequence };
      if (operation === 'reconcile') {
        // A retained claim can belong to an earlier turn. A fenced prepare can have no claim yet.
        const row = (await sql.query(`SELECT COALESCE(
          (SELECT sequence FROM v2.reasoning_segments WHERE scope_id=$1 AND goal_id=$2 AND status='running'),
          (SELECT sequence FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND sequence<=$3
            AND workflow_control->>'kind' IN ('start_reasoning','start_approved_reasoning','resume','answer')
            ORDER BY sequence DESC LIMIT 1)) AS sequence`, [...goalKey(path), proof.sequence])).rows[0];
        return { ...fields, kind: 'goal_control', control: { kind: 'stall', reason: REASONING_RECONCILIATION_REQUIRED,
          ...(row?.sequence != null && { reasoningSequence: Number(row.sequence) }) } };
      }
      if (operation === 'stall') return { ...fields, kind: 'goal_control', control: { kind: 'stall' } };
      if (operation === 'timer') {
        // Resolve the reference from DB, never reconstruct it from a history digest.
        const rows = (await sql.query(`SELECT workflow_control FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2
          AND sequence <= $3 AND workflow_control->>'kind'='reasoned' ORDER BY sequence DESC LIMIT 1`,
        [...goalKey(path), proof.sequence])).rows;
        if (!wait || !rows[0]) return null;
        const record = LifecycleRecordSchema.parse(rows[0].workflow_control);
        if (record.kind !== 'reasoned' || !record.wait || wait.epoch < record.wait.epoch
            || wait.digest !== waitDigest(record.wait.reference)) return null;
        return { ...fields, kind: 'goal_control', control: { kind: 'expire', wait: record.wait.reference, epoch: wait.epoch } };
      }
      const row = (await sql.query(`SELECT body FROM v2.approvals WHERE scope_id=$1 AND goal_id=$2 AND plan_id=$3
        AND task_id IS NULL AND body->>'decision' IN ('approve','reject') ORDER BY decision_sequence DESC LIMIT 1`,
      [...goalKey(path), head.plan_id])).rows[0];
      if (!row) return deny('workflow_approval_missing');
      const approval = ApprovalSchema.parse(row.body);
      return { ...fields, kind: 'admit_plan', approvalId: approval.approvalId };
    }, () => null);
    if (!candidate) return 'blocked';
    try {
      await this.commands.ordered(this.worker, candidate, proof);
      return 'ok';
    } catch (error) {
      if (operation === 'admit' && error instanceof Error && error.message === 'reconciliation_required') throw error;
      if (error instanceof Error && ['workflow_order_required', 'revision_conflict', 'workflow_recovery_required',
        'reconciliation_required', 'goal_wait_not_due', 'stale_goal_wait'].includes(error.message)) return 'blocked';
      throw error;
    }
  }

  admit(anchor: Anchor) { return this.#ordered(anchor, 'admit'); }
  timer(anchor: Anchor, wait: WaitRef) { return this.#ordered(anchor, 'timer', waitRefSchema.parse(wait)); }
  async stall(anchor: Anchor) { await this.#ordered(anchor, 'stall'); }
  pauseForReconciliation(anchor: Anchor) { return this.#ordered(anchor, 'reconcile'); }

  async block(ref: GoalRef, block: WorkflowBlock): ReturnType<ControlActivities['block']> {
    // Commit the dispatch hold independently of the audit and Owner outbox write.
    const held = await this.#run(ref, async (sql, path, head) => {
      if (head.workflow_lineage && head.workflow_lineage !== ref.lineage) return false;
      if (head.workflow_block?.id === block.id) return true;
      if (head.workflow_fenced && (!head.workflow_block || block.reason !== 'GOAL_WORKFLOW_CANCELLED')) return false;
      await sql.query(`UPDATE v2.goal_heads SET workflow_lineage=$3,workflow_fenced=true,admission_open=false,
        workflow_block=$4,workflow_resume_sequence=NULL WHERE scope_id=$1 AND goal_id=$2`, [...goalKey(path), ref.lineage, block]);
      return true;
    }, () => false, 'metadata');
    if (!held) return 'fenced';
    return this.#run<'recorded' | 'fenced'>(ref, async (sql, path, head) => {
      if (head.workflow_lineage !== ref.lineage || head.workflow_block?.id !== block.id) return 'fenced';
      await this.commands.recordWorkflowBlock(sql, this.worker, path, block, head.revision);
      return 'recorded';
    }, () => 'fenced', 'metadata');
  }

  resumeBlocked(ref: GoalRef, blockId: string): ReturnType<ControlActivities['resumeBlocked']> {
    return this.#run<number | null>(ref, async (sql, path, head) => {
      if (head.workflow_lineage !== ref.lineage || head.workflow_block?.id !== blockId
          || head.workflow_resume_sequence == null) return null;
      const sequence = head.workflow_resume_sequence;
      const row = (await sql.query(`SELECT workflow_control FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`,
        [...goalKey(path), sequence])).rows[0];
      const control = LifecycleRecordSchema.parse(row?.workflow_control);
      if (control.kind !== 'resume_blocked' || control.blockId !== blockId) return null;
      if (head.workflow_fenced) {
        await sql.query('UPDATE v2.goal_heads SET workflow_fenced=false WHERE scope_id=$1 AND goal_id=$2', [...goalKey(path)]);
      }
      return sequence;
    }, () => null);
  }

  pendingNoticeGoals(environmentId: string, after: string): Promise<GoalPath[]> {
    return this.broker.run(this.worker, { purpose: 'jobs', action: 'read' }, async sql => {
      const rows = await sql.query(`SELECT DISTINCT o.goal_id FROM v2.outbox o JOIN v2.goals g USING (scope_id,goal_id)
        WHERE o.scope_id=$1 AND g.body->>'environmentId'=$2 AND o.goal_id>$3
          AND o.delivery_channel='workflow-notice' AND o.delivered_at IS NULL ORDER BY o.goal_id LIMIT 32`,
      [scopeKey(this.scope), environmentId, after]);
      return rows.rows.map(row => GoalPathSchema.parse({ scope: this.scope, goalId: row.goal_id }));
    });
  }

  deliverNotice(path: GoalPath, send: (notice: WorkflowNotice) => Promise<void>): Promise<boolean> {
    return deliverNext(this.broker, this.worker, path, event =>
      send({ path, eventId: event.eventId, code: BlockReasonSchema.parse(event.reference.evidenceId) }), 'workflow-notice');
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

  readReasoningClaim(input: ReasoningAnchor): ReturnType<ControlActivities['readReasoningClaim']> {
    const { ref, cursor, trigger } = reasoningAnchorSchema.parse(input);
    return this.#run<'running' | 'finished' | 'unclaimed'>(ref, async (sql, path, head) => {
      if (head.workflow_lineage !== ref.lineage || (head.workflow_resume_sequence ?? 0) > cursor.sequence) return 'finished';
      const keys = [...goalKey(path), (trigger ?? cursor).sequence];
      // claim() takes the same Goal lock. Seal both an absent and a deferred turn
      // before reporting exhaustion, including after a lost Activity completion.
      await sql.query(`INSERT INTO v2.reasoning_segments (scope_id,goal_id,sequence,status) VALUES ($1,$2,$3,'exhausted')
        ON CONFLICT (scope_id,goal_id,sequence) DO UPDATE SET status='exhausted'
        WHERE reasoning_segments.status='queued'`, keys);
      const row = (await sql.query(`SELECT status FROM v2.reasoning_segments
        WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`, keys)).rows[0];
      if (row?.status === 'running') return 'running';
      return row?.status === 'complete' || row?.status === 'reconciled' ? 'finished' : 'unclaimed';
    }, () => 'finished', 'metadata');
  }

  candidate(input: ReasoningAnchor): Promise<Claim> {
    const eligible = this.#eligible(input);
    return this.#run<Claim>(input.ref, async (sql, path, head) => {
      if (!await eligible(sql, path, head)) return { status: 'superseded' };
      const existing = (await sql.query(`SELECT status FROM v2.reasoning_segments
        WHERE scope_id=$1 AND goal_id=$2 AND (sequence=$3 OR status='running')
        ORDER BY (status='running') DESC LIMIT 1`, [...goalKey(path), (input.trigger ?? input.cursor).sequence])).rows[0];
      if (existing?.status === 'running') return { status: 'uncertain' };
      if (existing && existing.status !== 'queued') return { status: 'superseded' };
      return { status: 'ready', path };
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
    const head = await lockGoal(sql, path, 'metadata');
    const row = (await sql.query('SELECT body->>\'environmentId\' AS environment FROM v2.goals WHERE scope_id=$1 AND goal_id=$2',
      [...goalKey(path)])).rows[0];
    if (row?.environment !== environmentId) return deny('workflow_environment_mismatch');
    const goal = workflowKey(environmentId, path);
    if (head.workflow_key && head.workflow_key !== goal) return deny('workflow_identity_mismatch');
    if (!head.workflow_key) await sql.query('UPDATE v2.goal_heads SET workflow_key=$3 WHERE scope_id=$1 AND goal_id=$2', [...goalKey(path), goal]);
    return { goal, sequence: head.sequence, notified: head.workflow_wake_sequence };
  });
}
