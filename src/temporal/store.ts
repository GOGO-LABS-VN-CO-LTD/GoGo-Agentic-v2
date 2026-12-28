import { transitionGoal } from '../contracts/transitions.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { ApprovalSchema, EventSchema, GoalStateSchema } from '../contracts/domain.ts';
import { LifecycleRecordSchema } from '../contracts/lifecycle.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, GoalPathSchema } from '../contracts/scope.ts';
import type { GoalPath, Product } from '../contracts/scope.ts';
import { BlockReasonSchema, Commands, currentOrder, deliverNext, goalKey, intakeCancelled, lockGoal, requestGoalClosed, reasoningTrigger, recoveryDelivery, recoveryNotice, workflowBlockRecorded, workflowKey } from '../persistence/commands.ts';
import { scopeKey } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';
import { anchorSchema, goalRefSchema, project, reasoningAnchorSchema, stepSchema, waitDigest, waitRefSchema } from './wire.ts';
import { REASONING_RECONCILIATION_REQUIRED, terminal } from './workflows/protocol.ts';
import type { Anchor, BlockReason, ClaimInspection, ControlActivities, Cursor, GoalRef, HoldOutcome, Incident, NoticeReceipt, OrderedOutcome, Poll, ReasoningActivities, ReasoningAnchor, Step, Turn, WaitRef, WorkflowBlock } from './workflows/protocol.ts';
import type { WorkerControl } from '../contracts/lifecycle.ts';

type Head = Awaited<ReturnType<typeof lockGoal>>;
type Reasoned = Extract<WorkerControl, { kind: 'reasoned' }>;
type Claim = { status: 'ready'; path: GoalPath } | { status: 'busy' | 'uncertain' | 'superseded' };
const planReviewErrors = new Set(['stale_critique_evidence', 'independent_plan_critique_required', 'invalid_plan_acceptance_mapping',
  'invalid_plan_contract_binding', 'unbound_plan_question', 'planning_review_authority_unavailable', 'review_manifest_mismatch',
  'critique_predecessor_required', 'source_changed', 'stale_evidence', 'stale_ci', 'wrong_repository', 'artifact_digest_mismatch',
  'invalid_evidence_metadata', 'missing_evidence']);
const request = { purpose: 'command', action: 'read' } as const;
const lockedProof = (anchor: Anchor) => ({ lineage: anchor.ref.lineage, sequence: anchor.cursor.sequence, token: anchor.cursor.token ?? '' });
export type WorkflowNotice = { path: GoalPath; eventId: string; code: BlockReason };

async function eventAt(sql: Sql, path: GoalPath, sequence: number) {
  const row = (await sql.query(`SELECT body,workflow_control FROM v2.outbox
    WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`, [...goalKey(path), sequence])).rows[0];
  return row ? project(EventSchema.parse(row.body), row.workflow_control) : null;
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

  async #run<T>(input: GoalRef, work: (sql: Sql, path: GoalPath, head: Head) => Promise<T>, missing: () => T,
    read: 'projection' | 'metadata' = 'projection'): Promise<T> {
    const ref = goalRefSchema.parse(input);
    return this.broker.run(this.worker, request, async sql => {
      const row = (await sql.query('SELECT goal_id FROM v2.goal_heads WHERE scope_id=$1 AND workflow_key=$2',
        [scopeKey(this.scope), ref.goal])).rows[0];
      if (!row) return missing();
      const path = GoalPathSchema.parse({ scope: this.scope, goalId: row.goal_id });
      const head = await lockGoal(sql, path, read);
      if (head.intake_digest || intakeCancelled(head)) return missing();
      return work(sql, path, head);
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
      const preplanClosed = Boolean(head.preplan_close_digest) && phase === 'cancelled' && pending.control.kind === 'finish_cancel';
      const terminalConfirmed = phase === 'completed' && pending.sequence === head.sequence;
      await sql.query(`UPDATE v2.goal_heads SET workflow_sequence=$3,workflow_token=$4,workflow_phase=$5,workflow_wait=$6,workflow_approval_requested=$7,
        workflow_terminal_pending=workflow_terminal_pending AND NOT ($8 OR $9),workflow_needs_reconciliation=workflow_needs_reconciliation AND NOT $8,
        workflow_wake_sequence=CASE WHEN $8 THEN GREATEST(workflow_wake_sequence,$3::v2.counter) ELSE workflow_wake_sequence END
        WHERE scope_id=$1 AND goal_id=$2`, [...keys, token, phase, step.wait, step.admission, preplanClosed, terminalConfirmed]);
      return { kind: 'ok', cursor };
    }, () => ({ kind: 'fenced' }));
  }

  async #ordered(input: Anchor, operation: 'admit' | 'timer' | 'stall' | 'reconcile', wait?: WaitRef): Promise<OrderedOutcome> {
    const anchor = anchorSchema.parse(input);
    const proof = lockedProof(anchor);
    if (!proof.token) return { kind: 'integrity_failure' };
    // Check the admission trigger and build the command from local DB facts under
    // the lock. Commands.ordered rechecks the exact revision when writing.
    const candidate = await this.#run(anchor.ref, async (sql, path, head) => {
      if (head.workflow_fenced || head.recovery_readback) return { outcome: { kind: 'disposition_required' } } as const;
      if (!await sameProjection(sql, path, head, anchor.ref, anchor.cursor)) return null;
      if (head.sequence > proof.sequence) return { outcome: { kind: 'advanced', sequence: head.sequence } } as const;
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
        if (!wait || canonicalDigest(wait) !== canonicalDigest(head.workflow_wait ?? null)) return null;
        const now = (await sql.query('SELECT clock_timestamp() AS now')).rows[0]?.now;
        if (!(now instanceof Date)) return null;
        if (now.getTime() < wait.deadlineMs) return { outcome: { kind: 'not_due', eligibleAt: wait.deadlineMs } } as const;
        // Resolve the reference from DB, never reconstruct it from a history digest.
        const rows = (await sql.query(`SELECT workflow_control FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2
          AND sequence <= $3 AND workflow_control->>'kind' IN ('reasoned','plan','material_replan')
          AND workflow_control->'wait'->>'kind' IS NOT NULL ORDER BY sequence DESC LIMIT 1`,
        [...goalKey(path), proof.sequence])).rows;
        if (!rows[0]) return null;
        const record = LifecycleRecordSchema.parse(rows[0].workflow_control);
        if ((record.kind !== 'reasoned' && record.kind !== 'plan' && record.kind !== 'material_replan') || !record.wait
            || wait.epoch < record.wait.epoch || wait.digest !== waitDigest(record.wait.reference)) return null;
        return { ...fields, kind: 'goal_control', control: { kind: 'expire', wait: record.wait.reference, epoch: wait.epoch } };
      }
      const row = (await sql.query(`SELECT body FROM v2.approvals WHERE scope_id=$1 AND goal_id=$2 AND plan_id=$3
        AND task_id IS NULL AND body->>'decision' IN ('approve','reject') ORDER BY decision_sequence DESC LIMIT 1`,
      [...goalKey(path), head.plan_id])).rows[0];
      if (!row) return deny('workflow_approval_missing');
      const approval = ApprovalSchema.parse(row.body);
      return { ...fields, kind: 'admit_plan', approvalId: approval.approvalId };
    }, () => null);
    if (!candidate) return { kind: 'integrity_failure' };
    if (candidate.outcome) return candidate.outcome;
    try {
      const event = await this.commands.ordered(this.worker, candidate, proof);
      return { kind: 'applied', sequence: event.sequence };
    } catch (error) {
      if (!(error instanceof Error)) throw error;
      if (error.message === 'reconciliation_required') return operation === 'admit'
        ? { kind: 'disposition_required', reason: 'GOAL_ADMISSION_RECONCILIATION_REQUIRED' } : { kind: 'disposition_required' };
      if (error.message === 'goal_wait_not_due' && wait) return { kind: 'not_due', eligibleAt: wait.deadlineMs };
      if (['workflow_order_required', 'revision_conflict', 'workflow_recovery_required', 'stale_goal_wait'].includes(error.message)) {
        return this.#run<OrderedOutcome>(anchor.ref, (_sql, _path, head) => {
          if (head.workflow_fenced || head.recovery_readback) return Promise.resolve({ kind: 'disposition_required' });
          if (head.workflow_lineage === anchor.ref.lineage && head.sequence > anchor.cursor.sequence) {
            return Promise.resolve({ kind: 'advanced', sequence: head.sequence });
          }
          return Promise.resolve({ kind: 'integrity_failure' });
        }, () => ({ kind: 'integrity_failure' }));
      }
      if (operation === 'admit') {
        if (error.message === 'workflow_approval_grant_expired') return { kind: 'authorization_expired' };
        if (error.message === 'review_execution_blocked') return { kind: 'awaiting_authorization' };
        if (error.message === 'evidence_denied') return { kind: 'disposition_required', reason: 'GOAL_AUTHORITY_REVOKED' };
        if (planReviewErrors.has(error.message)) return { kind: 'disposition_required', reason: 'GOAL_PLAN_REVIEW_REQUIRED' };
      }
      throw error;
    }
  }

  recoveryAdmit(anchor: Anchor) { return this.#ordered(anchor, 'admit'); }
  recoveryTimer(anchor: Anchor, wait: WaitRef) { return this.#ordered(anchor, 'timer', waitRefSchema.parse(wait)); }
  async admit(anchor: Anchor) {
    const result = await this.recoveryAdmit(anchor);
    if (result.kind === 'disposition_required' && result.reason) {
      if (result.reason === 'GOAL_ADMISSION_RECONCILIATION_REQUIRED') return deny('reconciliation_required');
      return deny(result.reason);
    }
    return result.kind === 'applied' ? 'ok' : 'blocked';
  }
  async timer(anchor: Anchor, wait: WaitRef) { return (await this.recoveryTimer(anchor, wait)).kind === 'applied' ? 'ok' : 'blocked'; }
  async stall(anchor: Anchor) { await this.#ordered(anchor, 'stall'); }
  // I6c-3 step 3: the claimed planning step's claim input, from the Goal this workflow key binds: its path, the logical Run
  // (`goal-<key>`, as the create projected it) and the pinned create cursor. The claim definer verifies all of it again
  // (create lineage, step token, route, phase); null when the key binds no open Goal.
  async claimedCreate(input: GoalRef, create: Cursor): Promise<{ path: GoalPath; logicalRunId: string; createCursor: { sequence: number; token: string } } | null> {
    const ref = goalRefSchema.parse(input);
    const token = create.token;
    if (token === null) return null;
    return this.#run(ref, (_sql, path) => Promise.resolve({ path, logicalRunId: `goal-${ref.goal}`, createCursor: { sequence: create.sequence, token } }),
      () => null, 'metadata');
  }
  async pauseForReconciliation(anchor: Anchor) {
    return (await this.#ordered(anchor, 'reconcile')).kind === 'applied' ? 'ok' : 'blocked';
  }

  holdRecovery(ref: GoalRef, incident: Incident): Promise<HoldOutcome> {
    return this.#run<HoldOutcome>(ref, async (sql, path, head) => {
      if (head.workflow_lineage && head.workflow_lineage !== ref.lineage) return 'conflict';
      if (head.recovery_generation > incident.generation) return 'stale';
      if (head.recovery_generation === incident.generation) {
        if (head.workflow_block?.id !== incident.id) return 'conflict';
        if (head.workflow_resume_sequence != null) return 'stale';
        if (head.workflow_block.inspectRequired && !incident.inspectRequired && incident.retained) {
          await sql.query('UPDATE v2.goal_heads SET workflow_block=$3 WHERE scope_id=$1 AND goal_id=$2',
            [...goalKey(path), recoveryBlock(incident)]);
        }
        return 'held';
      }
      if (head.workflow_block?.mode === 'restore' && head.workflow_block.id !== incident.id) return 'conflict';
      if (head.workflow_fenced && head.workflow_block && head.workflow_block.id !== incident.id && head.workflow_resume_sequence == null
          && incident.mode !== 'cancellation' && incident.mode !== 'restore') return 'conflict';
      if (head.workflow_fenced && !head.workflow_block && incident.mode !== 'restore') return 'conflict';
      // The Owner may have committed a command after ordered admission observed
      // expiry. Read the locked head before installing a new authorization fence.
      if (incident.reason === 'GOAL_AUTHORIZATION_EXPIRED' && incident.operation === 'admit'
          && !head.workflow_fenced && !head.recovery_readback && head.sequence > head.workflow_sequence) {
        return { kind: 'advanced', sequence: head.sequence };
      }
      const block = recoveryBlock(incident);
      const previous = head.workflow_block;
      const adopting = incident.legacyReceipt && previous?.id === incident.id && previous.generation === undefined;
      if (incident.legacyReceipt && !adopting && (previous || incident.hold)) return 'conflict';
      if (adopting && (previous.reason !== incident.reason ||
          (incident.hold && !await workflowBlockRecorded(sql, path, previous)))) return 'conflict';
      await sql.query(`UPDATE v2.goal_heads SET workflow_lineage=$3,workflow_fenced=$4,admission_open=false,
        workflow_block=$5,workflow_resume_sequence=$8,recovery_generation=$6,recovery_readback=$7
        WHERE scope_id=$1 AND goal_id=$2`, [...goalKey(path), ref.lineage, incident.mode !== 'readback', block,
        incident.generation, incident.mode === 'readback' ? incident.id : null, adopting ? head.workflow_resume_sequence ?? null : null]);
      return 'held';
    }, () => 'conflict', 'metadata');
  }

  recordRecovery(ref: GoalRef, incident: Incident): Promise<NoticeReceipt> {
    return this.#run<NoticeReceipt>(ref, async (sql, path, head) => {
      const block = recoveryBlock(incident);
      if (head.workflow_lineage !== ref.lineage) return { kind: 'conflict' };
      let receipt = await workflowBlockRecorded(sql, path, block);
      if (!receipt) {
        if (head.recovery_generation !== incident.generation || head.workflow_block?.id !== incident.id
            || head.workflow_resume_sequence != null) return { kind: 'conflict' };
        receipt = await this.commands.recordWorkflowBlock(sql, this.worker, path, block, head.revision);
      }
      const notice = await recoveryNotice(sql, path, incident.id,
        incident.retained?.generation === null ? incident.retained.sequence : undefined);
      return { kind: 'recorded', sequence: receipt.sequence, eventId: (notice ?? receipt).eventId };
    }, () => ({ kind: 'conflict' }), 'metadata');
  }

  lookupRecovery(ref: GoalRef, incident: Incident): Promise<number | null | 'conflict'> {
    return this.#run<number | null | 'conflict'>(ref, async (sql, path, head) => {
      if (head.workflow_lineage !== ref.lineage || incident.id !== head.workflow_block?.id
          || head.recovery_generation !== incident.generation || incident.mode === 'restore' || head.workflow_block.inspectRequired) return 'conflict';
      let sequence = head.workflow_resume_sequence;
      // A previously deployed worker could commit abandon without its readback pointer.
      if (sequence == null && incident.mode === 'readback' && head.recovery_readback === incident.id && head.workflow_terminal_pending) {
        const receipt = await workflowBlockRecorded(sql, path, head.workflow_block);
        if (receipt) {
          const { rows } = await sql.query(`SELECT sequence FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)
            AND sequence>$3 AND workflow_control->>'kind'='abandon' ORDER BY sequence LIMIT 1`,
          [...goalKey(path), receipt.sequence]);
          if (rows[0]) sequence = Number(rows[0].sequence);
        }
      }
      if (sequence == null) return null;
      const row = (await sql.query(`SELECT workflow_control FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`,
        [...goalKey(path), sequence])).rows[0];
      const result = LifecycleRecordSchema.safeParse(row?.workflow_control);
      if (!result.success) return 'conflict';
      const disposition = result.data;
      const authorizationWait = incident.reason === 'GOAL_AUTHORIZATION_EXPIRED';
      const matchesResume = disposition.kind === 'resume_blocked' && disposition.blockId === incident.id
        && (!authorizationWait || disposition.expectedGeneration === incident.generation);
      const matchesReadback = incident.mode === 'readback'
        && (disposition.kind === 'resume' || disposition.kind === 'resume_admission'
          || disposition.kind === 'finish_cancel' || disposition.kind === 'abandon');
      if (!(matchesResume || matchesReadback || (authorizationWait && disposition.kind === 'cancel'))) return 'conflict';
      if (head.workflow_fenced || head.recovery_readback) {
        await sql.query(`UPDATE v2.goal_heads SET workflow_fenced=false,recovery_readback=NULL,workflow_resume_sequence=$3
          WHERE scope_id=$1 AND goal_id=$2`, [...goalKey(path), sequence]);
      }
      return sequence;
    }, () => 'conflict', 'metadata');
  }

  inspectTurn(input: Anchor, turn: Turn, seal: boolean): Promise<ClaimInspection> {
    return this.#run<ClaimInspection>(input.ref, async (sql, path, head) => {
      if (head.workflow_lineage !== input.ref.lineage || (head.workflow_resume_sequence ?? 0) > input.cursor.sequence) {
        return { kind: 'readback' };
      }
      const keys = [...goalKey(path), turn.trigger.sequence];
      const receipt = await sql.query(`SELECT 1 FROM v2.workflow_steps WHERE scope_id=$1 AND goal_id=$2
        AND sequence=$3 AND token=$4 AND lineage=$5`, [...keys, turn.trigger.token, input.ref.lineage]);
      const row = (await sql.query(`SELECT sequence,status,claim_generation FROM v2.reasoning_segments
        WHERE scope_id=$1 AND goal_id=$2 AND (sequence=$3 OR status='running')
        ORDER BY (status='running') DESC LIMIT 1`, keys)).rows[0];
      if (row?.status === 'running') return { kind: 'readback',
        retained: { sequence: Number(row.sequence), generation: row.claim_generation == null ? null : Number(row.claim_generation) } };
      if (receipt.rowCount !== 1) return { kind: 'readback' };
      if (row?.status === 'complete' && Number(row.claim_generation) === turn.generation) {
        const proof = lockedProof({ ref: input.ref, cursor: turn.trigger });
        const commandId = canonicalDigest({ goal: head.workflow_key, proof, generation: turn.generation, operation: 'reasoned' });
        const result = await sql.query(`SELECT sequence FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND command_id=$3
          AND workflow_control->>'kind'='reasoned'`, [...goalKey(path), commandId]);
        return result.rowCount === 1 ? { kind: 'completed', sequence: Number(result.rows[0]?.sequence) } : { kind: 'readback' };
      }
      if (row?.claim_generation != null && Number(row.claim_generation) > turn.generation) return { kind: 'readback' };
      const unresolved = await sql.query(`SELECT 1 FROM v2.reasoning_turns t
        WHERE (t.scope_id,t.goal_id,t.sequence,t.stage)=($1,$2,$3,'prepared')
          AND NOT EXISTS (SELECT 1 FROM v2.reasoning_turns retry
            WHERE (retry.scope_id,retry.goal_id,retry.sequence,retry.invocation_id,retry.stage)
              =(t.scope_id,t.goal_id,t.sequence,t.invocation_id,'retryable'))
        LIMIT 1`, keys);
      if (unresolved.rowCount && row?.status !== 'reconciled') return { kind: 'readback' };
      if (seal) {
        const sealed = await sql.query(`INSERT INTO v2.reasoning_segments (scope_id,goal_id,sequence,status,claim_generation)
          VALUES ($1,$2,$3,'exhausted',$4)
          ON CONFLICT (scope_id,goal_id,sequence) DO UPDATE SET status='exhausted',claim_generation=excluded.claim_generation
          WHERE reasoning_segments.status IN ('queued','exhausted')`, [...keys, turn.generation]);
        if (sealed.rowCount !== 1) return { kind: 'readback' };
      }
      return { kind: 'unclaimed' };
    }, () => ({ kind: 'readback' }), 'metadata');
  }

  async block(ref: GoalRef, block: WorkflowBlock): ReturnType<ControlActivities['block']> {
    // Commit the dispatch hold independently of the audit and Owner outbox write.
    const held = await this.#run(ref, async (sql, path, head) => {
      if (head.workflow_lineage && head.workflow_lineage !== ref.lineage) return false;
      if (head.recovery_generation > 0) return false;
      if (head.workflow_block?.id === block.id) return true;
      if (head.workflow_fenced && (!head.workflow_block || block.reason !== 'GOAL_WORKFLOW_CANCELLED')) return false;
      await sql.query(`UPDATE v2.goal_heads SET workflow_lineage=$3,workflow_fenced=true,admission_open=false,
        workflow_block=$4,workflow_resume_sequence=NULL WHERE scope_id=$1 AND goal_id=$2`, [...goalKey(path), ref.lineage, block]);
      return true;
    }, () => false, 'metadata');
    if (!held) return 'fenced';
    return this.#run<'recorded' | 'fenced'>(ref, async (sql, path, head) => {
      if (head.recovery_generation > 0 || head.workflow_lineage !== ref.lineage || head.workflow_block?.id !== block.id) return 'fenced';
      await this.commands.recordWorkflowBlock(sql, this.worker, path, block, head.revision);
      return 'recorded';
    }, () => 'fenced', 'metadata');
  }

  resumeBlocked(ref: GoalRef, blockId: string): ReturnType<ControlActivities['resumeBlocked']> {
    return this.#run<number | null>(ref, async (sql, path, head) => {
      if (head.recovery_generation > 0 || head.workflow_lineage !== ref.lineage || head.workflow_block?.id !== blockId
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
      const rows = await sql.query(`SELECT DISTINCT outbox.goal_id FROM v2.outbox JOIN v2.goals g USING (scope_id,goal_id)
        WHERE outbox.scope_id=$1 AND g.body->>'environmentId'=$2 AND outbox.goal_id>$3
          AND ${recoveryDelivery} AND outbox.delivered_at IS NULL ORDER BY outbox.goal_id LIMIT 32`,
      [scopeKey(this.scope), environmentId, after]);
      return rows.rows.map(row => GoalPathSchema.parse({ scope: this.scope, goalId: row.goal_id }));
    });
  }

  deliverNotice(path: GoalPath, send: (notice: WorkflowNotice) => Promise<void>): Promise<boolean> {
    return deliverNext(this.broker, this.worker, path, event =>
      send({ path, eventId: event.eventId, code: BlockReasonSchema.safeParse(event.reference.evidenceId).data
        ?? REASONING_RECONCILIATION_REQUIRED }), 'workflow-notice');
  }

  #eligible(input: ReasoningAnchor) {
    const anchor = reasoningAnchorSchema.parse(input);
    return async (sql: Sql, path: GoalPath, head: Head) => {
      if (head.recovery_readback || head.workflow_fenced || head.workflow_lineage !== anchor.ref.lineage
          || (!anchor.turn && (head.recovery_generation > 0 || !currentOrder(head, lockedProof(anchor))))
          || (anchor.turn && (head.workflow_sequence < anchor.cursor.sequence || head.recovery_generation >= anchor.turn.generation))
          || (head.workflow_phase === 'executing' && !head.admission_open)) return false;
      const trigger = anchor.trigger ?? anchor.cursor;
      return (await reasoningTrigger(sql, path, trigger.sequence, head))?.token === trigger.token;
    };
  }

  readReasoningClaim(input: ReasoningAnchor): ReturnType<ControlActivities['readReasoningClaim']> {
    const { ref, cursor, trigger } = reasoningAnchorSchema.parse(input);
    return this.#run<'running' | 'finished' | 'unclaimed'>(ref, async (sql, path, head) => {
      if (head.recovery_generation > 0 || head.workflow_lineage !== ref.lineage || (head.workflow_resume_sequence ?? 0) > cursor.sequence) return 'finished';
      const keys = [...goalKey(path), (trigger ?? cursor).sequence];
      // claim() takes the same Goal lock. Seal both an absent and a deferred turn
      // before reporting exhaustion, including after a lost Activity completion.
      await sql.query(`INSERT INTO v2.reasoning_segments (scope_id,goal_id,sequence,status) VALUES ($1,$2,$3,'exhausted')
        ON CONFLICT (scope_id,goal_id,sequence) DO UPDATE SET status='exhausted'
        WHERE reasoning_segments.status='queued' AND reasoning_segments.claim_generation IS NULL`, keys);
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
      const generation = input.turn?.generation ?? null;
      const inserted = await sql.query(`INSERT INTO v2.reasoning_segments (scope_id,goal_id,sequence,status,claim_generation)
        VALUES ($1,$2,$3,'running',$4) ON CONFLICT DO NOTHING`, [...keys, generation]);
      if (inserted.rowCount === 1) return { status: 'ready', path };
      const existing = (await sql.query(`SELECT status FROM v2.reasoning_segments
        WHERE scope_id=$1 AND goal_id=$2 AND (sequence=$3 OR status='running')
        ORDER BY (status='running') DESC LIMIT 1`, keys)).rows[0];
      if (existing?.status === 'queued') {
        // Re-enter the same immutable turn after a confirmed unavailable attempt.
        await sql.query(`SAVEPOINT reasoning_claim`);
        try {
          const updated = await sql.query(`UPDATE v2.reasoning_segments SET status='running',claim_generation=$4
            WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3 AND status='queued'
              AND (claim_generation IS NULL OR claim_generation < $4)`, [...keys, generation]);
          return updated.rowCount === 1 ? { status: 'ready', path } : { status: 'superseded' };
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
    return this.#run<'queued' | 'superseded'>(input.ref, async (sql, path, head) => {
      if (head.workflow_lineage !== input.ref.lineage || head.workflow_fenced || head.recovery_readback) return 'superseded';
      const updated = await sql.query(`UPDATE v2.reasoning_segments SET status='queued'
        WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3 AND status='running' AND claim_generation IS NOT DISTINCT FROM $4::bigint`,
      [...goalKey(path), (input.trigger ?? input.cursor).sequence, input.turn?.generation ?? null]);
      return updated.rowCount === 1 ? 'queued' : 'superseded';
    }, () => 'superseded');
  }

  async finish(input: ReasoningAnchor, path: GoalPath, control: Reasoned): ReturnType<ReasoningActivities['reason']> {
    return await this.commands.finishReasoning(this.worker, path, lockedProof({ ref: input.ref, cursor: input.trigger ?? input.cursor }), control, input.turn?.generation) ? 'complete' : 'superseded';
  }
}

function recoveryBlock(incident: Incident): WorkflowBlock {
  const { id, reason, generation, mode, retained, inspectRequired, legacyReceipt } = incident;
  return { id, reason, generation, mode, ...(legacyReceipt ? { legacyReceipt } : {}), ...(retained ? { retained } : {}), ...(inspectRequired ? { inspectRequired } : {}) };
}

// Resolves a persisted Goal, including pre-migration rows. The environment is
// taken from the DB and checked against the calling composition root.
export async function bindGoal(broker: ConnectionBroker, context: TenantContext, path: GoalPath, environmentId: string, explicitRequest = false) {
  return broker.run(context, request, async sql => {
    const head = await lockGoal(sql, path, 'metadata');
    const row = (await sql.query('SELECT body->>\'environmentId\' AS environment FROM v2.goals WHERE scope_id=$1 AND goal_id=$2',
      [...goalKey(path)])).rows[0];
    if (row?.environment !== environmentId) return deny('workflow_environment_mismatch');
    const goal = workflowKey(environmentId, path);
    if (head.workflow_key && head.workflow_key !== goal) return deny('workflow_identity_mismatch');
    if (explicitRequest && await requestGoalClosed(sql, path, head)) return 'closed' as const;
    if (head.intake_digest) return undefined;
    if (intakeCancelled(head) || (head.workflow_phase && terminal(GoalStateSchema.parse(head.workflow_phase)))) return 'closed' as const;
    if (!head.workflow_key) await sql.query('UPDATE v2.goal_heads SET workflow_key=$3 WHERE scope_id=$1 AND goal_id=$2', [...goalKey(path), goal]);
    return { goal, sequence: head.sequence, notified: head.workflow_wake_sequence,
      preplanLineage: head.preplan_close_digest ? head.workflow_lineage : undefined };
  });
}
