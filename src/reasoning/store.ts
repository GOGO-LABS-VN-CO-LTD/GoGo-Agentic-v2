import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { ActionIntentSchema, DeliveryAttemptSchema } from '../contracts/domain.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, EvidenceRefSchema, GoalPathSchema, id, revision, sameGoal, sameRun, SubjectSchema } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath } from '../contracts/scope.ts';
import { UsageInvocationSchema } from '../contracts/usage.ts';
import type { UsageSettlement } from '../contracts/usage.ts';
import { Manifest, provenanceManifest, ScopedEvidence } from '../context/collection.ts';
import type { Collected, ContextCollector } from '../context/collection.ts';
import { snapshotFiles } from '../launcher/snapshot.ts';
import { goalKey, loadPlan, lockGoal } from '../persistence/commands.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';
import { appendUsage } from '../persistence/usage.ts';
import { snapshotSpec } from '../launcher/snapshot.ts';
import { GRAPH_VERSION, Outcome } from './graph.ts';
import { CliReceipt } from './receipt.ts';
import { Role, ROUTES } from './routes.ts';

export const LaunchArguments = z.strictObject({
  role: Role, snapshot: snapshotSpec, input: ScopedEvidence, evidence: z.array(ScopedEvidence).max(31),
  grantEpoch: revision, previous: EvidenceRefSchema.nullable(),
}).refine(args => new Set([args.input, ...args.evidence].map(item => canonicalDigest(item.ref))).size === args.evidence.length + 1,
  'ambiguous_reasoning_evidence');
export type LaunchArguments = z.infer<typeof LaunchArguments>;
const TurnRequest = z.strictObject({
  args: LaunchArguments, intent: ActionIntentSchema, attempt: DeliveryAttemptSchema,
  invocation: UsageInvocationSchema,
}).superRefine(({ args, intent, attempt, invocation }, ctx) => {
  const route = ROUTES[args.role];
  const { work, requested } = invocation;
  if (intent.approvedAction.argumentsDigest !== canonicalDigest(args) || intent.approvedAction.capability.action !== 'read'
      || intent.approvedAction.tool === null || !sameRun(intent.path, attempt.path) || attempt.logicalActionId !== intent.logicalActionId
      || work.kind !== 'execution' || !sameRun(work.run, intent.path) || work.deliveryAttemptId !== attempt.deliveryAttemptId
      || invocation.agentRole !== args.role || invocation.route !== route.ledger
      || requested.provider !== route.provider || requested.model !== route.model || requested.family !== route.family) {
    ctx.addIssue({ code: 'custom', message: 'invalid_reasoning_turn_binding' });
  }
});
export const parseTurn = (input: unknown) => TurnRequest.parse(input);
export type TurnRequest = z.infer<typeof TurnRequest>;

export const Checkpoint = z.strictObject({
  version: z.literal(1), graph: z.literal(GRAPH_VERSION), path: GoalPathSchema, sequence: revision,
  args: LaunchArguments, invocation: id, outcome: Outcome, receipt: CliReceipt.nullable(),
  manifest: Manifest.optional(),
  clarification: z.strictObject({ recipient: SubjectSchema, search: z.array(ScopedEvidence).min(1).max(32), manifestDigest: digest }).optional(),
});
export type Checkpoint = z.infer<typeof Checkpoint>;
export const Observation = z.strictObject({ outcome: Outcome, receipt: CliReceipt });
export type Observation = z.infer<typeof Observation>;
const request = { purpose: 'command', action: 'read' } as const;
type Stage = 'prepared' | 'observed' | 'checkpoint';

export class ReasoningStore {
  constructor(private readonly db: ConnectionBroker, readonly context: TenantContext, readonly collector: ContextCollector) {}

  evidence<T>(path: GoalPath, args: LaunchArguments, stage: 'selection' | 'assembly' | 'export' | 'citation', signal: AbortSignal,
    consume: (evidence: readonly Collected[], signal: AbortSignal) => T | Promise<T>) {
    return this.collector.use(this.context, path, [args.input, ...args.evidence], stage, signal, (evidence, lifetime) => {
      snapshotFiles(args.snapshot, evidence);
      return consume(evidence, lifetime);
    });
  }

  async displayCheckpoint<T>(viewer: TenantContext, path: GoalPath, ref: EvidenceRef, signal: AbortSignal,
    display: (outcome: Outcome, citations: readonly Collected[], signal: AbortSignal) => T | Promise<T>) {
    const record = await this.#readCheckpoint(path, ref, viewer);
    if (record.outcome.kind === 'question' && (!record.clarification || canonicalDigest(record.clarification.recipient)
        !== canonicalDigest(viewer.principal.subject))) return deny('unbound_context_question');
    const cited = record.outcome.kind === 'wait' ? [] : record.outcome.reply.citations;
    const refs = new Set(cited.map(canonicalDigest));
    const items = [record.args.input, ...record.args.evidence].filter(item => refs.has(canonicalDigest(item.ref)));
    if (items.length !== refs.size) return deny('unverified_reasoning_citation');
    // Recheck all sources that conditioned the output, including the prior-decision search.
    const count = record.args.evidence.length + 1;
    return this.collector.use(viewer, path, [record.args.input, ...record.args.evidence, ...(record.clarification?.search ?? [])],
      'citation', signal, (evidence, lifetime) => {
        const current = evidence.slice(0, count);
        if (!record.manifest || canonicalDigest(provenanceManifest(current)) !== canonicalDigest(record.manifest)
          || (record.clarification && canonicalDigest(provenanceManifest(evidence.slice(count))) !== record.clarification.manifestDigest)) {
          return deny('reasoning_evidence_changed');
        }
        return display(record.outcome, current.filter(item => refs.has(canonicalDigest(item.ref))), lifetime);
      });
  }

  owner(path: GoalPath) {
    return this.db.run(this.context, request, async sql => {
      const row = (await sql.query('SELECT owner_actor,owner_id FROM v2.goals WHERE scope_id=$1 AND goal_id=$2',
        [...goalKey(path)])).rows[0];
      return SubjectSchema.parse({ actorId: row?.owner_actor, principalId: row?.owner_id });
    });
  }

  load(path: GoalPath, sequence: number) {
    return this.db.run(this.context, request, async sql => {
      const head = await this.#requireCurrent(sql, path, sequence);
      const row = (await sql.query(`SELECT body FROM v2.reasoning_requests WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`,
        [...goalKey(path), sequence])).rows[0];
      if (!row) return deny('approved_reasoning_request_unavailable');
      const turn = parseTurn(row.body);
      if (!sameGoal(path, turn.intent.path) || turn.intent.expectedRevision !== sequence || turn.args.grantEpoch !== head.scope_epoch
          || turn.intent.path.planId !== head.plan_id) return deny('stale_reasoning_request');
      const { plan } = await loadPlan(sql, this.context, path, head);
      const task = plan.tasks.find(item => item.path.taskId === turn.intent.path.taskId);
      if (!plan.pinnedModels.some(model => canonicalDigest(model) === canonicalDigest(turn.invocation.requested))
          || !task || task.repositoryId !== turn.args.snapshot.repositoryId || task.baseRevision !== turn.args.snapshot.commit
          || !turn.args.snapshot.files.every(file => task.allowedPaths.some(allowed => file.path === allowed
            || (allowed.endsWith('/') && file.path.startsWith(allowed))))) return deny('reasoning_outside_approved_plan');
      if (turn.args.previous) {
        const answer = (await sql.query(`SELECT workflow_control FROM v2.outbox
          WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`, [...goalKey(path), sequence])).rows[0]?.workflow_control;
        const accepted = z.object({ kind: z.literal('answer'), wait: EvidenceRefSchema, answer: EvidenceRefSchema }).safeParse(answer);
        if (!accepted.success || canonicalDigest(accepted.data.wait) !== canonicalDigest(turn.args.previous)) {
          return deny('reasoning_checkpoint_was_not_answered');
        }
        const answered = canonicalDigest(accepted.data.answer);
        if (![turn.args.input, ...turn.args.evidence].some(item => canonicalDigest(item.ref) === answered)) {
          return deny('reasoning_answer_evidence_unavailable');
        }
      }
      return turn;
    });
  }

  reserve(path: GoalPath, sequence: number, window: string, turn: TurnRequest, containerNonce: string) {
    return this.db.run(this.context, request, async sql => {
      await this.#requireCurrent(sql, path, sequence, turn.args.grantEpoch);
      if (await this.#read(sql, path, sequence, 'prepared')) return deny('reasoning_reconciliation_required');
      const reserved = (await sql.query('SELECT v2.reserve_g2_cli($1) AS allowed', [id.parse(window)])).rows[0]?.allowed;
      if (reserved !== true) return false;
      await appendUsage(sql, { version: 1, kind: 'reservation', invocation: turn.invocation,
        recordedAt: new Date().toISOString(), recordId: canonicalDigest({ invocation: turn.invocation, kind: 'reservation' }) }, path);
      if (turn.intent.state === 'recorded') {
        const { planId, taskId, executionRunId } = turn.intent.path;
        await sql.query(`INSERT INTO v2.action_intents
          (scope_id,goal_id,plan_id,task_id,run_id,action_id,invocation_id,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
        [...goalKey(path), planId, taskId, executionRunId, turn.intent.logicalActionId, turn.invocation.invocationId, turn.intent]);
      }
      await this.#write(sql, path, sequence, 'prepared', { containerNonce, invocation: turn.invocation.invocationId,
        attempt: turn.attempt, intent: turn.intent });
      return true;
    });
  }

  notice(path: GoalPath, sequence: number, attempt: string, provider: 'codex' | 'claude', code: string) {
    return this.db.run(this.context, request, async sql => {
      const result = await sql.query(`INSERT INTO v2.reasoning_notices (scope_id,goal_id,sequence,attempt,provider,code)
        VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, [...goalKey(path), sequence, id.parse(attempt), provider, id.parse(code)]);
      return result.rowCount === 1;
    });
  }

  observe(path: GoalPath, sequence: number, observation: Observation) {
    return this.db.run(this.context, request, sql => this.#write(sql, path, sequence, 'observed', Observation.parse(observation)));
  }

  settle(path: GoalPath, record: UsageSettlement) {
    return this.db.run(this.context, request, sql => appendUsage(sql, record, path));
  }

  settleAfterReadback(path: GoalPath, record: UsageSettlement) {
    return this.db.run(this.context, request, async sql => {
      const existing = await sql.query(`SELECT 1 FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id=$2
        AND kind='settlement'`, [goalKey(path)[0], record.invocation.invocationId]);
      // Any existing settlement is immutable. Provider corrections use the G1
      // reconciliation/adjustment path with independent source evidence.
      if (existing.rowCount === 0) await appendUsage(sql, record, path);
    });
  }

  checkpoint(checkpoint: Checkpoint): Promise<EvidenceRef> {
    const record = Checkpoint.parse(checkpoint);
    const ref = checkpointRef(record);
    return this.db.run(this.context, request, async sql => {
      await this.#requireCurrent(sql, record.path, record.sequence, record.args.grantEpoch);
      await this.#write(sql, record.path, record.sequence, 'checkpoint', record);
      return ref;
    });
  }

  readCheckpoint(path: GoalPath, ref: EvidenceRef) {
    return this.#readCheckpoint(path, ref, this.context);
  }

  async #readCheckpoint(path: GoalPath, ref: EvidenceRef, context: TenantContext) {
    requireContext(context, path.scope, context.scopeEpoch);
    return this.db.run(context, request, async sql => {
      const sequence = EvidenceRefSchema.parse(ref).revision;
      const record = Checkpoint.safeParse(await this.#read(sql, path, sequence, 'checkpoint'));
      const source = (await sql.query(`SELECT 1 FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND sequence>$3
        AND workflow_control->>'kind'='reasoned' AND workflow_control->'checkpoint'=$4::jsonb`,
      [...goalKey(path), sequence, ref])).rowCount;
      if (source !== 1 || !record.success || !sameGoal(record.data.path, path)
          || canonicalDigest(checkpointRef(record.data)) !== canonicalDigest(ref)) return deny('reasoning_checkpoint_unavailable');
      return record.data;
    });
  }

  async readAttemptStarted(turn: TurnRequest): Promise<boolean> {
    return this.db.run(this.context, { purpose: 'dispatch', action: 'read' }, async sql => {
      const { path, logicalActionId, deliveryAttemptId } = turn.attempt;
      const row = (await sql.query(`SELECT started_at IS NOT NULL AS started, body FROM v2.delivery_attempts
        WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)=($1,$2,$3,$4,$5,$6,$7)`,
      [...goalKey(path), path.planId, path.taskId, path.executionRunId, logicalActionId, deliveryAttemptId])).rows[0];
      if (!row || canonicalDigest(row.body) !== canonicalDigest(turn.attempt)) return deny('reasoning_attempt_unavailable');
      return z.boolean().parse(row.started);
    });
  }

  readObserved(path: GoalPath, sequence: number) {
    return this.db.run(this.context, request, async sql => {
      const row = await this.#read(sql, path, sequence, 'observed');
      return row === undefined ? null : Observation.parse(row);
    });
  }

  async #requireCurrent(sql: Sql, path: GoalPath, sequence: number, grantEpoch?: number) {
    requireContext(this.context, path.scope, this.context.scopeEpoch);
    const head = await lockGoal(sql, path);
    if (head.workflow_fenced || head.workflow_phase !== 'executing' || !head.admission_open || head.sequence !== sequence
        || head.workflow_sequence !== sequence || (grantEpoch !== undefined && head.scope_epoch !== grantEpoch)) {
      return deny('stale_reasoning_turn');
    }
    const row = await sql.query(`SELECT 1 FROM v2.reasoning_segments WHERE scope_id=$1 AND goal_id=$2
      AND sequence=$3 AND status='running'`, [...goalKey(path), sequence]);
    if (row.rowCount !== 1) return deny('stale_reasoning_claim');
    return head;
  }

  async #read(sql: Sql, path: GoalPath, sequence: number, stage: Stage) {
    const row = await sql.query('SELECT body FROM v2.reasoning_turns WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3 AND stage=$4',
      [...goalKey(path), sequence, stage]);
    return row.rows[0]?.body;
  }

  async #write(sql: Sql, path: GoalPath, sequence: number, stage: Stage, body: object) {
    await sql.query('INSERT INTO v2.reasoning_turns (scope_id,goal_id,sequence,stage,body) VALUES ($1,$2,$3,$4,$5)',
      [...goalKey(path), sequence, stage, body]);
  }
}

export function checkpointRef(record: Checkpoint): EvidenceRef {
  return { evidenceId: canonicalDigest({ path: record.path, sequence: record.sequence, kind: 'reasoning' }),
    revision: record.sequence, digest: canonicalDigest(record) };
}

export function nextScratch(previous: Checkpoint | null, turn: TurnRequest) {
  if (!previous) {
    if (turn.args.role !== 'supervisor' && turn.args.role !== 'investigator') return deny('reasoning_checkpoint_required');
    return { corrections: 0, objection: null, preceding: null };
  }
  if (previous.args.grantEpoch !== turn.args.grantEpoch || previous.sequence >= turn.intent.expectedRevision
      || previous.path.goalId !== turn.intent.path.goalId || !sameGoal(previous.path, turn.intent.path)
      || (previous.outcome.kind === 'handoff' ? previous.outcome.next !== turn.args.role
        : previous.outcome.kind !== 'question' || previous.args.role !== turn.args.role)) return deny('stale_reasoning_checkpoint');
  return { ...previous.outcome.scratch, preceding: checkpointRef(previous) };
}
