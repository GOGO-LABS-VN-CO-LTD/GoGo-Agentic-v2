import type { Turn } from '../temporal/workflows/protocol.ts';
import { z } from 'zod';
import { canonicalDigest, canonicalize, sha256 } from '../contracts/digests.ts';
import { ActionIntentSchema, DeliveryAttemptSchema, QuestionSchema } from '../contracts/domain.ts';
import type { LifecycleRecord } from '../contracts/lifecycle.ts';
import { LifecycleRecordSchema } from '../contracts/lifecycle.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, EvidenceRefSchema, GoalPathSchema, id, revision, sameGoal, sameRun, SubjectSchema, text } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath } from '../contracts/scope.ts';
import { UsageInvocationSchema } from '../contracts/usage.ts';
import type { UsageSettlement } from '../contracts/usage.ts';
import { SafeQuestion } from '../context/assessment.ts';
import { Manifest, provenanceManifest, ScopedEvidence } from '../context/collection.ts';
import type { Collected, ContextCollector } from '../context/collection.ts';
import { snapshotFiles } from '../launcher/snapshot.ts';
import { deliverNext, goalKey, loadPlan, lockGoal, reasoningTrigger } from '../persistence/commands.ts';
import type { Commands } from '../persistence/commands.ts';
import type { ArtifactEncryption } from '../persistence/brain.ts';
import type { EffectReadout } from '../persistence/effects.ts';
import { transactionIO } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';
import { apiReserveMicros, reserveG3 } from '../persistence/benchmark.ts';
import { appendUsage } from '../persistence/usage.ts';
import { snapshotSpec } from '../launcher/snapshot.ts';
import { GRAPH_VERSION, Outcome, Scratch } from './graph.ts';
import { LaunchFailure } from '../contracts/cli.ts';
import { CliReceipt, hasTerminalReceipt } from './receipt.ts';
import { Role, ROUTES } from './routes.ts';
import type { ReasoningProvider } from './routes.ts';

export const LaunchArguments = z.strictObject({
  role: Role, snapshot: snapshotSpec, input: ScopedEvidence, evidence: z.array(ScopedEvidence).max(63),
  grantEpoch: revision, previous: EvidenceRefSchema.nullable(), critiqueRequestDigest: digest.optional(),
}).refine(args => new Set([args.input, ...args.evidence].map(item => canonicalDigest(item.ref))).size === args.evidence.length + 1,
  'ambiguous_reasoning_evidence')
  .refine(args => args.critiqueRequestDigest === undefined ? args.evidence.length <= 31 : (args.role === 'challenger' && args.previous === null),
    'invalid_critique_launch_binding');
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
      || Boolean(args.critiqueRequestDigest) !== (invocation.phase === 'critique') || invocation.agentRole !== args.role || invocation.route !== route.ledger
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
// Existing waits retain their original digest when question display rules change.
const HistoricalQuestion = z.strictObject({ kind: z.literal('question'), scratch: Scratch,
  reply: z.strictObject({ kind: z.literal('question'), citations: z.array(EvidenceRefSchema).min(1).max(32), question: QuestionSchema }),
});
export const StoredCheckpoint = Checkpoint.extend({ outcome: z.union([Outcome, HistoricalQuestion]) });
const billedUsdSchema = z.number().nonnegative().optional();
export const Observation = z.strictObject({ outcome: Outcome, receipt: CliReceipt, billedUsd: billedUsdSchema });
export type Observation = z.infer<typeof Observation>;
const CritiqueObservation = z.strictObject({ outcome: z.object({ kind: z.literal('critique'), output: z.json() }),
  receipt: CliReceipt, requestDigest: digest });
type CritiqueObservation = z.infer<typeof CritiqueObservation>;
const request = { purpose: 'command', action: 'read' } as const;
type ContentStage = 'observed' | 'checkpoint';
type Stage = 'prepared' | ContentStage | 'retryable' | 'readback';
export const ContentMetadata = z.strictObject({
  invocation: id, keyId: id, digest, inputs: z.array(ScopedEvidence).min(1).max(64),
  manifest: Manifest, decisionDigest: digest.optional(),
});

const Readback = z.strictObject({ receipt: CliReceipt, succeeded: z.boolean(), observationDigest: digest, billedUsd: billedUsdSchema });
const Envelope = z.strictObject({ keyId: id, digest, ciphertext: z.base64() });

function receiptBinding(path: GoalPath, sequence: number, invocation: string, digest: string) {
  return { scope: path.scope, brainId: 'reasoning-readback', reference: {
    evidenceId: canonicalDigest({ scope: path.scope, goalId: path.goalId, invocation }), revision: sequence, digest,
  } };
}

export async function writeReadback(sql: Sql, encryption: ArtifactEncryption, keyId: string, path: GoalPath,
  sequence: number, invocation: string, observation: unknown) {
  const { outcome, receipt, billedUsd } = z.object({ outcome: z.union([
    z.object({ kind: z.enum(['wait','question','handoff','complete']) }), CritiqueObservation.shape.outcome,
  ]), receipt: CliReceipt, billedUsd: billedUsdSchema }).parse(observation);
  const succeeded = outcome.kind === 'critique' ? outcome.output !== null : outcome.kind !== 'wait';
  const proof = Readback.parse({ receipt, succeeded,
    observationDigest: canonicalDigest(observation), ...(billedUsd !== undefined && { billedUsd }) });
  const bytes = Buffer.from(canonicalize(1, proof));
  const digest = sha256(bytes);
  const ciphertext = await transactionIO(() => encryption.seal(keyId, bytes, receiptBinding(path, sequence, invocation, digest)));
  await sql.query(`INSERT INTO v2.reasoning_turns (scope_id,goal_id,sequence,stage,invocation_id,body)
    VALUES ($1,$2,$3,'readback',$4,$5)`, [...goalKey(path), sequence, invocation,
    { keyId, digest, ciphertext: ciphertext.toString('base64') }]);
}

export function contentBinding(path: GoalPath, sequence: number, stage: ContentStage, invocation: string, digest: string, lineage: string) {
  return { scope: path.scope, brainId: 'reasoning-content', reference: {
    evidenceId: canonicalDigest({ scope: path.scope, goalId: path.goalId, stage, invocation, lineage }), revision: sequence, digest,
  } };
}

export async function originalOwnerQuestion(sql: Sql, path: GoalPath, control: LifecycleRecord, sequence: number) {
  while (control.kind === 'answer') {
    const ref = control.wait;
    if (ref.revision >= sequence) return deny('invalid_reasoning_origin');
    // Follow an accepted wait only through an exact checkpoint published by this Goal.
    const origin = (await sql.query(`SELECT origin.workflow_control FROM v2.outbox origin
      WHERE (origin.scope_id,origin.goal_id,origin.sequence)=($1,$2,$3)
      AND EXISTS (SELECT 1 FROM v2.outbox result WHERE (result.scope_id,result.goal_id)=($1,$2)
        AND result.sequence > origin.sequence AND result.sequence < $5
        AND result.workflow_control->>'kind'='reasoned' AND result.workflow_control->'checkpoint'=$4::jsonb)`,
    [...goalKey(path), ref.revision, ref, sequence])).rows[0];
    control = LifecycleRecordSchema.parse(origin?.workflow_control);
    sequence = ref.revision;
  }
  if (control.kind === 'resume') {
    // Bind to the most recent Owner start projected into reasoning on this Goal's lineage.
    // Starts issued during other phases (including while paused) do not replace that origin.
    const origin = (await sql.query(`SELECT o.workflow_control FROM v2.workflow_steps resumed
      JOIN v2.workflow_steps s USING (scope_id,goal_id,lineage)
      JOIN v2.outbox o ON (o.scope_id,o.goal_id,o.sequence)=(s.scope_id,s.goal_id,s.sequence)
      WHERE (resumed.scope_id,resumed.goal_id,resumed.sequence)=($1,$2,$3) AND resumed.phase='reasoning'
        AND s.sequence<resumed.sequence AND s.phase='reasoning' AND o.workflow_control->>'kind'='start_reasoning'
      ORDER BY s.sequence DESC LIMIT 1`, [...goalKey(path), sequence])).rows[0];
    control = LifecycleRecordSchema.parse(origin?.workflow_control);
  }
  if (control.kind !== 'start_reasoning') return deny('invalid_reasoning_origin');
  return control.question;
}

export class ReasoningStore {
  constructor(private readonly db: ConnectionBroker, readonly context: TenantContext, readonly collector: ContextCollector,
    private readonly encryption: ArtifactEncryption, private readonly keyId: string,
    private readonly commands: Pick<Commands, 'recordReasoningNotice'>) {}

  evidence<T>(path: GoalPath, args: LaunchArguments, stage: 'selection' | 'assembly' | 'export' | 'citation', signal: AbortSignal,
    consume: (evidence: readonly Collected[], signal: AbortSignal) => T | Promise<T>) {
    return this.collector.use(this.context, path, [args.input, ...args.evidence], stage, signal, (evidence, lifetime) => {
      snapshotFiles(args.snapshot, evidence);
      return consume(evidence, lifetime);
    });
  }

  async displayCheckpoint<T>(viewer: TenantContext, path: GoalPath, ref: EvidenceRef, signal: AbortSignal,
    display: (outcome: Outcome, citations: readonly Collected[], signal: AbortSignal) => T | Promise<T>) {
    return this.#withCheckpoint(viewer, path, ref, 'citation', signal, (record, evidence, lifetime) => {
      if (record.outcome.kind === 'question' && (!record.clarification || canonicalDigest(record.clarification.recipient)
          !== canonicalDigest(viewer.principal.subject))) return deny('unbound_context_question');
      if (record.outcome.kind === 'question' && record.outcome.reply.kind === 'question'
          && !SafeQuestion.safeParse(record.outcome.reply.question).success) return deny('unsafe_context_question');
      const cited = record.outcome.kind === 'wait' ? [] : record.outcome.reply.citations;
      const refs = new Set(cited.map(canonicalDigest));
      const items = evidence.slice(0, record.args.evidence.length + 1).filter(item => refs.has(canonicalDigest(item.ref)));
      if (items.length !== refs.size) return deny('unverified_reasoning_citation');
      return display(record.outcome, items, lifetime);
    });
  }

  reviewQuestion(viewer: TenantContext, path: GoalPath, ref: EvidenceRef) {
    return this.displayCheckpoint(viewer, path, ref, AbortSignal.timeout(3_000), outcome => {
      if (outcome.kind !== 'question' || outcome.reply.kind !== 'question') return deny('goal_question_unavailable');
      return outcome.reply.question;
    });
  }

  owner(path: GoalPath) {
    return this.db.run(this.context, request, async sql => {
      const row = (await sql.query('SELECT owner_actor,owner_id FROM v2.goals WHERE scope_id=$1 AND goal_id=$2',
        [...goalKey(path)])).rows[0];
      return SubjectSchema.parse({ actorId: row?.owner_actor, principalId: row?.owner_id });
    });
  }

  load(path: GoalPath, sequence: number, claimed = true, claim?: Turn) {
    return this.db.run(this.context, request, async sql => {
      const head = await this.#requireCurrent(sql, path, sequence, undefined, claimed, undefined, claim);
      const original = (await sql.query(`SELECT body FROM v2.reasoning_requests WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3`,
        [...goalKey(path), sequence])).rows[0];
      if (!original) return deny('approved_reasoning_request_unavailable');
      const first = parseTurn(original.body);
      const candidates = (await sql.query(`SELECT body,ordinal FROM v2.reasoning_retries WHERE scope_id=$1 AND goal_id=$2
        AND sequence=$3 ORDER BY ordinal`, [...goalKey(path), sequence])).rows;
      let turn = first;
      // The schema admits at most 19 replacements. Classify the final attempt even without one.
      for (let index = 0; index <= candidates.length; index++) {
        if (!await this.#read(sql, path, sequence, 'retryable', turn.invocation.invocationId)) break;
        // A pre-start retry has no observation. For an observed launch, even a legacy
        // retryable row must agree with the authenticated receipt under today's fence.
        const previous = await this.#recoveryReceipt(sql, path, sequence, turn.invocation.invocationId);
        if (previous ? !hasTerminalReceipt(previous.receipt) : await this.#attemptStart(sql, turn) === 'started') {
          return { kind: 'reconciliation_required' as const, attempt: turn.attempt.deliveryAttemptId, provider: ROUTES[turn.args.role].provider };
        }
        const candidate = candidates[index];
        if (!candidate) return null;
        const next = parseTurn(candidate.body);
        if (candidate.ordinal !== index + 1 || canonicalDigest(next.args) !== canonicalDigest(first.args)
            || next.invocation.invocationId === turn.invocation.invocationId
            || next.attempt.deliveryAttemptId === turn.attempt.deliveryAttemptId
            || next.intent.planDigest !== first.intent.planDigest
            || next.intent.path.planId !== first.intent.path.planId
            || next.intent.path.taskId !== first.intent.path.taskId
            || canonicalDigest(next.intent.approvedAction) !== canonicalDigest(first.intent.approvedAction)) {
          return deny('invalid_reasoning_retry');
        }
        turn = next;
      }
      if (!sameGoal(path, turn.intent.path) || turn.intent.expectedRevision !== sequence || turn.args.grantEpoch !== head.scope_epoch
          || (head.workflow_phase === 'executing' ? turn.intent.path.planId !== head.plan_id : turn.intent.path.planId === head.plan_id)) {
        return deny('stale_reasoning_request');
      }
      const { plan } = await loadPlan(sql, this.context, path, head, turn.intent.path.planId);
      const task = plan.tasks.find(item => item.path.taskId === turn.intent.path.taskId);
      if (!plan.pinnedModels.some(model => canonicalDigest(model) === canonicalDigest(turn.invocation.requested))
          || !task || task.repositoryId !== turn.args.snapshot.repositoryId || task.baseRevision !== turn.args.snapshot.commit
          || !turn.args.snapshot.files.every(file => task.allowedPaths.some(allowed => file.path === allowed
            || (allowed.endsWith('/') && file.path.startsWith(allowed))))) return deny('reasoning_outside_approved_plan');
      const row = (await sql.query(`SELECT o.workflow_control, g.body->>'objective' AS objective
        FROM v2.outbox o JOIN v2.goals g USING (scope_id,goal_id)
        WHERE o.scope_id=$1 AND o.goal_id=$2 AND o.sequence=$3`, [...goalKey(path), sequence])).rows[0];
      const objective = text.parse(row?.objective);
      const control = LifecycleRecordSchema.parse(row?.workflow_control);
      if (turn.args.previous || control.kind === 'answer') {
        if (control.kind !== 'answer' || !turn.args.previous || canonicalDigest(control.wait) !== canonicalDigest(turn.args.previous)) {
          return deny('reasoning_checkpoint_was_not_answered');
        }
        const answered = canonicalDigest(control.answer);
        if (![turn.args.input, ...turn.args.evidence].some(item => canonicalDigest(item.ref) === answered)) {
          return deny('reasoning_answer_evidence_unavailable');
        }
      }
      const question = head.workflow_phase === 'reasoning' ? await originalOwnerQuestion(sql, path, control, sequence) : undefined;
      // Keep prompt data outside the exact turn body used by reservation and the physical start fence.
      const ownerTask = { objective,
        ...(head.workflow_phase === 'executing' && { task: { title: task.title, dod: task.dod } }),
        ...(question !== undefined && { question }),
      };
      return { kind: 'ready' as const, turn, ownerTask, prePlan: head.workflow_phase === 'reasoning' };
    });
  }

  async authorizeStart(path: GoalPath, sequence: number, window: string, turn: TurnRequest,
    manifestDigest: string, nonce: string, { sql, head, attempt, invocation }: EffectReadout, claim?: Turn) {
    await this.#requireCurrent(sql, path, sequence, turn.args.grantEpoch, true, head, claim);
    if (canonicalDigest(invocation) !== canonicalDigest(turn.invocation) || canonicalDigest(attempt) !== canonicalDigest(turn.attempt)) {
      return deny('stale_reasoning_invocation');
    }
    const row = (await sql.query(`SELECT v2.lock_g2_window(w.window_id) AS expiry FROM v2.reasoning_turns t JOIN v2.reasoning_windows w
      ON (w.scope_id,w.window_id)=(t.scope_id,t.body->>'window')
      WHERE (t.scope_id,t.goal_id,t.sequence,t.stage,t.invocation_id)=($1,$2,$3,'prepared',$4)
        AND w.window_id=$5 AND t.body->>'turnDigest'=$6 AND t.body->>'manifestDigest'=$7
        AND t.body->>'containerNonce'=$9 AND clock_timestamp() >= w.starts_at AND clock_timestamp() < w.ends_at
        AND EXISTS (SELECT 1 FROM v2.reasoning_requests r
          WHERE (r.scope_id,r.goal_id,r.sequence)=(t.scope_id,t.goal_id,t.sequence) AND r.body=$8::jsonb
          UNION ALL SELECT 1 FROM v2.reasoning_retries r
          WHERE (r.scope_id,r.goal_id,r.sequence)=(t.scope_id,t.goal_id,t.sequence) AND r.body=$8::jsonb)`,
    [...goalKey(path), sequence, invocation.invocationId, window, canonicalDigest(turn), manifestDigest, turn, nonce])).rows[0];
    if (!row?.expiry) return deny('reasoning_window_unavailable');
    return { triggerRevision: sequence, prePlan: head.workflow_phase === 'reasoning', expiresAt: z.date().parse(row.expiry), ...(claim ? { turn: claim } : {}) };
  }

  reserve(path: GoalPath, sequence: number, window: string, turn: TurnRequest, containerNonce: string, manifestDigest: string, claim?: Turn) {
    return this.db.run(this.context, request, async sql => {
      await this.#requireCurrent(sql, path, sequence, turn.args.grantEpoch, true, undefined, claim);
      if (await this.#read(sql, path, sequence, 'prepared', turn.invocation.invocationId)) return deny('reasoning_reconciliation_required');
      const key = id.parse(window);
      const lane = (await sql.query('SELECT lane FROM v2.reasoning_windows WHERE scope_id=v2.selected_scope() AND window_id=$1',
        [key])).rows[0]?.lane;
      if (lane === 'g3' || turn.invocation.phase === 'critique' || turn.invocation.route === 'api') {
        if (turn.invocation.work.kind !== 'execution' || !sameGoal(path, turn.invocation.work.run)) {
          return deny('wrong_usage_parent');
        }
        const micros = turn.invocation.route === 'api' ? apiReserveMicros(turn.invocation) : 0;
        if (micros === null) return deny('invalid_g3_reservation_route');
        await reserveG3(sql, key, turn.invocation, micros);
      } else {
        const reserved = (await sql.query('SELECT v2.reserve_g2_cli($1) AS allowed', [key])).rows[0]?.allowed;
        if (reserved !== true) return false;
        await appendUsage(sql, { version: 1, kind: 'reservation', invocation: turn.invocation,
          recordedAt: new Date().toISOString(), recordId: canonicalDigest({ invocation: turn.invocation, kind: 'reservation' }) }, path);
      }
      if (turn.intent.state === 'recorded') {
        const { planId, taskId, executionRunId } = turn.intent.path;
        await sql.query(`INSERT INTO v2.action_intents
          (scope_id,goal_id,plan_id,task_id,run_id,action_id,invocation_id,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
        [...goalKey(path), planId, taskId, executionRunId, turn.intent.logicalActionId, turn.invocation.invocationId, turn.intent]);
      }
      await this.#write(sql, path, sequence, 'prepared', turn.invocation.invocationId, {
        containerNonce, window, manifestDigest, turnDigest: canonicalDigest(turn), attemptId: turn.attempt.deliveryAttemptId,
      });
      return true;
    }).catch((error: unknown) => {
      if (error instanceof Error && error.message === 'g3_window_exhausted') return false;
      throw error;
    });
  }

  notice(path: GoalPath, sequence: number, attempt: string, provider: ReasoningProvider, code: string, failure?: LaunchFailure, recoveryIncident?: string) {
    return this.commands.recordReasoningNotice(this.context, path, { sequence, attempt, provider, code, ...(failure ? { failure } : {}), ...(recoveryIncident ? { recoveryIncident } : {}) });
  }

  async pendingNoticeGoals(environmentId: string, after: string) {
    return this.db.run(this.context, { purpose: 'jobs', action: 'read' }, async sql => {
      const rows = await sql.query(`SELECT DISTINCT o.goal_id FROM v2.outbox o JOIN v2.goals g USING(scope_id,goal_id)
        WHERE o.scope_id=v2.selected_scope() AND g.body->>'environmentId'=$1 AND o.goal_id>$2
        AND o.delivery_channel='reasoning-notice' AND o.delivered_at IS NULL ORDER BY o.goal_id LIMIT 32`,
      [environmentId, after]);
      return rows.rows.map(row => GoalPathSchema.parse({ scope: this.context.principal.scope, goalId: row.goal_id }));
    });
  }

  async deliverNotice(path: GoalPath, send: (event: {
    eventId: string; path: GoalPath; provider: ReasoningProvider; code: string; attempt: string; failure: LaunchFailure | null;
  }) => Promise<void>) {
    return deliverNext(this.db, this.context, path, async event => {
      const notice = await this.db.run(this.context, { purpose: 'jobs', action: 'read' }, async sql => {
        const result = await sql.query(`SELECT provider,code,attempt,failure FROM v2.reasoning_notices
          WHERE scope_id=$1 AND goal_id=$2 AND event_id=$3`, [...goalKey(path), event.eventId]);
        return z.object({ provider: z.enum(['codex','claude','openrouter']), code: id, attempt: id, failure: LaunchFailure.nullable() }).parse(result.rows[0]);
      });
      await send({ ...notice, path, eventId: event.eventId });
    }, 'reasoning-notice');
  }

  observe(path: GoalPath, sequence: number, turn: TurnRequest, observation: Observation,
    manifest: z.infer<typeof Manifest>, search: readonly ScopedEvidence[] = [], claim?: Turn) {
    const record = Observation.parse(observation);
    return this.db.run(this.context, request, async sql => {
      await lockGoal(sql, path, 'metadata');
      await this.#requireHolder(sql, path, sequence, claim?.generation ?? null);
      await this.#writeContent(sql, path, sequence, 'observed', turn.invocation.invocationId, record,
        [turn.args.input, ...turn.args.evidence, ...search], manifest);
      await writeReadback(sql, this.encryption, this.keyId, path, sequence, turn.invocation.invocationId, record);
    });
  }

  observeCritique(path: GoalPath, turn: TurnRequest, observation: CritiqueObservation, manifest: z.infer<typeof Manifest>, claim?: Turn) {
    const record = CritiqueObservation.parse(observation);
    const sequence = turn.intent.expectedRevision;
    return this.db.run(this.context, request, async sql => {
      await lockGoal(sql, path, 'metadata');
      await this.#requireHolder(sql, path, sequence, claim?.generation ?? null);
      await this.#writeContent(sql, path, sequence, 'observed', turn.invocation.invocationId, record,
        [turn.args.input, ...turn.args.evidence], manifest);
      await writeReadback(sql, this.encryption, this.keyId, path, sequence, turn.invocation.invocationId, record);
    });
  }

  async confirmedCritique(path: GoalPath, turn: TurnRequest, signal: AbortSignal) {
    const sequence = turn.intent.expectedRevision;
    const { path: attemptPath, logicalActionId, deliveryAttemptId } = turn.attempt;
    const saved = await this.db.run(this.context, request, async sql => {
      const latest = (await sql.query(`SELECT r.status,r.evidence_id,r.evidence_revision,r.evidence_digest FROM v2.effect_receipts r
        JOIN v2.delivery_attempts a USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
        WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id,a.invocation_id)=($1,$2,$3,$4,$5,$6,$7,$8)
        AND a.started_at IS NOT NULL ORDER BY r.sequence DESC LIMIT 1`,
      [...goalKey(path), attemptPath.planId, attemptPath.taskId, attemptPath.executionRunId, logicalActionId, deliveryAttemptId,
        turn.invocation.invocationId])).rows[0];
      if (latest?.status !== 'confirmed') return null;
      return { receipt: EvidenceRefSchema.parse({ evidenceId: latest.evidence_id, revision: Number(latest.evidence_revision),
        digest: latest.evidence_digest }),
      metadata: await this.#read(sql, path, sequence, 'observed', turn.invocation.invocationId) };
    });
    if (!saved) return null;
    return this.#withContent(this.context, path, sequence, 'observed', saved.metadata, 'citation', signal, raw => {
      const observed = CritiqueObservation.parse(raw);
      if (observed.requestDigest !== turn.args.critiqueRequestDigest || canonicalDigest(observed) !== saved.receipt.digest) {
        return deny('critique_readback_mismatch');
      }
      const session = observed.receipt.raw;
      if (session.source !== 'claude_result') return deny('critique_readback_mismatch');
      return { kind: 'confirmed' as const, output: observed.outcome.output, receipt: {
        requestDigest: observed.requestDigest, outputDigest: canonicalDigest(observed.outcome.output), sessionId: session.eventId, invocationId: turn.invocation.invocationId,
        receipt: saved.receipt, usage: observed.receipt,
      } };
    });
  }

  async releaseCritiqueLease(path: GoalPath, turn: TurnRequest) {
    if (!turn.args.critiqueRequestDigest) return deny('critique_lease_binding_mismatch');
    await this.db.run(this.context, request, async sql => {
      await lockGoal(sql, path);
      const { path: run, logicalActionId, deliveryAttemptId } = turn.attempt;
      const result = await sql.query(`UPDATE v2.leases l SET state='released',body=jsonb_set(l.body,'{state}','"released"')
        FROM v2.delivery_attempts a WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id,a.invocation_id)=
          ($1,$2,$3,$4,$5,$6,$7,$8) AND a.started_at IS NOT NULL
        AND (l.scope_id,l.goal_id,l.plan_id,l.task_id,l.run_id,l.lease_id,l.epoch)=
          (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.lease_id,a.lease_epoch) AND l.state IN ('held','released')
        AND (SELECT status FROM v2.effect_receipts r
          WHERE (r.scope_id,r.goal_id,r.plan_id,r.task_id,r.run_id,r.action_id,r.attempt_id)=
            (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id)
          ORDER BY r.sequence DESC LIMIT 1)='confirmed'`,
      [...goalKey(path), run.planId, run.taskId, run.executionRunId, logicalActionId, deliveryAttemptId, turn.invocation.invocationId]);
      if (result.rowCount !== 1) return deny('critique_lease_binding_mismatch');
    });
  }

  retryable(path: GoalPath, sequence: number, turn: TurnRequest, claim?: Turn) {
    return this.db.run(this.context, request, async sql => {
      await lockGoal(sql, path, 'metadata');
      await this.#requireHolder(sql, path, sequence, claim?.generation ?? null);
      await this.#write(sql, path, sequence, 'retryable', turn.invocation.invocationId, {});
    });
  }

  hasPreparation(path: GoalPath, sequence: number, turn: TurnRequest) {
    return this.db.run(this.context, request, async sql => Boolean(
      await this.#read(sql, path, sequence, 'prepared', turn.invocation.invocationId)));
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

  checkpoint(checkpoint: Checkpoint, manifest: z.infer<typeof Manifest>, claim?: Turn): Promise<EvidenceRef> {
    const record = Checkpoint.parse(checkpoint);
    const ref = checkpointRef(record);
    return this.db.run(this.context, request, async sql => {
      await this.#requireCurrent(sql, record.path, record.sequence, record.args.grantEpoch, true, undefined, claim);
      await this.#writeContent(sql, record.path, record.sequence, 'checkpoint', record.invocation, record,
        [record.args.input, ...record.args.evidence, ...(record.clarification?.search ?? [])], manifest);
      return ref;
    });
  }

  readCheckpoint(path: GoalPath, ref: EvidenceRef, signal: AbortSignal, stage: 'citation' | 'export' = 'citation') {
    return this.#withCheckpoint(this.context, path, ref, stage, signal, record => record);
  }

  async #withCheckpoint<T>(context: TenantContext, path: GoalPath, ref: EvidenceRef, stage: 'citation' | 'export',
    signal: AbortSignal, consume: (record: Checkpoint, evidence: readonly Collected[], signal: AbortSignal) => T | Promise<T>) {
    requireContext(context, path.scope, context.scopeEpoch);
    const sequence = EvidenceRefSchema.parse(ref).revision;
    const metadata = await this.db.run(context, request, async sql => {
      const source = (await sql.query(`SELECT 1 FROM v2.outbox WHERE scope_id=$1 AND goal_id=$2 AND sequence>$3
        AND workflow_control->>'kind'='reasoned' AND workflow_control->'checkpoint'=$4::jsonb`,
      [...goalKey(path), sequence, ref])).rowCount;
      if (source !== 1) return deny('reasoning_checkpoint_unavailable');
      return this.#read(sql, path, sequence, 'checkpoint');
    });
    return this.#withContent(context, path, sequence, 'checkpoint', metadata, stage, signal, (content, evidence, lifetime) => {
      const record = StoredCheckpoint.parse(content);
      if (!sameGoal(record.path, path) || canonicalDigest(checkpointRef(record)) !== canonicalDigest(ref)) {
        return deny('reasoning_checkpoint_unavailable');
      }
      return consume(record, evidence, lifetime);
    });
  }

  async attemptStart(turn: TurnRequest) {
    return this.db.run(this.context, { purpose: 'dispatch', action: 'read' }, async sql => {
      await lockGoal(sql, turn.attempt.path);
      return this.#attemptStart(sql, turn);
    });
  }

  async verifyMissingAttempt(path: GoalPath, turn: TurnRequest) {
    if (!sameGoal(path, turn.attempt.path)) return deny('reasoning_attempt_unavailable');
    return this.db.run(this.context, { purpose: 'dispatch', action: 'read' }, async sql => {
      const head = await lockGoal(sql, path);
      const held = head.workflow_fenced || head.recovery_readback
        || (['paused', 'cancelling'].includes(head.workflow_phase ?? '') && !head.admission_open);
      if (!held || await this.#attemptStart(sql, turn) !== 'missing') return deny('reasoning_attempt_unavailable');
    });
  }

  markReconciledAbsence(path: GoalPath, turn: TurnRequest, proof: EvidenceRef) {
    return this.db.run(this.context, request, async sql => {
      const head = await lockGoal(sql, path);
      if (!sameGoal(path, turn.attempt.path) || !(head.workflow_fenced || head.recovery_readback
          || (['paused', 'cancelling'].includes(head.workflow_phase ?? '') && !head.admission_open))) {
        return deny('reasoning_attempt_unavailable');
      }
      const sequence = turn.intent.expectedRevision;
      const invocation = turn.invocation.invocationId;
      const prepared = z.object({ turnDigest: digest }).parse(await this.#read(sql, path, sequence, 'prepared', invocation));
      if (prepared.turnDigest !== canonicalDigest(turn)) return deny('reasoning_attempt_unavailable');
      await sql.query(`INSERT INTO v2.reasoning_turns (scope_id,goal_id,sequence,stage,invocation_id,body)
        VALUES ($1,$2,$3,'retryable',$4,$5) ON CONFLICT DO NOTHING`,
      [...goalKey(path), sequence, invocation, { proof: EvidenceRefSchema.parse(proof) }]);
    });
  }

  async #attemptStart(sql: Sql, turn: TurnRequest): Promise<'missing' | 'pending' | 'started'> {
    const { path, logicalActionId, deliveryAttemptId } = turn.attempt;
    const row = (await sql.query(`SELECT started_at IS NOT NULL AS started, invocation_id, body FROM v2.delivery_attempts
      WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)=($1,$2,$3,$4,$5,$6,$7)`,
    [...goalKey(path), path.planId, path.taskId, path.executionRunId, logicalActionId, deliveryAttemptId])).rows[0];
    if (!row) return 'missing';
    if (row.invocation_id !== turn.invocation.invocationId || canonicalDigest(row.body) !== canonicalDigest(turn.attempt)) return deny('reasoning_attempt_unavailable');
    return z.boolean().parse(row.started) ? 'started' : 'pending';
  }

  readRecoveryReceipt(path: GoalPath, sequence: number, invocation: string) {
    return this.db.run(this.context, request, sql => this.#recoveryReceipt(sql, path, sequence, invocation));
  }

  async #recoveryReceipt(sql: Sql, path: GoalPath, sequence: number, invocation: string) {
    const raw = await this.#read(sql, path, sequence, 'readback', invocation);
    if (raw === undefined) return null;
    const envelope = Envelope.parse(raw);
    const bytes = await transactionIO(() => this.encryption.open(envelope.keyId, Buffer.from(envelope.ciphertext, 'base64'),
      receiptBinding(path, sequence, invocation, envelope.digest)));
    if (sha256(bytes) !== envelope.digest) return deny('reasoning_readback_invalid');
    return Readback.parse(JSON.parse(bytes.toString('utf8')));
  }

  async readObserved(path: GoalPath, turn: TurnRequest) {
    const sequence = turn.intent.expectedRevision;
    const metadata = await this.db.run(this.context, request, sql =>
      this.#read(sql, path, sequence, 'observed', turn.invocation.invocationId));
    return metadata === undefined ? null : this.#withContent(this.context, path, sequence, 'observed',
      metadata, 'citation', AbortSignal.timeout(5_000), value => Observation.parse(value));
  }

  async #requireCurrent(sql: Sql, path: GoalPath, sequence: number, grantEpoch?: number, claimed = true,
    locked?: Awaited<ReturnType<typeof lockGoal>>, claim?: Turn) {
    requireContext(this.context, path.scope, this.context.scopeEpoch);
    const head = locked ?? await lockGoal(sql, path);
    const trigger = await reasoningTrigger(sql, path, sequence, head);
    if (!trigger || (claim && (claim.trigger.sequence !== sequence || claim.trigger.token !== trigger.token)) || (head.workflow_phase === 'executing' && !head.admission_open)
        || (grantEpoch !== undefined && head.scope_epoch !== grantEpoch)) return deny('stale_reasoning_turn');
    if (claimed) await this.#requireHolder(sql, path, sequence, claim?.generation ?? null);
    return head;
  }

  async #requireHolder(sql: Sql, path: GoalPath, sequence: number, generation: number | null) {
    const row = await sql.query(`SELECT 1 FROM v2.reasoning_segments WHERE scope_id=$1 AND goal_id=$2
      AND sequence=$3 AND status='running' AND claim_generation IS NOT DISTINCT FROM $4::bigint`,
    [...goalKey(path), sequence, generation]);
    if (row.rowCount !== 1) return deny('stale_reasoning_claim');
  }

  async #read(sql: Sql, path: GoalPath, sequence: number, stage: Stage, invocation?: string) {
    const row = await sql.query(`SELECT body FROM v2.reasoning_turns
      WHERE scope_id=$1 AND goal_id=$2 AND sequence=$3 AND stage=$4 AND ($5::text IS NULL OR invocation_id=$5)`,
    [...goalKey(path), sequence, stage, invocation ?? null]);
    return row.rows[0]?.body;
  }

  async #write(sql: Sql, path: GoalPath, sequence: number, stage: Stage, invocation: string, body: object) {
    await sql.query(`INSERT INTO v2.reasoning_turns (scope_id,goal_id,sequence,stage,invocation_id,body) VALUES ($1,$2,$3,$4,$5,$6)`,
      [...goalKey(path), sequence, stage, invocation, body]);
  }

  async #writeContent(sql: Sql, path: GoalPath, sequence: number, stage: ContentStage, invocation: string,
    body: object, inputs: ScopedEvidence[], manifest: z.infer<typeof Manifest>) {
    const lineage = canonicalDigest({ inputs, manifest });
    const plaintext = Buffer.from(canonicalize(1, body));
    const digest = sha256(plaintext);
    const binding = contentBinding(path, sequence, stage, invocation, digest, lineage);
    const ciphertext = await transactionIO(() => this.encryption.seal(this.keyId, plaintext, binding));
    await this.#write(sql, path, sequence, stage, invocation, ContentMetadata.parse({ invocation, keyId: this.keyId, digest, inputs, manifest }));
    await sql.query(`INSERT INTO v2.reasoning_content VALUES ($1,$2,$3,$4,$5,$6)`,
      [...goalKey(path), sequence, stage, invocation, ciphertext]);
  }

  async #withContent<T>(context: TenantContext, path: GoalPath, sequence: number, stage: ContentStage,
    metadata: unknown, use: 'citation' | 'export', signal: AbortSignal,
    consume: (value: unknown, evidence: readonly Collected[], signal: AbortSignal) => T | Promise<T>) {
    const parsed = ContentMetadata.safeParse(metadata);
    if (!parsed.success) return deny('reasoning_content_unavailable');
    const { inputs, manifest, invocation, keyId, digest, decisionDigest } = parsed.data;
    const lineage = canonicalDigest({ inputs, manifest, ...(decisionDigest ? { decisionDigest } : {}) });
    return this.collector.use(context, path, inputs, use, signal, async (evidence, lifetime, sql) => {
      if (!sql) return deny('reasoning_evidence_changed');
      const current = provenanceManifest(evidence);
      const primary = decisionDigest ? current.slice(0, manifest.length) : current;
      if (canonicalDigest(primary) !== canonicalDigest(manifest)
          || (decisionDigest && canonicalDigest(current.slice(manifest.length)) !== decisionDigest)) return deny('reasoning_evidence_changed');
      const row = (await sql.query(`SELECT ciphertext FROM v2.reasoning_content
        WHERE (scope_id,goal_id,sequence,stage,invocation_id)=($1,$2,$3,$4,$5)`,
      [...goalKey(path), sequence, stage, invocation])).rows[0];
      if (!Buffer.isBuffer(row?.ciphertext)) return deny('reasoning_content_unavailable');
      const bytes = await this.encryption.open(keyId, row.ciphertext, contentBinding(path, sequence, stage, invocation, digest, lineage));
      lifetime.throwIfAborted();
      if (sha256(bytes) !== digest) return deny('reasoning_content_unavailable');
      const value: unknown = JSON.parse(bytes.toString('utf8'));
      return consume(value, evidence, lifetime);
    });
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
