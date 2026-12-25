import type { Turn } from '../temporal/workflows/protocol.ts';
import { z } from 'zod';
import { canonicalDigest, canonicalize, planDigest, sha256 } from '../contracts/digests.ts';
import { ActionIntentSchema, DeliveryAttemptSchema } from '../contracts/domain.ts';
import type { LifecycleRecord } from '../contracts/lifecycle.ts';
import { LifecycleRecordSchema } from '../contracts/lifecycle.ts';
import { requireContext } from '../contracts/identity.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, EvidenceRefSchema, GoalPathSchema, id, sameGoal, sameRun, SubjectSchema, text } from '../contracts/scope.ts';
import type { EvidenceRef, GoalPath, PlanPath } from '../contracts/scope.ts';
import { UsageInvocationSchema } from '../contracts/usage.ts';
import type { UsageInvocation, UsageSettlement } from '../contracts/usage.ts';
import { SafeQuestion } from '../context/assessment.ts';
import { Manifest, provenanceManifest, ScopedEvidence } from '../context/collection.ts';
import type { Collected, ContextCollector } from '../context/collection.ts';
import { snapshotFiles } from '../launcher/snapshot.ts';
import { deliverNext, goalKey, loadPlan, lockGoal, reasoningTrigger } from '../persistence/commands.ts';
import type { Commands } from '../persistence/commands.ts';
import type { ArtifactEncryption } from '../persistence/brain.ts';
import type { EffectReadout } from '../persistence/effects.ts';
import { requireEnabledSkillVersions } from '../persistence/skill-versions.ts';
import { transactionIO } from '../persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../persistence/postgres.ts';
import { apiReserveMicros, reserveG3 } from '../persistence/benchmark.ts';
import { PilotTurnInProgress, pilotAttemptInvocation } from '../persistence/effects.ts';
import { appendUsage } from '../persistence/usage.ts';
import { Outcome } from './graph.ts';
import { Checkpoint, checkpointIsPublished, checkpointRef, contentBinding, ContentMetadata, LaunchArguments,
  readContentCiphertext, StoredCheckpoint } from './checkpoint.ts';
import type { ContentStage } from './checkpoint.ts';
import { LaunchFailure } from '../contracts/cli.ts';
import { CliReceipt, hasTerminalReceipt, settlement } from './receipt.ts';
import { providerVerifiedModel } from '../contracts/cli.ts';
import { UsageLedgerRecordSchema } from '../contracts/usage.ts';
import { defaultSelection, launcherTool, modelIdentity, RouteBinding, ROUTES, type CriticModel,
  type RouteRegistry } from './routes.ts';
import { readRoleRoute, seedGoalRoleRoutes } from '../persistence/role-route-change.ts';
import type { ReasoningProvider } from './routes.ts';

export { Checkpoint, checkpointRef, contentBinding, ContentMetadata, LaunchArguments, StoredCheckpoint } from './checkpoint.ts';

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
      || requested.provider !== route.provider || requested.family !== route.family
      || (requested.model !== route.model && !(args.role === 'challenger'
        && requested.model === 'claude-opus-5-5'))) {
    ctx.addIssue({ code: 'custom', message: 'invalid_reasoning_turn_binding' });
  }
});
export const parseTurn = (input: unknown) => TurnRequest.parse(input);
export type TurnRequest = z.infer<typeof TurnRequest> & { routeBinding?: RouteBinding };

export const turnRoute = (turn: TurnRequest) => turn.routeBinding?.route ?? (turn.args.role === 'challenger'
  ? RouteBinding.shape.route.parse(turn.invocation.requested) : defaultSelection(turn.args.role));

export function boundInvocation(turn: TurnRequest): UsageInvocation {
  return turn.routeBinding ? { ...turn.invocation, requested: modelIdentity(turn.routeBinding.route) } : turn.invocation;
}

export function baseTurn(turn: TurnRequest) {
  const { args, intent, attempt, invocation } = turn;
  return { args, intent, attempt, invocation };
}

const billedUsdSchema = z.number().nonnegative().optional();
export const Observation = z.strictObject({ outcome: Outcome, receipt: CliReceipt, billedUsd: billedUsdSchema });
export type Observation = z.infer<typeof Observation>;
const CritiqueObservation = z.strictObject({ outcome: z.object({ kind: z.literal('critique'), output: z.json() }),
  receipt: CliReceipt, requestDigest: digest });
type CritiqueObservation = z.infer<typeof CritiqueObservation>;
const request = { purpose: 'command', action: 'read' } as const;
type Stage = 'prepared' | ContentStage | 'retryable' | 'readback';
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
  readonly #collector: ContextCollector;

  constructor(private readonly db: ConnectionBroker, readonly context: TenantContext, collector: ContextCollector,
    private readonly encryption: ArtifactEncryption, private readonly keyId: string,
    private readonly commands: Pick<Commands, 'recordReasoningNotice'>, private readonly routes?: RouteRegistry) {
    this.#collector = collector;
  }

  get collector() { return this.#collector; }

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
      let turn: TurnRequest = first;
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
      const plan = await this.#pinnedPlan(sql, path, head, turn);
      const routeBinding = this.routes && await this.#routeFor(sql, path, sequence, turn, first.invocation.invocationId);
      if (routeBinding) turn = { ...turn, routeBinding };
      const task = plan.tasks.find(item => item.path.taskId === turn.intent.path.taskId);
      if (!plan.pinnedModels.some(model => canonicalDigest(model) === canonicalDigest(boundInvocation(turn).requested))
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
      return { kind: 'ready' as const, turn, ownerTask, prePlan: head.workflow_phase === 'reasoning', skillDigests: plan.skillDigests };
    });
  }

  async authorizeStart(path: GoalPath, sequence: number, window: string, turn: TurnRequest,
    manifestDigest: string, nonce: string, { sql, head, attempt, invocation }: EffectReadout, claim?: Turn) {
    await this.#requireCurrent(sql, path, sequence, turn.args.grantEpoch, true, head, claim);
    if (canonicalDigest(invocation) !== canonicalDigest(boundInvocation(turn)) || canonicalDigest(attempt) !== canonicalDigest(turn.attempt)) {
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
    [...goalKey(path), sequence, invocation.invocationId, window, canonicalDigest(turn), manifestDigest, baseTurn(turn), nonce])).rows[0];
    if (!row?.expiry) return deny('reasoning_window_unavailable');
    const plan = await this.#pinnedPlan(sql, path, head, turn);
    await requireEnabledSkillVersions(sql, plan.skillDigests);
    return { triggerRevision: sequence, prePlan: head.workflow_phase === 'reasoning', expiresAt: z.date().parse(row.expiry), ...(claim ? { turn: claim } : {}) };
  }

  reserve(path: GoalPath, sequence: number, window: string, turn: TurnRequest, containerNonce: string, manifestDigest: string, claim?: Turn) {
    return this.db.run(this.context, request, async sql => {
      await this.#requireCurrent(sql, path, sequence, turn.args.grantEpoch, true, undefined, claim);
      if (await this.#read(sql, path, sequence, 'prepared', turn.invocation.invocationId)) return deny('reasoning_reconciliation_required');
      const key = id.parse(window);
      const invocation = boundInvocation(turn);
      if (this.routes) {
        const first = (await sql.query('SELECT body FROM v2.reasoning_requests WHERE (scope_id,goal_id,sequence)=($1,$2,$3)',
          [...goalKey(path), sequence])).rows[0];
        const original = parseTurn(first?.body);
        const binding = await this.#routeFor(sql, path, sequence, turn, original.invocation.invocationId);
        if (!turn.routeBinding || canonicalDigest(binding) !== canonicalDigest(turn.routeBinding)) return deny('role_route_changed');
        await seedGoalRoleRoutes(sql, path, this.routes);
      }
      const lane = (await sql.query('SELECT lane FROM v2.reasoning_windows WHERE scope_id=v2.selected_scope() AND window_id=$1',
        [key])).rows[0]?.lane;
      if (lane === 'g3' || turn.invocation.phase === 'critique' || turn.invocation.route === 'api') {
        if (turn.invocation.work.kind !== 'execution' || !sameGoal(path, turn.invocation.work.run)) {
          return deny('wrong_usage_parent');
        }
        const micros = turn.invocation.route === 'api' ? apiReserveMicros(invocation, turn.routeBinding?.route) : 0;
        if (micros === null) return deny('invalid_g3_reservation_route');
        await reserveG3(sql, key, invocation, micros, turn.routeBinding?.route);
      } else {
        const reserved = (await sql.query('SELECT v2.reserve_g2_cli($1) AS allowed', [key])).rows[0]?.allowed;
        if (reserved !== true) return false;
        await appendUsage(sql, { version: 1, kind: 'reservation', invocation,
          recordedAt: new Date().toISOString(), recordId: canonicalDigest({ invocation, kind: 'reservation' }) }, path);
      }
      if (turn.intent.state === 'recorded') {
        const { planId, taskId, executionRunId } = turn.intent.path;
        await sql.query(`INSERT INTO v2.action_intents
          (scope_id,goal_id,plan_id,task_id,run_id,action_id,invocation_id,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING`,
        [...goalKey(path), planId, taskId, executionRunId, turn.intent.logicalActionId, turn.invocation.invocationId, turn.intent]);
      }
      await this.#write(sql, path, sequence, 'prepared', turn.invocation.invocationId, {
        containerNonce, window, manifestDigest, turnDigest: canonicalDigest(turn),
        ...(turn.routeBinding && { routeBinding: turn.routeBinding }), attemptId: turn.attempt.deliveryAttemptId,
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

  async settleAfterReadback(sql: Sql, path: GoalPath, record: UsageSettlement) {
    const existing = await sql.query(`SELECT 1 FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id=$2
      AND kind='settlement'`, [goalKey(path)[0], record.invocation.invocationId]);
    // Any existing settlement is immutable. Provider corrections use the G1
    // reconciliation/adjustment path with independent source evidence.
    if (existing.rowCount === 0) await appendUsage(sql, record, path);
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
      if (!await checkpointIsPublished(sql, path, ref)) return deny('reasoning_checkpoint_unavailable');
      return this.#read(sql, path, sequence, 'checkpoint');
    });
    return this.#withContent(context, path, sequence, 'checkpoint', metadata, stage, signal, (content, evidence, lifetime) => {
      const record = StoredCheckpoint.parse(content);
      if (!sameGoal(record.path, path) || canonicalDigest(checkpointRef(record)) !== canonicalDigest(ref)) {
        return deny('reasoning_checkpoint_unavailable');
      }
      return consume(record, evidence, lifetime);
    }, ref);
  }

  async attemptStart(turn: TurnRequest) {
    return this.db.run(this.context, { purpose: 'dispatch', action: 'read' }, async sql => {
      await lockGoal(sql, turn.attempt.path);
      return this.#attemptStart(sql, turn);
    });
  }

  async preparedTurn(sql: Sql, path: GoalPath, turn: TurnRequest) {
    const prepared = await this.#read(sql, path, turn.intent.expectedRevision, 'prepared', turn.invocation.invocationId);
    const record = z.object({ turnDigest: digest, routeBinding: RouteBinding.optional() }).parse(prepared);
    const bound = { ...baseTurn(turn), ...(record.routeBinding && { routeBinding: record.routeBinding }) };
    if (record.turnDigest !== canonicalDigest(bound)) return deny('reasoning_attempt_unavailable');
    return bound;
  }

  async markReconciledAbsence(sql: Sql, path: GoalPath, turn: TurnRequest, proof: EvidenceRef, missing: boolean) {
    const head = await lockGoal(sql, path);
    if (!sameGoal(path, turn.attempt.path) || !(head.workflow_fenced || head.recovery_readback
        || (['paused', 'cancelling'].includes(head.workflow_phase ?? '') && !head.admission_open))) {
      return deny('reasoning_attempt_unavailable');
    }
    const sequence = turn.intent.expectedRevision;
    const invocation = turn.invocation.invocationId;
    if (missing && (await this.#attemptStart(sql, turn) !== 'missing'
        || await this.#read(sql, path, sequence, 'readback', invocation) !== undefined)) return deny('reasoning_attempt_unavailable');
    const prepared = await this.#read(sql, path, sequence, 'prepared', invocation);
    if (missing && prepared === undefined) return false;
    await this.preparedTurn(sql, path, turn);
    await sql.query(`INSERT INTO v2.reasoning_turns (scope_id,goal_id,sequence,stage,invocation_id,body)
      VALUES ($1,$2,$3,'retryable',$4,$5) ON CONFLICT DO NOTHING`,
    [...goalKey(path), sequence, invocation, { proof: EvidenceRefSchema.parse(proof) }]);
    return true;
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

  async #routeFor(sql: Sql, path: GoalPath, sequence: number, turn: TurnRequest, original: string): Promise<RouteBinding> {
    const { role } = turn.args;
    const stored = await this.#read(sql, path, sequence, 'prepared', turn.invocation.invocationId)
      ?? (turn.invocation.invocationId === original ? undefined : await this.#read(sql, path, sequence, 'prepared', original));
    if (stored) {
      const binding = z.object({ routeBinding: RouteBinding.optional() }).parse(stored).routeBinding;
      return binding ?? { route: turnRoute(baseTurn(turn)), revision: 0 };
    }
    const registry = this.routes ?? deny('reasoning_route_registry_unavailable');
    // A critique request already carries the candidate's exact pin. Preserve its identity.
    if (turn.args.critiqueRequestDigest) {
      const route = RouteBinding.shape.route.parse(turn.invocation.requested);
      if (!registry.roles[role].allow.some(allowed => canonicalDigest(allowed) === canonicalDigest(route))) {
        return deny('role_route_allowlist');
      }
      return { route, revision: 0 };
    }
    const selected = await readRoleRoute(sql, path, role, registry);
    if (!registry.roles[role].allow.some(route => canonicalDigest(route) === canonicalDigest(selected.route))
        || turn.intent.approvedAction.tool?.destination !== launcherTool(selected.route.provider).destination) {
      return deny('role_route_allowlist');
    }
    return selected;
  }

  async #pinnedPlan(sql: Sql, path: GoalPath, head: EffectReadout['head'], turn: TurnRequest) {
    const { plan } = await loadPlan(sql, this.context, path, head, turn.intent.path.planId);
    if (planDigest(plan) !== turn.intent.planDigest) return deny('reasoning_outside_approved_plan');
    return plan;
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
    consume: (value: unknown, evidence: readonly Collected[], signal: AbortSignal) => T | Promise<T>, checkpoint?: EvidenceRef) {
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
      const ciphertext = await readContentCiphertext(sql, path, sequence, stage, invocation);
      if (!ciphertext) return deny('reasoning_content_unavailable');
      const bytes = await this.encryption.open(keyId, ciphertext, contentBinding(path, sequence, stage, invocation, digest, lineage));
      lifetime.throwIfAborted();
      if (sha256(bytes) !== digest) return deny('reasoning_content_unavailable');
      const value: unknown = JSON.parse(bytes.toString('utf8'));
      return consume(value, evidence, lifetime);
    }, checkpoint);
  }

}

// `claimVerified`: the caller rechecked, in PostgreSQL, the live 0114 attempt named by `args.planningClaim`. Only that
// lets a synthesis start without a preceding checkpoint; an unclaimed synthesis still needs one.
export function nextScratch(previous: Checkpoint | null, turn: TurnRequest, claimVerified = false) {
  if (!previous) {
    const claimed = claimVerified && turn.args.role === 'synthesis' && turn.args.planningClaim !== undefined;
    if (turn.args.role !== 'supervisor' && turn.args.role !== 'investigator' && !claimed) return deny('reasoning_checkpoint_required');
    return { corrections: 0, objection: null, preceding: null };
  }
  if (previous.args.grantEpoch !== turn.args.grantEpoch || previous.sequence >= turn.intent.expectedRevision
      || previous.path.goalId !== turn.intent.path.goalId || !sameGoal(previous.path, turn.intent.path)
      || (previous.outcome.kind === 'handoff' ? previous.outcome.next !== turn.args.role
        : previous.outcome.kind !== 'question' || previous.args.role !== turn.args.role)) return deny('stale_reasoning_checkpoint');
  return { ...previous.outcome.scratch, preceding: checkpointRef(previous) };
}

const PilotObservation = z.strictObject({
  output: z.json(), receipt: CliReceipt, billedUsd: billedUsdSchema,
});
type PilotObservation = z.infer<typeof PilotObservation>;
const PilotAuthor = z.strictObject({
  planDigest: digest, outputDigest: digest, observationDigest: digest, invocationId: id, providerRequestId: id,
});

export class PilotPlannerStore {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly context: TenantContext,
    private readonly path: PlanPath, private readonly sequence: number, private readonly envelopeDigest: string,
    private readonly manifestDigest: string, private readonly encryption: ArtifactEncryption, private readonly keyId: string) {}

  #run<T>(work: (sql: Sql) => Promise<T>) {
    return this.broker.run(this.context, { purpose: 'reason', action: 'read' }, work);
  }

  async pinEnvelope() {
    const { actorId, principalId } = this.context.principal.subject;
    await this.#run(async sql => {
      await sql.query(`INSERT INTO v2.pilot_planning_envelopes
        (scope_id,goal_id,actor_id,principal_id,revision,envelope_digest,manifest_digest)
        VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (scope_id,goal_id,revision) DO NOTHING`,
      [...goalKey(this.path), actorId, principalId, this.sequence, this.envelopeDigest, this.manifestDigest]);
      const row = (await sql.query(`SELECT revision,envelope_digest,manifest_digest FROM v2.pilot_planning_envelopes
        WHERE (scope_id,goal_id,revision)=($1,$2,$3)`, [...goalKey(this.path), this.sequence])).rows[0];
      if (!row || Number(row.revision) !== this.sequence || row.envelope_digest !== this.envelopeDigest
          || row.manifest_digest !== this.manifestDigest) return deny('pilot_planner_envelope_changed');
    });
  }

  async #row(sql: Sql, lock = false) {
    const row = (await sql.query(`SELECT p.*,r.body AS invocation,l.body AS settlement,
        GREATEST(0, ceil(extract(epoch FROM (p.lease_expires_at - clock_timestamp())) * 1000))::float8 AS lease_remaining_ms
      FROM v2.pilot_planner_turns p JOIN v2.usage_reservations r USING (scope_id,invocation_id)
      LEFT JOIN v2.usage_ledger l ON (l.scope_id,l.invocation_id,l.kind)=(p.scope_id,p.invocation_id,'settlement')
      WHERE (p.scope_id,p.goal_id,p.revision)=($1,$2,$3) AND p.dispatch_state IS DISTINCT FROM 'absent'
      ${lock ? 'FOR UPDATE OF p' : ''}`, [...goalKey(this.path), this.sequence])).rows[0];
    if (row && (row.envelope_digest !== this.envelopeDigest || row.manifest_digest !== this.manifestDigest
        || Number(row.revision) !== this.sequence)) return deny('pilot_planner_envelope_changed');
    return row;
  }

  async observe(invocation: UsageInvocation, observation: PilotObservation) {
    const input = PilotObservation.parse(observation);
    if (!hasTerminalReceipt(input.receipt)) return deny('pilot_planning_reconciliation_required');
    const bytes = Buffer.from(canonicalize(1, input));
    const digest = sha256(bytes);
    const id = invocation.invocationId;
    const ciphertext = await this.encryption.seal(this.keyId, bytes, receiptBinding(this.path, this.sequence, id, digest));
    return this.#run(async sql => {
      const row = await this.#row(sql);
      if (row?.invocation_id !== id || row.observation !== null) return deny('pilot_planner_observation_conflict');
      const result = await sql.query(`UPDATE v2.pilot_planner_turns SET observation=$3
        WHERE scope_id=$1 AND goal_id=$2 AND observation IS NULL AND invocation_id=$4
          AND dispatch_state IS DISTINCT FROM 'absent'`,
      [...goalKey(this.path), { keyId: this.keyId, digest, ciphertext: ciphertext.toString('base64') }, id]);
      if (result.rowCount !== 1) return deny('pilot_planner_observation_conflict');
    });
  }

  async settle() {
    const snapshot = await this.#run(sql => this.#row(sql));
    if (!snapshot) return undefined;
    if (snapshot.dispatch_state === 'pending' && snapshot.observation !== null) {
      return deny('pilot_planning_reconciliation_required');
    }
    const stored = Envelope.safeParse(snapshot.observation).data;
    if (!stored) {
      if (snapshot.observation === null && (snapshot.dispatch_state === 'pending' || snapshot.dispatch_state === 'dispatched')) {
        const remaining = z.number().nonnegative().parse(snapshot.lease_remaining_ms);
        if (remaining > 0) throw new PilotTurnInProgress(remaining);
      }
      if (snapshot.dispatch_state === 'pending' && snapshot.observation === null) return undefined;
      return deny('pilot_planning_reconciliation_required');
    }
    const invocation = UsageInvocationSchema.parse(snapshot.invocation);
    if (invocation.invocationId !== snapshot.invocation_id || invocation.phase !== 'plan' || invocation.agentRole !== 'synthesis'
        || invocation.work.kind !== 'planning' || invocation.work.goalId !== this.path.goalId
        || invocation.work.planningWorkId !== this.path.planId
        || canonicalDigest(invocation.scope) !== canonicalDigest(this.path.scope)) return deny('pilot_planner_turn_mismatch');
    const bytes = await this.encryption.open(stored.keyId, Buffer.from(stored.ciphertext, 'base64'),
      receiptBinding(this.path, this.sequence, invocation.invocationId, stored.digest));
    if (sha256(bytes) !== stored.digest) return deny('artifact_digest_mismatch');
    const { receipt, output, billedUsd } = PilotObservation.parse(JSON.parse(Buffer.from(bytes).toString('utf8')));
    if (!hasTerminalReceipt(receipt)) return deny('pilot_planning_reconciliation_required');
    return this.#run(async sql => {
      const row = await this.#row(sql, true);
      if (row?.invocation_id !== invocation.invocationId || canonicalDigest(row.observation) !== canonicalDigest(stored)) {
        return deny('pilot_planner_observation_conflict');
      }
      const expected = settlement(invocation, receipt, output !== null && billedUsd !== undefined, billedUsd);
      const saved = (await sql.query(`SELECT body FROM v2.usage_ledger
        WHERE (scope_id,invocation_id,kind)=($1,$2,'settlement')`,
      [goalKey(this.path)[0], invocation.invocationId])).rows[0]?.body;
      const parsed = UsageLedgerRecordSchema.safeParse(saved).data;
      if (!parsed && saved !== undefined) return deny('pilot_planner_settlement_mismatch');
      if (parsed && (parsed.kind !== 'settlement' || parsed.outcome !== expected.outcome
          || parsed.providerRequestId !== expected.providerRequestId || canonicalDigest(parsed.invocation) !== canonicalDigest(invocation)
          || canonicalDigest(parsed.raw) !== canonicalDigest(expected.raw) || canonicalDigest(parsed.units) !== canonicalDigest(expected.units)
          || canonicalDigest(parsed.served) !== canonicalDigest(expected.served) || parsed.servedSource !== expected.servedSource
          || (parsed.cost.kind === 'provider_billed' ? parsed.cost.amount : null)
            !== (expected.cost.kind === 'provider_billed' ? expected.cost.amount : null))) return deny('pilot_planner_settlement_mismatch');
      if (!parsed) await appendUsage(sql, expected, this.path);
      return { output, outputDigest: canonicalDigest(output), observationDigest: stored.digest, usage: parsed ?? expected,
        fenceDigest: digest.parse(row.fence_digest),
        author: row.author == null ? undefined : PilotAuthor.parse(row.author) };
    });
  }

  async author(planDigest: string, recovered: NonNullable<Awaited<ReturnType<PilotPlannerStore['settle']>>>, link: boolean) {
    const { usage, outputDigest, observationDigest, author } = recovered;
    const served = providerVerifiedModel(usage);
    const route = ROUTES.synthesis;
    if (!served || served.model !== route.model || served.provider !== route.provider || served.family !== route.family
        || usage.outcome !== 'succeeded' || usage.cost.kind !== 'provider_billed' || !usage.providerRequestId) {
      return deny('pilot_planner_author_unavailable');
    }
    const expected = PilotAuthor.parse({ planDigest, outputDigest, observationDigest, invocationId: usage.invocation.invocationId,
      providerRequestId: usage.providerRequestId });
    if (author ? canonicalDigest(expected) !== canonicalDigest(author) : !link) return deny('pilot_planner_author_mismatch');
    await this.#run(async sql => {
      const row = await this.#row(sql);
      if (!row || Envelope.parse(row.observation).digest !== observationDigest
          || canonicalDigest(row.settlement) !== canonicalDigest(usage)
          || (author && canonicalDigest(row.author) !== canonicalDigest(author))) return deny('pilot_planner_author_mismatch');
      if (row.author && canonicalDigest(row.author) === canonicalDigest(expected)) return;
      const result = await sql.query(`UPDATE v2.pilot_planner_turns SET author=$3
        WHERE scope_id=$1 AND goal_id=$2 AND author IS NULL AND observation->>'digest'=$4 AND invocation_id=$5`,
      [...goalKey(this.path), expected, observationDigest, usage.invocation.invocationId]);
      if (result.rowCount !== 1 && canonicalDigest((await this.#row(sql))?.author ?? null) !== canonicalDigest(expected)) {
        return deny('pilot_planner_author_mismatch');
      }
    });
    return { planDigest, usage };
  }
}

const PilotCriticObservation = PilotObservation.omit({ billedUsd: true }).extend({
  neverStarted: z.literal(true).optional(),
  startFenceDenied: z.literal(true).optional(),
}).refine(value => !value.startFenceDenied || value.neverStarted)
  .refine(value => !value.neverStarted || (value.output === null && value.receipt.raw.source === 'unavailable'
  && value.receipt.raw.reason === 'not_reported' && value.receipt.served === null));
type PilotCriticObservation = z.infer<typeof PilotCriticObservation>;

export class PilotCriticStore {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly context: TenantContext,
    private readonly path: PlanPath, private readonly sequence: number, private readonly planDigest: string,
    private readonly encryption: ArtifactEncryption, private readonly keyId: string,
    private readonly controlReadback?: () => Promise<Pick<ConnectionBroker, 'run'>>,
    private readonly criticModel: CriticModel = modelIdentity(ROUTES.challenger)) {}

  #run<T>(work: (sql: Sql) => Promise<T>) {
    return this.broker.run(this.context, { purpose: 'reason', action: 'read' }, work);
  }

  pin(envelopeDigest: string, manifestDigest: string) {
    const { actorId, principalId } = this.context.principal.subject;
    return this.#run(async sql => {
      const keys = goalKey(this.path);
      await sql.query(`INSERT INTO v2.pilot_critique_runs
        (scope_id,goal_id,actor_id,principal_id,revision,envelope_digest,manifest_digest,plan_digest)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (scope_id,goal_id,revision) DO NOTHING`,
      [...keys, actorId, principalId, this.sequence, envelopeDigest, manifestDigest, this.planDigest]);
      const row = (await sql.query(`SELECT 1 FROM v2.pilot_critique_runs WHERE
        (scope_id,goal_id,revision,envelope_digest,manifest_digest,plan_digest)=($1,$2,$3,$4,$5,$6)`,
      [...keys, this.sequence, envelopeDigest, manifestDigest, this.planDigest])).rows[0];
      if (!row) return deny('pilot_planner_author_mismatch');
    });
  }

  queue(turnId: string, reason: string, eventId: string) {
    const { actorId, principalId } = this.context.principal.subject;
    return this.#run(async sql => {
      const keys = goalKey(this.path);
      await sql.query(`INSERT INTO v2.pilot_critique_outbox
        (scope_id,goal_id,actor_id,principal_id,plan_digest,turn_id,reason,event_id,plan_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (scope_id,goal_id,turn_id,reason) DO NOTHING`,
      [...keys, actorId, principalId, this.planDigest, turnId, reason, eventId, this.path.planId]);
      const saved = (await sql.query(`SELECT event_id FROM v2.pilot_critique_outbox
        WHERE (scope_id,goal_id,plan_digest,turn_id,reason)=($1,$2,$3,$4,$5)`,
      [...keys, this.planDigest, turnId, reason])).rows[0];
      if (saved?.event_id !== eventId) return deny('pilot_critique_notice_conflict');
    });
  }

  async close(invocationId: string, leaseId: string, observation?: PilotCriticObservation) {
    const input = observation && PilotCriticObservation.parse(observation);
    const bytes = input && Buffer.from(canonicalize(1, input));
    const digest = bytes && sha256(bytes);
    const ciphertext = bytes && digest && await this.encryption.seal(this.keyId, bytes,
      receiptBinding(this.path, this.sequence, invocationId, digest));
    const encrypted = ciphertext && { keyId: this.keyId, digest, ciphertext: ciphertext.toString('base64') };
    const session = input?.receipt.raw.source === 'claude_result' ? input.receipt.raw.eventId : null;
    await this.#run(async sql => {
      const result = await sql.query(`UPDATE v2.pilot_critic_turns SET lease_closed=true,observation=$6,session_id=$7
        WHERE (scope_id,goal_id,plan_digest,invocation_id,lease_id)=($1,$2,$3,$4,$5) AND NOT lease_closed AND dispatch_state IS DISTINCT FROM 'absent'`,
      [...goalKey(this.path), this.planDigest, invocationId, leaseId, encrypted ?? null, session]);
      if (result.rowCount !== 1) return deny('pilot_critique_lease_conflict');
    });
  }

  async readback(binding: { slot: string; turnId: string; requestDigest: string; invocationId: string; fenceDigest: string },
    attemptId?: string) {
    const rowFor = async (sql: Sql, exactInvocation?: string, lock = false) => (await sql.query(`SELECT c.*,r.body AS invocation,
        GREATEST(0, ceil(extract(epoch FROM (c.lease_expires_at - clock_timestamp())) * 1000))::float8 AS lease_remaining_ms
      FROM v2.pilot_critic_turns c JOIN v2.usage_reservations r USING (scope_id,invocation_id)
      WHERE (c.scope_id,c.goal_id,c.slot,c.plan_digest)=($1,$2,$3,$4)
        AND (${exactInvocation ? 'c.invocation_id=$5' : "c.dispatch_state IS DISTINCT FROM 'absent'"})
      ${lock ? 'FOR UPDATE OF c' : ''}`, [...goalKey(this.path), binding.slot, this.planDigest,
      ...(exactInvocation ? [exactInvocation] : [])])).rows[0];
    const snapshot = await this.#run(sql => rowFor(sql, attemptId));
    if (!snapshot) return { kind: 'missing' as const };
    const invocationId = pilotAttemptInvocation(binding.invocationId, Number(snapshot.attempt ?? 1));
    if (snapshot.plan_digest !== this.planDigest || snapshot.turn_id !== binding.turnId || snapshot.request_digest !== binding.requestDigest
        || snapshot.invocation_id !== invocationId || snapshot.fence_digest !== binding.fenceDigest) return deny('critique_readback_mismatch');
    if (snapshot.lease_closed && snapshot.observation === null) return { kind: 'unconfirmed' as const };
    // Only another caller waits on a live lease. The holder reads its own attempt after the activity has returned.
    if (!attemptId && snapshot.observation === null
        && (snapshot.dispatch_state === 'pending' || snapshot.dispatch_state === 'dispatched')) {
      const remaining = z.number().nonnegative().parse(snapshot.lease_remaining_ms);
      if (remaining > 0) throw new PilotTurnInProgress(remaining);
    }
    if (snapshot.dispatch_state === 'pending' && snapshot.observation === null) {
      return { kind: 'missing' as const };
    }
    if (!snapshot.lease_closed || snapshot.observation === null) return { kind: 'unconfirmed' as const };
    const stored = Envelope.parse(snapshot.observation);
    const invocation = UsageInvocationSchema.parse(snapshot.invocation);
    const route = this.criticModel;
    if (invocation.invocationId !== invocationId || invocation.phase !== 'critique'
        || invocation.agentRole !== 'challenger' || invocation.route !== 'claude_cli'
        || invocation.work.kind !== 'planning' || invocation.work.goalId !== this.path.goalId
        || invocation.work.planningWorkId !== this.path.planId
        || canonicalDigest(invocation.scope) !== canonicalDigest(this.path.scope)
        || canonicalDigest(invocation.requested) !== canonicalDigest({ provider: route.provider, model: route.model, family: route.family })) {
      return deny('critique_readback_mismatch');
    }
    const bytes = await this.encryption.open(stored.keyId, Buffer.from(stored.ciphertext, 'base64'),
      receiptBinding(this.path, this.sequence, invocation.invocationId, stored.digest));
    if (sha256(bytes) !== stored.digest) return deny('critique_readback_mismatch');
    const { receipt, output, neverStarted, startFenceDenied } = PilotCriticObservation.parse(JSON.parse(Buffer.from(bytes).toString('utf8')));
    if (receipt.raw.source === 'claude_result' ? receipt.raw.eventId !== snapshot.session_id : snapshot.session_id !== null) {
      return deny('critique_readback_mismatch');
    }
    const served = providerVerifiedModel(receipt);
    const exact = served?.provider === route.provider && served.model === route.model && served.family === route.family;
    const retire = neverStarted && !startFenceDenied && snapshot.dispatch_state !== 'absent';
    const broker = retire ? await this.controlReadback?.() ?? deny('critique_readback_mismatch') : this.broker;
    return broker.run(this.context, { purpose: 'reason', action: 'read' }, async sql => {
      const row = await rowFor(sql, invocationId, true);
      if (row?.invocation_id !== invocationId || canonicalDigest(row.observation) !== canonicalDigest(stored)) {
        return deny('critique_readback_mismatch');
      }
      const expected = settlement(invocation, receipt, exact && output !== null);
      if (neverStarted || (receipt.raw.source === 'claude_result' && expected.outcome === 'lost_response')) {
        expected.outcome = 'failed';
      }
      const saved = (await sql.query(`SELECT body FROM v2.usage_ledger
        WHERE (scope_id,invocation_id,kind)=($1,$2,'settlement')`,
      [goalKey(this.path)[0], invocation.invocationId])).rows[0]?.body;
      if (saved === undefined) await appendUsage(sql, expected, this.path);
      const record = UsageLedgerRecordSchema.parse(saved ?? expected);
      if (record.kind !== 'settlement' || canonicalDigest(record) !== canonicalDigest({
        ...expected, recordedAt: record.recordedAt, cost: 'billingPeriod' in expected.cost
          ? { ...expected.cost, billingPeriod: record.recordedAt.slice(0, 7) } : expected.cost,
      })) return deny('critique_readback_mismatch');
      if (startFenceDenied) return { kind: 'invalid_input' as const, code: 'pilot_critic_start_fence' };
      if (neverStarted && row.dispatch_state !== 'absent') {
        const { rows: [result] } = await sql.query('SELECT v2.retire_pilot_critic($1,$2,$3,$4) AS retired',
          [...goalKey(this.path), invocationId, Buffer.from(bytes).toString('utf8')]);
        if (result?.retired !== true) return deny('critique_readback_mismatch');
      }
      if (neverStarted && !attemptId) return { kind: 'missing' as const };
      if (!exact) return { kind: 'unavailable' as const, reason: receipt.raw.source === 'claude_result'
        ? 'independent_family_unverified' as const : 'provider_unavailable' as const };
      if (record.outcome !== 'succeeded' || receipt.raw.source !== 'claude_result') {
        return { kind: 'invalid_input' as const, code: 'malformed_plan_critique' };
      }
      return { kind: 'confirmed' as const, output, receipt: { requestDigest: binding.requestDigest,
        sessionId: receipt.raw.eventId, invocationId: invocation.invocationId, outputDigest: canonicalDigest(output),
        receipt: { evidenceId: invocation.invocationId, revision: this.sequence, digest: stored.digest }, usage: receipt } };
    });
  }
}
