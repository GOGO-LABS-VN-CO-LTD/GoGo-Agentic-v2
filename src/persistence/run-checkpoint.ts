import { z } from 'zod';
import { canonicalDigest, planDigest } from '../contracts/digests.ts';
import { EventSchema, PlanVersionSchema } from '../contracts/domain.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, GoalPathSchema, id, revision } from '../contracts/scope.ts';
import type { TaskPath } from '../contracts/scope.ts';
import { UsageInvocationSchema, UsageLedgerRecordSchema } from '../contracts/usage.ts';
import type { UsageLedgerRecord } from '../contracts/usage.ts';
import { disciplines } from '../planning/critique-ledger.ts';
import { databaseTime, goalKey, intakeCancelled, pilotRequestNamespace, readGoalHead, workflowKey } from './commands.ts';
import { goalResource, ingressRequest } from './ingress-policy.ts';
import type { IngressPolicy } from './ingress-policy.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';

type CheckpointPurpose = 'planning' | 'owner-review';
type GoalPath = z.infer<typeof GoalPathSchema>;
const positive = revision.min(1);
const planningSteps = ['planner', ...disciplines] as const;
const sources = {
  goals: ['goal_id'],
  goal_heads: ['goal_id'],
  inbox: ['command_id'],
  request_bindings: ['request_namespace', 'request_id'],
  request_revisions: ['request_namespace', 'request_id', 'request_revision'],
  plan_versions: ['plan_id'],
  approvals: ['approval_id'],
  scheduler_claims: ['request_id'],
  executions: ['plan_id', 'task_id', 'run_id'],
  leases: ['lease_id'],
  pilot_planning_envelopes: ['goal_id'],
  pilot_planner_turns: ['invocation_id'],
  pilot_critique_runs: ['goal_id'],
  pilot_critic_turns: ['slot'],
  plan_critique_entries: ['plan_id', 'plan_digest', 'entry_id'],
  usage_reservations: ['invocation_id'],
  usage_ledger: ['invocation_id', 'record_id'],
  g3_reservations: ['invocation_id'],
  action_intents: ['plan_id', 'task_id', 'run_id', 'action_id'],
  delivery_attempts: ['attempt_id'],
  effect_receipts: ['attempt_id', 'sequence'],
} as const;
type Source = keyof typeof sources;
const executionSources = ['executions', 'leases', 'action_intents', 'delivery_attempts', 'effect_receipts'] as const;
const reference = z.strictObject({
  scope: GoalPathSchema.shape.scope, version: z.literal(1), source: z.enum(Object.keys(sources) as Source[]),
  key: z.array(z.string()).min(1), digest, provenance: digest,
});
const facts = z.strictObject({
  goalPath: GoalPathSchema, logicalRunId: id, requestRevision: positive,
  planDigest: digest.nullable(), approvalId: id.nullable(), claimRequestId: id.nullable(),
  stepCursor: z.enum([...planningSteps, 'publish']).nullable(), refs: z.array(reference),
});
const manifestV1 = facts.extend({
  schemaVersion: z.literal(1), sequence: positive, parentDigest: digest.nullable(), cutoff: digest,
});
const receiptV1 = z.strictObject({ manifest: manifestV1, digest });
type Receipt = z.infer<typeof receiptV1>;
const sourceRow = z.record(z.string(), z.json());
const keyPart = z.union([z.string(), z.int()]);
const lineageRow = z.object({
  sequence: z.coerce.number().pipe(positive), schema_version: z.number(), manifest: z.unknown(), manifest_digest: digest,
  parent_digest: digest.nullable(), receipt_digest: digest, source_cutoff: digest,
});
const planRow = z.object({ plan_id: id, digest, body: z.unknown() });
const accounting = z.object({ invocation_id: id, micros: z.int().nonnegative() });
const ledgerRow = z.object({ invocation_id: id, body: UsageLedgerRecordSchema });
type Adjustment = Extract<UsageLedgerRecord, { kind: 'adjustment' }>;
const observationSchema = z.strictObject({ keyId: id, digest, ciphertext: z.base64() });
const authorSchema = z.strictObject({
  planDigest: digest, outputDigest: digest, observationDigest: digest, invocationId: id, providerRequestId: id,
});

function unavailable(): never {
  return deny('goal_unavailable');
}

function invalid(): never {
  return deny('run_checkpoint_source_mismatch');
}

function checkpointRow(source: Source, raw: unknown) {
  const row = sourceRow.parse(raw);
  // An unclosed Goal retains its pre-0084 V1 checkpoint digest.
  if (source === 'goal_heads' && row.preplan_close_digest === null) delete row.preplan_close_digest;
  return row;
}

function parseReceipt(input: unknown): Receipt {
  const version = z.object({ manifest: z.object({ schemaVersion: z.number() }) }).safeParse(input).data;
  if (version && version.manifest.schemaVersion !== 1) return deny('run_checkpoint_version_unsupported');
  const receipt = receiptV1.safeParse(input).data;
  if (!receipt || canonicalDigest(receipt.manifest) !== receipt.digest) return invalid();
  const { schemaVersion, sequence, parentDigest, cutoff, ...state } = receipt.manifest;
  if (schemaVersion !== 1 || (sequence === 1) !== (parentDigest === null) || canonicalDigest(state) !== cutoff) return invalid();
  return receipt;
}

function sumUsd(amounts: string[]): string {
  const places = amounts.reduce((max, amount) => Math.max(max, amount.split('.')[1]?.length ?? 0), 0);
  const total = amounts.reduce((sum, amount) => {
    const [whole, fraction = ''] = amount.split('.');
    return sum + BigInt(whole + fraction.padEnd(places, '0'));
  }, 0n);
  const sign = total < 0n ? '-' : '';
  const digits = (total < 0n ? -total : total).toString().padStart(places + 1, '0');
  const split = digits.length - places;
  const fraction = digits.slice(split).replace(/0+$/, '');
  return sign + digits.slice(0, split) + (fraction ? '.' + fraction : '');
}

async function readSources(sql: Sql, path: GoalPath, environmentId: string, alias: string) {
  const keys = [...goalKey(path)];
  const { rows: owners } = await sql.query(`SELECT to_jsonb(g) AS row FROM v2.goals g WHERE (g.scope_id,g.goal_id)=($1,$2)
    AND v2.run_checkpoint_owner(g.scope_id,g.goal_id)`, keys);
  if (owners.length !== 1) return unavailable();
  const head = await readGoalHead(sql, path, environmentId);
  const { rows } = await sql.query(`WITH reservations AS (
      SELECT * FROM v2.usage_reservations WHERE (scope_id,goal_id)=($1,$2)
    )
    SELECT 'goal_heads' AS source,to_jsonb(t) AS row FROM v2.goal_heads t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'inbox',to_jsonb(t) FROM v2.inbox t WHERE (t.scope_id,t.goal_id)=($1,$2) AND t.body->>'sequence'='1'
      UNION ALL SELECT 'request_bindings',to_jsonb(t) FROM v2.request_bindings t
        WHERE (t.scope_id,t.environment_id)=($1,$3) AND (t.goal_id=$2 OR (t.request_namespace=$4 AND t.request_id=$5))
      UNION ALL SELECT 'request_revisions',to_jsonb(t) FROM v2.request_revisions t JOIN v2.request_bindings b
        USING (environment_id,scope_id,request_namespace,request_id)
        WHERE (b.scope_id,b.goal_id,b.environment_id,b.request_namespace,b.request_id)=($1,$2,$3,$4,$5)
      UNION ALL SELECT 'plan_versions',to_jsonb(t) FROM v2.plan_versions t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'approvals',to_jsonb(t) FROM v2.approvals t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'scheduler_claims',to_jsonb(t) FROM v2.scheduler_claims t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'executions',to_jsonb(t) FROM v2.executions t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'leases',to_jsonb(t) FROM v2.leases t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'action_intents',to_jsonb(t) FROM v2.action_intents t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'delivery_attempts',to_jsonb(t) FROM v2.delivery_attempts t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'effect_receipts',to_jsonb(t) FROM v2.effect_receipts t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'pilot_planning_envelopes',to_jsonb(t) FROM v2.pilot_planning_envelopes t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'pilot_planner_turns',to_jsonb(t) FROM v2.pilot_planner_turns t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'pilot_critique_runs',to_jsonb(t) FROM v2.pilot_critique_runs t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'pilot_critic_turns',to_jsonb(t) FROM v2.pilot_critic_turns t WHERE (t.scope_id,t.goal_id)=($1,$2)
      UNION ALL SELECT 'plan_critique_entries',to_jsonb(t) FROM v2.plan_critique_entries t JOIN v2.pilot_critique_runs c
        USING (scope_id,goal_id,plan_digest)
        WHERE (t.scope_id,t.goal_id)=($1,$2) AND t.attested AND t.body->>'kind'='verdict'
      UNION ALL SELECT 'usage_reservations',to_jsonb(t) FROM reservations t
      UNION ALL SELECT 'usage_ledger',to_jsonb(t) FROM v2.usage_ledger t JOIN reservations USING (scope_id,invocation_id)
      UNION ALL SELECT 'g3_reservations',to_jsonb(t) FROM v2.g3_reservations t JOIN reservations USING (scope_id,invocation_id)`,
  [...keys, environmentId, pilotRequestNamespace, alias]);
  const envelopes = rows.filter(row => row.source === 'pilot_planning_envelopes').map(row => sourceRow.parse(row.row))
    .sort((a, b) => Number(a.revision) - Number(b.revision));
  const critiqueRuns = rows.filter(row => row.source === 'pilot_critique_runs').map(row => sourceRow.parse(row.row))
    .sort((a, b) => Number(a.revision) - Number(b.revision));
  const refs: z.infer<typeof reference>[] = [];
  const buckets = new Map<Source, z.infer<typeof sourceRow>[]>();
  for (const raw of [{ source: 'goals', row: owners[0]?.row }, ...rows]) {
    const source = reference.shape.source.parse(raw.source);
    const row = checkpointRow(source, raw.row);
    if (source === 'pilot_planner_turns' || source === 'pilot_critic_turns') {
      // Keep the V1 reference and digest of legacy turns stable across the additive migration.
      if (row.attempt == null) {
        delete row.attempt;
        delete row.granted_at;
        delete row.dispatch_state;
      }
    }
    const key = sources[source].map(column => String(keyPart.parse(row[column])));
    if ((source === 'pilot_planning_envelopes' && row.revision !== envelopes[0]?.revision)
      || (source === 'pilot_critique_runs' && row.revision !== critiqueRuns[0]?.revision)) key.push(String(keyPart.parse(row.revision)));
    if (source === 'pilot_critic_turns' && Number(row.attempt) > 1) key.push(id.parse(row.invocation_id));
    if (source === 'pilot_critic_turns' && row.plan_digest !== critiqueRuns[0]?.plan_digest) key.push(digest.parse(row.plan_digest));
    const origin = { environmentId, goalPath: path, source, key };
    refs.push({ scope: path.scope, version: 1, source, key, digest: canonicalDigest(row), provenance: canonicalDigest(origin) });
    const bucket = buckets.get(source);
    if (bucket) bucket.push(row);
    else buckets.set(source, [row]);
  }
  const read = (source: Source) => buckets.get(source) ?? [];
  const [created] = read('inbox');
  const original = EventSchema.safeParse(created?.body).data;
  if (!original || canonicalDigest(original.path) !== canonicalDigest(path) || original.kind !== 'goal_phase') return unavailable();

  const bindings = read('request_bindings');
  if (bindings.length > 1) return unavailable();
  const [binding] = bindings;
  let requestRevision = 1;
  if (binding) {
    if (binding.goal_id !== path.goalId || binding.request_namespace !== pilotRequestNamespace
      || binding.request_id !== alias || binding.create_command_id !== original.commandId) return unavailable();
    const revisions = read('request_revisions');
    const ordered = z.array(z.object({ request_revision: positive, input_digest: digest,
      parent_digest: digest.nullable(), command_id: id })).parse(revisions).sort((a, b) => a.request_revision - b.request_revision);
    if (!ordered.length || ordered[0]?.command_id !== original.commandId || ordered.some((row, i) =>
      row.request_revision !== i + 1 || row.parent_digest !== (ordered[i - 1]?.input_digest ?? null))) return unavailable();
    requestRevision = ordered.length;
  }

  const planRows = read('plan_versions');
  const plan = head.plan_id === null ? null : planRow.parse(planRows.find(row => row.plan_id === head.plan_id));
  if (plan && planDigest(PlanVersionSchema.parse(plan.body)) !== plan.digest) return invalid();
  const approvals = read('approvals');
  const claims = read('scheduler_claims');
  const envelope = envelopes.at(-1);
  const planner = read('pilot_planner_turns').find(turn => turn.revision === envelope?.revision && turn.dispatch_state !== 'absent');
  const critique = critiqueRuns.find(run => run.revision === envelope?.revision);
  const critics = read('pilot_critic_turns').filter(turn => turn.plan_digest === critique?.plan_digest && turn.dispatch_state !== 'absent');
  const verdicts = read('plan_critique_entries');
  const reservations = read('usage_reservations');
  const ledger = read('usage_ledger').map(row => ledgerRow.parse(row));
  const bookings = read('g3_reservations').map(row => accounting.parse(row));
  const author = planner?.author == null ? null : authorSchema.parse(planner.author);
  const candidate = author?.planDigest;
  if ((planner || critique) && !envelope) return invalid();
  if (critique && (!candidate || candidate !== critique.plan_digest)) return invalid();
  const turns = [planner, ...disciplines.map(slot => critics.find(turn => turn.slot === slot))];
  const settlements = new Map(ledger.flatMap(({ invocation_id, body }) =>
    body.kind === 'settlement' ? [[invocation_id, body] as const] : []));
  const adjustments = new Map<string, Adjustment[]>();
  for (const { invocation_id, body } of ledger) {
    if (body.kind !== 'adjustment') continue;
    const charge = settlements.get(invocation_id);
    if (body.adjustsRecordId !== charge?.recordId) continue;
    if (canonicalDigest(body.invocation) !== canonicalDigest(charge.invocation)) return invalid();
    const entries = adjustments.get(invocation_id);
    if (entries) entries.push(body);
    else adjustments.set(invocation_id, [body]);
  }
  const completed = turns.map((turn, i) => {
    if (!turn) return false;
    const invocation = id.parse(turn.invocation_id);
    const phase = i === 0 ? 'plan' : 'critique';
    const reservation = UsageInvocationSchema.safeParse(reservations.find(row => row.invocation_id === invocation)?.body).data;
    const role = i === 0 ? 'synthesis' : 'challenger';
    const charge = settlements.get(invocation);
    const observation = turn.observation == null ? null : observationSchema.parse(turn.observation);
    if (!reservation || reservation.phase !== phase || reservation.agentRole !== role
      || reservation.work.kind !== 'planning' || reservation.work.goalId !== path.goalId
      || canonicalDigest(reservation.scope) !== canonicalDigest(path.scope)
      || !bookings.some(row => row.invocation_id === invocation)
      || !ledger.some(row => row.invocation_id === invocation && row.body.kind === 'reservation'
        && canonicalDigest(row.body.invocation) === canonicalDigest(reservation))
      || (charge && canonicalDigest(charge.invocation) !== canonicalDigest(reservation))) return invalid();
    if (i === 0 && author && (author.invocationId !== invocation || author.observationDigest !== observation?.digest
      || author.providerRequestId !== charge?.providerRequestId || charge.cost.kind !== 'provider_billed'
      || charge.outcome !== 'succeeded')) return invalid();
    if (i !== 0 && charge?.outcome === 'succeeded' && (!turn.lease_closed || !turn.session_id || !observation
      || !charge.raw.some(raw => raw.source === 'claude_result' && raw.eventId === turn.session_id))) return invalid();
    if (i === 0) return Boolean(author);
    const verdict = verdicts.find(row => row.plan_digest === turn.plan_digest && row.entry_id === turn.slot);
    if (!verdict) return false;
    const body = z.object({ slot: id, sessionId: id, invocationId: id, requestDigest: digest }).safeParse(verdict.body).data;
    if (!body || body.slot !== turn.slot || body.sessionId !== turn.session_id || body.invocationId !== invocation
      || body.requestDigest !== turn.request_digest || charge?.outcome !== 'succeeded') return invalid();
    return true;
  });
  const pendingIndex = completed.indexOf(false);
  if (pendingIndex !== -1 && completed.slice(pendingIndex + 1).includes(true)) return invalid();

  const active = claims.filter(row => row.plan_id === head.plan_id
    && typeof row.disposition === 'string' && ['active', 'leased', 'succeeded'].includes(row.disposition));
  if (active.some(row => row.plan_digest !== plan?.digest || !approvals.some(approval => approval.approval_id === row.approval_id))) return invalid();
  const outstanding = active.filter(row => row.disposition !== 'succeeded');
  const claim = outstanding.length === 1 ? outstanding[0] : active.length === 1 ? active[0] : undefined;
  const approval = claim ? approvals.find(row => row.approval_id === claim.approval_id)
    : approvals.filter(row => row.plan_id === head.plan_id).sort((a, b) => Number(b.decision_sequence) - Number(a.decision_sequence))[0];
  if (claim && (!approval || claim.plan_digest !== plan?.digest)) return invalid();
  refs.sort((a, b) => {
    const left = JSON.stringify([a.source, a.key]);
    const right = JSON.stringify([b.source, b.key]);
    return left < right ? -1 : Number(left > right);
  });
  const cancelled = intakeCancelled(head);
  const state = facts.parse({
    goalPath: path, logicalRunId: 'goal-' + workflowKey(environmentId, path), requestRevision,
    planDigest: plan?.digest ?? candidate ?? null, approvalId: approval?.approval_id ?? null,
    claimRequestId: claim?.request_id ?? null,
    stepCursor: pendingIndex === -1 ? (plan || cancelled ? null : 'publish') : planningSteps[pendingIndex], refs,
  });
  let phase = cancelled ? 'cancelled' : head.workflow_phase ?? 'intake';
  if (phase === 'intake' && !plan) {
    if (author) phase = 'critiquing';
    else if (envelope) phase = 'planning';
  }
  let resume: { resumeDisposition: 'terminal' | 'reconcile_required' }
    | { resumeFrom: 'claim_successor'; expectedGeneration: number } | undefined;
  if (head.workflow_terminal_pending || ['cancelling', 'cancelled', 'completed', 'abandoned'].includes(phase)) {
    resume = { resumeDisposition: 'terminal' };
  } else if (outstanding.length > 1) {
    resume = { resumeDisposition: 'reconcile_required' };
  } else if (claim?.disposition === 'leased'
      && (await sql.query("SELECT to_regclass('v2.g5_publish_absences') IS NOT NULL AS ready")).rows[0]?.ready === true
      && (await sql.query(`SELECT 1 FROM v2.g5_publish_absences a WHERE (a.scope_id,a.goal_id,a.request_id)=($1,$2,$3)
        UNION SELECT 1 FROM v2.g5_publish_pull_successors p WHERE (p.scope_id,p.goal_id,p.request_id)=($1,$2,$3)`,
        [...goalKey(path), claim.request_id])).rowCount === 1) {
    resume = { resumeFrom: 'claim_successor', expectedGeneration: head.recovery_generation };
  } else if (claim && (claim.disposition !== 'active' || executionSources.some(source => read(source).length > 0))) {
    resume = { resumeDisposition: 'reconcile_required' };
  } else if (claim && typeof claim.expires_at === 'string' && Date.parse(claim.expires_at) <= Date.parse(await databaseTime(sql))) {
    resume = { resumeFrom: 'claim_successor', expectedGeneration: head.recovery_generation };
  }
  return { state, projection: {
    phase,
    ...resume,
    firstPendingStep: state.stepCursor,
    receipts: refs.filter(ref => ref.source === 'usage_ledger' && settlements.get(ref.key[0] ?? '')?.recordId === ref.key[1]),
    budget: { reservations: reservations.length, settlements: settlements.size,
      bookedMicros: bookings.reduce((sum, row) => sum + row.micros, 0),
      costs: Array.from(settlements, ([invocationId, charge]) => {
        const { cost } = charge;
        const entries = adjustments.get(invocationId);
        if (!entries) return { invocationId, cost };
        const amounts = entries.map(entry => (entry.direction === 'credit' ? '-' : '') + entry.amount);
        return { invocationId, cost: 'amount' in cost ? { ...cost, amount: sumUsd([cost.amount, ...amounts]) } : cost,
          adjustmentUsd: sumUsd(amounts) };
      })
        .sort((a, b) => a.invocationId < b.invocationId ? -1 : Number(a.invocationId > b.invocationId)) },
  } };
}

async function readLineageRows(sql: Sql, path: GoalPath) {
  return (await sql.query(`SELECT c.sequence,c.schema_version,c.manifest,c.manifest_digest,c.parent_digest,
      o.manifest_digest AS receipt_digest,o.source_cutoff FROM v2.run_checkpoints c LEFT JOIN v2.run_checkpoint_outbox o USING (scope_id,goal_id,sequence)
    WHERE (c.scope_id,c.goal_id)=($1,$2) ORDER BY c.sequence`, [...goalKey(path)])).rows;
}

function verifyLineage(rows: Record<string, unknown>[], path: GoalPath, refs: z.infer<typeof reference>[]) {
  let parent: Receipt | undefined;
  const history = new Map<string, Receipt>();
  const refKey = (ref: z.infer<typeof reference>) => JSON.stringify([ref.source, ref.key]);
  const current = new Map(refs.map(ref => [refKey(ref), ref]));
  for (const [index, raw] of rows.entries()) {
    const row = lineageRow.safeParse(raw).data;
    if (!row) return invalid();
    if (row.schema_version !== 1) return deny('run_checkpoint_version_unsupported');
    const saved = parseReceipt({ manifest: row.manifest, digest: row.manifest_digest });
    if (row.receipt_digest !== saved.digest || row.source_cutoff !== saved.manifest.cutoff
      || row.sequence !== index + 1 || saved.manifest.sequence !== row.sequence
      || row.parent_digest !== (parent?.digest ?? null) || row.parent_digest !== saved.manifest.parentDigest
      || canonicalDigest(saved.manifest.goalPath) !== canonicalDigest(path)) return invalid();
    // Planning envelopes are immutable, so historical pins can also be verified directly.
    const savedPin = saved.manifest.refs.find(ref => ref.source === 'pilot_planning_envelopes');
    if (!savedPin && saved.manifest.refs.some(ref => ref.source === 'pilot_planner_turns')) return invalid();
    const firstPending = saved.manifest.stepCursor;
    const completed = firstPending === null || firstPending === 'publish' ? planningSteps.length : planningSteps.indexOf(firstPending);
    for (const ref of saved.manifest.refs) {
      const immutable = ref.source === 'pilot_planning_envelopes' || ref.source === 'pilot_critique_runs'
        || ref.source === 'plan_critique_entries' || ref.source === 'usage_ledger'
        || ref.source === 'usage_reservations' || ref.source === 'g3_reservations';
      if (!immutable && ref.source !== 'pilot_planner_turns' && ref.source !== 'pilot_critic_turns') continue;
      const actual = current.get(refKey(ref));
      if (!actual || actual.provenance !== ref.provenance) return invalid();
      const settled = ref.source === 'pilot_planner_turns' ? completed > 0
        : planningSteps.slice(1, completed).some(slot => slot === ref.key[0]);
      if ((immutable || settled) && canonicalDigest(actual) !== canonicalDigest(ref)) return invalid();
    }
    parent = saved;
    history.set(saved.digest, saved);
  }
  return { parent, history };
}

function checkpointScope(context: TenantContext, inputAlias: string) {
  if (context.channel !== 'cli' || context.principal.role !== 'owner') return unavailable();
  const alias = id.parse(inputAlias);
  const scope = GoalPathSchema.shape.scope.parse(context.principal.scope);
  return { alias, path: { scope, goalId: 'g5-' + canonicalDigest({ scope, runId: alias }) } };
}

function withCheckpointRead<T>(broker: Pick<ConnectionBroker, 'run'>, context: TenantContext, path: GoalPath,
  purpose: CheckpointPurpose, use: (sql: Sql) => Promise<T>) {
  return broker.run(context, { purpose, action: 'read', snapshot: true }, async sql => {
    await sql.query("SELECT set_config('v2.checkpoint_goal',$1,true)", [path.goalId]);
    await sql.query("SET LOCAL timezone = 'UTC'");
    return use(sql);
  });
}

export function verifyPilotPlanningCheckpoint(broker: Pick<ConnectionBroker, 'run'>, context: TenantContext,
  environmentId: string, inputAlias: string) {
  const { path, alias } = checkpointScope(context, inputAlias);
  return withCheckpointRead(broker, context, path, 'planning', async sql => {
    const owner = await sql.query('SELECT v2.run_checkpoint_owner($1,$2) AS allowed', [...goalKey(path)]);
    if (owner.rows[0]?.allowed !== true) return unavailable();
    const rows = await readLineageRows(sql, path);
    if (rows.length === 0) return;
    const { state } = await readSources(sql, path, environmentId, alias);
    const { parent } = verifyLineage(rows, path, state.refs);
    if (parent?.manifest.planDigest && parent.manifest.planDigest !== state.planDigest) return invalid();
  });
}

async function checkpoint(broker: Pick<ConnectionBroker, 'run'>, policy: IngressPolicy, context: TenantContext,
  environmentId: string, inputAlias: string, purpose: CheckpointPurpose, expected?: Receipt) {
  const { path, alias } = checkpointScope(context, inputAlias);
  const request = await ingressRequest(policy, context, 'goal.read', goalResource(path), purpose);
  return withCheckpointRead(broker, context, path, purpose, async sql => {
    if (!policy.gate.checkIn) return unavailable();
    await policy.gate.checkIn(sql, context, request, { kind: 'read' });
    const { state, projection } = await readSources(sql, path, environmentId, alias);
    const { parent, history } = verifyLineage(await readLineageRows(sql, path), path, state.refs);
    const cutoff = canonicalDigest(state);
    const alreadyCommitted = expected && history.get(expected.digest);
    if (alreadyCommitted) return { ...alreadyCommitted, projection: null };
    const sameCutoff = parent?.manifest.cutoff === cutoff;
    const manifest = manifestV1.parse({
      ...state, schemaVersion: 1, cutoff,
      sequence: sameCutoff ? parent.manifest.sequence : (parent?.manifest.sequence ?? 0) + 1,
      parentDigest: sameCutoff ? parent.manifest.parentDigest : parent?.digest ?? null,
    });
    const receipt = { manifest, digest: canonicalDigest(manifest) };
    if (sameCutoff && parent.digest !== receipt.digest) return invalid();
    if (expected) {
      if (expected.digest !== receipt.digest) return deny('run_checkpoint_conflict');
      const keys = [...goalKey(path), manifest.sequence, receipt.digest];
      const inserted = await sql.query(`INSERT INTO v2.run_checkpoints
        (scope_id,goal_id,sequence,manifest_digest,parent_digest,schema_version,manifest)
        VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
      [...keys, manifest.parentDigest, manifest.schemaVersion, manifest]);
      if (inserted.rowCount !== 1) return deny('run_checkpoint_conflict');
      const subject = context.principal.subject;
      await sql.query(`INSERT INTO v2.run_checkpoint_outbox
        (scope_id,goal_id,sequence,manifest_digest,actor_id,principal_id,source_cutoff) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [...keys, subject.actorId, subject.principalId, cutoff]);
    }
    return { ...receipt, projection };
  });
}

export function readRunCheckpoint(broker: Pick<ConnectionBroker, 'run'>, policy: IngressPolicy, context: TenantContext,
  environmentId: string, alias: string, purpose: CheckpointPurpose = 'planning') {
  return checkpoint(broker, policy, context, environmentId, alias, purpose);
}

export async function commitRunCheckpoint(broker: Pick<ConnectionBroker, 'run'>, policy: IngressPolicy, context: TenantContext,
  environmentId: string, alias: string, input: unknown, purpose: CheckpointPurpose = 'planning') {
  const expected = parseReceipt(input);
  try {
    await checkpoint(broker, policy, context, environmentId, alias, purpose, expected);
  } catch (error) {
    // Repeatable-read may lose the unique-key race before it can see the winner.
    if (typeof error !== 'object' || error === null || !('code' in error) || error.code !== '40001') throw error;
    await checkpoint(broker, policy, context, environmentId, alias, purpose, expected);
  }
  return expected;
}

const resumeSources = ['goal_heads', 'plan_versions', 'approvals', 'scheduler_claims',
  'request_bindings', 'request_revisions'] as const;

// Called only when the Goal head is the single ref whose full digest moved. It returns true only after proving the
// current head is the checkpointed head advanced by run renewals alone (#587); every other ref stays full-digest.
export type GoalHeadContinuity = (current: Record<string, unknown>, original: string,
  checkpoint: { environmentId: string; logicalRunId: string; requestRevision: number }) => Promise<boolean>;

export function goalHeadDigest(row: Record<string, unknown>) {
  return canonicalDigest(checkpointRow('goal_heads', row));
}

export async function checkClaimCheckpoint(sql: Sql, path: TaskPath, checkpointDigest: string,
  predecessor: { requestId: string; planDigest: string; approvalId: string }, continuity?: GoalHeadContinuity) {
  const goalPath = { scope: path.scope, goalId: path.goalId };
  const keys = [...goalKey(path)];
  await sql.query("SELECT set_config('v2.checkpoint_goal',$1,true)", [path.goalId]);
  await sql.query("SET LOCAL timezone = 'UTC'");
  const { rows: [row] } = await sql.query(`SELECT c.manifest,o.source_cutoff,v2.setting('environment') AS environment
    FROM v2.run_checkpoints c JOIN v2.run_checkpoint_outbox o USING (scope_id,goal_id,sequence,manifest_digest)
    WHERE (c.scope_id,c.goal_id,c.manifest_digest)=($1,$2,$3) AND NOT EXISTS (
      SELECT 1 FROM v2.run_checkpoints newer WHERE (newer.scope_id,newer.goal_id)=(c.scope_id,c.goal_id)
        AND newer.sequence>c.sequence)`, [...keys, checkpointDigest]);
  if (!row) return null;
  const { manifest } = parseReceipt({ manifest: row.manifest, digest: checkpointDigest });
  const environmentId = id.parse(row.environment);
  if (row.source_cutoff !== manifest.cutoff || canonicalDigest(manifest.goalPath) !== canonicalDigest(goalPath)
    || manifest.logicalRunId !== 'goal-' + workflowKey(environmentId, goalPath)
    || manifest.planDigest !== predecessor.planDigest || manifest.approvalId !== predecessor.approvalId
    || manifest.claimRequestId !== predecessor.requestId || manifest.stepCursor !== null) return null;

  const { rows } = await sql.query(`WITH binding AS (
      SELECT * FROM v2.request_bindings WHERE (scope_id,goal_id,environment_id,request_namespace)=($1,$2,$6,$7)
    )
    SELECT 'goal_heads' AS source,to_jsonb(t) AS row FROM v2.goal_heads t WHERE (t.scope_id,t.goal_id)=($1,$2)
    UNION ALL SELECT 'plan_versions',to_jsonb(t) FROM v2.plan_versions t WHERE (t.scope_id,t.goal_id,t.plan_id)=($1,$2,$3)
    UNION ALL SELECT 'approvals',to_jsonb(t) FROM v2.approvals t WHERE (t.scope_id,t.goal_id,t.approval_id)=($1,$2,$4)
    UNION ALL SELECT 'scheduler_claims',to_jsonb(t) FROM v2.scheduler_claims t WHERE (t.scope_id,t.goal_id,t.request_id)=($1,$2,$5)
    UNION ALL SELECT 'request_bindings',to_jsonb(t) FROM binding t
    UNION ALL SELECT 'request_revisions',to_jsonb(t) FROM v2.request_revisions t JOIN binding b
      USING (scope_id,environment_id,request_namespace,request_id)`,
  [...keys, path.planId, predecessor.approvalId, predecessor.requestId, environmentId, pilotRequestNamespace]);
  // A replanned Goal pins every plan version. The claim resumes on its own plan, whose digest is pinned above.
  const relevant = manifest.refs.filter(ref => resumeSources.some(source => source === ref.source)
    && (ref.source !== 'plan_versions' || ref.key[0] === path.planId)
    && (ref.source !== 'approvals' || ref.key[0] === predecessor.approvalId)
    && (ref.source !== 'scheduler_claims' || ref.key[0] === predecessor.requestId));
  if (rows.length !== relevant.length || Math.max(1, rows.filter(row => row.source === 'request_revisions').length) !== manifest.requestRevision) return null;
  const verified: string[] = [];
  let head: Record<string, unknown> | undefined;
  for (const raw of rows) {
    const source = reference.shape.source.parse(raw.source);
    const value = checkpointRow(source, raw.row);
    const key = sources[source].map(column => String(keyPart.parse(value[column])));
    if (source === 'goal_heads') head = value;
    verified.push(canonicalDigest({ scope: path.scope, version: 1, source, key, digest: canonicalDigest(value),
      provenance: canonicalDigest({ environmentId, goalPath, source, key }) }));
  }
  if (new Set(verified).size !== rows.length) return null;
  const unmatched = relevant.filter(ref => !verified.includes(canonicalDigest(ref)));
  if (unmatched.length) {
    const [original] = unmatched;
    const provenance = canonicalDigest({ environmentId, goalPath, source: 'goal_heads', key: [path.goalId] });
    if (unmatched.length !== 1 || original?.source !== 'goal_heads' || !head || !continuity
        || original.key.length !== 1 || original.key[0] !== path.goalId || original.provenance !== provenance
        || !await continuity(head, original.digest, { environmentId, logicalRunId: manifest.logicalRunId,
          requestRevision: manifest.requestRevision })) return null;
  }
  return { logicalRunId: manifest.logicalRunId, requestRevision: manifest.requestRevision,
    reconcileRequired: manifest.refs.some(ref => executionSources.some(source => source === ref.source)) };
}
