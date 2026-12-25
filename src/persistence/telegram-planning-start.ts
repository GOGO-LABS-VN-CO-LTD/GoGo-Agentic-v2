import { z } from 'zod';
import { canonicalDigest, canonicalize, sha256 } from '../contracts/digests.ts';
import { GrantSchema, ToolManifestSchema } from '../contracts/expansion.ts';
import type { Grant } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { requireContext } from '../contracts/identity.ts';
import { deny, digest, DomainDenial, EvidenceRefSchema, id, ProductSchema } from '../contracts/scope.ts';
import type { EvidenceRef, PlanPath } from '../contracts/scope.ts';
import { UsageInvocationSchema, UsageLedgerRecordSchema } from '../contracts/usage.ts';
import type { UsageInvocation } from '../contracts/usage.ts';
import type { ArtifactEncryption } from './brain.ts';
import { apiReserveMicros, reserveG3 } from './benchmark.ts';
import { assertControlGrant } from './commands.ts';
import type { EffectsPolicy } from './effects.ts';
import { requireEffectsPolicy } from './effects.ts';
import { ingressRequest } from './ingress-policy.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';
import { scopeKey } from './postgres.ts';
import type { PlanningGrantBinding, TelegramPlanningAttempts } from './telegram-planning-claim.ts';
import { appendUsage } from './usage.ts';
import { ClaimedTurnSchema } from './telegram-planning-turns.ts';
import type { ClaimedTurn } from './telegram-planning-turns.ts';
import { CliReceipt, hasTerminalReceipt, lost, settlement } from '../reasoning/receipt.ts';
import { providerVerifiedModel } from '../contracts/cli.ts';
import { launcherTool, modelIdentity } from '../reasoning/routes.ts';
import type { RouteSelection } from '../reasoning/routes.ts';

// TGP-P1b storage commit 1 (#574, tgp1b-storage.md §1): the one physical start of a prepared claimed turn and its
// settlement. Mirrors the G5 pilot pre-plan start (effects.ts `startPilotRead`), bound to the claimed attempt instead
// of a Goal-head envelope: no plan, task, execution or delivery row; one invocation per (attempt, slot), never re-minted
// on retry; the registry allow row links to the 0116 start row (lease epoch 1).

export class ClaimedTurnInProgress extends DomainDenial {
  constructor(readonly retryAfterMs: number) { super('claimed_planning_in_progress'); }
}

const operation = 'effect.preplan_read';
const purpose = 'reason';
const access = { purpose, action: 'read', recoveryShared: true } as const;
export const CLAIMED_SYNTHESIS_LEASE_MS = 180_000;

export type ClaimedStart = {
  broker: Pick<ConnectionBroker, 'run'>; policy: EffectsPolicy; context: TenantContext;
  planning: Pick<TelegramPlanningAttempts, 'fence' | 'grantOf'>;
  turn: ClaimedTurn; turnDigest: string; route: RouteSelection; leaseMs: number; signal: AbortSignal;
};

// The attempt's reserved plan path: the policy binding names it; nothing is written under it before publish.
export const claimedPlanPath = (turn: ClaimedTurn): PlanPath => {
  const { work } = turn.invocation;
  if (work.kind !== 'planning' || work.goalId === null) return deny('claimed_turn_binding');
  return { scope: ProductSchema.parse(turn.invocation.scope), goalId: work.goalId, planId: turn.claim.planId };
};

export async function startClaimedPlanningTurn(input: ClaimedStart) {
  const { broker, policy, context, planning, route, signal } = input;
  const gate: EffectsPolicy['gate'] = policy.gate;
  const turn = ClaimedTurnSchema.parse(input.turn);
  const turnDigest = digest.parse(input.turnDigest);
  if (canonicalDigest(turn) !== turnDigest) return deny('claimed_turn_binding');
  requireEffectsPolicy(policy);
  requireContext(context, turn.invocation.scope, context.scopeEpoch);
  const path = claimedPlanPath(turn);
  const { invocation } = turn;
  const role = turn.role;
  const tool = launcherTool(route.provider, turn.window);
  if (tool.manifestId !== turn.tool.manifestId || tool.manifestVersion !== turn.tool.manifestVersion
      || canonicalDigest(invocation.requested) !== canonicalDigest(modelIdentity(route))
      || invocation.route !== (route.provider === 'openrouter' ? 'api' : 'claude_cli')) {
    return deny('claimed_turn_binding');
  }
  const reserve = route.provider === 'openrouter' ? apiReserveMicros(invocation) ?? deny('budget_reservation_unavailable') : 0;
  const resource = { kind: 'tool', scope: path.scope, resourceId: tool.manifestId } as const;
  const binding: PlanningGrantBinding = role === 'synthesis' ? 'caller_preplan_synthesis' : 'caller_preplan_challenger';
  const revision = turn.createCursor.sequence;
  const approval = { path, taskId: turn.turnId, planDigest: turnDigest };
  // The caller grant is the attempt's own by (attempt, binding): never a lookup by tool, which two Goals share.
  const pinned = await planning.grantOf(turn.claim, binding);
  if (!pinned || pinned.capability.resource.kind !== 'tool' || pinned.capability.resource.resourceId !== resource.resourceId) {
    return deny('claimed_planning_grant');
  }
  const lookup = await ingressRequest(policy, context, operation, resource, purpose,
    { correlationId: invocation.invocationId, expectedRevision: revision, approval },
    { grantId: pinned.grantId, revision: pinned.revision, revokeEpoch: pinned.revokeEpoch });
  const readGrant = async (sql: Sql): Promise<Grant> => {
    const live = GrantSchema.safeParse(await planning.grantOf(turn.claim, binding, sql)).data;
    // 0115 caller grants are their own capability (capabilityId = grantId) on exactly the launcher resource.
    if (!live || live.kind !== 'direct' || canonicalDigest(live.capability.resource) !== canonicalDigest(resource)
        || !live.capability.exportAllowed || live.capability.action !== 'read' || live.capability.purpose !== purpose
        || live.grantId !== lookup.grant?.grantId) return deny('claimed_planning_grant');
    await assertControlGrant(sql, live);
    return live;
  };
  const leaseId = id.parse(`tgp-lease-${canonicalDigest(['tgp-lease-v1', invocation.invocationId, turnDigest])}`);
  const goal = { scope: path.scope, goalId: path.goalId };
  const lease = await broker.run(context, access, async sql => {
    await planning.fence(sql, turn.claim, goal);
    const stored = (await sql.query(`SELECT turn_digest FROM v2.telegram_planning_turns
      WHERE scope_id = v2.selected_scope() AND turn_id = $1`, [turn.turnId])).rows[0];
    if (stored?.turn_digest !== turnDigest) return deny('claimed_turn_binding');
    const previous = (await sql.query(`SELECT dispatch_state, observation IS NOT NULL AS observed,
        GREATEST(0, ceil(extract(epoch FROM (lease_expires_at - clock_timestamp())) * 1000))::float8 AS lease_remaining_ms
      FROM v2.telegram_planning_starts WHERE scope_id = v2.selected_scope() AND turn_id = $1`, [turn.turnId])).rows[0];
    if (previous) {
      // One physical start per turn: a retry never starts again. A live lease waits; anything else is settled from the
      // stored row (observation, or absent after the lease ran out undispatched).
      const remaining = z.number().nonnegative().parse(previous.lease_remaining_ms);
      if (!previous.observed && previous.dispatch_state !== 'absent' && remaining > 0) throw new ClaimedTurnInProgress(remaining);
      return deny('claimed_planning_started');
    }
    const manifest = await sql.query(`SELECT t.body, t.digest FROM v2.tool_manifests t JOIN v2.tool_enablement e
      USING (scope_id,manifest_id,manifest_version) WHERE t.scope_id=$1 AND t.manifest_id=$2 AND t.manifest_version=$3 AND e.enabled`,
    [scopeKey(path.scope), tool.manifestId, tool.manifestVersion]);
    const registered = ToolManifestSchema.safeParse(manifest.rows[0]?.body).data;
    if (!registered || registered.approvalClass !== 'read_only' || !registered.enabled || registered.destination !== tool.destination
        || registered.budgetScopeId !== turn.window || canonicalDigest(registered.workspace) !== canonicalDigest(path.scope)
        || canonicalDigest(registered.capability.resource) !== canonicalDigest(resource)
        || registered.capability.action !== 'read' || !registered.capability.exportAllowed
        || registered.argumentSchemaVersion !== tool.argumentSchemaVersion || registered.capability.capabilityId !== tool.capabilityId
        || canonicalDigest(registered) !== manifest.rows[0]?.digest) return deny('reasoning_launcher_binding_mismatch');
    await reserveG3(sql, turn.window, invocation, reserve);
    const live = await readGrant(sql);
    const decision = await gate.authorizeIn(sql, context, { ...lookup, correlationId: invocation.invocationId,
      expectedRevision: revision, approval },
    { kind: 'attempt', attemptId: invocation.invocationId, leaseId, leaseEpoch: 1 }, {
      load: () => Promise.resolve({ approval: { kind: 'claimed_preplan', path, taskId: turn.turnId, revision,
        scopeEpoch: context.scopeEpoch, turnDigest, role } }),
    });
    if (!decision.epoch || !decision.grant) return deny('operation_not_authorized');
    const epoch = decision.epoch;
    return gate.withAuthorizedIn(sql, operation, decision, async token => {
      gate.requireAuthorizedOperation(token, operation, resource, epoch);
      signal.throwIfAborted();
      await sql.query('SELECT v2.lock_g2_window($1)', [turn.window]);
      const before = performance.now();
      const started = (await sql.query('SELECT v2.start_telegram_planning_turn($1,$2,$3,$4,$5) AS remaining',
        [turn.turnId, turn.claim.grantSetDigest, leaseId, input.leaseMs, live.expiresAt])).rows[0]?.remaining;
      const remaining = z.number().positive().safeParse(started).data ?? deny('claimed_planning_deadline');
      return { deadline: before + remaining, leaseId, leaseEpoch: 1, attemptId: invocation.invocationId, invocation };
    });
  }, signal);

  // Dispatch moves pending -> dispatched once under the create fence; a plain check keeps the lease honest while the
  // provider runs. Either failing aborts the call.
  const checkLease = async (lifetime: AbortSignal, dispatch = false) => {
    lifetime.throwIfAborted();
    if (performance.now() >= lease.deadline) return deny('claimed_planning_deadline');
    const ok = await broker.run(context, access, async sql => {
      if (dispatch) await planning.fence(sql, turn.claim, goal);
      return (await sql.query('SELECT v2.check_telegram_planning_start($1,$2,$3,$4) AS ok',
        [turn.turnId, turn.claim.grantSetDigest, lease.leaseId, dispatch])).rows[0]?.ok === true;
    }, lifetime);
    if (!ok || performance.now() >= lease.deadline) return deny('claimed_planning_deadline');
  };
  return { ...lease, checkLease };
}

const ClaimedObservation = z.strictObject({ output: z.json(), receipt: CliReceipt, billedUsd: z.number().nonnegative().optional() });
export type ClaimedObservation = z.infer<typeof ClaimedObservation>;
const Envelope = z.strictObject({ keyId: id, digest, ciphertext: z.base64() });
const ClaimedAuthor = z.strictObject({ replyDigest: digest, outputDigest: digest, observationDigest: digest, invocationId: id,
  providerRequestId: id });

function observationBinding(turn: ClaimedTurn, digestValue: string) {
  return { scope: turn.invocation.scope, brainId: 'reasoning-readback', reference: {
    evidenceId: canonicalDigest({ scope: turn.invocation.scope, attemptId: turn.attemptId, invocation: turn.invocation.invocationId }),
    revision: turn.createCursor.sequence, digest: digestValue,
  } };
}

// The sealed observation, its one settlement in the usage ledger, and the planner's authorship, all by turn ID. The
// settlement never calls the live check: an invocation that started always settles.
export class ClaimedPlanningStore {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly context: TenantContext,
    private readonly turn: ClaimedTurn, private readonly encryption: ArtifactEncryption, private readonly keyId: string) {}

  #run<T>(work: (sql: Sql) => Promise<T>) {
    return this.broker.run(this.context, { purpose: 'reason', action: 'read' }, work);
  }

  async #row(sql: Sql) {
    return (await sql.query(`SELECT s.*, r.body AS invocation, l.body AS settlement,
        GREATEST(0, ceil(extract(epoch FROM (s.lease_expires_at - clock_timestamp())) * 1000))::float8 AS lease_remaining_ms
      FROM v2.telegram_planning_starts s JOIN v2.usage_reservations r USING (scope_id, invocation_id)
      LEFT JOIN v2.usage_ledger l ON (l.scope_id, l.invocation_id, l.kind) = (s.scope_id, s.invocation_id, 'settlement')
      WHERE s.scope_id = v2.selected_scope() AND s.turn_id = $1`, [this.turn.turnId])).rows[0];
  }

  async observe(observation: ClaimedObservation) {
    const value = ClaimedObservation.parse(observation);
    if (!hasTerminalReceipt(value.receipt)) return deny('claimed_planning_reconciliation_required');
    const bytes = Buffer.from(canonicalize(1, value));
    const sealed = sha256(bytes);
    const ciphertext = await this.encryption.seal(this.keyId, bytes, observationBinding(this.turn, sealed));
    const envelope = { keyId: this.keyId, digest: sealed, ciphertext: ciphertext.toString('base64') };
    const state = await this.#run(async sql => (await sql.query('SELECT v2.record_telegram_planning_observation($1,$2::jsonb) AS state',
      [this.turn.turnId, JSON.stringify(envelope)])).rows[0]?.state);
    if (state !== 'recorded') return deny('claimed_planning_observation_conflict');
  }

  // Settles the one invocation from the stored row: its sealed observation, or `absent` (no dispatch before the lease
  // ran out) as a failed, unreported settlement. Undefined while nothing settled and nothing can settle yet.
  async settle() {
    const absent = await this.#run(async sql => (await sql.query('SELECT v2.record_telegram_planning_observation($1, NULL) AS state',
      [this.turn.turnId])).rows[0]?.state);
    const snapshot = await this.#run(sql => this.#row(sql));
    if (!snapshot) return undefined;
    const invocation = UsageInvocationSchema.parse(snapshot.invocation);
    if (canonicalDigest(invocation) !== canonicalDigest(this.turn.invocation)) return deny('claimed_turn_binding');
    if (absent === 'absent' || snapshot.dispatch_state === 'absent') {
      return this.#settleUnobserved({ ...settlement(invocation, { ...lost, raw: { source: 'unavailable', reason: 'not_reported' } }),
        outcome: 'failed' as const });
    }
    // Reconciled: the provider may have run and nothing was observed. Settled as a lost response, cost unknown.
    if (snapshot.reconciliation != null) return this.#settleUnobserved(settlement(invocation, lost));
    const stored = Envelope.safeParse(snapshot.observation).data;
    if (!stored) {
      const remaining = z.number().nonnegative().parse(snapshot.lease_remaining_ms);
      if (remaining > 0) throw new ClaimedTurnInProgress(remaining);
      // Dispatched with no observation after the lease: the provider may have run. Never settled as absent.
      return deny('claimed_planning_reconciliation_required');
    }
    const bytes = await this.encryption.open(stored.keyId, Buffer.from(stored.ciphertext, 'base64'),
      observationBinding(this.turn, stored.digest));
    if (sha256(bytes) !== stored.digest) return deny('artifact_digest_mismatch');
    const { receipt, output, billedUsd } = ClaimedObservation.parse(JSON.parse(Buffer.from(bytes).toString('utf8')));
    const expected = settlement(invocation, receipt, output !== null && billedUsd !== undefined, billedUsd);
    return this.#run(async sql => {
      const row = await this.#row(sql);
      if (!row || canonicalDigest(row.observation) !== canonicalDigest(stored)) return deny('claimed_planning_observation_conflict');
      const parsed = UsageLedgerRecordSchema.safeParse(row.settlement).data;
      // recordedAt and the billing period are the first settler's; every reported fact must match.
      const cost = (record: typeof expected) => record.cost.kind === 'provider_billed' ? record.cost.amount : null;
      if (row.settlement != null && (!parsed || parsed.kind !== 'settlement' || parsed.outcome !== expected.outcome
          || parsed.providerRequestId !== expected.providerRequestId || canonicalDigest(parsed.invocation) !== canonicalDigest(invocation)
          || canonicalDigest(parsed.raw) !== canonicalDigest(expected.raw) || canonicalDigest(parsed.units) !== canonicalDigest(expected.units)
          || canonicalDigest(parsed.served) !== canonicalDigest(expected.served) || parsed.servedSource !== expected.servedSource
          || cost(parsed) !== cost(expected))) {
        return deny('claimed_planning_settlement_mismatch');
      }
      if (!parsed) await appendUsage(sql, expected, claimedPlanPath(this.turn));
      return { usage: parsed?.kind === 'settlement' ? parsed : expected, output, outputDigest: canonicalDigest(output),
        observationDigest: stored.digest, author: row.author == null ? undefined : ClaimedAuthor.parse(row.author) };
    });
  }

  // A settlement without an observation (absent or reconciled): written once; a later settler converges on the stored
  // outcome and raw source.
  async #settleUnobserved(expected: ReturnType<typeof settlement>) {
    const usage = await this.#run(async sql => {
      const row = await this.#row(sql);
      if (!row?.settlement) {
        await appendUsage(sql, expected, claimedPlanPath(this.turn));
        return expected;
      }
      const parsed = UsageLedgerRecordSchema.safeParse(row.settlement).data;
      if (parsed?.kind !== 'settlement' || parsed.outcome !== expected.outcome || canonicalDigest(parsed.raw) !== canonicalDigest(expected.raw)
          || canonicalDigest(parsed.invocation) !== canonicalDigest(expected.invocation)) return deny('claimed_planning_settlement_mismatch');
      return parsed;
    });
    return { usage, output: null, outputDigest: canonicalDigest(null), observationDigest: null, author: undefined };
  }

  // The reconcile path for `claimed_planning_reconciliation_required` (reasoning reconcile.ts precedent): a dispatched
  // start whose lease ran out with no observation. The caller brings an independently verified stop; without one the
  // start stays parked. The definer closes the row once under the observation's row lock: an observation that won the
  // race is settled from, a late one conflicts. Never a second provider call. Undefined when nothing ever started.
  async reconcile(verifyStop: () => Promise<EvidenceRef | null>) {
    const snapshot = await this.#run(sql => this.#row(sql));
    if (!snapshot) return undefined;
    if (snapshot.observation != null || snapshot.reconciliation != null || snapshot.dispatch_state !== 'dispatched') return this.settle();
    const remaining = z.number().nonnegative().parse(snapshot.lease_remaining_ms);
    if (remaining > 0) throw new ClaimedTurnInProgress(remaining);
    const stop = await verifyStop();
    if (!stop) return deny('claimed_planning_stop_unverified');
    const proof = EvidenceRefSchema.parse(stop);
    const state = await this.#run(async sql => (await sql.query('SELECT v2.reconcile_telegram_planning_start($1,$2::jsonb) AS state',
      [this.turn.turnId, JSON.stringify(proof)])).rows[0]?.state);
    if (state !== 'reconciled' && state !== 'observed' && state !== 'absent') return deny('claimed_planning_reconciliation_required');
    return this.settle();
  }

  // The planner's reply is sealed as the attempt's candidate only after a verified, succeeded settlement on the pinned
  // served model.
  async author(replyDigest: string, settled: NonNullable<Awaited<ReturnType<ClaimedPlanningStore['settle']>>>, route: RouteSelection) {
    const { usage, outputDigest, observationDigest } = settled;
    const served = usage.kind === 'settlement' ? providerVerifiedModel(usage) : undefined;
    if (usage.kind !== 'settlement' || !served || canonicalDigest(modelIdentity(served)) !== canonicalDigest(modelIdentity(route))
        || usage.outcome !== 'succeeded' || usage.cost.kind !== 'provider_billed' || !usage.providerRequestId || observationDigest === null) {
      return deny('claimed_planning_author_unavailable');
    }
    const expected = ClaimedAuthor.parse({ replyDigest, outputDigest, observationDigest,
      invocationId: usage.invocation.invocationId, providerRequestId: usage.providerRequestId });
    if (settled.author && canonicalDigest(settled.author) !== canonicalDigest(expected)) return deny('claimed_planning_author_mismatch');
    const ok = await this.#run(async sql => (await sql.query('SELECT v2.record_telegram_planning_author($1,$2::jsonb) AS ok',
      [this.turn.turnId, JSON.stringify(expected)])).rows[0]?.ok);
    if (ok !== true) return deny('claimed_planning_author_mismatch');
    return { replyDigest, usage };
  }
}
export type { UsageInvocation };
