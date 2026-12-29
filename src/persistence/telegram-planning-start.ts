import { z } from 'zod';
import { canonicalDigest, canonicalize, sha256 } from '../contracts/digests.ts';
import { GrantSchema, ToolManifestSchema } from '../contracts/expansion.ts';
import type { Grant } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { requireContext } from '../contracts/identity.ts';
import { deny, digest, DomainDenial, id, ProductSchema } from '../contracts/scope.ts';
import type { PlanPath } from '../contracts/scope.ts';
import { UsageInvocationSchema, UsageLedgerRecordSchema } from '../contracts/usage.ts';
import type { UsageInvocation, UsageSettlement } from '../contracts/usage.ts';
import type { ArtifactEncryption } from './brain.ts';
import { apiReserveMicros } from './benchmark.ts';
import { assertControlGrant } from './commands.ts';
import type { EffectsPolicy } from './effects.ts';
import { requireEffectsPolicy } from './effects.ts';
import { ingressRequest } from './ingress-policy.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';
import { scopeKey } from './postgres.ts';
import type { PlanningGrantBinding, TelegramPlanningAttempts } from './telegram-planning-claim.ts';
import { ClaimedTurnSchema } from './telegram-planning-turns.ts';
import type { ClaimedTurn } from './telegram-planning-turns.ts';
import { ClaimedObservation, observedSettlement } from './telegram-planning-trusted.ts';
import type { ClaimedReceiptVerification } from './telegram-planning-trusted.ts';
import { hasTerminalReceipt } from '../reasoning/receipt.ts';
import { providerVerifiedModel } from '../contracts/cli.ts';
import { launcherTool, modelIdentity } from '../reasoning/routes.ts';
import type { RouteSelection } from '../reasoning/routes.ts';

// TGP-P1b storage commit 1 (#574, tgp1b-storage.md §1): the one physical start of a prepared claimed turn and its
// settlement. Mirrors the G5 pilot pre-plan start (effects.ts `startPilotRead`), bound to the claimed attempt instead
// of a Goal-head envelope: no plan, task, execution or delivery row; one invocation per (attempt, slot), never re-minted
// on retry; the registry allow row links to the 0116 start row (lease epoch 1).
// Budget (tgp1b-budget.md §1): the reservation and the settlement are 0117 `v2_policy` definers inside the start and
// settle transactions; the worker profile holds no `finance` and writes no usage row itself.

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

const StartedLease = z.strictObject({ leaseId: id, remainingMs: z.number().positive() });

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
  // The ceiling itself is priced by `v2.telegram_planning_reserve_micros` (pinned equal to this one by a unit test).
  if (route.provider === 'openrouter' && apiReserveMicros(invocation, route) == null) return deny('budget_reservation_unavailable');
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
        // The registered launcher's export flag is the provider's (tgp1b-producer.md: OpenRouter true, Claude CLI false),
        // the same rule the launcher applies (src/reasoning/activity.ts expectedLauncher checks).
        || registered.capability.action !== 'read' || registered.capability.exportAllowed !== (route.provider === 'openrouter')
        || registered.argumentSchemaVersion !== tool.argumentSchemaVersion || registered.capability.capabilityId !== tool.capabilityId
        || canonicalDigest(registered) !== manifest.rows[0]?.digest) return deny('reasoning_launcher_binding_mismatch');
    await readGrant(sql);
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
      // No window row lock here. Every Goal on the signed route shares this window row, and the definer's global lock
      // order is turn advisory -> lock_budget(account, scope/goal) -> the window row's conditional debit (0117). A
      // FOR SHARE taken here first (lock_g2_window) let two Goals each hold a share lock, one take the account lock and
      // wait to upgrade on the other's share: 40P01 (#574 PG-A run 51848615369).
      const before = performance.now();
      // One definer: the G3 reservation (route window, account and signed caps), the ledger row and the start commit
      // together, or none does. It derives the lease ID and expiry itself and requires this allow row.
      const started = StartedLease.safeParse((await sql.query('SELECT v2.start_claimed_turn($1,$2,$3,$4) AS started',
        [turn.turnId, turnDigest, turn.claim.grantSetDigest, input.leaseMs])).rows[0]?.started).data;
      if (!started) return deny('budget_reservation_unavailable');
      if (started.leaseId !== leaseId) return deny('claimed_turn_binding');
      return { deadline: before + started.remainingMs, leaseId, leaseEpoch: 1, attemptId: invocation.invocationId, invocation };
    });
  }, signal);

  // A plain lease check. The dispatch itself (pending -> dispatched, under the attempt fence) is the provider adapter's
  // compare-and-set (0118 `dispatch_claimed_turn`, tgp1b-adapter.md); the worker's dispatch path is closed.
  const checkLease = async (lifetime: AbortSignal) => {
    lifetime.throwIfAborted();
    if (performance.now() >= lease.deadline) return deny('claimed_planning_deadline');
    const ok = await broker.run(context, access, async sql => (await sql.query('SELECT v2.check_telegram_planning_start($1,$2,$3,false) AS ok',
      [turn.turnId, turn.claim.grantSetDigest, lease.leaseId])).rows[0]?.ok === true, lifetime);
    if (!ok || performance.now() >= lease.deadline) return deny('claimed_planning_deadline');
  };
  return { ...lease, checkLease };
}

export type { ClaimedObservation };
const Envelope = z.strictObject({ keyId: id, digest, ciphertext: z.base64() });
export const ClaimedAuthor = z.strictObject({ replyDigest: digest, outputDigest: digest, observationDigest: digest, invocationId: id,
  providerRequestId: id });
const ClaimedState = z.strictObject({ dispatchState: z.enum(['pending', 'dispatched', 'absent']), observation: z.unknown(),
  author: z.unknown(), reconciled: z.boolean(), invocation: z.unknown(), settlement: z.unknown(), receipt: z.boolean(),
  leaseRemainingMs: z.number().nonnegative() });

const CriticProjection = z.strictObject({ digest });

export function observationBinding(turn: ClaimedTurn, digestValue: string) {
  return { scope: turn.invocation.scope, brainId: 'reasoning-readback', reference: {
    evidenceId: canonicalDigest({ scope: turn.invocation.scope, attemptId: turn.attemptId, invocation: turn.invocation.invocationId }),
    revision: turn.createCursor.sequence, digest: digestValue,
  } };
}

// What the sealed observation and the independent settlement must agree on: the request, the served model, the outcome
// and the billed cost. Units are the verifier's readback alone (tgp1b-cap.md §2).
export const agreedFacts = (record: UsageSettlement) => canonicalDigest({ providerRequestId: record.providerRequestId,
  served: record.served, servedSource: record.servedSource ?? null, outcome: record.outcome, invocation: record.invocation,
  cost: record.cost.kind === 'provider_billed' ? record.cost.amount : record.cost.kind });

// The sealed observation, its one settlement and the planner's authorship, all by turn ID. The settlement never calls
// the live check: an invocation that started always settles. The settlement record is built by the 0117 definer from
// the stored terminal fact: the trusted receipt of this observation, a verified reconciliation, or an absent start.
export class ClaimedPlanningStore {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly context: TenantContext,
    private readonly turn: ClaimedTurn, private readonly encryption: Pick<ArtifactEncryption, 'seal' | 'open'>, private readonly keyId: string,
    private readonly receipts: ClaimedReceiptVerification) {}

  #run<T>(work: (sql: Sql) => Promise<T>) {
    return this.broker.run(this.context, { purpose: 'reason', action: 'read' }, work);
  }

  async #state() {
    const raw: unknown = await this.#run(async sql => (await sql.query('SELECT v2.claimed_turn_state($1) AS state',
      [this.turn.turnId])).rows[0]?.state);
    if (raw == null) return undefined;
    const state = ClaimedState.parse(raw);
    if (canonicalDigest(UsageInvocationSchema.parse(state.invocation)) !== canonicalDigest(this.turn.invocation)) {
      return deny('claimed_turn_binding');
    }
    return state;
  }

  async #settleClaimed(observed: string | null) {
    const record: unknown = await this.#run(async sql => (await sql.query('SELECT v2.settle_claimed_turn($1,$2) AS record',
      [this.turn.turnId, observed])).rows[0]?.record);
    if (record == null) return undefined;
    const parsed = UsageLedgerRecordSchema.parse(record);
    if (parsed.kind !== 'settlement' || canonicalDigest(parsed.invocation) !== canonicalDigest(this.turn.invocation)) {
      return deny('claimed_planning_settlement_mismatch');
    }
    return parsed;
  }

  // Seals the observation. Its settlement comes later, from the independent receipt verifier (settle()).
  async observe(observation: ClaimedObservation) {
    const value = ClaimedObservation.parse(observation);
    if (!hasTerminalReceipt(value.receipt)) return deny('claimed_planning_reconciliation_required');
    const bytes = Buffer.from(canonicalize(1, value));
    const sealed = sha256(bytes);
    const ciphertext = await this.encryption.seal(this.keyId, bytes, observationBinding(this.turn, sealed));
    const envelope = { keyId: this.keyId, digest: sealed, ciphertext: ciphertext.toString('base64') };
    const state = await this.#run(async sql => (await sql.query('SELECT v2.record_telegram_planning_observation($1,$2::jsonb) AS state',
      [this.turn.turnId, JSON.stringify(envelope)])).rows[0]?.state);
    // F-06: the supervisor already bound a receipt with another envelope: nothing was stored, the right bytes may retry.
    if (state === 'mismatch') return deny('claimed_planning_observation_mismatch');
    if (state !== 'recorded') return deny('claimed_planning_observation_conflict');
  }

  // Settles the one invocation from its stored terminal fact. Undefined when nothing ever started; in progress while a
  // lease runs; a dispatched start with no observation after its lease is parked for the trusted reconciler.
  async settle() {
    const state = await this.#state();
    if (!state) return undefined;
    const stored = Envelope.safeParse(state.observation).data;
    if (!stored) {
      const usage = await this.#settleClaimed(null);
      if (usage) return { usage, output: null, outputDigest: canonicalDigest(null), observationDigest: null, author: undefined, receipt: null };
      if (state.leaseRemainingMs > 0) throw new ClaimedTurnInProgress(state.leaseRemainingMs);
      // Dispatched with no observation after the lease: the provider may have run. Never settled as absent.
      return deny('claimed_planning_reconciliation_required');
    }
    const bytes = await this.encryption.open(stored.keyId, Buffer.from(stored.ciphertext, 'base64'),
      observationBinding(this.turn, stored.digest));
    if (sha256(bytes) !== stored.digest) return deny('artifact_digest_mismatch');
    const observation = ClaimedObservation.parse(JSON.parse(Buffer.from(bytes).toString('utf8')));
    // The verifier reads the run the provider adapter bound to this turn back on the billing credential and compares it
    // with this sealed observation. Unverifiable or disagreeing: parked, nothing recorded, reservation kept.
    if (!state.receipt) await this.receipts.verify(this.turn, stored.digest, observation);
    const usage = await this.#settleClaimed(stored.digest) ?? deny('claimed_planning_reconciliation_required');
    if (agreedFacts(usage) !== agreedFacts(observedSettlement(this.turn, observation))) return deny('claimed_planning_settlement_mismatch');
    // The sealed observation's own receipt, agreeing with the trusted settlement above (I3b: the critique readback).
    return { usage, output: observation.output, outputDigest: canonicalDigest(observation.output), observationDigest: stored.digest,
      author: state.author == null ? undefined : ClaimedAuthor.parse(state.author), receipt: observation.receipt };
  }

  // TGP-P1b I6c-2 (0133, tgp1b-obskey-decision.md option 3): a critic turn settles from the receipt the supervisor
  // committed with its sealed envelope. The worker reads the envelope's digest only (claimed_turn_state projects nothing
  // else for a `claude_cli` turn) and never opens or sees the review; the attester reads it back and opens it.
  async settleCritic() {
    if (this.turn.role !== 'challenger' || this.turn.invocation.route !== 'claude_cli') return deny('claimed_turn_binding');
    const state = await this.#state();
    if (!state) return undefined;
    const projected = CriticProjection.safeParse(state.observation).data;
    if (state.observation != null && !projected) return deny('claimed_critic_observation_projection');
    if (!projected) {
      const usage = await this.#settleClaimed(null);
      if (usage) return { usage, observationDigest: null };
      if (state.leaseRemainingMs > 0) throw new ClaimedTurnInProgress(state.leaseRemainingMs);
      return deny('claimed_planning_reconciliation_required');
    }
    if (!state.receipt) return deny('claimed_planning_reconciliation_required');
    const usage = await this.#settleClaimed(projected.digest) ?? deny('claimed_planning_reconciliation_required');
    return { usage, observationDigest: projected.digest };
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
    const ok = await this.broker.run(this.context, access, async sql => (await sql.query('SELECT v2.record_telegram_planning_author($1,$2::jsonb) AS ok',
      [this.turn.turnId, JSON.stringify(expected)])).rows[0]?.ok).catch((error: unknown) => {
      if (error instanceof Error && error.message === 'claimed_planning_author_fenced') return deny(error.message);
      throw error;
    });
    if (ok !== true) return deny('claimed_planning_author_mismatch');
    return { replyDigest, usage };
  }
}
export type { UsageInvocation };
