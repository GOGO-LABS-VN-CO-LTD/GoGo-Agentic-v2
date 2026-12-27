import { z } from 'zod';
import { ScopedEvidence } from '../context/collection.ts';
import { canonicalDigest, planBytes, planDigest } from '../contracts/digests.ts';
import { PlanVersionSchema } from '../contracts/domain.ts';
import type { PlanVersion } from '../contracts/domain.ts';
import { GrantRefSchema } from '../contracts/expansion.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, id, ProductSchema, revision, sameScope } from '../contracts/scope.ts';
import { lockGoal } from './commands.ts';
import type { Product } from '../contracts/scope.ts';
import { UsageInvocationSchema } from '../contracts/usage.ts';
import type { UsageInvocation } from '../contracts/usage.ts';
import { snapshotSpec } from '../launcher/snapshot.ts';
import type { SnapshotSpec } from '../launcher/snapshot.ts';
import type { TelegramPlanningClaims } from '../planning/telegram-planning-manifest.ts';
import { planningLauncherSlots } from '../planning/telegram-planning-manifest.ts';
import { modelIdentity } from '../reasoning/routes.ts';
import type { RouteSelection } from '../reasoning/routes.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';
import { requireTelegramPlanningLive, telegramPlanningFenceKeys } from './telegram-planning-claim.ts';
import type { PlanningClaimReceipt, PlanningClaimRef } from './telegram-planning-claim.ts';
import type { PlanningClaimsBinding } from '../planning/telegram-planning-manifest.ts';

// TGP-P1b storage commit 1 (#574, tgp1b-storage.md §1): the canonical turn of one slot of a claimed production planning
// attempt. TypeScript builds the bytes from rows it read; PostgreSQL (0116 `prepare_telegram_planning_turn`) checks
// every binding it owns against them and derives the turn and invocation IDs itself. Nothing here writes a plan,
// task, execution or lease row.

export const ClaimedSlot = z.string().regex(/^(synthesis|critique-[0-9a-f]{64})$/u);
export type ClaimedSlot = z.infer<typeof ClaimedSlot>;
export const criticSlot = (requestDigest: string) => ClaimedSlot.parse(`critique-${digest.parse(requestDigest)}`);

// The same domain-separated derivation as 0116 (v2.g5_canonical_digest over the JSON array).
export const claimedTurnId = (attemptId: string, slot: ClaimedSlot) => `tgp-turn-${canonicalDigest(['tgp-turn-v1', attemptId, slot])}`;
export const claimedInvocationId = (attemptId: string, slot: ClaimedSlot) =>
  `tgp-invocation-${canonicalDigest(['tgp-invocation-v1', attemptId, slot])}`;

const LauncherPin = z.strictObject({ manifestId: id, manifestVersion: id, manifestHash: digest,
  destination: z.enum(['openrouter', 'claude']) });
const ClaimRef = z.strictObject({ attemptId: id, planId: id, grantId: id, grantSetDigest: digest });

export const ClaimedTurnSchema = z.strictObject({
  version: z.literal(1), attemptId: id, slot: ClaimedSlot, turnId: id, role: z.enum(['synthesis', 'challenger']),
  claim: ClaimRef,
  createCursor: z.strictObject({ lineage: z.uuid(), sequence: revision.min(1), token: digest }),
  snapshot: snapshotSpec, window: id, tool: LauncherPin, businessGrant: GrantRefSchema,
  invocation: UsageInvocationSchema,
  // The direct intake input and the snapshot files; nothing comes from a Brain search.
  input: ScopedEvidence, evidence: z.array(ScopedEvidence).min(1).max(32),
  requestDigest: digest.optional(),
  // tgp1b-intake-design.md §1: the synthesis turn's bound context, stored with the turn before its start: the canonical
  // digest of the ordered evidence manifest and the SHA-256 of the exact prompt built from it. The provider adapter
  // refuses any other prompt before its compare-and-set. A synthesis turn without it is never built.
  context: z.strictObject({ manifestDigest: digest, promptDigest: digest }).optional(),
}).superRefine((turn, ctx) => {
  const synthesis = turn.slot === 'synthesis';
  const { work } = turn.invocation;
  const files = turn.snapshot.files;
  if (turn.claim.attemptId !== turn.attemptId || turn.turnId !== claimedTurnId(turn.attemptId, turn.slot)
      || turn.invocation.invocationId !== claimedInvocationId(turn.attemptId, turn.slot)
      || work.kind !== 'planning' || work.planningWorkId !== turn.turnId || work.goalId === null
      || turn.role !== (synthesis ? 'synthesis' : 'challenger') || turn.invocation.agentRole !== turn.role
      || turn.invocation.phase !== (synthesis ? 'plan' : 'critique')
      || turn.tool.destination !== planningLauncherSlots[turn.role]
      || synthesis !== (turn.requestDigest === undefined) || synthesis !== (turn.context !== undefined)
      || (!synthesis && turn.slot !== `critique-${turn.requestDigest}`)
      || turn.evidence.length !== files.length
      || !files.every((file, index) => turn.evidence[index]?.ref.digest === file.digest)
      || [turn.input, ...turn.evidence].some(item => !sameScope(item.scope, turn.invocation.scope))) {
    ctx.addIssue({ code: 'custom', message: 'claimed_turn_binding' });
  }
});
export type ClaimedTurn = z.infer<typeof ClaimedTurnSchema>;

// The facts a turn is built from, all read from PostgreSQL under the worker's session.
export const ClaimedTurnFactsSchema = z.strictObject({
  goalId: id, createCursor: ClaimedTurnSchema.shape.createCursor, snapshot: snapshotSpec,
  files: z.array(z.strictObject({ path: z.string(), digest, evidence: ScopedEvidence })).min(1).max(32),
  input: ScopedEvidence,
});
export type ClaimedTurnFacts = z.infer<typeof ClaimedTurnFactsSchema>;

export function buildClaimedTurn(input: { receipt: PlanningClaimReceipt; claims: TelegramPlanningClaims; facts: ClaimedTurnFacts;
  slot: ClaimedSlot; route: RouteSelection; requestDigest?: string; context?: { manifestDigest: string; promptDigest: string } }): ClaimedTurn {
  const { receipt, claims, facts, slot, route } = input;
  const role = slot === 'synthesis' ? 'synthesis' : 'challenger';
  const businessBinding = role === 'synthesis' ? 'business_synthesis' : 'business_challenger';
  const business = receipt.grants.find(pin => pin.binding === businessBinding) ?? deny('claimed_turn_binding');
  const turnId = claimedTurnId(receipt.attemptId, slot);
  const invocation: UsageInvocation = {
    version: 1, invocationId: claimedInvocationId(receipt.attemptId, slot), scope: claims.scope,
    costCenterId: claims.budget.costCenterId, brainId: null,
    work: { kind: 'planning', planningWorkId: turnId, goalId: facts.goalId },
    issueId: null, agentRole: role, phase: role === 'synthesis' ? 'plan' : 'critique',
    traceId: turnId, correlationId: turnId, requested: modelIdentity(route),
    route: route.provider === 'openrouter' ? 'api' : 'claude_cli',
    billingAccountId: claims.budget.billingAccountId,
    // Fixed by the receipt, so a duplicate prepare sends the same bytes.
    reservedAt: receipt.issuedAt,
  };
  return ClaimedTurnSchema.parse({
    version: 1, attemptId: receipt.attemptId, slot, turnId, role,
    claim: { attemptId: receipt.attemptId, planId: receipt.planId, grantId: receipt.grant.grantId, grantSetDigest: receipt.grantSetDigest },
    createCursor: facts.createCursor, snapshot: facts.snapshot, window: claims.budget.windowId,
    tool: claims.providerGrantPolicy.launchers[role],
    businessGrant: { grantId: business.grantId, revision: business.revision, revokeEpoch: business.revokeEpoch },
    invocation, input: facts.input, evidence: facts.files.map(file => file.evidence),
    ...(input.requestDigest === undefined ? {} : { requestDigest: input.requestDigest }),
    ...(input.context === undefined ? {} : { context: { manifestDigest: input.context.manifestDigest, promptDigest: input.context.promptDigest } }),
  });
}

export const claimedPrepareCodes = ['unclaimable', 'snapshot_missing', 'handoff_missing', 'create_fence_moved', 'manifest_changed',
  'manifest_unpinned', 'manifest_mismatch', 'grant_expired', 'grant_revoked', 'grant_set_mismatch'] as const;
const Prepared = z.union([z.strictObject({ turnId: id, turnDigest: digest }), z.enum(claimedPrepareCodes)]);
export type ClaimedPrepareOutcome = { kind: 'prepared'; turnId: string; turnDigest: string; turn: ClaimedTurn }
  | { kind: 'parked'; code: (typeof claimedPrepareCodes)[number] | 'turn_context_changed' };

const reasonRequest = { purpose: 'reason', action: 'read', recoveryShared: true } as const;
export const claimedHandoffCodes = ['unclaimable', 'snapshot_missing', 'planner_unauthored', 'create_fence_moved', 'manifest_changed',
  'manifest_unpinned', 'manifest_mismatch', 'grant_expired', 'grant_revoked', 'grant_set_mismatch'] as const;
export const claimedPublishCodes = ['unclaimable', 'handoff_missing', 'create_fence_moved', 'manifest_changed', 'manifest_unpinned',
  'manifest_mismatch', 'grant_expired', 'grant_revoked', 'grant_set_mismatch', 'critique_unattested', 'critique_predecessor_required'] as const;
const PublishBinding = z.union([z.strictObject({ commandId: id, expectedRevision: revision }), z.enum(claimedPublishCodes)]);
export type ClaimedPublishBinding = { kind: 'bound'; commandId: string; expectedRevision: number }
  | { kind: 'parked'; code: typeof claimedPublishCodes[number] };
const Handoff = z.union([z.strictObject({ candidateRevision: revision.min(2), candidateDigest: digest }), z.enum(claimedHandoffCodes)]);
export type ClaimedHandoffOutcome = { kind: 'recorded'; candidateRevision: number; candidateDigest: string }
  | { kind: 'parked'; code: (typeof claimedHandoffCodes)[number] };
const StoredFacts = z.strictObject({ goalId: id, lineage: z.string(), sequence: z.number().int().positive(), token: z.string(),
  repositoryId: z.string(), commitId: z.string(), files: z.array(z.strictObject({ path: z.string(), digest, evidence: ScopedEvidence })),
  input: z.strictObject({ brain: id, evidenceId: id, revision: z.number().int().positive(), digest }) });

// The route/binding/pin keys shared, in the claim's lock order, before any definer of the attempt reads them.
async function shareFence(sql: Sql, binding: PlanningClaimsBinding) {
  for (const key of telegramPlanningFenceKeys(binding)) {
    await sql.query('SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))', [key]);
  }
}

// On the caller's transaction, after it took the shared fence keys (the class method, or the assembly read under the
// full live check).
export async function readClaimedTurnFacts(sql: Sql, worker: TenantContext, claim: PlanningClaimRef): Promise<ClaimedTurnFacts | undefined> {
  // One definer read (0117 `claimed_turn_facts`): the Goal's direct intake input is not reachable through the
  // worker's artifact grants under RLS, so the attempt, its pin and that input are read for the worker's own attempt.
  const raw: unknown = (await sql.query('SELECT v2.claimed_turn_facts($1,$2,$3) AS facts',
    [id.parse(claim.attemptId), id.parse(claim.planId), id.parse(claim.grantId)])).rows[0]?.facts;
  if (raw == null) return undefined;
  const row = StoredFacts.parse(raw);
  const scope = worker.principal.scope;
  return ClaimedTurnFactsSchema.parse({
    goalId: row.goalId,
    createCursor: { lineage: row.lineage, sequence: row.sequence, token: row.token },
    snapshot: { repositoryId: row.repositoryId, commit: row.commitId,
      files: row.files.map(file => ({ path: file.path, digest: file.digest })) },
    files: row.files,
    input: { scope, brain: row.input.brain, ref: { evidenceId: row.input.evidenceId, revision: row.input.revision,
      digest: row.input.digest } },
  });
}

export class TelegramPlanningTurns {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly worker: TenantContext,
    private readonly binding: () => PlanningClaimsBinding) {}

  // Reads the attempt's create cursor, its stored snapshot pin and the Goal's direct intake input.
  facts(claim: PlanningClaimRef, signal?: AbortSignal): Promise<ClaimedTurnFacts | undefined> {
    return this.broker.run(this.worker, reasonRequest, async sql => {
      await shareFence(sql, this.binding());
      return readClaimedTurnFacts(sql, this.worker, claim);
    }, signal);
  }

  // Stores the canonical turn of one slot once. A duplicate with the same bytes returns the stored turn; other bytes
  // roll back in PostgreSQL. A fence, snapshot or authority failure parks with its code.
  prepare(turnInput: ClaimedTurn, signal?: AbortSignal): Promise<ClaimedPrepareOutcome> {
    const turn = ClaimedTurnSchema.parse(turnInput);
    const { work } = turn.invocation;
    if (work.kind !== 'planning' || work.goalId === null) return deny('claimed_turn_binding');
    const goal = { scope: ProductSchema.parse(turn.invocation.scope), goalId: work.goalId };
    // A restart that rebuilt other bytes for a stored slot (another evidence manifest or prompt) parks; it never replaces
    // the stored turn (tgp1b-intake-design.md §1: re-export on restart must equal the recorded evidence).
    return this.broker.run(this.worker, reasonRequest, async sql => {
      await shareFence(sql, this.binding());
      await lockGoal(sql, goal, 'metadata');
      const { attemptId, planId, grantId, grantSetDigest } = turn.claim;
      const { rows } = await sql.query('SELECT v2.prepare_telegram_planning_turn($1,$2,$3,$4,$5,$6::jsonb) AS prepared',
        [attemptId, planId, grantId, grantSetDigest, turn.slot, JSON.stringify(turn)]);
      const prepared = Prepared.parse(rows[0]?.prepared);
      if (typeof prepared === 'string') return { kind: 'parked', code: prepared } as const;
      if (prepared.turnId !== turn.turnId || prepared.turnDigest !== canonicalDigest(turn)) return deny('claimed_turn_binding');
      return { kind: 'prepared', turnId: prepared.turnId, turnDigest: prepared.turnDigest, turn } as const;
    }, signal).catch((error: unknown) => {
      if (error instanceof Error && 'code' in error && error.code === '23505' && error.message === 'telegram_planning_turn_conflict') {
        return { kind: 'parked', code: 'turn_context_changed' } as const;
      }
      throw error;
    });
  }

  // tgp1b-storage.md commit 2: the sealed candidate of the attempt and its exact critique requests, recorded once after
  // the planner turn's authorship (0125). The candidate's revision is the fenced create head's + 1; the database checks
  // it, the exact scoped path, the canonical digest of the bytes sent and that the planner turn is authored; it also takes
  // these same fence and Goal locks itself. Same bytes again return the stored handoff.
  handoff(claim: PlanningClaimRef, candidateInput: PlanVersion, requestDigests: readonly string[], signal?: AbortSignal):
    Promise<ClaimedHandoffOutcome> {
    const candidate = PlanVersionSchema.parse(candidateInput);
    const requests = requestDigests.map(requestDigest => ({ requestDigest: digest.parse(requestDigest) }));
    const goal = { scope: candidate.path.scope, goalId: candidate.path.goalId };
    if (candidate.path.planId !== claim.planId) return deny('claimed_handoff_binding');
    return this.broker.run(this.worker, reasonRequest, async sql => {
      await shareFence(sql, this.binding());
      await lockGoal(sql, goal, 'metadata');
      const { rows } = await sql.query('SELECT v2.record_telegram_planning_handoff($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb) AS handoff',
        [id.parse(claim.attemptId), id.parse(claim.planId), id.parse(claim.grantId), digest.parse(claim.grantSetDigest),
          candidate.revision, planDigest(candidate), planBytes(candidate), JSON.stringify(requests)]);
      const stored = Handoff.parse(rows[0]?.handoff);
      if (typeof stored === 'string') return { kind: 'parked', code: stored } as const;
      if (stored.candidateRevision !== candidate.revision || stored.candidateDigest !== planDigest(candidate)) {
        return deny('claimed_handoff_binding');
      }
      return { kind: 'recorded', ...stored } as const;
    }, signal);
  }

  // tgp1b-storage.md §4 row 2: bind the exact publish command (ID, canonical request hash) and its expectedRevision to
  // the sealed handoff before submitting it (0126). Commands then admits a publish of the attempt's plan ID only with
  // these exact values, whoever submits it. Same values again replay; other values raise 23505.
  bindPublish(claim: PlanningClaimRef, command: Readonly<{ commandId: string; requestHash: string; expectedRevision: number }>,
    signal?: AbortSignal): Promise<ClaimedPublishBinding> {
    return this.broker.run(this.worker, reasonRequest, async sql => {
      await shareFence(sql, this.binding());
      const { rows } = await sql.query('SELECT v2.bind_telegram_planning_publish($1,$2,$3,$4,$5,$6,$7) AS bound',
        [id.parse(claim.attemptId), id.parse(claim.planId), id.parse(claim.grantId), digest.parse(claim.grantSetDigest),
          id.parse(command.commandId), digest.parse(command.requestHash), revision.parse(command.expectedRevision)]);
      const bound = PublishBinding.parse(rows[0]?.bound);
      if (typeof bound === 'string') return { kind: 'parked', code: bound } as const;
      if (bound.commandId !== command.commandId || bound.expectedRevision !== command.expectedRevision) {
        return deny('claimed_publish_binding');
      }
      return { kind: 'bound', ...bound } as const;
    }, signal);
  }

  // The stored turn of a slot, parsed and checked against its stored digest.
  read(claim: PlanningClaimRef, slot: ClaimedSlot, sql?: Sql): Promise<ClaimedTurn | undefined> {
    const work = async (tx: Sql) => {
      const row = (await tx.query(`SELECT body, turn_digest FROM v2.telegram_planning_turns
        WHERE scope_id = v2.selected_scope() AND attempt_id = $1 AND slot = $2`, [id.parse(claim.attemptId), ClaimedSlot.parse(slot)])).rows[0];
      if (!row) return undefined;
      const turn = ClaimedTurnSchema.parse(row.body);
      if (canonicalDigest(turn) !== row.turn_digest || canonicalDigest(turn.claim) !== canonicalDigest(ClaimRef.parse(claim))) {
        return deny('claimed_turn_binding');
      }
      return turn;
    };
    return sql ? work(sql) : this.broker.run(this.worker, { purpose: 'reason', action: 'read' }, work);
  }

  // TGP-P1b I6c (tgp1b-i6c-design.md §2): the live destination of a role's export, read under the attempt's live fence:
  // the launcher pin registered and enabled now and equal to the signed pin (0127 binding facts). A fence that is not
  // live denies `planning_<state>`; undefined when the attempt is not this worker's or any fact disagrees. A disclosure never goes to a destination this does not
  // return.
  destination(claim: PlanningClaimRef, role: 'synthesis' | 'challenger', signal?: AbortSignal): Promise<z.infer<typeof LauncherPin> | undefined> {
    return this.broker.run(this.worker, reasonRequest, async sql => {
      await requireTelegramPlanningLive(sql, this.binding(), claim);
      const raw: unknown = (await sql.query('SELECT v2.telegram_planning_binding_facts($1, $2, $3) AS facts',
        [id.parse(claim.attemptId), id.parse(claim.planId), id.parse(claim.grantId)])).rows[0]?.facts;
      return LauncherPin.safeParse(z.object({ launchers: z.record(z.string(), z.unknown()) }).safeParse(raw).data?.launchers[role]).data;
    }, signal);
  }
}

// The scope of a claimed turn's tool resource: the Product the manifest names.
export const claimedToolResource = (scope: Product, turn: Pick<ClaimedTurn, 'tool'>) =>
  ({ kind: 'tool' as const, scope, resourceId: turn.tool.manifestId });
export type { SnapshotSpec };
