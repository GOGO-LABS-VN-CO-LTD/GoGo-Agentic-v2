import { z } from 'zod';
import { ScopedEvidence } from '../context/collection.ts';
import { canonicalDigest } from '../contracts/digests.ts';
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
import { telegramPlanningFenceKeys } from './telegram-planning-claim.ts';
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
      || synthesis !== (turn.requestDigest === undefined)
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
  slot: ClaimedSlot; route: RouteSelection; requestDigest?: string }): ClaimedTurn {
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
  });
}

export const claimedPrepareCodes = ['unclaimable', 'snapshot_missing', 'handoff_missing', 'create_fence_moved', 'manifest_changed',
  'manifest_unpinned', 'manifest_mismatch', 'grant_expired', 'grant_revoked', 'grant_set_mismatch'] as const;
const Prepared = z.union([z.strictObject({ turnId: id, turnDigest: digest }), z.enum(claimedPrepareCodes)]);
export type ClaimedPrepareOutcome = { kind: 'prepared'; turnId: string; turnDigest: string; turn: ClaimedTurn }
  | { kind: 'parked'; code: (typeof claimedPrepareCodes)[number] };

const reasonRequest = { purpose: 'reason', action: 'read', recoveryShared: true } as const;

// The route/binding/pin keys shared, in the claim's lock order, before any definer of the attempt reads them.
async function shareFence(sql: Sql, binding: PlanningClaimsBinding) {
  for (const key of telegramPlanningFenceKeys(binding)) {
    await sql.query('SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))', [key]);
  }
}

export class TelegramPlanningTurns {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly worker: TenantContext,
    private readonly binding: () => PlanningClaimsBinding) {}

  // Reads the attempt's create cursor, its stored snapshot pin and the Goal's direct intake input.
  facts(claim: PlanningClaimRef, signal?: AbortSignal): Promise<ClaimedTurnFacts | undefined> {
    return this.broker.run(this.worker, reasonRequest, async sql => {
      await shareFence(sql, this.binding());
      const attempt = (await sql.query(`SELECT goal_id, create_lineage::text AS lineage, create_sequence::bigint AS sequence,
          create_token::text AS token FROM v2.telegram_planning_attempts
        WHERE scope_id = v2.selected_scope() AND attempt_id = $1 AND plan_id = $2 AND grant_id = $3`,
      [id.parse(claim.attemptId), id.parse(claim.planId), id.parse(claim.grantId)])).rows[0];
      if (!attempt) return undefined;
      const snapshot = (await sql.query(`SELECT repository_id, commit_id, files FROM v2.telegram_planning_snapshots
        WHERE scope_id = v2.selected_scope() AND attempt_id = $1`, [claim.attemptId])).rows[0];
      if (!snapshot) return undefined;
      const inputs = (await sql.query(`SELECT brain_id, evidence_id, revision::bigint AS revision, digest FROM v2.goal_evidence_bindings
        WHERE scope_id = v2.selected_scope() AND goal_id = $1 AND brain_id = 'telegram-intake' AND origin->>'kind' = 'input'`,
      [attempt.goal_id])).rows;
      if (inputs.length !== 1) return undefined;
      const scope = this.worker.principal.scope;
      const files = z.array(z.strictObject({ path: z.string(), digest, evidence: ScopedEvidence })).parse(snapshot.files);
      return ClaimedTurnFactsSchema.parse({
        goalId: attempt.goal_id,
        createCursor: { lineage: attempt.lineage, sequence: Number(attempt.sequence), token: attempt.token },
        snapshot: { repositoryId: snapshot.repository_id, commit: snapshot.commit_id,
          files: files.map(file => ({ path: file.path, digest: file.digest })) },
        files,
        input: { scope, brain: inputs[0]!.brain_id, ref: { evidenceId: inputs[0]!.evidence_id, revision: Number(inputs[0]!.revision),
          digest: inputs[0]!.digest } },
      });
    }, signal);
  }

  // Stores the canonical turn of one slot once. A duplicate with the same bytes returns the stored turn; other bytes
  // roll back in PostgreSQL. A fence, snapshot or authority failure parks with its code.
  prepare(turnInput: ClaimedTurn, signal?: AbortSignal): Promise<ClaimedPrepareOutcome> {
    const turn = ClaimedTurnSchema.parse(turnInput);
    const { work } = turn.invocation;
    if (work.kind !== 'planning' || work.goalId === null) return deny('claimed_turn_binding');
    const goal = { scope: ProductSchema.parse(turn.invocation.scope), goalId: work.goalId };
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
}

// The scope of a claimed turn's tool resource: the Product the manifest names.
export const claimedToolResource = (scope: Product, turn: Pick<ClaimedTurn, 'tool'>) =>
  ({ kind: 'tool' as const, scope, resourceId: turn.tool.manifestId });
export type { SnapshotSpec };
