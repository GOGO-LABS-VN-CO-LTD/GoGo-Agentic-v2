import { z } from 'zod';
import type { TenantContext } from '../contracts/identity.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import { GrantRefSchema, GrantSchema } from '../contracts/expansion.ts';
import type { Grant } from '../contracts/expansion.ts';
import { deny, digest, GoalPathSchema, id, revision, sameScope } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import type { PlanningClaimsBinding, VerifiedTelegramPlanningManifest } from '../planning/telegram-planning-manifest.ts';
import { lockGoal } from './commands.ts';
import type { IngressPolicy } from './ingress-policy.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';
import { readTelegramPlanningManifest } from './telegram-planning-manifest.ts';

// TGP-P1b step 2 (#574, tgp1b-grant.md): the reasoning worker's planning claim. One transaction, in the recovery lock
// order: shared recovery lock (171, 2) -> journal head and tenant -> recovery gate exclusively -> manifest/route fence
// -> Goal head -> attempt. The definer checks every fact again in PostgreSQL and derives every identifier; TypeScript
// never computes an attempt, plan or grant ID.
// tgp1b-producer.md §2a: the seven bindings of an attempt's grant set. Caller grants (registry proofs) and business
// grants (`approvedAction.grant`) are distinct rows with distinct purposes.
export const planningGrantBindings = ['business_challenger', 'business_synthesis', 'caller_evidence_export', 'caller_evidence_read',
  'caller_preplan_challenger', 'caller_preplan_synthesis', 'publish'] as const;
export type PlanningGrantBinding = (typeof planningGrantBindings)[number];
const GrantPin = z.strictObject({ binding: z.enum(planningGrantBindings), grantId: id, revision: z.literal(1), revokeEpoch: z.literal(0),
  resourceKind: z.enum(['plan', 'tool', 'brain']), resourceId: id, capabilityDigest: digest, expiresAt: z.iso.datetime() });

export const PlanningClaimReceiptSchema = z.strictObject({
  attemptId: id, planId: id, planRevision: z.literal(1),
  grant: z.strictObject({ grantId: id, revision: z.literal(1), revokeEpoch: z.literal(0) }),
  // Ordered by binding, exactly one row each; the digest is over these exact pins.
  grants: z.array(GrantPin).length(planningGrantBindings.length)
    .refine(pins => pins.every((pin, index) => pin.binding === planningGrantBindings[index]), 'planning_grant_set'),
  grantSetDigest: digest,
  manifestRevision: revision.min(1), manifestDigest: digest, routeId: id, requestRevision: revision.min(1), requestDigest: digest,
  scopeEpoch: revision, membershipEpoch: revision, issuedAt: z.iso.datetime(), expiresAt: z.iso.datetime(),
});
export type PlanningClaimReceipt = z.infer<typeof PlanningClaimReceiptSchema>;

// A refusal parks the Run; none of them is retried into a new grant.
export const planningClaimRefusals = ['unclaimable', 'manifest_unpinned', 'manifest_mismatch', 'attempt_conflict', 'manifest_changed',
  'grant_expired', 'grant_revoked', 'grant_set_mismatch'] as const;
export type PlanningClaimRefusal = (typeof planningClaimRefusals)[number];
const Refusal = z.enum(planningClaimRefusals);

export type PlanningClaimInput = { path: GoalPath; logicalRunId: string; createCursor: { sequence: number; token: string } };
export type PlanningClaimOutcome = { kind: 'claimed'; receipt: PlanningClaimReceipt; manifest: VerifiedTelegramPlanningManifest }
  | { kind: 'parked'; code: PlanningClaimRefusal | 'planning_manifest_unpinned' | 'planning_manifest_expired' | 'planning_manifest_models' };

export const planningClaimRequest = { purpose: 'planning', action: 'read', planningClaim: true } as const;

// The route's manifest fence: shared against the installer's exclusive lock (0112 trigger), so no new revision lands
// between this read and the claim's commit.
// The route row, its Topic bindings and the Owner key pin take the exclusive form of the same keys on every write (0114),
// so a deactivation or a rotation either committed before this read or waits for this transaction.
export function telegramPlanningFenceKeys(binding: PlanningClaimsBinding) {
  return [`telegram-planning-manifest:${binding.environmentId}:${binding.route.routeId}`,
    `telegram-intake-binding:${binding.route.botId}`, `telegram-planning-pin:${binding.environmentId}`] as const;
}

export async function fenceTelegramPlanningManifest(sql: Sql, binding: PlanningClaimsBinding) {
  for (const key of telegramPlanningFenceKeys(binding)) {
    await sql.query('SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))', [key]);
  }
  return readTelegramPlanningManifest(sql, binding);
}

const manifestCodes = new Set(['planning_manifest_unpinned', 'planning_manifest_expired', 'planning_manifest_models',
  'planning_manifest_binding', 'planning_manifest_catalog', 'planning_manifest_route_scope']);

export async function claimTelegramPlanning(broker: Pick<ConnectionBroker, 'run'>, worker: TenantContext, input: PlanningClaimInput,
  binding: PlanningClaimsBinding): Promise<PlanningClaimOutcome> {
  const path = GoalPathSchema.parse(input.path);
  return broker.run(worker, planningClaimRequest, async sql => {
    let manifest: VerifiedTelegramPlanningManifest;
    try {
      manifest = await fenceTelegramPlanningManifest(sql, binding);
    } catch (error) {
      if (error instanceof Error && manifestCodes.has(error.message)) {
        return { kind: 'parked', code: error.message === 'planning_manifest_expired' || error.message === 'planning_manifest_models'
          ? error.message : 'planning_manifest_unpinned' } as const;
      }
      throw error;
    }
    await lockGoal(sql, path, 'metadata');
    const { rows } = await sql.query('SELECT v2.claim_telegram_planning($1,$2,$3,$4) AS receipt',
      [path.goalId, id.parse(input.logicalRunId), revision.min(1).parse(input.createCursor.sequence), digest.parse(input.createCursor.token)]);
    const value: unknown = rows[0]?.receipt;
    const refused = Refusal.safeParse(value);
    if (refused.success) return { kind: 'parked', code: refused.data } as const;
    const receipt = PlanningClaimReceiptSchema.parse(value);
    // The definer pinned the same manifest this transaction fenced.
    if (receipt.manifestDigest !== manifest.digest || receipt.manifestRevision !== manifest.claims.revision) {
      return { kind: 'parked', code: 'manifest_changed' } as const;
    }
    // The set digest covers exactly the returned pins, and the publish pin is the receipt's publish grant.
    const publish = receipt.grants.find(pin => pin.binding === 'publish');
    if (canonicalDigest(receipt.grants) !== receipt.grantSetDigest || publish?.grantId !== receipt.grant.grantId
        || publish.resourceId !== receipt.planId) {
      return { kind: 'parked', code: 'grant_set_mismatch' } as const;
    }
    return { kind: 'claimed', receipt, manifest } as const;
  });
}

// The live recheck of a claimed attempt, on the caller's own transaction (provider start, publish). The caller's broker
// request took the shared recovery lock first (`recoveryShared`); this takes the route/binding/pin keys shared and asks
// the 0114 definer. Anything but 'live' denies with the parking code, so the transaction rolls back before any start.
export const planningLiveCodes = ['unclaimable', 'manifest_changed', 'manifest_unpinned', 'manifest_mismatch', 'grant_expired',
  'grant_revoked', 'grant_set_mismatch'] as const;
const Live = z.union([z.literal('live'), z.enum(planningLiveCodes)]);

export type PlanningClaimRef = { attemptId: string; planId: string; grantId: string; grantSetDigest: string };

export async function requireTelegramPlanningLive(sql: Sql, binding: PlanningClaimsBinding, claim: PlanningClaimRef, goal?: GoalPath) {
  for (const key of telegramPlanningFenceKeys(binding)) {
    await sql.query('SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))', [key]);
  }
  // Storage commit 1: a claimed turn's prepare/start/dispatch takes the Goal head next, in the claim's lock order (route
  // keys -> Goal head -> attempt), so no control commits between the fence read and the write.
  if (goal) await lockGoal(sql, GoalPathSchema.parse(goal), 'metadata');
  // The definer matches the attempt, its plan, its publish grant and its grant-set digest together: the receipt the turn
  // carries must name exactly them.
  const { rows } = await sql.query('SELECT v2.telegram_planning_live($1, $2, $3, $4) AS live',
    [id.parse(claim.attemptId), id.parse(claim.planId), id.parse(claim.grantId), digest.parse(claim.grantSetDigest)]);
  const live = Live.parse(rows[0]?.live);
  if (live !== 'live') return deny(`planning_${live}`);
}

// The worker's ports for a claimed attempt: verify before a claimed synthesis may start without a checkpoint; fence
// inside the provider-start transaction; and the `IngressPolicy.grant` reference for `plan.publish` on exactly the
// attempt's plan. Everything is read under the worker's own session; nothing is computed in TypeScript.
export class TelegramPlanningAttempts {
  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly worker: TenantContext,
    private readonly binding: () => PlanningClaimsBinding) {}

  verify(claim: PlanningClaimRef, signal?: AbortSignal): Promise<boolean> {
    return this.broker.run(this.worker, { purpose: 'planning', action: 'read', recoveryShared: true },
      async sql => { await requireTelegramPlanningLive(sql, this.binding(), claim); return true; }, signal);
  }

  fence(sql: Sql, claim: PlanningClaimRef, goal?: GoalPath): Promise<void> {
    return requireTelegramPlanningLive(sql, this.binding(), claim, goal);
  }

  // One grant of the attempt's set by (attempt, binding), read on the caller's transaction when given: never looked up
  // by tool or Brain alone, which two concurrent Goals of one Product share. The stored body, parsed; undefined if none.
  async grantOf(claim: Pick<PlanningClaimRef, 'attemptId'>, binding: PlanningGrantBinding, sql?: Sql): Promise<Grant | undefined> {
    const read = async (tx: Sql) => (await tx.query('SELECT v2.telegram_planning_grant($1, $2) AS body',
      [id.parse(claim.attemptId), z.enum(planningGrantBindings).parse(binding)])).rows[0]?.body;
    const body = sql ? await read(sql) : await this.broker.run(this.worker, { purpose: 'reason', action: 'read' }, read);
    return body === null || body === undefined ? undefined : GrantSchema.parse(body);
  }

  readonly grant: IngressPolicy['grant'] = async (context, request) => {
    if (request.operation !== 'plan.publish' || request.resource.kind !== 'plan' || context !== this.worker) return undefined;
    if (request.operation === 'plan.publish') return undefined;
    const planId = request.resource.resourceId;
    const rows = await this.broker.run(this.worker, { purpose: 'planning', action: 'read' }, async sql => (await sql.query(
      `SELECT grant_id, grant_revision, grant_revoke_epoch FROM v2.telegram_planning_attempts
        WHERE scope_id = v2.selected_scope() AND plan_id = $1 AND (worker_actor, worker_principal) = ($2, $3)`,
      [planId, this.worker.principal.subject.actorId, this.worker.principal.subject.principalId])).rows);
    const row = rows.length === 1 ? rows[0] : undefined;
    if (!row || !sameScope(request.resource.scope, this.worker.principal.scope)) return undefined;
    return GrantRefSchema.parse({ grantId: row.grant_id, revision: Number(row.grant_revision), revokeEpoch: Number(row.grant_revoke_epoch) });
  };
}
