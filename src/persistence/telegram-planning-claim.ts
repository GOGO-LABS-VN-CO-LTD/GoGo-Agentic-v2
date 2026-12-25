import { z } from 'zod';
import type { TenantContext } from '../contracts/identity.ts';
import { digest, GoalPathSchema, id, revision } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import type { PlanningClaimsBinding, VerifiedTelegramPlanningManifest } from '../planning/telegram-planning-manifest.ts';
import { lockGoal } from './commands.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';
import { readTelegramPlanningManifest } from './telegram-planning-manifest.ts';

// TGP-P1b step 2 (#574, tgp1b-grant.md): the reasoning worker's planning claim. One transaction, in the recovery lock
// order: shared recovery lock (171, 2) -> journal head and tenant -> recovery gate exclusively -> manifest/route fence
// -> Goal head -> attempt. The definer checks every fact again in PostgreSQL and derives every identifier; TypeScript
// never computes an attempt, plan or grant ID.
export const PlanningClaimReceiptSchema = z.strictObject({
  attemptId: id, planId: id, planRevision: z.literal(1),
  grant: z.strictObject({ grantId: id, revision: z.literal(1), revokeEpoch: z.literal(0) }),
  manifestRevision: revision.min(1), manifestDigest: digest, routeId: id, requestRevision: revision.min(1), requestDigest: digest,
  scopeEpoch: revision, membershipEpoch: revision, issuedAt: z.iso.datetime(), expiresAt: z.iso.datetime(),
});
export type PlanningClaimReceipt = z.infer<typeof PlanningClaimReceiptSchema>;

// A refusal parks the Run; none of them is retried into a new grant.
export const planningClaimRefusals = ['unclaimable', 'manifest_unpinned', 'manifest_mismatch', 'attempt_conflict', 'manifest_changed',
  'grant_expired', 'grant_revoked'] as const;
export type PlanningClaimRefusal = (typeof planningClaimRefusals)[number];
const Refusal = z.enum(planningClaimRefusals);

export type PlanningClaimInput = { path: GoalPath; logicalRunId: string; createCursor: { sequence: number; token: string } };
export type PlanningClaimOutcome = { kind: 'claimed'; receipt: PlanningClaimReceipt; manifest: VerifiedTelegramPlanningManifest }
  | { kind: 'parked'; code: PlanningClaimRefusal | 'planning_manifest_unpinned' | 'planning_manifest_expired' | 'planning_manifest_models' };

export const planningClaimRequest = { purpose: 'planning', action: 'read', planningClaim: true } as const;

// The route's manifest fence: shared against the installer's exclusive lock (0112 trigger), so no new revision lands
// between this read and the claim's commit.
export async function fenceTelegramPlanningManifest(sql: Sql, binding: PlanningClaimsBinding) {
  await sql.query('SELECT pg_advisory_xact_lock_shared(hashtextextended($1, 0))',
    [`telegram-planning-manifest:${binding.environmentId}:${binding.route.routeId}`]);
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
    return { kind: 'claimed', receipt, manifest } as const;
  });
}
