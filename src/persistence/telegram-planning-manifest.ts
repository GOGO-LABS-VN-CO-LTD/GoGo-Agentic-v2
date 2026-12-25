import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { ToolManifestSchema } from '../contracts/expansion.ts';
import { digest, revision } from '../contracts/scope.ts';
import { planningWorkerPrivileges, planningWorkerPurposes, requireTelegramPlanningClaims, SignedTelegramPlanningManifestSchema,
  telegramPlanningManifestBytes, verifyTelegramPlanningManifest } from '../planning/telegram-planning-manifest.ts';
import type { PlanningClaimsBinding, TelegramPlanningClaims, VerifiedTelegramPlanningManifest } from '../planning/telegram-planning-manifest.ts';
import { g5OwnerSpkiDigest, readG5OwnerKey } from './g5-owner-key.ts';
import { scopeKey, scopeParts, transaction, withConnection } from './postgres.ts';
import type { ConnectionPool, Sql } from './postgres.ts';

// TGP-P1b step 2 §2 (#574): installs and reads back the Owner-signed planning manifest of a production Telegram route.
export const telegramPlanningManifestPinCodes = ['planning_manifest_rollback', 'planning_manifest_conflict',
  'planning_manifest_unpinned', 'planning_manifest_budget'] as const;

// One v2_provision transaction: the signature is checked against the deployment's pinned Owner key read in the same
// transaction, then the revision is appended. The same signed manifest again is a no-op; another manifest at an
// installed revision, or any lower revision, is refused.
export async function installTelegramPlanningManifest(pool: ConnectionPool, signed: unknown, binding: PlanningClaimsBinding) {
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const key = await readG5OwnerKey(sql, binding.environmentId);
    const verified = verifyTelegramPlanningManifest(signed, { ...binding, key, signerKeyId: g5OwnerSpkiDigest(key) });
    const { claims } = verified;
    await requireManifestSubjects(sql, claims, binding.route.ownerUserId);
    await requirePlanningLaunchers(sql, claims);
    const saved = await sql.query(`SELECT manifest_digest FROM v2.telegram_planning_manifests
      WHERE (environment_id, route_id, revision) = ($1,$2,$3)`, [claims.environmentId, claims.routeId, claims.revision]);
    if (saved.rows.length) {
      if (saved.rows[0]?.manifest_digest !== verified.digest) throw new Error('planning_manifest_conflict');
      await bindRouteWindow(sql, claims);
      return verified;
    }
    try {
      await sql.query(`INSERT INTO v2.telegram_planning_manifests
        (environment_id, route_id, scope_id, revision, manifest_digest, signer_digest, body) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [claims.environmentId, claims.routeId, scopeKey(claims.scope), claims.revision, verified.digest, claims.signerKeyId,
        JSON.stringify(SignedTelegramPlanningManifestSchema.parse(signed))]);
    } catch (error) {
      const code = (error as { code?: string }).code;
      if (code === '23514') throw new Error('planning_manifest_rollback');
      if (code === '23505') throw new Error('planning_manifest_conflict');
      throw error;
    }
    await bindRouteWindow(sql, claims);
    return verified;
  }));
}

// tgp1b-budget.md §2: the signed window becomes this route's own G3 window, shared by every Goal on it. The definer
// reads scope, window, billing account and cost center from the stored signed revision; a window a pilot or a per-Goal
// binding owns, another route's window, or one with bookings of unknown owner is refused.
async function bindRouteWindow(sql: Sql, claims: TelegramPlanningClaims) {
  const [kind, root, workspace, product] = scopeParts(claims.scope);
  await sql.query(`SELECT set_config('v2.root_kind', $1, true), set_config('v2.root_id', $2, true),
    set_config('v2.workspace', $3, true), set_config('v2.product', $4, true), set_config('v2.environment', $5, true)`,
  [kind, root, workspace, product, claims.environmentId]);
  const bound = (await sql.query('SELECT v2.bind_telegram_planning_window($1,$2) AS bound', [claims.routeId, claims.revision])).rows[0]?.bound;
  if (bound !== true) throw new Error('planning_manifest_budget');
}

// The signed grantor is the route Owner's bound Telegram identity with an active owner membership; the signed worker
// is an active service member holding every planning privilege and purpose (planningWorkerPrivileges/Purposes).
async function requireManifestSubjects(sql: Sql, claims: TelegramPlanningClaims, ownerUserId: string) {
  const { grantor } = claims.publishGrantPolicy;
  const { rows } = await sql.query(`SELECT
      EXISTS (SELECT 1 FROM v2.identity_bindings i JOIN v2.memberships m USING (scope_id, actor_id, principal_id)
        WHERE i.scope_id=$1 AND i.channel='gogo_telegram' AND i.external_digest=$2 AND i.active AND i.named_by IS NULL
          AND (i.actor_id, i.principal_id)=($3,$4) AND m.active AND m.role='owner') AS owner,
      EXISTS (SELECT 1 FROM v2.memberships m WHERE m.scope_id=$1 AND (m.actor_id, m.principal_id)=($5,$6) AND m.active
        AND m.role='service' AND m.privileges::text[] @> $7::text[] AND m.purposes::text[] @> $8::text[]) AS worker`,
  [scopeKey(claims.scope), sha256(ownerUserId), grantor.actorId, grantor.principalId, claims.worker.actorId, claims.worker.principalId,
    [...planningWorkerPrivileges], [...planningWorkerPurposes]]);
  if (rows[0]?.owner !== true || rows[0]?.worker !== true) throw new Error('planning_manifest_subjects');
}

// Both pinned launchers are registered read-only, enabled, with exactly the pinned digest, destination and the signed
// budget window as their rate and budget scope. Read by the installer (provision) and the doctor (worker, `command`).
export async function requirePlanningLaunchers(sql: Sql, claims: TelegramPlanningClaims) {
  for (const pin of Object.values(claims.providerGrantPolicy.launchers)) {
    const { rows } = await sql.query(`SELECT t.digest, t.body, e.enabled FROM v2.tool_manifests t JOIN v2.tool_enablement e
      USING (scope_id, manifest_id, manifest_version) WHERE t.scope_id=$1 AND t.manifest_id=$2 AND t.manifest_version=$3`,
    [scopeKey(claims.scope), pin.manifestId, pin.manifestVersion]);
    const body = rows.length === 1 ? ToolManifestSchema.safeParse(rows[0]?.body).data : undefined;
    if (!body || rows[0]?.enabled !== true || rows[0]?.digest !== pin.manifestHash || canonicalDigest(body) !== pin.manifestHash
        || body.approvalClass !== 'read_only' || body.destination !== pin.destination || body.capability.capabilityId !== pin.manifestId
        || body.rateScopeId !== claims.budget.windowId || body.budgetScopeId !== claims.budget.windowId) {
      throw new Error('planning_manifest_launchers');
    }
  }
}

const PinRow = z.object({ revision: z.coerce.number().pipe(revision.min(1)), manifest_digest: digest, signer_digest: digest,
  body: z.unknown() });

// Inside a transaction bound to the reasoning worker (purpose `command`): the route's current pin, checked again
// against its own bytes and against the release's binding. No row, a changed body or another binding is refused.
export async function readTelegramPlanningManifest(sql: Sql, binding: PlanningClaimsBinding): Promise<VerifiedTelegramPlanningManifest> {
  const { rows } = await sql.query('SELECT * FROM v2.telegram_planning_manifest($1)', [binding.route.routeId]);
  const row = rows.length === 1 ? PinRow.safeParse(rows[0]) : undefined;
  if (!row?.success) throw new Error('planning_manifest_unpinned');
  const signed = SignedTelegramPlanningManifestSchema.safeParse(row.data.body);
  if (!signed.success || sha256(telegramPlanningManifestBytes(signed.data.claims)) !== row.data.manifest_digest
      || signed.data.claims.revision !== row.data.revision || signed.data.claims.signerKeyId !== row.data.signer_digest) {
    throw new Error('planning_manifest_unpinned');
  }
  // The signature was verified at install against the same pinned key the read function still joins on; the rest
  // is checked again here, so an expired window, another route or another release model refuses.
  const claims = requireTelegramPlanningClaims(signed.data.claims, binding);
  return Object.freeze({ claims, digest: row.data.manifest_digest });
}
