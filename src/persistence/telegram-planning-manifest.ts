import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { digest, revision } from '../contracts/scope.ts';
import { requireTelegramPlanningClaims, SignedTelegramPlanningManifestSchema, telegramPlanningManifestBytes,
  verifyTelegramPlanningManifest } from '../planning/telegram-planning-manifest.ts';
import type { PlanningClaimsBinding, VerifiedTelegramPlanningManifest } from '../planning/telegram-planning-manifest.ts';
import { g5OwnerSpkiDigest, readG5OwnerKey } from './g5-owner-key.ts';
import { scopeKey, transaction, withConnection } from './postgres.ts';
import type { ConnectionPool, Sql } from './postgres.ts';

// TGP-P1b step 2 §2 (#574): installs and reads back the Owner-signed planning manifest of a production Telegram route.
export const telegramPlanningManifestPinCodes = ['planning_manifest_rollback', 'planning_manifest_conflict',
  'planning_manifest_unpinned'] as const;

// One v2_provision transaction: the signature is checked against the deployment's pinned Owner key read in the same
// transaction, then the revision is appended. The same signed manifest again is a no-op; another manifest at an
// installed revision, or any lower revision, is refused.
export async function installTelegramPlanningManifest(pool: ConnectionPool, signed: unknown, binding: PlanningClaimsBinding) {
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    const key = await readG5OwnerKey(sql, binding.environmentId);
    const verified = verifyTelegramPlanningManifest(signed, { ...binding, key, signerKeyId: g5OwnerSpkiDigest(key) });
    const { claims } = verified;
    const saved = await sql.query(`SELECT manifest_digest FROM v2.telegram_planning_manifests
      WHERE (environment_id, route_id, revision) = ($1,$2,$3)`, [claims.environmentId, claims.routeId, claims.revision]);
    if (saved.rows.length) {
      if (saved.rows[0]?.manifest_digest !== verified.digest) throw new Error('planning_manifest_conflict');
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
    return verified;
  }));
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
