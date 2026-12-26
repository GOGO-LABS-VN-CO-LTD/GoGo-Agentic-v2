import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { digest, id, revision } from '../contracts/scope.ts';
import { scopeKey, tenantBinding } from '../persistence/postgres.ts';
import type { BrainRegistrations } from './authority.ts';
import { RegistryRegistrationSchema } from './call.ts';
import { CapabilityManifestSchema } from './port.ts';

// No active route + credential projection for the caller. Runtime RLS hides inactive credentials, so the empty result
// alone never says why; the authority may look for a positive revoke proof (#576 B1), otherwise it is an outage.
export class BrainRegistrationMissing extends Error {
  constructor() {
    super('brain_registration_route_unavailable');
  }
}

const safeInt = z.union([z.int(), z.string().regex(/^[0-9]+$/).transform(Number)]).pipe(revision);
const Row = z.object({
  registry_incarnation: safeInt.pipe(z.int().positive()), generation: safeInt, credential_epoch: safeInt, grant_id: id, grant_revision: safeInt, grant_epoch: safeInt,
  provider_instance: id, endpoint_id: id,
  dataset_id: z.uuid(), served_openapi_sha256: digest, manifest_digest: digest, manifest: CapabilityManifestSchema,
  attestation_expires_at: z.date(), max_results: z.int().min(1).max(256), expected_source_count: safeInt,
  registrations: z.array(RegistryRegistrationSchema).min(1).max(256),
});

export const readBrainRegistrations: BrainRegistrations = async (sql, context, brainScope, brain, signal) => {
  signal.throwIfAborted();
  const bound = tenantBinding(sql);
  if (!bound?.deployment || bound.context !== context || bound.request.purpose !== 'reason' || bound.request.action !== 'read') {
    throw new Error('brain_registration_transaction_invalid');
  }
  const { rows } = await sql.query(`
    SELECT v2.brain_registry_current_incarnation() AS registry_incarnation, r.generation, c.credential_epoch, c.grant_id, c.grant_revision, c.grant_epoch, r.provider_instance, r.endpoint_id,
      r.dataset_id, r.served_openapi_sha256, r.manifest_digest, r.manifest, r.attestation_expires_at,
      r.max_results, r.expected_source_count, s.registrations
    FROM v2.brain_route_generations r
    JOIN v2.brain_principal_credentials c
      USING (environment_id, caller_scope_id, brain_scope_id, brain_id, generation, provider_instance)
    CROSS JOIN LATERAL (
      SELECT jsonb_agg(entry.body ORDER BY entry.locator_digest COLLATE "C") AS registrations
      FROM (
        SELECT x.locator_digest, jsonb_build_object(
          'source', jsonb_build_object('locatorDigest', x.locator_digest, 'evidence', x.scoped_evidence,
            'provenanceDigest', x.provenance_digest, 'use', x.use),
          'key', jsonb_build_object('datasetId', x.dataset_id, 'chunkId', x.chunk_id,
            'documentId', x.provider_document_id, 'chunkIndex', x.chunk_index, 'passageDigest', x.passage_digest),
          'sourceRevision', x.source_revision,
          'span', jsonb_build_object('start', x.span_start, 'end', x.span_end, 'digest', x.passage_digest)
        ) AS body
        FROM v2.brain_source_registrations x
        WHERE (x.environment_id, x.caller_scope_id, x.brain_scope_id, x.brain_id, x.generation, x.dataset_id)
          = (r.environment_id, r.caller_scope_id, r.brain_scope_id, r.brain_id, r.generation, r.dataset_id)
        ORDER BY x.locator_digest COLLATE "C"
        LIMIT 257
      ) entry
    ) s
    WHERE (r.environment_id, r.caller_scope_id, r.brain_scope_id, r.brain_id) = ($1,$2,$3,$4)
      AND (c.principal_id, c.actor_id) = ($5,$6)
      AND r.status = 'active' AND c.status = 'active'
    LIMIT 2`, [bound.deployment.environmentId, scopeKey(context.principal.scope), scopeKey(brainScope), brain,
    context.principal.subject.principalId, context.principal.subject.actorId]);
  signal.throwIfAborted();
  if (rows.length === 0) throw new BrainRegistrationMissing();
  if (rows.length !== 1) throw new Error('brain_registration_route_unavailable');
  const row = Row.parse(rows[0]);
  if (row.registrations.length !== row.expected_source_count || row.manifest.generation !== row.generation
      || canonicalDigest(row.manifest) !== row.manifest_digest
      || row.registrations.some(item => item.key.datasetId !== row.dataset_id || item.span.start >= item.span.end)
      || new Set(row.registrations.map(item => canonicalDigest(item.key))).size !== row.registrations.length) {
    throw new Error('brain_registration_projection_invalid');
  }
  return {
    generation: row.generation, sources: row.registrations.map(item => item.source),
    registry: {
      registryIncarnation: row.registry_incarnation, credentialEpoch: row.credential_epoch,
      grant: { grantId: row.grant_id, revision: row.grant_revision, revokeEpoch: row.grant_epoch },
      providerInstance: row.provider_instance, endpointId: row.endpoint_id,
      datasetId: row.dataset_id, openApiDigest: row.served_openapi_sha256, manifestDigest: row.manifest_digest,
      manifest: row.manifest, attestationExpiresAt: row.attestation_expires_at.getTime(), maxResults: row.max_results,
      registrations: row.registrations,
    },
  };
};
