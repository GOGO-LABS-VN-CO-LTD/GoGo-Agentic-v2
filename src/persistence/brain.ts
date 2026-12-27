import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { DocumentSchema } from '../contracts/expansion.ts';
import { sha256 } from '../contracts/digests.ts';
import { PolicyRequestSchema } from '../contracts/policy.ts';
import { deny, EvidenceRefSchema, id, ScopeSchema } from '../contracts/scope.ts';
import type { EvidenceRef, Scope } from '../contracts/scope.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { ingressRequest } from './ingress-policy.ts';
import type { IngressPolicy } from './ingress-policy.ts';
import { scopeKey, transactionIO, withTimeout } from './postgres.ts';
import type { Sql } from './postgres.ts';

// The envelope lives in a pg-free module (tgp1b-i6a-decisions.md ruling 3) so the snapshot reader process does not load
// the database driver; re-exported here unchanged.
export { ArtifactEncryption } from './artifact-encryption.ts';
export type { ArtifactBinding, ArtifactDecryptor } from './artifact-encryption.ts';
import type { ArtifactDecryptor } from './artifact-encryption.ts';

export async function readArtifact(sql: Sql, scope: Scope, brain: string, ref: EvidenceRef, decrypt: ArtifactDecryptor) {
  const reference = EvidenceRefSchema.parse(ref);
  const brainId = id.parse(brain);
  const result = await sql.query(`SELECT key_id, ciphertext FROM v2.artifacts
    WHERE scope_id=$1 AND brain_id=$2 AND evidence_id=$3 AND revision=$4 AND digest=$5`,
  [scopeKey(scope), brainId, reference.evidenceId, reference.revision, reference.digest]);
  const row = result.rows[0];
  if (!row || !Buffer.isBuffer(row.ciphertext)) return deny('artifact_unavailable');
  const ciphertext = row.ciphertext;
  const bytes = await transactionIO(() => decrypt(id.parse(row.key_id), ciphertext, { scope, brainId, reference }));
  if (sha256(bytes) !== reference.digest) return deny('artifact_digest_mismatch');
  return bytes;
}

export class BrainQueries {
  constructor(private readonly policy: IngressPolicy) {}

  async documents(context: TenantContext, purpose: string, scope: Scope, brainId: string) {
    const input = { version: 1, operation: 'evidence.read', resource: { scope, kind: 'brain', resourceId: brainId },
      purpose, correlationId: randomUUID() } as const;
    const parsed = PolicyRequestSchema.safeParse(input).data;
    const request = parsed ? await ingressRequest(this.policy, context, input.operation, parsed.resource, parsed.purpose,
      { correlationId: parsed.correlationId }) : input;
    return this.policy.gate.authorize(context, request, { kind: 'read' },
      sql => this.#documents(sql, request.resource.scope, request.resource.resourceId));
  }

  // Consent is checked by the trusted API/connector under the same denial gate as readout.
  async export(context: TenantContext, purpose: string, scope: Scope, brainId: string,
    authorized: () => Promise<boolean>,
    emit: (document: z.infer<typeof DocumentSchema>, signal: AbortSignal) => Promise<void>, documentId?: string): Promise<void> {
    const lifetime = new AbortController();
    try {
      const input = { version: 1, operation: 'evidence.export', purpose, correlationId: randomUUID(),
        resource: documentId === undefined || !id.safeParse(brainId).success
          ? { scope, kind: 'brain' as const, resourceId: brainId }
          : { scope, kind: 'document' as const, resourceId: documentId } } as const;
      const parsed = PolicyRequestSchema.safeParse(input).data;
      const request = parsed ? await ingressRequest(this.policy, context, input.operation, parsed.resource, parsed.purpose,
        { correlationId: parsed.correlationId }) : input;
      await this.policy.gate.authorize(context, request, { kind: 'read' }, async sql => {
        // Notify a paused sink directly, before the broker finishes propagating the error.
        void sql.failure?.catch((reason: unknown) => lifetime.abort(reason));
        const documents = await this.#documents(sql, scope, brainId, documentId);
        await withTimeout(async deadline => {
          const signal = AbortSignal.any([lifetime.signal, deadline]);
          for (const document of documents) {
            signal.throwIfAborted();
            // The sink must also check after any await, immediately before its write.
            await emit(document, signal);
          }
        }, 5_000, 'export_emit_timeout');
      }, { recheck: () => transactionIO(authorized) });
    } catch (error) {
      console.error(JSON.stringify({ event: 'brain_export', status: 'failed', brainId: id.safeParse(brainId).data }));
      throw error;
    } finally {
      lifetime.abort();
    }
  }

  async #documents(sql: Sql, scope: Scope, brainId: string, documentId?: string) {
    const exact = documentId === undefined ? '' : ' AND document_id=$3';
    const result = await sql.query(`SELECT body FROM v2.documents WHERE scope_id=$1 AND brain_id=$2${exact} ORDER BY document_id`,
      [scopeKey(ScopeSchema.parse(scope)), id.parse(brainId), ...(documentId === undefined ? [] : [id.parse(documentId)])]);
    return result.rows.map(row => DocumentSchema.parse(row.body));
  }
}
