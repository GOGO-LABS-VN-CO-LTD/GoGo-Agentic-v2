// #576 B1. PostgreSQL authority for the receiver: R (durable reservation) and the post-commit mint window, through
// the receiver login only (migration 0111). A lost commit ACK is unknown: the caller abandons, never retries.
import { z } from 'zod';
import { digest, id } from '../contracts/scope.ts';
import { JournalHeadSchema, transaction, transactionIO, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../persistence/postgres.ts';
import { issuanceHead } from './issuance.ts';
import { BrainIssuanceFailure, filterIssuanceFailure } from './issuance-outcome.ts';
import type { AdmissionScope } from './receiver-token.ts';

export type ReserveInput = Readonly<{
  handleDigest: string; claimId: string; dispatchId: string; ingressPeer: string; tokenPeerDigest: string;
  requestDigest: string; origin: string; jwtFingerprint: string; datasetId: string; queryDigest: string;
  searchMode: 'CHUNKS' | 'CHUNKS_LEXICAL'; topK: number; deadline: number; incarnation: bigint; jtiDigest: string;
}>;

export type Reservation = Readonly<{
  reservationId: string; deadline: number; tokenExpiresAt: number; scopeDigest: string; endpointId: string;
  scope: AdmissionScope;
}>;

export type ReceiverAuthority = Readonly<{
  reserve(input: ReserveInput, signal: AbortSignal): Promise<Reservation | undefined>;
  // Sampled in a later transaction than R: the sample is an upper bound of the commit in authority time.
  mintWindow(reservationId: string, jtiDigest: string, signal: AbortSignal): Promise<{ timely: boolean; upper: number } | undefined>;
  // Read-only reconciliation of one dispatch. Never re-mints, re-spends or re-runs anything.
  ledger(dispatchId: string, signal: AbortSignal): Promise<LedgerRow | undefined>;
}>;

export type LedgerRow = Readonly<{
  reservationId: string; spendOutcome: 'unknown' | 'admitted' | 'late' | null;
  executionOutcome: 'checked' | 'timely' | 'late' | null; requestDigest: string; resultDigest: string | null;
  deadline: number; tokenExpiresAt: number; spendSequence: number | null; searchMode: 'CHUNKS' | 'CHUNKS_LEXICAL' | null;
  backendOperation: string | null; executedUpper: number | null;
}>;

const counter = z.coerce.number().pipe(z.int().min(0).max(Number.MAX_SAFE_INTEGER));
const Row = z.object({
  reservation_id: z.uuid(), deadline: z.date(), token_expires_at: z.date(), scope_binding_digest: digest,
  environment_id: id, caller_scope_id: z.string(), brain_scope_id: z.string(), brain_id: id, dataset_id: z.uuid(),
  actor_id: id, principal_id: id, role: z.enum(['specialist', 'external_agent', 'service']), scope_epoch: counter,
  grant_id: id, grant_revision: counter, grant_epoch: counter, credential_epoch: counter, registry_incarnation: counter,
  search_mode_bound: z.enum(['CHUNKS', 'CHUNKS_LEXICAL']), top_k_bound: z.int(), endpoint_id: id,
});
const Window = z.object({ timely: z.boolean(), upper: z.date() });
const Ledger = z.object({
  reservation_id: z.uuid(), reserved: z.literal(true), spend_outcome: z.enum(['unknown', 'admitted', 'late']).nullable(),
  execution_outcome: z.enum(['checked', 'timely', 'late']).nullable(), result_digest: digest.nullable(),
  request_digest: digest, deadline: z.date(), token_expires_at: z.date(), spend_sequence: counter.nullable(),
  search_mode: z.enum(['CHUNKS', 'CHUNKS_LEXICAL']).nullable(), backend_operation: z.string().nullable(),
  executed_upper: z.date().nullable(),
});

export function createReceiverAuthority(config: { pool: ConnectionPool; denials: DenialAuthority; inventoryDigest: string }): ReceiverAuthority {
  const inventory = digest.parse(config.inventoryDigest);
  return Object.freeze({
    async reserve(input: ReserveInput, signal: AbortSignal) {
      try {
        const rows = await withConnection(config.pool, client => transaction(client, async sql => {
          await sql.query('SET LOCAL ROLE v2_brain_receiver');
          const head = issuanceHead(JournalHeadSchema.parse(await transactionIO(() => config.denials.head())), inventory);
          signal.throwIfAborted();
          const { rows } = await sql.query(`SELECT * FROM v2.reserve_brain_receiver($1,$2,$3,$4,$5,$6,
            jsonb_populate_record(NULL::v2.brain_read_head,$7),$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
          [input.handleDigest, input.claimId, input.dispatchId, input.ingressPeer, input.tokenPeerDigest, input.requestDigest,
            head, input.origin, input.jwtFingerprint, input.datasetId, input.queryDigest, input.searchMode, input.topK,
            String(input.deadline), String(input.incarnation), input.jtiDigest]);
          return rows;
        }), signal);
        if (rows.length === 0) return undefined;
        const row = z.tuple([Row]).parse(rows)[0];
        return Object.freeze({
          reservationId: row.reservation_id, deadline: row.deadline.getTime(), tokenExpiresAt: row.token_expires_at.getTime(),
          scopeDigest: row.scope_binding_digest, endpointId: row.endpoint_id,
          scope: {
            environmentId: row.environment_id, callerScopeId: row.caller_scope_id, brainScopeId: row.brain_scope_id,
            brainId: row.brain_id, datasetId: row.dataset_id, action: 'search' as const, actorId: row.actor_id,
            principalId: row.principal_id, role: row.role, scopeEpoch: row.scope_epoch, grantId: row.grant_id,
            grantRevision: row.grant_revision, grantEpoch: row.grant_epoch, credentialEpoch: row.credential_epoch,
            registryIncarnation: row.registry_incarnation, searchMode: row.search_mode_bound, topK: row.top_k_bound,
          },
        });
      } catch (error) {
        throw filterIssuanceFailure(error, signal);
      }
    },
    async mintWindow(reservationId: string, jtiDigest: string, signal: AbortSignal) {
      try {
        const rows = await withConnection(config.pool, client => transaction(client, async sql => {
          await sql.query('SET LOCAL ROLE v2_brain_receiver');
          return (await sql.query('SELECT * FROM v2.brain_receiver_mint_window($1,$2)', [reservationId, jtiDigest])).rows;
        }), signal);
        if (rows.length !== 1) return undefined;
        const row = Window.parse(rows[0]);
        return { timely: row.timely, upper: row.upper.getTime() };
      } catch (error) {
        throw error instanceof BrainIssuanceFailure ? error : new BrainIssuanceFailure('unavailable');
      }
    },
    async ledger(dispatchId: string, signal: AbortSignal) {
      try {
        const rows = await withConnection(config.pool, client => transaction(client, async sql => {
          await sql.query('SET LOCAL ROLE v2_brain_receiver');
          return (await sql.query('SELECT * FROM v2.read_brain_dispatch_ledger($1)', [id.parse(dispatchId)])).rows;
        }), signal);
        if (rows.length !== 1) return undefined;
        const row = Ledger.parse(rows[0]);
        return Object.freeze({
          reservationId: row.reservation_id, spendOutcome: row.spend_outcome, executionOutcome: row.execution_outcome,
          requestDigest: row.request_digest, resultDigest: row.result_digest, deadline: row.deadline.getTime(),
          tokenExpiresAt: row.token_expires_at.getTime(), spendSequence: row.spend_sequence, searchMode: row.search_mode,
          backendOperation: row.backend_operation, executedUpper: row.executed_upper?.getTime() ?? null,
        });
      } catch (error) {
        throw error instanceof BrainIssuanceFailure ? error : new BrainIssuanceFailure('unavailable');
      }
    },
  });
}
