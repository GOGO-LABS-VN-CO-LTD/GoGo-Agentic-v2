import { z } from 'zod';
import { CliReceipt, hasTerminalReceipt, settlement } from '../reasoning/receipt.ts';
import { deny, digest, EvidenceRefSchema, id } from '../contracts/scope.ts';
import type { EvidenceRef } from '../contracts/scope.ts';
import type { ConnectionPool, Sql } from './postgres.ts';
import { scopeParts, transaction, withConnection } from './postgres.ts';
import { ClaimedTurnSchema } from './telegram-planning-turns.ts';
import type { ClaimedTurn } from './telegram-planning-turns.ts';

// TGP-P1b budget (#574, tgp1b-budget.md §1, §3): the trusted side of a claimed turn. The worker session never writes a
// settlement fact or a stop proof; these writers run on the provisioning identity (as the snapshot writer does) under
// the turn's Product and environment, and the 0117 definers bind every fact to the stored start, invocation and lease.
// Dedicated database roles for the receipt writer and the reconciler are an infrastructure item (Owner).

export const ClaimedObservation = z.strictObject({ output: z.json(), receipt: CliReceipt, billedUsd: z.number().nonnegative().optional() });
export type ClaimedObservation = z.infer<typeof ClaimedObservation>;

// The canonical settlement of an observed turn: what the receipt writer stores and the worker checks it against.
export function observedSettlement(turn: ClaimedTurn, observation: ClaimedObservation) {
  const { receipt, output, billedUsd } = ClaimedObservation.parse(observation);
  return settlement(turn.invocation, receipt, output !== null && billedUsd !== undefined, billedUsd);
}

function provision<T>(pool: ConnectionPool, turn: ClaimedTurn, environmentId: string, work: (sql: Sql) => Promise<T>) {
  const [kind, root, workspace, product] = scopeParts(turn.invocation.scope);
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    await sql.query(`SELECT set_config('v2.root_kind', $1, true), set_config('v2.root_id', $2, true),
      set_config('v2.workspace', $3, true), set_config('v2.product', $4, true), set_config('v2.environment', $5, true)`,
    [kind, root, workspace, product, environmentId]);
    return work(sql);
  }));
}

// The launcher's receipt of one dispatched turn, bound to the sealed observation's digest. Only a terminal receipt is
// recorded: a lost reply is never settled from here (it needs a verified stop, below).
export class ClaimedReceiptWriter {
  constructor(private readonly pool: ConnectionPool, private readonly environmentId: string) {}

  async record(input: ClaimedTurn, envelopeDigest: string, observation: ClaimedObservation) {
    const turn = ClaimedTurnSchema.parse(input);
    const value = ClaimedObservation.parse(observation);
    if (!hasTerminalReceipt(value.receipt)) return deny('claimed_planning_reconciliation_required');
    const record = observedSettlement(turn, value);
    const ok: unknown = await provision(this.pool, turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.record_telegram_planning_receipt($1,$2,$3::jsonb) AS ok',
      [turn.turnId, digest.parse(envelopeDigest), JSON.stringify(record)])).rows[0]?.ok);
    if (ok !== true) return deny('claimed_planning_receipt_unavailable');
    return record;
  }
}

// A terminal proof the verifier obtained itself: for OpenRouter a terminal provider receipt or an authenticated readback
// of exactly this request; for the Claude CLI the launcher supervisor's confirmation that the session ended. A local
// exit, a timeout, a lost ACK or a 404 is not a proof and is never recorded.
export const ClaimedStopProof = z.discriminatedUnion('terminal', [
  z.strictObject({ terminal: z.literal('provider_terminal'), proofId: id, launcherManifestId: id, providerRequestId: id,
    evidence: EvidenceRefSchema }),
  z.strictObject({ terminal: z.literal('session_ended'), proofId: id, launcherManifestId: id, evidence: EvidenceRefSchema }),
]);
export type ClaimedStopProof = z.infer<typeof ClaimedStopProof>;

export const claimedReconcileStates = ['reconciled', 'observed', 'absent', 'in_progress', 'unproven', 'unknown_turn'] as const;

export class ClaimedReconciler {
  constructor(private readonly pool: ConnectionPool, private readonly environmentId: string) {}

  async recordStop(input: ClaimedTurn, proof: ClaimedStopProof) {
    const turn = ClaimedTurnSchema.parse(input);
    const value = ClaimedStopProof.parse(proof);
    const evidence: EvidenceRef = value.evidence;
    const ok: unknown = await provision(this.pool, turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.record_telegram_planning_stop_proof($1,$2,$3,$4,$5,$6::jsonb) AS ok',
      [turn.turnId, value.proofId, value.launcherManifestId, value.terminal === 'provider_terminal' ? value.providerRequestId : null,
        value.terminal, JSON.stringify(evidence)])).rows[0]?.ok);
    if (ok !== true) return deny('claimed_planning_stop_unverified');
  }

  // Closes a start once: an observation that won the race stays the fact; a dispatched start with this stored proof
  // becomes a lost response; a pending start past its lease becomes absent. The same proof replays; another conflicts.
  async reconcile(input: ClaimedTurn, proofId: string) {
    const turn = ClaimedTurnSchema.parse(input);
    const state: unknown = await provision(this.pool, turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.reconcile_claimed_start($1,$2) AS state', [turn.turnId, id.parse(proofId)])).rows[0]?.state);
    return z.enum(claimedReconcileStates).parse(state);
  }
}
