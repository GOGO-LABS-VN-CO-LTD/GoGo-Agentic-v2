import { z } from 'zod';
import { CliReceipt, hasTerminalReceipt, settlement } from '../reasoning/receipt.ts';
import { canonicalDigest, canonicalize, sha256 } from '../contracts/digests.ts';
import { deny, digest, EvidenceRefSchema, id } from '../contracts/scope.ts';
import type { EvidenceRef, Scope } from '../contracts/scope.ts';
import type { ConnectionPool, Sql } from './postgres.ts';
import { scopeParts, transaction, withConnection } from './postgres.ts';
import { ClaimedTurnSchema } from './telegram-planning-turns.ts';
import type { ClaimedTurn } from './telegram-planning-turns.ts';
import type { PlannerResult, PlannerTurn } from '../entry/production-planning.ts';
import { MAX_PROMPT_BYTES } from '../reasoning/routes.ts';

// TGP-P1b budget (#574, tgp1b-budget.md §1, §3; tgp1b-cap.md §2): the trusted side of a claimed turn. The worker
// session never writes a settlement fact, a provider request ID or a stop proof; these run on the provisioning identity
// (interim, as the snapshot writer does) under the turn's Product and environment, and the 0117 definers bind every fact
// to the stored start, invocation and lease. Owner/infra: dedicated DB roles for the adapter, the receipt verifier and
// the reconciler (EXECUTE on their definer only), and the adapter/verifier UID holding the billing account credential.

export const ClaimedObservation = z.strictObject({ output: z.json(), receipt: CliReceipt, billedUsd: z.number().nonnegative().optional() });
export type ClaimedObservation = z.infer<typeof ClaimedObservation>;

// What the worker's own observation says about the provider call: checked against the independent settlement (same
// request, same served model, same outcome) before the reply is used. Cost and units come only from the verifier.
export function observedSettlement(turn: ClaimedTurn, observation: ClaimedObservation) {
  const { receipt, output, billedUsd } = ClaimedObservation.parse(observation);
  return settlement(turn.invocation, receipt, output !== null && billedUsd !== undefined, billedUsd);
}

function provision<T>(pool: ConnectionPool, turn: ClaimedTurn, environmentId: string, work: (sql: Sql) => Promise<T>) {
  return provisionScope(pool, turn.invocation.scope, environmentId, work);
}

function provisionScope<T>(pool: ConnectionPool, scope: Scope, environmentId: string, work: (sql: Sql) => Promise<T>) {
  const [kind, root, workspace, product] = scopeParts(scope);
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    await sql.query(`SELECT set_config('v2.root_kind', $1, true), set_config('v2.root_id', $2, true),
      set_config('v2.workspace', $3, true), set_config('v2.product', $4, true), set_config('v2.environment', $5, true)`,
    [kind, root, workspace, product, environmentId]);
    return work(sql);
  }));
}

// tgp1b-cap.md §2: the provider adapter, running under its own UID with the provider credential, binds the request ID
// the provider returned for a dispatched turn the moment it receives it. The worker never names a request ID.
export class ClaimedProviderRequests {
  constructor(private readonly pool: ConnectionPool, private readonly environmentId: string) {}

  async bind(input: ClaimedTurn, leaseId: string, providerRequestId: string) {
    const turn = ClaimedTurnSchema.parse(input);
    const ok: unknown = await provision(this.pool, turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.record_telegram_planning_provider_request($1,$2,$3) AS ok', [turn.turnId, id.parse(leaseId), id.parse(providerRequestId)]))
      .rows[0]?.ok);
    if (ok !== true) return deny('claimed_planning_provider_request_unbound');
  }
}

// tgp1b-adapter.md: the planner dispatch, run by the provider adapter (its own process, UID and provider key) for one
// IPC request of the worker. Only the caller whose compare-and-set moves the start pending -> dispatched (0118) sends
// the one provider POST; a replayed or concurrent request finds the start dispatched and sends nothing. The POST runs
// on the lease's own deadline, never on the worker's connection, and the request ID the provider returned is bound to
// the turn before the reply goes back, refusals and over-cap replies included. A crash between the POST and the bind
// leaves the start dispatched and unbound: the reservation stays and the turn is parked for the reconciler; nothing is
// ever sent again. A reply without any provider request ID binds nothing and parks the same way (tgp1b-3c.md Q2): the
// worker gets `parked` and seals no observation, the start holds its reservation and the reconciler raises an alert.
export type ClaimedDispatchOutcome = { kind: 'answered'; result: PlannerResult } | { kind: 'refused' } | { kind: 'parked' };
export type ClaimedDispatch = (turn: ClaimedTurn, leaseId: string, prompt: string, signal: AbortSignal) => Promise<ClaimedDispatchOutcome>;
const Dispatched = z.strictObject({ turnId: id, invocation: z.unknown(), leaseId: id, remainingMs: z.number().nonnegative() });

export class ClaimedPlannerDispatch {
  readonly #requests: ClaimedProviderRequests;
  constructor(private readonly pool: ConnectionPool, private readonly environmentId: string, private readonly planner: PlannerTurn) {
    this.#requests = new ClaimedProviderRequests(pool, environmentId);
  }

  async dispatch(input: ClaimedTurn, leaseId: string, prompt: string): Promise<ClaimedDispatchOutcome> {
    const turn = ClaimedTurnSchema.parse(input);
    const lease = id.parse(leaseId);
    // Refused before the compare-and-set: a start is never marked dispatched for a request that cannot be sent.
    if (turn.role !== 'synthesis' || turn.invocation.route !== 'api') return deny('claimed_turn_binding');
    if (Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) return deny('context_prompt_too_large');
    const claimed: unknown = await provision(this.pool, turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.dispatch_claimed_turn($1,$2) AS dispatched', [turn.turnId, lease])).rows[0]?.dispatched);
    if (claimed == null) return { kind: 'refused' };
    const won = Dispatched.parse(claimed);
    if (won.turnId !== turn.turnId || won.leaseId !== lease || canonicalDigest(won.invocation) !== canonicalDigest(turn.invocation)) {
      return deny('claimed_turn_binding');
    }
    const result = await this.planner(prompt, AbortSignal.timeout(Math.max(1, won.remainingMs)));
    const requestId = result.receipt.providerRequestId;
    if (requestId === null) return { kind: 'parked' };
    await this.#requests.bind(turn, lease, requestId);
    return { kind: 'answered', result };
  }
}

// The authenticated readback of one provider request on the billing account's own credential (OpenRouter: the
// generation by ID). A port: the transport lives with the verifier's process, never in the worker.
export type ProviderRequestReadback = (providerRequestId: string, signal: AbortSignal) => Promise<
  | { kind: 'terminal'; receipt: CliReceipt; billedUsd?: number }
  | { kind: 'pending' | 'missing' }>;

// The worker's only call into receipt verification: the turn, the digest of the observation it sealed, and that
// observation itself (checked against the digest, used only for comparison: a disagreement parks, it never sets a fact).
export type ClaimedReceiptVerification = {
  verify: (turn: ClaimedTurn, envelopeDigest: string, observation: ClaimedObservation) => Promise<void>;
};

// Settles from an independent source: the run the adapter bound to this turn, read back on the billing credential.
// Pending, missing, another request, another served model or another billed amount than the sealed observation: parked,
// nothing recorded, the reservation stays. The same facts again converge on the stored receipt.
export class ClaimedReceiptVerifier implements ClaimedReceiptVerification {
  constructor(private readonly pool: ConnectionPool, private readonly environmentId: string,
    private readonly readback: ProviderRequestReadback, private readonly timeoutMs = 15_000) {}

  async verify(input: ClaimedTurn, envelopeDigest: string, sealed: ClaimedObservation) {
    const turn = ClaimedTurnSchema.parse(input);
    const observation = ClaimedObservation.parse(sealed);
    if (sha256(Buffer.from(canonicalize(1, observation))) !== digest.parse(envelopeDigest)) return deny('artifact_digest_mismatch');
    const bound: unknown = await provision(this.pool, turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.claimed_provider_request($1) AS request', [turn.turnId])).rows[0]?.request);
    const requestId = id.safeParse(bound).data ?? deny('claimed_planning_reconciliation_required');
    const read = await this.readback(requestId, AbortSignal.timeout(this.timeoutMs));
    if (read.kind !== 'terminal') return deny('claimed_planning_reconciliation_required');
    const receipt = CliReceipt.parse(read.receipt);
    if ((receipt.providerRequestId !== null && receipt.providerRequestId !== requestId) || !hasTerminalReceipt(receipt)
        || receipt.providerRequestId !== observation.receipt.providerRequestId
        || canonicalDigest(receipt.served) !== canonicalDigest(observation.receipt.served)
        || read.billedUsd !== observation.billedUsd) return deny('claimed_planning_reconciliation_required');
    const record = settlement(turn.invocation, receipt, observation.output !== null && read.billedUsd !== undefined, read.billedUsd);
    const ok: unknown = await provision(this.pool, turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.record_telegram_planning_receipt($1,$2,$3::jsonb) AS ok',
      [turn.turnId, envelopeDigest, JSON.stringify(record)])).rows[0]?.ok);
    if (ok !== true) return deny('claimed_planning_reconciliation_required');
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

// tgp1b-3c.md Q2: the correlation key of one dispatch (the invocation and the lease that won the adapter CAS). A lost
// binding is recovered only from authenticated evidence that exactly one generation on the billing account carries it.
export function claimedDispatchCorrelation(invocationId: string, leaseId: string) {
  return 'tgp-correlation-' + canonicalDigest(['tgp-dispatch-correlation-v1', id.parse(invocationId), id.parse(leaseId)]);
}

// The verifier's authenticated search of the billing account for the generation carrying a correlation key. A port:
// the transport lives with the verifier's process. Nothing found, or more than one, never binds.
export type ProviderCorrelationReadback = (correlation: string, signal: AbortSignal) => Promise<
  | { kind: 'unique'; providerRequestId: string; evidence: EvidenceRef }
  | { kind: 'none' | 'ambiguous' }>;

// A dispatched start with no bound request past its lease: the reservation is held (never written off by TTL) and the
// reconciler raises this alert until the binding is recovered or the start is reconciled. `alertId` is stable per start.
export const ClaimedHoldAlert = z.strictObject({ alertId: digest, turnId: id, invocationId: id, leaseId: id, billingAccountId: id,
  microsHeld: z.int().nonnegative(), startedAt: z.iso.datetime(), raisedAt: z.iso.datetime(), ageMs: z.int().nonnegative() });
export type ClaimedHoldAlert = z.infer<typeof ClaimedHoldAlert>;
export type ClaimedHoldAlertSink = (alert: ClaimedHoldAlert) => Promise<void>;
const HeldRow = ClaimedHoldAlert.omit({ alertId: true });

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

  // Every held start of the scope, as alerts (the same alert, same raisedAt, on every call until it clears).
  async holdAlerts(scope: Scope): Promise<ClaimedHoldAlert[]> {
    const rows: unknown = await provisionScope(this.pool, scope, this.environmentId, async sql => (await sql.query(
      'SELECT v2.raise_claimed_hold_alerts() AS alerts')).rows[0]?.alerts);
    return z.array(HeldRow).parse(rows).map(row => ({ ...row,
      alertId: canonicalDigest(['tgp-hold-alert-v1', row.turnId, row.leaseId]) }));
  }

  // Sends every held start's alert to the sink (the recipient is the Owner's decision); returns how many were sent.
  async alertHeld(scope: Scope, sink: ClaimedHoldAlertSink) {
    const alerts = await this.holdAlerts(scope);
    for (const alert of alerts) await sink(alert);
    return alerts.length;
  }

  // Restores a lost binding from the verifier's authenticated correlation: exactly one generation carries this dispatch's
  // key. None, several, a refused or another turn's ID: nothing is bound, the start stays held.
  async recoverRequest(input: ClaimedTurn, leaseId: string, readback: ProviderCorrelationReadback, timeoutMs = 15_000) {
    const turn = ClaimedTurnSchema.parse(input);
    const lease = id.parse(leaseId);
    const correlation = claimedDispatchCorrelation(turn.invocation.invocationId, lease);
    const read = await readback(correlation, AbortSignal.timeout(timeoutMs));
    if (read.kind !== 'unique') return deny('claimed_planning_correlation_unrecovered');
    const providerRequestId = id.parse(read.providerRequestId);
    const evidence: EvidenceRef = EvidenceRefSchema.parse(read.evidence);
    const ok: unknown = await provision(this.pool, turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.recover_telegram_planning_provider_request($1,$2,$3,$4::jsonb) AS ok', [turn.turnId, lease, providerRequestId,
        JSON.stringify({ correlation, matches: 1, providerRequestId, evidence })])).rows[0]?.ok);
    if (ok !== true) return deny('claimed_planning_correlation_unrecovered');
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
