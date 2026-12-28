import { randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { launchFailure } from '../contracts/cli-diagnostics.ts';
import { CliReceipt, hasTerminalReceipt, settlement } from '../reasoning/receipt.ts';
import { canonicalDigest, canonicalize, sha256 } from '../contracts/digests.ts';
import { deny, digest, EvidenceRefSchema, id, sameScope } from '../contracts/scope.ts';
import { UsageLedgerRecordSchema } from '../contracts/usage.ts';
import type { EvidenceRef, Scope } from '../contracts/scope.ts';
import type { ConnectionPool, Sql } from './postgres.ts';
import { scopeParts, transaction, withConnection } from './postgres.ts';
import { ClaimedTurnSchema } from './telegram-planning-turns.ts';
import type { ClaimedTurn } from './telegram-planning-turns.ts';
import type { PlannerResult, PlannerTurn } from '../entry/production-planning.ts';
import { MAX_PROMPT_BYTES } from '../reasoning/routes.ts';
import { CritiqueObservationEnvelope } from '../planning/critique-observation-wire.ts';
import type { CritiqueObservationSealer } from '../planning/critique-observation-port.ts';

// TGP-P1b budget (#574, tgp1b-budget.md §1, §3; tgp1b-cap.md §2): the trusted side of a claimed turn. The worker
// session never writes a settlement fact, a provider request ID or a stop proof; these run on the two commissioned
// identities of 0121 (adapter; verifier and reconciler) under the turn's Product and environment, and the definers bind
// every fact to the stored start, invocation and lease. Owner/infra: the login of each role, and the verifier UID holding
// the billing account's read credentials.

export const ClaimedObservation = z.strictObject({ output: z.json(), receipt: CliReceipt, billedUsd: z.number().nonnegative().optional() });
export type ClaimedObservation = z.infer<typeof ClaimedObservation>;

// What the worker's own observation says about the provider call: checked against the independent settlement (same
// request, same served model, same outcome) before the reply is used. Cost and units come only from the verifier.
export function observedSettlement(turn: ClaimedTurn, observation: ClaimedObservation) {
  const { receipt, output, billedUsd } = ClaimedObservation.parse(observation);
  return settlement(turn.invocation, receipt, output !== null && (turn.invocation.route === 'claude_cli' || billedUsd !== undefined), billedUsd);
}

// The two commissioned identities (0121): the adapter holds only the dispatch CAS and its first-hand bind; the verifier
// (receipt verifier and reconciler) holds receipt, recovery, stop proof, reconciliation, hold alerts and adjustment.
export type TrustedRole = 'v2_planner_adapter' | 'v2_planner_verifier' | 'v2_planner_supervisor';

function provision<T>(pool: ConnectionPool, role: TrustedRole, turn: ClaimedTurn, environmentId: string, work: (sql: Sql) => Promise<T>) {
  return provisionScope(pool, role, turn.invocation.scope, environmentId, work);
}

function provisionScope<T>(pool: ConnectionPool, role: TrustedRole, scope: Scope, environmentId: string, work: (sql: Sql) => Promise<T>) {
  const [kind, root, workspace, product] = scopeParts(scope);
  return withConnection(pool, client => transaction(client, async sql => {
    await sql.query(role === 'v2_planner_adapter' ? 'SET LOCAL ROLE v2_planner_adapter'
      : role === 'v2_planner_verifier' ? 'SET LOCAL ROLE v2_planner_verifier' : 'SET LOCAL ROLE v2_planner_supervisor');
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
    const ok: unknown = await provision(this.pool, 'v2_planner_adapter', turn, this.environmentId, async sql => (await sql.query(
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
// A critic turn (0133) answers status and IDs only: its observation was sealed to the attester and committed with the
// session's receipt by the supervisor; the worker settles from that receipt and never receives the review.
export type ClaimedDispatchOutcome = { kind: 'answered'; result: PlannerResult } | { kind: 'refused' } | { kind: 'parked' }
  | { kind: 'observed'; turnId: string; sessionId: string };
export type ClaimedDispatch = (turn: ClaimedTurn, leaseId: string, prompt: string, signal: AbortSignal) => Promise<ClaimedDispatchOutcome>;
const Dispatched = z.strictObject({ turnId: id, invocation: z.unknown(), leaseId: id, remainingMs: z.number().nonnegative() });
const StoredPromptBinding = z.strictObject({ turnDigest: digest, context: z.strictObject({ manifestDigest: digest, promptDigest: digest }) });

export class ClaimedPlannerDispatch {
  readonly #requests: ClaimedProviderRequests;
  // `afterCas`: a test barrier only, run in the winning compare-and-set's transaction before it commits.
  constructor(private readonly pool: ConnectionPool, private readonly environmentId: string, private readonly planner: PlannerTurn,
    private readonly hooks: { afterCas?: (sql: Sql) => Promise<void> } = {}) {
    this.#requests = new ClaimedProviderRequests(pool, environmentId);
  }

  async dispatch(input: ClaimedTurn, leaseId: string, prompt: string): Promise<ClaimedDispatchOutcome> {
    const turn = ClaimedTurnSchema.parse(input);
    const lease = id.parse(leaseId);
    // Refused before the compare-and-set: a start is never marked dispatched for a request that cannot be sent.
    if (turn.role !== 'synthesis' || turn.invocation.route !== 'api') return deny('claimed_turn_binding');
    if (Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) return deny('context_prompt_too_large');
    // tgp1b-intake-design.md §1: the prompt is the one bound into the stored turn before its start. The stored turn's
    // digest and context are read in the compare-and-set's own transaction; any other prompt or turn is refused first.
    const promptDigest = sha256(Buffer.from(prompt, 'utf8'));
    const claimed: unknown = await provision(this.pool, 'v2_planner_adapter', turn, this.environmentId, async sql => {
      const bound = StoredPromptBinding.safeParse((await sql.query('SELECT v2.claimed_turn_prompt_binding($1) AS bound',
        [turn.turnId])).rows[0]?.bound).data;
      if (!bound || !turn.context || bound.turnDigest !== canonicalDigest(turn)
          || canonicalDigest(bound.context) !== canonicalDigest(turn.context) || turn.context.promptDigest !== promptDigest) return null;
      const won: unknown = (await sql.query('SELECT v2.dispatch_claimed_turn($1,$2) AS dispatched', [turn.turnId, lease])).rows[0]?.dispatched;
      if (won != null) await this.hooks.afterCas?.(sql);
      return won;
    });
    if (claimed == null) return { kind: 'refused' };
    const won = Dispatched.parse(claimed);
    if (won.turnId !== turn.turnId || won.leaseId !== lease || canonicalDigest(won.invocation) !== canonicalDigest(turn.invocation)) {
      return deny('claimed_turn_binding');
    }
    // The provider sees this dispatch's correlation key as its session (tgp1b-3c-review Q3): derived here from the
    // invocation and the lease that won the CAS, never taken from the worker.
    const sessionId = claimedDispatchCorrelation(turn.invocation.invocationId, lease);
    const result = await this.planner(prompt, AbortSignal.timeout(Math.max(1, won.remainingMs)), { sessionId });
    // A non-2xx reply that still named its generation: bound first-hand, then parked (the status proves no terminal state
    // or cost; the reconciler reads the generation back).
    if (!result.ok && result.rejectedRequestId !== undefined) {
      await this.#requests.bind(turn, lease, result.rejectedRequestId);
      return { kind: 'parked' };
    }
    const requestId = result.receipt.providerRequestId;
    if (requestId === null) return { kind: 'parked' };
    await this.#requests.bind(turn, lease, requestId);
    return { kind: 'answered', result };
  }
}

// The authenticated readback of one provider request on the billing account's own credential (OpenRouter: the
// generation by ID). A port: the transport lives with the verifier's process, never in the worker.
// `billing`: the authenticated billing evidence of that generation (reference, billing period, session it carried), when
// the readback has it; required for a provider-billed settlement, a stop proof or a billing adjustment.
export type ClaimedBilling = Readonly<{ evidence: EvidenceRef; billingPeriod: string; sessionId: string | null }>;
export type ProviderRequestReadback = (providerRequestId: string, signal: AbortSignal) => Promise<
  | { kind: 'terminal'; receipt: CliReceipt; billedUsd?: number; billing?: ClaimedBilling }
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
    const bound: unknown = await provision(this.pool, 'v2_planner_verifier', turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.claimed_provider_request($1) AS request', [turn.turnId])).rows[0]?.request);
    const requestId = id.safeParse(bound).data ?? deny('claimed_planning_reconciliation_required');
    const read = await this.readback(requestId, AbortSignal.timeout(this.timeoutMs));
    if (read.kind !== 'terminal') return deny('claimed_planning_reconciliation_required');
    const receipt = CliReceipt.parse(read.receipt);
    if ((receipt.providerRequestId !== null && receipt.providerRequestId !== requestId) || !hasTerminalReceipt(receipt)
        || receipt.providerRequestId !== observation.receipt.providerRequestId
        || canonicalDigest(receipt.served) !== canonicalDigest(observation.receipt.served)
        || read.billedUsd !== observation.billedUsd) return deny('claimed_planning_reconciliation_required');
    const billingPeriod = read.billing?.billingPeriod;
    if (receipt.raw.source === 'provider' && read.billedUsd !== undefined && !billingPeriod) {
      return deny('claimed_planning_reconciliation_required');
    }
    const record = settlement(turn.invocation, receipt, observation.output !== null && read.billedUsd !== undefined, read.billedUsd,
      undefined, billingPeriod);
    const ok: unknown = await provision(this.pool, 'v2_planner_verifier', turn, this.environmentId, async sql => (await sql.query(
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

// The verifier's authenticated search of the billing account for the generation carrying a correlation key, from the
// dispatch's start. A port: the transport lives with the verifier's process (deploy/g5/host/g5-planner-verifier.ts).
// Nothing found, more than one, or an answer it cannot vouch for as complete never binds.
export type ProviderCorrelationQuery = Readonly<{ correlation: string; startedAt: string }>;
export type ProviderCorrelationReadback = (query: ProviderCorrelationQuery, signal: AbortSignal) => Promise<
  | { kind: 'unique'; providerRequestId: string; evidence: EvidenceRef }
  | { kind: 'none' | 'ambiguous' | 'incomplete' }>;

// A dispatched start with no bound request past its lease: the reservation is held (never written off by TTL) and the
// reconciler raises this alert until the binding is recovered or the start is reconciled. `alertId` is stable per start.
export const ClaimedHoldAlert = z.strictObject({ alertId: digest, turnId: id, invocationId: id, leaseId: id,
  route: z.enum(['api', 'claude_cli']), billingAccountId: id,
  microsHeld: z.int().nonnegative(), startedAt: z.iso.datetime(), raisedAt: z.iso.datetime(), ageMs: z.int().nonnegative() });
export type ClaimedHoldAlert = z.infer<typeof ClaimedHoldAlert>;
// The recipient deduplicates by stable ID and returns that ID after accepting delivery.
export type ClaimedHoldAlertSink = (alert: ClaimedHoldAlert) => Promise<string>;

async function deliverAlert(alert: ClaimedHoldAlert, sink: ClaimedHoldAlertSink) {
  if (await sink(alert) !== alert.alertId) return deny('claimed_hold_alert_unacknowledged');
}
const HeldRow = ClaimedHoldAlert.omit({ alertId: true });

export const ClaimedQueueRow = z.strictObject({ route: z.literal('api'), step: z.enum(['stop', 'adjust']), turnId: id, invocationId: id,
  leaseId: id, providerRequestId: id, launcherManifestId: id, startedAt: z.iso.datetime() });
export type ClaimedQueueRow = z.infer<typeof ClaimedQueueRow>;
// F-04 / decision 3: a Claude CLI start past its lease, never observed, whose bound session has a recorded end.
export const ClaimedCliQueueRow = z.strictObject({ route: z.literal('claude_cli'), step: z.literal('stop'), turnId: id, invocationId: id,
  leaseId: id, proofId: id, sessionId: id, startedAt: z.iso.datetime() });
export type ClaimedCliQueueRow = z.infer<typeof ClaimedCliQueueRow>;
const AnyQueueRow = z.discriminatedUnion('route', [ClaimedQueueRow, ClaimedCliQueueRow]);

// A provider-reported USD amount as the ledger's decimal string (no exponent; at most 12 fractional digits).
export function usdDecimal(usd: number) {
  if (!Number.isFinite(usd) || usd < 0 || usd > 1_000_000) throw new Error('claimed_planning_billing_amount');
  return usd.toFixed(12).replace(/\.?0+$/u, '') || '0';
}

export class ClaimedReconciler {
  constructor(private readonly pool: ConnectionPool, private readonly environmentId: string) {}

  async recordStop(input: ClaimedTurn, proof: ClaimedStopProof) {
    const turn = ClaimedTurnSchema.parse(input);
    const value = ClaimedStopProof.parse(proof);
    const evidence: EvidenceRef = value.evidence;
    const ok: unknown = await provision(this.pool, 'v2_planner_verifier', turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.record_telegram_planning_stop_proof($1,$2,$3,$4,$5,$6::jsonb) AS ok',
      [turn.turnId, value.proofId, value.launcherManifestId, value.terminal === 'provider_terminal' ? value.providerRequestId : null,
        value.terminal, JSON.stringify(evidence)])).rows[0]?.ok);
    if (ok !== true) return deny('claimed_planning_stop_unverified');
  }

  // Every held start of the scope, as alerts (the same alert, same raisedAt, on every call until it clears).
  async holdAlerts(scope: Scope): Promise<ClaimedHoldAlert[]> {
    const rows: unknown = await provisionScope(this.pool, 'v2_planner_verifier', scope, this.environmentId, async sql => (await sql.query(
      'SELECT v2.raise_claimed_hold_alerts() AS alerts')).rows[0]?.alerts);
    return this.parseAlerts(rows);
  }

  private parseAlerts(rows: unknown) {
    return z.array(HeldRow).parse(rows).map(row => ({ ...row,
      alertId: canonicalDigest(['tgp-hold-alert-v1', row.turnId, row.leaseId]) }));
  }

  async pendingAlerts(scope: Scope) {
    return this.parseAlerts(await provisionScope(this.pool, 'v2_planner_verifier', scope, this.environmentId, async sql =>
      (await sql.query('SELECT v2.pending_claimed_hold_alerts() AS alerts')).rows[0]?.alerts));
  }

  async acknowledge(scope: Scope, alert: ClaimedHoldAlert): Promise<void> {
    const ok: unknown = await provisionScope(this.pool, 'v2_planner_verifier', scope, this.environmentId, async sql =>
      (await sql.query('SELECT v2.ack_claimed_hold_alert($1,$2) AS ok', [alert.turnId, alert.alertId])).rows[0]?.ok);
    if (ok !== true) return deny('claimed_hold_alert_unacknowledged');
  }

  async alertHeld(scope: Scope, sink: ClaimedHoldAlertSink) {
    await this.holdAlerts(scope);
    const alerts = await this.pendingAlerts(scope);
    for (const alert of alerts) {
      await deliverAlert(alert, sink);
      await this.acknowledge(scope, alert);
    }
    return alerts.length;
  }

  // Restores a lost binding from the verifier's authenticated correlation: exactly one generation carries this dispatch's
  // key. None, several, incomplete, a refused or another turn's ID: nothing is bound, the start stays held.
  async recoverHeld(scope: Scope, held: Pick<ClaimedHoldAlert, 'turnId' | 'invocationId' | 'leaseId' | 'startedAt'>,
    readback: ProviderCorrelationReadback, timeoutMs = 15_000) {
    const turnId = id.parse(held.turnId);
    const lease = id.parse(held.leaseId);
    const correlation = claimedDispatchCorrelation(held.invocationId, lease);
    const read = await readback({ correlation, startedAt: z.iso.datetime().parse(held.startedAt) }, AbortSignal.timeout(timeoutMs));
    if (read.kind !== 'unique') return deny('claimed_planning_correlation_unrecovered');
    const providerRequestId = id.parse(read.providerRequestId);
    const evidence: EvidenceRef = EvidenceRefSchema.parse(read.evidence);
    const ok: unknown = await provisionScope(this.pool, 'v2_planner_verifier', scope, this.environmentId, async sql => (await sql.query(
      'SELECT v2.recover_telegram_planning_provider_request($1,$2,$3,$4::jsonb) AS ok', [turnId, lease, providerRequestId,
        JSON.stringify({ correlation, matches: 1, providerRequestId, evidence })])).rows[0]?.ok);
    if (ok !== true) return deny('claimed_planning_correlation_unrecovered');
  }

  // The reconciler's queue (0122): bound starts past their lease to close, and lost settlements to adjust.
  async queue(scope: Scope): Promise<(ClaimedQueueRow | ClaimedCliQueueRow)[]> {
    const rows: unknown = await provisionScope(this.pool, 'v2_planner_verifier', scope, this.environmentId, async sql => (await sql.query(
      'SELECT v2.claimed_reconcile_queue() AS q')).rows[0]?.q);
    return z.array(AnyQueueRow).parse(rows);
  }

  // A Claude CLI start closed with the supervisor's recorded end of its bound session (no provider lookup).
  async closeCliSession(scope: Scope, row: ClaimedCliQueueRow) {
    const item = ClaimedCliQueueRow.parse(row);
    const state: unknown = await provisionScope(this.pool, 'v2_planner_verifier', scope, this.environmentId, async sql => (await sql.query(
      'SELECT v2.reconcile_claimed_start($1,$2) AS state', [item.turnId, item.proofId])).rows[0]?.state);
    return z.enum(claimedReconcileStates).parse(state);
  }

  // A bound start past its lease, closed only on the authenticated terminal readback of its own generation: the stop
  // proof (deterministic ID) then one reconciliation. Pending, missing or no billing evidence: still held.
  async closeFromReadback(scope: Scope, row: ClaimedQueueRow, readback: ProviderRequestReadback, timeoutMs = 15_000) {
    const item = ClaimedQueueRow.parse(row);
    const read = await readback(item.providerRequestId, AbortSignal.timeout(timeoutMs));
    if (read.kind !== 'terminal' || !read.billing || CliReceipt.parse(read.receipt).providerRequestId !== item.providerRequestId) {
      return 'held' as const;
    }
    const evidence: EvidenceRef = EvidenceRefSchema.parse(read.billing.evidence);
    const proofId = 'tgp-proof-' + canonicalDigest(['tgp-stop-proof-v1', item.turnId, item.leaseId, item.providerRequestId]);
    return provisionScope(this.pool, 'v2_planner_verifier', scope, this.environmentId, async sql => {
      const ok: unknown = (await sql.query('SELECT v2.record_telegram_planning_stop_proof($1,$2,$3,$4,$5,$6::jsonb) AS ok',
        [item.turnId, proofId, item.launcherManifestId, item.providerRequestId, 'provider_terminal', JSON.stringify(evidence)])).rows[0]?.ok;
      if (ok !== true) return deny('claimed_planning_stop_unverified');
      return z.enum(claimedReconcileStates).parse((await sql.query('SELECT v2.reconcile_claimed_start($1,$2) AS state',
        [item.turnId, proofId])).rows[0]?.state);
    });
  }

  // Each authenticated billing revision adjusts the running total to its reported amount.
  async adjustFromReadback(scope: Scope, row: ClaimedQueueRow, readback: ProviderRequestReadback, timeoutMs = 15_000) {
    const item = ClaimedQueueRow.parse(row);
    const read = await readback(item.providerRequestId, AbortSignal.timeout(timeoutMs));
    if (read.kind !== 'terminal' || !read.billing || read.billedUsd === undefined) return null;
    if (CliReceipt.parse(read.receipt).providerRequestId !== item.providerRequestId) return deny('claimed_planning_adjustment_refused');
    const billing = { providerRequestId: item.providerRequestId, amount: usdDecimal(read.billedUsd),
      billingPeriod: z.string().regex(/^[0-9]{4}-(0[1-9]|1[0-2])$/u).parse(read.billing.billingPeriod),
      evidence: EvidenceRefSchema.parse(read.billing.evidence) };
    const record: unknown = await provisionScope(this.pool, 'v2_planner_verifier', scope, this.environmentId, async sql => (await sql.query(
      'SELECT v2.adjust_claimed_lost_settlement($1,$2::jsonb) AS a', [item.turnId, JSON.stringify(billing)])).rows[0]?.a);
    if (record == null) return deny('claimed_planning_adjustment_refused');
    const parsed = UsageLedgerRecordSchema.parse(record);
    if (parsed.kind !== 'adjustment') return deny('claimed_planning_adjustment_refused');
    return parsed;
  }

  // Closes a start once: an observation that won the race stays the fact; a dispatched start with this stored proof
  // becomes a lost response; a pending start past its lease becomes absent. The same proof replays; another conflicts.
  async reconcile(input: ClaimedTurn, proofId: string) {
    const turn = ClaimedTurnSchema.parse(input);
    const state: unknown = await provision(this.pool, 'v2_planner_verifier', turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.reconcile_claimed_start($1,$2) AS state', [turn.turnId, id.parse(proofId)])).rows[0]?.state);
    return z.enum(claimedReconcileStates).parse(state);
  }
}

// tgp1b-3c-review: the production reconciler poll. Per tick and commissioned scope: every hold alert goes to the sink
// until the sink accepts it once (keyed by the stable `alertId`; a failed delivery is retried next tick, one alert's
// failure never blocks another), each held start tries recovery, then the queue's bound starts are closed and lost
// settlements adjusted from the authenticated readback. Every refusal leaves the start held for the next tick.
export type ClaimedPollEvent = Readonly<{ code: string; turnId?: string }>;
export type ClaimedPollReadbacks = Readonly<{ correlation: ProviderCorrelationReadback; generation: ProviderRequestReadback }>;

export class ClaimedReconcilePoll {
  constructor(private readonly reconciler: Pick<ClaimedReconciler, 'holdAlerts' | 'pendingAlerts' | 'acknowledge' | 'recoverHeld' | 'queue' | 'closeFromReadback'
    | 'adjustFromReadback' | 'closeCliSession'>, private readonly scopes: readonly Scope[], private readonly sink: ClaimedHoldAlertSink,
  private readonly readbacks: ClaimedPollReadbacks, private readonly report: (event: ClaimedPollEvent) => void) {
    if (scopes.length === 0) throw new Error('claimed_reconciler_scopes_required');
  }

  async tick() {
    for (const scope of this.scopes) {
      const alerts = await this.reconciler.holdAlerts(scope);
      for (const alert of await this.reconciler.pendingAlerts(scope)) {
        try {
          await deliverAlert(alert, this.sink);
          await this.reconciler.acknowledge(scope, alert);
        } catch { this.report({ code: 'claimed_hold_alert_undelivered', turnId: alert.turnId }); }
      }
      // OpenRouter correlation is for API starts only; a held CLI start waits for its session's recorded end.
      for (const alert of alerts.filter(held => held.route === 'api')) {
        await this.reconciler.recoverHeld(scope, alert, this.readbacks.correlation)
          .catch(() => this.report({ code: 'claimed_planning_correlation_unrecovered', turnId: alert.turnId }));
      }
      for (const row of await this.reconciler.queue(scope)) {
        const work = row.route === 'claude_cli' ? this.reconciler.closeCliSession(scope, row)
          : row.step === 'stop' ? this.reconciler.closeFromReadback(scope, row, this.readbacks.generation)
            : this.reconciler.adjustFromReadback(scope, row, this.readbacks.generation);
        await work.catch(() => this.report({ code: `claimed_planning_${row.step}_unresolved`, turnId: row.turnId }));
      }
    }
  }
}

export async function pollClaimedReconciliation(poll: Pick<ClaimedReconcilePoll, 'tick'>, intervalMs: number, signal: AbortSignal,
  report: (event: ClaimedPollEvent) => void) {
  while (!signal.aborted) {
    await poll.tick().catch(() => report({ code: 'claimed_reconciler_tick_failed' }));
    try { await delay(intervalMs, undefined, { signal }); }
    catch (error) { if (!signal.aborted) throw error; }
  }
}


// tgp1b-3c.md Q1 (0124): a critic slot is a claimed turn on the pinned Claude CLI route, dispatched by the launcher
// supervisor (its own process, UID and DB role). The supervisor names a fresh Claude session ID (`claude --session-id`);
// 0124 binds it to the start in the transaction that wins the CAS. Replays and concurrent requests find the start
// dispatched: no session, no spawn. Before spawning, the supervisor commits the launch (tgp1b-step3-review F-05); after
// the child exits it writes a durable exit record, then records the run's receipt and the session's end, both bound to
// that session, and only then removes the record and answers. A restart replays every exit record idempotently, proves
// a never-launched session ended, and leaves a launched session without an exit record held (the poll alerts on it).
// The run's output is accepted only when the Claude result names the bound session and the provider reported the pinned
// requested model (F-02). A critic slot reserves 0 OpenRouter micros.
export type CliRun = Readonly<{ receipt: CliReceipt; output: unknown }>;
// Contract: the promise settles (resolves or rejects, including on `signal` abort) only after the CLI child of this session
// has exited. Its settling is the supervisor's evidence for `session_ended`: a spawn that rejects while the child still
// runs would let a lost turn be reconciled while the session is live.
export type CliSpawn = (input: Readonly<{ sessionId: string; prompt: string; signal: AbortSignal }>) => Promise<CliRun>;
export const claudeSessionId = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u);
const CliDispatched = Dispatched.extend({ sessionId: claudeSessionId });

// The supervisor's durable exit record of one launched session (written before any database write of its facts).
// Version 3 (0133, tgp1b-slice2-rulings.md point 1): the critic's reply never reaches the journal. The run is validated,
// accepted, sealed to the attester and settled in memory first; the record keeps only the session binding, the exit
// time, the sealed envelope with its normalized settlement (null: no accepted run, or the seal failed, so no receipt
// and the turn parks) and the digest of the session-end evidence. A replay resends exactly these facts. Older versions
// are not read: no supervisor ran before 0133 (I6d provisions it).
const CliSettlement = UsageLedgerRecordSchema.refine(record => record.kind === 'settlement', 'settlement');
export const CliExitRecord = z.strictObject({ version: z.literal(3), turn: ClaimedTurnSchema, leaseId: id, sessionId: claudeSessionId,
  exitedAt: z.iso.datetime(), observed: z.strictObject({ envelope: CritiqueObservationEnvelope, settlement: CliSettlement }).nullable(),
  endDigest: digest }).refine(record => !record.observed || record.observed.envelope.digest === record.endDigest, 'end_digest');
export type CliExitRecord = z.infer<typeof CliExitRecord>;
// Supervisor-owned storage of exit records, keyed by session (deploy/g5/host/g5-cli-supervisor.ts keeps them on disk).
export type CliJournal = Readonly<{
  write: (record: CliExitRecord) => Promise<void>;
  list: () => Promise<unknown[]>;
  remove: (sessionId: string) => Promise<void>;
}>;
export type CliSupervisorEvent = Readonly<{ code: string; turnId?: string; sessionId?: string }>;

// The worker and the supervisor seal the same output bytes: plain JSON of the proposal, or null.
export function claimedOutputJson(value: unknown) {
  return z.json().parse(JSON.parse(JSON.stringify(value ?? null)));
}

// The observation a CLI turn's worker seals from the supervisor's answer, and its envelope digest.
export function cliObservation(receipt: CliReceipt, output: unknown) {
  const observation = ClaimedObservation.parse({ output: output === null ? null : claimedOutputJson(output), receipt });
  return { observation, envelope: sha256(Buffer.from(canonicalize(1, observation))) };
}

// F-02: what the supervisor accepts from one exited session. A Claude result naming another session is not this
// session's fact (no receipt: the turn parks for the end proof). A result from this session on another model than the
// pinned requested one is recorded as failed with no output.
export function acceptCliRun(turn: ClaimedTurn, sessionId: string, run: Readonly<{ receipt: unknown; output: unknown }> | null) {
  if (!run) return undefined;
  const parsed = CliReceipt.safeParse(run.receipt);
  if (!parsed.success) return undefined;
  const receipt: CliReceipt = { ...parsed.data };
  if (receipt.raw.source === 'unavailable') {
    return hasTerminalReceipt(receipt) ? { receipt, output: null, refusal: 'planner_failed' as const } : undefined;
  }
  if (receipt.raw.source !== 'claude_result' || receipt.raw.eventId !== sessionId || receipt.providerRequestId !== null) return undefined;
  const pinned = receipt.servedSource === 'provider_reported' && receipt.served != null
    && canonicalDigest(receipt.served) === canonicalDigest(turn.invocation.requested);
  if (!pinned && !receipt.failure) receipt.failure = launchFailure(0, '', 'identity_unverified');
  if (!hasTerminalReceipt(receipt)) return undefined;
  const ok = pinned && !receipt.failure && receipt.completedTurn === true && run.output !== null;
  return { receipt, output: ok ? claimedOutputJson(run.output) : null,
    refusal: pinned ? 'planner_failed' as const : 'planner_model_mismatch' as const };
}

export class ClaimedCliDispatch {
  constructor(private readonly pool: ConnectionPool, private readonly environmentId: string, private readonly launcherManifestId: string,
    private readonly spawn: CliSpawn, private readonly journal: CliJournal, private readonly sealers: readonly CritiqueObservationSealer[],
    private readonly newSession: () => string = randomUUID,
    private readonly report: (event: CliSupervisorEvent) => void = () => undefined,
    // A test barrier only, run in the winning compare-and-set's transaction before it commits.
    private readonly hooks: { afterCas?: (sql: Sql) => Promise<void> } = {}) {}

  async dispatch(input: ClaimedTurn, leaseId: string, prompt: string): Promise<ClaimedDispatchOutcome> {
    const turn = ClaimedTurnSchema.parse(input);
    const lease = id.parse(leaseId);
    if (turn.role !== 'challenger' || turn.invocation.route !== 'claude_cli' || turn.tool.manifestId !== this.launcherManifestId) {
      return deny('claimed_turn_binding');
    }
    if (Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) return deny('context_prompt_too_large');
    // Before anything binds: a critic turn this supervisor can seal (nothing may throw between the exit and the journal).
    if (!this.#sealer(turn)) return deny('claimed_cli_sealer_missing');
    const sessionId = claudeSessionId.parse(this.newSession());
    const claimed: unknown = await provision(this.pool, 'v2_planner_supervisor', turn, this.environmentId, async sql => {
      const won: unknown = (await sql.query('SELECT v2.dispatch_claimed_cli_turn($1,$2,$3,$4) AS dispatched',
        [turn.turnId, lease, this.launcherManifestId, sessionId])).rows[0]?.dispatched;
      if (won != null) await this.hooks.afterCas?.(sql);
      return won;
    });
    if (claimed == null) return { kind: 'refused' };
    const won = CliDispatched.parse(claimed);
    if (won.turnId !== turn.turnId || won.leaseId !== lease || won.sessionId !== sessionId
        || canonicalDigest(won.invocation) !== canonicalDigest(turn.invocation)) return deny('claimed_turn_binding');
    // The launch commits before the child exists. Refused (lease ended, a recorded end): nothing runs, the end is proven.
    const launched: unknown = await provision(this.pool, 'v2_planner_supervisor', turn, this.environmentId, async sql => (await sql.query(
      'SELECT v2.record_telegram_planning_cli_launch($1,$2) AS ok', [turn.turnId, sessionId])).rows[0]?.ok);
    if (launched !== true) {
      await this.#neverLaunched(turn, lease, sessionId);
      return { kind: 'parked' };
    }
    let run: CliRun | undefined;
    try {
      run = await this.spawn({ sessionId, prompt, signal: AbortSignal.timeout(Math.max(1, won.remainingMs)) });
    } catch { run = undefined; }
    const record: CliExitRecord = { version: 3, turn, leaseId: lease, sessionId,
      ...await this.#exited(turn, sessionId, run ?? null, new Date().toISOString()) };
    await this.journal.write(record);
    const observed = await this.#finish(record);
    await this.journal.remove(sessionId);
    if (!observed) return { kind: 'parked' };
    return { kind: 'observed', turnId: turn.turnId, sessionId };
  }

  #sealer(turn: ClaimedTurn) {
    return this.sealers.find(item => item.environment === this.environmentId && sameScope(item.scope, turn.invocation.scope));
  }

  // The facts of one exited session, computed in memory before anything is journaled. Never throws: the accepted run's
  // observation sealed to the attester (bound to this session's durable facts) with its settlement, or, with no accepted
  // run or a seal that failed, nothing but the end (no receipt: the turn parks). The reply itself is dropped here.
  async #exited(turn: ClaimedTurn, sessionId: string, run: CliRun | null, exitedAt: string) {
    const ended = canonicalDigest(['tgp-session-exited-v1', sessionId, exitedAt]);
    let accepted: ReturnType<typeof acceptCliRun>;
    try {
      accepted = acceptCliRun(turn, sessionId, run && { receipt: run.receipt, output: run.output === null ? null : claimedOutputJson(run.output) });
    } catch { accepted = undefined; }
    if (!accepted) return { exitedAt, observed: null, endDigest: ended };
    try {
      const sealer = this.#sealer(turn);
      if (!turn.requestDigest || !sealer) throw new Error('claimed_cli_sealer_missing');
      const { observation, envelope: observedDigest } = cliObservation(accepted.receipt, accepted.output);
      const envelope = CritiqueObservationEnvelope.parse(await sealer.seal({ environment: this.environmentId, scope: turn.invocation.scope,
        attemptId: turn.attemptId, turnId: turn.turnId, slot: turn.slot, requestDigest: turn.requestDigest,
        invocationId: turn.invocation.invocationId, sessionId }, observation));
      if (envelope.digest !== observedDigest) throw new Error('claimed_cli_seal_digest');
      const facts = CliSettlement.parse(settlement(turn.invocation, accepted.receipt, accepted.output !== null, undefined, exitedAt));
      return { exitedAt, observed: { envelope, settlement: facts }, endDigest: observedDigest };
    } catch {
      this.report({ code: 'claimed_cli_seal_failed', turnId: turn.turnId, sessionId });
      return { exitedAt, observed: null, endDigest: ended };
    }
  }

  // F-05, run once at start before the socket listens. Every exit record is replayed (the same facts converge on the
  // stored ones) and removed once its end is recorded. A bound session with no committed launch is proven ended (its
  // launch can no longer commit). A launched session with no exit record is ambiguous: reported and left held, so the
  // reservation stays and the poll alerts; nothing is released or respawned.
  async recover(scopes: readonly Scope[]) {
    for (const entry of await this.journal.list()) {
      const parsed = CliExitRecord.safeParse(entry);
      if (!parsed.success) { this.report({ code: 'claimed_cli_exit_record_invalid' }); continue; }
      const record = parsed.data;
      try {
        await this.#finish(record);
        await this.journal.remove(record.sessionId);
        this.report({ code: 'claimed_cli_session_recovered', turnId: record.turn.turnId, sessionId: record.sessionId });
      } catch { this.report({ code: 'claimed_cli_session_unrecovered', turnId: record.turn.turnId, sessionId: record.sessionId }); }
    }
    for (const scope of scopes) {
      const rows: unknown = await provisionScope(this.pool, 'v2_planner_supervisor', scope, this.environmentId, async sql =>
        (await sql.query('SELECT v2.open_claimed_cli_sessions() AS sessions')).rows[0]?.sessions);
      for (const open of z.array(z.strictObject({ turn: ClaimedTurnSchema, leaseId: id, sessionId: claudeSessionId, launched: z.boolean() }))
        .parse(rows)) {
        if (open.launched) {
          this.report({ code: 'claimed_cli_session_ambiguous', turnId: open.turn.turnId, sessionId: open.sessionId });
          continue;
        }
        await this.#neverLaunched(open.turn, open.leaseId, open.sessionId)
          .then(() => this.report({ code: 'claimed_cli_session_never_launched', turnId: open.turn.turnId, sessionId: open.sessionId }))
          .catch(() => this.report({ code: 'claimed_cli_session_unrecovered', turnId: open.turn.turnId, sessionId: open.sessionId }));
      }
    }
  }

  #proofId(turn: ClaimedTurn, lease: string, sessionId: string) {
    return 'tgp-proof-' + canonicalDigest(['tgp-session-end-v1', turn.turnId, lease, sessionId]);
  }

  async #neverLaunched(turn: ClaimedTurn, lease: string, sessionId: string) {
    const evidence = { evidenceId: sessionId, revision: 1, digest: canonicalDigest(['tgp-session-never-launched-v1', sessionId]) };
    await provision(this.pool, 'v2_planner_supervisor', turn, this.environmentId, async sql => {
      const ended: unknown = (await sql.query('SELECT v2.record_telegram_planning_session_end($1,$2,$3,$4::jsonb) AS ok',
        [turn.turnId, this.#proofId(turn, lease, sessionId), sessionId, JSON.stringify(evidence)])).rows[0]?.ok;
      if (ended !== true) return deny('claimed_planning_stop_unverified');
    });
  }

  // The journaled facts of one exited session, idempotent and resent exactly as stored: the sealed envelope with its
  // settlement (supervisor-only, 0133), then the end of exactly this session. Nothing is rebuilt or resealed here. A
  // receipt the database no longer admits (the start was reconciled from this same end) does not block the end: the end
  // is first-hand, deterministic from the record, and replays as the stored proof. True only if the receipt committed.
  async #finish(record: CliExitRecord) {
    const { turn, leaseId: lease, sessionId, observed } = record;
    return await provision(this.pool, 'v2_planner_supervisor', turn, this.environmentId, async sql => {
      const receipt = observed !== null && (await sql.query('SELECT v2.record_telegram_planning_cli_observation($1,$2,$3::jsonb,$4::jsonb) AS ok',
        [turn.turnId, sessionId, JSON.stringify(observed.envelope), JSON.stringify(observed.settlement)])).rows[0]?.ok === true;
      const evidence = { evidenceId: sessionId, revision: 1, digest: record.endDigest };
      const ended: unknown = (await sql.query('SELECT v2.record_telegram_planning_session_end($1,$2,$3,$4::jsonb) AS ok',
        [turn.turnId, this.#proofId(turn, lease, sessionId), sessionId, JSON.stringify(evidence)])).rows[0]?.ok;
      if (ended !== true) return deny('claimed_planning_stop_unverified');
      return receipt;
    });
  }
}
