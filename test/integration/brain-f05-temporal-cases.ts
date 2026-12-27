// #576 B1 F-05 commit 4b: the eight direct real-Temporal cases (night/brainb1-4b-design-r2.md "Eight direct cases").
// Every case runs production Activities on a real Temporal server: the qualification Workflow schedules
// `runRecoveryTurn(anchor, turn)` with `activityDefaults.reasoning` on the reasoning queue, a killable reasoning-worker
// process (production GoalOrder + createProductionReasoning) claims the segment and runs the Brain turn through the
// production broker, ingress, receiver, front, gate and Cognee. R/A/E are whole-ledger deltas across the whole case
// (any dispatch), E also from the collector window, U from the gateway use events the worker appends to its
// observation file before continuing. Order: 1, 8 (non-destructive, reader r5), 2, 3, 4 (r5), 5 (revokes r5), 6 (r6),
// 7 (r7); each revoke is a fresh RegistryRecovery denial against the current journal head.
import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import { REASONING_RECONCILIATION_REQUIRED } from '../../src/temporal/workflows/protocol.ts';
import { gateApplication, LockHold, receiverLogin, statementGone, withHolds } from './brain-f05-barrier.ts';
import type { Arrival } from './brain-f05-barrier.ts';
import type { F05Chain } from './brain-f05-chain.ts';
import type { D2Reader } from './brain-d2-fixture.ts';
import { observedReads } from './brain-f05-stack.ts';
import type { collectorWindow, F05Stack } from './brain-f05-stack.ts';
import { startF05Temporal } from './brain-f05-temporal.ts';
import type { F05Execution, F05Temporal } from './brain-f05-temporal.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';

type Mode = 'CHUNKS' | 'CHUNKS_LEXICAL';
type Window = ReturnType<typeof collectorWindow>;
type Cell<T> = Readonly<{ value: T; window: Window; sends: number; searches: number; reads: number; R: number; A: number; E: number }>;
export type F05TemporalDeps = Readonly<{
  stack: F05Stack;
  chain: () => F05Chain;
  admin: ConnectionPool;
  barrierPool: ConnectionPool;
  imageDigest: string;
  query: string;
  readers: Readonly<{ r5: D2Reader; r6: D2Reader; r7: D2Reader }>;
  measured: <T>(built: F05Chain, run: () => Promise<T>) => Promise<Cell<T>>;
  ledgerRow: (built: F05Chain, dispatchId: string | undefined) => ReturnType<F05Chain['ledger']> extends Promise<(infer R)[]>
    ? Promise<R | undefined> : never;
  arrivedLine: (label: string, arrival: Arrival) => string;
}>;

const reconciliation = `failed:${REASONING_RECONCILIATION_REQUIRED}:non-retryable`;
const deadlineFor = (source: 'ticket' | 'jwt') => source === 'ticket' ? 25_000 : 110_000;
/**
 * The first barrier arrival of a worker cell spans the Workflow start, the Activity task delivery and the production
 * prepare/claim/mint before the dispatch reaches the receiver or gate; later arrivals keep barrierArrivalMs. A new
 * fixture bound (no suite, slot or job timeout changes); the locks are taken only after the worker polls.
 */
const firstArrivalMs = 30_000;

export async function registerF05TemporalCases(t: TestContext, deps: F05TemporalDeps) {
  const { stack, admin, barrierPool, query, measured, ledgerRow, arrivedLine } = deps;
  // Read lazily inside each case: the readers exist only once the control step built the chain.
  let temporal: F05Temporal | undefined;
  const fixture = async () => {
    temporal ??= await startF05Temporal(t, stack, deps.chain(), { admin, imageDigest: deps.imageDigest, query });
    return temporal;
  };
  const uses = (execution: F05Execution) => execution.events().filter(event => event.ev === 'use')
    .map(event => ({ outcome: event.outcome, candidates: event.candidates }));
  /** The collector's denial code of an `evidence-denial` observation (the receipt as the worker appended it). */
  const receiptCode = (event: Readonly<Record<string, unknown>>) => {
    const receipt = event.receipt;
    return receipt && typeof receipt === 'object' && 'code' in receipt && typeof receipt.code === 'string' ? receipt.code : undefined;
  };
  /** Worker-side Activity deliveries of one execution: the worker appends `activity-start` before the Activity runs. */
  const deliveries = (execution: F05Execution) => execution.events().filter(event => event.ev === 'activity-start')
    .map(event => [event.identity, event.attempt ?? null]);
  /** The ledger rows of this case, by dispatch (which dispatch an R/A/E delta belongs to), for the diagnostic line. */
  const ledgerSince = async (built: F05Chain, before: ReadonlySet<string>) => (await built.ledger())
    .filter(row => !before.has(row.dispatch_id)).map(row => [row.dispatch_id, row.spend, row.execution]);
  const ledgerIds = async (built: F05Chain) => new Set((await built.ledger()).map(row => row.dispatch_id));
  /** The receiver's control outcome for one dispatch (it waits at most a few seconds for the hello and the answer). */
  const controlOutcome = async (built: F05Chain, dispatchId: string, label: string) => {
    for (let tries = 0; tries < 100; tries++) {
      const outcomes = built.controlOutcomes(dispatchId);
      if (outcomes.length > 0) return outcomes;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.fail(`${label}: the receiver reported no control outcome for dispatch ${dispatchId}`);
  };
  /**
   * Drain to the dispatch deadline: after D no gate admits the frame (exp <= D), so a forward that outlived the caller's
   * abort or the receiver restart lands inside this case's window instead of the next one's.
   */
  const drainPastDeadline = async (frame: Readonly<{ deadline: number }>) => {
    const wait = frame.deadline + 1_000 - Date.now();
    if (wait > 0) await new Promise(resolve => setTimeout(resolve, wait));
  };
  /** What one execution produced, for the diagnostic line the first CI run reads. */
  const trace = async (execution: F05Execution, settled: { value?: string; error?: unknown }) => {
    const history = await execution.history();
    const observed = execution.events().map(event => [event.ev, event.identity, event.attempt ?? null,
      event.outcome ?? event.code ?? event.error ?? event.failure ?? event.result ?? receiptCode(event) ?? null]);
    t.diagnostic(`f05 temporal ${execution.label}: result=${settled.value ?? 'error:' + describeError(settled.error)} `
      + `history=${history.kinds.join(',')} started=${JSON.stringify(history.started)} worker=${JSON.stringify(observed)} `
      + `ingress=${JSON.stringify(execution.ingress.map(event => [event.kind, event.status ?? event.error ?? null]))}`);
    return history;
  };
  /** The delivered bytes (ingress boundary, outside the worker) open onto exactly the seeded chunk. */
  const delivered = (built: F05Chain, execution: F05Execution, mode: Mode) => {
    const arrive = execution.ingress.find(event => event.kind === 'arrive');
    const response = execution.ingress.find(event => event.kind === 'response');
    assert.ok(arrive?.deadline && response?.bytes, `${execution.label}: one search crossed the ingress with a response`);
    assert.equal(response.status, 200, `${execution.label}: released`);
    const opened = built.openResult({ bytes: response.bytes, sealedBody: execution.sealedBody, mode, deadline: arrive.deadline });
    assert.ok(opened.kind === 'ok', `${execution.label}: the sealed receipt opens on the delivered bytes`);
    assert.equal(opened.verified, 1, `${execution.label}: the delivered hit is the registered seed chunk`);
    return { opened, deadline: arrive.deadline, jwtExp: arrive.jwtExp, digest: sha256(response.bytes) };
  };
  /** Holds the receiver after its R commit, at the mint window, before any forward to the gate (two queued locks). */
  async function atMintWindow(holds: LockHold[], label: string, built: F05Chain) {
    const first = await LockHold.begin(barrierPool, label + '/R');
    holds.push(first);
    await first.lock('brain_receiver_reservations', 'SHARE');
    return {
      async arrived() {
        t.diagnostic(arrivedLine(label + '/R', await first.arrived({ user: receiverLogin, statement: 'reserve_brain_receiver' },
          first.pid, firstArrivalMs)));
        const second = await LockHold.begin(admin, label + '/after-R');
        holds.push(second);
        void second.lock('brain_receiver_reservations', 'ACCESS EXCLUSIVE');
        await first.arrived({ statement: 'LOCK TABLE v2.brain_receiver_reservations', pid: second.pid });
        await first.release();
        await second.whenGranted();
        const frame = built.lastFrame();
        assert.ok(frame, `${label}: frame observed`);
        const committed = await second.query('SELECT count(*)::int AS n FROM v2.brain_receiver_reservations WHERE dispatch_id = $1',
          [frame.dispatchId]);
        assert.equal(committed.rows[0]?.n, 1, `${label}: R committed`);
        t.diagnostic(arrivedLine(label + '/mint-window', await second.arrived({ user: receiverLogin, statement: 'brain_receiver_mint_window' })));
        return { second, frame };
      },
    };
  }
  /** Server-side cancellation request: the Activity cancel request is in history. */
  const cancelRequested = async (execution: F05Execution) => {
    for (let tries = 0; tries < 100; tries++) {
      const history = await execution.history();
      if (history.kinds.includes('EVENT_TYPE_ACTIVITY_TASK_CANCEL_REQUESTED')) return history;
      await new Promise(resolve => setTimeout(resolve, 200));
    }
    assert.fail(`${execution.label}: no server Activity cancel request in history`);
  };

  // ---- 1. Seeded success. ----
  await t.test('B1 F-05 real Temporal 1: seeded success on a real worker, four combinations, R/A/E/U = 1/1/1/1 each', async () => {
    const built = deps.chain();
    const run = await fixture();
    for (const [mode, source] of [['CHUNKS', 'ticket'], ['CHUNKS', 'jwt'], ['CHUNKS_LEXICAL', 'ticket'], ['CHUNKS_LEXICAL', 'jwt']] as const) {
      const label = `success-${mode === 'CHUNKS' ? 'chunks' : 'lexical'}-${source}`;
      let execution: F05Execution | undefined;
      try {
        const cell = await measured(built, async () => {
          execution = await run.execution(label, { reader: deps.readers.r5, mode, deadlineMs: deadlineFor(source), hold: true });
          await execution.start();
          // Bounded barrier: parked before the final reauthorization; attempt 1 heartbeats on the server meanwhile.
          await execution.waitEvent('parked before the final reauthorization', event => event.ev === 'hold-arrived', undefined, true);
          const heartbeat = await execution.heartbeatAdvances(execution.a.identity);
          execution.release();
          return { heartbeat, settled: await execution.settled() };
        });
        assert.ok(execution);
        const { heartbeat, settled } = cell.value;
        const history = await trace(execution, settled);
        assert.equal(heartbeat.first.attempt, 1, `${label}: attempt 1 pending`);
        assert.ok(heartbeat.next.lastHeartbeatMs! > heartbeat.first.lastHeartbeatMs!, `${label}: server heartbeat advanced`);
        assert.equal(settled.value, 'complete', `${label}: Activity completed`);
        const checkpoint = await execution.checkpoint();
        assert.equal(checkpoint?.outcome.kind, 'wait', `${label}: reasoning persisted its checkpoint`);
        assert.equal(checkpoint?.outcome.code, 'context_material_unknown', `${label}: the seeded unmet requirement ends the turn`);
        assert.equal(checkpoint?.outcome.unknowns?.length, 1, `${label}: one unmet acceptance criterion`);
        assert.deepEqual(uses(execution), [{ outcome: 'used', candidates: 1 }], `${label}: U = 1, one verified candidate`);
        const records = await execution.records();
        assert.equal(records.length, 1, `${label}: one BrainRecord`);
        assert.equal(records[0]?.body.kind, 'ok', `${label}: committed ok BrainRecord`);
        assert.deepEqual(records[0]?.body.evidence, [built.seedEvidence], `${label}: exactly the frozen evidence`);
        assert.deepEqual(records[0]?.body.receipts?.map(receipt => receipt.outcome), ['ok'], `${label}: one gateway receipt`);
        assert.deepEqual((await execution.tickets()).map(ticket => [ticket.run_id, ticket.goal_id, ticket.participant_id,
          ticket.attempt, ticket.search_mode]), [[execution.runId, execution.goalId, 'builder:investigator', 1, mode]],
        `${label}: one ticket on the server's run and attempt`);
        assert.deepEqual(history.started.map(entry => [entry.identity, entry.attempt]), [[execution.a.identity, 1]],
          `${label}: one delivery to worker A`);
        assert.equal(records[0]?.run_id, execution.runId);
        const { opened, deadline, jwtExp } = delivered(built, execution, mode);
        const frame = built.lastFrame();
        assert.ok(frame && Buffer.from(frame.body).equals(execution.sealedBody), `${label}: the dispatched body is the sealed search`);
        const row = await ledgerRow(built, frame.dispatchId);
        assert.ok(row, `${label}: R = 1`);
        assert.deepEqual([cell.R, cell.A, cell.E, cell.sends, cell.searches], [1, 1, 1, 1, 1], `${label}: R/A/E, one send/search`);
        assert.deepEqual([row.spend, row.execution], ['admitted', 'timely'], label);
        assert.equal(row.result_digest, opened.resultDigest, `${label}: E binds the delivered bytes`);
        assert.ok(row.witnessed_upper && row.witnessed_upper < row.token_expires_at, `${label}: upper(A) < exp`);
        assert.ok(row.token_expires_at <= row.deadline, `${label}: exp <= D`);
        assert.ok(row.executed_upper && row.executed_upper < row.deadline, `${label}: upper(E) < D`);
        assert.ok(jwtExp, `${label}: the native JWT crossed the ingress`);
        if (source === 'ticket') {
          assert.equal(row.deadline.getTime(), deadline, `${label}: D is the gateway (ticket) deadline`);
          assert.ok(deadline < jwtExp * 1_000, `${label}: the ticket ends before the JWT`);
        } else {
          assert.equal(row.deadline.getTime(), jwtExp * 1_000, `${label}: D is the JWT expiry`);
        }
        assert.equal(cell.window.complete, true, `${label}: collector window complete`);
        assert.equal(cell.window.entries.find(event => event.listener === 'gate' && event.path === '/api/v1/search')?.dispatch,
          row.dispatch_id, `${label}: recorder dispatch = ledger dispatch`);
        assert.equal(observedReads(cell.window, row.dispatch_id, mode, label), row.backend_operation,
          `${label}: E names the observed operation`);
        t.diagnostic(`f05 temporal ${label} R/A/E/U=1/1/1/1 dispatch=${row.dispatch_id} run=${execution.runId}`);
      } finally {
        await execution?.close();
      }
    }
  });

  // ---- 8. Temporal cancellation (non-destructive; before the revokes). ----
  await t.test('B1 F-05 real Temporal 8: cancellation through Temporal before forward and before final use, no BrainRecord', async () => {
    const built = deps.chain();
    const run = await fixture();
    // (a) Parked after R, before the forward: receiver mint window held; cancel; SDK signal; the ingress hop aborts.
    {
      const label = 'cancel-before-forward';
      let execution: F05Execution | undefined;
      const holds: LockHold[] = [];
      try {
        const before = await ledgerIds(built);
        const cell = await measured(built, () => withHolds(holds, async () => {
          execution = await run.execution(label, { reader: deps.readers.r5, mode: 'CHUNKS', deadlineMs: 25_000 });
          const hold = await atMintWindow(holds, label, built);
          await execution.start();
          const { second, frame } = await hold.arrived();
          const heartbeat = await execution.heartbeatAdvances(execution.a.identity);
          const requestedAt = Date.now();
          await execution.handle.cancel();
          const requested = await cancelRequested(execution);
          const acknowledged = await execution.waitEvent('SDK cancellation signal', event => event.ev === 'sdk-abort', 30_000, true);
          const hopAborted = await waitIngress(execution, 'abort');
          await second.release();
          await statementGone(admin, { user: receiverLogin, statement: 'brain_receiver_mint_window' });
          // Astra case 8a: the receiver's own dispatch-correlated control outcome drains its operation (a refused
          // control exchange ends it before any mint), and the ledger is read before D can explain the result.
          const control = await controlOutcome(built, frame.dispatchId, label);
          const drainedAt = Date.now();
          const ledgerAtDrain = await ledgerSince(built, before);
          const settled = await execution.settled();
          await execution.waitEvent('the Activity settled in the worker', event => event.ev === 'activity-end');
          return { heartbeat, requestedAt, requested, acknowledged, hopAborted, settled, frame, control, drainedAt, ledgerAtDrain };
        }));
        assert.ok(execution);
        const { heartbeat, requested, acknowledged, settled, frame, control, drainedAt, ledgerAtDrain } = cell.value;
        const history = await trace(execution, settled);
        t.diagnostic(`f05 temporal ${label} terminal=${history.kinds.at(-1) ?? ''} signal=${String(acknowledged.reason)} `
          + `requested=${requested.kinds.includes('EVENT_TYPE_ACTIVITY_TASK_CANCEL_REQUESTED')} dispatch=${frame.dispatchId} `
          + `control=${JSON.stringify(control)} drained_before_deadline_ms=${frame.deadline - drainedAt} `
          + `ledger=${JSON.stringify(ledgerAtDrain)} ledger_now=${JSON.stringify(await ledgerSince(built, before))}`);
        assert.ok(control.length === 1 && control[0] !== 'proved',
          `${label}: the receiver observed the control exchange fail or close for this dispatch (${JSON.stringify(control)})`);
        assert.ok(drainedAt < frame.deadline, `${label}: drained before D, so expiry cannot explain the result`);
        assert.deepEqual(ledgerAtDrain, [[frame.dispatchId, null, null]], `${label}: at the drain only this dispatch's R, no A, no E`);
        assert.equal(heartbeat.first.attempt, 1);
        assert.ok(acknowledged.at >= cell.value.requestedAt, `${label}: the SDK signal followed the server request`);
        assert.deepEqual([cell.R, cell.A, cell.E, cell.searches, cell.reads], [1, 0, 0, 0, 0], `${label}: R/A/E = 1/0/0, zero forwarding`);
        assert.equal(cell.sends, 1, `${label}: one send`);
        assert.deepEqual(uses(execution).filter(use => use.outcome === 'used'), [], `${label}: zero used events`);
        assert.deepEqual(await execution.records(), [], `${label}: no BrainRecord at the pre-audit barrier`);
        assert.equal(await execution.checkpoint(), undefined, `${label}: no reasoning checkpoint`);
        // The server writes ACTIVITY_TASK_STARTED only when an attempt closes; a Workflow cancelled under TRY_CANCEL
        // closes first, so history alone cannot show the delivery. Deliveries are the worker's own Activity starts.
        assert.deepEqual(deliveries(execution), [[execution.a.identity, 1]], `${label}: one delivery, no redelivery`);
        assert.ok(history.started.every(entry => entry.attempt === 1 && entry.identity === execution?.a.identity),
          `${label}: no later attempt in history`);
        assert.ok(history.kinds.includes('EVENT_TYPE_WORKFLOW_EXECUTION_CANCELED'), `${label}: the Workflow closed as cancelled`);
      } finally {
        await execution?.close();
      }
    }
    // (b) After E and the citation read, before the final reauthorization: parked in the worker; cancel; release.
    {
      const label = 'cancel-before-use';
      let execution: F05Execution | undefined;
      try {
        const cell = await measured(built, async () => {
          execution = await run.execution(label, { reader: deps.readers.r5, mode: 'CHUNKS', deadlineMs: 110_000, hold: true });
          await execution.start();
          await execution.waitEvent('parked before the final reauthorization', event => event.ev === 'hold-arrived', undefined, true);
          const heartbeat = await execution.heartbeatAdvances(execution.a.identity);
          const requestedAt = Date.now();
          await execution.handle.cancel();
          const requested = await cancelRequested(execution);
          const acknowledged = await execution.waitEvent('SDK cancellation signal', event => event.ev === 'sdk-abort', 30_000, true);
          execution.release();
          await execution.waitEvent('the parked call drained', event => event.ev === 'hold-released');
          const settled = await execution.settled();
          await execution.waitEvent('the Activity settled in the worker', event => event.ev === 'activity-end');
          return { heartbeat, requestedAt, requested, acknowledged, settled };
        });
        assert.ok(execution);
        const { heartbeat, acknowledged, settled } = cell.value;
        const history = await trace(execution, settled);
        const end = execution.events().find(event => event.ev === 'activity-end');
        t.diagnostic(`f05 temporal ${label} terminal=${history.kinds.at(-1) ?? ''} signal=${String(acknowledged.reason)} `
          + `activity=${JSON.stringify(end?.failure ?? end?.result ?? null)}`);
        assert.equal(heartbeat.first.attempt, 1);
        assert.ok(acknowledged.at >= cell.value.requestedAt, `${label}: the SDK signal followed the server request`);
        assert.deepEqual([cell.R, cell.A, cell.E, cell.sends, cell.searches], [1, 1, 1, 1, 1], `${label}: R/A/E = 1/1/1`);
        assert.deepEqual(uses(execution).filter(use => use.outcome === 'used'), [], `${label}: U = 0, zero used events`);
        assert.deepEqual(await execution.records(), [], `${label}: no BrainRecord at the pre-audit barrier`);
        assert.equal(await execution.checkpoint(), undefined, `${label}: no successful checkpoint`);
        // The server writes ACTIVITY_TASK_STARTED only when an attempt closes; a Workflow cancelled under TRY_CANCEL
        // closes first, so history alone cannot show the delivery. Deliveries are the worker's own Activity starts.
        assert.deepEqual(deliveries(execution), [[execution.a.identity, 1]], `${label}: one delivery, no redelivery`);
        assert.ok(history.started.every(entry => entry.attempt === 1 && entry.identity === execution?.a.identity),
          `${label}: no later attempt in history`);
        assert.ok(history.kinds.includes('EVENT_TYPE_WORKFLOW_EXECUTION_CANCELED'), `${label}: the Workflow closed as cancelled`);
        const frame = built.lastFrame();
        const row = await ledgerRow(built, frame?.dispatchId);
        assert.deepEqual([row?.spend, row?.execution], ['admitted', 'timely'], `${label}: one timely E, never used`);
      } finally {
        await execution?.close();
      }
    }
  });

  // ---- 2. Receiver dies after R. ----
  await t.test('B1 F-05 real Temporal 2: receiver dies after R, attempt 1 ends in non-retryable reconciliation, 1/0/0/0', async () => {
    const built = deps.chain();
    const run = await fixture();
    const label = 'receiver-dies';
    let execution: F05Execution | undefined;
    const holds: LockHold[] = [];
    try {
      const before = await ledgerIds(built);
      const cell = await measured(built, () => withHolds(holds, async () => {
        execution = await run.execution(label, { reader: deps.readers.r5, mode: 'CHUNKS', deadlineMs: 25_000 });
        const hold = await atMintWindow(holds, label, built);
        await execution.start();
        const { second, frame } = await hold.arrived();
        await built.restartReceiver();
        await second.release();
        const settled = await execution.settled();
        await drainPastDeadline(frame);
        return { settled, frame };
      }));
      assert.ok(execution);
      const { settled, frame } = cell.value;
      const history = await trace(execution, settled);
      t.diagnostic(`f05 temporal ${label} dispatch=${frame.dispatchId} ledger=${JSON.stringify(await ledgerSince(built, before))}`);
      assert.equal(settled.value, reconciliation, `${label}: attempt 1 fails with non-retryable reconciliation`);
      const records = await execution.records();
      assert.deepEqual(records.map(record => [record.attempt, record.body.kind]), [[1, 'context_recovery_required']],
        `${label}: one recovery BrainRecord`);
      assert.equal((await execution.tickets()).length, 1, `${label}: one ticket`);
      assert.deepEqual([cell.R, cell.A, cell.E, cell.searches, cell.reads], [1, 0, 0, 0, 0], `${label}: R/A/E = 1/0/0`);
      assert.equal(cell.sends, 1, `${label}: one send`);
      assert.deepEqual(uses(execution), [], `${label}: U = 0`);
      assert.deepEqual(history.started.map(entry => entry.attempt), [1], `${label}: one Activity delivery`);
    } finally {
      await execution?.close();
    }
  });

  // ---- 3. Gate session dies at C. ----
  await t.test('B1 F-05 real Temporal 3: gate session dies at C, attempt 1 ends in non-retryable reconciliation, 1/1/0/0', async () => {
    const built = deps.chain();
    const run = await fixture();
    const label = 'gate-dies';
    let execution: F05Execution | undefined;
    const holds: LockHold[] = [];
    try {
      const cell = await measured(built, () => withHolds(holds, async () => {
        execution = await run.execution(label, { reader: deps.readers.r5, mode: 'CHUNKS', deadlineMs: 25_000 });
        const hold = await LockHold.begin(barrierPool, label + '/C');
        holds.push(hold);
        await hold.lock('brain_execution_receipts', 'SHARE');
        await execution.start();
        const atC = await hold.arrived({ application: gateApplication, statement: 'check_brain_execution' }, hold.pid, firstArrivalMs);
        t.diagnostic(arrivedLine(label + '/C', atC));
        const terminated = await hold.query('SELECT pg_terminate_backend($1) AS done', [atC.pid]);
        assert.equal(terminated.rows[0]?.done, true, `${label}: gate session terminated`);
        await hold.release();
        await statementGone(admin, { application: gateApplication, statement: 'check_brain_execution' });
        return { settled: await execution.settled() };
      }));
      assert.ok(execution);
      const { settled } = cell.value;
      const history = await trace(execution, settled);
      assert.equal(settled.value, reconciliation, `${label}: attempt 1 fails with non-retryable reconciliation`);
      const records = await execution.records();
      assert.deepEqual(records.map(record => [record.attempt, record.body.kind]), [[1, 'context_recovery_required']],
        `${label}: one recovery BrainRecord`);
      const row = await ledgerRow(built, built.lastFrame()?.dispatchId);
      assert.deepEqual([row?.spend, row?.execution], ['admitted', null], `${label}: the admitted row, no E`);
      assert.deepEqual([cell.R, cell.A, cell.E], [1, 1, 0], `${label}: R/A/E = 1/1/0`);
      assert.equal(cell.searches, 1, `${label}: one search arrived at Cognee`);
      assert.equal(cell.reads, 0, `${label}: zero protected reads`);
      assert.equal(cell.sends, 1, `${label}: one send`);
      assert.deepEqual(uses(execution), [], `${label}: U = 0`);
      assert.deepEqual(history.started.map(entry => entry.attempt), [1], `${label}: one Activity delivery`);
    } finally {
      await execution?.close();
    }
  });

  // ---- 4. Worker dies after E. ----
  await t.test('B1 F-05 real Temporal 4: worker A dies after E, heartbeat-timeout redelivery to B is fenced, no second ticket', async () => {
    const built = deps.chain();
    const run = await fixture();
    const label = 'worker-dies';
    let execution: F05Execution | undefined;
    const holds: LockHold[] = [];
    try {
      const cell = await measured(built, () => withHolds(holds, async () => {
        execution = await run.execution(label, { reader: deps.readers.r5, mode: 'CHUNKS', deadlineMs: 25_000 });
        const first = await LockHold.begin(barrierPool, label + '/C');
        holds.push(first);
        await first.lock('brain_execution_receipts', 'SHARE');
        await execution.start();
        t.diagnostic(arrivedLine(label + '/C', await first.arrived({ application: gateApplication, statement: 'check_brain_execution' },
          first.pid, firstArrivalMs)));
        const second = await LockHold.begin(admin, label + '/E');
        holds.push(second);
        void second.lock('brain_execution_receipts', 'SHARE ROW EXCLUSIVE');
        await first.arrived({ statement: 'LOCK TABLE v2.brain_execution_receipts', pid: second.pid });
        await first.release();
        await second.whenGranted();
        const atE = await second.arrived({ application: gateApplication, statement: 'finish_brain_execution' });
        const third = await LockHold.begin(barrierPool, label + '/ACK');
        holds.push(third);
        void third.lock('brain_receiver_reservations', 'ACCESS EXCLUSIVE');
        await second.arrived({ statement: 'LOCK TABLE v2.brain_receiver_reservations', pid: third.pid }, atE.pid);
        await second.release();
        await third.whenGranted();
        t.diagnostic(arrivedLine(label + '/receipt-read', await third.arrived({ user: receiverLogin, statement: 'read_brain_dispatch_ledger' })));
        // The ACK lock was granted only when the receipt transaction (E) committed, and the receiver now waits at its
        // post-E ledger read: the original E committed. A owns the running segment while the reply is held.
        const frame = built.lastFrame();
        const before = await execution.describe();
        const segmentsBefore = await execution.segments();
        const attemptOne = before.pending;
        assert.ok(attemptOne, `${label}: attempt 1 pending`);
        assert.equal(attemptOne.attempt, 1);
        assert.equal(attemptOne.lastWorkerIdentity, execution.a.identity, `${label}: A runs attempt 1`);
        assert.deepEqual(segmentsBefore.map(segment => segment.status), ['running'], `${label}: A's claim is the running segment`);
        // Hard-stop A while the response is held outside it; release only after it exited (U cannot happen in A).
        const exit = await execution.kill(execution.a);
        await third.release();
        const retry = await waitAttempt(execution, 2);
        const b = await execution.startB();
        const settled = await execution.settled();
        return { frame, attemptOne, exit, retry, b, segmentsBefore, settled };
      }));
      assert.ok(execution);
      const { frame, attemptOne, exit, retry, b, settled } = cell.value;
      const history = await trace(execution, settled);
      t.diagnostic(`f05 temporal ${label} attempt1=${JSON.stringify(attemptOne)} exit=${JSON.stringify(exit)} retry=${JSON.stringify(retry)}`);
      assert.equal(exit.signal, 'SIGKILL', `${label}: A was hard-stopped`);
      assert.equal(retry.attempt, 2, `${label}: redelivered as attempt 2`);
      assert.ok(retry.heartbeatTimeout, `${label}: attempt 1 ended by the heartbeat timeout`);
      assert.equal(retry.lastWorkerIdentity, execution.a.identity, `${label}: the timed-out attempt was A's`);
      assert.equal(settled.value, reconciliation, `${label}: B's terminal non-retryable reconciliation`);
      assert.equal(history.scheduled.length, 1, `${label}: one scheduled Activity`);
      assert.deepEqual(history.started.map(entry => [entry.identity, entry.attempt, entry.scheduledEventId]),
        [[b.identity, 2, history.scheduled[0]!.eventId]], `${label}: same scheduled Activity, attempt 2, worker B`);
      assert.notEqual(b.identity, execution.a.identity);
      assert.ok(execution.events().some(event => event.ev === 'activity-start' && event.identity === b.identity && event.attempt === 2),
        `${label}: B received attempt 2 of the same run`);
      assert.deepEqual((await execution.segments()).map(segment => segment.status), ['running'], `${label}: the original segment stays running`);
      const tickets = await execution.tickets();
      assert.deepEqual(tickets.map(ticket => ticket.attempt), [1], `${label}: one ticket, attempt 1 only`);
      assert.deepEqual((await execution.records()).filter(record => record.attempt === 2), [], `${label}: zero attempt-2 BrainRecords`);
      const row = await ledgerRow(built, frame?.dispatchId);
      assert.deepEqual([row?.spend, row?.execution], ['admitted', 'timely'], `${label}: one timely E`);
      assert.deepEqual([cell.R, cell.A, cell.E, cell.sends, cell.searches], [1, 1, 1, 1, 1], `${label}: one dispatch, send and search`);
      assert.deepEqual(uses(execution), [], `${label}: U = 0`);
    } finally {
      await execution?.close();
    }
  });

  // ---- 5. Use before revoke (reader r5, revoked here). ----
  await t.test('B1 F-05 real Temporal 5: use before revoke keeps the one timely E and one use, R/A/E/U = 1/1/1/1', async () => {
    const built = deps.chain();
    const run = await fixture();
    const label = 'use-before-revoke';
    let execution: F05Execution | undefined;
    try {
      const cell = await measured(built, async () => {
        execution = await run.execution(label, { reader: deps.readers.r5, mode: 'CHUNKS', deadlineMs: 25_000 });
        await execution.start();
        return { settled: await execution.settled() };
      });
      assert.ok(execution);
      await trace(execution, cell.value.settled);
      assert.equal(cell.value.settled.value, 'complete', `${label}: Activity completed`);
      assert.deepEqual(uses(execution), [{ outcome: 'used', candidates: 1 }], `${label}: U = 1`);
      const records = await execution.records();
      assert.deepEqual(records.map(record => record.body.kind), ['ok'], `${label}: committed ok BrainRecord`);
      assert.deepEqual([cell.R, cell.A, cell.E, cell.sends, cell.searches], [1, 1, 1, 1, 1], `${label}: R/A/E = 1/1/1`);
      const { digest } = delivered(built, execution, 'CHUNKS');
      const frame = built.lastFrame();
      const row = await ledgerRow(built, frame?.dispatchId);
      assert.ok(row);
      const tickets = await execution.tickets();
      const headBefore = await built.journal.head();
      await built.revokeReaderCredential('f05-t-revoke-r5', deps.readers.r5);
      const headAfter = await built.journal.head();
      assert.notDeepEqual(headAfter, headBefore, `${label}: the revoke's denial advanced the journal head`);
      assert.deepEqual(await ledgerRow(built, frame?.dispatchId), row, `${label}: the dispatch keeps its one timely E`);
      assert.deepEqual(await execution.tickets(), tickets, `${label}: the ticket is unchanged`);
      assert.deepEqual(await execution.records(), records, `${label}: the record is unchanged`);
      assert.equal(execution.deliveredDigest(), digest, `${label}: the delivered result digest is unchanged`);
      assert.deepEqual(uses(execution), [{ outcome: 'used', candidates: 1 }], `${label}: still one use`);
    } finally {
      await execution?.close();
    }
  });

  // ---- 6. Revoke before spend (reader r6). ----
  await t.test('B1 F-05 real Temporal 6: revoke before spend with the Activity live, R/A/E/U = 1/0/0/0', async () => {
    const built = deps.chain();
    const run = await fixture();
    const label = 'revoke-before-spend';
    let execution: F05Execution | undefined;
    const holds: LockHold[] = [];
    try {
      let revokedAt = 0;
      const cell = await measured(built, () => withHolds(holds, async () => {
        execution = await run.execution(label, { reader: deps.readers.r6, mode: 'CHUNKS', deadlineMs: 25_000 });
        const hold = await atMintWindow(holds, label, built);
        await execution.start();
        const { second } = await hold.arrived();
        const heartbeat = await execution.heartbeatAdvances(execution.a.identity);
        revokedAt = await built.revokeReaderCredential('f05-t-revoke-r6', deps.readers.r6);
        const released = await second.release();
        await statementGone(admin, { application: gateApplication, statement: 'spend_brain_admission' });
        return { heartbeat, released, settled: await execution.settled() };
      }));
      assert.ok(execution);
      const { heartbeat, released, settled } = cell.value;
      const history = await trace(execution, settled);
      assert.equal(heartbeat.first.attempt, 1, `${label}: the Activity was live (attempt 1 heartbeating)`);
      assert.ok(revokedAt > 0 && revokedAt <= released, `${label}: the revoke committed before the release`);
      assert.deepEqual(history.started.map(entry => entry.attempt), [1], `${label}: settled on attempt 1, no second delivery`);
      assert.equal((await execution.tickets()).length, 1, `${label}: one ticket`);
      assert.deepEqual([cell.R, cell.A, cell.E, cell.searches, cell.reads], [1, 0, 0, 0, 0], `${label}: R/A/E = 1/0/0`);
      assert.equal(cell.sends, 1, `${label}: one send`);
      assert.deepEqual(uses(execution).filter(use => use.outcome === 'used'), [], `${label}: U = 0`);
      assert.deepEqual((await execution.records()).filter(record => record.body.kind === 'ok'), [], `${label}: zero usable evidence`);
      const row = await ledgerRow(built, built.lastFrame()?.dispatchId);
      assert.deepEqual([row?.spend, row?.execution], [null, null], `${label}: A = 0, the spend re-proved a moved head`);
    } finally {
      await execution?.close();
    }
  });

  // ---- 7. Revoke before final use (reader r7). ----
  await t.test('B1 F-05 real Temporal 7: revoke before the final reauthorization discards the result, R/A/E/U = 1/1/1/0', async () => {
    const built = deps.chain();
    const run = await fixture();
    const label = 'revoke-before-use';
    let execution: F05Execution | undefined;
    try {
      let revokedAt = 0;
      const cell = await measured(built, async () => {
        execution = await run.execution(label, { reader: deps.readers.r7, mode: 'CHUNKS', deadlineMs: 110_000, hold: true });
        await execution.start();
        const parked = await execution.waitEvent('parked before the final reauthorization', event => event.ev === 'hold-arrived', undefined, true);
        const row = await ledgerRow(built, built.lastFrame()?.dispatchId);
        assert.deepEqual([row?.spend, row?.execution], ['admitted', 'timely'], `${label}: a timely E before the revoke`);
        revokedAt = await built.revokeReaderCredential('f05-t-revoke-r7', deps.readers.r7);
        const releasedAt = Date.now();
        execution.release();
        return { parked, releasedAt, settled: await execution.settled() };
      });
      assert.ok(execution);
      const { parked, releasedAt, settled } = cell.value;
      await trace(execution, settled);
      const decisions = await execution.decisionsSince(parked.at);
      t.diagnostic(`f05 temporal ${label} decisions=${JSON.stringify(decisions.map(decision => [decision.outcome, decision.code]))}`);
      assert.ok(parked.at < revokedAt && revokedAt <= releasedAt, `${label}: parked, revoked, then released`);
      assert.equal(settled.value, 'complete', `${label}: the server delivery completed`);
      assert.deepEqual(uses(execution), [{ outcome: 'discarded', candidates: 1 }], `${label}: one discard, one candidate`);
      const records = await execution.records();
      assert.equal(records.length, 1, `${label}: one BrainRecord`);
      // Astra case 7: a proved revoke is a refusal (kind 'denied'), never a context_recovery_required outage.
      assert.equal(records[0]?.body.kind, 'denied', `${label}: the committed record is the proved-revoke refusal`);
      assert.deepEqual(records[0]?.body.receipts?.map(receipt => receipt.outcome), ['denied'], `${label}: the denied gateway receipt`);
      const checkpoint = await execution.checkpoint();
      assert.deepEqual([checkpoint?.outcome.kind, checkpoint?.outcome.code], ['wait', 'evidence_denied'],
        `${label}: reasoning persisted the evidence_denied wait`);
      const { opened, digest } = delivered(built, execution, 'CHUNKS');
      assert.equal(execution.deliveredDigest(), digest);
      const row = await ledgerRow(built, built.lastFrame()?.dispatchId);
      assert.equal(row?.result_digest, opened.resultDigest, `${label}: E binds the discarded bytes`);
      assert.deepEqual([cell.R, cell.A, cell.E, cell.sends, cell.searches], [1, 1, 1, 1, 1], `${label}: R/A/E = 1/1/1`);
    } finally {
      await execution?.close();
    }
  });
}

async function waitIngress(execution: F05Execution, kind: 'abort') {
  for (let tries = 0; tries < 150; tries++) {
    const found = execution.ingress.find(event => event.kind === kind);
    if (found) return found;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  assert.fail(`${execution.label}: no ingress ${kind}`);
}

/** Server pending state once the timed-out attempt is rescheduled (read before B exists, so B cannot race it). */
async function waitAttempt(execution: F05Execution, attempt: number) {
  for (let tries = 0; tries < 150; tries++) {
    const { pending } = await execution.describe();
    if (pending && pending.attempt === attempt) return pending;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  assert.fail(`${execution.label}: attempt ${attempt} not scheduled`);
}

function describeError(error: unknown): string {
  if (!(error instanceof Error)) return String(error);
  const cause = error.cause instanceof Error ? ` <- ${describeError(error.cause)}` : '';
  return `${error.name}:${error.message}${cause}`;
}
