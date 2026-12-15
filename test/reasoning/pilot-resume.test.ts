import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest, canonicalize, sha256 } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { checkClaimCheckpoint, readRunCheckpoint, verifyPilotPlanningCheckpoint } from '../../src/persistence/run-checkpoint.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { scopeKey, type Sql } from '../../src/persistence/postgres.ts';
import { lost } from '../../src/reasoning/receipt.ts';
import { ROUTES } from '../../src/reasoning/routes.ts';
import { PilotCriticStore, PilotPlannerStore } from '../../src/reasoning/store.ts';
import { authenticate, evidence, gogo, now } from '../contracts/fixtures.ts';

const path = { scope: gogo, goalId: 'goal', planId: 'plan' };
const context = {} as TenantContext;
const planDigest = canonicalDigest('plan');
const envelopeDigest = canonicalDigest('envelope');
const manifestDigest = canonicalDigest('manifest');
const binding = { slot: 'ba', turnId: canonicalDigest('turn'), requestDigest: canonicalDigest('request'),
  invocationId: canonicalDigest('invocation'), fenceDigest: canonicalDigest('fence') };
const encryption = new ArtifactEncryption(() => Promise.resolve(Buffer.alloc(32, 1)));
const keyId = 'fixture-key';

function broker(query: (...args: Parameters<Sql['query']>) => Awaited<ReturnType<Sql['query']>>) {
  return { run: <T>(_context: TenantContext, _access: unknown, use: (sql: Sql) => Promise<T>) =>
    use({ query: (...args) => Promise.resolve(query(...args)) }) };
}

function criticRow() {
  return { plan_digest: planDigest, turn_id: binding.turnId, request_digest: binding.requestDigest,
    invocation_id: binding.invocationId, fence_digest: binding.fenceDigest, attempt: 1, dispatch_state: 'dispatched',
    lease_closed: false, observation: null, lease_remaining_ms: 42_000, session_id: null };
}

void test('an active critic lease is waitable, then becomes unknown when it expires', async () => {
  const row = criticRow();
  const store = new PilotCriticStore(broker(() => ({ rows: [row], rowCount: 1 })),
    context, path, 1, planDigest, encryption, keyId);
  await assert.rejects(store.readback(binding), { message: 'pilot_planning_in_progress', retryAfterMs: 42_000 });
  row.lease_remaining_ms = 0;
  assert.deepEqual(await store.readback(binding), { kind: 'unconfirmed' });
});

void test('the critic holder reads its own unclosed attempt as unknown without waiting on its lease', async () => {
  const row = criticRow();
  const store = new PilotCriticStore(broker(() => ({ rows: [row], rowCount: 1 })),
    context, path, 1, planDigest, encryption, keyId);
  // Cleanup failed after dispatch: the lease is still live, but the holder's activity has already returned.
  assert.deepEqual(await store.readback(binding, binding.invocationId), { kind: 'unconfirmed' });
  await assert.rejects(store.readback(binding), { message: 'pilot_planning_in_progress', retryAfterMs: 42_000 });
});

void test('a closed pending critic without authenticated start evidence requires reconciliation even after expiry', async () => {
  const row = { ...criticRow(), dispatch_state: 'pending', lease_closed: true };
  const store = new PilotCriticStore(broker(() => ({ rows: [row], rowCount: 1 })),
    context, path, 1, planDigest, encryption, keyId);
  for (const remaining of [42_000, 0]) {
    row.lease_remaining_ms = remaining;
    assert.deepEqual(await store.readback(binding), { kind: 'unconfirmed' });
  }
});

void test('planner wait is derived from the active PG lease', async () => {
  const row = { revision: 1, envelope_digest: envelopeDigest, manifest_digest: manifestDigest,
    observation: null, dispatch_state: 'dispatched', lease_remaining_ms: 60_000 };
  const store = new PilotPlannerStore(broker(() => ({ rows: [row], rowCount: 1 })),
    context, path, 1, envelopeDigest, manifestDigest, encryption, keyId);
  await assert.rejects(store.settle(), { message: 'pilot_planning_in_progress', retryAfterMs: 60_000 });
  row.lease_remaining_ms = 0;
  await assert.rejects(store.settle(), { message: 'pilot_planning_reconciliation_required' });
});

for (const deniedStart of [false, true]) {
  void test(deniedStart ? '#415/A-04 readback preserves pilot_critic_start_fence'
    : 'authenticated critic never-started readback settles and retires the attempt', async () => {
    const bytes = Buffer.from(canonicalize(1, { output: null, neverStarted: true, ...(deniedStart && { startFenceDenied: true }),
      receipt: { ...lost, raw: { source: 'unavailable', reason: 'not_reported' } } }));
    const digest = sha256(bytes);
    const invocationId = binding.invocationId;
    const ciphertext = await encryption.seal(keyId, bytes, { scope: path.scope, brainId: 'reasoning-readback', reference: {
      evidenceId: canonicalDigest({ scope: path.scope, goalId: path.goalId, invocation: invocationId }), revision: 1, digest,
    } });
    const { provider, model, family, ledger } = ROUTES.challenger;
    const row = { ...criticRow(), lease_closed: true, observation: { keyId, digest, ciphertext: ciphertext.toString('base64') },
      invocation: { version: 1, invocationId, scope: path.scope, costCenterId: 'pilot', brainId: null, issueId: '332',
        work: { kind: 'planning', planningWorkId: path.planId, goalId: path.goalId },
        agentRole: 'challenger', phase: 'critique', traceId: invocationId, correlationId: invocationId,
        requested: { provider, model, family }, route: ledger, billingAccountId: 'pilot', reservedAt: '2026-12-08T00:00:00Z' } };
    let settled: unknown;
    const db = broker((sql, parameters) => {
      if (sql.startsWith('SELECT c.*')) return row.dispatch_state === 'absent' && parameters?.[3] !== invocationId
        ? { rows: [], rowCount: 0 } : { rows: [row], rowCount: 1 };
      if (sql.startsWith('SELECT body FROM v2.usage_reservations')) return { rows: [{ body: row.invocation }], rowCount: 1 };
      if (sql.startsWith('SELECT body FROM v2.usage_ledger')) return { rows: settled ? [{ body: settled }] : [], rowCount: settled ? 1 : 0 };
      if (sql.includes('INSERT INTO v2.usage_ledger')) {
        settled = parameters?.find(value => typeof value === 'object' && value && 'outcome' in value && value.outcome === 'failed');
        assert.ok(settled);
      }
      if (sql.startsWith('SELECT v2.retire_pilot_critic')) {
        assert.deepEqual(parameters, [scopeKey(path.scope), path.goalId, invocationId, bytes.toString('utf8')]);
        assert.ok(settled);
        assert.equal(deniedStart, false);
        row.dispatch_state = 'absent';
        return { rows: [{ retired: true }], rowCount: 1 };
      }
      return { rows: [], rowCount: 1 };
    });
    const store = new PilotCriticStore(db, context, path, 1, planDigest, encryption, keyId, () => Promise.resolve(db));
    const result = deniedStart ? { kind: 'invalid_input', code: 'pilot_critic_start_fence' }
      : { kind: 'unavailable', reason: 'provider_unavailable' };
    assert.deepEqual(await store.readback(binding, invocationId), result);
    assert.deepEqual(await store.readback(binding), deniedStart ? result : { kind: 'missing' });
    assert.equal(row.dispatch_state, deniedStart ? 'dispatched' : 'absent');
  });
}

void test('checkpoint read rejects a restored snapshot without its committed planner source', async () => {
  const alias = 'pilot-run';
  const goalPath = { scope: gogo, goalId: 'g5-' + canonicalDigest({ scope: gogo, runId: alias }) };
  const environmentId = 'fixture';
  const checkpointOwner = authenticate('owner');
  assert.ok(checkpointOwner);
  const policy: IngressPolicy = { grant: () => Promise.resolve(undefined), gate: {
    authorize: () => Promise.reject(new Error('unexpected authorization')), authorizeIn: () => Promise.reject(new Error('unexpected authorization')),
    checkIn: () => Promise.resolve(),
  } };
  let lineage: Record<string, unknown>[] = [];
  const source = broker(sql => {
    const rows = sql.includes('FROM v2.run_checkpoints') ? lineage
      : sql.includes('SELECT v2.run_checkpoint_owner') ? [{ allowed: true }]
      : sql.includes('FROM v2.goals g WHERE') ? [{ row: { goal_id: goalPath.goalId } }]
      : sql.includes('FROM v2.goal_heads h JOIN') ? [{ revision: 1, sequence: 1, scope_epoch: 3, plan_id: null, admission_open: false }]
      : sql.startsWith('WITH reservations') ? [
        { source: 'inbox', row: { command_id: 'create', body: {
          version: 1, eventId: 'event', path: goalPath, kind: 'goal_phase', commandId: 'create', sequence: 1,
          correlationId: 'create', scopeEpoch: 3, occurredAt: now, reference: evidence,
        } } },
        { source: 'pilot_planning_envelopes', row: { goal_id: goalPath.goalId } },
      ] : [];
    return { rows, rowCount: rows.length };
  });
  const initial = await readRunCheckpoint(source, policy, checkpointOwner, environmentId, alias);
  await verifyPilotPlanningCheckpoint(source, checkpointOwner, environmentId, alias);
  const ref = {
    scope: gogo, version: 1, source: 'pilot_planner_turns', key: [binding.invocationId], digest: canonicalDigest('settled row'),
    provenance: canonicalDigest({ environmentId, goalPath, source: 'pilot_planner_turns', key: [binding.invocationId] }),
  };
  const state = { goalPath, logicalRunId: 'goal-' + workflowKey(environmentId, goalPath), requestRevision: 1,
    planDigest, approvalId: null, claimRequestId: null, stepCursor: 'ba', refs: [...initial.manifest.refs, ref] };
  const manifest = { ...state, schemaVersion: 1, sequence: 1, parentDigest: null, cutoff: canonicalDigest(state) };
  const digest = canonicalDigest(manifest);
  lineage = [{ sequence: 1, schema_version: 1, manifest, manifest_digest: digest, parent_digest: null,
    receipt_digest: digest, source_cutoff: manifest.cutoff }];
  await assert.rejects(readRunCheckpoint(source, policy, checkpointOwner, environmentId, alias),
    { message: 'run_checkpoint_source_mismatch' });
  await assert.rejects(verifyPilotPlanningCheckpoint(source, checkpointOwner, environmentId, alias),
    { message: 'run_checkpoint_source_mismatch' });
});

void test('a claim checkpoint of a replanned Goal resumes on its current plan and still pins that plan', async () => {
  // RUN 1 shape (#441): the checkpoint pins every plan version of the Goal, the claim belongs to rev2.
  const environmentId = 'environment';
  const goalPath = { scope: gogo, goalId: 'goal' };
  const taskPath = { ...goalPath, planId: 'plan-2', taskId: 'task' };
  const predecessor = { requestId: 'claim', planDigest, approvalId: 'approval-2' };
  const stored: { source: string; key: string[]; row: Record<string, unknown> }[] = [
    { source: 'goal_heads', key: ['goal'], row: { goal_id: 'goal', plan_id: 'plan-2', sequence: 9 } },
    { source: 'plan_versions', key: ['plan-1'], row: { plan_id: 'plan-1', digest: canonicalDigest('superseded') } },
    { source: 'plan_versions', key: ['plan-2'], row: { plan_id: 'plan-2', digest: planDigest } },
    { source: 'approvals', key: ['approval-1'], row: { approval_id: 'approval-1', plan_id: 'plan-1' } },
    { source: 'approvals', key: ['approval-2'], row: { approval_id: 'approval-2', plan_id: 'plan-2' } },
    { source: 'scheduler_claims', key: ['claim'], row: { request_id: 'claim', plan_id: 'plan-2', disposition: 'active' } },
  ];
  const state = { goalPath, logicalRunId: 'goal-' + workflowKey(environmentId, goalPath), requestRevision: 1,
    planDigest, approvalId: predecessor.approvalId, claimRequestId: predecessor.requestId, stepCursor: null,
    refs: stored.map(({ source, key, row }) => ({ scope: gogo, version: 1, source, key, digest: canonicalDigest(row),
      provenance: canonicalDigest({ environmentId, goalPath, source, key }) })) };
  const manifest = { ...state, schemaVersion: 1, sequence: 1, parentDigest: null, cutoff: canonicalDigest(state) };
  const checkpointDigest = canonicalDigest(manifest);
  const check = (current: typeof stored) => checkClaimCheckpoint({ query: (statement, parameters) => {
    let rows: Record<string, unknown>[] = [];
    if (statement.includes('FROM v2.run_checkpoints c JOIN v2.run_checkpoint_outbox')) {
      rows = [{ manifest, source_cutoff: manifest.cutoff, environment: environmentId }];
    } else if (statement.startsWith('WITH binding AS (')) {
      // The resume query reads the claim's own plan, approval and claim rows only.
      const [, , planId, approvalId, requestId] = parameters ?? [];
      rows = current.filter(({ source, key }) => source === 'goal_heads' || key[0] === { plan_versions: planId,
        approvals: approvalId, scheduler_claims: requestId }[source]).map(({ source, row }) => ({ source, row }));
    }
    return Promise.resolve({ rows, rowCount: rows.length });
  } }, taskPath, checkpointDigest, predecessor);

  assert.deepEqual(await check(stored), { logicalRunId: state.logicalRunId, requestRevision: 1, reconcileRequired: false });
  // The current plan row, the Goal head and the claim stay pinned.
  for (const source of ['plan_versions', 'goal_heads', 'scheduler_claims']) {
    assert.equal(await check(stored.map(entry => entry.source === source && entry.key[0] !== 'plan-1'
      ? { ...entry, row: { ...entry.row, drift: true } } : entry)), null, source);
  }
});
