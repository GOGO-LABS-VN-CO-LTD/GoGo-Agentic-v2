// #587: resume the checkpointed tuple after its renewal grants expired and were re-renewed after CP2.
// The fake database answers the exact statements `Scheduler.resume` and its checkpoint check issue; every case that
// must not resume asserts that no successor claim was written.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { EventSchema, PlanVersionSchema } from '../../src/contracts/domain.ts';
import type { Approval, PlanVersion } from '../../src/contracts/domain.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { pilotRequestNamespace, workflowKey } from '../../src/persistence/commands.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionBroker, Sql } from '../../src/persistence/postgres.ts';
import { Scheduler } from '../../src/scheduler/claim.ts';
import type { ResumeClaim } from '../../src/scheduler/claim.ts';
import { project, stepSchema } from '../../src/temporal/wire.ts';
import { end, epoch, gogo, grant, hash, now, owner, planAuthority, start, task, taskPath, worker } from '../contracts/fixtures.ts';

type Row = Record<string, unknown>;
type Kind = 'approval' | 'agent' | 'repository';
const env = 'fixture-env';
const goalPath = { scope: gogo, goalId: taskPath.goalId };
const scope = scopeKey(gogo);
const logicalRunId = 'goal-' + workflowKey(env, goalPath);
const lineage = '0b6f7c1e-7d2a-4c3e-9a51-2f0f4f3b9d11';
const ref = (grantId: string) => ({ grantId, revision: 1, revokeEpoch: 0 });
const roots: Record<Kind, ReturnType<typeof ref>> = { approval: ref('approval-root'), agent: ref('agent-root'), repository: ref('repository-root') };
const execution = (kind: 'agent' | 'repository', action: 'use' | 'dispatch') => ({ version: 1 as const, capabilityId: `g5-${action}-${kind}`,
  purpose: 'execution', action, exportAllowed: false, resource: { kind, scope: gogo, resourceId: kind + '-1' } });
const plan: PlanVersion = PlanVersionSchema.parse(planAuthority([{ ...task, allowedActions: [
  { capability: execution('agent', 'use'), grant: roots.agent, argumentsDigest: hash, tool: null },
  { capability: execution('repository', 'dispatch'), grant: roots.repository, argumentsDigest: hash, tool: null },
] }]).plan);
const digestOfPlan = planDigest(plan);
const approval: Approval = { version: 1, canonicalizationVersion: 1, approvalId: 'approval', path: plan.path, taskId: null, owner,
  authorization: roots.approval, decision: 'approve', planDigest: digestOfPlan, effectiveConfigDigest: plan.effectiveConfigDigest,
  grantSnapshotDigest: plan.grantSnapshotDigest, scopeEpoch: epoch, planRevision: plan.revision, decidedAt: start, commandId: 'approve' };
const goal = { version: 1, path: goalPath, environmentId: env, owner, phase: 'executing', workflowSequence: 7, projectionLag: 0,
  objective: 'Resume after renewal', createdAt: start };
const worktreeContext = createTrustedAdapter(() => ({ version: 1, channel: 'worker', authenticatedActorId: worker.actorId,
  selectedPrincipal: { version: 1, subject: worker, scope: gogo, role: 'service' }, boundScope: gogo, scopeEpoch: epoch,
  sessionId: 'worker-session' }))(null);
const token = (sequence: number) => canonicalDigest({ token: sequence });
// GoalOrder.commit's token: the digest of the whole projected step, chained to the previous token.
const writerToken = (sequence: number, previous: string | null, pending: ReturnType<typeof project>) => canonicalDigest(
  stepSchema.parse({ ref: { goal: workflowKey(env, goalPath), lineage }, before: { sequence: sequence - 1, token: previous }, pending,
    phase: 'executing', wait: null, admission: false }));
const sources = { goal_heads: ['goal_id'], plan_versions: ['plan_id'], approvals: ['approval_id'], scheduler_claims: ['request_id'],
  request_bindings: ['request_namespace', 'request_id'], request_revisions: ['request_namespace', 'request_id', 'request_revision'] } as const;

// Same as the product: an unclosed Goal keeps its pre-0084 digest (no preplan_close_digest key).
function rowDigest(source: keyof typeof sources, row: Row) {
  const value = { ...row };
  if (source === 'goal_heads' && value.preplan_close_digest === null) delete value.preplan_close_digest;
  return canonicalDigest(value);
}

function model(wake = 7) {
  const head: Row = { scope_id: scope, goal_id: goalPath.goalId, revision: 7, sequence: 7, scope_epoch: epoch, plan_id: plan.path.planId,
    admission_open: true, workflow_key: workflowKey(env, goalPath), workflow_lineage: lineage, workflow_phase: 'executing',
    workflow_sequence: 7, workflow_token: token(7), workflow_fenced: false, intake_digest: null, preplan_close_digest: null,
    workflow_block: null, recovery_generation: 0, recovery_readback: null, workflow_resume_sequence: null,
    workflow_terminal_pending: false, workflow_needs_reconciliation: false, workflow_approval_requested: false,
    workflow_wake_sequence: wake, workflow_wait: null };
  const pinned: { source: keyof typeof sources; row: Row }[] = [
    { source: 'goal_heads', row: head },
    { source: 'plan_versions', row: { plan_id: plan.path.planId, digest: digestOfPlan } },
    { source: 'approvals', row: { approval_id: approval.approvalId, plan_id: plan.path.planId } },
    { source: 'scheduler_claims', row: { request_id: 'claim', plan_id: plan.path.planId, disposition: 'active' } },
    { source: 'request_bindings', row: { request_namespace: pilotRequestNamespace, request_id: 'run' } },
    { source: 'request_revisions', row: { request_namespace: pilotRequestNamespace, request_id: 'run', request_revision: 1 } },
  ];
  const refs = pinned.map(({ source, row }) => {
    const key = sources[source].map(column => String(row[column]));
    return { scope: gogo, version: 1, source, key, digest: rowDigest(source, row),
      provenance: canonicalDigest({ environmentId: env, goalPath, source, key }) };
  });
  const state = { goalPath, logicalRunId, requestRevision: 1, planDigest: digestOfPlan, approvalId: approval.approvalId,
    claimRequestId: 'claim', stepCursor: null, refs };
  const manifest = { ...state, schemaVersion: 1, sequence: 1, parentDigest: null, cutoff: canonicalDigest(state) };
  const tipGrant = (kind: Kind, at: ReturnType<typeof ref>, expiresAt: string) => ({ ...grant(kind === 'approval' ? owner : worker,
    kind === 'approval' ? { version: 1, capabilityId: plan.approvalCapabilityId, purpose: 'owner-review', action: 'approve',
      exportAllowed: false, resource: { ...plan.path, kind: 'approval', resourceId: plan.path.planId, taskId: null } }
      : execution(kind, kind === 'agent' ? 'use' : 'dispatch'), at.grantId), ...at, expiresAt });
  const m = {
    head: { ...head }, current: pinned.map(entry => ({ ...entry, row: { ...entry.row } })), manifest,
    checkpointDigest: canonicalDigest(manifest),
    outbox: new Map<number, Row>(), evidence: new Map<number, Row>(),
    steps: new Map<number, Row>(Array.from({ length: 7 }, (_, index) => [index + 1, { sequence: index + 1, lineage,
      token: token(index + 1), fingerprint: canonicalDigest({ old: index }), phase: 'executing', wait: null, approval_requested: false }])),
    tips: new Map<string, Row | null>(Object.entries(roots).map(([kind, root]) => [root.grantId, tipGrant(kind as Kind, root, '2026-01-01T12:00:00Z')])),
    tipOf: new Map<Kind, ReturnType<typeof ref>>(Object.entries(roots) as [Kind, ReturnType<typeof ref>][]),
    successions: [] as Row[], reassigned: 0, claimExpired: true, lock: Promise.resolve(),
    renew(kind: Kind, commandId: string, mutate: (claims: Row) => void = () => {}) {
      const sequence = Number(m.head.sequence) + 1;
      const predecessor = m.tipOf.get(kind)!;
      const successor = ref(`${kind}-successor-${sequence}`);
      const claims: Row = { version: 1, environmentId: env, scopeId: scope, logicalRunId, requestRevision: 1,
        planDigest: digestOfPlan, approvalId: approval.approvalId, predecessorGrantRef: predecessor, successorGrantRef: successor,
        grantee: kind === 'approval' ? owner : worker, capabilityDigest: hash, resourceDigest: hash,
        allowedActionsDigest: canonicalDigest(plan.tasks.map(item => item.allowedActions)), policyVersion: 'policy-1',
        scopeEpoch: epoch, denyWatermark: 0, budgetLimitRef: plan.budgetPolicyDigest, notBefore: start, expiresAt: end,
        nonce: 'nonce-' + commandId, commandId, expectedGeneration: 0 };
      mutate(claims);
      const proof = { claims, signature: 'A'.repeat(86) };
      const event = EventSchema.parse({ version: 1, path: goalPath, eventId: commandId, commandId, kind: 'goal_phase', sequence,
        scopeEpoch: epoch, correlationId: commandId, occurredAt: now,
        reference: { evidenceId: commandId, revision: Number(m.head.revision) + 1, digest: canonicalDigest(proof) } });
      m.outbox.set(sequence, { sequence, command_id: commandId, body: event, workflow_control: null });
      m.evidence.set(sequence, { step: sequence, audit_command: commandId, audit_kind: 'goal_phase', audit_reference: canonicalDigest(proof),
        inbox_body: event, renewal_environment: env, renewal_goal: goalPath.goalId, renewal_plan: digestOfPlan,
        renewal_approval: approval.approvalId, predecessor_id: predecessor.grantId, predecessor_revision: predecessor.revision,
        predecessor_epoch: predecessor.revokeEpoch, successor_id: successor.grantId, successor_revision: successor.revision,
        successor_epoch: successor.revokeEpoch, renewal_policy: hash, renewal_proof: proof });
      // The workflow projects the renewal event: it moves only workflow_sequence and workflow_token. The ingress wake after
      // the commit (GoalIngress.wake, as the `renew` CLI does) moves the wake bookmark to the renewal's sequence.
      const stepToken = writerToken(sequence, String(m.steps.get(sequence - 1)!.token), project(event, null));
      m.steps.set(sequence, { sequence, lineage, token: stepToken, fingerprint: project(event, null).fingerprint,
        phase: 'executing', wait: null, approval_requested: false });
      Object.assign(m.head, { revision: Number(m.head.revision) + 1, sequence, workflow_sequence: sequence, workflow_token: stepToken,
        workflow_wake_sequence: Math.max(Number(m.head.workflow_wake_sequence), sequence) });
      m.current[0]!.row = { ...m.head };
      m.tipOf.set(kind, successor);
      m.tips.set(roots[kind].grantId, tipGrant(kind, successor, end));
      return { sequence, commandId, proof, event };
    },
    // A non-renewal command and its projection (here: a stall that sets a wait), with nothing else to tell it apart.
    other(commandId: string, change: Row = {}) {
      const sequence = Number(m.head.sequence) + 1;
      const event = EventSchema.parse({ version: 1, path: goalPath, eventId: commandId, commandId, kind: 'goal_phase', sequence,
        scopeEpoch: epoch, correlationId: commandId, occurredAt: now,
        reference: { evidenceId: commandId, revision: Number(m.head.revision) + 1, digest: hash } });
      m.outbox.set(sequence, { sequence, command_id: commandId, body: event, workflow_control: { kind: 'stall' } });
      m.evidence.set(sequence, { step: sequence, audit_command: commandId, audit_kind: 'goal_phase', audit_reference: hash,
        inbox_body: event, renewal_environment: null, renewal_goal: null, renewal_plan: null, renewal_approval: null,
        predecessor_id: null, predecessor_revision: null, predecessor_epoch: null, successor_id: null, successor_revision: null,
        successor_epoch: null, renewal_policy: null, renewal_proof: null });
      const pending = project(event, { kind: 'stall' });
      const stepToken = writerToken(sequence, String(m.steps.get(sequence - 1)!.token), pending);
      m.steps.set(sequence, { sequence, lineage, token: stepToken, fingerprint: pending.fingerprint, phase: 'executing', wait: null,
        approval_requested: false });
      Object.assign(m.head, change, { revision: Number(m.head.revision) + 1, sequence, workflow_sequence: sequence,
        workflow_token: stepToken });
      m.current[0]!.row = { ...m.head };
    },
    renewAll(prefix = 'renew') {
      return (['approval', 'repository', 'agent'] as const).map(kind => m.renew(kind, `${prefix}-${kind}`));
    },
  };
  return m;
}
type Model = ReturnType<typeof model>;

function fakeSql(m: Model): Sql {
  // Like the definer: no renewal evidence unless this transaction named the checkpoint Goal first.
  let checkpointGoal: unknown;
  return { query: (statement: string, parameters: unknown[] = []) => {
    const result = (rows: Row[]) => Promise.resolve({ rows, rowCount: rows.length });
    const s = statement.trim();
    if (s.startsWith('SELECT v2.claim_successor_dispatch')) return result([{ allowed: true }]);
    if (s.startsWith('SELECT clock_timestamp()')) return result([{ now: new Date(now) }]);
    if (s.startsWith('INSERT INTO v2.scheduler_turns')) return result([]);
    if (s.startsWith('SELECT last_goal_id')) return result([{ last_goal_id: null }]);
    if (s.includes('FROM v2.scheduler_claims c WHERE (scope_id,request_id)')) {
      const claim = m.current.find(entry => entry.source === 'scheduler_claims')!.row;
      return result(parameters[1] === claim.request_id ? [{ goal_id: goalPath.goalId, plan_id: plan.path.planId,
        task_id: taskPath.taskId, plan_digest: digestOfPlan, scope_epoch: epoch, approval_id: approval.approvalId,
        disposition: claim.disposition, expired: m.claimExpired, pre_lease: false }] : []);
    }
    if (s.startsWith('SELECT * FROM v2.goal_heads')) return result([{ ...m.head }]);
    if (s.includes('FROM v2.scheduler_claim_successions s')) {
      return result(m.successions.filter(row => row.predecessor_request_id === parameters[4]));
    }
    if (s.startsWith('SELECT 1 FROM v2.scheduler_claim_successions WHERE (scope_id,command_id)')) {
      return result(m.successions.filter(row => row.command_id === parameters[1]));
    }
    if (s.startsWith('SELECT\n    EXISTS (SELECT FROM v2.leases') || s.includes('AS needs_reconcile')) return result([{ needs_reconcile: false }]);
    if (s.startsWith('SELECT p.body AS plan, g.body AS goal')) {
      return result([{ plan, goal, digest: sha256(planBytes(plan)), canonical_bytes: planBytes(plan) }]);
    }
    if (s.startsWith('SELECT body FROM v2.approvals')) return result([{ body: approval }]);
    if (s.includes("to_regclass('v2.g5_readback_attestations')")) return result([{ ready: false }]);
    if (s.startsWith("SELECT set_config('v2.checkpoint_goal'")) {
      checkpointGoal = parameters[0];
      return result([]);
    }
    if (s.startsWith('SET LOCAL timezone')) return result([]);
    if (s.includes('FROM v2.run_checkpoints c JOIN v2.run_checkpoint_outbox')) {
      return result(parameters[2] === m.checkpointDigest ? [{ manifest: m.manifest, source_cutoff: m.manifest.cutoff, environment: env }] : []);
    }
    if (s.startsWith('WITH binding AS (')) return result(m.current.map(({ source, row }) => ({ source, row })));
    if (s.includes('FROM v2.outbox')) return result([...m.outbox.values()]);
    if (s.includes('FROM v2.workflow_steps')) return result([...m.steps.values()]);
    if (s.includes('v2.claim_checkpoint_renewals')) return result(checkpointGoal === parameters[1] ? [...m.evidence.values()] : []);
    if (s.startsWith('SELECT v2.run_renewal_tip')) {
      const tip = m.tips.get(String(parameters[4]));
      return result(tip === undefined ? [] : [{ body: tip }]);
    }
    if (s.startsWith('SELECT v2.reassign_scheduler_claim')) {
      m.reassigned += 1;
      return result([{ replaced: true }]);
    }
    if (s.startsWith('INSERT INTO v2.scheduler_claim_successions')) {
      const [, , , , predecessor, successor, checkpoint, generation, commandId, run, requestRevision] = parameters;
      m.successions.push({ predecessor_request_id: predecessor, successor_request_id: successor, checkpoint_digest: checkpoint,
        command_id: commandId, generation, logical_run_id: run, request_revision: requestRevision, successor_lease_epoch: null });
      return result([]);
    }
    if (s.startsWith('UPDATE v2.scheduler_turns')) return result([]);
    throw new Error('unexpected statement: ' + s.slice(0, 120));
  } };
}

// Transactions on one Goal serialize on its row lock; so do these.
function fakeBroker(m: Model) {
  const run = <T>(_context: unknown, _request: unknown, work: (sql: Sql) => Promise<T>): Promise<T> => {
    const next = m.lock.then(() => work(fakeSql(m)));
    m.lock = next.then(() => undefined, () => undefined);
    return next;
  };
  return { run } as unknown as ConnectionBroker;
}

// The claim's live-grant check (`checkClaimGrants` in the pilot): every renewal tip must be unexpired.
function scheduler(m: Model) {
  return new Scheduler(fakeBroker(m), () => {
    for (const tip of m.tips.values()) if (!tip || Date.parse(String(tip.expiresAt)) <= Date.parse(now)) throw new Error('grant_unavailable');
    return Promise.resolve();
  });
}

const resumeOf = (m: Model, commandId = 'resume-1'): ResumeClaim => ({ path: taskPath, planDigest: digestOfPlan, scopeEpoch: epoch,
  predecessorRequestId: 'claim', checkpointDigest: m.checkpointDigest, expectedGeneration: 0, commandId });
const resume = (m: Model, commandId?: string) => scheduler(m).resume(worktreeContext, resumeOf(m, commandId), () => Promise.resolve(true));

async function stopsBeforeClaim(m: Model, expected: RegExp | string = 'stale_checkpoint') {
  if (typeof expected === 'string') assert.deepEqual(await resume(m), { status: expected });
  else await assert.rejects(resume(m), expected);
  assert.equal(m.reassigned, 0);
  assert.deepEqual(m.successions, []);
}

void test('#587 CP2 → expiry → re-renew all three tips → the OLD tuple resumes once, epoch of the claim moves to the successor', async () => {
  const m = model();
  await stopsBeforeClaim(m, /grant_unavailable/u);
  m.renewAll();
  const resumed = await resume(m);
  assert.partialDeepStrictEqual(resumed, { status: 'resumed', resumeFrom: 'claim_successor', predecessorRequestId: 'claim',
    checkpointDigest: m.checkpointDigest, expectedGeneration: 0, commandId: 'resume-1', logicalRunId, requestRevision: 1 });
  assert.equal(m.reassigned, 1);
  assert.equal(m.successions.length, 1);
  // Lost ACK and restart: the same tuple replays the committed receipt and claims nothing new.
  assert.deepEqual(await resume(m), resumed);
  assert.deepEqual(await resume(m), resumed);
  assert.equal(m.reassigned, 1);
});

void test('#587 two concurrent resumes of the same tuple get the same receipt', async () => {
  const m = model();
  m.renewAll();
  const [a, b] = await Promise.all([resume(m), resume(m)]);
  assert.equal((a as { status: string }).status, 'resumed');
  assert.deepEqual(b, a);
  assert.equal(m.reassigned, 1);
  assert.equal(m.successions.length, 1);
});

void test('#587 a different command ID never replays or claims', async () => {
  const m = model();
  m.renewAll();
  const resumed = await resume(m);
  await assert.rejects(resume(m, 'resume-2'), { message: 'command_id_conflict' });
  assert.deepEqual(await resume(m), resumed);
  assert.equal(m.reassigned, 1);
});

void test('#587 an unrenewed head still resumes on the exact digest', async () => {
  const m = model();
  for (const kind of ['approval', 'agent', 'repository'] as const) m.tips.set(roots[kind].grantId, { ...m.tips.get(roots[kind].grantId)!, expiresAt: end });
  assert.equal((await resume(m) as { status: string }).status, 'resumed');
});

void test('#587 F-01 the legacy-proof verifier checks CP2 with the same renewal continuity as resume and writes nothing', async () => {
  const verify = (m: Model, change: Partial<ResumeClaim> = {}) =>
    scheduler(m).verifyResumeCheckpoint(worktreeContext, { ...resumeOf(m), ...change });
  const m = model();
  m.renewAll();
  assert.equal(await verify(m), true);
  assert.equal(await verify(m, { expectedGeneration: 1 }), false);
  assert.equal(await verify(m, { checkpointDigest: hash }), false);
  assert.equal(await verify(m, { predecessorRequestId: 'other-claim' }), false);
  const broken = model();
  const [, second] = broken.renewAll();
  broken.steps.get(second!.sequence)!.token = hash;
  assert.equal(await verify(broken), false);
  for (const checked of [m, broken]) {
    assert.equal(checked.reassigned, 0);
    assert.deepEqual(checked.successions, []);
  }
});

void test('#587 the renewal window holds 256 steps after the checkpoint and refuses 257', async () => {
  const renewed = (steps: number) => {
    const m = model();
    m.renewAll();
    for (let n = 3; n < steps; n++) m.renew('approval', `renew-approval-${n}`);
    return m;
  };
  assert.equal((await resume(renewed(256)) as { status: string }).status, 'resumed');
  await stopsBeforeClaim(renewed(257));
});

const negative: [string, (m: Model) => void, (RegExp | string)?][] = [
  ['partial renewal (one tip still expired)', m => { m.renew('approval', 'renew-approval'); m.renew('repository', 'renew-repository'); }, /grant_unavailable/u],
  ['missing audit row', m => { const [first] = m.renewAll(); m.evidence.delete(first!.sequence); }],
  ['audit names another command', m => { const [first] = m.renewAll(); m.evidence.get(first!.sequence)!.audit_command = 'other'; }],
  ['audit records another digest', m => { const [, second] = m.renewAll(); m.evidence.get(second!.sequence)!.audit_reference = hash; }],
  ['audit records another kind', m => { const [first] = m.renewAll(); m.evidence.get(first!.sequence)!.audit_kind = 'approval'; }],
  ['inbox receipt missing', m => { const [first] = m.renewAll(); m.evidence.get(first!.sequence)!.inbox_body = null; }],
  ['signed edge missing (renewal recorded before this release)', m => {
    for (const { sequence } of m.renewAll()) Object.assign(m.evidence.get(sequence)!, { renewal_proof: null, predecessor_id: null });
  }],
  ['proof for another scope', m => { m.renew('approval', 'renew-approval', claims => { claims.scopeId = 'organization|other|ws|app'; }); m.renew('repository', 'renew-repository'); m.renew('agent', 'renew-agent'); }],
  ['proof for another plan', m => { m.renew('approval', 'renew-approval', claims => { claims.planDigest = 'f'.repeat(64); }); m.renew('repository', 'r'); m.renew('agent', 'a'); }],
  ['proof with another budget', m => { m.renewAll(); m.renew('agent', 'renew-agent-2', claims => { claims.budgetLimitRef = 'other-budget'; }); }],
  ['proof with other allowed actions', m => { m.renew('repository', 'r', claims => { claims.allowedActionsDigest = hash; }); m.renew('approval', 'p'); m.renew('agent', 'a'); }],
  ['proof for another request revision', m => { m.renew('repository', 'r', claims => { claims.requestRevision = 2; }); m.renew('approval', 'p'); m.renew('agent', 'a'); }],
  ['proof for another generation', m => { m.renew('repository', 'r', claims => { claims.expectedGeneration = 1; }); m.renew('approval', 'p'); m.renew('agent', 'a'); }],
  ['proof for another logical run', m => { m.renew('repository', 'r', claims => { claims.logicalRunId = 'goal-' + 'b'.repeat(64); }); m.renew('approval', 'p'); m.renew('agent', 'a'); }],
  ['edge names another successor than the proof', m => { const [first] = m.renewAll(); m.evidence.get(first!.sequence)!.successor_id = 'forged'; }],
  ['edge belongs to another approval', m => { const [first] = m.renewAll(); m.evidence.get(first!.sequence)!.renewal_approval = 'approval-2'; }],
  ['replan', m => { m.renewAll(); Object.assign(m.head, { plan_id: 'plan-2' }); m.current[0]!.row = { ...m.head }; }],
  ['approval row changed', m => { m.renewAll(); m.current[2]!.row = { ...m.current[2]!.row, decision: 'reject' }; }],
  ['request revision added', m => { m.renewAll(); m.current.push({ source: 'request_revisions', row: { request_namespace: pilotRequestNamespace,
    request_id: 'run', request_revision: 2 } }); }],
  ['revoked chain (no tip)', m => { m.renewAll(); m.tips.set(roots.agent.grantId, null); }, /grant_unavailable/u],
  ['renewal not on the root chain', m => { m.renewAll(); m.tips.set(roots.agent.grantId, { ...m.tips.get(roots.agent.grantId)!, grantId: 'elsewhere' }); }],
  ['fenced head', m => { m.renewAll(); Object.assign(m.head, { workflow_fenced: true }); m.current[0]!.row = { ...m.head }; }],
  ['recovery generation moved', m => { m.renewAll(); Object.assign(m.head, { recovery_generation: 1 }); m.current[0]!.row = { ...m.head }; }],
  ['drift between two renewals, values returned', m => {
    m.renew('approval', 'renew-approval');
    m.other('stall', { workflow_needs_reconciliation: false });
    m.renew('repository', 'renew-repository');
    m.renew('agent', 'renew-agent');
  }],
  ['projection drifted at an intermediate step, head value returned', m => {
    const [, second] = m.renewAll();
    m.steps.get(second!.sequence)!.wait = { kind: 'owner', digest: hash };
  }],
  // F-02: an intermediate receipt whose token is not the writer's digest of that step, ends and fingerprints intact.
  ['intermediate workflow token not chained', m => { const [, second] = m.renewAll(); m.steps.get(second!.sequence)!.token = hash; }],
  ['projection of another event', m => { const [first] = m.renewAll(); m.steps.get(first!.sequence)!.fingerprint = hash; }],
  ['head moved outside any command', m => { m.renewAll(); Object.assign(m.head, { intake_digest: hash }); m.current[0]!.row = { ...m.head }; }],
  ['wake bookmark ahead of the head', m => { m.renewAll(); Object.assign(m.head, { workflow_wake_sequence: Number(m.head.sequence) + 1 });
    m.current[0]!.row = { ...m.head }; }],
  ['projection pending (sequence ahead of workflow)', m => { m.renewAll(); Object.assign(m.head, { workflow_sequence: Number(m.head.sequence) - 1 }); m.current[0]!.row = { ...m.head }; }],
];
// A CP2 head whose wake bookmark lagged its last event cannot be rebuilt once a renewal's wake moved it: fail closed.
void test('#587 stops before a new claim: wake bookmark lagged at CP2', async () => {
  const m = model(5);
  m.renewAll();
  assert.equal(m.head.workflow_wake_sequence, 10);
  await stopsBeforeClaim(m);
});

for (const [name, mutate, expected] of negative) {
  void test('#587 stops before a new claim: ' + name, async () => {
    const m = model();
    mutate(m);
    await stopsBeforeClaim(m, expected);
  });
}

void test('#587 classification: needs_renew, ready, committed and drift, read-only', async () => {
  const m = model();
  const classify = () => scheduler(m).classifyResume(worktreeContext, resumeOf(m));
  const expired = await classify();
  assert.equal(expired.status, 'needs_renew');
  assert.deepEqual(expired.reasons.toSorted(), ['renewal_expired:agent', 'renewal_expired:approval', 'renewal_expired:repository']);
  assert.equal(expired.checkpoint, 'exact');
  m.renew('approval', 'renew-approval');
  assert.deepEqual((await classify()).reasons.toSorted(), ['renewal_expired:agent', 'renewal_expired:repository']);
  m.renew('repository', 'renew-repository');
  m.renew('agent', 'renew-agent');
  const ready = await classify();
  assert.partialDeepStrictEqual(ready, { status: 'ready', reasons: [], checkpoint: 'renewed', renewalSteps: 3, successor: null });
  assert.equal(ready.renewals.length, 3);
  assert.ok(ready.renewals.every(renewal => renewal.live && renewal.tip?.grantId.includes('-successor-')));
  assert.equal(m.reassigned, 0);
  const resumed = await resume(m);
  const committed = await classify();
  assert.partialDeepStrictEqual(committed, { status: 'committed', successor: { requestId: (resumed as { requestId: string }).requestId,
    commandId: 'resume-1' } });
  const other = await scheduler(m).classifyResume(worktreeContext, resumeOf(m, 'resume-2'));
  assert.deepEqual([other.status, other.reasons], ['drift', ['receipt_binding']]);
  assert.equal(m.reassigned, 1);
});

void test('#587 classification reports drift for an unprovable head and a broken chain', async () => {
  const drifted = model();
  drifted.renew('approval', 'renew-approval');
  drifted.other('stall');
  const first = await scheduler(drifted).classifyResume(worktreeContext, resumeOf(drifted));
  assert.deepEqual([first.status, first.reasons], ['drift', ['checkpoint']]);
  const broken = model();
  broken.tips.set(roots.repository.grantId, null);
  const second = await scheduler(broken).classifyResume(worktreeContext, resumeOf(broken));
  assert.deepEqual([second.status, second.reasons], ['drift', ['renewal_chain:repository']]);
  assert.equal(drifted.reassigned + broken.reassigned, 0);
});
