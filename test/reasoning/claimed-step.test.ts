import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { DomainDenial } from '../../src/contracts/scope.ts';
import { ClaimedTurnInProgress } from '../../src/persistence/telegram-planning-start.ts';
import { reasoningWorkerPorts } from '../../src/entry/reasoning-worker-runtime.ts';
import type { OrdinaryReasoningWorkerDeployment } from '../../src/entry/reasoning-worker-config.ts';
import { claimedAttesterTransportFailure, claimedPublishStep, CLAIMED_ATTESTER_ATTEMPTS, checkClaimedStepDeployment, claimedSynthesisReadback,
  retryingAttester, verifySealed, ClaimedBrainUnavailable, claimedBrainTurn, claimedRefusal, claimedStepPorts } from '../../src/reasoning/claimed-step.ts';
import type { ClaimedRebuilt, ClaimedStepDeployment, ClaimedStepPorts } from '../../src/reasoning/claimed-step.ts';
import type { ClaimedSealed } from '../../src/temporal/workflows/claimed-planning.ts';
import { claimedSealedSchema } from '../../src/temporal/workflows/schema.ts';
import { authenticate } from '../contracts/fixtures.ts';
import { attesterTestPin } from '../fixtures/attester-pin.ts';

const context = authenticate('worker');
const product = { version: 1, kind: 'organization', organizationId: 'org-1', workspaceId: 'ws-1', productId: 'product-1' } as const;
const fn = () => Promise.resolve(undefined);

// I6c-3 step 2 (tgp1b-step2-decision.md): the sibling bundle. Absent: the claimed path is off. Present: every member, and
// `claimedPlanning`, or the worker refuses in reasoningWorkerPorts, before any connection.
void test('#574 claimed step bundle: absent is off, incomplete refuses at startup before any connection', () => {
  const steps: ClaimedStepDeployment = { observation: { keyId: 'claimed-observation-v1', encryption: { seal: fn, open: fn } as never },
    receipts: { verify: fn }, plannerDispatch: fn as never, criticDispatch: fn as never,
    attester: { attesterUri: 'urn:gogo:attester', cert: 'cert', key: 'key' } as never };
  const planning = { binding: () => undefined, open: fn };
  assert.doesNotThrow(() => checkClaimedStepDeployment(undefined, undefined));
  assert.doesNotThrow(() => checkClaimedStepDeployment(steps, planning));
  const cases: [unknown, unknown, string][] = [
    [steps, undefined, 'claimedPlanning'],
    [{ ...steps, observation: { keyId: '', encryption: steps.observation.encryption } }, planning, 'observation'],
    [{ ...steps, observation: { keyId: 'k', encryption: {} } }, planning, 'observation'],
    // I6d 5b-2A (Q-A): a bundle whose observation cannot open its own envelope (the claimed settle reads it back) refuses.
    [{ ...steps, observation: { keyId: 'k', encryption: { seal: fn } } }, planning, 'observation'],
    [{ ...steps, receipts: {} }, planning, 'receipts'],
    [{ ...steps, plannerDispatch: undefined }, planning, 'plannerDispatch'],
    [{ ...steps, criticDispatch: 'socket' }, planning, 'criticDispatch'],
    [{ ...steps, attester: { attesterUri: 'urn:gogo:attester', cert: 'cert' } }, planning, 'attester'],
    [{ ...steps, attester: undefined }, planning, 'attester'],
  ];
  for (const [bundle, claimed, member] of cases) {
    assert.throws(() => checkClaimedStepDeployment(bundle as ClaimedStepDeployment, claimed), { message: `claimed_step_port_required:${member}` });
  }
  // Wired into the worker's startup check: the same refusal from reasoningWorkerPorts, after its own port checks.
  const deployment = { assignments: fn, grant: fn, verifyWorker: fn, scope: product,
    goalArtifacts: { resolve: fn, pool: { connect: fn }, encryption: { seal: fn } },
    reasoning: { slots: { enqueue: fn }, effectGrant: fn, resolveEffect: fn, resolvePlanDigests: fn, requirements: fn, recipient: fn,
      v1Permit: fn, notify: fn, artifactAccess: { receipt: fn, recovery: { origin: fn, pool: { connect: fn } } } },
    claimedSteps: { ...steps, criticDispatch: undefined } } as unknown as OrdinaryReasoningWorkerDeployment;
  assert.throws(() => reasoningWorkerPorts(deployment, undefined), { message: 'claimed_step_port_required:claimedPlanning' });
  assert.throws(() => reasoningWorkerPorts({ ...deployment, claimedPlanning: planning } as never, undefined),
    { message: 'claimed_step_port_required:criticDispatch' });
  assert.doesNotThrow(() => reasoningWorkerPorts({ ...deployment, claimedSteps: undefined } as never, undefined));
});

// A lost attester ACK: the identical call again, a fixed number of times, only on a transport failure.
void test('#574 claimed attester replay: transport failures only, identical arguments, bounded, never a reply', async () => {
  const transport: Error[] = [new Error('claimed_attester_unavailable'), Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' }),
    Object.assign(new Error('aborted'), { name: 'AbortError' }), Object.assign(new Error('timed out'), { name: 'TimeoutError' })];
  for (const error of transport) assert.equal(claimedAttesterTransportFailure(error), true, error.message);
  for (const error of [new DomainDenial('claimed_attester_binding'), new Error('claimed_attester_denied'), new Error('claimed_attester_invalid'),
    'claimed_attester_unavailable', undefined]) {
    assert.equal(claimedAttesterTransportFailure(error), false, String(error));
  }
  const calls: string[] = [];
  let failures: Error[] = [];
  const reply = { kind: 'attested', entryId: 'entry-1', entryDigest: 'e'.repeat(64) } as const;
  const port = retryingAttester({
    schedule: (caller, attemptId) => { calls.push(`schedule:${attemptId}:${caller === context}`); const next = failures.shift();
      return next ? Promise.reject(next) : Promise.resolve(reply); },
    verdict: (caller, attemptId, slot, digest) => { calls.push(`verdict:${attemptId}:${slot}:${digest}:${caller === context}`);
      const next = failures.shift(); return next ? Promise.reject(next) : Promise.resolve({ kind: 'parked', code: 'claimed_attester_requests' }); },
  });
  failures = transport.slice(0, 2);
  assert.deepEqual(await port.schedule(context, 'attempt-1'), reply);
  assert.deepEqual(calls, Array(3).fill('schedule:attempt-1:true'));
  // A parked reply is an answer: returned once, never replayed.
  calls.length = 0;
  failures = transport.slice(0, 1);
  assert.deepEqual(await port.verdict(context, 'attempt-1', 'qa', 'd'.repeat(64)), { kind: 'parked', code: 'claimed_attester_requests' });
  assert.deepEqual(calls, Array(2).fill(`verdict:attempt-1:qa:${'d'.repeat(64)}:true`));
  // Exhausted: the last failure throws; no park is invented.
  calls.length = 0;
  failures = Array.from({ length: CLAIMED_ATTESTER_ATTEMPTS + 1 }, () => new Error('claimed_attester_unavailable'));
  await assert.rejects(port.schedule(context, 'attempt-1'), /claimed_attester_unavailable/u);
  assert.equal(calls.length, CLAIMED_ATTESTER_ATTEMPTS);
  // A denial is not retried.
  calls.length = 0;
  failures = [new Error('claimed_attester_denied')];
  await assert.rejects(port.schedule(context, 'attempt-1'), /claimed_attester_denied/u);
  assert.equal(calls.length, 1);
});

// A downstream step without the seal's record writes nothing; a rebuild that differs from the record writes nothing; equal
// values replay the existing row and its named conflict becomes a durable `handoff` park.
void test('#574 claimed downstream steps: unsealed and drifted rebuilds park before any write', async () => {
  const plan = { revision: 2, path: { scope: context.principal.scope, goalId: 'goal-1', planId: 'plan-1' } };
  const candidate = { plan, digest: 'c'.repeat(64) };
  const claimRef = { attemptId: 'attempt-1', planId: 'plan-1', grantId: 'grant-1', grantSetDigest: 'a'.repeat(64) };
  const rebuilt = { kind: 'rebuilt', claimRef, candidate, requestDigests: ['1'.repeat(64), '2'.repeat(64)] } as unknown as ClaimedRebuilt;
  const writes: string[] = [];
  let handoff: () => Promise<unknown> = () => Promise.resolve({ kind: 'recorded' });
  const ports = { turns: { handoff: (...args: unknown[]) => { writes.push(canonicalDigest(args.slice(0, 3))); return handoff(); } } } as unknown as ClaimedStepPorts;
  const sealed: ClaimedSealed = { claim: { ...claimRef }, candidateDigest: candidate.digest, candidateRevision: 2,
    requestDigests: ['1'.repeat(64), '2'.repeat(64)], publish: { commandId: 'tgp-publish-1', requestHash: 'b'.repeat(64), expectedRevision: 1 } };
  const verify = (record: ClaimedSealed | undefined) => verifySealed(ports, rebuilt, record, undefined, sealed);
  assert.deepEqual(await verify(undefined), { kind: 'parked', code: 'claimed_handoff_unsealed' });
  for (const drift of [{ ...sealed, candidateDigest: 'f'.repeat(64) }, { ...sealed, requestDigests: [...sealed.requestDigests].reverse() },
    { ...sealed, requestDigests: sealed.requestDigests.slice(1) }, { ...sealed, candidateRevision: 3 },
    { ...sealed, claim: { ...claimRef, attemptId: 'attempt-2' } }, { ...sealed, publish: { ...sealed.publish, requestHash: 'f'.repeat(64) } }]) {
    assert.deepEqual(await verify(drift), { kind: 'parked', code: 'claimed_handoff_drift' }, JSON.stringify(drift));
  }
  assert.deepEqual(writes, []);
  assert.equal(await verify(sealed), undefined);
  assert.equal(writes.length, 1);
  for (const code of ['telegram_planning_handoff_conflict', 'telegram_planning_handoff_binding']) {
    handoff = () => Promise.reject(new Error(code));
    assert.deepEqual(await verify(sealed), { kind: 'parked', code: 'claimed_handoff_conflict' });
  }
  handoff = () => Promise.reject(new Error('connection reset'));
  await assert.rejects(verify(sealed), /connection reset/u);
  handoff = () => Promise.resolve({ kind: 'parked', code: 'planner_unauthored' });
  assert.deepEqual(await verify(sealed), { kind: 'parked', code: 'planner_unauthored' });
  assert.deepEqual(claimedSealedSchema.parse(sealed), sealed);
});

// Publish: the exact stored binding and the committed inbox receipt come first, before any reconstruction; a missing
// record writes nothing.
void test('#574 claimed publish: a committed publish is recovered from its bound command and receipt before any rebuild', async () => {
  const sealed: ClaimedSealed = { claim: { attemptId: 'attempt-1', planId: 'plan-1', grantId: 'grant-1', grantSetDigest: 'a'.repeat(64) },
    candidateDigest: 'c'.repeat(64), candidateRevision: 2, requestDigests: ['1'.repeat(64)],
    publish: { commandId: 'tgp-publish-1', requestHash: 'b'.repeat(64), expectedRevision: 1 } };
  const calls: string[] = [];
  const subject = context.principal.subject;
  const event = { version: 1, eventId: 'tgp-publish-event-1', path: { scope: context.principal.scope, goalId: 'goal-1' }, kind: 'goal_phase',
    commandId: sealed.publish.commandId, sequence: 2, correlationId: 'tgp-publish-correlation-1', scopeEpoch: 1,
    occurredAt: '2026-12-28T00:00:00.000Z', reference: { evidenceId: 'plan-1', revision: 2, digest: 'c'.repeat(64) } };
  let row: unknown = { request_hash: sealed.publish.requestHash, body: event, actor_id: subject.actorId, principal_id: subject.principalId };
  const ports = { worker: context,
    turns: { bindPublish: (claim: unknown, command: unknown) => { calls.push(`bind:${canonicalDigest([claim, command])}`);
      return Promise.resolve({ kind: 'bound', commandId: sealed.publish.commandId, expectedRevision: 1 }); } },
    broker: { transactions: { run: (_c: unknown, request: unknown, work: (sql: unknown) => Promise<unknown>) => {
      calls.push(`read:${JSON.stringify(request)}`);
      return work({ query: () => Promise.resolve({ rows: row ? [row] : [] }) }); } } },
  } as unknown as ClaimedStepPorts;
  const create = { path: { scope: product, goalId: 'goal-1' }, logicalRunId: 'run-1', createCursor: { sequence: 1, token: 'b'.repeat(64) } };
  assert.deepEqual(await claimedPublishStep(ports, create, undefined), { kind: 'parked', stage: 'handoff', code: 'claimed_handoff_unsealed' });
  assert.deepEqual(calls, []);
  const recovered = await claimedPublishStep(ports, create, sealed);
  assert.equal(recovered.kind, 'published');
  assert.deepEqual(calls, [`bind:${canonicalDigest([sealed.claim, sealed.publish])}`, `read:${JSON.stringify({ purpose: 'command', action: 'read', readOnly: true })}`]);
  // A receipt of another request hash, or another submitter, is a conflict, never a recovery: a durable `publish` park.
  for (const other of [{ request_hash: 'f'.repeat(64) }, { actor_id: 'actor-other' }]) {
    row = { request_hash: sealed.publish.requestHash, body: event, actor_id: subject.actorId, principal_id: subject.principalId, ...other };
    assert.deepEqual(await claimedPublishStep(ports, create, sealed), { kind: 'parked', stage: 'publish', code: 'claimed_publish_receipt_conflict' });
  }
});

// I6c-3 step 4 (tgp1b-step3-gaps-decision.md 3, 5): the pre-seal synthesis readback over its read-only ports. The fence
// first, then the stored turn (another invocation answers its identity and reads nothing further), then the settlement; one
// idempotent authorship only for a verified succeeded settlement with output.
void test('#574 claimed synthesis readback: fence, exact invocation, settlement, one authorship; never a start', async t => {
  const synthesis = { attemptId: `tgp-attempt-${'c'.repeat(64)}`, planId: `plan-${'2'.repeat(64)}`, grantId: `grant-${'3'.repeat(64)}`,
    grantSetDigest: '4'.repeat(64), turnId: `tgp-turn-${'a'.repeat(64)}`, invocationId: `tgp-invocation-${'b'.repeat(64)}` };
  const output = { plan: 'candidate' };
  type Settle = () => Promise<unknown>;
  const run = async (opts: { verify?: () => Promise<unknown>; turn?: unknown; settle?: Settle }) => {
    const calls: string[] = [];
    const ports = {
      planning: { verify: (claim: unknown) => {
        calls.push('verify');
        assert.deepEqual(claim, { attemptId: synthesis.attemptId, planId: synthesis.planId, grantId: synthesis.grantId,
          grantSetDigest: synthesis.grantSetDigest });
        return (opts.verify ?? (() => Promise.resolve(undefined)))();
      } },
      turns: { read: (_claim: unknown, role: string) => {
        calls.push(`read:${role}`);
        return Promise.resolve('turn' in opts ? opts.turn : { turnId: synthesis.turnId, invocation: { invocationId: synthesis.invocationId } });
      } },
      synthesis: { store: () => ({
        settle: () => { calls.push('settle'); return (opts.settle ?? (() => Promise.resolve({ usage: { outcome: 'succeeded' }, output })))(); },
        author: (digest: string) => { calls.push(`author:${digest}`); return Promise.resolve({ replyDigest: digest }); },
      }) },
    };
    const reply = await claimedSynthesisReadback(ports as never, synthesis);
    return { reply, calls };
  };
  // Verified success: one authorship of the output's digest, then the attempt advances.
  assert.deepEqual(await run({}), { reply: { kind: 'synthesized', attemptId: synthesis.attemptId },
    calls: ['verify', 'read:synthesis', 'settle', `author:${canonicalDigest(output)}`] });
  // A revoked fence parks before anything is read.
  assert.deepEqual(await run({ verify: () => Promise.reject(new DomainDenial('planning_revoked')) }),
    { reply: { kind: 'parked', code: 'planning_revoked' }, calls: ['verify'] });
  // Another stored invocation or turn: its identity comes back, nothing is settled or authored.
  for (const turn of [{ turnId: synthesis.turnId, invocation: { invocationId: `tgp-invocation-${'e'.repeat(64)}` } },
    { turnId: `tgp-turn-${'f'.repeat(64)}`, invocation: { invocationId: synthesis.invocationId } }]) {
    const { reply, calls } = await run({ turn });
    assert.deepEqual(calls, ['verify', 'read:synthesis']);
    assert.equal(reply.kind, 'unsettled');
    assert.ok(reply.kind === 'unsettled');
    assert.equal(reply.state, 'reconciliation');
    assert.deepEqual(reply.synthesis, { ...synthesis, turnId: turn.turnId, invocationId: turn.invocation.invocationId });
  }
  await t.test('missing turn or start keeps the pinned invocation in reconciliation', async () => {
    const pending = { kind: 'unsettled', state: 'reconciliation', synthesis };
    assert.deepEqual(await run({ settle: () => Promise.resolve(undefined) }), { reply: pending, calls: ['verify', 'read:synthesis', 'settle'] });
    assert.deepEqual(await run({ turn: null }), { reply: pending, calls: ['verify', 'read:synthesis'] });
  });
  for (const settled of [{ usage: { outcome: 'failed' }, output: null }, { usage: { outcome: 'succeeded' }, output: null },
    { usage: { outcome: 'failed' }, output }]) {
    assert.deepEqual(await run({ settle: () => Promise.resolve(settled) }),
      { reply: { kind: 'parked', code: 'claimed_synthesis_failed' }, calls: ['verify', 'read:synthesis', 'settle'] }, JSON.stringify(settled));
  }
  // Still in its lease, or dispatched and unobserved: unsettled, the same invocation; never parked terminally.
  assert.deepEqual((await run({ settle: () => Promise.reject(new ClaimedTurnInProgress(42_000)) })).reply,
    { kind: 'unsettled', state: 'in_progress', retryAfterMs: 42_000, synthesis });
  assert.deepEqual((await run({ settle: () => Promise.reject(new DomainDenial('claimed_planning_reconciliation_required')) })).reply,
    { kind: 'unsettled', state: 'reconciliation', synthesis });
  // A refused authorship (another author, an unverified model) parks with its code.
  const refused = await claimedSynthesisReadback({ planning: { verify: () => Promise.resolve(undefined) },
    turns: { read: () => Promise.resolve({ turnId: synthesis.turnId, invocation: { invocationId: synthesis.invocationId } }) },
    synthesis: { store: () => ({ settle: () => Promise.resolve({ usage: { outcome: 'succeeded' }, output }),
      author: () => Promise.reject(new DomainDenial('claimed_planning_author_mismatch')) }) } } as never, synthesis);
  assert.deepEqual(refused, { kind: 'parked', code: 'claimed_planning_author_mismatch' });
  // A transport failure is no reply: it reaches the workflow's budget.
  await assert.rejects(run({ settle: () => Promise.reject(new Error('connection reset')) }), /connection reset/);
});

// I6d slice 5 (tgp1b-i6d-design.md row 5): each claimed provider turn passes the worker's one Brain gate over the stored
// turn's own refs before its start or dispatch. Only `none` proceeds; `unavailable` (the audit write failed) is a retry of
// the step and never a park; any other outcome is the terminal `claimed_brain_evidence` refusal.
void test('#574 I6d claimed Brain turn: stored refs only, `none` proceeds, a failed audit retries, Brain evidence parks', async () => {
  const goal = { scope: product, goalId: 'goal-1' };
  const ref = (evidenceId: string) => ({ scope: product, brain: 'telegram-intake', ref: { evidenceId, revision: 1, digest: 'a'.repeat(64) } });
  const turn = { role: 'challenger', requestDigest: 'b'.repeat(64), invocation: { invocationId: 'tgp-invocation-1' },
    input: ref('input'), evidence: [ref('file-1'), ref('file-2')] } as unknown as Parameters<typeof claimedBrainTurn>[2];
  const signal = new AbortController().signal;
  const seen: unknown[] = [];
  const gate = (outcome: unknown) => ({ brain: ((asked: unknown) => { seen.push(asked); return Promise.resolve(outcome); }) as ClaimedStepPorts['brain'] });
  assert.equal(await claimedBrainTurn(gate({ kind: 'none' }), goal, turn, signal), undefined);
  assert.deepEqual(seen, [{ path: goal, role: 'challenger', critiqueRequestDigest: 'b'.repeat(64), deliveryAttemptId: 'tgp-invocation-1',
    evidence: [ref('input'), ref('file-1'), ref('file-2')] }]);
  const synthesis = { ...turn, role: 'synthesis', requestDigest: undefined } as typeof turn;
  await claimedBrainTurn(gate({ kind: 'none' }), goal, synthesis, signal);
  assert.equal((seen[1] as { critiqueRequestDigest: unknown }).critiqueRequestDigest, null);
  await assert.rejects(claimedBrainTurn(gate({ kind: 'context_recovery_required', snapshotDigest: 'c'.repeat(64), reason: 'unavailable',
    receipts: [] }), goal, turn, signal), (error: unknown) => error instanceof ClaimedBrainUnavailable && !(error instanceof DomainDenial)
    && claimedRefusal(error) === undefined);
  for (const outcome of [{ kind: 'denied', snapshotDigest: 'c'.repeat(64), receipts: [] },
    { kind: 'context_recovery_required', snapshotDigest: 'c'.repeat(64), reason: 'invalid', receipts: [] },
    { kind: 'ok', snapshotDigest: 'c'.repeat(64), evidence: [], receipts: [] }]) {
    await assert.rejects(claimedBrainTurn(gate(outcome), goal, turn, signal),
      (error: unknown) => error instanceof DomainDenial && claimedRefusal(error) === 'claimed_brain_evidence', outcome.kind);
  }
  // The claimed step ports have no default gate: the same complete bundle composes with a gate and refuses without one.
  const steps = { observation: { keyId: 'claimed-observation-v1', encryption: { seal: fn, open: fn } }, receipts: { verify: fn },
    plannerDispatch: fn, criticDispatch: fn, attester: attesterTestPin } as never;
  const compose = (brain: unknown) => claimedStepPorts({ broker: { transactions: {} } as never, worker: context, binding: () => ({}) as never,
    evidence: {} as never, commands: { execute: fn as never }, steps, brain: brain as never });
  assert.equal(typeof compose(gate({ kind: 'none' }).brain).brain, 'function');
  assert.throws(() => compose(undefined), { message: 'claimed_step_port_required:brain' });
});

// I6d slice 5: the worker composes its claimed step ports with the reasoning Activity's own gate (the production root's
// createProductionReasoningRuntime), never a second gate or a stand-in.
void test('#574 I6d the reasoning runtime hands its one production Brain gate to the claimed step ports', async () => {
  const source = await readFile(new URL('../../src/entry/reasoning-worker-runtime.ts', import.meta.url), 'utf8');
  const production = /const (\w+) = createProductionReasoningRuntime\(/u.exec(source)?.[1];
  assert.ok(production, 'the runtime builds the production reasoning root');
  const calls = [...source.matchAll(/claimedStepPorts\(\{([^}]*(?:\}[^)][^}]*)*)\}\)/gu)].map(match => match[1]!);
  // I6d 5b-2A (Q2b): the claimed-only profile composes the same G8 gate through the root's productionBrainComposition
  // (the one createProductionReasoningRuntime uses), without the ordinary activity.
  const claimed = /const \{ brain: (\w+) \} = productionBrainComposition\(/u.exec(source)?.[1];
  assert.ok(claimed, 'the claimed-only runtime builds the production Brain composition');
  assert.equal(calls.length, 2);
  assert.match(calls[0]!, new RegExp(`\\bbrain: ${production}\\.brain\\b`, 'u'));
  assert.match(calls[1]!, new RegExp(`\\bbrain: ${claimed}\\b`, 'u'));
  assert.equal(source.match(/createBrainTurns|createProductionBrain|NO_BRAIN/gu), null);
});
