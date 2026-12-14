import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { DecisionNeed } from '../../src/context/assessment.ts';
import { EvidenceRefSchema } from '../../src/contracts/scope.ts';
import type { Product, Subject } from '../../src/contracts/scope.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import { DockerLauncher } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { Effects } from '../../src/persistence/effects.ts';
import { lockGoal } from '../../src/persistence/commands.ts';
import { changeRoleRoute, seedGoalRoleRoutes } from '../../src/persistence/role-route-change.ts';
import { readFinanceReport } from '../../src/persistence/finance-report.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, DenialAuthority } from '../../src/persistence/postgres.ts';
import { openRouterEndpoint, openRouterTurn } from '../../src/reasoning/api-turn.ts';
import type { ApiTurn } from '../../src/reasoning/api-turn.ts';
import { defaultSelection, loadRouteRegistry, modelIdentity, reasoningApiReserveMicros, ROUTES } from '../../src/reasoning/routes.ts';
import type { OpenRouterRoute, RouteRegistry } from '../../src/reasoning/routes.ts';
import { ReasoningStore } from '../../src/reasoning/store.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import type { ReasoningAnchor } from '../../src/temporal/workflows/protocol.ts';
import { evidence, gogo, session } from '../contracts/fixtures.ts';
import { seedPlanCritique } from '../fixtures/critique.ts';
import { assertPolicyDenial, fixtureBroker, fixtureDispatchCheck, provision, resolveFixtureIdentity, seedFixtureIdentity } from './pg-fixture.ts';
import { closeWindow, openWindow, proofText, reasoningFixture, seedReasoningScope } from './reasoning-fixture.ts';
import { fields } from './temporal-fixture.ts';

const route = ROUTES.investigator;
const noDocker = () => assert.fail('OpenRouter reasoning reached Docker');
const usage = {
  prompt_tokens: 100,
  completion_tokens: 20,
  prompt_tokens_details: { cached_tokens: 40 },
  completion_tokens_details: { reasoning_tokens: 5 },
  cost: 0.00042,
};

type Fixture = Awaited<ReturnType<typeof reasoningFixture>>;
type ReplayReceipt = { id: string; model: string; usage: typeof usage; reply?: unknown };

async function beginAdmitted(admin: ConnectionPool, f: Fixture) {
  await f.execute(f.create);
  await f.project();
  await seedPlanCritique(admin, f.ownerContext, f.plan);
  // The generic author fixture has no provider request ID. OpenRouter author proof binds its raw event ID.
  const seeded = await withConnection(admin, sql => sql.query(`UPDATE v2.plan_critique_entries
    SET body=jsonb_set(body, '{authorUsage,providerRequestId}', body#>'{authorUsage,raw,0,eventId}')
    WHERE (scope_id,goal_id,plan_id)=($1,$2,$3) AND body->>'kind'='schedule'`, [...f.keys, f.plan.path.planId]));
  assert.equal(seeded.rowCount, 1);
  await f.execute(f.publish);
  await f.project();
  await f.execute(f.approve);
  await f.project();
  assert.equal(await f.order.admit(f.anchor()), 'ok');
  await f.project();
  const request = await f.bindTurn();
  await f.execute(f.start);
  await f.project();
  return request;
}

async function financeReader(admin: ConnectionPool, journal: DenialAuthority, scope: Product) {
  const subject: Subject = { actorId: 'route-finance', principalId: 'route-finance' };
  const context = createTrustedAdapter(() => session(subject, scope, 'service'))(null);
  await provision(admin, async sql => {
    await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      VALUES ($1,$2,$2,'service',$3,ARRAY['metering'],ARRAY['read','finance'])`,
    [scopeKey(scope), subject.principalId, context.scopeEpoch]);
    await seedFixtureIdentity(sql, context);
  });
  return resolveFixtureIdentity(admin, context, journal);
}

function replay(f: Fixture, receipts: ReplayReceipt[], calls: string[], expected: readonly OpenRouterRoute[] = []): ApiTurn {
  return openRouterTurn('fixture-key', (url, init) => {
    const receipt = receipts[calls.length] ?? assert.fail('unexpected HTTP dispatch');
    calls.push(receipt.id);
    assert.equal(url, openRouterEndpoint);
    assert.equal(init?.method, 'POST');
    assert.ok(typeof init?.body === 'string');
    const body = JSON.parse(init.body) as { model: string; provider: { allow_fallbacks: boolean; max_price: OpenRouterRoute['maxPrice'] } };
    const selected = expected[calls.length - 1] ?? route;
    assert.equal(body.model, selected.model);
    assert.equal(body.provider.allow_fallbacks, false);
    assert.deepEqual(body.provider.max_price, selected.maxPrice);
    const claim = proofText(f.path.goalId);
    const { reply, ...response } = receipt;
    return Promise.resolve(Response.json({ ...response, choices: [{ message: { content: JSON.stringify(reply ?? {
      kind: 'proposal', summary: 'Read the supplied evidence', citations: [f.input.ref],
      claims: [{ kind: 'verified_fact', statement: claim, quote: claim, citation: f.input.ref }],
    }) } }] }));
  });
}

export async function routeUsageCases(t: TestContext, admin: ConnectionPool, app: ConnectionPool, journal: DenialAuthority) {
  const scope = { ...gogo, workspaceId: 'route-usage-workspace', productId: 'route-usage' };
  const bindings = await seedReasoningScope(admin, scope, journal);
  const finance = await financeReader(admin, journal, scope);
  const root = await mkdtemp(join(tmpdir(), 'v2-route-usage-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const slotFile = join(root, 'slots.sqlite');
  const launcher = new DockerLauncher(noDocker, {
    image: 'unused', egressImage: 'unused', operatorHome: root, daemonId: 'unused',
    egressPrefix: 'unused', credentialState: join(root, 'credentials'),
  });
  const broker = () => fixtureBroker(app, journal, true);

  async function turn(f: Fixture, slots: ProviderSlots, apiTurn?: ApiTurn, routes?: RouteRegistry,
    afterReserve?: () => Promise<void>, decision?: DecisionNeed) {
    const db = broker();
    const store = new ReasoningStore(db, f.workerContext, f.collector, f.encryption, f.artifact.keyId, f.commands, routes);
    if (afterReserve) {
      const reserve = store.reserve.bind(store);
      t.mock.method(store, 'reserve', async (...args: Parameters<typeof reserve>) => {
        const reserved = await reserve(...args);
        if (reserved) await afterReserve();
        return reserved;
      });
    }
    const order = new GoalOrder(db, f.workerContext, f.scope, f.commands);
    const run = await f.runtime(launcher, slots, root, { broker: db, store, ...(apiTurn && { apiTurn }),
      ...(decision && { decision: () => Promise.resolve(decision) }) });
    // Drive the real PG claim and transition callers without a Temporal runtime.
    async function deliver(anchor: ReasoningAnchor) {
      const candidate = await order.candidate(anchor);
      if (candidate.status === 'superseded') return candidate.status;
      assert.equal(candidate.status, 'ready');
      const sequence = (anchor.trigger ?? anchor.cursor).sequence;
      const input = { path: candidate.path, commandId: `${anchor.ref.goal}/${sequence}`,
        expectedRevision: sequence, signal: t.signal, progress() {},
        checkWorkflowDispatch: fixtureDispatchCheck(f.snapshot) };
      assert.equal(await run.prepare?.(input), true);
      assert.equal((await order.claim(anchor)).status, 'ready');
      const result = await run(input);
      if (result === 'queued') return order.defer(anchor);
      assert.ok(typeof result === 'object' && result.kind === 'reasoned', JSON.stringify(result));
      return order.finish(anchor, candidate.path, result);
    }
    return { order, deliver };
  }

  const makeFixture = (target: typeof bindings, goal: string, approved = false) =>
    reasoningFixture(admin, broker(), target, goal, { investigator: true, approved });
  const inWindow = async (caseTest: TestContext, f: Fixture) => {
    await openWindow(admin, f.scope, f.window, 'g3');
    caseTest.after(() => closeWindow(admin, f.scope, f.window));
  };

  for (const ownerSeeded of [false, true]) {
    await t.test(`#459 worker 0089 seals challenger with ownerSeeded=${ownerSeeded}`, async () => {
      const f = await makeFixture(bindings, `legacy-worker-${ownerSeeded}`);
      await f.execute(f.create);
      await f.project();
      const registry = loadRouteRegistry();
      const request = { purpose: 'command', action: 'read' } as const;
      if (ownerSeeded) {
        await broker().run(f.ownerContext, request, async sql => {
          await lockGoal(sql, f.path, 'metadata');
          await seedGoalRoleRoutes(sql, f.path, registry, false);
        });
      }
      await broker().run(f.workerContext, request, async sql => {
        await lockGoal(sql, f.path, 'metadata');
        // The 0089 worker omits critic_sealed and ignores a conflicting snapshot.
        const body = Object.fromEntries(Object.entries(registry.roles).map(([role, config]) => [role, config.default]));
        await sql.query(`INSERT INTO v2.goal_reasoning_defaults (scope_id,goal_id,body)
          VALUES ($1,$2,$3) ON CONFLICT (scope_id,goal_id) DO NOTHING`, [...f.keys, body]);
      });
      const sealed = await broker().run(f.ownerContext, request, sql => sql.query(
        'SELECT critic_sealed FROM v2.goal_reasoning_defaults WHERE (scope_id,goal_id)=($1,$2)', [...f.keys]));
      assert.deepEqual(sealed.rows, [{ critic_sealed: true }]);
    });
  }

  await t.test('#17/#30 pinned OpenRouter replay settles once and reports parent token totals after restart', async st => {
    const f = await makeFixture(bindings, 'route-usage-replay');
    const request = await f.begin();
    await inWindow(st, f);
    assert.equal(request.invocation.route, route.ledger);
    assert.deepEqual(request.invocation.requested, { provider: route.provider, family: route.family, model: route.model });
    const calls: string[] = [];
    const receipt = { id: 'route-usage-openrouter-1', model: route.model, usage };
    const api = replay(f, [receipt], calls);
    const delivery = f.anchor();
    {
      const slots = new ProviderSlots(slotFile);
      try { assert.equal(await (await turn(f, slots, api)).deliver(delivery), 'complete'); }
      finally { slots.close(); }
    }
    {
      const slots = new ProviderSlots(slotFile);
      try { assert.equal(await (await turn(f, slots, api)).deliver(delivery), 'superseded'); }
      finally { slots.close(); }
    }
    assert.deepEqual(calls, [receipt.id]);
    const db = broker();
    assert.deepEqual(await db.run(finance, { purpose: 'metering', action: 'read' }, async sql =>
      (await sql.query(`SELECT current_user AS role, row_security_active('v2.usage_ledger') AS rls`)).rows),
    [{ role: 'v2_app', rls: true }]);
    const { rows } = await readFinanceReport(db, finance);
    assert.equal(rows.length, 1);
    const row = rows[0] ?? assert.fail('usage report missing invocation');
    assert.equal(row.invocationId, request.invocation.invocationId);
    assert.deepEqual({
      input: row.counters.totalInputTokens, output: row.counters.totalOutputTokens,
      cacheRead: row.counters.cacheReadTokens, cacheWrite: row.counters.cacheWriteTokens,
      reasoning: row.counters.reasoningTokens,
    }, {
      input: { value: 100, reason: null }, output: { value: 20, reason: null },
      cacheRead: { value: 40, reason: null }, cacheWrite: { value: null, reason: 'not_reported' },
      reasoning: { value: 5, reason: null },
    });
    assert.deepEqual(await f.dbState(request.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
    await assertLedger(db, finance, request, receipt, request.invocation.requested);
  });

  await t.test('#17/#30 missing pinned route queues before dispatch and two actual attempts reconcile to distinct rows', async st => {
    const otherScope = { ...scope, workspaceId: 'route-usage-other-workspace' };
    const other = await makeFixture(await seedReasoningScope(admin, otherScope, journal), 'route-usage-foreign', true);
    const f = await makeFixture(bindings, 'route-usage-outage', true);
    const request = await beginAdmitted(admin, f);
    const foreignRequest = await beginAdmitted(admin, other);
    const delivery = f.anchor();
    const calls: string[] = [];
    const foreignCalls: string[] = [];
    const foreignReceipt = { id: 'route-usage-foreign', model: route.model, usage };
    const foreignApi = replay(other, [foreignReceipt], foreignCalls);

    // The dispatch windows cannot overlap across workspaces.
    await inWindow(st, other);
    {
      const slots = new ProviderSlots(slotFile);
      try {
        const foreign = await turn(other, slots, foreignApi);
        assert.equal(await (await turn(f, slots)).deliver(delivery), 'queued');
        assert.deepEqual(foreignCalls, []);
        assert.deepEqual(await f.dbState(request.attempt.deliveryAttemptId), { start: undefined, statuses: [] });
        assert.deepEqual(await other.dbState(foreignRequest.attempt.deliveryAttemptId), { start: undefined, statuses: [] });
        assert.equal(await foreign.deliver(other.anchor()), 'complete');
        assert.deepEqual(foreignCalls, [foreignReceipt.id]);
      } finally { slots.close(); }
    }
    await closeWindow(admin, other.scope, other.window);
    await inWindow(st, f);

    const slots = new ProviderSlots(slotFile);
    st.after(() => slots.close());
    const firstReceipt = { id: 'route-usage-model-mismatch', model: ROUTES.synthesis.model, usage };
    const secondReceipt = { id: 'route-usage-openrouter-2', model: route.model,
      usage: { ...usage, prompt_tokens_details: { cached_tokens: 0 } } };
    const restored = await turn(f, slots, replay(f, [firstReceipt, secondReceipt], calls));
    await f.project();
    const retry = () => ({ ...f.anchor(), trigger: delivery.cursor });
    assert.equal((await restored.order.candidate(retry())).status, 'ready');
    const queued = await withConnection(admin, sql => sql.query(`SELECT h.admission_open,h.workflow_phase,s.status,
      n.provider,n.attempt,n.code,o.delivery_channel FROM v2.reasoning_segments s
      JOIN v2.reasoning_notices n USING (scope_id,goal_id,sequence)
      JOIN v2.outbox o USING (scope_id,goal_id,event_id)
      JOIN v2.goal_heads h USING (scope_id,goal_id)
      WHERE (h.scope_id,h.goal_id,s.sequence)=($1,$2,$3)`, [...f.keys, f.sequence]));
    assert.deepEqual(queued.rows, [{
      admission_open: true, workflow_phase: 'executing', status: 'queued',
      provider: route.provider, attempt: request.attempt.deliveryAttemptId,
      code: 'provider_unavailable', delivery_channel: 'reasoning-notice',
    }]);
    const db = broker();
    assert.equal((await readFinanceReport(db, finance)).rows.some(row => row.goalId === f.path.goalId), false);

    const replacement = await f.bindTurn(1);
    assert.equal(await restored.deliver(retry()), 'queued');
    await f.project();
    assert.equal(await restored.deliver(retry()), 'complete');
    assert.deepEqual(calls, [firstReceipt.id, secondReceipt.id]);
    assert.deepEqual(foreignCalls, [foreignReceipt.id]);
    const report = await readFinanceReport(db, finance);
    const task = f.plan.tasks[0]?.path;
    const ids = [request.invocation.invocationId, replacement.invocation.invocationId];
    const rows = report.rows.filter(row => row.goalId === f.path.goalId);
    assert.deepEqual(rows.map(({ invocationId }) => invocationId), ids);
    assert.notEqual(request.attempt.deliveryAttemptId, replacement.attempt.deliveryAttemptId);
    assert.deepEqual(report.byGoal.find(group => group.key === f.path.goalId)?.invocationIds, ids);
    assert.deepEqual(report.byTask.find(group => group.key?.goalId === f.path.goalId)?.invocationIds, ids);
    assert.deepEqual(report.byAgentRole.find(group => group.key === 'investigator')?.invocationIds.filter(id => ids.includes(id)), ids);
    assert.deepEqual(report.byPhase.find(group => group.key === 'plan')?.invocationIds.filter(id => ids.includes(id)), ids);
    for (const [index, input] of [request, replacement].entries()) {
      const { invocation, attempt } = input;
      const row = rows[index] ?? assert.fail('missing report row');
      assert.deepEqual(row.task, task);
      assert.deepEqual(row.work, invocation.work);
      assert.equal(row.agentRole, 'investigator');
      assert.equal(row.phase, 'plan');
      assert.deepEqual(await f.dbState(attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
    }
    assert.deepEqual(rows[1]?.counters.cacheReadTokens, { value: 0, reason: null });
    assert.equal(rows[0]?.served, null);
    assert.deepEqual(rows[1]?.served, replacement.invocation.requested);
    await assertLedger(db, finance, request, firstReceipt, null);
    await assertLedger(db, finance, replacement, secondReceipt, replacement.invocation.requested);
  });

  await t.test('#17 missing pinned route preserves critique and Owner approval requirements for the queued goal', async st => {
    const unapproved = await makeFixture(bindings, 'route-usage-unapproved');
    const request = await unapproved.begin();
    await inWindow(st, unapproved);
    const slots = new ProviderSlots(slotFile);
    st.after(() => slots.close());
    assert.equal(await (await turn(unapproved, slots)).deliver(unapproved.anchor()), 'queued');

    const queued = await withConnection(admin, sql => sql.query(`SELECT s.status,n.code,n.provider,n.attempt
      FROM v2.reasoning_segments s JOIN v2.reasoning_notices n USING (scope_id,goal_id,sequence)
      WHERE (s.scope_id,s.goal_id,s.sequence)=($1,$2,$3)`, [...unapproved.keys, unapproved.sequence]));
    assert.deepEqual(queued.rows, [{ status: 'queued', code: 'provider_unavailable', provider: route.provider,
      attempt: request.attempt.deliveryAttemptId }]);

    await unapproved.project();
    const revision = unapproved.anchor().cursor.sequence;
    await assert.rejects(unapproved.execute({ ...unapproved.publish, ...fields(unapproved.path, 'review-after-outage', revision) }),
      /independent_plan_critique_required/);
    const effects = new Effects(broker(), unapproved.resolve, unapproved.resolvePlanDigests, unapproved.effectPolicy);
    await assertPolicyDenial(admin,
      effects.dispatch(unapproved.workerContext, request.intent, request.attempt, request.args,
        () => assert.fail('effect dispatched without Owner approval')),
      'current_owner_approval_required');
    assert.deepEqual(await unapproved.dbState(request.attempt.deliveryAttemptId), { start: undefined, statuses: [] });
  });
  await t.test('#459 one Goal keeps the prepared route for A and its retry, then runs B on the approved route', async st => {
    const before = defaultSelection('investigator');
    const astra = defaultSelection('synthesis');
    assert.ok(before.provider === 'openrouter' && astra.provider === 'openrouter');
    const after = { ...astra, maxPrice: { ...astra.maxPrice, request: 0.025 } };
    const registry = loadRouteRegistry();
    registry.roles.investigator.allow.push(after);
    const f = await reasoningFixture(admin, broker(), bindings, 'role-route-switch',
      { investigator: true, alternateModel: modelIdentity(after) });
    const a = await f.begin();
    await inWindow(st, f);
    const delivery = f.anchor();
    const calls: string[] = [];
    const bytes = Buffer.from('{"decisionIds":[]}');
    const register = { ...f.input, ref: { evidenceId: 'decision-register', revision: 1, digest: sha256(bytes) } };
    await f.provisionArtifact({ evidence: register, bytes,
      origin: { kind: 'decision', locator: 'decision-register.json', sourceRevision: f.origin.sourceRevision } });
    const question = { questionId: 'review-order', wording: 'Which part should the review cover first?', options: [
      { optionId: 'structure', wording: 'Repository structure' }, { optionId: 'behavior', wording: 'Runtime behavior' },
    ] };
    const decision = { decisionId: question.questionId, recipient: f.ownerContext.principal.subject,
      regenerated: question, search: [register] };
    const replies = [
      { id: 'role-switch-a', model: after.model, usage },
      { id: 'role-switch-retry', model: before.model, usage, reply: { kind: 'question', question, citations: [f.input.ref] } },
      { id: 'role-switch-b', model: after.model, usage },
    ];
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const change = async () => {
      const prepared = await withConnection(admin, sql => sql.query(`SELECT body->'routeBinding' AS binding
        FROM v2.reasoning_turns WHERE (scope_id,goal_id,sequence,stage,invocation_id)=($1,$2,$3,'prepared',$4)`,
      [...f.keys, f.sequence, a.invocation.invocationId]));
      assert.deepEqual(prepared.rows, [{ binding: { route: before, revision: 0 } }]);
      const runId = a.intent.path.executionRunId;
      const claims = { version: 1, environmentId: f.create.goal.environmentId, scope, goalId: f.path.goalId, runId,
        role: 'investigator', planDigest: null, registryDigest: canonicalDigest(registry), expectedRevision: 0,
        before, after, nonce: 'switch-after-a', expiresAt: new Date(Date.now() + 90_000).toISOString() };
      const signature = sign(null, Buffer.from(canonicalDigest({ domain: 'g5-owner-route-change-v1', claims }), 'ascii'),
        privateKey).toString('base64url');
      const audit = await changeRoleRoute(broker(), f.ownerContext, { path: f.path, runId,
        environmentId: claims.environmentId, key: publicKey }, registry, { claims, signature });
      assert.partialDeepStrictEqual(audit, { role: 'investigator', before, after, revision: 1 });
    };
    const api = replay(f, replies, calls, [before, before, after]);
    {
      const slots = new ProviderSlots(slotFile);
      try { assert.equal(await (await turn(f, slots, api, registry, change)).deliver(delivery), 'queued'); }
      finally { slots.close(); }
    }
    await f.project();
    const retry = await f.bindTurn(1);
    const slots = new ProviderSlots(slotFile);
    st.after(() => slots.close());
    const restarted = await turn(f, slots, api, registry, undefined, decision);
    const retryAnchor = { ...f.anchor(), trigger: delivery.cursor };
    assert.equal(await restarted.deliver(retryAnchor), 'complete');
    await f.project();
    assert.equal(f.snapshot.wait?.kind, 'question');
    const revision = f.anchor().cursor.sequence;
    const stored = await withConnection(admin, sql => sql.query(`SELECT workflow_control->'checkpoint' AS ref
      FROM v2.outbox WHERE (scope_id,goal_id,sequence)=($1,$2,$3)`, [...f.keys, revision]));
    const previous = EvidenceRefSchema.parse(stored.rows[0]?.ref);
    const answerText = Buffer.from('Review the repository structure first.');
    const answer = { ...f.input, ref: { ...evidence, digest: sha256(answerText) } };
    await f.provisionArtifact({ evidence: answer, bytes: answerText,
      origin: { kind: 'input', locator: 'owner-answer', sourceRevision: f.origin.sourceRevision } });
    const b = await f.bindTurn(0, undefined, { sequence: revision + 1, previous, answer });
    await f.execute({ ...fields(f.path, 'answer-b', revision), kind: 'goal_control',
      control: { kind: 'answer', wait: previous, epoch: f.sequence, answer: answer.ref } });
    await f.project();
    assert.equal(await restarted.deliver(f.anchor()), 'complete');
    assert.deepEqual(calls, replies.map(reply => reply.id));

    const invocations = [a, retry, b];
    const reserves = await withConnection(admin, sql => sql.query(`SELECT r.invocation_id, r.micros, t.body->'routeBinding' AS binding
      FROM v2.g3_reservations r JOIN v2.reasoning_turns t USING (scope_id,invocation_id)
      WHERE t.scope_id=$1 AND t.goal_id=$2 AND t.stage='prepared' ORDER BY t.sequence, r.invocation_id`, f.keys));
    assert.deepEqual(reserves.rows, invocations.map(({ invocation }, i) => {
      const selected = i === 2 ? after : before;
      return { invocation_id: invocation.invocationId, micros: reasoningApiReserveMicros(selected),
        binding: { route: selected, revision: i === 2 ? 1 : 0 } };
    }));
    const audits = await withConnection(admin, sql => sql.query(`SELECT role, revision FROM v2.goal_role_routes
      WHERE (scope_id,goal_id)=($1,$2)`, f.keys));
    assert.deepEqual(audits.rows, [{ role: 'investigator', revision: '1' }]);
    for (const [i, input] of invocations.entries()) {
      const invocation = { ...input.invocation, requested: modelIdentity(i === 2 ? after : before) };
      await assertLedger(broker(), finance, { ...input, invocation }, replies[i]!, i === 0 ? null : invocation.requested,
        i === 0 ? 'failed' : 'succeeded');
      assert.deepEqual(await f.dbState(input.attempt.deliveryAttemptId), { start: true, statuses: ['confirmed'] });
    }
  });

}

async function assertLedger(db: ReturnType<typeof fixtureBroker>, finance: Awaited<ReturnType<typeof financeReader>>,
  request: Awaited<ReturnType<Fixture['begin']>>, receipt: ReplayReceipt, served: typeof request.invocation.requested | null,
  outcome?: 'failed' | 'succeeded') {
  const { rows } = await db.run(finance, { purpose: 'metering', action: 'read' }, sql =>
    sql.query(`SELECT body FROM v2.usage_ledger WHERE scope_id=$1 AND invocation_id=$2 ORDER BY kind`,
      [scopeKey(request.invocation.scope), request.invocation.invocationId]));
  const records = rows.map(row => UsageLedgerRecordSchema.parse(row.body));
  assert.deepEqual(records.map(record => record.kind), ['reservation', 'settlement']);
  for (const record of records) assert.deepEqual(record.invocation, request.invocation);
  const settlement = records[1];
  assert.ok(settlement?.kind === 'settlement');
  if (outcome) assert.equal(settlement.outcome, outcome);
  assert.equal(settlement.providerRequestId, receipt.id);
  assert.deepEqual(settlement.served, served);
  assert.equal(settlement.servedSource, served ? 'provider_reported' : null);
  assert.deepEqual(settlement.raw, [{
    source: 'provider', eventId: receipt.id, sourceVersion: 'openrouter-chat-v1',
    usage: {
      input_tokens: receipt.usage.prompt_tokens, output_tokens: receipt.usage.completion_tokens,
      cache_read_input_tokens: receipt.usage.prompt_tokens_details.cached_tokens,
      reasoning_tokens: receipt.usage.completion_tokens_details.reasoning_tokens,
    },
  }]);
  assert.deepEqual(settlement.cost, {
    kind: 'provider_billed', amount: '0.00042', currency: 'USD', sourceId: receipt.id,
    sourceVersion: 'openrouter-chat-v1', billingPeriod: settlement.recordedAt.slice(0, 7),
  });
}
