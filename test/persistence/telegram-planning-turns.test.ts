import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { snapshotTarget, verifySnapshotRead, snapshotArtifact } from '../../src/context/telegram-snapshot.ts';
import { productionPlannerRoute } from '../../src/entry/production-planning.ts';
import { apiReserveMicros } from '../../src/persistence/benchmark.ts';
import { planningGrantBindings } from '../../src/persistence/telegram-planning-claim.ts';
import { buildClaimedTurn, claimedInvocationId, claimedTurnId, ClaimedTurnSchema, criticSlot }
  from '../../src/persistence/telegram-planning-turns.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import { planningTestClaims, planningTestKey, planningTestTurnContext } from '../fixtures/telegram-planning-manifest.ts';
import { gogo } from '../contracts/fixtures.ts';

const environmentId = 'tg-production';
const route = { routeId: telegramIntakeRouteId(environmentId, gogo, '1001', '-2001'), scope: gogo, botId: '1001', chatId: '-2001',
  ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
const key = planningTestKey();
const claims = planningTestClaims({ environmentId, scope: gogo, route, signerKeyId: key.signerKeyId });
const attemptId = 'tgp-attempt-' + '1'.repeat(64);
const pins = planningGrantBindings.map((name, index) => ({ binding: name,
  grantId: name === 'publish' ? 'tgp-publish-' + '3'.repeat(64) : 'tgp-grant-' + String(index).repeat(64),
  revision: 1 as const, revokeEpoch: 0 as const, resourceKind: name === 'publish' ? 'plan' as const : 'tool' as const,
  resourceId: name === 'publish' ? 'tgp-plan-' + '2'.repeat(64) : 'reasoning-launcher-openrouter',
  capabilityDigest: String(index).repeat(64), expiresAt: '2026-12-25T00:30:00.000Z' }));
const receipt = { attemptId, planId: 'tgp-plan-' + '2'.repeat(64), planRevision: 1 as const,
  grant: { grantId: 'tgp-publish-' + '3'.repeat(64), revision: 1 as const, revokeEpoch: 0 as const }, grants: pins,
  grantSetDigest: canonicalDigest(pins), manifestRevision: 1, manifestDigest: 'e'.repeat(64), routeId: route.routeId,
  requestRevision: 1, requestDigest: 'd'.repeat(64), scopeEpoch: 1, membershipEpoch: 1,
  issuedAt: '2026-12-25T00:00:00.000Z', expiresAt: '2026-12-25T00:30:00.000Z' };
const commit = 'f'.repeat(40);
const files = claims.repositories[0]!.snapshotPaths.map((path, index) => {
  const digest = sha256(`file-${index}`);
  return { path, digest, evidence: { scope: gogo, brain: claims.providerGrantPolicy.brainId,
    ref: { evidenceId: `tgp-file-${index}`, revision: 1, digest } } };
});
const facts = { goalId: 'tg-' + 'a'.repeat(64), createCursor: { lineage: '00000000-0000-4000-8000-000000000001', sequence: 1,
  token: 'c'.repeat(64) }, snapshot: { repositoryId: claims.repositories[0]!.repositoryId, commit,
  files: files.map(({ path, digest }) => ({ path, digest })) }, files,
input: { scope: gogo, brain: 'telegram-intake', ref: { evidenceId: 'tg-' + 'a'.repeat(64), revision: 1, digest: '9'.repeat(64) } } };

void test('claimed synthesis turn: IDs derive from (attempt, slot) only and match the 0116 derivation', () => {
  const turn = buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
  context: planningTestTurnContext() });
  assert.equal(turn.turnId, claimedTurnId(attemptId, 'synthesis'));
  assert.equal(turn.invocation.invocationId, claimedInvocationId(attemptId, 'synthesis'));
  assert.match(turn.turnId, /^tgp-turn-[0-9a-f]{64}$/u);
  assert.match(turn.invocation.invocationId, /^tgp-invocation-[0-9a-f]{64}$/u);
  assert.deepEqual(turn.invocation.work, { kind: 'planning', planningWorkId: turn.turnId, goalId: facts.goalId });
  assert.equal(turn.invocation.route, 'api');
  assert.equal(turn.tool.destination, 'openrouter');
  assert.deepEqual(turn.businessGrant, { grantId: pins[1]!.grantId, revision: 1, revokeEpoch: 0 });
  // A retry builds the same bytes: one canonical turn, one invocation.
  assert.equal(canonicalDigest(buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
  context: planningTestTurnContext() })),
    canonicalDigest(turn));
  // Another attempt never shares a turn or an invocation, even on the same worker and tool.
  const other = buildClaimedTurn({ receipt: { ...receipt, attemptId: 'tgp-attempt-' + '7'.repeat(64) }, claims, facts,
    slot: 'synthesis', route: productionPlannerRoute,
  context: planningTestTurnContext() });
  assert.notEqual(other.turnId, turn.turnId);
  assert.notEqual(other.invocation.invocationId, turn.invocation.invocationId);
});

void test('#574 claimed reservation ceiling: the 0117 price rule equals the TypeScript reserve of the pinned planner', () => {
  // tgp1b-budget.md §1: PostgreSQL prices the reservation from the prepared turn. The SQL rule pins the exact model and
  // ceiling; a route or price change that is not made in both places fails here.
  const turn = buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
  context: planningTestTurnContext() });
  const sql = readFileSync(new URL('../../migrations/0117_telegram_planning_budget.sql', import.meta.url), 'utf8');
  const rule = /invocation#>>'\{requested,model\}' = '([^']+)' AND invocation#>>'\{requested,family\}' = '([^']+)' THEN (\d+)/u.exec(sql);
  assert.ok(rule);
  assert.deepEqual([rule[1], rule[2]], [productionPlannerRoute.model, productionPlannerRoute.family]);
  assert.equal(Number(rule[3]), apiReserveMicros(turn.invocation, productionPlannerRoute));
  assert.equal(turn.invocation.route, 'api');
  assert.equal(turn.invocation.requested.provider, 'openrouter');
});

// PGlite has one connection and cannot show the race; Linux PG-A run 51848615369 did (40P01 at
// test/integration/telegram-planning-start.ts:126). Two Goals share the route window row, so the only lock on it is the
// definer's conditional debit, taken after lock_budget(account, scope/goal): no share lock first, nothing to upgrade.
void test('#574 claimed start lock order: no window row lock before lock_budget, the debit is the only window lock', () => {
  const source = readFileSync(new URL('../../src/persistence/telegram-planning-start.ts', import.meta.url), 'utf8');
  const from = source.indexOf('export async function startClaimedPlanningTurn');
  const to = source.indexOf('SELECT v2.start_claimed_turn(', from);
  assert.ok(from >= 0 && to > from);
  const beforeStart = source.slice(from, to).split('\n').filter(line => !line.trim().startsWith('//')).join('\n');
  assert.doesNotMatch(beforeStart, /lock_g2_window|reasoning_windows|FOR SHARE|FOR UPDATE/);
  const sql = readFileSync(new URL('../../migrations/0117_telegram_planning_budget.sql', import.meta.url), 'utf8');
  const body = (name: string) => {
    const start = sql.indexOf(`CREATE FUNCTION v2.${name}(`);
    assert.ok(start >= 0, name);
    return sql.slice(start, sql.indexOf('END $$;', start)).split('\n').filter(line => !line.trim().startsWith('--')).join('\n');
  };
  const reserve = body('reserve_claimed_turn');
  const locked = reserve.indexOf('PERFORM v2.lock_budget(');
  const debit = reserve.indexOf('UPDATE v2.reasoning_windows');
  assert.ok(locked > 0 && debit > locked);
  assert.doesNotMatch(reserve.slice(0, locked), /reasoning_windows|lock_g2_window|FOR SHARE|FOR UPDATE/);
  const start = body('start_claimed_turn');
  assert.doesNotMatch(start.slice(0, start.indexOf('v2.reserve_claimed_turn(')), /reasoning_windows|lock_g2_window|FOR SHARE|FOR UPDATE/);
});

void test('claimed turn schema refuses rebinding, a synthesis request digest and evidence out of snapshot order', () => {
  const turn = buildClaimedTurn({ receipt, claims, facts, slot: 'synthesis', route: productionPlannerRoute,
  context: planningTestTurnContext() });
  const refused = (value: unknown) => assert.equal(ClaimedTurnSchema.safeParse(value).success, false);
  refused({ ...turn, turnId: claimedTurnId(attemptId, criticSlot('8'.repeat(64))) });
  refused({ ...turn, invocation: { ...turn.invocation, invocationId: claimedInvocationId('tgp-attempt-' + '7'.repeat(64), 'synthesis') } });
  refused({ ...turn, requestDigest: '8'.repeat(64) });
  refused({ ...turn, role: 'challenger' });
  refused({ ...turn, evidence: [...turn.evidence].reverse() });
  refused({ ...turn, claim: { ...turn.claim, attemptId: 'tgp-attempt-' + '7'.repeat(64) } });
  refused({ ...turn, slot: 'critique-x' });
});

void test('snapshot target is the signed profile of the bound route; reads must match it exactly', () => {
  const target = snapshotTarget(claims, route);
  assert.deepEqual(target.paths, claims.repositories[0]!.snapshotPaths);
  assert.throws(() => snapshotTarget(claims, { ...route, baseRef: 'develop' }), /wrong_repository/u);
  const bytes = (path: string) => new TextEncoder().encode(`bytes:${path}`);
  const read = { commit, files: target.paths.map(path => ({ path, bytes: bytes(path) })) };
  assert.equal(verifySnapshotRead(target, read), read);
  const mismatch = (value: typeof read) => assert.throws(() => verifySnapshotRead(target, value), /artifact_digest_mismatch/u);
  mismatch({ ...read, commit: 'f'.repeat(64) });
  mismatch({ ...read, commit: 'main' });
  mismatch({ ...read, files: [...read.files].reverse() });
  mismatch({ ...read, files: read.files.slice(1) });
  mismatch({ ...read, files: [...read.files, { path: 'src/extra.ts', bytes: bytes('x') }] });
  mismatch({ ...read, files: read.files.map((file, index) => index ? file : { ...file, bytes: new Uint8Array(256 * 1024 + 1) }) });
});

void test('snapshot artifact: file origin at the pinned commit in the signed Brain, digest of the exact bytes', () => {
  const target = snapshotTarget(claims, route);
  const bytes = new TextEncoder().encode('export {};\n');
  const artifact = snapshotArtifact({ path: { scope: gogo, goalId: facts.goalId }, attemptId, environmentId,
    collectorPrincipalId: 'snapshot-writer', observedAt: '2026-12-25T00:00:00.000Z' }, claims, target, commit,
  { path: target.paths[0]!, bytes }, 'key-1');
  assert.deepEqual(artifact.origin, { kind: 'file', locator: target.paths[0], repositoryId: target.repositoryId,
    installationId: target.installationId, sourceRevision: commit });
  assert.equal(artifact.evidence.brain, claims.providerGrantPolicy.brainId);
  assert.equal(artifact.evidence.ref.digest, sha256(bytes));
  assert.equal(artifact.documents[0]!.document.source.sourceRevision, commit);
  // Another commit of the same path is another evidence ID: a moved branch never overwrites the pin.
  const moved = snapshotArtifact({ path: { scope: gogo, goalId: facts.goalId }, attemptId, environmentId,
    collectorPrincipalId: 'snapshot-writer', observedAt: '2026-12-25T00:00:00.000Z' }, claims, target, 'e'.repeat(40),
  { path: target.paths[0]!, bytes }, 'key-1');
  assert.notEqual(moved.evidence.ref.evidenceId, artifact.evidence.ref.evidenceId);
});

// tgp1b-3c.md Q3: the adapter CAS evaluates the attempt fence from explicit context and writes no session setting; the
// fence body lives in private STABLE helpers no runtime role can call; the worker wrappers keep the session identity.
void test('#574 the adapter dispatch CAS writes no session setting and the fence helpers stay private', async () => {
  const { migrations } = await import('../../src/persistence/postgres.ts');
  const sources = migrations.map(name => readFileSync(new URL(`../../migrations/${name}`, import.meta.url), 'utf8')
    .split('\n').filter(line => !line.trim().startsWith('--')).join('\n'));
  // The definition in force is the last one the registry applies.
  const latest = (name: string) => {
    const pattern = new RegExp(String.raw`CREATE (?:OR REPLACE )?FUNCTION v2\.${name}\(`, 'gu');
    let found: string | undefined;
    for (const sql of sources) {
      for (const match of sql.matchAll(pattern)) found = sql.slice(match.index, sql.indexOf('END $$;', match.index));
    }
    assert.ok(found, name);
    return found;
  };
  // 0124: both entries delegate to one private CAS body (adapter: synthesis/api; supervisor: challenger/claude_cli).
  assert.match(latest('dispatch_claimed_turn'), /RETURN v2\.claimed_dispatch_cas\(target_turn, lease_key, 'synthesis', 'api'\);/);
  assert.match(latest('dispatch_claimed_cli_turn'), /v2\.claimed_dispatch_cas\(target_turn, lease_key, 'challenger', 'claude_cli'\)/);
  const cas = latest('claimed_dispatch_cas');
  assert.doesNotMatch(cas, /set_config|SET LOCAL|v2\.setting\('(?:channel|role|actor|principal|policy)'\)/);
  assert.match(cas, /v2\.telegram_planning_fence_state\(s, env, a, [^;]*st\.actor_id, st\.principal_id, pol\)/);
  assert.match(cas, /IF fence IS DISTINCT FROM 'live'/);
  // tgp1b-revoke-cas-design.md (0128): the live direct-input authorization is rechecked after the route-manifest fence and
  // before the start is marked dispatched; every write to an authorization row takes that key exclusive.
  const fenceAt = cas.indexOf("pg_advisory_xact_lock_shared(hashtextextended('telegram-planning-manifest:'");
  const recheckAt = cas.indexOf('v2.telegram_planning_direct_input_facts(a, want_role) IS NULL');
  const updateAt = cas.indexOf("UPDATE v2.telegram_planning_starts SET dispatch_state = 'dispatched'");
  assert.ok(fenceAt > 0 && fenceAt < recheckAt && recheckAt < updateAt, 'recheck between fence and update');
  assert.match(cas, /'directInputUse', 'destinations', want_role\][\s\S]*IS DISTINCT FROM t\.body#>>'\{tool,destination\}'/);
  const revokeFence = latest('telegram_planning_input_authorization_fence');
  assert.match(revokeFence, /pg_advisory_xact_lock\(hashtextextended\('telegram-planning-manifest:' \|\| NEW\.environment_id \|\| ':' \|\| NEW\.route_id, 0\)\)/);
  assert.match(sources.join('\n'), /CREATE TRIGGER telegram_planning_input_authorization_fence BEFORE UPDATE ON v2\.telegram_planning_input_authorizations/);
  for (const helper of ['telegram_planning_live_state', 'telegram_planning_fence_state']) {
    const body = latest(helper);
    assert.match(body, /LANGUAGE plpgsql STABLE SET search_path/, helper);
    assert.doesNotMatch(body, /SECURITY DEFINER|set_config|v2\.setting\(/, helper);
    const all = sources.join('\n');
    assert.match(all, new RegExp(String.raw`REVOKE ALL ON FUNCTION v2\.${helper}\([^)]*\) FROM PUBLIC;`), helper);
    const grants = [...all.matchAll(new RegExp(String.raw`GRANT EXECUTE ON FUNCTION v2\.${helper}\([^)]*\) TO ([a-z0-9_, ]+);`, 'gu'))]
      .map(match => match[1]);
    assert.deepEqual(grants, ['v2_policy'], helper);
  }
  for (const wrapper of ['telegram_planning_live', 'telegram_planning_fence']) {
    const body = latest(wrapper);
    assert.match(body, /v2\.setting\('channel'\) IS DISTINCT FROM 'worker' OR v2\.setting\('role'\) IS DISTINCT FROM 'service'/, wrapper);
    assert.match(body, /v2\.setting\('actor'\), v2\.setting\('principal'\), v2\.setting\('policy'\)\)/, wrapper);
    assert.doesNotMatch(body, /set_config/, wrapper);
  }
});

// tgp1b-3c-review (0121/0122): EXECUTE in force after the registry, replayed from every GRANT/REVOKE in order. The adapter
// holds only the CAS and its first-hand bind; the verifier holds receipt, recovery, stop proof, reconciliation, alerts,
// queue and adjustment; v2_provision holds none of them. The consumed proof re-checks the exact binding.
void test('#574 trusted claimed-turn definers are split between the adapter and the verifier roles', async () => {
  const { migrations } = await import('../../src/persistence/postgres.ts');
  const holders = new Map<string, Set<string>>();
  for (const name of migrations) {
    const sql = readFileSync(new URL(`../../migrations/${name}`, import.meta.url), 'utf8')
      .split('\n').filter(line => !line.trim().startsWith('--')).join('\n');
    for (const match of sql.matchAll(/\b(GRANT|REVOKE) (?:EXECUTE|ALL) ON FUNCTION ([^;]*?) (TO|FROM) ([A-Za-z0-9_, ]+);/gu)) {
      const roles = match[4]!.split(',').map(role => role.trim());
      for (const fn of match[2]!.matchAll(/v2\.(\w+)\(/gu)) {
        const set = holders.get(fn[1]!) ?? new Set<string>();
        for (const role of roles) { if (match[1] === 'GRANT') set.add(role); else set.delete(role); }
        holders.set(fn[1]!, set);
      }
    }
  }
  const held = (fn: string) => [...holders.get(fn) ?? []].sort();
  for (const fn of ['dispatch_claimed_turn', 'record_telegram_planning_provider_request']) assert.deepEqual(held(fn), ['v2_planner_adapter'], fn);
  for (const fn of ['claimed_provider_request', 'record_telegram_planning_receipt', 'record_telegram_planning_stop_proof',
    'reconcile_claimed_start', 'recover_telegram_planning_provider_request', 'raise_claimed_hold_alerts', 'claimed_reconcile_queue',
    'adjust_claimed_lost_settlement']) {
    assert.deepEqual(held(fn), ['v2_planner_verifier'], fn);
  }
  assert.deepEqual(held('claimed_evidence_valid'), ['v2_policy']);
  // tgp1b-3c.md Q1 (0124): the CLI critic's entry and facts belong to the launcher supervisor; the shared CAS body is private.
  // 0133: its receipt commits only with the sealed critic envelope; the receipt-only writer is held by nobody, and the
  // attester's readback of the envelope is v2_app gated to the critique writer's login inside the definer.
  for (const fn of ['dispatch_claimed_cli_turn', 'record_telegram_planning_cli_observation', 'record_telegram_planning_session_end']) {
    assert.deepEqual(held(fn), ['v2_planner_supervisor'], fn);
  }
  assert.deepEqual(held('record_telegram_planning_cli_receipt'), []);
  assert.deepEqual(held('telegram_planning_critic_observation'), ['v2_app']);
  assert.deepEqual(held('claimed_dispatch_cas'), ['v2_policy']);
  const bootstrap = readFileSync(new URL('../../deploy/g5/bootstrap.sql', import.meta.url), 'utf8');
  // The bootstrap groups end with the planner roles and the artifact key registrar (0130).
  assert.match(bootstrap, /'v2_planner_adapter', 'v2_planner_verifier', 'v2_planner_supervisor',\n {4}'v2_artifact_key_registrar', 'v2_critique_writer'\n {2}\];/u);
});

void test('handoff writer binds the candidate revision as a JSON number', () => {
  const sql = readFileSync(new URL('../../migrations/0125_telegram_planning_handoff.sql', import.meta.url), 'utf8');
  assert.ok(sql.includes("candidate_body->'revision' IS DISTINCT FROM to_jsonb(candidate_rev)"));
});
