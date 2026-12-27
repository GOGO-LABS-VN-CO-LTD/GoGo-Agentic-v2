import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { ClaimedCritiqueAttester } from '../../src/planning/claimed-attester.ts';
import type { ClaimedAttestation } from '../../src/planning/claimed-attester.ts';
import { attestCritique } from '../../src/planning/critique-attestation.ts';
import type { CritiqueEntry } from '../../src/planning/critique-ledger.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { claimedCriticHarness } from './fixtures/claimed-attempt.ts';
import { critiqueObservationTestRing, testCritiqueObservationOpener, testCritiqueObservationSealer } from '../fixtures/critique-observation-double.ts';
import { fixtureBroker } from './pg-fixture.ts';
import { handedOff, twoGoalLane } from './telegram-claimed-races.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;
const state = (code: string) => (error: unknown) => sqlState(error) === code;
const signal = new AbortController().signal;

// TGP-P1b I6 (#574, tgp1b-i6a-decisions.md ruling 4, option C; migration 0131) on real roles. The claimed worker's login
// (v2_app_fixture) cannot call the attested write, assume v2_runtime_admin or v2_critique_writer, take the policy
// mutation fence or insert an Owner answer. The attester's NOINHERIT login (members v2_app, v2_critique_writer) cannot take
// the fence, insert an Owner answer or assume v2_runtime_admin either. Through the trusted boundary (PostgresCritiqueLedger
// on the attester login, writer v2_critique_writer) the claimed critic slots' verdicts commit once; a verdict whose
// reviewer or served model does not match leaves zero attested rows. I6c-2 (0133, tgp1b-obskey-decision.md option 3): the
// worker login reaches neither the supervisor's envelope writer nor the attester's envelope readback; a verdict before
// the schedule, a tampered, rebound or rotated-key envelope, and a slot or request digest that is not the sealed pair all
// park with zero rows; a lost ACK replays the committed verdict. NOT here: the credential-access denial under the actual
// worker OS UID (host step), the attester socket (slice 3).
export async function telegramCritiqueAttesterCase(t: TestContext, db: { admin: ConnectionPool; app: ConnectionPool;
  attester: ConnectionPool; journal: DenialJournal; owner: TenantContext }) {
  const began = performance.now();
  const login = (pool: ConnectionPool, roles: readonly string[], work: (sql: Sql) => Promise<unknown>) =>
    withConnection(pool, client => transaction(client, async sql => {
      for (const role of roles) await sql.query(`SET LOCAL ROLE ${role}`);
      await work(sql);
    }));
  const attest = (sql: Sql) => sql.query(
    'SELECT v2.attest_plan_critique(NULL::text,NULL::text,NULL::text,NULL::text,NULL::text,NULL::jsonb,NULL::jsonb,NULL::text,NULL::jsonb)');
  const fence = (sql: Sql) => sql.query(`SELECT v2.policy_mutation_fence(0, '${'0'.repeat(64)}')`);
  const answer = (sql: Sql) => sql.query('INSERT INTO v2.owner_question_answers SELECT * FROM v2.owner_question_answers WHERE false');
  const assume = (role: string) => (sql: Sql) => sql.query(`SET LOCAL ROLE ${role}`);
  // The worker login.
  for (const work of [attest, fence, answer, assume('v2_runtime_admin'), assume('v2_critique_writer')]) {
    await assert.rejects(login(db.app, [], work), state('42501'));
  }
  // The attester login, as itself, as v2_app and as the narrow writer.
  for (const roles of [[], ['v2_app'], ['v2_critique_writer']] as const) {
    for (const work of [fence, answer, assume('v2_runtime_admin')]) await assert.rejects(login(db.attester, roles, work), state('42501'));
  }
  await assert.rejects(login(db.attester, ['v2_app'], attest), state('42501'));

  // The trusted boundary: one claimed attempt's critic slots attested by the attester login under the narrow writer.
  const { attempt } = await twoGoalLane(db, 'pg-i6c-attester');
  const claimed = await attempt(601);
  const ready = await handedOff(claimed);
  const directory = mkdtempSync(join(tmpdir(), 'tgp-i6c-attester-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const attestor = fixtureBroker(db.attester, db.journal, true);
  const { compose, ledger, attester, criticTurn, ring } = await claimedCriticHarness(claimed, { turns: ready.turns, facts: ready.facts,
    directory, attestor });
  const scope = scopeKey(claimed.goal.scope);
  const verdicts = async () => z.array(z.object({ body: z.unknown() })).parse((await withConnection(db.admin, sql => sql.query(
    `SELECT body FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $2 AND attested AND body->>'kind' = 'verdict'
     ORDER BY entry_id`, [scope, claimed.goal.goalId]))).rows).map(row => row.body as CritiqueEntry);
  assert.deepEqual(await verdicts(), []);

  const attemptId = claimed.claimRef.attemptId;
  const [firstRequest, secondRequest] = ready.requests;
  const [firstDigest, secondDigest] = ready.requestDigests;
  assert.ok(firstRequest && secondRequest && firstDigest && secondDigest);
  const firstTurn = criticTurn(firstDigest);
  const parked = (outcome: ClaimedAttestation, code: RegExp) => {
    assert.equal(outcome.kind, 'parked', JSON.stringify(outcome));
    if (outcome.kind === 'parked') assert.match(outcome.code, code);
  };
  const superuser = (statement: string, values: unknown[] = []) => withConnection(db.admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    return (await sql.query(statement, values)).rowCount ?? 0;
  }));
  const asWorker = (statement: string, values: unknown[]) => claimed.workerBroker.transactions.run(claimed.worker,
    { purpose: 'reason', action: 'read' }, sql => sql.query(statement, values));
  // The worker login: the attester's envelope readback and the supervisor's envelope writer are refused.
  await assert.rejects(asWorker('SELECT v2.telegram_planning_critic_observation($1)', [firstTurn.turnId]),
    (error: unknown) => sqlState(error) === '42501' && error instanceof Error && error.message === 'telegram_planning_critic_observation_attester_only');
  await assert.rejects(login(db.app, [], sql => sql.query(`SELECT v2.record_telegram_planning_cli_observation($1, $2, '{}'::jsonb, '{}'::jsonb)`,
    [firstTurn.turnId, '00000000-0000-4000-8000-000000000001'])), state('42501'));
  // A verdict before the schedule (tgp1b-i6c2-schedule.md): parked, nothing written.
  parked(await attester.verdict(claimed.worker, attemptId, firstRequest.slot, firstDigest), /^critique_schedule_required$/u);
  // The first slot runs to `observed` (status only); the attester then writes the schedule.
  assert.deepEqual(await compose(ready.requestDigests, ready.challenger).dispatch.run(claimed.worker, firstRequest, signal), { kind: 'observed' });
  assert.equal((await attester.schedule(claimed.worker, attemptId)).kind, 'attested');
  const durable = z.object({ observation: z.strictObject({ version: z.literal(1), keyId: z.string(), digest: z.string(), ciphertext: z.string() }),
    session_id: z.string(), invocation_id: z.string() }).parse((await withConnection(db.admin, sql => sql.query(`SELECT st.observation,
      c.session_id::text AS session_id, st.invocation_id FROM v2.telegram_planning_starts st JOIN v2.telegram_planning_cli_sessions c
      ON (c.scope_id, c.turn_id, c.lease_id) = (st.scope_id, st.turn_id, st.lease_id) WHERE st.scope_id = $1 AND st.turn_id = $2`,
  [scope, firstTurn.turnId]))).rows[0]);
  const stored = durable.observation;
  const setObservation = async (value: unknown) => assert.equal(await superuser(`UPDATE v2.telegram_planning_starts SET observation = $3::jsonb
    WHERE scope_id = $1 AND turn_id = $2`, [scope, firstTurn.turnId, JSON.stringify(value)]), 1);
  const facts = { environment: claimed.binding.environmentId, scope: claimed.claims.scope, attemptId, turnId: firstTurn.turnId,
    slot: firstTurn.slot, requestDigest: firstDigest, invocationId: durable.invocation_id, sessionId: durable.session_id };
  const { observation } = await testCritiqueObservationOpener(ring, facts.environment, facts.scope).open(stored, facts);
  const sealer = testCritiqueObservationSealer(ring, 'critique-observation-test-v1', facts.environment, facts.scope);
  const flipped = Buffer.from(stored.ciphertext, 'base64');
  flipped[20] = flipped[20]! ^ 1;
  // Tampered at rest, each restored before the next: a flipped ciphertext byte, a digest the receipt does not bind, a key
  // version no longer held, a validly sealed box bound to another session (same observation and digest).
  for (const [value, code] of [
    [{ ...stored, ciphertext: flipped.toString('base64') }, /^critique_observation_unopened$/u],
    [{ ...stored, digest: 'd'.repeat(64) }, /^claimed_critic_observation_missing$/u],
    [{ ...stored, keyId: 'critique-observation-test-v2' }, /^critique_observation_key_missing$/u],
    [await sealer.seal({ ...facts, sessionId: '00000000-0000-4000-8000-0000000000ee' }, observation), /^critique_observation_binding$/u],
  ] as const) {
    await setObservation(value);
    parked(await attester.verdict(claimed.worker, attemptId, firstRequest.slot, firstDigest), code);
    await setObservation(stored);
    assert.deepEqual(await verdicts(), []);
  }
  // A rotated attester keyring that no longer holds the envelope's key ID parks; the worker is never asked to redispatch.
  parked(await new ClaimedCritiqueAttester(ledger, () => claimed.binding, testCritiqueObservationOpener(critiqueObservationTestRing({}),
    facts.environment, facts.scope)).verdict(claimed.worker, attemptId, firstRequest.slot, firstDigest), /^critique_observation_key_missing$/u);
  // The slot and request digest must be the sealed pair; a sealed request whose slot never ran has no observation.
  parked(await attester.verdict(claimed.worker, attemptId, secondRequest.slot, firstDigest), /^claimed_attester_requests$/u);
  parked(await attester.verdict(claimed.worker, attemptId, firstRequest.slot, 'f'.repeat(64)), /^claimed_critique_request$/u);
  parked(await attester.verdict(claimed.worker, attemptId, secondRequest.slot, secondDigest),
    /^claimed_(attester_critic_turn|critic_observation_missing)$/u);
  assert.deepEqual(await verdicts(), []);
  // The sealed pair over the untouched envelope: attested; the retry after a lost ACK answers the same entry.
  const attested = await attester.verdict(claimed.worker, attemptId, firstRequest.slot, firstDigest);
  assert.equal(attested.kind, 'attested', JSON.stringify(attested));
  assert.deepEqual(await attester.verdict(claimed.worker, attemptId, firstRequest.slot, firstDigest), attested);
  assert.equal((await verdicts()).length, 1);

  const review = () => compose(ready.requestDigests, ready.challenger).critic.review(claimed.worker, ready.candidate, ready.critique, signal);
  const reviewed = await review();
  assert.deepEqual([reviewed.kind, 'ready' in reviewed && reviewed.ready], ['reviewed', true], JSON.stringify(reviewed));
  const committed = await verdicts();
  assert.equal(committed.length, ready.requestDigests.length);
  // A replay of the review commits nothing new.
  await review();
  assert.deepEqual(await verdicts(), committed);

  // A verdict whose reviewer or served model differs from the worker's verified critique, even with a process proof,
  // is refused before the narrow write: zero new attested rows.
  const first = committed[0]!;
  assert.equal(first.kind, 'verdict');
  if (first.kind !== 'verdict') throw new Error('unreachable');
  const plan = ready.candidate.plan;
  const reviewer = { ...first.critique.reviewer, actorId: `${first.critique.reviewer.actorId}-other` };
  const servedModel = { ...first.critique.servedModel, model: `${first.critique.servedModel.model}-other` };
  for (const bad of [{ ...first, sessionId: 'session-reviewer', critique: { ...first.critique, reviewer } },
    { ...first, sessionId: 'session-served', critique: { ...first.critique, servedModel } }]) {
    const entry: CritiqueEntry = bad;
    await assert.rejects(ledger.append(claimed.worker, plan, entry, attestCritique(claimed.worker, plan, entry)),
      (error: unknown) => error instanceof Error && error.message === 'critique_attestation_binding_mismatch');
  }
  assert.deepEqual(await verdicts(), committed);
  t.diagnostic(JSON.stringify({ case: 'tgp-i6c-critique-attester', durationMs: Math.round(performance.now() - began) }));
}
