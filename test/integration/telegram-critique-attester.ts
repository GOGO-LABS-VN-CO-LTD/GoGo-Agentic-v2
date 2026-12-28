import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { connect } from 'node:tls';
import { z } from 'zod';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { ClaimedCritiqueAttester } from '../../src/planning/claimed-attester.ts';
import type { ClaimedAttestation } from '../../src/planning/claimed-attester.ts';
import { attestCritique } from '../../src/planning/critique-attestation.ts';
import type { CritiqueEntry } from '../../src/planning/critique-ledger.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import { fileCliJournal } from '../../deploy/g5/host/g5-cli-supervisor.ts';
import { listenPlannerAdapter } from '../../deploy/g5/host/g5-planner-adapter.ts';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { ClaimedCliDispatch } from '../../src/persistence/telegram-planning-trusted.ts';
import type { CliJournal, CliSpawn } from '../../src/persistence/telegram-planning-trusted.ts';
import type { ClaimedTurn } from '../../src/persistence/telegram-planning-turns.ts';
import type { CritiqueRequest } from '../../src/planning/critique.ts';
import { createPlannerDispatchClient } from '../../src/reasoning/planner-ipc-client.ts';
import type { ClaimedAttempt } from './fixtures/claimed-attempt.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import { listenCritiqueAttester, startCritiqueAttester } from '../../deploy/g5/host/g5-critique-attester.ts';
import { createCritiqueAttesterClient } from '../../src/reasoning/critique-attester-client.ts';
import { frame, frameBody, readFrame, socketCall, statusCodes } from '../../src/brain/broker-ipc-wire.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { claimedCriticHarness, claimedStepFixture } from './fixtures/claimed-attempt.ts';
import { critiqueObservationTestRing, testCritiqueObservationOpener, testCritiqueObservationSealer } from '../fixtures/critique-observation-double.ts';
import { fixtureBroker, fixtureDeployment } from './pg-fixture.ts';
import { testCritiqueObservationKey, testSealedBoxCodec } from '../fixtures/sealed-box-test-codec.ts';
import { critiqueObservationPublicKey, sealedBoxCritiqueObservationSealer } from '../../src/planning/critique-observation-box.ts';
import { handedOff, twoGoalLane } from './telegram-claimed-races.ts';
import { claimedCritiqueStep } from '../../src/reasoning/claimed-step.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;
const state = (code: string) => (error: unknown) => sqlState(error) === code;
const attesterOnly = (error: unknown) => sqlState(error) === '42501' && error instanceof Error
  && error.message === 'telegram_planning_critic_observation_attester_only';
// `g5Worker`: a pool on the G5 worker login shaped as deploy/g5/bootstrap.sql provisions it (g5_exec_app: LOGIN INHERIT,
// member of v2_app only).
type CaseDb = { admin: ConnectionPool; app: ConnectionPool; attester: ConnectionPool; g5Worker: ConnectionPool; journal: DenialJournal;
  owner: TenantContext };
const signal = new AbortController().signal;
type Harness = Awaited<ReturnType<typeof claimedCriticHarness>>;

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
export async function telegramCritiqueAttesterCase(t: TestContext, db: CaseDb) {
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
  const harness = await claimedCriticHarness(claimed, { turns: ready.turns, facts: ready.facts, directory, attestor });
  const { compose, ledger, attester, criticTurn, ring, spawn, sealer: harnessSealer, manifestId } = harness;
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
  // TGP-P1b I6c slice 3 (tgp1b-i6c-design.md §1): the attester service on its real socket, running the attester core on
  // its own login for its one commissioned worker; the worker's client sends lookup keys only. Every verdict row below
  // goes through it, except the rotated-keyring row (a second core). `loseAck` names a slot: its verdict commits, then the
  // service drops the answer once.
  const socketDirectory = mkdtempSync('/tmp/v2-attester-');
  t.after(() => rmSync(socketDirectory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(socketDirectory);
  const socketPath = join(socketDirectory, 'rpc.sock');
  let loseAck: string | undefined;
  const service = await listenCritiqueAttester({ ...certs.trust, ...certs.broker, workerUri: 'urn:gogo:worker', path: socketPath },
    () => Promise.resolve(claimed.worker), { schedule: (context, attempt) => attester.schedule(context, attempt),
      async verdict(context, attempt, slot, request) {
        const answered = await attester.verdict(context, attempt, slot, request);
        if (loseAck === slot) { loseAck = undefined; throw new Error('attester_ack_lost'); }
        return answered;
      } });
  t.after(() => service.close());
  const attesterPin = { ...certs.trust, ...certs.worker, attesterUri: 'urn:gogo:broker', path: socketPath };
  const socketAttester = createCritiqueAttesterClient(attesterPin, claimed.worker);
  const entries = async () => z.coerce.number().parse((await withConnection(db.admin, sql => sql.query(`SELECT count(*) AS n
    FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $2`, [scope, claimed.goal.goalId]))).rows[0]?.n);
  // A raw frame from the worker's identity, as the service reads it.
  const rawFrame = async (body: string) => {
    const socket = connect({ ca: certs.trust.ca, cert: certs.worker.cert, key: certs.worker.key, path: socketPath, rejectUnauthorized: true,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', checkServerIdentity: () => undefined });
    try {
      const call = socketCall(socket, AbortSignal.timeout(10_000));
      await once(socket, 'secureConnect');
      const request = frame(1 + Buffer.byteLength(body));
      frameBody(request)[0] = 1;
      frameBody(request).write(body, 1, 'utf8');
      const response = readFrame(socket, call, 1, 1024);
      socket.write(request);
      return statusCodes[(await response)[0]!];
    } finally { socket.destroy(); }
  };
  // The worker login: the attester's envelope readback and the supervisor's envelope writer are refused.
  await assert.rejects(asWorker('SELECT v2.telegram_planning_critic_observation($1)', [firstTurn.turnId]),
    (error: unknown) => sqlState(error) === '42501' && error instanceof Error && error.message === 'telegram_planning_critic_observation_attester_only');
  await assert.rejects(login(db.app, [], sql => sql.query(`SELECT v2.record_telegram_planning_cli_observation($1, $2, '{}'::jsonb, '{}'::jsonb)`,
    [firstTurn.turnId, '00000000-0000-4000-8000-000000000001'])), state('42501'));
  // A verdict before the schedule (tgp1b-i6c2-schedule.md): parked, nothing written.
  parked(await socketAttester.verdict(claimed.worker, attemptId, firstRequest.slot, firstDigest), /^critique_schedule_required$/u);
  // The first slot runs to `observed` (status only); the attester then writes the schedule.
  assert.deepEqual(await compose(ready.requestDigests, ready.challenger).dispatch.run(claimed.worker, firstRequest, signal), { kind: 'observed' });
  assert.equal((await socketAttester.schedule(claimed.worker, attemptId)).kind, 'attested');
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
    parked(await socketAttester.verdict(claimed.worker, attemptId, firstRequest.slot, firstDigest), code);
    await setObservation(stored);
    assert.deepEqual(await verdicts(), []);
  }
  // A rotated attester keyring that no longer holds the envelope's key ID parks; the worker is never asked to redispatch.
  parked(await new ClaimedCritiqueAttester(ledger, () => claimed.binding, testCritiqueObservationOpener(critiqueObservationTestRing({}),
    facts.environment, facts.scope)).verdict(claimed.worker, attemptId, firstRequest.slot, firstDigest), /^critique_observation_key_missing$/u);
  // The slot and request digest must be the sealed pair; a sealed request whose slot never ran has no observation.
  parked(await socketAttester.verdict(claimed.worker, attemptId, secondRequest.slot, firstDigest), /^claimed_attester_requests$/u);
  parked(await socketAttester.verdict(claimed.worker, attemptId, firstRequest.slot, 'f'.repeat(64)), /^claimed_critique_request$/u);
  parked(await socketAttester.verdict(claimed.worker, attemptId, secondRequest.slot, secondDigest),
    /^claimed_(attester_critic_turn|critic_observation_missing)$/u);
  assert.deepEqual(await verdicts(), []);
  // The sealed pair over the untouched envelope: attested; the retry after a lost ACK answers the same entry.
  const attested = await socketAttester.verdict(claimed.worker, attemptId, firstRequest.slot, firstDigest);
  assert.equal(attested.kind, 'attested', JSON.stringify(attested));
  assert.deepEqual(await socketAttester.verdict(claimed.worker, attemptId, firstRequest.slot, firstDigest), attested);
  assert.equal((await verdicts()).length, 1);
  // A verdict or proof smuggled into the request is denied by the service before the core runs: no new row.
  const keyed = { version: 1, op: 'attestClaimedCritique', attemptId, slot: secondRequest.slot, requestDigest: secondDigest };
  const rowsBefore = await entries();
  assert.equal(await rawFrame(JSON.stringify({ ...keyed, verdict: { kind: 'verdict', slot: secondRequest.slot, entry: attested } })), 'denied');
  assert.equal(await rawFrame(JSON.stringify({ ...keyed, proof: { sessionId: durable.session_id } })), 'denied');
  assert.equal(await entries(), rowsBefore);

  // tgp1b-slice2-rulings.md point 2, on this settled turn over real logins: EXECUTE stays granted to v2_app and the
  // definer admits only a session login that is a member (directly or not) of v2_critique_writer. The attester login
  // under v2_app reads; the worker fixture login and the G5 worker login (bootstrap.sql `g5_exec_app`, INHERIT, member of
  // v2_app only) are refused by the guard, and neither can assume the writer. No other non-superuser login is a member.
  const readback = (sql: Sql) => sql.query('SELECT v2.telegram_planning_critic_observation($1) AS o', [firstTurn.turnId]);
  const read = z.object({ sessionId: z.string(), envelope: z.unknown(), receiptDigest: z.string() }).parse((await attestor.run(
    claimed.worker, { purpose: 'command', action: 'read', recoveryShared: true }, readback)).rows[0]?.o);
  assert.deepEqual([read.sessionId, read.envelope, read.receiptDigest], [durable.session_id, stored, stored.digest]);
  await assert.rejects(claimed.workerBroker.transactions.run(claimed.worker, { purpose: 'reason', action: 'read' }, readback), attesterOnly);
  for (const [pool, user] of [[db.app, 'v2_app_fixture'], [db.g5Worker, 'g5_exec_app']] as const) {
    const who = z.object({ login: z.string(), app: z.boolean(), writer: z.boolean() }).parse((await withConnection(pool, sql => sql.query(
      `SELECT session_user AS login, pg_has_role(session_user, 'v2_app', 'MEMBER') AS app,
        pg_has_role(session_user, 'v2_critique_writer', 'MEMBER') AS writer`))).rows[0]);
    assert.deepEqual(who, { login: user, app: true, writer: false });
    await assert.rejects(login(pool, [], readback), attesterOnly, user);
    await assert.rejects(login(pool, ['v2_app'], readback), attesterOnly, user);
    await assert.rejects(login(pool, [], assume('v2_critique_writer')), state('42501'), user);
  }
  assert.deepEqual((await withConnection(db.admin, sql => sql.query(`SELECT rolname FROM pg_roles WHERE rolcanlogin AND NOT rolsuper
    AND pg_has_role(oid, 'v2_critique_writer', 'MEMBER') ORDER BY rolname`))).rows, [{ rolname: 'v2_critique_attester_fixture' }]);
  // The deployed role map: the G5 worker login is a member of v2_app only; the writer is granted to the attester login alone.
  const bootstrapSql = readFileSync(new URL('../../deploy/g5/bootstrap.sql', import.meta.url), 'utf8');
  assert.match(bootstrapSql, /"g5_exec_app":\["v2_app"\]/u);
  assert.deepEqual(bootstrapSql.split('\n').filter(line => line.includes('v2_critique_writer')).map(line => line.trim()),
    ["'v2_artifact_key_registrar', 'v2_critique_writer'",
      `THEN '{"g5_critique_attester":["v2_app","v2_critique_writer"]}'::jsonb ELSE '{}'::jsonb END;`]);

  await socketJournalCases({ db, claimed, compose, attester, spawn, sealer: harnessSealer, ring, manifestId, directory,
    challenger: ready.challenger, sealed: ready.requestDigests, crash: ready.requests[1]!, lost: ready.requests[2]!, verdicts });

  // Over the socket: the schedule answers the committed entry; a foreign client identity is dropped; an unknown attempt,
  // a slot already attested under another digest, and a slot that is not the sealed request's park with exact codes.
  const entriesBefore = await entries();
  assert.deepEqual(await socketAttester.schedule(claimed.worker, attemptId), await attester.schedule(claimed.worker, attemptId));
  const [, , , fourthRequest] = ready.requests;
  const fourthDigest = ready.requestDigests[3];
  assert.ok(fourthRequest && fourthDigest);
  await assert.rejects(createCritiqueAttesterClient({ ...attesterPin, ...certs.wrongSan }, claimed.worker)
    .verdict(claimed.worker, attemptId, fourthRequest.slot, fourthDigest));
  parked(await socketAttester.verdict(claimed.worker, `tgp-attempt-${'0'.repeat(64)}`, fourthRequest.slot, fourthDigest),
    /^claimed_attester_attempt$/u);
  parked(await socketAttester.verdict(claimed.worker, attemptId, firstRequest.slot, fourthDigest), /^claimed_attester_verdict_conflict$/u);
  parked(await socketAttester.verdict(claimed.worker, attemptId, fourthRequest.slot, firstDigest), /^claimed_attester_requests$/u);
  assert.deepEqual(await compose(ready.requestDigests, ready.challenger).dispatch.run(claimed.worker, fourthRequest, signal), { kind: 'observed' });
  // The Owner's direct-input authorization revoked before the append: the attester's recheck of the schedule evidence on
  // the attested transaction parks it (0132), nothing is written; the restore reads again.
  const authorizationId = claimed.claims.directInputUse?.authorizationId;
  assert.ok(authorizationId);
  const setRevoked = (expression: string) => superuser(`UPDATE v2.telegram_planning_input_authorizations SET revoked_at = ${expression}
    WHERE scope_id = $1 AND authorization_id = $2`, [scope, authorizationId]);
  assert.equal(await setRevoked('now()'), 1);
  parked(await socketAttester.verdict(claimed.worker, attemptId, fourthRequest.slot, fourthDigest), /^claimed_schedule_direct_input$/u);
  assert.equal(await setRevoked('NULL'), 1);
  // The attempt's export grant expired before the append: the live fence parks it. The expiry is restored from its text.
  const exportGrant = z.string().parse((await withConnection(db.admin, sql => sql.query(`SELECT grant_id
    FROM v2.telegram_planning_attempt_grants WHERE scope_id = $1 AND attempt_id = $2 AND binding = 'caller_evidence_export'`,
  [scope, attemptId]))).rows[0]?.grant_id);
  const grantTables = ['grants', 'telegram_planning_attempt_grants'] as const;
  const storedExpiry = new Map<string, string>();
  for (const table of grantTables) {
    storedExpiry.set(table, z.string().parse((await withConnection(db.admin, sql => sql.query(
      `SELECT expires_at::text AS at FROM v2.${table} WHERE scope_id = $1 AND grant_id = $2`, [scope, exportGrant]))).rows[0]?.at));
    assert.equal(await superuser(`UPDATE v2.${table} SET expires_at = issued_at + interval '1 millisecond' WHERE scope_id = $1 AND grant_id = $2`,
      [scope, exportGrant]), 1, table);
  }
  parked(await socketAttester.verdict(claimed.worker, attemptId, fourthRequest.slot, fourthDigest), /^planning_grant_expired$/u);
  for (const table of grantTables) {
    assert.equal(await superuser(`UPDATE v2.${table} SET expires_at = $3::timestamptz WHERE scope_id = $1 AND grant_id = $2`,
      [scope, exportGrant, storedExpiry.get(table)]), 1, table);
  }
  assert.equal(await entries(), entriesBefore);
  // I6c-3 step 2: the production module's critique step over the socket (a fresh worker): the fourth verdict commits and
  // its ACK is lost; the module replays the identical call once (a transport failure) and the attester answers the
  // committed entry. One new row, the same entry digest as the attester core's own replay; reviewed, status only.
  const review = () => compose(ready.requestDigests, ready.challenger, undefined, undefined, socketAttester).critic.review(claimed.worker,
    ready.candidate, ready.critique, signal);
  loseAck = fourthRequest.slot;
  const stepped = await claimedCritiqueStep(claimedStepFixture(claimed, ready.observationKey, { ...harness, attester: socketAttester }),
    claimed.create, ready.sealed);
  assert.deepEqual(stepped, { kind: 'reviewed' });
  assert.equal(loseAck, undefined, 'the ACK was lost once');
  assert.equal(await entries(), entriesBefore + 1);
  const fourth = await socketAttester.verdict(claimed.worker, attemptId, fourthRequest.slot, fourthDigest);
  assert.equal(fourth.kind, 'attested', JSON.stringify(fourth));
  assert.deepEqual(await attester.verdict(claimed.worker, attemptId, fourthRequest.slot, fourthDigest), fourth);
  assert.equal(await entries(), entriesBefore + 1);
  // The raw ClaimedCritic once every verdict is committed: it skips slots whose verdict the ledger already holds
  // (claimed-critique.ts review), so the armed lost ACK is never reached and the review resolves from the committed
  // verdicts. No new entry.
  loseAck = fourthRequest.slot;
  const reviewed = await review();
  assert.deepEqual([reviewed.kind, 'ready' in reviewed && reviewed.ready], ['reviewed', true], JSON.stringify(reviewed));
  assert.equal(loseAck, fourthRequest.slot, 'no verdict call for a committed slot');
  loseAck = undefined;
  assert.equal(await entries(), entriesBefore + 1);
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

  // I6d slice 4 (tgp1b-i6d-design.md row 4; review F-02): the commissioned attester, `startCritiqueAttester` on the
  // attester login, writes Goal 602's first schedule and first verdict. That attempt's supervisor seals with the slice-3
  // sealed-box sealer (test codec) under the key version the commissioned opener holds. The worker is resolved on every
  // call from its commissioned identity (the lane's `planning-worker`, telegram-planning-lane.ts) through PrincipalBroker
  // under v2_app. Replays answer the same receipts with no new rows. Review F-01: the worker's membership revoked between
  // calls parks with `claimed_attester_worker` and zero rows; restored, the verdict commits once.
  const observationVersion = testCritiqueObservationKey('critique-observation-v1', claimed.binding.environmentId, claimed.claims.scope);
  const second = await attempt(602);
  const secondReady = await handedOff(second);
  const secondDirectory = mkdtempSync(join(tmpdir(), 'tgp-i6d-attester-'));
  t.after(() => rmSync(secondDirectory, { recursive: true, force: true }));
  const secondHarness = await claimedCriticHarness(second, { turns: secondReady.turns, facts: secondReady.facts, directory: secondDirectory,
    attestor, sealers: [sealedBoxCritiqueObservationSealer(testSealedBoxCodec, critiqueObservationPublicKey(observationVersion))] });
  const commissionedSocket = join(socketDirectory, 'commissioned.sock');
  const commissioned = await startCritiqueAttester({ pin: { ...certs.trust, ...certs.broker, workerUri: 'urn:gogo:worker',
    path: commissionedSocket }, pool: db.attester, denials: db.journal, deployment: fixtureDeployment, scope: second.goal.scope,
  worker: { externalId: 'planning-worker' }, binding: () => second.binding, codec: testSealedBoxCodec, observationKeys: [observationVersion] });
  t.after(() => commissioned.close());
  const commissionedAttester = createCritiqueAttesterClient({ ...attesterPin, path: commissionedSocket }, second.worker);
  const secondEntries = async () => z.coerce.number().parse((await withConnection(db.admin, sql => sql.query(`SELECT count(*) AS n
    FROM v2.plan_critique_entries WHERE scope_id = $1 AND goal_id = $2`, [scopeKey(second.goal.scope), second.goal.goalId]))).rows[0]?.n);
  const secondAttempt = second.claimRef.attemptId;
  const [oneRequest, twoRequest] = secondReady.requests;
  const [oneDigest, twoDigest] = secondReady.requestDigests;
  assert.ok(oneRequest && twoRequest && oneDigest && twoDigest);
  const runSlot = async (request: CritiqueRequest) => assert.deepEqual(await secondHarness.compose(secondReady.requestDigests,
    secondReady.challenger).dispatch.run(second.worker, request, signal), { kind: 'observed' });
  assert.equal(await secondEntries(), 0);
  await runSlot(oneRequest);
  const commissionedSchedule = await commissionedAttester.schedule(second.worker, secondAttempt);
  assert.equal(commissionedSchedule.kind, 'attested', JSON.stringify(commissionedSchedule));
  assert.equal(await secondEntries(), 1);
  const commissionedVerdict = await commissionedAttester.verdict(second.worker, secondAttempt, oneRequest.slot, oneDigest);
  assert.equal(commissionedVerdict.kind, 'attested', JSON.stringify(commissionedVerdict));
  assert.equal(await secondEntries(), 2);
  assert.deepEqual(await commissionedAttester.schedule(second.worker, secondAttempt), commissionedSchedule);
  assert.deepEqual(await commissionedAttester.verdict(second.worker, secondAttempt, oneRequest.slot, oneDigest), commissionedVerdict);
  assert.equal(await secondEntries(), 2);
  await runSlot(twoRequest);
  const setMember = (active: boolean) => superuser('UPDATE v2.memberships SET active = $3 WHERE scope_id = $1 AND principal_id = $2',
    [scopeKey(second.goal.scope), second.worker.principal.subject.principalId, active]);
  assert.equal(await setMember(false), 1);
  try {
    parked(await commissionedAttester.verdict(second.worker, secondAttempt, twoRequest.slot, twoDigest), /^claimed_attester_worker$/u);
    parked(await commissionedAttester.schedule(second.worker, secondAttempt), /^claimed_attester_worker$/u);
    assert.equal(await secondEntries(), 2);
  } finally { assert.equal(await setMember(true), 1); }
  const lateVerdict = await commissionedAttester.verdict(second.worker, secondAttempt, twoRequest.slot, twoDigest);
  assert.equal(lateVerdict.kind, 'attested', JSON.stringify(lateVerdict));
  assert.deepEqual(await commissionedAttester.verdict(second.worker, secondAttempt, twoRequest.slot, twoDigest), lateVerdict);
  assert.equal(await secondEntries(), 3);
  t.diagnostic(JSON.stringify({ case: 'tgp-i6c-critique-attester', durationMs: Math.round(performance.now() - began) }));
}

// tgp1b-slice2-rulings.md point 1, over the real mTLS socket and PostgreSQL. The critic's reply never reaches the
// supervisor's disk: the fsynced temporary file just before its rename, and the exit record after the rename (before
// any database write), are read under the supervisor's UID (this process) and hold neither the reply's bytes nor any
// review field. (a) The supervisor crashes after the journal and before the PG commit: point 3 first (a settlement with
// no outcome, or a JSON-null outcome, raises 22023 and writes no receipt or observation); then a restart holding only
// key v2, whose sealer fails if called, commits exactly the journaled v1 envelope; the worker's retry settles from the
// receipt and the attester writes one verdict. (b) The ACK is lost after the commit (the record's removal fails): the
// same restart replays the record against the committed rows; the retry settles from the receipt. Each: one physical
// start, one settlement, one verdict, and no ACK carries the reply.
async function socketJournalCases(input: { db: CaseDb; claimed: ClaimedAttempt; compose: Harness['compose']; attester: Harness['attester'];
  spawn: Harness['spawn']; sealer: Harness['sealer']; ring: Harness['ring']; manifestId: string; directory: string; challenger: Parameters<Harness['compose']>[1];
  sealed: readonly string[]; crash: CritiqueRequest; lost: CritiqueRequest; verdicts: () => Promise<CritiqueEntry[]> }) {
  const { db, claimed, attester, sealer, manifestId } = input;
  const scope = scopeKey(claimed.goal.scope);
  const environmentId = claimed.binding.environmentId;
  const attemptId = claimed.claimRef.attemptId;
  const leaks = (text: string) => text.includes('"verdict"') || text.includes('"reviews"') || text.includes('"citations"');
  const exits = join(input.directory, 'socket-exits');
  const temporaries: string[] = [];
  const records: string[] = [];
  const files = await fileCliJournal(exits, { beforeRename: async temporary => { temporaries.push(await readFile(temporary, 'utf8')); } });
  let crash = false;
  const journal: CliJournal = { ...files, async write(record) {
    await files.write(record);
    for (const name of (await readdir(exits)).filter(entry => entry.endsWith('.json'))) records.push(await readFile(join(exits, name), 'utf8'));
    if (crash) throw new Error('supervisor_crashed');
  } };
  const spawned: string[] = [];
  const spawn: CliSpawn = run => { spawned.push(run.sessionId); return input.spawn(run); };
  let current = new ClaimedCliDispatch(db.admin, environmentId, manifestId, spawn, journal, [sealer]);
  const socketDirectory = mkdtempSync(join(tmpdir(), 'tgp-attester-sock-'));
  const certs = brokerFixtureCertificates(socketDirectory);
  const path = join(socketDirectory, 'rpc.sock');
  const acks: string[] = [];
  const served: Promise<unknown>[] = [];
  const server = await listenPlannerAdapter({ ...certs.trust, ...certs.broker, workerUri: 'urn:gogo:worker', path }, {
    dispatch: (turn: ClaimedTurn, leaseId: string, prompt: string) => {
      const run = current.dispatch(turn, leaseId, prompt).then(outcome => { acks.push(JSON.stringify(outcome)); return outcome; });
      served.push(run.catch(() => undefined));
      return run;
    } });
  try {
    const client = createPlannerDispatchClient({ ...certs.trust, ...certs.worker, adapterUri: 'urn:gogo:broker', path });
    const run = (request: CritiqueRequest, stop = signal) => input.compose(input.sealed, input.challenger, undefined, client)
      .dispatch.run(claimed.worker, request, stop);
    const one = async (statement: string, values: unknown[]) => (await withConnection(db.admin, sql => sql.query(statement, values))).rows[0];
    const turnOf = async (request: CritiqueRequest) => z.object({ turn_id: z.string(), invocation_id: z.string() }).parse(await one(
      `SELECT turn_id, invocation_id FROM v2.telegram_planning_turns WHERE scope_id = $1 AND slot = $2`, [scope, `critique-${canonicalDigest(request)}`]));
    const counts = async (request: CritiqueRequest) => {
      const { turn_id, invocation_id } = await turnOf(request);
      return z.object({ sessions: z.int(), receipts: z.int(), observations: z.int(), settlements: z.int() }).parse(await one(`SELECT
        (SELECT count(*)::int FROM v2.telegram_planning_cli_sessions WHERE scope_id = $1 AND turn_id = $2 AND launched_at IS NOT NULL) AS sessions,
        (SELECT count(*)::int FROM v2.telegram_planning_receipts WHERE scope_id = $1 AND turn_id = $2) AS receipts,
        (SELECT count(*)::int FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = $2 AND observation IS NOT NULL) AS observations,
        (SELECT count(*)::int FROM v2.usage_ledger WHERE scope_id = $1 AND invocation_id = $3 AND kind = 'settlement') AS settlements`,
      [scope, turn_id, invocation_id]));
    };
    const slotVerdicts = async (request: CritiqueRequest) => (await input.verdicts())
      .filter(entry => entry.kind === 'verdict' && entry.requestDigest === canonicalDigest(request)).length;
    const noLeak = () => {
      assert.ok(temporaries.length > 0 && records.length > 0, 'the journal checks ran');
      for (const text of [...temporaries, ...records, ...acks]) assert.equal(leaks(text), false, text.slice(0, 200));
    };

    // (a) Crash after the journal fsync, before the PG commit.
    crash = true;
    await assert.rejects(run(input.crash));
    crash = false;
    await Promise.all(served);
    noLeak();
    assert.equal(spawned.length, 1);
    assert.deepEqual(await counts(input.crash), { sessions: 1, receipts: 0, observations: 0, settlements: 0 });
    const [saved] = await files.list();
    const record = z.object({ sessionId: z.string(), turn: z.object({ turnId: z.string() }), observed: z.object({
      envelope: z.strictObject({ version: z.literal(1), keyId: z.string(), digest: z.string(), ciphertext: z.string() }),
      settlement: z.record(z.string(), z.unknown()) }) }).parse(saved);
    // The reply really is in the sealed observation: the leak check would see its bytes.
    const opened = await testCritiqueObservationOpener(input.ring, environmentId, claimed.claims.scope)
      .open(record.observed.envelope, { environment: environmentId, scope: claimed.claims.scope, attemptId, turnId: record.turn.turnId,
        slot: `critique-${canonicalDigest(input.crash)}`, requestDigest: canonicalDigest(input.crash),
        invocationId: (await turnOf(input.crash)).invocation_id, sessionId: record.sessionId });
    assert.equal(leaks(JSON.stringify(opened.observation)), true);
    // Point 3 (0133): a settlement whose outcome is missing or JSON null raises 22023 and writes nothing.
    const supervisorCall = (settlementBody: object) => withConnection(db.admin, client => transaction(client, async sql => {
      const [kind, root, workspace, product] = scopeParts(claimed.goal.scope);
      await sql.query('SET LOCAL ROLE v2_planner_supervisor');
      await sql.query(`SELECT set_config('v2.root_kind', $1, true), set_config('v2.root_id', $2, true), set_config('v2.workspace', $3, true),
        set_config('v2.product', $4, true), set_config('v2.environment', $5, true)`, [kind, root, workspace, product, environmentId]);
      return sql.query('SELECT v2.record_telegram_planning_cli_observation($1,$2,$3::jsonb,$4::jsonb) AS ok',
        [record.turn.turnId, record.sessionId, JSON.stringify(record.observed.envelope), JSON.stringify(settlementBody)]);
    }));
    const withoutOutcome = Object.fromEntries(Object.entries(record.observed.settlement).filter(([key]) => key !== 'outcome'));
    for (const body of [withoutOutcome, { ...withoutOutcome, outcome: null }]) {
      await assert.rejects(supervisorCall(body), (error: unknown) => sqlState(error) === '22023' && error instanceof Error
        && error.message === 'telegram_planning_receipt_invalid', JSON.stringify(body.outcome ?? 'missing'));
      assert.deepEqual(await counts(input.crash), { sessions: 1, receipts: 0, observations: 0, settlements: 0 });
    }
    // I6c-3 step 1 (tgp1b-park-clear-decision.md): the worker's retry found the start in progress and parked the slot for
    // reconciliation. Its trusted readback before the supervisor's restart: the same park, nothing written.
    const crashPark = { stage: 'critic', code: 'claimed_planning_reconciliation_required', slot: input.crash.slot,
      requestDigest: canonicalDigest(input.crash) } as const;
    const readback = () => input.compose(input.sealed, input.challenger, undefined, client).claimed
      .readback(claimed.worker, attemptId, [input.crash], crashPark, signal);
    assert.deepEqual(await run(input.crash), { kind: 'unconfirmed' });
    assert.deepEqual(await readback(), { kind: 'parked', ...crashPark });
    assert.deepEqual([spawned.length, await counts(input.crash), await slotVerdicts(input.crash)],
      [1, { sessions: 1, receipts: 0, observations: 0, settlements: 0 }, 0]);
    // The restart: only key v2 is held, and its sealer fails if called. The journaled v1 envelope is committed as is.
    const events: string[] = [];
    const rotated = { ...testCritiqueObservationSealer(critiqueObservationTestRing({ 'critique-observation-test-v2': randomBytes(32) }),
      'critique-observation-test-v2', environmentId, claimed.claims.scope), seal: () => assert.fail('resealed on restart') };
    current = new ClaimedCliDispatch(db.admin, environmentId, manifestId, () => assert.fail('respawned'), journal, [rotated], randomUUID,
      event => events.push(`${event.code}:${event.turnId ?? ''}`));
    await current.recover([claimed.goal.scope]);
    assert.deepEqual(events, [`claimed_cli_session_recovered:${record.turn.turnId}`]);
    assert.deepEqual(await files.list(), []);
    const committed = await one('SELECT observation FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = $2', [scope, record.turn.turnId]);
    assert.deepEqual(committed?.observation, record.observed.envelope);
    assert.equal(record.observed.envelope.keyId, 'critique-observation-test-v1');
    // Observed, raced with a revoke: the Owner's direct-input authorization is revoked before the readback. The live fence
    // (0119 telegram_planning_live) and the plan bindings (0127) do not read the authorization; the verdict's recheck of the
    // schedule evidence does (0132 → 0128 telegram_planning_direct_input_facts → readClaimedScheduleEvidence):
    // `claimed_schedule_direct_input`, parked at `verdict` (terminal in the durable state: readbackClaimedPark), no verdict
    // written, no new start.
    const authorizationId = claimed.claims.directInputUse?.authorizationId;
    assert.ok(authorizationId);
    const setRevoked = (expression: string) => withConnection(db.admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL session_replication_role = replica');
      return (await sql.query(`UPDATE v2.telegram_planning_input_authorizations SET revoked_at = ${expression}
        WHERE scope_id = $1 AND authorization_id = $2`, [scope, authorizationId])).rowCount;
    }));
    assert.equal(await setRevoked('now()'), 1);
    assert.deepEqual(await readback(), { kind: 'parked', stage: 'verdict', code: 'claimed_schedule_direct_input', slot: crashPark.slot,
      requestDigest: crashPark.requestDigest });
    assert.deepEqual([spawned.length, await slotVerdicts(input.crash)], [1, 0]);
    assert.equal(await setRevoked('NULL'), 1);
    // Observed: the readback settles from the receipt (no dispatch, no new start) and the attester writes the slot's one
    // verdict; the slot resolves. A replayed readback (lost reply) answers the committed verdict as is: still one. The
    // worker's retry then settles the same, without dispatching.
    const resolved = await readback();
    assert.deepEqual(resolved, { kind: 'resolved', slot: crashPark.slot, requestDigest: crashPark.requestDigest });
    assert.equal(leaks(JSON.stringify(resolved)), false);
    assert.deepEqual(await readback(), resolved);
    assert.equal(await slotVerdicts(input.crash), 1);
    const retried = await run(input.crash);
    assert.deepEqual(retried, { kind: 'observed' });
    assert.equal(leaks(JSON.stringify(retried)), false);
    assert.deepEqual([spawned.length, await counts(input.crash), await slotVerdicts(input.crash)],
      [1, { sessions: 1, receipts: 1, observations: 1, settlements: 1 }, 1]);

    // (b) The ACK is lost after the commit: the receipt and envelope committed, then the record's removal failed, so the
    // dispatch errors and the worker hears nothing. The restart (key v2 only, sealer fails if called) replays the
    // journaled record against the committed rows (0133's same-envelope replay) and removes it; the retry settles from
    // the receipt.
    let removeFails = true;
    const lostJournal: CliJournal = { ...journal, remove: async sessionId => {
      if (removeFails) { removeFails = false; throw new Error('journal_remove_failed'); }
      await journal.remove(sessionId);
    } };
    current = new ClaimedCliDispatch(db.admin, environmentId, manifestId, spawn, lostJournal, [sealer]);
    await assert.rejects(run(input.lost));
    await Promise.all(served);
    assert.equal(spawned.length, 2);
    assert.deepEqual(await counts(input.lost), { sessions: 1, receipts: 1, observations: 1, settlements: 0 });
    const lostRecord = z.object({ turn: z.object({ turnId: z.string() }), observed: z.object({ envelope: z.unknown() }) })
      .parse((await files.list())[0]);
    const lostCommitted = async () => (await one('SELECT observation FROM v2.telegram_planning_starts WHERE scope_id = $1 AND turn_id = $2',
      [scope, lostRecord.turn.turnId]))?.observation;
    assert.deepEqual(await lostCommitted(), lostRecord.observed.envelope);
    events.length = 0;
    current = new ClaimedCliDispatch(db.admin, environmentId, manifestId, () => assert.fail('respawned'), journal, [rotated], randomUUID,
      event => events.push(`${event.code}:${event.turnId ?? ''}`));
    await current.recover([claimed.goal.scope]);
    assert.deepEqual(events, [`claimed_cli_session_recovered:${lostRecord.turn.turnId}`]);
    assert.deepEqual(await files.list(), []);
    assert.deepEqual(await lostCommitted(), lostRecord.observed.envelope);
    assert.deepEqual(await counts(input.lost), { sessions: 1, receipts: 1, observations: 1, settlements: 0 });
    const again = await run(input.lost);
    assert.deepEqual(again, { kind: 'observed' });
    assert.equal((await attester.verdict(claimed.worker, attemptId, input.lost.slot, canonicalDigest(input.lost))).kind, 'attested');
    assert.deepEqual([spawned.length, await counts(input.lost), await slotVerdicts(input.lost)],
      [2, { sessions: 1, receipts: 1, observations: 1, settlements: 1 }, 1]);
    // No answer reached the worker over the socket in either case, and nothing written held the reply.
    assert.deepEqual(acks, []);
    noLeak();
    assert.equal(leaks(JSON.stringify(again)), false);
  } finally {
    await Promise.all(served);
    await server.close();
    rmSync(socketDirectory, { recursive: true, force: true });
  }
}
