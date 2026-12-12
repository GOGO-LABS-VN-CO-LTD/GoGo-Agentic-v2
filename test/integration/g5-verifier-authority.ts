import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { setImmediate } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import commission from '../../deploy/g5/templates/commission.json' with { type: 'json' };
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { g5OwnerSpkiDigest } from '../../src/persistence/g5-owner-key.ts';
import { FileDenialJournal, Recovery } from '../../src/persistence/journal.ts';
import { PolicyAdmin } from '../../src/persistence/policy.ts';
import { postgresPool, migrate, scopeKey, transaction, withConnection, type ConnectionPool, type Sql } from '../../src/persistence/postgres.ts';
import { pilotPlanPath, runPilotDispatch } from '../../tools/g5-pilot-dispatch.ts';
import { bootstrapPilot, identityResolver, provisionPilot, recoverPilot } from '../../tools/g5-pilot.ts';
import { pilotFiles } from './g5-pilot.ts';
import { startPostgres } from './pg-fixture.ts';

export async function verifierAuthorityFixture(t: TestContext) {
  const pg = await startPostgres();
  const pools: ConnectionPool[] = [];
  t.after(async () => {
    try { await Promise.all(pools.map(pool => pool.end())); }
    finally { await pg.stop(); }
  });
  const open = (dsn: string) => {
    const pool = postgresPool(dsn, 1);
    pools.push(pool);
    return pool;
  };
  const admin = open(pg.getConnectionUri());
  const files = await pilotFiles(t, pg.getConnectionUri());
  const config = { ...files.config, temporal: commission.temporal };
  const databases = Object.entries(config.database).filter(([name]) => name !== 'bootstrap');
  const urls = Object.fromEntries(await Promise.all(databases.map(async ([name, file]) =>
    [name, new URL(await readFile(file!, 'utf8'))] as const)));
  await bootstrapPilot(admin, Object.fromEntries(Object.values(urls).map(url => [url.username, decodeURIComponent(url.password)])));
  await migrate(open(urls.migrator!.href));
  const provision = open(urls.provision!.href);
  await provisionPilot(provision, config, files.ownerKey.publicKey, files.workerIssuer);
  const recovery = open(urls.recovery!.href);
  await recoverPilot(config, admin, recovery, open(urls.verifier!.href), files.testPinPath);
  const app = open(urls.app!.href);
  const control = open(urls.control!.href);
  const writer = open(urls.verification!.href);
  const { scope } = config;
  const plan = pilotPlanPath(config, config.dispatch.runId);
  const goal = { scope, goalId: plan.goalId };
  const path = { ...plan, taskId: 'verify-task', executionRunId: 'prepared-run' };
  const keys = [scopeKey(scope), path.goalId, path.planId, path.taskId];
  const verifier = config.identities.owner.subject;
  const sha = 'a'.repeat(40);
  const approvedDigest = canonicalDigest(plan);
  const checkId = 'verify-diff';
  const evidence = { evidenceId: 'diff-readback', revision: 1, digest: canonicalDigest({ path, sha }) };
  await withConnection(admin, sql => transaction(sql, async tx => {
    await tx.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['access-control','execution']::v2.id[],
      privileges=privileges || CASE WHEN role='owner' THEN ARRAY['command'] ELSE ARRAY['dispatch'] END
      WHERE scope_id=$1`, keys.slice(0, 1));
    await tx.query('INSERT INTO v2.goals VALUES ($1,$2,$3,$4,$5)',
      [...keys.slice(0, 2), verifier.principalId, verifier.actorId, { path: goal, owner: verifier }]);
    await tx.query('INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body) VALUES ($1,$2,$3,1,$4,$5)',
      [...keys.slice(0, 3), approvedDigest, { path: plan, revision: 1, tasks: [{ path, dod: [{ verificationCheckId: checkId }] }] }]);
    await tx.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', keys);
    for (const executionRunId of [path.executionRunId, 'other-run']) {
      await tx.query('INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body) VALUES ($1,$2,$3,$4,$5,$6)',
        [...keys, executionRunId, { path: { ...path, executionRunId } }]);
    }
    await tx.query(`GRANT USAGE ON SCHEMA v2 TO g5_doctor;
      GRANT SELECT (singleton,environment_id,spki_digest,spki) ON v2.g5_owner_key_pin TO g5_doctor`);
  }));
  const journal = new FileDenialJournal(config.custody.directory, config.custody.witness, await readFile(config.custody.keyFile));
  const identity = identityResolver(config, app, journal, open(urls.doctor!.href));
  const owner = await identity('owner');
  const worker = await identity('worker');
  const host = { resolve: (role: 'owner' | 'worker') => Promise.resolve(role === 'owner' ? owner : worker),
    control: () => Promise.resolve(control), provision: () => Promise.resolve(provision),
    verification: () => Promise.resolve(writer), recovery: () => Promise.resolve(recovery), observer: admin, journal };
  const record = async (proof: unknown, pool = writer) => runPilotDispatch(config, { ...host, verification: () => Promise.resolve(pool) },
    ['record-verification', path.goalId, await files.file('verification-' + canonicalDigest(proof) + '.json', JSON.stringify(proof))]);
  const verify = () => worker.broker.transactions.run(worker.context, { purpose: 'execution', action: 'read' },
    async sql => (await sql.query('SELECT v2.g5_publish_verified($1,$2,$3,$4,$5,$6,$7) AS verified',
      [...keys, path.executionRunId, approvedDigest, sha])).rows[0]?.verified);
  const receipts = () => withConnection(admin, sql => sql.query('SELECT * FROM v2.g5_verification_receipts'));
  const grant = async (grantId: string) => {
    const issuedAt = new Date(Date.now() - 5_000).toISOString();
    const expiresAt = new Date(Date.now() + 600_000).toISOString();
    const { environmentId, policyDigest } = config;
    const input = { version: 1, action: 'issue-grant', kind: 'verification', environmentId, policyDigest, path: goal,
      planId: plan.planId, taskId: path.taskId, grantId, grantee: verifier, issuedAt, expiresAt };
    const body = { version: 1 as const, kind: 'direct' as const, grantId, revision: 1, revokeEpoch: 0,
      policyVersion: config.rolePolicy.policyId, issuedAt, expiresAt, grantor: verifier, grantee: verifier, granteeScope: scope,
      delegationAllowed: false, capability: { version: 1 as const, action: 'verify', purpose: 'verify', exportAllowed: false,
        capabilityId: 'g5-pilot-' + canonicalDigest(input), resource: { kind: 'task' as const, scope, resourceId: path.taskId } } };
    await new PolicyAdmin(owner.broker, control, new Recovery(recovery, journal)).issueRootGrant(owner.context, body, grantId);
    return body;
  };
  const claims = (authority: Awaited<ReturnType<typeof grant>>) => ({ action: 'record-verification', environmentId: config.environmentId,
    check: { path, exactRevision: sha, verificationCheckId: checkId, result: 'pass', evidence, verifiedBy: verifier, grant: authority } });
  const proof = (input: ReturnType<typeof claims>, key = files.ownerKey.privateKey) => ({ claims: input,
    signature: sign(null, Buffer.from(canonicalDigest(input), 'ascii'), key).toString('base64url') });
  const revoke = (authority: Awaited<ReturnType<typeof grant>>, pool = recovery) => new PolicyAdmin(owner.broker, control,
    new Recovery(pool, journal)).revoke(owner.context, { grant: { grantId: authority.grantId, revision: authority.revision,
      revokeEpoch: authority.revokeEpoch }, resource: authority.capability.resource }, 'revoke-' + authority.grantId);
  return { admin, provision, writer, recovery, record, claims, proof, verify, receipts, grant, revoke, path, keys,
    key: files.ownerKey.publicKey };
}

export async function verificationWritePermissions(t: TestContext) {
  const f = await verifierAuthorityFixture(t);
  const claims = f.claims(await f.grant('raw-write'));
  await assert.rejects(withConnection(f.provision, sql => transaction(sql, async tx => {
    assert.deepEqual((await tx.query('SELECT session_user AS login')).rows, [{ login: 'g5_provision' }]);
    await tx.query('SET LOCAL ROLE v2_provision');
    return tx.query(`INSERT INTO v2.g5_verification_receipts
      (scope_id,goal_id,plan_id,task_id,run_id,check_id,exact_revision,body) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [...f.keys, f.path.executionRunId, claims.check.verificationCheckId, claims.check.exactRevision, claims.check]);
  })), { code: '42501' });
  const forgedProof = [claims, 'A'.repeat(86), g5OwnerSpkiDigest(f.key)];
  const write = 'SELECT v2.record_g5_verification($1,$2,$3)';
  await assert.rejects(withConnection(f.provision, sql => transaction(sql, async tx => {
    await tx.query('SET LOCAL ROLE v2_provision');
    return tx.query(write, forgedProof);
  })), { code: '42501' });
  await assert.rejects(withConnection(f.writer, sql => sql.query(write, forgedProof)), { code: '42501' });
  assert.equal((await f.receipts()).rowCount, 0);
  assert.equal(await f.verify(), false);
}

export async function verificationProofBinding(t: TestContext) {
  const f = await verifierAuthorityFixture(t);
  const claims = f.claims(await f.grant('proof-binding'));
  const proof = f.proof(claims);
  await assert.rejects(f.record(f.proof(claims, generateKeyPairSync('ed25519').privateKey)), /verification_signature/u);
  await assert.rejects(f.record(f.proof({ ...claims, check: { ...claims.check,
    verifiedBy: { actorId: 'other-verifier', principalId: 'other-verifier' } } })), /verification_binding/u);
  for (const edits of [
    { path: { ...f.path, executionRunId: 'other-run' } },
    { exactRevision: 'b'.repeat(40) },
    { verificationCheckId: 'other-check' },
  ]) {
    await assert.rejects(f.record({ ...proof, claims: { ...claims, check: { ...claims.check, ...edits } } }), /verification_signature/u);
    await f.record(f.proof({ ...claims, check: { ...claims.check, ...edits } }));
    assert.equal(await f.verify(), false);
  }
  const expected = await f.record(proof);
  assert.deepEqual(await f.record(proof), expected);
  await assert.rejects(f.record(f.proof({ ...claims, check: { ...claims.check,
    evidence: { ...claims.check.evidence, revision: 2 } } })), /verification_conflict/u);
  assert.equal(await f.verify(), true);
  const receipts = await f.receipts();
  assert.equal(receipts.rowCount, 4);
  const exact = receipts.rows.find(row => row.claims_digest === canonicalDigest(claims));
  assert.partialDeepStrictEqual(exact, { body: claims.check, signed_claims: claims, signature: proof.signature,
    signature_digest: sha256(Buffer.from(proof.signature, 'base64url')), key_digest: g5OwnerSpkiDigest(f.key) });
}

type QueryResult = ReturnType<Sql['query']>;
function watchConnection(pool: ConnectionPool,
  inspect: (statement: string, pid: number, run: () => QueryResult) => QueryResult): ConnectionPool {
  return {
    ...pool,
    async connect() {
      const connection = await pool.connect();
      const { rows: [backend] } = await connection.query('SELECT pg_backend_pid() AS pid');
      assert.equal(typeof backend?.pid, 'number');
      return { ...connection, query: (statement, parameters) =>
        inspect(statement, backend!.pid as number, () => connection.query(statement, parameters)) };
    },
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

function barrier() {
  const acquired = deferred<number>();
  const resume = deferred<void>();
  return { acquired, resume, async hold(pid: number) { acquired.resolve(pid); await resume.promise; } };
}

async function waitForBlock(admin: ConnectionPool, waiter: number, lockHolder: number, signal: AbortSignal) {
  const deadline = Date.now() + 5_000;
  while (Date.now() < deadline) {
    signal.throwIfAborted();
    const { rows } = await withConnection(admin, sql => sql.query(
      'SELECT $2::int=ANY(pg_blocking_pids($1)) AS waiting', [waiter, lockHolder]));
    if (rows[0]?.waiting === true) return;
    await setImmediate(undefined, { signal });
  }
  assert.fail('revoke and ingest did not contend on the recovery gate');
}

export async function verificationRevokeRace(t: TestContext) {
  const f = await verifierAuthorityFixture(t);
  for (const revokeFirst of [true, false]) {
    const grant = await f.grant(revokeFirst ? 'revoke-first' : 'ingest-first');
    const proof = f.proof(f.claims(grant));
    const halt = barrier();
    const waiting = deferred<number>();
    let checkedOn = 0;
    let writtenOn = 0;
    const writer = watchConnection(f.writer, async (statement, pid, run) => {
      if (revokeFirst && statement.includes('v2.lock_open_gate')) waiting.resolve(pid);
      if (statement.includes('v2.control_grant')) checkedOn = pid;
      if (statement.includes('v2.record_g5_verification')) {
        writtenOn = pid;
        if (!revokeFirst) await halt.hold(pid);
      }
      return run();
    });
    let firstGate = true;
    const recovery = watchConnection(f.recovery, async (statement, pid, run) => {
      if (!firstGate || !statement.includes('FROM v2.recovery_gate gate WHERE singleton FOR UPDATE')) return run();
      firstGate = false;
      if (!revokeFirst) waiting.resolve(pid);
      const result = await run();
      if (revokeFirst) await halt.hold(pid);
      return result;
    });
    const ingest = () => f.record(proof, writer);
    const revoke = () => f.revoke(grant, recovery);
    const first = (revokeFirst ? revoke() : ingest()).then(value => ({ value }), (error: unknown) => ({ error }));
    let second: typeof first | undefined;
    try {
      const holder = await Promise.race([halt.acquired.promise, first.then(() => assert.fail('first caller missed the gate barrier'))]);
      second = (revokeFirst ? ingest() : revoke()).then(value => ({ value }), (error: unknown) => ({ error }));
      const waiter = await Promise.race([waiting.promise, second.then(() => assert.fail('second caller missed the gate barrier'))]);
      await waitForBlock(f.admin, waiter, holder, t.signal);
    } finally {
      halt.resume.resolve();
    }
    const [winner, loser] = await Promise.all([first, second]);
    assert.ok('value' in winner, JSON.stringify(winner));
    if (revokeFirst) {
      assert.ok(loser && 'error' in loser);
      assert.match(String(loser.error), /denial_authority_unavailable|grant_unavailable/u);
      assert.equal((await f.receipts()).rowCount, 0);
    } else {
      assert.ok(loser && 'value' in loser);
      assert.ok(checkedOn > 0);
      assert.equal(checkedOn, writtenOn, 'live grant check and receipt write must use the same PostgreSQL backend');
      assert.equal((await f.receipts()).rowCount, 1);
    }
    assert.equal(await f.verify(), false);
  }
}
