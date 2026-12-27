import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { FileDenialJournal, genesis, Recovery } from '../../src/persistence/journal.ts';
import { PrincipalBroker } from '../../src/persistence/principal-broker.ts';
import { migrate, migrations, migrationsFrom, postgresPool, scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { migrateReasoningContent } from '../../src/reasoning/migrate.ts';
import { scramVerifier, type PilotConfig } from '../../tools/g5-pilot.ts';
import { signedInventory } from './brain-inventory-fixture.ts';
import { rolePolicyDigest } from '../../src/contracts/policy.ts';
import { admitTransitionLogins } from './g5-deployment-transition.ts';
import { fixtureDeployment, provision } from './pg-fixture.ts';

const exec = promisify(execFile);
const scope = { version: 1, kind: 'organization', organizationId: 'pilot', workspaceId: 'work', productId: 'product' } as const;
const logins = {
  migrator: 'g5_migrate', provision: 'g5_provision', control: 'g5_control', app: 'g5_exec_app',
  recovery: 'g5_recovery', verifier: 'g5_inventory_verifier', verification: 'g5_check_ingest', doctor: 'g5_doctor',
} as const;

export function pilotArtifactSigner(directory: string, privateKey: string, publicKey: string, signal: AbortSignal, cwd?: string) {
  return async (command: 'grant' | 'verification' | 'transition-deployment' | 'renew' | 'reissue-caller-grants', name: string, claims: unknown) => {
    const attempt = await mkdtemp(join(directory, name + '-'));
    const input = join(attempt, 'claims.json');
    const output = join(attempt, 'proof.json');
    await writeFile(input, JSON.stringify(claims), { mode: 0o600 });
    await exec(process.execPath, ['--import', 'tsx', 'tools/g5-owner-sign.ts', command, privateKey, publicKey, input, output], { signal, cwd });
    return output;
  };
}

export async function pilotFiles(t: TestContext, adminUrl: string, environmentId = fixtureDeployment.environmentId,
  rolePolicy = fixtureDeployment.rolePolicy) {
  const deployment = { rolePolicy, environmentId, policyDigest: rolePolicyDigest(rolePolicy) };
  const directory = await realpath(await mkdtemp(join(tmpdir(), 'g5-pilot-')));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const inventory = await signedInventory([], environmentId);
  t.after(inventory.close);
  async function file(name: string, content: string | Buffer) {
    const path = join(directory, name);
    await writeFile(path, content, { mode: 0o600 });
    return path;
  }
  const binding = async (role: 'owner' | 'worker', name: string = role, prefix = name,
    pair = generateKeyPairSync('ed25519')) => {
    const channel = role === 'owner' ? 'cli' : 'worker';
    const pilotId = 'g5-' + role;
    const generatedPolicy = rolePolicy.policyId === 'g5-macmini-pilot';
    const subject = generatedPolicy ? { actorId: pilotId, principalId: pilotId }
      : { actorId: name + '-actor', principalId: name + '-principal' };
    const externalId = generatedPolicy ? pilotId : name + '-external';
    const claims = { channel, externalId, sessionId: role + '-session', subject, scope,
      environmentId: deployment.environmentId, policyDigest: deployment.policyDigest,
      expiresAt: new Date(Date.now() + 15 * 60_000).toISOString() };
    const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), pair.privateKey).toString('base64url');
    return { subject, externalId, epoch: 1,
      proofFile: await file(prefix + '.json', JSON.stringify({ claims, signature })),
      publicKeyFile: await file(prefix + '.pub', pair.publicKey.export({ type: 'spki', format: 'pem' })) };
  };
  const { artifact, signature, testPinPath } = inventory.files;
  const custody = { directory: join(directory, 'custody'), witness: join(directory, 'witness.json'),
    keyFile: await file('journal.key', randomBytes(32)) };
  await mkdir(custody.directory, { mode: 0o700 });
  const database: PilotConfig['database'] & { recovery: string } = {
    bootstrap: await file('bootstrap.dsn', adminUrl), app: '', doctor: '', recovery: '',
  };
  for (const [use, name] of Object.entries(logins) as [keyof typeof logins, string][]) {
    const url = new URL(adminUrl);
    url.username = name;
    url.password = randomBytes(24).toString('hex');
    database[use] = await file(use + '.dsn', url.href);
  }
  const ownerKey = generateKeyPairSync('ed25519');
  const workerKey = generateKeyPairSync('ed25519');
  const workerIssuer = generateKeyPairSync('ed25519').publicKey;
  const attemptIssuer = await file('worker-issuer.pub', workerIssuer.export({ type: 'spki', format: 'pem' }));
  const createdAt = Date.now();
  const dispatch = { runId: 'commission-fixture', createdAt: new Date(createdAt).toISOString(),
    grantExpiresAt: new Date(createdAt + 60_000).toISOString(), namespace: 'pilot', agentId: 'pilot-agent',
    approvalCapabilityId: 'pilot-approval', repository: join(directory, 'repository'), tenantRoot: directory,
    worktreeRoot: join(directory, 'worktrees'), credentialRef: 'pilot-credential', baseSha: 'a'.repeat(40),
    attempt: { queueId: 'pilot-execution', leaseEpoch: 1, workerProofPublicKey: attemptIssuer,
      inventoryRoot: join(directory, 'inventory'), ledgerPath: join(directory, 'publish.sqlite'),
      hostId: 'pilot-host', bootId: '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e', daemonId: 'daemon-1' } };
  const config = {
    ...deployment, scope, identities: { owner: await binding('owner', 'owner', 'owner', ownerKey), worker: await binding('worker', 'worker', 'worker', workerKey) },
    database, custody, inventory: { artifact, signature }, dispatch,
  };
  return { directory, config, file, binding, testPinPath, ownerKey, workerKey, workerIssuer, async run(this: void,
    command: 'commission' | 'doctor', temporal: PilotConfig['temporal'],
    overrides: Partial<Pick<PilotConfig, 'identities' | 'inventory' | 'dispatch'>> = {}, pinPath = testPinPath) {
    const inputs = command === 'doctor' ? {
      database: { app: database.app, doctor: database.doctor },
      temporal: { ...temporal,
        persistence: { ...temporal.persistence, passwordFile: undefined },
        visibility: { ...temporal.visibility, passwordFile: undefined } },
    } : { temporal };
    const configPath = await file(command + '.json', JSON.stringify({ ...config, ...overrides, ...inputs }));
    const { stdout } = await exec(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
      pinPath, command, configPath], { signal: t.signal });
    return JSON.parse(stdout) as Record<string, unknown>;
  } };
}

type PilotFiles = Awaited<ReturnType<typeof pilotFiles>>;

// Build a legacy deployment in a fresh topology, then install the normal upgrade.
export async function upgradeLegacyPilot(admin: ConnectionPool, files: PilotFiles, temporal: PilotConfig['temporal']) {
  const { config } = files;
  const { bootstrapPilot, recoverPilot } = await import('../../tools/g5-pilot.ts');
  const loginEntries = await Promise.all(Object.entries(logins).map(async ([use, login]) => {
    const url = new URL(await readFile(config.database[use as keyof typeof logins]!, 'utf8'));
    return [login, decodeURIComponent(url.password)] as const;
  }));
  await bootstrapPilot(admin, Object.fromEntries(loginEntries));
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_owner');
    await sql.query(`CREATE TABLE public.v2_migration_history
      (ordinal integer PRIMARY KEY, name text NOT NULL UNIQUE, digest text NOT NULL)`);
    const through = migrations.indexOf('0053_telegram_binding.sql');
    for (const [index, name] of migrations.slice(0, through + 1).entries()) {
      const script = await readFile(new URL('../../migrations/' + name, import.meta.url), 'utf8');
      await sql.query(script);
      if (name === '0011_reasoning_recovery.sql') await migrateReasoningContent(sql);
      await sql.query('INSERT INTO public.v2_migration_history VALUES ($1,$2,$3)', [index + 1, name, sha256(script)]);
    }
  }));
  const loginPool = async (use: 'provision' | 'recovery' | 'verifier') =>
    postgresPool(await readFile(config.database[use]!, 'utf8'), 1, { connectionTimeoutMillis: 4_000 });
  const provisioner = await loginPool('provision');
  try {
    await provision(provisioner, async sql => {
      const key = scopeKey(config.scope);
      const [kind, root, workspace, product] = scopeParts(config.scope);
      const spki = files.ownerKey.publicKey.export({ format: 'der', type: 'spki' });
      await sql.query('INSERT INTO v2.deployment (environment_id,policy_digest) VALUES ($1,$2)',
        [config.environmentId, config.policyDigest]);
      await sql.query('INSERT INTO v2.g5_owner_key_pin (environment_id,spki_digest,spki) VALUES ($1,$2,$3)',
        [config.environmentId, sha256(spki), spki]);
      await sql.query(`INSERT INTO v2.scopes (root_kind,root_id,workspace,product)
        VALUES ($1,$2,'',''), ($1,$2,$3,''), ($1,$2,$3,$4)`, [kind, root, workspace, product]);
      for (const [name, binding] of Object.entries(config.identities)) {
        const { subject: { principalId, actorId }, epoch, externalId } = binding;
        const owner = name === 'owner';
        await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
          VALUES ($1,$2,$3,$4,$5,ARRAY['g5-readiness']::v2.id[],$6)`,
        [key, principalId, actorId, owner ? 'owner' : 'service', epoch, owner ? ['goal_read'] : []]);
        await sql.query(`INSERT INTO v2.identity_bindings (scope_id,principal_id,actor_id,channel,external_digest,epoch,active)
          VALUES ($1,$2,$3,$4,$5,$6,true)`, [key, principalId, actorId, owner ? 'cli' : 'worker', sha256(externalId), epoch]);
      }
    });
  } finally { await provisioner.end(); }
  const recovery = await loginPool('recovery');
  try {
    const verifier = await loginPool('verifier');
    try { await recoverPilot({ ...config, temporal }, admin, recovery, verifier, files.testPinPath); }
    finally { await verifier.end(); }
  } finally { await recovery.end(); }
  await withConnection(admin, sql => sql.query(`
    GRANT USAGE ON SCHEMA v2 TO g5_doctor;
    GRANT SELECT (singleton, is_open, watermark, head, pending, restore_required, brain_inventory_proof_id,
      registry_incarnation) ON v2.recovery_gate TO g5_doctor;
    GRANT SELECT (singleton, environment_id, spki_digest, spki) ON v2.g5_owner_key_pin TO g5_doctor
  `));
  await migrate(admin);
}

export async function pgPilotCases(t: TestContext, admin: ConnectionPool, files: PilotFiles,
  temporal: PilotConfig['temporal']) {
  const { config, run } = files;
  const inspect = (statement: string, args?: unknown[]) => withConnection(admin, sql => sql.query(statement, args));
  await assert.rejects(migrate(admin), /role "v2_owner" does not exist/u);
  t.diagnostic('blank-PG migrate FAIL-before: role "v2_owner" does not exist');
  await t.test('Astra F-01 commission rolls back when Owner and attempt issuer share an SPKI', async () => {
    const workerProofPublicKey = await files.file('shared-attempt-issuer.pub',
      files.ownerKey.publicKey.export({ type: 'spki', format: 'pem' }));
    assert.notEqual(workerProofPublicKey, config.identities.owner.publicKeyFile);
    await assert.rejects(run('commission', temporal, {
      dispatch: { ...config.dispatch, attempt: { ...config.dispatch.attempt, workerProofPublicKey } },
    }), { code: 1, stderr: 'worker_key_pin\n' });
    assert.deepEqual((await inspect(`SELECT
      (SELECT count(*)::int FROM v2.deployment) AS deployments,
      (SELECT count(*)::int FROM v2.g5_owner_key_pin) AS owner_pins,
      (SELECT count(*)::int FROM v2.g5_worker_key_pin) AS worker_pins,
      (SELECT count(*)::int FROM v2.memberships) AS memberships,
      (SELECT count(*)::int FROM v2.identity_bindings) AS identity_bindings`)).rows,
    [{ deployments: 0, owner_pins: 0, worker_pins: 0, memberships: 0, identity_bindings: 0 }]);
  });
  const first = await run('commission', temporal);
  assert.deepEqual(first.head, genesis);
  const ledger = () => inspect('SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal');
  const original = await ledger();
  const expectedTail = [...migrationsFrom('0051_g5_owner_approval.sql')];
  assert.deepEqual(original.rows.slice(-expectedTail.length).map(row => row.name), expectedTail);
  const state = () => inspect(`SELECT is_open,watermark::text,head,registry_incarnation,brain_inventory_proof_id
    FROM v2.recovery_gate WHERE singleton`);
  const gate = await state();
  assert.equal(gate.rows[0]?.is_open, true);
  assert.deepEqual([gate.rows[0]?.watermark, gate.rows[0]?.head], [String(genesis.sequence), genesis.hash]);
  assert.ok(gate.rows[0]?.brain_inventory_proof_id);

  await t.test('worker issuer survives commission retry and rejects replacement or private material', async () => {
    const pair = generateKeyPairSync('ed25519');
    const replacement = await files.file('replacement-worker.pub', pair.publicKey.export({ type: 'spki', format: 'pem' }));
    const privateFile = await files.file('replacement-worker.key', pair.privateKey.export({ type: 'pkcs8', format: 'pem' }));
    const overrides = (workerProofPublicKey: string) => ({
      dispatch: { ...config.dispatch, attempt: { ...config.dispatch.attempt, workerProofPublicKey } },
    });
    assert.deepEqual(await run('commission', temporal), first);
    await assert.rejects(run('commission', temporal, overrides(replacement)), /worker_key_pin/u);
    await assert.rejects(run('commission', temporal, overrides(privateFile)), /worker_key_pin/u);
    await assert.rejects(run('doctor', temporal, overrides(replacement)), /worker_key_pin/u);
    const table = 'v2.g5_worker_key_pin';
    assert.deepEqual((await inspect('SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid=$1::regclass', [table])).rows,
      [{ relrowsecurity: true, relforcerowsecurity: true }]);
    const roles = ['g5_doctor', 'g5_exec_app', 'g5_control', 'v2_app'];
    assert.deepEqual((await inspect(`SELECT login,
      has_column_privilege(login, $1, 'spki_digest', 'SELECT') AS read,
      has_column_privilege(login, $1, 'spki', 'SELECT') AS key,
      has_any_column_privilege(login, $1, 'INSERT') AS insert,
      has_any_column_privilege(login, $1, 'UPDATE') AS update,
      has_table_privilege(login, $1, 'DELETE') AS delete
      FROM unnest($2::text[]) AS roles(login)`, [table, roles])).rows,
    roles.map((login, i) => ({ login, read: i < 2, key: false, insert: false, update: false, delete: false })));
    const spki = files.workerIssuer.export({ format: 'der', type: 'spki' });
    const readPin = `SELECT spki_digest FROM v2.g5_worker_key_pin WHERE singleton AND environment_id=$1`;
    for (const use of ['doctor', 'app', 'control', 'provision'] as const) {
      const login = postgresPool(await readFile(config.database[use]!, 'utf8'), 1, { connectionTimeoutMillis: 4_000 });
      try {
        await withConnection(login, async sql => {
          assert.equal((await sql.query('SELECT session_user AS login')).rows[0]?.login, logins[use]);
          if (use === 'provision') {
            await sql.query('SET ROLE v2_provision');
            assert.equal((await sql.query('UPDATE v2.g5_worker_key_pin SET spki=$1', [spki])).rowCount, 0);
            await assert.rejects(sql.query('UPDATE v2.g5_worker_key_pin SET spki_digest=$1', [sha256(spki)]), /permission denied/u);
          }
          if (use === 'control') await assert.rejects(sql.query(readPin, [config.environmentId]), /permission denied/u);
          else assert.deepEqual((await sql.query(readPin, [config.environmentId])).rows, [{ spki_digest: sha256(spki) }]);
          await assert.rejects(sql.query('DELETE FROM v2.g5_worker_key_pin'), /permission denied/u);
        });
      } finally { await login.end(); }
    }
  });

  await t.test('bootstrap accepts only the dedicated planner memberships on rerun', async () => {
    const setup = await readFile(new URL('../../deploy/g5/bootstrap.sql', import.meta.url), 'utf8');
    await withConnection(admin, async sql => {
      await sql.query('BEGIN');
      try {
        await sql.query("SELECT set_config('g5.bootstrap_verifiers', '{}', true)");
        await sql.query('CREATE ROLE g5_planner_adapter LOGIN IN ROLE v2_planner_adapter');
        await sql.query('CREATE ROLE g5_planner_verifier LOGIN IN ROLE v2_planner_verifier');
        await sql.query(setup);
        await sql.query('GRANT v2_planner_adapter TO g5_planner_verifier');
        await assert.rejects(sql.query(setup), /g5_membership_drift/u);
      } finally { await sql.query('ROLLBACK'); }
    });
  });

  // tgp1b-step3-review F-07: the launcher supervisor's login, commissioned on this already migrated database, is admitted
  // at creation and logs in with its actual password; a restore's database ACL reset is repaired by the custodian.
  await t.test('a planner login commissioned after migration logs in, before and after the restore custodian', async () => {
    const setup = await readFile(new URL('../../deploy/g5/bootstrap.sql', import.meta.url), 'utf8');
    const password = randomBytes(24).toString('hex');
    const url = new URL(await readFile(config.database.bootstrap!, 'utf8'));
    url.username = 'g5_planner_supervisor';
    url.password = password;
    const login = async () => {
      const pool = postgresPool(url.href, 1, { connectionTimeoutMillis: 4_000 });
      try {
        return await withConnection(pool, async sql => (await sql.query(`SELECT session_user AS login,
          pg_has_role(session_user, 'v2_planner_supervisor', 'MEMBER') AS member,
          pg_has_role(session_user, 'v2_app', 'MEMBER') AS worker`)).rows[0]);
      } finally { await pool.end(); }
    };
    assert.equal((await inspect('SELECT to_regclass($1) IS NOT NULL AS migrated', ['public.v2_migration_history'])).rows[0]?.migrated, true);
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query("SELECT set_config('g5.bootstrap_verifiers', $1, true)",
        [JSON.stringify({ g5_planner_supervisor: scramVerifier(password) })]);
      await sql.query(setup);
    }));
    try {
      assert.deepEqual(await login(), { login: 'g5_planner_supervisor', member: true, worker: false });
          await withConnection(admin, sql => sql.query(`DO $$ BEGIN
        EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM g5_planner_supervisor', current_database()); END $$`));
      await assert.rejects(login(), /permission denied for database/u);
      await withConnection(admin, sql => admitTransitionLogins(sql, 'current'));
      assert.deepEqual(await login(), { login: 'g5_planner_supervisor', member: true, worker: false });
    } finally {
      await withConnection(admin, sql => sql.query(`DO $$ BEGIN
        EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM g5_planner_supervisor', current_database());
        DROP ROLE g5_planner_supervisor; END $$`));
    }
  });

  const log = join(config.custody.directory, 'denials.jsonl');
  const witness = await readFile(config.custody.witness);
  const inode = (await stat(log)).ino;
  assert.deepEqual(await run('commission', temporal), first);
  assert.deepEqual((await ledger()).rows, original.rows);
  assert.deepEqual((await state()).rows, gate.rows);
  assert.deepEqual(await readFile(config.custody.witness), witness);
  assert.equal((await stat(log)).ino, inode);
  // 22 group roles: the 20 G5 groups plus two Telegram roles that migrations grant to, so bootstrap creates them on every
  // host. v2_artifact_key_registrar (0130, tgp1b-brainkey-decision.md) holds only USAGE on v2 and SELECT, INSERT on
  // v2.brain_keys; v2_critique_writer (0131, tgp1b-i6a-decisions.md ruling 4) only USAGE and EXECUTE on
  // v2.attest_plan_critique. On a blank commission neither has a member (their logins g5_key_registrar and
  // g5_critique_attester exist only once a verifier is supplied), so the G5 pilot's runtime, writer and doctor gain nothing.
  assert.equal((await inspect(`SELECT count(*)::int AS n FROM pg_roles
    WHERE left(rolname,3)='v2_' AND NOT rolcanlogin`)).rows[0]?.n, 22);
  assert.deepEqual((await inspect(`SELECT count(*)::int AS n FROM pg_auth_members
    WHERE roleid IN ('v2_artifact_key_registrar'::regrole, 'v2_critique_writer'::regrole)`)).rows, [{ n: 0 }]);
  assert.deepEqual((await inspect(`SELECT routine_name FROM information_schema.role_routine_grants
    WHERE grantee='v2_critique_writer' ORDER BY 1`)).rows, [{ routine_name: 'attest_plan_critique' }]);
  assert.deepEqual((await inspect(`SELECT count(*)::int AS n FROM information_schema.role_table_grants
    WHERE grantee='v2_critique_writer'`)).rows, [{ n: 0 }]);
  assert.deepEqual((await inspect(`SELECT table_name, privilege_type FROM information_schema.role_table_grants
    WHERE grantee='v2_artifact_key_registrar' ORDER BY 1, 2`)).rows,
  [{ table_name: 'brain_keys', privilege_type: 'INSERT' }, { table_name: 'brain_keys', privilege_type: 'SELECT' }]);
  assert.equal((await inspect(`SELECT count(*)::int AS n FROM pg_auth_members
    WHERE member='v2_owner'::regrole`)).rows[0]?.n, 8);
  assert.deepEqual((await inspect(`SELECT r.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid
    WHERE m.member='g5_exec_app'::regrole`)).rows, [{ rolname: 'v2_app' }]);
  assert.equal((await inspect(`SELECT count(*)::int AS n FROM pg_tables
    WHERE tableowner IN ('v2_app','g5_exec_app')`)).rows[0]?.n, 0);
  assert.deepEqual((await inspect("SELECT extname FROM pg_extension WHERE extname='vector'")).rows, [{ extname: 'vector' }]);
  const receipt = await inspect('SELECT verifier_login FROM v2.brain_inventory_receipts');
  assert.deepEqual(receipt.rows, [{ verifier_login: logins.verifier }]);

  const owner = config.identities.owner.subject;
  const foreignScope = { ...scope, productId: 'other-product' };
  await provision(admin, async sql => {
    await sql.query(`INSERT INTO v2.scopes (root_kind,root_id,workspace,product) VALUES ('organization',$1,$2,$3)`,
      [foreignScope.organizationId, foreignScope.workspaceId, foreignScope.productId]);
    await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
      SELECT $1,principal_id,actor_id,role,epoch,purposes,privileges FROM v2.memberships WHERE scope_id=$2 AND principal_id=$3`,
    [scopeKey(foreignScope), scopeKey(scope), owner.principalId]);
  });
  await inspect(`INSERT INTO v2.policy_decisions
    (decision_id,scope_id,actor_id,principal_id,role,session_id,channel,environment_id,outcome,code,
     policy_digest,deny_watermark,correlation_id)
    SELECT encode(sha256(scope_id::bytea),'hex'),scope_id,$1,$2,'owner','owner-session','cli',$3,
      'deny','fixture-denial',$4,0,'pilot-receipt'
    FROM v2.scopes WHERE scope_id IN ($5,$6)`,
  [owner.actorId, owner.principalId, config.environmentId, config.policyDigest, scopeKey(scope), scopeKey(foreignScope)]);

  const doctor = await run('doctor', temporal);
  assert.deepEqual(doctor.owner, owner);
  assert.deepEqual(doctor.worker, config.identities.worker.subject);
  assert.deepEqual(doctor.head, genesis);
  assert.equal(doctor.receiptCount, '1');
  assert.equal(doctor.environmentId, config.environmentId);
  assert.equal(doctor.policyDigest, config.policyDigest);
  assert.deepEqual(doctor.scope, scope);
  const lastMigration = original.rows.at(-1)!;
  await inspect('DELETE FROM public.v2_migration_history WHERE ordinal=$1', [lastMigration.ordinal]);
  try { await assert.rejects(run('doctor', temporal), /migration/u); }
  finally {
    await inspect('INSERT INTO public.v2_migration_history (ordinal,name,digest) VALUES ($1,$2,$3)',
      [lastMigration.ordinal, lastMigration.name, lastMigration.digest]);
  }
  assert.deepEqual(await run('doctor', temporal, {
    identities: { ...config.identities, owner: { ...config.identities.owner, publicKeyFile: undefined } },
  }), doctor);

  await t.test('Fable F-02 doctor and commission reject another key for the same Owner', async () => {
    const replacement = await files.binding('owner', 'owner', 'replacement-key');
    const overrides = { identities: { ...config.identities, owner: replacement } };
    await assert.rejects(run('doctor', temporal, overrides), /owner_key_pin/u);
    await assert.rejects(run('doctor', temporal, {
      identities: { ...config.identities, owner: { ...replacement, publicKeyFile: undefined } },
    }), /owner_credential/u);
    await assert.rejects(run('commission', temporal, overrides), /owner_key_pin/u);
    assert.deepEqual(await run('doctor', temporal), doctor);
  });

  await t.test('Fable F-03 runtime doctor may read the gate but cannot modify it or start restore', async () => {
    const observer = postgresPool((await readFile(config.database.doctor, 'utf8')).trim(), 1);
    try {
      await withConnection(observer, async sql => {
        assert.equal((await sql.query('SELECT is_open FROM v2.recovery_gate WHERE singleton')).rows[0]?.is_open, true);
        await assert.rejects(sql.query('UPDATE v2.recovery_gate SET is_open=false WHERE singleton'), /permission denied/u);
        await assert.rejects(sql.query('SELECT * FROM v2.begin_brain_inventory_restore()'), /permission denied/u);
        await assert.rejects(sql.query('DELETE FROM v2.g5_owner_key_pin'), /permission denied/u);
      });
      await assert.rejects(provision(admin, async sql => {
        await sql.query("UPDATE v2.g5_owner_key_pin SET spki_digest=repeat('0',64)");
      }), /permission denied/u);
    } finally { await observer.end(); }
  });

  await t.test('Owner pin catalog and RLS expose SELECT only to the control and doctor logins', async () => {
    const table = 'v2.g5_owner_key_pin';
    const logins = ['g5_control', 'g5_doctor', 'g5_exec_app', 'v2_app'];
    const { rows } = await inspect(`SELECT login,
      has_column_privilege(login, $1, 'spki', 'SELECT') AS read,
      has_any_column_privilege(login, $1, 'INSERT') AS insert,
      has_any_column_privilege(login, $1, 'UPDATE') AS update,
      has_table_privilege(login, $1, 'DELETE') AS delete
      FROM unnest($2::text[]) AS roles(login)`, [table, logins]);
    assert.deepEqual(rows, logins.map((login, i) => ({ login, read: i < 2, insert: false, update: false, delete: false })));
    const control = postgresPool((await readFile(config.database.control!, 'utf8')).trim(), 1);
    try {
      await withConnection(control, async sql => {
        const { rows } = await sql.query(`SELECT spki FROM v2.g5_owner_key_pin WHERE singleton AND environment_id=$1`,
          [config.environmentId]);
        assert.deepEqual(rows, [{ spki: files.ownerKey.publicKey.export({ format: 'der', type: 'spki' }) }]);
      });
    } finally { await control.end(); }
  });

  const app = postgresPool((await readFile(config.database.app, 'utf8')).trim(), 1);
  try {
    const journal = new FileDenialJournal(config.custody.directory, config.custody.witness, await readFile(config.custody.keyFile));
    const broker = new PrincipalBroker(app, journal, config, (externalId: string) =>
      Promise.resolve({ channel: 'cli', sessionId: 'owner-session', externalId }));
    await assert.rejects(broker.resolve('unbound-id', scope), /invalid_principal_binding/u);
  } finally { await app.end(); }

  const setActive = (active: boolean) => provision(admin, async sql => {
    await sql.query('UPDATE v2.memberships SET active=$1 WHERE scope_id=$2 AND principal_id=$3',
      [active, scopeKey(scope), owner.principalId]);
  });
  await setActive(false);
  await assert.rejects(run('doctor', temporal), /owner_principal/u);
  await setActive(true);

  await writeFile(config.custody.witness, witness.toString().replace(genesis.hash, '1'.repeat(64)));
  await assert.rejects(run('doctor', temporal), /signed_witness/u);
  await writeFile(config.custody.witness, witness);

  await inspect('GRANT v2_recovery TO g5_exec_app');
  await assert.rejects(run('doctor', temporal), /app_login/u);
  await assert.rejects(run('commission', temporal), /postgres_bootstrap/u);
  await inspect('REVOKE v2_recovery FROM g5_exec_app');
  assert.deepEqual(await run('doctor', temporal), doctor);

  await inspect("UPDATE public.v2_migration_history SET digest=repeat('0',64) WHERE ordinal=1");
  try { await assert.rejects(run('commission', temporal), /postgres_bootstrap/u); }
  finally {
    await inspect('UPDATE public.v2_migration_history SET digest=$1 WHERE ordinal=1', [original.rows[0]?.digest]);
  }
  assert.deepEqual((await ledger()).rows, original.rows);

  // Disabling RLS makes the fixture's other-scope row visible to the ordinary tenant login.
  try {
    await inspect('ALTER TABLE v2.policy_decisions DISABLE ROW LEVEL SECURITY');
    await assert.rejects(run('doctor', temporal), /receipt_reader/u);
  } finally { await inspect('ALTER TABLE v2.policy_decisions ENABLE ROW LEVEL SECURITY'); }
  assert.deepEqual(await run('doctor', temporal), doctor);

  const recovery = postgresPool((await readFile(config.database.recovery, 'utf8')).trim(), 1);
  try {
    await withConnection(recovery, sql => sql.query('SELECT * FROM v2.begin_brain_inventory_restore()'));
  } finally { await recovery.end(); }
  await assert.rejects(run('doctor', temporal), /recovery_gate/u);
  assert.deepEqual(await run('commission', temporal), first);
  assert.deepEqual(await run('doctor', temporal), doctor);
  t.diagnostic('PASS-after: ledger, signed head, two principals, one visible receipt, one foreign receipt filtered');
  await pgPilotRegressionCases(t, admin, files, temporal);
}

export async function pgPilotRegressionCases(t: TestContext, admin: ConnectionPool, files: PilotFiles,
  temporal: PilotConfig['temporal']) {
  const { config, run } = files;
  const inspect = (statement: string, args?: unknown[]) => withConnection(admin, sql => sql.query(statement, args));

  await t.test('F-01 failed commission preserves revoked app, control and check ingest CONNECT', async () => {
    const acl = async () => (await inspect(`SELECT
      has_database_privilege('g5_exec_app', current_database(), 'CONNECT') AS app,
      has_database_privilege('g5_control', current_database(), 'CONNECT') AS control,
      has_database_privilege('g5_check_ingest', current_database(), 'CONNECT') AS verification`)).rows;
    const { rows } = await inspect("SELECT quote_ident(current_database()) AS name");
    const database = String(rows[0]?.name);
    const logins = 'g5_exec_app, g5_control, g5_check_ingest';
    const revoked = [{ app: false, control: false, verification: false }];
    await inspect(`REVOKE CONNECT ON DATABASE ${database} FROM ${logins}`);
    try {
      assert.deepEqual(await acl(), revoked);
      await assert.rejects(run('commission', {
        ...temporal, persistence: { ...temporal.persistence, passwordFile: join(files.directory, 'missing.password') },
      }), /database_logins|temporal_config/u);
      assert.deepEqual(await acl(), revoked);
    } finally {
      await inspect(`GRANT CONNECT ON DATABASE ${database} TO ${logins}`);
    }
  });

  await t.test('F-03 rejected replacement pin leaves new Owner unbound', async () => {
    const replacement = await signedInventory();
    try {
      const owner = await files.binding('owner', 'replacement-owner');
      const { artifact, signature, testPinPath } = replacement.files;
      await assert.rejects(run('commission', temporal, {
        identities: { ...config.identities, owner }, inventory: { artifact, signature },
      }, testPinPath), /inventory_committed_pin/u);
      const args = [scopeKey(scope), owner.subject.principalId];
      assert.equal((await inspect('SELECT 1 FROM v2.identity_bindings WHERE scope_id=$1 AND principal_id=$2', args)).rowCount, 0);
      assert.equal((await inspect('SELECT 1 FROM v2.memberships WHERE scope_id=$1 AND principal_id=$2', args)).rowCount, 0);
    } finally { await replacement.close(); }
  });

  await t.test('F-02 commission replays a signed suffix before reopening a closed gate', async () => {
    const journal = new FileDenialJournal(config.custody.directory, config.custody.witness, await readFile(config.custody.keyFile));
    const denial = { kind: 'tombstone_document', commandId: 'restore-suffix', scope,
      brainId: 'pilot-brain', targetId: 'pilot-document' } as const;
    const recovery = postgresPool((await readFile(config.database.recovery, 'utf8')).trim(), 1);
    try {
      await new Recovery(recovery, journal).apply({ ...denial, commandId: 'restore-prefix', targetId: 'older-document' });
      await withConnection(recovery, sql => sql.query('SELECT * FROM v2.begin_brain_inventory_restore()'));
    } finally { await recovery.end(); }
    const before = await journal.head();
    assert.ok(before.sequence > genesis.sequence);
    await journal.append(denial, before);
    const head = await journal.head();
    assert.equal(head.sequence, before.sequence + 1);
    assert.deepEqual((await inspect('SELECT is_open, watermark::text, head FROM v2.recovery_gate WHERE singleton')).rows,
      [{ is_open: false, watermark: String(before.sequence), head: before.hash }]);
    assert.deepEqual((await run('commission', temporal)).head, head);
    assert.deepEqual((await inspect('SELECT is_open, watermark::text, head FROM v2.recovery_gate WHERE singleton')).rows,
      [{ is_open: true, watermark: String(head.sequence), head: head.hash }]);
    assert.deepEqual((await inspect('SELECT command_id, entry_hash FROM v2.denials WHERE sequence=$1', [head.sequence])).rows,
      [{ command_id: denial.commandId, entry_hash: head.hash }]);
  });
}
