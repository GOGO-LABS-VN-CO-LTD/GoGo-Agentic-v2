import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdir, mkdtemp, readFile, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { FileDenialJournal, genesis, Recovery } from '../../src/persistence/journal.ts';
import { PrincipalBroker } from '../../src/persistence/principal-broker.ts';
import { migrate, postgresPool, scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { signedInventory } from './brain-inventory-fixture.ts';
import { fixtureDeployment, fixturePolicyDigest, provision } from './pg-fixture.ts';

const exec = promisify(execFile);
const scope = { version: 1, kind: 'organization', organizationId: 'pilot', workspaceId: 'work', productId: 'product' } as const;
const deployment = { ...fixtureDeployment, policyDigest: fixturePolicyDigest };
const logins = {
  migrator: 'g5_migrate', provision: 'g5_provision', control: 'g5_control', app: 'g5_exec_app',
  recovery: 'g5_recovery', verifier: 'g5_inventory_verifier', doctor: 'g5_doctor',
} as const;

export async function pilotFiles(t: TestContext, adminUrl: string) {
  const directory = await realpath(await mkdtemp(join(tmpdir(), 'g5-pilot-')));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const inventory = await signedInventory();
  t.after(inventory.close);
  async function file(name: string, content: string | Buffer) {
    const path = join(directory, name);
    await writeFile(path, content, { mode: 0o600 });
    return path;
  }
  const binding = async (role: 'owner' | 'worker', name: string = role, prefix = name,
    pair = generateKeyPairSync('ed25519')) => {
    const channel = role === 'owner' ? 'cli' : 'worker';
    const subject = { actorId: name + '-actor', principalId: name + '-principal' };
    const externalId = name + '-external';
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
  const config = {
    ...deployment, scope, identities: { owner: await binding('owner', 'owner', 'owner', ownerKey), worker: await binding('worker') },
    database, custody, inventory: { artifact, signature },
  };
  return { directory, config, file, binding, testPinPath, ownerKey, async run(this: void,
    command: 'commission' | 'doctor', temporal: PilotConfig['temporal'],
    overrides: Partial<Pick<PilotConfig, 'identities' | 'inventory'>> = {}, pinPath = testPinPath) {
    const inputs = command === 'doctor' ? {
      database: { app: database.app, doctor: database.doctor },
      temporal: { ...temporal,
        persistence: { ...temporal.persistence, passwordFile: undefined },
        visibility: { ...temporal.visibility, passwordFile: undefined } },
    } : { temporal };
    const configPath = await file(command + '.json', JSON.stringify({ ...config, ...overrides, ...inputs }));
    const { stdout } = await exec(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
      pinPath, command, configPath]);
    return JSON.parse(stdout) as Record<string, unknown>;
  } };
}

type PilotFiles = Awaited<ReturnType<typeof pilotFiles>>;

export async function pgPilotCases(t: TestContext, admin: ConnectionPool, files: PilotFiles,
  temporal: PilotConfig['temporal']) {
  const { config, run } = files;
  const inspect = (statement: string, args?: unknown[]) => withConnection(admin, sql => sql.query(statement, args));
  await assert.rejects(migrate(admin), /role "v2_owner" does not exist/u);
  t.diagnostic('blank-PG migrate FAIL-before: role "v2_owner" does not exist');
  const first = await run('commission', temporal);
  assert.deepEqual(first.head, genesis);
  const ledger = () => inspect('SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal');
  const original = await ledger();
  assert.deepEqual(original.rows.slice(-3).map(row => row.name),
    ['0051_g5_owner_approval.sql', '0052_telegram_open_recovery.sql', '0053_telegram_binding.sql']);
  const state = () => inspect(`SELECT is_open,watermark::text,head,registry_incarnation,brain_inventory_proof_id
    FROM v2.recovery_gate WHERE singleton`);
  const gate = await state();
  assert.equal(gate.rows[0]?.is_open, true);
  assert.deepEqual([gate.rows[0]?.watermark, gate.rows[0]?.head], [String(genesis.sequence), genesis.hash]);
  assert.ok(gate.rows[0]?.brain_inventory_proof_id);

  const log = join(config.custody.directory, 'denials.jsonl');
  const witness = await readFile(config.custody.witness);
  const inode = (await stat(log)).ino;
  assert.deepEqual(await run('commission', temporal), first);
  assert.deepEqual((await ledger()).rows, original.rows);
  assert.deepEqual((await state()).rows, gate.rows);
  assert.deepEqual(await readFile(config.custody.witness), witness);
  assert.equal((await stat(log)).ino, inode);
  assert.equal((await inspect(`SELECT count(*)::int AS n FROM pg_roles
    WHERE left(rolname,3)='v2_' AND NOT rolcanlogin`)).rows[0]?.n, 17);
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
    const broker = new PrincipalBroker(app, journal, deployment, (externalId: string) =>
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

  await t.test('F-01 failed commission preserves revoked app and control CONNECT', async () => {
    const acl = async () => (await inspect(`SELECT
      has_database_privilege('g5_exec_app', current_database(), 'CONNECT') AS app,
      has_database_privilege('g5_control', current_database(), 'CONNECT') AS control`)).rows;
    const { rows } = await inspect("SELECT quote_ident(current_database()) AS name");
    const database = String(rows[0]?.name);
    await inspect(`REVOKE CONNECT ON DATABASE ${database} FROM g5_exec_app, g5_control`);
    try {
      assert.deepEqual(await acl(), [{ app: false, control: false }]);
      await assert.rejects(run('commission', {
        ...temporal, persistence: { ...temporal.persistence, passwordFile: join(files.directory, 'missing.password') },
      }), /database_logins|temporal_config/u);
      assert.deepEqual(await acl(), [{ app: false, control: false }]);
    } finally {
      await inspect(`GRANT CONNECT ON DATABASE ${database} TO g5_exec_app, g5_control`);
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
