import assert from 'node:assert/strict';
import { createHash, createHmac, generateKeyPairSync, pbkdf2Sync, sign } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import { tmpdir, userInfo } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import pg from 'pg';
import { parse } from 'yaml';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { verifyG5OwnerApproval } from '../../src/persistence/g5-owner-key.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { PERSISTENCE_DB } from '../../src/temporal/topology.ts';
import { parsePilotDsn } from '../../tools/g5-loopback.ts';
import { FileDenialJournal, genesis } from '../../src/persistence/journal.ts';
import { bootstrapPilot, provisionPilot, readPilotReadiness, readPilotSecret, requirePilotCustody, runPilotCli,
  verifiedIdentity } from '../../tools/g5-pilot.ts';
import { renderTemporalConfig, temporalProbeDsn, temporalSchema } from '../../tools/g5-pilot-temporal.ts';
import { pilotFiles } from '../integration/g5-pilot.ts';

const temporal = {
  configFile: '/unused/production.yaml', serverDbHost: 'pg', serverDbPort: 5432, probeDbHost: '127.0.0.1', probeDbPort: 55432,
  frontendAddress: '127.0.0.1:7233', persistence: { version: '1.1' }, visibility: { version: '1.1' },
};

void test('Fable F-01 rejects external DSNs, parser overrides and external Temporal probes', () => {
  for (const host of ['127.0.0.1', 'localhost', '[::1]']) {
    assert.ok(parsePilotDsn(`postgresql://g5_exec_app:fixture@${host}/runtime`, 'g5_exec_app'));
  }
  for (const host of ['example.test', '127.0.0.2', '%2Ftmp', 'localhost.example.test']) {
    assert.throws(() => parsePilotDsn(`postgresql://g5_exec_app:fixture@${host}/runtime`), /loopback_dsn/u);
  }
  for (const suffix of ['?host=example.test', '?sslmode=disable', '?', '#fragment']) {
    assert.throws(() => parsePilotDsn('postgresql://g5_exec_app:fixture@localhost/runtime' + suffix), /loopback_dsn/u);
  }
  assert.throws(() => parsePilotDsn('postgresql://g5_recovery:fixture@localhost/runtime', 'g5_doctor'), /database_login/u);
  assert.equal(temporalSchema.parse(temporal).serverDbHost, 'pg');
  assert.ok(temporalSchema.parse({ ...temporal, probeDbHost: '::1', frontendAddress: '[::1]:7233' }));
  assert.throws(() => temporalSchema.parse({ ...temporal, probeDbHost: 'example.test' }));
  assert.throws(() => temporalSchema.parse({ ...temporal, frontendAddress: 'example.test:7233' }));
});

void test('Fable F-02 approval requires the pinned key, exact admission tuple and short expiry', async () => {
  const pair = generateKeyPairSync('ed25519');
  const other = generateKeyPairSync('ed25519');
  const pin = sha256(pair.publicKey.export({ type: 'spki', format: 'der' }));
  const target = { goalId: 'goal', reviewId: 'review', planDigest: 'a'.repeat(64) };
  const sql: Sql = { query: (_statement, parameters) => {
    const rows = parameters?.[0] === 'pilot' ? [{ spki_digest: pin }] : [];
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  const proof = (ttl: number, signing = pair, claimsTarget = target) => {
    const claims = { ...claimsTarget, expiresAt: new Date(Date.now() + ttl).toISOString() };
    const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), signing.privateKey).toString('base64url');
    return { claims, signature };
  };
  const check = (input: unknown, key = pair.publicKey) => verifyG5OwnerApproval(sql, 'pilot', key, target, input);
  await check(proof(90_000));
  await assert.rejects(check(proof(90_000, other), other.publicKey), /g5_owner_key_pin/u);
  await assert.rejects(verifyG5OwnerApproval(sql, 'different-pilot', pair.publicKey, target, proof(90_000)), /g5_owner_key_pin/u);
  await assert.rejects(check(proof(90_000, other)), /g5_owner_approval/u);
  await assert.rejects(check(proof(-5_000)), /g5_owner_approval/u);
  await assert.rejects(check(proof(10 * 60_000)), /g5_owner_approval/u);
  for (const change of [{ goalId: 'other-goal' }, { reviewId: 'other-review' }, { planDigest: 'b'.repeat(64) }]) {
    await assert.rejects(check(proof(90_000, pair, { ...target, ...change })), /g5_owner_approval/u);
  }
});

function fixturePool(query: Sql['query']): ConnectionPool {
  return { end: () => Promise.resolve(), connect: () => Promise.resolve({ query, release() {} }) };
}

void test('Fable F-02 commission retry checks the stored pin before writing bindings', async t => {
  const { config } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const candidate = generateKeyPairSync('ed25519').publicKey;
  const calls: string[] = [];
  const pool = fixturePool((statement, args) => {
    calls.push(statement);
    let rows: Record<string, unknown>[] = [];
    if (statement.startsWith('SELECT environment_id')) {
      rows = [{ environment_id: config.environmentId, policy_digest: config.policyDigest }];
    }
    if (statement.startsWith('INSERT INTO v2.g5_owner_key_pin')) {
      assert.deepEqual(args, [config.environmentId, sha256(candidate.export({ type: 'spki', format: 'der' }))]);
    }
    if (statement.startsWith('SELECT spki_digest')) rows = [{ spki_digest: '0'.repeat(64) }];
    return Promise.resolve({ rows, rowCount: rows.length });
  });
  await assert.rejects(provisionPilot(pool, { ...config, temporal }, candidate), /owner_key_pin/u);
  assert.equal(calls.at(-1), 'ROLLBACK');
  assert.ok(calls.some(sql => sql.startsWith('INSERT INTO v2.g5_owner_key_pin')));
  assert.ok(calls.every(sql => !sql.startsWith('INSERT INTO v2.memberships')));
});

void test('Fable F-02 doctor checks the stored pin before resolving the configured Owner', async t => {
  const { config, binding } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const journal = new FileDenialJournal(config.custody.directory, config.custody.witness,
    await readPilotSecret(config.custody.keyFile));
  await journal.initialize();
  const trusted = await verifiedIdentity({ ...config, temporal }, 'owner');
  const pin = sha256(trusted.key.export({ type: 'spki', format: 'der' }));
  const owner = await binding('owner', 'owner', 'doctor-replacement-key');
  const app = fixturePool(statement => {
    assert.match(statement, /AS app_only/u);
    return Promise.resolve({ rows: [{ app_only: true }], rowCount: 1 });
  });
  const observer = fixturePool(statement => {
    const rows = statement.startsWith('SELECT spki_digest') ? [{ spki_digest: pin }]
      : [{ is_open: true, sequence: genesis.sequence, hash: genesis.hash, pending: false, restore_required: false,
        proof: 'd29195b7-b667-4960-9b02-2d3b41b2ef44', incarnation: '1' }];
    return Promise.resolve({ rows, rowCount: 1 });
  });
  await assert.rejects(readPilotReadiness({ ...config, temporal, identities: { ...config.identities, owner } }, app, observer),
    /owner_key_pin/u);
});

void test('Fable F-02 readiness rejects a valid signature with excessive expiry and unsafe public key files', async t => {
  const { config, file } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const key = generateKeyPairSync('ed25519');
  const publicKeyFile = await file('ttl.pub', key.publicKey.export({ type: 'spki', format: 'pem' }));
  const owner = config.identities.owner;
  const identity = { ...config, temporal, identities: { ...config.identities, owner: { ...owner, publicKeyFile } } };
  const claims = { channel: 'cli', externalId: owner.externalId, sessionId: 'fixture-session', subject: owner.subject,
    scope: config.scope, environmentId: config.environmentId, policyDigest: config.policyDigest, expiresAt: '' };
  async function setTtl(milliseconds: number) {
    claims.expiresAt = new Date(Date.now() + milliseconds).toISOString();
    const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), key.privateKey).toString('base64url');
    identity.identities.owner.proofFile = await file('ttl.json', JSON.stringify({ claims, signature }));
  }
  await setTtl(60 * 60_000);
  await assert.rejects(verifiedIdentity(identity, 'owner'), /owner_credential/u);
  await setTtl(5 * 60_000);
  await verifiedIdentity(identity, 'owner');
  await chmod(publicKeyFile, 0o644);
  await assert.rejects(verifiedIdentity(identity, 'owner'), /private_file/u);
});

void test('Fable F-03 doctor does not load recovery or Temporal datastore owner credentials', async t => {
  const { config, file, testPinPath } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const { app, doctor } = config.database;
  const configFile = await file('doctor-test.json', JSON.stringify({ ...config, database: { app, doctor }, temporal }));
  const connect = t.mock.method(pg.Pool.prototype, 'connect', () => Promise.reject(new Error('fixture stops before network')));
  await assert.rejects(runPilotCli(['doctor', configFile], testPinPath), /app_login/u);
  assert.equal(connect.mock.callCount(), 1);

  const reads: string[] = [];
  const probe = new URL(await temporalProbeDsn({
    ...temporal, probeDbHost: '::1', persistence: { ...temporal.persistence, probePasswordFile: 'readonly-fixture' },
  }, PERSISTENCE_DB, path => {
    reads.push(path);
    return Promise.resolve(Buffer.from('probe%23'));
  }));
  assert.deepEqual(reads, ['readonly-fixture']);
  assert.equal(probe.username, 'temporal_persistence_probe');
  assert.equal(probe.hostname, '[::1]');
  assert.equal(decodeURIComponent(probe.password), 'probe%23');
});

void test('Fable F-04 rejects the wrong account before reading pilot files', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'g5-account-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const account = userInfo();
  t.mock.method(os, 'userInfo', () => ({ ...account, username: 'fixture-non-runtime' }));
  syncBuiltinESMExports();
  try {
    await assert.rejects(runPilotCli(['doctor', join(directory, 'missing.json')]), /runtime_user/u);
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
  }
});

void test('Fable F-04 rejects every custody path under ~/work and symlink aliases', async t => {
  const { directory: homedir, config } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const work = join(homedir, 'work');
  const alias = join(homedir, 'alias');
  await mkdir(work);
  await symlink(work, alias);
  const workLink = join(work, 'outside');
  await symlink(config.custody.directory, workLink);
  const account = { ...userInfo(), homedir };
  await requirePilotCustody(config.custody, account);
  await assert.rejects(requirePilotCustody({ ...config.custody, witness: join(workLink, 'missing-witness') }, account),
    /custody_path/u);
  for (const path of [work, alias]) {
    const key = join(path, 'fixture.key');
    await writeFile(key, 'fixture', { mode: 0o600 });
    for (const override of [{ directory: path }, { keyFile: key }, { witness: join(path, 'missing-witness') }]) {
      await assert.rejects(requirePilotCustody({ ...config.custody, ...override }, account), /custody_path/u);
    }
  }
});

void test('Fable readPilotSecret rejects group mode, wrong UID and leaf symlink', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'g5-file-mode-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'fixture');
  await writeFile(path, 'fixture', { mode: 0o600 });
  assert.equal((await readPilotSecret(path)).toString(), 'fixture');
  await chmod(path, 0o640);
  await assert.rejects(readPilotSecret(path), /private_file/u);
  await chmod(path, 0o400);
  const alias = join(directory, 'alias');
  await symlink(path, alias);
  await assert.rejects(readPilotSecret(alias), { code: 'ELOOP' });
  const unixProcess = process as typeof process & { getuid(): number };
  const uid = unixProcess.getuid();
  t.mock.method(unixProcess, 'getuid', () => uid + 1);
  await assert.rejects(readPilotSecret(path), /private_file/u);
});

void test('Fable F-05 bootstrap sends a salted SCRAM verifier and keeps the password client-side', async () => {
  const password = 'Fixture:percent%20#@Ⅸ\u00a0\u00ad';
  const wire: unknown[] = [];
  const pool = fixturePool((statement, args) => {
    wire.push(statement, ...(args ?? []));
    const rows = statement.includes('has_schema') ? [{ relkind: null, has_schema: false }] : [];
    return Promise.resolve({ rows, rowCount: rows.length });
  });
  await bootstrapPilot(pool, { g5_exec_app: password });
  assert.ok(wire.every(value => !String(value).includes(password)));
  const sent = wire[wire.indexOf("SELECT set_config('g5.bootstrap_verifiers', $1, true)") + 1];
  assert.equal(typeof sent, 'string');
  const verifier = (JSON.parse(sent as string) as { g5_exec_app: string }).g5_exec_app;
  const match = /^SCRAM-SHA-256\$4096:([A-Za-z0-9+/]{22}==)\$([A-Za-z0-9+/]{43}=):([A-Za-z0-9+/]{43}=)$/u.exec(verifier);
  assert.ok(match);
  const salted = pbkdf2Sync('Fixture:percent%20#@IX ', Buffer.from(match[1]!, 'base64'), 4096, 32, 'sha256');
  const hmac = (label: string) => createHmac('sha256', salted).update(label).digest();
  assert.equal(match[2], createHash('sha256').update(hmac('Client Key')).digest('base64'));
  assert.equal(match[3], hmac('Server Key').toString('base64'));
  assert.ok(wire.some(value => String(value).includes('g5_login_verifier_invalid')));
});

void test('G5 renders two Temporal datastore secrets into a private retryable config', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'g5-temporal-render-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const configFile = join(directory, 'production.yaml');
  const config = {
    configFile, serverDbHost: 'pg', serverDbPort: 5432, probeDbHost: '127.0.0.1', probeDbPort: 55432,
    frontendAddress: '127.0.0.1:7233',
    persistence: { version: '1.1', passwordFile: join(directory, 'persistence.password') },
    visibility: { version: '1.1', passwordFile: join(directory, 'visibility.password') },
  };
  await writeFile(config.persistence.passwordFile, 'fixture:persistence\n', { mode: 0o400 });
  await writeFile(config.visibility.passwordFile, 'fixture#visibility\n', { mode: 0o400 });

  await renderTemporalConfig(config, readPilotSecret);
  const store = (databaseName: string, password: string) => ({ sql: {
    pluginName: 'postgres12', databaseName, connectAddr: 'pg:5432', connectProtocol: 'tcp',
    user: databaseName, password, maxConns: 4, maxIdleConns: 2,
  } });
  const initial = await readFile(configFile, 'utf8');
  assert.partialDeepStrictEqual(parse(initial) as unknown, {
    persistence: { datastores: {
      primary: store('temporal_persistence', 'fixture:persistence'),
      visibility: store('temporal_visibility', 'fixture#visibility'),
    } },
  });
  const mode = await stat(configFile);
  assert.equal(mode.mode & 0o777, 0o600);
  await renderTemporalConfig(config, readPilotSecret);
  assert.equal((await stat(configFile)).ino, mode.ino);
});
