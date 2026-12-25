import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, createHmac, generateKeyPairSync, pbkdf2Sync, sign } from 'node:crypto';
import { chmod, link, mkdir, mkdtemp, readFile, realpath, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { once } from 'node:events';
import { Worker } from 'node:worker_threads';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import { tmpdir, userInfo } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import pg from 'pg';
import { parse } from 'yaml';
import { canonicalDigest, canonicalize, sha256 } from '../../src/contracts/digests.ts';
import { verifyG5OwnerApproval } from '../../src/persistence/g5-owner-key.ts';
import { postgresPool } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { PERSISTENCE_DB } from '../../src/temporal/topology.ts';
import { parsePilotDsn } from '../../tools/g5-loopback.ts';
import { FileDenialJournal, genesis } from '../../src/persistence/journal.ts';
import { bootstrapPilot, pilotDispatchPools, pilotGitHubReadback, provisionPilot, readPilotReadiness, readPilotSecret, requirePilotCustody, runPilotCli,
  verifiedIdentity } from '../../tools/g5-pilot.ts';
import { PilotBlocked, pilotTarget } from '../../tools/g5-pilot-dispatch.ts';
import { reconcileAttempt, verifyRemoteReceipt } from '../../tools/g5-pilot-attempt.ts';
import { renderTemporalConfig, temporalProbeDsn, temporalSchema } from '../../tools/g5-pilot-temporal.ts';
import { productionClosePreload } from '../integration/g5-preplan-close.ts';
import { pilotFiles } from '../integration/g5-pilot.ts';
import { assertPilotWindowPrepare, transitionDispatchEnv } from '../integration/g5-pilot-dispatch.ts';
import { fixtureToken, githubReadbackRoutes } from '../integration/fixtures/g5-token.ts';
import { executionRequest } from '../execution/fixtures.ts';

const temporal = {
  configFile: '/unused/production.yaml', serverDbHost: 'pg', serverDbPort: 5432, probeDbHost: '127.0.0.1', probeDbPort: 55432,
  frontendAddress: '127.0.0.1:7233', persistence: { version: '1.1' }, visibility: { version: '1.1' },
};

void test('#441 restored dispatch config loads the same planning fixture as the original pilot', async t => {
  const { config, file } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/transition_clone');
  const restored = await file('restored-pilot.json', JSON.stringify(config));
  const ports = await file('ports.json', JSON.stringify({ configPath: restored + '.old', callerGrants: {},
    approvalFile: '', candidateFile: '', preparedFile: '', gateTrace: '', appDsn: '' }));
  const child = spawnSync(process.execPath, ['--import', 'tsx', '--import', './test/integration/g5-pilot-dispatch-preload.ts',
    '--eval', ''], { encoding: 'utf8', env: { PATH: process.env.PATH, G5_TEST_PRODUCTION_DISPATCH: '1',
    G5_TEST_DISPATCH_FIXTURE: ports, ...transitionDispatchEnv(restored) } });
  assert.equal(child.status, 0, child.stderr);
});

void test('#381 repeated critic attestations during prepare share the verified control pool', t => {
  const opened: ConnectionPool[] = [];
  t.after(() => Promise.all(opened.map(pool => pool.end())));
  const acquire = pilotDispatchPools((dsn, max) => {
    const pool = postgresPool(dsn, max);
    opened.push(pool);
    return pool;
  });
  const dsn = 'postgresql://g5_control:fixture@localhost/runtime';
  const first = acquire(dsn, 2);
  const retries = Array.from({ length: 16 }, () => acquire(dsn, 2));
  assert.ok(retries.every(pool => pool === first));
  assert.notEqual(acquire(dsn.replace('fixture', 'rotated'), 2), first);
  assert.notEqual(acquire(dsn, 1), first);
});

void test('#372 Astra F-01 opens the provision login without a bootstrap DSN', async t => {
  const { config, file, testPinPath } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const { app, doctor, provision } = config.database;
  const configFile = await file('planning-window-config.json', JSON.stringify({
    ...config, database: { app, doctor, provision }, temporal,
  }));
  const approved = { window: 'run-' + canonicalDigest(config.dispatch.runId), startsAt: '2026-12-06T00:00:00Z', endsAt: '2026-12-06T00:10:00Z',
    maxCalls: 5, openRouterCapMicros: 100, openRouterSecretRef: '/fixture/openrouter', claudeSecretRef: '/fixture/claude' };
  const inputFile = await file('approved-window.json', JSON.stringify(approved));
  const logins: string[] = [];
  t.mock.method(pg.Pool.prototype, 'connect', function (this: { options: { connectionString: string } }) {
    logins.push(new URL(this.options.connectionString).username);
    return Promise.reject(new Error('fixture stops before network'));
  });
  await assert.rejects(runPilotCli(['provision-planning-window', configFile, inputFile], testPinPath),
    { message: 'planning_window_provision' });
  assert.deepEqual(logins, ['g5_provision']);
  logins.length = 0;
  const alias = await file('alias.json', JSON.stringify({ ...approved, window: 'another-window' }));
  await assert.rejects(runPilotCli(['provision-planning-window', configFile, alias], testPinPath),
    { message: 'pilot_window_binding' });
  assert.deepEqual(logins, []);
  const previous = process.env.G5_PILOT_WINDOW;
  t.after(() => {
    if (previous === undefined) delete process.env.G5_PILOT_WINDOW;
    else process.env.G5_PILOT_WINDOW = previous;
  });
  process.env.G5_PILOT_WINDOW = 'another-window';
  for (const command of [['prepare', configFile], ['provision-planning-window', configFile, inputFile]]) {
    await assert.rejects(runPilotCli(command, testPinPath), { message: 'pilot_window_binding' });
  }
  assert.deepEqual(logins, []);
});

void test('#372 Astra F-02 prepare must report the cross-window denial in each direction', () => {
  const failedPrepare = (marker = '') => {
    const stderr = marker + 'BLOCKED fixture_planner_reserved\n';
    return Object.assign(new Error('Command failed\n' + stderr), { stderr });
  };
  for (const [window, otherWindow] of [['pilot', 'pilot-next'], ['pilot-next', 'pilot']] as const) {
    const marker = `fixture_cross_window_denied ${window} → ${otherWindow}\n`;
    assert.throws(() => assertPilotWindowPrepare(failedPrepare(), window, otherWindow), { code: 'ERR_ASSERTION' });
    const reversed = `fixture_cross_window_denied ${otherWindow} → ${window}\n`;
    assert.throws(() => assertPilotWindowPrepare(failedPrepare(reversed), window, otherWindow), { code: 'ERR_ASSERTION' });
    assertPilotWindowPrepare(failedPrepare(marker), window, otherWindow);
  }
});

void test('#331 host wrapper starts a workflow thread without reloading CLI services', async t => {
  await mkdir('dist', { recursive: true });
  const dir = await mkdtemp(resolve('dist', 'g5-host-worker-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const dispatch = await realpath('src/entry/g5-pilot-dispatch-preload.ts');
  const services = join(dir, 'services.mjs');
  await writeFile(join(dir, 'worker.cjs'), "require('node:worker_threads').parentPort.postMessage('worker ready');\n");
  await writeFile(services, [
    "import { once } from 'node:events';",
    "import { isMainThread, Worker } from 'node:worker_threads';",
    "if (!isMainThread) throw new Error('CLI services loaded by workflow thread');",
    "const worker = new Worker(new URL('./worker.cjs', import.meta.url));",
    "const [message] = await once(worker, 'message');",
    "console.log(message);",
  ].join('\n'));
  const result = spawnSync('/bin/sh', ['deploy/g5/host/g5-pilot.sh'], {
    env: { ...process.env, G5_DISPATCH_PRELOAD: dispatch, G5_DISPATCH_PRELOAD_SHA256: sha256(await readFile(dispatch)),
      G5_DISPATCH_SERVICES: services, G5_DISPATCH_SERVICES_SHA256: sha256(await readFile(services)) },
    encoding: 'utf8', timeout: 15_000,
  });
  assert.equal(result.stdout.trim(), 'worker ready', result.stderr);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /^usage$/mu);
});

void test('#384 workflow threads can start with the interrupted-finalize preload', async () => {
  const worker = new Worker(new URL('data:text/javascript,0'), {
    execArgv: ['--import', 'tsx', '--import', './test/integration/fixtures/g5-terminal-before-projection.ts'] });
  assert.deepEqual(await once(worker, 'exit'), [0]);
});

void test('#450 workflow threads can start with the pre-plan close preload', async () => {
  const worker = new Worker(new URL('data:text/javascript,0'), {
    execArgv: ['--import', 'tsx', '--import', './test/integration/fixtures/g5-preplan-close-preload.ts'] });
  assert.deepEqual(await once(worker, 'exit'), [0]);
});

void test('#450 production custody close starts a workflow thread with the CLI preload', async t => {
  await mkdir('dist', { recursive: true });
  const dir = await mkdtemp(resolve('dist', 'g5-close-worker-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const entry = join(dir, 'worker.cjs');
  await writeFile(entry, '');
  const worker = new Worker(entry, { execArgv: productionClosePreload.execArgv,
    env: { ...process.env, ...productionClosePreload.env } });
  assert.deepEqual(await once(worker, 'exit'), [0]);
});

void test('#332 host wrapper refuses an exact-hash preload and a symlinked dependency outside the release', async t => {
  await mkdir('dist', { recursive: true });
  const internal = await mkdtemp(resolve('dist', 'g5-host-dependency-'));
  t.after(() => rm(internal, { recursive: true, force: true }));
  const external = await mkdtemp(join(tmpdir(), 'g5-host-external-'));
  t.after(() => rm(external, { recursive: true, force: true }));
  const dispatch = await realpath('src/entry/g5-pilot-dispatch-preload.ts');
  const copied = join(external, 'dispatch.mjs');
  await writeFile(copied, await readFile(dispatch));
  const services = join(internal, 'services.mjs');
  const dependency = join(external, 'dependency.mjs');
  await writeFile(dependency, "throw new Error('escaped release');\n");
  await symlink(dependency, join(internal, 'dependency.mjs'));
  await writeFile(services, "import './dependency.mjs';\n");
  const env = { ...process.env, G5_DISPATCH_PRELOAD: dispatch, G5_DISPATCH_PRELOAD_SHA256: sha256(await readFile(dispatch)),
    G5_DISPATCH_SERVICES: services, G5_DISPATCH_SERVICES_SHA256: sha256(await readFile(services)) };
  const wrapper = (override: NodeJS.ProcessEnv = {}) => spawnSync('/bin/sh', ['deploy/g5/host/g5-pilot.sh'], {
    env: { ...env, ...override }, encoding: 'utf8', timeout: 15_000,
  });
  assert.match(wrapper({ G5_DISPATCH_PRELOAD: copied }).stderr, /BLOCKED dispatch_preload_pin/u);
  const result = wrapper();
  assert.equal(result.status, 1);
  assert.match(result.stderr, /BLOCKED dispatch_release_dependency/u);
  assert.doesNotMatch(result.stderr, /escaped release/u);
});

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

void test('#246 F-11 commission takes the optional issuer DSN and checks the issuer login it created', async t => {
  const { configSchema, requireDelegationIssuerLogin } = await import('../../tools/g5-pilot.ts');
  const { config } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const optedIn = { ...config, temporal, database: { ...config.database, delegationIssuer: join(tmpdir(), 'issuer.dsn') } };
  assert.equal(configSchema.safeParse({ ...config, temporal }).success, true, 'opt-in stays optional');
  assert.equal(configSchema.safeParse(optedIn).success, true, 'the issuer DSN is a custody file in the pilot config');
  const good = { login: 'g5_delegation_issuer', reserve: false, context: true, issue: false, authority: false, writes: false,
    grouped: false, bypass: false };
  const pool = (row: Record<string, unknown>) => fixturePool(statement => {
    assert.match(statement, /has_function_privilege\('v2\.reserve_delegation\(jsonb,jsonb\)'/u);
    return Promise.resolve({ rows: [row], rowCount: 1 });
  });
  await requireDelegationIssuerLogin(pool(good));
  const attestor = { ...good, login: 'g5_delegation_attestor', reserve: true, issue: true, context: false };
  await requireDelegationIssuerLogin(pool(attestor), true);
  await assert.rejects(requireDelegationIssuerLogin(pool(attestor)), /delegation_issuer_login/u);
  await assert.rejects(requireDelegationIssuerLogin(pool(good), true), /delegation_issuer_login/u);
  for (const change of [{ login: 'g5_exec_app' }, { reserve: true }, { context: false }, { issue: true }, { authority: true },
    { writes: true }, { grouped: true }, { bypass: true }]) {
    await assert.rejects(requireDelegationIssuerLogin(pool({ ...good, ...change })), /delegation_issuer_login/u, JSON.stringify(change));
  }
});

void test('Fable F-02 commission retry checks the stored pin before writing bindings', async t => {
  const { config, workerIssuer } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const candidate = generateKeyPairSync('ed25519').publicKey;
  const calls: string[] = [];
  const pool = fixturePool((statement, args) => {
    calls.push(statement);
    let rows: Record<string, unknown>[] = [];
    if (statement.startsWith('SELECT environment_id')) {
      rows = [{ environment_id: config.environmentId, policy_digest: config.policyDigest }];
    }
    if (statement.startsWith('INSERT INTO v2.g5_owner_key_pin')) {
      const spki = candidate.export({ type: 'spki', format: 'der' });
      assert.deepEqual(args, [config.environmentId, sha256(spki), spki]);
    }
    if (statement.startsWith('SELECT spki_digest')) rows = [{ spki_digest: '0'.repeat(64) }];
    return Promise.resolve({ rows, rowCount: rows.length });
  });
  await assert.rejects(provisionPilot(pool, { ...config, temporal }, candidate, workerIssuer), /owner_key_pin/u);
  assert.equal(calls.at(-1), 'ROLLBACK');
  assert.ok(calls.some(sql => sql.startsWith('INSERT INTO v2.g5_owner_key_pin')));
  assert.ok(calls.every(sql => !sql.startsWith('INSERT INTO v2.memberships')));
});

void test('Astra F-02 provisioning requires a worker key without dispatch configuration', async t => {
  const { config, ownerKey, workerIssuer } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const withoutDispatch = { ...config, temporal, dispatch: undefined };
  const ownerSpki = ownerKey.publicKey.export({ type: 'spki', format: 'der' });
  const workerSpki = workerIssuer.export({ type: 'spki', format: 'der' });
  const calls: string[] = [];
  const pool = fixturePool((statement, args) => {
    calls.push(statement);
    if (statement.startsWith('INSERT INTO v2.g5_worker_key_pin')) {
      assert.deepEqual(args, [config.environmentId, sha256(workerSpki), workerSpki]);
    }
    const rows = statement.startsWith('SELECT environment_id')
      ? [{ environment_id: config.environmentId, policy_digest: config.policyDigest }]
      : statement.startsWith('SELECT spki_digest')
        ? [{ spki_digest: sha256(statement.includes('v2.g5_worker_key_pin') ? workerSpki : ownerSpki) }]
        : statement.startsWith('SELECT 1') ? [{}] : [];
    return Promise.resolve({ rows, rowCount: rows.length });
  });
  const provisionWithoutWorker = provisionPilot as
    (pool: ConnectionPool, config: typeof withoutDispatch, owner: typeof ownerKey.publicKey) => Promise<void>;
  await assert.rejects(provisionWithoutWorker(pool, withoutDispatch, ownerKey.publicKey), { message: 'worker_key_pin' });
  assert.deepEqual(calls, ['BEGIN', 'ROLLBACK']);
  calls.length = 0;
  await provisionPilot(pool, withoutDispatch, ownerKey.publicKey, workerIssuer);
  assert.ok(calls.some(sql => sql.startsWith('INSERT INTO v2.g5_worker_key_pin')));
  assert.equal(calls.at(-1), 'COMMIT');
});

void test('Fable F-02 doctor checks the stored pin before resolving the configured Owner', async t => {
  const { config, binding, workerIssuer } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const journal = new FileDenialJournal(config.custody.directory, config.custody.witness,
    await readPilotSecret(config.custody.keyFile));
  await journal.initialize();
  const trusted = await verifiedIdentity({ ...config, temporal }, 'owner');
  const spki = trusted.key.export({ type: 'spki', format: 'der' });
  const owner = await binding('owner', 'owner', 'doctor-replacement-key');
  const app = fixturePool(statement => {
    assert.match(statement, /AS app_only/u);
    return Promise.resolve({ rows: [{ app_only: true }], rowCount: 1 });
  });
  const observer = fixturePool(statement => {
    const rows = statement.startsWith('SELECT spki,') ? [{ spki, spki_digest: sha256(spki) }]
      : statement.includes('v2.g5_worker_key_pin') ? [{ spki_digest: sha256(workerIssuer.export({ format: 'der', type: 'spki' })) }]
      : statement.startsWith('SELECT spki_digest') ? [{ spki_digest: sha256(spki) }]
      : [{ is_open: true, sequence: genesis.sequence, hash: genesis.hash, pending: false, restore_required: false,
        proof: 'd29195b7-b667-4960-9b02-2d3b41b2ef44', incarnation: '1' }];
    return Promise.resolve({ rows, rowCount: 1 });
  });
  await assert.rejects(readPilotReadiness({ ...config, temporal, identities: { ...config.identities, owner } }, app, observer),
    /owner_key_pin/u);
  await assert.rejects(readPilotReadiness({ ...config, temporal,
    identities: { ...config.identities, owner: { ...owner, publicKeyFile: undefined } },
  }, app, observer),
    /owner_credential/u);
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

void test('GitHub readback origin is restricted to production or an explicit loopback test', async t => {
  const { config, file } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const loopback = await file('loopback.json', JSON.stringify({ ...config, temporal,
    githubReadbackApiOrigin: 'http://127.0.0.1:8080' }));
  const external = await file('external.json', JSON.stringify({ ...config, temporal,
    githubReadbackApiOrigin: 'https://example.test' }));
  const reconcile = (path: string) => ['reconcile', path, 'goal', 'a'.repeat(64), '1', 'request'];
  const account = userInfo();
  let username = 'gogo-runtime';
  t.mock.method(os, 'userInfo', () => ({ ...account, username }));
  syncBuiltinESMExports();
  try {
    await assert.rejects(runPilotCli(reconcile(loopback)), /github_readback_api_origin/u);
    await assert.rejects(runPilotCli(reconcile(external)), /github_readback_api_origin/u);
    await assert.rejects(runPilotCli(['--test-loopback-readback', ...reconcile(loopback)]), /test_loopback_readback/u);
    username = 'fixture-control';
    await assert.rejects(runPilotCli(['--test-loopback-readback', ...reconcile(external)]), /github_readback_api_origin/u);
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

void test('custody rejects the VM shared work root and a symlink to its resolved target', async t => {
  const { directory: homedir, config } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const shared = join(homedir, 'vm-share');
  const alias = join(homedir, 'vm-alias');
  await mkdir(shared);
  await symlink(shared, alias);
  const executionWork = '/Users/gogo-exec/work';
  const resolvePath = (path: string) => realpath(path === executionWork ? shared : path);
  const account = { ...userInfo(), homedir };
  await requirePilotCustody(config.custody, account, resolvePath);
  const keyFile = join(shared, 'fixture.key');
  await writeFile(keyFile, 'fixture', { mode: 0o600 });
  for (const override of [{ directory: alias }, { keyFile: join(alias, 'fixture.key') },
    { witness: join(alias, 'missing-witness') }]) {
    await assert.rejects(requirePilotCustody({ ...config.custody, ...override }, account, resolvePath), /custody_path/u);
  }
  await assert.rejects(requirePilotCustody({ ...config.custody, directory: executionWork }, account, resolvePath),
    /custody_path/u);
});

const readbackSha = 'a'.repeat(40);
const readbackArgs = [pilotTarget, 'refs/heads/g5/fixture', 'g5-proof.txt', readbackSha, 'main'] as const;
const readbackToken = 'fixture-installation-token';
const readbackBlocked = (error: unknown) => error instanceof PilotBlocked && error.message === 'remote_readback';

void test('#506 readback rejects publisher credentials and binds the observed bytes', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'g5-p08-readback-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const githubReadbackTokenFile = join(root, 'token');
  await writeFile(githubReadbackTokenFile, fixtureToken + '\n', { mode: 0o600 });
  const target = pilotTarget;
  const runId = 'p08-proof';
  const write = { key: 'p08-publication', baseRef: 'refs/heads/main', baseSha: 'b'.repeat(40), file: 'g5-proof.txt' };
  const request = executionRequest({ write });
  const manifest = { request } as Parameters<typeof verifyRemoteReceipt>[1];
  const pull = { number: 7, sha: readbackSha, url: `https://github.com/${target.owner}/${target.repo}/pull/7` };
  const remote = { refSha: pull.sha, parents: [write.baseSha], pulls: [pull], content: runId + '\n' };
  const published = { status: 'published' as const, ...pull };
  const { attemptId, leaseId, leaseEpoch, invocationId, sessionId, path: runPath } = request;
  const receipt = { attemptId, leaseId, leaseEpoch, writeKey: write.key, invocationId, sessionId, path: runPath,
    containerId: 'fixture-container', imageId: 'fixture-image', hostId: 'fixture-host',
    daemonId: 'fixture-daemon', bootId: 'fixture-boot', stop: 'verified_stopped' as const,
    hostProcesses: 0, preparedSha: pull.sha, published };
  const routes = githubReadbackRoutes(write, target, remote, pull.sha);
  const requests: string[] = [];
  const readRemote = pilotGitHubReadback({ githubReadbackTokenFile }, userInfo(), (path, options) => {
    requests.push(path);
    if (new Headers(options.headers).get('authorization') !== 'Bearer ' + readbackToken) {
      return Promise.resolve(new Response(null, { status: 401 }));
    }
    assert.equal(options.method ?? 'GET', 'GET');
    assert.ok(routes.has(path), path);
    return Promise.resolve(Response.json(routes.get(path)));
  });
  await assert.rejects(reconcileAttempt({ runId }, manifest, target, receipt, readRemote, 'dev-fixture',
    () => Promise.reject(new Error('Unauthorized readback reached the attestation writer'))), readbackBlocked);
  assert.deepEqual(requests, ['/installation/repositories?per_page=2']);

  await writeFile(githubReadbackTokenFile, readbackToken + '\n');
  const observed = await verifyRemoteReceipt({ runId }, manifest, target, receipt, readRemote);
  const ref = 'refs/heads/g5/' + canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
  assert.deepEqual(observed.published, published);
  assert.equal(observed.readbackDigest, canonicalDigest({ target, ref, file: write.file, baseRef: write.baseRef, remote }),
    'readback digest binds bytes at the original head');
  assert.deepEqual(requests.slice(1).sort(), [...routes.keys()].sort());
  for (const [path, body] of githubReadbackRoutes(write, target, { ...remote, content: 'Q' + remote.content.slice(1) }, pull.sha)) {
    routes.set(path, body);
  }
  await assert.rejects(verifyRemoteReceipt({ runId }, manifest, target, receipt, readRemote), /remote_receipt_binding/u);
});

void test('control readback blocks unsafe token custody before any HTTP request', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'g5-readback-custody-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const account = { ...userInfo(), homedir: root };
  const save = async (directory: string, mode = 0o600) => {
    await mkdir(directory, { recursive: true });
    const path = join(directory, 'token');
    await writeFile(path, readbackToken, { mode, flag: 'wx' });
    return path;
  };
  const valid = await save(join(root, 'control'));
  const hardlink = await save(join(root, 'linked'));
  await link(hardlink, join(root, 'hardlink'));
  const leafAlias = join(root, 'leaf-alias');
  const parentAlias = join(root, 'parent-alias');
  await symlink(valid, leafAlias);
  await symlink(join(root, 'control'), parentAlias);
  const repository = join(root, 'checkout');
  const worktreeRoot = join(root, 'worktree-alias');
  const shared = join(root, 'shared');
  await mkdir(shared);
  await symlink(shared, worktreeRoot);
  const dispatch = { runId: 'fixture', createdAt: '2026-01-01T00:00:00Z', grantExpiresAt: '2026-01-02T00:00:00Z',
    namespace: 'fixture', agentId: 'fixture', approvalCapabilityId: 'fixture', repository, tenantRoot: root, worktreeRoot,
    credentialRef: 'fixture', baseSha: readbackSha };
  const linkedCheckout = join(root, 'linked-checkout');
  await mkdir(linkedCheckout);
  await writeFile(join(linkedCheckout, '.git'), 'gitdir: fixture');
  let requests = 0;
  const deny = async (githubReadbackTokenFile: string) => {
    const readRemote = pilotGitHubReadback({ githubReadbackTokenFile, dispatch }, account, () => {
      requests++;
      return Promise.reject(new Error('unexpected_http'));
    });
    await assert.rejects(readRemote(...readbackArgs), readbackBlocked);
    assert.equal(requests, 0);
  };
  for (const path of [await save(join(root, 'read-only'), 0o400), await save(join(root, 'group-readable'), 0o640),
    hardlink, leafAlias, join(parentAlias, 'token'), await save(join(root, 'work')),
    await save(repository), await save(shared), await save(linkedCheckout),
    await save(join(root, 'g5-attempts', 'fixture')), await save(join(root, 'handoff')),
    await save(join(root, 'dev', 'handoffs', 'fixture'))]) {
    await deny(path);
  }
  const { uid } = await stat(valid);
  assert.ok(process.getuid);
  const uidMock = t.mock.method(process as { getuid(): number }, 'getuid', () => uid + 1);
  try { await deny(valid); }
  finally { uidMock.mock.restore(); }
});

void test('control readback requires exactly the sandbox ID and slug before repository HTTP', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'g5-readback-scope-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const githubReadbackTokenFile = join(root, 'token');
  await writeFile(githubReadbackTokenFile, readbackToken + '\n', { mode: 0o600 });
  const repo = { id: pilotTarget.repositoryId, full_name: pilotTarget.owner + '/' + pilotTarget.repo };
  const repoPath = '/repos/' + repo.full_name;
  const scopePath = '/installation/repositories?per_page=2';
  const account = userInfo();
  for (const [total_count, repositories, headers] of [
    [0, [], {}],
    [1, [{ ...repo, id: repo.id + 1 }], {}],
    [1, [{ ...repo, full_name: repo.full_name + '-other' }], {}],
    [2, [repo], {}],
    [1, [repo, { ...repo, id: repo.id + 1 }], {}],
    [1, [repo], { link: '<https://api.github.com/installation/repositories?page=2>; rel="next"' }],
  ] as const) {
    const requests: string[] = [];
    const readRemote = pilotGitHubReadback({ githubReadbackTokenFile }, account, (path) => {
      requests.push(path);
      return Promise.resolve(Response.json({ total_count, repositories }, { headers }));
    });
    await assert.rejects(readRemote(...readbackArgs), readbackBlocked);
    assert.deepEqual(requests, [scopePath]);
  }

  const requests: string[] = [];
  const readRemote = pilotGitHubReadback({ githubReadbackTokenFile }, account, (path, options) => {
    requests.push(path);
    assert.ok(new Headers(options.headers).get('authorization') === 'Bearer ' + readbackToken);
    if (path === scopePath) return Promise.resolve(Response.json({ total_count: 1, repositories: [repo] }));
    if (path === repoPath) return Promise.resolve(Response.json(repo));
    if (path.includes('/git/ref/')) return Promise.resolve(new Response(null, { status: 404 }));
    if (path.includes('/pulls?')) return Promise.resolve(Response.json([]));
    if (path.includes('/commits/')) {
      return Promise.resolve(Response.json({ sha: readbackSha, parents: [], files: [{ filename: readbackArgs[2] }] }));
    }
    assert.equal(path, repoPath + '/contents/g5-proof.txt?ref=' + readbackSha);
    return Promise.resolve(Response.json({ type: 'file', path: readbackArgs[2], encoding: 'base64',
      content: 'b2s=', size: 2 }));
  });
  assert.deepEqual(await readRemote(...readbackArgs), { refSha: null, pulls: [], parents: [], content: '' });
  assert.equal(requests.some(path => path.includes('/commits/') || path.includes('/contents/')), false);
  assert.deepEqual(requests.slice(0, 2), [scopePath, repoPath]);
});

void test('Fable P3 the runbook signs the exact canonical bytes checked by CLI approval', async t => {
  const { file } = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime');
  const pair = generateKeyPairSync('ed25519');
  const keyFile = await file('runbook-fixture.pem', pair.privateKey.export({ type: 'pkcs8', format: 'pem' }));
  const runbook = await readFile(new URL('../../docs/g5-host-runbook.md', import.meta.url), 'utf8');
  const script = runbook.match(/node[^\n]+<<'NODE'\n([\s\S]*?)\nNODE/u)?.[1];
  assert.ok(script);
  const expected = { goalId: 'runbook-fixture', reviewId: 'd29195b7-b667-4960-9b02-2d3b41b2ef44', planDigest: 'a'.repeat(64) };
  const expiresAt = new Date(Date.now() + 120_000).toISOString();
  const output = execFileSync(process.execPath, ['--import', 'tsx', '--input-type=module', '--eval', script], {
    cwd: new URL('../../', import.meta.url), encoding: 'utf8',
    env: { ...process.env, GOAL_ID: expected.goalId, REVIEW_ID: expected.reviewId, PLAN_DIGEST: expected.planDigest,
      REVIEW_EXPIRES_AT: expiresAt, OWNER_KEY_FILE: keyFile },
  });
  const claims = { ...expected, expiresAt };
  const signature = sign(null, Buffer.from(sha256(canonicalize(1, claims)), 'ascii'), pair.privateKey).toString('base64url');
  assert.deepEqual(JSON.parse(output), { expiresAt, signature });
  const pin = sha256(pair.publicKey.export({ type: 'spki', format: 'der' }));
  const sql: Sql = { query: () => Promise.resolve({ rows: [{ spki_digest: pin }], rowCount: 1 }) };
  await verifyG5OwnerApproval(sql, 'pilot', pair.publicKey, expected, { claims, signature });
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
