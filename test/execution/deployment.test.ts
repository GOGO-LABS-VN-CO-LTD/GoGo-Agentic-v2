import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { chmodSync, copyFileSync, linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { OPERATION_REGISTRY } from '../../src/contracts/policy.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { gogo, worker } from '../contracts/fixtures.ts';
import { bootId, image, limits } from './fake-daemon.ts';
import { executionRequest } from './fixtures.ts';

void test('G5 production entry composes only a fully configured trusted preload', async t => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'g5-production-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const request = join(directory, 'request.json');
  for (const sub of ['work/trees', 'inventory', 'artifacts', 'credentials', '.codex']) {
    mkdirSync(join(directory, sub), { recursive: true, mode: 0o700 });
  }
  writeFileSync(join(directory, '.codex', 'auth.json'), '{}', { mode: 0o600 });
  const key = join(directory, 'app.pem');
  const preload = join(directory, 'deployment.mjs');
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  writeFileSync(key, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  writeFileSync(request, JSON.stringify(executionRequest()));
  const repositoryId = 'a'.repeat(64);
  const write = { baseSha: 'a'.repeat(40), baseRef: 'refs/heads/main', file: 'g5-proof.txt', key: 'g5-fixture' };
  const expected = executionRequest({ repositoryId, write });
  const workspace = { version: 1, scope: gogo, repositoryId, worktreeId: expected.worktreeId,
    canonicalRef: write.baseRef, baseOid: write.baseSha, tenantRoot: directory, worktreeRoot: join(directory, 'work/trees'),
    credentialRef: 'g5-fixture', allowedPaths: [write.file], allowedPathsDigest: canonicalDigest([write.file]) };
  const spec = { request: expected, workspace, subject: worker, queueId: 'g5-fixture', agentId: 'g5-fixture',
    policy: { environmentId: 'dev-fixture', rolePolicy: { version: 1, policyId: 'g5-fixture', operations: OPERATION_REGISTRY } },
    agentGrant: { grantId: 'g5-fixture', revision: 1, revokeEpoch: 0 }, approvalGrantPolicyVersion: 'g5-fixture',
    credentials: { externalId: 'g5-fixture', sessionId: expected.sessionId },
    prompt: 'Write the approved run ID to g5-proof.txt.', timeoutMs: 60_000, inventoryRoot: join(directory, 'inventory'),
    artifactRoot: join(directory, 'artifacts'), ledgerPath: join(directory, 'publish.sqlite'), slotPath: join(directory, 'slots.sqlite'),
    dockerBinary: join(directory, 'fixture-docker'),
    runtime: { image, bootId, limits, hostId: 'g5-fixture', daemonId: 'daemon-1' },
    launcher: { image, daemonId: 'daemon-1', egressImage: image, operatorHome: directory, egressPrefix: 'g5-fixture',
      credentialState: join(directory, 'credentials'), g5Credential: { tenant: canonicalDigest(gogo),
        credentialRef: workspace.credentialRef, operatorHome: directory } },
  };
  // A different request reaches the live policy but must fail before any authority or runtime calls.
  const config = pathToFileURL(join(process.cwd(), 'src/entry/execution-config.ts')).href;
  const adapter = pathToFileURL(join(process.cwd(), 'src/execution/adapter.ts')).href;
  writeFileSync(preload, `
const config = await import(${JSON.stringify(config)})
const spec = ${JSON.stringify(spec)}
const unexpected = () => { throw new Error('unexpected execution side effect') }
const { g5GuestProbe } = await import(${JSON.stringify(adapter)})
const probe = g5GuestProbe(${JSON.stringify(join(directory, 'fixture-colima'))}, spec.runtime.daemonId, spec.runtime.bootId, ${JSON.stringify(directory)})
const deployment = { ...spec, runtime: { ...spec.runtime, processProbe: probe },
  pool: { connect: unexpected }, verify: unexpected, journal: { head: unexpected } }
if (process.env.G5_TEST_MISSING) delete deployment[process.env.G5_TEST_MISSING]
if (process.env.G5_TEST_LEDGER) deployment.ledgerPath = process.env.G5_TEST_LEDGER
if (process.env.G5_TEST_INVENTORY) deployment.inventoryRoot = process.env.G5_TEST_INVENTORY
config.configureExecutionDeployment(deployment)
`);
  const env = { PATH: process.env.PATH, G5_TEST_ROOT: directory, G5_TEST_TREE: workspace.worktreeRoot,
    G5_TEST_EFFECTS: join(directory, 'effects.json'), G5_GITHUB_APP_ID: '5992876', G5_GITHUB_INSTALLATION_ID: '187497840',
    G5_GITHUB_REPOSITORY_ID: '1476144936', G5_GITHUB_PRIVATE_KEY_PATH: key,
    G5_DOCKER_SOCKET: 'unix:///Users/gogo-exec/.colima/g5/docker.sock' };
  const invoke = (environment: NodeJS.ProcessEnv, entryPreload?: string, postgresConnections = 0) => {
    rmSync(env.G5_TEST_EFFECTS, { force: true });
    const result = (() => {
      try {
        return execFileSync(process.execPath, ['--import', 'tsx', ...(entryPreload ? ['--import', './test/integration/fixtures/g5-preload-driver.ts', '--import', entryPreload] : []),
          'src/entry/execution.ts', request], { env: environment, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      } catch (error) {
        assert.ok(error instanceof Error && 'stdout' in error && 'status' in error);
        assert.equal(error.status, 1);
        return String(error.stdout);
      }
    })();
    if (entryPreload) {
      const effects = JSON.parse(readFileSync(env.G5_TEST_EFFECTS, 'utf8')) as {
        launches: number; pushes: number; pulls: number; postgresConnections: number;
      };
      assert.deepEqual([effects.launches, effects.pushes, effects.pulls], [0, 0, 0]);
      assert.equal(effects.postgresConnections, postgresConnections, 'PostgreSQL checkouts');
    }
    return JSON.parse(result) as unknown;
  };
  const unavailable = { status: 'denied', reason: 'policy_unavailable' };
  const invokeDeployment = (environment: NodeJS.ProcessEnv = env) => invoke(environment, preload);
  assert.deepEqual(invoke(env), unavailable);
  for (const name of Object.keys(env).filter(name => name.startsWith('G5_GITHUB_') || name === 'G5_DOCKER_SOCKET')) {
    assert.deepEqual(invokeDeployment({ ...env, [name]: '' }), unavailable, name);
  }
  assert.deepEqual(invokeDeployment({ ...env, G5_GITHUB_PRIVATE_KEY_PATH: join(directory, 'missing.pem') }), unavailable);
  chmodSync(key, 0o644);
  assert.deepEqual(invokeDeployment(), unavailable);
  chmodSync(key, 0o600);
  for (const field of ['policy', 'pool', 'journal', 'verify', 'request', 'workspace', 'inventoryRoot',
    'artifactRoot', 'slotPath', 'ledgerPath', 'launcher', 'runtime', 'guest']) {
    assert.deepEqual(invokeDeployment({ ...env, G5_TEST_MISSING: field, G5_TEST_PROBE_UNAVAILABLE: field === 'guest' ? '1' : '' }), unavailable, field);
  }
  assert.deepEqual(invokeDeployment({ ...env, G5_TEST_SHARE_HOME: '1' }), unavailable);
  assert.deepEqual(invokeDeployment({ ...env, G5_TEST_SHARE_HOME: 'nfs4' }), unavailable);
  assert.deepEqual(invokeDeployment(), { status: 'denied', reason: 'approval_required' });

  const sharedKey = join(directory, 'work', 'app.pem');
  const sharedInventory = join(directory, 'work', 'inventory');
  copyFileSync(key, sharedKey);
  mkdirSync(sharedInventory, { mode: 0o700 });
  const writableAncestor = join(directory, 'writable');
  mkdirSync(writableAncestor, { mode: 0o700 });
  const writableKey = join(writableAncestor, 'app.pem');
  copyFileSync(key, writableKey);
  const alias = join(directory, 'inventory-alias');
  symlinkSync(spec.inventoryRoot, alias);
  const overlappingKey = join(spec.inventoryRoot, 'app.pem');
  copyFileSync(key, overlappingKey);

  for (const [name, overrides] of [
    ['PEM under ~/work', { G5_GITHUB_PRIVATE_KEY_PATH: sharedKey }],
    ['ledger under ~/work', { G5_TEST_LEDGER: join(directory, 'work', 'publish.sqlite') }],
    ['inventory under ~/work', { G5_TEST_INVENTORY: sharedInventory }],
    // A trailing slash lets lstat see the target directory. The canonical path must still match.
    ['symlink inventory directory', { G5_TEST_INVENTORY: alias + '/' }],
    ['PEM nested in inventory', { G5_GITHUB_PRIVATE_KEY_PATH: overlappingKey }],
    ['ledger identical to slot path', { G5_TEST_LEDGER: spec.slotPath }],
  ] as const) {
    await t.test(name, () => assert.deepEqual(invokeDeployment({ ...env, ...overrides }), unavailable));
  }
  for (const [name, mode] of [['group-writable ancestor', 0o720], ['world-writable ancestor', 0o702]] as const) {
    await t.test(name, () => {
      chmodSync(writableAncestor, mode);
      assert.deepEqual(invokeDeployment({ ...env, G5_GITHUB_PRIVATE_KEY_PATH: writableKey }), unavailable);
    });
  }
  await t.test('hardlinked PEM', () => {
    const linked = join(directory, 'linked.pem');
    linkSync(key, linked);
    try { assert.deepEqual(invokeDeployment({ ...env, G5_GITHUB_PRIVATE_KEY_PATH: linked }), unavailable); }
    finally { rmSync(linked); }
  });

  const save = (name: string, contents: string | Buffer) => {
    const file = join(directory, name);
    writeFileSync(file, contents, { mode: 0o600 });
    return file;
  };
  const claims = { channel: 'worker', ...spec.credentials, subject: worker, requestDigest: canonicalDigest(expected),
    expiresAt: '2099-01-01T00:00:00.000Z' };
  const ed25519 = generateKeyPairSync('ed25519');
  // A 512-bit RSA fixture gives a valid 64-byte signature, so the proof schema cannot mask the key type check.
  const rsa = generateKeyPairSync('rsa', { modulusLength: 512 });
  const workerSignature = (payload: typeof claims, keyPair = ed25519) =>
    sign(null, Buffer.from(canonicalDigest(payload), 'ascii'), keyPair.privateKey).toString('base64url');
  const expired = { ...claims, expiresAt: '2000-01-01T00:00:00.000Z' };
  const proofPath = save('worker.json', '');
  const publicKeyPath = save('worker.pub', '');
  const journalRoot = join(directory, 'journal');
  mkdirSync(journalRoot, { mode: 0o700 });
  const journalWitness = join(directory, 'witness');
  const journalKey = Buffer.alloc(32);
  await new FileDenialJournal(journalRoot, journalWitness, journalKey).initialize();
  const manifest = { request: expected, workspace, subject: worker, queueId: spec.queueId, agentId: spec.agentId,
    agentGrant: spec.agentGrant, approvalGrantPolicyVersion: spec.approvalGrantPolicyVersion, prompt: spec.prompt, timeoutMs: spec.timeoutMs };
  const proofEnv = { ...env, G5_TEST_OFFLINE_POSTGRES: '1', G5_WORKER_PROOF: proofPath, G5_WORKER_PUBLIC_KEY: publicKeyPath,
    G5_MANIFEST_PATH: save('approved.json', JSON.stringify(manifest)), G5_POLICY_PATH: save('policy.json', JSON.stringify(spec.policy)),
    G5_PG_CONFIG_PATH: save('pg.json', JSON.stringify({ url: 'postgresql://fixture.invalid/g5' })),
    G5_JOURNAL_ROOT: journalRoot, G5_JOURNAL_WITNESS: journalWitness, G5_JOURNAL_KEY: save('journal.key', journalKey),
    G5_STOP_AUTHORITY_KEY: save('stop-authority.key', Buffer.alloc(32, 1)),
    G5_INVENTORY_ROOT: spec.inventoryRoot, G5_ARTIFACT_ROOT: spec.artifactRoot, G5_SLOT_PATH: spec.slotPath, G5_LEDGER_PATH: spec.ledgerPath,
    G5_CREDENTIAL_STATE: spec.launcher.credentialState, G5_CREDENTIAL_REF: workspace.credentialRef, G5_CREDENTIAL_TENANT: canonicalDigest(gogo),
    G5_DOCKER_BINARY: spec.dockerBinary, G5_COLIMA_BINARY: join(directory, 'fixture-colima'), G5_DAEMON_ID: spec.runtime.daemonId,
    G5_BOOT_ID: bootId, G5_HOST_ID: spec.runtime.hostId, G5_EGRESS_PREFIX: spec.launcher.egressPrefix,
    G5_WORKLOAD_IMAGE: image, G5_EGRESS_IMAGE: spec.launcher.egressImage };
  const signature = workerSignature(claims);
  const badSignature = (signature[0] === 'A' ? 'B' : 'A') + signature.slice(1);
  for (const [name, payload, signed, keyPair, checkouts] of [
    ['valid worker proof reaches PostgreSQL', claims, signature, ed25519, 1],
    ['bad worker signature', claims, badSignature, ed25519, 0],
    ['expired worker proof', expired, workerSignature(expired), ed25519, 0],
    ['non-Ed25519 worker public key', claims, workerSignature(claims, rsa), rsa, 0],
  ] as const) {
    await t.test(name, () => {
      writeFileSync(proofPath, JSON.stringify({ claims: payload, signature: signed }));
      writeFileSync(publicKeyPath, keyPair.publicKey.export({ type: 'spki', format: 'pem' }));
      assert.deepEqual(invoke(proofEnv, './src/entry/g5-host-preload.ts', checkouts), unavailable);
    });
  }
});
