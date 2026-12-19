import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { chmodSync, copyFileSync, linkSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { OPERATION_REGISTRY } from '../../src/contracts/policy.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { gogo, worker } from '../contracts/fixtures.ts';
import { bootId, image, limits } from './fake-daemon.ts';
import { fixtureBasic, fixtureInstallation, fixtureToken } from '../integration/fixtures/g5-token.ts';
import { executionRequest } from './fixtures.ts';

void test('#473 missing request emits one safe execution entry diagnostic', t => {
  const directory = mkdtempSync(join(tmpdir(), 'g5-entry-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const canary = 'private-request-canary';
  const child = spawnSync(process.execPath, ['--import', 'tsx', '--import', './src/entry/g5-host-preload.ts',
    'src/entry/execution.ts', join(directory, canary)], { env: { PATH: process.env.PATH }, encoding: 'utf8', timeout: 10_000 });
  assert.ifError(child.error);
  assert.equal(child.status, 1);
  assert.equal(child.stdout, '{"status":"blocked","reason":"execution_entry_failed"}\n');
  assert.equal(child.stderr, '{"code":"G5_UNCLASSIFIED","at":"request.read"}\n');
  assert.equal((child.stdout + child.stderr).includes(canary), false);
});

void test('G5 production entry composes only a fully configured trusted preload', async t => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'g5-production-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const request = join(directory, 'request.json');
  for (const sub of ['work/trees', 'inventory', 'artifacts', 'credentials', '.codex']) {
    mkdirSync(join(directory, sub), { recursive: true, mode: 0o700 });
  }
  const loginPath = join(directory, '.codex', 'auth.json');
  writeFileSync(loginPath, '{}', { mode: 0o600 });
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
    credentialRef: 'g5-sandbox-app', allowedPaths: [write.file], allowedPathsDigest: canonicalDigest([write.file]) };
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
  const policy = pathToFileURL(join(process.cwd(), 'src/persistence/policy.ts')).href;
  const executionPolicy = pathToFileURL(join(process.cwd(), 'src/execution/policy.ts')).href;
  const adapter = pathToFileURL(join(process.cwd(), 'src/execution/adapter.ts')).href;
  writeFileSync(preload, `
const config = await import(${JSON.stringify(config)})
const spec = ${JSON.stringify(spec)}
const unexpected = () => { throw new Error('unexpected execution side effect') }
const { g5GuestProbe } = await import(${JSON.stringify(adapter)})
const probe = g5GuestProbe(${JSON.stringify(join(directory, 'fixture-colima'))}, spec.runtime.daemonId, spec.runtime.bootId, ${JSON.stringify(directory)})
const deployment = { ...spec, runtime: { ...spec.runtime, processProbe: probe },
  pool: { connect: unexpected }, verify: unexpected, journal: { head: unexpected } }
if (process.env.G5_TEST_VERIFY) deployment.verify = () => {
  throw failures[process.env.G5_TEST_VERIFY]
}
const { PolicyDenied } = await import(${JSON.stringify(policy)})
const { WorkflowProjectionLag } = await import(${JSON.stringify(executionPolicy)})
const failures = {
  upstream: Object.assign(new Error('private-verify-canary'), { errcode: 14, code: 'G5_SLOT_BUSY', at: 'slots.claim' }),
  denied: new PolicyDenied('fixture'),
  lag: new WorkflowProjectionLag(),
}
if (process.env.G5_TEST_MISSING) delete deployment[process.env.G5_TEST_MISSING]
if (process.env.G5_TEST_SLOT) deployment.slotPath = process.env.G5_TEST_SLOT
if (process.env.G5_TEST_LEDGER) deployment.ledgerPath = process.env.G5_TEST_LEDGER
if (process.env.G5_TEST_INVENTORY) deployment.inventoryRoot = process.env.G5_TEST_INVENTORY
if (process.env.G5_TEST_CREDENTIAL_REF) {
  deployment.workspace.credentialRef = process.env.G5_TEST_CREDENTIAL_REF
  deployment.launcher.g5Credential.credentialRef = process.env.G5_TEST_CREDENTIAL_REF
}
config.configureExecutionDeployment(deployment)
`);
  const now = Date.now();
  const installation = fixtureInstallation(now);
  const tokenPath = join(directory, 'installation.json');
  const pinPath = join(directory, 'installation.pub');
  writeFileSync(tokenPath, installation.bundle(), { mode: 0o600 });
  writeFileSync(pinPath, installation.pin, { mode: 0o600 });
  const env = { PATH: process.env.PATH, G5_TEST_ROOT: directory, G5_TEST_TREE: workspace.worktreeRoot,
    G5_TEST_EFFECTS: join(directory, 'effects.json'), G5_TEST_NOW: String(now),
    G5_GITHUB_APP_ID: '5992876', G5_GITHUB_INSTALLATION_ID: '187497840', G5_GITHUB_REPOSITORY_ID: '1476144936',
    G5_DOCKER_SOCKET: 'unix:///Users/gogo-exec/.colima/g5/docker.sock',
    G5_GITHUB_TOKEN_PATH: tokenPath, G5_GITHUB_RECEIPT_PUBLIC_KEY: pinPath };
  const invoke = (environment: NodeJS.ProcessEnv, entryPreload?: string, postgresConnections = 0, installationChecks = 0, stderr = '') => {
    rmSync(env.G5_TEST_EFFECTS, { force: true });
    const child = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', '--import', 'tsx',
      ...(entryPreload ? ['--import', './test/integration/fixtures/g5-preload-driver.ts', '--import', entryPreload] : []),
      'src/entry/execution.ts', request], { env: environment, encoding: 'utf8', timeout: 10_000 });
    assert.ifError(child.error);
    assert.equal(child.status, 1);
    const absent = (output: string) => {
      for (const secret of [fixtureToken, fixtureBasic, 'swapped-installation-token']) {
        assert.equal(output.includes(secret), false, 'installation credential leaked');
      }
    };
    absent(child.stdout + child.stderr);
    assert.doesNotMatch(child.stdout + child.stderr, /private-(?:verify|sqlite)-canary/u);
    assert.equal(child.stderr, stderr);
    if (stderr) assert.equal(child.stdout, '{"status":"blocked","reason":"execution_entry_failed"}\n');
    if (entryPreload) {
      const recorded = readFileSync(env.G5_TEST_EFFECTS, 'utf8');
      absent(recorded);
      const effects = JSON.parse(recorded) as {
        launches: number; pushes: number; pulls: number; postgresConnections: number; installationChecks: number; pemOpens: number;
      };
      assert.deepEqual([effects.launches, effects.pushes, effects.pulls], [0, 0, 0]);
      assert.equal(effects.postgresConnections, postgresConnections, 'PostgreSQL checkouts');
      assert.equal(effects.installationChecks, installationChecks, 'GitHub installation preflights');
      assert.equal(effects.pemOpens, 0, 'RSA PEM opens');
    }
    return JSON.parse(child.stdout) as unknown;
  };
  const unavailable = { status: 'denied', reason: 'policy_unavailable' };
  const approval = { status: 'denied', reason: 'approval_required' };
  const invokeDeployment = (overrides: NodeJS.ProcessEnv = {}, checks = 0) => invoke({ ...env, ...overrides }, preload, 0, checks);
  assert.deepEqual(invoke(env), unavailable);
  await t.test('#473 submitExecution labels failed principal resolution through the production CLI', () => {
    writeFileSync(request, JSON.stringify(expected));
    try {
      assert.deepEqual(invoke({ ...env, G5_TEST_VERIFY: 'upstream' }, preload, 0, 1,
        '{"code":"G5_UNCLASSIFIED","at":"authorize.resolve"}\n'), { status: 'blocked', reason: 'execution_entry_failed' });
      assert.deepEqual(invokeDeployment({ G5_TEST_VERIFY: 'denied' }, 1), approval);
      assert.deepEqual(invokeDeployment({ G5_TEST_VERIFY: 'lag' }, 1), { status: 'blocked', reason: 'workflow_projection_lag' });
    } finally { writeFileSync(request, JSON.stringify(executionRequest())); }
  });
  await t.test('#473 malformed input remains an ordinary rejection with empty stderr', () => {
    writeFileSync(request, '{');
    try { assert.deepEqual(invoke(env), { status: 'rejected', reason: 'invalid_request' }); }
    finally { writeFileSync(request, JSON.stringify(executionRequest())); }
  });
  await t.test('#473 SQLite constructor failure stays policy_unavailable with empty stderr', () => {
    const corrupt = join(directory, 'corrupt-slots.sqlite');
    writeFileSync(corrupt, 'private-sqlite-canary'.repeat(32), { mode: 0o600 });
    assert.deepEqual(invokeDeployment({ G5_TEST_SLOT: corrupt }, 1), unavailable);
  });
  await t.test('off-host token reaches the approval guard', () => {
    assert.deepEqual(invokeDeployment({}, 1), approval);
  });
  await t.test('legacy PEM alone is refused', () => {
    assert.deepEqual(invokeDeployment({ G5_GITHUB_TOKEN_PATH: undefined, G5_GITHUB_RECEIPT_PUBLIC_KEY: undefined,
      G5_GITHUB_PRIVATE_KEY_PATH: key }), unavailable);
  });
  await t.test('PEM plus token is refused before opening the PEM', () => {
    assert.deepEqual(invokeDeployment({ G5_GITHUB_PRIVATE_KEY_PATH: key }), unavailable);
  });
  await t.test('installation bundle at the Codex login path is refused', () => {
    copyFileSync(tokenPath, loginPath);
    try { assert.deepEqual(invokeDeployment({ G5_GITHUB_TOKEN_PATH: loginPath }), unavailable); }
    finally { writeFileSync(loginPath, '{}'); }
  });
  for (const name of Object.keys(env).filter(name => name.startsWith('G5_GITHUB_') || name === 'G5_DOCKER_SOCKET')) {
    assert.deepEqual(invokeDeployment({ [name]: '' }), unavailable, name);
  }
  assert.deepEqual(invokeDeployment({ G5_GITHUB_TOKEN_PATH: join(directory, 'missing.json') }), unavailable);
  chmodSync(tokenPath, 0o644);
  assert.deepEqual(invokeDeployment(), unavailable);
  chmodSync(tokenPath, 0o600);
  for (const field of ['policy', 'pool', 'journal', 'verify', 'request', 'workspace', 'inventoryRoot',
    'artifactRoot', 'slotPath', 'ledgerPath', 'launcher', 'runtime', 'guest']) {
    assert.deepEqual(invokeDeployment({ G5_TEST_MISSING: field, G5_TEST_PROBE_UNAVAILABLE: field === 'guest' ? '1' : '' }), unavailable, field);
  }
  assert.deepEqual(invokeDeployment({ G5_TEST_SHARE_HOME: '1' }), unavailable);
  assert.deepEqual(invokeDeployment({ G5_TEST_SHARE_HOME: 'nfs4' }), unavailable);
  assert.deepEqual(invokeDeployment({ G5_TEST_CREDENTIAL_REF: 'other-credential' }), unavailable);

  const sharedToken = join(directory, 'work', 'installation.json');
  const sharedInventory = join(directory, 'work', 'inventory');
  copyFileSync(tokenPath, sharedToken);
  mkdirSync(sharedInventory, { mode: 0o700 });
  const writableAncestor = join(directory, 'writable');
  mkdirSync(writableAncestor, { mode: 0o700 });
  const writableToken = join(writableAncestor, 'installation.json');
  copyFileSync(tokenPath, writableToken);
  const alias = join(directory, 'inventory-alias');
  symlinkSync(spec.inventoryRoot, alias);
  const tokenAlias = join(directory, 'installation-alias');
  symlinkSync(tokenPath, tokenAlias);
  const overlappingToken = join(spec.inventoryRoot, 'installation.json');
  copyFileSync(tokenPath, overlappingToken);
  const sidecar = spec.ledgerPath + '-wal';
  copyFileSync(tokenPath, sidecar);

  for (const [name, overrides] of [
    ['token under ~/work', { G5_GITHUB_TOKEN_PATH: sharedToken }],
    ['ledger under ~/work', { G5_TEST_LEDGER: join(directory, 'work', 'publish.sqlite') }],
    ['inventory under ~/work', { G5_TEST_INVENTORY: sharedInventory }],
    // A trailing slash lets lstat see the target directory. The canonical path must still match.
    ['symlink inventory directory', { G5_TEST_INVENTORY: alias + '/' }],
    ['symlink token', { G5_GITHUB_TOKEN_PATH: tokenAlias }],
    ['token nested in inventory', { G5_GITHUB_TOKEN_PATH: overlappingToken }],
    ['token at SQLite sidecar', { G5_GITHUB_TOKEN_PATH: sidecar }],
    ['ledger identical to slot path', { G5_TEST_LEDGER: spec.slotPath }],
  ] as const) {
    await t.test(name, () => assert.deepEqual(invokeDeployment(overrides), unavailable));
  }
  for (const [name, mode] of [['group-writable ancestor', 0o720], ['world-writable ancestor', 0o702]] as const) {
    await t.test(name, () => {
      chmodSync(writableAncestor, mode);
      assert.deepEqual(invokeDeployment({ G5_GITHUB_TOKEN_PATH: writableToken }), unavailable);
    });
  }
  await t.test('hardlinked token', () => {
    const linked = join(directory, 'linked.json');
    linkSync(tokenPath, linked);
    try { assert.deepEqual(invokeDeployment({ G5_GITHUB_TOKEN_PATH: linked }), unavailable); }
    finally { rmSync(linked); }
  });
  for (const variant of ['wrong ID', 'wrong slug', 'extra repo', 'next page', 'unavailable']) {
    await t.test('installation API: ' + variant, () => {
      assert.deepEqual(invokeDeployment({ G5_TEST_INSTALLATION: variant }, 1), unavailable);
    });
  }

  const iso = (ms: number) => new Date(ms).toISOString();
  // Admission requires timeoutMs plus the 120-second publish/readback budget.
  const minimumExpiry = now + spec.timeoutMs + 120_000;
  const wrongPin = join(directory, 'wrong.pub');
  writeFileSync(wrongPin, fixtureInstallation(now).pin, { mode: 0o600 });
  await t.test('signature must match the independently configured pin', () => {
    assert.deepEqual(invokeDeployment({ G5_GITHUB_RECEIPT_PUBLIC_KEY: wrongPin }), unavailable);
  });
  for (const [name, bundle, result, checks] of [
    ['expired', installation.bundle({ expiresAt: iso(now) }), unavailable, 0],
    ['remaining TTL below minimum by 1 ms', installation.bundle({ expiresAt: iso(minimumExpiry - 1) }), unavailable, 0],
    ['remaining TTL exactly at minimum', installation.bundle({ expiresAt: iso(minimumExpiry) }), approval, 1],
    ['lifetime exceeds 1 hour', installation.bundle({ expiresAt: iso(now + 3_600_001) }), unavailable, 0],
    ['same repo, wrong App', installation.bundle({ appId: 5992877 }), unavailable, 0],
    ['same repo, wrong installation', installation.bundle({ installationId: 187497841 }), unavailable, 0],
    ['token swapped after signing', installation.bundle({}, 'swapped-installation-token'), unavailable, 0],
    ['extra permission', installation.bundle({ permissions: { ...installation.claims.permissions, issues: 'write' } }), unavailable, 0],
  ] as const) {
    await t.test(name, () => {
      writeFileSync(tokenPath, bundle);
      assert.deepEqual(invokeDeployment({}, checks), result);
    });
  }
  writeFileSync(tokenPath, installation.bundle());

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
  const privateParent = join(directory, 'private');
  mkdirSync(privateParent, { mode: 0o700 });
  const manifestPath = save('private/approved.json', JSON.stringify(manifest));
  const proofEnv = { ...env, G5_TEST_OFFLINE_POSTGRES: '1', G5_WORKER_PROOF: proofPath, G5_WORKER_PUBLIC_KEY: publicKeyPath,
    G5_MANIFEST_PATH: manifestPath, G5_POLICY_PATH: save('policy.json', JSON.stringify(spec.policy)),
    G5_PG_CONFIG_PATH: save('pg.json', JSON.stringify({ url: 'postgresql://fixture.invalid/g5' })),
    G5_JOURNAL_ROOT: journalRoot, G5_JOURNAL_WITNESS: journalWitness, G5_JOURNAL_KEY: save('journal.key', journalKey),
    G5_STOP_AUTHORITY_KEY: save('stop-authority.key', Buffer.alloc(32, 1)),
    G5_USAGE_BINDING_PATH: save('usage.json', JSON.stringify({ path: { scope: expected.path.scope, goalId: expected.path.goalId },
      billingAccountId: 'fixture-codex', costCenterId: 'fixture-builder', grant: spec.agentGrant })),
    G5_INVENTORY_ROOT: spec.inventoryRoot, G5_ARTIFACT_ROOT: spec.artifactRoot, G5_SLOT_PATH: spec.slotPath, G5_LEDGER_PATH: spec.ledgerPath,
    G5_CREDENTIAL_STATE: spec.launcher.credentialState, G5_CREDENTIAL_REF: workspace.credentialRef, G5_CREDENTIAL_TENANT: canonicalDigest(gogo),
    G5_DOCKER_BINARY: spec.dockerBinary, G5_COLIMA_BINARY: join(directory, 'fixture-colima'), G5_DAEMON_ID: spec.runtime.daemonId,
    G5_BOOT_ID: bootId, G5_HOST_ID: spec.runtime.hostId, G5_EGRESS_PREFIX: spec.launcher.egressPrefix,
    G5_WORKLOAD_IMAGE: image, G5_EGRESS_IMAGE: spec.launcher.egressImage };
  const signature = workerSignature(claims);
  const badSignature = (signature[0] === 'A' ? 'B' : 'A') + signature.slice(1);
  await t.test('exec-home custody', async t => {
    writeFileSync(proofPath, JSON.stringify({ claims, signature }));
    writeFileSync(publicKeyPath, ed25519.publicKey.export({ type: 'spki', format: 'pem' }));
    const alias = join(directory, 'private-alias');
    symlinkSync(privateParent, alias);
    const aliasedManifest = join(alias, 'approved.json');
    const allowDeleteChild = '1 64\n';
    for (const [name, nodes, path, expected] of [
      ['root-owned home', {}, manifestPath, 1],
      ['read-only filesystem root', { '/': { accessError: 'EROFS' } }, manifestPath, 1],
      ['read-only root ACL grants delete_child', { '/': { accessError: 'EROFS', acl: allowDeleteChild } }, manifestPath, 0],
      ['home with xattr and no ACL', { [directory]: { readNativeAcl: true } }, manifestPath, 1],
      ['home ACL permits listing and denies delete_child', { [directory]: { acl: '1 2\n2 64\n' } }, manifestPath, 1],
      ['home ACL read fails', { [directory]: { aclReadError: true } }, manifestPath, 0],
      ['home owned by UID 502', { [directory]: { uid: 502 } }, manifestPath, 0],
      ['writable home parent', { [dirname(directory)]: { writable: true } }, manifestPath, 0],
      ['home ACL grants delete_child', { [directory]: { acl: allowDeleteChild } }, manifestPath, 0],
      ['symlink ancestor to the same manifest', {}, aliasedManifest, 0],
      ['private parent owned by root', { [privateParent]: { uid: 0 } }, manifestPath, 0],
    ] as const) {
      await t.test(name, t => {
        if (name === 'home with xattr and no ACL' && process.platform === 'darwin') {
          const xattr = spawnSync('/usr/bin/xattr', ['-w', 'com.gogo.test-custody', 'fixture', directory], { encoding: 'utf8' });
          assert.ifError(xattr.error);
          assert.equal(xattr.status, 0, xattr.stderr);
        }
        rmSync(env.G5_TEST_EFFECTS, { force: true });
        const child = spawnSync(process.execPath, ['--import', 'tsx', '--import', './test/integration/fixtures/g5-preload-driver.ts',
          'src/entry/g5-host-preload.ts'], { encoding: 'utf8', timeout: 10_000,
          env: { ...proofEnv, G5_TEST_CUSTODY: JSON.stringify(nodes), G5_MANIFEST_PATH: path } });
        assert.ifError(child.error);
        assert.equal(child.status, 0, child.stderr);
        const { postgresConnections, manifestOpens } = JSON.parse(readFileSync(env.G5_TEST_EFFECTS, 'utf8')) as {
          postgresConnections: number; manifestOpens: number;
        };
        t.diagnostic(`expected checkouts/manifest opens ${expected}/${expected}, actual ${postgresConnections}/${manifestOpens}`);
        assert.deepEqual([postgresConnections, manifestOpens], [expected, expected]);
      });
    }
    const stageScript = `
      import assert from 'node:assert/strict';
      import { DockerLauncher, dockerClient } from './src/launcher/docker.ts';
      const { launcher: config, dockerBinary, workspace } = ${JSON.stringify(spec)};
      const launcher = new DockerLauncher(dockerClient(dockerBinary, process.env.G5_DOCKER_SOCKET),
        { ...config, egressImage: 'sha256:' + 'b'.repeat(64) });
      const turn = { provider: 'codex', tenant: config.g5Credential.tenant, request: 'g5-stage-fixture',
        nonce: '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e' };
      const stage = () => launcher.stageG5(turn, workspace.worktreeRoot, workspace.credentialRef,
        { attemptId: 'g5-stage-attempt', leaseId: 'g5-stage-lease', leaseEpoch: 1 },
        () => Promise.resolve(), AbortSignal.timeout(5000));
      if (process.env.G5_TEST_STAGE_REFUSED === '1') {
        await assert.rejects(stage, { message: 'unsafe_provider_login' });
        assert.equal(launcher.inventory.read(turn.nonce), null);
      } else {
        const mount = await stage();
        try {
          assert.equal(mount.colimaWorktree, process.platform === 'darwin' ? true : undefined);
          assert.equal(launcher.inventory.read(turn.nonce)?.phase, 'helper_removed');
          assert.equal(launcher.inventory.read(turn.nonce)?.sourceBytes, 2);
          assert.ok(mount.mounts.some(value => value.name === 'v2-login-' + turn.nonce && !value.rw));
        } finally {
          assert.equal(await mount.cleanup(), true);
        }
        assert.equal(launcher.inventory.read(turn.nonce)?.phase, 'released');
      }
    `;
    const traverseOnly = { mode: 0o711, directoryOpenDenied: true };
    for (const [name, nodes, refused] of [
      ['refuses a writable home parent', { [dirname(directory)]: { ...traverseOnly, writable: true } }, true],
      ['refuses an ancestor ACL that grants delete_child', { [directory]: { ...traverseOnly, acl: allowDeleteChild } }, true],
      ['refuses a replaced home inode', { [directory]: { ...traverseOnly, inodeChangesAfterLoginOpen: true } }, true],
      ['requires an open directory FD for .codex', { [dirname(loginPath)]: { directoryOpenDenied: true } }, true],
      ['refuses .codex when its path inode differs from the FD', { [dirname(loginPath)]: { inodeChangesAfterLoginOpen: true } }, true],
      ['stages Codex credentials through a traverse-only root-owned home and parent', {}, false],
    ] as const) {
      await t.test('stageG5 ' + name, () => {
        rmSync(env.G5_TEST_EFFECTS, { force: true });
        const child = spawnSync(process.execPath, ['--import', 'tsx', '--import', './test/integration/fixtures/g5-preload-driver.ts',
          '--input-type=module', '--eval', stageScript], { encoding: 'utf8', timeout: 10_000,
          env: { ...env, G5_TEST_STAGE_REFUSED: refused ? '1' : '0', G5_TEST_CUSTODY: JSON.stringify({
            [directory]: traverseOnly, [dirname(directory)]: traverseOnly, ...nodes,
          }) } });
        assert.ifError(child.error);
        assert.equal(child.status, 0, child.stderr);
      });
    }
  });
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
      const journalData = readFileSync(join(journalRoot, 'denials.jsonl'), 'utf8') + readFileSync(journalWitness, 'utf8');
      assert.equal(journalData.includes(fixtureToken) || journalData.includes(fixtureBasic), false, 'credential leaked into journal');
    });
  }
});
