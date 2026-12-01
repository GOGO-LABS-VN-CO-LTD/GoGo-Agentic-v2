import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { OPERATION_REGISTRY } from '../../src/contracts/policy.ts';
import { gogo, worker } from '../contracts/fixtures.ts';
import { bootId, image, limits } from './fake-daemon.ts';
import { executionRequest } from './fixtures.ts';

void test('G5 production entry composes only a fully configured trusted preload', t => {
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
  const write = { baseSha: 'a'.repeat(40), baseRef: 'refs/heads/main', file: 'README.md', key: 'g5-fixture' };
  const expected = executionRequest({ repositoryId, write });
  const workspace = { version: 1, scope: gogo, repositoryId, worktreeId: expected.worktreeId,
    canonicalRef: write.baseRef, baseOid: write.baseSha, tenantRoot: directory, worktreeRoot: join(directory, 'work/trees'),
    credentialRef: 'g5-fixture', allowedPaths: [write.file], allowedPathsDigest: canonicalDigest([write.file]) };
  const spec = { request: expected, workspace, subject: worker, queueId: 'g5-fixture', agentId: 'g5-fixture',
    policy: { environmentId: 'dev-fixture', rolePolicy: { version: 1, policyId: 'g5-fixture', operations: OPERATION_REGISTRY } },
    agentGrant: { grantId: 'g5-fixture', revision: 1, revokeEpoch: 0 }, approvalGrantPolicyVersion: 'g5-fixture',
    credentials: { externalId: 'g5-fixture', sessionId: expected.sessionId },
    prompt: 'Update README.md', timeoutMs: 60_000, inventoryRoot: join(directory, 'inventory'),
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
config.configureExecutionDeployment(deployment)
`);
  const env = { ...process.env, G5_TEST_ROOT: directory, G5_TEST_TREE: workspace.worktreeRoot,
    G5_TEST_EFFECTS: join(directory, 'effects.json'), G5_GITHUB_APP_ID: '5992876', G5_GITHUB_INSTALLATION_ID: '187497840',
    G5_GITHUB_REPOSITORY_ID: '1476144936', G5_GITHUB_PRIVATE_KEY_PATH: key,
    G5_DOCKER_SOCKET: 'unix:///Users/gogo-exec/.colima/g5/docker.sock' };
  const invoke = (environment: NodeJS.ProcessEnv, configured = true) => {
    const result = (() => {
      try {
        return execFileSync(process.execPath, ['--import', 'tsx', ...(configured ? ['--import', './test/integration/fixtures/g5-preload-driver.ts', '--import', preload] : []),
          'src/entry/execution.ts', request], { env: environment, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
      } catch (error) {
        assert.ok(error instanceof Error && 'stdout' in error && 'status' in error);
        assert.equal(error.status, 1);
        return String(error.stdout);
      }
    })();
    return JSON.parse(result) as unknown;
  };
  const unavailable = { status: 'denied', reason: 'policy_unavailable' };
  assert.deepEqual(invoke(env, false), unavailable);
  for (const name of Object.keys(env).filter(name => name.startsWith('G5_GITHUB_') || name === 'G5_DOCKER_SOCKET')) {
    assert.deepEqual(invoke({ ...env, [name]: '' }), unavailable, name);
  }
  assert.deepEqual(invoke({ ...env, G5_GITHUB_PRIVATE_KEY_PATH: join(directory, 'missing.pem') }), unavailable);
  chmodSync(key, 0o644);
  assert.deepEqual(invoke(env), unavailable);
  chmodSync(key, 0o600);
  for (const field of ['policy', 'pool', 'journal', 'verify', 'request', 'workspace', 'inventoryRoot',
    'artifactRoot', 'slotPath', 'ledgerPath', 'launcher', 'runtime', 'guest']) {
    assert.deepEqual(invoke({ ...env, G5_TEST_MISSING: field, G5_TEST_PROBE_UNAVAILABLE: field === 'guest' ? '1' : '' }), unavailable, field);
  }
  assert.deepEqual(invoke({ ...env, G5_TEST_SHARE_HOME: '1' }), unavailable);
  assert.deepEqual(invoke({ ...env, G5_TEST_SHARE_HOME: 'nfs4' }), unavailable);
  const effects = JSON.parse(readFileSync(env.G5_TEST_EFFECTS, 'utf8')) as { launches: number };
  assert.equal(effects.launches, 0);
  assert.deepEqual(invoke(env), { status: 'denied', reason: 'approval_required' });
});
