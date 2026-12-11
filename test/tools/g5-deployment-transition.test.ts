import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, verify } from 'node:crypto';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { deploymentTransitionBytes, SignedDeploymentTransitionSchema } from '../../src/contracts/deployment-transition.ts';
import { legacyDeploymentPolicyDigest, requireDeploymentPolicyDelta } from '../../src/persistence/deployment-transition.ts';
import { configSchema } from '../../tools/g5-pilot.ts';
import { decisions, generate } from './g5-config-fixture.ts';

void test('#441 transition-deployment reaches the release guard through the pilot CLI', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-transition-cli-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const output = join(root, 'generated');
  const choice = decisions(root);
  await mkdir(choice.custody.directory);
  await mkdir(join(root, 'witness'));
  for (const [path, login] of [[choice.database.app, 'g5_exec_app'], [choice.database.doctor, 'g5_doctor'],
    [choice.database.provision, 'g5_provision']] as const) {
    await writeFile(path, 'postgres://' + login + ':fixture@127.0.0.1:55432/pilot', { mode: 0o600 });
  }
  await writeFile(choice.custody.keyFile, 'fixture', { mode: 0o600 });
  await writeFile(input, JSON.stringify(choice));
  const generated = generate(input, output);
  assert.equal(generated.status, 0, generated.stderr);
  const configPath = join(output, 'pilot.json');
  const config = configSchema.parse(JSON.parse(await readFile(configPath, 'utf8')));
  const source = { ...config.rolePolicy, operations: config.rolePolicy.operations
    .filter(row => row.operationId !== 'usage.append').map(row => row.operationId === 'grant.issue_root'
      ? { ...row, resourceKinds: row.resourceKinds.filter(kind => kind !== 'task' && kind !== 'usage') } : row) };
  const sourcePath = join(root, 'source.json');
  const proofPath = join(root, 'transition.json');
  requireDeploymentPolicyDelta(source, config.rolePolicy);
  assert.equal(legacyDeploymentPolicyDigest(source), '49c179eb384fb62b942f4ebad7199bc5c1c3215814827abd925316eee4c9240f');
  const release = 'f'.repeat(40);
  const claims = {
    version: 1, action: 'transition-deployment', environmentId: config.environmentId,
    releaseSha: release, fromPolicyDigest: legacyDeploymentPolicyDigest(source), toPolicyDigest: config.policyDigest,
    delta: { usageAppend: { channel: 'worker', resourceKind: 'usage', purpose: 'metering' },
      issueRoot: { role: 'owner', resourceKinds: ['task', 'usage'] } },
    runId: config.dispatch!.runId, logicalRunId: 'fixture-logical-run', goalId: 'fixture-goal',
    workflowId: 'fixture-workflow', workflowLineage: '88dddb88-342f-4670-a4e3-1265c66ccdb4', expectedGeneration: 0,
    planDigest: 'a'.repeat(64), approvalId: 'fixture-approval', nonce: 'fixture-nonce',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const keys = generateKeyPairSync('ed25519');
  await writeFile(sourcePath, JSON.stringify(source), { mode: 0o600 });
  const [privatePath, publicPath, claimsPath] = ['owner.key', 'owner.pub', 'claims.json'].map(name => join(root, name));
  await writeFile(privatePath!, keys.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  await writeFile(publicPath!, keys.publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });
  await writeFile(claimsPath!, JSON.stringify(claims), { mode: 0o600 });
  const signed = spawnSync(process.execPath, ['--import', 'tsx', 'tools/g5-owner-sign.ts',
    'transition-deployment', privatePath!, publicPath!, claimsPath!, proofPath], { encoding: 'utf8' });
  assert.equal(signed.status, 0, signed.stderr);
  const proof = SignedDeploymentTransitionSchema.parse(JSON.parse(await readFile(proofPath, 'utf8')));
  assert.deepEqual(proof.claims, claims);
  assert.ok(verify(null, deploymentTransitionBytes(proof.claims), keys.publicKey, Buffer.from(proof.signature, 'base64url')));
  await writeFile(config.dispatch!.attempt!.workerProofPublicKey,
    keys.publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });
  const run = spawnSync(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
    join(root, 'test-pin'), 'transition-deployment', configPath, sourcePath, proofPath], { encoding: 'utf8' });
  assert.equal(run.status, 1);
  assert.match(run.stderr, /^transition_release\n$/u);
});
