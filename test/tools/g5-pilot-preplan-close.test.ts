import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, verify } from 'node:crypto';
import { mkdtemp, rm, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { preplanGoalCloseBytes, SignedPreplanGoalCloseSchema } from '../../src/contracts/preplan-goal-close.ts';

void test('#450 close-preplan-goal reaches pilot config validation', () => {
  const result = spawnSync(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
    'fixture-pin', 'close-preplan-goal', '/dev/null', 'pilot-goal', '/dev/null'], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.equal(result.stderr.trim(), 'config');
});

void test('#450 Owner signer binds the full Goal, create cursor, reason and evidence', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-preplan-proof-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const privatePath = join(root, 'owner.key');
  const publicPath = join(root, 'owner.pub');
  const claimsPath = join(root, 'claims.json');
  const proofPath = join(root, 'proof.json');
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const claims = {
    version: 1, action: 'close-preplan-goal', environmentId: 'pilot-fixture',
    path: { scope: { version: 1, kind: 'organization', organizationId: 'gogo', workspaceId: 'pilot', productId: 'product' },
      goalId: 'g5-' + 'a'.repeat(64) },
    owner: { actorId: 'owner-actor', principalId: 'owner-principal' },
    workflowKey: 'b'.repeat(64), lineage: '88dddb88-342f-4670-a4e3-1265c66ccdb4', generation: 0,
    createCursor: { sequence: 1, token: 'c'.repeat(64) },
    reason: { evidenceId: 'close-reason', revision: 1, digest: 'd'.repeat(64) },
    evidence: { evidenceId: 'close-evidence', revision: 1, digest: 'e'.repeat(64) },
  };
  await writeFile(privatePath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  await writeFile(publicPath, publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });
  await writeFile(claimsPath, JSON.stringify(claims), { mode: 0o600 });
  const signer = spawnSync(process.execPath, ['--import', 'tsx', 'tools/g5-owner-sign.ts', 'close-preplan-goal',
    privatePath, publicPath, claimsPath, proofPath], { encoding: 'utf8' });
  assert.equal(signer.status, 0, signer.stderr);
  const proof = SignedPreplanGoalCloseSchema.parse(JSON.parse(await readFile(proofPath, 'utf8')));
  assert.deepEqual(proof.claims, claims);
  const signature = Buffer.from(proof.signature, 'base64url');
  assert.equal(verify(null, preplanGoalCloseBytes(proof.claims), publicKey, signature), true);
  const { reason, evidence } = proof.claims;
  assert.equal(verify(null, preplanGoalCloseBytes({ ...proof.claims, reason: evidence }), publicKey, signature), false);
  assert.equal(verify(null, preplanGoalCloseBytes({ ...proof.claims, evidence: reason }), publicKey, signature), false);
});
