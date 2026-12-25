import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, verify } from 'node:crypto';
import { chmod, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { PilotOwnerRecoveryClaims, SignedPilotOwnerRecovery, verifyPilotOwnerRecovery }
  from '../../src/contracts/pilot-owner-recovery.ts';
import { canonicalDigest, canonicalize, sha256 } from '../../src/contracts/digests.ts';
import { runRenewalBytes, SignedRunRenewalSchema } from '../../src/contracts/run-renewal.ts';
import { G5AttemptReviewSchema, G5WorkerProofSchema, g5PilotEnvironment, verifyG5WorkerSignature } from '../../src/entry/g5-attempt-contracts.ts';
import { executionRequest } from '../execution/fixtures.ts';
import { readBrainInventoryPin } from '../../src/persistence/brain-inventory-pin.ts';
import { encodeBrainInventory, verifyBrainInventory } from '../../src/persistence/brain-inventory-verifier.ts';
import { g5OwnerSpkiDigest, SignedRouteChange, verifyG5RouteChangeSignature, verifyG5OwnerApproval, verifyG5RunRenewalSignature } from '../../src/persistence/g5-owner-key.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { verifiedIdentity } from '../../tools/g5-pilot.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { inventoryHex, inventoryVector } from '../brain/inventory-vector.ts';
import { pilotArtifactSigner } from '../integration/g5-pilot.ts';
import { evidence, grant, owner, run as runPath } from '../contracts/fixtures.ts';
import { delegationEnvelope, delegationEnvelopeV2, revokeDelegation } from '../contracts/delegation-fixtures.ts';

const now = Date.parse('2026-12-03T09:00:00Z');
const expiry = (ttl: number) => new Date(now + ttl).toISOString();
const clock = 'data:text/javascript,' + encodeURIComponent('Date.now = () => ' + now);
const target = { goalId: 'goal', reviewId: 'review', planDigest: 'a'.repeat(64) };
const scope = { version: 1, kind: 'organization', organizationId: 'org', workspaceId: 'ws', productId: 'app' } as const;
const deployment = { environmentId: 'pilot', policyDigest: 'b'.repeat(64), scope };

async function fixture(t: TestContext) {
  const directory = await mkdtemp(join(tmpdir(), 'g5-owner-sign-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  async function file(name: string, content: string | Buffer) {
    const path = join(directory, name);
    await writeFile(path, content, { mode: 0o600 });
    return path;
  }
  async function keys(name: string) {
    const pair = generateKeyPairSync('ed25519');
    const pem = pair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    return { ...pair, pem, key: await file(name + '.key', pem),
      pub: await file(name + '.pub', pair.publicKey.export({ type: 'spki', format: 'pem' })) };
  }
  return { file, keys, path: (name: string) => join(directory, name) };
}

function run(...args: string[]) {
  const result = spawnSync(process.execPath, ['--import', 'tsx', '--import', clock, 'tools/g5-owner-sign.ts', ...args],
    { encoding: 'utf8' });
  assert.ifError(result.error);
  return result;
}

function success(...args: string[]) {
  const result = run(...args);
  assert.equal(result.status, 0, result.stderr);
}

async function denied(output: string, pem: string, ...args: string[]) {
  const result = run(...args, output);
  assert.equal(result.status, 1, result.stderr);
  for (const line of pem.trim().split('\n')) {
    assert.equal((result.stderr + result.stdout).includes(line), false);
  }
  await assert.rejects(stat(output), { code: 'ENOENT' });
}

void test('proof CLI artifacts authenticate Owner and worker via the pilot verifier', async t => {
  t.mock.method(Date, 'now', () => now);
  const f = await fixture(t);
  for (const role of ['owner', 'worker'] as const) {
    const identity = await f.keys(role);
    const channel = role === 'owner' ? 'cli' : 'worker';
    const binding = { subject: { actorId: role, principalId: role }, epoch: 1, externalId: role,
      proofFile: f.path(role + '.json'), publicKeyFile: identity.pub };
    const claims = { ...deployment, subject: binding.subject, externalId: role, channel, sessionId: 'session',
      expiresAt: expiry(30 * 60_000) };
    const input = await f.file('claims.json', JSON.stringify(claims));
    success('proof', identity.key, identity.pub, input, binding.proofFile);
    assert.equal((await stat(binding.proofFile)).mode & 0o777, 0o600);
    const config = { ...deployment, identities: { owner: binding, worker: binding } } as PilotConfig;
    const verified = await verifiedIdentity(config, role);
    assert.deepEqual(await verified.verify(verified.proof), { channel, externalId: role, sessionId: 'session' });
    await assert.rejects(verifiedIdentity(config, role === 'owner' ? 'worker' : 'owner'), /credential/u);
    await assert.rejects(verifiedIdentity({ ...config, scope: { ...scope, productId: 'other' } }, role), /credential/u);
    await assert.rejects(verifiedIdentity({ ...config, identities: { ...config.identities,
      [role]: { ...binding, externalId: 'other' } } }, role), /credential/u);
    for (const ttl of [30 * 60_000 + 1, -1]) {
      await f.file('claims.json', JSON.stringify({ ...claims, expiresAt: expiry(ttl) }));
      await denied(f.path('invalid-proof'), identity.pem, 'proof', identity.key, identity.pub, input);
    }
  }
});

void test('#439 pilot fixture can sign the same verification before and after grant issuance', async t => {
  const f = await fixture(t);
  const signer = await f.keys('owner');
  const signArtifact = pilotArtifactSigner(f.path('.'), signer.key, signer.pub, t.signal);
  const verifier = grant(owner, { version: 1, capabilityId: 'verify-task', action: 'verify', purpose: 'verify',
    resource: { kind: 'task', scope: runPath.scope, resourceId: runPath.taskId }, exportAllowed: false }, 'verifier');
  const claims = { action: 'record-verification', environmentId: deployment.environmentId, check: {
    path: runPath, verificationCheckId: 'check', exactRevision: target.planDigest, result: 'pass', evidence, verifiedBy: owner, grant: verifier,
  } };
  const name = 'verification-' + canonicalDigest(claims.check);
  const before = await signArtifact('verification', name, claims);
  const after = await signArtifact('verification', name, claims);
  assert.notEqual(before, after);
  assert.deepEqual(await readFile(before), await readFile(after));
});

void test('inventory CLI signs canonical bytes including zero rows, checked against the deployment pin', async t => {
  const f = await fixture(t);
  const signer = await f.keys('inventory');
  const spki = signer.publicKey.export({ type: 'spki', format: 'der' });
  for (const [label, bytes, rows] of [
    ['vector', Buffer.from(inventoryHex, 'hex'), inventoryVector],
    ['empty', encodeBrainInventory('dev-fixture', []), []],
  ] as const) {
    const pin = { environment_id: 'dev-fixture', inventory_digest: sha256(bytes),
      public_key_spki: spki.toString('base64'), key_id: sha256(spki) };
    const pinPath = await f.file('pin.json', JSON.stringify(pin));
    const artifact = await f.file('inventory.bin', bytes);
    const output = f.path(label + '.sig');
    success('inventory', signer.key, pinPath, artifact, output);
    const signature = await readFile(output);
    assert.equal(signature.length, 64);
    assert.equal((await stat(output)).mode & 0o777, 0o600);
    const trusted = await readBrainInventoryPin(pinPath);
    assert.deepEqual(verifyBrainInventory(await readFile(artifact), signature, trusted), rows);
    const changed = (original: Buffer) => {
      const copy = Buffer.from(original);
      copy.writeUInt8(copy.readUInt8(0) ^ 1, 0);
      return copy;
    };
    assert.throws(() => verifyBrainInventory(changed(bytes), signature, trusted), /digest_mismatch/u);
    assert.throws(() => verifyBrainInventory(bytes, changed(signature), trusted), /signature_invalid/u);
    await f.file('pin.json', JSON.stringify({ ...pin, inventory_digest: sha256(changed(bytes)) }));
    await denied(f.path('invalid-signature'), signer.pem, 'inventory', signer.key, pinPath, artifact);
  }
});

void test('approval CLI artifact passes real approval verifier with independent tuple and DB pin', async t => {
  t.mock.method(Date, 'now', () => now);
  const f = await fixture(t);
  const signer = await f.keys('owner');
  const pin = sha256(signer.publicKey.export({ type: 'spki', format: 'der' }));
  let storedPin = pin;
  const sql: Sql = { query: (statement, parameters) => {
    assert.match(statement, /FROM v2\.g5_owner_key_pin/u);
    const rows = parameters?.[0] === deployment.environmentId ? [{ spki_digest: storedPin }] : [];
    return Promise.resolve({ rows, rowCount: rows.length });
  } };
  const input = await f.file('claims.json', JSON.stringify({ ...target, expiresAt: expiry(5 * 60_000) }));
  const output = f.path('approval.json');
  success('approval', signer.key, signer.pub, input, output);
  assert.equal((await stat(output)).mode & 0o777, 0o600);
  const approval = JSON.parse(await readFile(output, 'utf8')) as unknown;
  const check = (expected = target) =>
    verifyG5OwnerApproval(sql, deployment.environmentId, signer.publicKey, expected, approval);
  await check();
  storedPin = '0'.repeat(64);
  await assert.rejects(check(), /key_pin/u);
  storedPin = pin;
  for (const change of [{ goalId: 'other-goal' }, { reviewId: 'other-review' }, { planDigest: 'c'.repeat(64) }]) {
    await assert.rejects(check({ ...target, ...change }), /g5_owner_approval/u);
  }
  for (const ttl of [5 * 60_000 + 1, -1]) {
    await f.file('claims.json', JSON.stringify({ ...target, expiresAt: expiry(ttl) }));
    await denied(f.path('invalid-approval'), signer.pem, 'approval', signer.key, signer.pub, input);
  }
});

void test('#365 Owner signer binds Run to its own action and review', async t => {
  t.mock.method(Date, 'now', () => now);
  const f = await fixture(t);
  const signer = await f.keys('owner');
  const pin = sha256(signer.publicKey.export({ type: 'spki', format: 'der' }));
  const sql: Sql = { query: () => Promise.resolve({ rows: [{ spki_digest: pin }], rowCount: 1 }) };
  const input = await f.file('claims.json', JSON.stringify({ ...target, action: 'run', expiresAt: expiry(60_000) }));
  const output = f.path('run.json');
  success('run', signer.key, signer.pub, input, output);
  const proof: unknown = JSON.parse(await readFile(output, 'utf8'));
  const verify = (action: 'approve' | 'run', expected = target) =>
    verifyG5OwnerApproval(sql, deployment.environmentId, signer.publicKey, expected, proof, action);
  await verify('run');
  await assert.rejects(verify('approve'), /g5_owner_approval/u);
  await assert.rejects(verify('run', { ...target, reviewId: 'other-review' }), /g5_owner_approval/u);
  await denied(f.path('invalid-approval'), signer.pem, 'approval', signer.key, signer.pub, input);
});

const renewalClaims = {
  version: 1, environmentId: 'pilot', scopeId: 'organization|org|ws|app', logicalRunId: 'run-1',
  requestRevision: 3, planDigest: target.planDigest, approvalId: 'approval',
  predecessorGrantRef: { grantId: 'old-grant', revision: 1, revokeEpoch: 0 },
  successorGrantRef: { grantId: 'new-grant', revision: 1, revokeEpoch: 0 },
  grantee: { actorId: 'owner', principalId: 'owner-pilot' }, capabilityDigest: 'b'.repeat(64),
  allowedActionsDigest: 'c'.repeat(64), resourceDigest: 'd'.repeat(64), policyVersion: 'policy-1',
  scopeEpoch: 2, denyWatermark: 4, budgetLimitRef: 'budget-1', notBefore: expiry(0),
  expiresAt: expiry(60_000), nonce: 'renewal-nonce', commandId: 'renewal-1', expectedGeneration: 5,
} as const;

void test('#379 Owner CLI signs a scoped renewal', async t => {
  const f = await fixture(t);
  const signer = await f.keys('owner');
  const input = await f.file('renewal-claims.json', JSON.stringify(renewalClaims));
  const output = f.path('renewal.json');
  success('renew', signer.key, signer.pub, input, output);
  assert.equal((await stat(output)).mode & 0o777, 0o600);

  const signed = SignedRunRenewalSchema.parse(JSON.parse(await readFile(output, 'utf8')));
  const vector = '{"claims":{"allowedActionsDigest":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",'
    + '"approvalId":"approval","budgetLimitRef":"budget-1",'
    + '"capabilityDigest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",'
    + '"commandId":"renewal-1","denyWatermark":4,"environmentId":"pilot","expectedGeneration":5,'
    + '"expiresAt":"2026-12-03T09:01:00.000Z","grantee":{"actorId":"owner","principalId":"owner-pilot"},'
    + '"logicalRunId":"run-1","nonce":"renewal-nonce","notBefore":"2026-12-03T09:00:00.000Z",'
    + '"planDigest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","policyVersion":"policy-1",'
    + '"predecessorGrantRef":{"grantId":"old-grant","revision":1,"revokeEpoch":0},"requestRevision":3,'
    + '"resourceDigest":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",'
    + '"scopeEpoch":2,"scopeId":"organization|org|ws|app",'
    + '"successorGrantRef":{"grantId":"new-grant","revision":1,"revokeEpoch":0},"version":1},'
    + '"command":"RenewRunAuthorization"}';
  assert.deepEqual(runRenewalBytes(signed.claims), Buffer.from(vector, 'utf8'));

  const spki = signer.publicKey.export({ type: 'spki', format: 'der' });
  let pinned = sha256(spki);
  const sql: Sql = { query(statement, parameters) {
    assert.match(statement, /FROM v2\.g5_owner_key_pin/u);
    assert.deepEqual(parameters, [deployment.environmentId]);
    return Promise.resolve({ rows: [{ spki, spki_digest: pinned }], rowCount: 1 });
  } };
  const verify = (proof: unknown, environment = deployment.environmentId) => verifyG5RunRenewalSignature(sql, environment, proof);
  assert.deepEqual(await verify(signed), renewalClaims);
  await assert.rejects(verify(signed, 'other-pilot'), /g5_owner_renewal_environment/u);
  await assert.rejects(verify({ ...signed, claims: { ...signed.claims, approvalId: 'other-approval' } }), /g5_owner_renewal_signature/u);
  pinned = '0'.repeat(64);
  await assert.rejects(verify(signed), /g5_owner_key_pin/u);
  // The host's renew-export draft signs to the same proof, and a draft whose byte copy differs is refused.
  const signingBytesBase64 = runRenewalBytes(signed.claims).toString('base64');
  const draft = await f.file('renewal-draft.json', JSON.stringify({ claims: renewalClaims, signingBytesBase64 }));
  const fromDraft = f.path('renewal-from-draft.json');
  success('renew', signer.key, signer.pub, draft, fromDraft);
  assert.deepEqual(JSON.parse(await readFile(fromDraft, 'utf8')), signed);
  const altered = runRenewalBytes({ ...signed.claims, approvalId: 'other-approval' }).toString('base64');
  const mismatched = await f.file('renewal-mismatched-draft.json', JSON.stringify({ claims: renewalClaims, signingBytesBase64: altered }));
  await denied(f.path('mismatched-renewal'), signer.pem, 'renew', signer.key, signer.pub, mismatched);
  const extra = await f.file('renewal-extra-draft.json', JSON.stringify({ claims: renewalClaims, signingBytesBase64, note: 'unsigned' }));
  await denied(f.path('extra-renewal'), signer.pem, 'renew', signer.key, signer.pub, extra);
  await f.file('renewal-claims.json', JSON.stringify({ ...renewalClaims, goalId: 'unsigned-identity-shortcut' }));
  await denied(f.path('invalid-renewal'), signer.pem, 'renew', signer.key, signer.pub, input);
});

void test('signer rejects unsafe key custody and preserves existing output', async t => {
  const f = await fixture(t);
  const signer = await f.keys('owner');
  const different = await f.keys('different');
  const input = await f.file('claims.json', JSON.stringify({ ...target, expiresAt: expiry(60_000) }));
  const output = f.path('approval.json');
  const wrongType = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  await denied(output, wrongType, 'approval', await f.file('ec.key', wrongType), signer.pub, input);
  await symlink(signer.key, f.path('linked.key'));
  await denied(output, signer.pem, 'approval', f.path('linked.key'), signer.pub, input);
  await chmod(signer.key, 0o644);
  await denied(output, signer.pem, 'approval', signer.key, signer.pub, input);
  await chmod(signer.key, 0o600);
  await denied(output, signer.pem, 'approval', signer.key, different.pub, input);
  await f.file('approval.json', 'existing artifact');
  const result = run('approval', signer.key, signer.pub, input, output);
  assert.equal(result.status, 1);
  assert.equal(await readFile(output, 'utf8'), 'existing artifact');
});

void test('attempt signer requires independent evidence and confirmation before writing the signed artifact', async t => {
  t.mock.method(Date, 'now', () => now);
  const f = await fixture(t);
  const issuer = await f.keys('issuer');
  const request = executionRequest();
  const claims = { channel: 'worker', externalId: 'worker-ext', sessionId: request.sessionId,
    subject: { actorId: 'worker', principalId: 'worker-principal' }, requestDigest: canonicalDigest(request), expiresAt: expiry(60_000) };
  const review = G5AttemptReviewSchema.parse({ claims, request, environmentId: g5PilotEnvironment, attemptId: request.attemptId,
    scope: request.path.scope, policyDigest: 'a'.repeat(64), isolationDigest: 'b'.repeat(64) });
  const source = await f.file('attempt-review.json', JSON.stringify(review));
  const evidence = await f.file('trusted-attempt.json', JSON.stringify(review));
  const output = f.path('signed-attempt.json');
  const run = (confirmation: string) => spawnSync(process.execPath,
    ['--import', 'tsx', '--import', clock, 'tools/g5-owner-sign.ts', 'attempt', issuer.key, issuer.pub, source, output],
    { env: { ...process.env, G5_ATTEMPT_EVIDENCE: evidence }, input: confirmation + '\n', encoding: 'utf8' });
  const digest = canonicalDigest(claims);
  await f.file('trusted-attempt.json', JSON.stringify({ ...review, claims: { ...claims, sessionId: 'other-session' } }));
  assert.equal(run(digest).status, 1);
  await assert.rejects(stat(output), { code: 'ENOENT' });
  await f.file('trusted-attempt.json', JSON.stringify(review));
  assert.equal(run('wrong-digest').status, 1);
  await assert.rejects(stat(output), { code: 'ENOENT' });
  const result = run(digest);
  assert.equal(result.status, 0, result.stderr);
  const proof = G5WorkerProofSchema.parse(JSON.parse(await readFile(output, 'utf8')));
  assert.deepEqual(proof.claims, claims);
  assert.ok(verifyG5WorkerSignature(proof, issuer.publicKey));
});


void test('#459 Owner signer binds role, revision and exact route price', async t => {
  const f = await fixture(t);
  const key = await f.keys('route-owner');
  const before = { provider: 'openrouter', model: 'openai/gpt-6.2-sol', family: 'gpt', upstream: 'openai',
    maxPrice: { prompt: 5, completion: 30, request: 0, image: 0 } };
  const claims = { version: 1, environmentId: deployment.environmentId, scope, goalId: target.goalId, runId: 'run',
    role: 'investigator', expectedRevision: 1, planDigest: target.planDigest, registryDigest: deployment.policyDigest,
    before, after: { ...before, model: 'openai/gpt-6.2-astra', maxPrice: { ...before.maxPrice, request: 0.05 } },
    nonce: 'route-proof', expiresAt: expiry(60_000) };
  const input = await f.file('route-claims.json', JSON.stringify(claims));
  const output = f.path('route-proof.json');
  success('route-change', key.key, key.pub, input, output);
  const proof = SignedRouteChange.parse(JSON.parse(await readFile(output, 'utf8')));
  assert.deepEqual(proof.claims, claims);
  assert.equal((await stat(output)).mode & 0o777, 0o600);
  assert.equal(verifyG5RouteChangeSignature(key.publicKey, proof), true);
  assert.equal(verifyG5RouteChangeSignature(key.publicKey, { ...proof, claims: { ...proof.claims, expectedRevision: 2 } }), false);
});


void test('#497 Owner signer binds recovery action and canonical claims', async t => {
  const { file, keys, path } = await fixture(t);
  const signer = await keys('owner-recovery');
  const other = await keys('other-recovery');
  const hex = 'a'.repeat(64);
  const common = { version: 1, owner, environmentId: deployment.environmentId, policyDigest: deployment.policyDigest,
    scopeEpoch: 1, expiresAt: expiry(300_000) };
  const release = PilotOwnerRecoveryClaims.parse({ ...common, action: 'release-stopped-claim', path: runPath,
    attemptId: hex, requestId: 'claim', requestDigest: hex, leaseId: 'lease', leaseEpoch: 1, evidenceDigest: hex });
  const close = PilotOwnerRecoveryClaims.parse({ ...common, action: 'close-unadmitted-goal',
    path: { scope: runPath.scope, goalId: runPath.goalId }, planId: runPath.planId, planDigest: hex,
    approvalId: 'approval', workflowKey: hex, lineage: 'd88e4393-eb9d-4507-b045-3366aabe3b7c',
    generation: 0, revision: 4, cursor: { sequence: 4, token: hex }, reason: evidence, evidence });
  for (const claims of [release, close]) {
    const input = await file(claims.action + '-claims.json', JSON.stringify(claims));
    const output = path(claims.action + '-proof.json');
    success(claims.action, signer.key, signer.pub, input, output);
    const proof = SignedPilotOwnerRecovery.parse(JSON.parse(await readFile(output, 'utf8')));
    assert.equal(canonicalize(1, proof.claims), canonicalize(1, claims));
    assert.ok(verify(null, Buffer.from(canonicalize(1, claims)), signer.publicKey, Buffer.from(proof.signature, 'base64url')));
    assert.ok(verifyPilotOwnerRecovery(proof, signer.publicKey));
    assert.equal(verifyPilotOwnerRecovery(proof, other.publicKey), false);
    assert.equal(verifyPilotOwnerRecovery({ ...proof, claims: { ...proof.claims, scopeEpoch: 2 } }, signer.publicKey), false);
    assert.equal(verifyPilotOwnerRecovery({ ...proof, claims: claims.action === release.action ? close : release }, signer.publicKey), false);
    const otherAction = claims.action === release.action ? close.action : release.action;
    await denied(path(otherAction + '-bad-proof.json'), signer.pem, otherAction, signer.key, signer.pub, input);
  }
});

void test('#545 Owner CLI signs canonical same-deployment caller reissue claims', async t => {
  const f = await fixture(t);
  const signer = await f.keys('owner');
  const ref = (grantId: string) => ({ grantId, revision: 1, revokeEpoch: 0 });
  const draft = {
    planDigest: target.planDigest, version: 1, action: 'reissue-caller-grants', mode: 'same-deployment',
    environmentId: g5PilotEnvironment, policyDigest: deployment.policyDigest,
    owner, ownerEpoch: 1, path: { scope, goalId: target.goalId, planId: 'plan' },
    runId: 'run-1', logicalRunId: 'logical-run-1', workflowLineage: '10000000-0000-4000-8000-000000000001',
    expectedGeneration: 1, approvalId: 'approval', nonce: 'reissue-nonce',
    predecessors: { 'goal.create': ref('create'), 'goal.control.owner': ref('control'), 'goal.read': ref('read') },
    sourceCustodyDigest: 'c'.repeat(64), issuedAt: expiry(0), expiresAt: expiry(15 * 60_000),
  };
  const input = await f.file('caller-reissue.json', JSON.stringify(draft));
  const output = f.path('caller-reissue-signed.json');
  success('reissue-caller-grants', signer.key, signer.pub, input, output);
  const signed = JSON.parse(await readFile(output, 'utf8')) as { claims: unknown; signature: string };
  assert.deepEqual(signed.claims, draft);
  assert.ok(verify(null, Buffer.from(canonicalize(1, draft)), signer.publicKey, Buffer.from(signed.signature, 'base64url')));
  for (const invalid of [{ transitionReceiptId: 'a'.repeat(64) }, { sourceCustodyDigest: undefined },
    { expiresAt: expiry(15 * 60_000 + 1) }, { expiresAt: expiry(0) }]) {
    await f.file('caller-reissue.json', JSON.stringify({ ...draft, ...invalid }));
    await denied(f.path('invalid-reissue'), signer.pem, 'reissue-caller-grants', signer.key, signer.pub, input);
  }
});

void test('#246 enroll-delegation signs the envelope digest only with the pinned Owner key', async t => {
  const f = await fixture(t);
  const signer = await f.keys('owner');
  const other = await f.keys('other');
  const subject = (name: string) => ({ actorId: name, principalId: name });
  const draft = delegationEnvelope({ environmentId: deployment.environmentId, policyDigest: deployment.policyDigest,
    rolePolicyId: 'g5-macmini-pilot', ownerKeyDigest: g5OwnerSpkiDigest(signer.publicKey), scope,
    issuer: subject('g5-delegation-issuer'), builder: subject('g5-worker'), now });
  const input = await f.file('delegation-envelope.json', JSON.stringify(draft));
  const output = f.path('delegation-envelope.signed.json');
  success('enroll-delegation', signer.key, signer.pub, input, output);
  const signed = JSON.parse(await readFile(output, 'utf8')) as { claims: unknown; signature: string };
  assert.deepEqual(signed.claims, draft);
  assert.ok(verify(null, Buffer.from(canonicalDigest(draft), 'ascii'), signer.publicKey, Buffer.from(signed.signature, 'base64url')));
  assert.equal((await stat(output)).mode & 0o777, 0o600);
  // The key bytes never cross argv: the paths are the only arguments, and a mismatched pin signs nothing.
  await denied(f.path('wrong-pin.json'), other.pem, 'enroll-delegation', other.key, other.pub, input);
  for (const [name, invalid] of Object.entries({
    expired: { ...draft, notBefore: expiry(-2 * 60 * 60_000), expiresAt: expiry(-60_000), lifecycle: { ...draft.lifecycle, horizon: expiry(-60_000) } },
    unknown: { ...draft, delegate: true },
    action: { ...draft, action: 'revoke-delegation' },
  })) {
    const bad = await f.file('delegation-' + name + '.json', JSON.stringify(invalid));
    await denied(f.path('delegation-' + name + '.signed.json'), signer.pem, 'enroll-delegation', signer.key, signer.pub, bad);
  }
});

void test('#246 revoke-delegation signs a short-lived revoke for the active digest and epoch', async t => {
  const f = await fixture(t);
  const signer = await f.keys('owner');
  const draft = revokeDelegation({ environmentId: deployment.environmentId, activeDigest: 'c'.repeat(64), expectedEpoch: 0, now });
  const input = await f.file('delegation-revoke.json', JSON.stringify(draft));
  const output = f.path('delegation-revoke.signed.json');
  success('revoke-delegation', signer.key, signer.pub, input, output);
  const signed = JSON.parse(await readFile(output, 'utf8')) as { claims: unknown; signature: string };
  assert.deepEqual(signed.claims, draft);
  assert.ok(verify(null, Buffer.from(canonicalDigest(draft), 'ascii'), signer.publicKey, Buffer.from(signed.signature, 'base64url')));
  for (const [name, invalid] of Object.entries({
    long: { ...draft, expiresAt: expiry(5 * 60_000 + 1) },
    expired: { ...draft, issuedAt: expiry(-120_000), expiresAt: expiry(-60_000) },
    epoch: { ...draft, expectedEpoch: -1 },
  })) {
    const bad = await f.file('delegation-revoke-' + name + '.json', JSON.stringify(invalid));
    await denied(f.path('delegation-revoke-' + name + '.signed.json'), signer.pem, 'revoke-delegation', signer.key, signer.pub, bad);
  }
});

void test('#246/B3 enroll-delegation-v2 signs the v2 envelope only with the pinned Owner key; v1 verb refuses it', async t => {
  const f = await fixture(t);
  const signer = await f.keys('owner');
  const other = await f.keys('other');
  const subject = (name: string) => ({ actorId: name, principalId: name });
  const draft = delegationEnvelopeV2({ environmentId: deployment.environmentId, policyDigest: deployment.policyDigest,
    rolePolicyId: 'g5-macmini-pilot', ownerKeyDigest: g5OwnerSpkiDigest(signer.publicKey), scope,
    issuer: subject('g5-delegation-issuer'), builder: subject('g5-worker'), verifier: subject('g5-qa-verifier'), now });
  const input = await f.file('delegation-envelope-v2.json', JSON.stringify(draft));
  const output = f.path('delegation-envelope-v2.signed.json');
  success('enroll-delegation-v2', signer.key, signer.pub, input, output);
  const signed = JSON.parse(await readFile(output, 'utf8')) as { claims: unknown; signature: string };
  assert.deepEqual(signed.claims, draft);
  assert.ok(verify(null, Buffer.from(canonicalDigest(draft), 'ascii'), signer.publicKey, Buffer.from(signed.signature, 'base64url')));
  assert.equal((await stat(output)).mode & 0o777, 0o600);
  await denied(f.path('v2-wrong-pin.json'), other.pem, 'enroll-delegation-v2', other.key, other.pub, input);
  // The v1 verb never signs a v2 envelope, and the v2 verb never signs a v1 one.
  await denied(f.path('v2-by-v1.json'), signer.pem, 'enroll-delegation', signer.key, signer.pub, input);
  const v1 = await f.file('delegation-envelope-v1.json', JSON.stringify(delegationEnvelope({ environmentId: deployment.environmentId,
    policyDigest: deployment.policyDigest, rolePolicyId: 'g5-macmini-pilot', ownerKeyDigest: g5OwnerSpkiDigest(signer.publicKey),
    scope, issuer: subject('g5-delegation-issuer'), builder: subject('g5-worker'), now })));
  await denied(f.path('v1-by-v2.json'), signer.pem, 'enroll-delegation-v2', signer.key, signer.pub, v1);
  const sameAsBuilder = await f.file('delegation-v2-self.json', JSON.stringify({ ...draft,
    roles: draft.roles.map(role => role.role === 'verifier' ? { ...role, subject: subject('g5-worker') } : role) }));
  await denied(f.path('delegation-v2-self.signed.json'), signer.pem, 'enroll-delegation-v2', signer.key, signer.pub, sameAsBuilder);
});
