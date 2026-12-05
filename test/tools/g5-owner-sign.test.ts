import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { chmod, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { canonicalDigest, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { G5AttemptReviewSchema, G5WorkerProofSchema, g5PilotEnvironment, verifyG5WorkerSignature } from '../../src/entry/g5-attempt-contracts.ts';
import { sandboxPublishArguments } from '../../src/contracts/execution.ts';
import { pilotTaskGraph, pilotTarget, pilotWriteKey } from '../../src/entry/g5-pilot-dispatch-config.ts';
import { pilotPlanPath } from '../../tools/g5-pilot-dispatch.ts';
import { planAuthority, planningMetadata, task as sampleTask } from '../contracts/fixtures.ts';
import { executionRequest } from '../execution/fixtures.ts';
import { readBrainInventoryPin } from '../../src/persistence/brain-inventory-pin.ts';
import { encodeBrainInventory, verifyBrainInventory } from '../../src/persistence/brain-inventory-verifier.ts';
import { verifyG5OwnerApproval } from '../../src/persistence/g5-owner-key.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { verifiedIdentity } from '../../tools/g5-pilot.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { inventoryHex, inventoryVector } from '../brain/inventory-vector.ts';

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
  return runWithInput(undefined, ...args);
}

function runWithInput(input: string | undefined, ...args: string[]) {
  const result = spawnSync(process.execPath, ['--import', 'tsx', '--import', clock, 'tools/g5-owner-sign.ts', ...args],
    { encoding: 'utf8', input });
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

void test('two-task approval CLI refuses a review that removes B or its dependency', async t => {
  t.mock.method(Date, 'now', () => now);
  const f = await fixture(t);
  const signer = await f.keys('two-task-owner');
  const selection = { profile: 'two-task' as const, runId: 'review-run', scope, agentId: 'codex',
    baseSha: 'a'.repeat(40), repositoryId: 'b'.repeat(64), target: pilotTarget };
  const path = pilotPlanPath(selection, selection.runId);
  const writeFor = (taskId: string) => ({
    key: pilotWriteKey(path, taskId), baseSha: selection.baseSha, baseRef: 'refs/heads/main', file: 'g5-proof.txt',
  });
  const builderGrants = (['agent', 'repository'] as const).map(kind => {
    const action = kind === 'agent' ? 'use' : 'dispatch';
    return { grantId: canonicalDigest({ path, action, kind }), revision: 1, revokeEpoch: 0 };
  });
  const tasks = pilotTaskGraph(selection.profile).map(({ taskId, dependencies }) => ({
    ...sampleTask, path: { ...path, taskId }, dependencies, repositoryId: selection.repositoryId,
    baseRevision: selection.baseSha, allowedPaths: ['g5-proof.txt'],
    allowedActions: (['agent', 'repository'] as const).map((kind, index) => {
      const action = kind === 'agent' ? 'use' : 'dispatch';
      return { capability: { version: 1 as const, capabilityId: 'g5-' + action + '-' + kind,
        purpose: 'execution', action, exportAllowed: false,
        resource: { kind, scope, resourceId: kind === 'agent' ? selection.agentId : selection.repositoryId } },
      grant: builderGrants[index]!, tool: null, argumentsDigest: kind === 'agent'
        ? canonicalDigest({ write: writeFor(taskId), agentId: selection.agentId })
        : sandboxPublishArguments(writeFor(taskId), pilotTarget.repositoryId) };
    }),
  }));
  const template = planAuthority().plan;
  const plan = { ...template, path, tasks, planning: { ...planningMetadata({ ...template, tasks }),
    repositories: [{ repositoryId: selection.repositoryId, installationId: String(pilotTarget.installationId) }] } };
  const prepare = { path, taskPath: tasks[0]!.path, write: writeFor(tasks[0]!.path.taskId), repositoryId: selection.repositoryId,
    target: pilotTarget, builderGrants, scopeEpoch: plan.scopeEpoch, planDigest: planDigest(plan) };
  const review = { ...prepare, profile: selection.profile, task: tasks[0], tasks, plan, reviewId: 'cc281ead-aa09-45b1-a8fc-254d0abdc95d',
    confirmationDigest: prepare.planDigest, expiresAt: expiry(10 * 60_000) };
  const preparePath = await f.file('prepare.json', JSON.stringify(prepare));
  const selectionPath = await f.file('selection.json', JSON.stringify(selection));
  const invoke = async (name: string, card: unknown, bindings = preparePath, confirmation = prepare.planDigest) => {
    const cardPath = await f.file(name + '-review.json', JSON.stringify(card));
    const output = f.path(name + '.json');
    const result = runWithInput(confirmation + '\n', 'approval-two-task', signer.key, signer.pub,
      bindings, output, cardPath, selectionPath);
    return { result, output };
  };
  for (const [name, changed] of [
    ['missing B', [tasks[0]!]],
    ['missing A-to-B dependency', [tasks[0]!, { ...tasks[1]!, dependencies: [] }]],
  ] as const) await t.test(name, async () => {
    const { result, output } = await invoke(name, { ...review, tasks: changed, plan: { ...plan, tasks: changed } });
    assert.equal(result.status, 1, result.stderr);
    assert.doesNotMatch(result.stderr, /Confirm the reviewed plan digest/u);
    await assert.rejects(stat(output), { code: 'ENOENT' });
  });
  await t.test('missing A-to-B dependency with a consistent digest', async () => {
    const changed = [tasks[0]!, { ...tasks[1]!, dependencies: [] }];
    const changedPlan = { ...plan, tasks: changed };
    const changedDigest = planDigest(changedPlan);
    assert.notEqual(changedDigest, prepare.planDigest);
    const changedPrepare = { ...prepare, planDigest: changedDigest };
    const changedPreparePath = await f.file('changed-prepare.json', JSON.stringify(changedPrepare));
    const { result, output } = await invoke('consistent-missing-edge', {
      ...review, ...changedPrepare, tasks: changed, plan: changedPlan, confirmationDigest: changedDigest,
    }, changedPreparePath, changedDigest);
    assert.equal(result.status, 1, result.stderr);
    assert.doesNotMatch(result.stderr, /Confirm the reviewed plan digest/u);
    await assert.rejects(stat(output), { code: 'ENOENT' });
  });
  const { result, output } = await invoke('intact', review);
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stderr, /g5-proof-b/u);
  const pin = sha256(signer.publicKey.export({ type: 'spki', format: 'der' }));
  const sql: Sql = { query: (statement, parameters) => {
    assert.match(statement, /FROM v2\.g5_owner_key_pin/u);
    assert.deepEqual(parameters, [deployment.environmentId]);
    return Promise.resolve({ rows: [{ spki_digest: pin }], rowCount: 1 });
  } };
  await verifyG5OwnerApproval(sql, deployment.environmentId, signer.publicKey, {
    goalId: path.goalId, reviewId: review.reviewId, planDigest: prepare.planDigest,
  }, JSON.parse(await readFile(output, 'utf8')));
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
