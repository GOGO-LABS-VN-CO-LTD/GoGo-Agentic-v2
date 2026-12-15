import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, verify } from 'node:crypto';
import { mkdir, mkdtemp, readFile, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { rolePolicyDigest } from '../../src/contracts/policy.ts';
import { configSchema } from '../../tools/g5-pilot.ts';
import { decisions, generate } from './g5-config-fixture.ts';
import { canonicalize } from '../../src/contracts/digests.ts';

void test('#350 Owner signer accepts the drained Telegram deployment checkpoint', async t => {
  const root = await mkdtemp(join(tmpdir(), 'g5-telegram-sign-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const claims = {
    version: 1, action: 'transition-telegram-policy', environmentId: 'g5-macmini-pilot',
    releaseSha: 'a'.repeat(40), fromPolicyDigest: 'b'.repeat(64), toPolicyDigest: 'c'.repeat(64),
    bundleDigest: 'd'.repeat(64), activePath: join(root, 'active'), nonce: 'telegram-cutover',
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    gates: { planning: join(root, 'planning.gate'), telegram: join(root, 'telegram.gate') },
    baseline: {
      scopeId: 'organization|gogo-labs|agentic-v2|g5-sandbox', ownerKeyDigest: 'e'.repeat(64),
      workerKeyDigest: 'f'.repeat(64), migrationDigest: '1'.repeat(64), receiptCount: '1',
      journal: { sequence: 0, hash: '0'.repeat(64) },
    },
  };
  const owner = join(root, 'owner.key');
  const pub = join(root, 'owner.pub');
  const draft = join(root, 'draft.json');
  const output = join(root, 'proof.json');
  await writeFile(owner, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  await writeFile(pub, publicKey.export({ format: 'pem', type: 'spki' }), { mode: 0o600 });
  await writeFile(draft, JSON.stringify(claims), { mode: 0o600 });

  const signed = spawnSync(process.execPath, ['--import', 'tsx', 'tools/g5-owner-sign.ts',
    'transition-deployment', owner, pub, draft, output], { encoding: 'utf8' });
  assert.equal(signed.status, 0, signed.stderr);
  const proof = JSON.parse(await readFile(output, 'utf8')) as { claims: unknown; signature: string };
  assert.deepEqual(proof.claims, claims);
  assert.ok(verify(null, Buffer.from(canonicalize(1, claims)), publicKey, Buffer.from(proof.signature, 'base64url')));
});

void test('#350 pilot CLI checks gates and the generated policy pair before opening PostgreSQL', async t => {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'g5-telegram-cli-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const input = join(root, 'decisions.json');
  const source = join(root, 'default');
  const target = join(root, 'telegram-v3');
  const active = join(root, 'active');
  const choice = decisions(root);
  await mkdir(choice.custody.directory);
  await mkdir(join(root, 'witness'));
  await writeFile(choice.custody.keyFile, 'fixture', { mode: 0o600 });
  await writeFile(input, JSON.stringify(choice));
  const v2 = generate(input, source);
  assert.equal(v2.status, 0, v2.stderr);
  await writeFile(input, JSON.stringify({ ...choice, policyProfile: 'telegram-v3' }));
  const v3 = generate(input, target);
  assert.equal(v3.status, 0, v3.stderr);
  await symlink(source, active);

  const directDoctor = spawnSync(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
    join(root, 'test-pin'), 'doctor', join(target, 'doctor.json'), '--telegram-checkpoint'], { encoding: 'utf8' });
  assert.equal(directDoctor.status, 1);
  assert.match(directDoctor.stderr, /transition_active_bundle\n$/u);

  const planning = join(root, 'planning.gate');
  const telegram = join(root, 'telegram.gate');
  await writeFile(planning, 'closed', { mode: 0o600 });
  await writeFile(telegram, 'open', { mode: 0o600 });
  const measure = () => spawnSync(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
    join(root, 'test-pin'), 'telegram-transition-baseline', active, source, target, planning, telegram], { encoding: 'utf8' });
  assert.match(measure().stderr, /transition_operating_gates\n$/u);
  await writeFile(telegram, 'closed');
  // No DSN is installed. The accepted profiles and closed gates reach this guard offline.
  assert.match(measure().stderr, /(?:app|doctor|provision)_dsn\n$/u);

  for (const name of ['commission.json', 'doctor.json', 'pilot.json']) {
    const path = join(target, name);
    const config = configSchema.parse(JSON.parse(await readFile(path, 'utf8')));
    const rolePolicy = { ...config.rolePolicy,
      operations: config.rolePolicy.operations.filter(row => row.operationId !== 'telegram.command.goal-question') };
    await writeFile(path, JSON.stringify({ ...config, rolePolicy, policyDigest: rolePolicyDigest(rolePolicy) }));
  }
  assert.match(measure().stderr, /transition_policy_delta\n$/u);
});
