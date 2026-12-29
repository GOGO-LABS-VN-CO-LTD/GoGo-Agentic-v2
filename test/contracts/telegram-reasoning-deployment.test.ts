import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { chmodSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import { OPERATION_REGISTRY, rolePolicyDigest } from '../../src/contracts/policy.ts';
import type { RolePolicy } from '../../src/contracts/policy.ts';
import { parseTelegramProductionConfig } from '../../src/entry/telegram-production-doctor.ts';
import { TelegramProductionConfigSchema } from '../../src/entry/telegram-production-config.ts';
import { reasoningArtifactCapability, readTelegramReasoningCustody } from '../../src/entry/telegram-reasoning-custody.ts';
import { readHostCredential } from '../../src/entry/g5-host-files.ts';
import { attesterOtherCa, caFingerprintOf, claimedIpcTestMaterial } from '../fixtures/attester-pin.ts';
import { keyCustodyTestConfig } from '../fixtures/key-custody.ts';
import { artifactKeyBytes, artifactKeyText, brainBrokerUri, brainIngressUri, reasoningCommission, reasoningWorker, reasoningWorkerExternalId,
  signWorkerProof, writeReasoningCustody } from '../fixtures/telegram-reasoning-custody.ts';
import { telegramReasoningWorkerCredentialCode, telegramReasoningWorkerVerifier } from '../../src/entry/telegram-reasoning-worker-proof.ts';
import type { SignedIdentityClaims } from '../../src/contracts/worker-proof.ts';
import { TelegramPlanningAttempts } from '../../src/persistence/telegram-planning-claim.ts';
import { custodyOwner } from '../../src/entry/custody-owner.ts';
import { gogo } from './fixtures.ts';

// I6d 5b-1 (tgp1b-i6d5b-shape.md §2, §4): the strict reasoning commission and the reasoning process's custody reader.
// Each refusal is a realistic installation mistake: a file staged by another service UID, a loose mode, a link, a peer or
// socket swapped with another service's, a pin for another CA or client, a route for another image, a DSN for another
// login or database.
const repository = fileURLToPath(new URL('../..', import.meta.url));
const control = realpathSync(mkdtempSync(join(tmpdir(), 'tg-reasoning-control-')));
const g5Root = realpathSync(mkdtempSync(join(tmpdir(), 'tg-reasoning-g5-')));
const runtime = join(realpathSync(tmpdir()), 'tg-reasoning-runtime');
const rolePolicy = { version: 1 as const, policyId: 'telegram-production-1', operations: OPERATION_REGISTRY } as RolePolicy;
const database = { appDsnFile: join(control, 'secrets', 'app.dsn'), login: 'gogo_telegram_app', name: 'gogo_telegram' };

function configInput(root: string, commission: ReturnType<typeof reasoningCommission>, overrides: Record<string, unknown> = {}) {
  return {
    profile: 'telegram-production', environmentId: 'tg-production', scope: gogo, rolePolicy,
    pins: { policyDigest: rolePolicyDigest(rolePolicy), registryDigest: canonicalDigest(OPERATION_REGISTRY) },
    bot: { botId: '1001', username: 'AgentManagerBot', tokenRef: '/gogo-agentic/telegram/bots/production/token' },
    intake: { chatId: '-2001', ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main',
      allowedPaths: ['src', 'test'] },
    senderSessionId: 'telegram-owner', database,
    temporal: { address: '127.0.0.1:7233', namespace: 'gogo-telegram-production', controlBuildId: 'control-1', reasoningBuildId: 'reasoning-1' },
    journal: { directory: join(control, 'journal'), witness: join(control, 'witness.json'), keyFile: join(control, 'secrets', 'journal.key') },
    gateFile: join(control, 'gate'), credentialRoot: join(control, 'credentials'), grantsFile: join(control, 'grants.json'),
    custodyRoot: control, g5CustodyRoots: [g5Root], forbiddenRoots: [join(root, 'share')], pollIntervalMs: 2000, relayIntervalMs: 2000,
    keyCustody: keyCustodyTestConfig, ...commission, ...overrides,
  };
}

// The same 32 bytes with non-zero padding bits in the last character: decodes, but is not the canonical encoding.
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const nonCanonical = (text: string) => text.slice(0, 42) + alphabet[alphabet.indexOf(text[42]!) + 1]! + '=';

function staged(t: { after: (fn: () => void) => void }) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'tg-reasoning-custody-')));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const commission = writeReasoningCustody(reasoningCommission(root, runtime), 'tg-production', database);
  return { root, commission, config: () => parseTelegramProductionConfig(configInput(root, commission)) };
}

void test('#574 I6d 5b-1 the reasoning custody reader resolves only its commissioned references', async t => {
  const { commission, config } = staged(t);
  const custody = await readTelegramReasoningCustody(config());
  assert.deepEqual(Object.keys(custody).sort(), ['artifactKeyIds', 'brain', 'dsn', 'journal', 'workerCredential']);
  assert.equal(custody.dsn, `postgresql://${database.login}:secret@127.0.0.1:1/${database.name}`);
  assert.equal(custody.workerCredential, 'reasoning-worker-credential');
  assert.deepEqual(custody.artifactKeyIds, { store: 'reasoning-store-v1', goalArtifacts: 'goal-artifacts-v1',
    observation: 'claimed-observation-v1', snapshot: 'claimed-snapshot-v1' });
  const { broker, ingress, routes } = commission.reasoning.brain;
  assert.equal(custody.brain.broker?.brokerUri, brainBrokerUri);
  assert.equal(custody.brain.broker?.path, broker.socket);
  assert.equal(custody.brain.ingress?.ingressUri, brainIngressUri);
  assert.equal(custody.brain.ingress?.path, ingress.socket);
  assert.ok(Buffer.isBuffer(custody.brain.broker?.key));
  assert.deepEqual(custody.brain.routes, routes);
  // Nothing of the control process is read: its custody root does not even exist here.
  assert.throws(() => readFileSync(database.appDsnFile));
});

void test('#574 I6d 5b-1 the reasoning custody reader refuses a file it cannot trust before any client exists', async t => {
  const { root, commission, config } = staged(t);
  const { reasoning } = commission;
  const uid = process.getuid?.() ?? 0;
  // A file staged by another service UID (the owner check, for every file and its directory): this process cannot
  // create one without root, so the test stands in for that UID.
  const owner = t.mock.method(custodyOwner, 'service', () => uid + 1);
  await assert.rejects(readTelegramReasoningCustody(config()), { message: 'telegram_reasoning_custody' });
  owner.mock.restore();
  // Each case changes one file, expects its code, and restores it.
  const cases: [string, string, () => void, () => void][] = [
    ['group-readable worker credential', 'telegram_reasoning_custody', () => chmodSync(reasoning.worker.credentialFile, 0o640),
      () => chmodSync(reasoning.worker.credentialFile, 0o600)],
    ['Brain key readable by others', 'telegram_reasoning_custody', () => chmodSync(reasoning.brain.broker.keyFile, 0o604),
      () => chmodSync(reasoning.brain.broker.keyFile, 0o600)],
    ['secrets directory opened up', 'telegram_reasoning_custody', () => chmodSync(join(root, 'secrets'), 0o750),
      () => chmodSync(join(root, 'secrets'), 0o700)],
    ['DSN file replaced by a link', 'telegram_reasoning_custody', () => {
      renameSync(reasoning.appDsnFile, reasoning.appDsnFile + '.real');
      symlinkSync(reasoning.appDsnFile + '.real', reasoning.appDsnFile);
    }, () => { rmSync(reasoning.appDsnFile); renameSync(reasoning.appDsnFile + '.real', reasoning.appDsnFile); }],
    ['journal key too short', 'telegram_reasoning_custody', () => writeFileSync(reasoning.journal.keyFile, 'short'),
      () => writeFileSync(reasoning.journal.keyFile, 'j'.repeat(64))],
  ];
  // Review F-06: exactly 32 bytes after base64 decoding, canonical encoding, one line. Each purpose's key is checked.
  for (const purpose of ['store', 'goalArtifacts', 'observation', 'snapshot'] as const) {
    const { file, keyId } = reasoning.artifactKeys[purpose];
    const restore = () => writeFileSync(file, artifactKeyText(keyId));
    for (const [label, value] of [['31 bytes', randomBytes(31).toString('base64')], ['33 bytes', randomBytes(33).toString('base64')],
      ['64 bytes', randomBytes(64).toString('base64')], ['hex of 32 bytes', randomBytes(32).toString('hex')],
      ['non-canonical padding bits', nonCanonical(artifactKeyBytes(keyId).toString('base64'))]] as const) {
      cases.push([`${purpose} key: ${label}`, 'telegram_reasoning_artifact_key', () => writeFileSync(file, value), restore]);
    }
  }
  const dsn = (value: string) => [() => writeFileSync(reasoning.appDsnFile, value),
    () => writeFileSync(reasoning.appDsnFile, `postgresql://${database.login}:secret@127.0.0.1:1/${database.name}\n`)] as const;
  for (const [label, value] of [['another login', `postgresql://g5_exec_app:secret@127.0.0.1:1/${database.name}`],
    ['another database', `postgresql://${database.login}:secret@127.0.0.1:1/gogo_g5`],
    ['not loopback', `postgresql://${database.login}:secret@db.example.com:5432/${database.name}`],
    ['no password', `postgresql://${database.login}@127.0.0.1:1/${database.name}`]] as const) {
    cases.push([`DSN for ${label}`, 'telegram_reasoning_database_binding', ...dsn(value)]);
  }
  const certificate = readFileSync(reasoning.brain.broker.certFile);
  const key = readFileSync(reasoning.brain.broker.keyFile);
  // Review F-10: the entry's own per-peer G8 codes.
  cases.push(['Brain client key of another identity', 'brain_broker_client_identity_invalid',
    () => writeFileSync(reasoning.brain.broker.keyFile, claimedIpcTestMaterial.key), () => writeFileSync(reasoning.brain.broker.keyFile, key)]);
  // (The fixture's broker and ingress pins share one client certificate file, so the broker pin refuses first.)
  cases.push(['Brain client certificate of another CA', 'brain_broker_client_identity_invalid',
    () => writeFileSync(reasoning.brain.ingress.certFile, claimedIpcTestMaterial.cert), () => writeFileSync(reasoning.brain.ingress.certFile, certificate)]);
  for (const [label, code, change, restore] of cases) {
    change();
    try {
      await assert.rejects(readTelegramReasoningCustody(config()), { message: code }, label);
    } finally { restore(); }
  }
  // The commission pins another CA, another client URI, or route pins for another image: refused by the pin checks.
  const parsed = config();
  const commissioned = parsed.reasoning!;
  const variant = (brain: Partial<typeof commissioned.brain>) => ({ ...parsed, reasoning: { ...commissioned, brain: { ...commissioned.brain, ...brain } } });
  await assert.rejects(readTelegramReasoningCustody(variant({ broker: { ...commissioned.brain.broker, caFingerprint: caFingerprintOf(attesterOtherCa) } })),
    { message: 'brain_broker_ca_invalid' });
  await assert.rejects(readTelegramReasoningCustody(variant({ ingress: { ...commissioned.brain.ingress, caFingerprint: caFingerprintOf(attesterOtherCa) } })),
    { message: 'brain_ingress_ca_invalid' });
  await assert.rejects(readTelegramReasoningCustody(variant({ ingress: { ...commissioned.brain.ingress, clientUri: 'urn:gogo:other-worker' } })),
    { message: 'brain_ingress_client_identity_invalid' });
  // The commissioned CA has expired (the fixture CA is valid for a day).
  await assert.rejects(readTelegramReasoningCustody(parsed, { now: Date.now() + 3 * 86_400_000 }), { message: 'brain_broker_ca_invalid' });
  await assert.rejects(readTelegramReasoningCustody(variant({ routes: { ...commissioned.brain.routes,
    pins: commissioned.brain.routes.pins.map(pin => ({ ...pin, imageDigest: 'f'.repeat(64) })) } })), { message: 'brain_route_pin_required' });
  // Restored, the same custody reads again.
  assert.equal((await readTelegramReasoningCustody(config())).workerCredential, 'reasoning-worker-credential');
});

void test('#574 I6d 5b-1 the reasoning commission refuses swapped peers and sockets, shared keys and custody outside its root', t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'tg-reasoning-commission-')));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const commission = reasoningCommission(root, runtime);
  const { reasoning, claimedIpc } = commission;
  const issues = (change: Record<string, unknown>) => {
    const parsed = TelegramProductionConfigSchema.safeParse(configInput(root, commission, change));
    return parsed.success ? [] : parsed.error.issues.map(issue => issue.message);
  };
  const brain = (change: Record<string, unknown>) => ({ reasoning: { ...reasoning, brain: { ...reasoning.brain, ...change } } });
  const keys = (change: Record<string, unknown>) => ({ reasoning: { ...reasoning, artifactKeys: { ...reasoning.artifactKeys, ...change } } });
  const without = (purpose: string) => {
    const artifactKeys = { ...reasoning.artifactKeys } as Record<string, unknown>;
    delete artifactKeys[purpose];
    return { reasoning: { ...reasoning, artifactKeys } };
  };
  assert.deepEqual(issues({}), []);
  const cases: [string, Record<string, unknown>, string[]][] = [
    ['Brain broker on the planner adapter peer', brain({ broker: { ...reasoning.brain.broker, peerUri: claimedIpc.planner.peerUri } }),
      ['telegram_reasoning_brain_peer']],
    ['Brain broker and ingress swapped onto one peer', brain({ ingress: { ...reasoning.brain.ingress, peerUri: brainBrokerUri } }),
      ['telegram_reasoning_brain_peer']],
    ['Brain ingress on the broker socket', brain({ ingress: { ...reasoning.brain.ingress, socket: reasoning.brain.broker.socket } }),
      ['telegram_reasoning_brain_socket']],
    ['Brain broker on the verifier socket', brain({ broker: { ...reasoning.brain.broker, socket: claimedIpc.verifier.socket } }),
      ['telegram_reasoning_brain_socket']],
    // Review F-05: a key swapped onto another purpose (its key ID or its file) serves two capabilities.
    ['snapshot opens with the observation key ID', keys({ snapshot: { ...reasoning.artifactKeys.snapshot,
      keyId: reasoning.artifactKeys.observation.keyId } }), ['telegram_reasoning_key_purpose']],
    ['store and Goal artifacts share a key file', keys({ goalArtifacts: { ...reasoning.artifactKeys.goalArtifacts,
      file: reasoning.artifactKeys.store.file } }), ['telegram_reasoning_key_purpose']],
    ['worker credential in the control custody', { reasoning: { ...reasoning, worker: { ...reasoning.worker,
      credentialFile: join(control, 'worker.credential') } } }, ['telegram_production_isolation']],
    ['reasoning custody is the control custody', { reasoning: { ...reasoning, custodyRoot: control } }, ['telegram_production_isolation']],
    ['runtime root inside the reasoning custody', { reasoning: { ...reasoning, runtime: { ...reasoning.runtime, root: join(root, 'run') } } },
      ['telegram_production_isolation']],
    ['claimed IPC pins in the control custody', { claimedIpc: { ...claimedIpc, attester: { ...claimedIpc.attester,
      keyFile: join(control, 'attester.key') } } }, ['telegram_production_isolation']],
  ];
  for (const [label, change, expected] of cases) assert.deepEqual(issues(change), expected, label);
  // Malformed references: not a digest, no route pin, an inline secret field; review F-05/F-06: each capability's key is
  // commissioned (the earlier store + observation pair alone is refused), no unknown purpose, base64 encoding only.
  for (const change of [brain({ routes: { ...reasoning.brain.routes, imageDigest: 'cognee-latest' } }),
    brain({ routes: { ...reasoning.brain.routes, pins: [] } }),
    { reasoning: { ...reasoning, dsn: 'postgresql://inline' } },
    without('snapshot'), without('goalArtifacts'),
    { reasoning: { ...reasoning, artifactKeys: { store: reasoning.artifactKeys.store, observation: reasoning.artifactKeys.observation } } },
    keys({ signing: reasoning.artifactKeys.store }),
    keys({ store: { ...reasoning.artifactKeys.store, encoding: 'hex' } })]) {
    assert.throws(() => parseTelegramProductionConfig(configInput(root, commission, change)), { message: 'telegram_production_config' });
  }
});

// Review F-05/Q5: each purpose yields only the capability it is commissioned for, bound to its key ID, re-reading its
// key under the full custody and encoding checks on every use.
void test('#574 I6d 5b-1 each artifact key purpose yields only its own capability', async t => {
  const { commission, config } = staged(t);
  const parsed = config();
  const store = reasoningArtifactCapability(parsed, 'store');
  const observation = reasoningArtifactCapability(parsed, 'observation');
  const goalArtifacts = reasoningArtifactCapability(parsed, 'goalArtifacts');
  const snapshot = reasoningArtifactCapability(parsed, 'snapshot');
  assert.deepEqual([store, observation, goalArtifacts, snapshot].map(capability => Object.keys(capability).sort()),
    [['keyId', 'open', 'seal'], ['keyId', 'open', 'seal'], ['keyId', 'seal'], ['keyId', 'open']]);
  const plaintext = Buffer.from('reasoning artifact');
  const binding = { scope: gogo, brainId: 'brain-1', reference: { kind: 'artifact', id: 'artifact-1', digest: sha256(plaintext) } } as never;
  const sealed = await store.seal(store.keyId, plaintext, binding);
  assert.deepEqual(await store.open(store.keyId, sealed, binding), plaintext);
  // A capability must still open its original ciphertext after the shared commission changes.
  assert.ok(parsed.reasoning);
  parsed.reasoning.artifactKeys.store = { ...parsed.reasoning.artifactKeys.goalArtifacts };
  assert.deepEqual(await store.open(store.keyId, sealed, binding), plaintext);
  // Sealed under the commissioned observation key; another purpose's key ID is not this capability's.
  await assert.rejects(observation.seal(store.keyId, plaintext, binding), { message: 'artifact_key_unavailable' });
  const observed = await observation.seal(observation.keyId, plaintext, binding);
  await assert.rejects(snapshot.open(observation.keyId, observed, binding), { message: 'artifact_key_unavailable' });
  // I6d 5b-2A (tgp1b-i6d5b2a-qab.md Q-A): the observation capability opens its own envelope under its key ID only (the
  // claimed settle reads it back after a restart); another key ID, or another binding, is refused.
  assert.deepEqual(await observation.open(observation.keyId, observed, binding), plaintext);
  await assert.rejects(observation.open(store.keyId, observed, binding), { message: 'artifact_key_unavailable' });
  await assert.rejects(observation.open(observation.keyId, observed, { ...(binding as object), brainId: 'brain-2' } as never));
  // Every use re-reads the key: a key file replaced after startup by a 33-byte key refuses at the next seal.
  writeFileSync(commission.reasoning.artifactKeys.observation.file, randomBytes(33).toString('base64'));
  await assert.rejects(observation.seal(observation.keyId, plaintext, binding), { message: 'telegram_reasoning_artifact_key' });
});

// Review F-07: the control entry exposes no serving loop while it cannot check reasoning readiness; `serve` refuses.
void test('#574 I6d 5b-1 the control entry exports no path into a serving loop', async () => {
  const entry = await import('../../src/entry/telegram-production.ts');
  assert.deepEqual(Object.keys(entry).filter(name => /serve|serving/iu.test(name)), []);
  assert.equal(entry.telegramReasoningReadinessCode, 'telegram_production_reasoning_unready');
});

// Review (additional check): the custody owners come from the kernel and the commissioning rule. No production module
// other than the two readers references the stand-in, so nothing outside a test can name another owner.
void test('#574 I6d 5b-1 only the custody readers consult the custody owners', async t => {
  const allowed = new Set(['src/entry/custody-owner.ts', 'src/entry/g5-host-files.ts', 'src/entry/telegram-production-managed.ts']);
  const found = execFileSync('git', ['grep', '-l', 'custodyOwner', '--', 'src', 'deploy', 'tools'], { cwd: repository, encoding: 'utf8' })
    .split('\n').filter(Boolean);
  assert.deepEqual(found.filter(file => !allowed.has(file)), []);
  for (const file of allowed) {
    assert.doesNotMatch(readFileSync(join(repository, file), 'utf8'), /custodyOwner\.\w+\s*=[^=]/u, file);
  }
  // The host reader takes no owner argument: an extra argument naming another UID changes nothing for a file this
  // process owns.
  const { commission } = staged(t);
  const file = commission.reasoning.worker.credentialFile;
  const loose = readHostCredential as unknown as (...args: unknown[]) => Promise<Buffer>;
  assert.equal((await loose(file, [], 'probe_custody', (process.getuid?.() ?? 0) + 1)).toString('utf8').trim(), 'reasoning-worker-credential');
});

// I6d 5b-2A (tgp1b-i6d5b2-ruling.md Q1b): the reasoning worker's credential is a signed Ed25519 proof under the issuer key
// pinned in the commission. Every call re-checks the signature, a remaining lifetime in (0, 30 min] and each claim; the
// identity carries the signed sessionId. Each refusal below is a realistic mistake: a proof that has run out or was minted
// for longer than the policy allows, another issuer's key, a proof minted for another worker, Product, environment, policy
// or channel, a truncated file.
void test('#574 I6d 5b-2A the reasoning worker verifier accepts only a live signed proof bound to its commission', async t => {
  const { config, commission } = staged(t);
  const parsed = config();
  const verify = telegramReasoningWorkerVerifier(parsed);
  const minutes = (n: number) => new Date(Date.now() + n * 60_000).toISOString();
  const claims: SignedIdentityClaims = { channel: 'worker', externalId: reasoningWorkerExternalId, sessionId: 'reasoning-session-1',
    subject: { ...reasoningWorker }, scope: gogo, environmentId: 'tg-production', policyDigest: rolePolicyDigest(rolePolicy),
    expiresAt: minutes(20) };
  assert.deepEqual(await verify(signWorkerProof(claims)),
    { channel: 'worker', externalId: reasoningWorkerExternalId, sessionId: 'reasoning-session-1' });
  // The proof as installed: written to the commissioned credential file and read back by the custody reader, intact.
  writeFileSync(commission.reasoning.worker.credentialFile, signWorkerProof(claims) + '\n');
  assert.equal((await verify((await readTelegramReasoningCustody(config())).workerCredential)).sessionId, 'reasoning-session-1');
  const refused = (credential: string, label: string) => assert.rejects(async () => verify(credential),
    { message: telegramReasoningWorkerCredentialCode }, label);
  const other = generateKeyPairSync('ed25519').privateKey;
  const cases: [string, string][] = [
    ['expired', signWorkerProof({ ...claims, expiresAt: minutes(-1) })],
    ['lifetime over 30 minutes', signWorkerProof({ ...claims, expiresAt: minutes(31) })],
    ['signed by another issuer', signWorkerProof(claims, other)],
    ['another externalId', signWorkerProof({ ...claims, externalId: 'telegram-control-worker' })],
    ['another subject', signWorkerProof({ ...claims, subject: { actorId: 'worker', principalId: 'worker-2' } })],
    ['another Product', signWorkerProof({ ...claims, scope: { ...gogo, productId: 'product-2' } })],
    ['another environment', signWorkerProof({ ...claims, environmentId: 'tg-staging' })],
    ['another role policy', signWorkerProof({ ...claims, policyDigest: 'f'.repeat(64) })],
    ['the CLI channel', signWorkerProof({ ...claims, channel: 'cli' })],
    ['a claim edited after signing', JSON.stringify({ ...JSON.parse(signWorkerProof(claims)) as object,
      claims: { ...claims, sessionId: 'reasoning-session-2' } })],
    ['truncated', signWorkerProof(claims).slice(0, -3)],
    ['the legacy opaque credential', 'reasoning-worker-credential'],
  ];
  for (const [label, credential] of cases) await refused(credential, label);
  // Checked on every call against the clock: the same proof is accepted at exactly 30 minutes of remaining lifetime and up
  // to its last millisecond, and refused 1 ms over 30 minutes and at its expiry.
  let clock = Date.parse(claims.expiresAt);
  const clocked = telegramReasoningWorkerVerifier(parsed, () => clock);
  const proof = signWorkerProof(claims);
  for (const [remaining, accepted] of [[30 * 60_000, true], [1, true], [30 * 60_000 + 1, false], [0, false], [-1, false]] as const) {
    clock = Date.parse(claims.expiresAt) - remaining;
    if (accepted) assert.equal((await clocked(proof)).sessionId, 'reasoning-session-1', `${remaining} ms left`);
    else await assert.rejects(async () => clocked(proof), { message: telegramReasoningWorkerCredentialCode }, `${remaining} ms left`);
  }
  // The pinned key must be an Ed25519 SPKI: another key type in the commission is refused at parse.
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' }).toString();
  // Review F-16: the commissioned externalId is an `id`, the form the broker hashes for the provisioned binding: a trailing
  // space or a value over 128 characters is refused at parse, not discovered as a missing binding at runtime.
  const second = staged(t);
  for (const externalId of [reasoningWorkerExternalId + ' ', 'w'.repeat(129), ' ' + reasoningWorkerExternalId, '']) {
    assert.equal(TelegramProductionConfigSchema.safeParse(configInput(second.root, second.commission, { reasoning: {
      ...second.commission.reasoning, worker: { ...second.commission.reasoning.worker, externalId } } })).success, false, JSON.stringify(externalId));
  }
  assert.equal(TelegramProductionConfigSchema.safeParse(configInput(second.root, second.commission, { reasoning: {
    ...second.commission.reasoning, worker: { ...second.commission.reasoning.worker, externalId: 'w'.repeat(128) } } })).success, true);
  assert.equal(TelegramProductionConfigSchema.safeParse(configInput(second.root, second.commission, { reasoning: {
    ...second.commission.reasoning, worker: { ...second.commission.reasoning.worker, proofPublicKeySpkiPem: rsa } } })).success, false);
});

// I6d 5b-2A (tgp1b-i6d5b2-ruling.md Q2b, Q4): the claimed-only profile's source constructs no ordinary reasoning activity,
// provider slot or launcher (each opens host resources at construction, ProviderSlots its SQLite file and the ordinary
// activity reconciles the launcher at startup), and its `plan.publish` caller grant is the live resolver of the worker's
// own attempts on the same TenantContext as its Commands. Each function body is read from source, from its declaration
// to the closing brace at column 0.
void test('#574 I6d 5b-2A the claimed-only profile builds no launcher and wires the live attempt grant', async () => {
  const body = (file: string, start: string, end = '\n}\n') => {
    const text = readFileSync(join(repository, file), 'utf8');
    const at = text.indexOf(start);
    assert.ok(at >= 0, `${file}: ${start}`);
    return text.slice(at, text.indexOf(end, at) + end.length);
  };
  const ordinary = /DockerLauncher|ProviderSlots|createReasoningActivity|createProductionReasoningRuntime|reasoningActivities\(|reasoningRuntime\(|createGoalWorker\(/u;
  const claimed = [
    body('src/entry/reasoning-worker-runtime.ts', 'export function claimedReasoningWorkerPorts'),
    body('src/entry/reasoning-worker-runtime.ts', 'export async function claimedReasoningRuntime'),
    body('src/entry/reasoning-worker.ts', "if (deployment.mode === 'telegram-claimed' && claimedPorts) {", '\n      return;\n'),
    body('src/temporal/worker.ts', 'export function claimedGoalWorkerOptions'),
    body('src/temporal/activities.ts', 'export function claimedOnlyActivities'),
    body('src/reasoning/root.ts', 'export function productionBrainComposition'),
  ];
  for (const text of claimed) assert.doesNotMatch(text, ordinary, text.slice(0, 80));
  const runtime = claimed[1]!;
  assert.match(runtime, /new TelegramPlanningAttempts\(broker, context, deployment\.claimedPlanning\.binding\)/u);
  assert.match(runtime, /const policy = \{ gate, grant: attempts\.grant \};/u);
  assert.match(runtime, /claimedPlanningComposition\(\{ broker: service, worker: context, policy,/u);
  assert.match(runtime, /new GoalOrder\(broker, context, scope, commands\)/u);
  // The live resolver answers only `plan.publish` on a plan, for its own worker context object, before any read.
  const worker = { channel: 'worker', principal: { scope: gogo, subject: reasoningWorker } } as never;
  const broker = { run: () => assert.fail('unexpected attempts read') };
  const attempts = new TelegramPlanningAttempts(broker as never, worker, () => undefined as never);
  const request = (operation: string, kind = 'plan') => ({ version: 1, operation, purpose: 'planning',
    resource: { kind, scope: gogo, resourceId: 'tgp-plan-' + '1'.repeat(64) } }) as never;
  assert.equal(await attempts.grant({ ...(worker as object) } as never, request('plan.publish')), undefined);
  assert.equal(await attempts.grant(worker, request('plan.approve')), undefined);
  assert.equal(await attempts.grant(worker, request('plan.publish', 'goal')), undefined);
});
