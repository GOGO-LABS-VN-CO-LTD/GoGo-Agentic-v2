import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { OPERATION_REGISTRY, rolePolicyDigest } from '../../src/contracts/policy.ts';
import type { RolePolicy } from '../../src/contracts/policy.ts';
import { parseTelegramProductionConfig } from '../../src/entry/telegram-production-doctor.ts';
import { TelegramProductionConfigSchema } from '../../src/entry/telegram-production-config.ts';
import { readTelegramReasoningCustody } from '../../src/entry/telegram-reasoning-custody.ts';
import { attesterOtherCa, caFingerprintOf, claimedIpcTestMaterial } from '../fixtures/attester-pin.ts';
import { keyCustodyTestConfig } from '../fixtures/key-custody.ts';
import { brainBrokerUri, brainIngressUri, reasoningCommission, writeReasoningCustody } from '../fixtures/telegram-reasoning-custody.ts';
import { gogo } from './fixtures.ts';

// I6d 5b-1 (tgp1b-i6d5b-shape.md §2, §4): the strict reasoning commission and the reasoning process's custody reader.
// Each refusal is a realistic installation mistake: a file staged by another service UID, a loose mode, a link, a peer or
// socket swapped with another service's, a pin for another CA or client, a route for another image, a DSN for another
// login or database.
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
  assert.deepEqual(custody.artifactKeyIds, { store: 'reasoning-store-v1', observation: 'claimed-observation-v1' });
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
  // A file staged by another service UID (the owner check, for every file and its directory).
  await assert.rejects(readTelegramReasoningCustody(config(), { uid: uid + 1 }), { message: 'telegram_reasoning_custody' });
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
    ['artifact key too short', 'telegram_reasoning_custody', () => writeFileSync(reasoning.artifactKeys[0]!.file, 'short'),
      () => writeFileSync(reasoning.artifactKeys[0]!.file, 'k'.repeat(64))],
  ];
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
  cases.push(['Brain client key of another identity', 'telegram_reasoning_brain_pin',
    () => writeFileSync(reasoning.brain.broker.keyFile, claimedIpcTestMaterial.key), () => writeFileSync(reasoning.brain.broker.keyFile, key)]);
  cases.push(['Brain client certificate of another CA', 'telegram_reasoning_brain_pin',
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
    { message: 'telegram_reasoning_brain_pin' });
  await assert.rejects(readTelegramReasoningCustody(variant({ ingress: { ...commissioned.brain.ingress, clientUri: 'urn:gogo:other-worker' } })),
    { message: 'telegram_reasoning_brain_pin' });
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
    ['one purpose commissioned twice', { reasoning: { ...reasoning, artifactKeys: [reasoning.artifactKeys[0]!,
      { ...reasoning.artifactKeys[1]!, purpose: reasoning.artifactKeys[0]!.purpose }] } }, ['telegram_reasoning_key_purpose']],
    ['one key serving two purposes', { reasoning: { ...reasoning, artifactKeys: [reasoning.artifactKeys[0]!,
      { ...reasoning.artifactKeys[1]!, file: reasoning.artifactKeys[0]!.file }] } }, ['telegram_reasoning_key_purpose']],
    ['worker credential in the control custody', { reasoning: { ...reasoning, worker: { ...reasoning.worker,
      credentialFile: join(control, 'worker.credential') } } }, ['telegram_production_isolation']],
    ['reasoning custody is the control custody', { reasoning: { ...reasoning, custodyRoot: control } }, ['telegram_production_isolation']],
    ['runtime root inside the reasoning custody', { reasoning: { ...reasoning, runtime: { ...reasoning.runtime, root: join(root, 'run') } } },
      ['telegram_production_isolation']],
    ['claimed IPC pins in the control custody', { claimedIpc: { ...claimedIpc, attester: { ...claimedIpc.attester,
      keyFile: join(control, 'attester.key') } } }, ['telegram_production_isolation']],
  ];
  for (const [label, change, expected] of cases) assert.deepEqual(issues(change), expected, label);
  // Malformed references: not a digest, no route pin, an unknown purpose, an inline secret field.
  for (const change of [brain({ routes: { ...reasoning.brain.routes, imageDigest: 'cognee-latest' } }),
    brain({ routes: { ...reasoning.brain.routes, pins: [] } }),
    { reasoning: { ...reasoning, artifactKeys: [{ ...reasoning.artifactKeys[0]!, purpose: 'any' }] } },
    { reasoning: { ...reasoning, dsn: 'postgresql://inline' } }]) {
    assert.throws(() => parseTelegramProductionConfig(configInput(root, commission, change)), { message: 'telegram_production_config' });
  }
});
