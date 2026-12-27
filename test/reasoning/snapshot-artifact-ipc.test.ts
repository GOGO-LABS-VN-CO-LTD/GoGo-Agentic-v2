import assert from 'node:assert/strict';
import { once } from 'node:events';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { connect } from 'node:tls';
import { test } from 'node:test';
import { listenSnapshotReader } from '../../deploy/g5/host/g5-snapshot-reader.ts';
import { openKeyring, provisionKeyring, rotateKeyring } from '../../deploy/g5/host/g5-artifact-keyring.ts';
import { createSnapshotOpenClient, createSnapshotSealClient } from '../../src/context/snapshot-ipc-client.ts';
import { frame, frameBody, pinnedCa, readFrame, socketCall, statusCodes } from '../../src/brain/broker-ipc-wire.ts';
import { sha256 } from '../../src/contracts/digests.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { gogo } from '../contracts/fixtures.ts';
import { snapshotTarget, telegramSnapshotWriter } from '../../src/context/telegram-snapshot.ts';
import { telegramIntakeRouteId } from '../../src/persistence/telegram-intake.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { planningTestClaims, planningTestKey } from '../fixtures/telegram-planning-manifest.ts';
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';

// TGP-P1b I6 (#574, tgp1b-snapshot-key-design.md §2, §4): the snapshot reader also holds the snapshot keyring. The trusted
// writer's identity seals only under the active snapshot key ID (pinned once per attempt, tgp1b-i6a-decisions.md ruling 2); the reasoning
// worker's identity opens a stored artifact by its stored ID, ciphertext and original binding. Nothing else: a worker seal,
// a writer open, another peer, an intake or unknown ID, other key bytes or a changed binding is denied. Rotation keeps
// every stored version opening. Driven over the raw wire so the RED run against the read-only reader fails at the reply.
const readerUri = 'urn:gogo:broker';
// The registry step (v2.brain_keys) is the PG case's subject; here a registration that always succeeds.
const unregistered = () => Promise.resolve();
const workerUri = 'urn:gogo:worker';
const writerUri = 'urn:gogo:other-workload';
const scope = { repository: 'gogo-labs/agentic', repositoryId: '1234567', installationId: '7654321', baseRef: 'main', paths: ['README.md'] };
const bytes = new TextEncoder().encode('nội dung tệp\n');
const binding = { scope: gogo, brainId: 'gogo-brain', reference: { evidenceId: 'tgp-file-1', revision: 1, digest: sha256(bytes) } };

type Identity = { cert: Buffer; key: Buffer };
async function call(trust: { ca: Buffer; caFingerprint: string }, identity: Identity, path: string, opcode: number, body?: unknown) {
  const socket = connect({ ca: pinnedCa(trust), path, cert: identity.cert, key: identity.key, rejectUnauthorized: true,
    minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', checkServerIdentity: () => undefined });
  try {
    const call = socketCall(socket, AbortSignal.timeout(10_000));
    await once(socket, 'secureConnect');
    const json = body === undefined ? '' : JSON.stringify(body);
    const request = frame(1 + Buffer.byteLength(json));
    frameBody(request)[0] = opcode;
    frameBody(request).write(json, 1, 'utf8');
    const reply = readFrame(socket, call, 1, 1024 * 1024);
    socket.write(request);
    const answer = await reply;
    const status = statusCodes[answer[0]!];
    return status === 'ok' ? { status, value: JSON.parse(answer.subarray(1).toString('utf8')) as Record<string, string> } : { status };
  } catch {
    return { status: 'closed' as const };
  } finally {
    socket.destroy();
  }
}

void test('#574 I6 snapshot artifact keys: writer seals, worker opens, nothing else; rotation keeps every version', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'snapshot-artifact-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const keys = { directory: join(directory, 'snapshot-keys'), prefix: 'telegram-snapshot' };
  assert.equal(await provisionKeyring(keys, unregistered), 'telegram-snapshot-v1');
  const firstBytes = readFileSync(join(keys.directory, 'telegram-snapshot-v1.key'));
  // Rerun: the same ID and bytes; custody 0700/0600.
  assert.equal(await provisionKeyring(keys, unregistered), 'telegram-snapshot-v1');
  assert.deepEqual(readFileSync(join(keys.directory, 'telegram-snapshot-v1.key')), firstBytes);
  assert.equal(statSync(keys.directory).mode & 0o777, 0o700);
  assert.equal(statSync(join(keys.directory, 'telegram-snapshot-v1.key')).mode & 0o777, 0o600);
  const path = join(directory, 'rpc.sock');
  const start = () => listenSnapshotReader({ ...certs.trust, ...certs.broker, workerUri, writerUri, path }, scope,
    () => Promise.reject(new Error('no read')), { keyring: openKeyring(keys) });
  let server = await start();
  t.after(() => server.close());
  const writer = (opcode: number, body?: unknown) => call(certs.trust, certs.wrongWorkload, path, opcode, body);
  const worker = (opcode: number, body?: unknown) => call(certs.trust, certs.worker, path, opcode, body);

  // The writer learns the active ID, then seals under it; the worker opens by the stored ID and binding.
  const active = await writer(4);
  assert.deepEqual(active, { status: 'ok', value: { keyId: 'telegram-snapshot-v1' } });
  const sealed = await writer(2, { keyId: 'telegram-snapshot-v1', binding, plaintext: Buffer.from(bytes).toString('base64') });
  assert.equal(sealed.status, 'ok');
  const v1 = { keyId: 'telegram-snapshot-v1', ciphertext: String(sealed.value?.ciphertext) };
  const opened = await worker(3, { ...v1, binding });
  assert.deepEqual(opened.status === 'ok' && Buffer.from(opened.value.plaintext!, 'base64'), Buffer.from(bytes));
  // The same envelope opens with the key bytes directly (the reader holds no other format).
  const direct = new ArtifactEncryption(keyId => Promise.resolve(keyId === 'telegram-snapshot-v1' ? new Uint8Array(firstBytes) : undefined));
  assert.deepEqual(await direct.open(v1.keyId, Buffer.from(v1.ciphertext, 'base64'), binding), Buffer.from(bytes));

  // Denials: worker seal or active, writer open, a peer that is neither, intake/unknown IDs, other key bytes, a changed
  // binding, a plaintext that is not the bound digest, an oversized read request.
  assert.equal((await worker(2, { keyId: 'telegram-snapshot-v1', binding, plaintext: Buffer.from(bytes).toString('base64') })).status, 'denied');
  assert.equal((await worker(4)).status, 'denied');
  assert.equal((await writer(3, { ...v1, binding })).status, 'denied');
  assert.equal((await call(certs.trust, certs.wrongEnvironment, path, 3, { ...v1, binding })).status, 'closed');
  for (const keyId of ['telegram-intake-v1', 'telegram-snapshot-v9', 'telegram-snapshot-key']) {
    assert.equal((await worker(3, { ...v1, keyId, binding })).status, 'denied', keyId);
    assert.equal((await writer(2, { keyId, binding, plaintext: Buffer.from(bytes).toString('base64') })).status, 'denied', keyId);
  }
  const forged = await new ArtifactEncryption(() => Promise.resolve(new Uint8Array(32).fill(7))).seal(v1.keyId, bytes, binding);
  assert.equal((await worker(3, { keyId: v1.keyId, ciphertext: forged.toString('base64'), binding })).status, 'denied');
  for (const changed of [{ ...binding, brainId: 'other-brain' }, { ...binding, reference: { ...binding.reference, revision: 2 } }]) {
    assert.equal((await worker(3, { ...v1, binding: changed })).status, 'denied');
  }
  assert.equal((await writer(2, { keyId: v1.keyId, binding, plaintext: Buffer.from('other').toString('base64') })).status, 'denied');
  assert.equal((await worker(1, { ...scope, repository: 'x'.repeat(70 * 1024) })).status, 'denied');

  // Rotation: v2 becomes active; the reader restarts; v1 artifacts still open; new seals carry v2; v1 bytes unchanged.
  assert.equal(await rotateKeyring(keys, unregistered), 'telegram-snapshot-v2');
  await server.close();
  server = await start();
  assert.deepEqual(await writer(4), { status: 'ok', value: { keyId: 'telegram-snapshot-v2' } });
  const reopened = await worker(3, { ...v1, binding });
  assert.deepEqual(reopened.status === 'ok' && Buffer.from(reopened.value.plaintext!, 'base64'), Buffer.from(bytes));
  const v2 = await writer(2, { keyId: 'telegram-snapshot-v2', binding, plaintext: Buffer.from(bytes).toString('base64') });
  assert.equal(v2.status, 'ok');
  assert.equal((await worker(3, { keyId: 'telegram-snapshot-v2', ciphertext: String(v2.value?.ciphertext), binding })).status, 'ok');
  // A v2 envelope does not open as v1.
  assert.equal((await worker(3, { keyId: 'telegram-snapshot-v1', ciphertext: String(v2.value?.ciphertext), binding })).status, 'denied');
  assert.deepEqual(readFileSync(join(keys.directory, 'telegram-snapshot-v1.key')), firstBytes);

  // Active-only seal (tgp1b-i6a-decisions.md ruling 2, RED a): after the rotation a fresh v1 seal is denied.
  assert.equal((await writer(2, { keyId: 'telegram-snapshot-v1', binding, plaintext: Buffer.from(bytes).toString('base64') })).status, 'denied');

  // The src clients: the writer pins the active ID for a write and seals; the worker opens through ArtifactDecryptor. A
  // worker-identity sealer and a writer-identity opener are denied; an absent reader fails within the client bound.
  const sealer = createSnapshotSealClient({ ...certs.trust, ...certs.wrongWorkload, readerUri, path });
  const opener = createSnapshotOpenClient({ ...certs.trust, ...certs.worker, readerUri, path });
  const pinned = await sealer.active();
  assert.equal(pinned, 'telegram-snapshot-v2');
  const viaClient = await sealer.seal(pinned, bytes, binding);
  assert.deepEqual(Buffer.from(await opener(pinned, viaClient, binding)), Buffer.from(bytes));
  await assert.rejects(createSnapshotSealClient({ ...certs.trust, ...certs.worker, readerUri, path }).seal(pinned, bytes, binding),
    /evidence_denied/u);
  await assert.rejects(createSnapshotOpenClient({ ...certs.trust, ...certs.wrongWorkload, readerUri, path })(pinned, viaClient, binding),
    /evidence_denied/u);
  await assert.rejects(opener('telegram-intake-v1', viaClient, binding), /evidence_denied/u);
  await assert.rejects(createSnapshotOpenClient(null)(pinned, viaClient, binding), /evidence_denied/u);
  const began = performance.now();
  await assert.rejects(createSnapshotOpenClient({ ...certs.trust, ...certs.worker, readerUri, path: join(directory, 'absent.sock'),
    timeoutMs: 2_000 })(pinned, viaClient, binding));
  assert.ok(performance.now() - began < 3_000);

  // Custody: a group-readable key, or a widened directory, stops the keyring (the request is denied, nothing opens).
  chmodSync(join(keys.directory, 'telegram-snapshot-v1.key'), 0o640);
  assert.equal((await worker(3, { ...v1, binding })).status, 'denied');
  chmodSync(join(keys.directory, 'telegram-snapshot-v1.key'), 0o600);
  chmodSync(keys.directory, 0o750);
  assert.equal((await writer(4)).status, 'denied');
  chmodSync(keys.directory, 0o700);
  // An active pointer to a missing key is a recovery stop, never a silent new key.
  const broken = { directory: join(directory, 'broken-keys'), prefix: 'telegram-snapshot' };
  mkdirSync(broken.directory, { mode: 0o700 });
  writeFileSync(join(broken.directory, 'active'), 'telegram-snapshot-v3\n', { mode: 0o600 });
  await assert.rejects(provisionKeyring(broken, unregistered), /artifact_keyring_inactive/u);
  // Without a keyring the reader stays read-only: seal, open and active are denied.
  const readOnly = await listenSnapshotReader({ ...certs.trust, ...certs.broker, workerUri, path: join(directory, 'ro.sock') }, scope,
    () => Promise.reject(new Error('no read')));
  t.after(() => readOnly.close());
  assert.equal((await call(certs.trust, certs.worker, join(directory, 'ro.sock'), 3, { ...v1, binding })).status, 'denied');
});

// tgp1b-i6a-decisions.md ruling 3: the pg-free envelope opens an artifact sealed by the brain.ts implementation before the
// extraction (fixed key 1..32, key ID telegram-snapshot-v1), and brain.ts re-exports the same class.
void test('#574 I6 the extracted artifact envelope opens a pre-extraction artifact; brain.ts re-exports it', async () => {
  const { ArtifactEncryption: Extracted } = await import('../../src/persistence/artifact-encryption.ts');
  assert.equal(Extracted, ArtifactEncryption);
  const plaintext = new TextEncoder().encode('envelope before the extraction\n');
  const sealedBefore = Buffer.from('01df9e86bc0a707f897f73d8f8a382121bcc0959719e803e7eca06057e18a1ff6d820b05517a449dae280ec8a8182d3d0d30324afc07b25bbeef6c7b', 'hex');
  const fixture = { scope: gogo, brainId: 'gogo-brain', reference: { evidenceId: 'tgp-file-fixture', revision: 1, digest: sha256(plaintext) } };
  const key = new Uint8Array(32).map((_, index) => index + 1);
  const envelope = new Extracted(() => Promise.resolve(key));
  assert.deepEqual(await envelope.open('telegram-snapshot-v1', sealedBefore, fixture), Buffer.from(plaintext));
  await assert.rejects(envelope.open('telegram-snapshot-v2', sealedBefore, fixture));
  await assert.rejects(envelope.open('telegram-snapshot-v1', sealedBefore, { ...fixture, brainId: 'other-brain' }));
});

// tgp1b-i6a-decisions.md ruling 2 (RED b, writer side): the writer reads the active ID once per snapshot attempt and seals
// every file under it; a rotation between two file seals fails the attempt before the provisioning transaction opens
// (the pool is never touched). A fresh attempt pins the new active ID.
void test('#574 I6 a rotation between two file seals fails the snapshot attempt before any transaction', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'tgp-i6b-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const keys = { directory: join(directory, 'snapshot-keys'), prefix: 'telegram-snapshot' };
  await provisionKeyring(keys, unregistered);
  const path = join(directory, 'rpc.sock');
  const reader = await listenSnapshotReader({ ...certs.trust, ...certs.broker, workerUri, writerUri, path }, scope,
    () => Promise.reject(new Error('no read')), { keyring: openKeyring(keys) });
  t.after(() => reader.close());
  const sealer = createSnapshotSealClient({ ...certs.trust, ...certs.wrongWorkload, readerUri: 'urn:gogo:broker', path });
  const environmentId = 'tg-production';
  const route = { routeId: telegramIntakeRouteId(environmentId, gogo, '1001', '-2001'), scope: gogo, botId: '1001', chatId: '-2001',
    ownerUserId: '4001', repository: 'GOGO-LABS-VN-CO-LTD/GoGo-Agentic-v2-sandbox', baseRef: 'main', allowedPaths: ['src', 'test'] };
  const claims = planningTestClaims({ environmentId, scope: gogo, route, signerKeyId: planningTestKey().signerKeyId });
  const target = snapshotTarget(claims, route);
  const commit = 'c'.repeat(40);
  const read = { commit, files: target.paths.map(file => ({ path: file, bytes: new TextEncoder().encode(`${commit}:${file}`) })) };
  const attempt = { path: { scope: gogo, goalId: 'goal-i6b' }, attemptId: 'tgp-attempt-' + '1'.repeat(64), environmentId,
    collectorPrincipalId: 'telegram-snapshot-reader', observedAt: '2026-12-27T00:00:00.000Z' };
  let touched = 0;
  const pool = { connect: () => { touched += 1; return Promise.reject(new Error('pool touched')); } } as unknown as ConnectionPool;
  let pins = 0;
  const sealedUnder: string[] = [];
  let rotateAfterFirst = true;
  let chain = Promise.resolve();
  const seal = { seal: (keyId: string, plaintext: Uint8Array, sealedBinding: Parameters<typeof sealer.seal>[2]) => {
    const run = chain.then(async () => {
      const sealed = await sealer.seal(keyId, plaintext, sealedBinding);
      sealedUnder.push(keyId);
      if (rotateAfterFirst) { rotateAfterFirst = false; await rotateKeyring(keys, unregistered); }
      return sealed;
    });
    chain = run.then(() => undefined, () => undefined);
    return run;
  } };
  const readers = [{ scope: gogo, principalId: 'gogo-worker', actorId: 'gogo-worker-actor', purpose: 'reason', export: true }];
  const write = telegramSnapshotWriter(pool, seal, () => { pins += 1; return sealer.active(); }, readers);
  await assert.rejects(write(attempt, claims, target, read), /evidence_denied/u);
  assert.deepEqual([pins, sealedUnder, touched], [1, ['telegram-snapshot-v1'], 0]);
  // The retry pins v2 once; both seals succeed and only then the provisioning transaction is reached.
  await assert.rejects(write(attempt, claims, target, read), /pool touched/u);
  assert.deepEqual([pins, sealedUnder, touched], [2, ['telegram-snapshot-v1', 'telegram-snapshot-v2', 'telegram-snapshot-v2'], 1]);
});

// tgp1b-brainkey-decision.md (RED 3, keyring side): stage + sync, register, then activate. A registration that fails
// (crash before the DB commit) or a crash after the commit but before the switch leaves the old active ID usable, and the
// retry resumes the same staged bytes; registration is never skipped and the pointer never moves first.
void test('#574 I6 keyring registers a staged version before activation and resumes it after a crash', async t => {
  const directory = mkdtempSync(join(tmpdir(), 'tgp-i6-keyring-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const keys = { directory: join(directory, 'snapshot-keys'), prefix: 'telegram-snapshot' };
  const calls: string[] = [];
  const keyring = openKeyring(keys);
  const failing = (keyId: string) => { calls.push(keyId); return Promise.reject(new Error('registry down')); };
  // First install, the registry commit fails: nothing active, v1 staged; the retry registers and activates the same bytes.
  await assert.rejects(provisionKeyring(keys, failing), /registry down/u);
  await assert.rejects(keyring.activeId(), /artifact_keyring_inactive/u);
  const v1 = readFileSync(join(keys.directory, 'telegram-snapshot-v1.key'));
  // Registered while nothing is active yet: the pointer moves only after the registration resolves.
  const seen = async (keyId: string) => { calls.push(keyId); await assert.rejects(keyring.activeId(), /artifact_keyring_inactive/u); };
  assert.equal(await provisionKeyring(keys, seen), 'telegram-snapshot-v1');
  assert.deepEqual(readFileSync(join(keys.directory, 'telegram-snapshot-v1.key')), v1);
  // A rerun once active registers nothing and changes no bytes.
  assert.equal(await provisionKeyring(keys, failing), 'telegram-snapshot-v1');
  assert.deepEqual(calls, ['telegram-snapshot-v1', 'telegram-snapshot-v1']);
  // Rotation, registry commit fails: v1 stays active and opens; v2 is staged.
  await assert.rejects(rotateKeyring(keys, failing), /registry down/u);
  assert.equal(await keyring.activeId(), 'telegram-snapshot-v1');
  const v2 = readFileSync(join(keys.directory, 'telegram-snapshot-v2.key'));
  // Committed but crashed before the switch (the register resolves, then the process dies): modelled by a register that
  // records the ID and observes that `active` has not moved yet, then throws as the crash.
  const committedThenCrash = async (keyId: string) => {
    calls.push(keyId);
    assert.equal(await keyring.activeId(), 'telegram-snapshot-v1');
    throw new Error('crash after commit');
  };
  await assert.rejects(rotateKeyring(keys, committedThenCrash), /crash after commit/u);
  assert.equal(await keyring.activeId(), 'telegram-snapshot-v1');
  assert.deepEqual(readFileSync(join(keys.directory, 'telegram-snapshot-v2.key')), v2);
  // The retry resumes v2 (same bytes, registered again idempotently), then activates it; no v3 was staged.
  const order: string[] = [];
  assert.equal(await rotateKeyring(keys, async keyId => { order.push(`register ${keyId} active=${await keyring.activeId()}`); }),
    'telegram-snapshot-v2');
  assert.deepEqual(order, ['register telegram-snapshot-v2 active=telegram-snapshot-v1']);
  assert.deepEqual(readFileSync(join(keys.directory, 'telegram-snapshot-v2.key')), v2);
  assert.equal((await keyring.unwrap('telegram-snapshot-v3')), undefined);
  assert.deepEqual(Buffer.from((await keyring.unwrap('telegram-snapshot-v1'))!), v1);
  // A gap (a version two ahead of the active one) is a recovery stop.
  writeFileSync(join(keys.directory, 'telegram-snapshot-v4.key'), randomBytes(32), { mode: 0o600 });
  await assert.rejects(rotateKeyring(keys, unregistered), /artifact_keyring_recovery_required/u);
  assert.equal(await keyring.activeId(), 'telegram-snapshot-v2');
});
