import assert from 'node:assert/strict';
import { once } from 'node:events';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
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
import { brokerFixtureCertificates } from '../integration/broker-ipc-fixture.ts';

// TGP-P1b I6 (#574, tgp1b-snapshot-key-design.md §2, §4): the snapshot reader also holds the snapshot keyring. The trusted
// writer's identity seals with a stored snapshot key ID (the active one, pinned for the whole write); the reasoning
// worker's identity opens a stored artifact by its stored ID, ciphertext and original binding. Nothing else: a worker seal,
// a writer open, another peer, an intake or unknown ID, other key bytes or a changed binding is denied. Rotation keeps
// every stored version opening. Driven over the raw wire so the RED run against the read-only reader fails at the reply.
const readerUri = 'urn:gogo:broker';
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
  assert.equal(await provisionKeyring(keys), 'telegram-snapshot-v1');
  const firstBytes = readFileSync(join(keys.directory, 'telegram-snapshot-v1.key'));
  // Rerun: the same ID and bytes; custody 0700/0600.
  assert.equal(await provisionKeyring(keys), 'telegram-snapshot-v1');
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
  assert.equal(await rotateKeyring(keys), 'telegram-snapshot-v2');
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
  await assert.rejects(provisionKeyring(broken), /artifact_keyring_inactive/u);
  // Without a keyring the reader stays read-only: seal, open and active are denied.
  const readOnly = await listenSnapshotReader({ ...certs.trust, ...certs.broker, workerUri, path: join(directory, 'ro.sock') }, scope,
    () => Promise.reject(new Error('no read')));
  t.after(() => readOnly.close());
  assert.equal((await call(certs.trust, certs.worker, join(directory, 'ro.sock'), 3, { ...v1, binding })).status, 'denied');
});
