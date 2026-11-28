import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { sha256 } from '../../src/contracts/digests.ts';
import type { InventoryChallenge } from '../../src/persistence/brain-inventory-pin.ts';
import { Recovery } from '../../src/persistence/journal.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { readBrainInventoryPin } from '../../src/persistence/brain-inventory-pin.ts';
import { decodeBrainInventory, encodeBrainInventory, loadBrainFirstInventory,
  verifyBrainInventory } from '../../src/persistence/brain-inventory-verifier.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { inventoryHash, inventoryHex, inventoryVector } from './inventory-vector.ts';

const environmentId = inventoryVector[0].environment_id;
const golden = Buffer.from(inventoryHex, 'hex');
const keyPair = generateKeyPairSync('ed25519');

function pin(bytes: Buffer, key = keyPair.publicKey) {
  return { environmentId, inventoryDigest: sha256(bytes), keyId: sha256(key.export({ format: 'der', type: 'spki' })), key };
}

void test('inventory v1 matches the fixed TS/PG vector and sorts entire unsigned row bytes', () => {
  const bytes = encodeBrainInventory(environmentId, [...inventoryVector].reverse());
  assert.equal(bytes.toString('hex'), inventoryHex);
  assert.equal(sha256(bytes), inventoryHash);
  assert.deepEqual(decodeBrainInventory(bytes), { environmentId, rows: inventoryVector });
});

void test('signed noncanonical inventory is rejected even with a matching pin and valid Ed25519 signature', () => {
  const singles = inventoryVector.map(row => encodeBrainInventory(environmentId, [row]));
  const headerLength = singles.reduce((length, row) => length + row.length, 0) - golden.length;
  const header = golden.subarray(0, headerLength);
  const rowA = singles[0]!.subarray(headerLength);
  const rowB = singles[1]!.subarray(headerLength);
  const malformed = [
    [Buffer.concat([header, rowB, rowA]), /brain_inventory_row_invalid/],
    [Buffer.concat([golden, Buffer.of(0)]), /brain_inventory_trailing_bytes/],
    [Buffer.concat([header, rowA, rowA]), /brain_inventory_row_invalid/],
    [Buffer.concat([header, rowA, rowB]), undefined],
    [golden.subarray(0, -1), /brain_inventory_truncated/],
    [Buffer.concat([Buffer.of(0), golden.subarray(1)]), /brain_inventory_domain_invalid/],
  ] as const;
  for (const [bytes, failure] of malformed) {
    const verify = () => verifyBrainInventory(bytes, sign(null, bytes, keyPair.privateKey), pin(bytes));
    if (failure) assert.throws(verify, failure);
    else assert.deepEqual(verify(), inventoryVector);
  }
  assert.throws(() => encodeBrainInventory(environmentId, [
    inventoryVector[0], { ...inventoryVector[1], native_subject_digest: inventoryVector[0].native_subject_digest },
  ]), /brain_inventory_row_invalid/);
  assert.throws(() => encodeBrainInventory(environmentId, [
    inventoryVector[0], { ...inventoryVector[0], actor_id: 'different-actor', native_subject_digest: inventoryVector[1].native_subject_digest },
  ]), /brain_inventory_row_invalid/);
  assert.throws(() => encodeBrainInventory('other-environment', inventoryVector), /brain_inventory_row_invalid/);
  assert.throws(() => encodeBrainInventory(environmentId, [{ ...inventoryVector[0], generation: 2 ** 53 }]));
});

void test('empty inventory requires its own signature and pin; key rotation retains canonical digest', () => {
  const empty = encodeBrainInventory(environmentId, []);
  const signature = sign(null, empty, keyPair.privateKey);
  const rotated = generateKeyPairSync('ed25519');
  assert.throws(() => verifyBrainInventory(empty, signature, pin(golden)), /brain_inventory_digest_mismatch/);
  assert.throws(() => verifyBrainInventory(empty, Buffer.alloc(64), pin(empty)), /brain_inventory_signature_invalid/);
  assert.throws(() => verifyBrainInventory(empty, signature, pin(empty, rotated.publicKey)), /brain_inventory_signature_invalid/);
  assert.deepEqual(verifyBrainInventory(empty, signature, pin(empty)), []);
  const newPin = pin(empty, rotated.publicKey);
  assert.notEqual(newPin.keyId, pin(empty).keyId);
  assert.equal(newPin.inventoryDigest, pin(empty).inventoryDigest);
  assert.deepEqual(verifyBrainInventory(empty, sign(null, empty, rotated.privateKey), newPin), []);
});

void test('loader rejects missing pin, unpinned key and invalid signature before any insert call', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'd2-inventory-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const files = { artifact: join(directory, 'inventory'), signature: join(directory, 'signature'),
    testPinPath: join(directory, 'inventory-pin.json') };
  const request = { head: { sequence: 0, hash: '0'.repeat(64) },
    incarnation: 1, challenge: '10000000-0000-4000-8000-000000000001' };
  const operations: string[] = [];
  const pool: ConnectionPool = {
    connect: () => Promise.resolve({
      query(statement: string) {
        operations.push(statement);
        const rows = statement.includes('lock_brain_inventory_gate') ? [{ locked: true }] : [];
        return Promise.resolve({ rows, rowCount: rows.length });
      },
      release() {},
    }),
    end: () => Promise.resolve(),
  };
  await writeFile(files.artifact, golden);
  await writeFile(files.signature, Buffer.alloc(64));
  assert.equal(operations.length, 0);
  const load = () => loadBrainFirstInventory(pool, request, files);
  await assert.rejects(load(), { code: 'ENOENT' });
  const key = keyPair.publicKey.export({ format: 'der', type: 'spki' });
  const content = { environment_id: environmentId, inventory_digest: inventoryHash,
    key_id: sha256(key), public_key_spki: key.toString('base64') };
  await writeFile(files.testPinPath, JSON.stringify({ ...content, key_id: '0'.repeat(64) }));
  await assert.rejects(load(), /brain_inventory_key_invalid/);
  await writeFile(files.testPinPath, JSON.stringify(content));
  assert.equal((await readBrainInventoryPin(files.testPinPath)).keyId, content.key_id);
  await assert.rejects(load(), /brain_inventory_signature_invalid/);
  const link = join(directory, 'symlink');
  await symlink(files.testPinPath, link);
  await assert.rejects(readBrainInventoryPin(link), { code: 'ELOOP' });
  assert.deepEqual(operations, Array.from({ length: 3 }, () => [
    'BEGIN', 'SELECT v2.lock_brain_inventory_gate() AS locked', 'ROLLBACK',
  ]).flat());
});

void test('D2 restore rejects absent and stale proof, pin changes, and zero-row reopen', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'd2-restore-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'inventory-pin.json');
  const firstKey = keyPair.publicKey.export({ format: 'der', type: 'spki' });
  const nextKey = generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' });
  const head = { sequence: 0, hash: '0'.repeat(64) };
  const installPin = (key: Buffer) => writeFile(path, JSON.stringify({
    environment_id: environmentId, inventory_digest: inventoryHash,
    key_id: sha256(key), public_key_spki: key.toString('base64'),
  }));
  await installPin(firstKey);
  let attempt = 0;
  let result: Record<string, unknown>[] = [];
  let reopenCalls = 0;
  let opened = false;
  const journal: DenialJournal = {
    head: () => Promise.resolve(head),
    read: () => Promise.resolve({ head, entries: [] }),
    append: () => assert.fail('no pending denial'),
  };
  const pool: ConnectionPool = {
    connect: () => Promise.resolve({
      query(statement: string, params?: unknown[]) {
        let rows: Record<string, unknown>[] = [];
        if (statement.startsWith('SELECT watermark')) {
          rows = [{ watermark: 0, head: head.hash, is_open: opened, pending: null, restore_required: true,
            registry_incarnation: 2, brain_inventory_required: true }];
        }
        if (statement.includes('v2.begin_brain_inventory_restore()')) {
          rows = [{ incarnation: 2, challenge: '10000000-0000-4000-8000-' + String(++attempt).padStart(12, '0') }];
        }
        if (statement.includes('v2.complete_brain_inventory_restore')) {
          reopenCalls++;
          rows = result;
          opened = params?.[9] === true && result.length === 1 && result[0]?.completed === true;
        }
        return Promise.resolve({ rows, rowCount: rows.length });
      },
      release() {},
    }),
    end: () => Promise.resolve(),
  };
  const recovery = new Recovery(pool, journal, { testInventoryPinPath: path });
  const receipt = (request: InventoryChallenge) => Promise.resolve({ ...request,
    proofId: '10000000-0000-4000-8000-000000000010', environmentId,
    inventoryDigest: inventoryHash, keyId: sha256(firstKey), rowCount: 2,
  });
  await assert.rejects(recovery.restore(() => Promise.resolve()), /recovery_inventory_proof_mismatch/);
  await assert.rejects(recovery.restore(request => receipt({
    ...request, challenge: '10000000-0000-4000-8000-000000000001',
  })), /recovery_inventory_proof_mismatch/);
  await assert.rejects(recovery.restore(async request => {
    await installPin(nextKey);
    return receipt(request);
  }), /recovery_inventory_pin_changed/);
  assert.equal(reopenCalls, 0);
  assert.equal(opened, false);
  await installPin(firstKey);
  for (const rows of [[], [{ completed: false }], [{ completed: true }, { completed: true }]]) {
    result = rows;
    await assert.rejects(recovery.restore(receipt), /recovery_inventory_proof_mismatch/);
    assert.equal(opened, false);
  }
  result = [{ completed: true }];
  const staged = await recovery.restore(receipt);
  assert.equal(staged.inventoryDigest, inventoryHash);
  assert.equal(opened, false);
  await recovery.confirmRestore(staged);
  assert.equal(opened, true);
});

void test('commissioning CLI rejects an invalid challenge before reading the database secret', async t => {
  const { spawnSync } = await import('node:child_process');
  const dir = await mkdtemp(join(tmpdir(), 'brain-commission-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const request = join(dir, 'request.json');
  const secret = join(dir, 'postgres-uri');
  await writeFile(request, JSON.stringify({ head: { sequence: 0, hash: '0'.repeat(64) },
    incarnation: 1, challenge: 'invalid-uuid' }));
  const probe = `
    import fs from 'node:fs/promises';
    import { syncBuiltinESMExports } from 'node:module';
    const original = fs.readFile;
    fs.readFile = (file, ...options) => {
      if (file !== process.argv[2]) return original(file, ...options);
      process.stderr.write('unexpected database secret read\\n');
      return Promise.reject(new Error('unexpected database secret read'));
    };
    syncBuiltinESMExports();
  `;
  const cli = join(import.meta.dirname, '../../src/persistence/brain-inventory-commission.ts');
  const result = spawnSync(process.execPath, ['--import', import.meta.resolve('tsx'),
    '--import', 'data:text/javascript,' + encodeURIComponent(probe),
    cli, secret, join(dir, 'inventory'), join(dir, 'signature'), request], { encoding: 'utf8', timeout: 5_000 });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.equal(result.stderr, 'brain_inventory_verifier_failed\n');
});
