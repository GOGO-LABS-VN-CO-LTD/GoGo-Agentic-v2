import { verify } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { z } from 'zod';
import { sha256 } from '../contracts/digests.ts';
import { digest, id } from '../contracts/scope.ts';
import { InventoryChallengeSchema, readBrainInventoryPin } from './brain-inventory-pin.ts';
import type { InventoryChallenge, InventoryProof } from './brain-inventory-pin.ts';
import { transaction, transactionIO, withConnection } from './postgres.ts';
import type { ConnectionPool } from './postgres.ts';

const tag = Buffer.from('gogo.brain.first-issuance-inventory.v1\0', 'ascii');
const counter = z.int().nonnegative();
const scopeId = '[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}';
const rowSchema = z.strictObject({
  environment_id: id,
  caller_scope_id: z.string().regex(new RegExp(`^organization[|]${scopeId}[|]${scopeId}[|]${scopeId}$`)),
  brain_scope_id: z.string().regex(new RegExp(`^organization[|]${scopeId}[|](?:[|]|${scopeId}[|](?:${scopeId})?)$`)),
  brain_id: id, generation: counter, provider_instance: id, dataset_id: z.guid(),
  principal_id: id, actor_id: id, credential_epoch: counter, grant_id: id, grant_revision: counter,
  grant_epoch: counter, provision_command_id: id, provision_command_digest: digest, native_subject_digest: digest,
});
export type BrainInventoryRow = z.infer<typeof rowSchema>;

function u32(value: number) {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value);
  return bytes;
}

function u64(value: number) {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}

function text(value: string) {
  const bytes = Buffer.from(value, 'utf8');
  return Buffer.concat([u32(bytes.length), bytes]);
}

function rowBytes(row: BrainInventoryRow) {
  return Buffer.concat([
    text(row.environment_id), text(row.caller_scope_id), text(row.brain_scope_id), text(row.brain_id),
    u64(row.generation), text(row.provider_instance), Buffer.from(row.dataset_id.replaceAll('-', ''), 'hex'),
    text(row.principal_id), text(row.actor_id), u64(row.credential_epoch), text(row.grant_id),
    u64(row.grant_revision), u64(row.grant_epoch), text(row.provision_command_id),
    Buffer.from(row.provision_command_digest, 'hex'), Buffer.from(row.native_subject_digest, 'hex'),
  ]);
}

export function encodeBrainInventory(environmentId: string, rows: readonly BrainInventoryRow[]): Buffer {
  const encoded = rows.map(row => rowBytes(rowSchema.parse(row))).sort((left, right) => Buffer.compare(left, right));
  const bytes = Buffer.concat([tag, text(id.parse(environmentId)), u32(rows.length), ...encoded]);
  decodeBrainInventory(bytes);
  return bytes;
}

export function decodeBrainInventory(input: Buffer) {
  let offset = 0;
  const take = (length: number) => {
    if (length > input.length - offset) throw new Error('brain_inventory_truncated');
    const bytes = input.subarray(offset, offset + length);
    offset += length;
    return bytes;
  };
  // Preserve BOM as data, and reject all malformed or non-shortest UTF-8.
  const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  const readText = () => utf8.decode(take(take(4).readUInt32BE()));
  const readCounter = () => Number(take(8).readBigUInt64BE());
  if (!take(tag.length).equals(tag)) throw new Error('brain_inventory_domain_invalid');
  const environmentId = id.parse(readText());
  const count = take(4).readUInt32BE();
  const rows: BrainInventoryRow[] = [];
  const keys = new Set<string>();
  const subjects = new Set<string>();
  let previous: Buffer | undefined;
  for (let index = 0; index < count; index++) {
    const start = offset;
    const row = rowSchema.parse({
      environment_id: readText(), caller_scope_id: readText(), brain_scope_id: readText(), brain_id: readText(),
      generation: readCounter(), provider_instance: readText(),
      dataset_id: take(16).toString('hex').replace(/^(........)(....)(....)(....)/, '$1-$2-$3-$4-'),
      principal_id: readText(), actor_id: readText(), credential_epoch: readCounter(), grant_id: readText(),
      grant_revision: readCounter(), grant_epoch: readCounter(), provision_command_id: readText(),
      provision_command_digest: take(32).toString('hex'), native_subject_digest: take(32).toString('hex'),
    });
    const bytes = input.subarray(start, offset);
    const key = JSON.stringify([row.environment_id, row.caller_scope_id, row.brain_scope_id, row.brain_id, row.generation,
      row.principal_id, row.credential_epoch]);
    if (row.environment_id !== environmentId || keys.has(key) || subjects.has(row.native_subject_digest)
      || (previous && Buffer.compare(previous, bytes) >= 0)) throw new Error('brain_inventory_row_invalid');
    previous = bytes;
    keys.add(key);
    subjects.add(row.native_subject_digest);
    rows.push(row);
  }
  if (offset !== input.length) throw new Error('brain_inventory_trailing_bytes');
  return { environmentId, rows };
}

export function verifyBrainInventory(bytes: Buffer, signature: Buffer, pin: Awaited<ReturnType<typeof readBrainInventoryPin>>) {
  if (sha256(bytes) !== pin.inventoryDigest) throw new Error('brain_inventory_digest_mismatch');
  if (signature.length !== 64 || !verify(null, bytes, pin.key, signature)) throw new Error('brain_inventory_signature_invalid');
  const inventory = decodeBrainInventory(bytes);
  if (inventory.environmentId !== pin.environmentId) throw new Error('brain_inventory_environment_mismatch');
  return inventory.rows;
}

// Invoke in the commissioning/recovery verifier process using its own login.
export async function loadBrainFirstInventory(pool: ConnectionPool, input: InventoryChallenge,
  files: { artifact: string; signature: string; testPinPath?: string }): Promise<InventoryProof> {
  const challenge = InventoryChallengeSchema.parse(input);
  return withConnection(pool, client => transaction(client, async sql => {
    const { rows: lock } = await sql.query('SELECT v2.lock_brain_inventory_gate() AS locked');
    if (lock.length !== 1 || lock[0]?.locked !== true) throw new Error('brain_inventory_gate_unavailable');
    const { pin, bytes, signature } = await transactionIO(async () => {
      const [pin, bytes, signature] = await Promise.all([
        readBrainInventoryPin(files.testPinPath), readFile(files.artifact), readFile(files.signature),
      ]);
      return { pin, bytes, signature };
    });
    const rows = verifyBrainInventory(bytes, signature, pin);
    const result = await sql.query(`SELECT v2.load_brain_first_inventory(
      ARRAY(SELECT jsonb_populate_record(NULL::v2.brain_inventory_row,item)
        FROM jsonb_array_elements($1::jsonb) WITH ORDINALITY AS entries(item,ordinal) ORDER BY ordinal),
      $2,$3,$4,$5,$6,$7,$8,$9,$10) AS proof_id`, [
      JSON.stringify(rows), pin.environmentId, pin.inventoryDigest, rows.length, pin.keyId, signature,
      challenge.incarnation, challenge.head.sequence, challenge.head.hash, challenge.challenge,
    ]);
    return { ...challenge, proofId: z.tuple([z.object({ proof_id: z.uuid() })]).parse(result.rows)[0].proof_id,
      environmentId: pin.environmentId, inventoryDigest: pin.inventoryDigest, keyId: pin.keyId, rowCount: rows.length };
  }));
}
