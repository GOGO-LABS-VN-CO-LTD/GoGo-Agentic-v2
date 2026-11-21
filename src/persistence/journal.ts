import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { open, readFile, rename, unlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { z } from 'zod';
import { canonicalDigest, canonicalize } from '../contracts/digests.ts';
import { deny, digest, id, ScopeSchema } from '../contracts/scope.ts';
import { JournalHeadSchema, scopeKey, transaction, transactionIO, withConnection } from './postgres.ts';
import type { ConnectionPool, DenialAuthority, JournalHead, Sql } from './postgres.ts';

const target = { commandId: id, scope: ScopeSchema, targetId: id };
export const DenialSchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...target, kind: z.literal('revoke_grant') }),
  z.strictObject({ ...target, kind: z.literal('tombstone_document'), brainId: id }),
]);
export type Denial = z.infer<typeof DenialSchema>;
const EntrySchema = z.strictObject({
  version: z.literal(1), sequence: z.int().positive(), previous: digest, denial: DenialSchema, hash: digest,
});
type Entry = z.infer<typeof EntrySchema>;
const SignedHeadSchema = JournalHeadSchema.extend({ signature: digest });
export const genesis: Readonly<JournalHead> = Object.freeze({ sequence: 0, hash: '0'.repeat(64) });

export interface DenialJournal extends DenialAuthority {
  read(): Promise<{ entries: Entry[]; head: JournalHead }>;
  append(denial: Denial, expected?: JournalHead): Promise<Entry>;
}

export class FileDenialJournal implements DenialJournal {
  readonly #key: Buffer;
  readonly #log: string;
  readonly #witness: string;

  // Both locations and the signing key belong to denial custody, outside the DB restore set.
  constructor(private readonly directory: string, witnessPath: string, key: Uint8Array) {
    if (key.byteLength < 32) deny('invalid_journal_key');
    this.#key = Buffer.from(key);
    this.#log = join(directory, 'denials.jsonl');
    this.#witness = witnessPath;
  }

  #sign(label: 'entry' | 'head', value: unknown): string {
    return createHmac('sha256', this.#key).update(label).update('\0').update(canonicalize(1, value)).digest('hex');
  }

  #check(supplied: string, expected: string): void {
    if (!timingSafeEqual(Buffer.from(supplied, 'hex'), Buffer.from(expected, 'hex'))) deny('journal_integrity_error');
  }

  async #flushDirectory(path: string): Promise<void> {
    const handle = await open(path, 'r');
    try { await handle.sync(); } finally { await handle.close(); }
  }

  async #writeHead(head: JournalHead, fresh = false): Promise<void> {
    const path = fresh ? this.#witness : `${this.#witness}.${randomUUID()}.pending`;
    const handle = await open(path, 'wx', 0o600);
    try {
      await handle.writeFile(JSON.stringify({ ...head, signature: this.#sign('head', head) }));
      await handle.sync();
    } finally { await handle.close(); }
    if (!fresh) await rename(path, this.#witness);
    await this.#flushDirectory(dirname(this.#witness));
  }

  async initialize(): Promise<void> {
    // Exclusive creation prevents initialization from resetting an existing denial log.
    const handle = await open(this.#log, 'wx', 0o600);
    try { await handle.sync(); } finally { await handle.close(); }
    await this.#flushDirectory(this.directory);
    await this.#writeHead(genesis, true);
  }

  async #readVerified(): Promise<{ entries: Entry[]; head: JournalHead; witness: JournalHead }> {
    const signed = SignedHeadSchema.parse(JSON.parse(await readFile(this.#witness, 'utf8')));
    const witness = { sequence: signed.sequence, hash: signed.hash };
    this.#check(signed.signature, this.#sign('head', witness));
    const contents = await readFile(this.#log, 'utf8');
    if (contents && !contents.endsWith('\n')) return deny('journal_truncated');
    const commands = new Set<string>();
    let head: JournalHead = genesis;
    const entries = contents.split('\n').slice(0, -1).map(line => {
      const entry = EntrySchema.parse(JSON.parse(line));
      const { hash, ...body } = entry;
      if (entry.sequence !== head.sequence + 1 || entry.previous !== head.hash || commands.has(entry.denial.commandId)) {
        return deny('journal_sequence_error');
      }
      this.#check(hash, this.#sign('entry', body));
      commands.add(entry.denial.commandId);
      head = { sequence: entry.sequence, hash };
      return entry;
    });
    const witnessedHash = witness.sequence === 0 ? genesis.hash : entries[witness.sequence - 1]?.hash;
    if (witnessedHash !== witness.hash) return deny('journal_witness_mismatch');
    return { entries, head, witness };
  }

  async read(): Promise<{ entries: Entry[]; head: JournalHead }> {
    const { entries, head, witness } = await this.#readVerified();
    if (head.sequence !== witness.sequence) return deny('journal_unwitnessed_tail');
    return { entries, head };
  }

  async head(): Promise<JournalHead> { return (await this.read()).head; }

  async append(input: Denial, expected?: JournalHead): Promise<Entry> {
    const denial = DenialSchema.parse(input);
    const lock = join(this.directory, 'writer.lock');
    const handle = await open(lock, 'wx', 0o600);
    try {
      const { entries, head, witness } = await this.#readVerified();
      const previous = entries.find(entry => entry.denial.commandId === denial.commandId);
      if (previous && canonicalDigest(previous.denial) !== canonicalDigest(denial)) return deny('denial_command_conflict');
      if (expected) {
        const prefix = expected.sequence === 0 ? genesis.hash : entries[expected.sequence - 1]?.hash;
        if (prefix !== expected.hash || (previous ? previous.sequence !== head.sequence
          || head.sequence < expected.sequence || head.sequence > expected.sequence + 1 : head.sequence !== expected.sequence)) {
          return deny('recovery_required');
        }
      }
      if (head.sequence !== witness.sequence) {
        // The only recoverable unwitnessed tail is this same pending command.
        if (previous?.sequence !== head.sequence || head.sequence !== witness.sequence + 1) {
          return deny('journal_unwitnessed_tail');
        }
        await this.#writeHead(head);
      }
      if (previous) return previous;
      const body = { version: 1 as const, sequence: head.sequence + 1, previous: head.hash, denial };
      const entry = EntrySchema.parse({ ...body, hash: this.#sign('entry', body) });
      const log = await open(this.#log, 'a');
      try {
        await log.writeFile(JSON.stringify(entry) + '\n');
        await log.sync();
      } finally { await log.close(); }
      await this.#writeHead({ sequence: entry.sequence, hash: entry.hash });
      return entry;
    } finally {
      try { await handle.close(); } finally { await unlink(lock); }
    }
  }
}

const gateRow = z.object({
  watermark: z.coerce.number().int().nonnegative(), head: digest, is_open: z.boolean(), pending: DenialSchema.nullable(),
  restore_required: z.boolean(),
});
async function gate(sql: Sql) {
  const result = await sql.query('SELECT watermark, head, is_open, pending, restore_required FROM v2.recovery_gate WHERE singleton FOR UPDATE');
  return gateRow.parse(result.rows[0]);
}

export class Recovery {
  constructor(private readonly pool: ConnectionPool, private readonly journal: DenialJournal) {}

  async #exclusive<T>(work: (client: Parameters<typeof transaction>[0]) => Promise<T>): Promise<T> {
    return withConnection(this.pool, async client => {
      await client.query('SELECT pg_advisory_lock(171, 2)');
      try { return await work(client); }
      finally { await client.query('SELECT pg_advisory_unlock(171, 2)'); }
    });
  }

  async #replay(client: Parameters<typeof transaction>[0], afterEntry?: (sequence: number) => Promise<void>) {
    const { entries, head } = await this.journal.read();
    const current = await transaction(client, gate);
    const prefix = current.watermark === 0 ? genesis.hash : entries[current.watermark - 1]?.hash;
    if (current.is_open || current.head !== prefix) return deny('recovery_watermark_mismatch');
    for (const row of entries.slice(current.watermark)) {
      await transaction(client, async sql => {
        const before = await gate(sql);
        if (before.is_open || before.watermark + 1 !== row.sequence || before.head !== row.previous) {
          return deny('recovery_watermark_mismatch');
        }
        const d = row.denial;
        await sql.query(`INSERT INTO v2.denials (sequence, command_id, scope_id, kind, brain_id, target_id, entry_hash)
          VALUES ($1,$2,$3,$4,$5,$6,$7)`, [
          row.sequence, d.commandId, scopeKey(d.scope), d.kind,
          d.kind === 'tombstone_document' ? d.brainId : null, d.targetId, row.hash,
        ]);
        await sql.query('UPDATE v2.recovery_gate SET watermark=$1, head=$2 WHERE singleton', [row.sequence, row.hash]);
      });
      await afterEntry?.(row.sequence);
    }
    const proof = await client.query(`SELECT sequence,command_id,scope_id,kind,brain_id,target_id,entry_hash
      FROM v2.denials ORDER BY sequence`);
    if (proof.rows.length !== entries.length || proof.rows.some((row, index) => {
      const entry = entries[index];
      if (!entry) return true;
      const d = entry.denial;
      return Number(row.sequence) !== entry.sequence || row.entry_hash !== entry.hash || row.command_id !== d.commandId
        || row.scope_id !== scopeKey(d.scope) || row.kind !== d.kind || row.target_id !== d.targetId
        || row.brain_id !== (d.kind === 'tombstone_document' ? d.brainId : null);
    })) {
      return deny('recovery_denial_proof_mismatch');
    }
    return head;
  }

  async #reopen(client: Parameters<typeof transaction>[0], expected: JournalHead, reconciled: boolean) {
    await transaction(client, async sql => {
      const current = await gate(sql);
      const independent = await transactionIO(() => this.journal.head());
      if (current.restore_required !== reconciled) return deny('recovery_required');
      if (current.is_open || current.watermark !== expected.sequence || current.head !== expected.hash
        || independent.sequence !== expected.sequence || independent.hash !== expected.hash) return deny('recovery_watermark_mismatch');
      await sql.query('UPDATE v2.recovery_gate SET is_open=true, pending=NULL, restore_required=false WHERE singleton');
    });
  }

  async apply(input: Denial, authorize?: (sql: Sql, head: JournalHead) => Promise<void>): Promise<void> {
    const denial = DenialSchema.parse(input);
    await this.#exclusive(async client => {
      const pending = await transaction(client, async sql => {
        const current = await gate(sql);
        if (current.restore_required) return deny('recovery_required');
        if (current.pending?.commandId === denial.commandId
            && canonicalDigest(current.pending) !== canonicalDigest(denial)) return deny('denial_command_conflict');
        if (current.is_open) {
          const { head, entries } = await transactionIO(() => this.journal.read());
          if (current.pending || current.watermark !== head.sequence || current.head !== head.hash) {
            return deny('recovery_required');
          }
          const previous = entries.find(entry => entry.denial.commandId === denial.commandId);
          if (previous) {
            if (canonicalDigest(previous.denial) !== canonicalDigest(denial)) return deny('denial_command_conflict');
            return null;
          }
          await authorize?.(sql, head);
          await sql.query('UPDATE v2.recovery_gate SET is_open=false, pending=$1 WHERE singleton', [denial]);
        } else {
          if (!current.pending || canonicalDigest(current.pending) !== canonicalDigest(denial)) return deny('recovery_required');
          if (authorize && (await sql.query('SELECT v2.has_pending_revocation_receipt() AS authorized')).rows[0]?.authorized !== true) {
            return deny('recovery_required');
          }
        }
        return { sequence: current.watermark, hash: current.head };
      });
      if (!pending) return;
      await this.journal.append(denial, pending);
      await this.#reopen(client, await this.#replay(client), false);
    });
  }

  async restore(reconcile: (head: JournalHead) => Promise<void>, afterEntry?: (sequence: number) => Promise<void>): Promise<void> {
    await this.#exclusive(async client => {
      const current = await transaction(client, async sql => {
        const state = await gate(sql);
        await sql.query('UPDATE v2.recovery_gate SET is_open=false, restore_required=true WHERE singleton');
        await sql.query('SELECT v2.close_restored_goal_admission()');
        return state;
      });
      if (current.pending) await this.journal.append(current.pending);
      const head = await this.#replay(client, afterEntry);
      await reconcile(head);
      await this.#reopen(client, head, true);
    });
  }
}
