import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { digest, id } from '../contracts/scope.ts';
import type { ReasoningProvider as Provider } from '../reasoning/routes.ts';

const holderSchema = z.object({ tenant: digest, request: id, nonce: z.uuid(), state: z.enum(['held', 'quarantined']) });
type Holder = z.infer<typeof holderSchema>;
export type Turn = { provider: Provider; tenant: string; request: string; nonce: string };
type SlotAttempt = { scopeId: string; attemptId: string; writeIntent: (issue: number) => void };

// One protected state file per Docker daemon and pair of shared host logins.
// A crash leaves a holder in place. Time and process IDs never unlock a slot.
export class ProviderSlots {
  readonly #db: DatabaseSync;

  constructor(file: string) {
    const { DatabaseSync } = process.getBuiltinModule('node:sqlite');
    this.#db = new DatabaseSync(file);
    this.#db.exec(`
      PRAGMA busy_timeout=3000;
      PRAGMA journal_mode=WAL;
      PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS queue (
        ordinal INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL, tenant TEXT NOT NULL,
        request TEXT NOT NULL, expires INTEGER NOT NULL, UNIQUE (provider, tenant, request)
      );
      CREATE TABLE IF NOT EXISTS cancelled (
        provider TEXT NOT NULL, tenant TEXT NOT NULL, request TEXT NOT NULL, expires INTEGER NOT NULL,
        PRIMARY KEY (provider, tenant, request)
      );
      CREATE TABLE IF NOT EXISTS slots (
        provider TEXT PRIMARY KEY, tenant TEXT NOT NULL, request TEXT NOT NULL, nonce TEXT NOT NULL, state TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS execution_attempts (
        scope_id TEXT NOT NULL, attempt_id TEXT NOT NULL, PRIMARY KEY (scope_id, attempt_id)
      );
      CREATE TABLE IF NOT EXISTS last_served (provider TEXT PRIMARY KEY, tenant TEXT NOT NULL);
    `);
  }

  close() { this.#db.close(); }

  #transaction<T>(work: () => T): T {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const result = work();
      this.#db.exec('COMMIT');
      return result;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }

  #enqueue(provider: Provider, tenant: string, request: string) {
    const now = Date.now();
    this.#db.prepare('DELETE FROM queue WHERE expires <= ?').run(now);
    this.#db.prepare('DELETE FROM cancelled WHERE expires <= ?').run(now);
    if (this.#db.prepare('SELECT 1 FROM cancelled WHERE provider=? AND tenant=? AND request=?').get(provider, tenant, request)) return;
    this.#db.prepare(`INSERT INTO queue (provider,tenant,request,expires) VALUES (?,?,?,?)
      ON CONFLICT (provider,tenant,request) DO UPDATE SET expires=excluded.expires`).run(provider, tenant, request, now + 180_000);
  }

  #next(provider: Provider) {
    return this.#db.prepare(`SELECT tenant,request FROM queue WHERE provider=?
      ORDER BY tenant IS (SELECT tenant FROM last_served WHERE provider=?), ordinal LIMIT 1`).get(provider, provider);
  }

  enqueue(provider: Provider, tenant: string, request: string) {
    return this.#transaction(() => {
      const holder = this.read(provider);
      if (holder?.tenant === tenant && holder.request === request) return false;
      this.#enqueue(provider, digest.parse(tenant), id.parse(request));
      const next = this.#next(provider);
      return !holder && next?.tenant === tenant && next.request === request;
    });
  }

  claim(provider: Provider, tenantInput: string, requestInput: string, nonceInput: string,
    execution?: SlotAttempt): Turn | null {
    const tenant = digest.parse(tenantInput);
    const request = id.parse(requestInput);
    const nonce = z.uuid().parse(nonceInput);
    return this.#transaction(() => {
      const holder = this.read(provider);
      if (holder?.tenant === tenant && holder.request === request) return null;
      this.#enqueue(provider, tenant, request);
      if (holder) return null;
      const next = this.#next(provider);
      if (next?.tenant !== tenant || next.request !== request) return null;
      this.#db.prepare("INSERT INTO slots VALUES (?,?,?,?,'held')").run(provider, tenant, request, nonce);
      this.#db.prepare('DELETE FROM queue WHERE provider=? AND tenant=? AND request=?').run(provider, tenant, request);
      this.#db.prepare('INSERT OR REPLACE INTO last_served VALUES (?,?)').run(provider, tenant);
      if (execution) {
        this.#recordAttempt(execution);
      }
      return { provider, tenant, request, nonce };
    });
  }

  #recordAttempt(execution: SlotAttempt): void {
    const consumed = this.#db.prepare('INSERT INTO execution_attempts VALUES (?,?) ON CONFLICT DO NOTHING')
      .run(execution.scopeId, execution.attemptId);
    if (!consumed.changes) throw new Error('execution_attempt_consumed');
    // Rows are never deleted. The serialized rowid is the issue order even without a provider holder.
    execution.writeIntent(Number(consumed.lastInsertRowid));
  }

  recordUnstarted(turn: Turn, execution: SlotAttempt): void {
    this.#transaction(() => {
      this.#recordAttempt(execution);
      this.withdrawQueued(turn.provider, turn.tenant, turn.request);
    });
  }

  // Serialize the pre-create transition and restart recovery against the transaction publishing a claim.
  withClaimLock<T>(work: () => T): T { return this.#transaction(work); }

  read(provider: Provider): Holder | null {
    const row = this.#db.prepare('SELECT tenant,request,nonce,state FROM slots WHERE provider=?').get(provider);
    return row ? holderSchema.parse(row) : null;
  }

  withdrawQueued(provider: Provider, tenant: string, request: string) {
    this.#db.prepare('DELETE FROM queue WHERE provider=? AND tenant=? AND request=?').run(provider, tenant, request);
  }

  cancelQueued(provider: Provider, tenant: string, request: string) {
    this.#transaction(() => {
      // Cover every already scheduled poll through its three-minute schedule-to-close timeout.
      this.#db.prepare('INSERT OR REPLACE INTO cancelled VALUES (?,?,?,?)').run(provider, tenant, request, Date.now() + 180_000);
      this.withdrawQueued(provider, tenant, request);
    });
  }

  quarantine(turn: Turn) {
    const result = this.#db.prepare("UPDATE slots SET state='quarantined' WHERE provider=? AND tenant=? AND request=? AND nonce=?")
      .run(turn.provider, turn.tenant, turn.request, turn.nonce);
    if (result.changes !== 1) throw new Error('stale_provider_turn');
  }

  // Replay is idempotent even when quarantine or a new holder wins after the caller's read.
  releaseHeld(turn: Turn) {
    this.#db.prepare("DELETE FROM slots WHERE provider=? AND tenant=? AND request=? AND nonce=? AND state='held'")
      .run(turn.provider, turn.tenant, turn.request, turn.nonce);
  }

  // Caller must hold the exact turn and verified Docker removal or proven no start.
  release(turn: Turn) {
    const result = this.#db.prepare('DELETE FROM slots WHERE provider=? AND tenant=? AND request=? AND nonce=?')
      .run(turn.provider, turn.tenant, turn.request, turn.nonce);
    if (result.changes !== 1) throw new Error('stale_provider_turn');
  }
}
