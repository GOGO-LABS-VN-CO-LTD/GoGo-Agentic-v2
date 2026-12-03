import { createHmac, randomUUID, timingSafeEqual } from 'node:crypto';
import { constants } from 'node:fs';
import { open, readFile, rename, unlink } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { z } from 'zod';
import { canonicalDigest, canonicalize } from '../contracts/digests.ts';
import { deny, digest, id, revision, ScopeSchema, SubjectSchema } from '../contracts/scope.ts';
import { JournalHeadSchema, scopeKey, transaction, transactionIO, withConnection } from './postgres.ts';
import type { ConnectionPool, DenialAuthority, JournalHead, Sql } from './postgres.ts';
import { InventoryChallengeSchema, InventoryProofSchema, readBrainInventoryPin } from './brain-inventory-pin.ts';
import type { InventoryChallenge, InventoryProof } from './brain-inventory-pin.ts';

const RestoreReceiptSchema = InventoryProofSchema.extend({ confirmationKey: z.uuid() });
type RestoreReceipt = z.infer<typeof RestoreReceiptSchema>;

const target = { commandId: id, scope: ScopeSchema, targetId: id };
const registryTarget = {
  ...target,
  commandDigest: digest,
  environmentId: id,
  callerScopeId: z.string().min(1).max(1024),
  brainScopeId: z.string().min(1).max(1024),
  brainId: id,
  generation: revision.refine(value => value > 0),
  idempotencyKey: id,
  eventId: z.uuid(),
  requester: SubjectSchema,
  correlationId: id,
  reason: id,
};
const GrantReferenceSchema = z.strictObject({ grantId: id, revision, revokeEpoch: revision });
// The credential cohort a route revoke closes, observed by the SQL authorizer under the route lock (F-04).
const CohortMappingSchema = z.strictObject({ principalId: id, actorId: id, credentialEpoch: revision, grantId: id,
  grantRevision: revision, grantEpoch: revision });
const routeStatus = z.enum(['staged', 'active', 'quiesced', 'revoked']);
// S-03: `baseline` imports a revoke the pre-journal 0033 path already committed; route baselines expect 'revoked'.
const baselineMatches = (value: { expectedStatus: string; baseline?: true | undefined }) => (value.expectedStatus === 'revoked') === (value.baseline === true);
export const DenialSchema = z.discriminatedUnion('kind', [
  z.strictObject({ ...target, kind: z.literal('revoke_grant') }),
  z.strictObject({ ...target, kind: z.literal('tombstone_document'), brainId: id }),
  z.strictObject({
    ...registryTarget,
    kind: z.literal('revoke_brain_route_generation'),
    expectedStatus: routeStatus,
    baseline: z.literal(true).optional(),
    affectedCredentials: z.array(CohortMappingSchema).optional(),
  }).refine(baselineMatches, 'invalid_registry_baseline'),
  z.strictObject({
    ...registryTarget,
    kind: z.literal('revoke_brain_principal_credential'),
    principalId: id,
    actorId: id,
    expectedEpoch: revision,
    markerEpoch: revision,
    grant: GrantReferenceSchema,
    baseline: z.literal(true).optional(),
  }).refine(value => value.markerEpoch === value.expectedEpoch + 1, 'invalid_registry_marker_epoch'),
]);
export type Denial = z.infer<typeof DenialSchema>;
export type RegistryDenial = Extract<Denial, { kind: `revoke_brain_${string}` }>;

const RegistryRouteInputSchema = z.strictObject({
  kind: z.literal('revoke_brain_route_generation'),
  scope: ScopeSchema,
  environmentId: id,
  callerScopeId: z.string().min(1).max(1024),
  brainScopeId: z.string().min(1).max(1024),
  brainId: id,
  generation: revision.refine(value => value > 0),
  expectedStatus: routeStatus,
  baseline: z.literal(true).optional(),
  idempotencyKey: id,
  eventId: z.uuid(),
  requester: SubjectSchema,
  correlationId: id,
  reason: id,
});
const RegistryCredentialInputSchema = z.strictObject({
  kind: z.literal('revoke_brain_principal_credential'),
  scope: ScopeSchema,
  environmentId: id,
  callerScopeId: z.string().min(1).max(1024),
  brainScopeId: z.string().min(1).max(1024),
  brainId: id,
  generation: revision.refine(value => value > 0),
  principalId: id,
  actorId: id,
  expectedEpoch: revision,
  grant: GrantReferenceSchema,
  baseline: z.literal(true).optional(),
  idempotencyKey: id,
  eventId: z.uuid(),
  requester: SubjectSchema,
  correlationId: id,
  reason: id,
});
export const RegistryDenialInputSchema = z.discriminatedUnion('kind', [RegistryRouteInputSchema, RegistryCredentialInputSchema]);
export type RegistryDenialInput = z.infer<typeof RegistryDenialInputSchema>;

export function registryRecoveryCommandId(input: Pick<RegistryDenialInput, 'environmentId' | 'callerScopeId' | 'idempotencyKey'>) {
  return canonicalDigest({ namespace: 'brain_registry_recovery', environmentId: input.environmentId,
    callerScopeId: input.callerScopeId, idempotencyKey: input.idempotencyKey });
}

export function registryDenial(input: RegistryDenialInput): RegistryDenial {
  const parsed = RegistryDenialInputSchema.parse(input);
  if (parsed.kind === 'revoke_brain_route_generation' && !baselineMatches(parsed)) return deny('invalid_registry_baseline');
  const commandId = registryRecoveryCommandId(parsed);
  const body = parsed.kind === 'revoke_brain_route_generation'
    ? { ...parsed, commandId, targetId: parsed.brainId }
    : { ...parsed, commandId, targetId: parsed.principalId, markerEpoch: parsed.expectedEpoch + 1 };
  return DenialSchema.parse({ ...body, commandDigest: canonicalDigest(body) }) as RegistryDenial;
}
export function isRegistryDenial(denial: Denial): denial is RegistryDenial {
  return denial.kind === 'revoke_brain_route_generation' || denial.kind === 'revoke_brain_principal_credential';
}
const EntrySchema = z.strictObject({
  version: z.literal(1), sequence: z.int().positive(), previous: digest, denial: DenialSchema, hash: digest,
});
type Entry = z.infer<typeof EntrySchema>;
const SignedHeadSchema = JournalHeadSchema.extend({ signature: digest });
export const genesis: Readonly<JournalHead> = Object.freeze({ sequence: 0, hash: '0'.repeat(64) });

export interface DenialJournal extends DenialAuthority {
  read(): Promise<{ entries: Entry[]; head: JournalHead }>;
  append(denial: Denial, expected?: JournalHead, mode?: 'restore'): Promise<Entry>;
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

  #sign(label: 'entry' | 'head' | 'cancel-denial', value: unknown): string {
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

  async recordCancelDenial(receipt: { decisionId: string; requestDigest: string; targetDigest: string; code: string }) {
    // An unresolved caller has no membership for a SQL receipt. Keep this audit in
    // denial custody without advancing the authorization or recovery watermark.
    const body = { version: 1, decisionId: digest.parse(receipt.decisionId), requestDigest: digest.parse(receipt.requestDigest),
      targetDigest: digest.parse(receipt.targetDigest), code: id.parse(receipt.code), recordedAt: new Date().toISOString() };
    const line = Buffer.from(JSON.stringify({ ...body, signature: this.#sign('cancel-denial', body) }) + '\n');
    const flags = constants.O_WRONLY | constants.O_CREAT | constants.O_APPEND | constants.O_NOFOLLOW | constants.O_NONBLOCK;
    const handle = await open(join(this.directory, 'cancel-denials.jsonl'), flags, 0o600);
    try {
      const { bytesWritten } = await handle.write(line);
      if (bytesWritten !== line.length) return deny('policy_receipt_unavailable');
      await handle.sync();
    } finally { await handle.close(); }
    await this.#flushDirectory(this.directory);
  }

  async append(input: Denial, expected?: JournalHead, mode?: 'restore'): Promise<Entry> {
    const denial = DenialSchema.parse(input);
    const lock = join(this.directory, 'writer.lock');
    const handle = await open(lock, 'wx', 0o600);
    try {
      const { entries, head, witness } = await this.#readVerified();
      const previous = entries.find(entry => entry.denial.commandId === denial.commandId);
      if (previous && canonicalDigest(previous.denial) !== canonicalDigest(denial)) return deny('denial_command_conflict');
      if (expected) {
        const prefix = expected.sequence === 0 ? genesis.hash : entries[expected.sequence - 1]?.hash;
        if (prefix !== expected.hash) return deny('recovery_watermark_mismatch');
        if (!previous && head.sequence !== expected.sequence) return deny('recovery_required');
        if (previous) {
          // A snapshot can be taken either before projecting the pending entry or just before reopening.
          const inSlot = previous.sequence === expected.sequence || previous.sequence === expected.sequence + 1;
          const witnessedSuffix = mode === 'restore' && head.sequence === witness.sequence;
          if (!inSlot || (!witnessedSuffix && previous.sequence !== head.sequence)) return deny('recovery_required');
        }
        if (head.sequence !== witness.sequence && expected.sequence !== witness.sequence) return deny('recovery_required');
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
  restore_required: z.boolean(), brain_inventory_required: z.boolean().default(false), registry_incarnation: z.coerce.number().int().positive().nullish()
    .transform(value => value ?? undefined),
});
async function gate(sql: Sql) {
  // to_jsonb keeps this runtime compatible with the pinned recovery/014 schema,
  // which predates registry_incarnation.
  const result = await sql.query(`SELECT watermark, head, is_open, pending, restore_required,
    (to_jsonb(gate)->>'registry_incarnation')::bigint AS registry_incarnation,
    to_jsonb(gate) ? 'brain_inventory_challenge' AS brain_inventory_required
    FROM v2.recovery_gate gate WHERE singleton FOR UPDATE`);
  return gateRow.parse(result.rows[0]);
}

export class Recovery {
  constructor(private readonly pool: ConnectionPool, private readonly journal: DenialJournal,
    private readonly options?: { testInventoryPinPath: string }) {}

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
        if (d.kind === 'revoke_brain_route_generation' || d.kind === 'revoke_brain_principal_credential') {
          await sql.query('SELECT v2.replay_brain_registry_denial($1,$2,$3)', [row.sequence, row.hash, d]);
        }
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
    const registryEntries = entries.filter(entry => entry.denial.kind === 'revoke_brain_route_generation'
      || entry.denial.kind === 'revoke_brain_principal_credential');
    if (registryEntries.length > 0) {
      // F-05: the typed columns the tombstone triggers and proofs key on are compared with the signed entry too.
      const registryProof = await client.query(`SELECT sequence, entry_hash, denial, command_id, command_digest, kind,
          environment_id, caller_scope_id, brain_scope_id, brain_id, generation::text AS generation, expected_status,
          principal_id, actor_id, expected_epoch::text AS expected_epoch, marker_epoch::text AS marker_epoch,
          event_id::text AS event_id, idempotency_key, grant_id, grant_revision::text AS grant_revision,
          grant_epoch::text AS grant_epoch, baseline
        FROM v2.brain_registry_denials ORDER BY sequence`);
      const text = (value: string | number | boolean | null | undefined) => value === undefined || value === null ? null : String(value);
      if (registryProof.rows.length !== registryEntries.length || registryProof.rows.some((row, index) => {
        const entry = registryEntries[index];
        if (!entry || !isRegistryDenial(entry.denial)) return true;
        const parsed = DenialSchema.safeParse(row.denial);
        const d = entry.denial;
        const credential = d.kind === 'revoke_brain_principal_credential' ? d : undefined;
        return Number(row.sequence) !== entry.sequence || row.entry_hash !== entry.hash || !parsed.success
          || canonicalDigest(parsed.data) !== canonicalDigest(d)
          || row.command_id !== d.commandId || row.command_digest !== d.commandDigest || row.kind !== d.kind
          || row.environment_id !== d.environmentId || row.caller_scope_id !== d.callerScopeId
          || row.brain_scope_id !== d.brainScopeId || row.brain_id !== d.brainId || row.generation !== String(d.generation)
          || text(row.expected_status as string | null) !== text(d.kind === 'revoke_brain_route_generation' ? d.expectedStatus : null)
          || text(row.principal_id as string | null) !== text(credential?.principalId) || text(row.actor_id as string | null) !== text(credential?.actorId)
          || text(row.expected_epoch as string | null) !== text(credential?.expectedEpoch)
          || text(row.marker_epoch as string | null) !== text(credential?.markerEpoch)
          || String(row.event_id).toLowerCase() !== d.eventId.toLowerCase() || row.idempotency_key !== d.idempotencyKey
          || text(row.grant_id as string | null) !== text(credential?.grant.grantId)
          || text(row.grant_revision as string | null) !== text(credential?.grant.revision)
          || text(row.grant_epoch as string | null) !== text(credential?.grant.revokeEpoch)
          || row.baseline !== (d.baseline === true);
      })) return deny('recovery_registry_proof_mismatch');
      for (const entry of registryEntries) {
        const effect = await client.query('SELECT v2.brain_registry_denial_effective($1) AS effective', [entry.denial]);
        if (effect.rows[0]?.effective !== true) return deny('recovery_registry_effect_mismatch');
      }
    }
    return head;
  }

  async #inventoryGate(client: Parameters<typeof transaction>[0], proof: RestoreReceipt, confirmed: boolean) {
    await transaction(client, async sql => {
      const current = await gate(sql);
      const head = await transactionIO(() => this.journal.head());
      if (current.watermark !== head.sequence || current.head !== head.hash
          || head.sequence !== proof.head.sequence || head.hash !== proof.head.hash) return deny('recovery_watermark_mismatch');
      const pin = await transactionIO(() => readBrainInventoryPin(this.options?.testInventoryPinPath));
      if (pin.environmentId !== proof.environmentId || pin.inventoryDigest !== proof.inventoryDigest
          || pin.keyId !== proof.keyId) return deny('recovery_inventory_pin_changed');
      const result = await sql.query(`SELECT v2.complete_brain_inventory_restore(
        $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) AS completed`, [
        proof.proofId, proof.environmentId, proof.inventoryDigest, proof.keyId, proof.rowCount,
        proof.incarnation, head.sequence, head.hash, proof.challenge, confirmed, proof.confirmationKey,
      ]);
      if (result.rows.length !== 1 || result.rows[0]?.completed !== true) return deny('recovery_inventory_proof_mismatch');
    });
  }

  async #reopen(client: Parameters<typeof transaction>[0], expected: JournalHead, reconciled: boolean) {
    await transaction(client, async sql => {
      const current = await gate(sql);
      const independent = await transactionIO(() => this.journal.head());
      if (current.restore_required !== reconciled) return deny('recovery_required');
      if (current.is_open || current.watermark !== expected.sequence || current.head !== expected.hash
        || independent.sequence !== expected.sequence || independent.hash !== expected.hash) return deny('recovery_watermark_mismatch');
      if (reconciled) {
        if (current.brain_inventory_required) return deny('recovery_inventory_proof_required');
        if (current.registry_incarnation === undefined) {
          await sql.query('UPDATE v2.recovery_gate SET is_open=true, pending=NULL, restore_required=false WHERE singleton');
        } else {
          const completed = await sql.query(`SELECT v2.complete_registry_restore($1,$2,$3) AS completed
            /* is_open=true, pending=NULL, restore_required=false */`, [
            expected.sequence, expected.hash, current.registry_incarnation,
          ]);
          if (completed.rows.length !== 1 || completed.rows[0]?.completed !== true) return deny('recovery_watermark_mismatch');
        }
      } else {
        await sql.query('UPDATE v2.recovery_gate SET is_open=true, pending=NULL WHERE singleton');
      }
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
          // F-01: a registry pending is opened only by its writer authorizer (receipt + pending in one transaction
          // on the caller's login). Recovery never opens one, retried or not.
          if (isRegistryDenial(denial)) return deny('registry_writer_required');
          const previous = entries.find(entry => entry.denial.commandId === denial.commandId);
          if (previous) {
            if (canonicalDigest(previous.denial) !== canonicalDigest(denial)) return deny('denial_command_conflict');
            return null;
          }
          await authorize?.(sql, head);
          await sql.query('UPDATE v2.recovery_gate SET is_open=false, pending=$1 WHERE singleton', [denial]);
        } else {
          if (!current.pending || canonicalDigest(current.pending) !== canonicalDigest(denial)) return deny('recovery_required');
          // A registry pending always needs its exact receipt, whether or not the caller passed an authorizer.
          if ((authorize || isRegistryDenial(denial))
              && (await sql.query('SELECT v2.has_pending_revocation_receipt() AS authorized')).rows[0]?.authorized !== true) {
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

  async restore(reconcile: (request: InventoryChallenge) => Promise<InventoryProof | void>,
    afterEntry?: (sequence: number) => Promise<void>): Promise<RestoreReceipt> {
    return this.#restore(async (client, head, challenge) => {
      if (!challenge) return deny('recovery_inventory_schema_required');
      const request = InventoryChallengeSchema.parse({ ...challenge, head });
      const pin = await readBrainInventoryPin(this.options?.testInventoryPinPath);
      const proof = InventoryProofSchema.safeParse(await reconcile(request)).data;
      if (!proof || proof.challenge !== request.challenge || proof.incarnation !== request.incarnation
          || proof.head.sequence !== head.sequence || proof.head.hash !== head.hash
          || proof.environmentId !== pin.environmentId || proof.inventoryDigest !== pin.inventoryDigest
          || proof.keyId !== pin.keyId) return deny('recovery_inventory_proof_mismatch');
      const receipt = { ...proof, confirmationKey: randomUUID() };
      await this.#inventoryGate(client, receipt, false);
      return receipt;
    }, afterEntry);
  }

  // Deployment calls this only after receiving restore's committed receipt.
  async confirmRestore(receipt: RestoreReceipt): Promise<void> {
    const proof = RestoreReceiptSchema.parse(receipt);
    await this.#exclusive(client => this.#inventoryGate(client, proof, true));
  }

  async restoreLegacy(reconcile: (head: JournalHead) => Promise<void>,
    afterEntry?: (sequence: number) => Promise<void>): Promise<void> {
    await this.#restore(async (client, head, challenge) => {
      if (challenge) return deny('recovery_inventory_proof_required');
      await reconcile(head);
      await this.#reopen(client, head, true);
    }, afterEntry);
  }

  async #restore<T>(reopen: (client: Parameters<typeof transaction>[0], head: JournalHead,
    challenge: Omit<InventoryChallenge, 'head'> | undefined) => Promise<T>,
    afterEntry?: (sequence: number) => Promise<void>): Promise<T> {
    return this.#exclusive(async client => {
      const { current, challenge } = await transaction(client, async sql => {
        const state = await gate(sql);
        if (state.pending) {
          // The registry writer and current policy grant writer persist their receipt with the pending.
          if ((isRegistryDenial(state.pending) || (state.registry_incarnation !== undefined && state.pending.kind === 'revoke_grant'))
              && (await sql.query('SELECT v2.has_pending_revocation_receipt() AS authorized')).rows[0]?.authorized !== true) {
            return deny('recovery_pending_unauthorized');
          }
        }
        let challenge: Omit<InventoryChallenge, 'head'> | undefined;
        if (state.brain_inventory_required) {
          const { rows } = await sql.query('SELECT * FROM v2.begin_brain_inventory_restore()');
          challenge = z.tuple([z.object({ incarnation: z.coerce.number().int().positive(), challenge: z.uuid() })]).parse(rows)[0];
        } else if (state.registry_incarnation === undefined) {
          await sql.query('UPDATE v2.recovery_gate SET is_open=false, restore_required=true WHERE singleton');
        } else {
          await sql.query('SELECT v2.begin_registry_restore() /* restore_required=true */');
        }
        await sql.query('SELECT v2.close_restored_goal_admission()');
        return { current: state, challenge };
      });
      if (current.pending) {
        // append verifies the HMAC chain, expected slot and witness under its writer lock.
        await this.journal.append(current.pending, { sequence: current.watermark, hash: current.head }, 'restore');
        // Custody now owns the exact entry. An interrupted restore may progress beyond it while replaying a suffix.
        await transaction(client, sql => sql.query('UPDATE v2.recovery_gate SET pending=NULL WHERE singleton AND restore_required AND pending=$1',
          [current.pending]));
      }
      const head = await this.#replay(client, afterEntry);
      return reopen(client, head, challenge);
    });
  }
}
