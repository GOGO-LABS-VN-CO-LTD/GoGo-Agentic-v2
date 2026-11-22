import { z } from 'zod';
import { BrainSnapshotSchema } from '../brain/activity.ts';
import type { BrainSnapshot, BrainSnapshots } from '../brain/activity.ts';
import { EvidenceQuerySchema } from '../brain/port.ts';
import { ScopedEvidence } from '../context/collection.ts';
import { canonicalDigest } from '../contracts/digests.ts';
import type { TenantContext } from '../contracts/identity.ts';
import { deny, digest, GoalPathSchema, id, sameScope, ScopeSchema } from '../contracts/scope.ts';
import type { GoalPath, Scope } from '../contracts/scope.ts';
import { requireTransaction, scopeKey } from './postgres.ts';
import type { ConnectionBroker, Sql } from './postgres.ts';

// Design G4 Revision 3.9 (a)/(b). Both classes are positive rows. Only `direct` with the exact digest is not
// Brain-derived; a missing, hidden or mismatching row is Brain-derived and must be covered by a frozen partition.
export const EvidenceOriginSchema = z.enum(['direct', 'brain_retrieval']);
export type EvidenceOrigin = z.infer<typeof EvidenceOriginSchema>;

const access = { purpose: 'command', action: 'read' } as const;
const PartitionBody = z.strictObject({ search: EvidenceQuerySchema, refs: z.array(ScopedEvidence).min(1).max(64) });
const OriginRow = z.object({ evidence_scope_id: z.string(), brain_id: id, evidence_id: id,
  revision: z.union([z.int(), z.string().regex(/^\d+$/)]).transform(Number), digest, origin: EvidenceOriginSchema });
const PartitionRow = z.object({ brain_scope_id: z.string(), brain_id: id, purpose: id, body: PartitionBody });

const originKey = (scope: string, brain: string, evidenceId: string, revision: number) =>
  JSON.stringify([scope, brain, evidenceId, revision]);
const keyOf = (ref: ScopedEvidence) => originKey(scopeKey(ref.scope), ref.brain, ref.ref.evidenceId, ref.ref.revision);

// scopeKey drops only the literal version, so a stored key maps back to exactly one Scope.
function scopeFromKey(key: string): Scope {
  const [kind, first, workspaceId, productId, ...rest] = key.split('|');
  const scope = ScopeSchema.parse(kind === 'personal_domain' ? { version: 1, kind, personalDomainId: first }
    : { version: 1, kind, organizationId: first, ...(workspaceId && { workspaceId }), ...(productId && { productId }) });
  if (rest.length || scopeKey(scope) !== key) throw new Error('brain_snapshot_scope_invalid');
  return scope;
}

// Writes one origin inside the caller's transaction. The same origin and digest again is a no-op; anything else
// is `evidence_origin_conflict`. A concurrent first write surfaces as a unique violation and fails the transaction.
export async function recordOrigin(sql: Sql, path: GoalPath, ref: ScopedEvidence, origin: EvidenceOrigin): Promise<void> {
  requireTransaction(sql);
  const goal = GoalPathSchema.parse(path);
  const item = ScopedEvidence.parse(ref);
  const kind = EvidenceOriginSchema.parse(origin);
  const keys = [scopeKey(goal.scope), goal.goalId, scopeKey(item.scope), item.brain, item.ref.evidenceId, item.ref.revision];
  const saved = await sql.query(`SELECT digest, origin FROM v2.goal_evidence_origins
    WHERE (scope_id,goal_id,evidence_scope_id,brain_id,evidence_id,revision)=($1,$2,$3,$4,$5,$6)`, keys);
  const row = saved.rows[0];
  if (row) {
    if (row.origin === kind && row.digest === item.ref.digest) return;
    return deny('evidence_origin_conflict');
  }
  await sql.query(`INSERT INTO v2.goal_evidence_origins
    (scope_id,goal_id,evidence_scope_id,brain_id,evidence_id,revision,digest,origin) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
  [...keys, item.ref.digest, kind]);
}

// Freezes one Brain partition for a Goal and marks each of its refs `brain_retrieval`, all in the caller's
// transaction. An identical re-freeze is a no-op; a different one is `brain_snapshot_conflict`.
export async function freezePartition(sql: Sql, path: GoalPath, partition: BrainSnapshot[number]): Promise<void> {
  requireTransaction(sql);
  const goal = GoalPathSchema.parse(path);
  const [item] = BrainSnapshotSchema.parse([partition]);
  if (!item) return deny('brain_snapshot_invalid');
  const digests = new Set(item.refs.map(canonicalDigest));
  if (digests.size !== item.refs.length
      || item.refs.some(ref => ref.brain !== item.brain || !sameScope(ref.scope, item.brainScope))) {
    return deny('brain_snapshot_invalid');
  }
  const body = { search: item.search, refs: item.refs };
  const keys = [scopeKey(goal.scope), goal.goalId, scopeKey(item.brainScope), item.brain];
  const saved = await sql.query(`SELECT purpose, body FROM v2.brain_turn_snapshots
    WHERE (scope_id,goal_id,brain_scope_id,brain_id)=($1,$2,$3,$4)`, keys);
  const row = saved.rows[0];
  if (row) {
    if (row.purpose !== item.purpose || canonicalDigest(row.body) !== canonicalDigest(body)) return deny('brain_snapshot_conflict');
  } else {
    await sql.query(`INSERT INTO v2.brain_turn_snapshots (scope_id,goal_id,brain_scope_id,brain_id,purpose,body)
      VALUES ($1,$2,$3,$4,$5,$6)`, [...keys, item.purpose, body]);
  }
  for (const ref of item.refs) await recordOrigin(sql, goal, ref, 'brain_retrieval');
}

export class PostgresBrainSnapshots implements BrainSnapshots {
  // Keyed by the object identity of each element `resolve` saw: never by digest, never shared between instances.
  readonly #memo = new WeakMap<ScopedEvidence, boolean>();

  constructor(private readonly broker: Pick<ConnectionBroker, 'run'>, private readonly context: TenantContext) {
    Object.freeze(this);
  }

  // One read on this context. A read error throws; it is never treated as "no Brain evidence".
  async resolve(path: GoalPath, evidence: readonly ScopedEvidence[], signal: AbortSignal): Promise<BrainSnapshot> {
    signal.throwIfAborted();
    const goal = GoalPathSchema.parse(path);
    const items = evidence.map(ref => ScopedEvidence.parse(ref));
    const keys = items.map(ref => ({ s: scopeKey(ref.scope), b: ref.brain, e: ref.ref.evidenceId, r: ref.ref.revision }));
    const { origins, partitions } = await this.broker.run(this.context, access, async sql => ({
      origins: (await sql.query(`SELECT o.evidence_scope_id, o.brain_id, o.evidence_id, o.revision, o.digest, o.origin
        FROM v2.goal_evidence_origins o
        JOIN jsonb_to_recordset($3::jsonb) AS k(s text, b text, e text, r bigint)
          ON (o.evidence_scope_id, o.brain_id, o.evidence_id, o.revision) = (k.s, k.b, k.e, k.r)
        WHERE o.scope_id = $1 AND o.goal_id = $2`, [scopeKey(goal.scope), goal.goalId, JSON.stringify(keys)])).rows,
      partitions: (await sql.query(`SELECT brain_scope_id, brain_id, purpose, body FROM v2.brain_turn_snapshots
        WHERE scope_id = $1 AND goal_id = $2 ORDER BY brain_scope_id, brain_id`, [scopeKey(goal.scope), goal.goalId])).rows,
    }), signal);
    signal.throwIfAborted();
    const stored = new Map(origins.map(value => {
      const row = OriginRow.parse(value);
      return [originKey(row.evidence_scope_id, row.brain_id, row.evidence_id, row.revision), row] as const;
    }));
    for (const [index, ref] of evidence.entries()) {
      const item = items[index]!;
      const row = stored.get(keyOf(item));
      this.#memo.set(ref, !(row?.origin === 'direct' && row.digest === item.ref.digest));
    }
    const frozen = new Set(items.map(canonicalDigest));
    const snapshot = partitions.map(value => {
      const row = PartitionRow.parse(value);
      return { brain: row.brain_id, brainScope: scopeFromKey(row.brain_scope_id), purpose: row.purpose,
        search: row.body.search, refs: row.body.refs.filter(ref => frozen.has(canonicalDigest(ref))) };
    }).filter(partition => partition.refs.length > 0);
    return BrainSnapshotSchema.parse(snapshot);
  }

  derived(ref: ScopedEvidence): boolean {
    return this.#memo.get(ref) ?? true;
  }
}
