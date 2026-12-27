import { z } from 'zod';
import { canonicalDigest, sha256 } from '../contracts/digests.ts';
import { id, sameScope } from '../contracts/scope.ts';
import type { GoalPath } from '../contracts/scope.ts';
import { snapshotSpec } from '../launcher/snapshot.ts';
import type { ArtifactEncryption } from '../persistence/brain.ts';
import { scopeParts, transaction, withConnection } from '../persistence/postgres.ts';
import type { ConnectionPool } from '../persistence/postgres.ts';
import { TelegramIntakeReadersSchema } from '../planning/telegram-intake-evidence.ts';
import type { TelegramPlanningClaims } from '../planning/telegram-planning-manifest.ts';
import type { TelegramIntakeRoute } from '../persistence/telegram-intake.ts';
import { sealGoalArtifact, writeGoalArtifact } from './artifacts.ts';
import type { GoalArtifact } from './artifacts.ts';
import { commitId, EvidenceFailure, ScopedEvidence } from './collection.ts';
import { writeDirectLineage } from './direct-intake.ts';

// TGP-P1b storage commit 1 (#574, tgp1b-storage.md §2): the source pin of a claimed planning attempt.
//
// The reader (a GitHub App installation with `contents:read` only, its token held by the reader UID) resolves the
// signed base ref to one commit and reads the regular-file bytes of each signed `snapshotPaths` entry at exactly that
// commit, outside any transaction. The trusted writer then opens ONE v2_provision transaction: per file the source,
// document and their ACLs for the commissioned readers, the sealed Goal artifact with its `file` origin, and the direct
// origin; then the snapshot row (0116), which re-checks attempt, manifest, repository, installation, ref, paths and
// every proof. The first committed snapshot wins; a later writer gets the stored pin back. Every slot and retry uses
// that pin even after the branch moved.

export const snapshotFileBytesLimit = 256 * 1024;

export type SnapshotTarget = { repository: string; repositoryId: string; installationId: string; baseRef: string;
  paths: readonly string[] };
export type SnapshotRead = { commit: string; files: readonly { path: string; bytes: Uint8Array }[] };
// The network port. Implementations read at one resolved commit and never write.
export type SnapshotReader = (target: SnapshotTarget, signal: AbortSignal) => Promise<SnapshotRead>;

// The signed read scope of the bound route: its one commissioned repository and that profile's snapshot paths.
export function snapshotTarget(claims: TelegramPlanningClaims, route: Pick<TelegramIntakeRoute, 'repository' | 'baseRef'>): SnapshotTarget {
  const repos = claims.repositories.filter(repo => repo.repository === route.repository && repo.baseRef === route.baseRef);
  const repo = repos.length === 1 ? repos[0] : undefined;
  if (!repo) throw new EvidenceFailure('wrong_repository');
  return { repository: repo.repository, repositoryId: repo.repositoryId, installationId: repo.installationId,
    baseRef: repo.baseRef, paths: repo.snapshotPaths };
}

// What the reader returned is exactly the target: one 40-hex commit, every signed path once and in order, bounded bytes.
export function verifySnapshotRead(target: SnapshotTarget, read: SnapshotRead): SnapshotRead {
  const commit = commitId.refine(value => value.length === 40).safeParse(read.commit);
  if (!commit.success || read.files.length !== target.paths.length
      || read.files.some((file, index) => file.path !== target.paths[index] || !(file.bytes instanceof Uint8Array)
        || file.bytes.byteLength > snapshotFileBytesLimit)) {
    throw new EvidenceFailure('artifact_digest_mismatch');
  }
  snapshotSpec.parse({ repositoryId: target.repositoryId, commit: commit.data,
    files: read.files.map(file => ({ path: file.path, digest: sha256(file.bytes) })) });
  return read;
}

export type SnapshotAttempt = { path: GoalPath; attemptId: string; environmentId: string; collectorPrincipalId: string;
  observedAt: string };

// One sealed artifact per file, in the signed Brain, with its own source and document at revision 1 and ACL revision 1.
export function snapshotArtifact(attempt: SnapshotAttempt, claims: TelegramPlanningClaims, target: SnapshotTarget, commit: string,
  file: { path: string; bytes: Uint8Array }, keyId: string): Omit<GoalArtifact, 'path'> {
  const scope = attempt.path.scope;
  const brain = claims.providerGrantPolicy.brainId;
  const fileDigest = sha256(file.bytes);
  const evidenceId = id.parse(`tgp-file-${canonicalDigest(['tgp-file-v1', attempt.attemptId, target.repositoryId, commit, file.path])}`);
  const origin = { kind: 'file', locator: file.path, repositoryId: target.repositoryId, installationId: target.installationId,
    sourceRevision: commit } as const;
  const source = { version: 1, scope, brainId: brain, sourceId: evidenceId, sourceRevision: commit, aclRevision: 1,
    collectorPrincipalId: attempt.collectorPrincipalId, observedAt: attempt.observedAt, digest: fileDigest } as const;
  return { evidence: { scope, brain, ref: { evidenceId, revision: 1, digest: fileDigest } }, origin, keyId: id.parse(keyId),
    bytes: file.bytes, documents: [{ revision: 1, document: { version: 1, scope, brainId: brain, documentId: evidenceId, source,
      digest: fileDigest, classification: 'private', freshUntil: '9999-12-31T23:59:59.999Z' } }] };
}

const StoredSnapshot = z.object({ repository_id: id, installation_id: id, base_ref: z.string(), commit_id: z.string(),
  files: z.array(z.strictObject({ path: z.string(), digest: z.string(), evidence: ScopedEvidence })) });
export type StoredSnapshot = z.infer<typeof StoredSnapshot>;

// `pin`: a fixed key ID, or the snapshot reader's active ID (tgp1b-i6a-decisions.md ruling 2), read once per snapshot
// attempt; every file of the attempt seals under that one ID. The reader seals only under the active ID, so a rotation
// between two seals fails the attempt here, before its provisioning transaction (no artifact, no pin); retry re-pins.
export function telegramSnapshotWriter(pool: ConnectionPool, encryption: Pick<ArtifactEncryption, 'seal'>,
  pin: string | (() => Promise<string>), commissionedReaders: unknown) {
  const readers = TelegramIntakeReadersSchema.parse(commissionedReaders);
  return async (attempt: SnapshotAttempt, claims: TelegramPlanningClaims, target: SnapshotTarget, input: SnapshotRead) => {
    const read = verifySnapshotRead(target, input);
    if (readers.some(reader => !sameScope(reader.scope, attempt.path.scope))) throw new EvidenceFailure('evidence_denied');
    const keyId = typeof pin === 'string' ? pin : await pin();
    const sealed = await Promise.all(read.files.map(async file => ({ file,
      artifact: await sealGoalArtifact(encryption, { ...snapshotArtifact(attempt, claims, target, read.commit, file, keyId), path: attempt.path }) })));
    const [kind, root, workspace, product] = scopeParts(attempt.path.scope);
    const stored = await withConnection(pool, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_provision');
      // The definers read by the selected Product and environment, as a worker session would.
      await sql.query(`SELECT set_config('v2.root_kind', $1, true), set_config('v2.root_id', $2, true),
        set_config('v2.workspace', $3, true), set_config('v2.product', $4, true), set_config('v2.environment', $5, true)`,
      [kind, root, workspace, product, attempt.environmentId]);
      // First writer wins: a stored pin is returned before anything of this read is written.
      const existing: unknown = (await sql.query('SELECT v2.telegram_planning_snapshot_pin($1) AS snapshot', [attempt.attemptId])).rows[0]?.snapshot;
      if (existing != null) return StoredSnapshot.parse(existing);
      for (const { artifact } of sealed) {
        const document = artifact.documents[0]!.document;
        await writeDirectLineage(sql, document, readers);
        await writeGoalArtifact(sql, artifact);
        const { brain, ref } = artifact.evidence;
        await sql.query('SELECT v2.record_telegram_planning_file_origin($1,$2,$3,$4,$5)',
          [attempt.attemptId, brain, ref.evidenceId, ref.revision, ref.digest]);
      }
      const pins = sealed.map(({ file, artifact }) => ({ path: file.path, digest: artifact.evidence.ref.digest, evidence: artifact.evidence }));
      const { rows } = await sql.query('SELECT v2.record_telegram_planning_snapshot($1,$2,$3,$4,$5,$6::jsonb) AS snapshot',
        [attempt.attemptId, target.repositoryId, target.installationId, target.baseRef, read.commit, JSON.stringify(pins)]);
      return StoredSnapshot.parse(rows[0]?.snapshot);
    }));
    return stored;
  };
}

// The reader port run once per attempt, then the writer. If a snapshot is already stored, its pin wins and the read
// result (a moved branch included) is discarded.
export async function pinTelegramSnapshot(read: SnapshotReader, write: ReturnType<typeof telegramSnapshotWriter>, attempt: SnapshotAttempt,
  claims: TelegramPlanningClaims, route: Pick<TelegramIntakeRoute, 'repository' | 'baseRef'>, signal: AbortSignal) {
  const target = snapshotTarget(claims, route);
  return write(attempt, claims, target, verifySnapshotRead(target, await read(target, signal)));
}
