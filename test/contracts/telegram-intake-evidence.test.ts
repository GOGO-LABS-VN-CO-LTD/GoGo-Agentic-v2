import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Goal } from '../../src/contracts/domain.ts';
import { directIntakeProvisioner } from '../../src/context/direct-intake.ts';
import { EvidenceFailure } from '../../src/context/collection.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import type { Connection, ConnectionPool } from '../../src/persistence/postgres.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import { TelegramIntakeRouteSchema } from '../../src/persistence/telegram-intake.ts';
import { telegramIntakeArtifact, telegramIntakeBrain, telegramIntakeEvidenceBytes, telegramIntakeFreshUntil,
  TelegramIntakeReadersSchema } from '../../src/planning/telegram-intake-evidence.ts';
import { gogo, owner, productB } from './fixtures.ts';

// TGP-P1b (#574): the Telegram request is the Goal's direct evidence. These unit tests pin the builder and the
// provisioner's single transaction against a recording connection; the PostgreSQL behaviour (RLS, real roles,
// rollback, revoke + replay, the 0101 function) is covered by the integration cases in
// test/integration/telegram-intake-evidence.ts.

const route = TelegramIntakeRouteSchema.parse({ routeId: 'g5-telegram-intake-' + 'c'.repeat(64), scope: gogo, botId: '1001',
  chatId: '-1002', ownerUserId: '42', repository: 'gogo/agentic', baseRef: 'develop', allowedPaths: ['src'] });
const goal: Goal = { version: 1, path: { scope: gogo, goalId: 'tg-' + 'a'.repeat(64) }, environmentId: 'tg-production', owner,
  phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Sửa câu chào ở màn đăng nhập',
  createdAt: '2026-12-25T08:00:00.000Z' };
const keyId = 'telegram-intake-key';
const readers = TelegramIntakeReadersSchema.parse([
  { scope: gogo, principalId: owner.principalId, actorId: owner.actorId, purpose: 'goal-read', export: false },
  { scope: gogo, principalId: 'planner-worker', actorId: 'planner-worker', purpose: 'planning', export: true },
  { scope: gogo, principalId: 'critic-worker', actorId: 'critic-worker', purpose: 'critique', export: true },
]);

void test('#574 TGP-P1b the intake artifact seals the request with one digest, pins the request revision and never expires', () => {
  const artifact = telegramIntakeArtifact(goal, route, keyId);
  const digest = sha256(telegramIntakeEvidenceBytes(goal, route));
  assert.equal(sha256(artifact.bytes), digest);
  assert.deepEqual(artifact.evidence, { scope: gogo, brain: telegramIntakeBrain, ref: { evidenceId: goal.path.goalId, revision: 1, digest } });
  // `input`, the request revision as source revision, and no repository: the route stays in the sealed provenance.
  assert.deepEqual(artifact.origin, { kind: 'input', locator: goal.path.goalId, sourceRevision: `${goal.path.goalId}:1` });
  const sealed = JSON.parse(Buffer.from(artifact.bytes).toString('utf8')) as Record<string, unknown>;
  assert.equal(JSON.stringify(sealed).includes(route.routeId), true);
  assert.equal(JSON.stringify(sealed).includes(goal.objective), true);
  const [only, ...rest] = artifact.documents;
  assert.equal(rest.length, 0);
  assert.equal(only?.revision, 1);
  assert.equal(only?.document.digest, digest);
  assert.equal(only?.document.source.digest, digest);
  assert.equal(only?.document.source.sourceRevision, artifact.origin.sourceRevision);
  assert.equal(only?.document.source.collectorPrincipalId, owner.principalId);
  assert.equal(only?.document.freshUntil, telegramIntakeFreshUntil);
  assert.equal(new Date(telegramIntakeFreshUntil).toISOString(), '9999-12-31T23:59:59.999Z');
  // Another objective or route is another digest.
  assert.notEqual(sha256(telegramIntakeEvidenceBytes({ ...goal, objective: 'khác' }, route)), digest);
  assert.notEqual(sha256(telegramIntakeEvidenceBytes(goal, { ...route, baseRef: 'main' })), digest);
});

void test('#574 TGP-P1b a create replay rebuilds the same manifest from the stored Goal, long after the request', () => {
  const first = telegramIntakeArtifact(goal, route, keyId);
  // The replay reads the Goal body back from jsonb, a day later: no field of the artifact depends on the clock.
  const stored = JSON.parse(JSON.stringify({ ...goal, phase: 'planning' })) as Goal;
  const replay = telegramIntakeArtifact(stored, route, keyId);
  const manifest = (artifact: typeof first) => canonicalDigest({ evidence: artifact.evidence, origin: artifact.origin, keyId: artifact.keyId,
    documents: artifact.documents.map(document => canonicalDigest(document)).sort() });
  assert.equal(manifest(replay), manifest(first));
  assert.deepEqual(Buffer.from(replay.bytes), Buffer.from(first.bytes));
});

type Reply = { rows?: Record<string, unknown>[]; rowCount?: number } | Error;
function recordingPool(reply: (statement: string, parameters: unknown[]) => Reply | undefined) {
  const log: { statement: string; parameters: unknown[] }[] = [];
  const connection: Connection = {
    query: (statement, parameters = []) => {
      log.push({ statement: statement.replace(/\s+/gu, ' ').trim(), parameters });
      const answer = reply(statement, parameters) ?? {};
      if (answer instanceof Error) return Promise.reject(answer);
      return Promise.resolve({ rows: answer.rows ?? [], rowCount: answer.rowCount ?? answer.rows?.length ?? 0 });
    },
    release: () => undefined,
  };
  const pool: ConnectionPool = { connect: () => Promise.resolve(connection), end: () => Promise.resolve() };
  const kinds = () => log.map(({ statement }) => {
    const match = /^(BEGIN|COMMIT|ROLLBACK|SET LOCAL ROLE v2_provision|INSERT INTO v2\.\w+|SELECT v2\.record_direct_intake_origin|SELECT jsonb_agg)/u
      .exec(statement);
    return match?.[1] ?? statement.slice(0, 40);
  });
  return { pool, log, kinds };
}

const encryption = new ArtifactEncryption(() => Promise.resolve(randomBytes(32)));
const artifact = { ...telegramIntakeArtifact(goal, route, keyId), path: goal.path };
const lineage = [{ document_id: goal.path.goalId }];

function firstRun(statement: string): Reply | undefined {
  if (statement.includes('jsonb_agg')) return { rows: [{ lineage }] };
  if (/^\s*INSERT INTO v2\.(sources|documents|artifacts|goal_evidence_bindings)/u.test(statement)) return { rowCount: 1 };
  return undefined;
}

void test('#574 TGP-P1b one v2_provision transaction writes source, document, both ACLs per reader, artifact, binding, direct origin', async () => {
  const { pool, log, kinds } = recordingPool(firstRun);
  await directIntakeProvisioner(pool, encryption, readers)(artifact);
  const acl = readers.flatMap(() => ['INSERT INTO v2.source_acl', 'INSERT INTO v2.document_acl']);
  assert.deepEqual(kinds(), ['BEGIN', 'SET LOCAL ROLE v2_provision', 'INSERT INTO v2.sources', 'INSERT INTO v2.documents', ...acl,
    'INSERT INTO v2.artifacts', 'INSERT INTO v2.artifact_documents', 'SELECT jsonb_agg', 'INSERT INTO v2.goal_evidence_bindings',
    'SELECT v2.record_direct_intake_origin', 'COMMIT']);
  // Each reader gets exactly its commissioned membership, ACL revision 1 and export flag, on both objects.
  const grants = log.filter(({ statement }) => statement.includes('_acl ')).map(({ parameters }) => parameters.slice(3));
  assert.deepEqual(grants, readers.flatMap(reader => {
    const grant = [scopeKey(reader.scope), reader.principalId, reader.actorId, reader.export];
    return [grant, grant];
  }));
  const documentInsert = log.find(({ statement }) => statement.startsWith('INSERT INTO v2.documents'));
  assert.equal(documentInsert?.parameters[5], telegramIntakeFreshUntil);
  const origin = log.find(({ statement }) => statement.startsWith('SELECT v2.record_direct_intake_origin'));
  assert.deepEqual(origin?.parameters, [scopeKey(gogo), goal.path.goalId, telegramIntakeBrain, goal.path.goalId, 1, artifact.evidence.ref.digest]);
});

// What a replay finds after the Owner's ACL was revoked: the source and document at ACL revision 2.
function storedLineage(overrides: { objectiveDigest?: string; expiresAt?: Date } = {}) {
  const [{ document }] = artifact.documents as [typeof artifact.documents[number]];
  const source = { ...document.source, aclRevision: 2, ...(overrides.objectiveDigest && { digest: overrides.objectiveDigest }) };
  return { source_revision: source.sourceRevision, source, source_id: source.sourceId, document_source_revision: source.sourceRevision,
    document_revision: '1', expires_at: overrides.expiresAt ?? new Date(telegramIntakeFreshUntil), document: { ...document, source } };
}

function replay(stored: Record<string, unknown>) {
  return (statement: string): Reply | undefined => {
    if (/^\s*INSERT INTO v2\.(sources|documents|artifacts)/u.test(statement)) return { rowCount: 0 };
    if (statement.includes('FROM v2.sources s JOIN v2.documents d')) return { rows: [stored] };
    if (statement.includes('jsonb_build_array(l.document_scope_id')) {
      const [{ document, revision }] = artifact.documents as [typeof artifact.documents[number]];
      return { rows: [{ link: [scopeKey(gogo), telegramIntakeBrain, document.documentId, document.source.sourceRevision, document.digest, revision] }] };
    }
    return firstRun(statement);
  };
}

void test('#574 TGP-P1b replay after a revoke converges and writes no ACL row; a changed request fails closed', async () => {
  const converged = recordingPool(replay(storedLineage()));
  await directIntakeProvisioner(converged.pool, encryption, readers)(artifact);
  assert.equal(converged.kinds().some(kind => kind.endsWith('_acl')), false);
  assert.equal(converged.kinds().at(-1), 'COMMIT');
  assert.equal(converged.kinds().includes('SELECT v2.record_direct_intake_origin'), true);
  for (const stored of [storedLineage({ objectiveDigest: 'f'.repeat(64) }), storedLineage({ expiresAt: new Date('2026-12-26T08:00:00.000Z') })]) {
    const conflict = recordingPool(replay(stored));
    await assert.rejects(directIntakeProvisioner(conflict.pool, encryption, readers)(artifact),
      (error: unknown) => error instanceof EvidenceFailure && error.code === 'invalid_evidence_metadata');
    assert.equal(conflict.kinds().some(kind => kind.endsWith('_acl')), false);
    assert.equal(conflict.kinds().at(-1), 'ROLLBACK');
    assert.equal(conflict.kinds().includes('INSERT INTO v2.goal_evidence_bindings'), false);
  }
  // Only one of source and document already exists: a torn lineage is refused, not completed.
  const torn = recordingPool(statement => /^\s*INSERT INTO v2\.documents/u.test(statement) ? { rowCount: 0 } : firstRun(statement));
  await assert.rejects(directIntakeProvisioner(torn.pool, encryption, readers)(artifact), { code: 'invalid_evidence_metadata' });
  assert.equal(torn.kinds().at(-1), 'ROLLBACK');
});

void test('#574 TGP-P1b refused: uncommissioned Brain, a reader of another Product, a repository origin, extra documents', async () => {
  // A missing Brain row or reader membership is a foreign-key violation inside the transaction: rolled back, denied.
  const uncommissioned = recordingPool(statement => /^\s*INSERT INTO v2\.sources/u.test(statement)
    ? Object.assign(new Error('insert or update violates foreign key constraint'), { code: '23503' }) : firstRun(statement));
  await assert.rejects(directIntakeProvisioner(uncommissioned.pool, encryption, readers)(artifact), { code: 'evidence_denied' });
  assert.equal(uncommissioned.kinds().at(-1), 'ROLLBACK');
  const none = recordingPool(() => assert.fail('no statement may run'));
  const foreign = TelegramIntakeReadersSchema.parse([{ ...readers[1]!, scope: productB }]);
  await assert.rejects(directIntakeProvisioner(none.pool, encryption, foreign)(artifact), { code: 'evidence_denied' });
  const [only] = artifact.documents as [typeof artifact.documents[number]];
  for (const bad of [
    { ...artifact, origin: { ...artifact.origin, repositoryId: 'repo', installationId: 'install' } },
    { ...artifact, documents: [only, only] },
    { ...artifact, documents: [{ ...only, revision: 2 }] },
    { ...artifact, evidence: { ...artifact.evidence, brain: 'product-brain' } },
  ]) {
    await assert.rejects(directIntakeProvisioner(none.pool, encryption, readers)(bad), { code: 'invalid_evidence_metadata' });
  }
  assert.equal(none.log.length, 0);
  // The commissioned list is exact: empty or duplicated is refused before any port is built.
  assert.throws(() => directIntakeProvisioner(none.pool, encryption, []));
  assert.throws(() => directIntakeProvisioner(none.pool, encryption, [readers[1], { ...readers[1], actorId: 'other' }]));
});
