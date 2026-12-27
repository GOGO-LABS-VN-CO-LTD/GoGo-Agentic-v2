import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import { artifactKeyRegistrar } from '../../deploy/g5/host/g5-artifact-key-registry.ts';
import { openKeyring, provisionKeyring, rotateKeyring } from '../../deploy/g5/host/g5-artifact-keyring.ts';
import type { RegisterKey } from '../../deploy/g5/host/g5-artifact-keyring.ts';
import { listenSnapshotReader } from '../../deploy/g5/host/g5-snapshot-reader.ts';
import { createSnapshotOpenClient, createSnapshotSealClient } from '../../src/context/snapshot-ipc-client.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { ArtifactDecryptor, ArtifactEncryption } from '../../src/persistence/artifact-encryption.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import { telegramText } from './fixtures/telegram-lane.ts';
import { twoGoalLane } from './telegram-claimed-races.ts';

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;
const state = (code: string) => (error: unknown) => sqlState(error) === code;

export type BrainKeyDatabase = {
  admin: ConnectionPool; app: ConnectionPool; runtimeAdmin: ConnectionPool; journal: DenialJournal; owner: TenantContext;
  // Commissioning login (NOINHERIT member of v2_artifact_key_registrar) and the writer's login (NOINHERIT member of
  // v2_provision, as g5_provision).
  registrar: ConnectionPool; writer: ConnectionPool;
  // Upgrades the historical database (built through 0129) to the release head.
  upgrade: () => Promise<void>;
  // A legacy (single initial key) Brain write after the upgrade, and a read of a Brain artifact seeded before it;
  // `empty` inserts, before the upgrade, a Brain in another scope that never stores an artifact.
  legacy: { empty: () => Promise<void>; write: () => Promise<{ scope: string; brainId: string; keyId: string }>; read: () => Promise<Uint8Array> };
};

// TGP-P1b I6 (#574, tgp1b-brainkey-decision.md, option A; migration 0130) on real roles. RED 1: on the parent schema
// (through 0129), after a two-file v1 attempt commits through the real writer and the snapshot keyring rotates to v2, a
// new attempt under v2 fails 23503 with zero v2 artifacts and zero pins. After the upgrade, v2 registered through the
// commissioning login, the same attempt retried writes two v2 artifacts and one pin; after a reader restart both
// generations open through the claimed collector. RED 2: the upgrade backfills every Brain's initial tuple (several
// scopes, a Brain without artifacts), seeds a Brain inserted later, keeps a legacy write and read, rejects unknown and
// wrong-Brain key IDs (FK) and cross-Brain reuse (UNIQUE), and denies registration and the registrar role to the writer
// and worker logins. RED 3 (DB part): a rotation between two file seals leaves zero artifacts and zero pins, and the
// whole-attempt retry with a fresh pin commits. NOT here: restore with a missing historical key (host restore step).
export async function telegramBrainKeyCase(t: TestContext, db: BrainKeyDatabase) {
  const began = performance.now();
  const { admin } = db;
  const directory = mkdtempSync(join(tmpdir(), 'tgp-i6c-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const keys = { directory: join(directory, 'snapshot-keys'), prefix: 'telegram-snapshot' };
  const path = join(directory, 'rpc.sock');
  const start = () => listenSnapshotReader({ ...certs.trust, ...certs.broker, workerUri: 'urn:gogo:worker', writerUri: 'urn:gogo:other-workload',
    path }, { repository: 'unused/unused', repositoryId: '1', installationId: '1', baseRef: 'main', paths: ['unused'] },
  () => Promise.reject(new Error('no GitHub read here')), { keyring: openKeyring(keys) });
  const sealer = createSnapshotSealClient({ ...certs.trust, ...certs.wrongWorkload, readerUri: 'urn:gogo:broker', path });
  const opener = createSnapshotOpenClient({ ...certs.trust, ...certs.worker, readerUri: 'urn:gogo:broker', path });
  const rows = async <T extends z.ZodType>(schema: T, statement: string, values: unknown[] = []) =>
    z.array(schema).parse((await withConnection(admin, sql => sql.query(statement, values))).rows);
  const count = async (statement: string, values: unknown[] = []) => (await rows(z.object({ n: z.int() }), statement, values))[0]!.n;
  const tuple = z.object({ scope_id: z.string(), brain_id: z.string(), key_id: z.string() });

  const { lane, attempt } = await twoGoalLane(db, 'pg-i6c-keys');
  await lane.run([telegramText(3, '/goal-new@ProjectBot Thêm kiểm tra cho cấu hình', 603)]);
  const intake = lane.intakeCommission;
  const intakeLookups: string[] = [];
  const decrypt: ArtifactDecryptor = (keyId, ciphertext, binding) => {
    if (keyId === intake.keyId) {
      intakeLookups.push(keyId);
      return intake.encryption.open(keyId, ciphertext, binding);
    }
    return opener(keyId, ciphertext, binding);
  };
  const custody = (keyId: string, seal: Pick<ArtifactEncryption, 'seal'> = sealer) =>
    ({ custody: { seal, pin: () => sealer.active(), keyId, open: opener }, decrypt });
  const filesOf = async (goalId: string) => (await rows(z.object({ key_id: z.string() }), `SELECT a.key_id FROM v2.artifacts a
    JOIN v2.goal_evidence_bindings b
      ON (b.artifact_scope_id, b.brain_id, b.evidence_id, b.revision, b.digest) = (a.scope_id, a.brain_id, a.evidence_id, a.revision, a.digest)
    WHERE b.goal_id = $1 AND b.origin->>'kind' = 'file' ORDER BY a.evidence_id`, [goalId])).map(row => row.key_id);
  const pinsOf = (goalId: string) => count(`SELECT count(*)::int AS n FROM v2.telegram_planning_snapshots s
    JOIN v2.telegram_planning_attempts a USING (scope_id, attempt_id) WHERE a.goal_id = $1`, [goalId]);

  // Parent schema: no registry, so the keyring registers nothing. v1 is the Brain's initial (commissioned) key ID.
  const preUpgrade: RegisterKey = () => Promise.resolve();
  assert.equal(await provisionKeyring(keys, preUpgrade), 'telegram-snapshot-v1');
  let reader = await start();
  t.after(() => reader.close());
  const first = await attempt(601, custody('telegram-snapshot-v1'));
  assert.deepEqual(await filesOf(first.goal.goalId), ['telegram-snapshot-v1', 'telegram-snapshot-v1']);
  assert.equal(await rotateKeyring(keys, preUpgrade), 'telegram-snapshot-v2');
  const second = lane.goal(602);
  // RED 1: a new attempt under v2 cannot store its artifacts on the parent schema.
  await assert.rejects(attempt(602, custody('telegram-snapshot-v2')), state('23503'));
  assert.deepEqual([await filesOf(second.goalId), await pinsOf(second.goalId),
    await count(`SELECT count(*)::int AS n FROM v2.artifacts WHERE key_id = 'telegram-snapshot-v2'`)], [[], 0, 0]);
  await db.legacy.empty();
  const before = await rows(tuple, 'SELECT scope_id, brain_id, key_id FROM v2.brains ORDER BY key_id');
  assert.ok(new Set(before.map(row => row.scope_id)).size >= 3, JSON.stringify(before));
  assert.ok(await count(`SELECT count(*)::int AS n FROM v2.brains b
    WHERE NOT EXISTS (SELECT 1 FROM v2.artifacts a WHERE (a.scope_id, a.brain_id) = (b.scope_id, b.brain_id))`) >= 1,
  'a Brain without artifacts is part of the upgrade');

  // Upgrade (0130): every initial tuple backfilled; the artifact FK now references the registry.
  await db.upgrade();
  const registry = () => rows(tuple, 'SELECT scope_id, brain_id, key_id FROM v2.brain_keys ORDER BY key_id');
  assert.deepEqual(await registry(), before);
  assert.deepEqual(await rows(z.object({ conname: z.string() }), `SELECT conname FROM pg_constraint
    WHERE conrelid = 'v2.artifacts'::regclass AND contype = 'f' AND confrelid IN ('v2.brains'::regclass, 'v2.brain_keys'::regclass)`),
  [{ conname: 'artifacts_brain_key_fk' }]);
  // Legacy: a Brain inserted after the upgrade seeds its initial tuple and writes under it; a pre-upgrade artifact reads.
  const legacyBrain = await db.legacy.write();
  assert.deepEqual((await registry()).filter(row => row.brain_id === legacyBrain.brainId && row.scope_id === legacyBrain.scope),
    [{ scope_id: legacyBrain.scope, brain_id: legacyBrain.brainId, key_id: legacyBrain.keyId }]);
  assert.ok((await db.legacy.read()).byteLength > 0);

  // The commissioning login registers v2 for the signed policy Brain (twice: idempotent); the retried attempt commits.
  const brainId = first.claims.providerGrantPolicy.brainId;
  const register = artifactKeyRegistrar(db.registrar, { scope: first.goal.scope, brainId });
  await register('telegram-snapshot-v2');
  await register('telegram-snapshot-v2');
  await attempt(602, custody('telegram-snapshot-v2'));
  assert.deepEqual([await filesOf(second.goalId), await pinsOf(second.goalId)], [['telegram-snapshot-v2', 'telegram-snapshot-v2'], 1]);

  // RED 3 (DB): goal 603 pins v2; a registered rotation to v3 lands between its two seals; the attempt fails before its
  // provisioning transaction (zero artifacts, zero pins); the whole-attempt retry pins v3 and commits.
  let seals = 0;
  let chain = Promise.resolve();
  const rotating = { seal: (keyId: string, plaintext: Uint8Array, binding: Parameters<ArtifactDecryptor>[2]) => {
    const run = chain.then(async () => {
      seals += 1;
      const sealed = await sealer.seal(keyId, plaintext, binding);
      if (seals === 1) assert.equal(await rotateKeyring(keys, register), 'telegram-snapshot-v3');
      return sealed;
    });
    chain = run.then(() => undefined, () => undefined);
    return run;
  } };
  const third = lane.goal(603);
  const artifactsBefore = await count('SELECT count(*)::int AS n FROM v2.artifacts');
  await assert.rejects(attempt(603, custody('telegram-snapshot-v2', rotating)),
    (error: unknown) => error instanceof Error && error.message === 'evidence_denied');
  assert.equal(seals, 2);
  assert.deepEqual([await filesOf(third.goalId), await pinsOf(third.goalId), await count('SELECT count(*)::int AS n FROM v2.artifacts')],
    [[], 0, artifactsBefore]);
  await attempt(603, custody('telegram-snapshot-v3'));
  assert.deepEqual([await filesOf(third.goalId), await pinsOf(third.goalId)], [['telegram-snapshot-v3', 'telegram-snapshot-v3'], 1]);
  assert.deepEqual((await registry()).filter(row => row.brain_id === brainId).map(row => row.key_id),
    ['telegram-snapshot-v1', 'telegram-snapshot-v2', 'telegram-snapshot-v3']);

  // Reader restart: both earlier generations open through the claimed collector (each attempt's stored turn re-exported;
  // prepareClaimedSynthesis asserts every open went to the expected key ID through the reader).
  await reader.close();
  reader = await start();
  await attempt(601, custody('telegram-snapshot-v1'));
  await attempt(602, custody('telegram-snapshot-v2'));
  assert.deepEqual(intakeLookups, []);

  // FK and UNIQUE: unknown and wrong-Brain key IDs are refused for an artifact; one key ID never belongs to two Brains.
  const file = first.turn.evidence[0]!;
  const scope = scopeKey(file.scope);
  const login = (pool: ConnectionPool, role: string | undefined, work: (sql: Sql) => Promise<unknown>) =>
    withConnection(pool, client => transaction(client, async sql => {
      if (role) await sql.query(`SET LOCAL ROLE ${role}`);
      await work(sql);
    }));
  const artifactUnder = (artifactScope: string, brain: string, keyId: string, evidenceId: string) => login(db.writer, 'v2_provision',
    sql => sql.query(`INSERT INTO v2.artifacts (scope_id, brain_id, evidence_id, revision, digest, ciphertext, key_id)
      VALUES ($1, $2, $3, 1, $4, '\\x01', $5)`, [artifactScope, brain, evidenceId, file.ref.digest, keyId]));
  await assert.rejects(artifactUnder(scope, brainId, 'telegram-snapshot-v9', 'tgp-key-unknown'), state('23503'));
  await assert.rejects(artifactUnder(legacyBrain.scope, legacyBrain.brainId, 'telegram-snapshot-v2', 'tgp-key-wrong-brain'), state('23503'));
  await assert.rejects(artifactKeyRegistrar(db.registrar, { scope: first.goal.scope, brainId: legacyBrain.brainId })('telegram-snapshot-v1'),
    /artifact_key_collision/u);
  await assert.rejects(login(db.registrar, 'v2_artifact_key_registrar', sql => sql.query('INSERT INTO v2.brain_keys VALUES ($1, $2, $3)',
    [legacyBrain.scope, legacyBrain.brainId, 'telegram-snapshot-v1'])), state('23505'));
  await assert.rejects(artifactKeyRegistrar(db.registrar, { scope: first.goal.scope, brainId: 'no-such-brain' })('orphan-key-v1'),
    state('23503'));

  // The writer and worker logins can neither register nor assume the registrar; the registrar reads no Brain or artifact.
  for (const [pool, role] of [[db.writer, 'v2_provision'], [db.app, undefined], [db.runtimeAdmin, undefined]] as const) {
    await assert.rejects(login(pool, role, sql => sql.query('INSERT INTO v2.brain_keys VALUES ($1, $2, $3)',
      [scope, brainId, 'telegram-snapshot-v4'])), state('42501'));
    await assert.rejects(login(pool, undefined, sql => sql.query('SET LOCAL ROLE v2_artifact_key_registrar')), state('42501'));
  }
  await assert.rejects(login(db.app, undefined, sql => sql.query('SELECT 1 FROM v2.brain_keys')), state('42501'));
  for (const table of ['brains', 'artifacts']) {
    await assert.rejects(login(db.registrar, 'v2_artifact_key_registrar', sql => sql.query(`SELECT 1 FROM v2.${table}`)), state('42501'));
  }
  assert.equal(await count(`SELECT count(*)::int AS n FROM v2.brain_keys WHERE key_id = 'telegram-snapshot-v4'`), 0);
  t.diagnostic(JSON.stringify({ case: 'tgp-i6c-brain-keys', durationMs: Math.round(performance.now() - began) }));
}
