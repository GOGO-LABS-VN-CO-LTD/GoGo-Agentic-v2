import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { z } from 'zod';
import { openKeyring, provisionKeyring, rotateKeyring } from '../../deploy/g5/host/g5-artifact-keyring.ts';
import type { Keyring } from '../../deploy/g5/host/g5-artifact-keyring.ts';
import { listenSnapshotReader } from '../../deploy/g5/host/g5-snapshot-reader.ts';
import { createSnapshotOpenClient, createSnapshotSealClient } from '../../src/context/snapshot-ipc-client.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { ArtifactDecryptor } from '../../src/persistence/artifact-encryption.ts';
import { scopeKey, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import type { DenialJournal } from '../../src/persistence/journal.ts';
import { brokerFixtureCertificates } from './broker-ipc-fixture.ts';
import { boundForPublish, published, twoGoalLane } from './telegram-claimed-races.ts';

// TGP-P1b I6b (#574, tgp1b-snapshot-key-design.md §4, tgp1b-i6a-decisions.md rulings 2-3) on real roles: the snapshot
// reader process holds the versioned snapshot keyring; the trusted writer pins the active ID once per snapshot attempt and
// seals each file over the reader's IPC; the claimed worker opens every file (prepare export, assembly, critics, the
// publish review) only through the reader. A Goal's request plus its two snapshot files go from claim to one publish with
// zero intake-key lookups; a reader that is down denies the publish with zero effects, and the same publish commits once
// it is back. Rotation: v1 artifacts keep opening after v2 is activated and the reader restarts. A rotation between two
// file seals fails the whole attempt before its provisioning transaction (zero artifacts, zero pins).
// NOT here, blocked on schema (I6b report): new writes under v2 and the retry with a fresh pin. v2.artifacts.key_id
// references v2.brains(scope_id, brain_id, key_id) and v2.brains.key_id is one UNIQUE value per brain (0002_brain.sql:5,
// 362-364), so an artifact sealed under any ID other than the brain row's key ID cannot be stored.
export async function telegramSnapshotCustodyCase(t: TestContext, db: { admin: ConnectionPool; app: ConnectionPool;
  runtimeAdmin: ConnectionPool; attester: ConnectionPool; journal: DenialJournal; owner: TenantContext }) {
  const began = performance.now();
  const { admin } = db;
  const directory = mkdtempSync(join(tmpdir(), 'tgp-i6b-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certs = brokerFixtureCertificates(directory);
  const keys = { directory: join(directory, 'snapshot-keys'), prefix: 'telegram-snapshot' };
  // No artifact is stored here under a rotated ID (v2 and v3 only open or are refused before the provisioning
  // transaction), so registration is not this case's subject: telegram-brain-keys.ts drives the registry (0130).
  const unregistered = () => Promise.resolve();
  assert.equal(await provisionKeyring(keys, unregistered), 'telegram-snapshot-v1');
  // The reader's keyring, counting every resolution by ID (what the reader was asked to open or seal under).
  const resolved: string[] = [];
  const counted = (keyring: Keyring): Keyring => ({ activeId: keyring.activeId, unwrap: keyId => { resolved.push(keyId); return keyring.unwrap(keyId); } });
  const path = join(directory, 'rpc.sock');
  const readerUri = 'urn:gogo:broker';
  const start = () => listenSnapshotReader({ ...certs.trust, ...certs.broker, workerUri: 'urn:gogo:worker', writerUri: 'urn:gogo:other-workload',
    path }, { repository: 'unused/unused', repositoryId: '1', installationId: '1', baseRef: 'main', paths: ['unused'] },
  () => Promise.reject(new Error('no GitHub read here')), { keyring: counted(openKeyring(keys)) });
  let reader = await start();
  t.after(() => reader.close());
  const sealer = createSnapshotSealClient({ ...certs.trust, ...certs.wrongWorkload, readerUri, path });
  const opener = createSnapshotOpenClient({ ...certs.trust, ...certs.worker, readerUri, path });

  const { lane, attempt } = await twoGoalLane(db, 'pg-i6b-custody');
  const intake = lane.intakeCommission;
  // The worker's decryptor: snapshot IDs go to the reader; an intake-key lookup is counted (and must never happen: the
  // direct input is rebuilt by the 0128 definer, not decrypted by the worker).
  const intakeLookups: string[] = [];
  const decrypt: ArtifactDecryptor = (keyId, ciphertext, binding) => {
    if (keyId === intake.keyId) {
      intakeLookups.push(keyId);
      return intake.encryption.open(keyId, ciphertext, binding);
    }
    return opener(keyId, ciphertext, binding);
  };
  const keyIdsOf = async (goalId: string) => z.array(z.object({ key_id: z.string() })).parse((await withConnection(admin, sql => sql.query(
    `SELECT a.key_id FROM v2.artifacts a JOIN v2.goal_evidence_bindings b
       ON (b.artifact_scope_id, b.brain_id, b.evidence_id, b.revision, b.digest) = (a.scope_id, a.brain_id, a.evidence_id, a.revision, a.digest)
     WHERE b.goal_id = $1 AND b.origin->>'kind' = 'file' ORDER BY a.evidence_id`, [goalId]))).rows).map(row => row.key_id);

  // Goal 601 under v1: request plus two files, claim to one publish, every file opened through the reader. The writer
  // pins the active ID once for the attempt.
  let activeReads = 0;
  const pin = () => { activeReads += 1; return sealer.active(); };
  const first = await attempt(601, { custody: { seal: sealer, pin, keyId: 'telegram-snapshot-v1', open: opener }, decrypt });
  assert.equal(activeReads, 1);
  assert.deepEqual(await keyIdsOf(first.goal.goalId), ['telegram-snapshot-v1', 'telegram-snapshot-v1']);
  const firstBound = await boundForPublish(t, db, first);
  // The reader goes down before the publish: the review cannot open the files, the publish denies, nothing moves. Back
  // up, the same bound publish commits once.
  await reader.close();
  await assert.rejects(firstBound.publish());
  assert.deepEqual(await firstBound.state(), firstBound.before);
  reader = await start();
  await firstBound.publish();
  await published(firstBound, first);
  assert.deepEqual(intakeLookups, []);
  assert.ok(resolved.length > 0 && resolved.every(keyId => keyId === 'telegram-snapshot-v1'), JSON.stringify(resolved));

  // Rotate to v2; the reader (the service) restarts. The original v1 artifact still opens through the reader.
  assert.equal(await rotateKeyring(keys, unregistered), 'telegram-snapshot-v2');
  await reader.close();
  reader = await start();
  const v1File = first.turn.evidence[0]!;
  const stored = z.object({ key_id: z.string(), ciphertext: z.instanceof(Buffer) }).parse((await withConnection(admin, sql => sql.query(
    `SELECT key_id, ciphertext FROM v2.artifacts WHERE (scope_id, brain_id, evidence_id, revision, digest) = ($1, $2, $3, $4, $5)`,
    [scopeKey(v1File.scope), v1File.brain, v1File.ref.evidenceId, v1File.ref.revision, v1File.ref.digest]))).rows[0]);
  assert.equal(stored.key_id, 'telegram-snapshot-v1');
  assert.ok((await opener(stored.key_id, stored.ciphertext, { scope: v1File.scope, brainId: v1File.brain, reference: v1File.ref })).byteLength > 0);

  // Goal 602: a rotation lands between its two file seals (tgp1b-i6a-decisions.md ruling 2, RED b). The attempt pinned
  // v2; the second seal asks for v2 while v3 is active and is refused, so the write fails before its provisioning
  // transaction: zero artifacts, zero snapshot pins.
  let seals = 0;
  let chain = Promise.resolve();
  const rotatingSealer = { seal: (keyId: string, plaintext: Uint8Array, binding: Parameters<ArtifactDecryptor>[2]) => {
    const run = chain.then(async () => {
      seals += 1;
      const sealed = await sealer.seal(keyId, plaintext, binding);
      if (seals === 1) assert.equal(await rotateKeyring(keys, unregistered), 'telegram-snapshot-v3');
      return sealed;
    });
    chain = run.then(() => undefined, () => undefined);
    return run;
  } };
  const counts = async (goalId: string) => z.object({ artifacts: z.int(), bindings: z.int(), pins: z.int() }).parse((await withConnection(admin,
    sql => sql.query(`SELECT (SELECT count(*)::int FROM v2.artifacts) AS artifacts,
       (SELECT count(*)::int FROM v2.goal_evidence_bindings WHERE goal_id = $1 AND origin->>'kind' = 'file') AS bindings,
       (SELECT count(*)::int FROM v2.telegram_planning_snapshots s JOIN v2.telegram_planning_attempts a USING (scope_id, attempt_id)
         WHERE a.goal_id = $1) AS pins`, [goalId]))).rows[0]);
  const second = lane.goal(602);
  const before = await counts(second.goalId);
  assert.deepEqual([before.bindings, before.pins], [0, 0]);
  await assert.rejects(attempt(602, { custody: { seal: rotatingSealer, pin: () => sealer.active(), keyId: 'telegram-snapshot-v2', open: opener },
    decrypt }), (error: unknown) => error instanceof Error && error.message === 'evidence_denied');
  assert.equal(seals, 2);
  assert.deepEqual(await counts(second.goalId), before);
  assert.deepEqual(intakeLookups, []);
  t.diagnostic(JSON.stringify({ case: 'tgp-i6b-custody', durationMs: Math.round(performance.now() - began) }));
}
