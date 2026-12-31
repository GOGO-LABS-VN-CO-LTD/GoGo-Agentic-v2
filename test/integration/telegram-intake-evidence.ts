import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { z } from 'zod';
import type { Brain } from '../../src/contracts/expansion.ts';
import type { Goal } from '../../src/contracts/domain.ts';
import type { Product, Subject } from '../../src/contracts/scope.ts';
import { directIntakeProvisioner } from '../../src/context/direct-intake.ts';
import { EvidenceFailure } from '../../src/context/collection.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import type { TelegramIntakeRoute } from '../../src/persistence/telegram-intake.ts';
import { telegramIntakeArtifact, telegramIntakeBrain, telegramIntakeFreshUntil } from '../../src/planning/telegram-intake-evidence.ts';
import type { TelegramIntakeReader } from '../../src/planning/telegram-intake-evidence.ts';
import { fixtureDeployment, provision } from './pg-fixture.ts';
import { telegramControlGoalArtifacts } from '../../src/entry/telegram-control-factories.ts';

// TGP-P1b (#574): the commissioned part of the Telegram intake evidence, as the production installer leaves it: the
// Product's `telegram-intake` Brain row, a 32-byte key behind the sealer, and the exact reader memberships. Sources,
// documents, ACLs, artifacts, bindings and origins are written only by the code under test.
// I6d 5c-2: `control.goalArtifacts` is the control factory's own intake builder (resolver and direct provisioner) over
// this commission, on the migration owner's pool.
export async function commissionTelegramIntakeEvidence(admin: ConnectionPool, scope: Product, owner: Subject, label: string,
  route: TelegramIntakeRoute,
  readers: readonly TelegramIntakeReader[] = [{ scope, principalId: owner.principalId, actorId: owner.actorId, purpose: 'command', export: false }]) {
  const keyId = `telegram-intake-key-${label}`;
  const brain: Brain = { version: 1, kind: 'product', scope, brainId: telegramIntakeBrain, ownerPrincipalId: owner.principalId, keyId };
  await provision(admin, sql => sql.query(`INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)
    ON CONFLICT (scope_id,brain_id) DO NOTHING`,
    [scopeKey(scope), telegramIntakeBrain, owner.principalId, keyId, brain]).then(() => undefined));
  const key = randomBytes(32);
  const encryption = new ArtifactEncryption(requested => Promise.resolve(requested === keyId ? key : undefined));
  // Seal/readback check of the commissioned key, in this Brain's scope.
  const probe = Buffer.from('telegram-intake-commission');
  const { sha256 } = await import('../../src/contracts/digests.ts');
  const reference = { evidenceId: 'commission-probe', revision: 1, digest: sha256(probe) };
  const binding = { scope, brainId: telegramIntakeBrain, reference };
  assert.deepEqual(await encryption.open(keyId, await encryption.seal(keyId, probe, binding), binding), probe);
  const goalArtifacts = telegramControlGoalArtifacts({ environmentId: fixtureDeployment.environmentId, route, keyId, readers, pool: admin,
    encryption });
  return { keyId, key, encryption, readers, control: { goalArtifacts, intakeKeyId: keyId, intakeReaders: readers } };
}

const counts = z.object({ sources: z.int(), documents: z.int(), source_acl: z.int(), document_acl: z.int(), artifacts: z.int(),
  bindings: z.int(), inputs: z.int(), directs: z.int(), far: z.boolean().nullable(), pending: z.int() });

// What one Goal's direct intake evidence looks like in PostgreSQL, read as the migration owner.
export async function intakeEvidenceState(admin: ConnectionPool, goal: { scope: Product; goalId: string }) {
  return withConnection(admin, async sql => counts.parse((await sql.query(`SELECT
      (SELECT count(*)::int FROM v2.sources WHERE (scope_id,brain_id,source_id)=($1,$3,$2)) AS sources,
      (SELECT count(*)::int FROM v2.documents WHERE (scope_id,brain_id,document_id)=($1,$3,$2)) AS documents,
      (SELECT count(*)::int FROM v2.source_acl WHERE (scope_id,brain_id,source_id)=($1,$3,$2)) AS source_acl,
      (SELECT count(*)::int FROM v2.document_acl WHERE (scope_id,brain_id,document_id)=($1,$3,$2)) AS document_acl,
      (SELECT count(*)::int FROM v2.artifacts WHERE (scope_id,brain_id,evidence_id)=($1,$3,$2)) AS artifacts,
      (SELECT count(*)::int FROM v2.goal_evidence_bindings WHERE (scope_id,goal_id,brain_id)=($1,$2,$3)) AS bindings,
      (SELECT count(*)::int FROM v2.goal_evidence_bindings WHERE (scope_id,goal_id,brain_id)=($1,$2,$3) AND origin->>'kind'='input') AS inputs,
      (SELECT count(*)::int FROM v2.goal_evidence_origins WHERE (scope_id,goal_id,brain_id)=($1,$2,$3) AND origin='direct') AS directs,
      (SELECT expires_at = $4::timestamptz AND expires_at > now() + interval '24 hours' FROM v2.documents
        WHERE (scope_id,brain_id,document_id)=($1,$3,$2)) AS far,
      (SELECT count(*)::int FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) AND intake_digest IS NOT NULL) AS pending`,
  [scopeKey(goal.scope), goal.goalId, telegramIntakeBrain, telegramIntakeFreshUntil])).rows[0]));
}

const sqlState = (error: unknown) => error instanceof Error && 'code' in error ? error.code : undefined;

// After the production lane created `goal` from a Telegram request: the 0109 function under real roles, a replay after
// a revoke, a rollback midway and an uncommissioned Product, all against the rows the lane itself wrote.
// I6d 5c-2: `provisioner` is the one the lane wrote with (the control factory's, on its provisioning login, in the
// production lane case), so the replay after a revoke and the midway rollback run through that very path.
export async function intakeEvidenceCases(admin: ConnectionPool, app: ConnectionPool, commissioned: Awaited<ReturnType<typeof commissionTelegramIntakeEvidence>>,
  goal: Goal, route: TelegramIntakeRoute, readerCount: number,
  provisioner = directIntakeProvisioner(admin, commissioned.encryption, commissioned.readers)) {
  const scope = goal.path.scope;
  const artifact = { ...telegramIntakeArtifact(goal, route, commissioned.keyId), path: goal.path };
  const digest = artifact.evidence.ref.digest;
  const call = (pool: ConnectionPool, role: string | null, parameters: unknown[]) => withConnection(pool, client => transaction(client, async sql => {
    if (role) await sql.query(`SET LOCAL ROLE ${role}`);
    await sql.query('SELECT v2.record_direct_intake_origin($1,$2,$3,$4,$5,$6)', parameters);
  }));
  const exact = [scopeKey(scope), goal.path.goalId, telegramIntakeBrain, goal.path.goalId, 1, digest];
  // Idempotent for the exact binding; wrong digest, wrong brain or a Goal without an `input` binding is refused.
  await call(admin, 'v2_provision', exact);
  for (const parameters of [[...exact.slice(0, 5), 'f'.repeat(64)], [exact[0], exact[1], 'product-brain', ...exact.slice(3)],
    [exact[0], 'tg-unbound', ...exact.slice(2)]]) {
    await assert.rejects(call(admin, 'v2_provision', parameters), (error: unknown) => sqlState(error) === '42501');
  }
  // Only v2_provision may call it: the app role (and so the poll operator and every worker) cannot.
  await assert.rejects(call(app, null, exact), (error: unknown) => sqlState(error) === '42501');
  await assert.rejects(call(admin, 'v2_app', exact), (error: unknown) => sqlState(error) === '42501');

  // Revoke: the ACL heads move to revision 2 with no reader re-granted. A replay converges and writes no ACL row.
  await provision(admin, async sql => {
    const key = [scopeKey(scope), telegramIntakeBrain, goal.path.goalId];
    const { source } = artifact.documents[0]!.document;
    assert.equal((await sql.query(`UPDATE v2.sources SET acl_revision=2,body=$4 WHERE (scope_id,brain_id,source_id)=($1,$2,$3)`,
      [...key, { ...source, aclRevision: 2 }])).rowCount, 1);
    assert.equal((await sql.query(`UPDATE v2.documents SET source_acl_revision=2,body=$4 WHERE (scope_id,brain_id,document_id)=($1,$2,$3)`,
      [...key, { ...artifact.documents[0]!.document, source: { ...source, aclRevision: 2 } }])).rowCount, 1);
  });
  await provisioner(artifact);
  assert.deepEqual(await intakeEvidenceState(admin, goal.path), { sources: 1, documents: 1, source_acl: readerCount, document_acl: readerCount,
    artifacts: 1, bindings: 1, inputs: 1, directs: 1, far: true, pending: 0 });
  const live = await withConnection(admin, async sql => (await sql.query(`SELECT count(*)::int AS n FROM v2.source_acl a
    JOIN v2.sources s USING (scope_id,brain_id,source_id) WHERE (a.scope_id,a.brain_id,a.source_id)=($1,$2,$3) AND a.acl_revision=s.acl_revision`,
  [scopeKey(scope), telegramIntakeBrain, goal.path.goalId])).rows[0]?.n);
  assert.equal(live, 0, 'a replay after revoke grants nothing');
  // Another request text under the same Goal fails closed and changes nothing.
  await assert.rejects(provisioner({ ...telegramIntakeArtifact({ ...goal, objective: 'Khác' }, route, commissioned.keyId), path: goal.path }),
    (error: unknown) => error instanceof EvidenceFailure && error.code === 'invalid_evidence_metadata');

  // Midway rollback: a Goal that does not exist fails at its binding, after source, document and ACLs were written in
  // the same transaction; none of them survives.
  const orphan = { ...goal, path: { ...goal.path, goalId: 'tg-' + 'e'.repeat(64) } };
  await assert.rejects(provisioner({ ...telegramIntakeArtifact(orphan, route, commissioned.keyId), path: orphan.path }), { code: 'evidence_denied' });
  assert.deepEqual(await intakeEvidenceState(admin, orphan.path), { sources: 0, documents: 0, source_acl: 0, document_acl: 0, artifacts: 0,
    bindings: 0, inputs: 0, directs: 0, far: null, pending: 0 });

  // A Product with no commissioned intake Brain: refused, nothing written.
  const other = { ...scope, productId: 'tg-uncommissioned' };
  const foreign = { ...goal, path: { scope: other, goalId: goal.path.goalId } };
  const uncommissioned = directIntakeProvisioner(admin, commissioned.encryption, commissioned.readers.map(reader => ({ ...reader, scope: other })));
  await assert.rejects(uncommissioned({ ...telegramIntakeArtifact(foreign, route, commissioned.keyId), path: foreign.path }),
    (error: unknown) => error instanceof EvidenceFailure && error.code === 'evidence_denied');
}
