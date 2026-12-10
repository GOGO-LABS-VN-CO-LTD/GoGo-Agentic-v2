import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import {
  listOpenQuarantines, publishAdopted, publishAdoptionPending, publishQuarantined, QuarantineResolutionDenied,
  readQuarantineResolution, rejectedPublishDelivery, resolvePublishQuarantine,
} from '../../src/execution/internal/publish-quarantine.ts';
import type { QuarantineCommand } from '../../src/execution/internal/publish-quarantine.ts';
import type { Sql } from '../../src/persistence/postgres.ts';

const goal = ['scope-a', 'goal-a'] as const;
const owner = { actorId: 'owner-actor', principalId: 'owner-principal' };
const context = (role = 'owner', channel = 'cli', subject = owner) =>
  ({ channel, principal: { role, subject } }) as unknown as TenantContext;
const grant = { grantId: 'owner-control', revision: 1, revokeEpoch: 0 };
const evidence = (name: string) => canonicalDigest({ name });
const proof = { taskId: 'g5-proof', actionId: 'action-a', readbackDigest: evidence('readback'), receiptDigest: evidence('receipt') };

type Row = Record<string, unknown>;
// The fake keeps the two tables and answers exactly the statements the module sends.
function database(quarantines: Row[] = [{ task_id: 'g5-proof', action_id: 'action-a', evidence_digest: evidence('conflict') }]) {
  const resolutions: Row[] = [];
  let locks = 0;
  const isOpen = (row: Row) => !resolutions.some(saved => saved.task_id === row.task_id && saved.action_id === row.action_id
    && saved.evidence_digest === row.evidence_digest);
  const withdrawn = (row: Row) => resolutions.some(saved => saved.disposition === 'reject' && saved.action_id === row.action_id
    && saved.evidence_digest === row.evidence_digest);
  // Receipts of the one delivery, in sequence order.
  const receipts: { status: string; digest: string }[] = [];
  const confirmedAfter = (receiptDigest: unknown, evidenceDigest: unknown) => {
    const quarantined = receipts.findIndex(row => row.status === 'quarantined' && row.digest === evidenceDigest);
    return quarantined >= 0 && receipts.some((row, index) => index > quarantined && row.status === 'confirmed' && row.digest === receiptDigest);
  };
  const answer = (rows: Row[]) => Promise.resolve({ rows, rowCount: rows.length });
  const sql: Sql = { query(statement: string, parameters: unknown[] = []) {
    if (statement.startsWith('SELECT v2.resolve_g5_quarantine')) {
      assert.equal(parameters.length, 13);
      locks++;
      const [, , evidence_digest, disposition, command_id, reason, proofTask, proofAction,
        readback_digest, receipt_digest, grant_id] = parameters;
      const quarantine = quarantines.find(row => row.evidence_digest === evidence_digest);
      if (!quarantine) return Promise.reject(new Error('quarantine_not_found'));
      const prior = resolutions.find(row => row.command_id === command_id);
      if (prior && prior.evidence_digest !== evidence_digest) return Promise.reject(new Error('command_id_conflict'));
      const sameEvidence = resolutions.filter(row => row.evidence_digest === evidence_digest);
      if (prior && prior.disposition === disposition && prior.reason === reason && !withdrawn(prior)) return answer([{}]);
      if (prior && disposition === 'reject' && prior.disposition === disposition && prior.reason === reason) return answer([{}]);
      if (prior || sameEvidence.some(row => row.disposition === disposition || row.disposition === 'reject'
        || confirmedAfter(row.receipt_digest, row.evidence_digest))) {
        return Promise.reject(new Error('quarantine_resolution_conflict'));
      }
      const { task_id, action_id } = quarantine;
      if (disposition === 'adopt' && (proofTask !== task_id || proofAction !== action_id
          || readback_digest !== proof.readbackDigest || receipt_digest !== proof.receiptDigest)) {
        return Promise.reject(new Error('quarantine_adopt_unproven'));
      }
      resolutions.push({ task_id, action_id, evidence_digest, disposition, command_id, reason_digest: canonicalDigest(reason), reason,
        readback_digest, receipt_digest, actor_id: owner.actorId, principal_id: owner.principalId, grant_id });
      return answer([{}]);
    }
    if (statement.includes("'open' AS status FROM v2.g5_publish_quarantines q")) {
      assert.match(statement, /NOT EXISTS \(SELECT 1 FROM v2\.g5_publish_quarantine_resolutions r/u);
      return answer([...quarantines.filter(isOpen).map(row => ({ ...row, status: 'open' })),
        ...resolutions.filter(row => row.disposition === 'adopt' && !withdrawn(row) && !confirmedAfter(row.receipt_digest, row.evidence_digest))
          .map(row => ({ task_id: row.task_id, action_id: row.action_id, evidence_digest: row.evidence_digest, status: 'adopted' }))]);
    }
    if (statement.includes('v2.g5_quarantine_fenced')) {
      return answer(quarantines.filter(row => row.action_id === parameters[3] &&
        !resolutions.some(saved => saved.evidence_digest === row.evidence_digest &&
          (saved.disposition === 'reject' || confirmedAfter(saved.receipt_digest, saved.evidence_digest)))));
    }
    if (statement.includes('WHERE (scope_id,goal_id,evidence_digest)=')) {
      return answer(resolutions.filter(row => row.evidence_digest === parameters[2]));
    }
    if (statement.includes('FROM v2.g5_publish_quarantine_resolutions r')) {
      assert.match(statement, /FROM v2\.g5_publish_adoption_proofs p/u);
      return answer(resolutions.filter(row => row.action_id === parameters[3] && row.disposition === 'adopt'
        && row.evidence_digest === parameters[4] && !withdrawn(row)
        && (parameters.length === 5 || row.receipt_digest === parameters[5] && row.readback_digest === parameters[6])));
    }
    return assert.fail('unexpected statement: ' + statement);
  } };
  return { sql, resolutions, quarantines, locks: () => locks, receipt: (status: 'quarantined' | 'confirmed', digest: string) => { receipts.push({ status, digest }); } };
}

const command = (overrides: Partial<QuarantineCommand> = {}): QuarantineCommand => ({ goal, evidenceDigest: evidence('conflict'),
  disposition: 'reject', commandId: 'resolve-1', reason: 'The remote branch is not from this pilot.', ...overrides });
const denied = (reason: string) => (error: unknown) => error instanceof QuarantineResolutionDenied && error.reason === reason;
const task = ['scope-a', 'goal-a', 'plan-a', 'g5-proof'];

void test('#384 only the Goal Owner on the CLI resolves a quarantine', async () => {
  const db = database();
  for (const actor of [context('service', 'worker'), context('owner', 'gogo_telegram'), context('member', 'cli')]) {
    await assert.rejects(resolvePublishQuarantine(db.sql, actor, command(), grant), denied('quarantine_owner_required'));
    await assert.rejects(readQuarantineResolution(db.sql, actor, command()), denied('quarantine_owner_required'));
    await assert.rejects(listOpenQuarantines(db.sql, actor, goal), denied('quarantine_owner_required'));
  }
  assert.deepEqual(db.resolutions, []);
  assert.equal(await publishQuarantined(db.sql, task, 'action-a'), true);
});

void test('#384 reject closes the quarantine once and replays the same receipt', async () => {
  const db = database();
  assert.deepEqual(await listOpenQuarantines(db.sql, context(), goal),
    [{ taskId: 'g5-proof', actionId: 'action-a', evidenceDigest: evidence('conflict'), status: 'open' }]);
  assert.equal(await readQuarantineResolution(db.sql, context(), command()), undefined);
  const receipt = await resolvePublishQuarantine(db.sql, context(), command(), grant);
  assert.deepEqual(receipt, { status: 'rejected', goalId: 'goal-a', taskId: 'g5-proof', actionId: 'action-a',
    evidenceDigest: evidence('conflict'), commandId: 'resolve-1', reasonDigest: canonicalDigest(command().reason) });
  assert.equal(db.locks(), 1);
  assert.deepEqual(await resolvePublishQuarantine(db.sql, context(), command(), grant), receipt);
  assert.deepEqual(await readQuarantineResolution(db.sql, context(), command()), receipt);
  assert.equal(db.resolutions.length, 1);
  assert.partialDeepStrictEqual(db.resolutions[0], { disposition: 'reject', readback_digest: null, receipt_digest: null,
    actor_id: owner.actorId, principal_id: owner.principalId, grant_id: grant.grantId, reason: command().reason });
  // The quarantine row stays. It is closed, and the effect is not recorded as delivered.
  assert.equal(db.quarantines.length, 1);
  assert.equal(await publishQuarantined(db.sql, task, 'action-a'), false);
  assert.deepEqual(await listOpenQuarantines(db.sql, context(), goal), []);
  assert.equal(await publishAdoptionPending(db.sql, task, 'action-a', evidence('conflict')), false);
});

void test('#384 a resolved quarantine refuses any different decision', async () => {
  const db = database();
  await resolvePublishQuarantine(db.sql, context(), command(), grant);
  for (const other of [command({ commandId: 'resolve-2' }), command({ reason: 'Another reason.' }),
    command({ disposition: 'adopt' })]) {
    await assert.rejects(resolvePublishQuarantine(db.sql, context(), other, grant, proof), denied('quarantine_resolution_conflict'));
    await assert.rejects(readQuarantineResolution(db.sql, context(), other), denied('quarantine_resolution_conflict'));
  }
  assert.equal(db.resolutions.length, 1);
});

void test('#384 a command ID resolves one quarantine and an unknown quarantine is refused', async () => {
  const db = database([
    { task_id: 'g5-proof', action_id: 'action-a', evidence_digest: evidence('conflict') },
    { task_id: 'g5-proof', action_id: 'action-a', evidence_digest: evidence('later-conflict') },
  ]);
  await resolvePublishQuarantine(db.sql, context(), command(), grant);
  // A later conflict on the same action carries new evidence and stays open.
  assert.equal(await publishQuarantined(db.sql, task, 'action-a'), true);
  await assert.rejects(resolvePublishQuarantine(db.sql, context(), command({ evidenceDigest: evidence('later-conflict') }), grant),
    denied('command_id_conflict'));
  await assert.rejects(resolvePublishQuarantine(db.sql, context(), command({ evidenceDigest: evidence('missing'), commandId: 'resolve-3' }), grant),
    denied('quarantine_not_found'));
  await resolvePublishQuarantine(db.sql, context(), command({ evidenceDigest: evidence('later-conflict'), commandId: 'resolve-2' }), grant);
  assert.equal(await publishQuarantined(db.sql, task, 'action-a'), false);
  assert.equal(db.resolutions.length, 2);
});

void test('#384 adopt requires a readback of the quarantined logical effect', async () => {
  const db = database();
  const adopt = command({ disposition: 'adopt', reason: 'The pull request is the pilot publication.' });
  for (const unproven of [undefined, { ...proof, actionId: 'action-b' }, { ...proof, taskId: 'other-task' },
    { ...proof, receiptDigest: 'not-a-digest' }]) {
    await assert.rejects(resolvePublishQuarantine(db.sql, context(), adopt, grant, unproven), denied('quarantine_adopt_unproven'));
  }
  assert.deepEqual(db.resolutions, []);
  assert.equal(await publishQuarantined(db.sql, task, 'action-a'), true);

  const receipt = await resolvePublishQuarantine(db.sql, context(), adopt, grant, proof);
  assert.partialDeepStrictEqual(receipt, { status: 'adopted', readbackDigest: proof.readbackDigest, receiptDigest: proof.receiptDigest });
  // The replay returns the first receipt even when no fresh readback is supplied.
  assert.deepEqual(await readQuarantineResolution(db.sql, context(), adopt), receipt);
  assert.equal(db.resolutions.length, 1);
  assert.equal(await publishQuarantined(db.sql, task, 'action-a'), true);
  assert.equal(await publishAdoptionPending(db.sql, task, 'action-a', evidence('conflict')), true);
  // Only the adopted receipt may confirm the delivery.
  assert.equal(await publishAdopted(db.sql, task, 'action-a', evidence('conflict'), proof.receiptDigest, proof.readbackDigest), true);
  assert.equal(await publishAdopted(db.sql, task, 'action-a', evidence('conflict'), evidence('another-receipt'), proof.readbackDigest), false);
  assert.equal(await publishAdopted(db.sql, task, 'action-b', evidence('conflict'), proof.receiptDigest, proof.readbackDigest), false);
});

void test('#384 a rejection withdraws an adoption that reconciliation has not confirmed', async () => {
  const db = database();
  const adopt = command({ disposition: 'adopt', reason: 'The pull request is the pilot publication.' });
  const adopted = await resolvePublishQuarantine(db.sql, context(), adopt, grant, proof);
  // The pending adoption stays visible to the Owner although the quarantine no longer blocks a reader.
  assert.deepEqual(await listOpenQuarantines(db.sql, context(), goal),
    [{ taskId: 'g5-proof', actionId: 'action-a', evidenceDigest: evidence('conflict'), status: 'adopted' }]);
  assert.equal(await readQuarantineResolution(db.sql, context(), command({ commandId: 'withdraw-1' })), undefined);

  const reject = command({ commandId: 'withdraw-1', reason: 'The pull request disappeared before confirmation.' });
  const rejected = await resolvePublishQuarantine(db.sql, context(), reject, grant);
  assert.partialDeepStrictEqual(rejected, { status: 'rejected', commandId: 'withdraw-1', withdrawnAdoption: adopt.commandId });
  assert.deepEqual(await resolvePublishQuarantine(db.sql, context(), reject, grant), rejected);
  assert.deepEqual(await readQuarantineResolution(db.sql, context(), reject), rejected);
  assert.deepEqual(db.resolutions.map(row => row.disposition), ['adopt', 'reject']);
  // The withdrawn adoption can no longer confirm the delivery or replay, and nothing follows the rejection.
  assert.equal(await publishAdopted(db.sql, task, 'action-a', evidence('conflict'), proof.receiptDigest, proof.readbackDigest), false);
  assert.equal(await publishAdoptionPending(db.sql, task, 'action-a', evidence('conflict')), false);
  assert.equal(await publishQuarantined(db.sql, task, 'action-a'), false);
  await assert.rejects(resolvePublishQuarantine(db.sql, context(), adopt, grant, proof), denied('quarantine_resolution_conflict'));
  await assert.rejects(readQuarantineResolution(db.sql, context(), adopt), denied('quarantine_resolution_conflict'));
  await assert.rejects(resolvePublishQuarantine(db.sql, context(), command({ commandId: 'withdraw-2' }), grant),
    denied('quarantine_resolution_conflict'));
  assert.deepEqual(await listOpenQuarantines(db.sql, context(), goal), []);
  assert.deepEqual(adopted.status, 'adopted');
});

void test('#384 a confirmation older than the quarantine does not block withdrawing the adoption', async () => {
  const db = database();
  // Sequence: confirmed(R), then the conflict quarantines the delivery. The Owner adopts with the same receipt R.
  db.receipt('confirmed', proof.receiptDigest);
  db.receipt('quarantined', evidence('conflict'));
  const adopt = command({ disposition: 'adopt', reason: 'The pull request is the pilot publication.' });
  await resolvePublishQuarantine(db.sql, context(), adopt, grant, proof);
  assert.deepEqual(await listOpenQuarantines(db.sql, context(), goal),
    [{ taskId: 'g5-proof', actionId: 'action-a', evidenceDigest: evidence('conflict'), status: 'adopted' }]);
  const rejected = await resolvePublishQuarantine(db.sql, context(), command({ commandId: 'withdraw-1' }), grant);
  assert.partialDeepStrictEqual(rejected, { status: 'rejected', withdrawnAdoption: adopt.commandId });
  assert.deepEqual(db.resolutions.map(row => row.disposition), ['adopt', 'reject']);
  assert.deepEqual(await listOpenQuarantines(db.sql, context(), goal), []);
});

void test('#384 a confirmed adoption is final and adoption never follows a rejection', async () => {
  const db = database();
  db.receipt('quarantined', evidence('conflict'));
  const adopt = command({ disposition: 'adopt', reason: 'The pull request is the pilot publication.' });
  await resolvePublishQuarantine(db.sql, context(), adopt, grant, proof);
  // The delivery was confirmed once, then a later readback quarantined it. That old confirmation is not the adoption's.
  assert.deepEqual(await listOpenQuarantines(db.sql, context(), goal),
    [{ taskId: 'g5-proof', actionId: 'action-a', evidenceDigest: evidence('conflict'), status: 'adopted' }]);
  db.receipt('confirmed', proof.receiptDigest);
  assert.deepEqual(await listOpenQuarantines(db.sql, context(), goal), []);
  await assert.rejects(resolvePublishQuarantine(db.sql, context(), command({ commandId: 'withdraw-1' }), grant),
    denied('quarantine_resolution_conflict'));
  assert.deepEqual(db.resolutions.map(row => row.disposition), ['adopt']);
  assert.equal(await publishAdopted(db.sql, task, 'action-a', evidence('conflict'), proof.receiptDigest, proof.readbackDigest), true);

  const other = database();
  await resolvePublishQuarantine(other.sql, context(), command(), grant);
  await assert.rejects(resolvePublishQuarantine(other.sql, context(), command({ disposition: 'adopt', commandId: 'adopt-late' }), grant, proof),
    denied('quarantine_resolution_conflict'));
  assert.deepEqual(other.resolutions.map(row => row.disposition), ['reject']);
});

void test('#384 the terminal SQL and the lifecycle proof settle a delivery by the same rule', async () => {
  const normalize = (text: string) => text.replace(/\s+/gu, ' ').trim();
  const migration = normalize(await readFile(new URL('../../migrations/0077_g5_dml_authority.sql', import.meta.url), 'utf8'));
  const rule = normalize(rejectedPublishDelivery);
  assert.ok(migration.includes('AND NOT ' + rule), 'dispose_g5_terminal_claims must repeat rejectedPublishDelivery');
  // The rejection is bound to the latest receipt's own evidence, a missing receipt never matches, and an
  // unconfirmed adoption on the action keeps the delivery outstanding.
  assert.match(rule, /latest\.status IS NOT DISTINCT FROM 'quarantined'/u);
  assert.match(rule, /r\.evidence_digest,r\.disposition\)= \(d\.scope_id,d\.goal_id,d\.task_id,d\.action_id,latest\.evidence_digest,'reject'\)/u);
  assert.match(rule, /'confirmed',a\.receipt_digest\) AND \(w\.status,w\.evidence_digest\)=\('quarantined',a\.evidence_digest\) AND c\.sequence>w\.sequence/u);
  assert.match(migration, /SELECT r\.status,r\.evidence_digest FROM v2\.effect_receipts r/u);
});
