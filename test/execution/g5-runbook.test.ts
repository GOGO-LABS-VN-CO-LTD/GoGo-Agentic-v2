import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { stopEvidence } from '../../src/contracts/execution.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { G5ManifestSchema } from '../../src/entry/g5-attempt-contracts.ts';
import { isolationFor, readReceipt, reconcileAttempt } from '../../tools/g5-pilot-attempt.ts';
import { pilotTarget } from '../../tools/g5-pilot-dispatch.ts';
import commissionTemplate from '../../deploy/g5/templates/commission.json' with { type: 'json' };
import doctorTemplate from '../../deploy/g5/templates/doctor.json' with { type: 'json' };
import { productB, worker } from '../contracts/fixtures.ts';
import { bootId, image } from './fake-daemon.ts';
import { executionRequest } from './fixtures.ts';

const runbook = readFileSync(new URL('../../docs/g5-host-runbook.md', import.meta.url), 'utf8');
const checklist = readFileSync(new URL('../../docs/g5-mac-mini-checklist.md', import.meta.url), 'utf8');
const checklistShell = (marker: string) => {
  const block = checklist.split('```').find(section => section.startsWith('sh\n') && section.includes(marker));
  assert.ok(block, `missing checklist shell block: ${marker}`);
  return block.slice(3);
};

void test('F-01 runbook blocks 0057 until all launched 0056 attempts are reconciled and leases released', () => {
  const cutover = runbook.split('### Nâng cấp 0056 → 0057')[1]?.split('\n## 6.')[0]?.replace(/\s+/gu, ' ');
  assert.ok(cutover);
  assert.match(cutover, /Trên 0056, hoàn tất và reconcile mọi attempt đã launch/u);
  assert.match(cutover, /lease đã `released`.*trước khi nâng/u);
  assert.match(cutover, /\*\*BLOCKED\*\* nếu còn bất kỳ lease `held` từ 0056/u);
});

void test('F-02 runbook verifies the host stop key before first launch and documents replacement', () => {
  const setup = runbook.split('## 3.')[1]?.split('\n## 4.')[0]?.replace(/\s+/gu, ' ');
  assert.ok(setup);
  assert.match(setup, /custodian do Owner chỉ định cấp key.*Ghi tên người cấp/u);
  assert.match(setup, /Trước lượt chạy đầu, .*`G5_STOP_AUTHORITY_KEY`/u);
  assert.match(setup, /SELECT encode\(sha256\(secret\), 'hex'\) = \$2 AS key_matches FROM v2\.g5_stop_authority WHERE environment_id = \$1/u);
  assert.match(setup, /Chỉ chạy khi truy vấn trả đúng một dòng `key_matches = true`/u);
  assert.match(setup, /chỉ có `INSERT`, nên key không thể xoay tại chỗ/u);
  assert.match(setup, /provision environment mới hoặc dùng migration riêng đã được Owner duyệt/u);
});

void test('F-03 runbook separates lease release from authenticated completion', () => {
  const publish = runbook.split('## 5.')[1]?.split('\n### Nâng cấp')[0]?.replace(/\s+/gu, ' ');
  assert.ok(publish);
  assert.match(publish, /Sau publish thật, lease có thể đã `released` trong khi claim vẫn ở `leased`/u);
  assert.match(publish, /remote readback khớp, CLI dùng login `g5_control`/u);
  assert.match(publish, /`v2.complete_claim` trong worker session/u);
  assert.match(publish, /`succeeded` của execution và claim trong một transaction/u);
});

void test('F-05 checklist revokes PUBLIC access immediately after creating each Temporal database', () => {
  const section = checklist.split('## 2. PostgreSQL 17 và schema Temporal')[1]?.split('\n## 3.')[0];
  assert.ok(section);
  for (const database of ['temporal_persistence', 'temporal_visibility']) {
    assert.ok(section.includes(`CREATE DATABASE ${database} OWNER ${database};\n`
      + `REVOKE CONNECT, TEMPORARY ON DATABASE ${database} FROM PUBLIC;`));
  }
});

void test('F-06 checklist creates a private pilot config without bootstrap and removes its DSN file', t => {
  const root = mkdtempSync(join(tmpdir(), 'g5-pilot-config-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bootstrap = join(root, 'bootstrap.dsn');
  const commissionPath = join(root, 'commission.json');
  const pilotPath = join(root, 'pilot.json');
  const commission = { ...commissionTemplate, database: { ...commissionTemplate.database, bootstrap } };
  writeFileSync(bootstrap, 'unused fixture');
  writeFileSync(commissionPath, JSON.stringify(commission));

  const result = spawnSync('sh', ['-ec', checklistShell('delete config.database.bootstrap')], {
    encoding: 'utf8', env: { ...process.env, G5_ROOT: root, COMMISSION_CONFIG: commissionPath },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  const { bootstrap: removed, ...database } = commission.database;
  assert.deepEqual(JSON.parse(readFileSync(pilotPath, 'utf8')), { ...commission, database });
  assert.equal(statSync(pilotPath).mode & 0o777, 0o600);
  assert.equal(existsSync(removed), false);
});

void test('G5 receipt and reconcile reject conflicting delivery, stop or remote evidence', async t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'g5-receipt-')));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const inventory = join(root, 'inventory');
  mkdirSync(inventory, { mode: 0o700 });
  const sha = 'a'.repeat(40);
  const write = { key: 'write-fixture', baseSha: 'b'.repeat(40), baseRef: 'refs/heads/main', file: 'g5-proof.txt' };
  const request = executionRequest({ write, repositoryId: 'd'.repeat(64) });
  const { path, attemptId, invocationId, sessionId, leaseId, leaseEpoch } = request;
  const slotNonce = randomUUID();
  const containerId = 'c'.repeat(64);
  const daemonId = 'daemon-1';
  const recordedAt = '2026-12-01T00:00:00.000Z';
  const identity = { version: 1, path, provider: 'codex', slotNonce, invocationId, sessionId, attemptId, containerId,
    daemonId, bootId, imageId: image, hostId: 'g5-fixture', startedAt: recordedAt, pid: 7, pgid: 7, processStart: '123' };
  const observation = { slotNonce, attemptId, containerId, daemonId,
    exited: true, removed: true, everStarted: true, exitCode: 0, hostProcesses: 0 };
  const stop = { version: 1, outcome: 'verified_stopped', identity, observation, evidence: stopEvidence(observation),
    requestedSignal: 'none', signalDelivery: 'not_requested', killed: false, recordedAt };
  const record = { version: 1, slotNonce, phase: 'released', path, provider: 'codex', tenant: canonicalDigest(path.scope),
    request: invocationId, attemptId, invocationId, sessionId, hostId: identity.hostId, bootId, daemonId,
    containerName: `g5-${slotNonce}`, containerId, identity, stop, updatedAt: recordedAt, exitObserved: { containerId, exitCode: 0 },
    startDispatched: true, issue: 1 };
  const recordFile = join(inventory, slotNonce + '.json');
  writeFileSync(recordFile, JSON.stringify(record), { mode: 0o600 });
  const otherNonce = randomUUID();
  const otherPath = { ...path, scope: productB };
  const otherIdentity = { ...identity, path: otherPath, slotNonce: otherNonce };
  const otherObservation = { ...observation, slotNonce: otherNonce };
  writeFileSync(join(inventory, otherNonce + '.json'), JSON.stringify({ ...record, path: otherPath, slotNonce: otherNonce,
    tenant: canonicalDigest(productB), containerName: `g5-${otherNonce}`, identity: otherIdentity,
    stop: { ...stop, identity: otherIdentity, observation: otherObservation, evidence: stopEvidence(otherObservation) } }), { mode: 0o600 });
  const ledgerPath = join(root, 'publish.sqlite');
  const settings = { runId: 'approved-run', createdAt: recordedAt, grantExpiresAt: recordedAt, namespace: 'pilot',
    agentId: 'pilot-agent', approvalCapabilityId: 'pilot-approval', repository: root, tenantRoot: root,
    worktreeRoot: join(root, 'work'), credentialRef: 'credential-1', baseSha: write.baseSha,
    attempt: { queueId: 'pilot-execution', leaseEpoch, workerProofPublicKey: join(root, 'worker.pub'),
      inventoryRoot: inventory, ledgerPath, hostId: identity.hostId, bootId, daemonId } };
  const allowedPathsDigest = canonicalDigest([write.file]);
  const manifest = G5ManifestSchema.parse({ request, subject: worker, agentId: settings.agentId,
    agentGrant: { grantId: 'agent-grant', revision: 1, revokeEpoch: 0 }, queueId: settings.attempt.queueId,
    approvalGrantPolicyVersion: 'policy-1', prompt: 'Write the approved file.', timeoutMs: 60_000,
    workspace: { version: 1, scope: path.scope, repositoryId: request.repositoryId, canonicalRef: write.baseRef,
      baseOid: write.baseSha, worktreeId: request.worktreeId, tenantRoot: root, worktreeRoot: settings.worktreeRoot,
      credentialRef: settings.credentialRef, allowedPaths: [write.file], allowedPathsDigest } });
  const binding = { version: 1, path, repositoryId: request.repositoryId, canonicalRef: write.baseRef,
    baseOid: write.baseSha, queueId: manifest.queueId, worktreeId: request.worktreeId, sessionId,
    credentialRef: settings.credentialRef, leaseId, leaseEpoch, allowedPathsDigest };
  const intent = canonicalDigest({ write, target: pilotTarget, binding, attemptId });
  const runRoot = join(settings.worktreeRoot, 'run-' + canonicalDigest(path));
  const action = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: write.key });
  const published = { status: 'published', number: 7, url: 'https://example.test/7', sha };
  const db = new DatabaseSync(ledgerPath);
  t.after(() => db.close());
  db.exec('PRAGMA journal_mode=WAL');
  db.exec('CREATE TABLE g5_publish (key TEXT PRIMARY KEY, prepared TEXT NOT NULL, receipt TEXT NOT NULL)');
  db.prepare('INSERT INTO g5_publish VALUES (?, ?, ?)').run(action, JSON.stringify({ intent, sha, stop, root: runRoot }), JSON.stringify(published));

  const run = { version: 1, path, planDigest: request.planDigest, scopeEpoch: request.scopeEpoch, agentId: manifest.agentId,
    leaseEpoch, state: 'running', sessionId, invocationId, fixRoundId: null, isolation: isolationFor(manifest),
    requestedModel: { provider: 'codex', model: 'gpt-6.2-sol', family: 'gpt' }, servedModel: null };
  const lease = { version: 1, path, leaseId, worktreeId: request.worktreeId, epoch: leaseEpoch, scopeEpoch: request.scopeEpoch,
    holder: worker, state: 'released', acquiredAt: '2026-11-30T23:59:00.000Z', expiresAt: recordedAt };
  const delivery = { action_id: action, attempt_id: attemptId, lease_id: leaseId, lease_epoch: String(leaseEpoch), status: 'confirmed',
    evidence_digest: canonicalDigest(published), body: { version: 1, kind: 'g5_publish', intent, sha } };
  const invoke = (deliveryRows = [delivery], execution = run, attempt = settings.attempt) => {
    const sql: Sql = { query(statement, arguments_) {
      assert.deepEqual(arguments_, [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId]);
      const rows = statement.includes('FROM v2.executions') ? [{ body: execution }]
        : statement.includes('FROM v2.leases') ? [{ state: lease.state, body: lease, launch_intent: attemptId, launch_started: true }]
          : deliveryRows;
      return Promise.resolve({ rows, rowCount: rows.length });
    } };
    return readReceipt({ ...settings, attempt }, manifest, pilotTarget, sql);
  };
  const receipt = await invoke();
  assert.partialDeepStrictEqual(receipt, { containerId, leaseId, leaseEpoch, preparedSha: sha, stop: 'verified_stopped', hostProcesses: 0 });
  await t.test('F-04 checklist delivers inventory and a standalone SQLite snapshot readable by receipt', async () => {
    const runtime = join(root, 'runtime');
    const receiptRoot = join(runtime, 'receipt');
    mkdirSync(runtime, { mode: 0o700 });
    const stage = () => spawnSync('sh', ['-c', 'id() { test "$1" = "-un" && printf "%s\\n" gogo-exec; }\n'
      + checklistShell('copy_regular()')], {
      encoding: 'utf8', env: { ...process.env, G5_INVENTORY_ROOT: inventory, G5_LEDGER_PATH: ledgerPath },
    });
    const linkedRecord = join(inventory, 'linked.json');
    symlinkSync(recordFile, linkedRecord);
    assert.equal(stage().status, 1);
    rmSync(linkedRecord);
    const staged = stage();
    assert.ifError(staged.error);
    assert.equal(staged.status, 0, staged.stderr);
    const staging = staged.stdout.trim();
    t.after(() => rmSync(staging, { recursive: true, force: true }));
    const env = { ...process.env, G5_RECEIPT_STAGING: staging, RECEIPT_ROOT: receiptRoot };
    const admin = spawnSync('sh', ['-c', 'chown() { test "$1:$2:$3" = "-RP:gogo-runtime:$G5_RECEIPT_STAGING"; }\n'
      + checklistShell('chown -RP')], { encoding: 'utf8', env });
    assert.ifError(admin.error);
    assert.equal(admin.status, 0, admin.stderr);
    const handoff = () => spawnSync('sh', ['-c', checklistShell('renameSync')], {
      encoding: 'utf8', env,
    });
    const run = handoff();
    assert.ifError(run.error);
    assert.equal(run.status, 0, run.stderr);
    for (const template of [commissionTemplate, doctorTemplate]) {
      const paths = template.dispatch.attempt;
      const local = (path: string) => path.replace('/Users/gogo-runtime/g5', runtime);
      const attempt = { ...settings.attempt, inventoryRoot: local(paths.inventoryRoot), ledgerPath: local(paths.ledgerPath) };
      assert.deepEqual(await invoke([delivery], undefined, attempt), receipt);
      assert.equal(statSync(attempt.inventoryRoot).mode & 0o777, 0o700);
      assert.equal(statSync(attempt.ledgerPath).mode & 0o777, 0o600);
    }
    assert.match(handoff().stderr, /Receipt destination already exists/u);
  });
  for (const bad of [{ ...delivery, lease_id: 'other' }, { ...delivery, lease_epoch: '99' },
    { ...delivery, evidence_digest: 'a'.repeat(64) }, { ...delivery, body: { ...delivery.body, intent: 'other' } }]) {
    await assert.rejects(invoke([bad]), /delivery_receipt_binding/u);
  }
  await assert.rejects(invoke([delivery], { ...run, sessionId: 'other' }), /delivery_receipt_binding/u);
  await assert.rejects(invoke([delivery, delivery]), /receipt_row_count/u);
  const ref = 'refs/heads/g5/' + action;
  const remote = { refSha: sha, pulls: [{ number: published.number, url: published.url, sha }],
    parents: [write.baseSha], content: settings.runId + '\n' };
  let writes = 0;
  const reconcile = (readback: typeof remote, completed = true) => reconcileAttempt(settings, manifest, pilotTarget, receipt,
    (target, branch, file, head, base) => {
      assert.deepEqual([target, branch, file, head, base], [pilotTarget, ref, write.file, sha, 'main']);
      return Promise.resolve(readback);
    }, 'fixture', work => work({ query: (statement, values) => {
      writes++;
      assert.match(statement, /v2\.attest_g5_readback/u);
      assert.deepEqual(values, [1, 'fixture', request, canonicalDigest(request), action,
        canonicalDigest(published), canonicalDigest({ target: pilotTarget, ref, file: write.file, baseRef: write.baseRef, remote }),
        manifest.approvalGrantPolicyVersion]);
      return Promise.resolve({ rows: [{ completed }], rowCount: 1 });
    } }));
  assert.deepEqual(await reconcile(remote), { ...receipt, ref });
  for (const mismatch of [{ ...remote, refSha: write.baseSha }, { ...remote, pulls: [...remote.pulls, ...remote.pulls] },
    { ...remote, parents: [write.baseSha, sha] }, { ...remote, content: 'foreign run' }]) {
    await assert.rejects(reconcile(mismatch), /remote_receipt_binding/u);
  }
  assert.equal(writes, 1, 'remote mismatch must not enter the writer transaction');
  await assert.rejects(reconcile(remote, false), /claim_completion_denied/u);
  writeFileSync(recordFile, JSON.stringify({ ...record, stop: { ...stop, recordedAt: '2026-12-01T00:01:00.000Z' } }));
  await assert.rejects(invoke(), /publish_receipt_binding/u);
});
