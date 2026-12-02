import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { stopEvidence } from '../../src/contracts/execution.ts';
import { scopeKey } from '../../src/persistence/postgres.ts';
import { productB } from '../contracts/fixtures.ts';
import { bootId, image } from './fake-daemon.ts';
import { executionRequest } from './fixtures.ts';

void test('G5 runbook recovers a scoped receipt and rejects conflicting delivery or stop evidence', t => {
  const root = mkdtempSync(join(tmpdir(), 'g5-receipt-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const inventory = join(root, 'inventory');
  mkdirSync(inventory);
  const sha = 'a'.repeat(40);
  const repositoryId = 1476144936;
  const write = { key: 'write-fixture', baseSha: 'b'.repeat(40), baseRef: 'refs/heads/main', file: 'g5-proof.txt' };
  const request = executionRequest({ write });
  const { path, attemptId, invocationId, sessionId, leaseId, leaseEpoch } = request;
  const requestFile = join(root, 'request.json');
  writeFileSync(requestFile, JSON.stringify(request));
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
  writeFileSync(recordFile, JSON.stringify(record));
  const otherNonce = randomUUID();
  const otherPath = { ...path, scope: productB };
  const otherIdentity = { ...identity, path: otherPath, slotNonce: otherNonce };
  const otherObservation = { ...observation, slotNonce: otherNonce };
  writeFileSync(join(inventory, otherNonce + '.json'), JSON.stringify({ ...record, path: otherPath, slotNonce: otherNonce,
    tenant: canonicalDigest(productB), containerName: `g5-${otherNonce}`, identity: otherIdentity,
    stop: { ...stop, identity: otherIdentity, observation: otherObservation, evidence: stopEvidence(otherObservation) } }));
  const intent = 'd'.repeat(64);
  const ledger = join(root, 'publish.sqlite');
  const db = new DatabaseSync(ledger);
  db.exec('CREATE TABLE g5_publish (key TEXT PRIMARY KEY, prepared TEXT NOT NULL, receipt TEXT NOT NULL)');
  const action = canonicalDigest({ repositoryId, key: write.key });
  db.prepare('INSERT INTO g5_publish VALUES (?, ?, ?)').run(action, JSON.stringify({ intent, sha, stop, root }),
    JSON.stringify({ status: 'published', number: 7, url: 'https://example.test/7', sha }));
  db.close();
  const runbook = readFileSync('docs/g5-host-runbook.md', 'utf8');
  const script = runbook.match(/local-receipt\.json" <<'JS'\n([\s\S]*?)\nJS/u)?.[1];
  assert.ok(script);
  writeFileSync(join(root, 'psql'), `#!/bin/sh
case " $* " in *" scope=$FIXTURE_SCOPE "*) ;; *) exit 1;; esac
case " $* " in *" action=$FIXTURE_ACTION "*) ;; *) exit 1;; esac
cat >/dev/null
printf '%s\\n' "$FIXTURE_DELIVERY"
`, { mode: 0o700 });
  const delivery = { leaseId, leaseEpoch: String(leaseEpoch), sessionId, invocationId,
    body: { version: 1, kind: 'g5_publish', intent, sha } };
  const invoke = (row = delivery) => spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-', requestFile],
    { input: script, encoding: 'utf8', env: { ...process.env, G5_INVENTORY_ROOT: inventory, G5_LEDGER_PATH: ledger,
      G5_GITHUB_REPOSITORY_ID: String(repositoryId), G5_RECEIPT_PGSERVICE: 'fixture', PATH: root + ':' + process.env.PATH,
      FIXTURE_DELIVERY: JSON.stringify(row), FIXTURE_SCOPE: scopeKey(path.scope), FIXTURE_ACTION: action } });
  const result = invoke();
  assert.equal(result.status, 0, result.stderr);
  const receipt = JSON.parse(result.stdout) as { containerId: string; leaseId: string; leaseEpoch: number; preparedSha: string };
  assert.deepEqual([receipt.containerId, receipt.leaseId, receipt.leaseEpoch, receipt.preparedSha], [containerId, leaseId, leaseEpoch, sha]);
  for (const bad of [{ ...delivery, leaseId: 'other' }, { ...delivery, leaseEpoch: '99' },
    { ...delivery, sessionId: 'other' }, { ...delivery, body: { ...delivery.body, intent: 'other' } }]) {
    assert.match(invoke(bad).stderr, /delivery_receipt_mismatch/u);
  }
  writeFileSync(recordFile, JSON.stringify({ ...record, stop: { ...stop, recordedAt: '2026-12-01T00:01:00.000Z' } }));
  assert.match(invoke().stderr, /stop_receipt_mismatch/u);
});
