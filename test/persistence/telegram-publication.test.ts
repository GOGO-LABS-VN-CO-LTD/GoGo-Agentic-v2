import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { canonicalDigest } from '../../src/contracts/digests.ts';
import { publishDeliveryKey } from '../../src/contracts/execution.ts';
import { readLedgerPublication } from '../../src/entry/telegram.ts';

const actionId = canonicalDigest({ fixture: 'telegram-publication-action' });
const attemptId = 'telegram-publication-attempt';
const intent = canonicalDigest({ fixture: 'telegram-publication-intent' });
const sha = 'a'.repeat(40);
const receipt = { status: 'published', number: 272, url: 'https://github.com/fixture/sandbox/pull/272', sha };

function ledger(t: { after(work: () => void): void }, row: { receipt?: unknown; pullDispatched?: boolean } | undefined, conflict = false) {
  const directory = mkdtempSync(join(tmpdir(), 'telegram-publication-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const path = join(directory, 'publish.sqlite');
  const db = new DatabaseSync(path);
  try {
    // Same DDL as SandboxPublisher writes.
    db.exec(`CREATE TABLE g5_publish (key TEXT PRIMARY KEY, prepared TEXT NOT NULL, receipt TEXT,
      push_dispatched INTEGER NOT NULL DEFAULT 0, pull_dispatched INTEGER NOT NULL DEFAULT 0)`);
    if (row) {
      db.prepare('INSERT INTO g5_publish VALUES (?,?,?,1,?)').run(publishDeliveryKey(actionId, attemptId),
        JSON.stringify({ intent, sha }), row.receipt === undefined ? null : JSON.stringify(row.receipt), row.pullDispatched ? 1 : 0);
    }
    if (conflict) {
      db.exec('CREATE TABLE IF NOT EXISTS g5_publish_conflicts (action_id TEXT PRIMARY KEY, evidence_digest TEXT NOT NULL)');
      db.prepare('INSERT INTO g5_publish_conflicts VALUES (?, ?) ON CONFLICT DO NOTHING')
        .run(actionId, canonicalDigest({ intent, sha, actual: 'b'.repeat(40) }));
    }
  } finally {
    db.close();
  }
  return path;
}
const read = (path: string) => readLedgerPublication(path, actionId, attemptId, intent);

void test('#272 F-04 a publish readback conflict voids the stored receipt for /status', t => {
  assert.ok(JSON.stringify(read(ledger(t, { receipt }))).includes(sha), 'fixture receipt must be readable without a conflict');
  const conflicted = read(ledger(t, { receipt }, true));
  assert.ok(!JSON.stringify(conflicted ?? null).includes(sha), 'conflicted action still exposed its receipt head');
  assert.deepEqual(conflicted, { conflict: true });
  assert.deepEqual(read(ledger(t, { pullDispatched: true }, true)), { conflict: true });
});

void test('#272 F-05 only a dispatched delivery without a local receipt may use the adopted receipt', t => {
  assert.deepEqual(read(ledger(t, { receipt })), { conflict: false, receipt });
  assert.deepEqual(read(ledger(t, { pullDispatched: true })), { conflict: false, dispatchedSha: sha });
  assert.deepEqual(read(ledger(t, undefined)), { conflict: false });
  assert.deepEqual(readLedgerPublication(ledger(t, { pullDispatched: true }), actionId, attemptId, canonicalDigest({ other: 'intent' })),
    { conflict: false });
  assert.equal(read(join(tmpdir(), 'telegram-publication-missing.sqlite')), undefined);
});
