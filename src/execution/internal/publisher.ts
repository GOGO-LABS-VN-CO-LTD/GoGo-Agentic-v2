import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import { StopResultSchema } from '../../contracts/execution.ts';
import type { ExecutionWrite, StopResult } from '../../contracts/execution.ts';
import { dispatchResponse } from '../../persistence/effects.ts';
import { scopeKey } from '../../persistence/postgres.ts';
import type { Sql } from '../../persistence/postgres.ts';
import type { ExecutionSuccess } from '../index.ts';
import type { SavedWorkManifest, SavedWorkStore } from './saved-work.ts';
import type { WorkspaceLeaseCoordinator } from './workspace-leases.ts';
import type { WorkspaceBinding } from './worktrees.ts';

export type PublishTarget = Readonly<{ repositoryId: number; installationId: number; owner: string; repo: string }>;
export type Pull = { number: number; url: string; sha: string };
export interface PublishRemote {
  readRef(ref: string): Promise<string | null>;
  findPulls(head: string, base: string): Promise<Pull[]>;
  push(root: string, ref: string, expectedOld: null, sha: string): Promise<void>;
  createPull(head: string, base: string): Promise<void>;
}
export type PublishConnection = (target: PublishTarget) => Promise<PublishRemote>;

const receipt = z.strictObject({ status: z.literal('published'), number: z.int().positive(), url: z.url(),
  sha: z.string().regex(/^[a-f0-9]{40}$/u) });
const prepared = z.strictObject({ intent: z.string(), sha: z.string().regex(/^[a-f0-9]{40}$/u),
  stop: StopResultSchema, root: z.string() });

function commitSavedFile(root: string, write: ExecutionWrite, saved: SavedWorkManifest, stagingRoot: string): string {
  const [file] = saved.files;
  if (saved.headOid !== write.baseSha || saved.files.length !== 1 || file?.path !== write.file
      || saved.indexEntries.some(entry => entry.stage !== 0)) throw new Error('publish_diff_denied');
  const directory = mkdtempSync(join(stagingRoot, '.g5-index-'));
  const env = { PATH: '/usr/bin:/bin', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_INDEX_FILE: join(directory, 'index'), GIT_AUTHOR_NAME: 'GoGo Execution', GIT_COMMITTER_NAME: 'GoGo Execution',
    GIT_AUTHOR_EMAIL: 'execution@users.noreply.github.com', GIT_COMMITTER_EMAIL: 'execution@users.noreply.github.com',
    GIT_AUTHOR_DATE: saved.stop.recordedAt, GIT_COMMITTER_DATE: saved.stop.recordedAt, GIT_NO_REPLACE_OBJECTS: '1' };
  const git = (args: string[], input?: Buffer) => execFileSync('git',
    ['-C', root, '-c', 'core.hooksPath=/dev/null', ...args], { env, input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
  try {
    git(['read-tree', write.baseSha]);
    if (file.bytes === null) git(['update-index', '--force-remove', '--', file.path]);
    else {
      const blob = git(['hash-object', '-w', '--stdin'], Buffer.from(file.bytes, 'base64')).trim();
      git(['update-index', '--add', '--cacheinfo', `${file.mode},${blob},${file.path}`]);
    }
    const tree = git(['write-tree']).trim();
    if (git(['diff-tree', '--name-only', '--no-renames', '-r', '-z', write.baseSha, tree]) !== file.path + '\0') {
      throw new Error('publish_diff_denied');
    }
    return git(['commit-tree', tree, '-p', write.baseSha, '-m', `Implement approved change (${write.key})`]).trim();
  } finally { rmSync(directory, { recursive: true, force: true }); }
}

export class SandboxPublisher {
  constructor(private readonly ledgerPath: string, private readonly connect: PublishConnection) {}

  #ledger<T>(work: (db: DatabaseSync) => T): T {
    const db = new DatabaseSync(this.ledgerPath);
    try {
      db.exec(`PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS g5_publish (key TEXT PRIMARY KEY, prepared TEXT NOT NULL, receipt TEXT, push_dispatched INTEGER NOT NULL DEFAULT 0, pull_dispatched INTEGER NOT NULL DEFAULT 0)`);
      return work(db);
    } finally { db.close(); }
  }

  #read(key: string) {
    if (!existsSync(this.ledgerPath)) return undefined;
    return this.#ledger(db => {
      const row = db.prepare('SELECT prepared, receipt, push_dispatched, pull_dispatched FROM g5_publish WHERE key=?').get(key);
      return row && { value: prepared.parse(JSON.parse(String(row.prepared))), pushDispatched: row.push_dispatched === 1,
        pullDispatched: row.pull_dispatched === 1, receipt: row.receipt === null ? undefined : receipt.parse(JSON.parse(String(row.receipt))) };
    });
  }

  hasAttempt(write: ExecutionWrite, target: PublishTarget): boolean {
    return this.#read(canonicalDigest({ repositoryId: target.repositoryId, key: write.key })) !== undefined;
  }

  async publish(input: {
    write: ExecutionWrite; target: PublishTarget; binding: WorkspaceBinding; attemptId: string;
    leases: WorkspaceLeaseCoordinator; store: SavedWorkStore; assertApproval: (sql: Sql) => Promise<void>;
    stopped?: { root: string; receipt: StopResult };
  }): Promise<ExecutionSuccess | undefined> {
    const { write, target, binding, attemptId, leases, store, assertApproval, stopped } = input;
    const key = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
    const ref = 'refs/heads/g5/' + key;
    const base = write.baseRef.slice('refs/heads/'.length);
    const head = ref.slice('refs/heads/'.length);
    const intent = canonicalDigest({ write, target, binding, attemptId });
    const prior = this.#read(key);

    const observe = async (remote: PublishRemote, sha: string) => {
      const actual = await remote.readRef(ref);
      const pulls = await remote.findPulls(head, base);
      if ((actual !== null && actual !== sha) || pulls.length > 1 || pulls.some(pull => pull.sha !== sha)
          || (pulls.length > 0 && actual !== sha)) throw new Error('publish_readback_conflict');
      const pull = pulls[0];
      return { actual, result: pull && { status: 'published' as const, ...pull } };
    };
    if (prior?.value.intent !== undefined && prior.value.intent !== intent) throw new Error('publish_key_conflict');
    if (prior?.receipt) {
      const { result } = await observe(await this.connect(target), prior.value.sha);
      if (!result || canonicalDigest(result) !== canonicalDigest(prior.receipt)) throw new Error('publish_readback_missing');
      // Recover a crash between durable confirmation and lease release.
      const saved = store.read(binding, attemptId);
      await leases.recordStop(binding, prior.value.stop, saved.evidenceRef);
      return result;
    }
    if (!prior && !stopped) return undefined;

    const completed = await leases.withMutation(binding, async (guard, sql) => {
      let current = this.#read(key)?.value;
      if (!current && stopped) {
        const { receipt, root } = stopped;
        if (receipt.outcome !== 'verified_stopped' || receipt.identity.attemptId !== attemptId
            || receipt.observation.exitCode !== 0 || receipt.observation.hostProcesses !== 0) throw new Error('publish_stop_required');
        const saved = store.read(binding, attemptId);
        store.assertEvidence(binding, saved.evidenceRef, receipt);
        current = prepared.parse({ intent, root, stop: receipt, sha: commitSavedFile(root, write, saved, dirname(this.ledgerPath)) });
        this.#ledger(db => db.prepare('INSERT INTO g5_publish(key,prepared) VALUES (?,?)').run(key, JSON.stringify(current)));
      }
      if (!current || current.intent !== intent) throw new Error('publish_key_conflict');
      const saved = store.read(binding, attemptId);
      store.assertEvidence(binding, saved.evidenceRef, current.stop);
      const { sha, root } = current;
      const remote = await this.connect(target);
      let observation = await observe(remote, sha);
      const assertBase = async () => {
        if (await remote.readRef(write.baseRef) !== write.baseSha) throw new Error('publish_base_changed');
      };
      if (!observation.actual) {
        if (this.#read(key)?.pushDispatched) throw new Error('publish_push_unconfirmed');
        await assertBase();
        await assertApproval(sql);
        await guard.assertHeld();
        this.#ledger(db => db.prepare('UPDATE g5_publish SET push_dispatched=1 WHERE key=?').run(key));
        await dispatchResponse(() => remote.push(root, ref, null, sha));
        observation = await observe(remote, sha);
        if (!observation.actual) throw new Error('publish_push_unconfirmed');
      }
      if (!observation.result) {
        if (this.#read(key)?.pullDispatched) throw new Error('publish_pr_unconfirmed');
        await assertBase();
        if (await remote.readRef(ref) !== sha) throw new Error('publish_readback_conflict');
        await assertApproval(sql);
        await guard.assertHeld();
        this.#ledger(db => db.prepare('UPDATE g5_publish SET pull_dispatched=1 WHERE key=?').run(key));
        await dispatchResponse(() => remote.createPull(head, base));
        observation = await observe(remote, sha);
      }
      if (!observation.result) throw new Error('publish_pr_unconfirmed');
      this.#ledger(db => db.prepare('UPDATE g5_publish SET receipt=? WHERE key=?').run(JSON.stringify(receipt.parse(observation.result)), key));
      return { result: observation.result, stop: current.stop, evidence: saved.evidenceRef };
    }, undefined, { lockGoal: sql => sql.query('SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR SHARE',
      [scopeKey(binding.path.scope), binding.path.goalId]) });
    await leases.recordStop(binding, completed.stop, completed.evidence);
    return completed.result;
  }
}
