import { AttemptCancelled } from './attempt-cancellation.ts';
import type { attemptCancellation } from './attempt-cancellation.ts';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { canonicalDigest } from '../../contracts/digests.ts';
import { StopResultSchema } from '../../contracts/execution.ts';
import type { ExecutionWrite, StopResult } from '../../contracts/execution.ts';
import { dispatchResponse } from '../../persistence/effects.ts';
import { PolicyDenied } from '../../persistence/policy.ts';
import { scopeKey } from '../../persistence/postgres.ts';
import type { Sql } from '../../persistence/postgres.ts';
import type { ExecutionSuccess } from '../index.ts';
import { WorkflowProjectionLag } from '../policy.ts';
import type { SavedWorkManifest, SavedWorkStore, StoppedDenialReason } from './saved-work.ts';
import type { WorkspaceLeaseCoordinator } from './workspace-leases.ts';
import { worktreeGitLink } from './worktrees.ts';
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
const discarded = z.strictObject({ intent: z.string(), status: z.literal('discarded') });
const preparation = z.union([prepared, discarded]);

class PublishDenied extends Error {
  constructor(readonly reason: StoppedDenialReason) { super(reason); }
}

const finished = Object.freeze({ status: 'blocked', reason: 'execution_attempt_finished' } as const);

function commitSavedFile(root: string, write: ExecutionWrite, saved: SavedWorkManifest, stagingRoot: string): string {
  const [file] = saved.files;
  if (saved.headOid !== write.baseSha || saved.files.length !== 1 || file?.path !== write.file
      || saved.indexEntries.some(entry => entry.stage !== 0)) throw new PublishDenied('publish_diff_denied');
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
      throw new PublishDenied('publish_diff_denied');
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
      if (!row) return undefined;
      const value = preparation.parse(JSON.parse(String(row.prepared)));
      const markers = { pushDispatched: row.push_dispatched === 1,
        pullDispatched: row.pull_dispatched === 1, receipt: row.receipt === null ? undefined : receipt.parse(JSON.parse(String(row.receipt))) };
      return 'status' in value ? { ...markers, value, discarded: true as const } : { ...markers, value, discarded: false as const };
    });
  }

  hasAttempt(write: ExecutionWrite, target: PublishTarget): boolean {
    return this.#read(canonicalDigest({ repositoryId: target.repositoryId, key: write.key })) !== undefined;
  }

  async publish(input: {
    write: ExecutionWrite; target: PublishTarget; binding: WorkspaceBinding; attemptId: string;
    leases: Pick<WorkspaceLeaseCoordinator, 'withMutation' | 'recordStop'>; store: SavedWorkStore; assertApproval: (sql: Sql) => Promise<void>;
    runSql: <T>(work: (sql: Sql) => Promise<T>) => Promise<T>;
    cancellation?: ReturnType<typeof attemptCancellation>;
    stopped?: { root: string; receipt: StopResult; gitLink?: string; publishReady?: boolean };
  }): Promise<ExecutionSuccess | { status: 'blocked'; reason: string }
    | { status: 'denied'; reason: 'workspace_path_denied' } | undefined> {
    const { write, target, binding, attemptId, leases, store, assertApproval, runSql, stopped, cancellation } = input;
    const key = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
    const ref = 'refs/heads/g5/' + key;
    const base = write.baseRef.slice('refs/heads/'.length);
    const head = ref.slice('refs/heads/'.length);
    const intent = canonicalDigest({ write, target, binding, attemptId });
    const { path } = binding;
    const delivery = [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId, key, attemptId];
    const deliveryKey = '(scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)=($1,$2,$3,$4,$5,$6,$7)';
    const prior = this.#read(key);
    if (!prior && !stopped) {
      const disposition = cancellation && await runSql(cancellation.readDisposition);
      return disposition === 'publish_recovery_required'
        ? { status: 'blocked', reason: 'publish_recovery_required' } : undefined;
    }
    if (prior && prior.value.intent !== intent) throw new Error('publish_key_conflict');
    if (prior?.discarded) return finished;

    const finishDenial = async (stop: StopResult, reason: StoppedDenialReason, preparedAbsent = false) => {
      await leases.recordStop(binding, stop, () => {
        // This runs under the same lease fence as preparation and dispatch.
        if (!preparedAbsent && this.#read(key)) throw new Error('publish_recovery_required');
        return store.recordExecutionDenial(binding, attemptId, stop, reason).evidenceRef;
      });
      const denial = store.readDiffDenial(binding, attemptId);
      if (!denial || denial.reason !== reason) throw new Error('execution_denial_missing');
      store.assertEvidence(binding, denial.evidenceRef, stop);
      return reason === 'workspace_path_denied'
        ? { status: 'denied' as const, reason }
        : { status: 'blocked' as const, reason };
    };
    const readAttempt = async (sql: Sql, sha: string) => {
      const { rows: [row] } = await sql.query(`SELECT body, lease_id, lease_epoch::text FROM v2.delivery_attempts WHERE ${deliveryKey}`, delivery);
      if (!row) return false;
      if (row.lease_id !== binding.leaseId || Number(row.lease_epoch) !== binding.leaseEpoch
          || canonicalDigest(row.body) !== canonicalDigest({ version: 1, kind: 'g5_publish', intent, sha })) {
        throw new Error('publish_key_conflict');
      }
      return true;
    };
    const fence = { lockGoal: cancellation?.lockGoal ?? ((sql: Sql) =>
      sql.query('SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR SHARE', delivery.slice(0, 2))) };
    const appendReceipt = async (sql: Sql, status: 'confirmed' | 'absent', digest: string) => {
      await sql.query(`INSERT INTO v2.effect_receipts
        (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_id,evidence_revision,evidence_digest)
        SELECT $1::text,$2::v2.id,$3::v2.id,$4::v2.id,$5::v2.id,$6::v2.id,$7::v2.id,
          COALESCE(MAX(sequence),0)+1,$9::text,$7::v2.id,1,$8::v2.digest
        FROM v2.effect_receipts WHERE ${deliveryKey}
        HAVING count(*) FILTER (WHERE status IN ('confirmed','absent'))=0
        ON CONFLICT DO NOTHING`, [...delivery, digest, status]);
      const { rows } = await sql.query(`SELECT evidence_digest FROM v2.effect_receipts
        WHERE ${deliveryKey} AND status=$8`, [...delivery, status]);
      if (rows.length !== 1 || rows[0]?.evidence_digest !== digest) throw new Error('publish_readback_conflict');
    };
    const releaseStopped = async (current: z.infer<typeof prepared>) => {
      const saved = store.read(binding, attemptId);
      await leases.recordStop(binding, current.stop, saved.evidenceRef);
    };
    const saveReceipt = async (result: ExecutionSuccess, current: z.infer<typeof prepared>, durable: boolean) => {
      const validated = receipt.parse(result);
      if (durable) await runSql(sql => appendReceipt(sql, 'confirmed', canonicalDigest(validated)));
      this.#ledger(db => db.prepare('UPDATE g5_publish SET receipt=? WHERE key=?').run(JSON.stringify(validated), key));
      await releaseStopped(current);
      return validated;
    };

    const observe = async (remote: PublishRemote, sha: string) => {
      const actual = await remote.readRef(ref);
      const pulls = await remote.findPulls(head, base);
      if ((actual !== null && actual !== sha) || pulls.length > 1 || pulls.some(pull => pull.sha !== sha)
          || (pulls.length > 0 && actual !== sha)) throw new Error('publish_readback_conflict');
      const pull = pulls[0];
      return { actual, result: pull && { status: 'published' as const, ...pull } };
    };
    const assertNotCancelled = async (sql: Sql) => {
      if (await cancellation?.blocksMutation(sql)) throw new AttemptCancelled();
    };
    // Commit the write-ahead marker on a second connection while the mutation transaction
    // holds the Goal and lease. A failed remote call can roll back that transaction.
    const markDispatch = () => runSql(sql => sql.query(`INSERT INTO v2.g5_publish_dispatches
      (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id) VALUES ($1,$2,$3,$4,$5,$6,$7)
      ON CONFLICT DO NOTHING`, delivery));
    const finishCancellation = async () => {
      const latest = this.#read(key);
      if (latest && latest.value.intent !== intent) throw new Error('publish_key_conflict');
      const disposition = cancellation && await runSql(cancellation.readDisposition);
      if (disposition === 'publish_recovery_required' && (!latest || latest.discarded)) {
        return { status: 'blocked' as const, reason: 'publish_recovery_required' };
      }
      if (latest && !latest.discarded) {
        const durable = await runSql(sql => readAttempt(sql, latest.value.sha));
        if (latest.pushDispatched || latest.pullDispatched || latest.receipt || disposition === 'publish_recovery_required') {
          const { result } = await observe(await this.connect(target), latest.value.sha);
          if (!result) return { status: 'blocked' as const, reason: 'publish_recovery_required' };
          return saveReceipt(result, latest.value, durable);
        }
        if (durable) await runSql(sql => appendReceipt(sql, 'absent',
          canonicalDigest({ intent, sha: latest.value.sha, dispatched: false })));
      }
      const stop = stopped?.receipt ?? (latest && !latest.discarded ? latest.value.stop : undefined);
      if (stop?.outcome === 'verified_stopped') {
        await leases.recordStop(binding, stop, () => {
          if (stopped?.gitLink !== undefined) {
            let observed: string | undefined;
            try { observed = worktreeGitLink(stopped.root); } catch { /* An unreadable link cannot prove identity. */ }
            if (observed !== stopped.gitLink) {
              return store.recordExecutionDenial(binding, attemptId, stop, 'worktree_identity_changed').evidenceRef;
            }
          }
          return store.captureForExecution(binding, attemptId, stop).evidenceRef;
        });
      }
      return { status: 'blocked' as const, reason: 'execution_attempt_cancelled' };
    };
    if (cancellation && await runSql(cancellation.blocksMutation)) return finishCancellation();
    const lockInactiveLease = (sql: Sql) => sql.query(`SELECT 1 FROM v2.leases
      WHERE (scope_id,lease_id,epoch)=($1,$2,$3) AND (state='released' OR expires_at <= clock_timestamp()) FOR UPDATE`,
    [delivery[0], binding.leaseId, binding.leaseEpoch]);
    const denyPrepared = async (current: z.infer<typeof prepared>, reason: 'approval_required' | 'publish_base_changed',
      branchPresent = false) => {
      await runSql(async sql => {
        const lock = await sql.query(`SELECT 1 FROM v2.leases WHERE (scope_id,lease_id,epoch)=($1,$2,$3) FOR UPDATE`,
          [delivery[0], binding.leaseId, binding.leaseEpoch]);
        const latest = this.#read(key);
        if (!lock.rowCount || !latest || latest.discarded || latest.value.intent !== intent
            || latest.value.sha !== current.sha || (!branchPresent && latest.pushDispatched) || latest.pullDispatched || latest.receipt) {
          throw new Error('publish_recovery_required');
        }
        const denial = store.recordExecutionDenial(binding, attemptId, current.stop, reason,
          branchPresent ? 'branch_present' : 'no_dispatch');
        if (!branchPresent && await readAttempt(sql, current.sha)) await appendReceipt(sql, 'absent', denial.evidenceRef.digest);
        // A confirmed branch without a PR is still a remote effect. Lease release fences that delivery as unknown.
      });
      return finishDenial(current.stop, reason, true);
    };
    const existingDenial = () => {
      const saved = store.readDiffDenial(binding, attemptId);
      if (!saved) return;
      const existing = this.#read(key);
      const current = existing && !existing.discarded ? existing.value : undefined;
      const stop = current?.stop ?? stopped?.receipt;
      if (!stop) throw new Error('publish_stop_required');
      store.assertEvidence(binding, saved.evidenceRef, stop);
      if (current && (saved.reason === 'approval_required' || saved.reason === 'publish_base_changed')) {
        return denyPrepared(current, saved.reason, saved.publishObservation === 'branch_present');
      }
      return finishDenial(stop, saved.reason, !!current);
    };
    const denial = existingDenial();
    if (denial) return denial;

    let durable = prior ? await runSql(sql => readAttempt(sql, prior.value.sha)) : false;
    let connected: PublishRemote | undefined;
    if (prior && !durable && !prior.pushDispatched && !prior.pullDispatched && !prior.receipt) {
      const recovery = await runSql(async sql => {
        if (!(await lockInactiveLease(sql)).rowCount) return;
        const latest = this.#read(key);
        if (!latest || latest.value.intent !== intent) throw new Error('publish_key_conflict');
        if (latest.discarded) return 'finished';
        // Preparation and dispatch both hold the lease fence. Recheck after any concurrent transaction ends.
        if (await readAttempt(sql, latest.value.sha)) return 'durable';
        if (latest.pushDispatched || latest.pullDispatched || latest.receipt) return;
        const { actual } = await observe(await this.connect(target), latest.value.sha);
        if (actual !== null) throw new Error('publish_readback_conflict');
        return 'absent';
      });
      if (recovery === 'finished') return finished;
      if (recovery === 'absent') {
        // Keep the stop evidence replayable until the release commits. The tombstone carries only the intent.
        await finishDenial(prior.value.stop, 'execution_attempt_finished', true);
        const value = discarded.parse({ intent, status: 'discarded' });
        this.#ledger(db => db.prepare('UPDATE g5_publish SET prepared=? WHERE key=?').run(JSON.stringify(value), key));
        return finished;
      }
      durable = recovery === 'durable';
    }
    // Read back durable deliveries before the mutation fence. Older callers only have SQLite dispatch evidence.
    if (prior && (durable || prior.pullDispatched || prior.receipt)) {
      connected = await this.connect(target);
      const { actual, result } = await observe(connected, prior.value.sha);
      if (prior.receipt && (!result || canonicalDigest(result) !== canonicalDigest(prior.receipt))) {
        throw new Error('publish_readback_missing');
      }
      if (result) return saveReceipt(result, prior.value, durable);
      if (durable && actual === null && !prior.pushDispatched && !prior.pullDispatched) {
        const absent = await runSql(async sql => {
          // Wait for any in-flight mutation before checking its write-ahead dispatch markers.
          const fenced = await lockInactiveLease(sql);
          if (!fenced.rowCount) return false;
          const latest = this.#read(key);
          if (!latest || latest.discarded || latest.value.intent !== intent || latest.pushDispatched
              || latest.pullDispatched || latest.receipt) return false;
          await appendReceipt(sql, 'absent', canonicalDigest({ intent, sha: prior.value.sha, dispatched: false }));
          return true;
        });
        if (absent) {
          return finishDenial(prior.value.stop, 'execution_attempt_finished', true);
        }
      }
    }

    let current: z.infer<typeof prepared>;
    try {
      current = prior && durable ? prior.value : await leases.withMutation(binding, async (_guard, sql) => {
        await assertNotCancelled(sql);
        if (store.readDiffDenial(binding, attemptId)) throw new Error('publish_recovery_required');
        const existing = this.#read(key);
        if (existing?.discarded || existing && existing.value.intent !== intent) throw new Error('publish_key_conflict');
        let work = existing?.value;
        if (!work && stopped) {
          const { receipt, root, gitLink, publishReady } = stopped;
          if (receipt.outcome !== 'verified_stopped' || receipt.identity.attemptId !== attemptId
              || receipt.observation.hostProcesses !== 0) throw new Error('publish_stop_required');
          if (gitLink !== undefined) {
            let observed: string | undefined;
            try { observed = worktreeGitLink(root); } catch { /* An unreadable link cannot prove identity. */ }
            if (gitLink !== observed) throw new PublishDenied('worktree_identity_changed');
          }
          const saved = store.captureForExecution(binding, attemptId, receipt);
          if ('status' in saved) throw new PublishDenied(saved.reason);
          if (publishReady === false || receipt.observation.exitCode !== 0) throw new PublishDenied('execution_failed');
          await assertApproval(sql);
          work = prepared.parse({ intent, root, stop: receipt, sha: commitSavedFile(root, write, saved, dirname(this.ledgerPath)) });
          this.#ledger(db => db.prepare('INSERT INTO g5_publish(key,prepared) VALUES (?,?)').run(key, JSON.stringify(work)));
        } else if (work && !await readAttempt(sql, work.sha)) {
          await assertApproval(sql);
        } else if (work) {
          return work;
        }
        if (!work) throw new Error('publish_key_conflict');
        const body = { version: 1, kind: 'g5_publish', intent, sha: work.sha };
        await sql.query(`INSERT INTO v2.action_intents(scope_id,goal_id,plan_id,task_id,run_id,action_id,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...delivery.slice(0, 6), { ...body, path, logicalActionId: key, state: 'recorded' }]);
        await sql.query(`INSERT INTO v2.delivery_attempts
          (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,body,lease_id,lease_epoch,g5_publish_fenced)
          VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10,$11)`, [...delivery, body, binding.leaseId, binding.leaseEpoch, Boolean(cancellation)]);
        return work;
      }, undefined, fence);
    } catch (error) {
      if (error instanceof AttemptCancelled) return finishCancellation();
      // A verified stop can close an expired lease even when its mutation fence never opened.
      const replay = existingDenial();
      if (replay) return replay;
      if (error instanceof WorkflowProjectionLag) return { status: 'blocked', reason: error.message };
      const latest = this.#read(key);
      if (error instanceof PolicyDenied && latest && !latest.discarded && !latest.pushDispatched
          && !latest.pullDispatched && !latest.receipt) return denyPrepared(latest.value, 'approval_required');
      if (!stopped || latest) throw error;
      if (error instanceof PublishDenied) return finishDenial(stopped.receipt, error.reason);
      if (error instanceof PolicyDenied) return finishDenial(stopped.receipt, 'approval_required');
      if (error instanceof Error && error.message === 'lease_expired') return finishDenial(stopped.receipt, 'lease_expired');
      if (error instanceof Error && error.message === 'workspace_mount_changed') {
        return finishDenial(stopped.receipt, 'worktree_identity_changed');
      }
      throw error;
    }
    let completed: ExecutionSuccess;
    let branchPresent = false;
    try {
      completed = await leases.withMutation(binding, async (guard, sql) => {
        await assertNotCancelled(sql);
        if (store.readDiffDenial(binding, attemptId)) throw new Error('publish_recovery_required');
        const saved = store.read(binding, attemptId);
        store.assertEvidence(binding, saved.evidenceRef, current.stop);
        const { sha, root } = current;
        const remote = connected ?? await this.connect(target);
        let observation = await observe(remote, sha);
        const assertBase = async () => {
          if (await remote.readRef(write.baseRef) !== write.baseSha) throw new PublishDenied('publish_base_changed');
        };
        if (!observation.actual) {
          if (this.#read(key)?.pushDispatched) throw new Error('publish_push_unconfirmed');
          await assertBase();
          await assertApproval(sql);
          await guard.assertHeld();
          if (cancellation) {
            await markDispatch();
            await assertApproval(sql);
            await guard.assertHeld();
          }
          this.#ledger(db => db.prepare('UPDATE g5_publish SET push_dispatched=1 WHERE key=?').run(key));
          await dispatchResponse(() => remote.push(root, ref, null, sha));
          observation = await observe(remote, sha);
          if (!observation.actual) throw new Error('publish_push_unconfirmed');
        }
        if (!observation.result) {
          branchPresent = observation.actual === sha;
          if (this.#read(key)?.pullDispatched) throw new Error('publish_pr_unconfirmed');
          await assertBase();
          if (await remote.readRef(ref) !== sha) throw new Error('publish_readback_conflict');
          await assertApproval(sql);
          await guard.assertHeld();
          if (cancellation) {
            await markDispatch();
            await assertApproval(sql);
            await guard.assertHeld();
          }
          this.#ledger(db => db.prepare('UPDATE g5_publish SET pull_dispatched=1 WHERE key=?').run(key));
          await dispatchResponse(() => remote.createPull(head, base));
          observation = await observe(remote, sha);
        }
        if (!observation.result) throw new Error('publish_pr_unconfirmed');
        return observation.result;
      }, undefined, fence);
    } catch (error) {
      if (error instanceof AttemptCancelled) return finishCancellation();
      const replay = existingDenial();
      if (replay) return replay;
      if (error instanceof WorkflowProjectionLag) return { status: 'blocked', reason: error.message };
      const reason = error instanceof PolicyDenied ? 'approval_required'
        : error instanceof PublishDenied && error.reason === 'publish_base_changed' ? error.reason : undefined;
      const latest = this.#read(key);
      if (reason && latest && (branchPresent || !latest.pushDispatched) && !latest.pullDispatched && !latest.receipt) {
        return denyPrepared(current, reason, branchPresent);
      }
      throw error;
    }
    return saveReceipt(completed, current, true);
  }
}
