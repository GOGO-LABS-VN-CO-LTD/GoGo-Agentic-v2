import { AttemptCancelled } from './attempt-cancellation.ts';
import type { attemptCancellation } from './attempt-cancellation.ts';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { dirname, join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { digest } from '../../contracts/scope.ts';
import { canonicalDigest } from '../../contracts/digests.ts';
import { sandboxPublishArguments, StopResultSchema } from '../../contracts/execution.ts';
import type { ExecutionRequest, ExecutionWrite, StopResult } from '../../contracts/execution.ts';
import { dispatchResponse } from '../../persistence/effects.ts';
import { g5PublishVerified } from '../../persistence/g5-verification.ts';
import { PolicyDenied } from '../../persistence/policy.ts';
import { scopeKey } from '../../persistence/postgres.ts';
import type { Sql } from '../../persistence/postgres.ts';
import type { ExecutionSuccess } from '../index.ts';
import { WorkflowProjectionLag } from '../policy.ts';
import { githubPublishDeadline } from './github-publish.ts';
import type { BuilderDiagnostic } from './inventory.ts';
import type { MutationGuard, SavedWorkManifest, SavedWorkStore, StoppedDenialReason } from './saved-work.ts';
import type { WorkspaceLeaseCoordinator } from './workspace-leases.ts';
import { worktreeGitLink } from './worktrees.ts';
import type { WorkspaceBinding } from './worktrees.ts';
import { publishQuarantined } from './publish-quarantine.ts';
import { publishProofConflict } from './entry-diagnostic.ts';
import { readPublisherLegacyObservation } from './legacy-publish-absence.ts';
import { withPublishLedgerWrite } from './publish-ledger-lifecycle.ts';

export type PublishTarget = Readonly<{ repositoryId: number; installationId: number; owner: string; repo: string }>;
export type Pull = { number: number; url: string; sha: string };
export interface PublishRemote {
  readRef(ref: string): Promise<string | null>;
  findPulls(head: string, base: string): Promise<Pull[]>;
  push(root: string, ref: string, expectedOld: null, sha: string): Promise<void>;
  createPull(head: string, base: string): Promise<void>;
}
export type PublishConnection = (target: PublishTarget) => Promise<PublishRemote>;

export const PublishReceiptSchema = z.strictObject({ status: z.literal('published'), number: z.int().positive(), url: z.url(),
  sha: z.string().regex(/^[a-f0-9]{40}$/u) });
export const PreparedPublishSchema = z.strictObject({ intent: z.string(), sha: z.string().regex(/^[a-f0-9]{40}$/u),
  stop: StopResultSchema, root: z.string(), branchObserved: z.literal(true).optional(),
  stopProof: z.strictObject({ digest, attestation: digest }).optional() });
export const DiscardedPublishSchema = z.strictObject({ intent: z.string(), status: z.literal('discarded') });
const preparation = z.union([PreparedPublishSchema, DiscardedPublishSchema]);

export function publishDeliveryKey(action: string, attemptId: string) {
  return canonicalDigest({ action, attemptId });
}

export function hasLocalPublishConflict(db: DatabaseSync, actionId: string): boolean {
  // Older ledgers only have g5_publish. The control reader opens them read-only.
  return !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='g5_publish_conflicts'").get()
    && !!db.prepare('SELECT 1 FROM g5_publish_conflicts WHERE action_id=?').get(actionId);
}

export { publishQuarantined } from './publish-quarantine.ts';

// The approved action names the base the Owner approved. An audited neutral refresh moves only the write's base,
// so the approved input is always derived from the task in the exact approved plan.
export async function approvedPublishInput(sql: Pick<Sql, 'query'>, request: ExecutionRequest, repositoryId: number) {
  const { path, write } = request;
  if (!write) throw new Error('publish_write_required');
  const base: unknown = (await sql.query(`SELECT task->>'baseRevision' AS base
    FROM v2.plan_versions p, jsonb_array_elements(p.body->'tasks') task
    WHERE (p.scope_id,p.goal_id,p.plan_id,p.digest)=($1,$2,$3,$4) AND task#>>'{path,taskId}'=$5`,
  [scopeKey(path.scope), path.goalId, path.planId, request.planDigest, path.taskId])).rows[0]?.base;
  return sandboxPublishArguments(typeof base === 'string' ? { ...write, baseSha: base } : write, repositoryId);
}

export function publishIntentDigest(write: ExecutionWrite, target: PublishTarget, planDigest: string, approvedInputDigest: string) {
  const action = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
  return canonicalDigest({ planDigest, approvedInputDigest, target, baseRef: write.baseRef, baseSha: write.baseSha,
    head: 'refs/heads/g5/' + action, files: [write.file] });
}

export function prePublishAbsenceDigest(proof: { requestDigest: string; attemptId: string; verifiedStopDigest: string;
  localIntent: string; logicalIntent: string; target: PublishTarget; ref: string }) {
  return canonicalDigest({ kind: 'g5-pre-publish-denial-absence', ...proof });
}

class PublishDenied extends Error {
  constructor(readonly reason: StoppedDenialReason) { super(reason); }
}

const finished = Object.freeze({ status: 'blocked', reason: 'execution_attempt_finished' } as const);
const recoveryRequired = Object.freeze({ status: 'blocked', reason: 'publish_recovery_required' } as const);

class PublishVerificationRequired extends Error {}

class PublishReadUnavailable extends Error {
  constructor(cause: unknown) { super('publish_readback_unavailable', { cause }); }
}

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
    return withPublishLedgerWrite(this.ledgerPath, () => {
      const { DatabaseSync } = process.getBuiltinModule('node:sqlite');
      const db = new DatabaseSync(this.ledgerPath);
      try {
        db.exec(`PRAGMA busy_timeout=3000; PRAGMA synchronous=FULL;
          CREATE TABLE IF NOT EXISTS g5_publish (key TEXT PRIMARY KEY, prepared TEXT NOT NULL, receipt TEXT, push_dispatched INTEGER NOT NULL DEFAULT 0, pull_dispatched INTEGER NOT NULL DEFAULT 0)`);
        return work(db);
      } finally { db.close(); }
    });
  }

  #read(key: string) {
    if (!existsSync(this.ledgerPath)) return undefined;
    return this.#ledger(db => {
      const row = db.prepare('SELECT prepared, receipt, push_dispatched, pull_dispatched FROM g5_publish WHERE key=?').get(key);
      if (!row) return undefined;
      if ((row.push_dispatched !== 0 && row.push_dispatched !== 1)
          || (row.pull_dispatched !== 0 && row.pull_dispatched !== 1)) throw new Error('publish_key_conflict');
      const value = preparation.parse(JSON.parse(String(row.prepared)));
      const markers = { pushDispatched: row.push_dispatched === 1,
        pullDispatched: row.pull_dispatched === 1, receipt: row.receipt === null ? undefined : PublishReceiptSchema.parse(JSON.parse(String(row.receipt))) };
      return 'status' in value ? { ...markers, value, discarded: true as const } : { ...markers, value, discarded: false as const };
    });
  }

  hasDispatchEvidence(write: ExecutionWrite, target: PublishTarget, binding: WorkspaceBinding, attemptId: string): boolean {
    const action = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
    const row = this.#read(publishDeliveryKey(action, attemptId)) ?? this.#read(action);
    return !!row && !row.discarded && row.value.intent === canonicalDigest({ write, target, binding, attemptId })
      && !!(row.pushDispatched || row.pullDispatched || row.receipt);
  }

  // For each push or pull: lock Goal, check lease, cancellation and approval, commit
  // dispatch markers, then release the locks before bounded GitHub I/O. Re-lock and
  // recheck authority before live confirmation. Cancellation before dispatch proves
  // absence. After dispatch an uncertain outcome stays recovery_required until remote
  // readback proves the bound PR and a locked reconciliation records confirmed.
  async publish(input: {
    write: ExecutionWrite; target: PublishTarget; binding: WorkspaceBinding; attemptId: string;
    leases: Pick<WorkspaceLeaseCoordinator, 'withMutation' | 'recordStop'>; store: SavedWorkStore; assertApproval: (sql: Sql) => Promise<void>;
    runSql: <T>(work: (sql: Sql) => Promise<T>) => Promise<T>;
    cancellation?: ReturnType<typeof attemptCancellation>;
    logical?: { runId: string; request: ExecutionRequest; approvedInputDigest: string; approvalPolicyVersion: string; deployment?: { environmentId: string; policyDigest: string } };
    stopped?: { root: string; receipt: StopResult; gitLink?: string; publishReady?: boolean; diagnostic?: BuilderDiagnostic };
  }, onFenceLoss: 'defer' | 'reconcile' = 'defer'): Promise<ExecutionSuccess | { status: 'blocked'; reason: string }
    | { status: 'denied'; reason: 'workspace_path_denied' } | undefined> {
    const { write, target, binding, attemptId, leases, store, assertApproval, runSql, stopped, cancellation } = input;
    // Historical releases can finish their fenced deliveries before the logical effect schema is installed.
    const schema = input.logical && await runSql(sql => sql.query(
      "SELECT to_regclass('v2.g5_logical_publish_effects') IS NOT NULL AS ready"));
    const logical = schema?.rows[0]?.ready === false ? undefined : input.logical;
    const key = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
    const ref = 'refs/heads/g5/' + key;
    const base = write.baseRef.slice('refs/heads/'.length);
    const head = ref.slice('refs/heads/'.length);
    const intent = canonicalDigest({ write, target, binding, attemptId });
    const { path } = binding;
    const delivery = [scopeKey(path.scope), path.goalId, path.planId, path.taskId, path.executionRunId, key, attemptId];
    const deliveryKey = '(scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)=($1,$2,$3,$4,$5,$6,$7)';
    const logicalIntent = logical && publishIntentDigest(write, target, logical.request.planDigest, logical.approvedInputDigest);
    const writeEffect = async (sql: Sql, kind: 'push' | 'pull', sha: string, dispatch: boolean) => {
      if (!logical || !logicalIntent) return false;
      const targetDigest = canonicalDigest({ repositoryId: target.repositoryId, ref,
        ...(kind === 'pull' && { base: write.baseRef }) });
      const { rows: [result] } = await sql.query(
        'SELECT v2.write_g5_publish_effect($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) AS written',
        [...delivery, logical.request.claimRequestId, intent, sha, logical.request, target, logical.runId, kind, targetDigest,
          logicalIntent, logical.approvedInputDigest, logical.approvalPolicyVersion, dispatch]);
      return result?.written === true;
    };
    const ownLedgerKey = publishDeliveryKey(key, attemptId);
    const historical = this.#read(key);
    const carried = logical && (await runSql(sql => sql.query(`SELECT s.successor_lease_epoch,a.attempt_id,a.local_intent,
        COALESCE(p.logical_intent,a.logical_intent) AS logical_intent,p.head_sha,p.action_id,
        a.observation_digest,c.request_digest,c.verified_stop_digest,c.lease_epoch AS predecessor_lease_epoch,
        s.predecessor_request_id,s.checkpoint_digest,s.generation,s.logical_run_id
      FROM v2.scheduler_claim_successions s LEFT JOIN v2.g5_publish_absences a
        ON (s.scope_id,s.goal_id,s.plan_id,s.task_id,s.predecessor_request_id)=(a.scope_id,a.goal_id,a.plan_id,a.task_id,a.request_id)
      LEFT JOIN v2.scheduler_claims c
        ON (c.scope_id,c.goal_id,c.plan_id,c.task_id,c.request_id,c.attempt_id,c.request_digest)=
           (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.request_id,a.attempt_id,a.request_digest)
        AND c.disposition='stopped_for_successor'
      LEFT JOIN v2.g5_publish_pull_successors p
        ON (s.scope_id,s.goal_id,s.plan_id,s.task_id,s.predecessor_request_id)=(p.scope_id,p.goal_id,p.plan_id,p.task_id,p.request_id)
      WHERE (s.scope_id,s.goal_id,s.plan_id,s.task_id,s.successor_request_id)=($1,$2,$3,$4,$5)
        AND s.successor_lease_epoch IS NOT NULL`, [...delivery.slice(0, 4), logical.request.claimRequestId]))).rows[0];
    const ledgerKey = carried ? ownLedgerKey : key;
    const adoptedHead = carried && typeof carried.head_sha === 'string' ? carried.head_sha : undefined;
    if (carried) {
      if (Number(carried.successor_lease_epoch) !== binding.leaseEpoch || carried.logical_intent !== logicalIntent
          || adoptedHead && carried.action_id !== key) throw new Error('publish_key_conflict');
      if (!adoptedHead) {
        const predecessorDelivery = this.#read(publishDeliveryKey(key, String(carried.attempt_id)));
        const predecessor = predecessorDelivery ?? historical;
        if (predecessorDelivery && historical) throw new Error('publish_key_conflict');
        const proof = z.object({ request_digest: digest, attempt_id: digest, verified_stop_digest: digest,
          local_intent: digest, logical_intent: digest, observation_digest: digest }).safeParse(carried).data;
        if (!proof) throw new Error('publish_key_conflict');
        const { request_digest: requestDigest, attempt_id: predecessorAttempt, verified_stop_digest: verifiedStopDigest,
          local_intent: localIntent, logical_intent: carriedIntent, observation_digest: observation } = proof;
        const absence = prePublishAbsenceDigest({ requestDigest, attemptId: predecessorAttempt,
          verifiedStopDigest, localIntent, logicalIntent: carriedIntent, target, ref });
        const preparedAbsence = canonicalDigest({ intent: localIntent, requestDigest, target, ref, observation: 'absent' });
        if (observation === preparedAbsence) {
          if (!predecessor || predecessor.value.intent !== localIntent || predecessor.pushDispatched
              || predecessor.pullDispatched || predecessor.receipt) throw new Error('publish_key_conflict');
        } else if (observation === absence) {
          if (predecessor) throw new Error('publish_key_conflict');
        } else {
          try {
            const { claims } = readPublisherLegacyObservation(this.ledgerPath, observation, absence);
            const deployment = logical.deployment;
            if (predecessor || claims.environmentId !== deployment?.environmentId || claims.policyDigest !== deployment.policyDigest
                || claims.goalId !== path.goalId || claims.logicalRunId !== logical.runId || claims.logicalRunId !== carried.logical_run_id
                || claims.predecessorRequestId !== carried.predecessor_request_id || claims.requestDigest !== requestDigest
                || claims.attemptId !== predecessorAttempt || claims.verifiedStopDigest !== verifiedStopDigest
                || claims.checkpointDigest !== carried.checkpoint_digest || String(claims.generation) !== String(carried.generation)
                || Number(carried.predecessor_lease_epoch) + 1 !== binding.leaseEpoch) throw new Error('legacy_publish_binding');
          } catch (cause) { throw publishProofConflict(cause); }
        }
      }
    }
    const prior = this.#read(ledgerKey);
    if (!prior && !stopped) {
      const disposition = cancellation && await runSql(cancellation.readDisposition);
      return disposition === 'publish_recovery_required' || disposition === 'published' ? recoveryRequired : undefined;
    }
    if (prior && (prior.value.intent !== intent || adoptedHead && (prior.discarded || prior.value.sha !== adoptedHead))) {
      throw new Error('publish_key_conflict');
    }
    if (prior?.discarded) return finished;
    const finishDenial = async (stop: StopResult, reason: StoppedDenialReason, preparedAbsent = false) => {
      await leases.recordStop(binding, stop, () => {
        // This runs under the same lease fence as preparation and dispatch.
        if (!preparedAbsent && this.#read(ledgerKey)) throw new Error('publish_recovery_required');
        return store.recordExecutionDenial(binding, attemptId, stop, reason, undefined, stopped?.diagnostic).evidenceRef;
      });
      const denial = store.readDiffDenial(binding, attemptId);
      if (!denial || denial.reason !== reason) throw new Error('execution_denial_missing');
      store.assertEvidence(binding, denial.evidenceRef, stop);
      return reason === 'workspace_path_denied'
        ? { status: 'denied' as const, reason }
        : { status: 'blocked' as const, reason };
    };
    const assertUnquarantined = async (sql: Sql) => {
      if (existsSync(this.ledgerPath) && this.#ledger(db => hasLocalPublishConflict(db, key))) throw new Error('publish_readback_conflict');
      if (logical && await publishQuarantined(sql, delivery, key)) throw new Error('publish_readback_conflict');
    };
    const readAttempt = async (sql: Sql, sha: string) => {
      await assertUnquarantined(sql);
      const { rows: [row] } = await sql.query(`SELECT body, lease_id, lease_epoch::text, g5_publish_fenced,
          EXISTS (SELECT 1 FROM v2.effect_receipts WHERE ${deliveryKey} AND status='quarantined') AS quarantined,
          ${logical ? `EXISTS (SELECT 1 FROM v2.g5_publish_effect_deliveries WHERE ${deliveryKey} AND effect_kind='pull')` : 'false'} AS logical_pull
        FROM v2.delivery_attempts WHERE ${deliveryKey}`, delivery);
      if (!row) return undefined;
      if (row.quarantined === true) throw new Error('publish_readback_conflict');
      if (row.lease_id !== binding.leaseId || Number(row.lease_epoch) !== binding.leaseEpoch
          || canonicalDigest(row.body) !== canonicalDigest({ version: 1, kind: 'g5_publish', intent, sha })) {
        throw new Error('publish_key_conflict');
      }
      return { fenced: row.g5_publish_fenced === true, logicalPull: row.logical_pull === true };
    };
    const fence = { lockGoal: cancellation?.lockGoal ?? ((sql: Sql) =>
      sql.query('SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR SHARE', delivery.slice(0, 2))) };
    const readReceipts = (sql: Sql, status: 'confirmed' | 'absent') =>
      sql.query(`SELECT evidence_digest FROM v2.effect_receipts WHERE ${deliveryKey} AND status=$8`, [...delivery, status]);
    const appendReceipt = async (sql: Sql, status: 'confirmed' | 'absent', digest: string) => {
      await sql.query(`INSERT INTO v2.effect_receipts
        (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_id,evidence_revision,evidence_digest)
        SELECT $1::text,$2::v2.id,$3::v2.id,$4::v2.id,$5::v2.id,$6::v2.id,$7::v2.id,
          COALESCE(MAX(sequence),0)+1,$9::text,$7::v2.id,1,$8::v2.digest
        FROM v2.effect_receipts WHERE ${deliveryKey}
        HAVING count(*) FILTER (WHERE status IN ('confirmed','absent','quarantined'))=0
        ON CONFLICT DO NOTHING`, [...delivery, digest, status]);
      const { rows } = await readReceipts(sql, status);
      if (rows.length !== 1 || rows[0]?.evidence_digest !== digest) throw new Error('publish_readback_conflict');
    };
    const releaseStopped = async (current: z.infer<typeof PreparedPublishSchema>) => {
      const saved = store.read(binding, attemptId);
      await leases.recordStop(binding, current.stop, saved.evidenceRef);
    };
    const lockLease = (sql: Sql, inactive = false) => sql.query(`SELECT 1 FROM v2.leases
      WHERE (scope_id,lease_id,epoch)=($1,$2,$3)${inactive
    ? " AND (state='released' OR expires_at <= clock_timestamp())" : ''} FOR UPDATE`,
    [delivery[0], binding.leaseId, binding.leaseEpoch]);
    const lockedReadback = <T>(work: (sql: Sql) => Promise<T>) => runSql(async sql => {
      await fence.lockGoal(sql);
      return work(sql);
    });
    const readDispatch = async (sql: Sql) =>
      (await sql.query(`SELECT 1 FROM v2.g5_publish_dispatches WHERE ${deliveryKey}`, delivery)).rowCount === 1;
    const latestPreparation = (sha: string) => {
      const latest = this.#read(ledgerKey);
      if (!latest || latest.discarded || latest.value.intent !== intent || latest.value.sha !== sha) {
        throw new Error('publish_key_conflict');
      }
      return latest;
    };
    const readRemote = async <T>(work: () => Promise<T>, operation: 'connect' | 'http' = 'http') => {
      try { return await githubPublishDeadline(work, operation); }
      catch (error) { throw new PublishReadUnavailable(error); }
    };
    const recoverRead = (error: PublishReadUnavailable) => {
      const latest = this.#read(ledgerKey);
      return !!(latest?.pushDispatched || latest?.pullDispatched || latest?.receipt)
        || error.cause instanceof Error && error.cause.message === 'github_publish_timeout';
    };
    const connect = () => readRemote(() => this.connect(target), 'connect');
    const conflict = (sha: string, actual: string | null, pulls?: Pull[]): never => {
      this.#ledger(db => {
        db.exec('CREATE TABLE IF NOT EXISTS g5_publish_conflicts (action_id TEXT PRIMARY KEY, evidence_digest TEXT NOT NULL)');
        db.prepare('INSERT INTO g5_publish_conflicts VALUES (?, ?) ON CONFLICT DO NOTHING')
          .run(key, canonicalDigest({ intent, sha, actual, ...(pulls && { pulls }) }));
      });
      throw new Error('publish_readback_conflict');
    };
    const observe = async (remote: PublishRemote, sha: string) => {
      const actual = await readRemote(() => remote.readRef(ref));
      if (actual !== null && actual !== sha) conflict(sha, actual);
      const pulls = await readRemote(() => remote.findPulls(head, base));
      if (pulls.length > 1 || pulls.some(pull => pull.sha !== sha) || (pulls.length > 0 && actual !== sha)) {
        conflict(sha, actual, pulls);
      }
      const pull = pulls[0];
      return { actual, result: pull && { status: 'published' as const, ...pull } };
    };
    // An interrupted logical pull needs the independent reader's confirmed receipt.
    if (prior?.pullDispatched && !prior.receipt && (await runSql(sql => readAttempt(sql, prior.value.sha)))?.logicalPull) {
      const { rows: [row] } = await runSql(sql => sql.query(`SELECT a.receipt,a.receipt_digest,r.status,r.evidence_digest
        FROM v2.g5_publish_adopted_receipts a JOIN v2.effect_receipts r
        USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
        WHERE ${deliveryKey} ORDER BY r.sequence DESC LIMIT 1`, delivery));
      if (row?.status !== 'confirmed') return recoveryRequired;
      const receipt = PublishReceiptSchema.parse(row.receipt);
      if (receipt.sha !== prior.value.sha || row.evidence_digest !== row.receipt_digest || canonicalDigest(receipt) !== row.receipt_digest) {
        throw new Error('publish_readback_conflict');
      }
      try {
        const { result } = await observe(await connect(), receipt.sha);
        if (!result || canonicalDigest(result) !== row.receipt_digest) throw new Error('publish_readback_missing');
        return receipt;
      } catch (error) {
        if (error instanceof PublishReadUnavailable) return recoveryRequired;
        throw error;
      }
    }
    const reconcilePull = async (current: z.infer<typeof PreparedPublishSchema>, expected?: ExecutionSuccess):
      Promise<ExecutionSuccess | typeof recoveryRequired> => {
      try {
        const { result } = await observe(await connect(), current.sha);
        if (!result) return recoveryRequired;
        if (expected && canonicalDigest(result) !== canonicalDigest(expected)) throw new Error('publish_readback_conflict');
        return saveReceipt(result, current, 'reconcile');
      } catch (error) {
        if (error instanceof PublishReadUnavailable) return recoveryRequired;
        throw error;
      }
    };
    const saveReceipt = async (result: ExecutionSuccess, current: z.infer<typeof PreparedPublishSchema>, mode: 'dispatch' | 'reconcile') => {
      const validated = PublishReceiptSchema.parse(result);
      const confirm = async (sql: Sql, guard?: MutationGuard) => {
        if (!(await lockLease(sql)).rowCount) throw new Error('publish_key_conflict');
        const attempt = await readAttempt(sql, current.sha);
        if (!attempt || attempt.fenced && !await readDispatch(sql)) throw new Error('publish_key_conflict');
        const latest = latestPreparation(current.sha);
        if ((!latest.pullDispatched && !latest.receipt)
            || latest.receipt && canonicalDigest(latest.receipt) !== canonicalDigest(validated)) {
          throw new Error('publish_readback_conflict');
        }
        if (guard) {
          await assertNotCancelled(sql);
          await assertApproval(sql);
          await guard.assertHeld();
        }
        await appendReceipt(sql, 'confirmed', canonicalDigest(validated));
      };
      // Reconciliation can attest an already dispatched pull after its lease has expired.
      if (mode === 'reconcile') await lockedReadback(sql => confirm(sql));
      else {
        try {
          await leases.withMutation(binding, (guard, sql) => confirm(sql, guard), undefined, fence);
        } catch (error) {
          const lostAuthority = error instanceof PolicyDenied || error instanceof WorkflowProjectionLag
            || error instanceof Error && ['lease_expired', 'lease_not_held'].includes(error.message);
          if (!(error instanceof AttemptCancelled) && !(lostAuthority && onFenceLoss === 'reconcile')) throw error;
          // The live transaction has rolled back. Reconcile only the dispatched effect.
          return reconcilePull(current, validated);
        }
      }
      this.#ledger(db => db.prepare('UPDATE g5_publish SET receipt=? WHERE key=?').run(JSON.stringify(validated), ledgerKey));
      await releaseStopped(current);
      return validated;
    };

    const recordAbsence = async (sql: Sql, current: z.infer<typeof PreparedPublishSchema>) => {
      const latest = latestPreparation(current.sha);
      const attempt = await readAttempt(sql, current.sha);
      if (latest.pushDispatched || latest.pullDispatched || latest.receipt
          || cancellation && ((attempt && !attempt.fenced) || await readDispatch(sql))) return false;
      if (attempt) {
        const denial = store.readDiffDenial(binding, attemptId);
        await appendReceipt(sql, 'absent', denial?.publishObservation === 'no_dispatch' ? denial.evidenceRef.digest
          : canonicalDigest({ intent, sha: current.sha, dispatched: false }));
      }
      return true;
    };
    const assertNotCancelled = async (sql: Sql) => {
      if (await cancellation?.blocksMutation(sql)) throw new AttemptCancelled();
    };
    const finishCancellation = async () => {
      const latest = this.#read(ledgerKey);
      if (latest && latest.value.intent !== intent) throw new Error('publish_key_conflict');
      const disposition = cancellation && await runSql(cancellation.readDisposition);
      const reconcile = disposition === 'publish_recovery_required' || disposition === 'published'
        || latest?.pushDispatched || latest?.pullDispatched || latest?.receipt;
      if (reconcile) {
        if (!latest || latest.discarded) return recoveryRequired;
        if (disposition === 'published' && latest.receipt) {
          const confirmed = await runSql(async sql => {
            if (!await readAttempt(sql, latest.value.sha)) throw new Error('publish_key_conflict');
            const { rows } = await readReceipts(sql, 'confirmed');
            if (rows.length === 0) return false;
            if (rows.length !== 1 || rows[0]?.evidence_digest !== canonicalDigest(latest.receipt)) {
              throw new Error('publish_readback_conflict');
            }
            return true;
          });
          if (confirmed) {
            await releaseStopped(latest.value);
            return latest.receipt;
          }
        }
        return reconcilePull(latest.value);
      }
      if (latest && !latest.discarded) {
        const absent = await lockedReadback(async sql =>
          !!(await lockLease(sql)).rowCount && await recordAbsence(sql, latest.value));
        if (!absent) return recoveryRequired;
      }
      const stop = stopped?.receipt ?? (latest && !latest.discarded ? latest.value.stop : undefined);
      if (stop?.outcome === 'verified_stopped') {
        await leases.recordStop(binding, stop, () => {
          if (stopped?.gitLink !== undefined) {
            let observed: string | undefined;
            try { observed = worktreeGitLink(stopped.root); } catch { /* An unreadable link cannot prove identity. */ }
            if (observed !== stopped.gitLink) {
              return store.recordExecutionDenial(binding, attemptId, stop, 'worktree_identity_changed', undefined, stopped?.diagnostic).evidenceRef;
            }
          }
          return store.captureForExecution(binding, attemptId, stop, false, stopped?.diagnostic).evidenceRef;
        });
      }
      return { status: 'blocked' as const, reason: 'execution_attempt_cancelled' };
    };
    if (cancellation && await runSql(cancellation.blocksMutation)) return finishCancellation();
    const denyPrepared = async (current: z.infer<typeof PreparedPublishSchema>, reason: 'approval_required' | 'publish_base_changed',
      branchPresent = false) => {
      const recorded = await lockedReadback(async sql => {
        if (!(await lockLease(sql)).rowCount) return false;
        const latest = latestPreparation(current.sha);
        const attempt = await readAttempt(sql, current.sha);
        if (await cancellation?.blocksMutation(sql) || latest.pullDispatched || latest.receipt
            || !branchPresent && (latest.pushDispatched
              || cancellation && ((attempt && !attempt.fenced) || await readDispatch(sql)))) return false;
        const denial = store.recordExecutionDenial(binding, attemptId, current.stop, reason,
          branchPresent ? 'branch_present' : 'no_dispatch', stopped?.diagnostic);
        if (!branchPresent && attempt) await appendReceipt(sql, 'absent', denial.evidenceRef.digest);
        // Lease release fences an observed branch without a PR as unknown.
        return true;
      });
      if (!recorded) return recoveryRequired;
      const result = await finishDenial(current.stop, reason, true);
      return branchPresent && cancellation ? recoveryRequired : result;
    };
    const existingDenial = () => {
      const saved = store.readDiffDenial(binding, attemptId);
      if (!saved) return;
      const existing = this.#read(ledgerKey);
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

    let durable = !!(prior && await runSql(sql => readAttempt(sql, prior.value.sha)));
    let connected: PublishRemote | undefined;
    let observation: Awaited<ReturnType<typeof observe>> | undefined;
    try {
      if (prior && !durable && !prior.pushDispatched && !prior.pullDispatched && !prior.receipt) {
        const inactive = await lockedReadback(async sql => !!(await lockLease(sql, true)).rowCount);
        if (inactive) {
          connected = await connect();
          const { actual } = await observe(connected, prior.value.sha);
          const outcome = await lockedReadback(async sql => {
            if (!(await lockLease(sql, true)).rowCount) return;
            const latest = this.#read(ledgerKey);
            if (latest?.discarded && latest.value.intent === intent) return 'finished';
            latestPreparation(prior.value.sha);
            if (await readAttempt(sql, prior.value.sha)) return 'durable';
            if (actual !== null) throw new Error('publish_readback_conflict');
            if (await recordAbsence(sql, prior.value)) return 'absent';
          });
          if (outcome === 'finished') return finished;
          if (outcome === 'absent') {
            // Preserve stop evidence until the release commits.
            await finishDenial(prior.value.stop, 'execution_attempt_finished', true);
            const value = DiscardedPublishSchema.parse({ intent, status: 'discarded' });
            this.#ledger(db => db.prepare('UPDATE g5_publish SET prepared=? WHERE key=?').run(JSON.stringify(value), ledgerKey));
            return finished;
          }
          durable = outcome === 'durable';
        }
      }
      if (prior && (durable || prior.pushDispatched || prior.pullDispatched || prior.receipt)) {
        connected ??= await connect();
        observation = await observe(connected, prior.value.sha);
        if (prior.receipt && (!observation.result || canonicalDigest(observation.result) !== canonicalDigest(prior.receipt))) {
          throw new Error('publish_readback_missing');
        }
        if (observation.result) return saveReceipt(observation.result, prior.value, 'reconcile');
        if (!adoptedHead && durable && observation.actual === null && !prior.pushDispatched && !prior.pullDispatched) {
          const absent = await lockedReadback(async sql => !!(await lockLease(sql, true)).rowCount && await recordAbsence(sql, prior.value));
          if (absent) return finishDenial(prior.value.stop, 'execution_attempt_finished', true);
        }
      }
    } catch (error) {
      if (error instanceof PublishReadUnavailable) {
        if (recoverRead(error)) return recoveryRequired;
        throw error.cause;
      }
      throw error;
    }

    let current: z.infer<typeof PreparedPublishSchema>;
    try {
      current = prior && durable ? prior.value : await leases.withMutation(binding, async (_guard, sql) => {
        await assertNotCancelled(sql);
        await assertUnquarantined(sql);
        if (store.readDiffDenial(binding, attemptId)) throw new Error('publish_recovery_required');
        const existing = this.#read(ledgerKey);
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
          const saved = store.captureForExecution(binding, attemptId, receipt, false, stopped.diagnostic);
          if ('status' in saved || publishReady === false || receipt.observation.exitCode !== 0) {
            const reason = 'status' in saved ? saved.reason : 'execution_failed';
            if (reason !== 'workspace_path_denied' && input.logical && !existsSync(this.ledgerPath)) {
              this.#ledger(() => undefined);
            }
            throw new PublishDenied(reason);
          }
          await assertApproval(sql);
          const stopProof = cancellation?.proveStop(canonicalDigest({ receipt, evidence: saved.evidenceRef }));
          work = PreparedPublishSchema.parse({ intent, root, stop: receipt, stopProof,
            sha: adoptedHead ?? commitSavedFile(root, write, saved, dirname(this.ledgerPath)) });
          this.#ledger(db => db.prepare('INSERT INTO g5_publish(key,prepared) VALUES (?,?)').run(ledgerKey, JSON.stringify(work)));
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
        if (logical && logicalIntent) {
          for (const effectKind of adoptedHead ? ['pull'] as const : ['push', 'pull'] as const) {
            if (!await writeEffect(sql, effectKind, work.sha, false)) throw new Error('publish_key_conflict');
          }
        }
        return work;
      }, undefined, fence);
    } catch (error) {
      if (error instanceof AttemptCancelled) return finishCancellation();
      // A verified stop can close an expired lease even when its mutation fence never opened.
      const replay = existingDenial();
      if (replay) return replay;
      if (error instanceof WorkflowProjectionLag) return { status: 'blocked', reason: error.message };
      const latest = this.#read(ledgerKey);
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
    const claimDispatch = async (step: 'push' | 'pull') => {
      const alreadyDispatched = (latest: ReturnType<typeof latestPreparation>) =>
        latest.receipt || latest.pullDispatched || step === 'push' && latest.pushDispatched;
      const previous = latestPreparation(current.sha);
      if (alreadyDispatched(previous)) {
        // A missing ref after an observed push is a stalled pull, not an unobserved push to retry.
        if (step === 'push' && previous.value.branchObserved && !previous.pullDispatched && !previous.receipt) {
          await leases.withMutation(binding, async (guard, sql) => {
            await assertNotCancelled(sql);
            await assertApproval(sql);
            await guard.assertHeld();
          }, undefined, fence);
        }
        return false;
      }
      return leases.withMutation(binding, async (guard, sql) => {
        await assertNotCancelled(sql);
        const latest = latestPreparation(current.sha);
        if (alreadyDispatched(latest) || store.readDiffDenial(binding, attemptId)) return false;
        const attempt = await readAttempt(sql, current.sha);
        if (!attempt) throw new Error('publish_key_conflict');
        if (cancellation && !attempt.fenced && !latest.pushDispatched) return false;
        if (logical && step === 'pull' && prior?.pushDispatched && !prior.pullDispatched) {
          const proof = await sql.query(`SELECT 1 FROM v2.g5_publish_push_readbacks
            WHERE ${deliveryKey} AND head_sha=$8`, [...delivery, current.sha]);
          if (proof.rowCount !== 1) return false;
        }
        const saved = store.read(binding, attemptId);
        store.assertEvidence(binding, saved.evidenceRef, current.stop);
        await assertApproval(sql);
        if (input.logical) {
          const commit = execFileSync('git', ['--no-replace-objects', '-C', current.root,
            'cat-file', 'commit', current.sha], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
          const headers = commit.slice(0, commit.indexOf('\n\n')).split('\n');
          const parents = headers.filter(line => line.startsWith('parent '));
          if (parents.length !== 1 || parents[0] !== 'parent ' + write.baseSha) throw new PublishDenied('publish_base_changed');
          if (!await g5PublishVerified(sql, path, input.logical.request.planDigest, current.sha)) {
            throw new PublishVerificationRequired();
          }
        }
        if (cancellation && !logical) {
          const marker = await sql.query(`INSERT INTO v2.g5_publish_dispatches
            (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id) VALUES ($1,$2,$3,$4,$5,$6,$7)
            ON CONFLICT DO NOTHING`, delivery);
          // A PostgreSQL-only marker from an interrupted older dispatcher permits readback only.
          if (marker.rowCount !== 1 && !latest.pushDispatched) return false;
        }
        await guard.assertHeld();
        if (logical && !await writeEffect(sql, step, current.sha, true)) return false;
        // A failed PostgreSQL commit burns the SQLite marker. Only a successful commit authorizes I/O.
        const column = step === 'push' ? 'push_dispatched' : 'pull_dispatched';
        return this.#ledger(db => db.prepare(`UPDATE g5_publish SET ${column}=1 WHERE key=? AND ${column}=0`).run(ledgerKey).changes === 1);
      }, undefined, fence);
    };

    let branchPresent = false;
    try {
      const { sha, root } = current;
      const remote = connected ?? await connect();
      observation ??= await observe(remote, sha);
      const assertBase = async () => {
        if (await readRemote(() => remote.readRef(write.baseRef)) !== write.baseSha) throw new PublishDenied('publish_base_changed');
      };
      if (!observation.actual) {
        if (adoptedHead) return recoveryRequired;
        await assertBase();
        if (!await claimDispatch('push')) return recoveryRequired;
        await dispatchResponse(() => githubPublishDeadline(() => remote.push(root, ref, null, sha), 'push'));
        observation = await observe(remote, sha);
        if (!observation.actual) return recoveryRequired;
      }
      if (!observation.result) {
        branchPresent = observation.actual === sha;
        await assertBase();
        const actual = await readRemote(() => remote.readRef(ref));
        if (actual !== null && actual !== sha) conflict(sha, actual);
        if (actual === null) throw new Error('publish_readback_conflict');
        this.#ledger(db => db.prepare(`UPDATE g5_publish SET prepared=json_set(prepared,'$.branchObserved',json('true'))
          WHERE key=? AND push_dispatched=1 AND pull_dispatched=0`).run(ledgerKey));
        if (!await claimDispatch('pull')) return recoveryRequired;
        await dispatchResponse(() => githubPublishDeadline(() => remote.createPull(head, base), 'http'));
        observation = await observe(remote, sha);
      }
      return observation.result ? saveReceipt(observation.result, current, 'dispatch') : recoveryRequired;
    } catch (error) {
      if (error instanceof AttemptCancelled) return finishCancellation();
      if (error instanceof PublishVerificationRequired || (error instanceof Error
          && 'code' in error && error.code === '42501' && error.message === 'g5_publish_verification_required')) {
        return { status: 'blocked', reason: 'g5_publish_verification_required' };
      }
      if (error instanceof PublishReadUnavailable) {
        if (recoverRead(error)) return recoveryRequired;
        throw error.cause;
      }
      const replay = existingDenial();
      if (replay) return replay;
      if (error instanceof WorkflowProjectionLag) return { status: 'blocked', reason: error.message };
      const reason = error instanceof PolicyDenied ? 'approval_required'
        : error instanceof PublishDenied && error.reason === 'publish_base_changed' ? error.reason : undefined;
      if (reason) return denyPrepared(current, reason, branchPresent);
      throw error;
    }
  }
}
