import { InventoryRecordSchema } from '../../src/execution/internal/inventory.ts';
import { CloseUnadmittedGoalClaims, ReleaseStoppedClaimClaims } from '../../src/contracts/pilot-owner-recovery.ts';
import { decisions, generate } from './g5-config-fixture.ts';
import { configSchema } from '../../tools/g5-pilot.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { digest } from '../../src/contracts/scope.ts';
import { GrantSchema, type Grant } from '../../src/contracts/expansion.ts';
import { rolePolicyDigest } from '../../src/contracts/policy.ts';
import { builderUsageResource, createExecutionBinding, executionEntryDiagnostic } from '../../src/execution/adapter.ts';
import { SandboxPublisher, publishDeliveryKey, publishIntentDigest } from '../../src/execution/internal/publisher.ts';
import { capturePublishStateDigest, provisionPublishState, verifyPublishLedger, withPublishLedgerWrite } from '../../src/execution/internal/publish-ledger-lifecycle.ts';
import { SavedWorkStore, diffDenialFile } from '../../src/execution/internal/saved-work.ts';
import { ProcessLifecycle } from '../../src/execution/internal/process-lifecycle.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { PrincipalBroker } from '../../src/persistence/principal-broker.ts';
import { Scheduler } from '../../src/scheduler/claim.ts';
import { daemon, image, limits } from '../execution/fake-daemon.ts';
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { msToNumber } from '@temporalio/common/time';
import { transitionRetry } from '../../src/temporal/workflows/retry.ts';
import { activityDefaults } from '../../src/temporal/workflows/timing.ts';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import nativeFs, { mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import fs from 'node:fs/promises';
import { syncBuiltinESMExports } from 'node:module';
import { dirname, join } from 'node:path';
import { z } from 'zod';
import { DatabaseSync } from 'node:sqlite';
import { Connection, TerminatedFailure, WorkflowClient, WorkflowFailedError, WorkflowNotFoundError } from '@temporalio/client';
import { NativeConnection, Worker } from '@temporalio/worker';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import type { UsageLedgerRecord } from '../../src/contracts/usage.ts';
import { ExecutionRequestSchema, sandboxPublishArguments, stopEvidence } from '../../src/contracts/execution.ts';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { RenewRunAuthorizationSchema, runRenewalBytes } from '../../src/contracts/run-renewal.ts';
import { pilotBudgetDigest } from '../../src/reasoning/routes.ts';
import { canonicalDigest, canonicalize, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { PlanVersionSchema } from '../../src/contracts/domain.ts';
import { pilotDispatchBinding } from '../../src/entry/g5-pilot-dispatch-config.ts';
import { pilotProofArgv } from '../../src/entry/g5-pilot-planning.ts';
import { G5AttemptReviewSchema, G5ManifestSchema, G5WorkerProofSchema } from '../../src/entry/g5-attempt-contracts.ts';
import { createLinkedWorktree, TrustedWorkspaceRegistry, workspaceEntry } from '../../src/execution/internal/worktrees.ts';
import { Commands, workflowKey } from '../../src/persistence/commands.ts';
import { FileDenialJournal, genesis } from '../../src/persistence/journal.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { PolicyAdmin, PolicyDenied } from '../../src/persistence/policy.ts';
import { ConnectionBroker, scopeKey, transaction } from '../../src/persistence/postgres.ts';
import type { Sql } from '../../src/persistence/postgres.ts';
import { OwnerReview } from '../../src/planning/review-ingress.ts';
import { WORKFLOW_TYPE } from '../../src/temporal/workflows/protocol.ts';
import { workflowQueues } from '../../src/temporal/wire.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { isolationFor, preparedPilotCandidate, readStoppedClaim, reconcilePublishAbsence, snapshotStoppedClaim } from '../../tools/g5-pilot-attempt.ts';
import { assertPilotBuilderBudget, pilotDispatchSchema, pilotTarget, PilotBlocked } from '../../tools/g5-pilot-dispatch.ts';
import { epoch, gogo, model, now, start, worker } from '../contracts/fixtures.ts';
import { closeExitProbe } from '../integration/fixtures/g5-close-exit-probe.ts';
import { assertBusyCriticRetries, childClosed, closeAdmissionState, closeAdmissionWaitMs, closeAdmissionWaits, closeRecoveryFaultEnv, launchPilotWrapper, pilotDispatchWorkspacePaths, readDispatchProbeWorkspace,
  waitForCloseRecoveryAdmission } from '../integration/g5-pilot-dispatch.ts';
import { ownerContext, workerContext } from '../integration/temporal-fixture.ts';
import { admittedSuccessorSchema, prepareD1RecoveryLedger, seedEmptyPublishLedger } from '../fixtures/g5-claim-successor.ts';
import { legacyAbsenceProof, legacyReceiptBytes } from '../fixtures/g5-legacy-absence.ts';
import { verifyPilotProofBytes } from '../fixtures/g5-proof-bytes.ts';
import { queue, legacyRequestId, taskPath, agent, approval, attempt, baseSha, button, config, dispatch, fixture, issuer, path, plan, ref, repo, repository,
  repositoryId, reviewId, rolePolicy, root, signatureCount, signed, stopAuthorityKey, workerProofPublicKey, write } from './g5-pilot-dispatch-fixture.ts';

void test('concurrent busy critic retries preserve an unexpected prepare failure', () => {
  const blocked = (reason: string) => Object.assign(new Error('prepare failed: BLOCKED ' + reason), { code: 1, stderr: 'BLOCKED ' + reason + '\n' });
  const expected = blocked('plan_critique');
  const unexpected = blocked('pilot_planning_fence');
  assert.throws(() => assertBusyCriticRetries([expected, unexpected]), error => error === unexpected);
  assert.throws(() => assertBusyCriticRetries([blocked('plan_critique_other'), expected]));
  assert.throws(() => assertBusyCriticRetries([expected, { planDigest: 'unexpected success' }]));
  assertBusyCriticRetries([expected, blocked('prepare_in_progress')]);
});

void test('#509/497 recovery admission wait preserves an early await-claim wrapper exit', { timeout: 40_000 }, async t => {
  // #509: the worker may stop only when no Goal activity is left for Temporal to time out and retry.
  const scheduled = (eventId: number, name: string) => ({ eventId, activityTaskScheduledEventAttributes: { activityType: { name } } });
  const completed = (eventId: number, scheduledEventId: number) => ({ eventId, activityTaskCompletedEventAttributes: { scheduledEventId } });
  const admitted = [scheduled(5, 'poll'), completed(7, 5), scheduled(11, 'recoveryAdmit'), completed(13, 11)];
  const timer = { eventId: 17, timerStartedEventAttributes: {} };
  assert.partialDeepStrictEqual(closeAdmissionState([...admitted, timer]), { admissions: 1, settled: true, parked: true, retrying: false });
  // The timer fired and a wake arrived after the worker stopped: nothing is open, so the state stays settled.
  assert.partialDeepStrictEqual(closeAdmissionState([...admitted, timer, { eventId: 18, timerFiredEventAttributes: {} }]),
    { admissions: 1, settled: true, parked: false });
  assert.partialDeepStrictEqual(closeAdmissionState([...admitted.slice(0, 3), timer]),
    { admissions: 1, settled: false, parked: false, retrying: true });
  // An idle poll reply the worker never consumed schedules recoveryAdmit as soon as the next worker starts.
  assert.partialDeepStrictEqual(closeAdmissionState([...admitted, scheduled(21, 'poll'), completed(23, 21), timer]),
    { admissions: 1, settled: false, parked: false, retrying: false });
  // A timed-out recoveryAdmit is retried as a new activity after the backoff timer.
  assert.partialDeepStrictEqual(closeAdmissionState([...admitted, scheduled(21, 'recoveryAdmit'),
    { eventId: 23, activityTaskTimedOutEventAttributes: { scheduledEventId: 21 } }, { eventId: 27, timerStartedEventAttributes: {} }]),
  { admissions: 2, settled: false, parked: false, retrying: true });
  // The waits after the first cover the longest retry of an activity that a stopped worker left open.
  const { startToCloseTimeout, scheduleToCloseTimeout } = activityDefaults.control;
  assert.ok(msToNumber(scheduleToCloseTimeout) + transitionRetry.maxDelayMs + msToNumber(startToCloseTimeout)
    <= (closeAdmissionWaits - 1) * closeAdmissionWaitMs);
  assert.match(closeAdmissionState([...admitted, timer]).tail, /^5:activityTaskScheduled\(poll\) .* 13:activityTaskCompleted 17:timerStarted$/u);
  assert.partialDeepStrictEqual(closeAdmissionState([]), { admissions: 0, settled: false, parked: false });
  // An aborted execFile rejects while a draining worker is still alive; childClosed waits for the process itself.
  const up = async (child: ChildProcess) => {
    const [event] = await Promise.race([once(child.stdout!, 'data').then(() => ['up']), once(child, 'close').then(() => ['close'])]);
    assert.equal(event, 'up', 'fixture child closed before it was ready');
  };
  const drain = new AbortController();
  const draining = promisify(execFile)(process.execPath, ['-e',
    'process.on("SIGTERM", () => setTimeout(() => process.exit(0), 400)); console.log("up"); setInterval(() => {}, 1000);'],
  { signal: drain.signal });
  const closed = childClosed(draining.child, drain.signal);
  await up(draining.child);
  drain.abort();
  await assert.rejects(draining, { name: 'AbortError' });
  assert.equal(draining.child.exitCode, null);
  await closed;
  assert.equal(draining.child.exitCode, 0);
  // The force time counts from the stop signal, not from launch: a worker that took long to get ready keeps its full drain.
  const stuck = spawn(process.execPath, ['-e', 'process.on("SIGTERM", () => {}); console.log("up"); setInterval(() => {}, 1000);'],
    { stdio: ['ignore', 'pipe', 'ignore'] });
  const stop = new AbortController();
  const forced = childClosed(stuck, stop.signal, 200);
  await up(stuck);
  await delay(500);
  assert.deepEqual([stuck.exitCode, stuck.signalCode], [null, null]);
  stuck.kill('SIGTERM');
  stop.abort();
  await forced;
  assert.equal(stuck.signalCode, 'SIGKILL');
  const fault = closeExitProbe(t, 72, 'S509_PRERECOVERY');
  const entry = await fs.realpath('src/entry/g5-pilot-dispatch-preload.ts');
  const env = { ...process.env, G5_DISPATCH_PRELOAD: entry, G5_DISPATCH_PRELOAD_SHA256: sha256(await fs.readFile(entry)),
    ...await closeRecoveryFaultEnv() };
  await fault.rejects(waitForCloseRecoveryAdmission(t.signal, signal => {
    const child = launchPilotWrapper('await-claim', '/dev/null', ['pilot-goal', 'digest', '1', 'close-unadmitted-poll'], { env, signal });
    fault.observe(child.child);
    return child;
  }, () => Promise.resolve(false)));
});

void test('#497 reads a stopped denial from runtime custody outside the execution tenant root', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { manifestFile } = z.object({ manifestFile: z.string() }).parse(await pilot.attempt('export'));
  const manifest = G5ManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  const { request, workspace, queueId } = manifest;
  const { path, invocationId, attemptId, sessionId, provider } = request;
  const { hostId, bootId, daemonId } = attempt;
  const slotNonce = randomUUID();
  const containerId = 'c'.repeat(64);
  const receiptRoot = root + '-runtime-receipt';
  t.after(() => rmSync(receiptRoot, { recursive: true, force: true }));
  const inventoryRoot = join(receiptRoot, 'inventory');
  const artifacts = join(receiptRoot, 'artifacts');
  for (const directory of [inventoryRoot, artifacts]) mkdirSync(directory, { recursive: true, mode: 0o700 });
  const identity = { version: 1, path, provider, slotNonce, invocationId, attemptId, sessionId, hostId,
    bootId, daemonId, containerId, imageId: 'sha256:' + 'a'.repeat(64), startedAt: start, pid: 1, pgid: 1, processStart: '1' };
  const observation = { attemptId, slotNonce, daemonId, containerId, exited: true, removed: true, everStarted: true,
    exitCode: 1, hostProcesses: 0 };
  const stop = { version: 1, outcome: 'verified_stopped', identity, requestedSignal: 'none', signalDelivery: 'not_requested',
    killed: false, observation, evidence: stopEvidence(observation), recordedAt: now };
  const record = { version: 1, slotNonce, phase: 'released', issue: 1, path, provider, tenant: canonicalDigest(gogo),
    request: invocationId, attemptId, invocationId, sessionId, hostId, bootId, daemonId,
    containerName: 'g5-' + slotNonce, containerId, identity, stop, updatedAt: now, exitObserved: null, startDispatched: true };
  writeFileSync(join(inventoryRoot, slotNonce + '.json'), JSON.stringify(record), { mode: 0o600 });

  const executionArtifacts = join(root, 'failed-artifacts');
  const binding = { version: 1 as const, path, repositoryId, canonicalRef: workspace.canonicalRef,
    baseOid: workspace.baseOid, queueId, worktreeId: request.worktreeId, sessionId, credentialRef: workspace.credentialRef,
    leaseId: request.leaseId, leaseEpoch: request.leaseEpoch, allowedPathsDigest: workspace.allowedPathsDigest };
  const source = new SavedWorkStore(executionArtifacts, gogo, new TrustedWorkspaceRegistry([workspace]),
    { assertCurrent: () => undefined });
  const denial = source.recordExecutionDenial(binding, attemptId, InventoryRecordSchema.parse(record).stop!, 'execution_failed');
  const [name] = await fs.readdir(executionArtifacts);
  const imported = join(artifacts, name!);
  writeFileSync(imported, readFileSync(join(executionArtifacts, name!)), { mode: 0o600 });
  const settings = { ...dispatch, attempt: { ...attempt, inventoryRoot } };
  const claims = ReleaseStoppedClaimClaims.parse({ version: 1, action: 'release-stopped-claim', path, owner: config.identities.owner.subject,
    environmentId: config.environmentId, policyDigest: config.policyDigest, scopeEpoch: request.scopeEpoch, attemptId,
    requestId: request.claimRequestId, requestDigest: canonicalDigest(request), leaseId: request.leaseId, leaseEpoch: request.leaseEpoch,
    evidenceDigest: canonicalDigest({ receipt: stop, evidence: denial.evidenceRef }), expiresAt: now });
  const read = () => readStoppedClaim(config, settings, claims);
  assert.partialDeepStrictEqual(await read(), { workerSession: sessionId, worktreeId: request.worktreeId });
  const snapshot = await snapshotStoppedClaim(dirname(manifestFile), inventoryRoot, executionArtifacts);
  t.after(() => rmSync(snapshot.directory, { recursive: true, force: true }));
  assert.equal(snapshot.requestDigest, claims.requestDigest);
  assert.equal(snapshot.evidenceDigest, claims.evidenceDigest);
  assert.partialDeepStrictEqual(await readStoppedClaim(config, {
    ...settings, attempt: { ...settings.attempt, inventoryRoot: join(snapshot.directory, 'inventory') },
  }, claims), { workerSession: sessionId });
  await fs.chmod(imported, 0o644);
  await assert.rejects(read(), blocked('attempt_file_custody'));
});

void test('#497 a committed release receipt survives missing custody', async t => {
  const pilot = fixture(t, 'ordered');
  const claims = ReleaseStoppedClaimClaims.parse({ version: 1, action: 'release-stopped-claim',
    path: { ...taskPath, executionRunId: 'missing-run' }, owner: config.identities.owner.subject,
    environmentId: config.environmentId, policyDigest: config.policyDigest, scopeEpoch: epoch, attemptId: 'a'.repeat(64),
    requestId: 'missing-custody', requestDigest: 'b'.repeat(64), leaseId: 'missing-lease', leaseEpoch: 1,
    evidenceDigest: 'c'.repeat(64), expiresAt: start });
  const saved: Partial<typeof claims> = { ...claims };
  delete saved.expiresAt;
  let lookedUp = false;
  t.mock.method(ConnectionBroker.prototype, 'run', (_context: unknown, _request: unknown, work: (sql: Sql) => Promise<unknown>) =>
    work({ query: (_query, values) => {
      const [scope, payload, proofDigest, attestation] = values!;
      assert.equal(scope, scopeKey(path.scope));
      assert.deepEqual((payload as { claims: unknown }).claims, claims);
      assert.equal(attestation, null);
      lookedUp = true;
      return Promise.resolve({ rowCount: 1, rows: [{ receipt: { ...saved, proofDigest, status: 'cancelled', from: 'leased', to: 'cancelled' } }] });
    } }));
  assert.partialDeepStrictEqual(await pilot.ownerRecovery(claims), { status: 'cancelled', requestId: claims.requestId });
  assert.equal(lookedUp, true);
});

void test('#497 close leaves the shared control queue to the running Goal worker', async t => {
  const pilot = fixture(t, 'ordered');
  const target = { scope: path.scope, goalId: path.goalId };
  const lineage = randomUUID();
  const evidence = { evidenceId: 'close-reason', revision: 1, digest: 'd'.repeat(64) };
  const claims = CloseUnadmittedGoalClaims.parse({ version: 1, action: 'close-unadmitted-goal', path: target,
    owner: config.identities.owner.subject, environmentId: config.environmentId, policyDigest: config.policyDigest,
    scopeEpoch: epoch, workflowKey: workflowKey(config.environmentId, target), lineage, generation: 0,
    revision: 5, cursor: { sequence: 5, token: 'e'.repeat(64) }, planId: path.planId, planDigest: planDigest(plan),
    approvalId: approval.approvalId, reason: evidence, evidence, expiresAt: now });
  let projected = claims.revision;
  let closeDigest: string | undefined;
  const queued: string[] = [];
  t.mock.method(GoalIngress.prototype, 'submit', (_context: TenantContext, input: unknown) => {
    const command = z.object({ correlationId: z.string(), control: z.object({ kind: z.string() }) }).parse(input);
    queued.push(command.control.kind);
    closeDigest = command.correlationId;
    // Model readback after the independently running worker projects the event.
    projected++;
    return Promise.resolve(undefined);
  });
  const query = pilot.sql.query.bind(pilot.sql);
  t.mock.method(pilot.sql, 'query', async (statement: string, parameters: unknown[]) => {
    const result = await query(statement, parameters);
    if (!statement.includes('SELECT h.* FROM v2.goal_heads')) return result;
    return { rows: [{ ...result.rows[0], workflow_lineage: lineage, workflow_key: claims.workflowKey,
      sequence: projected, workflow_sequence: projected, preplan_close_digest: closeDigest, recovery_generation: 0,
      workflow_phase: projected === 7 ? 'cancelled' : projected === 6 ? 'cancelling' : 'awaiting_approval' }] };
  });
  t.mock.method(WorkflowClient.prototype, 'getHandle', () => ({ describe: () => Promise.resolve({
    runId: lineage, type: WORKFLOW_TYPE, taskQueue: workflowQueues(config.environmentId, path.scope).control,
    status: { name: projected === 7 ? 'COMPLETED' : 'RUNNING' },
  }) }));
  t.mock.method(NativeConnection, 'connect', () => assert.fail('close started a shared-queue poller'));
  assert.deepEqual(await pilot.ownerRecovery(claims), { status: 'cancelled', lineage, sequence: 7 });
  assert.deepEqual(queued, ['cancel', 'finish_cancel']);
});

void test('#381 concurrent prepare reads the immutable candidate as soon as publication becomes visible', async t => {
  const candidate = { plan, canonicalBytes: planBytes(plan), digest: planDigest(plan) };
  const goalId = plan.path.goalId;
  t.after(() => rmSync(join(root, 'g5-attempts', 'plan-' + canonicalDigest(goalId)), { recursive: true, force: true }));
  const validate = (value: import('../../src/planning/candidates.ts').PlanCandidate) => Promise.resolve(value);
  const replay = () => preparedPilotCandidate(dispatch, goalId, () => assert.fail('candidate already visible'), validate);
  // Interleave the reader immediately after publication, before the writer can clean up.
  let reads = 0;
  for (const operation of ['link', 'rename'] as const) {
    const publish = fs[operation];
    t.mock.method(fs, operation, async (source: string, destination: string) => {
      await publish(source, destination);
      if (destination.endsWith('/candidate.json')) {
        assert.deepEqual(await replay(), candidate);
        reads++;
      }
    });
  }
  syncBuiltinESMExports();
  t.after(() => { t.mock.restoreAll(); syncBuiltinESMExports(); });
  assert.deepEqual(await preparedPilotCandidate(dispatch, goalId, () => Promise.resolve(candidate), validate), candidate);
  assert.equal(reads, 1);
});

void test('F-01 exports only a durable claim and reuses the same request and worktree', async t => {
  const pilot = fixture(t, 'ordered');
  await assert.rejects(pilot.attempt('export'), blocked('scheduler_admit'));
  assert.equal(pilot.claimCount(), 0);
  const { approvalId } = await pilot.claim() as { approvalId: string };
  const exported = await pilot.attempt('export') as { manifestFile: string; requestFile: string; worktree: string };
  assert.deepEqual(await pilot.attempt('export'), exported);
  const request = JSON.parse(readFileSync(exported.requestFile, 'utf8')) as Record<string, unknown>;
  assert.partialDeepStrictEqual(request, { approvalId, sessionId: workerContext.sessionId, write, repositoryId });
  assert.equal(execFileSync('git', ['-C', exported.worktree, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim(), baseSha);
  pilot.revoke();
  await assert.rejects(pilot.attempt('export'), blocked('attempt_live_grants'));
  assert.equal(pilot.claimCount(), 1);
});

void test('#379 claim and export resume the same approval with signed successor coverage', async t => {
  const pilot = fixture(t, 'ordered');
  const claim = await pilot.claim();
  pilot.expireApproval();
  await assert.rejects(pilot.attempt('export'), blocked('attempt_live_grants'));
  pilot.renewApproval();
  assert.deepEqual(await pilot.claim(), claim);
  assert.ok(await pilot.attempt('export'));
  pilot.revoke(approval.authorization.grantId);
  await assert.rejects(pilot.claim(), blocked('approve/owner-review'));
  pilot.revoke(repo.grantId);
  await assert.rejects(pilot.attempt('export'), blocked('attempt_live_grants'));
});

void test('#587 resume-probe classifies the checkpoint tuple read-only and reports the committed receipt', async t => {
  const pilot = fixture(t, 'ordered');
  seedEmptyPublishLedger(attempt.ledgerPath);
  t.after(() => rmSync(attempt.ledgerPath, { force: true }));
  await pilot.claim();
  pilot.expireClaim();
  const checkpoint = pilot.persistResumeCheckpoint();
  // The fixture's renewal tips expired at 2026-01-02 by the wall clock the fake database returns. Its claim-grant SQL
  // (covered_approval_grant, controlGrantCurrent) is faked as allowed, so resume-claim below still claims; on PostgreSQL
  // both read the same database clock.
  const temporal = t.mock.method(Connection.prototype, 'ensureConnected', () => assert.fail('the probe touched Temporal'));
  const ready = await pilot.probeResume(checkpoint);
  assert.equal(temporal.mock.callCount(), 0);
  temporal.mock.restore();
  assert.equal(JSON.stringify(ready), canonicalize(1, ready), 'printed record is canonical JSON with sorted keys');
  assert.partialDeepStrictEqual(ready, { probe: 'resume-classification', status: 'needs_renew', checkpoint: 'exact',
    reasons: ['renewal_expired:approval', 'renewal_expired:agent', 'renewal_expired:repository'],
    renewalSteps: 0, successor: null, checkpointDigest: checkpoint, expectedGeneration: 0, commandId: 'resume-command',
    predecessorRequestId: 'pilot-dispatch-attempt' });
  assert.ok(pilot.transactionRequests().length > 0);
  assert.ok(pilot.transactionRequests().every(request => z.object({ readOnly: z.literal(true) }).safeParse(request).success),
    JSON.stringify(pilot.transactionRequests()));
  const mutation = /\b(?:INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\b|FOR (?:UPDATE|SHARE|NO KEY|KEY)|lock_open_gate|advisory_lock|reassign_scheduler_claim/iu;
  assert.deepEqual(pilot.sqlLog().filter(statement => mutation.test(statement)), []);
  const resumed = z.object({ requestId: z.string() }).parse(await pilot.resume(checkpoint));
  assert.partialDeepStrictEqual(await pilot.probeResume(checkpoint), { status: 'committed',
    successor: { requestId: resumed.requestId, commandId: 'resume-command' } });
  assert.partialDeepStrictEqual(await pilot.probeResume(checkpoint, 'resume-other'), { status: 'drift', reasons: ['receipt_binding'] });
  await assert.rejects(pilot.attemptFor('pilot-dispatch-attempt', 'resume-claim', checkpoint, '0', 'resume-other'),
    blocked('command_id_conflict'));
  // F-04: through the CLI entry the refusal is `BLOCKED command_id_conflict` on stderr with exit 1, not g5_pilot_failed.
  const tuple = [path.goalId, approval.planDigest, String(plan.scopeEpoch), 'pilot-dispatch-attempt', checkpoint, '0'];
  const conflict = await pilot.cliRun(['resume-claim', ...tuple, 'resume-other']);
  assert.deepEqual(conflict, { exitCode: 1, stdout: '', stderr: 'BLOCKED command_id_conflict\n' });
  const replay = await pilot.cliRun(['resume-claim', ...tuple, 'resume-command']);
  assert.equal(replay.exitCode, 0, JSON.stringify(replay));
  assert.partialDeepStrictEqual(JSON.parse(replay.stdout), { status: 'resumed', requestId: resumed.requestId, commandId: 'resume-command' });
  // F-05: a predecessor that is missing, or belongs to another Goal of the scope, is structured drift with exit 1.
  const missing = await pilot.cliRun(['resume-probe', ...tuple.slice(0, 3), 'no-such-request', checkpoint, '0', 'resume-command']);
  assert.equal(missing.exitCode, 1, JSON.stringify(missing));
  assert.partialDeepStrictEqual(JSON.parse(missing.stdout), { probe: 'resume-classification', status: 'drift',
    reasons: ['predecessor_claim'], goalId: path.goalId, planId: null, taskId: null, predecessorRequestId: 'no-such-request' });
  // A real predecessor of Goal B, same scope, named on Goal A's command: drift on A, never a classification of B.
  pilot.seedForeignClaim('goal-b-claim', 'g5-' + 'b'.repeat(64));
  const foreign = await pilot.cliRun(['resume-probe', ...tuple.slice(0, 3), 'goal-b-claim', checkpoint, '0', 'resume-command']);
  assert.equal(foreign.exitCode, 1, JSON.stringify(foreign));
  assert.partialDeepStrictEqual(JSON.parse(foreign.stdout), { probe: 'resume-classification', status: 'drift',
    reasons: ['predecessor_claim'], goalId: path.goalId, planId: null, taskId: null, predecessorRequestId: 'goal-b-claim' });
});

void test('#382 pilot dispatch resumes an expired claim from a checkpoint', async t => {
  const pilot = fixture(t, 'ordered');
  seedEmptyPublishLedger(attempt.ledgerPath);
  t.after(() => rmSync(attempt.ledgerPath, { force: true }));
  const predecessor = await pilot.claim();
  pilot.expireClaim();
  await assert.rejects(pilot.claim(), blocked('scheduler_claim'));
  const checkpoint = pilot.persistResumeCheckpoint();
  const resumed = await pilot.resume(checkpoint);
  const receipt = z.object({ requestId: z.string() }).parse(resumed);
  assert.notEqual(receipt.requestId, z.object({ requestId: z.string() }).parse(predecessor).requestId);
  assert.partialDeepStrictEqual(resumed, { status: 'resumed', admitted: true, checkpointDigest: checkpoint,
    resumeFrom: 'claim_successor', claim: { ...z.object({ approvalId: z.string() }).parse(predecessor), requestId: receipt.requestId } });
  assert.deepEqual(await pilot.resume(checkpoint), resumed);
  await pilot.initializeJournal();
  const exported = z.object({ manifestFile: z.string() }).parse(await pilot.attemptFor(receipt.requestId, 'export'));
  const received = await pilot.attemptFor(receipt.requestId, 'handover', dirname(exported.manifestFile));
  assert.partialDeepStrictEqual(received, { requestId: receipt.requestId, checkpointDigest: checkpoint });
  assert.deepEqual(await pilot.attemptFor(receipt.requestId, 'status'), received);
  pilot.expireClaim();
  pilot.fenceGoal();
  pilot.revoke(repo.grantId);
  assert.deepEqual(await pilot.attemptFor(receipt.requestId, 'status'), received);
});

void test('Astra F-01 resume requires publication evidence after ledger loss', async t => {
  const pilot = fixture(t, 'ordered');
  seedEmptyPublishLedger(attempt.ledgerPath);
  await pilot.claim();
  pilot.expireClaim();
  const checkpoint = pilot.persistResumeCheckpoint();
  rmSync(attempt.ledgerPath);
  assert.deepEqual(await pilot.resume(checkpoint), { status: 'reconcile_required' });
});

for (const state of ['abandoned', 'expired', 'fenced'] as const) {
  void test('Astra F-02 first handover rejects a successor that is ' + state, async t => {
    const pilot = fixture(t, 'ordered');
    const predecessor = 'astra-f02-' + state;
    seedEmptyPublishLedger(attempt.ledgerPath);
    t.after(() => rmSync(attempt.ledgerPath, { force: true }));
    await pilot.claim(predecessor);
    pilot.expireClaim();
    const checkpoint = pilot.persistResumeCheckpoint();
    const { requestId } = admittedSuccessorSchema.parse(
      await pilot.attemptFor(predecessor, 'resume-claim', checkpoint, '0', 'resume-command'));
    await pilot.initializeJournal();
    const exported = z.object({ manifestFile: z.string() }).parse(await pilot.attemptFor(requestId, 'export'));
    if (state === 'fenced') pilot.fenceGoal();
    else pilot.expireClaim();
    if (state === 'abandoned') {
      const nextCheckpoint = pilot.persistResumeCheckpoint();
      const next = admittedSuccessorSchema.parse(await pilot.attemptFor(requestId, 'resume-claim', nextCheckpoint, '0', 'second-resume'));
      assert.equal(next.predecessorRequestId, requestId);
    }
    await assert.rejects(pilot.attemptFor(requestId, 'handover', dirname(exported.manifestFile)), blocked('claim_handover_inactive'));
    await assert.rejects(pilot.attemptFor(requestId, 'status'), PilotBlocked);
  });
}

void test('Astra F-03 resume replay returns the committed successor after grant revocation', async t => {
  const pilot = fixture(t, 'ordered');
  seedEmptyPublishLedger(attempt.ledgerPath);
  t.after(() => rmSync(attempt.ledgerPath, { force: true }));
  await pilot.claim();
  pilot.expireClaim();
  const checkpoint = pilot.persistResumeCheckpoint();
  const committed = admittedSuccessorSchema.parse(await pilot.resume(checkpoint));
  pilot.revoke(repo.grantId);
  assert.deepEqual(await pilot.resume(checkpoint), { ...committed, admitted: false });
  await assert.rejects(pilot.attemptFor(committed.requestId, 'export'), blocked('attempt_live_grants'));
});

void test('Astra F-04 integration verifier preserves the full resume replay receipt', async t => {
  const pilot = fixture(t, 'ordered');
  seedEmptyPublishLedger(attempt.ledgerPath);
  t.after(() => rmSync(attempt.ledgerPath, { force: true }));
  await pilot.claim();
  pilot.expireClaim();
  const checkpoint = pilot.persistResumeCheckpoint();
  const committed = admittedSuccessorSchema.parse(await pilot.resume(checkpoint));
  assert.deepEqual(await pilot.resume(checkpoint), committed);
});

void test('#379 claim and export cover both expired builder grants for the committed approval', async t => {
  const pilot = fixture(t, 'ordered');
  const claim = await pilot.claim();
  pilot.expireBuilders();
  await assert.rejects(pilot.claim(), blocked('dispatch/repository'));
  await assert.rejects(pilot.attempt('export'), blocked('attempt_live_grants'));
  pilot.renewBuilders();
  assert.deepEqual(await pilot.claim(), claim);
  assert.ok(await pilot.attempt('export'));
  pilot.revoke(repo.grantId);
  await assert.rejects(pilot.claim(), blocked('dispatch/repository'));
});

void test('#379 exports the exact unsigned bytes for Owner renewal of the committed agent action', async t => {
  const pilot = fixture(t, 'ordered');
  const { claims, signingBytesBase64 } = z.strictObject({ claims: RenewRunAuthorizationSchema, signingBytesBase64: z.base64() })
    .parse(await pilot.draftRenewal('agent'));
  assert.partialDeepStrictEqual(claims, {
    planDigest: approval.planDigest, approvalId: approval.approvalId, predecessorGrantRef: ref(agent),
    successorGrantRef: { grantId: 'new-grant', revision: 1, revokeEpoch: 0 }, commandId: 'renew-command', nonce: 'renew-nonce',
  });
  assert.equal(Date.parse(claims.expiresAt) - Date.parse(claims.notBefore), 1_200_000);
  assert.deepEqual(Buffer.from(signingBytesBase64, 'base64'), runRenewalBytes(claims));
  assert.equal(pilot.claimCount(), 0);
});

void test('#441 renew keeps Temporal connected through the committed event wake', async t => {
  const pilot = fixture(t, 'ordered');
  const { claims } = z.object({ claims: RenewRunAuthorizationSchema }).parse(await pilot.draftRenewal('agent'));
  const close = t.mock.method(Connection.prototype, 'close');
  const event = { commandId: claims.commandId, sequence: 2, path: { scope: path.scope, goalId: path.goalId } };
  t.mock.method(Commands.prototype, 'renewRunAuthorization', () => Promise.resolve(event));
  const wake = t.mock.method(GoalIngress.prototype, 'wake', async (_context: unknown, target: unknown) => {
    await new Promise<void>(resolve => setImmediate(resolve));
    assert.deepEqual(target, event.path);
    if (close.mock.callCount()) throw new Error('Temporal connection already closed');
    return 'sent';
  });
  assert.deepEqual(await pilot.renewAgainstLedger(claims), { event, delivery: 'sent' });
  assert.equal(wake.mock.callCount(), 1);
  assert.equal(close.mock.callCount(), 1);
});

void test('#463 renew waits for projection and can replay a command committed before timeout', async t => {
  const pilot = fixture(t, 'ordered');
  const { claims } = z.object({ claims: RenewRunAuthorizationSchema }).parse(await pilot.draftRenewal('agent'));
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() });
  t.mock.method(NativeConnection, 'connect', () => Promise.resolve({ close: () => Promise.resolve() }));
  let workerCanProject = false;
  const poller = t.mock.method(Worker, 'create', () => Promise.resolve({
    async runUntil<T>(work: () => Promise<T>) {
      const result = work();
      await new Promise<void>(resolve => setImmediate(resolve));
      if (workerCanProject) pilot.projectRenewals();
      else t.mock.timers.setTime(Date.now() + 35_000);
      return result;
    },
  }));
  const renew = pilot.signedLedgerRenewal(claims);
  await assert.rejects(renew().then(result => {
    assert.fail(`renew returned ${JSON.stringify({ result, head: pilot.renewalHead() })}`);
  }), blocked('renewal_projection_pending'));
  assert.deepEqual(pilot.renewalHead(), { sequence: 4, workflowSequence: 3 });

  workerCanProject = true;
  const replay = await renew();
  assert.partialDeepStrictEqual(replay, { event: { commandId: claims.commandId, sequence: 4 }, delivery: 'sent' });
  assert.deepEqual(pilot.renewalHead(), { sequence: 4, workflowSequence: 4 });
  assert.deepEqual(await renew(), replay);
  assert.equal(poller.mock.callCount(), 2);
});

void test('#379 rejects a signed renewal at an admission fence before writing a grant edge', async t => {
  const pilot = fixture(t, 'ordered');
  const { claims } = z.object({ claims: RenewRunAuthorizationSchema }).parse(await pilot.draftRenewal('approval'));
  await assert.rejects(pilot.renewWhileFenced(claims), blocked('renewal_admission'));
});

void test('#365 F-02 await-claim checks cross-Goal capacity under the turn lock and preserves replay', async t => {
  const pilot = fixture(t, 'ordered');
  pilot.setCompetingClaim(true);
  await assert.rejects(pilot.claim(), blocked('scheduler_claim'));
  assert.equal(pilot.claimCount(), 0);
  pilot.setCompetingClaim(false);
  const claim = await pilot.claim();
  pilot.setCompetingClaim(true);
  assert.deepEqual(await pilot.claim(), claim);
  assert.equal(pilot.claimCount(), 1);
});

void test('off-host attempt imports a signed response and rechecks it before creating the proof', async t => {
  const pilot = fixture(t, 'ordered');
  pilot.useImportedIssuer();
  const requestId = 'off-host-attempt';
  const invoke = (verb: string, ...args: string[]) => pilot.attemptFor(requestId, verb, ...args);
  await pilot.claim(requestId);
  const { manifestFile } = await invoke('export') as { manifestFile: string };
  const manifest = G5ManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  const handoff = join(root, 'g5-attestation-handoff');
  const reviewFile = join(handoff, 'transfer-review.json');
  const proofFile = join(dirname(manifestFile), 'worker.json');
  const response = join(handoff, 'transfer-response.json');
  const expiresAt = new Date(Date.now() + 120_000).toISOString();
  await assert.rejects(invoke('attest', expiresAt), blocked('worker_issuer_response_required'));
  await assert.rejects(invoke('attest-export', expiresAt, '--out', proofFile), blocked('attempt_handoff_custody'));
  assert.throws(() => readFileSync(proofFile), { code: 'ENOENT' });
  await assert.rejects(invoke('attest-export', expiresAt, '--out', join(root, 'stray.json')), blocked('attempt_handoff_custody'));
  symlinkSync(dirname(manifestFile), handoff, 'dir');
  await assert.rejects(invoke('attest-export', expiresAt, '--out', join(handoff, 'worker.json')), blocked('attempt_directory_custody'));
  assert.throws(() => readFileSync(proofFile), { code: 'ENOENT' });
  rmSync(handoff);
  mkdirSync(handoff, { mode: 0o700 });
  await invoke('attest-export', expiresAt, '--out', reviewFile);
  assert.throws(() => readFileSync(proofFile), { code: 'ENOENT' });
  const review = G5AttemptReviewSchema.parse(JSON.parse(readFileSync(reviewFile, 'utf8')));
  const evidencePath = join(root, 'trusted-review.json');
  writeFileSync(evidencePath, JSON.stringify({
    claims: { channel: 'worker', externalId: config.identities.worker.externalId, sessionId: workerContext.sessionId,
      subject: worker, requestDigest: canonicalDigest(manifest.request), expiresAt },
    request: manifest.request, attemptId: manifest.request.attemptId, scope: config.scope,
    policyDigest: config.policyDigest, environmentId: config.environmentId, isolationDigest: canonicalDigest(isolationFor(manifest)),
  }), { mode: 0o600 });
  const issuerKey = join(root, 'issuer-for-owner-test.key');
  writeFileSync(issuerKey, issuer.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  const signed = spawnSync(process.execPath, ['--import', 'tsx', 'tools/g5-owner-sign.ts', 'attempt',
    issuerKey, workerProofPublicKey, reviewFile, response], {
    input: canonicalDigest(review.claims) + '\n', encoding: 'utf8', env: { ...process.env, G5_ATTEMPT_EVIDENCE: evidencePath },
  });
  assert.equal(signed.status, 0, signed.stderr);
  rmSync(issuerKey);
  const parsed = G5WorkerProofSchema.parse(JSON.parse(readFileSync(response, 'utf8')));
  const { responseFile } = await invoke('attest-import', '--in', response) as { responseFile: string };
  assert.deepEqual(await invoke('attest-import', '--in', response), { responseFile });
  assert.throws(() => readFileSync(proofFile), { code: 'ENOENT' });
  writeFileSync(responseFile, JSON.stringify({ ...parsed, signature: 'B'.repeat(86) }));
  await assert.rejects(invoke('attest', expiresAt), blocked('worker_proof_signature'));
  assert.throws(() => readFileSync(proofFile), { code: 'ENOENT' });
  writeFileSync(responseFile, JSON.stringify(parsed));
  assert.deepEqual(await invoke('attest', expiresAt), { proofFile });
  assert.deepEqual(await invoke('attest', expiresAt), { proofFile });
  t.mock.method(Date, 'now', () => Date.parse(expiresAt) + 1);
  await assert.rejects(invoke('attest-import', '--in', response), blocked('worker_proof_key'));
  await assert.rejects(invoke('attest', expiresAt), blocked('worker_proof_key'));
});

void test('G5 Owner cancels the exported attempt and replays the decision during a planning outage', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { requestFile } = await pilot.attempt('export') as { requestFile: string };
  const request: unknown = JSON.parse(readFileSync(requestFile, 'utf8'));
  const manifestRequest = G5ManifestSchema.shape.request.parse(request);
  const command = ['cancel-attempt', path.goalId, manifestRequest.attemptId, canonicalDigest(request), 'owner-cancel'];
  pilot.losePlanning();
  await assert.rejects(pilot.prepare(), blocked('planning_services'));
  const assertDenial = async (args: string[], reason: string) => {
    const prior = pilot.denials.length;
    const result = await pilot.cancel(args);
    assert.ok('decisionId' in result);
    assert.deepEqual(result, { status: 'denied', reason, decisionId: result.decisionId, correlationId: 'owner-cancel' });
    assert.match(result.decisionId, /^[0-9a-f]{64}$/u);
    assert.equal(pilot.denials.length, prior + 1);
    assert.partialDeepStrictEqual(pilot.denials[prior], { decisionId: result.decisionId, code: reason,
      operation: 'goal.control.owner', correlationId: 'owner-cancel' });
  };
  await assertDenial(['cancel-attempt', 'foreign-goal', ...command.slice(2)], 'cancel_scope_binding');
  await assertDenial(['cancel-attempt', path.goalId, 'foreign-attempt', ...command.slice(3)], 'cancel_attempt_binding');
  await assertDenial([...command.slice(0, 3), 'f'.repeat(64), command[4]!], 'cancel_attempt_binding');
  for (const binding of ['goal', 'claim', 'execution'] as const) {
    pilot.setMissingCancelBinding(binding);
    await assertDenial(command, binding === 'goal' ? 'cancel_goal_binding' : 'cancel_claim_binding');
  }
  pilot.setMissingCancelBinding();
  pilot.refreshOwner();
  const result = await pilot.cancel(command);
  assert.partialDeepStrictEqual(result, { status: 'cancelled', attemptId: manifestRequest.attemptId, correlationId: 'owner-cancel' });
  assert.deepEqual(await pilot.cancel(command), result);
  pilot.useWorkerProof();
  const deployment = pilotDispatchBinding();
  assert.ok(deployment && 'cancelGrant' in deployment);
  const lookup = t.mock.method(deployment, 'cancelGrant', () => Promise.reject(new PilotBlocked('grant_lookup')));
  await assertDenial(command, 'cancel_owner_required');
  await assertDenial(['cancel-attempt', 'foreign-goal', ...command.slice(2)], 'cancel_scope_binding');
  assert.equal(lookup.mock.callCount(), 0);
  pilot.loseOwnerProof();
  const unresolved = await pilot.cancel(command);
  assert.ok('decisionId' in unresolved);
  assert.partialDeepStrictEqual(unresolved, { status: 'denied', reason: 'cancel_owner_required', correlationId: 'owner-cancel' });
  const audit = readFileSync(join(root, 'cancel-denials.jsonl'), 'utf8');
  assert.partialDeepStrictEqual(JSON.parse(audit), { decisionId: unresolved.decisionId, code: 'cancel_owner_required' });
  assert.ok(!audit.includes(manifestRequest.attemptId) && !audit.includes('owner-cancel'));
});

void test('#288 Owner cancel replay returns reconciled publish with the original correlation', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { requestFile } = await pilot.attempt('export') as { requestFile: string };
  const request = G5ManifestSchema.shape.request.parse(JSON.parse(readFileSync(requestFile, 'utf8')));
  const command = ['cancel-attempt', path.goalId, request.attemptId, canonicalDigest(request), 'owner-cancel-publish'];
  pilot.observePublish('unknown');
  const recovery = await pilot.cancel(command);
  assert.partialDeepStrictEqual(recovery, { status: 'publish_recovery_required', correlationId: command[4] });
  assert.deepEqual(await pilot.cancel(command), recovery);
  pilot.observePublish('confirmed');
  assert.deepEqual(await pilot.cancel(command), { ...recovery, status: 'published' });
});

async function verifyBuilderUsage(t: TestContext, mode: 'valid' | 'invalid' | 'revoked-submit' | 'revoked-replay' | 'empty-diff' | 'outside-path') {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { manifestFile, worktree } = await pilot.attempt('export') as { manifestFile: string; worktree: string };
  const manifest = G5ManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  const { request } = manifest;
  const command = ['cancel-attempt', path.goalId, request.attemptId, canonicalDigest(request), 'owner-cancel-running'];
  const workerRoot = join(root, 'worker-execution-' + mode);
  t.after(() => rmSync(join(worktree, write.file), { force: true }));
  const emptyDiff = mode === 'empty-diff';
  const outsidePath = mode === 'outside-path';
  const prePublishDenial = emptyDiff || outsidePath;
  if (prePublishDenial) provisionPublishState(workerRoot);
  else mkdirSync(workerRoot, { mode: 0o700 });
  t.after(() => rmSync(workerRoot, { recursive: true, force: true }));
  const replacementRoot = workerRoot + '-replacement';
  if (emptyDiff) {
    provisionPublishState(replacementRoot);
    t.after(() => rmSync(replacementRoot, { recursive: true, force: true }));
  }
  const slots = new ProviderSlots(join(workerRoot, 'slots.sqlite'));
  t.after(() => slots.close());
  const fake = daemon();
  let pushes = 0;
  let pulls = 0;
  let naturalCompletion: boolean | undefined;
  t.mock.method(PrincipalBroker.prototype, 'resolve', () => Promise.resolve(workerContext));
  const ledger = new Map<string, UsageLedgerRecord>();
  const usagePath = { scope: request.path.scope, goalId: request.path.goalId };
  const billingAccountId = 'pilot';
  let entryPolicy = config;
  if (mode === 'valid') {
    const input = join(workerRoot, 'decisions.json');
    const destination = join(workerRoot, 'generated');
    writeFileSync(input, JSON.stringify(decisions(workerRoot)));
    const result = generate(input, destination);
    assert.equal(result.status, 0, result.stderr);
    const generated = configSchema.parse(JSON.parse(readFileSync(join(destination, 'pilot.json'), 'utf8')));
    const rolePolicy = { ...generated.rolePolicy, policyId: config.rolePolicy.policyId };
    entryPolicy = { ...config, rolePolicy, policyDigest: rolePolicyDigest(rolePolicy) };
  }
  const costCenterId = 'fixture-builder';
  const usageGrant = { ...agent, grantId: 'fixture-builder-usage',
    capability: { ...agent.capability, action: 'append', purpose: 'metering',
      resource: builderUsageResource(usagePath, billingAccountId, costCenterId) } };
  const revokeAtStop = mode === 'revoked-submit' || mode === 'revoked-replay';
  const ledgerPath = prePublishDenial ? join(workerRoot, 'publish.sqlite') : attempt.ledgerPath;
  const grant = mode === 'invalid' ? manifest.agentGrant : ref(usageGrant);
  const committedMetering: string[][] = [];
  let metering: string[] = [];
  t.mock.method(PrincipalBroker.prototype, 'join', () => Promise.resolve(genesis));
  t.mock.method(PrincipalBroker.prototype, 'recordDenial', () => Promise.resolve());
  let reservation: unknown;
  const rows = (...result: { body?: unknown }[]) => Promise.resolve({ rows: result, rowCount: result.length });
  const sql: Sql = { ...pilot.sql, query(statement, parameters) {
    if (statement.includes('pg_advisory_xact_lock')) return rows();
    if (statement === 'BEGIN' || statement === 'ROLLBACK') { metering = []; return rows(); }
    if (statement === 'COMMIT') { committedMetering.push(metering); return rows(); }
    if (statement.includes('v2.policy_facts()')) return Promise.resolve({ rowCount: 1, rows: [{
      role: 'service', active: true, epoch, purposes: ['metering'], privileges: ['finance'],
      environment_id: entryPolicy.environmentId, policy_digest: entryPolicy.policyDigest, now: new Date(Date.parse(start) + 60_000),
    }] });
    if (statement.includes('v2.policy_caller_grants') && parameters?.[6] === 'usage.append') {
      return parameters[1] === usageGrant.grantId && !(revokeAtStop && ledger.has('reservation')) ? rows({ body: usageGrant }) : rows();
    }
    if (statement.includes('v2.record_policy_allow')) {
      assert.deepEqual(parameters?.slice(1, 4), ['usage.append', 'finance', { kind: 'invocation', invocationId: request.invocationId }]);
      metering.push('allow');
      return rows();
    }
    if (statement.includes('INSERT INTO v2.usage_reservations')) {
      reservation ??= parameters?.[8];
      return rows({});
    }
    if (statement.includes('SELECT body FROM v2.usage_reservations')) return rows({ body: reservation });
    if (statement.includes('INSERT INTO v2.usage_ledger')) {
      const record = UsageLedgerRecordSchema.parse(parameters?.[10]);
      if (ledger.has(record.kind)) return rows();
      ledger.set(record.kind, record);
      metering.push(record.kind);
      return rows({});
    }
    if (statement.includes('SELECT body FROM v2.usage_ledger')) {
      const entries = statement.includes("kind='reservation'") ? [ledger.get('reservation')].filter(Boolean) : [...ledger.values()];
      return rows(...entries.map(body => ({ body })));
    }
    return pilot.sql.query(statement, parameters);
  } };
  t.mock.method(ConnectionBroker.prototype, 'run',
    (_context: unknown, operation: { purpose: string }, work: (connection: Sql) => Promise<unknown>) =>
      operation.purpose === 'metering' ? transaction({ ...sql, release() {} }, work) : work(sql));
  const { submitExecution } = createExecutionBinding({ pool: pilot.pool, journal: pilot.journal, policy: entryPolicy,
    credentials: { externalId: worker.actorId, sessionId: request.sessionId }, verify: () => assert.fail('fixture principal is provided by the broker'), subject: worker,
    request, workspace: manifest.workspace, agentId: manifest.agentId, agentGrant: manifest.agentGrant,
    queueId: manifest.queueId, approvalGrantPolicyVersion: manifest.approvalGrantPolicyVersion,
    prompt: manifest.prompt, timeoutMs: manifest.timeoutMs, target: pilotTarget,
    usageBinding: { path: usagePath, billingAccountId, costCenterId, grant },
    inventoryRoot: join(workerRoot, 'inventory'), artifactRoot: join(workerRoot, 'artifacts'),
    ledgerPath, stopAuthorityKey,
    createLifecycle(inventory) {
      const lifecycle = new ProcessLifecycle(fake.client, slots, inventory,
        { image, bootId: attempt.bootId, hostId: attempt.hostId, daemonId: attempt.daemonId, limits, processProbe: () => 0,
          workspaceLauncher: { stageG5: () => Promise.resolve({ args: [], mounts: [], cleanup: () => Promise.resolve(true) }),
            verifyG5Container: () => Promise.resolve(true), recoverG5Credentials: () => Promise.resolve(true) } });
      return {
        start: lifecycle.start.bind(lifecycle),
        reconcileFinished: lifecycle.reconcileFinished.bind(lifecycle),
        async supervise(...args) {
          const container = fake.containers.get(args[0].identity.containerId);
          assert.ok(container?.running && !container.gated);
          assert.deepEqual([...ledger.keys()], ['reservation'], 'builder reservation must exist before workload release');
          if (!emptyDiff) writeFileSync(join(worktree, write.file), 'pilot output\n');
          if (outsidePath) {
            const outside = join(worktree, 'package.json');
            writeFileSync(outside, '{}\n', { flag: 'wx' });
            t.after(() => rmSync(outside));
          }
          const [process, signal, readCancellation, ...completionFence] = args;
          assert.ok(readCancellation);
          const stopped = await lifecycle.supervise(process, signal, async () => {
            const polled = await readCancellation();
            assert.equal(polled, false);
            if (!revokeAtStop && !prePublishDenial) {
              assert.partialDeepStrictEqual(await pilot.cancel(command), { status: 'cancelled', attemptId: request.attemptId });
            }
            container.running = false;
            container.exitCode = 0;
            const output = prePublishDenial ? [
              { type: 'item.completed', item: { type: 'command_execution', exit_code: 1, aggregated_output: 'private fixture output' } },
              { type: 'item.completed', item: { type: 'mcp_tool_call', status: 'failed', error: { message: 'permission denied' } } },
              { type: 'item.completed', item: { type: 'agent_message', text: 'sk-p499offlinesentinel12' } },
            ].map(event => JSON.stringify(event)).join('\n') : '';
            container.done?.({ code: 0, output, interrupted: false });
            await process.exited;
            return polled;
          }, ...completionFence);
          const record = inventory.read(process.identity.slotNonce);
          assert.ok(record);
          assert.equal(record.publishReady === true || record.exitObserved?.publishReady === true, revokeAtStop || prePublishDenial);
          naturalCompletion = !('trigger' in stopped);
          assert.equal(naturalCompletion, revokeAtStop || prePublishDenial);
          assert.partialDeepStrictEqual(stopped.result, { outcome: 'verified_stopped',
            identity: args[0].identity, observation: { exited: true, removed: true, hostProcesses: 0 } });
          if (mode === 'revoked-replay' || prePublishDenial) throw new Error('interrupted_after_stop');
          return stopped;
        },
      };
    },
    connect: () => Promise.resolve({
      readRef: () => Promise.resolve(null), findPulls: () => Promise.resolve([]),
      push: () => { pushes++; return Promise.resolve(); },
      createPull: () => { pulls++; return Promise.resolve(); },
    }),
  });
  if (mode === 'invalid') {
    const first = await submitExecution(request);
    assert.equal(pilot.leaseState(), 'released');
    assert.deepEqual(first, { status: 'blocked', reason: 'never_started' });
    assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'execution_attempt_finished' });
    assert.equal(pilot.leaseState(), 'released');
    assert.equal(ledger.size, 0);
    assert.equal(fake.calls.filter(call => call[0] === 'start').length, 0);
    return;
  }
  if (prePublishDenial) {
    const outcome = emptyDiff ? { status: 'blocked', reason: 'publish_diff_denied' }
      : { status: 'denied', reason: 'workspace_path_denied' };
    const artifactRoot = join(workerRoot, 'artifacts');
    const inventoryRoot = join(workerRoot, 'inventory');
    await assert.rejects(submitExecution(request), /interrupted_after_stop/);
    assert.equal(pilot.leaseState(), 'held');
    assert.equal((await fs.readdir(artifactRoot)).some(file => file.endsWith('.denied.json')), false);
    assert.deepEqual(await submitExecution(request), outcome);
    assert.equal(pilot.leaseState(), 'released');
    assert.equal(fake.calls.filter(call => call[0] === 'start').length, 1);
    const name = (await fs.readdir(artifactRoot)).find(file => file.endsWith('.denied.json'));
    assert.ok(name);
    const artifactFile = join(artifactRoot, name);
    const original = await fs.readFile(artifactFile, 'utf8');
    assert.partialDeepStrictEqual(JSON.parse(original), { diagnostic: {
      finalAssistantMessage: '[redacted]', lastFailedToolError: 'permission denied',
    } });
    assert.doesNotMatch(original, /p499offlinesentinel|private fixture output|command_execution/u);
    assert.deepEqual(await submitExecution(request), outcome);
    assert.equal(await fs.readFile(artifactFile, 'utf8'), original);
    assert.deepEqual({ pushes, pulls }, { pushes: 0, pulls: 0 });

    const action = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: request.write?.key });
    await assert.rejects(fs.lstat(ledgerPath), { code: 'ENOENT' });
    const sourceSnapshot = (source = ledgerPath) => {
      const result = spawnSync(process.execPath, ['--import', 'tsx', 'tools/g5-stopped-snapshot.ts',
        dirname(manifestFile), inventoryRoot, artifactRoot, source], { encoding: 'utf8' });
      assert.ifError(result.error);
      return result;
    };
    const result = sourceSnapshot();
    assert.equal(result.status, 0, result.stderr);
    const snapshot = z.object({ directory: z.string(), requestDigest: digest, evidenceDigest: digest,
      publicationProofDigest: digest }).parse(JSON.parse(result.stdout));
    await assert.rejects(fs.lstat(ledgerPath), { code: 'ENOENT' });
    t.after(() => rmSync(snapshot.directory, { recursive: true, force: true }));
    const claims = ReleaseStoppedClaimClaims.parse({ version: 1, action: 'release-stopped-claim',
      owner: config.identities.owner.subject, environmentId: config.environmentId, policyDigest: config.policyDigest,
      scopeEpoch: request.scopeEpoch, path: request.path, requestId: request.claimRequestId, attemptId: request.attemptId,
      leaseId: request.leaseId, leaseEpoch: request.leaseEpoch, requestDigest: snapshot.requestDigest,
      evidenceDigest: snapshot.evidenceDigest, publicationProofDigest: snapshot.publicationProofDigest, expiresAt: now });
    assert.partialDeepStrictEqual(await readStoppedClaim(config, {
      ...dispatch, attempt: { ...attempt, inventoryRoot: join(snapshot.directory, 'inventory') },
    }, claims), { workerSession: request.sessionId,
      prePublishAction: action });
    const rejectSnapshot = (source = ledgerPath) => {
      const result = sourceSnapshot(source);
      assert.equal(result.status, 1, result.stderr);
      assert.equal(result.stdout, '');
      assert.match(result.stderr, /PilotBlocked.*release_stopped_publication/u);
      assert.equal(pilot.leaseState(), 'released');
    };
    const proofRecord = join(workerRoot, '.publish-ledger.json');
    await t.test('missing provenance cannot be provisioned on retry', async () => {
      await fs.rename(proofRecord, proofRecord + '.offline');
      try {
        assert.throws(() => provisionPublishState(workerRoot), { code: 'EEXIST' });
        rejectSnapshot();
      } finally { await fs.rename(proofRecord + '.offline', proofRecord); }
    });
    await t.test('missing, symlinked or replaced state cannot reuse provenance', async () => {
      const moved = workerRoot + '-offline';
      await fs.rename(workerRoot, moved);
      try {
        rejectSnapshot();
        await fs.symlink(moved, workerRoot);
        rejectSnapshot();
        await fs.unlink(workerRoot);
        await fs.mkdir(workerRoot, { mode: 0o700 });
        for (const name of ['inventory', 'artifacts', '.publish-ledger.json']) {
          await fs.cp(join(moved, name), join(workerRoot, name), { recursive: true });
        }
        rejectSnapshot();
      } finally {
        await fs.rm(workerRoot, { recursive: true, force: true });
        await fs.rename(moved, workerRoot);
      }
    });
    if (outsidePath) {
      await t.test('crash after invalidation leaves no publication proof', async () => {
        const child = spawnSync(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
          import fs from 'node:fs';
          import { syncBuiltinESMExports } from 'node:module';
          import { withPublishLedgerWrite } from './src/execution/internal/publish-ledger-lifecycle.ts';
          const path = process.argv[1];
          const open = fs.openSync;
          fs.openSync = (file, ...args) => {
            if (file === path) process.kill(process.pid, 'SIGKILL');
            return open(file, ...args);
          };
          syncBuiltinESMExports();
          withPublishLedgerWrite(path, () => { throw new Error('ledger open must crash'); });
        `, ledgerPath], { encoding: 'utf8' });
        assert.ifError(child.error);
        assert.equal(child.signal, 'SIGKILL', child.stderr);
        await assert.rejects(fs.lstat(ledgerPath), { code: 'ENOENT' });
        rejectSnapshot();
        // Confirm the durable invalidation still denies after the stale lock is removed.
        await fs.rmdir(join(workerRoot, '.publish-ledger.lock'));
        rejectSnapshot();
        assert.throws(() => withPublishLedgerWrite(ledgerPath, () => assert.fail('must not reopen')), /publish_ledger_custody/u);
      });
      return;
    }

    await t.test('original existing ledger is required and publication conflicts remain fenced', async () => {
      withPublishLedgerWrite(ledgerPath, () => seedEmptyPublishLedger(ledgerPath));
      const valid = sourceSnapshot();
      assert.equal(valid.status, 0, valid.stderr);
      const current = z.object({ directory: z.string(), publicationProofDigest: digest }).parse(JSON.parse(valid.stdout));
      t.after(() => rmSync(current.directory, { recursive: true, force: true }));
      assert.equal(current.publicationProofDigest, snapshot.publicationProofDigest);

      const ledger = new DatabaseSync(ledgerPath);
      try {
        for (const key of [action, publishDeliveryKey(action, request.attemptId)]) {
          ledger.prepare('INSERT INTO g5_publish(key,prepared) VALUES (?,?)')
            .run(key, JSON.stringify({ intent: canonicalDigest(action), status: 'discarded' }));
          rejectSnapshot();
          if (key === action) {
            for (const store of ['inventory', 'artifacts']) {
              await fs.cp(join(workerRoot, store), join(replacementRoot, store), { recursive: true });
            }
            await assert.rejects(async () => {
              const unexpected = await snapshotStoppedClaim(dirname(manifestFile), join(replacementRoot, 'inventory'),
                join(replacementRoot, 'artifacts'), join(replacementRoot, 'publish.sqlite'));
              await fs.rm(unexpected.directory, { recursive: true, force: true });
            }, blocked('release_stopped_publication'));
          }
          ledger.prepare('DELETE FROM g5_publish WHERE key=?').run(key);
        }
        ledger.exec('CREATE TABLE g5_publish_conflicts (action_id TEXT PRIMARY KEY)');
        ledger.prepare('INSERT INTO g5_publish_conflicts VALUES (?)').run(action);
        rejectSnapshot();
        ledger.prepare('DELETE FROM g5_publish_conflicts WHERE action_id=?').run(action);
      } finally { ledger.close(); }
    });

    await t.test('wrong ledger custody never produces proof', async () => {
      const moved = join(workerRoot, 'other.sqlite');
      await fs.chmod(ledgerPath, 0o644);
      try { rejectSnapshot(); }
      finally { await fs.chmod(ledgerPath, 0o600); }

      const stat = nativeFs.lstatSync;
      const wrongOwner = t.mock.method(nativeFs, 'lstatSync', (...args: Parameters<typeof stat>) => {
        const value = stat(...args);
        if (args[0] === ledgerPath && value) {
          Object.assign(value, { uid: typeof value.uid === 'bigint' ? value.uid + 1n : value.uid + 1 });
        }
        return value;
      });
      syncBuiltinESMExports();
      try {
        await assert.rejects(snapshotStoppedClaim(dirname(manifestFile), inventoryRoot, artifactRoot, ledgerPath),
          blocked('release_stopped_publication'));
      } finally { wrongOwner.mock.restore(); syncBuiltinESMExports(); }

      await fs.rename(ledgerPath, moved);
      rejectSnapshot();
      rejectSnapshot(moved);
      seedEmptyPublishLedger(ledgerPath);
      await fs.chmod(ledgerPath, 0o600);
      rejectSnapshot();
      await fs.unlink(ledgerPath);
      await fs.symlink(moved, ledgerPath);
      rejectSnapshot();
      await fs.unlink(ledgerPath);
      await fs.rename(moved, ledgerPath);
      await fs.unlink(ledgerPath);
      rejectSnapshot();
      assert.throws(() => withPublishLedgerWrite(ledgerPath, () => assert.fail('must not recreate ledger')), /publish_ledger_custody/u);
      assert.equal(await fs.readFile(artifactFile, 'utf8'), original);
    });
    return;
  }
  const cancelledOutcome = { status: 'blocked', reason: 'execution_attempt_cancelled' };
  if (revokeAtStop) {
    if (mode === 'revoked-replay') {
      await assert.rejects(submitExecution(request), /interrupted_after_stop/);
      assert.equal(pilot.leaseState(), 'held');
    }
    const evidence = t.mock.method(SavedWorkStore.prototype, 'assertEvidence');
    for (let i = 0; i < 2; i++) {
      assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
      assert.equal(pilot.leaseState(), 'released');
    }
    assert.equal(evidence.mock.callCount(), 1);
    const [, saved, stop] = evidence.mock.calls[0]!.arguments;
    assert.match(saved.evidenceId, /^saved-work:/u);
    assert.partialDeepStrictEqual(stop, { outcome: 'verified_stopped', identity: { attemptId: request.attemptId } });
    assert.deepEqual(committedMetering.filter(events => events.length), [['allow', 'reservation']]);
    assert.deepEqual([...ledger.keys()], ['reservation']);
    assert.deepEqual({ pushes, pulls }, { pushes: 0, pulls: 0 });
    assert.equal(fake.calls.filter(call => call[0] === 'start').length, 1);
    return;
  }
  const outcome = await submitExecution(request);
  t.diagnostic(JSON.stringify({ outcome, ledger: [...ledger.keys()], pushes }));
  assert.deepEqual(committedMetering.filter(events => events.length), [['allow', 'reservation'], ['allow', 'settlement']]);
  assert.deepEqual(outcome, cancelledOutcome);
  assert.equal(naturalCompletion, false);
  assert.equal(pilot.leaseState(), 'released');
  const settled = ledger.get('settlement');
  assert.partialDeepStrictEqual(settled, { outcome: 'lost_response', raw: [{ source: 'unavailable', reason: 'pending_reconciliation' }],
    cost: { kind: 'unknown', reason: 'pending_reconciliation' } });
  assert.deepEqual(await submitExecution(request), cancelledOutcome);
  assert.equal(ledger.size, 2);
  assert.deepEqual(ledger.get('settlement'), settled);
  assert.deepEqual({ pushes, pulls }, { pushes: 0, pulls: 0 });
  assert.equal(fake.calls.filter(call => call[0] === 'start').length, 1);
  assert.deepEqual(committedMetering.filter(events => events.length), [['allow', 'reservation'], ['allow', 'settlement']]);
}

for (const phase of ['submit', 'replay'] as const) {
  void test('#411 revoked metering after reservation releases verified stop on ' + phase,
    t => verifyBuilderUsage(t, `revoked-${phase}`));
}

void test('#411 F-01 builder records allow receipts and G5 cancellation prevents publish-ready inventory',
  t => verifyBuilderUsage(t, 'valid'));
void test('#411 F-02 denied builder usage leaves no launch or usage and releases the lease on submit and replay',
  t => verifyBuilderUsage(t, 'invalid'));

void test('#499 an empty diff keeps a redacted diagnostic through execution replay and stopped handoff',
  t => verifyBuilderUsage(t, 'empty-diff'));

void test('#502 an out-of-scope diff leaves the first-run ledger absent through stopped handoff',
  t => verifyBuilderUsage(t, 'outside-path'));

for (const initial of ['missing', 'empty'] as const) {
  void test('#538 execution preload opens the ' + initial + ' recovery ledger across host identities', async t => {
    const home = await fs.realpath(await fs.mkdtemp(join(root, 'executor-home-')));
    t.after(() => fs.rm(home, { recursive: true, force: true }));
    const state = join(home, 'state');
    provisionPublishState(state);
    const ledger = join(state, 'publish.sqlite');
    if (initial === 'empty') withPublishLedgerWrite(ledger, () => seedEmptyPublishLedger(ledger));
    const binding = capturePublishStateDigest(ledger);
    const open = () => spawnSync(process.execPath, ['--import', 'tsx', '--import', './test/integration/fixtures/g5-preload-driver.ts',
      '--input-type=module', '-e', `
        import { withPublishLedgerWrite } from './src/execution/internal/publish-ledger-lifecycle.ts';
        import { DatabaseSync } from 'node:sqlite';
        withPublishLedgerWrite(process.env.G5_LEDGER_PATH, () => {
          const db = new DatabaseSync(process.env.G5_LEDGER_PATH);
          try { db.exec('CREATE TABLE IF NOT EXISTS successor (id INTEGER)'); } finally { db.close(); }
        });
      `], { encoding: 'utf8', env: { ...process.env, G5_TEST_ROOT: home, G5_TEST_EFFECTS: join(home, 'effects.json'),
        G5_LEDGER_PATH: ledger } });
    const result = open();
    assert.equal(result.status, 0, result.stderr);
    assert.ok(verifyPublishLedger(ledger, binding, () => {
      const db = new DatabaseSync(ledger, { readOnly: true });
      try { return !!db.prepare("SELECT 1 FROM sqlite_master WHERE name='successor'").get(); }
      finally { db.close(); }
    }));
    const record = join(state, '.publish-ledger.json');
    const provenance = JSON.parse(await fs.readFile(record, 'utf8')) as { uid: number };
    assert.equal(provenance.uid, process.getuid?.());
    // A foreign on-disk owner must remain foreign even when its numeric UID is the simulated executor's.
    await fs.writeFile(record, JSON.stringify({ ...provenance, uid: provenance.uid === 502 ? 503 : 502 }));
    const foreign = open();
    assert.equal(foreign.status, 1);
    assert.match(foreign.stderr, /Error: publish_ledger_custody/u);
  });
}

void test('#502 recovery fixture keeps the linked worktree and child manifest under the executor tenant', async t => {
  const hostRoot = await fs.mkdtemp(join(root, 'recovery-workspace-'));
  t.after(() => fs.rm(hostRoot, { recursive: true, force: true }));
  const { stateRoot, tenantRoot, worktreeRoot, workspaceFile } = pilotDispatchWorkspacePaths(hostRoot, true);
  assert.equal(worktreeRoot, join(hostRoot, 'work', 'worktrees'));
  assert.equal(stateRoot, join(hostRoot, 'executor-state'));
  provisionPublishState(stateRoot);
  const spec = workspaceEntry({ scope: path.scope, repository, ref: write.baseRef, tenantRoot, worktreeRoot,
    credentialRef: dispatch.credentialRef, allowedPaths: [write.file] });
  await t.test('links the worktree under the tenant', child => {
    const binding = { version: 1 as const, path: { ...taskPath, executionRunId: 'fixture-recovery-probe' },
      repositoryId: spec.repositoryId, canonicalRef: spec.canonicalRef, baseOid: spec.baseOid, queueId: attempt.queueId,
      credentialRef: spec.credentialRef, worktreeId: spec.worktreeId, sessionId: workerContext.sessionId,
      leaseId: 'fixture-recovery-lease', leaseEpoch: attempt.leaseEpoch, allowedPathsDigest: spec.allowedPathsDigest };
    const linked = createLinkedWorktree(repository, spec, binding);
    child.after(() => { execFileSync('git', ['-C', repository, 'worktree', 'remove', '--force', linked]); });
  });
  await t.test('child resolves the written workspace manifest', async () => {
    await fs.writeFile(workspaceFile, JSON.stringify(spec), { mode: 0o600 });
    assert.deepEqual(await readDispatchProbeWorkspace(tenantRoot), spec);
  });
});

void test('#383 Astra F-01 exports the verified execution base under the original plan digest', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim('neutral-export');
  const git = (...args: string[]) => execFileSync('git', ['-C', repository, '-c', 'user.name=Fixture',
    '-c', 'user.email=fixture@example.invalid', ...args], { encoding: 'utf8' }).trim();
  const next = git('commit-tree', baseSha + '^{tree}', '-p', baseSha, '-m', 'Advance verified fixture main');
  git('update-ref', write.baseRef, next, baseSha);
  t.after(() => { if (git('rev-parse', write.baseRef) === next) git('update-ref', write.baseRef, baseSha, next); });
  pilot.verifyBase(next, false);
  await assert.rejects(pilot.attemptFor('neutral-export', 'export'), blocked('g5_unverified_base_refresh'));
  pilot.verifyBase(next);
  await pilot.claim('neutral-export');
  const { manifestFile } = z.object({ manifestFile: z.string() }).parse(await pilot.attemptFor('neutral-export', 'export'));
  const manifest = G5ManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  assert.equal(manifest.request.planDigest, planDigest(plan));
  assert.equal(manifest.request.write?.baseSha, next);
  assert.equal(manifest.workspace.baseOid, next);
  git('update-ref', write.baseRef, baseSha, next);
  await assert.rejects(pilot.attemptFor('neutral-export', 'export'), blocked('g5_unverified_base_refresh'));
});

const successorFile = 'g5-proof-b.txt';

function successorPlans(argv = pilotProofArgv(successorFile, dispatch.runId)) {
  const nextPath = { ...path, planId: 'resume-b-plan' };
  const file = successorFile;
  const nextTask = { ...plan.tasks[0]!, path: { ...nextPath, taskId: 'proof-b' }, allowedPaths: [file],
    commands: plan.tasks[0]!.commands.map(command => ({ ...command, argv })) };
  const nextWrite = { ...write, file, key: canonicalDigest({ goal: { scope: path.scope, goalId: path.goalId },
    taskId: nextTask.path.taskId, file }) };
  nextTask.allowedActions = nextTask.allowedActions.map(action => ({ ...action, argumentsDigest: action.capability.action === 'dispatch'
    ? sandboxPublishArguments(nextWrite, pilotTarget.repositoryId) : canonicalDigest({ write: nextWrite, agentId: dispatch.agentId }) }));
  const pinned = PlanVersionSchema.parse({ ...plan, path: nextPath, revision: plan.revision + 1,
    scopeEpoch: epoch + 1, tasks: [nextTask], planning: { ...plan.planning,
      checks: plan.planning.checks.map(check => ({ ...check, taskId: nextTask.path.taskId })),
      parent: { planId: path.planId, revision: plan.revision, digest: planDigest(plan) } } });
  const successor = PlanVersionSchema.parse({ ...pinned, planning: { ...pinned.planning, replan: {
    triggers: [{ path, planDigest: planDigest(plan), source: plan.evidence[0], taskIds: [taskPath.taskId], kind: 'scope_change' }],
    rationale: 'paths', diff: { added: ['proof-b'], removed: [taskPath.taskId], changed: [], bindings: [], scope: [], dod: [] },
    affected: ['proof-b'], carried: [], findings: [],
  } } });
  return { successor, pinned, nextTask };
}

void test('#383 Astra F-02 resumes B using the successor claim and rejects a stale head', async t => {
  const pilot = fixture(t, 'ordered');
  const { successor, pinned, nextTask } = successorPlans();
  const requestId = 'resume-successor-b';
  seedEmptyPublishLedger(attempt.ledgerPath);
  t.after(() => rmSync(attempt.ledgerPath, { force: true }));
  const ledger = new DatabaseSync(attempt.ledgerPath);
  try {
    ledger.prepare('INSERT INTO g5_publish (key,prepared) VALUES (?,?)')
      .run(canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: write.key }), '{}');
  } finally { ledger.close(); }
  for (const argv of [
    ['test', '-s', successorFile],
    pilotProofArgv(successorFile, 'other-run'),
    pilotProofArgv(write.file, dispatch.runId),
  ]) {
    const invalid = successorPlans(argv);
    pilot.setSuccessor(invalid.successor, invalid.pinned, requestId);
    const result = pilot.resumeSuccessor(invalid.successor, requestId, pilot.persistResumeCheckpoint());
    await assert.rejects(result, blocked('pilot_successor_envelope'), JSON.stringify(argv));
  }
  pilot.setSuccessor(successor, pinned, requestId);
  const checkpoint = pilot.persistResumeCheckpoint();
  const resumed = await pilot.resumeSuccessor(successor, requestId, checkpoint);
  assert.partialDeepStrictEqual(resumed, { status: 'resumed', admitted: true, predecessorRequestId: requestId,
    claim: { path: nextTask.path, planDigest: planDigest(successor), scopeEpoch: epoch + 1 } });
  assert.deepEqual(await pilot.resumeSuccessor(successor, requestId, checkpoint), resumed);
  pilot.moveGoalEpoch();
  await assert.rejects(pilot.resumeSuccessor(successor, requestId, checkpoint), blocked('pilot_queue_binding'));
});

function mockClosedGoalWorkflow(t: TestContext) {
  const workflowId = opaqueWorkflowId(workflowKey(config.environmentId, { scope: path.scope, goalId: path.goalId }));
  const describe = t.mock.fn(() => Promise.resolve({ status: { name: 'COMPLETED' } }));
  t.mock.method(WorkflowClient.prototype, 'getHandle', (id: string) => {
    assert.equal(id, workflowId);
    return { describe };
  });
  return describe;
}

void test('#383 a terminal command binds the successor plan epoch while the membership epoch stays', async t => {
  const pilot = fixture(t, 'ordered');
  const { successor, pinned } = successorPlans();
  pilot.setSuccessor(successor, pinned, 'terminal-successor-b');
  pilot.finishGoal('abandoned');
  const describe = mockClosedGoalWorkflow(t);
  assert.equal(successor.scopeEpoch, epoch + 1);
  // The membership epoch is still the predecessor's. Only the successor plan epoch names this plan.
  await assert.rejects(pilot.abandonPlan(successor, String(epoch)), blocked('pilot_queue_binding'));
  assert.deepEqual(await pilot.abandonPlan(successor, String(successor.scopeEpoch)), { status: 'abandoned', sequence: 4 });
  assert.deepEqual(await pilot.finalizePlan(successor, String(successor.scopeEpoch)), { status: 'abandoned', sequence: 4 });
  assert.equal(describe.mock.callCount(), 2);
});

void test('#383 a terminal command for an original plan still requires the membership epoch', async t => {
  const pilot = fixture(t, 'ordered');
  pilot.finishGoal('abandoned');
  const describe = mockClosedGoalWorkflow(t);
  await assert.rejects(pilot.abandonPlan(plan, String(epoch + 1)), blocked('pilot_queue_binding'));
  assert.deepEqual(await pilot.abandonPlan(plan, String(epoch)), { status: 'abandoned', sequence: 4 });
  assert.equal(describe.mock.callCount(), 1);
});

void test('receipt and reconcile still check stored evidence after main advances', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  await pilot.attempt('export');
  const git = (...args: string[]) => execFileSync('git', ['-C', repository, '-c', 'user.name=Fixture',
    '-c', 'user.email=fixture@example.invalid', ...args], { encoding: 'utf8' }).trim();
  const next = git('commit-tree', baseSha + '^{tree}', '-p', baseSha, '-m', 'Advance fixture main');
  git('update-ref', write.baseRef, next, baseSha);
  t.after(() => { git('update-ref', write.baseRef, baseSha, next); });
  mkdirSync(attempt.inventoryRoot, { recursive: true, mode: 0o700 });
  for (const verb of ['receipt', 'reconcile']) {
    await assert.rejects(pilot.attempt(verb), blocked('inventory_stop_receipt'));
  }
  for (const verb of ['export', 'attest']) {
    await assert.rejects(pilot.attempt(verb), blocked('g5_unverified_base_refresh'));
  }
});

for (const [scenario, title] of [
  ['legacy', '0056 reads back an attempt published under 0055 using the original claim'],
  ['confirmed', '#384 reconcile CLI adopts the confirmed PR when the SQLite receipt is missing'],
  ['quarantined', '#384 adoption readback accepts only the quarantined logical effect'],
  ['push', '#384 reconcile CLI records a matching push with the pull still pending'],
  ['expired-push', '#384 F-02 expired push grants PR-only succession'],
  ['released-push', '#384 F-02 released push grants PR-only succession'],
  ['legacy-prepare', '#384 F-03 baseline prepare gets trusted stop proof'],
  ['conflict', '#384 F-04 pre-delivery ref conflict stays quarantined'],
  ['worker-conflict', '#384 F-04 worker retry sees a conflicting ref before deletion and CLI reconciliation'],
  ['legacy-pre-publish', '#544 resume-claim accepts an Owner proof for a legacy pre-publish denial'],
  ['pre-publish', '#538 resume-claim reconciles a stopped empty diff before granting one successor'],
  ['absent', '#384 reconcile CLI proves absence after SQLite prepare without a PG delivery'],
  ['discarded', '#384 reconcile CLI uses the preserved binding of a discarded SQLite prepare'],
] as const) {
  void test(title, async t => {
    const legacy = scenario === 'legacy';
    const absent = ['absent', 'discarded', 'legacy-prepare', 'conflict', 'worker-conflict'].includes(scenario);
    const successor = scenario === 'expired-push' || scenario === 'released-push';
    const pending = scenario === 'push' || successor;
    const legacyDenial = scenario === 'legacy-pre-publish';
    const prePublish = legacyDenial || scenario === 'pre-publish';
    const stateRoot = join(root, 'd1-executor-state');
    const attemptSettings = prePublish
      ? { ...attempt, inventoryRoot: join(stateRoot, 'inventory'), ledgerPath: join(stateRoot, 'publish.sqlite') }
      : attempt;
    if (prePublish) {
      if (legacyDenial) mkdirSync(stateRoot, { mode: 0o700 });
      else provisionPublishState(stateRoot);
      t.after(() => rmSync(stateRoot, { recursive: true, force: true }));
    }
    const owner = generateKeyPairSync('ed25519');
    const pilot = fixture(t, 'ordered', undefined, legacyDenial ? owner.publicKey : undefined, attemptSettings);
    await pilot.claim();
    const { manifestFile } = await pilot.attempt('export') as { manifestFile: string };
    const manifestBytes = readFileSync(manifestFile, 'utf8');
    const manifest = G5ManifestSchema.parse(JSON.parse(manifestBytes));
    if (scenario === 'confirmed') {
      t.after(() => writeFileSync(manifestFile, manifestBytes));
      const previous = { ...manifest, prompt: 'Write exactly ' + JSON.stringify(dispatch.runId)
        + ' followed by a newline to g5-proof.txt. Do not modify other files.' };
      const save = (value: typeof previous) => writeFileSync(manifestFile, JSON.stringify(value));
      save({ ...previous, queueId: 'other-queue' });
      await assert.rejects(pilot.attemptFor(manifest.request.claimRequestId, 'reconcile'), blocked('attempt_manifest_binding'));
      save({ ...previous, prompt: previous.prompt + ' modified' });
      await assert.rejects(pilot.attemptFor(manifest.request.claimRequestId, 'reconcile'), blocked('attempt_manifest_binding'));
      save(previous);
      await assert.rejects(pilot.attemptFor(manifest.request.claimRequestId, 'attest', now), blocked('attempt_manifest_binding'));
    }
    const legacyId = (kind: string) => canonicalDigest({ task: taskPath, kind: 'g5-pilot-' + kind });
    const { claimRequestId, ...fields } = manifest.request;
    assert.ok(claimRequestId);
    const request = legacy ? { ...fields, version: 1, path: { ...taskPath, executionRunId: legacyId('run') }, invocationId: legacyId('invocation'),
      attemptId: legacyId('attempt'), reservationId: legacyId('reservation'), leaseId: legacyId('lease') } : manifest.request;
    const requestId = legacy ? legacyRequestId : claimRequestId;
    if (legacy) {
      const legacyDir = join(root, 'g5-attempts', path.goalId);
      mkdirSync(legacyDir, { mode: 0o700 });
      t.after(() => rmSync(legacyDir, { recursive: true, force: true }));
      writeFileSync(join(legacyDir, 'manifest.json'), JSON.stringify({ ...manifest, request }), { mode: 0o600 });
      writeFileSync(join(legacyDir, 'request.json'), JSON.stringify(request), { mode: 0o600 });
      assert.equal(ExecutionRequestSchema.safeParse(request).success, false);
      pilot.restoreLegacyClaim();
    }

    const { invocationId, attemptId, sessionId, leaseId, leaseEpoch, worktreeId, provider } = request;
    const { credentialRef, canonicalRef, baseOid, allowedPathsDigest } = manifest.workspace;
    const { queueId, hostId, bootId, daemonId } = attempt;
    const slotNonce = randomUUID();
    const containerId = 'c'.repeat(64);
    const identity = { version: 1, path: request.path, provider, slotNonce, invocationId, attemptId, sessionId, hostId,
      bootId, daemonId, containerId, imageId: 'sha256:' + 'a'.repeat(64), startedAt: start, pid: 1, pgid: 1, processStart: '1' };
    const observation = { attemptId, slotNonce, daemonId, containerId, exited: true, removed: true, everStarted: true,
      exitCode: 0, hostProcesses: 0 };
    const stop = { version: 1, outcome: 'verified_stopped', identity, requestedSignal: 'none', signalDelivery: 'not_requested',
      killed: false, observation, evidence: stopEvidence(observation), recordedAt: now };
    mkdirSync(attemptSettings.inventoryRoot, { recursive: true, mode: 0o700 });
    const record = join(attemptSettings.inventoryRoot, slotNonce + '.json');
    t.after(() => rmSync(record, { force: true }));
    writeFileSync(record, JSON.stringify({ version: 1, slotNonce, phase: 'released', issue: 1, path: request.path, provider,
      tenant: canonicalDigest(gogo), request: invocationId, attemptId, invocationId, sessionId, hostId, bootId, daemonId,
      ...(scenario === 'pre-publish' && { publishStateDigest: digest.parse(capturePublishStateDigest(attemptSettings.ledgerPath)) }),
      containerName: 'g5-' + slotNonce, containerId, identity, stop, updatedAt: now, exitObserved: null, startDispatched: true }),
    { mode: 0o600 });

    const sha = 'b'.repeat(40);
    const binding = { version: 1 as const, path: request.path, repositoryId, canonicalRef, baseOid, queueId, worktreeId, sessionId,
      credentialRef, leaseId, leaseEpoch, allowedPathsDigest };
    const worktreeRoot = new TrustedWorkspaceRegistry([manifest.workspace]).authorizeFor(gogo, binding).worktreeRoot;
    const intent = canonicalDigest({ write, target: pilotTarget, binding, attemptId });
    const publishKey = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: write.key });
    const published = { status: 'published', number: 1, url: 'https://example.invalid/pull/1', sha };
    if (prePublish) {
      if (!legacyDenial) await prepareD1RecoveryLedger(attemptSettings.ledgerPath, 'd1-missing-ledger');
      const artifacts = join(stateRoot, 'artifacts');
      mkdirSync(artifacts, { mode: 0o700 });
      t.after(() => rmSync(artifacts, { recursive: true, force: true }));
      const store = new SavedWorkStore(artifacts, gogo, new TrustedWorkspaceRegistry([manifest.workspace]),
        { assertCurrent: () => undefined });
      const denial = store.recordExecutionDenial(binding, attemptId, InventoryRecordSchema.parse(JSON.parse(
        readFileSync(record, 'utf8'))).stop!, 'publish_diff_denied');
      const verifiedStop = canonicalDigest({ receipt: stop, evidence: denial.evidenceRef });
      pilot.stopClaim(verifiedStop);
      const saved = pilot.persistResumeCheckpoint();
      let observations = 0;
      let observation: unknown;
      const logicalRunId = 'goal-' + workflowKey(config.environmentId, request.path);
      const proofRow = () => ({ attempt_id: attemptId, local_intent: intent, request_digest: canonicalDigest(request),
        verified_stop_digest: verifiedStop, observation_digest: observation,
        logical_intent: publishIntentDigest(write, pilotTarget, request.planDigest, sandboxPublishArguments(write, pilotTarget.repositoryId)) });
      let stoppedForSuccessor = false;
      let quarantines = 0;
      const effectTables = ['action_intents', 'delivery_attempts', 'effect_receipts', 'g5_publish_dispatches',
        'g5_publish_effect_deliveries', 'g5_publish_effect_dispatches', 'g5_publish_quarantines'];
      const effects = new DatabaseSync(':memory:');
      t.after(() => effects.close());
      effects.exec("ATTACH ':memory:' AS v2");
      for (const table of effectTables) effects.exec(`CREATE TABLE v2.${table} (scope_id, goal_id, task_id, action_id)`);
      pilot.remoteState('absent');
      const originalQuery = pilot.sql.query.bind(pilot.sql);
      t.mock.method(pilot.sql, 'query', (statement: string, parameters?: unknown[]) => {
        if (statement.includes('UNION SELECT 1 FROM v2.g5_publish_pull_successors')) {
          return Promise.resolve({ rows: observations ? [{}] : [], rowCount: Number(observations > 0) });
        }
        if (statement.includes('SELECT a.observation_digest')) {
          return Promise.resolve({ rows: observations ? [proofRow()] : [], rowCount: Number(observations > 0) });
        }
        return originalQuery(statement, parameters);
      });
      const controlSql: Sql = {
        query(statement, parameters) {
          const answer = (rows: Record<string, unknown>[]) => Promise.resolve({ rows, rowCount: rows.length });
          if (statement.startsWith('SELECT NOT (')) {
            const bindings = Object.fromEntries((parameters ?? []).map((value, index) => ['$' + (index + 1), String(value)]));
            return answer([{ absent: effects.prepare(statement).get(bindings)?.absent === 1 }]);
          }
          if (statement.includes('FROM v2.goal_heads')) return answer([{ recovery_generation: 0 }]);
          if (statement.includes('FROM v2.scheduler_claims')) return answer([{
            disposition: stoppedForSuccessor ? 'stopped_for_successor' : 'leased', verified_stop_digest: verifiedStop,
          }]);
          if (statement.includes('FROM v2.g5_publish_absences')) {
            assert.deepEqual(parameters?.slice(-2), [requestId, observation]);
            return answer([{}]);
          }
          if (statement.includes('FROM v2.leases')) return answer([{ state: 'released' }]);
          if (statement.includes("SELECT task->>'baseRevision'")) return answer([{ base: write.baseSha }]);
          assert.match(statement, /v2.append_g5_publish_evidence/u);
          if (parameters?.[0] === 'quarantine') {
            quarantines++;
            return answer([{}]);
          }
          assert.equal(parameters?.[0], 'absence');
          observation = z.object({ observation_digest: z.string() }).parse(parameters?.[1]).observation_digest;
          observations++;
          return answer([{}]);
        },
      };
      t.mock.method(ConnectionBroker.prototype, 'run', (_context: unknown, options: { purpose: string }, work: (sql: Sql) => Promise<unknown>) =>
        work(options.purpose === 'dispatch' ? pilot.sql : controlSql));
      if (legacyDenial) {
        await assert.rejects(pilot.attemptFor(requestId, 'reconcile'), blocked('publish_absence_unproven'));
        const before = await pilot.resume(saved);
        assert.equal(observations, 0);
        t.diagnostic('Unassisted resume: ' + JSON.stringify(before) + ', zero absence observations');
        assert.deepEqual(before, { status: 'reconcile_required' });
        const proofFile = join(stateRoot, 'owner-proof.json');
        const proofInput = {
          environmentId: config.environmentId, policyDigest: rolePolicyDigest(config.rolePolicy),
          logicalRunId, checkpointDigest: saved,
          generation: 0, verifiedStopDigest: verifiedStop, stateDigest: digest.parse(capturePublishStateDigest(attemptSettings.ledgerPath)),
          inventory: JSON.parse(readFileSync(record, 'utf8')) as unknown,
          denial: JSON.parse(readFileSync(join(artifacts, diffDenialFile(binding, attemptId)), 'utf8')) as unknown,
        };
        const resume = (proof: unknown) => {
          writeFileSync(proofFile, JSON.stringify(proof), { mode: 0o600 });
          return pilot.attemptFor(requestId, 'resume-claim', saved, '0', 'resume-command', '--legacy-proof', proofFile);
        };
        for (const proof of [legacyAbsenceProof(manifest, proofInput, generateKeyPairSync('ed25519')),
          ...[{ releaseSha: 'a'.repeat(40) }, { attemptId: canonicalDigest('different attempt') }, { generation: 1 }]
            .map(overrides => legacyAbsenceProof(manifest, proofInput, owner, overrides))]) {
          assert.deepEqual(await resume(proof), { status: 'reconcile_required' });
          assert.equal(observations, 0);
        }
        const proof = legacyAbsenceProof(manifest, proofInput, owner);
        const receipt = join(config.custody.directory, 'legacy-deployment-' + attemptId + '.json');
        const bytes = legacyReceiptBytes(proof.deployment);
        assert.deepEqual(await resume(proof), { status: 'reconcile_required' }, 'missing original deployment receipt');
        assert.equal(observations, 0);
        writeFileSync(receipt, bytes, { mode: 0o600 });
        t.after(() => rmSync(receipt, { force: true }));
        assert.deepEqual(await resume(proof), { status: 'reconcile_required' }, 'missing independent pin');
        pilot.pinLegacyDeploymentReceipt(proof.claims.deploymentDigest);
        writeFileSync(receipt, Buffer.concat([bytes, Buffer.from('\n')]));
        assert.deepEqual(await resume(proof), { status: 'reconcile_required' }, 'replacement receipt bytes');
        assert.equal(observations, 0);
        const otherReceipt = legacyReceiptBytes({ ...proof.deployment, requestDigest: canonicalDigest('another request') });
        const otherPin = sha256(otherReceipt);
        writeFileSync(receipt, otherReceipt);
        pilot.pinLegacyDeploymentReceipt(otherPin);
        assert.deepEqual(await resume(legacyAbsenceProof(manifest, proofInput, owner, { deploymentDigest: otherPin })),
          { status: 'reconcile_required' }, 'pinned receipt of another request');
        assert.equal(observations, 0);
        writeFileSync(receipt, bytes);
        pilot.pinLegacyDeploymentReceipt(sha256(bytes));
        for (const table of effectTables) {
          effects.prepare(`INSERT INTO v2.${table} VALUES (?, ?, ?, ?)`)
            .run(scopeKey(request.path.scope), request.path.goalId, request.path.taskId, publishKey);
          try {
            assert.deepEqual(await resume(proof), { status: 'reconcile_required' }, table);
            assert.equal(observations, 0, table);
          } finally { effects.exec(`DELETE FROM v2.${table}`); }
        }
        for (const name of ['publish.sqlite-wal', '.publish-ledger.lock']) {
          const sidecar = join(stateRoot, name);
          await fs.symlink(proofFile, sidecar);
          try {
            assert.deepEqual(await resume(proof), { status: 'reconcile_required' });
            assert.equal(observations, 0);
          } finally { await fs.unlink(sidecar); }
        }
        // #587 F-01: the absence writer asks the scheduler's continuity-aware CP2 check for exactly this tuple, and a
        // refusal there keeps the predecessor in reconciliation.
        const refused = t.mock.method(Scheduler.prototype, 'verifyResumeCheckpoint', () => Promise.resolve(false));
        assert.deepEqual(await resume(proof), { status: 'reconcile_required' }, 'continuity-aware CP2 refused');
        assert.equal(observations, 0);
        assert.equal(refused.mock.callCount(), 1);
        refused.mock.restore();
        const verified = t.mock.method(Scheduler.prototype, 'verifyResumeCheckpoint');
        assert.partialDeepStrictEqual(await resume(proof), { status: 'resumed', leaseEpoch: 2, admitted: true });
        assert.equal(verified.mock.callCount(), 1);
        assert.partialDeepStrictEqual(verified.mock.calls[0]!.arguments[1], { predecessorRequestId: requestId, checkpointDigest: saved,
          expectedGeneration: 0, commandId: 'resume-command' });
        assert.equal(await verified.mock.calls[0]!.result, true);
      }
      const provenance = join(stateRoot, '.publish-ledger.json');
      if (!legacyDenial) {
        await fs.rename(provenance, provenance + '.offline');
        try {
          assert.deepEqual(await pilot.resume(saved), { status: 'reconcile_required' });
          assert.equal(observations, 0);
        } finally { await fs.rename(provenance + '.offline', provenance); }
      }
      const result = await pilot.resume(saved);
      assert.partialDeepStrictEqual(result, { status: 'resumed', resumeFrom: 'claim_successor', predecessorRequestId: requestId,
        checkpointDigest: saved, leaseEpoch: 2, admitted: true });
      assert.deepEqual(await pilot.resume(saved), result);
      assert.equal(observations, 1);

      const executorState = join(root, 'd1-publisher-state');
      const executorLedger = legacyDenial ? join(executorState, 'publish.sqlite') : attemptSettings.ledgerPath;
      const publisher = new SandboxPublisher(executorLedger, () => assert.fail('no remote effect before a successor stops'));
      const observed = digest.parse(observation);
      const proofName = '.legacy-publish-absence-' + observed + '.json';
      const executorProof = join(executorState, proofName);
      const controlProof = join(stateRoot, proofName);
      const install = (proofDigest: string, input: Buffer) => spawnSync(process.execPath,
        ['--import', 'tsx', 'src/entry/execution.ts', 'install-legacy-proof', observed, proofDigest],
        { input, encoding: 'utf8', env: { ...process.env, G5_LEDGER_PATH: executorLedger } });
      if (legacyDenial) {
        provisionPublishState(executorState);
        t.after(() => rmSync(executorState, { recursive: true, force: true }));
        assert.notEqual(capturePublishStateDigest(executorLedger), capturePublishStateDigest(attemptSettings.ledgerPath));
        const bytes = await fs.readFile(controlProof);
        const proofDigest = sha256(bytes);
        const modified = Buffer.concat([bytes, Buffer.from('\n')]);
        assert.equal(install(proofDigest, modified).status, 1);
        await assert.rejects(fs.lstat(executorProof), { code: 'ENOENT' });
        for (let replay = 0; replay < 2; replay++) {
          const result = install(proofDigest, bytes);
          assert.equal(result.status, 0, result.stderr);
          assert.deepEqual(JSON.parse(result.stdout), { status: 'installed', observation: observed, proofDigest });
        }
        assert.deepEqual(await fs.readFile(executorProof), bytes);
      }
      const successorId = admittedSuccessorSchema.parse(result).requestId;
      const nextBinding = { ...binding, leaseEpoch: 2 };
      const publish = (observationDigest: unknown) => publisher.publish({
        write, target: pilotTarget, binding: nextBinding, attemptId: canonicalDigest(successorId),
        logical: { request: ExecutionRequestSchema.parse({ ...request, claimRequestId: successorId, leaseEpoch: 2 }),
          approvedInputDigest: sandboxPublishArguments(write, pilotTarget.repositoryId), approvalPolicyVersion: config.rolePolicy.policyId,
          runId: logicalRunId, deployment: { environmentId: config.environmentId, policyDigest: rolePolicyDigest(config.rolePolicy) } },
        store, runSql: work => work({ query(statement) {
          if (statement.includes("to_regclass('v2.g5_logical_publish_effects')")) return Promise.resolve({ rows: [{ ready: true }], rowCount: 1 });
          assert.match(statement, /FROM v2.scheduler_claim_successions/u);
          return Promise.resolve({ rows: [{ ...proofRow(), successor_lease_epoch: 2, predecessor_lease_epoch: 1,
            predecessor_request_id: requestId, checkpoint_digest: saved, generation: 0, logical_run_id: logicalRunId,
            observation_digest: observationDigest }], rowCount: 1 });
        } }), assertApproval: () => assert.fail('unexpected approval'),
        leases: { withMutation: () => assert.fail('unexpected mutation'), recordStop: () => assert.fail('unexpected release') },
      });
      // A prepared absence uses the old digest and cannot authorize a missing ledger row.
      const preparedAbsence = canonicalDigest({ intent, requestDigest: canonicalDigest(request), target: pilotTarget,
        ref: 'refs/heads/g5/' + publishKey, observation: 'absent' });
      await assert.rejects(publish(preparedAbsence), (error: Error) => {
        assert.match(error.message, /publish_key_conflict/u);
        assert.deepEqual(executionEntryDiagnostic(error, 'execution.submit'), { code: 'G5_UNCLASSIFIED', at: 'execution.submit' });
        return true;
      });
      assert.equal(await publish(observation), undefined);

      if (legacyDenial) {
        const proofConflict = (error: Error) => {
          assert.match(error.message, /publish_key_conflict/u);
          assert.deepEqual(executionEntryDiagnostic(error, 'execution.submit'), { code: 'G5_PUBLISH_PROOF_CONFLICT', at: 'publish.reconcile' });
          return true;
        };
        const bytes = await fs.readFile(controlProof);
        await fs.unlink(executorProof);
        await assert.rejects(publish(observation), proofConflict);
        const modified = Buffer.concat([bytes, Buffer.from('\n')]);
        await fs.writeFile(executorProof, modified, { mode: 0o600 });
        await assert.rejects(publish(observation), proofConflict);
        assert.equal(install(sha256(bytes), bytes).status, 1);
        assert.deepEqual(await fs.readFile(executorProof), modified);
        await fs.writeFile(executorProof, bytes);
        await fs.chmod(executorProof, 0o644);
        await assert.rejects(publish(observation), proofConflict);
        await fs.unlink(executorProof);
        await fs.symlink(controlProof, executorProof);
        await assert.rejects(publish(observation), proofConflict);
        assert.equal(install(sha256(bytes), bytes).status, 1);
        await fs.unlink(executorProof);
        const restored = install(sha256(bytes), bytes);
        assert.equal(restored.status, 0, restored.stderr);
        assert.equal(await publish(observation), undefined);
        return;
      }

      stoppedForSuccessor = true;
      const replay = (refSha: string | null) => reconcilePublishAbsence({ attempt: attemptSettings }, manifest, pilotTarget,
        () => Promise.resolve({ refSha, parents: refSha ? [write.baseSha] : [], content: refSha ? dispatch.runId + '\n' : '', pulls: [] }),
        work => work(controlSql));
      assert.partialDeepStrictEqual(await replay(null), { status: 'absent', observation });
      // The successor has pushed the shared ref but has yet to open the PR.
      await assert.rejects(replay(sha), blocked('publish_absence_unproven'));
      assert.equal(quarantines, 0);
      assert.equal(observations, 1);
      return;
    }
    const ledger = new DatabaseSync(attempt.ledgerPath);
    try {
      ledger.exec(`CREATE TABLE g5_publish (key TEXT PRIMARY KEY, prepared TEXT, receipt TEXT${legacy ? '' :
        `, push_dispatched INTEGER NOT NULL DEFAULT ${Number(!absent)}, pull_dispatched INTEGER NOT NULL DEFAULT ${Number(!absent && !pending)}`})`);
      const prepared = scenario === 'discarded' ? { intent, status: 'discarded' } : { intent, root: worktreeRoot, sha, stop };
      ledger.prepare('INSERT INTO g5_publish (key, prepared, receipt) VALUES (?, ?, ?)').run(publishKey,
        JSON.stringify(prepared), legacy ? JSON.stringify(published) : null);
    } finally { ledger.close(); }
    t.after(() => rmSync(attempt.ledgerPath, { force: true }));

    pilot.receiptRows.set('executions', { body: { version: 1, path: request.path, agentId: manifest.agentId,
      planDigest: request.planDigest, scopeEpoch: epoch, leaseEpoch, state: 'succeeded', sessionId,
      isolation: { version: 1, scope: gogo, queueId, credentialId: credentialRef, repositoryId, worktreeId, leaseId },
      invocationId, fixRoundId: null, requestedModel: model, servedModel: model } });
    const leaseState = pending && scenario !== 'released-push' || scenario === 'legacy-prepare' ? 'held' : 'released';
    const expired = scenario === 'expired-push';
    pilot.receiptRows.set('leases', { state: leaseState, launch_intent: attemptId, launch_started: true,
      body: { version: 1, path: request.path, leaseId, holder: worker, worktreeId, epoch: leaseEpoch, scopeEpoch: epoch,
        state: leaseState, acquiredAt: start, expiresAt: now } });
    if (!absent) pilot.receiptRows.set('delivery_attempts', { lease_id: leaseId, lease_epoch: leaseEpoch, action_id: publishKey,
      attempt_id: attemptId, status: pending ? null : 'confirmed', evidence_digest: canonicalDigest(published),
      body: { version: 1, kind: 'g5_publish', intent, sha } });

    if (scenario === 'quarantined') {
      pilot.useControlFixture();
      const delivery = pilot.receiptRows.get('delivery_attempts');
      pilot.receiptRows.set('delivery_attempts', { ...delivery, status: 'quarantined', evidence_digest: canonicalDigest({ conflict: true }) });
      pilot.receiptRows.set('g5_publish_dispatches', { marker: true });
      const readback = () => pilot.attemptFor(requestId, 'adopt-readback');
      // Without an Owner adoption, reconciliation still refuses the quarantined delivery.
      await assert.rejects(pilot.attemptFor(requestId, 'reconcile'), blocked('publish_dispatch_binding'));
      // A different ref, a missing ref and a branch without its pull request are not this effect.
      for (const remote of ['conflict', 'absent', 'push', 'offline'] as const) {
        pilot.remoteState(remote);
        await assert.rejects(readback(), blocked(remote === 'offline' ? 'remote_readback' : 'remote_receipt_binding'));
      }
      pilot.remoteState('published');
      const proof = await readback() as Record<string, unknown>;
      assert.deepEqual({ ...proof, readbackDigest: null }, { taskId: taskPath.taskId, actionId: publishKey, readbackDigest: null,
        receiptDigest: canonicalDigest(published) });
      assert.match(String(proof.readbackDigest), /^[a-f0-9]{64}$/u);
      assert.deepEqual(await readback(), proof);
      assert.equal(pilot.evidenceWrites.length, 2);
      assert.equal(pilot.evidenceWrites[0]?.[0], 'pull');
      assert.equal(pilot.evidenceWrites[0]?.[8], canonicalDigest({ conflict: true }));
      assert.deepEqual(pilot.evidenceWrites[0], pilot.evidenceWrites[1]);
      return;
    }
    if (absent || pending) {
      let observations = 0;
      let successorProofs = 0;
      let quarantined = false;
      let released = false;
      pilot.remoteState(scenario === 'conflict' || scenario === 'worker-conflict' ? 'conflict' : absent ? 'absent' : 'push');
      if (pending) pilot.receiptRows.set('g5_publish_dispatches', { marker: true });
      t.mock.method(ConnectionBroker.prototype, 'run', (_context: unknown, _options: unknown, work: (sql: Sql) => Promise<unknown>) => work({
        query(statement: string, parameters?: unknown[]) {
          const answer = (rows: Record<string, unknown>[]) => Promise.resolve({ rows, rowCount: rows.length });
          if (statement.includes('FROM v2.goal_heads')) return answer([{ recovery_generation: 0 }]);
          if (statement.includes('FROM v2.scheduler_claims')) return answer([{ disposition: 'leased', verified_stop_digest: intent }]);
          if (statement.includes('FROM v2.leases')) return answer([{ state: leaseState, expired }]);
          if (statement.includes('FROM v2.g5_publish_quarantines')) return answer(quarantined ? [{}] : []);
          if (statement.includes('UPDATE v2.leases')) { released = true; return answer([{}]); }
          if (statement.includes('v2.attest_g5_inventory_stop')) {
            assert.equal(released, true);
            assert.deepEqual(parameters?.slice(2), [requestId, canonicalDigest(request), canonicalDigest({ stop, binding })]);
            return answer([{ attestation: intent }]);
          }
          if (statement.includes('v2.reconcile_scheduler_claim')) return answer([{ reconciled: true }]);
          if (statement.includes('FROM v2.g5_publish_effect_dispatches WHERE')) return answer([]);
          if (statement.includes('FROM v2.delivery_attempts d')) return answer(pending ? [{}] : []);
          if (statement.includes('FROM v2.effect_receipts')) return answer([]);
          if (statement.startsWith("SELECT task->>'baseRevision' AS base")) {
            // The approved plan keeps the base it was approved on.
            assert.deepEqual(parameters?.slice(2), [path.planId, request.planDigest, taskPath.taskId]);
            return answer([{ base: plan.tasks[0]!.baseRevision }]);
          }
          assert.match(statement, /v2.append_g5_publish_evidence/u);
          const [kind, payload, , claim, requestHash, attempt] = parameters ?? [];
          assert.deepEqual([claim, requestHash, attempt], [requestId, canonicalDigest(request), attemptId]);
          assert.partialDeepStrictEqual(payload, { action_id: publishKey });
          if (kind === 'quarantine') quarantined = true;
          else if (kind === 'successor') {
            assert.partialDeepStrictEqual(payload, { head_sha: sha, request_id: requestId });
            successorProofs++;
          } else {
            assert.equal(kind, pending ? 'push' : 'absence');
            observations++;
          }
          return answer([{}]);
        },
      }));
      if (scenario === 'worker-conflict') {
        let refSha: string | null = 'f'.repeat(40);
        const restart = () => new SandboxPublisher(attempt.ledgerPath, () => Promise.resolve({
          readRef: ref => { assert.equal(ref, 'refs/heads/g5/' + publishKey); return Promise.resolve(refSha); },
          findPulls: () => Promise.resolve([]),
          push: () => assert.fail('unexpected push'), createPull: () => assert.fail('unexpected pull'),
        }));
        const sql: Sql = { query: statement => {
          if (statement === "SELECT to_regclass('v2.g5_logical_publish_effects') IS NOT NULL AS ready") {
            return Promise.resolve({ rows: [{ ready: true }], rowCount: 1 });
          }
          if (statement.includes('FROM v2.goal_heads') || statement.includes('FROM v2.leases')) {
            return Promise.resolve({ rows: [{}], rowCount: 1 });
          }
          assert.match(statement, /FROM v2.(scheduler_claim_successions|g5_publish_quarantines|delivery_attempts)/u);
          return Promise.resolve({ rows: [], rowCount: 0 });
        } };
        const retry = () => restart().publish({ write, target: pilotTarget, binding, attemptId,
          logical: { runId: dispatch.runId, request: ExecutionRequestSchema.parse(request),
            approvedInputDigest: sandboxPublishArguments(write, pilotTarget.repositoryId), approvalPolicyVersion: config.rolePolicy.policyId },
          store: new SavedWorkStore(root, gogo, new TrustedWorkspaceRegistry([manifest.workspace]), { assertCurrent: () => assert.fail('unexpected stop check') }),
          runSql: work => work(sql), assertApproval: () => assert.fail('unexpected approval check'),
          leases: { withMutation: () => assert.fail('unexpected mutation'), recordStop: () => assert.fail('unexpected release') },
        });
        await assert.rejects(retry(), /publish_readback_conflict/u);
        refSha = null;
        pilot.remoteState('absent');
        await assert.rejects(pilot.attemptFor(requestId, 'reconcile'), blocked('publish_readback_conflict'));
        await assert.rejects(retry(), /publish_readback_conflict/u);
        assert.deepEqual([observations, successorProofs], [0, 0]);
        return;
      }
      if (scenario === 'conflict') {
        await assert.rejects(pilot.attemptFor(requestId, 'reconcile'), blocked('publish_absence_unproven'));
        pilot.remoteState('absent');
        await assert.rejects(pilot.attemptFor(requestId, 'reconcile'), blocked('publish_readback_conflict'));
        assert.equal(observations, 0);
        return;
      }
      assert.partialDeepStrictEqual(await pilot.attemptFor(requestId, 'reconcile'),
        { status: pending ? 'pull_pending' : 'absent', ...(successor && { successorRequired: true }) });
      assert.equal(released, expired || scenario === 'legacy-prepare');
      assert.equal(successorProofs, Number(successor));
      assert.equal(observations, 1);
      return;
    }

    if (!legacy) {
      let adopted: unknown;
      t.mock.method(ConnectionBroker.prototype, 'run', (_context: unknown, _options: unknown, work: (sql: Sql) => Promise<unknown>) => work({
        query(statement: string, parameters?: unknown[]) {
          if (statement.includes('FROM v2.g5_publish_quarantines') || statement.includes('FROM v2.effect_receipts')) {
            return Promise.resolve({ rows: [], rowCount: 0 });
          }
          if (statement.includes('FROM v2.goal_heads') || statement.includes('FROM v2.delivery_attempts d')) {
            return Promise.resolve({ rows: [{}], rowCount: 1 });
          }
          if (statement.includes('FROM v2.leases')) return Promise.resolve({ rows: [{ state: 'released' }], rowCount: 1 });
          if (statement.includes('v2.append_g5_publish_evidence')) {
            assert.partialDeepStrictEqual(parameters?.[1], { receipt_digest: canonicalDigest(published) });
            if (parameters?.[0] === 'adopted') {
              adopted = z.object({ receipt: z.json() }).parse(parameters[1]).receipt;
              pilot.receiptRows.set('g5_publish_adopted_receipts', { receipt: adopted });
            } else assert.equal(parameters?.[0], 'pull');
            return Promise.resolve({ rows: [{}], rowCount: 1 });
          }
          assert.match(statement, /v2.attest_g5_readback/u);
          assert.equal(parameters?.[4], publishKey);
          assert.equal(parameters?.[5], canonicalDigest(published));
          return Promise.resolve({ rows: [{ completed: true }], rowCount: 1 });
        },
      }));
      assert.partialDeepStrictEqual(await pilot.attemptFor(requestId, 'reconcile'),
        { path: request.path, attemptId, leaseId, preparedSha: sha, published, ref: 'refs/heads/g5/' + publishKey });
      pilot.remoteState('offline');
      assert.partialDeepStrictEqual(await pilot.attemptFor(requestId, 'receipt'), { attemptId, published });
      return;
    }
    const receipt = await pilot.attemptFor(requestId, 'receipt') as Record<string, unknown>;
    assert.partialDeepStrictEqual(receipt, { path: request.path, attemptId, leaseId, preparedSha: sha, published });
    assert.deepEqual(await pilot.attemptFor(requestId, 'reconcile'), { ...receipt, ref: 'refs/heads/g5/' + publishKey });
    await assert.rejects(pilot.attemptFor('wrong-claim-id', 'receipt'), blocked('attempt_export_required'));
    await assert.rejects(pilot.attemptFor(requestId, 'attest', now), blocked('attempt_export_required'));
  });
}

void test('an expired active claim cannot replay before reassignment', async t => {
  const pilot = fixture(t, 'ordered');
  const claim = await pilot.scheduler.claim(workerContext, { queues: [queue] }, 'worker-a');
  assert.ok(claim);
  pilot.expireClaim();
  assert.equal(await pilot.scheduler.admit(workerContext, claim), false);
  assert.equal(await pilot.scheduler.claim(workerContext, { queues: [queue] }, claim.requestId), null);
});

void test('F-05 attest rejects an overlong worker proof before invoking the issuer', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  await pilot.attempt('export');
  const before = signatureCount();
  const expiry = new Date(Date.now() + 11 * 60_000).toISOString();
  await assert.rejects(pilot.attempt('attest', expiry), blocked('worker_proof_expiry'));
  assert.equal(signatureCount(), before);
});

void test('F-06 the exported manifest enforces workspace_path_denied', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { manifestFile, worktree } = await pilot.attempt('export') as { manifestFile: string; worktree: string };
  const { request, workspace, queueId, prompt } = G5ManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  const { path, repositoryId, worktreeId, sessionId, leaseId, leaseEpoch } = request;
  const { canonicalRef, baseOid, credentialRef, allowedPathsDigest } = workspace;
  const binding = { version: 1 as const, path, repositoryId, worktreeId, sessionId, leaseId, leaseEpoch,
    canonicalRef, baseOid, credentialRef, allowedPathsDigest, queueId };
  const registry = new TrustedWorkspaceRegistry([workspace]);
  assert.equal(registry.assertPath(path.scope, binding, write.file), join(worktree, write.file));
  assert.throws(() => registry.assertPath(path.scope, binding, 'package.json'), /workspace_path_denied/u);
  const git = (...args: string[]) => execFileSync('git', args, { cwd: worktree, encoding: 'utf8' });
  const head = git('rev-parse', 'HEAD');
  const index = git('ls-files', '--stage');
  const commands = prompt.split('\n').filter(line => line.startsWith('printf '));
  assert.equal(commands.length, 2);
  assert.match(commands[1]!, /\| cmp -s - g5-proof\.txt$/u);
  assert.match(prompt, /uncommitted/u);
  execFileSync('/bin/sh', ['-ec', commands.join('\n')], { cwd: worktree });
  assert.equal(readFileSync(join(worktree, write.file), 'utf8'), dispatch.runId + '\n');
  assert.equal(git('status', '--porcelain'), '?? g5-proof.txt\n');
  assert.equal(git('rev-parse', 'HEAD'), head);
  assert.equal(git('ls-files', '--stage'), index);
});

void test('F-02 attests the exported manifest, reaches the entry broker, and binds the worker session', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  const { manifestFile, requestFile, worktree } = await pilot.attempt('export') as {
    manifestFile: string; requestFile: string; worktree: string;
  };
  const manifest = G5ManifestSchema.parse(JSON.parse(readFileSync(manifestFile, 'utf8')));
  assert.deepEqual(manifest.subject, worker);
  const expiry = new Date(Date.now() + 60_000).toISOString();
  const before = signatureCount();
  const proof = await pilot.attempt('attest', expiry) as { proofFile: string };
  assert.deepEqual(await pilot.attempt('attest', expiry), proof);
  assert.partialDeepStrictEqual(JSON.parse(readFileSync(proof.proofFile, 'utf8')), {
    claims: { channel: 'worker', subject: worker, sessionId: workerContext.sessionId,
      requestDigest: canonicalDigest(manifest.request), expiresAt: expiry },
  });
  const save = (name: string, value: unknown) => {
    const file = join(root, name);
    writeFileSync(file, Buffer.isBuffer(value) ? value : JSON.stringify(value), { mode: 0o600 });
    return file;
  };
  const journal = join(root, 'journal');
  mkdirSync(journal, { mode: 0o700 });
  const witness = join(root, 'witness');
  const journalKey = Buffer.alloc(32);
  await new FileDenialJournal(journal, witness, journalKey).initialize();
  const effects = join(root, 'effects.json');
  const host = { G5_TEST_ROOT: root, G5_TEST_TREE: worktree, G5_TEST_EFFECTS: effects, G5_TEST_REQUEST: requestFile,
    G5_TEST_OFFLINE_POSTGRES: '1', G5_WORKER_PROOF: proof.proofFile, G5_WORKER_PUBLIC_KEY: workerProofPublicKey,
    G5_POLICY_PATH: save('entry-policy.json', { environmentId: config.environmentId, rolePolicy }),
    G5_PG_CONFIG_PATH: save('entry-pg.json', { url: 'postgresql://fixture.invalid/g5' }),
    G5_JOURNAL_ROOT: journal, G5_JOURNAL_WITNESS: witness, G5_JOURNAL_KEY: save('journal.key', journalKey),
    G5_STOP_AUTHORITY_KEY: save('stop-authority.key', stopAuthorityKey),
    G5_USAGE_BINDING_PATH: save('usage.json', { path: { scope: config.scope, goalId: manifest.request.path.goalId },
      billingAccountId: 'fixture-codex', costCenterId: 'fixture-builder', grant: manifest.agentGrant }),
    G5_INVENTORY_ROOT: attempt.inventoryRoot, G5_ARTIFACT_ROOT: join(root, 'artifacts'), G5_SLOT_PATH: join(root, 'slots.sqlite'),
    G5_LEDGER_PATH: attempt.ledgerPath, G5_CREDENTIAL_STATE: join(root, 'credentials'),
    G5_CREDENTIAL_REF: dispatch.credentialRef, G5_CREDENTIAL_TENANT: canonicalDigest(config.scope),
    G5_DOCKER_BINARY: join(root, 'fixture-docker'), G5_COLIMA_BINARY: join(root, 'fixture-colima'),
    G5_DAEMON_ID: attempt.daemonId, G5_HOST_ID: attempt.hostId, G5_BOOT_ID: attempt.bootId, G5_EGRESS_PREFIX: 'g5-fixture',
    G5_WORKLOAD_IMAGE: `sha256:${'a'.repeat(64)}`, G5_EGRESS_IMAGE: `sha256:${'b'.repeat(64)}` };
  const invoke = (file: string) => {
    rmSync(effects, { force: true });
    const child = spawnSync(process.execPath, ['--import', 'tsx', '--import', './test/integration/fixtures/g5-preload-driver.ts',
      '--import', './src/entry/g5-host-preload.ts', 'src/entry/execution.ts', requestFile], {
      encoding: 'utf8', timeout: 10_000, env: { ...process.env, ...host, G5_MANIFEST_PATH: file },
    });
    assert.ifError(child.error);
    assert.equal(child.status, 1, child.stderr);
    assert.deepEqual(JSON.parse(child.stdout), { status: 'denied', reason: 'policy_unavailable' });
    return JSON.parse(readFileSync(effects, 'utf8')) as Record<string, unknown>;
  };
  assert.partialDeepStrictEqual(invoke(manifestFile), { postgresConnections: 1, launches: 0, pulls: 0 });
  assert.partialDeepStrictEqual(invoke(save('missing-subject.json', { ...manifest, subject: undefined })), {
    postgresConnections: 0, launches: 0, pulls: 0,
  });
  pilot.changeSession();
  await assert.rejects(pilot.attempt('attest', expiry), blocked('attempt_manifest_binding'));
  assert.equal(signatureCount(), before + 1);
});

function blocked(reason: string) {
  return (error: unknown) => error instanceof PilotBlocked && error.message === reason;
}

void test('#383 pilot forwards recorded base evidence to ordered Goal ingress', async t => {
  const pilot = fixture(t, 'ordered');
  const commandId = 'observed-base-movement';
  const command = { path: { scope: path.scope, goalId: path.goalId }, commandId, eventId: commandId,
    correlationId: commandId, expectedRevision: 3, kind: 'record_replan_evidence',
    source: { evidenceId: commandId, revision: 1, digest: canonicalDigest('reviewed base movement') } };
  const file = join(root, commandId + '.json');
  writeFileSync(file, JSON.stringify(command), { mode: 0o600 });
  const receipt = { delivery: 'sent' };
  const submit = t.mock.method(GoalIngress.prototype, 'submit', (context: unknown, input: unknown) => {
    assert.equal(context, workerContext);
    assert.deepEqual(input, command);
    return Promise.resolve(receipt);
  });
  assert.deepEqual(await pilot.replan(file), receipt);
  assert.equal(submit.mock.callCount(), 1);
});

for (const [grantId, reason] of [[approval.authorization.grantId, 'approve/owner-review'], [agent.grantId, 'use/agent']] as const) {
  void test('#379 await-claim checks ' + reason + ' before allocating an ordered task', async t => {
    const pilot = fixture(t, 'ordered');
    pilot.revoke(grantId);
    await assert.rejects(pilot.claim(), blocked(reason));
    assert.equal(pilot.claimCount(), 0);
  });
}

void test('F-01 blocks the first claim when repository dispatch is revoked after ordered admission', async t => {
  const pilot = fixture(t, 'ordered');
  pilot.revoke();
  await assert.rejects(pilot.claim(), blocked('dispatch/repository'));
  assert.equal(pilot.claimCount(), 0);
});

void test('F-01 blocks replay when repository dispatch is revoked after a claim', async t => {
  const pilot = fixture(t, 'ordered');
  const receipt = await pilot.claim();
  assert.partialDeepStrictEqual(receipt, { admitted: true });
  assert.deepEqual(await pilot.claim(), receipt);
  pilot.revoke();
  await assert.rejects(pilot.claim(), blocked('dispatch/repository'));
  assert.equal(pilot.claimCount(), 1);
});

void test('F-01 blocks admission when repository dispatch is revoked between claim and admit', async t => {
  const pilot = fixture(t, 'ordered');
  pilot.revokeOnClaim();
  await assert.rejects(pilot.claim(), blocked('dispatch/repository'));
  assert.equal(pilot.claimCount(), 1);
});

void test('#420 concurrent abandon replays the projected sequence when the worker reads terminal evidence', async t => {
  const pilot = fixture(t, 'ordered');
  // The concurrent caller has already closed the workflow that projected the abandon.
  const describe = mockClosedGoalWorkflow(t);
  assert.deepEqual(await pilot.abandonDuringProofRead(), { status: 'abandoned', sequence: 4 });
  assert.equal(describe.mock.callCount(), 1);
});

void test('#422 finalize replays a completed projection with an outstanding Temporal completion', async t => {
  const pilot = fixture(t, 'ordered');
  pilot.mockFinalizeControl();
  const workflowId = opaqueWorkflowId(workflowKey(config.environmentId, { scope: path.scope, goalId: path.goalId }));
  const runId = '11111111-1111-4111-8111-111111111111';
  pilot.finishGoal('completed', runId);
  let closed = false;
  let polling = false;
  let startWaiting!: () => void;
  let complete!: () => void;
  const waiting = new Promise<void>(resolve => { startWaiting = resolve; });
  const completion = new Promise<void>(resolve => { complete = resolve; });
  const describe = t.mock.fn(() => Promise.resolve({ runId, status: { name: closed ? 'COMPLETED' : 'RUNNING' } }));
  const result = t.mock.fn(() => {
    assert.ok(polling, 'the original workflow needs a poller after SQL projection');
    startWaiting();
    return completion;
  });
  t.mock.method(WorkflowClient.prototype, 'getHandle', (id: string, run?: string) => {
    assert.equal(id, workflowId);
    if (run !== undefined) assert.equal(run, runId);
    return { describe, result };
  });
  t.mock.method(NativeConnection, 'connect', () => Promise.resolve({ close: () => Promise.resolve() }));
  const start = t.mock.method(Worker, 'create', () => Promise.resolve({
    async runUntil<T>(work: () => Promise<T>) {
      polling = true;
      try { return await work(); }
      finally { polling = false; }
    },
  }));
  const terminal = { status: 'completed', sequence: 4 };
  const finalization = pilot.finalizePlan(plan, String(epoch));
  try {
    assert.equal(await Promise.race([waiting, finalization]), undefined,
      'finalize returned while the original Temporal workflow was still RUNNING');
    assert.ok(polling);
  } finally {
    closed = true;
    complete();
  }
  assert.deepEqual(await finalization, terminal);
  assert.deepEqual(await pilot.finalizePlan(plan, String(epoch)), terminal);
  assert.equal(result.mock.callCount(), 1);
  assert.equal(start.mock.callCount(), 1);
});

void test('#422 finalize replays a completed projection after Temporal retention', async t => {
  const pilot = fixture(t, 'ordered');
  pilot.mockFinalizeControl();
  pilot.finishGoal('completed', '33333333-3333-4333-8333-333333333333');
  const workflowId = opaqueWorkflowId(workflowKey(config.environmentId, { scope: path.scope, goalId: path.goalId }));
  let failure: Error = new WorkflowNotFoundError('expired', workflowId, undefined);
  t.mock.method(WorkflowClient.prototype, 'getHandle', (id: string) => {
    assert.equal(id, workflowId);
    return { describe: () => Promise.reject(failure) };
  });
  const start = t.mock.method(Worker, 'create', () => Promise.reject(new Error('unexpected poller')));
  assert.deepEqual(await pilot.finalizePlan(plan, String(epoch)), { status: 'completed', sequence: 4 });
  // Only a missing history proves closure. An unreachable frontend still blocks by name.
  failure = new Error('frontend unavailable');
  await assert.rejects(pilot.finalizePlan(plan, String(epoch)), blocked('terminal_workflow_pending'));
  assert.equal(start.mock.callCount(), 0);
});

void test('#422 finalize never adopts an open workflow from another lineage', async t => {
  const pilot = fixture(t, 'ordered');
  pilot.mockFinalizeControl();
  pilot.finishGoal('completed', '11111111-1111-4111-8111-111111111111');
  const other = '22222222-2222-4222-8222-222222222222';
  let status = 'RUNNING';
  t.mock.method(WorkflowClient.prototype, 'getHandle', () => ({
    describe: () => Promise.resolve({ runId: other, status: { name: status },
      raw: { workflowExecutionInfo: { firstRunId: other } } }),
  }));
  const start = t.mock.method(Worker, 'create', () => Promise.reject(new Error('unexpected poller')));
  await assert.rejects(pilot.finalizePlan(plan, String(epoch)), blocked('terminal_workflow_pending'));
  // A closed run has nothing left to deliver: the SQL projection stays the answer, as before.
  status = 'COMPLETED';
  assert.deepEqual(await pilot.finalizePlan(plan, String(epoch)), { status: 'completed', sequence: 4 });
  assert.equal(start.mock.callCount(), 0);
});

for (const status of ['TERMINATED', 'FAILED', 'TIMED_OUT', 'CANCELLED'] as const) {
  void test('#422 finalize blocks a completed projection whose Temporal run closed as ' + status, async t => {
    const pilot = fixture(t, 'ordered');
    pilot.mockFinalizeControl();
    const runId = '11111111-1111-4111-8111-111111111111';
    pilot.finishGoal('completed', runId);
    let open = false;
    t.mock.method(WorkflowClient.prototype, 'getHandle', () => ({
      describe: () => Promise.resolve({ runId, status: { name: open ? 'RUNNING' : status } }),
      result: () => Promise.reject(new WorkflowFailedError(status, new TerminatedFailure(status), 'NON_RETRYABLE_FAILURE')),
    }));
    t.mock.method(NativeConnection, 'connect', () => Promise.resolve({ close: () => Promise.resolve() }));
    const start = t.mock.method(Worker, 'create', () => Promise.resolve({ runUntil: <T>(work: () => Promise<T>) => work() }));
    await assert.rejects(pilot.finalizePlan(plan, String(epoch)), blocked('terminal_workflow_abnormal'));
    assert.equal(start.mock.callCount(), 0);
    // The waiter that watched the same run close reports the same verdict.
    open = true;
    await assert.rejects(pilot.finalizePlan(plan, String(epoch)), blocked('terminal_workflow_abnormal'));
    assert.equal(start.mock.callCount(), 1);
  });
}

for (const [verb, phase] of [['finalize', 'cancelled'], ['abandon', 'abandoned']] as const) {
  const label = '#422 ' + verb + ' of a projected ' + phase + ' Goal ';
  const runId = '11111111-1111-4111-8111-111111111111';
  const terminal = { status: phase, sequence: 4 };
  const setup = (t: TestContext, describe: () => Promise<unknown>, result: () => Promise<unknown>) => {
    const pilot = fixture(t, 'ordered');
    pilot.useControlFixture();
    pilot.finishGoal(phase, runId);
    t.mock.method(WorkflowClient.prototype, 'getHandle', () => ({ describe, result }));
    t.mock.method(NativeConnection, 'connect', () => Promise.resolve({ close: () => Promise.resolve() }));
    let polling = false;
    const start = t.mock.method(Worker, 'create', () => Promise.resolve({
      async runUntil<T>(work: () => Promise<T>) {
        polling = true;
        try { return await work(); }
        finally { polling = false; }
      },
    }));
    return { run: () => verb === 'finalize' ? pilot.finalizePlan(plan, String(epoch)) : pilot.abandon(),
      start, polling: () => polling };
  };

  void test(label + 'keeps a poller until the open run closes', async t => {
    let closed = false;
    let startWaiting!: () => void;
    let complete!: () => void;
    const waiting = new Promise<void>(resolve => { startWaiting = resolve; });
    const completion = new Promise<void>(resolve => { complete = resolve; });
    const pilot = setup(t, () => Promise.resolve({ runId, status: { name: closed ? 'COMPLETED' : 'RUNNING' } }), () => {
      assert.ok(pilot.polling(), 'the original workflow needs a poller after SQL projection');
      startWaiting();
      return completion;
    });
    const pending = pilot.run();
    try {
      assert.equal(await Promise.race([waiting, pending]), undefined, verb + ' returned while the Temporal workflow was still RUNNING');
    } finally {
      closed = true;
      complete();
    }
    assert.deepEqual(await pending, terminal);
    assert.equal(pilot.start.mock.callCount(), 1);
  });

  void test(label + 'blocks as pending when the open run cannot get a poller connection', async t => {
    const pilot = fixture(t, 'ordered');
    pilot.useControlFixture();
    pilot.finishGoal(phase, runId);
    const describe = t.mock.fn(() => Promise.resolve({ runId, status: { name: 'RUNNING' } }));
    const result = t.mock.fn(() => Promise.reject(new Error('unexpected wait')));
    t.mock.method(WorkflowClient.prototype, 'getHandle', () => ({ describe, result }));
    const failure = new Error('poller connection unavailable');
    const connect = t.mock.method(NativeConnection, 'connect', () => Promise.reject(failure));
    const run = () => verb === 'finalize' ? pilot.finalizePlan(plan, String(epoch)) : pilot.abandon();
    await assert.rejects(run(), { name: 'Error', message: 'terminal_workflow_pending', cause: failure });
    assert.equal(describe.mock.callCount(), 1);
    assert.equal(connect.mock.callCount(), 1);
    assert.equal(result.mock.callCount(), 0);
  });

  void test(label + 'returns the projection once the run is closed or retained away', async t => {
    let gone = false;
    const describe = t.mock.fn(() => gone ? Promise.reject(new WorkflowNotFoundError('expired', 'goal', undefined))
      : Promise.resolve({ runId, status: { name: 'COMPLETED' } }));
    const pilot = setup(t, describe, () => Promise.reject(new Error('unexpected wait')));
    assert.deepEqual(await pilot.run(), terminal);
    assert.equal(describe.mock.callCount(), 1, 'confirm COMPLETED before returning the projection');
    gone = true;
    assert.deepEqual(await pilot.run(), terminal);
    assert.equal(describe.mock.callCount(), 2, 'check for retained history before returning the projection');
    assert.equal(pilot.start.mock.callCount(), 0);
  });

  void test(label + 'blocks on an abnormal close, an unreachable frontend and another open lineage', async t => {
    let reply: () => Promise<unknown> = () => Promise.reject(new Error('frontend unavailable'));
    const pilot = setup(t, () => reply(), () => Promise.reject(new Error('unexpected wait')));
    await assert.rejects(pilot.run(), blocked('terminal_workflow_pending'));
    const other = '22222222-2222-4222-8222-222222222222';
    reply = () => Promise.resolve({ runId: other, status: { name: 'RUNNING' }, raw: { workflowExecutionInfo: { firstRunId: other } } });
    await assert.rejects(pilot.run(), blocked('terminal_workflow_pending'));
    for (const status of ['TERMINATED', 'FAILED', 'TIMED_OUT', 'CANCELLED']) {
      reply = () => Promise.resolve({ runId, status: { name: status } });
      await assert.rejects(pilot.run(), blocked('terminal_workflow_abnormal'), status);
    }
    assert.equal(pilot.start.mock.callCount(), 0);
  });
}

for (const phase of ['completed', 'cancelled', 'abandoned'] as const) {
  void test('#384 await-claim refuses a ' + phase + ' Goal without waiting for admission', async t => {
    const pilot = fixture(t, 'ordered');
    const claim = await pilot.claim();
    pilot.finishGoal(phase);
    const started = Date.now();
    // Terminal wins over a later revoke. The same request cannot replay its claim.
    await assert.rejects(pilot.claim(), blocked('goal_terminal'));
    pilot.revoke();
    await assert.rejects(pilot.claim(), blocked('goal_terminal'));
    await assert.rejects(pilot.claim('pilot-dispatch-after-terminal'), blocked('goal_terminal'));
    assert.ok(Date.now() - started < 5_000);
    assert.equal(pilot.claimCount(), 1);
    assert.ok(claim);
  });
}

void test('await-claim checks repository revocation even when the claim cannot replay', async t => {
  const pilot = fixture(t, 'ordered');
  await pilot.claim();
  pilot.expireClaim();
  await assert.rejects(pilot.claim(), blocked('scheduler_claim'));
  pilot.revoke();
  await assert.rejects(pilot.claim(), blocked('dispatch/repository'));
  assert.equal(pilot.claimCount(), 1);
});

void test('F-02 prepare blocks missing plan.admit with zero Goals', async t => {
  const pilot = fixture(t, 'empty', { ...rolePolicy, operations: rolePolicy.operations.filter(row => row.operationId !== 'plan.admit') });
  const result = await pilot.prepare().catch((error: unknown) => error);
  assert.equal(pilot.goals(), 0);
  assert.ok(result instanceof PilotBlocked);
  assert.equal(result.message, 'plan.admit');
});

void test('#334 prepare blocks a planning service that omits the pinned proof acceptance', async t => {
  const pilot = fixture(t, 'missing-acceptance');
  await assert.rejects(pilot.prepare(), blocked('pilot_brief_acceptance'));
});

void test('#487 prepare publishes a command that verifies the exact proof bytes', async t => {
  const pilot = fixture(t, 'prepare');
  const result = await pilot.prepare();
  const { planDigest: publishedDigest } = z.object({ planDigest: z.string() }).parse(result);
  const bytes = pilot.publishedPlan();
  assert.equal(sha256(bytes), publishedDigest);
  const published = PlanVersionSchema.parse(JSON.parse(bytes));
  const task = published.tasks[0]!;
  await verifyPilotProofBytes(t, task.commands[0]!.argv, write.file, dispatch.runId, publishedDigest);
  assert.deepEqual(await pilot.prepare(), result);
  assert.deepEqual(pilot.publishedPlan(), bytes);
});

void test('#487 F-01 prepare replay rejects a published root plan with the legacy verifier', async t => {
  const pilot = fixture(t, 'prepare');
  const task = plan.tasks[0]!;
  const legacyPlan = { ...plan, tasks: [{ ...task, commands: [{ commandId: 'verify-file', argv: ['test', '-s', write.file] }],
    dod: [{ ...task.dod[0]!, assertion: 'Only the approved proof file may change.' }] }] };
  pilot.seedPublishedPlan(legacyPlan);
  await assert.rejects(pilot.prepare(), blocked('pilot_plan_binding'));
  assert.equal(sha256(pilot.publishedPlan()), planDigest(legacyPlan));
});

void test('F-03 prepare refuses a shorter configured expiry for the same run', async t => {
  const pilot = fixture(t, 'retry');
  await assert.rejects(pilot.prepare(), pilot.create);
  await assert.rejects(pilot.prepare({ ...dispatch, grantExpiresAt: '2026-01-01T12:00:00Z' }), blocked('builder_grant_mismatch'));
});

void test('#327 review checks deployment repository binding after plan readback', async t => {
  const pilot = fixture(t, 'review');
  const parse = PlanVersionSchema.parse.bind(PlanVersionSchema);
  let loaded: ReturnType<typeof parse> | undefined;
  t.mock.method(PlanVersionSchema, 'parse', (value: unknown) => {
    const parsed = parse(value);
    // The schema binds task and planning repositories. Inject the mismatch after its readback.
    if (loaded && value === loaded) loaded.planning.repositories[0]!.repositoryId = 'foreign-repository';
    if (value === plan) loaded = parsed;
    return parsed;
  });
  await assert.rejects(pilot.review(), blocked('pilot_plan_binding'));
});

void test('Fable F-01 requires an Owner signature bound to the goal, review, digest and expiry', async t => {
  const pilot = fixture(t, 'review');
  await assert.rejects(pilot.approve(), blocked('owner_approval_signature'));
  await assert.rejects(pilot.approve(pilot.decision, pilot.signed(pilot.decision, issuer.privateKey)),
    blocked('owner_approval_signature'));
  for (const claims of [
    { ...pilot.decision, goalId: 'other-goal' },
    { ...pilot.decision, reviewId: randomUUID() },
    { ...pilot.decision, planDigest: canonicalDigest('different-plan') },
    { ...pilot.decision, expiresAt: new Date(Date.now() + 120_000).toISOString() },
  ]) {
    await assert.rejects(pilot.approve(pilot.decision, pilot.signed(claims)), blocked('owner_approval_signature'));
  }
  assert.equal(pilot.responses(), 0);
});

void test('Fable F-01 rejects expired and overlong signed approvals', async t => {
  const pilot = fixture(t, 'review');
  for (const timestamp of [Date.now() - 1_000, Date.now() + 6 * 60_000]) {
    const claims = { ...pilot.decision, expiresAt: new Date(timestamp).toISOString() };
    await assert.rejects(pilot.approve(claims, pilot.signed(claims)), blocked('owner_approval_signature'));
  }
  assert.equal(pilot.responses(), 0);
});

void test('approve reads the commission pin through the control connection', async t => {
  const replacement = generateKeyPairSync('ed25519');
  const pilot = fixture(t, 'review', rolePolicy, replacement.publicKey);
  await assert.rejects(pilot.approve(pilot.decision, pilot.signed()), blocked('owner_approval_signature'));
  await pilot.approve(pilot.decision, pilot.signed(pilot.decision, replacement.privateKey));
  assert.equal(pilot.responses(), 1);
});

void test('Fable F-01 consumes a signed review only once', async t => {
  const pilot = fixture(t, 'review');
  const signature = pilot.signed();
  await pilot.approve(pilot.decision, signature);
  await assert.rejects(pilot.approve(pilot.decision, signature), { message: 'owner_review_unavailable_or_consumed' });
  assert.equal(pilot.responses(), 1);
});

void test('#569 a fixture built after the file ran past the approval window still approves', async t => {
  // The verifier accepts only an expiry 0-5 min ahead of the wall clock. Advance the clock past the old shared
  // decision's 60 s, as a long unit run does, before the fixture is built.
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() + 61_000 });
  const pilot = fixture(t, 'review');
  await pilot.approve(pilot.decision, pilot.signed());
  assert.equal(pilot.responses(), 1);
});

void test('#439 Owner-signed task grant unlocks record-verification and receipt replay', async t => {
  const keys = generateKeyPairSync('ed25519');
  const pilot = fixture(t, 'ordered', rolePolicy, keys.publicKey);
  const output = join(root, 'pol439-verification');
  mkdirSync(output, { mode: 0o700 });
  const privateKey = join(output, 'owner.key');
  const publicKey = join(output, 'owner.pub');
  writeFileSync(privateKey, keys.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
  writeFileSync(publicKey, keys.publicKey.export({ format: 'pem', type: 'spki' }));
  const grantee = ownerContext.principal.subject;
  const task = plan.tasks[0]!;
  const grantClaims = { version: 1, action: 'issue-grant', kind: 'verification', environmentId: config.environmentId,
    policyDigest: config.policyDigest, path: { scope: path.scope, goalId: path.goalId }, grantee,
    planId: path.planId, taskId: task.path.taskId, grantId: 'pol439-verify', issuedAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 60_000).toISOString() };
  let stored: Grant | undefined;
  const receipts: unknown[] = [];
  const query = pilot.sql.query.bind(pilot.sql);
  t.mock.method(pilot.sql, 'query', (statement: string, args?: unknown[]) => {
    if (['BEGIN', 'COMMIT', 'ROLLBACK', 'SET LOCAL ROLE v2_app'].includes(statement) || statement.includes('set_config(')) {
      return Promise.resolve({ rows: [], rowCount: 0 });
    }
    if (statement.includes('v2.resolve_principal')) {
      const principal = workerContext.principal;
      return Promise.resolve({ rows: [{ scope_id: scopeKey(path.scope), role: principal.role,
        actor_id: principal.subject.actorId, principal_id: principal.subject.principalId, epoch: workerContext.scopeEpoch }], rowCount: 1 });
    }
    if (statement.includes('v2.policy_facts')) return Promise.resolve({
      rows: [{ environment_id: config.environmentId, policy_digest: config.policyDigest }], rowCount: 1,
    });
    if (statement.includes('v2.lock_open_gate')) return Promise.resolve({ rows: [{ ready: true }], rowCount: 1 });
    if (statement.includes('v2.control_grant') && args?.[1] === grantClaims.grantId) {
      return Promise.resolve({ rows: [{ allowed: Boolean(stored) }], rowCount: 1 });
    }
    if (statement.includes('v2.record_g5_verification')) {
      if (receipts.length) return Promise.resolve({ rows: [], rowCount: 0 });
      receipts.push(args?.[0]);
      return Promise.resolve({ rows: [], rowCount: 1 });
    }
    return query(statement, args);
  });
  const issue = t.mock.method(PolicyAdmin.prototype, 'issueRootGrant', (context: TenantContext, grant: Grant, correlationId: string) => {
    assert.deepEqual(context, ownerContext);
    assert.equal(correlationId, grantClaims.grantId);
    stored = grant;
    return Promise.resolve();
  });
  async function record(grant: Grant) {
    const checkPath = { ...task.path, executionRunId: 'pol439-builder' };
    const exactRevision = baseSha;
    const verificationCheckId = task.dod[0]!.verificationCheckId;
    const claims = { action: 'record-verification', environmentId: config.environmentId,
      check: { path: checkPath, exactRevision, verificationCheckId, result: 'pass', verifiedBy: grantee, grant,
        evidence: { evidenceId: 'pol439-check', revision: 1, digest: canonicalDigest(checkPath) } } };
    const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), keys.privateKey).toString('base64url');
    const file = join(output, 'verification.json');
    writeFileSync(file, JSON.stringify({ claims, signature }));
    return pilot.grantCommand('record-verification', file);
  }
  const taskGrant = GrantSchema.parse({ ...agent, grantId: grantClaims.grantId, grantee, delegationAllowed: false,
    issuedAt: grantClaims.issuedAt, expiresAt: grantClaims.expiresAt,
    capability: { ...agent.capability, capabilityId: 'g5-pilot-' + canonicalDigest(grantClaims), action: 'verify', purpose: 'verify',
      resource: { kind: 'task', resourceId: task.path.taskId, scope: path.scope } } });
  await assert.rejects(record(taskGrant), /grant_unavailable/u);
  assert.equal(receipts.length, 0);
  const claims = join(output, 'claims.json');
  const proof = join(output, 'proof.json');
  writeFileSync(claims, JSON.stringify(grantClaims));
  execFileSync(process.execPath, ['--import', 'tsx', 'tools/g5-owner-sign.ts', 'grant', privateKey, publicKey, claims, proof]);
  const grant = z.object({ grant: GrantSchema }).parse(await pilot.grantCommand('issue-grant', proof)).grant;
  assert.equal(issue.mock.callCount(), 1);
  assert.partialDeepStrictEqual(grant, { grantId: taskGrant.grantId, grantee, delegationAllowed: false,
    expiresAt: grantClaims.expiresAt, capability: { action: 'verify', purpose: 'verify', resource: taskGrant.capability.resource } });
  const first = await record(grant);
  assert.deepEqual(await record(grant), first);
  assert.equal(receipts.length, 1);
});

void test('Fable F-02 accepts up to 24 hours and rejects inverted, zero and longer grant lifetimes', () => {
  assert.equal(pilotDispatchSchema.safeParse(dispatch).success, true);
  for (const grantExpiresAt of ['2025-12-31T23:59:59Z', start, '2026-01-02T00:00:00.001Z', '2999-01-01T00:00:00Z']) {
    assert.equal(pilotDispatchSchema.safeParse({ ...dispatch, grantExpiresAt }).success, false, grantExpiresAt);
  }
});

void test('Fable F-02 revokes the two run-bound builder grants via PolicyAdmin', async t => {
  const pilot = fixture(t, 'review');
  const revoke = t.mock.method(PolicyAdmin.prototype, 'revoke', () => Promise.resolve());
  assert.deepEqual(await pilot.endPilot(), { path, revoked: [ref(agent), ref(repo)] });
  assert.deepEqual(revoke.mock.calls.map(call => call.arguments.slice(0, 2)),
    [agent, repo].map(grant => [ownerContext, { grant: ref(grant), resource: grant.capability.resource }]));
});

void test('#379 revoke also ends every renewal successor of the two builder roots', async t => {
  const pilot = fixture(t, 'review');
  pilot.mintSuccessor(agent.grantId, 'agent-successor');
  pilot.mintSuccessor(repo.grantId, 'repository-successor');
  pilot.mintSuccessor(repo.grantId, 'repository-second-successor');
  const revoke = t.mock.method(PolicyAdmin.prototype, 'revoke', () => Promise.resolve());
  const successor = (grantId: string) => ({ grantId, revision: 1, revokeEpoch: 0 });
  const expected = [
    { grant: ref(agent), resource: agent.capability.resource }, { grant: ref(repo), resource: repo.capability.resource },
    { grant: successor('agent-successor'), resource: agent.capability.resource },
    { grant: successor('repository-successor'), resource: repo.capability.resource },
    { grant: successor('repository-second-successor'), resource: repo.capability.resource },
  ];
  assert.deepEqual(await pilot.endPilot(), { path, revoked: expected.map(target => target.grant) });
  assert.deepEqual(revoke.mock.calls.map(call => call.arguments.slice(0, 2)), expected.map(target => [ownerContext, target]));
  assert.equal(new Set(revoke.mock.calls.map(call => call.arguments[2])).size, expected.length);
});

void test('#379 revoke reaches a successor that a renewal committed while the roots were being revoked', async t => {
  const pilot = fixture(t, 'review');
  const successor = (grantId: string) => ({ grantId, revision: 1, revokeEpoch: 0 });
  // The edge does not exist when revoke starts. It commits after the first root is revoked, and a second
  // one is listed only on a later pass. A read taken before the roots are revoked would miss both.
  const revoke = t.mock.method(PolicyAdmin.prototype, 'revoke', (_context: unknown, input: { grant: { grantId: string } }) => {
    if (input.grant.grantId === agent.grantId) pilot.mintSuccessor(repo.grantId, 'raced-successor');
    if (input.grant.grantId === 'raced-successor') pilot.mintSuccessor(agent.grantId, 'late-listed-successor');
    return Promise.resolve();
  });
  const expected = [ref(agent), ref(repo), successor('raced-successor'), successor('late-listed-successor')];
  assert.deepEqual(await pilot.endPilot(), { path, revoked: expected });
  assert.deepEqual(revoke.mock.calls.map(call => (call.arguments[1] as { grant: unknown }).grant), expected);
});

// inbox_read shows a caller only its own receipts, while the policy ledger holds one allow per command ID for the
// whole scope. These cases keep that split: the Owner never sees another principal's inbox row.
const otherPrincipal = workerContext.principal.subject;

for (const [label, recordedBy] of [['a new ID', undefined], ["another principal's ID", otherPrincipal],
  ["the Owner's own ID", ownerContext.principal.subject]] as const) {
  void test('#379 a renewal the Owner did not sign gets one refusal for ' + label + ', before any ledger read or allow', async t => {
    const pilot = fixture(t, 'ordered');
    const { claims } = z.object({ claims: RenewRunAuthorizationSchema }).parse(await pilot.draftRenewal('approval'));
    const [lookups, allows] = [pilot.ledgerLookups(), pilot.authorizations()];
    await assert.rejects(pilot.renewAgainstLedger(claims, { key: generateKeyPairSync('ed25519').privateKey,
      ...(recordedBy && { recordedBy }) }), blocked('g5_owner_renewal_signature'));
    assert.deepEqual([pilot.ledgerLookups(), pilot.authorizations()], [lookups, allows]);
  });
}

for (const [label, recordedBy] of [["another principal's ID", otherPrincipal], ["the Owner's own ID", ownerContext.principal.subject]] as const) {
  void test('#379 an Owner-signed renewal under ' + label + ' is a command ID conflict before a second policy allow', async t => {
    const pilot = fixture(t, 'ordered');
    const { claims } = z.object({ claims: RenewRunAuthorizationSchema }).parse(await pilot.draftRenewal('approval'));
    const allows = pilot.authorizations();
    // The ledger admits one allow per command ID. Reaching the gate again would fail on that index.
    await assert.rejects(pilot.renewAgainstLedger(claims, { recordedBy }), blocked('command_id_conflict'));
    assert.equal(pilot.authorizations(), allows);
  });
}

void test('#379 an Owner-signed renewal under a new ID passes the ledger check and reaches the policy gate', async t => {
  const pilot = fixture(t, 'ordered');
  const { claims } = z.object({ claims: RenewRunAuthorizationSchema }).parse(await pilot.draftRenewal('approval'));
  const [lookups, allows] = [pilot.ledgerLookups(), pilot.authorizations()];
  // The admission fence stops it after the gate, so nothing else is written.
  await assert.rejects(pilot.renewAgainstLedger(claims, { fenced: true }), blocked('renewal_admission'));
  assert.deepEqual([pilot.ledgerLookups(), pilot.authorizations()], [lookups + 1, allows + 1]);
});

void test('renewal without a renewal resolver fails closed and never falls back to the planning resolver', async t => {
  const pilot = fixture(t, 'ordered');
  const { claims } = z.object({ claims: RenewRunAuthorizationSchema }).parse(await pilot.draftRenewal('approval'));
  const head = pilot.renewalHead();
  await assert.rejects(pilot.renewAgainstLedger(claims, { withoutRenewalAuthority: true }), blocked('renewal_authority_unavailable'));
  assert.equal(pilot.planningReads(), 0);
  assert.deepEqual(pilot.renewalHead(), head);
});

void test('#379 renew waits its turn behind another grant mutation of the same Goal', async t => {
  const pilot = fixture(t, 'ordered');
  const { claims } = z.object({ claims: RenewRunAuthorizationSchema }).parse(await pilot.draftRenewal('approval'));
  await assert.rejects(pilot.renewWhileLocked(claims), blocked('prepare_in_progress'));
});

void test('#379 prepare --bind-legacy returns the existing identity without a new Goal, plan or grant', async t => {
  const pilot = fixture(t, 'ordered');
  const goalPath = { scope: path.scope, goalId: path.goalId };
  const createReceipt = { version: 1, eventId: 'create', path: goalPath, kind: 'goal_phase', commandId: 'create', sequence: 1 };
  const bind = t.mock.method(Commands.prototype, 'bindLegacyPilotRequest', () => Promise.resolve(createReceipt));
  const issue = t.mock.method(PolicyAdmin.prototype, 'issueRootGrant', () => assert.fail('unexpected grant issue'));
  const goals = pilot.goals();
  const result = await pilot.bindLegacy();
  assert.partialDeepStrictEqual(result, { goalId: path.goalId, legacyPilotRunId: dispatch.runId, createReceipt,
    logicalRunId: opaqueWorkflowId(workflowKey(config.environmentId, goalPath)),
    planDigest: approval.planDigest, scopeEpoch: epoch });
  assert.deepEqual(bind.mock.calls.map(call => call.arguments.slice(1)), [[goalPath, config.environmentId, dispatch.runId]]);
  assert.equal(issue.mock.callCount(), 0);
  assert.equal(pilot.goals(), goals);
  assert.equal(pilot.claimCount(), 0);
});

void test('#454 prepare --bind-legacy identifies a refused goal.create grant', async t => {
  const pilot = fixture(t, 'ordered');
  const decisionId = 'a'.repeat(64);
  const denial = new PolicyDenied(decisionId, 'grant_invalid_or_expired');
  const bind = t.mock.method(Commands.prototype, 'bindLegacyPilotRequest', () => Promise.reject(denial));
  await assert.rejects(pilot.bindLegacy(), {
    message: 'bind_legacy_goal_create grant_invalid_or_expired decision=' + decisionId,
    cause: denial,
  });
  assert.equal(bind.mock.callCount(), 1);
});

void test('Fable F-03 review output strips callback data', async t => {
  const pilot = fixture(t, 'review');
  t.mock.method(OwnerReview.prototype, 'open', () => Promise.resolve({
    reviewId, confirmationDigest: approval.planDigest,
    buttons: [{ kind: 'approve', label: 'Approve', callbackData: reviewId + '.' + button.token }],
  }));
  const card = await pilot.review();
  assert.partialDeepStrictEqual(card, {
    reviewId, planDigest: approval.planDigest,
  });
  assert.ok('buttons' in card);
  assert.deepEqual(card.buttons, [{ kind: 'approve', label: 'Approve' }]);
});

void test('#365 pilot dispatch accepts a separately signed Owner Run once', async t => {
  const pilot = fixture(t, 'run');
  const run = await pilot.runCli();
  const signature = signed({ ...pilot.runDecision, action: 'run' });
  assert.deepEqual(await run(signature), { event: { kind: 'approval' } });
  assert.equal(pilot.responses(), 1);
  await assert.rejects(run(signature), { message: 'owner_review_unavailable_or_consumed' });
});

void test('#365 pilot dispatch rejects an Approve signature for a Run card', async t => {
  const pilot = fixture(t, 'run');
  const run = await pilot.runCli();
  await assert.rejects(run(signed(pilot.runDecision)), blocked('owner_approval_signature'));
  assert.equal(pilot.responses(), 0);
});

void test('#491 pilot CLI projects a committed approval before opening a Run card', async t => {
  const pilot = fixture(t, 'run');
  const run = await pilot.runCli();
  pilot.commitRunApproval();
  const wake = t.mock.method(GoalIngress.prototype, 'wake', (context: TenantContext, target: unknown) => {
    assert.equal(context.channel, 'worker');
    assert.deepEqual(target, { scope: path.scope, goalId: path.goalId });
    return Promise.resolve('sent');
  });
  t.mock.method(NativeConnection, 'connect', () => Promise.resolve({ close: () => Promise.resolve() }));
  const poller = t.mock.method(Worker, 'create', () => Promise.resolve({
    runUntil<T>(work: () => Promise<T>) {
      assert.equal(wake.mock.callCount(), 1);
      pilot.projectRenewals();
      return work();
    },
  }));
  const open = t.mock.method(OwnerReview.prototype, 'open', (context: TenantContext) => {
    assert.equal(context.channel, 'cli');
    const { sequence, workflowSequence } = pilot.renewalHead();
    assert.equal(workflowSequence, sequence, 'Run card opens before approval projection');
    return Promise.resolve({
      reviewId: pilot.runDecision.reviewId, confirmationDigest: approval.planDigest,
      buttons: [{ kind: 'run', label: 'Run', callbackData: pilot.runDecision.reviewId + '.' + button.token }],
    });
  });
  await assert.rejects(run.card('other-approval'), blocked('pilot_run_approval_binding'));
  assert.partialDeepStrictEqual(await run.card(), {
    status: 'signature_required', approvalId: approval.approvalId,
    card: { reviewId: pilot.runDecision.reviewId, planDigest: approval.planDigest, buttons: [{ kind: 'run', label: 'Run' }] },
  });
  await assert.rejects(run(signed(pilot.runDecision)), blocked('owner_approval_signature'));
  await run(signed({ ...pilot.runDecision, action: 'run' }));
  assert.deepEqual(await run.card(), { status: 'confirmed', approvalId: approval.approvalId });
  assert.equal(wake.mock.callCount(), 1);
  assert.equal(poller.mock.callCount(), 1);
  assert.equal(open.mock.callCount(), 1);
  assert.equal(pilot.claimCount(), 0);
});

void test('#439 builder grant follows the plan budget for unbound and bound windows', async () => {
  const window = { window_id: 'w-grant-budget', starts_at: new Date('2026-12-11T00:00:00Z'),
    ends_at: new Date('2026-12-11T01:00:00Z'), max_calls: 1, openrouter_cap_micros: 0, lane: 'g3' as const };
  const costCenterId = 'builder-cost-center';
  const historical_digest = pilotBudgetDigest(window, 'pilot', costCenterId);
  const root = { ...window, historical_digest, account_id: null, cost_center_id: null, generation: null };
  let rows: Record<string, unknown>[] = [root];
  const sql: Sql = { query(statement) {
    const result = statement.includes('v2.reasoning_windows') ? rows : rows.filter(
      row => 'account_id' in row && row.account_id !== null);
    return Promise.resolve({ rows: result, rowCount: result.length });
  } };
  const issue = (center = costCenterId) => assertPilotBuilderBudget(sql, path, window.window_id, center);
  await issue();
  await assert.rejects(issue('unapproved-center'), /pilot_grant_cost_center/u);
  const bound = { ...root, account_id: 'pilot', cost_center_id: costCenterId, generation: 0,
    authorized_cap_ref: historical_digest };
  rows = [bound];
  await issue();
  rows = [{ ...bound, account_id: 'unapproved-account' }];
  await assert.rejects(issue(), /pilot_grant_cost_center/u);
  rows = [{ ...bound, historical_digest: canonicalDigest('different-budget') }];
  await assert.rejects(issue(), /pilot_grant_cost_center/u);
  const successor = { ...bound, window_id: 'successor', generation: 1 };
  rows = [successor, root];
  await issue();
  rows = [{ ...successor, authorized_cap_ref: canonicalDigest('different-budget') }, root];
  await assert.rejects(issue(), /pilot_grant_cost_center/u);
});
