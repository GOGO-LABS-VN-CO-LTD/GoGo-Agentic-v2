import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { appendFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';
import { Connection } from '@temporalio/client';
import { msToTs } from '@temporalio/common/time';
import { z } from 'zod';
import { canonicalDigest, planDigest } from '../../src/contracts/digests.ts';
import { ApprovalSchema, PlanVersionSchema } from '../../src/contracts/domain.ts';
import type { PlanTask } from '../../src/contracts/domain.ts';
import { ExecutionRequestSchema } from '../../src/contracts/execution.ts';
import type { Grant, Resource } from '../../src/contracts/expansion.ts';
import { GrantSchema } from '../../src/contracts/expansion.ts';
import { TaskPathSchema, digest, id, revision } from '../../src/contracts/scope.ts';
import { configureExecution } from '../../src/execution/adapter.ts';
import { createLinkedWorktree, workspaceEntry, WorkspaceManifestEntrySchema } from '../../src/execution/internal/worktrees.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { postgresPool, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { Scheduler } from '../../src/scheduler/claim.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { configurePilotDispatch, pilotPlanPath, pilotTarget } from '../../tools/g5-pilot-dispatch.ts';
import { evidence, hash, model, planningMetadata } from '../contracts/fixtures.ts';
import { executionRequest } from '../execution/fixtures.ts';
import { challenger, fixtureReviewFor, seedPlanCritique } from '../fixtures/critique.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { provision, storeGrant } from './pg-fixture.ts';

const exec = promisify(execFile);
const preload = 'test/integration/g5-pilot-dispatch-preload.ts';
const runId = 'dispatch-rehearsal';
const bindings = { effectiveConfigDigest: hash, grantSnapshotDigest: canonicalDigest('g5-grant-authority'),
  budgetPolicyDigest: canonicalDigest('g5-budget-policy') };
const direct = GrantSchema.refine(grant => grant.kind === 'direct');
type DirectGrant = Extract<Grant, { kind: 'direct' }>;
const fixtureFiles = z.strictObject({
  configPath: z.string(), callerGrants: z.record(z.string(), direct), approvalFile: z.string(),
  candidateFile: z.string(), preparedFile: z.string(), gateTrace: z.string(), appDsn: z.string(), adminDsn: z.string(),
});
const readJson = async (path: string): Promise<unknown> => JSON.parse(await readFile(path, 'utf8'));

function metadata(config: PilotConfig, task: PlanTask) {
  const { scope, environmentId } = config;
  const subject = config.identities.worker.subject;
  const refs = [{ ...evidence, evidenceId: 'fixture-g5-proof' }];
  const planning = planningMetadata({ requestedBy: subject, tasks: [task], evidence: refs }, environmentId);
  return { evidence: refs, pinnedModels: [model, challenger], skillDigests: [hash], planning: {
    ...planning, repositories: [{ repositoryId: task.repositoryId, installationId: String(pilotTarget.installationId) }],
    provenance: planning.provenance.map(item => ({ ...item, provenanceDigest: canonicalDigest({ scope, ref: item.ref }) })),
  } };
}

const receipt = z.object({ taskPath: TaskPathSchema, planDigest: digest, scopeEpoch: revision,
  repositoryId: id, write: z.object({ key: id, file: z.literal('g5-proof.txt'), baseRef: z.literal('refs/heads/main'),
    baseSha: z.string() }), builderGrants: z.array(z.object({ grantId: id, revision, revokeEpoch: revision })).length(2) });

async function setupChild(path: string) {
  const fixture = fixtureFiles.parse(await readJson(path));
  const config = await readJson(fixture.configPath) as PilotConfig;
  const requestPath = process.env.G5_TEST_DISPATCH_EXECUTION;
  if (requestPath) {
    const { readPilotSecret, verifiedIdentity } = await import('../../tools/g5-pilot.ts');
    const prepared = receipt.parse(await readJson(fixture.preparedFile));
    const request = ExecutionRequestSchema.parse(await readJson(requestPath));
    const view = WorkspaceManifestEntrySchema.parse(await readJson(join(config.dispatch!.tenantRoot, 'workspace.json')));
    const pool = postgresPool(fixture.appDsn, 1, { allowExitOnIdle: true });
    process.once('beforeExit', () => { void pool.end(); });
    const journal = new FileDenialJournal(config.custody.directory, config.custody.witness,
      await readPilotSecret(config.custody.keyFile));
    // Observe the real SQL predicate without changing its result.
    const observed: ConnectionPool = {
      end: () => pool.end(),
      async connect() {
        const connection = await pool.connect();
        return { ...connection, async query(statement, parameters) {
          const result = await connection.query(statement, parameters);
          if (statement.includes('SELECT 1 FROM v2.scheduler_claims')) {
            await appendFile(fixture.gateTrace, JSON.stringify({ rows: result.rowCount, keys: parameters }) + '\n');
          }
          return result;
        } };
      },
    };
    const credentials = { externalId: config.identities.worker.externalId, sessionId: request.sessionId };
    const auth = await verifiedIdentity(config, 'worker');
    const unreachable = () => assert.fail('effect reached before durable scheduler claim');
    configureExecution({ pool: observed, policy: config, journal, credentials,
      verify: input => {
        assert.deepEqual(input, credentials);
        assert.equal(input.sessionId, auth.proof.claims.sessionId);
        return auth.verify(auth.proof);
      },
      subject: config.identities.worker.subject, request, workspace: view, queueId: 'pilot-execution',
      agentId: config.dispatch!.agentId, agentGrant: prepared.builderGrants[0]!,
      approvalGrantPolicyVersion: config.rolePolicy.policyId, prompt: 'Write g5-proof.txt', timeoutMs: 60_000,
      target: pilotTarget, connect: unreachable,
      createLifecycle: () => ({ start: unreachable, supervise: unreachable, reconcileFinished: unreachable }),
      inventoryRoot: join(config.dispatch!.tenantRoot, 'inventory'), artifactRoot: join(config.dispatch!.tenantRoot, 'artifacts'),
      ledgerPath: join(config.dispatch!.tenantRoot, 'publish.sqlite') });
    return;
  }

  configurePilotDispatch({
    grant: (_context, { operation }) => {
      const value = fixture.callerGrants[operation];
      return Promise.resolve(value && { grantId: value.grantId, revision: value.revision, revokeEpoch: value.revokeEpoch });
    },
    intake: emptyGoalIntake,
    authority: {
      approvalGrant: async () => direct.parse(await readJson(fixture.approvalFile)),
      reviewExecution: () => Promise.resolve('eligible'),
      resolvePlanDigests: async () => {
        const candidate = await readFile(fixture.candidateFile, 'utf8').catch((error: NodeJS.ErrnoException) => {
          if (error.code !== 'ENOENT') throw error;
          return null;
        });
        return { ...bindings, ...(candidate && { review: fixtureReviewFor(PlanVersionSchema.parse(JSON.parse(candidate))) }) };
      },
    },
    planInputs: (_context, task) => Promise.resolve(metadata(config, task)),
    async attestPlan(context, plan) {
      const admin = postgresPool(fixture.adminDsn, 1);
      try { await seedPlanCritique(admin, context, plan); }
      finally { await admin.end(); }
      await appendFile(fixture.candidateFile, JSON.stringify(plan), { mode: 0o600, flag: 'wx' });
    },
    async notifyWorkflow(notice) {
      // Acknowledge only after writing the fixture Owner inbox.
      const path = join(config.dispatch!.tenantRoot, 'notices', canonicalDigest(notice.eventId) + '.json');
      const contents = JSON.stringify(notice);
      try { await writeFile(path, contents, { mode: 0o600, flag: 'wx', flush: true }); }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
        assert.equal(await readFile(path, 'utf8'), contents);
      }
    },
  });
}

const childFixture = process.env.G5_TEST_DISPATCH_FIXTURE;
if (childFixture) await setupChild(childFixture);

export async function g5PilotDispatchCase(t: TestContext) {
  const { withPilotTopology } = await import('./temporal-topology.ts');
  const { identityResolver, readPilotSecret } = await import('../../tools/g5-pilot.ts');
  return withPilotTopology(t, async ({ files, temporal, admin }) => {
    await files.run('commission', temporal);
    const namespace = 'pilot-dispatch';
    const conn = Connection.lazy({ address: temporal.frontendAddress, connectTimeout: '4 seconds' });
    try {
      await conn.ensureConnected();
      await conn.withDeadline(Date.now() + 10_000, () => conn.workflowService.registerNamespace({
        namespace, workflowExecutionRetentionPeriod: msToTs('1 day'),
      }));
    } finally { await conn.close(); }

    const tenantRoot = join(files.directory, 'fixture-root-state');
    const repository = join(tenantRoot, 'repository');
    const worktreeRoot = join(tenantRoot, 'worktrees');
    for (const dir of [repository, worktreeRoot, join(tenantRoot, 'inventory'), join(tenantRoot, 'artifacts'), join(tenantRoot, 'notices')]) {
      await mkdir(dir, { recursive: true, mode: 0o700 });
    }
    const git = (...args: string[]) => execFileSync('git', ['-C', repository, ...args], {
      encoding: 'utf8', env: { ...process.env, GIT_AUTHOR_NAME: 'Pilot fixture', GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
        GIT_COMMITTER_NAME: 'Pilot fixture', GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
        GIT_AUTHOR_DATE: '2026-01-01T00:00:00Z', GIT_COMMITTER_DATE: '2026-01-01T00:00:00Z' },
    }).trim();
    git('init', '--quiet', '--initial-branch=main', '--object-format=sha1');
    const baseSha = git('commit-tree', git('mktree'), '-m', 'Fixture sandbox base');
    git('update-ref', 'refs/heads/main', baseSha);
    const settings = { runId, createdAt: '2026-01-01T00:00:00Z', grantExpiresAt: '2999-01-01T00:00:00Z',
      namespace, agentId: 'g5-codex', approvalCapabilityId: 'pilot-approval', repository, tenantRoot, worktreeRoot,
      credentialRef: 'pilot-credential', baseSha };
    const config: PilotConfig = { ...files.config, temporal, dispatch: settings };
    const configPath = await files.file('g5-dispatch.json', JSON.stringify(config));
    const path = pilotPlanPath(config, runId);
    const key = scopeKey(config.scope);
    const keys = [key, path.goalId, path.planId];
    const goalPath = { scope: config.scope, goalId: path.goalId };
    const target = { ...path, kind: 'approval', resourceId: path.planId, taskId: null } as const;
    const { owner, worker } = config.identities;
    const makeGrant = (grantId: string, subject: typeof owner.subject, action: string, purpose: string,
      resource: Resource, capabilityId = grantId): DirectGrant => ({
      version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0, policyVersion: config.rolePolicy.policyId,
      grantor: owner.subject, grantee: subject, granteeScope: config.scope,
      issuedAt: settings.createdAt, expiresAt: settings.grantExpiresAt, delegationAllowed: false,
      capability: { version: 1, capabilityId, action, purpose, resource, exportAllowed: false },
    });
    const approval = makeGrant('pilot-approve', owner.subject, 'approve', 'owner-review', target, settings.approvalCapabilityId);
    const callerGrants = {
      'goal.create': makeGrant('pilot-create', owner.subject, 'create', 'planning', goalResource(goalPath)),
      'goal.read': makeGrant('pilot-read', owner.subject, 'read', 'owner-review', goalResource(goalPath)),
      'plan.publish': makeGrant('pilot-publish', worker.subject, 'publish', 'planning',
        { scope: config.scope, kind: 'plan', resourceId: path.planId }),
      'owner_review.open': makeGrant('pilot-review-open', owner.subject, 'open', 'owner-review', target),
      'owner_review.respond': makeGrant('pilot-review-respond', owner.subject, 'respond', 'owner-review', target),
    };
    const approvalFile = await files.file('approval-grant.json', JSON.stringify(approval));
    const candidateFile = join(tenantRoot, 'attested-plan.json');
    const preparedFile = join(tenantRoot, 'prepared.json');
    const gateTrace = join(tenantRoot, 'lease-gate.jsonl');
    const dsn = async (file: string) => (await readPilotSecret(file)).toString().trim();
    const appDsn = await dsn(config.database.app);
    const fixture = await files.file('ports.json', JSON.stringify({ configPath, callerGrants, approvalFile,
      candidateFile, preparedFile, gateTrace, appDsn, adminDsn: await dsn(config.database.bootstrap!) }));
    const env = { ...process.env, G5_TEST_DISPATCH_FIXTURE: fixture };
    const cli = async (verb: string, ...args: string[]) => {
      const result = await exec(process.execPath, ['--import', 'tsx', '--import', './' + preload, 'tools/g5-pilot.ts',
        verb, configPath, ...args], { env, timeout: 110_000 });
      return JSON.parse(result.stdout) as unknown;
    };
    const query = (statement: string, args: unknown[]) => withConnection(admin, sql => sql.query(statement, args));
    const counts = async () => (await query(`SELECT
      (SELECT count(*)::int FROM v2.goals WHERE scope_id=$1) AS goals,
      (SELECT count(*)::int FROM v2.plan_versions WHERE scope_id=$1) AS plans,
      (SELECT count(*)::int FROM v2.approvals WHERE scope_id=$1) AS approvals,
      (SELECT count(*)::int FROM v2.scheduler_claims WHERE scope_id=$1) AS claims,
      (SELECT count(*)::int FROM v2.grants WHERE scope_id=$1 AND grantee_actor=$2 AND purpose='execution') AS builder_grants`,
    [key, worker.subject.actorId])).rows[0];

    await assert.rejects(cli('prepare'), /BLOCKED owner_authority:/u);
    assert.deepEqual(await counts(), { goals: 0, plans: 0, approvals: 0, claims: 0, builder_grants: 0 });
    const journal = new FileDenialJournal(config.custody.directory, config.custody.witness,
      await readPilotSecret(config.custody.keyFile));
    const app = postgresPool(appDsn, 1);
    const resolve = identityResolver(config, app, journal);
    try {
      const reviewer = await resolve('owner');
      await provision(admin, async sql => {
        await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['access-control','command','planning','owner-review']::v2.id[],
          privileges=privileges || ARRAY['command'] WHERE scope_id=$1 AND actor_id=$2`, [key, owner.subject.actorId]);
        await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['command','planning','execution','dispatch','jobs']::v2.id[],
          privileges=ARRAY['command','dispatch','jobs'] WHERE scope_id=$1 AND actor_id=$2`, [key, worker.subject.actorId]);
        for (const grant of [approval, ...Object.values(callerGrants)]) await storeGrant(sql, grant, reviewer.context);
      });

      const prepared = receipt.parse(await cli('prepare'));
      await files.file('fixture-root-state/prepared.json', JSON.stringify(prepared));
      assert.deepEqual(receipt.parse(await cli('prepare')), prepared);
      assert.deepEqual(await counts(), { goals: 1, plans: 1, approvals: 0, claims: 0, builder_grants: 2 });
      assert.deepEqual((await query(`SELECT count(*)::int AS n FROM v2.policy_decisions
        WHERE scope_id=$1 AND operation='grant.issue_root' AND outcome='allow'`, [key])).rows, [{ n: 2 }]);

      const card = z.object({ reviewId: z.uuid(), planDigest: digest, task: z.object({ path: TaskPathSchema }) })
        .parse(await cli('review', path.goalId));
      assert.equal(card.planDigest, prepared.planDigest);
      assert.deepEqual(card.task.path, prepared.taskPath);
      const candidate = PlanVersionSchema.parse(await readJson(candidateFile));
      const previousDigest = planDigest({ ...candidate, tasks: candidate.tasks.map(task => ({ ...task,
        title: 'Record one sandbox proof file' })) });
      let rejection: string | undefined;
      await assert.rejects(cli('approve', path.goalId, card.reviewId, previousDigest), (error: Error) => {
        rejection = error.message.match(/denied ([a-f0-9]{64})/u)?.[1];
        return Boolean(rejection);
      });
      assert.deepEqual((await query(`SELECT operation,outcome,code FROM v2.policy_decisions
        WHERE scope_id=$1 AND decision_id=$2`, [key, rejection])).rows,
      [{ operation: 'owner_review.respond', outcome: 'deny', code: 'policy_sql_recheck_denied' }]);
      assert.equal((await counts())?.approvals, 0);
      await query('UPDATE v2.grant_epochs SET revoke_epoch=1 WHERE scope_id=$1 AND grant_id=$2', [key, approval.grantId]);
      await assert.rejects(cli('approve', path.goalId, card.reviewId, card.planDigest), /BLOCKED approve\/owner-review/u);
      assert.deepEqual(await counts(), { goals: 1, plans: 1, approvals: 0, claims: 0, builder_grants: 2 });

      const restored = { ...approval, grantId: 'pilot-approve-replacement' };
      await provision(admin, sql => storeGrant(sql, restored, reviewer.context));
      await files.file('approval-grant.json', JSON.stringify(restored));
      const approved = z.object({ event: z.object({ sequence: revision, reference: z.object({ evidenceId: id }) }) })
        .parse(await cli('approve', path.goalId, card.reviewId, card.planDigest));
      const approvalId = approved.event.reference.evidenceId;
      const decision = ApprovalSchema.parse((await query('SELECT body FROM v2.approvals WHERE (scope_id,goal_id,plan_id) = ($1,$2,$3)', keys)).rows[0]?.body);
      assert.deepEqual([decision.approvalId, decision.planDigest, decision.authorization.grantId],
        [approvalId, card.planDigest, restored.grantId]);
      const service = await resolve('worker');
      const queue = { path, planDigest: card.planDigest, scopeEpoch: prepared.scopeEpoch };
      const requestId = canonicalDigest({ queue, taskPath: prepared.taskPath });
      assert.equal(await new Scheduler(service.broker.transactions).claim(service.context, { queues: [queue] }, requestId), null);
      await app.end();
      assert.deepEqual(await counts(), { goals: 1, plans: 1, approvals: 1, claims: 0, builder_grants: 2 });

      const spec = workspaceEntry({ ...settings, scope: config.scope, ref: prepared.write.baseRef, allowedPaths: [prepared.write.file] });
      const request = executionRequest({ path: { ...prepared.taskPath, executionRunId: 'g5-execution-probe' },
        planDigest: card.planDigest, scopeEpoch: prepared.scopeEpoch, approvalId, repositoryId: spec.repositoryId,
        worktreeId: spec.worktreeId, sessionId: service.context.sessionId, write: prepared.write });
      const isolation = { version: 1, scope: config.scope, queueId: 'pilot-execution', credentialId: spec.credentialRef,
        repositoryId: spec.repositoryId, worktreeId: spec.worktreeId, leaseId: request.leaseId };
      await provision(admin, async sql => {
        await sql.query(`INSERT INTO v2.execution_bindings(scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7)`, [key, isolation.queueId, isolation.credentialId, isolation.repositoryId,
          isolation.worktreeId, isolation.leaseId, isolation]);
      });
      createLinkedWorktree(repository, spec, { version: 1, path: request.path, repositoryId: spec.repositoryId,
        canonicalRef: spec.canonicalRef, baseOid: spec.baseOid, queueId: isolation.queueId, credentialRef: spec.credentialRef,
        worktreeId: spec.worktreeId, sessionId: request.sessionId, leaseId: request.leaseId, leaseEpoch: request.leaseEpoch,
        allowedPathsDigest: spec.allowedPathsDigest });
      await files.file('fixture-root-state/workspace.json', JSON.stringify(spec));
      const requestFile = await files.file('execution-request.json', JSON.stringify(request));
      const awaitClaim = () => cli('await-claim', path.goalId, card.planDigest, String(prepared.scopeEpoch));
      let pending: Promise<unknown> | undefined;
      try {
        await withConnection(admin, connection => transaction(connection, async sql => {
          await sql.query("SET LOCAL idle_in_transaction_session_timeout = '90s'");
          // The turn row is already durable. Lock it until the real execution entry reaches the pre-claim lease fence.
          assert.equal((await sql.query('SELECT 1 FROM v2.scheduler_turns WHERE scope_id=$1 FOR UPDATE', [key])).rowCount, 1);
          pending = awaitClaim();
          void pending.catch(() => undefined);
          await ordered(t, sql, keys.slice(0, 2));
          await assert.rejects(exec(process.execPath, ['--import', 'tsx', '--import', './' + preload,
            'src/entry/execution.ts', requestFile], { env: { ...env, G5_TEST_DISPATCH_EXECUTION: requestFile }, timeout: 15_000 }),
          (error: Error & { stdout?: string; code?: number }) => {
            assert.equal(error.code, 1);
            assert.deepEqual(JSON.parse(error.stdout ?? ''), { status: 'denied', reason: 'approval_required' });
            return true;
          });
          assert.deepEqual(JSON.parse(await readFile(gateTrace, 'utf8')), { rows: 0, keys: [
            ...keys, request.path.taskId, request.planDigest, request.scopeEpoch, approvalId,
          ] });
          assert.deepEqual((await sql.query(`SELECT
            (SELECT count(*)::int FROM v2.leases WHERE scope_id=$1) AS leases,
            (SELECT count(*)::int FROM v2.leases WHERE scope_id=$1 AND launch_intent IS NOT NULL) AS launch_intents,
            (SELECT count(*)::int FROM v2.executions WHERE scope_id=$1) AS executions`, [key])).rows,
          [{ leases: 0, launch_intents: 0, executions: 0 }]);
        }));
      } finally { await pending?.catch(() => undefined); }
      const expected = { ...queue, path: prepared.taskPath, requestId, approvalId, admitted: true };
      assert.deepEqual(await pending, expected);
      assert.deepEqual(await awaitClaim(), expected);
      assert.deepEqual((await query(`SELECT task_id,plan_digest,scope_epoch::int,approval_id,request_id FROM v2.scheduler_claims
        WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, keys)).rows, [{ task_id: prepared.taskPath.taskId,
        plan_digest: card.planDigest, scope_epoch: prepared.scopeEpoch, approval_id: approvalId, request_id: requestId }]);
      const sha = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
      t.diagnostic(JSON.stringify({ sha, command: 'npm run test:temporal-lifecycle:it', verdict: '#245 dispatch passed',
        staleDigest: { previousDigest, rejection }, beforeOrderedAdmission: null,
        beforeClaim: { leaseGateRows: 0, leases: 0, launches: 0 }, receipt: expected }));
      await t.test('#246 export writes a request and manifest for the durably claimed task', async subtest => {
        const args = [path.goalId, card.planDigest, String(prepared.scopeEpoch)];
        const command = ['node', '--import', 'tsx', '--import', './' + preload, 'tools/g5-pilot.ts',
          'export', '<pilot-config>', ...args].join(' ');
        subtest.diagnostic(JSON.stringify({ sha, command, claim: expected }));
        const result = await cli('export', ...args).catch((error: unknown) => {
          const failure = error as { code?: number | string; stderr?: string };
          // Log only the known base verdict. stderr may contain fixture configuration.
          subtest.diagnostic(JSON.stringify({ exit: failure.code,
            verdict: failure.stderr?.trim() === 'usage' ? 'usage' : 'export_failed' }));
          assert.fail('export did not produce a request and manifest after the durable claim');
        });
        const { requestFile: exportedRequest, manifestFile } = z.object({
          requestFile: z.string().min(1), manifestFile: z.string().min(1),
        }).parse(result);
        const exported = ExecutionRequestSchema.parse(await readJson(exportedRequest));
        const manifest = z.object({
          request: ExecutionRequestSchema, workspace: WorkspaceManifestEntrySchema,
        }).parse(await readJson(manifestFile));
        assert.deepEqual(manifest.request, exported);
        assert.deepEqual(exported.path.scope, prepared.taskPath.scope);
        assert.equal(exported.path.goalId, prepared.taskPath.goalId);
        assert.equal(exported.path.planId, prepared.taskPath.planId);
        assert.equal(exported.path.taskId, prepared.taskPath.taskId);
        assert.equal(exported.planDigest, card.planDigest);
        assert.equal(exported.scopeEpoch, prepared.scopeEpoch);
        assert.equal(exported.approvalId, approvalId);
        assert.equal(exported.repositoryId, prepared.repositoryId);
        assert.equal(exported.sessionId, service.context.sessionId);
        assert.deepEqual(exported.write, prepared.write);
        assert.equal(manifest.workspace.repositoryId, prepared.repositoryId);
        assert.equal(manifest.workspace.worktreeId, exported.worktreeId);
        assert.deepEqual(manifest.workspace.allowedPaths, [prepared.write.file]);
      });
    } finally { await app.end(); }
  });
}

async function ordered(t: TestContext, sql: Sql, keys: string[]) {
  const deadline = Date.now() + 65_000;
  while (Date.now() < deadline) {
    const row = (await sql.query(`SELECT workflow_phase, admission_open, workflow_sequence=sequence AS caught_up
      FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, keys)).rows[0];
    if (row?.workflow_phase === 'executing' && row.admission_open && row.caught_up) return;
    await delay(100, undefined, { signal: t.signal });
  }
  assert.fail('ordered admission did not complete');
}
