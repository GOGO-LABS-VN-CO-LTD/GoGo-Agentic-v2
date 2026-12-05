import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { createPrivateKey, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { access, appendFile, chmod, mkdir, mkdtemp, readFile, realpath, rename, rm, symlink, writeFile } from 'node:fs/promises';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir, userInfo } from 'node:os';
import { dirname, join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';
import { Client, Connection } from '@temporalio/client';
import { msToTs } from '@temporalio/common/time';
import { z } from 'zod';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { acceptanceEvidence } from '../../src/context/assessment.ts';
import { provenanceManifest } from '../../src/context/collection.ts';
import type { Collected } from '../../src/context/collection.ts';
import { ApprovalSchema, PlanTaskSchema, PlanVersionSchema } from '../../src/contracts/domain.ts';
import type { PlanTask } from '../../src/contracts/domain.ts';
import { ExecutionRequestSchema, sandboxPublishArguments } from '../../src/contracts/execution.ts';
import { G5AttemptReviewSchema, G5ManifestSchema, G5WorkerProofSchema, g5PilotEnvironment } from '../../src/entry/g5-attempt-contracts.ts';
import { configurePilotPlanning } from '../../src/entry/g5-pilot-dispatch-config.ts';
import type { PilotDispatchPorts, PilotPlanningHost, PilotPlanningServices } from '../../src/entry/g5-pilot-dispatch-config.ts';
import type { Grant, Resource } from '../../src/contracts/expansion.ts';
import { GrantSchema } from '../../src/contracts/expansion.ts';
import { TaskPathSchema, digest, id, revision } from '../../src/contracts/scope.ts';
import { configureExecution, sandboxGitHubReadback } from '../../src/execution/adapter.ts';
import { createLinkedWorktree, workspaceEntry, WorkspaceManifestEntrySchema } from '../../src/execution/internal/worktrees.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { workflowKey } from '../../src/persistence/commands.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import { FileDenialJournal } from '../../src/persistence/journal.ts';
import { postgresPool, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { Scheduler } from '../../src/scheduler/claim.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { configurePilotDispatch, pilotPlanPath, pilotTarget } from '../../tools/g5-pilot-dispatch.ts';
import { evidence, hash, model, planningMetadata } from '../contracts/fixtures.ts';
import { executionRequest } from '../execution/fixtures.ts';
import { bootId } from '../execution/fake-daemon.ts';
import type { PlanReviewAuthority } from '../../src/planning/critique-ledger.ts';
import { challenger, confirmedCritique, fixtureAuthor, fixtureReviewFor, seedPlanCritique } from '../fixtures/critique.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { provision, storeGrant } from './pg-fixture.ts';
import { fixtureBasic, fixtureInstallation, fixtureToken } from './fixtures/g5-token.ts';
import { upgradeLegacyPilot } from './g5-pilot.ts';

const exec = promisify(execFile);
const preload = 'test/integration/g5-pilot-dispatch-preload.ts';
const productionPreload = './src/entry/g5-pilot-dispatch-preload.ts';
const contenderPreload = './test/integration/fixtures/g5-publish-contender.ts';

// The test-only patch also runs on the pinned baseline. Keep its #327 preload
// active when the production planning module is absent.
export async function pilotPlannerModuleAvailable() {
  return access(new URL('../../src/entry/g5-pilot-planning.ts', import.meta.url)).then(() => true, (error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
    return false;
  });
}

const runId = 'dispatch-rehearsal';
const bindings = { effectiveConfigDigest: hash, grantSnapshotDigest: canonicalDigest('g5-grant-authority'),
  budgetPolicyDigest: canonicalDigest('g5-budget-policy') };
const direct = GrantSchema.refine(grant => grant.kind === 'direct');
type DirectGrant = Extract<Grant, { kind: 'direct' }>;
const fixtureFiles = z.strictObject({
  configPath: z.string(), callerGrants: z.record(z.string(), direct), approvalFile: z.string(),
  candidateFile: z.string(), preparedFile: z.string(), gateTrace: z.string(), appDsn: z.string(), adminDsn: z.string().optional(),
  signingKeyFile: z.string().optional(),
});
const readJson = async (path: string): Promise<unknown> => JSON.parse(await readFile(path, 'utf8'));
export const slotAPublicationCases = ['push', 'pull', 'cancel-during-pull', 'revoke-during-pull'] as const;
export const slotBPublicationCases = ['two-workers', 'cancel-before-push', 'cancel-before-pull',
  'revoke-before-push', 'revoke-before-pull', 'read-after-push'] as const;

function metadata(config: PilotConfig, tasks: PlanTask[]) {
  const { scope, environmentId } = config;
  const subject = config.identities.worker.subject;
  const refs = [{ ...evidence, evidenceId: 'fixture-g5-proof' }];
  const planning = planningMetadata({ requestedBy: subject, tasks, evidence: refs }, environmentId);
  return { evidence: refs, pinnedModels: [model, challenger], skillDigests: [hash], planning: {
    ...planning, repositories: [{ repositoryId: tasks[0]!.repositoryId, installationId: String(pilotTarget.installationId) }],
    provenance: planning.provenance.map(item => ({ ...item, provenanceDigest: canonicalDigest({ scope, ref: item.ref }) })),
  } };
}

const receipt = z.object({ taskPath: TaskPathSchema, planDigest: digest, scopeEpoch: revision,
  repositoryId: id, write: z.object({ key: id, file: z.literal('g5-proof.txt'), baseRef: z.literal('refs/heads/main'),
    baseSha: z.string() }), builderGrants: z.array(z.object({ grantId: id, revision, revokeEpoch: revision })).length(2) });

export async function setupChild(path: string) {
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

  const services = {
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
        // Once critique has written the candidate, this lookup runs before the publish transaction commits.
        if (candidate && process.env.G5_TEST_CRASH_BEFORE_PUBLISH === '1') process.kill(process.pid, 'SIGKILL');
        return { ...bindings, ...(candidate && { review: fixtureReviewFor(PlanVersionSchema.parse(JSON.parse(candidate))) }) };
      },
    },
    planCandidate: (_context, { envelope }) => {
      const tasks = [envelope.task];
      // Read the opt-in envelope when testing the patch, and build the same candidate on the pinned base.
      if ('dependentTask' in envelope && envelope.dependentTask) tasks.push(PlanTaskSchema.parse(envelope.dependentTask));
      if (process.env.G5_TEST_AB339_RED === '1') {
        const a = envelope.task;
        const taskId = 'g5-proof-b';
        const settings = config.dispatch!;
        const write = { key: canonicalDigest({ path: envelope.plan.path, taskId }), baseSha: settings.baseSha,
          baseRef: 'refs/heads/main', file: 'g5-proof.txt' };
        tasks.push({ ...a, path: { ...a.path, taskId }, title: 'Write g5-proof.txt after A',
          dependencies: [a.path.taskId], allowedActions: a.allowedActions.map(action => ({
            ...action, argumentsDigest: action.capability.action === 'dispatch' ? sandboxPublishArguments(write, pilotTarget.repositoryId)
              : canonicalDigest({ write, agentId: settings.agentId }),
          })) });
      }
      if (process.env.G5_TEST_AB339_INDEPENDENT === '1') {
        const dependent = tasks[1];
        assert.ok(dependent);
        dependent.dependencies = [];
      }
      const plan = PlanVersionSchema.parse({ ...metadata(config, tasks), ...envelope.plan,
        version: 1, canonicalizationVersion: 1, tasks });
      return Promise.resolve({ plan, canonicalBytes: planBytes(plan), digest: planDigest(plan) });
    },
    validateCandidate: () => Promise.resolve(),
  } satisfies Pick<PilotDispatchPorts, 'grant' | 'intake' | 'authority' | 'planCandidate' | 'validateCandidate'>;
  if (process.env.G5_TEST_PRODUCTION_DISPATCH === '1') {
    const pilot = await pilotPlannerModuleAvailable() ? await import('../../src/entry/g5-pilot-planning.ts') : undefined;
    const requirements = { acceptance: pilot ? [pilot.pilotProofAcceptance] : [], contracts: [] };
    function collected(ref: Collected['ref'], artifact?: ReturnType<NonNullable<typeof pilot>['pilotBriefEvidence']>): Collected {
      if (artifact) assert.deepEqual(ref, artifact.evidence.ref);
      return { ref, bytes: artifact?.bytes ?? Buffer.from('pilot'), provenance: {
        ref, ownershipRoot: { version: 1, kind: 'organization', organizationId: config.scope.organizationId },
        brain: artifact?.evidence.brain ?? 'pilot', origin: artifact?.origin ?? { kind: 'input', locator: 'fixture', sourceRevision: 'first' },
        collector: 'pilot', collectedAt: '2026-01-01T00:00:00Z', freshUntil: '2099-01-01T00:00:00Z',
        corpusRevision: 'first', brainAclRevision: hash, contentDigest: ref.digest, lineage: [],
      } };
    }
    const planning = (host: PilotPlanningHost): PilotPlanningServices => {
      const artifact = pilot?.pilotBriefEvidence(host.plan, host.brief);
      const collect = (ref: Collected['ref']) => collected(ref, artifact);
      return {
        ...services,
        authority: {
          ...services.authority,
          async resolvePlanDigests() {
            const authority = await services.authority.resolvePlanDigests();
            if (!pilot || process.env.G5_TEST_MISSING_BRIEF_ACCEPTANCE === '1') return authority;
            const readEvidence: PlanReviewAuthority['readEvidence'] = async (context, path, items, signal) => {
              assert.ok(authority.review);
              const observed = await authority.review.readEvidence(context, path, items, signal);
              return { ...observed, acceptance: acceptanceEvidence(items.map(({ ref }) => collect(ref))) };
            };
            return { ...authority, review: {
              requirements, ownerQuestions: authority.review?.ownerQuestions ?? [], readEvidence,
            } };
          },
        },
        planCandidate: async (context, request) => {
          assert.notEqual(process.env.G5_TEST_PREPARE_RETRY, '1', 'retry rebuilt the plan');
          const { plan } = await services.planCandidate(context, request);
          if (pilot) {
            plan.evidence = request.envelope.checks.flatMap(check => check.bindings.flatMap(binding =>
              binding.acceptance.map(({ evidence }) => evidence)));
            plan.planning.checks = request.envelope.checks;
          }
          plan.planning.provenance = provenanceManifest(plan.evidence.map(collect));
          return { plan, canonicalBytes: planBytes(plan), digest: planDigest(plan) };
        },
        critique: {
          collector: { use: async (_context, _path, items, _stage, signal, consume) => consume(items.map(x => collect(x.ref)), signal) },
          dispatch: { run: (_context, request) => {
            assert.notEqual(process.env.G5_TEST_PREPARE_RETRY, '1', 'retry dispatched critique again');
            return Promise.resolve(confirmedCritique(request));
          },
            queueAndNotify: () => Promise.reject(new Error('critique queued')) },
          async authority(_context, { plan }) {
            await writeFile(fixture.candidateFile, JSON.stringify(plan), { mode: 0o600 });
            return {
              live: { ...bindings, version: 1, plan, owner: config.identities.owner.subject,
                membershipEpoch: plan.scopeEpoch, scopeEpoch: plan.scopeEpoch, revision: plan.revision },
              policy: { effectiveConfigDigest: bindings.effectiveConfigDigest,
                ownerEnabledCompact: false, infrastructure: false, securitySensitive: false, skillDigest: hash },
              requirements,
              evidence: plan.evidence.map(ref => ({ scope: config.scope, brain: 'pilot', ref })),
              readAuthor: () => Promise.resolve(fixtureAuthor(plan)),
            };
          },
        },
      };
    };
    configurePilotPlanning(host => {
      if (process.env.G5_TEST_PLANNING_OUTAGE === '1') return Promise.reject(new Error('fixture planning unavailable'));
      return Promise.resolve(planning(host));
    });
    return;
  }

  assert.ok(fixture.adminDsn && fixture.signingKeyFile);
  const { adminDsn, signingKeyFile } = fixture;
  configurePilotDispatch({
    ...services,
    async attestPlan(context, { plan }) {
      const admin = postgresPool(adminDsn, 1);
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
    attempt: {
      async provision(isolation) {
        const admin = postgresPool(adminDsn, 1);
        try {
          await provision(admin, async sql => {
            await sql.query(`INSERT INTO v2.execution_bindings
              (scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body)
              VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, [scopeKey(isolation.scope), isolation.queueId,
              isolation.credentialId, isolation.repositoryId, isolation.worktreeId, isolation.leaseId, isolation]);
          });
        } finally { await admin.end(); }
      },
      async sign(claims) {
        const trace = process.env.G5_TEST_SIGN_TRACE;
        if (trace) await appendFile(trace, 'sign\n');
        const key = createPrivateKey(await readFile(process.env.G5_TEST_SIGN_KEY ?? signingKeyFile));
        return sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), key).toString('base64url');
      },
      readRemote: sandboxGitHubReadback({ forRepository: () => Promise.resolve(fixtureToken) }),
    },
  });
}

export const pilotCriticCases = {
  'critic-closed': ['closed', 'pilot_planning_disabled', 0, 0, 0, 0],
  'critic-pass': ['pass', '', 4, 4, 4, 0],
  'critic-wrong-model': ['wrong-model', 'plan_critique', 1, 1, 0, 1],
  'critic-lost': ['lost', 'plan_critique', 1, 0, 0, 0],
  'critic-busy': ['busy', 'plan_critique', 0, 0, 0, 1],
  'critic-grant': ['grant', 'pilot_planning_grant|plan_critique', 1, 1, 1, 0],
  'critic-evidence': ['evidence', 'plan_critique', 1, 1, 1, 0],
  'critic-kill': ['kill', 'pilot_planning_disabled', 1, 1, 1, 0],
  'critic-objection': ['objection', 'plan_critique', 4, 4, 4, 0],
  'critic-publish': ['publish', 'pilot_planning_disabled', 4, 4, 4, 0],
  'critic-deadline': ['deadline', 'pilot_planning_deadline', 1, 1, 1, 0],
  'critic-final-grant': ['final-grant', 'pilot_planning_grant', 1, 2, 1, 0],
  'critic-final-evidence': ['final-evidence', 'plan_critique', 1, 2, 1, 0],
  'critic-cleanup-pending': ['cleanup-pending', 'plan_critique', 1, 0, 0, 0],
  'critic-relay': ['relay', 'workflow_notice_inbox', 0, 0, 0, 1],
} as const;

export async function g5PilotDispatchCase(t: TestContext, unsafeDiff = false, missingPin = false,
  cancellation?: 'before_launch' | 'running' | 'probe_lost' | 'publish_dispatched' | 'stop_before_cancel',
  publication?: (typeof slotAPublicationCases | typeof slotBPublicationCases)[number], production = false, planner: 'candidate' | 'revoked' | 'lost' | 'wrong-model' | 'preflight' | 'observed' | keyof typeof pilotCriticCases | false = false, twoTask = false) {
  const red = twoTask && process.env.G5_AB339_RED === '1';
  const sha = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  if (red) {
    assert.ok(sha.startsWith('592fc5a'), 'FAIL-before requires the pinned base');
    execFileSync('git', ['diff', '--quiet', 'HEAD', '--', 'src/entry/g5-pilot-dispatch-config.ts',
      'src/entry/g5-pilot-planning.ts', 'tools/g5-pilot-dispatch.ts', 'tools/g5-pilot-attempt.ts']);
  }
  const pilotRunId = twoTask ? runId + '-ab' : runId;
  const { withPilotTopology } = await import('./temporal-topology.ts');
  const { identityResolver, readPilotSecret } = await import('../../tools/g5-pilot.ts');
  return withPilotTopology(t, async ({ files, temporal, admin }) => {
    const namespace = 'pilot-dispatch';
    const conn = Connection.lazy({ address: temporal.frontendAddress, connectTimeout: '4 seconds' });
    try {
      await conn.ensureConnected();
      await conn.withDeadline(Date.now() + 10_000, () => conn.workflowService.registerNamespace({
        namespace, workflowExecutionRetentionPeriod: msToTs('1 day'),
      }));
    } finally { await conn.close(); }

    const hostRoot = await realpath(files.directory);
    const tenantRoot = hostRoot;
    const repository = join(tenantRoot, 'repository');
    const worktreeRoot = join(hostRoot, 'work', 'worktrees');
    const handoff = join(tenantRoot, 'g5-attestation-handoff');
    for (const dir of [repository, worktreeRoot, handoff, join(tenantRoot, 'inventory'), join(tenantRoot, 'artifacts'),
      join(tenantRoot, 'notices'), join(tenantRoot, 'credentials'), join(hostRoot, '.codex')]) {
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
    git('remote', 'add', 'origin', 'https://github.com/' + pilotTarget.owner + '/' + pilotTarget.repo + '.git');
    const signing = generateKeyPairSync('ed25519');
    const workerProofPublicKey = await files.file('attempt-issuer.pub', signing.publicKey.export({ type: 'spki', format: 'pem' }));
    const ownerDirectory = production ? await mkdtemp(join(tmpdir(), 'g5-owner-attempt-')) : hostRoot;
    if (production) t.after(() => rm(ownerDirectory, { recursive: true, force: true }));
    const signingKeyFile = join(ownerDirectory, 'attempt-issuer.key');
    await writeFile(signingKeyFile, signing.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    const attempt = { queueId: 'pilot-execution', leaseEpoch: 1, workerProofPublicKey,
      hostId: 'g5-fixture', bootId, daemonId: 'daemon-1', inventoryRoot: join(tenantRoot, 'inventory'),
      ledgerPath: join(tenantRoot, 'publish.sqlite') };
    const createdAt = Date.now();
    const settings = { runId: pilotRunId, ...(twoTask && !red && { profile: 'two-task' as const }), createdAt: new Date(createdAt).toISOString(),
      grantExpiresAt: new Date(createdAt + 24 * 60 * 60_000).toISOString(), attempt,
      namespace, agentId: 'g5-codex', approvalCapabilityId: 'pilot-approval', repository, tenantRoot, worktreeRoot,
      credentialRef: 'g5-sandbox-app', baseSha };
    const config: PilotConfig = { ...files.config, temporal, dispatch: settings, identities: {
      ...files.config.identities, owner: { ...files.config.identities.owner, publicKeyFile: undefined },
    }, custody: {
      directory: await realpath(files.config.custody.directory), witness: join(hostRoot, 'witness.json'),
      keyFile: await realpath(files.config.custody.keyFile),
    } };
    if (missingPin) {
      await upgradeLegacyPilot(admin, files, temporal);
      await assert.rejects(files.run('doctor', temporal, { dispatch: settings }), /worker_key_pin/u);
    } else await files.run('commission', temporal, { dispatch: settings });
    const configPath = await files.file('g5-dispatch.json', JSON.stringify(config));
    const path = pilotPlanPath(config, pilotRunId);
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
    const callerGrants: Record<string, DirectGrant> = {
      'goal.control.owner': makeGrant('pilot-control', owner.subject, 'control', 'execution', goalResource(goalPath)),
      'goal.create': makeGrant('pilot-create', owner.subject, 'create', 'planning', goalResource(goalPath)),
      'goal.read': makeGrant('pilot-read', owner.subject, 'read', 'owner-review', goalResource(goalPath)),
      'plan.publish': makeGrant('pilot-publish', worker.subject, 'publish', 'planning',
        { scope: config.scope, kind: 'plan', resourceId: path.planId }),
      'owner_review.open': makeGrant('pilot-review-open', owner.subject, 'open', 'owner-review', target),
      'owner_review.respond': makeGrant('pilot-review-respond', owner.subject, 'respond', 'owner-review', target),
    };
    const critic = planner && planner in pilotCriticCases ? pilotCriticCases[planner as keyof typeof pilotCriticCases] : undefined;
    const plannerBrain = 'g5-pilot-planning';
    if (planner) {
      const tool = { kind: 'tool', scope: config.scope, resourceId: 'reasoning-launcher-openrouter' } as const;
      const brain = { kind: 'brain', scope: config.scope, resourceId: plannerBrain } as const;
      for (const [operation, grant] of Object.entries({
        'effect.preplan_read': makeGrant('pilot-planner', worker.subject, 'read', 'reason', tool, tool.resourceId),
        'evidence.read': makeGrant('pilot-brief-read', worker.subject, 'read', 'reason', brain),
        'evidence.export': makeGrant('pilot-brief-export', worker.subject, 'export', 'verify', brain),
      })) callerGrants[operation] = { ...grant, capability: { ...grant.capability, exportAllowed: operation !== 'evidence.read' } };
      if (critic) {
        const resource = { ...tool, resourceId: 'reasoning-launcher-claude' };
        const grant = makeGrant('pilot-critic', worker.subject, 'read', 'reason', resource, resource.resourceId);
        callerGrants.criticPreplanRead = { ...grant, capability: { ...grant.capability, exportAllowed: true } };
      }
      callerGrants.ownerEvidenceRead = makeGrant('pilot-owner-brief-read', owner.subject, 'read', 'reason', brain);
      const ownerExport = makeGrant('pilot-owner-brief-export', owner.subject, 'export', 'verify', brain);
      callerGrants.ownerEvidenceExport = { ...ownerExport, capability: { ...ownerExport.capability, exportAllowed: true } };
    }
    const approvalFile = await files.file('approval-grant.json', JSON.stringify(approval));
    const candidateFile = join(tenantRoot, 'attested-plan.json');
    const preparedFile = join(tenantRoot, 'prepared.json');
    const gateTrace = join(tenantRoot, 'lease-gate.jsonl');
    const dsn = async (file: string) => (await readPilotSecret(file)).toString().trim();
    const appDsn = await dsn(config.database.app);
    const fixture = await files.file('ports.json', JSON.stringify({ configPath, callerGrants, approvalFile,
      candidateFile, preparedFile, gateTrace, appDsn,
      ...(!production && { signingKeyFile, adminDsn: await dsn(config.database.bootstrap!) }) }));
    const env: NodeJS.ProcessEnv = { ...process.env, G5_TEST_DISPATCH_FIXTURE: fixture, G5_OWNER_NOTICE_INBOX: join(tenantRoot, 'notices'),
      ...(red && { G5_TEST_AB339_RED: '1' }), ...(production && { G5_TEST_PRODUCTION_DISPATCH: '1' }) };
    async function approveCustody(approvalGrant: DirectGrant) {
      const proposal = { environmentId: config.environmentId, policyDigest: config.policyDigest, path,
        memberships: [], grants: { ...callerGrants, approvalGrant } };
      const checksum = canonicalDigest(proposal);
      env.G5_APPROVED_CUSTODY_PLAN = await files.file('custody-plan.json', JSON.stringify({ ...proposal, planDigest: checksum }));
      env.G5_APPROVED_CUSTODY_DIGEST = checksum;
    }
    if (production) await approveCustody(approval);
    const wrapperEnv: NodeJS.ProcessEnv = {};
    if (production) {
      const entry = await realpath(productionPreload);
      const services = await realpath(preload);
      Object.assign(wrapperEnv, {
        G5_DISPATCH_PRELOAD: entry, G5_DISPATCH_PRELOAD_SHA256: sha256(await readFile(entry)),
        G5_DISPATCH_SERVICES: services, G5_DISPATCH_SERVICES_SHA256: sha256(await readFile(services)),
      });
      if (userInfo().username !== 'gogo-runtime') {
        // Keep the wrapper's imports and pins. Other CI accounts use the existing test CLI entry.
        const bin = join(hostRoot, 'test-bin');
        await mkdir(bin, { mode: 0o700 });
        await writeFile(join(bin, 'node'), `#!/bin/sh
set -eu
[ "$1" = --import ] && [ "$3" = tools/g5-pilot.ts ] || exit 1
preload=$2
[ "$preload" = ./tools/g5-pilot-host-preload.ts ] || exit 1
shift 3
exec "$G5_TEST_NODE" --import "$preload" \\
  test/integration/g5-pilot-cli.ts "$G5_TEST_INVENTORY_PIN" "$@"
`, { mode: 0o700 });
        Object.assign(wrapperEnv, { PATH: bin + ':' + process.env.PATH, G5_TEST_NODE: process.execPath,
          G5_TEST_INVENTORY_PIN: files.testPinPath });
      }
    }
    let activePlannerProcess: ReturnType<typeof exec>['child'] | undefined;
    const invoke = async (extraPreload: string[], extraEnv: NodeJS.ProcessEnv, verb: string, ...args: string[]) => {
      const workerProof = extraEnv.G5_TEST_CANCEL_WORKER_PROOF;
      const callerConfig = workerProof ? await files.file('worker-cancel-config.json', JSON.stringify({
        ...config, identities: { ...config.identities, owner: { ...config.identities.owner, proofFile: workerProof } },
      })) : configPath;
      const options = { env: { ...env, ...wrapperEnv, ...extraEnv }, signal: t.signal };
      if (production) {
        assert.deepEqual(extraPreload, []);
        const child = exec('/bin/sh', ['deploy/g5/host/g5-pilot.sh', verb, callerConfig, ...args], options);
        if (extraEnv.G5_TEST_PLANNER_CONFIG) activePlannerProcess = child.child;
        const result = await child;
        return JSON.parse(result.stdout) as unknown;
      }
      const result = await exec(process.execPath, ['--import', 'tsx', '--import', './' + preload, ...extraPreload,
        'test/integration/g5-pilot-cli.ts', files.testPinPath, verb, callerConfig, ...args], options);
      return JSON.parse(result.stdout) as unknown;
    };
    const cli = (verb: string, ...args: string[]) => invoke([], {}, verb, ...args);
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
    const app = postgresPool(appDsn, 1, { connectionTimeoutMillis: 4_000 });
    const observer = postgresPool(await dsn(config.database.doctor), 1, { connectionTimeoutMillis: 4_000 });
    const resolve = identityResolver(config, app, journal, observer);
    const stopAuthorityKey = randomBytes(32);
    try {
      const reviewer = await resolve('owner');
      await provision(admin, async sql => {
        await sql.query('INSERT INTO v2.g5_stop_authority(environment_id,secret) VALUES ($1,$2)',
          [config.environmentId, stopAuthorityKey]);
        await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['access-control','command','planning','owner-review','execution']::v2.id[],
          privileges=privileges || ARRAY['command'] WHERE scope_id=$1 AND actor_id=$2`, [key, owner.subject.actorId]);
        await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['command','planning','execution','dispatch','jobs']::v2.id[],
          privileges=ARRAY['command','dispatch','jobs'] WHERE scope_id=$1 AND actor_id=$2`, [key, worker.subject.actorId]);
        for (const grant of [approval, ...Object.values(callerGrants)]) await storeGrant(sql, grant, reviewer.context);
        if (planner && await pilotPlannerModuleAvailable()) {
          const { pilotBriefEvidence } = await import('../../src/entry/g5-pilot-planning.ts');
          const artifact = pilotBriefEvidence(path, { runId: pilotRunId, content: pilotRunId + '\n', file: 'g5-proof.txt', baseSha,
            ...(settings.profile && { profile: settings.profile }),
            repositoryId: workspaceEntry({ scope: path.scope, repository, ref: 'refs/heads/main', tenantRoot, worktreeRoot,
              credentialRef: settings.credentialRef, allowedPaths: ['g5-proof.txt'] }).repositoryId, createdAt: settings.createdAt,
            expiresAt: settings.grantExpiresAt, owner: owner.subject });
          await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['reason','verify']::v2.id[],
            privileges=privileges || ARRAY['read','export']::v2.id[] WHERE scope_id=$1 AND actor_id IN ($2,$3)`,
          [key, worker.subject.actorId, owner.subject.actorId]);
          await sql.query(`UPDATE v2.memberships SET privileges=privileges || ARRAY['finance']::v2.id[]
            WHERE scope_id=$1 AND actor_id=$2`, [key, worker.subject.actorId]);
          const brain = { version: 1, kind: 'product', scope: path.scope, brainId: plannerBrain,
            ownerPrincipalId: owner.subject.principalId, keyId: 'pilot-artifact-key' };
          const ref = artifact.evidence.ref;
          const source = { version: 1, scope: path.scope, brainId: plannerBrain, sourceId: ref.evidenceId, sourceRevision: baseSha,
            aclRevision: 1, collectorPrincipalId: owner.subject.principalId, observedAt: settings.createdAt, digest: ref.digest };
          const doc = { version: 1, scope: path.scope, brainId: plannerBrain, documentId: ref.evidenceId,
            source, digest: ref.digest, classification: 'private', freshUntil: settings.grantExpiresAt };
          await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
            [key, plannerBrain, brain.ownerPrincipalId, brain.keyId, brain]);
          await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [key, plannerBrain, ref.evidenceId, baseSha, source]);
          await sql.query(`INSERT INTO v2.documents (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,
            acl_revision,expires_at,body,document_revision) VALUES ($1,$2,$3,$3,$4,1,1,$5,$6,1)`,
          [key, plannerBrain, ref.evidenceId, baseSha, settings.grantExpiresAt, doc]);
          for (const subject of [worker.subject, owner.subject]) {
            await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$1,$4,$5,1,true)',
              [key, plannerBrain, ref.evidenceId, subject.principalId, subject.actorId]);
            await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$1,$4,$5,1,true)',
              [key, plannerBrain, ref.evidenceId, subject.principalId, subject.actorId]);
          }
          const capability = callerGrants['effect.preplan_read']!.capability;
          const manifest = { version: 1, manifestId: capability.capabilityId, manifestVersion: 'launcher-v1',
            workspace: path.scope, capability, enabled: true, destination: 'openrouter', argumentSchemaVersion: 'reasoning-args-v1',
            approvalClass: 'read_only', rateScopeId: 'pilot', budgetScopeId: 'pilot', secretRef: '/fixtures/pilot' };
          await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)',
            [key, manifest.manifestId, manifest.manifestVersion, canonicalDigest(manifest), manifest]);
          await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)', [key, manifest.manifestId, manifest.manifestVersion]);
          if (critic) {
            const criticCapability = callerGrants.criticPreplanRead!.capability;
            const criticManifest = { ...manifest, capability: criticCapability,
              manifestId: criticCapability.capabilityId, destination: 'claude' };
            await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)',
              [key, criticManifest.manifestId, criticManifest.manifestVersion, canonicalDigest(criticManifest), criticManifest]);
            await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)',
              [key, criticManifest.manifestId, criticManifest.manifestVersion]);
          }
          await sql.query(`INSERT INTO v2.reasoning_windows (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
            VALUES ($1,'pilot',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',$2,425984,'g3')`, [key, critic ? 5 : 1]);
        }

      });

      if (production) {
        await assert.rejects(exec(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
          files.testPinPath, 'prepare', configPath], { signal: t.signal }), /BLOCKED deployment_adapters/u);
        const marker = join(hostRoot, 'untrusted-import');
        const untrusted = await files.file('untrusted.mjs',
          'import {writeFileSync} from "node:fs"; writeFileSync(' + JSON.stringify(marker) + ', "loaded");');
        await assert.rejects(exec('/bin/sh', ['deploy/g5/host/g5-pilot.sh', 'prepare', configPath], {
          env: { ...env, G5_DISPATCH_PRELOAD: untrusted, G5_DISPATCH_PRELOAD_SHA256: '0'.repeat(64) },
        }), /BLOCKED dispatch_preload_pin/u);
        await assert.rejects(readFile(marker), { code: 'ENOENT' });
        await assert.rejects(exec('/bin/sh', ['deploy/g5/host/g5-pilot.sh', 'prepare', configPath], {
          env: { ...env, ...wrapperEnv,
            G5_DISPATCH_SERVICES: untrusted, G5_DISPATCH_SERVICES_SHA256: '0'.repeat(64) },
        }), /BLOCKED dispatch_services_pin/u);
        await assert.rejects(readFile(marker), { code: 'ENOENT' });
        await assert.rejects(invoke([], { G5_DISPATCH_SERVICES: '', G5_DISPATCH_SERVICES_SHA256: '' }, 'prepare'),
          /BLOCKED planning_services/u);
        if (!planner && await pilotPlannerModuleAvailable()) {
          await assert.rejects(invoke([], { G5_TEST_MISSING_BRIEF_ACCEPTANCE: '1' }, 'prepare'), /BLOCKED pilot_brief_acceptance/u);
          await assert.rejects(readFile(join(tenantRoot, 'g5-attempts', 'plan-' + canonicalDigest(path.goalId), 'candidate.json')),
            { code: 'ENOENT' });
        }
      }
      const prepareWithPlanner = async () => {
        const requests: unknown[] = [];
        const replies: unknown[] = [];
        const canary = 'g5-planner-test-credential';
        const server = createServer((request, response) => {
          const chunks: Buffer[] = [];
          request.on('data', (chunk: Buffer) => chunks.push(chunk));
          request.on('end', () => {
            try {
              assert.equal(request.headers.authorization, 'Bearer ' + canary);
              const body = z.looseObject({ messages: z.tuple([z.object({ content: z.string() })]) })
                .parse(JSON.parse(Buffer.concat(chunks).toString()));
              requests.push(body);
              const { content } = body.messages[0];
              const { draft } = z.object({ draft: z.looseObject({
                candidate: z.looseObject({ interpretation: z.string() }),
              }) }).parse(JSON.parse(content.slice(content.indexOf('\n') + 1)));
              draft.candidate.interpretation = 'Create the requested artifact in the approved repository';
              if (planner === 'lost') {
                activePlannerProcess?.kill('SIGKILL');
                response.destroy();
                return;
              }
              replies.push(draft);
              response.setHeader('content-type', 'application/json');
              response.end(JSON.stringify({ id: 'pilot-planner-receipt',
                model: planner === 'wrong-model' ? 'openai/gpt-6.2-sol' : 'openai/gpt-6.2-astra',
                usage: { prompt_tokens: 123, completion_tokens: 45, cost: 0.001 },
                choices: [{ message: { content: JSON.stringify(draft) } }] }));
            } catch { response.writeHead(400).end(); }
          });
        });
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        t.after(() => { server.close(); });
        const address = server.address();
        assert.ok(address && typeof address !== 'string');
        const keyFile = await files.file('openrouter.key', canary);
        const settings = { G5_TEST_PLANNER_ROUTE: 'http://127.0.0.1:' + address.port + '/api/v1/chat/completions',
          G5_TEST_PLANNER_KEY_FILE: keyFile, G5_TEST_PLANNER_CONFIG: configPath,
          ...(critic && { G5_TEST_PILOT_CRITIC: critic[0], G5_TEST_PILOT_CRITIC_DSN: await dsn(config.database.bootstrap!),
            G5_TEST_PILOT_CRITIC_TRACE: join(tenantRoot, 'critic-starts.jsonl') }) };
        const prepare = (override: NodeJS.ProcessEnv = {}) => invoke([], { ...settings, ...override }, 'prepare').catch((error: unknown) => error);
        if (planner === 'preflight') {
          const badKey = join(dirname(keyFile), 'openrouter-link');
          await symlink(keyFile, badKey);
          assert.match(String(await prepare({ G5_TEST_PLANNER_KEY_FILE: badKey })), /BLOCKED (planner_credential|pilot_planner)/u);
          await chmod(keyFile, 0o644);
          assert.match(String(await prepare()), /BLOCKED planner_credential/u);
          await chmod(keyFile, 0o600);
          assert.match(String(await prepare({ G5_TEST_PLANNER_CLOSED: '1' })), /BLOCKED pilot_planning_disabled/u);
          const toolKey = [key, 'reasoning-launcher-openrouter', 'launcher-v1'];
          const storedManifest = (await query(`SELECT body,digest FROM v2.tool_manifests
            WHERE (scope_id,manifest_id,manifest_version)=($1,$2,$3)`, toolKey)).rows[0]!;
          const badDestination = { ...z.record(z.string(), z.json()).parse(storedManifest.body), destination: 'another-provider' };
          await query(`UPDATE v2.tool_manifests SET body=$4,digest=$5
            WHERE (scope_id,manifest_id,manifest_version)=($1,$2,$3)`,
          [...toolKey, badDestination, canonicalDigest(badDestination)]);
          assert.match(String(await prepare()), /BLOCKED (reasoning_launcher_binding_mismatch|pilot_planner_envelope_changed)/u);
          await query(`UPDATE v2.tool_manifests SET body=$4,digest=$5
            WHERE (scope_id,manifest_id,manifest_version)=($1,$2,$3)`,
          [...toolKey, storedManifest.body, storedManifest.digest]);

          await query('UPDATE v2.goal_heads SET revision=revision+1 WHERE scope_id=$1 AND goal_id=$2', keys.slice(0, 2));
          assert.match(String(await prepare()), /BLOCKED pilot_planning_fence/u);
          await query('UPDATE v2.goal_heads SET revision=revision-1 WHERE scope_id=$1 AND goal_id=$2', keys.slice(0, 2));

          const plannerGrant = callerGrants['effect.preplan_read']!;
          await query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
            [key, plannerGrant.grantId]);
          assert.match(String(await prepare()), /BLOCKED pilot_planning_grant/u);
          assert.equal(requests.length, 0);
          assert.equal((await query('SELECT 1 FROM v2.pilot_planner_turns WHERE scope_id=$1 AND goal_id=$2',
            keys.slice(0, 2))).rowCount, 0);
          return;
        }

        if (planner === 'observed') {
          await query(`CREATE FUNCTION public.test_fail_planner_settlement() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'fixture settlement interruption'; END $$`, []);
          await query(`CREATE TRIGGER test_fail_planner_settlement BEFORE INSERT ON v2.usage_ledger
            FOR EACH ROW WHEN (NEW.kind='settlement') EXECUTE FUNCTION public.test_fail_planner_settlement()`, []);
        }
        if (critic?.[0] === 'lost') {
          await query(`CREATE FUNCTION public.test_fail_critic_readback() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'fixture readback interruption'; END $$`, []);
          await query(`CREATE TRIGGER test_fail_critic_readback BEFORE UPDATE ON v2.pilot_critic_turns
            FOR EACH ROW WHEN (NEW.observation IS NOT NULL) EXECUTE FUNCTION public.test_fail_critic_readback()`, []);
        }
        let result = await prepare(critic?.[0] === 'relay' ? { G5_OWNER_NOTICE_INBOX: join(tenantRoot, 'missing-inbox') } : {});
        assert.equal(requests.length, 1, 'First prepare result: ' + String(result));
        if (planner === 'observed') {
          assert.match(String(result), /BLOCKED pilot_planner/u);
          const pending = (await query('SELECT observation,author FROM v2.pilot_planner_turns WHERE scope_id=$1 AND goal_id=$2',
            keys.slice(0, 2))).rows[0];
          assert.ok(pending?.observation);
          assert.equal(pending.author, null);
          await query('DROP TRIGGER test_fail_planner_settlement ON v2.usage_ledger', []);
          result = await prepare();
          assert.equal(requests.length, 1);
        }
        assert.ok(!String(result).includes(canary));
        assert.deepEqual(await counts(), { goals: 1, plans: critic?.[0] === 'pass' ? 1 : 0, approvals: 0, claims: 0, builder_grants: 2 },
          String(result));
        assert.deepEqual((await query(`SELECT h.admission_open,
          (SELECT count(*)::int FROM v2.executions e WHERE (e.scope_id,e.goal_id)=(h.scope_id,h.goal_id)) AS executions
          FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id)=($1,$2)`, keys.slice(0, 2))).rows,
        [{ admission_open: false, executions: 0 }]);
        const request = z.looseObject({ model: z.literal('openai/gpt-6.2-astra'), max_tokens: z.literal(4096),
          provider: z.looseObject({ only: z.tuple([z.literal('openai')]), allow_fallbacks: z.literal(false),
            require_parameters: z.literal(true), max_price: z.object({ prompt: z.literal(8), completion: z.literal(40),
              request: z.literal(0), image: z.literal(0) }) }),
        }).parse(requests[0]);
        assert.equal(request.model, 'openai/gpt-6.2-astra');
        if (twoTask) {
          const { content } = z.object({ messages: z.tuple([z.object({ content: z.string() })]) }).parse(request).messages[0];
          const prompt = z.object({ draft: z.object({ candidate: z.object({
            tasks: z.array(z.object({ taskId: id, dependencies: z.array(id) })),
          }) }) }).parse(JSON.parse(content.slice(content.indexOf('\n') + 1)));
          assert.deepEqual(prompt.draft.candidate.tasks, [
            { taskId: 'g5-proof', dependencies: [] }, { taskId: 'g5-proof-b', dependencies: ['g5-proof'] },
          ]);
        }
        const turn = (await query('SELECT * FROM v2.pilot_planner_turns WHERE scope_id=$1 AND goal_id=$2', keys.slice(0, 2))).rows[0]!;
        assert.equal(typeof turn.invocation_id, 'string');
        const readLedger = async () => (await query(`SELECT kind,body FROM v2.usage_ledger
          WHERE scope_id=$1 AND invocation_id=$2 ORDER BY kind`, [key, turn.invocation_id])).rows;
        const ledger = await readLedger();
        assert.deepEqual((await query(`SELECT micros FROM v2.g3_reservations WHERE scope_id=$1 AND invocation_id=$2`,
          [key, turn.invocation_id])).rows, [{ micros: 425984 }]);
        if (planner === 'lost') {
          assert.equal(turn.observation, null);
          assert.equal(turn.author, null);
          assert.deepEqual(ledger.map(row => row.kind), ['reservation']);
          assert.match(String(await prepare()), /BLOCKED pilot_planning_reconciliation_required/u);
          assert.equal(requests.length, 1);
          assert.deepEqual(await readLedger(), ledger);
          return;
        }
        const charge = UsageLedgerRecordSchema.parse(ledger[1]?.body);
        assert.equal(charge.kind, 'settlement');
        assert.equal(charge.invocation.phase, 'plan');
        assert.equal(charge.invocation.agentRole, 'synthesis');
        assert.equal(charge.providerRequestId, 'pilot-planner-receipt');
        assert.equal(charge.cost.kind, 'provider_billed');
        assert.equal(charge.cost.amount, '0.001');
        if (planner === 'wrong-model') {
          assert.equal(charge.outcome, 'failed');
          assert.equal(charge.served, null);
          assert.equal(turn.author, null);
          assert.match(String(await prepare()), /BLOCKED pilot_planner_author_unavailable/u);
          assert.equal(requests.length, 1);
          assert.deepEqual(await readLedger(), ledger);
          return;
        }
        assert.equal(charge.outcome, 'succeeded');

        if (critic) {
          const [mode, reason, starts, charges, verdicts, notices] = critic;
          if (reason) assert.match(String(result), new RegExp('BLOCKED (?:' + reason + ')', 'u'));
          else assert.equal(receipt.parse(result).planDigest, z.object({ planDigest: digest }).parse(turn.author).planDigest);
          const readEffects = async () => {
            const rows = (await query(`SELECT
              (SELECT count(*)::int FROM v2.pilot_critic_turns WHERE scope_id=$1) AS turns,
              (SELECT count(*)::int FROM v2.usage_ledger WHERE scope_id=$1 AND kind='settlement'
                AND body->'invocation'->>'phase'='critique') AS charges,
              (SELECT count(*)::int FROM v2.plan_critique_entries WHERE scope_id=$1 AND body->>'kind'='verdict') AS verdicts,
              (SELECT count(*)::int FROM v2.pilot_critique_outbox WHERE scope_id=$1) AS notices,
              (SELECT count(*)::int FROM v2.usage_ledger WHERE scope_id=$1 AND kind='reservation'
                AND body->'invocation'->>'phase'='critique') AS reservations`, [key])).rows;
            const trace = await readFile(settings.G5_TEST_PILOT_CRITIC_TRACE!, 'utf8').catch((error: NodeJS.ErrnoException) => {
              if (error.code !== 'ENOENT') throw error;
              return '';
            });
            return { rows, trace };
          };
          const effects = await readEffects();
          const turns = mode === 'final-grant' || mode === 'final-evidence' ? 2 : starts;
          assert.deepEqual(effects.rows, [{ turns, charges, verdicts, notices, reservations: turns }], String(result));
          assert.deepEqual(effects.trace.trim().split('\n').filter(Boolean), ['ba', 'architecture', 'qa', 'security'].slice(0, starts));
          if (mode === 'pass') {
            assert.deepEqual(await prepare(), result);
            const head = (await query('SELECT workflow_phase,admission_open FROM v2.goal_heads WHERE scope_id=$1', [key])).rows;
            assert.deepEqual(head, [{ workflow_phase: 'awaiting_approval', admission_open: false }]);
            const turns = (await query(`SELECT slot,invocation_id,session_id,request_digest,observation FROM v2.pilot_critic_turns
              WHERE scope_id=$1 ORDER BY started_at`, [key])).rows;
            assert.equal(new Set(turns.map(item => item.invocation_id)).size, 4);
            assert.equal(new Set(turns.map(item => item.session_id)).size, 4);
            for (const item of turns) z.strictObject({ keyId: id, digest, ciphertext: z.base64() }).parse(item.observation);
          } else if (mode === 'busy') {
            const retries = await Promise.all([prepare(), prepare()]);
            assert.ok(retries.every(value => /BLOCKED (plan_critique|prepare_in_progress)/u.test(String(value))));
          } else if (mode === 'lost') {
            await query('DROP TRIGGER test_fail_critic_readback ON v2.pilot_critic_turns', []);
            assert.match(String(await prepare()), /BLOCKED plan_critique/u);
          } else if (mode === 'wrong-model') {
            assert.match(String(await prepare()), /BLOCKED plan_critique/u);
          } else if (mode === 'final-evidence') {
            const denied = await query(`SELECT u.body->>'outcome' AS outcome FROM v2.pilot_critic_turns c
              JOIN v2.usage_ledger u USING (scope_id,invocation_id)
              WHERE c.scope_id=$1 AND c.slot='architecture' AND u.kind='settlement'`, [key]);
            assert.deepEqual(denied.rows, [{ outcome: 'failed' }]);
            await query(`UPDATE v2.source_acl SET export_allowed=true
              WHERE scope_id=$1 AND brain_id='g5-pilot-planning'`, [key]);
            assert.match(String(await prepare()), /BLOCKED plan_critique/u);
          } else if (mode === 'cleanup-pending') {
            const pending = await query('SELECT lease_closed,observation FROM v2.pilot_critic_turns WHERE scope_id=$1', [key]);
            assert.deepEqual(pending.rows, [{ lease_closed: false, observation: null }]);
            assert.match(String(await prepare()), /BLOCKED plan_critique/u);
          } else if (mode === 'relay') {
            const pending = await query('SELECT event_id,delivered_at FROM v2.pilot_critique_outbox WHERE scope_id=$1', [key]);
            assert.equal(pending.rows.length, 1);
            assert.equal(pending.rows[0]?.delivered_at, null);
            await query("UPDATE v2.pilot_critique_runs SET deadline=clock_timestamp()-interval '1 second' WHERE scope_id=$1", [key]);
            await mkdir(join(tenantRoot, 'notices'), { mode: 0o700, recursive: true });
            assert.deepEqual(await cli('relay-notices'), { path, delivered: 1 });
            assert.deepEqual(await cli('relay-notices'), { path, delivered: 0 });
            const delivered = await query('SELECT event_id,delivered_at FROM v2.pilot_critique_outbox WHERE scope_id=$1', [key]);
            assert.equal(delivered.rows[0]?.event_id, pending.rows[0]?.event_id);
            assert.ok(delivered.rows[0]?.delivered_at instanceof Date);
          }
          if (notices) {
            const events = (await query('SELECT event_id,reason FROM v2.pilot_critique_outbox WHERE scope_id=$1', [key])).rows;
            assert.equal(events.length, notices);
            for (const { event_id, reason } of events) {
              const notice = await readFile(join(tenantRoot, 'notices', canonicalDigest(event_id) + '.json'), 'utf8');
              assert.partialDeepStrictEqual(z.object({ eventId: digest, reason: id }).parse(JSON.parse(notice)),
                { eventId: event_id, reason });
            }
          }
          assert.deepEqual(await readEffects(), effects);
          assert.equal(requests.length, 1);
          if (twoTask) {
            Object.assign(env, settings);
            return receipt.parse(result);
          }
          return;
        }
        assert.match(String(result), /BLOCKED plan_critique/u);
        const candidateFile = join(tenantRoot, 'g5-attempts', 'plan-' + canonicalDigest(path.goalId), 'candidate.json');
        const contents = await readFile(candidateFile, 'utf8');
        const candidate = PlanVersionSchema.parse(JSON.parse(contents));
        assert.equal(candidate.planning.interpretation, 'Create the requested artifact in the approved repository');
        assert.equal(candidate.planning.verifiedFacts?.[0]?.citation.digest, candidate.evidence[0]?.digest);
        const link = z.object({ planDigest: digest, providerRequestId: id, outputDigest: digest,
          observationDigest: digest, invocationId: id }).parse(turn.author);
        assert.equal(link.planDigest, sha256(planBytes(candidate)));
        assert.equal(link.providerRequestId, charge.providerRequestId);
        assert.equal(link.invocationId, charge.invocation.invocationId);
        assert.equal(link.outputDigest, canonicalDigest(replies[0]));
        assert.notEqual(link.outputDigest, link.planDigest);
        assert.equal(contents, planBytes(candidate));
        const encrypted = z.strictObject({ keyId: id, digest, ciphertext: z.base64() }).parse(turn.observation);
        const encryption = new ArtifactEncryption(() => Promise.resolve(Buffer.alloc(32, 71)));
        const binding = { scope: path.scope, brainId: 'reasoning-readback', reference: {
          evidenceId: canonicalDigest({ scope: path.scope, goalId: path.goalId, invocation: link.invocationId }),
          revision: 1, digest: encrypted.digest,
        } };
        const observation = await encryption.open(encrypted.keyId, Buffer.from(encrypted.ciphertext, 'base64'), binding);
        assert.equal(sha256(observation), link.observationDigest);
        const readback = z.object({ output: z.json() }).parse(JSON.parse(Buffer.from(observation).toString('utf8')));
        assert.equal(canonicalDigest(readback.output), link.outputDigest);
        assert.ok(!JSON.stringify(turn).includes(canary));
        const temporalClient = Connection.lazy({ address: temporal.frontendAddress });
        try {
          const client = new Client({ connection: temporalClient, namespace });
          const history = await client.workflow.getHandle(opaqueWorkflowId(workflowKey(config.environmentId, goalPath))).fetchHistory();
          const serialized = JSON.stringify(history, (_key, value: unknown) => value instanceof Uint8Array ? Buffer.from(value).toString() : value);
          assert.ok(!serialized.includes(canary));
          assert.ok(!serialized.includes('Propose a pilot plan'));
        } finally { await temporalClient.close(); }
        assert.match(String(await prepare()), /BLOCKED plan_critique/u);
        assert.equal(await readFile(candidateFile, 'utf8'), contents);
        const changed = structuredClone(candidate);
        changed.planning.interpretation = 'Changed after settlement';
        await writeFile(candidateFile, planBytes(changed));
        assert.match(String(await prepare()), /BLOCKED pilot_planner_author_mismatch/u);
        await writeFile(candidateFile, contents);
        const replaced = z.object({ output: z.json() }).loose().parse(JSON.parse(Buffer.from(observation).toString('utf8')));
        const draft = z.object({ candidate: z.object({ interpretation: z.string() }).loose() }).loose().parse(replaced.output);
        draft.candidate.interpretation = 'A different valid response';
        const altered = Buffer.from(JSON.stringify({ ...replaced, output: draft }));
        const alteredDigest = sha256(altered);
        const alteredCiphertext = await encryption.seal(encrypted.keyId, altered,
          { ...binding, reference: { ...binding.reference, digest: alteredDigest } });
        await query('UPDATE v2.pilot_planner_turns SET observation=$3 WHERE scope_id=$1 AND goal_id=$2',
          [...keys.slice(0, 2), { keyId: encrypted.keyId, digest: alteredDigest, ciphertext: alteredCiphertext.toString('base64') }]);
        assert.match(String(await prepare()), /BLOCKED pilot_planner_author_mismatch/u);
        await query('UPDATE v2.pilot_planner_turns SET observation=$3 WHERE scope_id=$1 AND goal_id=$2',
          [...keys.slice(0, 2), encrypted]);
        assert.equal(requests.length, 1);
        assert.deepEqual(await readLedger(), ledger);

        if (planner !== 'candidate' && planner !== 'revoked') return;
        const plannerCli = (verb: string, ...args: string[]) =>
          invoke([], { ...settings, G5_TEST_PLANNER_CRITIQUE: '1' }, verb, ...args);
        assert.equal(receipt.parse(await plannerCli('prepare')).planDigest, link.planDigest);
        const card = z.object({ reviewId: z.uuid(), planDigest: digest }).parse(await plannerCli('review', path.goalId));
        assert.equal(card.planDigest, link.planDigest);
        const claims = { goalId: path.goalId, reviewId: card.reviewId, planDigest: card.planDigest,
          expiresAt: new Date(Date.now() + 120_000).toISOString() };
        const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), files.ownerKey.privateKey).toString('base64url');
        const approve = () => plannerCli('approve', claims.goalId, claims.reviewId, claims.planDigest, claims.expiresAt, signature);
        const plannerGrant = callerGrants['effect.preplan_read'];
        assert.deepEqual(plannerGrant?.grantee, worker.subject);
        if (planner === 'revoked') {
          await query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
            [key, plannerGrant.grantId]);
          await assert.rejects(approve);
          assert.equal((await counts())?.approvals, 0);
        } else {
          await approve();
          assert.equal((await counts())?.approvals, 1);
        }
        assert.equal(requests.length, 1);
        assert.deepEqual(await readLedger(), ledger);
        return;
      };
      let plannedReceipt: z.infer<typeof receipt> | undefined;
      if (planner) {
        plannedReceipt = await prepareWithPlanner();
        if (!twoTask) return;
        assert.ok(plannedReceipt);
      }
      if (red) {
        await assert.rejects(cli('prepare'), /BLOCKED pilot_plan_binding/u);
        assert.partialDeepStrictEqual(await counts(), { plans: 0, approvals: 0, claims: 0 });
        t.diagnostic(JSON.stringify({ sha, caller: 'prepare', verdict: 'FAIL-before', reason: 'pilot_plan_binding' }));
        return;
      }
      if (twoTask && !production) {
        await assert.rejects(invoke([], { G5_TEST_AB339_INDEPENDENT: '1' }, 'prepare'), /BLOCKED pilot_plan_binding/u);
        assert.partialDeepStrictEqual(await counts(), { plans: 0, approvals: 0, claims: 0 });
      }
      let critiquedDigest: string | undefined;
      if (production && !planner) {
        await assert.rejects(invoke([], { G5_TEST_CRASH_BEFORE_PUBLISH: '1' }, 'prepare'), { signal: 'SIGKILL' });
        assert.partialDeepStrictEqual(await counts(), { goals: 1, plans: 0 });
        critiquedDigest = planDigest(PlanVersionSchema.parse(await readJson(candidateFile)));
      }
      const prepared = plannedReceipt
        ?? receipt.parse(await invoke([], production ? { G5_TEST_PREPARE_RETRY: '1' } : {}, 'prepare'));
      if (production && !planner) assert.equal(prepared.planDigest, critiquedDigest);
      await files.file('prepared.json', JSON.stringify(prepared));
      assert.deepEqual(receipt.parse(await cli('prepare')), prepared);
      assert.deepEqual(await counts(), { goals: 1, plans: 1, approvals: 0, claims: 0, builder_grants: 2 });
      assert.deepEqual((await query(`SELECT count(*)::int AS n FROM v2.policy_decisions
        WHERE scope_id=$1 AND operation='grant.issue_root' AND outcome='allow'`, [key])).rows, [{ n: 2 }]);

      const taskSummary = z.object({ path: TaskPathSchema, dependencies: z.array(id) });
      const reviewCard = await cli('review', path.goalId);
      const card = z.object({ reviewId: z.uuid(), planDigest: digest, task: z.object({ path: TaskPathSchema }),
        tasks: z.array(taskSummary).optional() }).parse(reviewCard);
      const approvalArgs = (digest: string, key = files.ownerKey.privateKey) => {
        const expiresAt = new Date(Date.now() + 4 * 60_000).toISOString();
        const claims = { goalId: path.goalId, reviewId: card.reviewId, planDigest: digest, expiresAt };
        return [claims.goalId, claims.reviewId, digest, expiresAt,
          sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), key).toString('base64url')];
      };
      assert.equal(card.planDigest, prepared.planDigest);
      assert.deepEqual(card.task.path, prepared.taskPath);
      const dependentPath = { ...path, taskId: 'g5-proof-b' };
      if (twoTask) assert.deepEqual(card.tasks, [
        { path: prepared.taskPath, dependencies: [] },
        { path: dependentPath, dependencies: [prepared.taskPath.taskId] },
      ]);
      await assert.rejects(cli('approve', ...approvalArgs(card.planDigest, signing.privateKey)), /BLOCKED owner_approval_signature/u);
      assert.equal((await counts())?.approvals, 0);
      const savedCandidate = planner ? join(tenantRoot, 'g5-attempts', 'plan-' + canonicalDigest(path.goalId), 'candidate.json') : candidateFile;
      const candidate = PlanVersionSchema.parse(await readJson(savedCandidate));
      const previousDigest = planDigest({ ...candidate, tasks: candidate.tasks.map(task => ({ ...task,
        title: 'Record one sandbox proof file' })) });
      let rejection: string | undefined;
      await assert.rejects(cli('approve', ...approvalArgs(previousDigest)), (error: Error) => {
        rejection = error.message.match(/denied ([a-f0-9]{64})/u)?.[1];
        return Boolean(rejection);
      });
      assert.deepEqual((await query(`SELECT operation,outcome,code FROM v2.policy_decisions
        WHERE scope_id=$1 AND decision_id=$2`, [key, rejection])).rows,
      [{ operation: 'owner_review.respond', outcome: 'deny', code: 'policy_sql_recheck_denied' }]);
      assert.equal((await counts())?.approvals, 0);
      await query('UPDATE v2.grant_epochs SET revoke_epoch=1 WHERE scope_id=$1 AND grant_id=$2', [key, approval.grantId]);
      await assert.rejects(cli('approve', ...approvalArgs(card.planDigest)), /BLOCKED approve\/owner-review/u);
      assert.deepEqual(await counts(), { goals: 1, plans: 1, approvals: 0, claims: 0, builder_grants: 2 });

      const restored = { ...approval, grantId: 'pilot-approve-replacement' };
      await provision(admin, sql => storeGrant(sql, restored, reviewer.context));
      await files.file('approval-grant.json', JSON.stringify(restored));
      if (production) await approveCustody(restored);
      let signedApproval = approvalArgs(card.planDigest);
      if (twoTask) {
        const ownerKeyFile = await files.file('owner-signing.key', files.ownerKey.privateKey.export({ type: 'pkcs8', format: 'pem' }));
        const ownerPublicFile = await files.file('owner-signing.pub', files.ownerKey.publicKey.export({ type: 'spki', format: 'pem' }));
        const prepareFile = await files.file('prepare-transfer.json', JSON.stringify(await cli('prepare')));
        const reviewFile = await files.file('review-transfer.json', JSON.stringify(reviewCard));
        const selectionFile = await files.file('owner-selection.json', JSON.stringify({
          profile: 'two-task', runId: pilotRunId, scope: config.scope, agentId: settings.agentId,
          repositoryId: prepared.repositoryId, baseSha, target: pilotTarget,
        }));
        const proofFile = join(dirname(prepareFile), 'owner-signed.json');
        const signer = exec(process.execPath, ['--import', 'tsx', 'tools/g5-owner-sign.ts', 'approval-two-task',
          ownerKeyFile, ownerPublicFile, prepareFile, proofFile, reviewFile, selectionFile], { signal: t.signal });
        signer.child.stdin!.end(card.planDigest + '\n');
        await signer;
        const proof = z.object({ claims: z.object({ goalId: id, reviewId: z.uuid(), planDigest: digest, expiresAt: z.iso.datetime() }),
          signature: z.string() }).parse(await readJson(proofFile));
        signedApproval = [proof.claims.goalId, proof.claims.reviewId, proof.claims.planDigest, proof.claims.expiresAt, proof.signature];
      }
      const approved = z.object({ event: z.object({ sequence: revision, reference: z.object({ evidenceId: id }) }) })
        .parse(await cli('approve', ...signedApproval));
      await assert.rejects(cli('approve', ...signedApproval), /denied [a-f0-9]{64}|owner_review_unavailable_or_consumed/u);
      const approvalId = approved.event.reference.evidenceId;
      if (production && twoTask) {
        assert.equal((await query(`SELECT 1 FROM v2.owner_run_requirements
          WHERE (scope_id,goal_id,approval_id)=($1,$2,$3)`, [key, path.goalId, approvalId])).rowCount, 0,
        'The signed pilot approval already authorizes ordered admission');
      }
      const decision = ApprovalSchema.parse((await query('SELECT body FROM v2.approvals WHERE (scope_id,goal_id,plan_id) = ($1,$2,$3)', keys)).rows[0]?.body);
      assert.deepEqual([decision.approvalId, decision.planDigest, decision.authorization.grantId],
        [approvalId, card.planDigest, restored.grantId]);
      const service = await resolve('worker');
      if (production && !twoTask) {
        const requestId = 'production-dispatch-attempt';
        const args = [path.goalId, card.planDigest, String(prepared.scopeEpoch), requestId];
        const claim = await cli('await-claim', ...args);
        const exported = z.object({ manifestFile: z.string(), requestFile: z.string(), worktree: z.string() })
          .parse(await cli('export', ...args));
        assert.deepEqual(await cli('export', ...args), exported);
        const manifest = G5ManifestSchema.parse(await readJson(exported.manifestFile));
        assert.deepEqual(await readJson(exported.requestFile), manifest.request);
        const isolation = await service.broker.transactions.run(service.context, { purpose: 'dispatch', action: 'read' },
          async sql => (await sql.query('SELECT body FROM v2.execution_bindings WHERE scope_id=$1 AND lease_id=$2',
            [key, manifest.request.leaseId])).rows[0]?.body);
        assert.ok(isolation);
        assert.deepEqual(claim, { path: prepared.taskPath, planDigest: prepared.planDigest,
          scopeEpoch: prepared.scopeEpoch, approvalId, requestId, admitted: true });
        await verifyOffHostAttempt(t, cli, files.file, args, manifest, isolation, config, service.context.sessionId, approvalId,
          signingKeyFile, workerProofPublicKey, exported.manifestFile, handoff, query);
        const outage = { G5_TEST_PLANNING_OUTAGE: '1' };
        await assert.rejects(invoke([], outage, 'prepare'), /BLOCKED planning_services/u);
        const cancelArgs = [path.goalId, manifest.request.attemptId, canonicalDigest(manifest.request), 'cancel-during-planning-outage'];
        const brokenServices = join(hostRoot, 'missing-planning.mjs');
        await assert.rejects(invoke([], { G5_DISPATCH_PRELOAD_SHA256: '0'.repeat(64) },
          'cancel-attempt', ...cancelArgs), /BLOCKED dispatch_preload_pin/u);
        const cancelled = await invoke([], { G5_DISPATCH_SERVICES: brokenServices,
          G5_DISPATCH_SERVICES_SHA256: 'broken-pin' }, 'cancel-attempt', ...cancelArgs);
        assert.partialDeepStrictEqual(cancelled, { status: 'cancelled', attemptId: manifest.request.attemptId,
          correlationId: cancelArgs[3], claimRequestId: requestId });
        assert.deepEqual(await invoke([], { G5_DISPATCH_SERVICES: '', G5_DISPATCH_SERVICES_SHA256: '' },
          'cancel-attempt', ...cancelArgs), cancelled);
        return;
      }
      const queue = { path, planDigest: card.planDigest, scopeEpoch: prepared.scopeEpoch };
      const requestId = 'pilot-dispatch-attempt';
      assert.equal(await new Scheduler(service.broker.transactions).claim(service.context, { queues: [queue] }, requestId), null);
      await app.end();
      assert.deepEqual(await counts(), { goals: 1, plans: 1, approvals: 1, claims: 0, builder_grants: 2 });

      const awaitClaim = (attempt = requestId) => cli('await-claim', path.goalId, card.planDigest, String(prepared.scopeEpoch), attempt);
      let latestAttempt = requestId;
      let pending: Promise<unknown> | undefined;
      if (twoTask) pending = awaitClaim();
      else {
        const spec = workspaceEntry({ ...settings, scope: config.scope, ref: prepared.write.baseRef, allowedPaths: [prepared.write.file] });
        const request = executionRequest({ path: { ...prepared.taskPath, executionRunId: 'g5-execution-probe' },
          planDigest: card.planDigest, scopeEpoch: prepared.scopeEpoch, approvalId, claimRequestId: requestId, repositoryId: spec.repositoryId,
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
        await files.file('workspace.json', JSON.stringify(spec));
        const requestFile = await files.file('execution-request.json', JSON.stringify(request));
        try {
          await withConnection(admin, connection => transaction(connection, async sql => {
            await sql.query("SET LOCAL idle_in_transaction_session_timeout = '90s'");
            // The turn row is already durable. Lock it until the real execution entry reaches the pre-claim lease fence.
            assert.equal((await sql.query('SELECT 1 FROM v2.scheduler_turns WHERE scope_id=$1 FOR UPDATE', [key])).rowCount, 1);
            pending = awaitClaim();
            void pending.catch(() => undefined);
            await waitForCondition(t.signal, async () => {
              const row = (await sql.query(`SELECT workflow_phase, admission_open, workflow_sequence=sequence AS caught_up
                FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, keys.slice(0, 2))).rows[0];
              return Boolean(row?.workflow_phase === 'executing' && row.admission_open && row.caught_up);
            }, 100, pending.then(() => assert.fail('claim finished before ordered admission was observed')));
            await assert.rejects(exec(process.execPath, ['--import', 'tsx', '--import', './' + preload,
              'src/entry/execution.ts', requestFile], { env: { ...env, G5_TEST_DISPATCH_EXECUTION: requestFile }, signal: t.signal }),
            (error: Error & { stdout?: string; code?: number }) => {
              assert.equal(error.code, 1);
              assert.deepEqual(JSON.parse(error.stdout ?? ''), { status: 'denied', reason: 'approval_required' });
              return true;
            });
            assert.deepEqual(JSON.parse(await readFile(gateTrace, 'utf8')), { rows: 0, keys: [
              ...keys, request.path.taskId, request.planDigest, request.scopeEpoch, approvalId, requestId,
            ] });
            assert.deepEqual((await sql.query(`SELECT
              (SELECT count(*)::int FROM v2.leases WHERE scope_id=$1) AS leases,
              (SELECT count(*)::int FROM v2.leases WHERE scope_id=$1 AND launch_intent IS NOT NULL) AS launch_intents,
              (SELECT count(*)::int FROM v2.executions WHERE scope_id=$1) AS executions`, [key])).rows,
            [{ leases: 0, launch_intents: 0, executions: 0 }]);
          }));
        } finally { await pending?.catch(() => undefined); }
      }
      const expected = { ...queue, path: prepared.taskPath, requestId, approvalId, admitted: true };
      assert.deepEqual(await pending, expected);
      assert.deepEqual(await awaitClaim(), expected);
      assert.deepEqual((await query(`SELECT task_id,plan_digest,scope_epoch::int,approval_id,request_id FROM v2.scheduler_claims
        WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, keys)).rows, [{ task_id: prepared.taskPath.taskId,
        plan_digest: card.planDigest, scope_epoch: prepared.scopeEpoch, approval_id: approvalId, request_id: requestId }]);
      if (!twoTask) t.diagnostic(JSON.stringify({ sha, command: 'npm run test:temporal-lifecycle:it', verdict: '#245 dispatch passed',
        staleDigest: { previousDigest, rejection }, beforeOrderedAdmission: null,
        beforeClaim: { leaseGateRows: 0, leases: 0, launches: 0 }, receipt: expected }));
      await t.test(unsafeDiff ? 'F-06 execution denies a path outside the exported manifest'
        : twoTask ? '#339 A receipt, completion commit and first B lease'
          : '#246 export, attest, execution entry, replay, receipt and reconciliation', async subtest => {
        const args = [path.goalId, card.planDigest, String(prepared.scopeEpoch), requestId];
        const command = ['node', '--import', 'tsx', '--import', './' + preload, 'test/integration/g5-pilot-cli.ts',
          '<test-inventory-pin>', 'export', '<pilot-config>', ...args].join(' ');
        subtest.diagnostic(JSON.stringify({ sha, command, claim: expected }));
        const result = await cli('export', ...args).catch((error: unknown) => {
          const failure = error as { code?: number | string; stderr?: string };
          // Log only the known base verdict. stderr may contain fixture configuration.
          subtest.diagnostic(JSON.stringify({ exit: failure.code,
            verdict: failure.stderr?.trim() === 'usage' ? 'usage' : 'export_failed' }));
          assert.fail('export did not produce a request and manifest after the durable claim');
        });
        const { requestFile: exportedRequest, manifestFile, worktree } = z.object({
          requestFile: z.string().min(1), manifestFile: z.string().min(1), worktree: z.string().min(1),
        }).parse(result);
        assert.deepEqual(await cli('export', ...args), result);
        const exported = ExecutionRequestSchema.parse(await readJson(exportedRequest));
        const manifest = G5ManifestSchema.parse(await readJson(manifestFile));
        assert.deepEqual(manifest.request, exported);
        assert.deepEqual(manifest.subject, worker.subject);
        assert.deepEqual(exported.path.scope, prepared.taskPath.scope);
        assert.equal(exported.path.goalId, prepared.taskPath.goalId);
        assert.equal(exported.path.planId, prepared.taskPath.planId);
        assert.equal(exported.path.taskId, prepared.taskPath.taskId);
        assert.equal(exported.planDigest, card.planDigest);
        assert.equal(exported.scopeEpoch, prepared.scopeEpoch);
        assert.equal(exported.approvalId, approvalId);
        assert.equal(exported.claimRequestId, requestId);
        assert.equal(exported.repositoryId, prepared.repositoryId);
        assert.equal(exported.sessionId, service.context.sessionId);
        assert.deepEqual(exported.write, prepared.write);
        assert.equal(manifest.workspace.repositoryId, prepared.repositoryId);
        assert.equal(manifest.workspace.worktreeId, exported.worktreeId);
        assert.deepEqual(manifest.workspace.allowedPaths, [prepared.write.file]);

        const expiry = new Date(Date.now() + 5 * 60_000).toISOString();
        const attestOffHost = async (args: string[], label: string) => {
          const reviewPath = join(handoff, label + '-review.json');
          await cli('attest-export', ...args, expiry, '--out', reviewPath);
          const { claims } = G5AttemptReviewSchema.parse(await readJson(reviewPath));
          const artifact = await files.file('g5-attestation-handoff/' + label + '-signature.json', JSON.stringify({
            claims, signature: sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), signing.privateKey).toString('base64url'),
          }));
          await cli('attest-import', ...args, '--in', artifact);
          return z.object({ proofFile: z.string() }).parse(await cli('attest', ...args, expiry));
        };
        const otherIssuer = generateKeyPairSync('ed25519');
        const otherPublicKey = otherIssuer.publicKey.export({ type: 'spki', format: 'pem' });
        const otherPublicKeyFile = await files.file('other-attempt-issuer.pub', otherPublicKey);
        const otherSigningKey = await files.file('other-attempt-issuer.key',
          otherIssuer.privateKey.export({ type: 'pkcs8', format: 'pem' }));
        const otherProof = (claims: z.infer<typeof G5WorkerProofSchema>['claims']) => JSON.stringify({
          claims, signature: sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), otherIssuer.privateKey).toString('base64url'),
        });
        if (!missingPin && !production) await subtest.test('attest rejects an unpinned issuer before signing or replay', async issuerTest => {
          const proofPath = join(dirname(manifestFile), 'worker.json');
          const trace = await files.file('sign-trace', '');
          const attestWithOtherKey = () => invoke([], { G5_TEST_SIGN_KEY: otherSigningKey, G5_TEST_SIGN_TRACE: trace },
            'attest', ...args, expiry);
          const pinnedPublicKey = await readFile(workerProofPublicKey);
          await writeFile(workerProofPublicKey, otherPublicKey);
          try {
            await issuerTest.test('first attest', async () => {
              await assert.rejects(attestWithOtherKey(), /BLOCKED policy_unavailable/u);
              await assert.rejects(readFile(proofPath), { code: 'ENOENT' });
              assert.equal(await readFile(trace, 'utf8'), '');
            });
            await issuerTest.test('replay', async () => {
              const proof = otherProof({ channel: 'worker', externalId: worker.externalId, subject: manifest.subject,
                sessionId: exported.sessionId, requestDigest: canonicalDigest(exported), expiresAt: expiry });
              await writeFile(proofPath, proof, { mode: 0o600 });
              await assert.rejects(attestWithOtherKey(), /BLOCKED policy_unavailable/u);
              assert.equal(await readFile(proofPath, 'utf8'), proof);
              assert.equal(await readFile(trace, 'utf8'), '');
            });
          } finally {
            await writeFile(workerProofPublicKey, pinnedPublicKey);
            await rm(proofPath, { force: true });
          }
        });
        let proofFile: string;
        if (missingPin) {
          const trace = await files.file('missing-pin-sign-trace', '');
          await assert.rejects(invoke([], { G5_TEST_SIGN_TRACE: trace }, 'attest', ...args, expiry), /BLOCKED policy_unavailable/u);
          await assert.rejects(readFile(join(dirname(manifestFile), 'worker.json')), { code: 'ENOENT' });
          assert.equal(await readFile(trace, 'utf8'), '');
          const claims = { channel: 'worker', externalId: worker.externalId, subject: manifest.subject,
            sessionId: exported.sessionId, requestDigest: canonicalDigest(exported), expiresAt: expiry };
          proofFile = await files.file('legacy-worker.json', JSON.stringify({ claims,
            signature: sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), signing.privateKey).toString('base64url') }));
        } else {
          ({ proofFile } = production ? await attestOffHost(args, 'a')
            : z.object({ proofFile: z.string() }).parse(await cli('attest', ...args, expiry)));
          assert.deepEqual(await cli('attest', ...args, expiry), { proofFile });
        }
        const save = async (name: string, content: string | Buffer) => realpath(await files.file(name, content));
        await save('.codex/auth.json', '{"fixture":"codex-auth"}');
        const installation = fixtureInstallation();
        const effects = join(hostRoot, 'effects.json');
        const hostEnv = { G5_TEST_ROOT: hostRoot, G5_TEST_TREE: worktree, G5_TEST_EFFECTS: effects, G5_TEST_REQUEST: exportedRequest,
          G5_TEST_PROOF_CONTENT: pilotRunId, G5_MANIFEST_PATH: manifestFile, G5_WORKER_PROOF: proofFile,
          G5_WORKER_PUBLIC_KEY: await realpath(workerProofPublicKey),
          G5_POLICY_PATH: await save('execution-policy.json', JSON.stringify({ environmentId: config.environmentId, rolePolicy: config.rolePolicy })),
          G5_PG_CONFIG_PATH: await save('execution-pg.json', JSON.stringify({ url: appDsn })),
          G5_JOURNAL_ROOT: config.custody.directory, G5_JOURNAL_WITNESS: config.custody.witness, G5_JOURNAL_KEY: config.custody.keyFile,
          G5_STOP_AUTHORITY_KEY: await save('stop-authority.key', stopAuthorityKey),
          G5_INVENTORY_ROOT: attempt.inventoryRoot, G5_LEDGER_PATH: attempt.ledgerPath, G5_ARTIFACT_ROOT: join(tenantRoot, 'artifacts'),
          G5_SLOT_PATH: join(tenantRoot, 'slots.sqlite'), G5_CREDENTIAL_STATE: join(tenantRoot, 'credentials'),
          G5_CREDENTIAL_REF: settings.credentialRef, G5_CREDENTIAL_TENANT: canonicalDigest(config.scope),
          G5_DOCKER_BINARY: join(hostRoot, 'fixture-docker'), G5_COLIMA_BINARY: join(hostRoot, 'fixture-colima'),
          G5_HOST_ID: attempt.hostId, G5_DAEMON_ID: attempt.daemonId, G5_BOOT_ID: attempt.bootId, G5_EGRESS_PREFIX: 'g5-fixture',
          G5_WORKLOAD_IMAGE: `sha256:${'a'.repeat(64)}`, G5_EGRESS_IMAGE: `sha256:${'b'.repeat(64)}`,
          G5_GITHUB_APP_ID: '5992876', G5_GITHUB_INSTALLATION_ID: String(pilotTarget.installationId),
          G5_GITHUB_REPOSITORY_ID: String(pilotTarget.repositoryId), G5_DOCKER_SOCKET: 'unix:///Users/gogo-exec/.colima/g5/docker.sock',
          G5_GITHUB_TOKEN_PATH: await save('installation.json', installation.bundle()),
          G5_GITHUB_RECEIPT_PUBLIC_KEY: await save('installation.pub', installation.pin),
        };
        const driver = './test/integration/fixtures/g5-preload-driver.ts';
        const assertRedacted = (output: string) => {
          assert.equal(output.includes(fixtureToken) || output.includes(fixtureBasic), false, 'installation credential leaked');
        };
        const runEntry = async (overrides: NodeJS.ProcessEnv = {}, requestPath = exportedRequest) => {
          const child = await exec(process.execPath, ['--import', 'tsx', '--import', driver,
            '--import', './src/entry/g5-host-preload.ts', ...(overrides.G5_TEST_CONTENDER_GATE ? ['--import', contenderPreload] : []),
            'src/entry/execution.ts', requestPath],
          { env: { ...process.env, ...hostEnv, ...overrides }, signal: subtest.signal })
            .catch((error: Error & { stdout?: string; stderr?: string }) => {
              assertRedacted((error.stdout ?? '') + (error.stderr ?? '') + error.message);
              throw error;
            });
          assertRedacted(child.stdout + child.stderr);
          return JSON.parse(child.stdout) as unknown;
        };
        const denied = (reason: string) => (error: Error & { stdout?: string; code?: number }) => {
          assert.equal(error.code, 1);
          assert.deepEqual(JSON.parse(error.stdout ?? ''), { status: 'denied', reason });
          return true;
        };
        if (twoTask) {
          const bRequestId = 'pilot-dispatch-dependent-attempt';
          const argsB = [...args.slice(0, 3), bRequestId];
          await assert.rejects(awaitClaim(bRequestId), /BLOCKED scheduler_claim/u);
          const published = z.object({ status: z.literal('published'), sha: z.string(), number: z.number(), url: z.url() })
            .parse(await runEntry());
          assert.partialDeepStrictEqual(await cli('receipt', ...args), {
            attemptId: exported.attemptId, leaseId: exported.leaseId, stop: 'verified_stopped', published,
          });
          assert.deepEqual((await query('SELECT state FROM v2.leases WHERE scope_id=$1 AND lease_id=$2',
            [key, exported.leaseId])).rows, [{ state: 'released' }]);
          const boundary = async (sql: Sql) => (await sql.query(`SELECT
            (SELECT count(*)::int FROM v2.g5_readback_attestations WHERE (scope_id,request_id)=($1,$4)) AS proof_a,
            (SELECT count(*)::int FROM v2.scheduler_claims WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$5)) AS claims_b,
            (SELECT count(*)::int FROM v2.leases WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$5)) AS leases_b`,
          [...keys, requestId, dependentPath.taskId])).rows;
          const waiting = [{ proof_a: 0, claims_b: 0, leases_b: 0 }];
          assert.deepEqual(await withConnection(admin, boundary), waiting);

          // Hold the real completion transaction at COMMIT, after 0060 has written its rows.
          await query(`CREATE FUNCTION public.g5_test_hold_completion() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
              PERFORM pg_advisory_xact_lock(339, 60);
              RETURN NEW;
            END $$;
            CREATE CONSTRAINT TRIGGER g5_test_hold_completion AFTER INSERT ON v2.g5_readback_attestations
              DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.g5_test_hold_completion()`, []);
          const readClaims = { ...installation.claims, permissions: { contents: 'read', pull_requests: 'read' } };
          const readToken = production ? await save('read-token.json', JSON.stringify({ token: fixtureToken, receipt: {
            claims: readClaims, signature: sign(null, Buffer.from(canonicalDigest(readClaims), 'ascii'),
              files.ownerKey.privateKey).toString('base64url'),
          } })) : undefined;
          const readbackCli = (verb: string, ...bindings: string[]) => production
            ? invoke([], { ...hostEnv, G5_GITHUB_READ_TOKEN_FILE: readToken, G5_TEST_DISPATCH_READBACK: '1' }, verb, ...bindings)
            : invoke(['--import', driver], hostEnv, verb, ...bindings);
          const reconcileA = () => readbackCli('reconcile', ...args);
          const witness = () => readbackCli('witness', ...args, bRequestId);
          const beforeFile = join(tenantRoot, 'g5-attempts', 'plan-' + canonicalDigest(path.goalId), 'witness-before-v2.json');
          const completedFile = join(dirname(beforeFile), 'pilot-completed.json');
          await assert.rejects(witness(), /BLOCKED witness_scheduler_blocked/u);
          await assert.rejects(awaitClaim(bRequestId), /BLOCKED scheduler_claim/u);
          const before = await witness();
          assert.partialDeepStrictEqual(before, {
            status: 'before_commit', runId: pilotRunId, planDigest: card.planDigest,
            a: { requestId, attemptId: exported.attemptId, receipt: 'published', lease: 'released' },
            b: { requestId: bRequestId, outcome: 'BLOCKED scheduler_claim' },
            attestationCountA: 0, claimCountB: 0, leaseCountB: 0,
          });
          await assert.rejects(access(completedFile), { code: 'ENOENT' });
          let completion: Promise<unknown> | undefined;
          let pendingClaim: Promise<unknown> | undefined;
          try {
            await withConnection(admin, async sql => {
              await sql.query('SELECT pg_advisory_lock(339, 60)');
              try {
                const signal = AbortSignal.any([subtest.signal, AbortSignal.timeout(25_000)]);
                completion = reconcileA();
                let writerPid: number | undefined;
                await waitForCondition(signal, async () => {
                  const { rows } = await sql.query(`SELECT pid FROM pg_locks
                    WHERE locktype='advisory' AND classid=339 AND objid=60 AND objsubid=2 AND NOT granted`);
                  writerPid = rows[0]?.pid as number | undefined;
                  return writerPid !== undefined;
                }, 50, completion.then(() => assert.fail('reconcile returned before the commit barrier')));
                pendingClaim = awaitClaim(bRequestId);
                await waitForCondition(signal, async () => (await sql.query(`SELECT pid FROM pg_stat_activity
                  WHERE datname=current_database() AND query LIKE 'SELECT * FROM v2.goal_heads%FOR UPDATE'
                    AND $1=ANY(pg_blocking_pids(pid))`, [writerPid])).rowCount === 1,
                50, pendingClaim.then(() => assert.fail('B returned before A committed')));
                assert.deepEqual(await boundary(sql), waiting);
                assert.deepEqual(await witness(), before);
                await assert.rejects(access(completedFile), { code: 'ENOENT' });
                subtest.diagnostic(JSON.stringify({ planDigest: card.planDigest, beforeCommit: waiting[0],
                  a: { taskId: exported.path.taskId, requestId, attemptId: exported.attemptId, leaseId: exported.leaseId },
                  b: { taskId: dependentPath.taskId, requestId: bRequestId }, claimBlockedOnWriter: true }));
              } finally {
                await sql.query('SELECT pg_advisory_unlock(339, 60)');
              }
            });
            const reconciled = await completion;
            assert.partialDeepStrictEqual(reconciled, { attemptId: exported.attemptId, published });
            const proofA = async () => (await query(`SELECT a.*, a.xmin::text AS row_version,
              c.plan_digest, c.disposition, c.completion, e.body->>'state' AS execution_state,
              e.body->>'planDigest' AS execution_digest, e.exit_receipt->>'digest' AS exit_digest
              FROM v2.g5_readback_attestations a JOIN v2.scheduler_claims c USING (scope_id,request_id)
              JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
              WHERE (a.scope_id,a.request_id)=($1,$2)`, [key, requestId])).rows;
            const proof = await proofA();
            assert.equal(proof.length, 1);
            const receiptDigest = canonicalDigest(published);
            assert.partialDeepStrictEqual(proof[0], {
              proof_version: 1, environment_id: config.environmentId, request_id: requestId,
              request_digest: canonicalDigest(exported), attempt_id: exported.attemptId, receipt_digest: receiptDigest,
              plan_digest: card.planDigest, disposition: 'succeeded', execution_state: 'succeeded',
              execution_digest: card.planDigest, exit_digest: receiptDigest,
              completion: { environment: config.environmentId, request: canonicalDigest(exported), attempt: exported.attemptId,
                receipt: receiptDigest, action: proof[0]?.action_id, readback: proof[0]?.readback_digest },
            });
            assert.match(String(proof[0]?.readback_digest), /^[a-f0-9]{64}$/u);
            const claimB = { ...expected, path: dependentPath, requestId: bRequestId };
            assert.deepEqual(await pendingClaim, claimB);
            assert.deepEqual(await awaitClaim(bRequestId), claimB);
            assert.deepEqual(await reconcileA(), reconciled);
            assert.deepEqual(await proofA(), proof);
          } finally {
            await Promise.allSettled([completion, pendingClaim]);
          }

          assert.partialDeepStrictEqual(await witness(), {
            status: 'awaiting_b_lease', runId: pilotRunId, planDigest: card.planDigest,
            aReadback: { requestId, attemptId: exported.attemptId, repository: pilotTarget, sha: published.sha, number: published.number, url: published.url },
          });
          await assert.rejects(access(completedFile), { code: 'ENOENT' });
          await assert.rejects(readbackCli('witness', 'wrong-pilot-run', ...args.slice(1), bRequestId), /BLOCKED pilot_goal/u);
          await assert.rejects(readbackCli('witness', args[0]!, '0'.repeat(64), ...args.slice(2), bRequestId),
            /BLOCKED witness_request_binding/u);
          await rename(beforeFile, beforeFile + '.saved');
          try { await assert.rejects(witness(), /BLOCKED witness_snapshot/u); }
          finally { await rename(beforeFile + '.saved', beforeFile); }

          const outputB = z.object({ requestFile: z.string(), manifestFile: z.string(), worktree: z.string() })
            .parse(await cli('export', ...argsB));
          assert.deepEqual(await cli('export', ...argsB), outputB);
          const requestB = ExecutionRequestSchema.parse(await readJson(outputB.requestFile));
          const { rows: [history] } = await query('SELECT MAX(epoch)::int AS epoch FROM v2.leases WHERE scope_id=$1 AND worktree_id=$2',
            [key, exported.worktreeId]);
          assert.partialDeepStrictEqual(requestB, { path: dependentPath, claimRequestId: bRequestId, planDigest: exported.planDigest,
            worktreeId: exported.worktreeId, leaseEpoch: revision.parse(history?.epoch) + 1 });
          assert.notEqual(requestB.attemptId, exported.attemptId);
          assert.notEqual(requestB.leaseId, exported.leaseId);
          assert.notEqual(requestB.write?.key, exported.write?.key);
          const proofB = production ? await attestOffHost(argsB, 'b')
            : z.object({ proofFile: z.string() }).parse(await cli('attest', ...argsB, expiry));
          const markerB = join(tenantRoot, 'b-workload-release');
          const runB = () => runEntry({ G5_TEST_TREE: outputB.worktree, G5_TEST_REQUEST: outputB.requestFile,
            G5_MANIFEST_PATH: outputB.manifestFile, G5_WORKER_PROOF: proofB.proofFile,
            G5_TEST_RELEASE_FILE: markerB }, outputB.requestFile);
          const leasesB = async () => (await query(`SELECT run_id,lease_id,launch_intent,epoch::int FROM v2.leases
            WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)`, [...keys, dependentPath.taskId])).rows;
          assert.deepEqual(await leasesB(), []);
          const cancelledB = (error: Error & { stdout?: string; code?: number }) => {
            assert.equal(error.code, 1);
            assert.deepEqual(JSON.parse(error.stdout ?? ''), { status: 'blocked', reason: 'execution_attempt_cancelled' });
            return true;
          };
          let checkpoint: unknown;
          const executionB = runB();
          void executionB.catch(() => undefined);
          try {
            await waitForMarker(subtest.signal, markerB, value => value.length > 0, executionB);
            assert.deepEqual(await leasesB(), [{
              run_id: requestB.path.executionRunId, lease_id: requestB.leaseId, launch_intent: requestB.attemptId, epoch: requestB.leaseEpoch,
            }]);
            checkpoint = await witness();
            assert.partialDeepStrictEqual(checkpoint, {
              kind: 'pilot_completed', runId: pilotRunId, planDigest: card.planDigest,
              aReadback: { requestId, attemptId: exported.attemptId, repository: pilotTarget,
                sha: published.sha, number: published.number, url: published.url },
              bLeaseObserved: { taskId: dependentPath.taskId, requestId: bRequestId, attemptId: requestB.attemptId,
                leaseId: requestB.leaseId, leaseEpoch: requestB.leaseEpoch },
            });
            assert.deepEqual(await readJson(completedFile), checkpoint);
            assert.deepEqual(await witness(), checkpoint);
            assert.deepEqual((await query('SELECT workflow_phase FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)',
              keys.slice(0, 2))).rows, [{ workflow_phase: 'executing' }]);
            subtest.diagnostic(JSON.stringify({ sha, before, checkpoint }));
          } finally {
            // Stop at the first B lease. The fixture must never publish B.
            assert.partialDeepStrictEqual(await cli('cancel-attempt', path.goalId, requestB.attemptId,
              canonicalDigest(requestB), 'stop-after-dependent-lease'), {
              status: 'cancelled', claimRequestId: bRequestId, attemptId: requestB.attemptId, leaseEpoch: requestB.leaseEpoch,
            });
          }
          await assert.rejects(executionB, cancelledB);
          await assert.rejects(runB(), cancelledB);
          assert.equal((await leasesB()).length, 1);
          assert.deepEqual(await witness(), checkpoint);
          assert.deepEqual(await readJson(completedFile), checkpoint);
          assert.partialDeepStrictEqual(await readJson(effects), { launches: 2, pushes: 1, pulls: 1 });
          return;
        }
        const { claims } = G5WorkerProofSchema.parse(await readJson(proofFile));
        const launchIntents = () => query('SELECT 1 FROM v2.leases WHERE scope_id=$1 AND launch_intent IS NOT NULL', [key]);
        if (missingPin) {
          await assert.rejects(runEntry(), denied('policy_unavailable'));
          assert.partialDeepStrictEqual(await readJson(effects), { launches: 0, pushes: 0, pulls: 0 });
          assert.equal((await launchIntents()).rowCount, 0);
          await files.run('commission', temporal, { dispatch: settings });
          assert.partialDeepStrictEqual(await runEntry(), { status: 'published' });
          assert.partialDeepStrictEqual(await readJson(effects), { launches: 1 });
          return;
        }
        await subtest.test('public execution denies an unpinned worker proof before launch', async () => {
          const otherProofFile = await save('other-worker.json', otherProof(claims));
          await assert.rejects(runEntry({ G5_WORKER_PROOF: otherProofFile, G5_WORKER_PUBLIC_KEY: otherPublicKeyFile }),
            denied('policy_unavailable'));
          assert.partialDeepStrictEqual(await readJson(effects), { launches: 0, pushes: 0, pulls: 0 });
          assert.equal((await launchIntents()).rowCount, 0);
        });
        const wrongSession = { ...claims, sessionId: 'wrong-session' };
        const wrongProof = await save('wrong-worker.json', JSON.stringify({ claims: wrongSession,
          signature: sign(null, Buffer.from(canonicalDigest(wrongSession), 'ascii'), signing.privateKey).toString('base64url') }));
        await assert.rejects(runEntry({ G5_WORKER_PROOF: wrongProof }), denied('policy_unavailable'));
        const wrongRepository = await save('wrong-repository.json', JSON.stringify({ ...exported, repositoryId: hash }));
        await assert.rejects(runEntry({}, wrongRepository), denied('approval_required'));
        assert.partialDeepStrictEqual(await readJson(effects), { launches: 0, pushes: 0, pulls: 0 });
        if (publication) {
          const barrier = join(hostRoot, 'publish-barrier');
          const remoteLog = join(hostRoot, 'publish-remote.jsonl');
          const hide = join(hostRoot, 'publish-hidden');
          const guarded = publication.startsWith('cancel-before-') || publication.startsWith('revoke-before-');
          const controlDuringPull = publication === 'cancel-during-pull' || publication === 'revoke-during-pull';
          const stage = guarded ? publication.slice(publication.indexOf('-') + 1)
            : publication === 'two-workers' ? 'push' : controlDuringPull ? 'pull' : publication;
          const gone = { status: 'blocked', reason: 'publish_recovery_required' };
          const env = { G5_TEST_REMOTE_LOG: remoteLog, ...(!guarded && { G5_TEST_HIDE_READBACK: hide }) };
          const workerOutcome = (overrides: NodeJS.ProcessEnv = {}) => runEntry({ ...env, ...overrides })
            .catch((error: Error & { stdout?: string; code?: number }) => {
              assert.equal(error.code, 1);
              return JSON.parse(error.stdout ?? '') as unknown;
            });
          const readCalls = async () => (await readFile(remoteLog, 'utf8').catch((error: NodeJS.ErrnoException) => {
            if (error.code === 'ENOENT') return '';
            throw error;
          })).trim().split('\n').filter(Boolean).map(line => z.object({
            kind: z.enum(['push', 'pull']), ref: z.string().optional(), sha: z.string().optional(),
            head: z.string().optional(), base: z.string().optional(),
          }).parse(JSON.parse(line)));
          const statuses = async () => (await query('SELECT status FROM v2.effect_receipts WHERE scope_id=$1 AND attempt_id=$2 ORDER BY sequence',
            [key, exported.attemptId])).rows.map(row => row.status);
          const claimDisposition = async () => (await query(
            'SELECT disposition FROM v2.scheduler_claims WHERE (scope_id,request_id)=($1,$2)', [key, requestId])).rows;
          const cancel = (extraPreload: string[] = [], extraEnv: NodeJS.ProcessEnv = {}) => invoke(extraPreload, extraEnv,
            'cancel-attempt', path.goalId, exported.attemptId, canonicalDigest(exported), 'publish-cancel');
          const gate = join(hostRoot, 'contender');
          const contenderEnv = { G5_TEST_CONTENDER_GATE: gate };
          function startContender() {
            if (publication === 'two-workers') return workerOutcome(contenderEnv);
            if (!guarded && !controlDuringPull) return;
            if (publication?.startsWith('cancel-')) return cancel(['--import', contenderPreload], contenderEnv);
            return invoke(['--import', contenderPreload], contenderEnv, 'revoke', path.goalId, prepared.repositoryId);
          }
          const contender = startContender();
          async function decide(name: string) {
            assert.ok(contender && first);
            // Observe both exits before opening the contender gate. The remote barrier stays closed.
            const decision = Promise.race([
              first.then(() => assert.fail('publisher finished before ' + name)),
              contender.then(outcome => ({ outcome })),
            ]);
            const [, { outcome }] = await Promise.all([writeFile(gate + '.go', ''), decision]);
            return outcome;
          }
          let first: Promise<unknown> | undefined;
          try {
            if (contender) await waitForMarker(subtest.signal, gate + '.ready', value => value === '', contender);
            first = workerOutcome({ G5_TEST_PUBLISH_STAGE: stage, G5_TEST_PUBLISH_BARRIER: barrier });
            await waitForMarker(subtest.signal, barrier + '.entered', value => value === stage, first);
            await withConnection(admin, connection => transaction(connection, async sql => {
              assert.equal((await sql.query('SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR UPDATE NOWAIT',
                keys.slice(0, 2))).rowCount, 1);
              assert.equal((await sql.query('SELECT 1 FROM v2.leases WHERE scope_id=$1 AND lease_id=$2 AND epoch=$3 FOR UPDATE NOWAIT',
                [key, exported.leaseId, exported.leaseEpoch])).rowCount, 1);
            }));
            const beforePush = stage === 'before-push';
            assert.equal((await query('SELECT 1 FROM v2.g5_publish_dispatches WHERE scope_id=$1 AND attempt_id=$2',
              [key, exported.attemptId])).rowCount, Number(!beforePush));
            const ledger = new DatabaseSync(attempt.ledgerPath, { readOnly: true });
            try {
              assert.deepEqual({ ...ledger.prepare('SELECT push_dispatched, pull_dispatched FROM g5_publish').get() },
                { push_dispatched: Number(!beforePush), pull_dispatched: Number(stage === 'pull') });
            } finally { ledger.close(); }
            subtest.diagnostic(JSON.stringify({ sha, stage, committedAtRemoteEntry: !beforePush, goalAndLeaseLockAvailable: true }));
            if (guarded) {
              const cancelled = publication.startsWith('cancel-');
              const decision = await decide(publication);
              if (cancelled) {
                assert.partialDeepStrictEqual(decision, { status: beforePush ? 'cancelled' : gone.reason });
                assert.deepEqual(await claimDisposition(), [{ disposition: 'leased' }]);
              }
              else assert.deepEqual(decision, { path, revoked: prepared.builderGrants });
              await writeFile(barrier + '.release', '');
              assert.deepEqual(await first, beforePush ? {
                status: 'blocked', reason: cancelled ? 'execution_attempt_cancelled' : 'approval_required',
              } : gone);
              assert.deepEqual((await readCalls()).map(call => call.kind), beforePush ? [] : ['push']);
              assert.deepEqual(await statuses(), beforePush ? ['absent'] : cancelled ? [] : ['unknown']);
              assert.deepEqual(await claimDisposition(), [{ disposition: cancelled && beforePush ? 'cancelled' : 'leased' }]);
              return;
            }
            if (publication === 'two-workers') {
              assert.deepEqual(await decide('second worker decision'), gone);
              subtest.diagnostic('Dispatch marker committed at push entry. Second worker decided recovery with push barrier closed.');
              await rm(hide);
              await writeFile(barrier + '.release', '');
              assert.partialDeepStrictEqual(await first, { status: 'published' });
            } else if (controlDuringPull) {
              const cancelReceipt = publication === 'cancel-during-pull' ? await decide('Owner cancel') : undefined;
              if (cancelReceipt) assert.partialDeepStrictEqual(cancelReceipt, { status: gone.reason, correlationId: 'publish-cancel' });
              else assert.deepEqual(await decide('Owner revoke'),
                { path, revoked: prepared.builderGrants });
              assert.deepEqual(await statuses(), []);
              await rm(hide);
              await writeFile(barrier + '.release', '');
              assert.partialDeepStrictEqual(await first, { status: 'published' });
              if (cancelReceipt) {
                assert.deepEqual(await cancel(), { ...cancelReceipt, status: 'published' });
                assert.deepEqual((await query('SELECT disposition, command_id FROM v2.g5_attempt_cancellations WHERE scope_id=$1 AND attempt_id=$2',
                  [key, exported.attemptId])).rows, [{ disposition: gone.reason, command_id: 'publish-cancel' }]);
              }
            } else {
              // Wait for the production deadline with the barrier still closed. Readback stays hidden across restart.
              assert.deepEqual(await first, gone);
              const calls = await readCalls();
              assert.deepEqual(await workerOutcome(), gone);
              assert.deepEqual(await readCalls(), calls);
              assert.deepEqual(await statuses(), []);
              assert.deepEqual(calls.map(call => call.kind), stage === 'pull' ? ['push', 'pull'] : ['push']);
              subtest.diagnostic(JSON.stringify({ calls, outcome: gone, receipts: [] }));
              return;
            }
            const calls = await readCalls();
            assert.deepEqual(calls.map(call => call.kind), ['push', 'pull']);
            const [push, pull] = calls;
            assert.equal(pull?.head, push?.ref?.slice('refs/heads/'.length));
            assert.equal(pull?.base, 'main');
            assert.deepEqual(await statuses(), ['confirmed']);
            assert.partialDeepStrictEqual(await workerOutcome(), { status: 'published', sha: push?.sha });
            assert.deepEqual(await readCalls(), calls);
            subtest.diagnostic(JSON.stringify({ calls, receipts: await statuses() }));
          } finally {
            await writeFile(barrier + '.release', '');
            if (contender) await writeFile(gate + '.stop', '');
            await Promise.allSettled([first, contender]);
          }
          return;
        }
        if (cancellation) {
          const command = [path.goalId, exported.attemptId, canonicalDigest(exported), 'fixture-cancel'];
          const refuse = async (command: string[], reason: string, extraEnv: NodeJS.ProcessEnv = {}) => {
            let decisionId: string | undefined;
            await assert.rejects(invoke([], extraEnv, 'cancel-attempt', ...command), (error: Error & { stdout?: string; code?: number }) => {
              assert.equal(error.code, 1);
              const result = z.object({ decisionId: digest }).parse(JSON.parse(error.stdout ?? ''));
              assert.deepEqual(JSON.parse(error.stdout ?? ''), { status: 'denied', reason, decisionId: result.decisionId,
                correlationId: command[3] });
              decisionId = result.decisionId;
              return true;
            });
            assert.ok(decisionId);
            return decisionId;
          };
          for (const [args, reason] of [
            [['other-goal', ...command.slice(1)], 'cancel_scope_binding'],
            [[path.goalId, 'other-attempt', ...command.slice(2)], 'cancel_attempt_binding'],
          ] as const) {
            const decisionId = await refuse([...args], reason);
            const { rows } = await query(`SELECT outcome, code, operation, correlation_id FROM v2.policy_decisions
              WHERE scope_id=$1 AND decision_id=$2`, [key, decisionId]);
            assert.deepEqual(rows, [{ outcome: 'deny', code: reason, operation: 'goal.control.owner', correlation_id: command[3] }]);
          }
          const unresolved = await refuse(command, 'cancel_owner_required', { G5_TEST_CANCEL_WORKER_PROOF: proofFile });
          const audit = (await readFile(join(config.custody.directory, 'cancel-denials.jsonl'), 'utf8')).trim().split('\n');
          assert.partialDeepStrictEqual(JSON.parse(audit.at(-1)!), { decisionId: unresolved, code: 'cancel_owner_required' });
          const cancelRows = () => query('SELECT 1 FROM v2.g5_attempt_cancellations WHERE scope_id=$1 AND goal_id=$2', keys.slice(0, 2));
          assert.equal((await cancelRows()).rowCount, 0);
          const blocked = (reason: string) => (error: Error & { stdout?: string; code?: number }) => {
            assert.equal(error.code, 1);
            assert.deepEqual(JSON.parse(error.stdout ?? ''), { status: 'blocked', reason });
            return true;
          };
          if (cancellation === 'publish_dispatched') {
            await assert.rejects(runEntry({ G5_TEST_PUSH_READBACK_LOST: '1' }), blocked('publish_recovery_required'));
            const decision = await cli('cancel-attempt', ...command);
            assert.partialDeepStrictEqual(decision, { status: 'publish_recovery_required', attemptId: exported.attemptId });
            assert.deepEqual(await cli('cancel-attempt', ...command), decision);
            await assert.rejects(runEntry(), blocked('publish_recovery_required'));
            assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 1, pulls: 0 });
            return;
          }
          const claimEvidence = async () => (await query(
            'SELECT disposition,verified_stop_digest IS NOT NULL AS verified FROM v2.scheduler_claims WHERE (scope_id,request_id)=($1,$2)',
            [key, requestId])).rows;
          if (cancellation === 'stop_before_cancel') {
            await assert.rejects(runEntry({ G5_TEST_UNSAFE_DIFF: '1' }), denied('workspace_path_denied'));
            assert.deepEqual(await claimEvidence(), [{ disposition: 'leased', verified: true }]);
            const decision = await cli('cancel-attempt', ...command);
            assert.partialDeepStrictEqual(decision, { status: 'cancelled', attemptId: exported.attemptId, claimRequestId: requestId });
            assert.deepEqual(await cli('cancel-attempt', ...command), decision);
            assert.deepEqual(await claimEvidence(), [{ disposition: 'cancelled', verified: true }]);
            assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 0, pulls: 0 });
            return;
          }
          const releaseFile = join(tenantRoot, 'workload-released');
          const running = cancellation !== 'before_launch';
          const uncertain = cancellation === 'probe_lost';
          const reason = uncertain ? 'stop_unconfirmed' : 'execution_attempt_cancelled';
          const execution = running ? assert.rejects(runEntry({ G5_TEST_RELEASE_FILE: releaseFile,
            ...(uncertain && { G5_TEST_PROBE_LOST: '1' }) }), blocked(reason)) : undefined;
          void execution?.catch(() => undefined);
          // The independent Owner process commits only after the entry actually opens the workload gate.
          try {
            if (execution) await waitForMarker(subtest.signal, releaseFile, value => value.length > 0, execution);
            const decision = await cli('cancel-attempt', ...command);
            assert.partialDeepStrictEqual(decision, { status: 'cancelled', path: exported.path, attemptId: exported.attemptId,
              leaseId: exported.leaseId, leaseEpoch: exported.leaseEpoch, sessionId: exported.sessionId,
              correlationId: command[3], claimRequestId: requestId });
            assert.deepEqual(await cli('cancel-attempt', ...command), decision);
            assert.equal((await cancelRows()).rowCount, 1);
          } finally { await execution; }
          if (!running) await assert.rejects(runEntry(), blocked(reason));
          await assert.rejects(runEntry(), blocked(reason));
          assert.partialDeepStrictEqual(await readJson(effects), { launches: Number(running), pushes: 0, pulls: 0 });
          if (running) {
            const { assertG5CancellationStop } = await import('./g5-entry.ts');
            await assertG5CancellationStop(attempt.inventoryRoot, exported, uncertain);
            const slots = new DatabaseSync(hostEnv.G5_SLOT_PATH, { readOnly: true });
            try {
              assert.equal(slots.prepare("SELECT state FROM slots WHERE provider='codex'").get()?.state,
                uncertain ? 'quarantined' : undefined);
            } finally { slots.close(); }
            assert.deepEqual((await query(`SELECT state FROM v2.leases
              WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, keys)).rows,
            [{ state: uncertain ? 'stop_unconfirmed' : 'released' }]);
          } else assert.equal((await launchIntents()).rowCount, 0);
          assert.deepEqual(await claimEvidence(), [{
            disposition: !running ? 'active' : uncertain ? 'leased' : 'cancelled',
            verified: running && !uncertain,
          }]);
          return;
        }
        if (unsafeDiff) {
          await assert.rejects(runEntry({ G5_TEST_UNSAFE_DIFF: '1' }), denied('workspace_path_denied'));
          await assert.rejects(runEntry(), denied('workspace_path_denied'));
          assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 0, pulls: 0 });
          assert.deepEqual((await query(`SELECT state, launch_started FROM v2.leases
            WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, keys)).rows, [{ state: 'released', launch_started: true }]);
          return;
        }
        latestAttempt = 'pilot-dispatch-reassignment';
        assert.equal((await query(`UPDATE v2.scheduler_claims SET expires_at=clock_timestamp()-interval '1 second'
          WHERE (scope_id,request_id)=($1,$2)`, [key, requestId])).rowCount, 1);
        const replacement = { ...expected, requestId: latestAttempt };
        assert.deepEqual(await awaitClaim(latestAttempt), replacement);
        assert.deepEqual(await awaitClaim(latestAttempt), replacement);
        await assert.rejects(awaitClaim(), /BLOCKED scheduler_claim/u);
        await assert.rejects(cli('export', ...args), /BLOCKED scheduler_admit/u);
        const replacementArgs = [...args.slice(0, 3), replacement.requestId];
        const replacementExport = z.object({ requestFile: z.string(), manifestFile: z.string(), worktree: z.string() })
          .parse(await cli('export', ...replacementArgs));
        const requestB = ExecutionRequestSchema.parse(await readJson(replacementExport.requestFile));
        const proofB = z.object({ proofFile: z.string() }).parse(await cli('attest', ...replacementArgs, expiry));
        assert.notEqual(replacementExport.requestFile, exportedRequest);
        assert.notEqual(replacementExport.manifestFile, manifestFile);
        assert.notEqual(replacementExport.worktree, worktree);
        assert.notEqual(requestB.attemptId, exported.attemptId);
        assert.equal(requestB.claimRequestId, replacement.requestId);
        const taskWrites = () => query(`SELECT
          (SELECT count(*)::int FROM v2.executions WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)) AS executions,
          (SELECT count(*)::int FROM v2.leases WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)) AS leases`,
        [...keys, prepared.taskPath.taskId]);
        const hostB = { G5_TEST_TREE: replacementExport.worktree, G5_TEST_REQUEST: replacementExport.requestFile,
          G5_MANIFEST_PATH: replacementExport.manifestFile, G5_WORKER_PROOF: proofB.proofFile };
        const submitB = () => runEntry(hostB, replacementExport.requestFile);
        let releaseB!: () => void;
        const beforeLeaseB = new Promise<void>(resolve => { releaseB = resolve; });
        const pendingB = beforeLeaseB.then(submitB);
        await assert.rejects(runEntry(), denied('approval_required'));
        assert.deepEqual((await taskWrites()).rows, [{ executions: 0, leases: 0 }]);
        releaseB();
        const first = await pendingB;
        const published = z.object({ status: z.literal('published'), sha: z.string(), number: z.number(), url: z.url() }).parse(first);
        assert.deepEqual(await submitB(), first);
        assert.deepEqual((await taskWrites()).rows, [{ executions: 1, leases: 1 }]);
        assert.deepEqual((await query(`SELECT l.run_id,l.lease_id,l.launch_intent FROM v2.leases l
          JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
          WHERE (l.scope_id,l.goal_id,l.plan_id,l.task_id)=($1,$2,$3,$4)`, [...keys, prepared.taskPath.taskId])).rows,
        [{ run_id: requestB.path.executionRunId, lease_id: requestB.leaseId, launch_intent: requestB.attemptId }]);
        const cancelPublished = [path.goalId, requestB.attemptId, canonicalDigest(requestB), 'cancel-published'];
        const disposition = await cli('cancel-attempt', ...cancelPublished);
        assert.partialDeepStrictEqual(disposition, { status: 'published', attemptId: requestB.attemptId });
        assert.deepEqual(await cli('cancel-attempt', ...cancelPublished), disposition);
        assert.deepEqual((await query('SELECT disposition FROM v2.scheduler_claims WHERE (scope_id,request_id)=($1,$2)',
          [key, requestB.claimRequestId])).rows, [{ disposition: 'leased' }]);
        assert.deepEqual(await submitB(), first);
        assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 1, pulls: 1, sha: published.sha });
        assert.deepEqual((await query(`SELECT state, launch_started FROM v2.leases
          WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, keys)).rows, [{ state: 'released', launch_started: true }]);
        assert.equal((await query(`SELECT 1 FROM v2.delivery_attempts WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, keys)).rowCount, 1);
        git('update-ref', 'refs/heads/main', published.sha, baseSha);
        try {
          const local = await cli('receipt', ...replacementArgs);
          assert.partialDeepStrictEqual(local, { attemptId: requestB.attemptId, leaseId: requestB.leaseId, stop: 'verified_stopped',
            hostProcesses: 0, preparedSha: published.sha, published });
          const proofForAttempt = () => query(`SELECT proof_version,environment_id,request_digest,attempt_id,
            receipt_digest,readback_digest,xmin::text AS row_version FROM v2.g5_readback_attestations
            WHERE (scope_id,request_id)=($1,$2)`, [key, requestB.claimRequestId]);
          assert.deepEqual((await proofForAttempt()).rows, []);
          const remote = await invoke(['--import', driver], { ...hostEnv, ...hostB }, 'reconcile', ...replacementArgs);
          assert.partialDeepStrictEqual(remote, { attemptId: requestB.attemptId, preparedSha: published.sha, published });
          assert.deepEqual((await query(`SELECT c.disposition, e.body->>'state' AS state
            FROM v2.scheduler_claims c JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
            WHERE (c.scope_id,c.request_id)=($1,$2)`, [key, requestB.claimRequestId])).rows,
          [{ disposition: 'succeeded', state: 'succeeded' }]);
          const { rows: proof } = await proofForAttempt();
          assert.equal(proof.length, 1);
          assert.partialDeepStrictEqual(proof[0], { proof_version: 1, environment_id: config.environmentId,
            request_digest: canonicalDigest(requestB), attempt_id: requestB.attemptId, receipt_digest: canonicalDigest(published) });
          assert.match(String(proof[0]?.readback_digest), /^[a-f0-9]{64}$/u);
          assert.deepEqual(await invoke(['--import', driver], { ...hostEnv, ...hostB }, 'reconcile', ...replacementArgs), remote);
          assert.deepEqual((await proofForAttempt()).rows, proof);
          const counts = z.object({ launches: z.literal(1), pushes: z.literal(1), pulls: z.literal(1) }).parse(await readJson(effects));
          subtest.diagnostic(JSON.stringify({ ...counts, releasedLeases: 1, deliveries: 1, attemptId: requestB.attemptId,
            stop: 'verified_stopped', published, replay: 'same_receipt' }));
        } finally {
          // Restore the fixture base so await-claim checks revocation instead of a moved ref.
          git('update-ref', 'refs/heads/main', baseSha, published.sha);
        }
      });
      if (twoTask) return;
      const revoked = { path, revoked: prepared.builderGrants };
      assert.deepEqual(await cli('revoke', path.goalId, prepared.repositoryId), revoked);
      assert.deepEqual(await cli('revoke', path.goalId, prepared.repositoryId), revoked);
      const grantIds = prepared.builderGrants.map(grant => grant.grantId).sort();
      assert.deepEqual((await query(`SELECT kind, target_id FROM v2.denials
        WHERE scope_id=$1 AND kind='revoke_grant' AND target_id=ANY($2::text[]) ORDER BY target_id`, [key, grantIds])).rows,
      grantIds.map(target_id => ({ kind: 'revoke_grant', target_id })));
      await assert.rejects(awaitClaim(latestAttempt), /BLOCKED dispatch\/repository/u);
      t.diagnostic(JSON.stringify({ sha: process.env.CANDIDATE_SHA ?? null, baseSha,
        command: 'npm run test:temporal-lifecycle:it', verdict: 'PASS-after',
        staleDigest: { previousDigest, rejection }, beforeOrderedAdmission: null,
        beforeClaim: { leaseGateRows: 0, leases: 0, launches: 0 }, receipt: expected }));
    } finally { await Promise.all([app.end(), observer.end()]); }
  }, production ? g5PilotEnvironment : undefined);
}

async function verifyOffHostAttempt(t: TestContext, cli: (verb: string, ...args: string[]) => Promise<unknown>,
  file: (name: string, content: string) => Promise<string>, args: string[], manifest: z.infer<typeof G5ManifestSchema>,
  isolation: unknown, config: PilotConfig, sessionId: string, approvalId: string, issuerKey: string,
  issuerPublic: string, manifestFile: string, handoff: string,
  query: (statement: string, args: unknown[]) => ReturnType<Sql['query']>) {
  const expiry = new Date(Date.now() + 8 * 60_000).toISOString();
  const reviewFile = join(handoff, 'owner-review-transfer.json');
  const proofFile = join(dirname(manifestFile), 'worker.json');
  const pending = join(dirname(manifestFile), 'issuer-response.json');
  const attest = () => cli('attest', ...args, expiry);
  const exportReview = () => cli('attest-export', ...args, expiry, '--out', reviewFile);
  await assert.rejects(attest(), /BLOCKED worker_issuer_response_required/u);
  await assert.rejects(cli('attest-export', ...args, expiry, '--out', proofFile), /BLOCKED attempt_handoff_custody/u);
  await assert.rejects(readFile(proofFile), { code: 'ENOENT' });
  assert.deepEqual(await exportReview(), { reviewFile });
  assert.deepEqual(await exportReview(), { reviewFile });
  const review = G5AttemptReviewSchema.parse(await readJson(reviewFile));
  const { request } = manifest;
  assert.equal(request.approvalId, approvalId);
  // Build the independent comparison from the broker, claim, approved plan and app readback.
  const expected = G5AttemptReviewSchema.parse({ request, attemptId: request.attemptId, scope: config.scope,
    environmentId: config.environmentId, policyDigest: config.policyDigest, isolationDigest: canonicalDigest(isolation),
    claims: { channel: 'worker', subject: config.identities.worker.subject, externalId: config.identities.worker.externalId,
      sessionId, requestDigest: canonicalDigest(request), expiresAt: expiry } });
  assert.deepEqual(review, expected);
  const evidenceFile = join(dirname(issuerKey), 'trusted-evidence.json');
  await writeFile(evidenceFile, JSON.stringify(expected), { mode: 0o600 });
  const signedFile = join(dirname(issuerKey), 'signed-attempt.json');
  const signerArgs = (source: string) => ['--import', 'tsx', 'tools/g5-owner-sign.ts',
    'attempt', issuerKey, issuerPublic, source, signedFile];
  const env = { ...process.env, G5_ATTEMPT_EVIDENCE: evidenceFile };
  for (const [name, claims] of [
    ['wrong-session', { ...review.claims, sessionId: 'different-session' }],
    ['wrong-worker', { ...review.claims, subject: config.identities.owner.subject }],
    ['expired', { ...review.claims, expiresAt: '2026-01-01T00:00:00Z' }],
  ] as const) {
    const forged = await file(name + '.json', JSON.stringify({ ...review, claims }));
    await assert.rejects(exec(process.execPath, signerArgs(forged), { env, signal: t.signal }), /G5 signing failed/u);
    await assert.rejects(readFile(signedFile), { code: 'ENOENT' });
  }
  const owner = spawn(process.execPath, signerArgs(reviewFile), { env, signal: t.signal, stdio: ['pipe', 'ignore', 'pipe'] });
  const ownerExit = once(owner, 'close');
  const confirmation = canonicalDigest(review.claims);
  let stderr = '';
  owner.stderr.setEncoding('utf8');
  owner.stderr.on('data', (chunk: string) => {
    stderr += chunk;
    if (stderr.includes('Confirm the reviewed claims digest ' + confirmation) && !owner.stdin.writableEnded) {
      owner.stdin.end(confirmation + '\n');
    }
  });
  assert.deepEqual(await ownerExit, [0, null], stderr);
  const signed = G5WorkerProofSchema.parse(await readJson(signedFile));
  const artifact = await file('g5-attestation-handoff/issuer-transfer.json', JSON.stringify(signed));
  const importProof = (source = artifact) => cli('attest-import', ...args, '--in', source);

  for (const [name, claims] of [
    ['modified-deadline', { ...signed.claims, expiresAt: new Date(Date.now() + 60_000).toISOString() }],
    ['modified-request', { ...signed.claims, requestDigest: canonicalDigest({ ...request, attemptId: 'another-attempt' }) }],
    ['modified-scope', { ...signed.claims, requestDigest: canonicalDigest({ ...request,
      path: { ...request.path, scope: { ...config.scope, productId: 'another-product' } } }) }],
  ] as const) {
    await assert.rejects(importProof(await file('g5-attestation-handoff/' + name + '.json', JSON.stringify({ ...signed, claims }))),
      /BLOCKED worker_review_binding/u);
  }
  const other = sign(null, Buffer.from(confirmation, 'ascii'), generateKeyPairSync('ed25519').privateKey).toString('base64url');
  await assert.rejects(importProof(await file('g5-attestation-handoff/wrong-key.json', JSON.stringify({ ...signed, signature: other }))),
    /BLOCKED worker_proof_signature/u);
  assert.equal((await query('SELECT count(*)::int AS count FROM v2.g5_worker_key_pin', [])).rows[0]?.count, 1);
  const { rows: [pin] } = await query('SELECT environment_id,spki_digest,spki FROM v2.g5_worker_key_pin', []);
  assert.ok(pin);
  const installPin = (digest: unknown, spki: unknown) =>
    query('INSERT INTO v2.g5_worker_key_pin (environment_id,spki_digest,spki) VALUES ($1,$2,$3)', [pin.environment_id, digest, spki]);
  const removePin = () => query('DELETE FROM v2.g5_worker_key_pin', []);
  await removePin();
  try {
    await assert.rejects(importProof(), /BLOCKED policy_unavailable/u);
    await assert.rejects(attest(), /BLOCKED policy_unavailable/u);
    await assert.rejects(readFile(pending), { code: 'ENOENT' });
    await installPin('1'.repeat(64), null);
    await assert.rejects(importProof(), /BLOCKED policy_unavailable/u);
    await assert.rejects(attest(), /BLOCKED policy_unavailable/u);
  } finally {
    await removePin();
    await installPin(pin.spki_digest, pin.spki);
  }
  await assert.rejects(readFile(proofFile), { code: 'ENOENT' });
  assert.deepEqual(await importProof(), { responseFile: pending });
  assert.deepEqual(await importProof(), { responseFile: pending });
  await writeFile(pending, JSON.stringify({ ...signed, signature: other }));
  await assert.rejects(attest(), /BLOCKED worker_proof_signature/u);
  await assert.rejects(readFile(proofFile), { code: 'ENOENT' });
  await writeFile(pending, JSON.stringify(signed));
  assert.deepEqual(await attest(), { proofFile });
  assert.deepEqual(await readJson(proofFile), signed);
  assert.deepEqual(await attest(), { proofFile });
  await removePin();
  try {
    await assert.rejects(attest(), /BLOCKED policy_unavailable/u);
    await installPin('1'.repeat(64), null);
    await assert.rejects(attest(), /BLOCKED policy_unavailable/u);
  } finally {
    await removePin();
    await installPin(pin.spki_digest, pin.spki);
  }
  assert.deepEqual(await readJson(proofFile), signed);
}

async function waitForMarker(signal: AbortSignal, file: string, matches: (value: string) => boolean, child: Promise<unknown>) {
  await waitForCondition(signal, async () => {
    try { return matches(await readFile(file, 'utf8')); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      return false;
    }
  }, 15, child.then(outcome => assert.fail('worker finished before ' + file + ': ' + JSON.stringify(outcome))));
}

async function waitForCondition(signal: AbortSignal, check: () => Promise<boolean>, interval: number, earlyExit: Promise<never>) {
  const polling = new AbortController();
  const pollSignal = AbortSignal.any([polling.signal, signal]);
  const observe = async () => {
    pollSignal.throwIfAborted();
    while (!await check()) await delay(interval, undefined, { signal: pollSignal });
  };
  try {
    await Promise.race([observe(), earlyExit]);
  } finally {
    polling.abort();
  }
}
