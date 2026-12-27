import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { execFile, execFileSync, spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createPrivateKey, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { access, appendFile, chmod, copyFile, cp, lstat, mkdir, mkdtemp, readFile, realpath, readdir, rename, rm, symlink, writeFile } from 'node:fs/promises';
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
import { callerGrantRef } from '../../src/contracts/caller-grant-reissue.ts';
import { pilotRolePolicy } from '../../src/contracts/g5-pilot-policy.ts';
import { rolePolicyDigest, RolePolicySchema } from '../../src/contracts/policy.ts';
import { canonicalDigest, canonicalize, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { preplanGoalCloseBytes } from '../../src/contracts/preplan-goal-close.ts';
import { RenewRunAuthorizationSchema, runRenewalBytes } from '../../src/contracts/run-renewal.ts';
import { acceptanceEvidence } from '../../src/context/assessment.ts';
import { provenanceManifest } from '../../src/context/collection.ts';
import type { Collected } from '../../src/context/collection.ts';
import { ApprovalSchema, EventSchema, PlanVersionSchema } from '../../src/contracts/domain.ts';
import type { PlanTask, PlanVersion } from '../../src/contracts/domain.ts';
import { ExecutionRequestSchema, sandboxPublishArguments } from '../../src/contracts/execution.ts';
import type { ReplanEvidence } from '../../src/contracts/replan.ts';
import { G5AttemptReviewSchema, G5ManifestSchema, G5WorkerProofSchema, g5PilotEnvironment } from '../../src/entry/g5-attempt-contracts.ts';
import { configurePilotPlanning } from '../../src/entry/g5-pilot-dispatch-config.ts';
import type { PilotDispatchPorts, PilotPlanningHost, PilotPlanningServices } from '../../src/entry/g5-pilot-dispatch-config.ts';
import { pilotProofArgv } from '../../src/entry/g5-pilot-planning.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import type { Grant, Resource } from '../../src/contracts/expansion.ts';
import { GrantRefSchema, GrantSchema } from '../../src/contracts/expansion.ts';
import { SubjectSchema, TaskPathSchema, digest, id, revision } from '../../src/contracts/scope.ts';
import type { GoalPath, PlanPath } from '../../src/contracts/scope.ts';
import { ExecutionInventory, InventoryRecordSchema } from '../../src/execution/internal/inventory.ts';
import { legacyObservation, verifyLegacyProof } from '../../src/execution/internal/legacy-publish-absence.ts';
import { legacyAbsenceProof, legacyDeploymentReceipt, legacyReceiptBytes } from '../fixtures/g5-legacy-absence.ts';
import { resolvePublishQuarantine } from '../../src/execution/internal/publish-quarantine.ts';
import { PreparedPublishSchema, prePublishAbsenceDigest, publishIntentDigest } from '../../src/execution/internal/publisher.ts';
import { InventoryStopAuthority, SavedWorkStore } from '../../src/execution/internal/saved-work.ts';
import { BuilderUsageBindingSchema, builderUsageResource, configureExecution, sandboxGitHubReadback } from '../../src/execution/adapter.ts';
import { createLinkedWorktree, TrustedWorkspaceRegistry, workspaceEntry, WorkspaceManifestEntrySchema } from '../../src/execution/internal/worktrees.ts';
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { Commands, CommandSchema, databaseTime, pilotRequestNamespace, workflowKey } from '../../src/persistence/commands.ts';
import { PolicyDenied, PolicyGate } from '../../src/persistence/policy.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { normalizeCliUsage, UsageLedgerRecordSchema } from '../../src/contracts/usage.ts';
import { goalResource, ingressRequest, operationRegistry } from '../../src/persistence/ingress-policy.ts';
import { PolicyAdmin } from '../../src/persistence/policy.ts';
import { g5OwnerSpkiDigest } from '../../src/persistence/g5-owner-key.ts';
import { FileDenialJournal, Recovery } from '../../src/persistence/journal.ts';
import { legacyDeploymentPolicyDigest } from '../../src/persistence/deployment-transition.ts';
import { ConnectionBroker, postgresPool, scopeKey, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { PrincipalBindingMissing, PrincipalBroker } from '../../src/persistence/principal-broker.ts';
import { resolveTelegramBinding } from '../../src/persistence/telegram-binding.ts';
import { TelegramPoll } from '../../src/persistence/telegram-poll.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import { Scheduler } from '../../src/scheduler/claim.ts';
import { taskInputDigest } from '../../src/planning/replan.ts';
import { configSchema, type PilotConfig } from '../../tools/g5-pilot.ts';
import { pilotGrantClaims, signedPilotGrant } from '../../tools/g5-pilot-grant.ts';
import { decisions, generate, pilotReplanFixturePolicy } from '../tools/g5-config-fixture.ts';
import { capturePublishStateDigest, provisionPublishState, withPublishLedgerWrite } from '../../src/execution/internal/publish-ledger-lifecycle.ts';
import { isolationFor, snapshotStoppedClaim } from '../../tools/g5-pilot-attempt.ts';
import { launcherTool, pilotBudgetDigest, reasoningApiReserveMicros, loadRouteRegistry, ROUTES } from '../../src/reasoning/routes.ts';
import { configurePilotDispatch, PilotBlocked, pilotPlanPath, pilotTarget } from '../../tools/g5-pilot-dispatch.ts';
import type { PilotIdentity } from '../../tools/g5-pilot-dispatch.ts';
import { effectAuthority, evidence, hash, model, planAuthority, planningMetadata, productB } from '../contracts/fixtures.ts';
import { executionRequest } from '../execution/fixtures.ts';
import { bootId } from '../execution/fake-daemon.ts';
import type { PlanReviewAuthority } from '../../src/planning/critique-ledger.ts';
import { challenger, confirmedCritique, fixtureAuthor, fixtureReviewFor, materialCritique, seedPlanCritique } from '../fixtures/critique.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { admittedSuccessorSchema, prepareD1RecoveryLedger, seedEmptyPublishLedger } from '../fixtures/g5-claim-successor.ts';
import { verifyPilotProofBytes } from '../fixtures/g5-proof-bytes.ts';
import { pilotAdmissionKeys } from '../fixtures/g5-planning-host.ts';
import { PGVECTOR_IMAGE, provision, storeGrant } from './pg-fixture.ts';
import { fixtureBasic, fixtureInstallation, fixtureToken } from './fixtures/g5-token.ts';
import { fixtureVerificationCredentials, seedPublishVerification } from './fixtures/g5-publish-verification.ts';
import { watchLostAck } from './fixtures/g5-lost-ack-watch.ts';
import type { FeedbackCase } from './telegram-review-feedback.ts';
import { completeTransitionRun, legacyPilotPolicyDigest, rehearsalTransition, resignTransitionIdentities, restoreTransitionDatabase, transitionSource } from './g5-deployment-transition.ts';
import { closeExitPreload, closeExitProbe } from './fixtures/g5-close-exit-probe.ts';
import { pilotArtifactSigner, upgradeLegacyPilot } from './g5-pilot.ts';
import {
  assertQualificationDenials, assertQualificationHandoff, phasePins, qualificationEvidenceFiles, writeQualificationHandoff,
} from './qualification-evidence.ts';

const exec = promisify(execFile);
const preload = 'test/integration/g5-pilot-dispatch-preload.ts';
const productionPreload = './src/entry/g5-pilot-dispatch-preload.ts';
const contenderPreload = './test/integration/fixtures/g5-publish-contender.ts';

export function launchPilotWrapper(verb: string, configPath: string, args: string[], options: {
  env: NodeJS.ProcessEnv; signal: AbortSignal; cwd?: string;
}) {
  return exec('/bin/sh', ['deploy/g5/host/g5-pilot.sh', verb, configPath, ...args], options);
}

// #587: resume-probe exits 1 on `drift`, with the classification on stdout. Return that classification so the caller's
// assertion fails on its status and reasons instead of a bare "Command failed".
async function probeOutput(run: Promise<unknown>): Promise<unknown> {
  try { return await run; } catch (error) {
    const stdout = error instanceof Error && 'stdout' in error && typeof error.stdout === 'string' ? error.stdout : '';
    let output: unknown;
    try { output = JSON.parse(stdout); } catch { throw error; }
    const drift = z.object({ probe: z.literal('resume-classification'), status: z.literal('drift') }).passthrough().safeParse(output);
    if (!drift.success) throw error;
    return drift.data;
  }
}

export function assertBusyCriticRetries(retries: unknown[]) {
  for (const result of retries) {
    assert.ok(result instanceof Error, 'busy critic prepare unexpectedly succeeded');
    if (!('code' in result && result.code === 1 && 'stderr' in result && typeof result.stderr === 'string'
        && /(?:^|\n)BLOCKED (?:plan_critique|prepare_in_progress)\s*$/u.test(result.stderr))) throw result;
  }
}

export async function closeRecoveryFaultEnv(): Promise<NodeJS.ProcessEnv> {
  const services = await realpath(closeExitPreload);
  return { G5_DISPATCH_SERVICES: services, G5_DISPATCH_SERVICES_SHA256: sha256(await readFile(services)) };
}

// The test-only patch also runs on the pinned baseline. Keep its #327 preload
// active when the production planning module is absent.
export async function pilotPlannerModuleAvailable() {
  return access(new URL('../../src/entry/g5-pilot-planning.ts', import.meta.url)).then(() => true, (error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
    return false;
  });
}

const legacyPilotRunId = 'pilot-8956a1f-20261206T001717Z-137311e1';
// Fixed vector: the Goal and Workflow IDs release 8956a1f derives for this environment, scope and run ID.
const legacyPilotVector = {
  input: { environmentId: 'dev-fixture', runId: legacyPilotRunId,
    scope: { version: 1, kind: 'organization', organizationId: 'pilot', workspaceId: 'work', productId: 'product' } },
  goalId: 'g5-d271745cc6a959be804ce3f33037af7348271c1dcc43cb19f0347b783425bfa7',
  workflowId: 'goal-f509225268b0ea85e512dbb38bf276384c9ff39319ce4c7d89318b46f4747652',
} as const;
const defaultRunId = 'pilot-dispatch-rehearsal';
const runWindow = 'w-dispatch-rehearsal';
const defaultBindings = { effectiveConfigDigest: hash, grantSnapshotDigest: canonicalDigest('g5-grant-authority'),
  budgetPolicyDigest: canonicalDigest('g5-budget-policy') };
const direct = GrantSchema.refine(grant => grant.kind === 'direct');
type DirectGrant = Extract<Grant, { kind: 'direct' }>;
const fixtureFiles = z.strictObject({
  configPath: z.string(), budgetPolicyDigest: digest.optional(), callerGrants: z.record(z.string(), direct), approvalFile: z.string(),
  candidateFile: z.string(), preparedFile: z.string(), gateTrace: z.string(), appDsn: z.string(), adminDsn: z.string().optional(),
  signingKeyFile: z.string().optional(), observeExecutionRoute: z.literal(true).optional(),
});
const readJson = async (path: string): Promise<unknown> => JSON.parse(await readFile(path, 'utf8'));
export const slotAPublicationCases = ['push', 'pull', 'cancel-during-pull', 'revoke-during-pull'] as const;
export const slotBPublicationCases = ['two-workers', 'cancel-before-push', 'cancel-before-pull',
  'revoke-before-push', 'revoke-before-pull', 'read-after-push'] as const;
export const qualificationPublicationCases = ['qualification-positive', 'qualification-empty-diff', 'qualification-outside-path'] as const;
type QualificationPublication = typeof qualificationPublicationCases[number];

function isQualificationPublication(value: string | undefined): value is QualificationPublication {
  return qualificationPublicationCases.some(mode => mode === value);
}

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

const requestIdentity = z.object({ goalId: id, logicalRunId: id, legacyPilotRunId: id, createReceipt: EventSchema });

// RUN-1 shape: the statements release 8956a1f committed for the pilot Goal create, in its owner session.
// That release had no request identity, so the command carries no request and no binding row exists.
async function seedLegacyPilotGoal(owner: PilotIdentity, config: PilotConfig, path: PlanPath, createdAt: string, grant: DirectGrant) {
  const { context } = owner;
  const { subject } = context.principal;
  const goalPath = { scope: path.scope, goalId: path.goalId };
  const keys = [scopeKey(path.scope), path.goalId];
  const commandId = canonicalDigest({ path, kind: 'create' });
  const command = CommandSchema.parse({ path: goalPath, expectedRevision: 0, commandId, eventId: commandId, correlationId: commandId,
    kind: 'create_goal', goal: { version: 1, path: goalPath, owner: subject, environmentId: config.environmentId, phase: 'intake',
      workflowSequence: 0, projectionLag: 0, objective: 'Write one G5 proof file', createdAt } });
  assert.ok(command.kind === 'create_goal' && command.request === undefined);
  const purpose = operationRegistry.get('goal.create')?.purposes[0];
  assert.ok(purpose);
  const grantRef = { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch };
  const request = await ingressRequest({ grant: () => Promise.resolve(grantRef) }, context, 'goal.create',
    goalResource(goalPath), purpose, { expectedRevision: command.expectedRevision, correlationId: commandId });
  assert.deepEqual(request.grant, grantRef);
  const gate = new PolicyGate(owner.broker);
  return owner.broker.transactions.run(context, { purpose, action: 'read' }, async sql => {
    // The gate writes the allow receipt the release wrote: the decision ID covers the whole policy decision.
    const decision = await gate.authorizeIn(sql, context, request, { kind: 'command', goalId: path.goalId, commandId }, {
      recheck: () => Promise.resolve(true),
      load: () => Promise.resolve({ goalOwner: undefined, handoffWait: undefined, workflowOrder: { current: false } }),
    });
    assert.partialDeepStrictEqual(decision, { outcome: 'allow', operation: 'goal.create',
      binding: { kind: 'command', goalId: path.goalId, commandId } });
    await sql.query(`INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body)
      VALUES ($1,$2,$3,$4,$5)`, [...keys, subject.principalId, subject.actorId, command.goal]);
    await sql.query(`INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch,workflow_key)
      VALUES ($1,$2,$3,$4)`, [...keys, context.scopeEpoch, workflowKey(config.environmentId, goalPath)]);
    const event = EventSchema.parse({
      version: 1, path: goalPath, eventId: commandId, commandId, kind: 'goal_phase', sequence: 1, scopeEpoch: context.scopeEpoch,
      correlationId: commandId, occurredAt: await databaseTime(sql),
      reference: { evidenceId: path.goalId, revision: 1, digest: canonicalDigest(command.goal) },
    });
    await sql.query(`INSERT INTO v2.inbox (scope_id,goal_id,command_id,event_id,actor_id,principal_id,request_hash,body)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, [...keys, commandId, commandId, subject.actorId, subject.principalId, canonicalDigest(command), event]);
    await sql.query(`INSERT INTO v2.outbox (scope_id,goal_id,sequence,command_id,event_id,body,workflow_control,delivery_channel,recovery_incident,recovery_notice_event_id)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, [...keys, event.sequence, commandId, commandId, event, { kind: 'create' }, 'events', null, null]);
    await sql.query(`INSERT INTO v2.audit
      (scope_id,goal_id,sequence,command_id,actor_id,principal_id,purpose,correlation_id,event_kind,reference_digest)
      VALUES ($1,$2,$3,$4,$5,$6,'command',$7,$8,$9)`,
    [...keys, event.sequence, commandId, subject.actorId, subject.principalId, commandId, event.kind, event.reference.digest]);
    const updated = await sql.query(`UPDATE v2.goal_heads SET revision=$3,sequence=$4,scope_epoch=$5,plan_id=$6,admission_open=$7,
      workflow_needs_reconciliation=$9,workflow_terminal_pending=$10,workflow_fenced=$11,workflow_block=$12,
      workflow_resume_sequence=$13 WHERE scope_id=$1 AND goal_id=$2 AND revision=$8`,
    [...keys, 1, event.sequence, context.scopeEpoch, null, false, 0, false, false, false, null, null]);
    assert.equal(updated.rowCount, 1);
    return event;
  });
}

export function pilotDispatchWorkspacePaths(hostRoot: string, prePublishRelease: boolean) {
  const stateRoot = prePublishRelease ? join(hostRoot, 'executor-state') : hostRoot;
  return { stateRoot, tenantRoot: hostRoot, worktreeRoot: join(hostRoot, 'work', 'worktrees'), workspaceFile: join(hostRoot, 'workspace.json') };
}

export async function readDispatchProbeWorkspace(tenantRoot: string) {
  return WorkspaceManifestEntrySchema.parse(await readJson(join(tenantRoot, 'workspace.json')));
}

export async function setupChild(path: string) {
  const fixture = fixtureFiles.parse(await readJson(path));
  const config = await readJson(process.env.G5_TEST_DISPATCH_CONFIG ?? fixture.configPath) as PilotConfig;
  const bindings = { ...defaultBindings, budgetPolicyDigest: fixture.budgetPolicyDigest ?? defaultBindings.budgetPolicyDigest };
  const requestPath = process.env.G5_TEST_DISPATCH_EXECUTION;
  if (requestPath) {
    const { readPilotSecret, verifiedIdentity } = await import('../../tools/g5-pilot.ts');
    const prepared = receipt.parse(await readJson(fixture.preparedFile));
    const request = ExecutionRequestSchema.parse(await readJson(requestPath));
    const view = await readDispatchProbeWorkspace(config.dispatch!.tenantRoot);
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
    const attempt = config.dispatch!.attempt!;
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
      inventoryRoot: attempt.inventoryRoot, artifactRoot: attempt.artifactRoot ?? join(dirname(attempt.inventoryRoot), 'artifacts'),
      ledgerPath: attempt.ledgerPath });
    return;
  }

  const reviewExecution = async (_goal: GoalPath, plan: PlanVersion) => {
    if (!fixture.observeExecutionRoute) return 'eligible' as const;
    const { identityResolver, readPilotSecret } = await import('../../tools/g5-pilot.ts');
    const app = postgresPool(fixture.appDsn, 1);
    const observer = postgresPool((await readPilotSecret(config.database.doctor)).toString(), 1);
    const journal = new FileDenialJournal(config.custody.directory, config.custody.witness,
      await readPilotSecret(config.custody.keyFile));
    try {
      const worker = await identityResolver(config, app, journal, observer)('worker');
      // The fixture supplies daemon readiness. The caller reads route occupancy from real claim rows.
      const busy = await worker.broker.transactions.run(worker.context, { purpose: 'dispatch', action: 'read' }, async sql =>
        (await sql.query(`SELECT EXISTS (
          SELECT 1 FROM v2.scheduler_claims c JOIN v2.goals g USING (scope_id,goal_id)
          WHERE c.scope_id=$1 AND c.goal_id<>$2 AND g.body->>'environmentId'=$3
            AND (c.disposition='leased' OR (c.disposition='active' AND c.expires_at>clock_timestamp()))
        ) AS busy WHERE v2.binding('dispatch')`, [scopeKey(plan.path.scope), plan.path.goalId, config.environmentId])).rows[0]?.busy);
      if (busy === undefined) return 'blocked' as const;
      return busy ? 'queued' as const : 'confirm_run' as const;
    } finally { await Promise.all([app.end(), observer.end()]); }
  };
  const services = {
    grant: (_context, { operation }) => {
      const value = fixture.callerGrants[operation];
      return Promise.resolve(value && { grantId: value.grantId, revision: value.revision, revokeEpoch: value.revokeEpoch });
    },
    intake: emptyGoalIntake,
    authority: {
      approvalGrant: async () => direct.parse(await readJson(fixture.approvalFile)),
      reviewExecution,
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
      const plan = PlanVersionSchema.parse({ ...metadata(config, envelope.task), ...envelope.plan,
        version: 1, canonicalizationVersion: 1, tasks: [envelope.task] });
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
          if (request.successor) return { plan: request.successor, canonicalBytes: planBytes(request.successor), digest: planDigest(request.successor) };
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
          dispatch: { run: async (context, request) => {
            assert.notEqual(process.env.G5_TEST_PREPARE_RETRY, '1', 'retry dispatched critique again');
            if (!request.plan.planning.replan || process.env.G5_TEST_MATERIAL_CRITIQUE !== '1') return confirmedCritique(request);
            const { broker } = host.principal(context);
            try {
              return await materialCritique(work => broker.run(context, { purpose: 'command', action: 'read' }, work), runWindow, request);
            } catch (error) {
              if (error instanceof Error && error.message === 'g3_window_exhausted') throw new PilotBlocked(error.message, { cause: error });
              throw error;
            }
          },
            queueAndNotify: () => Promise.reject(new Error('critique queued')) },
          async authority(context, { plan }) {
            await writeFile(fixture.candidateFile, JSON.stringify(plan), { mode: 0o600 });
            return {
              live: { ...bindings, version: 1, plan, owner: config.identities.owner.subject,
                membershipEpoch: context.scopeEpoch, scopeEpoch: plan.scopeEpoch, revision: plan.revision },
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
  'critic-deadline': ['deadline', '', 4, 4, 4, 0],
  'critic-long-run': ['long-run', '', 4, 4, 4, 0],
  'critic-concurrent': ['concurrent', '', 4, 4, 4, 0],
  'critic-prestart-retry': ['prestart-retry', 'plan_critique', 0, 1, 0, 1],
  'critic-window-expired': ['window-expired', 'plan_critique', 1, 1, 1, 1],
  'critic-final-grant': ['final-grant', 'pilot_planning_grant', 1, 2, 1, 0],
  'critic-final-evidence': ['final-evidence', 'plan_critique', 1, 2, 1, 0],
  'critic-cleanup-pending': ['cleanup-pending', 'plan_critique', 1, 0, 0, 0],
  'critic-relay': ['relay', 'workflow_notice_inbox', 0, 0, 0, 1],
} as const;

export const pilotAdmissionCases = ['ready', 'queued', 'revoked', 'fenced'] as const;
type AdmissionCase = (typeof pilotAdmissionCases)[number] | 'expired' | 'renewal-revoked' | 'renewal-admission'
  | 'claim-successor' | 'claim-successor-restart' | 'post-lease-successor' | 'post-push-successor' | 'terminal-abandon' | 'terminal-cancel'
  | 'transition' | 'close-unadmitted' | 'd1-missing-ledger' | 'd1-empty-ledger' | 'd1-revoked-root' | 'same-deployment-reissue'
  | 'd1-legacy' | 'd1-legacy-renewed';
// #587: the #544 legacy-proof path, resumed on the CP2 tuple after all three tips expired and were renewed.
const usesD1Legacy = (mode: AdmissionCase | undefined) => mode === 'd1-legacy' || mode === 'd1-legacy-renewed';
const usesClaimSuccessor = (mode: AdmissionCase | undefined) => mode === 'claim-successor' || mode === 'claim-successor-restart';
const usesD1Recovery = (mode: AdmissionCase) => mode === 'd1-missing-ledger' || mode === 'd1-empty-ledger' || mode === 'd1-revoked-root'
  || mode === 'same-deployment-reissue' || usesD1Legacy(mode);
type PilotQuery = (statement: string, params: unknown[]) => ReturnType<Sql['query']>;

async function occupyPilotRoute(admin: ConnectionPool, config: PilotConfig, plan: ReturnType<typeof PlanVersionSchema.parse>,
  beforeInsert?: (tx: Sql) => Promise<void>) {
  const scope = scopeKey(config.scope);
  const path = pilotPlanPath(config, 'earlier-pilot');
  const competing = PlanVersionSchema.parse({ ...plan, path,
    tasks: plan.tasks.map(task => ({ ...task, path: { ...path, taskId: task.path.taskId } })) });
  const digest = planDigest(competing);
  const { subject } = config.identities.owner;
  const goal = { path: { scope: path.scope, goalId: path.goalId }, owner: subject, environmentId: config.environmentId };
  const keys = [scope, path.goalId, path.planId];
  const taskId = competing.tasks[0]!.path.taskId;
  await withConnection(admin, sql => transaction(sql, async tx => {
    await beforeInsert?.(tx);
    await tx.query(`INSERT INTO v2.goals (scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)`,
      [scope, path.goalId, subject.principalId, subject.actorId, goal]);
    await tx.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
      VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...keys, competing.revision, digest, competing, planBytes(competing)]);
    await tx.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', [...keys, taskId]);
    const event = { path: goal.path, commandId: 'earlier-approve', eventId: 'earlier-approve-event', sequence: 1 };
    await tx.query(`INSERT INTO v2.inbox (scope_id,goal_id,command_id,event_id,actor_id,principal_id,request_hash,body)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [scope, path.goalId, event.commandId, event.eventId, subject.actorId, subject.principalId, canonicalDigest(event), event]);
    await tx.query(`INSERT INTO v2.outbox (scope_id,goal_id,sequence,command_id,event_id,body)
      VALUES ($1,$2,1,$3,$4,$5)`, [scope, path.goalId, event.commandId, event.eventId, event]);
    await tx.query(`INSERT INTO v2.approvals
      (scope_id,goal_id,plan_id,task_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
      VALUES ($1,$2,$3,NULL,$4,$4,$5,$6,1,$7)`, [...keys, 'earlier-approval', event.commandId, digest,
      { path, approvalId: 'earlier-approval', commandId: event.commandId, planDigest: digest, decision: 'approve' }]);
    await tx.query(`INSERT INTO v2.scheduler_claims
      (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,request_id)
      VALUES ($1,$2,$3,$4,$5,$6,'earlier-approval','earlier-request')`, [...keys, taskId, digest, plan.scopeEpoch]);
  }));
  return () => withConnection(admin, sql => sql.query("UPDATE v2.scheduler_claims SET disposition='abandoned' WHERE scope_id=$1 AND request_id='earlier-request'", [scope]));
}

async function verifyPilotAdmission(t: TestContext, mode: AdmissionCase, config: PilotConfig, admin: ConnectionPool,
  query: PilotQuery, cli: (verb: string, ...args: string[]) => Promise<unknown>,
  runCardWithoutRoute: (goalId: string, approvalId: string) => Promise<unknown>,
  ownerKeys: ReturnType<typeof generateKeyPairSync>,
  grantId: string, modelTrace: string,
  recordInSql: (claims: z.infer<typeof RenewRunAuthorizationSchema>) => Promise<unknown>,
  complete: (args: string[], hooks?: { beforeRun?: (run: () => Promise<unknown>, executorLedger: string) => Promise<void>;
    revoke?: () => Promise<void>; losePush?: boolean; recoverAbsence?: (reconcile: () => Promise<unknown>) => Promise<void>;
    prePublish?: (input: { request: z.infer<typeof ExecutionRequestSchema>; artifacts: string; manifestFile: string; requestFile: string;
      deploymentReceipt?: string; baselineReadback?: (verb: string, ...args: string[]) => Promise<unknown>;
      readback: (env: NodeJS.ProcessEnv, verb: string, ...args: string[]) => Promise<unknown> }) => Promise<void>;
    verifyPublish?: (request: z.infer<typeof ExecutionRequestSchema>, sha: string) => Promise<void> }) => Promise<void>,
  issuerKey: ReturnType<typeof generateKeyPairSync>['privateKey'], cancelGoal: () => Promise<unknown>,
  closeUnadmitted?: (approvalId: string, planDigest: string, phase: () => Promise<unknown>,
    projectApproval: () => Promise<void>) => Promise<void>,
  authority?: { finding: 'A-02' | 'A-03' | 'A-05' | 'A-06'; control: ConnectionBroker; workerBroker: ConnectionBroker; worker: TenantContext; owner: TenantContext; grant: DirectGrant },
  reissue?: (request: z.infer<typeof ExecutionRequestSchema>, approvalId: string, planDigest: string, logicalRunId: string) => Promise<void>,
  renewalGateClosed: <T>(work: () => Promise<T>) => Promise<T> = work => work()) {
  const { privateKey: ownerKey } = ownerKeys;
  const result = await cli('prepare');
  const prepared = receipt.parse(result);
  const path = prepared.taskPath;
  const identity = requestIdentity.parse(result);
  assert.equal(identity.goalId, path.goalId);
  assert.equal(identity.logicalRunId, opaqueWorkflowId(workflowKey(config.environmentId, { scope: path.scope, goalId: path.goalId })));
  assert.equal(identity.legacyPilotRunId, config.dispatch!.runId);
  assert.equal(identity.createReceipt.path.goalId, path.goalId);
  const keys = [scopeKey(path.scope), path.goalId];
  if (mode === 'ready') {
    const { rows } = await query('SELECT digest,canonical_bytes FROM v2.plan_versions WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)',
      [...keys, path.planId]);
    assert.equal(rows.length, 1);
    const published = z.object({ digest, canonical_bytes: z.string() }).parse(rows[0]);
    assert.equal(published.digest, prepared.planDigest);
    assert.equal(sha256(published.canonical_bytes), prepared.planDigest);
    const plan = PlanVersionSchema.parse(JSON.parse(published.canonical_bytes));
    const task = plan.tasks[0]!;
    assert.deepEqual(task.path, path);
    assert.equal(task.commands.length, 1);
    assert.deepEqual(task.allowedPaths, [prepared.write.file]);

    await verifyPilotProofBytes(t, task.commands[0]!.argv, prepared.write.file, config.dispatch!.runId, prepared.planDigest);
  }
  const state = async () => (await query(`SELECT h.admission_open,h.workflow_phase,
    (SELECT count(*)::int FROM v2.approvals a WHERE (a.scope_id,a.goal_id)=(h.scope_id,h.goal_id)) AS approvals,
    (SELECT count(*)::int FROM v2.owner_run_requirements r WHERE (r.scope_id,r.goal_id)=(h.scope_id,h.goal_id)) AS runs,
    (SELECT count(*)::int FROM v2.scheduler_claims c WHERE (c.scope_id,c.goal_id)=(h.scope_id,h.goal_id)) AS claims
    FROM v2.goal_heads h WHERE (scope_id,goal_id)=($1,$2)`, keys)).rows[0];
  const cardSchema = z.object({ reviewId: z.uuid(), planDigest: digest, buttons: z.array(z.object({ kind: z.string() })) });
  const review = async () => cardSchema.parse(await cli('review', path.goalId));
  const signCard = (card: z.infer<typeof cardSchema>, run = false) => {
    const claims = { goalId: path.goalId, reviewId: card.reviewId, planDigest: card.planDigest,
      expiresAt: new Date(Date.now() + 120_000).toISOString(), ...(run && { action: 'run' }) };
    return [claims.goalId, claims.reviewId, claims.planDigest, claims.expiresAt,
      sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), ownerKey).toString('base64url')];
  };
  if (authority?.finding === 'A-03' || authority?.finding === 'A-06') {
    const relations = authority.finding === 'A-03'
      ? ['g5_logical_publish_effects', 'g5_publish_effect_deliveries', 'g5_publish_effect_dispatches']
      : ['g5_publish_absences', 'g5_publish_pull_successors', 'g5_publish_quarantines', 'g5_publish_adopted_receipts',
        'g5_publish_push_readbacks', 'g5_publish_pull_readbacks'];
    for (const relation of relations) {
      await assert.rejects(authority.control.run(authority.worker, { purpose: 'execution', action: 'read' }, async sql => {
        const { rows: [binding] } = await sql.query(`SELECT session_user AS login, current_user AS role,
          v2.setting('actor') AS actor, v2.selected_scope() AS scope`);
        assert.equal(binding?.login, authority.finding === 'A-03' ? 'g5_exec_app' : 'g5_control');
        assert.equal(binding?.role, authority.finding === 'A-03' ? 'g5_exec_app' : 'v2_app');
        assert.equal(binding?.actor, authority.worker.principal.subject.actorId);
        assert.equal(binding?.scope, keys[0]);
        t.diagnostic(JSON.stringify({ relation, ...binding }));
        await sql.query(`INSERT INTO v2.${relation} SELECT * FROM v2.${relation} WHERE false`);
      }), { code: '42501' });
    }
  }
  const queued = mode === 'queued' || mode === 'close-unadmitted';
  const release = queued ? await occupyPilotRoute(admin, config,
    PlanVersionSchema.parse((await query('SELECT body FROM v2.plan_versions WHERE (scope_id,goal_id)=($1,$2)', keys)).rows[0]?.body))
    : undefined;
  const card = await review();
  assert.equal(card.planDigest, prepared.planDigest);
  const eventSchema = z.object({ event: z.object({ sequence: revision, reference: z.object({ evidenceId: id }) }) });
  const approved = eventSchema.parse(await cli('approve', ...signCard(card)));
  const approvalId = approved.event.reference.evidenceId;
  assert.partialDeepStrictEqual(await state(), { approvals: 1, runs: queued ? 1 : 0, claims: 0, admission_open: false });
  const committed = ApprovalSchema.parse((await query('SELECT body FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)', keys)).rows[0]?.body);
  assert.partialDeepStrictEqual(committed, { approvalId, planDigest: prepared.planDigest, scopeEpoch: prepared.scopeEpoch });
  const requestId = 'pilot-admission-claim';
  const claim = () => cli('await-claim', path.goalId, prepared.planDigest, String(prepared.scopeEpoch), requestId);
  const runCard = () => cli('run-card', path.goalId, approvalId);
  let authorizedAt = approved.event.sequence;
  if (release) {
    const projectedSequence = async () => revision.parse((await query(`SELECT workflow_sequence::int
      FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, keys)).rows[0]?.workflow_sequence);
    const beforeProjection = await projectedSequence();
    t.diagnostic(`queued approval sequence=${authorizedAt}, workflow_sequence before run-card=${beforeProjection}`);
    assert.ok(beforeProjection < authorizedAt, 'queued approval must still be pending projection before run-card');
    const projectApproval = async () => {
      assert.deepEqual(await runCard(), {
        status: 'queued', reason: 'route_busy', approvalId, planDigest: prepared.planDigest,
      });
      assert.ok(await projectedSequence() >= authorizedAt, 'run-card must project the queued approval before returning');
      assert.deepEqual(await runCardWithoutRoute(path.goalId, approvalId), {
        status: 'blocked', reason: 'execution_readiness_blocked', approvalId, planDigest: prepared.planDigest,
      });
      assert.partialDeepStrictEqual(await state(), { approvals: 1, runs: 1, claims: 0, admission_open: false });
    };
    if (closeUnadmitted) {
      try { await closeUnadmitted(approvalId, prepared.planDigest, state, projectApproval); }
      finally { await release(); }
      return;
    }
    await projectApproval();
    await release();
    const { card: fresh } = z.object({
      status: z.literal('signature_required'), approvalId: z.literal(approvalId), card: cardSchema,
    }).parse(await runCard());
    assert.notEqual(fresh.reviewId, card.reviewId);
    assert.equal(fresh.planDigest, prepared.planDigest);
    assert.ok(fresh.buttons.some(button => button.kind === 'run'));
    assert.partialDeepStrictEqual(await state(), { approvals: 1, runs: 1, claims: 0, admission_open: false });
    await assert.rejects(claim, /BLOCKED ordered_admission_pending/u);
    await assert.rejects(cli('run', ...signCard(fresh)), /BLOCKED owner_approval_signature/u);
    const signed = signCard(fresh, true);
    authorizedAt = eventSchema.parse(await cli('run', ...signed)).event.sequence;
    assert.ok(authorizedAt > approved.event.sequence);
    await assert.rejects(cli('run', ...signed), /denied [a-f0-9]{64}|owner_review_unavailable_or_consumed/u);
    assert.deepEqual(await runCard(), { status: 'confirmed', approvalId });
    assert.partialDeepStrictEqual(await state(), { approvals: 1, runs: 1, claims: 0, admission_open: false });
  }
  const expire = async (refs: string[]) => {
    // Move expiry just past the historical decision without waiting for a short wall-clock lease.
    const until = new Date(Date.parse(committed.decidedAt) + 1).toISOString();
    const result = await query(`UPDATE v2.grants SET expires_at=$3::text::timestamptz,body=jsonb_set(body,'{expiresAt}',to_jsonb($3::text))
      WHERE scope_id=$1 AND grant_id=ANY($2::text[]) AND issued_at<=$4 AND clock_timestamp()>$3::text::timestamptz`,
    [keys[0], refs, until, committed.decidedAt]);
    assert.equal(result.rowCount, refs.length);
  };
  const expireNow = async (successorId: string) => {
    // Expire a minted successor at the current database time. Its column and signed body stay in step.
    const { rows: [clock] } = await query('SELECT clock_timestamp() AS now', []);
    const until = z.date().parse(clock?.now).toISOString();
    const result = await query(`UPDATE v2.grants SET expires_at=$3::text::timestamptz,body=jsonb_set(body,'{expiresAt}',to_jsonb($3::text))
      WHERE scope_id=$1 AND grant_id=$2 AND issued_at<$3::text::timestamptz`, [keys[0], successorId, until]);
    assert.equal(result.rowCount, 1);
  };
  const submit = async (claims: z.infer<typeof RenewRunAuthorizationSchema>, key = ownerKey) => {
    const proof = { claims, signature: sign(null, runRenewalBytes(claims), key).toString('base64url') };
    const proofFile = join(dirname(modelTrace), canonicalDigest(proof) + '.json');
    await writeFile(proofFile, JSON.stringify(proof), { mode: 0o600 });
    return cli('renew', path.goalId, proofFile);
  };
  if (mode === 'renewal-admission') {
    await expire([grantId]);
    await assert.rejects(claim, /BLOCKED workflow_fenced/u);
    const { rows: [row] } = await query(`SELECT g.body AS grant,p.body AS plan,h.recovery_generation::int,
      h.workflow_block->>'reason' AS reason,gate.watermark::int,clock_timestamp() AS now
      FROM v2.goal_heads h JOIN v2.plan_versions p USING(scope_id,goal_id,plan_id)
      JOIN v2.grants g USING(scope_id) CROSS JOIN v2.recovery_gate gate
      WHERE (h.scope_id,h.goal_id,g.grant_id)=($1,$2,$3) AND gate.singleton`, [...keys, grantId]);
    assert.equal(row?.reason, 'GOAL_AUTHORIZATION_EXPIRED');
    const grant = GrantSchema.parse(row?.grant);
    const plan = PlanVersionSchema.parse(row?.plan);
    const now = z.date().parse(row?.now).toISOString();
    const claims = RenewRunAuthorizationSchema.parse({ version: 1, environmentId: config.environmentId,
      scopeId: keys[0], logicalRunId: identity.logicalRunId, requestRevision: 1, planDigest: prepared.planDigest, approvalId,
      predecessorGrantRef: committed.authorization, successorGrantRef: { grantId: 'stranded-grant', revision: 1, revokeEpoch: 0 },
      grantee: grant.grantee, capabilityDigest: canonicalDigest(grant.capability), resourceDigest: canonicalDigest(grant.capability.resource),
      allowedActionsDigest: canonicalDigest(plan.tasks.map(task => task.allowedActions)), budgetLimitRef: plan.budgetPolicyDigest,
      policyVersion: grant.policyVersion, scopeEpoch: prepared.scopeEpoch, denyWatermark: row?.watermark,
      expectedGeneration: row?.recovery_generation, notBefore: now, expiresAt: new Date(Date.parse(now) + 1_200_000).toISOString(),
      nonce: 'fenced-nonce', commandId: 'fenced-renewal' });
    await assert.rejects(submit(claims), /BLOCKED renewal_admission/u);
    assert.deepEqual((await query(`SELECT
      (SELECT count(*)::int FROM v2.run_renewals WHERE scope_id=$1) AS renewals,
      (SELECT count(*)::int FROM v2.grants WHERE scope_id=$1 AND grant_id=$3) AS successors,
      (SELECT count(*)::int FROM v2.grant_epochs WHERE scope_id=$1 AND grant_id=$3) AS successor_epochs,
      (SELECT count(*)::int FROM v2.inbox WHERE (scope_id,goal_id,command_id)=($1,$2,$4)) AS inbox,
      (SELECT count(*)::int FROM v2.outbox WHERE (scope_id,goal_id,command_id)=($1,$2,$4)) AS outbox,
      (SELECT count(*)::int FROM v2.audit WHERE (scope_id,goal_id,command_id)=($1,$2,$4)) AS audit`,
    [...keys, claims.successorGrantRef.grantId, claims.commandId])).rows,
    [{ renewals: 0, successors: 0, successor_epochs: 0, inbox: 0, outbox: 0, audit: 0 }]);
    assert.partialDeepStrictEqual(await state(), { approvals: 1, claims: 0, admission_open: false });
    return;
  }
  if (mode === 'revoked' || mode === 'fenced') {
    if (mode === 'revoked') {
      await query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2', [keys[0], grantId]);
      await assert.rejects(claim, /BLOCKED workflow_fenced/u);
      const { rows: [head] } = await query(`SELECT workflow_fenced, workflow_block->>'reason' AS reason
        FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, keys);
      assert.deepEqual(head, { workflow_fenced: true, reason: 'GOAL_AUTHORITY_REVOKED' });
    } else {
      await query('UPDATE v2.goal_heads SET workflow_fenced=true WHERE (scope_id,goal_id)=($1,$2)', keys);
      await assert.rejects(claim, /BLOCKED workflow_fenced/u);
    }
    assert.partialDeepStrictEqual(await state(), { approvals: 1, claims: 0, admission_open: false });
    t.diagnostic(`approve → ${mode} → 0 claims`);
    return;
  }
  const expected = { path, planDigest: prepared.planDigest, scopeEpoch: prepared.scopeEpoch, approvalId, requestId, admitted: true };
  if (mode === 'ready') {
    assert.deepEqual(await runCard(), { status: 'not_required', approvalId });
    // Let ordered admission open while the scheduler cannot take its turn.
    let pending: Promise<unknown> | undefined;
    const releaseLateClaim = await occupyPilotRoute(admin, config,
      PlanVersionSchema.parse((await query('SELECT body FROM v2.plan_versions WHERE (scope_id,goal_id)=($1,$2)', keys)).rows[0]?.body),
      async tx => {
        await tx.query('INSERT INTO v2.scheduler_turns(scope_id) VALUES ($1) ON CONFLICT DO NOTHING', [keys[0]]);
        await tx.query('SELECT 1 FROM v2.scheduler_turns WHERE scope_id=$1 FOR UPDATE', [keys[0]]);
        const started = claim();
        pending = started;
        await waitForCondition(t.signal, async () => {
          const { rows: [head] } = await tx.query(`SELECT admission_open AND workflow_sequence=sequence AS ready
            FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, keys);
          return head?.ready === true;
        }, 100, started.then(() => assert.fail('claim finished while the scheduler turn was locked')));
      });
    assert.ok(pending);
    await assert.rejects(pending, /BLOCKED scheduler_claim/u);
    assert.partialDeepStrictEqual(await state(), { admission_open: true, claims: 0 });
    await releaseLateClaim();
  }
  assert.deepEqual(await claim(), expected);
  assert.deepEqual(await claim(), expected);
  assert.partialDeepStrictEqual(await state(), { workflow_phase: 'executing', admission_open: true, claims: 1 });
  const admission = (await query(`SELECT sequence::int FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)
    AND workflow_control->>'kind'='admitted' AND workflow_control->>'approvalId'=$3`, [...keys, approvalId])).rows;
  assert.equal(admission.length, 1);
  assert.ok(revision.parse(admission[0]?.sequence) > authorizedAt);
  assert.deepEqual((await query(`SELECT task_id,approval_id,plan_digest,scope_epoch::int,request_id FROM v2.scheduler_claims
    WHERE (scope_id,goal_id)=($1,$2)`, keys)).rows,
  [{ task_id: path.taskId, approval_id: approvalId, plan_digest: prepared.planDigest,
    scope_epoch: prepared.scopeEpoch, request_id: requestId }]);
  if (mode === 'terminal-abandon' || mode === 'terminal-cancel') {
    const args = [path.goalId, prepared.planDigest, String(prepared.scopeEpoch)];
    assert.deepEqual(await cli('finalize', ...args), { status: 'reconciliation_required' });
    const reason = 'Owner ended the pilot before workload launch.';
    const expected = mode === 'terminal-cancel' ? 'cancelled' : 'abandoned';
    let lateResume: Promise<unknown> | undefined;
    if (mode === 'terminal-cancel') {
      const checkpoint = z.object({ digest }).parse(await cli('resume-checkpoint', path.goalId));
      const { rows: [head] } = await query('SELECT recovery_generation::int FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', keys);
      await cancelGoal();
      lateResume = cli('resume-claim', ...args, requestId, checkpoint.digest, String(head?.recovery_generation), 'late-resume');
    }
    if (authority?.finding === 'A-05') {
      await assert.rejects(authority.control.run(authority.owner, { purpose: 'execution', action: 'read' }, async sql => {
        const { rows: [binding] } = await sql.query(`SELECT session_user AS login,current_user AS role,v2.setting('actor') AS actor`);
        assert.deepEqual(binding, { login: 'g5_control', role: 'v2_app', actor: authority.owner.principal.subject.actorId });
        t.diagnostic(JSON.stringify(binding));
        await sql.query(`INSERT INTO v2.g5_abandon_decisions (scope_id,goal_id,command_id,reason_digest,reason)
          VALUES ($1,$2,$3,$4,$5)`, [...keys, identity.createReceipt.commandId, canonicalDigest(reason), reason]);
      }), { code: '42501' });
      const { grantId, revision, revokeEpoch } = authority.grant;
      const record = (sql: Sql, commandId: string, reasonDigest: string) =>
        sql.query('SELECT v2.record_g5_abandon($1,$2,$3,$4,$5,$6,$7,$8)',
          [...keys, commandId, reason, reasonDigest, grantId, revision, revokeEpoch]);
      const asOwner = (write: (sql: Sql) => Promise<unknown>) =>
        authority.control.run(authority.owner, { purpose: 'execution', action: 'read' }, write);
      await assert.rejects(asOwner(sql => record(sql, identity.createReceipt.commandId, canonicalDigest(reason))),
        { code: '23514', message: 'g5_abandon_command_mismatch' });
      await assert.rejects(asOwner(sql => record(sql, 'wrong-abandon-reason', canonicalDigest('Different reason'))),
        { code: '42501' });
      await assert.rejects(asOwner(async sql => {
        await record(sql, 'abandon-rollback', canonicalDigest(reason));
        throw new Error('abandon transaction interrupted');
      }), { message: 'abandon transaction interrupted' });
      assert.equal((await query('SELECT 1 FROM v2.g5_abandon_decisions WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount, 0);
    }
    const finish = () => mode === 'terminal-cancel' ? cli('finalize', ...args) : cli('abandon', ...args, reason);
    // A publish quarantine recorded before any delivery blocks cancel and abandon.
    const disposition = () => query(`SELECT c.disposition, h.workflow_phase,
      (SELECT count(*)::int FROM v2.delivery_attempts d WHERE (d.scope_id,d.goal_id)=(c.scope_id,c.goal_id)) AS deliveries,
      (SELECT count(*)::int FROM v2.g5_abandon_decisions a WHERE (a.scope_id,a.goal_id)=(c.scope_id,c.goal_id)) AS decisions
      FROM v2.scheduler_claims c JOIN v2.goal_heads h USING (scope_id,goal_id)
      WHERE (c.scope_id,c.goal_id,c.request_id)=($1,$2,$3)`, [...keys, requestId]);
    const quarantine = [...keys, path.taskId, 'fixture-publish-conflict'];
    await query(`INSERT INTO v2.g5_publish_quarantines (scope_id,goal_id,task_id,action_id,evidence_digest)
      VALUES ($1,$2,$3,$4,$5)`, [...quarantine, canonicalDigest(quarantine)]);
    assert.deepEqual(await finish(), { status: 'reconciliation_required' });
    assert.deepEqual((await disposition()).rows, [{ disposition: 'active',
      workflow_phase: mode === 'terminal-cancel' ? 'cancelling' : 'executing', deliveries: 0, decisions: 0 }]);
    // Only the Owner's resolution reopens the terminal path. The quarantine row itself is never removed.
    const evidence = canonicalDigest(quarantine);
    const open = [{ taskId: path.taskId, actionId: 'fixture-publish-conflict', evidenceDigest: evidence, status: 'open' }];
    const openQuarantines = async () => z.object({ open: z.array(z.unknown()) }).parse(await cli('quarantines', ...args)).open;
    assert.deepEqual(await openQuarantines(), open);
    const resolutions = () => query(`SELECT disposition,command_id,reason,readback_digest,receipt_digest
      FROM v2.g5_publish_quarantine_resolutions WHERE (scope_id,goal_id)=($1,$2)`, keys);
    // No attempt published this effect, so no readback can match it.
    await assert.rejects(cli('quarantine-adopt', ...args, evidence, 'fixture-adopt', 'Adopt the remote branch.', requestId),
      /BLOCKED quarantine_adopt_unproven/u);
    assert.deepEqual((await resolutions()).rows, []);
    if (authority?.finding === 'A-02') {
      const { control, owner } = authority;
      const { actorId, principalId } = owner.principal.subject;
      await assert.rejects(control.run(owner, { purpose: 'execution', action: 'read' }, async sql => {
        const binding = await sql.query(`SELECT session_user AS login,current_user AS role,v2.setting('actor') AS actor`);
        t.diagnostic(JSON.stringify(binding.rows[0]));
        assert.deepEqual(binding.rows[0], { login: 'g5_control', role: 'v2_app', actor: actorId });
        const { grant } = authority;
        await sql.query(`INSERT INTO v2.g5_publish_quarantine_resolutions
          (scope_id,goal_id,task_id,action_id,evidence_digest,disposition,command_id,reason_digest,reason,
            readback_digest,receipt_digest,actor_id,principal_id,grant_id,grant_revision,grant_epoch)
          VALUES ($1,$2,$3,$4,$5,'adopt','fixture-unproven',$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
        [...quarantine, evidence, canonicalDigest(reason), reason, hash, hash, actorId, principalId,
          grant.grantId, grant.revision, grant.revokeEpoch]);
      }), { code: '42501' });
    }
    const rejection = 'The remote branch is not from this pilot.';
    const reject = (commandId = 'fixture-reject') => cli('quarantine-reject', ...args, evidence, commandId, rejection);
    const [rejected, concurrent] = await Promise.all([reject(), reject()]);
    assert.partialDeepStrictEqual(rejected, { status: 'rejected', taskId: path.taskId, actionId: 'fixture-publish-conflict',
      evidenceDigest: evidence, commandId: 'fixture-reject', reasonDigest: canonicalDigest(rejection) });
    assert.deepEqual(concurrent, rejected);
    assert.deepEqual(await reject(), rejected);
    await assert.rejects(reject('fixture-reject-again'), /BLOCKED quarantine_resolution_conflict/u);
    await assert.rejects(cli('quarantine-adopt', ...args, evidence, 'adopt-after-reject', reason, requestId),
      /BLOCKED quarantine_resolution_conflict/u);
    assert.deepEqual((await resolutions()).rows, [{ disposition: 'reject', command_id: 'fixture-reject', reason: rejection,
      readback_digest: null, receipt_digest: null }]);
    assert.deepEqual(await openQuarantines(), []);
    assert.equal((await query(`SELECT 1 FROM v2.g5_publish_quarantines
      WHERE (scope_id,goal_id,task_id,action_id)=($1,$2,$3,$4)`, quarantine)).rowCount, 1);
    assert.deepEqual((await disposition()).rows, [{ disposition: 'active',
      workflow_phase: mode === 'terminal-cancel' ? 'cancelling' : 'executing', deliveries: 0, decisions: 0 }]);
    if (mode === 'terminal-abandon') {
      // No attempt runs in this case, so the publish rows are fixture rows written without their foreign keys.
      const fixture = (work: (sql: Sql) => Promise<unknown>) => withConnection(admin, connection => transaction(connection, async sql => {
        await sql.query('SET LOCAL session_replication_role = replica');
        await work(sql);
      }));
      const { rows: [claimed] } = await query('SELECT plan_id FROM v2.scheduler_claims WHERE (scope_id,goal_id,request_id)=($1,$2,$3)',
        [...keys, requestId]);
      const delivery = [...keys, claimed?.plan_id, path.taskId, 'fixture-run', 'fixture-publish-conflict', 'fixture-attempt'];
      await fixture(sql => sql.query(`INSERT INTO v2.delivery_attempts
        (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,body,lease_id,lease_epoch,g5_publish_fenced)
        VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,'fixture-lease',1,true)`,
      [...delivery, { version: 1, kind: 'g5_publish', intent: canonicalDigest(delivery), sha: 'a'.repeat(40) }]));
      // The earlier rejection names other evidence. It cannot settle a delivery that has no receipt.
      assert.deepEqual(await finish(), { status: 'reconciliation_required' });

      const later = canonicalDigest({ delivery, conflict: 'later' });
      const adoptedReceipt = canonicalDigest({ delivery, receipt: 'adopted' });
      const { subject } = config.identities.owner;
      await fixture(async sql => {
        await sql.query(`INSERT INTO v2.g5_publish_quarantines (scope_id,goal_id,task_id,action_id,evidence_digest)
          VALUES ($1,$2,$3,$4,$5)`, [...quarantine, later]);
        await sql.query(`INSERT INTO v2.effect_receipts
          (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_id,evidence_revision,evidence_digest)
          VALUES ($1,$2,$3,$4,$5,$6,$7,1,'quarantined',$7,1,$8)`, [...delivery, later]);
        await sql.query(`INSERT INTO v2.g5_publish_quarantine_resolutions
          (scope_id,goal_id,task_id,action_id,evidence_digest,disposition,command_id,reason_digest,reason,
           readback_digest,receipt_digest,actor_id,principal_id,grant_id,grant_revision,grant_epoch)
          VALUES ($1,$2,$3,$4,$5,'adopt','fixture-adopt-later',$6,'fixture adoption',$7,$7,$8,$9,'fixture-grant',1,0)`,
        [...quarantine, later, canonicalDigest('fixture adoption'), adoptedReceipt, subject.actorId, subject.principalId]);
      });
      // Both quarantines are closed. The first rejection must not hide the adoption that is still unconfirmed.
      assert.deepEqual(await openQuarantines(), [{ ...open[0], evidenceDigest: later, status: 'adopted' }]);
      assert.deepEqual(await finish(), { status: 'reconciliation_required' });
      assert.deepEqual((await disposition()).rows, [{ disposition: 'active', workflow_phase: 'executing', deliveries: 1, decisions: 0 }]);
      // Reconciliation cannot confirm this fixture adoption. The Owner withdraws it with the real command.
      const withdrawal = 'The adopted pull request cannot be confirmed.';
      const withdraw = () => cli('quarantine-reject', ...args, later, 'fixture-withdraw', withdrawal);
      const withdrawn = await withdraw();
      assert.partialDeepStrictEqual(withdrawn, { status: 'rejected', evidenceDigest: later, commandId: 'fixture-withdraw',
        withdrawnAdoption: 'fixture-adopt-later' });
      assert.deepEqual(await withdraw(), withdrawn);
      assert.deepEqual(await openQuarantines(), []);
      assert.equal((await resolutions()).rowCount, 3);
    }
    const [terminal, replay] = await Promise.all([finish(), finish()]);
    assert.partialDeepStrictEqual(terminal, { status: expected });
    assert.deepEqual(replay, terminal);
    assert.deepEqual(await finish(), terminal);
    if (lateResume) assert.deepEqual(await lateResume, { status: 'terminal' });
    const { rows: phases } = await query(`SELECT phase FROM v2.workflow_steps WHERE (scope_id,goal_id)=($1,$2)
      AND phase IN ('cancelling','cancelled','abandoned','completed') ORDER BY sequence`, keys);
    assert.deepEqual(phases, mode === 'terminal-cancel' ? [{ phase: 'cancelling' }, { phase: 'cancelled' }] : [{ phase: 'abandoned' }]);
    assert.deepEqual((await query('SELECT reason,reason_digest FROM v2.g5_abandon_decisions WHERE (scope_id,goal_id)=($1,$2)', keys)).rows,
      mode === 'terminal-abandon' ? [{ reason, reason_digest: canonicalDigest(reason) }] : []);
    assert.deepEqual((await query('SELECT disposition FROM v2.scheduler_claims WHERE (scope_id,goal_id,request_id)=($1,$2,$3)',
      [...keys, requestId])).rows, [{ disposition: 'abandoned' }]);
    assert.equal((await query('SELECT 1 FROM v2.executions WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount, 0);
    assert.equal((await query('SELECT 1 FROM v2.scheduler_claim_successions WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount, 0);
    return;
  }
  if (usesD1Recovery(mode)) {
    const args = [path.goalId, prepared.planDigest, String(prepared.scopeEpoch), requestId];
    const ledgerPath = config.dispatch!.attempt!.ledgerPath;
    if (mode === 'same-deployment-reissue') {
      assert.ok(reissue);
      await complete(args, { async prePublish({ request }) {
        await prepareD1RecoveryLedger(ledgerPath, 'd1-missing-ledger');
        await reissue(request, approvalId, prepared.planDigest, identity.logicalRunId);
      } });
      return;
    }
    if (mode !== 'd1-missing-ledger' && !usesD1Legacy(mode)) withPublishLedgerWrite(ledgerPath, () => seedEmptyPublishLedger(ledgerPath));
    const count = async (relation: string) => (await query(
      `SELECT 1 FROM v2.${relation} WHERE (scope_id,goal_id)=($1,$2)`, keys)).rowCount;
    const modelCalls = await readFile(modelTrace, 'utf8');
    assert.deepEqual(modelCalls.trim().split('\n').toSorted(), ['critic', 'critic', 'critic', 'critic', 'planner']);
    const approvals = await count('approvals');
    const plans = await count('plan_versions');
    let predecessor: z.infer<typeof ExecutionRequestSchema> | undefined;
    let acceptedProof: { path: string; observation: string; proofDigest: string } | undefined;
    let temporalRunId: string | undefined;
    const describeRun = async () => {
      const connection = await Connection.connect({ address: config.temporal.frontendAddress });
      try { return await new Client({ connection, namespace: config.dispatch!.namespace }).workflow.getHandle(identity.logicalRunId).describe(); }
      finally { await connection.close(); }
    };
    const d1Successor = admittedSuccessorSchema.extend({ leaseEpoch: revision });
    let successor: z.infer<typeof d1Successor> | undefined;
    await complete(args, { async prePublish({ request, artifacts, manifestFile, requestFile, deploymentReceipt, baselineReadback, readback }) {
      predecessor = request;
      assert.ok(request.write);
      const { rows: [stopped] } = await query(`SELECT c.disposition,c.verified_stop_digest,l.state
        FROM v2.scheduler_claims c JOIN v2.leases l USING (scope_id,lease_id)
        WHERE (c.scope_id,c.goal_id,c.request_id)=($1,$2,$3)`, [...keys, requestId]);
      assert.partialDeepStrictEqual(stopped, { disposition: 'leased', state: 'released' });
      digest.parse(stopped?.verified_stop_digest);
      if (!usesD1Legacy(mode)) await prepareD1RecoveryLedger(ledgerPath, mode);
      const denies = async () => {
        assert.equal(await count('scheduler_claim_successions'), 0);
        assert.equal(await count('g5_publish_absences'), 0);
      };
      await denies();
      const checkpoint = async () => {
        const saved = z.object({ digest, manifest: z.object({ logicalRunId: id, requestRevision: revision,
          planDigest: digest, approvalId: id, claimRequestId: id }), projection: z.object({ resumeDisposition: z.literal('reconcile_required') })
        }).parse(await cli('resume-checkpoint', path.goalId));
        const { rows: [head] } = await query('SELECT recovery_generation::int FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', keys);
        assert.deepEqual(saved.manifest, { logicalRunId: identity.logicalRunId, requestRevision: 1,
          planDigest: prepared.planDigest, approvalId, claimRequestId: requestId });
        return [saved.digest, String(revision.parse(head?.recovery_generation))] as const;
      };
      const saved = await checkpoint();
      let proofArgs: string[] = [];
      const resume = (command: string, env: NodeJS.ProcessEnv = {}) => readback(env, 'resume-claim', ...args, ...saved, command, ...proofArgs);
      if (usesD1Legacy(mode)) {
        temporalRunId = (await describeRun()).runId;
        assert.ok(baselineReadback, '13dc107 baseline is required');
        await assert.rejects(baselineReadback('reconcile', ...args), /BLOCKED publish_absence_unproven/u);
        assert.deepEqual(await baselineReadback('resume-claim', ...args, ...saved, 'q544-baseline'), { status: 'reconcile_required' });
        await denies();
        t.diagnostic('13dc107: reconcile_required, zero absences and successions for predecessor ' + requestId);
        await assert.rejects(readback({}, 'reconcile', ...args), /BLOCKED publish_absence_unproven/u);
        assert.deepEqual(await resume('q544-no-proof'), { status: 'reconcile_required' });
        await denies();
        const { inventoryRoot } = config.dispatch!.attempt!;
        const records = await Promise.all((await readdir(inventoryRoot)).filter(name => name.endsWith('.json'))
          .map(async name => {
            const file = join(inventoryRoot, name);
            return { file, record: InventoryRecordSchema.parse(await readJson(file)) };
          }));
        const original = records.find(({ record }) => record.attemptId === request.attemptId);
        assert.ok(original);
        assert.equal(Object.hasOwn(original.record, 'publishStateDigest'), false);
        assert.equal((await query('SELECT 1 FROM v2.deployment_transition_receipts WHERE environment_id=$1',
          [config.environmentId])).rowCount, 0);
        const manifest = G5ManifestSchema.parse(await readJson(manifestFile));
        const name = (await readdir(artifacts)).find(name => name.endsWith('.denied.json'));
        assert.ok(name);
        const denial = join(artifacts, name);
        const denialBytes = await readFile(denial);
        const state = dirname(ledgerPath);
        const proofFile = join(state, 'owner-legacy-proof.json');
        proofArgs = ['--legacy-proof', proofFile];
        const inputs = { environmentId: config.environmentId, policyDigest: config.policyDigest,
          logicalRunId: identity.logicalRunId, checkpointDigest: saved[0], generation: Number(saved[1]),
          verifiedStopDigest: digest.parse(stopped?.verified_stop_digest),
          stateDigest: digest.parse(capturePublishStateDigest(ledgerPath)), inventory: original.record, denial: JSON.parse(denialBytes.toString()) as unknown };
        const valid = legacyAbsenceProof(manifest, inputs, ownerKeys);
        const save = (proof: unknown) => writeFile(proofFile, JSON.stringify(proof), { mode: 0o600 });
        for (const invalid of [legacyAbsenceProof(manifest, inputs, generateKeyPairSync('ed25519')),
          ...[{ releaseSha: 'a'.repeat(40) }, { attemptId: canonicalDigest('different attempt') }, { generation: inputs.generation + 1 }]
            .map(overrides => legacyAbsenceProof(manifest, inputs, ownerKeys, overrides))]) {
          await save(invalid);
          assert.deepEqual(await resume('q544-invalid-proof'), { status: 'reconcile_required' });
          await denies();
        }
        await save(valid);
        const blocked = async (label: string, env?: NodeJS.ProcessEnv) => {
          assert.deepEqual(await resume('q544-' + label, env), { status: 'reconcile_required' }, label);
          await denies();
          assert.ok(!(await readdir(state)).some(name => name.startsWith('.legacy-publish-absence-')), label);
        };
        assert.ok(deploymentReceipt);
        await rename(deploymentReceipt, deploymentReceipt + '.offline');
        try { await blocked('missing-original-deployment-receipt'); }
        finally { await rename(deploymentReceipt + '.offline', deploymentReceipt); }
        const [manifestBytes, requestBytes] = await Promise.all([readFile(manifestFile), readFile(requestFile)]);
        try {
          for (const patch of [{ sessionId: 'other-session' }, { leaseEpoch: request.leaseEpoch + 1 }]) {
            const altered = { ...request, ...patch };
            await writeFile(requestFile, JSON.stringify(altered));
            await writeFile(manifestFile, JSON.stringify({ ...manifest, request: altered }));
            await blocked('altered-request');
          }
        } finally {
          await writeFile(requestFile, requestBytes);
          await writeFile(manifestFile, manifestBytes);
        }
        try {
          await writeFile(denial, JSON.stringify({ ...z.object({}).passthrough().parse(inputs.denial), reason: 'execution_failed' }));
          await blocked('altered-denial');
        } finally { await writeFile(denial, denialBytes); }
        for (const entry of ['publish.sqlite-wal', '.publish-ledger.lock']) {
          const sidecar = join(state, entry);
          await symlink(original.file, sidecar);
          try { await blocked('sidecar'); }
          finally { await rm(sidecar); }
        }
        await rename(original.file, original.file + '.original');
        try {
          await symlink(original.file + '.original', original.file);
          await blocked('inventory-symlink');
        } finally { await rename(original.file + '.original', original.file); }

        await legacyEffectDenials(admin, query, manifest, identity.logicalRunId, blocked);
        await blocked('readback-offline', { G5_TEST_D1_READBACK: 'offline' });
        await blocked('closed-pr', { G5_TEST_D1_READBACK: 'closed-pull' });
        assert.equal(await count('g5_publish_quarantines'), 1);
        await query('DELETE FROM v2.g5_publish_quarantines WHERE (scope_id,goal_id)=($1,$2)', keys);

        const root = committed.authorization.grantId;
        const { rows: [grant] } = await query('SELECT expires_at,body FROM v2.grants WHERE (scope_id,grant_id)=($1,$2)', [keys[0], root]);
        assert.ok(grant);
        try {
          await expire([root]);
          await assert.rejects(resume('q544-expired-grant'), /BLOCKED approve\/owner-review/u);
          await denies();
        } finally {
          await query('UPDATE v2.grants SET expires_at=$3,body=$4 WHERE (scope_id,grant_id)=($1,$2)',
            [keys[0], root, grant.expires_at, grant.body]);
        }
      }
      if (mode === 'd1-legacy-renewed') {
        // #587 RB9: CP2 was taken before the run authorization lapsed. All three tips expire, the Owner renews each
        // through the CLI (projected by the Goal workflow), and the zero-absence legacy-proof resume below then uses
        // the OLD tuple: the same checkpoint digest and generation, with no new checkpoint.
        const roots = [committed.authorization, ...prepared.builderGrants];
        assert.equal(roots.length, 3);
        await expire(roots.map(root => root.grantId));
        const probe = async () => z.object({ probe: z.literal('resume-classification'), status: z.string(), reasons: z.array(z.string()),
          checkpoint: z.string().nullable(), renewalSteps: z.number() }).passthrough()
          .parse(await probeOutput(cli('resume-probe', ...args, ...saved, 'd1-resume-a')));
        const expired = await probe();
        assert.deepEqual({ status: expired.status, checkpoint: expired.checkpoint, reasons: expired.reasons.toSorted() },
          { status: 'needs_renew', checkpoint: 'exact', reasons: ['renewal_expired:agent', 'renewal_expired:approval', 'renewal_expired:repository'] });
        await assert.rejects(resume('d1-resume-expired'), /BLOCKED (approve\/owner-review|dispatch\/repository|use\/agent)/u);
        await denies();
        for (const kind of ['approval', 'repository', 'agent'] as const) {
          const { claims } = z.strictObject({ claims: RenewRunAuthorizationSchema, signingBytesBase64: z.base64() })
            .parse(await cli('renew-export', path.goalId, kind, 'd1-successor-' + kind, 'd1-renew-' + kind, 'd1-nonce-' + kind, '1200'));
          assert.partialDeepStrictEqual(claims, { planDigest: prepared.planDigest, approvalId, logicalRunId: identity.logicalRunId });
          await submit(claims);
        }
        assert.equal((await query('SELECT 1 FROM v2.run_renewals WHERE scope_id=$1', [keys[0]])).rowCount, 3);
        assert.partialDeepStrictEqual(await probe(), { status: 'ready', reasons: [], checkpoint: 'renewed', renewalSteps: 3 });
        await denies();
      }
      if (mode === 'd1-empty-ledger') {
        const movedLedger = ledgerPath + '.offline';
        await rename(ledgerPath, movedLedger);
        try {
          assert.deepEqual(await resume('resume-missing-original-ledger'), { status: 'reconcile_required' });
          await denies();
        } finally { await rename(movedLedger, ledgerPath); }

        const name = (await readdir(artifacts)).find(name => name.endsWith('.denied.json'));
        assert.ok(name);
        const denial = join(artifacts, name);
        const original = await readFile(denial);
        const inventoryRoot = config.dispatch!.attempt!.inventoryRoot;
        const [recordName] = (await readdir(inventoryRoot)).filter(name => name.endsWith('.json'));
        assert.ok(recordName);
        const recordPath = join(inventoryRoot, recordName);
        const recordBytes = await readFile(recordPath);
        const { publishStateDigest, ...withoutDigest } = InventoryRecordSchema.parse(JSON.parse(recordBytes.toString()));
        assert.ok(publishStateDigest);
        const proofFile = join(dirname(ledgerPath), 'modern-denial-proof.json');
        const modernManifest = G5ManifestSchema.parse(await readJson(manifestFile));
        await writeFile(proofFile, JSON.stringify(legacyAbsenceProof(modernManifest, {
          environmentId: config.environmentId, policyDigest: config.policyDigest, logicalRunId: identity.logicalRunId,
          checkpointDigest: saved[0], generation: Number(saved[1]), verifiedStopDigest: digest.parse(stopped?.verified_stop_digest),
          stateDigest: publishStateDigest, inventory: withoutDigest, denial: JSON.parse(original.toString()),
        }, ownerKeys)), { mode: 0o600 });
        try {
          await writeFile(recordPath, JSON.stringify(withoutDigest));
          proofArgs = ['--legacy-proof', proofFile];
          assert.deepEqual(await resume('resume-modern-digest-removed'), { status: 'reconcile_required' });
          await denies();
        } finally {
          proofArgs = [];
          await writeFile(recordPath, recordBytes);
        }
        const body = z.object({ reason: z.literal('publish_diff_denied') }).passthrough().parse(JSON.parse(original.toString()));
        try {
          for (const tampered of [{ ...body, publishObservation: 'no_dispatch' }, { ...body, bindingDigest: canonicalDigest('other binding') }]) {
            await writeFile(denial, JSON.stringify(tampered));
            assert.deepEqual(await resume('resume-tampered-denial'), { status: 'reconcile_required' });
            await denies();
          }
        } finally { await writeFile(denial, original); }

        const [manifestBytes, requestBytes] = await Promise.all([readFile(manifestFile), readFile(requestFile)]);
        const manifest = G5ManifestSchema.parse(JSON.parse(manifestBytes.toString()));
        try {
          for (const patch of [{ attemptId: canonicalDigest('another attempt') }, { sessionId: 'another-session' },
            { leaseEpoch: request.leaseEpoch + 1 }]) {
            const altered = { ...request, ...patch };
            await writeFile(requestFile, JSON.stringify(altered));
            await writeFile(manifestFile, JSON.stringify({ ...manifest, request: altered }));
            assert.deepEqual(await resume('resume-tampered-manifest'), { status: 'reconcile_required' });
            await denies();
          }
        } finally {
          await writeFile(requestFile, requestBytes);
          await writeFile(manifestFile, manifestBytes);
        }

        const action = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: request.write.key });
        const effect = [...keys, request.path.planId, request.path.taskId, request.path.executionRunId, action];
        await query(`INSERT INTO v2.action_intents (scope_id,goal_id,plan_id,task_id,run_id,action_id,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...effect, { version: 1, kind: 'g5_publish',
          path: request.path, logicalActionId: action, state: 'recorded' }]);
        try {
          assert.deepEqual(await resume('resume-with-effect'), { status: 'reconcile_required' });
          await denies();
        } finally { await query(`DELETE FROM v2.action_intents WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id)=($1,$2,$3,$4,$5,$6)`, effect); }

        assert.deepEqual(await resume('resume-offline', { G5_TEST_D1_READBACK: 'offline' }), { status: 'reconcile_required' });
        await denies();
        assert.deepEqual(await resume('resume-closed-pr', { G5_TEST_D1_READBACK: 'closed-pull' }), { status: 'reconcile_required' });
        await denies();
        assert.equal(await count('g5_publish_quarantines'), 1);
        await query('DELETE FROM v2.g5_publish_quarantines WHERE (scope_id,goal_id,action_id)=($1,$2,$3)', [...keys, action]);

        const roots = [committed.authorization, ...prepared.builderGrants];
        assert.equal(roots.length, 3);
        for (const [index, root] of roots.entries()) {
          const { rows: [original] } = await query(`SELECT expires_at, body->>'expiresAt' AS expiry
            FROM v2.grants WHERE (scope_id,grant_id)=($1,$2)`, [keys[0], root.grantId]);
          assert.ok(original);
          try {
            await expire([root.grantId]);
            await assert.rejects(resume('resume-expired-root-' + index), /BLOCKED (approve\/owner-review|dispatch\/repository|use\/agent)/u);
            assert.equal(await count('scheduler_claim_successions'), 0);
          } finally {
            await query(`UPDATE v2.grants SET expires_at=$3,body=jsonb_set(body,'{expiresAt}',to_jsonb($4::text))
              WHERE (scope_id,grant_id)=($1,$2)`, [keys[0], root.grantId, original.expires_at, original.expiry]);
          }

        }
      }
      if (mode === 'd1-revoked-root') {
        await cli('revoke', path.goalId, prepared.repositoryId);
        await assert.rejects(resume('resume-revoked-root'), /BLOCKED dispatch\/repository/u);
        assert.equal(await count('scheduler_claim_successions'), 0);
        assert.equal(await count('g5_publish_effect_dispatches'), 0);
        return;
      }
      // The same pre-reconcile digest is passed directly to both callers.
      // #587: concurrent callers of one tuple share its command ID; a lost ACK replays with that ID; another ID is refused.
      const [one, two] = await Promise.all([resume('d1-resume-a'), resume('d1-resume-a')]);
      t.diagnostic(JSON.stringify({ beforeReconcile: saved, results: [one, two],
        successions: await count('scheduler_claim_successions') }));
      successor = d1Successor.parse(one);
      assert.deepEqual(two, successor);
      assert.deepEqual(await resume('d1-resume-a'), successor);
      await assert.rejects(resume('d1-resume-b'), /BLOCKED command_id_conflict/u);
      assert.notEqual(successor.requestId, requestId);
      assert.partialDeepStrictEqual(successor, { predecessorRequestId: requestId, checkpointDigest: saved[0],
        logicalRunId: identity.logicalRunId, requestRevision: 1, leaseEpoch: request.leaseEpoch + 1,
        claim: { path, approvalId, planDigest: prepared.planDigest, scopeEpoch: prepared.scopeEpoch } });
      assert.equal(await count('scheduler_claim_successions'), 1);
      assert.equal(await count('g5_publish_absences'), 1);
      if (usesD1Legacy(mode)) {
        const { rows: [absence] } = await query(`SELECT observation_digest,request_digest,attempt_id,local_intent,logical_intent
          FROM v2.g5_publish_absences WHERE (scope_id,goal_id,request_id)=($1,$2,$3)`, [...keys, requestId]);
        const observation = digest.parse(absence?.observation_digest);
        const proofPath = join(dirname(ledgerPath), '.legacy-publish-absence-' + observation + '.json');
        const bytes = await readFile(proofPath);
        assert.deepEqual(bytes, await readFile(proofArgs[1]!));
        const proof = verifyLegacyProof(bytes);
        const ref = 'refs/heads/g5/' + canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: request.write.key });
        assert.equal(legacyObservation(prePublishAbsenceDigest({ requestDigest: digest.parse(absence?.request_digest),
          attemptId: digest.parse(absence?.attempt_id), verifiedStopDigest: digest.parse(stopped?.verified_stop_digest),
          localIntent: digest.parse(absence?.local_intent), logicalIntent: digest.parse(absence?.logical_intent), target: pilotTarget, ref,
        }), proof), observation);
        acceptedProof = { path: proofPath, observation, proofDigest: proof.proofDigest };
      }
      assert.deepEqual((await query(`SELECT request_id,disposition FROM v2.scheduler_claims
        WHERE (scope_id,goal_id)=($1,$2) ORDER BY disposition`, keys)).rows,
      [{ request_id: successor.requestId, disposition: 'active' }, { request_id: requestId, disposition: 'stopped_for_successor' }]);
    } });
    if (mode === 'd1-revoked-root') {
      assert.equal(await readFile(modelTrace, 'utf8'), modelCalls);
      return;
    }
    assert.ok(predecessor && successor);
    const prior = predecessor;
    await complete([...args.slice(0, 3), successor.requestId], { async beforeRun(run, executorLedger) {
      if (!acceptedProof) return;
      const { path: controlProof, observation, proofDigest } = acceptedProof;
      const bytes = await readFile(controlProof);
      const executorState = dirname(executorLedger);
      const proofName = '.legacy-publish-absence-' + observation + '.json';
      const proof = join(executorState, proofName);
      assert.notEqual(capturePublishStateDigest(executorLedger), capturePublishStateDigest(ledgerPath));
      assert.equal(sha256(bytes), proofDigest);
      const proofConflict = (error: Error & { stdout?: string; stderr?: string }) => {
        assert.equal(error.stderr?.trim().split('\n').at(-1), '{"code":"G5_PUBLISH_PROOF_CONFLICT","at":"publish.reconcile"}');
        assert.deepEqual(JSON.parse(error.stdout ?? ''), { status: 'blocked', reason: 'execution_entry_failed' });
        return true;
      };
      const blocked = async (label: string) => {
        await assert.rejects(run(), proofConflict);
        assert.equal(await count('g5_publish_effect_dispatches'), 0, label);
        assert.deepEqual(await readFile(controlProof), bytes);
        t.diagnostic('#549 ' + label + ': G5_PUBLISH_PROOF_CONFLICT at publish.reconcile, zero effect dispatches');
      };
      await blocked('missing executor proof');
      await writeFile(proof, Buffer.concat([bytes, Buffer.from('\n')]), { flag: 'wx', mode: 0o600 });
      await blocked('changed raw bytes');
      await writeFile(proof, bytes);
      // Both rootful CI and rootless admission map this container UID away from the runner.
      await exec(process.env.V2_DOCKER ?? 'docker', ['run', '--rm', '--pull=never', '--network=none', '--user', '0:0',
        '--mount', 'type=bind,src=' + executorState + ',dst=/proof-state', '--entrypoint', 'chown', PGVECTOR_IMAGE,
        '65534:65534', '/proof-state/' + proofName], { signal: t.signal });
      const foreign = await lstat(proof);
      assert.notEqual(foreign.uid, process.geteuid?.());
      assert.equal(foreign.mode & 0o7777, 0o600);
      await blocked('wrong executor proof UID');
      await rm(proof);
      await writeFile(proof, bytes, { flag: 'wx', mode: 0o644 });
      await chmod(proof, 0o644);
      await blocked('wrong executor proof mode');
      await rm(proof);
      await symlink(controlProof, proof);
      await blocked('symlink to Control proof');
      await rm(proof);

      const installed = spawnSync(process.execPath,
        ['--import', 'tsx', 'src/entry/execution.ts', 'install-legacy-proof', observation, proofDigest],
        { env: { ...process.env, G5_LEDGER_PATH: executorLedger }, encoding: 'utf8', input: bytes, timeout: 15_000 });
      assert.equal(installed.status, 0, installed.stderr);
      assert.deepEqual(JSON.parse(installed.stdout), { status: 'installed', observation, proofDigest });
      const stat = await lstat(proof);
      assert.equal(stat.uid, process.geteuid?.());
      assert.equal(stat.mode & 0o7777, 0o600);
      assert.equal(stat.nlink, 1);
      assert.deepEqual(await readFile(proof), bytes);
      t.diagnostic(JSON.stringify({ observation, proofDigest, executorUid: stat.uid }));
    }, async verifyPublish(next, sha) {
      assert.notEqual(next.attemptId, prior.attemptId);
      assert.equal(next.leaseEpoch, prior.leaseEpoch + 1);
      assert.deepEqual(next.write, prior.write);
      assert.equal((await query(`SELECT 1 FROM v2.g5_verification_receipts WHERE (scope_id,goal_id,run_id,exact_revision)=($1,$2,$3,$4)`,
        [...keys, next.path.executionRunId, sha])).rowCount, 1);
      if (temporalRunId) {
        assert.equal((await describeRun()).runId, temporalRunId);
        t.diagnostic(JSON.stringify({ temporalRunId, logicalRunId: identity.logicalRunId,
          predecessorRequestId: requestId, successorRequestId: next.claimRequestId, leaseEpoch: next.leaseEpoch, publishedSha: sha }));
      }
    } });
    assert.equal(await count('scheduler_claim_successions'), 1);
    assert.equal(await count('delivery_attempts'), 1);
    assert.equal(await count('effect_receipts'), 1);
    assert.equal(await count('g5_publish_effect_dispatches'), 2);
    assert.equal(await count('approvals'), approvals);
    assert.equal(await count('plan_versions'), plans);
    assert.equal(await readFile(modelTrace, 'utf8'), modelCalls);
    return;
  }
  if (mode === 'post-lease-successor' || mode === 'post-push-successor') {
    const args = [path.goalId, prepared.planDigest, String(prepared.scopeEpoch), requestId];
    const attemptFiles = z.object({ requestFile: z.string(), manifestFile: z.string() });
    const exported = attemptFiles.parse(await cli('export', ...args));
    const priorRequest = ExecutionRequestSchema.parse(await readJson(exported.requestFile));
    let preserved: Record<string, unknown> | undefined;
    if (mode === 'post-push-successor') {
      await complete(args, { losePush: true });
      if (authority?.finding === 'A-06') {
        const { rows: [saved] } = await query(`SELECT to_jsonb(p) AS proof,d.body->>'intent' AS intent
          FROM v2.g5_publish_push_readbacks p JOIN v2.delivery_attempts d USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
          WHERE (p.scope_id,p.goal_id,p.attempt_id)=($1,$2,$3)`, [...keys, priorRequest.attemptId]);
        const proof = z.object({ proof: z.object({ head_sha: z.string(), readback_digest: digest }).passthrough(), intent: digest }).parse(saved);
        const append = (broker: ConnectionBroker, readbackDigest: string) => broker.run(authority.worker,
          { purpose: 'execution', action: 'read' }, sql => sql.query('SELECT v2.append_g5_publish_evidence($1,$2,$3,$4,$5,$6,$7,$8,$9)',
            ['push', { ...proof.proof, readback_digest: readbackDigest }, priorRequest.path.planId, requestId,
              canonicalDigest(priorRequest), priorRequest.attemptId, proof.intent, proof.proof.head_sha, null]));
        await assert.rejects(append(authority.workerBroker, proof.proof.readback_digest), { code: '42501' });
        await append(authority.control, proof.proof.readback_digest);
        await assert.rejects(append(authority.control, canonicalDigest('Different remote observation')), { code: '23514' });
        assert.deepEqual((await query(`SELECT to_jsonb(p) AS proof FROM v2.g5_publish_push_readbacks p
          WHERE (scope_id,goal_id,attempt_id)=($1,$2,$3)`, [...keys, priorRequest.attemptId])).rows, [{ proof: proof.proof }]);
      }
    } else {
      await query(`CREATE FUNCTION public.interrupt_publish_delivery() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN RAISE EXCEPTION 'fixture_lost_delivery_commit'; END; $$`, []);
      try {
        await query(`CREATE TRIGGER interrupt_publish_delivery BEFORE INSERT ON v2.delivery_attempts
          FOR EACH ROW EXECUTE FUNCTION public.interrupt_publish_delivery()`, []);
        await complete(args, { async recoverAbsence(reconcile) {
          const ledger = new DatabaseSync(config.dispatch!.attempt!.ledgerPath);
          try {
            // Baseline writers persisted the stopped inventory but omitted stopProof.
            ledger.exec("UPDATE g5_publish SET prepared=json_remove(prepared,'$.stopProof')");
            preserved = ledger.prepare('SELECT * FROM g5_publish').get();
          } finally { ledger.close(); }
          assert.partialDeepStrictEqual(preserved, { receipt: null, push_dispatched: 0, pull_dispatched: 0 });
          assert.equal((await query('SELECT 1 FROM v2.delivery_attempts WHERE scope_id=$1', keys.slice(0, 1))).rowCount, 0);
          assert.deepEqual((await query('SELECT disposition FROM v2.scheduler_claims WHERE scope_id=$1 AND request_id=$2',
            [keys[0], requestId])).rows, [{ disposition: 'leased' }]);
          assert.partialDeepStrictEqual(await reconcile(), { status: 'absent', requestId });
        } });
      } finally {
        await query('DROP TRIGGER IF EXISTS interrupt_publish_delivery ON v2.delivery_attempts', []);
        await query('DROP FUNCTION public.interrupt_publish_delivery()', []);
      }
    }

    const saved = z.object({ digest, manifest: z.object({ stepCursor: z.null() }), projection: z.object({
      resumeFrom: z.literal('claim_successor'), expectedGeneration: revision,
    }) }).parse(await cli('resume-checkpoint', path.goalId));
    const resume = (command: string) => cli('resume-claim', ...args, saved.digest, String(saved.projection.expectedGeneration), command);
    if (authority?.finding === 'A-02') {
      const action = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: priorRequest.write?.key });
      const evidence = canonicalDigest({ requestId, action, observation: 'quarantine' });
      const quarantine = [...keys, path.taskId, action, evidence];
      await query('INSERT INTO v2.g5_publish_quarantines VALUES ($1,$2,$3,$4,$5)', quarantine);
      const assertFenced = async () => {
        assert.deepEqual(await resume('resume-while-quarantined'), { status: 'stale_checkpoint' });
        assert.equal((await query('SELECT 1 FROM v2.scheduler_claim_successions WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount, 0);
        assert.equal((await query('SELECT 1 FROM v2.delivery_attempts WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount, 0);
      };
      await assertFenced();
      const { actorId, principalId } = authority.owner.principal.subject;
      const legacyReason = 'Before independent adoption proof was required.';
      const { grantId, revision, revokeEpoch } = authority.grant;
      await query(`INSERT INTO v2.g5_publish_quarantine_resolutions
        (scope_id,goal_id,task_id,action_id,evidence_digest,disposition,command_id,reason_digest,reason,
          readback_digest,receipt_digest,actor_id,principal_id,grant_id,grant_revision,grant_epoch)
        VALUES ($1,$2,$3,$4,$5,'adopt','old-adoption',$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
      [...quarantine, canonicalDigest(legacyReason), legacyReason, hash, hash, actorId, principalId, grantId, revision, revokeEpoch]);
      await assertFenced();
      assert.partialDeepStrictEqual(await cli('quarantine-reject', ...args.slice(0, 3), evidence, 'withdraw-old-adoption',
        'No durable proof confirmed adoption.'), { status: 'rejected', withdrawnAdoption: 'old-adoption' });
    }
    // #587: one tuple, one command ID for both concurrent callers and for a lost-ACK replay; another ID is refused.
    const [first, second] = await Promise.all([resume('post-lease-resume-one'), resume('post-lease-resume-one')]);
    assert.deepEqual(first, second);
    assert.deepEqual(await resume('post-lease-resume-one'), first);
    await assert.rejects(resume('post-lease-resume-two'), /BLOCKED command_id_conflict/u);
    assert.equal((await query('SELECT 1 FROM v2.scheduler_claim_successions WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount, 1);
    const successor = z.object({ status: z.literal('resumed'), admitted: z.literal(true), requestId: id, leaseEpoch: revision }).parse(first);
    assert.ok(successor.leaseEpoch > priorRequest.leaseEpoch);
    assert.notEqual(successor.requestId, requestId);
    const next = [...args.slice(0, 3), successor.requestId];
    await complete(next);
    const ledger = new DatabaseSync(config.dispatch!.attempt!.ledgerPath, { readOnly: true });
    try {
      if (mode === 'post-lease-successor') {
        assert.ok(preserved);
        assert.deepEqual(ledger.prepare('SELECT * FROM g5_publish WHERE key=?').get(String(preserved.key)), preserved);
      }
      assert.equal(ledger.prepare('SELECT * FROM g5_publish WHERE receipt IS NOT NULL').all().length, 1);
    } finally { ledger.close(); }
    assert.deepEqual((await query(`SELECT request_id,disposition,lease_epoch::int FROM v2.scheduler_claims
      WHERE (scope_id,goal_id)=($1,$2) ORDER BY lease_epoch`, keys)).rows, [
      { request_id: requestId, disposition: 'stopped_for_successor', lease_epoch: priorRequest.leaseEpoch },
      { request_id: successor.requestId, disposition: 'succeeded', lease_epoch: successor.leaseEpoch },
    ]);
    assert.equal((await query('SELECT 1 FROM v2.scheduler_claim_successions WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount, 1);
    assert.equal((await query('SELECT 1 FROM v2.delivery_attempts WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount, mode === 'post-push-successor' ? 2 : 1);
    return;
  }
  if (mode === 'expired' || mode === 'renewal-revoked' || usesClaimSuccessor(mode)) {
    const scopeId = keys[0]!;
    const args = [path.goalId, prepared.planDigest, String(prepared.scopeEpoch), requestId];
    if (usesClaimSuccessor(mode)) seedEmptyPublishLedger(config.dispatch!.attempt!.ledgerPath);
    const attemptFiles = z.object({ requestFile: z.string(), manifestFile: z.string() });
    const signAttempt = async (attemptArgs: string[], name: string) => {
      const handoff = join(config.dispatch!.tenantRoot, 'g5-attestation-handoff');
      const reviewFile = join(handoff, name + '-review.json');
      const expiresAt = new Date(Date.now() + 540_000).toISOString();
      await cli('attest-export', ...attemptArgs, expiresAt, '--out', reviewFile);
      const review = G5AttemptReviewSchema.parse(JSON.parse(await readFile(reviewFile, 'utf8')));
      const response = join(handoff, name + '-response.json');
      await writeFile(response, JSON.stringify({ claims: review.claims,
        signature: sign(null, Buffer.from(canonicalDigest(review.claims), 'ascii'), issuerKey).toString('base64url'),
      }), { mode: 0o600, flag: 'wx' });
      return { review, response, expiresAt };
    };
    const oldExport = usesClaimSuccessor(mode) ? attemptFiles.parse(await cli('export', ...args)) : undefined;
    const oldRequest = oldExport && await readFile(oldExport.requestFile);
    const oldIssuer = oldExport && await signAttempt(args, 'predecessor');
    if (oldExport) await query(`UPDATE v2.scheduler_claims SET expires_at=clock_timestamp()-interval '1 second'
      WHERE (scope_id,goal_id,request_id)=($1,$2,$3)`, [...keys, requestId]);

    const checkpoint = async () => z.object({ digest, manifest: z.object({ logicalRunId: id, requestRevision: revision,
      planDigest: digest, approvalId: id, claimRequestId: id }),
    projection: z.object({ resumeFrom: z.literal('claim_successor'), expectedGeneration: revision }) }).parse(
      await cli('resume-checkpoint', path.goalId));
    const resume = (saved: Awaited<ReturnType<typeof checkpoint>>, command: string) => cli('resume-claim',
      ...args, saved.digest, String(saved.projection.expectedGeneration), command);
    const expiredCheckpoint = oldExport && await checkpoint();
    const snapshot = async () => {
      const { rows: binding } = await query(`SELECT g.goal_id,g.body AS goal,p.canonical_bytes,p.digest,a.approval_id,a.body AS approval,
        (SELECT count(*)::int FROM v2.usage_reservations WHERE scope_id=$1) AS reservations,
        (SELECT count(*)::int FROM v2.execution_bindings WHERE scope_id=$1) AS execution_bindings,
        (SELECT count(*)::int FROM v2.executions WHERE scope_id=$1) AS executions
        FROM v2.plan_versions p JOIN v2.approvals a USING (scope_id,goal_id,plan_id)
        JOIN v2.goals g USING (scope_id,goal_id)
        WHERE (p.scope_id,p.goal_id,p.plan_id)=($1,$2,$3)`, [...keys, path.planId]);
      const { rows: settlements } = await query(`SELECT invocation_id,record_id,body FROM v2.usage_ledger
        WHERE scope_id=$1 AND kind='settlement' ORDER BY invocation_id,record_id`, [scopeId]);
      const modelCalls = (await readFile(modelTrace, 'utf8')).trim().split('\n').filter(Boolean);
      return { binding, settlements, modelCalls, admission: await state() };
    };
    const before = await snapshot();
    assert.equal(before.settlements.length, 5);
    assert.deepEqual(before.modelCalls.toSorted(), ['critic', 'critic', 'critic', 'critic', 'planner']);
    assert.equal(before.binding.length, 1);
    assert.partialDeepStrictEqual(before.binding[0], { goal_id: path.goalId, digest: prepared.planDigest, approval_id: approvalId,
      reservations: 5, execution_bindings: oldExport ? 1 : 0, executions: 0 });
    await expire([grantId, ...prepared.builderGrants.map(ref => ref.grantId)]);
    await assert.rejects(cli('export', ...args), /BLOCKED attempt_live_grants/u);
    await assert.rejects(claim(), /BLOCKED approve\/owner-review/u);
    if (expiredCheckpoint) await assert.rejects(resume(expiredCheckpoint, 'resume-without-approval'), /BLOCKED approve\/owner-review/u);
    if (expiredCheckpoint) {
      // #587: the read-only classification of the CP2 tuple while all three grants are expired.
      const expired = z.object({ status: z.string(), reasons: z.array(z.string()), checkpoint: z.string().nullable() }).parse(
        await probeOutput(cli('resume-probe', ...args, expiredCheckpoint.digest, String(expiredCheckpoint.projection.expectedGeneration),
          'resume-a')));
      assert.deepEqual({ ...expired, reasons: expired.reasons.toSorted() }, { status: 'needs_renew', checkpoint: 'exact',
        reasons: ['renewal_expired:agent', 'renewal_expired:approval', 'renewal_expired:repository'] });
    }
    assert.deepEqual(await snapshot(), before);
    const draft = async (kind: 'approval' | 'agent' | 'repository', edge = '') => {
      // Strict on purpose: the Owner signer accepts exactly this draft shape from the CLI.
      const { claims, signingBytesBase64 } = z.strictObject({ claims: RenewRunAuthorizationSchema, signingBytesBase64: z.base64() })
        .parse(await cli('renew-export', path.goalId, kind, edge + 'successor-' + kind, edge + 'renew-' + kind,
          edge + 'nonce-' + kind, '1200'));
      assert.deepEqual(Buffer.from(signingBytesBase64, 'base64'), runRenewalBytes(claims));
      assert.partialDeepStrictEqual(claims, { planDigest: prepared.planDigest, approvalId, logicalRunId: identity.logicalRunId });
      return claims;
    };
    const claims = await draft('approval');
    const invalid: [() => Promise<unknown>, RegExp][] = [
      [() => submit(claims, generateKeyPairSync('ed25519').privateKey), /BLOCKED g5_owner_renewal_signature/u],
      [() => submit({ ...claims, scopeId: 'organization|other|ws|app' }), /BLOCKED renewal_binding/u],
      [() => submit({ ...claims, planDigest: 'f'.repeat(64) }), /BLOCKED renewal_binding/u],
      [() => submit({ ...claims, approvalId: 'wrong-approval' }), /BLOCKED renewal_binding/u],
      [() => submit({ ...claims, logicalRunId: 'wrong-logical-run' }), /BLOCKED renewal_binding/u],
      [() => submit({ ...claims, expectedGeneration: claims.expectedGeneration + 1 }), /BLOCKED stale_goal_recovery_generation/u],
      [() => submit({ ...claims, notBefore: '2000-01-01T00:00:00.000Z', expiresAt: '2000-01-01T00:01:00.000Z' }),
        /BLOCKED renewal_authority_denied/u],
    ];
    for (const [send, reason] of invalid) await assert.rejects(send, reason);
    // Under real RLS the Owner cannot read a worker's inbox receipt, yet that command ID is taken in the scope's
    // policy ledger. A proof the Owner did not sign is refused exactly as under a new ID, and a signed one
    // gets the conflict instead of a failed second allow.
    const { rows: [taken] } = await query(`SELECT i.command_id FROM v2.inbox i JOIN v2.policy_decisions d USING (scope_id,command_id)
      WHERE i.scope_id=$1 AND d.outcome='allow' AND d.binding_kind='command' AND (i.actor_id,i.principal_id)<>($2,$3)
      ORDER BY i.command_id LIMIT 1`, [scopeId, claims.grantee.actorId, claims.grantee.principalId]);
    assert.ok(taken, 'ordered admission leaves a worker command with a policy allow in this scope');
    const workerCommandId = id.parse(taken.command_id);
    await assert.rejects(submit({ ...claims, commandId: workerCommandId }, generateKeyPairSync('ed25519').privateKey),
      /BLOCKED g5_owner_renewal_signature/u);
    await assert.rejects(submit({ ...claims, commandId: workerCommandId }), /BLOCKED command_id_conflict/u);
    // Control for the two direct calls below: valid claims pass every authority check in this same session and
    // stop only at commit, where the edge has no command receipt. Nothing from that transaction remains.
    await assert.rejects(recordInSql(claims), /violates foreign key constraint/u);
    assert.equal((await query('SELECT 1 FROM v2.grants WHERE scope_id=$1 AND grant_id=$2',
      [scopeId, claims.successorGrantRef.grantId])).rowCount, 0);
    await assert.rejects(recordInSql({ ...claims, expectedGeneration: claims.expectedGeneration + 1 }), /renewal_authority_denied/u);
    await assert.rejects(recordInSql({ ...claims, expiresAt: new Date(Date.parse(claims.notBefore) + 86_401_000).toISOString() }),
      /renewal_authority_denied/u);
    assert.equal((await query('SELECT 1 FROM v2.run_renewals WHERE scope_id=$1', [scopeId])).rowCount, 0);
    await assert.rejects(cli('export', ...args), /BLOCKED attempt_live_grants/u);
    const renewed = z.object({ event: EventSchema }).parse(await submit(claims)).event;
    assert.deepEqual(z.object({ event: EventSchema }).parse(await submit(claims)).event, renewed);
    await assert.rejects(submit({ ...claims, nonce: 'conflicting-retry' }), /BLOCKED command_id_conflict/u);
    await assert.rejects(claim(), /BLOCKED dispatch\/repository/u);

    const repository = await draft('repository');
    // A different expired predecessor and a fresh successor reach the nonce constraint.
    await assert.rejects(submit({ ...repository, nonce: claims.nonce }), /BLOCKED renewal_nonce_reused/u);
    assert.equal((await query('SELECT 1 FROM v2.grants WHERE scope_id=$1 AND grant_id=$2',
      [scopeId, repository.successorGrantRef.grantId])).rowCount, 0);
    // Close the gate once, before either contender starts, so both race with it closed.
    const contenders = await renewalGateClosed(() => Promise.allSettled([
      submit(repository),
      submit({ ...repository, nonce: 'competing-nonce', commandId: 'competing-command',
        successorGrantRef: { ...repository.successorGrantRef, grantId: 'competing-successor' } }),
    ]));
    assert.equal(contenders.filter(result => result.status === 'fulfilled').length, 1);
    await assert.rejects(claim(), /BLOCKED use\/agent/u);
    if (expiredCheckpoint) await assert.rejects(resume(expiredCheckpoint, 'resume-without-agent'), /BLOCKED use\/agent/u);
    const agent = await draft('agent');
    await submit(agent);
    if (oldExport && oldIssuer) {
      await assert.rejects(claim(), /BLOCKED scheduler_claim/u);
      await assert.rejects(cli('await-claim', ...args.slice(0, 3), 'unchecked-reassignment'), /BLOCKED scheduler_claim/u);
      await waitForCondition(AbortSignal.any([t.signal, AbortSignal.timeout(15_000)]), async () => {
        const head = (await query(`SELECT sequence=workflow_sequence AND admission_open AS ready FROM v2.goal_heads
          WHERE (scope_id,goal_id)=($1,$2)`, keys)).rows[0];
        return head?.ready === true;
      }, 25);
      // #587: resume the CP2 tuple written before the grants expired. Only the three renewals moved the head since; no
      // new checkpoint is taken (a newer one would retire this tuple).
      assert.ok(expiredCheckpoint);
      const saved = expiredCheckpoint;
      assert.deepEqual(saved.manifest, { logicalRunId: identity.logicalRunId, requestRevision: 1,
        planDigest: prepared.planDigest, approvalId, claimRequestId: requestId });
      const probe = async (command: string) => z.object({ probe: z.literal('resume-classification'), status: z.string(),
        reasons: z.array(z.string()), checkpoint: z.string().nullable(), renewalSteps: z.number() }).passthrough().parse(
        await probeOutput(cli('resume-probe', ...args, saved.digest, String(saved.projection.expectedGeneration), command)));
      assert.partialDeepStrictEqual(await probe('resume-a'), { status: 'ready', reasons: [], checkpoint: 'renewed', renewalSteps: 3 });
      const verify = async (result: unknown) => {
        const parsed = admittedSuccessorSchema.parse(result);
        assert.notEqual(parsed.requestId, requestId);
        assert.partialDeepStrictEqual(parsed, { predecessorRequestId: requestId, checkpointDigest: saved.digest,
          logicalRunId: identity.logicalRunId, requestRevision: 1, expectedGeneration: saved.projection.expectedGeneration,
          claim: { path, approvalId, planDigest: prepared.planDigest, requestId: parsed.requestId, scopeEpoch: prepared.scopeEpoch } });
        const durable = (await query(`SELECT predecessor_request_id,successor_request_id,checkpoint_digest,command_id
          FROM v2.scheduler_claim_successions WHERE (scope_id,goal_id)=($1,$2)`, keys)).rows;
        assert.deepEqual(durable, [{ predecessor_request_id: requestId, successor_request_id: parsed.requestId,
          checkpoint_digest: saved.digest, command_id: parsed.commandId }]);
        assert.deepEqual((await query(`SELECT request_id,disposition FROM v2.scheduler_claims
          WHERE (scope_id,goal_id)=($1,$2) ORDER BY disposition`, keys)).rows,
        [{ request_id: requestId, disposition: 'abandoned' }, { request_id: parsed.requestId, disposition: 'active' }]);
        return parsed;
      };
      const successorArgs = (successor: string) => [...args.slice(0, 3), successor];
      const handover = async (result: unknown) => {
        const { requestId: successor } = await verify(result);
        const next = successorArgs(successor);
        await assert.rejects(cli('export', ...args), /BLOCKED scheduler_admit/u);
        await assert.rejects(cli('attest', ...args, oldIssuer.expiresAt), /BLOCKED scheduler_admit/u);
        const exported = attemptFiles.parse(await cli('export', ...next));
        const request = ExecutionRequestSchema.parse(JSON.parse(await readFile(exported.requestFile, 'utf8')));
        assert.equal(request.claimRequestId, successor);
        assert.notEqual(request.attemptId, oldIssuer.review.attemptId);
        assert.notEqual(canonicalDigest(request), oldIssuer.review.claims.requestDigest);
        const newIssuer = await signAttempt(next, 'successor');
        await assert.rejects(cli('attest-import', ...next, '--in', oldIssuer.response), /BLOCKED worker_review_binding/u);
        const receipt = await cli('handover', ...next, dirname(exported.manifestFile));
        assert.partialDeepStrictEqual(receipt, { requestId: successor, attemptId: request.attemptId,
          checkpointDigest: saved.digest, requestDigest: canonicalDigest(request),
          requestBytesDigest: sha256(await readFile(exported.requestFile)),
          manifestBytesDigest: sha256(await readFile(exported.manifestFile)) });
        await cli('attest-import', ...next, '--in', newIssuer.response);
        assert.ok(await cli('attest', ...next, newIssuer.expiresAt));
        return receipt;
      };
      let result;
      let received;
      if (mode === 'claim-successor-restart') {
        const { retryPilotClaimAfterWorkerRestart } = await import('./temporal-scheduler-claim.ts');
        ({ result, received } = await retryPilotClaimAfterWorkerRestart(t, config, {
          async resume() { return resume(saved, 'resume-after-worker-restart'); },
          handover,
          async status(result) {
            return cli('status', ...successorArgs((await verify(result)).requestId));
          },
        }));
      } else {
        const { claimSuccessorRace } = await import('./scheduler-claim.ts');
        result = await claimSuccessorRace(admin, scopeId, command => resume(saved, command));
        received = await handover(result);
      }
      const successor = await verify(result);
      // A lost ACK replays only the same tuple; another command ID is refused without a claim.
      assert.deepEqual(await resume(saved, successor.commandId), successor);
      await assert.rejects(resume(saved, 'replay-resume'), /BLOCKED command_id_conflict/u);
      assert.partialDeepStrictEqual(await probe(successor.commandId), { status: 'committed',
        successor: { requestId: successor.requestId, commandId: successor.commandId } });
      assert.deepEqual(await cli('resume-claim', ...args, saved.digest,
        String(saved.projection.expectedGeneration + 1), 'stale-resume-generation'), { status: 'stale_checkpoint' });
      assert.deepEqual(await cli('status', ...successorArgs(successor.requestId)), received);
      assert.deepEqual(await readFile(oldExport.requestFile), oldRequest);
      const after = await snapshot();
      assert.deepEqual(after.settlements, before.settlements);
      assert.deepEqual(after.modelCalls, before.modelCalls);
      assert.deepEqual(after.binding, [{ ...before.binding[0], execution_bindings: 2 }]);
      await cli('revoke', path.goalId, prepared.repositoryId);
      assert.deepEqual(await resume(saved, successor.commandId), { ...successor, admitted: false });
      await assert.rejects(cli('export', ...successorArgs(successor.requestId)), /BLOCKED attempt_live_grants/u);
      assert.deepEqual(await cli('status', ...successorArgs(successor.requestId)), received);
      if (mode === 'claim-successor') {
        await query(`UPDATE v2.scheduler_claims SET expires_at=clock_timestamp()-interval '1 second'
          WHERE (scope_id,goal_id,request_id)=($1,$2,$3)`, [...keys, successor.requestId]);
        const beforeCancel = await checkpoint();
        await cancelGoal();
        assert.deepEqual(await cli('resume-claim', ...successorArgs(successor.requestId), beforeCancel.digest,
          String(beforeCancel.projection.expectedGeneration), 'resume-after-cancel'), { status: 'terminal' });
        assert.equal((await query('SELECT 1 FROM v2.scheduler_claim_successions WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount, 1);
        assert.equal((await query('SELECT 1 FROM v2.scheduler_claims WHERE (scope_id,goal_id)=($1,$2)', keys)).rowCount, 2);
      }
      t.diagnostic(JSON.stringify({ successor, received, modelCallsDelta: 0, reservationsDelta: 0 }));
      return;
    }
    assert.deepEqual(await claim(), expected);
    const exported = attemptFiles.parse(await cli('export', ...args));
    const builder = ExecutionRequestSchema.parse(await readJson(exported.requestFile));
    assert.equal((await query('SELECT 1 FROM v2.run_renewals WHERE scope_id=$1', [scopeId])).rowCount, 3);
    assert.equal((await query('SELECT 1 FROM v2.audit WHERE scope_id=$1 AND command_id=$2', [scopeId, claims.commandId])).rowCount, 1);
    await complete(args, mode === 'renewal-revoked' ? { async revoke() {
      // Revoke the historical builder roots after publication and before completion.
      const builderRoots = prepared.builderGrants.map(ref => ref.grantId);
      const { rows: minted } = await query('SELECT successor FROM v2.run_renewals WHERE scope_id=$1 AND predecessor=ANY($2::text[])',
        [scopeId, builderRoots]);
      const builderChain = [...builderRoots, ...minted.map(row => z.string().parse(row.successor))];
      assert.equal(builderChain.length, 4);
      const { revoked } = z.object({ revoked: z.array(z.object({ grantId: z.string() })) })
        .parse(await cli('revoke', path.goalId, prepared.repositoryId));
      // A successor is live by its own ref, so the same revocation ends it with its root.
      assert.deepEqual(revoked.map(ref => ref.grantId).sort(), builderChain.toSorted());
      assert.equal((await query(`SELECT 1 FROM v2.denials WHERE scope_id=$1 AND kind='revoke_grant' AND target_id=ANY($2::text[])`,
        [scopeId, builderChain])).rowCount, 4);
      await assert.rejects(cli('export', ...args), /BLOCKED attempt_live_grants/u);
      await assert.rejects(claim(), /BLOCKED dispatch\/repository/u);
      // Revoking only the approval successor breaks that chain as well. Claim checks it first.
      const epoch = await query('UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
        [scopeId, claims.successorGrantRef.grantId]);
      assert.equal(epoch.rowCount, 1);
      await assert.rejects(claim(), /BLOCKED approve\/owner-review/u);
    } } : { async beforeRun(run) {
      // The first approval successor expires before launch. The adapter stops, and a second signed edge resumes.
      await expireNow(claims.successorGrantRef.grantId);
      await assert.rejects(run, (error: Error & { stdout?: string }) => {
        assert.deepEqual(JSON.parse(error.stdout ?? ''), { status: 'denied', reason: 'approval_required' });
        return true;
      });
      await assert.rejects(claim(), /BLOCKED approve\/owner-review/u);
      const second = await draft('approval', 'second-');
      assert.deepEqual(second.predecessorGrantRef, claims.successorGrantRef);
      await submit(second);
      assert.equal((await query('SELECT 1 FROM v2.run_renewals WHERE scope_id=$1', [scopeId])).rowCount, 4);
      assert.deepEqual(await claim(), expected);
    } });
    if (mode === 'renewal-revoked') return;
    const after = await snapshot();
    const settlement = after.settlements.find(row => row.invocation_id === builder.invocationId);
    assert.ok(settlement);
    assert.partialDeepStrictEqual(settlement.body, { invocation: { agentRole: 'builder',
      work: { kind: 'execution', run: builder.path, deliveryAttemptId: builder.attemptId } } });
    assert.deepEqual(after.settlements.filter(row => row !== settlement), before.settlements);
    assert.deepEqual(after.modelCalls, before.modelCalls);
    assert.deepEqual(after.binding, [{ ...before.binding[0], reservations: 6, execution_bindings: 1, executions: 1 }]);
    assert.deepEqual((await query(`SELECT c.disposition,e.body->>'state' AS state FROM v2.scheduler_claims c
      JOIN v2.executions e USING(scope_id,goal_id,plan_id,task_id,run_id) WHERE c.scope_id=$1 AND c.request_id=$2`,
    [scopeId, requestId])).rows, [{ disposition: 'succeeded', state: 'succeeded' }]);
    return;
  }
  t.diagnostic(`approve → ${queued ? 'Run → ' : ''}ordered admission → 1 claim (same requestId replay)`);
}

// Both CLI releases must also run in admission checkouts containing only the candidate HEAD.
export async function checkoutLegacyRelease(t: TestContext, revision: 'ff4a29b' | '13dc107') {
  const pins = {
    ff4a29b: '1852d8b0ba31bb178fa47957080a450d7d2d81e1e2efbd0e06b3c5abefea6425',
    '13dc107': 'cd60a0c3c55ccb9ff52fb6ec43031cdbcb41baa1f75fa2cad9713029c473d713',
  };
  const staging = await realpath(await mkdtemp(join(tmpdir(), 'g5-legacy-release-')));
  t.after(() => rm(staging, { recursive: true, force: true }));
  const archive = new URL('../fixtures/g5-legacy-' + revision + '.tar.gz', import.meta.url);
  assert.equal(sha256(await readFile(archive)), pins[revision]);
  await exec('tar', ['-xzf', fileURLToPath(archive), '-C', staging], { signal: t.signal });
  const release = join(staging, 'g5-' + revision);
  assert.deepEqual(await readFile(join(release, 'package-lock.json')), await readFile('package-lock.json'));
  // The host preload resolves every dependency inside the physical release directory.
  await cp(await realpath('node_modules'), join(release, 'node_modules'), { recursive: true, verbatimSymlinks: true });
  return release;
}

async function legacyEffectDenials(admin: ConnectionPool, query: PilotQuery,
  manifest: z.infer<typeof G5ManifestSchema>, logicalRunId: string, blocked: (label: string) => Promise<void>) {
  const { request } = manifest;
  assert.ok(request.write);
  const { path } = request;
  const scope = scopeKey(path.scope);
  const action = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: request.write.key });
  const run = [scope, path.goalId, path.planId, path.taskId, path.executionRunId, action];
  const attempt = [...run, request.attemptId];
  const ref = 'refs/heads/g5/' + action;
  const targetDigest = canonicalDigest({ repositoryId: pilotTarget.repositoryId, ref });
  const intent = publishIntentDigest(request.write, pilotTarget, request.planDigest,
    sandboxPublishArguments(request.write, pilotTarget.repositoryId));
  const denyWithRow = async (table: string, columns: string, values: unknown[]) => {
    // FK parents would mask the predicate under test. Only fixture insertion bypasses FK triggers.
    await withConnection(admin, connection => transaction(connection, async sql => {
      await sql.query('SET LOCAL session_replication_role=replica');
      const params = values.map((_, index) => '$' + (index + 1)).join(',');
      assert.equal((await sql.query(`INSERT INTO v2.${table} (${columns}) VALUES (${params})`, values)).rowCount, 1);
    }));
    try { await blocked(table); }
    finally {
      assert.equal((await query(`DELETE FROM v2.${table} WHERE (scope_id,goal_id,task_id,action_id)=($1,$2,$3,$4)`,
        [scope, path.goalId, path.taskId, action])).rowCount, 1);
    }
  };
  const deliveryColumns = 'scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id';
  const intentBody = { version: 1, kind: 'g5_publish', path, logicalActionId: action, state: 'recorded' };
  await denyWithRow('action_intents', 'scope_id,goal_id,plan_id,task_id,run_id,action_id,body', [...run, intentBody]);
  await denyWithRow('delivery_attempts', deliveryColumns + ',sequence,body,lease_id,lease_epoch,g5_publish_fenced',
    [...attempt, 1, { kind: 'g5_publish', intent }, request.leaseId, request.leaseEpoch, true]);
  await denyWithRow('effect_receipts', deliveryColumns + ',sequence,status,evidence_id,evidence_revision,evidence_digest',
    [...attempt, 1, 'unknown', 'fixture-effect-receipt', 1, intent]);
  await denyWithRow('g5_publish_dispatches', deliveryColumns, attempt);
  await denyWithRow('g5_publish_effect_deliveries', deliveryColumns + ',logical_run_id,effect_kind,target_digest,intent_digest',
    [...attempt, logicalRunId, 'push', targetDigest, intent]);
  await denyWithRow('g5_publish_effect_dispatches', deliveryColumns + ',effect_kind', [...attempt, 'push']);
  await denyWithRow('g5_publish_quarantines', 'scope_id,goal_id,task_id,action_id,evidence_digest',
    [scope, path.goalId, path.taskId, action, canonicalDigest('existing quarantine')]);
}

export function g5PilotAdmissionCase(t: TestContext, mode: AdmissionCase, finding?: 'A-02' | 'A-03' | 'A-05' | 'A-06') {
  return g5PilotDispatchCase(t, false, false, undefined, undefined, true, false, mode, false, finding);
}

export function g5PilotLegacyRequestCase(t: TestContext) {
  return g5PilotDispatchCase(t, false, false, undefined, undefined, false, false, undefined, true);
}

export function g5PilotWindowCase(t: TestContext) {
  return g5PilotDispatchCase(t, false, false, undefined, undefined, true, 'windows');
}

export function assertPilotWindowPrepare(result: unknown, window: string, otherWindow: string) {
  assert.ok(result instanceof Error && 'stderr' in result && typeof result.stderr === 'string', String(result));
  const lines = result.stderr.split(/\r?\n/u);
  assert.ok(lines.includes('BLOCKED fixture_planner_reserved'), result.stderr);
  assert.deepEqual(lines.filter(line => line.startsWith('fixture_cross_window_denied ')),
    [`fixture_cross_window_denied ${window} → ${otherWindow}`]);
}

export function transitionDispatchEnv(configFile: string): NodeJS.ProcessEnv {
  return { G5_TEST_DISPATCH_CONFIG: configFile };
}

type TransitionMode = 'terminal' | 'denial-race' | 'preplan' | 'caller-resume' | 'caller-proofs' | 'caller-legacy-resume';

export function g5DeploymentTransitionCase(t: TestContext, mode: TransitionMode) {
  return g5PilotDispatchCase(t, false, false, undefined, undefined, true, false, 'transition', false, undefined, undefined, mode);
}

export function g5VerifierAuthorityCase(t: TestContext, loss: 'revoke' | 'expiry') {
  return g5PilotDispatchCase(t, false, false, undefined, undefined, true, false, undefined, false,
    undefined, 'neutral', undefined, loss);
}

export async function g5PilotDispatchCase(t: TestContext, unsafeDiff = false, missingPin = false,
  cancellation?: 'release-stopped' | 'release-empty-diff' | 'release-outside-path' | 'before_launch' | 'running' | 'probe_lost' | 'publish_dispatched' | 'stop_before_cancel',
  publication?: (typeof slotAPublicationCases | typeof slotBPublicationCases)[number] | 'lost-pull-ack' | 'lost-push-ack' | 'usage-crash' | QualificationPublication, production = false, planner: 'candidate' | 'revoked' | 'lost' | 'wrong-model' | 'preflight' | 'observed' | 'windows' | 'old-goal' | 'resume' | keyof typeof pilotCriticCases | false = false, admission?: AdmissionCase, legacyRequest = false,
  finding?: 'A-01' | 'A-02' | 'A-03' | 'A-04' | 'A-05' | 'A-06',
  revisionCase?: 'material' | 'neutral' | 'forged', transitionMode?: TransitionMode,
  verifierLoss?: 'revoke' | 'expiry', routeSwitch?: 'approved' | 'rejected', telegramRace?: 'run' | 'topic',
  feedback?: FeedbackCase) {
  const prePublishRelease = cancellation === 'release-empty-diff' || cancellation === 'release-outside-path';
  const provisionLedger = prePublishRelease || (admission !== undefined && usesD1Recovery(admission));
  const qualification = isQualificationPublication(publication) ? publication : undefined;
  const runId = qualification ? 'pilot-' + qualification : legacyRequest ? legacyPilotRunId : defaultRunId;
  const { withPilotTopology } = await import('./temporal-topology.ts');
  const { identityResolver, readPilotSecret } = await import('../../tools/g5-pilot.ts');
  const callerReissue = transitionMode === 'caller-resume' || transitionMode === 'caller-proofs' || transitionMode === 'caller-legacy-resume';
  const historicalTransition = transitionMode === 'terminal' || callerReissue;
  const scopedGrants = revisionCase === 'neutral' || transitionMode !== undefined;
  let policy = feedback ? pilotRolePolicy('telegram-v3') : undefined;
  if (feedback === 'atomic') {
    const operation = operationRegistry.get('telegram.command.goal-review');
    assert.ok(policy && operation);
    policy.operations = RolePolicySchema.parse({ ...policy, operations: [...policy.operations, operation] }).operations;
  }
  let targetPolicy: PilotConfig['rolePolicy'] | undefined;
  if (scopedGrants) {
    const root = await mkdtemp(join(tmpdir(), 'pol439-policy-'));
    t.after(() => rm(root, { recursive: true, force: true }));
    const input = join(root, 'decisions.json');
    const output = join(root, 'generated');
    await writeFile(input, JSON.stringify(decisions(root)));
    const result = generate(input, output);
    assert.equal(result.status, 0, result.stderr);
    const { rolePolicy } = configSchema.parse(await readJson(join(output, 'pilot.json')));
    policy = pilotReplanFixturePolicy(rolePolicy, verifierLoss === 'revoke');
    if (transitionMode) {
      targetPolicy = historicalTransition ? rolePolicy : policy;
      policy = transitionSource(policy);
    }
  }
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
    const { stateRoot, tenantRoot, worktreeRoot, workspaceFile } = pilotDispatchWorkspacePaths(hostRoot, provisionLedger);
    const legacyExecutorState = join(hostRoot, 'legacy-executor-state');
    if (usesD1Legacy(admission)) provisionPublishState(legacyExecutorState);
    if (provisionLedger && !usesD1Legacy(admission)) provisionPublishState(stateRoot);
    const repository = join(tenantRoot, 'repository');
    const handoff = join(tenantRoot, 'g5-attestation-handoff');
    for (const dir of [repository, worktreeRoot, handoff, join(stateRoot, 'inventory'), join(stateRoot, 'artifacts'),
      join(tenantRoot, 'notices'), join(stateRoot, 'credentials'), join(hostRoot, '.codex')]) {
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
      hostId: 'g5-fixture', bootId, daemonId: 'daemon-1', inventoryRoot: join(stateRoot, 'inventory'),
      ledgerPath: join(stateRoot, 'publish.sqlite') };
    const createdAt = Date.now();
    const settings = { runId, createdAt: new Date(createdAt).toISOString(),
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
    const path = pilotPlanPath(config, runId);
    const key = scopeKey(config.scope);
    const keys = [key, path.goalId, path.planId];
    const goalPath = { scope: config.scope, goalId: path.goalId };
    const { owner, worker } = config.identities;
    const makeGrant = (grantId: string, subject: typeof owner.subject, action: string, purpose: string,
      resource: Resource, capabilityId = grantId): DirectGrant => ({
      version: 1, kind: 'direct', grantId, revision: 1, revokeEpoch: 0, policyVersion: config.rolePolicy.policyId,
      grantor: owner.subject, grantee: subject, granteeScope: config.scope,
      issuedAt: settings.createdAt, expiresAt: settings.grantExpiresAt, delegationAllowed: false,
      capability: { version: 1, capabilityId, action, purpose, resource, exportAllowed: false },
    });
    function goalGrants(planPath: typeof path, suffix = '') {
      const target = { ...planPath, kind: 'approval', resourceId: planPath.planId, taskId: null } as const;
      const goal = goalResource({ scope: config.scope, goalId: planPath.goalId });
      return {
        approval: makeGrant('pilot-approve' + suffix, owner.subject, 'approve', 'owner-review', target, settings.approvalCapabilityId),
        callerGrants: {
          'goal.control.owner': makeGrant('pilot-control' + suffix, owner.subject, 'control', 'execution', goal),
          'goal.create': makeGrant('pilot-create' + suffix, owner.subject, 'create', 'planning', goal),
          'goal.status': makeGrant('pilot-status' + suffix, owner.subject, 'read', 'planning', goal),
          'goal.read': makeGrant('pilot-read' + suffix, owner.subject, 'read', 'owner-review', goal),
          'plan.publish': makeGrant('pilot-publish' + suffix, worker.subject, 'publish', 'planning',
            { scope: config.scope, kind: 'plan', resourceId: planPath.planId }),
          'owner_review.open': makeGrant('pilot-review-open' + suffix, owner.subject, 'open', 'owner-review', target),
          'owner_review.respond': makeGrant('pilot-review-respond' + suffix, owner.subject, 'respond', 'owner-review', target),
        } as Record<string, DirectGrant>,
      };
    }
    const { approval, callerGrants } = goalGrants(path);
    const billingAccountId = scopedGrants ? 'pilot' : 'fixture-codex-account';
    // The metered planner pins the cost center of its window in the approved budget.
    const costCenterId = transitionMode ? 'pilot' : 'fixture-builder-cost-center';
    const budgetWindow = { window_id: runWindow, starts_at: new Date(createdAt), ends_at: new Date(createdAt + 600_000),
      max_calls: 1, openrouter_cap_micros: 0, lane: 'g3' as const };
    const usageGrant = makeGrant('pilot-builder-usage', worker.subject, 'append', 'metering',
      builderUsageResource(goalPath, billingAccountId, costCenterId));
    if (!scopedGrants) callerGrants['usage.append'] = usageGrant;
    let usageBinding = { path: goalPath, billingAccountId, costCenterId, grant: {
      grantId: usageGrant.grantId, revision: usageGrant.revision, revokeEpoch: usageGrant.revokeEpoch,
    } };
    const nextRunId = runId + '-next';
    const nextPath = pilotPlanPath(config, nextRunId);
    const nextGrants = planner === 'windows' ? goalGrants(nextPath, '-next') : undefined;
    const releasePeerGrants = (cancellation === 'release-stopped' || prePublishRelease) ? goalGrants(nextPath, '-next') : undefined;
    const critic = planner === 'resume' || planner === 'old-goal' ? pilotCriticCases['critic-pass']
      : planner && planner in pilotCriticCases ? pilotCriticCases[planner as keyof typeof pilotCriticCases] : undefined;
    const plannerBrain = 'g5-pilot-planning';
    if (planner || admission) {
      const tool = { kind: 'tool', scope: config.scope, resourceId: 'reasoning-launcher-openrouter' } as const;
      const brain = { kind: 'brain', scope: config.scope, resourceId: plannerBrain } as const;
      for (const [operation, grant] of Object.entries({
        'effect.preplan_read': makeGrant('pilot-planner', worker.subject, 'read', 'reason', tool, tool.resourceId),
        'evidence.read': makeGrant('pilot-brief-read', worker.subject, 'read', 'reason', brain),
        'evidence.export': makeGrant('pilot-brief-export', worker.subject, 'export', 'verify', brain),
      })) callerGrants[operation] = { ...grant, capability: { ...grant.capability, exportAllowed: operation !== 'evidence.read' } };
      if (critic || admission || nextGrants) {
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
    let appDsn = await dsn(config.database.app);
    const fixture = await files.file('ports.json', JSON.stringify({ configPath, callerGrants, approvalFile,
      candidateFile, preparedFile, gateTrace, appDsn,
      ...(scopedGrants && { budgetPolicyDigest: pilotBudgetDigest(budgetWindow, billingAccountId, costCenterId) }),
      ...(!production && { signingKeyFile, adminDsn: await dsn(config.database.bootstrap!) }) }));
    const env: NodeJS.ProcessEnv = { ...process.env, G5_TEST_DISPATCH_FIXTURE: fixture, G5_OWNER_NOTICE_INBOX: join(tenantRoot, 'notices'),
      ...(production && { G5_TEST_PRODUCTION_DISPATCH: '1' }),
      ...(revisionCase === 'material' && { G5_TEST_MATERIAL_CRITIQUE: '1' }) };
    async function approveCustody(approvalGrant: DirectGrant, planPath = path, grants = callerGrants, replans?: unknown[],
      baseReviewer?: { subject: typeof owner.subject; publicKey: string }, policyDigest = config.policyDigest, name = 'custody-plan.json') {
      const proposal = { environmentId: config.environmentId, policyDigest, path: planPath,
        memberships: [], grants: { ...grants, approvalGrant }, ...(replans && { replans }), ...(baseReviewer && { baseReviewer }) };
      const checksum = canonicalDigest(proposal);
      const custodyPath = await files.file(name, JSON.stringify({ ...proposal, planDigest: checksum }));
      env.G5_APPROVED_CUSTODY_PLAN = custodyPath;
      env.G5_APPROVED_CUSTODY_DIGEST = checksum;
      return { custodyPath, checksum };
    }
    if (production) await approveCustody(approval);
    const wrapperEnv: NodeJS.ProcessEnv = {};
    if (production) {
      const entry = await realpath(productionPreload);
      const services = await realpath(admission ? 'test/integration/fixtures/g5-admission-planning-preload.ts' : preload);
      Object.assign(wrapperEnv, {
        G5_DISPATCH_PRELOAD: entry, G5_DISPATCH_PRELOAD_SHA256: sha256(await readFile(entry)),
        G5_DISPATCH_SERVICES: services, G5_DISPATCH_SERVICES_SHA256: sha256(await readFile(services)),
      });
      if (userInfo().username !== 'gogo-runtime' || nextGrants) {
        // Keep the wrapper's imports and pins. Other CI accounts use the existing test CLI entry.
        const bin = join(hostRoot, 'test-bin');
        await mkdir(bin, { mode: 0o700 });
        await writeFile(join(bin, 'node'), `#!/bin/sh
set -eu
[ "$1" = --import ] && [ "$3" = tools/g5-pilot.ts ] || exit 1
preload=$2
[ "$preload" = ./tools/g5-pilot-host-preload.ts ] || exit 1
shift 3
if [ -n "\${G5_TEST_CROSS_WINDOW:-}" ]; then
  exec "$G5_TEST_NODE" --experimental-test-module-mocks --import "$preload" \\
    test/integration/g5-pilot-cli.ts "$G5_TEST_INVENTORY_PIN" "$@"
fi
exec "$G5_TEST_NODE" --import "$preload" \\
  test/integration/g5-pilot-cli.ts "$G5_TEST_INVENTORY_PIN" "$@"
`, { mode: 0o700 });
        Object.assign(wrapperEnv, { PATH: bin + ':' + process.env.PATH, G5_TEST_NODE: process.execPath,
          G5_TEST_INVENTORY_PIN: files.testPinPath });
      }
    }
    const admissionModelTrace = join(tenantRoot, 'admission-model-calls.log');
    let admissionGate: string | undefined;
    if (admission) {
      const runtimeHome = await realpath(ownerDirectory);
      const profile = join(runtimeHome, '.colima', 'g5rt');
      const gateDirectory = join(runtimeHome, 'gate');
      await mkdir(profile, { recursive: true, mode: 0o700 });
      await mkdir(gateDirectory, { mode: 0o700 });
      const gate = join(gateDirectory, 'switch');
      const { openrouter, artifact } = await pilotAdmissionKeys(runtimeHome);
      const colima = join(runtimeHome, 'mountinfo');
      await writeFile(gate, 'open', { mode: 0o644 });
      admissionGate = gate;
      await writeFile(join(profile, 'docker.sock'), '', { mode: 0o600 });
      await writeFile(colima, "#!/bin/sh\nprintf '%s\\n' '1 - ext4' '2 - tmpfs'\n", { mode: 0o700 });
      Object.assign(env, {
        G5_TEST_ADMISSION_HOME: runtimeHome,
        ...((['expired', 'renewal-revoked', 'transition'].includes(admission) || usesClaimSuccessor(admission) || usesD1Recovery(admission))
          && { G5_TEST_ADMISSION_MODEL_TRACE: admissionModelTrace }),
        ...(admission === 'transition' && { G5_TEST_BLOCKED_CAUSE: '1' }),
        G5_PILOT_GATE_FILE: gate, G5_PILOT_OPENROUTER_KEY: openrouter, G5_PILOT_CLAUDE_TOKEN: openrouter,
        G5_PILOT_ARTIFACT_KEY: artifact, G5_PILOT_ARTIFACT_KEY_ID: 'pilot-artifact-key', G5_PILOT_WINDOW: runWindow,
        G5_PILOT_COST_CENTER: 'pilot', G5_PILOT_BILLING_ACCOUNT: 'pilot', G5_PILOT_CRITIC_SKILL: hash,
        G5_PILOT_COLIMA_BINARY: colima, G5_PILOT_DOCKER_BINARY: colima,
        G5_PILOT_CRITIC_DAEMON: 'critic', G5_DAEMON_ID: attempt.daemonId,
        G5_PILOT_CRITIC_IMAGE: 'sha256:' + hash, G5_PILOT_EGRESS_IMAGE: 'sha256:' + hash,
        G5_PILOT_EGRESS_PREFIX: 'pilot',
      });
    }
    let activePlannerProcess: ReturnType<typeof exec>['child'] | undefined;
    let lostAckWatch: ReturnType<typeof watchLostAck> | undefined;
    const invokeObservedVerb = async (signal: AbortSignal, extraPreload: string[], extraEnv: NodeJS.ProcessEnv,
      observe: ReturnType<typeof closeExitProbe>['observe'] | undefined, verb: string, ...args: string[]) => {
      const workerProof = extraEnv.G5_TEST_CANCEL_WORKER_PROOF;
      const callerConfig = workerProof ? await files.file('worker-cancel-config.json', JSON.stringify({
        ...config, identities: { ...config.identities, owner: { ...config.identities.owner, proofFile: workerProof } },
      })) : extraEnv.G5_TEST_DISPATCH_CONFIG ?? extraEnv.G5_TEST_PLANNER_CONFIG ?? configPath;
      const options = { env: { ...env, ...wrapperEnv, ...extraEnv }, signal };
      if (production) {
        assert.deepEqual(extraPreload, []);
        const child = launchPilotWrapper(verb, callerConfig, args, options);
        if (extraEnv.G5_TEST_PLANNER_CONFIG) activePlannerProcess = child.child;
        observe?.(child.child);
        const result = await child;
        if (extraEnv.G5_TEST_CROSS_WINDOW) assert.ok(result.stderr.split(/\r?\n/u).includes(
          'fixture_cross_window_denied ' + extraEnv.G5_TEST_RESERVATION_WINDOW + ' → ' + extraEnv.G5_TEST_CROSS_WINDOW));
        return JSON.parse(result.stdout) as unknown;
      }
      const child = exec(process.execPath, ['--import', 'tsx', '--import', './' + preload, ...extraPreload,
        'test/integration/g5-pilot-cli.ts', files.testPinPath, verb, callerConfig, ...args],
      { ...options, ...(lostAckWatch && { killSignal: 'SIGKILL' as const }) });
      lostAckWatch?.track(child.child);
      observe?.(child.child);
      const result = await child;
      return JSON.parse(result.stdout) as unknown;
    };
    // Operators keep the planning gate closed. Every committed-run renewal in these cases runs with it closed, through
    // the production gate file for admission cases and the fixture switch otherwise. A renewal launches only after the
    // `closed` write has finished; renewals that overlap share one window, and the last one out restores `open`.
    let gateWrites: Promise<void> = Promise.resolve();
    const writeGate = (state: 'open' | 'closed') => {
      const gate = admissionGate;
      const write = gateWrites.then(() => gate ? writeFile(gate, state) : undefined);
      gateWrites = write.catch(() => undefined);
      return write;
    };
    let renewalWindow: { holders: number; closed: Promise<void> } | undefined;
    const withRenewalGateClosed = async <T>(work: () => Promise<T>): Promise<T> => {
      const window = renewalWindow ??= { holders: 0, closed: writeGate('closed') };
      let held = false;
      try {
        window.holders++;
        held = true;
        await window.closed;
        return await work();
      } finally {
        if (held && --window.holders === 0) {
          if (renewalWindow === window) renewalWindow = undefined;
          await writeGate('open');
        }
      }
    };
    const invokeObserved = async (signal: AbortSignal, extraPreload: string[], extraEnv: NodeJS.ProcessEnv,
      observe: ReturnType<typeof closeExitProbe>['observe'] | undefined, verb: string, ...args: string[]) =>
      verb === 'renew' ? withRenewalGateClosed(() => invokeObservedVerb(signal, extraPreload,
        { ...extraEnv, G5_TEST_PLANNER_CLOSED: '1' }, observe, verb, ...args))
        : invokeObservedVerb(signal, extraPreload, extraEnv, observe, verb, ...args);
    const invokeWithSignal = (signal: AbortSignal, extraPreload: string[], extraEnv: NodeJS.ProcessEnv,
      verb: string, ...args: string[]) => invokeObserved(signal, extraPreload, extraEnv, undefined, verb, ...args);
    const invoke = invokeWithSignal.bind(null, t.signal);
    // The guest may have a shallow candidate checkout. Run the pinned release from the
    // immutable archive, with the same lockfile and an isolated writable release directory.
    const historical = usesD1Legacy(admission) ? await checkoutLegacyRelease(t, 'ff4a29b') : undefined;
    const resumeBaseline = historical && await checkoutLegacyRelease(t, '13dc107');
    const launchRelease = async (release: string, input: string, extraEnv: NodeJS.ProcessEnv, verb: string, args: string[]) => {
      const entry = join(release, productionPreload);
      const services = join(release, 'test/integration/fixtures/g5-admission-planning-preload.ts');
      return (await launchPilotWrapper(verb, input, args, {
        cwd: release, signal: t.signal, env: { ...env, ...wrapperEnv, ...extraEnv, G5_DISPATCH_PRELOAD: entry,
          G5_DISPATCH_PRELOAD_SHA256: sha256(await readFile(entry)), G5_DISPATCH_SERVICES: services,
          G5_DISPATCH_SERVICES_SHA256: sha256(await readFile(services)) },
      })).stdout;
    };
    const releaseCli = (release: string, input: string, verb: string, ...args: string[]) => launchRelease(release, input, {}, verb, args);
    const invokeRelease = async (release: string, extraEnv: NodeJS.ProcessEnv, verb: string, ...args: string[]) =>
      JSON.parse(await launchRelease(release, configPath, extraEnv, verb, args)) as unknown;
    const invokeHistorical = (verb: string, ...args: string[]) => invokeRelease(historical!, {}, verb, ...args);
    const cli = (verb: string, ...args: string[]) => historical && verb === 'await-claim'
      ? invokeHistorical(verb, ...args) : invoke([], {}, verb, ...args);
    const query = (statement: string, args: unknown[]) => withConnection(admin, sql => sql.query(statement, args));
    const restoreTurnFixture = (statement: string, args: unknown[]) => withConnection(admin, connection =>
      transaction(connection, async sql => {
        await sql.query('SET LOCAL session_replication_role=replica');
        return sql.query(statement, args);
      }));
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
    const withCloseControl = async <T>(work: () => Promise<T>) => {
      const [{ NativeConnection }, { createGoalWorker }, { GoalOrder }] = await Promise.all([
        import('@temporalio/worker'), import('../../src/temporal/worker.ts'), import('../../src/temporal/store.ts'),
      ]);
      const workerApp = postgresPool(appDsn, 2);
      try {
        const identity = await identityResolver(config, workerApp, journal, observer)('worker');
        const db = identity.broker.transactions;
        const commands = new Commands(db, { gate: new PolicyGate(identity.broker), grant: () => Promise.resolve(undefined) }, emptyGoalIntake);
        const connection = await NativeConnection.connect({ address: temporal.frontendAddress });
        try {
          const poller = await createGoalWorker({ connection, namespace, buildId: 'g5-pilot', scope: config.scope,
            environmentId: config.environmentId, order: new GoalOrder(db, identity.context, config.scope, commands),
            notifyWorkflow: () => Promise.resolve() });
          return await poller.runUntil(work);
        } finally { await connection.close(); }
      } finally { await workerApp.end(); }
    };
    const stopAuthorityKey = randomBytes(32);
    let sourcePoolsClosed = false;
    try {
      const reviewer = await resolve('owner');
      await provision(admin, async sql => {
        await sql.query('INSERT INTO v2.g5_stop_authority(environment_id,secret) VALUES ($1,$2)',
          [config.environmentId, stopAuthorityKey]);
        await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['access-control','command','planning','owner-review','execution']::v2.id[],
          privileges=privileges || ARRAY['command'] WHERE scope_id=$1 AND actor_id=$2`, [key, owner.subject.actorId]);
        if (scopedGrants) {
          const { rows } = await sql.query(`SELECT 'metering'=ANY(purposes) AS metering, 'finance'=ANY(privileges) AS finance
            FROM v2.memberships WHERE (scope_id,principal_id,actor_id)=($1,$2,$3) AND active AND role='service'`,
          [key, worker.subject.principalId, worker.subject.actorId]);
          assert.deepEqual(rows, [{ metering: !transitionMode, finance: !transitionMode }]);
        }
        await sql.query(`UPDATE v2.memberships SET purposes=purposes || $3::v2.id[],
          privileges=privileges || $4::v2.id[] WHERE scope_id=$1 AND actor_id=$2`, [key, worker.subject.actorId,
          ['command', 'planning', 'execution', 'dispatch', 'jobs', ...(!scopedGrants ? ['metering'] : [])],
          // Metered planning books its usage as the worker, so the RUN 1 worker held finance before the transition.
          ['command', 'dispatch', 'jobs', ...(!scopedGrants || transitionMode ? ['finance'] : [])]]);
        await storeGrant(sql, approval, reviewer.context);
        for (const grant of Object.values(callerGrants)) await storeGrant(sql, grant, reviewer.context);
        const peerGrants = nextGrants ?? releasePeerGrants;
        if (peerGrants) {
          for (const grant of [peerGrants.approval, ...Object.values(peerGrants.callerGrants)]) {
            await storeGrant(sql, grant, reviewer.context);
          }
        }
        if (admission || (planner && await pilotPlannerModuleAvailable())) {
          const { pilotBriefEvidence } = await import('../../src/entry/g5-pilot-planning.ts');
          await sql.query(`UPDATE v2.memberships SET purposes=purposes || ARRAY['reason','verify']::v2.id[],
            privileges=privileges || ARRAY['read','export']::v2.id[] WHERE scope_id=$1 AND actor_id IN ($2,$3)`,
          [key, worker.subject.actorId, owner.subject.actorId]);
          const brain = { version: 1, kind: 'product', scope: path.scope, brainId: plannerBrain,
            ownerPrincipalId: owner.subject.principalId, keyId: 'pilot-artifact-key' };
          await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
            [key, plannerBrain, brain.ownerPrincipalId, brain.keyId, brain]);
          const repositoryId = workspaceEntry({ scope: path.scope, repository, ref: 'refs/heads/main', tenantRoot, worktreeRoot,
            credentialRef: settings.credentialRef, allowedPaths: ['g5-proof.txt'] }).repositoryId;
          for (const id of nextGrants ? [runId, nextRunId] : [runId]) {
            const artifact = pilotBriefEvidence(pilotPlanPath(config, id), {
              runId: id, content: id + '\n', file: 'g5-proof.txt', baseSha, repositoryId, createdAt: settings.createdAt,
              expiresAt: settings.grantExpiresAt, owner: owner.subject,
            });
            const ref = artifact.evidence.ref;
            const source = { version: 1, scope: path.scope, brainId: plannerBrain, sourceId: ref.evidenceId, sourceRevision: baseSha,
              aclRevision: 1, collectorPrincipalId: owner.subject.principalId, observedAt: settings.createdAt, digest: ref.digest };
            const doc = { version: 1, scope: path.scope, brainId: plannerBrain, documentId: ref.evidenceId,
              source, digest: ref.digest, classification: 'private', freshUntil: settings.grantExpiresAt };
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
          }
        }

      });

      const { provisionPilotPlanningWindow } = await import('../../tools/g5-pilot.ts');
      const micros = reasoningApiReserveMicros(ROUTES.synthesis);
      const windowTerms = (window: string, startsAt: number, endsAt: number, maxCalls: number) => ({
        window, startsAt: new Date(startsAt).toISOString(), endsAt: new Date(endsAt).toISOString(), maxCalls,
        openRouterCapMicros: micros * 2, openRouterSecretRef: '/fixtures/pilot', claudeSecretRef: '/fixtures/pilot-critic',
      });
      const dbTime = async () => z.date().parse((await query('SELECT clock_timestamp() AS now', [])).rows[0]?.now).getTime();
      if (scopedGrants && !admission) {
        await withConnection(admin, connection => transaction(connection, async sql => {
          await sql.query('INSERT INTO v2.budget_accounts VALUES ($1,1,0)', [billingAccountId]);
          await sql.query(`INSERT INTO v2.reasoning_windows
            (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
            VALUES ($1,$2,$3,$4,$5,$6,'g3')`, [key, budgetWindow.window_id, budgetWindow.starts_at, budgetWindow.ends_at,
            budgetWindow.max_calls, budgetWindow.openrouter_cap_micros]);
        }));
      }
      if (nextGrants) {
        const start = await dbTime();
        const cutover = start + 75_000;
        const windows = [runWindow, runWindow + '-next'] as const;
        const reserve = async (runPath: typeof path, runConfig: string, window: string, otherWindow: string) => {
          const invocationId = canonicalDigest({ path: runPath, kind: 'pilot-planner' });
          const result = await invoke([], {
            G5_TEST_PLANNER_CONFIG: runConfig, G5_TEST_RESERVATION_WINDOW: window,
            G5_TEST_CROSS_WINDOW: otherWindow, G5_TEST_RESERVATION_ADMIN_DSN_FILE: config.database.bootstrap,
          }, 'prepare').catch((error: unknown) => error);
          const reservations = (await query('SELECT window_id,micros FROM v2.g3_reservations WHERE scope_id=$1 AND invocation_id=$2',
            [key, invocationId])).rows;
          t.diagnostic(JSON.stringify({ goal: runPath.goalId, window, invocationId, result: String(result), reservations }));
          assertPilotWindowPrepare(result, window, otherWindow);
          assert.deepEqual(reservations, [{ window_id: window, micros }]);
        };
        const snapshotA = async () => ({
          reservations: (await query(`SELECT * FROM v2.g3_reservations WHERE scope_id=$1 AND window_id=$2
            ORDER BY invocation_id`, [key, windows[0]])).rows,
          ledger: (await query(`SELECT u.* FROM v2.usage_ledger u JOIN v2.g3_reservations r USING (scope_id,invocation_id)
            WHERE r.scope_id=$1 AND r.window_id=$2 ORDER BY u.invocation_id,u.record_id`, [key, windows[0]])).rows,
          approvals: (await query(`SELECT * FROM v2.approvals WHERE scope_id=$1 AND goal_id=$2 ORDER BY decision_sequence`,
            [key, path.goalId])).rows,
          audit: (await query(`SELECT * FROM v2.audit WHERE scope_id=$1 AND goal_id=$2 ORDER BY sequence`,
            [key, path.goalId])).rows,
          window: (await query(`SELECT *
            FROM v2.reasoning_windows WHERE scope_id=$1 AND window_id=$2`, [key, windows[0]])).rows,
          manifests: (await query(`SELECT t.body,t.digest,e.enabled FROM v2.tool_manifests t JOIN v2.tool_enablement e
            USING (scope_id,manifest_id,manifest_version) WHERE t.scope_id=$1 AND t.manifest_version=$2 ORDER BY t.manifest_id`,
          [key, launcherTool('openrouter', windows[0]).manifestVersion])).rows,
        });
        const approvedA = windowTerms(windows[0], start - 60_000, cutover, 5);
        const approvedB = windowTerms(windows[1], cutover, cutover + 600_000, 5);
        const nextConfig = await files.file('g5-dispatch-next.json', JSON.stringify({
          ...config, dispatch: { ...settings, runId: nextRunId },
        }));
        const provisionRun = async (dispatch: typeof settings, approved: typeof approvedA) => {
          const { app, doctor, provision } = config.database;
          const runConfig = await files.file('g5-window-provision.json', JSON.stringify({
            ...config, database: { app, doctor, provision }, dispatch,
          }));
          const input = await files.file('approved-' + approved.window + '.json', JSON.stringify(approved));
          const { stdout } = await exec(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
            files.testPinPath, 'provision-planning-window', runConfig, input], { signal: t.signal });
          assert.deepEqual(JSON.parse(stdout), { scope: config.scope, window: approved.window });
        };
        await provisionRun(settings, approvedA);
        const initialA = await snapshotA();
        assert.equal(initialA.window.length, 1);
        assert.equal(initialA.manifests.length, 2);
        await provisionRun(settings, approvedA);
        await assert.rejects(provisionRun(settings, { ...approvedA, maxCalls: 6 }), /planning_window_conflict/u);
        await assert.rejects(provisionRun(settings, { ...approvedA, claudeSecretRef: '/fixtures/changed' }),
          /planning_manifest_conflict/u);
        await provisionRun({ ...settings, runId: nextRunId }, approvedB);
        const envA = { G5_TEST_PLANNER_CONFIG: configPath, G5_TEST_RESERVATION_WINDOW: windows[0],
          G5_TEST_WINDOW_APPROVAL: '1', G5_TEST_PLANNER_CRITIQUE: '1' };
        const prepared = receipt.parse(await invoke([], { ...envA, G5_TEST_CROSS_WINDOW: windows[1],
          G5_TEST_RESERVATION_ADMIN_DSN_FILE: config.database.bootstrap }, 'prepare'));
        const card = z.object({ reviewId: z.uuid(), planDigest: digest }).parse(await invoke([], envA, 'review', path.goalId));
        assert.equal(card.planDigest, prepared.planDigest);
        const claims = { goalId: path.goalId, ...card, expiresAt: new Date(Date.now() + 120_000).toISOString() };
        const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), files.ownerKey.privateKey).toString('base64url');
        await invoke([], envA, 'approve', path.goalId, card.reviewId, card.planDigest, claims.expiresAt, signature);
        const spentA = await snapshotA();
        assert.partialDeepStrictEqual(spentA.window, [{ calls: 1, reserved_micros: micros }]);
        assert.equal(spentA.reservations.length, 1);
        assert.ok(spentA.ledger.some(row => row.kind === 'settlement'));
        assert.equal(spentA.approvals.length, 1);
        assert.ok(spentA.audit.length);
        await provisionRun(settings, approvedA);
        assert.deepEqual(await snapshotA(), spentA);

        await t.test('F-01 spent RUN cannot provision an alias for a later interval', async () => {
          const alias = windowTerms('unbound-alias', cutover + 600_000, cutover + 900_000, 5);
          await assert.rejects(provisionRun(settings, alias), /pilot_window_binding/u);
          assert.equal((await query('SELECT 1 FROM v2.reasoning_windows WHERE scope_id=$1 AND window_id=$2',
            [key, alias.window])).rowCount, 0);
          assert.equal((await query('SELECT 1 FROM v2.tool_manifests WHERE scope_id=$1 AND manifest_version=$2',
            [key, launcherTool('openrouter', alias.window).manifestVersion])).rowCount, 0);
        });

        await approveCustody(nextGrants.approval, nextPath, { ...callerGrants, ...nextGrants.callerGrants });
        assert.ok(await dbTime() < cutover, 'A must still have an active budget for the negative case');
        const wrongWindow = await invoke([], { G5_TEST_PLANNER_CONFIG: nextConfig, G5_TEST_RESERVATION_WINDOW: windows[0],
          G5_PILOT_WINDOW: windows[0] }, 'prepare').catch((error: unknown) => error);
        await t.test('F-02 B cannot start planning on the active window of A', async () => {
          assert.match(String(wrongWindow), /BLOCKED pilot_window_binding/u);
          assert.equal((await query('SELECT 1 FROM v2.pilot_planning_envelopes WHERE scope_id=$1 AND goal_id=$2',
            [key, nextPath.goalId])).rowCount, 0);
        });
        await t.test('F-03 a rejected B leaves the spent window and history of A intact', async () => {
          assert.deepEqual(await snapshotA(), spentA);
        });
        await delay(Math.max(0, cutover - await dbTime()) + 100, undefined, { signal: t.signal });
        await reserve(nextPath, nextConfig, windows[1], windows[0]);
        assert.deepEqual(await snapshotA(), spentA);
        assert.deepEqual((await query(`SELECT window_id,calls,reserved_micros FROM v2.reasoning_windows
          WHERE scope_id=$1 ORDER BY starts_at`, [key])).rows,
        windows.map(window => ({ window_id: window, calls: 1, reserved_micros: micros })));
        return;
      }
      if (admission || (planner && await pilotPlannerModuleAvailable())) {
        const now = await dbTime();
        await provisionPilotPlanningWindow(admin, config, { ...windowTerms(runWindow, now - 60_000, now + 600_000,
          planner === 'resume' || critic?.[0] === 'prestart-retry' ? 6 : critic || admission ? 5 : 1),
          openRouterCapMicros: planner === 'resume' ? 2 * micros : micros });
      }

      const saveHostFile = async (name: string, content: string | Buffer) => realpath(await files.file(name, content));
      async function executionHost(worktree: string, exportedRequest: string, manifestFile: string, proofFile: string) {
        await saveHostFile('.codex/auth.json', '{"fixture":"codex-auth"}');
        const installation = fixtureInstallation();
        const effects = join(hostRoot, 'effects.json');
        return { G5_TEST_ROOT: hostRoot, G5_TEST_TREE: worktree, G5_TEST_EFFECTS: effects, G5_TEST_REQUEST: exportedRequest,
          ...(!revisionCase && { G5_TEST_VERIFICATION_DB_FILE: config.database.bootstrap,
            G5_TEST_VERIFICATION_CREDENTIALS: await saveHostFile('fixture-verification.json', JSON.stringify({
              dsn: await dsn(config.database.verification!),
              privateKey: files.ownerKey.privateKey.export({ type: 'pkcs8', format: 'pem' }), policyVersion: config.rolePolicy.policyId,
            })) }),
          G5_TEST_PROOF_CONTENT: runId, G5_MANIFEST_PATH: manifestFile, G5_WORKER_PROOF: proofFile,
          G5_WORKER_PUBLIC_KEY: await realpath(workerProofPublicKey),
          G5_POLICY_PATH: await saveHostFile('execution-policy.json', JSON.stringify({ environmentId: config.environmentId, rolePolicy: config.rolePolicy })),
          G5_PG_CONFIG_PATH: await saveHostFile('execution-pg.json', JSON.stringify({ url: appDsn })),
          G5_JOURNAL_ROOT: config.custody.directory, G5_JOURNAL_WITNESS: config.custody.witness, G5_JOURNAL_KEY: config.custody.keyFile,
          G5_STOP_AUTHORITY_KEY: await saveHostFile('stop-authority.key', stopAuthorityKey),
          G5_USAGE_BINDING_PATH: await saveHostFile('builder-usage.json', JSON.stringify(usageBinding)),
          G5_INVENTORY_ROOT: attempt.inventoryRoot, G5_LEDGER_PATH: attempt.ledgerPath, G5_ARTIFACT_ROOT: join(stateRoot, 'artifacts'),
          G5_SLOT_PATH: join(stateRoot, 'slots.sqlite'), G5_CREDENTIAL_STATE: join(stateRoot, 'credentials'),
          G5_CREDENTIAL_REF: settings.credentialRef, G5_CREDENTIAL_TENANT: canonicalDigest(config.scope),
          G5_DOCKER_BINARY: join(hostRoot, 'fixture-docker'), G5_COLIMA_BINARY: join(hostRoot, 'fixture-colima'),
          G5_HOST_ID: attempt.hostId, G5_DAEMON_ID: attempt.daemonId, G5_BOOT_ID: attempt.bootId, G5_EGRESS_PREFIX: 'g5-fixture',
          G5_WORKLOAD_IMAGE: `sha256:${'a'.repeat(64)}`, G5_EGRESS_IMAGE: `sha256:${'b'.repeat(64)}`,
          G5_GITHUB_APP_ID: '5992876', G5_GITHUB_INSTALLATION_ID: String(pilotTarget.installationId),
          G5_GITHUB_REPOSITORY_ID: String(pilotTarget.repositoryId), G5_DOCKER_SOCKET: 'unix:///Users/gogo-exec/.colima/g5/docker.sock',
          G5_GITHUB_TOKEN_PATH: await saveHostFile('installation.json', installation.bundle()),
          G5_GITHUB_RECEIPT_PUBLIC_KEY: await saveHostFile('installation.pub', installation.pin),
        };
      }
      if (admission) {
        if (admission === 'transition') {
          assert.ok(transitionMode && targetPolicy);
          // RUN 1 shape: one metered plan, one approval and one claim that expires before any lease.
          const runKeys = keys.slice(0, 2);
          // The production create stages the brief that the metered planner reads. The alias is removed below.
          const registry = loadRouteRegistry();
          const legacy = registry.roles.challenger.allow.find(value => value.model === 'claude-fable-5-2');
          assert.ok(legacy);
          registry.roles.challenger.default = legacy;
          const firstPrepare = await invoke([], { V2_REASONING_ROUTE_REGISTRY: JSON.stringify(registry) }, 'prepare');
          const activeRegistry = loadRouteRegistry();
          const alternate = activeRegistry.roles.challenger.allow.find(route => route.model === 'claude-opus-5-5');
          assert.ok(alternate);
          activeRegistry.roles.challenger.default = alternate;
          env.V2_REASONING_ROUTE_REGISTRY = JSON.stringify(activeRegistry);
          const prepared = receipt.parse(firstPrepare);
          const { logicalRunId } = requestIdentity.parse(firstPrepare);
          const card = z.object({ reviewId: z.uuid(), planDigest: digest }).parse(await cli('review', path.goalId));
          assert.equal(card.planDigest, prepared.planDigest);
          const cardClaims = { goalId: path.goalId, reviewId: card.reviewId, planDigest: card.planDigest,
            expiresAt: new Date(Date.now() + 120_000).toISOString() };
          const approved = z.object({ event: z.object({ reference: z.object({ evidenceId: id }) }) }).parse(await cli('approve',
            cardClaims.goalId, cardClaims.reviewId, cardClaims.planDigest, cardClaims.expiresAt,
            sign(null, Buffer.from(canonicalDigest(cardClaims), 'ascii'), files.ownerKey.privateKey).toString('base64url')));
          const approvalId = approved.event.reference.evidenceId;
          const plans = (await query('SELECT body FROM v2.plan_versions WHERE (scope_id,goal_id)=($1,$2)', runKeys)).rows;
          assert.equal(plans.length, 1);
          const plan = PlanVersionSchema.parse(plans[0]?.body);
          assert.equal(planDigest(plan), prepared.planDigest);
          assert.ok(plan.pinnedModels.some(pin => pin.provider === 'claude' && pin.model === 'claude-fable-5-2'));
          if (callerReissue) {
            const { routeChangeSigningBytes, RouteChangeClaims } = await import('../../src/persistence/g5-owner-key.ts');
            const claims = RouteChangeClaims.parse({
              version: 1, environmentId: config.environmentId, scope: path.scope, goalId: path.goalId, runId,
              role: 'challenger', planDigest: prepared.planDigest, registryDigest: canonicalDigest(activeRegistry),
              expectedRevision: 0, before: legacy, after: activeRegistry.roles.challenger.default,
              nonce: 'run-one-needs-successor', expiresAt: new Date(Date.now() + 60_000).toISOString(),
            });
            const proof = await files.file('run-one-route-change.json', JSON.stringify({ claims,
              signature: sign(null, routeChangeSigningBytes(claims), files.ownerKey.privateKey).toString('base64url') }));
            await assert.rejects(cli('route-change', proof), /BLOCKED role_route_requires_successor/u);
            assert.equal((await query('SELECT 1 FROM v2.goal_role_routes WHERE (scope_id,goal_id)=($1,$2)', runKeys)).rowCount, 0);
          }
          const predecessor = 'transition-predecessor';
          assert.partialDeepStrictEqual(await cli('await-claim', path.goalId, prepared.planDigest, String(prepared.scopeEpoch), predecessor),
            { admitted: true });
          await query(`UPDATE v2.scheduler_claims SET expires_at=clock_timestamp()-interval '1 second'
            WHERE (scope_id,goal_id,request_id)=($1,$2,$3)`, [...runKeys, predecessor]);
          const decision = ApprovalSchema.parse((await query('SELECT body FROM v2.approvals WHERE (scope_id,goal_id,approval_id)=($1,$2,$3)',
            [...runKeys, approvalId])).rows[0]?.body);
          assert.equal(decision.approvalId, approvalId);
          const rootIds = prepared.builderGrants.map(ref => ref.grantId);
          assert.equal(decision.authorization.grantId, approval.grantId);
          const expired = new Date(Date.parse(decision.decidedAt) + 1).toISOString();
          assert.equal((await query(`UPDATE v2.grants
            SET expires_at=$3::text::timestamptz,body=jsonb_set(body,'{expiresAt}',to_jsonb($3::text))
            WHERE scope_id=$1 AND grant_id=ANY($2::text[]) AND clock_timestamp()>$3::text::timestamptz`,
          [key, [...rootIds, decision.authorization.grantId], expired])).rowCount, 3);
          // The inventory of RUN 1: dev/test-evidence/agentic-v2/run1-inventory-20261206T085941Z/pg.json.
          assert.deepEqual((await query(`SELECT
            (SELECT count(*)::int FROM v2.plan_versions WHERE (scope_id,goal_id)=($1,$2)) AS plans,
            (SELECT count(*)::int FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2)) AS approvals,
            (SELECT count(*)::int FROM v2.scheduler_claims WHERE (scope_id,goal_id)=($1,$2)
              AND disposition='active' AND expires_at<=clock_timestamp()) AS expired_claims,
            (SELECT count(*)::int FROM v2.scheduler_claims WHERE (scope_id,goal_id)=($1,$2)) AS claims,
            (SELECT count(*)::int FROM v2.leases WHERE (scope_id,goal_id)=($1,$2)) AS leases,
            (SELECT count(*)::int FROM v2.executions WHERE (scope_id,goal_id)=($1,$2)) AS executions,
            (SELECT count(*)::int FROM v2.usage_reservations WHERE (scope_id,goal_id)=($1,$2)) AS reservations,
            (SELECT count(*)::int FROM v2.pilot_planner_turns WHERE (scope_id,goal_id)=($1,$2)) AS planner_turns,
            (SELECT count(*)::int FROM v2.pilot_critic_turns WHERE (scope_id,goal_id)=($1,$2) AND lease_closed) AS critic_turns`,
          runKeys)).rows, [{ plans: 1, approvals: 1, expired_claims: 1, claims: 1, leases: 0, executions: 0, reservations: 5,
            planner_turns: 1, critic_turns: 4 }]);
          const checkpointBefore = await cli('resume-checkpoint', path.goalId);
          assert.partialDeepStrictEqual(checkpointBefore, { manifest: { stepCursor: null, planDigest: prepared.planDigest, approvalId,
            claimRequestId: predecessor }, projection: { resumeFrom: 'claim_successor' } });
          await files.file('transition-checkpoint.json', JSON.stringify(checkpointBefore));
          const history = async () => {
            const connection = Connection.lazy({ address: temporal.frontendAddress });
            try {
              const run = new Client({ connection, namespace }).workflow.getHandle(logicalRunId);
              return { runId: (await run.describe()).runId, events: (await run.fetchHistory()).events ?? [] };
            } finally { await connection.close(); }
          };
          const temporalBefore = await history();
          assert.ok(temporalBefore.events.length > 0);
          const callsBefore = await readFile(admissionModelTrace, 'utf8');
          assert.deepEqual(callsBefore.trim().split('\n').toSorted(), ['critic', 'critic', 'critic', 'critic', 'planner']);
          // Recreate the legacy unbound snapshot shape while preserving the committed create receipt.
          await query("DELETE FROM v2.request_revisions WHERE (environment_id,scope_id,request_id)=($1,$2,$3)",
            [config.environmentId, key, runId]);
          await query("DELETE FROM v2.request_bindings WHERE (scope_id,goal_id)=($1,$2)", runKeys);
          await Promise.all([app.end(), observer.end()]);
          sourcePoolsClosed = true;
          // Snapshot the installed pre-#440 deployment binding for the terminal rehearsal.
          const reissuePredecessors = {
            'goal.create': callerGrantRef(callerGrants['goal.create']!),
            'goal.control.owner': callerGrantRef(callerGrants['goal.control.owner']!),
            'goal.read': callerGrantRef(callerGrants['goal.read']!),
          };
          // The unbound legacy rehearsal uses the same expiry for all three kit caller grants.
          const expiredLegacyCreateGrantId = transitionMode === 'caller-proofs' || transitionMode === 'caller-legacy-resume'
            ? reissuePredecessors['goal.create'].grantId : undefined;
          const expireCallers = (ids: string[]) => query(`UPDATE v2.grants
            SET expires_at=$3::text::timestamptz,body=jsonb_set(body,'{expiresAt}',to_jsonb($3::text))
            WHERE scope_id=$1 AND grant_id=ANY($2::text[]) AND clock_timestamp()>$3::text::timestamptz`, [key, ids, expired]);
          if (callerReissue) {
            const expiredCallerIds = [reissuePredecessors['goal.control.owner'].grantId, reissuePredecessors['goal.read'].grantId];
            if (expiredLegacyCreateGrantId) expiredCallerIds.push(expiredLegacyCreateGrantId);
            assert.equal((await expireCallers(expiredCallerIds)).rowCount, expiredCallerIds.length);
            for (const [operation, grant] of Object.entries(callerGrants)) {
              if (expiredCallerIds.includes(grant.grantId)) callerGrants[operation] = { ...grant, expiresAt: expired };
            }
          }
          const historicalPin = transitionMode !== 'denial-race';
          const from = historicalPin ? legacyDeploymentPolicyDigest(transitionSource(targetPolicy)) : config.policyDigest;
          if (historicalTransition) {
            assert.equal(from, legacyPilotPolicyDigest);
            assert.equal((await query(`UPDATE v2.deployment SET policy_digest=$1
              WHERE singleton AND environment_id=$2 AND policy_digest=$3`,
            [from, config.environmentId, config.policyDigest])).rowCount, 1);
          }
          const database = await restoreTransitionDatabase(admin, config, files.file);
          const clone = postgresPool(await dsn(database.bootstrap!), 2);
          t.after(() => clone.end());
          const source = { ...config, database, policyDigest: from, rolePolicy: transitionSource(targetPolicy) };
          const to = rolePolicyDigest(targetPolicy);
          const identitySource = { ...source, identities: {
            ...source.identities, owner: { ...source.identities.owner, publicKeyFile: files.config.identities.owner.publicKeyFile },
          } };
          if (historicalTransition) {
            assert.notEqual(rolePolicyDigest(source.rolePolicy), from);
            source.identities = await resignTransitionIdentities(identitySource, from, files.ownerKey.privateKey, files.workerKey.privateKey,
              (name, body) => files.file('historical-' + name, body));
          }
          const identities = await resignTransitionIdentities(identitySource, to, files.ownerKey.privateKey, files.workerKey.privateKey, files.file);
          const target = { ...source, identities, rolePolicy: targetPolicy, policyDigest: to };
          const withCliConfig = async <T>(current: PilotConfig, verb: string, run: (configFile: string) => Promise<T>) => {
            const { database, temporal } = current;
            const inputs = verb === 'doctor' ? { ...current, database: { app: database.app, doctor: database.doctor },
              temporal: { ...temporal, persistence: { ...temporal.persistence, passwordFile: undefined },
                visibility: { ...temporal.visibility, passwordFile: undefined } } } : current;
            const input = await mkdtemp(join(hostRoot, 'transition-config-'));
            const configFile = join(input, 'pilot.json');
            await writeFile(configFile, JSON.stringify(inputs), { mode: 0o600 });
            try { return await run(configFile); }
            finally { await rm(input, { recursive: true, force: true }); }
          };
          const configCli = (current: PilotConfig, verb: string, ...args: string[]) => withCliConfig(current, verb,
            async configFile => ['transition-deployment', 'commission', 'doctor'].includes(verb)
                ? JSON.parse((await exec(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
                  files.testPinPath, verb, configFile, ...args], { signal: t.signal })).stdout) as unknown
                : await invoke([], transitionDispatchEnv(configFile), verb, ...args));
          const baseCli = (release: string, verb: string, ...args: string[]) => withCliConfig(target, verb,
            configFile => releaseCli(release, configFile, verb, ...args));
          const replayCreate = async (successor: ReturnType<typeof callerGrantRef>) => {
            const { rows: [saved] } = await withConnection(clone, sql => sql.query(`SELECT i.request_hash, i.body AS event, g.body AS goal
              FROM v2.inbox i JOIN v2.goals g USING (scope_id, goal_id)
              WHERE (i.scope_id,i.goal_id)=($1,$2) AND i.body->>'sequence'='1'`, runKeys));
            const { commandId, eventId, correlationId } = EventSchema.parse(saved?.event);
            const command = CommandSchema.parse({ kind: 'create_goal', path: goalPath, goal: saved?.goal, expectedRevision: 0,
              commandId, eventId, correlationId, request: { requestNamespace: pilotRequestNamespace, requestId: runId, requestRevision: 1 } });
            assert.equal(canonicalDigest(command), saved?.request_hash);
            const app = postgresPool(await dsn(target.database.app), 1);
            const observer = postgresPool(await dsn(target.database.doctor), 1);
            try {
              const owner = await identityResolver(target, app, journal, observer)('owner');
              const commands = new Commands(owner.broker.transactions,
                { gate: new PolicyGate(owner.broker), grant: () => Promise.resolve(successor) }, emptyGoalIntake);
              return await commands.execute(owner.context, command, target.environmentId);
            } finally { await Promise.all([app.end(), observer.end()]); }
          };
          const withProjection = async (current: PilotConfig, work: () => Promise<void>) => {
            const [{ NativeConnection }, { createGoalWorker }, { GoalOrder }] = await Promise.all([
              import('@temporalio/worker'), import('../../src/temporal/worker.ts'), import('../../src/temporal/store.ts'),
            ]);
            const app = postgresPool(await dsn(current.database.app), 2);
            const observer = postgresPool(await dsn(current.database.doctor), 1);
            try {
              const identity = await identityResolver(current, app, journal, observer)('worker');
              const broker = identity.broker.transactions;
              const commands = new Commands(broker, { gate: new PolicyGate(identity.broker), grant: (_context, { operation }) => {
                const grant = callerGrants[operation];
                return Promise.resolve(grant && GrantRefSchema.parse({ grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch }));
              } }, emptyGoalIntake);
              const connection = await NativeConnection.connect({ address: temporal.frontendAddress });
              try {
                const poller = await createGoalWorker({ connection, namespace, buildId: 'g5-pilot', scope: config.scope,
                  environmentId: current.environmentId, order: new GoalOrder(broker, identity.context, config.scope, commands),
                  notifyWorkflow: () => Promise.resolve() });
                await poller.runUntil(work);
              } finally { await connection.close(); }
            } finally { await Promise.all([app.end(), observer.end()]); }
          };
          const fromCustody = callerReissue
            ? await approveCustody(approval, path, callerGrants, undefined, undefined, from, 'custody-from.json') : undefined;
          const fixture = { source, target, admin: clone, file: files.file, configCli,
            cli: (verb: string, ...args: string[]) => configCli(source, verb, ...args),
            plan, approvalId, logicalRunId, ownerKey: files.ownerKey,
            deferLegacyBind: transitionMode === 'caller-legacy-resume',
            ...(expiredLegacyCreateGrantId && { expiredLegacyCallers: {
              createGrantId: expiredLegacyCreateGrantId, expiresAt: expired,
              grantIds: Object.values(reissuePredecessors).map(ref => ref.grantId),
            } }),
            prepareTargetCustody: async () => { await approveCustody(approval, path, callerGrants, undefined, undefined, to); },
            withProjection };
          if (transitionMode === 'denial-race') {
            // Commit a real old-digest edge in the original DB. The restore clone
            // retains the snapshot from before that edge for the race and rollback checks.
            await cli('prepare', '--bind-legacy');
            const draft = await cli('renew-export', path.goalId, 'agent', 'old-agent-successor', 'old-renew-agent', 'old-agent-nonce', '1200');
            const ownerPrivate = await files.file('old-renew-owner.key', files.ownerKey.privateKey.export({ type: 'pkcs8', format: 'pem' }));
            const signOldRenewal = pilotArtifactSigner(hostRoot, ownerPrivate, files.config.identities.owner.publicKeyFile, t.signal);
            await withProjection(config, async () => {
              await cli('renew', path.goalId, await signOldRenewal('renew', 'old-agent', draft));
              await waitForCondition(AbortSignal.any([t.signal, AbortSignal.timeout(15_000)]), async () => (await query(`SELECT 1
                FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) AND sequence=workflow_sequence`, runKeys)).rowCount === 1, 25);
            });
            await rehearsalTransition(t, 'prior-edge', { ...fixture, admin, source: config,
              target: { ...target, database: config.database }, cli });
          }
          if (transitionMode === 'preplan') {
            const { preplanFixture } = await import('./g5-preplan-close.ts');
            const legacy = await preplanFixture(t, { ...source, policyDigest: config.policyDigest }, files, clone);
            const old = await legacy.withWorker(() => legacy.create('retired-preplan-pilot', true, { from, productionCustody: true }));
            const identities = await resignTransitionIdentities(identitySource, from, files.ownerKey.privateKey, files.workerKey.privateKey,
              (name, body) => files.file('preplan-historical-' + name, body));
            await old.updateConfig({ ...old.config, identities, policyDigest: from });
            await withConnection(clone, async sql => {
              assert.equal((await sql.query(`UPDATE v2.deployment SET policy_digest=$1
                WHERE singleton AND environment_id=$2 AND policy_digest=$3`, [from, config.environmentId, config.policyDigest])).rowCount, 1);
            });
            await old.configureProductionCustody();
            const legacyProof = await old.makeProof({}, true, true);
            const legacyDigest = canonicalDigest(JSON.parse(await readFile(legacyProof, 'utf8')));
            const error: unknown = await old.close(legacyProof).then(
              () => assert.fail('legacy proof unexpectedly closed with an expired grant'), (failure: unknown) => failure,
            );
            assert.match(String(error), /preplan_cancel/u);
            const denial = await withConnection(clone, sql => sql.query(`SELECT outcome,code,grant_id
              FROM v2.policy_decisions WHERE scope_id=$1 AND correlation_id=$2`, [old.keys[0], legacyDigest]));
            assert.deepEqual(denial.rows, [{ outcome: 'deny', code: 'grant_invalid_or_expired', grant_id: old.grantId }]);
            assert.equal((await old.head()).sequence, 1);
            // Run the fixture-only changes on aed6c3b to report a failing close after checking the denial.
            if (process.env.G5_TEST_PREPLAN_FAIL_BEFORE === '1') {
              t.diagnostic(JSON.stringify({ base: 'aed6c3b', stage: 'preplan_cancel', denial: denial.rows, sequence: 1 }));
              throw error;
            }
            assert.deepEqual(await old.issuances(), []);
            await rehearsalTransition(t, transitionMode, fixture, {
              grantId: 'g5-preplan-close-' + old.proofDigest,
              async run() {
                const [one, two] = await Promise.all([old.close(), old.close()]);
                assert.deepEqual(one, two);
                await old.assertClosed();
                t.diagnostic(JSON.stringify({ issuance: await old.assertIssuance(), terminal: one }));
              },
            });
            return;
          }
          await rehearsalTransition(t, transitionMode === 'denial-race' ? 'denial-race' : 'terminal', fixture);
          if (callerReissue) {
            assert.ok(fromCustody);
            if (transitionMode === 'caller-resume') {
              // Preserve first-issuance coverage with the already-bound request.
              const createId = reissuePredecessors['goal.create'].grantId;
              assert.equal((await withConnection(clone, sql => sql.query(`UPDATE v2.grants
                SET expires_at=$3::text::timestamptz,body=jsonb_set(body,'{expiresAt}',to_jsonb($3::text))
                WHERE scope_id=$1 AND grant_id=$2 AND clock_timestamp()>$3::text::timestamptz`, [key, createId, expired]))).rowCount, 1);
            }
            const { exerciseCallerGrantReissue } = await import('./g5-caller-grant-reissue.ts');
            await exerciseCallerGrantReissue(t, {
              ...fixture, mode: transitionMode, predecessor, predecessors: reissuePredecessors,
              baseCli, replayCreate,
              rootIds: [...rootIds, decision.authorization.grantId], checkpointBefore, fromCustody,
              setCustody(custodyPath, checksum) {
                env.G5_APPROVED_CUSTODY_PLAN = custodyPath;
                env.G5_APPROVED_CUSTODY_DIGEST = checksum;
              },
              modelCalls: () => readFile(admissionModelTrace, 'utf8'),
            });
            assert.equal((await history()).runId, temporalBefore.runId);
            assert.equal(await readFile(admissionModelTrace, 'utf8'), callsBefore);
            return;
          }
          if (transitionMode === 'denial-race') return;
          appDsn = await dsn(target.database.app);
          Object.assign(config, target);
          await completeTransitionRun(t, fixture, predecessor, checkpointBefore, signing.privateKey, costCenterId, executionHost,
            async (manifest, effects) => {
              const { readReceipt, reconcileAttempt } = await import('../../tools/g5-pilot-attempt.ts');
              const activeApp = postgresPool(appDsn, 1);
              const activeObserver = postgresPool(await dsn(target.database.doctor), 1);
              const control = postgresPool(await dsn(target.database.control!), 1);
              try {
                const worker = await identityResolver(target, activeApp, journal, activeObserver)('worker');
                const local = await worker.broker.transactions.run(worker.context, { purpose: 'dispatch', action: 'read' },
                  sql => readReceipt(settings, manifest, pilotTarget, sql));
                const broker = new ConnectionBroker(control, journal, true, target);
                await reconcileAttempt(settings, manifest, pilotTarget, local, (_target, ref, file) => {
                  assert.equal(effects.ref, ref);
                  return Promise.resolve({ refSha: effects.sha, parents: git('show', '--format=%P', '-s', effects.sha).split(' '),
                    content: git('show', effects.sha + ':' + file),
                    pulls: [{ sha: effects.sha, number: 7, url: 'https://github.com/' + pilotTarget.owner + '/' + pilotTarget.repo + '/pull/7' }] });
                }, target.environmentId, work => broker.run(worker.context, { purpose: 'execution', action: 'read' }, work));
              } finally { await Promise.all([activeApp.end(), activeObserver.end(), control.end()]); }
            });
          const temporalAfter = await history();
          assert.equal(temporalAfter.runId, temporalBefore.runId);
          assert.equal(temporalAfter.events.filter(event => event.workflowExecutionCompletedEventAttributes).length, 1);
          assert.equal(await readFile(admissionModelTrace, 'utf8'), callsBefore);
          t.diagnostic('planner calls delta=0, critic calls delta=0');
          return;
        }
        const control = finding && finding !== 'A-03' ? postgresPool(await dsn(config.database.control!), 1) : undefined;
        if (control) t.after(() => control.end());
        const authority = finding && finding !== 'A-01' && finding !== 'A-04' ? {
          finding, control: new ConnectionBroker(control ?? app, journal, !!control, config),
          workerBroker: new ConnectionBroker(app, journal, false, config), worker: (await resolve('worker')).context, owner: reviewer.context, grant: callerGrants['goal.control.owner']!,
        } : undefined;
        await verifyPilotAdmission(t, admission, config, admin, query, cli,
          (goalId, approvalId) => invoke([], { G5_TEST_EXECUTION_DAEMON: 'unavailable-daemon' }, 'run-card', goalId, approvalId),
          files.ownerKey, approval.grantId,
          admissionModelTrace, async claims => {
            const control = postgresPool(await dsn(config.database.control!), 1);
            try {
              const broker = new ConnectionBroker(control, journal, true, config);
              const proof = { claims, signature: sign(null, runRenewalBytes(claims), files.ownerKey.privateKey).toString('base64url') };
              return await broker.run(reviewer.context, { purpose: 'execution', action: 'read' }, sql =>
                sql.query('SELECT v2.record_run_renewal($1,$2,$3)', [path.goalId, claims.predecessorGrantRef, proof]));
            } finally { await control.end(); }
          }, async (args, hooks) => {
            const attemptCli = historical && hooks?.prePublish ? invokeHistorical : cli;
          const { worktree, requestFile, manifestFile } = z.object({ worktree: z.string(), requestFile: z.string(),
            manifestFile: z.string() }).parse(await attemptCli('export', ...args));
          const manifest = G5ManifestSchema.parse(await readJson(manifestFile));
          const { request } = manifest;
          const reviewFile = join(handoff, request.attemptId + '-review.json');
          const expiry = new Date(Date.now() + 540_000).toISOString();
          await attemptCli('attest-export', ...args, expiry, '--out', reviewFile);
          const { claims } = G5AttemptReviewSchema.parse(await readJson(reviewFile));
          const response = await files.file('g5-attestation-handoff/' + request.attemptId + '-signature.json', JSON.stringify({
            claims, signature: sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), signing.privateKey).toString('base64url'),
          }));
          await attemptCli('attest-import', ...args, '--in', response);
          const { proofFile } = z.object({ proofFile: z.string() }).parse(await attemptCli('attest', ...args, expiry));
          const hostEnv = await executionHost(worktree, requestFile, manifestFile, proofFile);
          if (usesD1Legacy(admission)) hostEnv.G5_LEDGER_PATH = join(legacyExecutorState, 'publish.sqlite');
          // Keep the fake daemon transport current, even when the production entry is historical.
          const driver = fileURLToPath(new URL('./fixtures/g5-preload-driver.ts', import.meta.url));
          const run = (overrides: NodeJS.ProcessEnv = {}) => exec(process.execPath, ['--import', 'tsx', '--import', driver,
            '--import', './src/entry/g5-host-preload.ts', 'src/entry/execution.ts', requestFile],
          { cwd: hooks?.prePublish && historical ? historical : process.cwd(), env: { ...process.env, ...hostEnv,
            ...(admission === 'post-push-successor' && { G5_TEST_REMOTE_LOG: join(hostRoot, 'publish-remote.jsonl') }),
            ...overrides }, signal: t.signal });
          let readToken: Promise<string> | undefined;
          const readbackEnv = async () => {
            const claims = { ...fixtureInstallation().claims, permissions: { contents: 'read', pull_requests: 'read' } };
            const tokenFile = await (readToken ??= saveHostFile('read-token.json', JSON.stringify({ token: fixtureToken, receipt: { claims,
              signature: sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), files.ownerKey.privateKey).toString('base64url') } })));
            return { ...hostEnv, G5_GITHUB_READ_TOKEN_FILE: tokenFile };
          };
          const releaseReceipt = historical && hooks?.prePublish ? legacyReceiptBytes(legacyDeploymentReceipt(request, config)) : undefined;
          const deploymentReceipt = releaseReceipt && join(config.custody.directory, 'legacy-deployment-' + request.attemptId + '.json');
          const receiptConfig = deploymentReceipt && releaseReceipt ? await files.file('legacy-resume-config.json',
            JSON.stringify({ ...config, legacyDeploymentReceiptDigest: sha256(releaseReceipt) })) : undefined;
          if (deploymentReceipt && releaseReceipt) await writeFile(deploymentReceipt, releaseReceipt, { flag: 'wx', mode: 0o600 });
          const readback = async (env: NodeJS.ProcessEnv, verb: string, ...params: string[]) => invoke([], {
            ...await readbackEnv(), ...(receiptConfig && { G5_TEST_DISPATCH_CONFIG: receiptConfig }), ...env,
          }, verb, ...params);
          const recover = () => readback({}, 'reconcile', ...args);
          if (hooks?.prePublish) {
            await assert.rejects(run({ G5_TEST_EMPTY_DIFF: '1' }), (error: Error & { stdout?: string }) => {
              assert.deepEqual(JSON.parse(error.stdout ?? ''), { status: 'blocked', reason: 'publish_diff_denied' });
              return true;
            });
            assert.partialDeepStrictEqual(await readJson(hostEnv.G5_TEST_EFFECTS), { launches: 1, pushes: 0, pulls: 0 });
            // Both concurrent readers use the same signed transport inputs.
            await hooks.prePublish({ request, artifacts: hostEnv.G5_ARTIFACT_ROOT, manifestFile, requestFile, readback,
              ...(deploymentReceipt && { deploymentReceipt }),
              ...(resumeBaseline && { baselineReadback: async (verb: string, ...params: string[]) =>
                invokeRelease(resumeBaseline, await readbackEnv(), verb, ...params) }),
            });
            return;
          }
          if (hooks?.losePush) {
            const barrier = join(hostRoot, 'publish-barrier');
            const hide = barrier + '.hidden';
            const remoteLog = join(hostRoot, 'publish-remote.jsonl');
            const gone = { status: 'blocked', reason: 'publish_recovery_required' };
            const blocked = (overrides: NodeJS.ProcessEnv) => assert.rejects(run({ G5_TEST_HIDE_READBACK: hide,
              G5_TEST_REMOTE_LOG: remoteLog, ...overrides }), (error: Error & { code?: number; stdout?: string }) => {
              assert.equal(error.code, 1);
              assert.deepEqual(JSON.parse(error.stdout ?? ''), gone);
              return true;
            });
            const first = blocked({ G5_TEST_PUBLISH_STAGE: 'push', G5_TEST_PUBLISH_BARRIER: barrier });
            await waitForMarker(t.signal, barrier + '.entered', value => value === 'push', first);
            await withConnection(admin, connection => transaction(connection, async sql => {
              assert.equal((await sql.query('SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR UPDATE NOWAIT',
                [key, path.goalId])).rowCount, 1);
              assert.equal((await sql.query('SELECT 1 FROM v2.leases WHERE scope_id=$1 AND lease_id=$2 AND epoch=$3 FOR UPDATE NOWAIT',
                [key, request.leaseId, request.leaseEpoch])).rowCount, 1);
            }));
            const ledger = new DatabaseSync(attempt.ledgerPath, { readOnly: true });
            try {
              assert.deepEqual({ ...ledger.prepare('SELECT push_dispatched,pull_dispatched FROM g5_publish').get() },
                { push_dispatched: 1, pull_dispatched: 0 });
            } finally { ledger.close(); }
            assert.equal((await query('SELECT 1 FROM v2.g5_publish_dispatches WHERE scope_id=$1 AND attempt_id=$2',
              [key, request.attemptId])).rowCount, 1);
            await first;
            await blocked({});
            const calls = (await readFile(remoteLog, 'utf8')).trim().split('\n').map(line => JSON.parse(line) as unknown);
            const [{ sha }] = z.tuple([z.object({ kind: z.literal('push'), sha: z.string() })]).parse(calls);
            assert.equal((await query('SELECT 1 FROM v2.effect_receipts WHERE scope_id=$1 AND attempt_id=$2',
              [key, request.attemptId])).rowCount, 0);
            await rm(hide);
            const expired = new Date(Date.now() - 1000).toISOString();
            assert.equal((await query(`UPDATE v2.leases SET expires_at=$3::text::timestamptz,
              body=jsonb_set(body,'{expiresAt}',to_jsonb($3::text)) WHERE (scope_id,lease_id)=($1,$2)`,
            [key, request.leaseId, expired])).rowCount, 1);
            assert.partialDeepStrictEqual(await recover(), { status: 'pull_pending', successorRequired: true, preparedSha: sha });
            return;
          }
          if (hooks?.recoverAbsence) {
            await assert.rejects(run);
            assert.partialDeepStrictEqual(await readJson(hostEnv.G5_TEST_EFFECTS), { launches: 1, pushes: 0, pulls: 0 });
            await hooks.recoverAbsence(recover);
            return;
          }
          await hooks?.beforeRun?.(run, hostEnv.G5_LEDGER_PATH);
          const barrier = join(hostRoot, 'publish-conflict-barrier');
          const remoteLog = join(hostRoot, 'publish-conflict.jsonl');
          const pending = finding === 'A-03'
            ? run({ G5_TEST_PUBLISH_STAGE: 'read', G5_TEST_PUBLISH_BARRIER: barrier, G5_TEST_REMOTE_LOG: remoteLog })
            : run();
          if (authority?.finding === 'A-03') {
            try {
              await waitForMarker(t.signal, barrier + '.entered', value => value === 'read', pending);
              const { write } = request;
              assert.ok(write);
              assert.equal(authority.worker.sessionId, request.sessionId);
              const keys = [key, path.goalId, request.path.planId, request.path.taskId, request.path.executionRunId];
              const action = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: write.key });
              const delivery = [...keys, action, request.attemptId];
              const { rows: [prepared] } = await query(`SELECT a.body->>'intent' AS intent,a.body->>'sha' AS sha,
                e.logical_run_id,e.target_digest,e.intent_digest
                FROM v2.delivery_attempts a JOIN v2.g5_publish_effect_deliveries e
                  USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
                WHERE (a.scope_id,a.goal_id,a.plan_id,a.task_id,a.run_id,a.action_id,a.attempt_id)=($1,$2,$3,$4,$5,$6,$7)
                  AND e.effect_kind='push'`, delivery);
              const effect = z.object({ intent: digest, sha: z.string(), logical_run_id: id,
                target_digest: digest, intent_digest: digest }).parse(prepared);
              const approvedInput = sandboxPublishArguments(write, pilotTarget.repositoryId);
              const changedTarget = { ...pilotTarget, repo: 'conflicting-fixture-intent' };
              const changedIntent = publishIntentDigest(write, changedTarget, request.planDigest, approvedInput);
              assert.notEqual(changedIntent, effect.intent_digest);
              const writeEffect = (boundRequest: typeof request, target: typeof changedTarget, intent: string, dispatch: boolean) =>
                authority.workerBroker.run(authority.worker, { purpose: 'execution', action: 'read' },
                  sql => sql.query('SELECT v2.write_g5_publish_effect($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) AS written',
                    [...delivery, request.claimRequestId, effect.intent, effect.sha, boundRequest, target, effect.logical_run_id,
                      'push', effect.target_digest, intent, approvedInput, manifest.approvalGrantPolicyVersion, dispatch]));
              assert.deepEqual((await writeEffect(request, pilotTarget, effect.intent_digest, false)).rows, [{ written: true }]);
              // The real worker's exact prepared delivery cannot dispatch before a verifier records evidence.
              await assert.rejects(writeEffect(request, pilotTarget, effect.intent_digest, true),
                { code: '42501', message: 'g5_publish_verification_required' });
              await seedPublishVerification(admin, request, await fixtureVerificationCredentials(hostEnv.G5_TEST_VERIFICATION_CREDENTIALS!));
              const verified = await authority.workerBroker.run(authority.worker, { purpose: 'execution', action: 'read' },
                sql => sql.query('SELECT v2.g5_publish_verified($1,$2,$3,$4,$5,$6,$7) AS verified',
                  [...keys, request.planDigest, effect.sha]));
              assert.deepEqual(verified.rows, [{ verified: true }]);
              for (const dispatch of [false, true]) {
                const changedRequest: typeof request = { ...request, invocationId: 'different-invocation' };
                assert.deepEqual((await writeEffect(changedRequest, pilotTarget, effect.intent_digest, dispatch)).rows, [{ written: false }]);
                assert.deepEqual((await writeEffect(request, changedTarget, changedIntent, dispatch)).rows, [{ written: false }]);
                for (const table of ['g5_publish_dispatches', 'g5_publish_effect_dispatches']) {
                  assert.equal((await query(`SELECT 1 FROM v2.${table} WHERE (scope_id,goal_id) = ($1,$2)`, [key, path.goalId])).rowCount, 0);
                }
                await assert.rejects(access(remoteLog), { code: 'ENOENT' });
              }
            } finally {
              await writeFile(barrier + '.release', '');
            }
          }
          const published: unknown = JSON.parse((await pending).stdout);
          assert.partialDeepStrictEqual(published, { status: 'published' });
          if (finding === 'A-03') {
            const replayed: unknown = JSON.parse((await run()).stdout);
            assert.deepEqual(replayed, published);
            assert.partialDeepStrictEqual(await readJson(hostEnv.G5_TEST_EFFECTS), { launches: 1, pushes: 1, pulls: 1 });
            const calls = (await readFile(remoteLog, 'utf8')).trim().split('\n')
              .map(line => z.object({ kind: z.string() }).parse(JSON.parse(line)).kind);
            assert.deepEqual(calls, ['push', 'pull']);
            for (const table of ['g5_logical_publish_effects', 'g5_publish_effect_deliveries', 'g5_publish_effect_dispatches']) {
              const { rows } = await query(`SELECT effect_kind FROM v2.${table} WHERE (scope_id,goal_id)=($1,$2) ORDER BY effect_kind`,
                [key, path.goalId]);
              assert.deepEqual(rows, [{ effect_kind: 'pull' }, { effect_kind: 'push' }]);
            }
          }
          if (hooks?.verifyPublish) {
            const { sha } = z.object({ sha: z.string() }).parse(await readJson(hostEnv.G5_TEST_EFFECTS));
            assert.deepEqual(JSON.parse((await run()).stdout), published);
            assert.partialDeepStrictEqual(await readJson(hostEnv.G5_TEST_EFFECTS), { launches: 2, pushes: 1, pulls: 1 });
            assert.ok(request.write);
            assert.equal(git('show', '-s', '--format=%P', sha).trim(), request.write.baseSha);
            assert.equal(execFileSync('git', ['-C', worktree, 'show', sha + ':' + request.write.file], { encoding: 'utf8' }), runId + '\n');
            // Hand the closed successor ledger back to Control for reconciliation.
            if (usesD1Legacy(admission)) await copyFile(hostEnv.G5_LEDGER_PATH, attempt.ledgerPath);
            assert.partialDeepStrictEqual(await recover(), { attemptId: request.attemptId, published: { number: 7, sha } });
            await hooks.verifyPublish(request, sha);
            return;
          }
          if (admission === 'post-lease-successor' || admission === 'post-push-successor') {
            assert.partialDeepStrictEqual(await readJson(hostEnv.G5_TEST_EFFECTS), { launches: 2, pushes: 1, pulls: 1 });
            const { sha } = z.object({ sha: z.string() }).parse(await readJson(hostEnv.G5_TEST_EFFECTS));
            assert.partialDeepStrictEqual(published, { status: 'published', number: 7, sha });
            if (admission === 'post-push-successor') {
              const calls = (await readFile(join(hostRoot, 'publish-remote.jsonl'), 'utf8')).trim().split('\n')
                .map(line => z.object({ kind: z.string(), sha: z.string().optional() }).parse(JSON.parse(line)));
              assert.deepEqual(calls, [{ kind: 'push', sha }, { kind: 'pull' }]);
            }
            assert.partialDeepStrictEqual(await recover(), { attemptId: manifest.request.attemptId, published: { number: 7, sha } });
            return;
          }
          const { readReceipt, reconcileAttempt } = await import('../../tools/g5-pilot-attempt.ts');
          const worker = await resolve('worker');
          const local = await worker.broker.transactions.run(worker.context, { purpose: 'dispatch', action: 'read' },
            sql => readReceipt(settings, manifest, pilotTarget, sql));
          const effects = z.object({ sha: z.string(), ref: z.string(), head: z.string(), pulls: z.literal(1) })
            .parse(await readJson(hostEnv.G5_TEST_EFFECTS));
          const control = postgresPool(await dsn(config.database.control!), 1);
          try {
            const broker = new ConnectionBroker(control, journal, true, config);
            const reconcile = (policyVersion: string) => reconcileAttempt(settings,
              { ...manifest, approvalGrantPolicyVersion: policyVersion }, pilotTarget, local, (_target, ref, file) => {
              assert.equal(effects.ref, ref);
              assert.equal(effects.head, ref.slice('refs/heads/'.length));
              return Promise.resolve({ refSha: effects.sha, parents: git('show', '--format=%P', '-s', effects.sha).split(' '),
                content: git('show', effects.sha + ':' + file), pulls: [{ sha: effects.sha, number: 7,
                  url: 'https://github.com/' + pilotTarget.owner + '/' + pilotTarget.repo + '/pull/7' }] });
            }, config.environmentId, work => broker.run(worker.context, { purpose: 'execution', action: 'read' }, work));
            await assert.rejects(reconcile('wrong-renewal-policy'), /claim_completion_denied/u);
            assert.equal((await query('SELECT 1 FROM v2.g5_readback_attestations WHERE scope_id=$1 AND request_id=$2',
              [key, manifest.request.claimRequestId])).rowCount, 0);
            if (hooks?.revoke) {
              await hooks.revoke();
              await assert.rejects(reconcile(manifest.approvalGrantPolicyVersion), /claim_completion_denied/u);
              assert.deepEqual((await query('SELECT disposition FROM v2.scheduler_claims WHERE scope_id=$1 AND request_id=$2',
                [key, manifest.request.claimRequestId])).rows, [{ disposition: 'leased' }]);
              assert.equal((await query('SELECT 1 FROM v2.g5_readback_attestations WHERE scope_id=$1 AND request_id=$2',
                [key, manifest.request.claimRequestId])).rowCount, 0);
            } else await reconcile(manifest.approvalGrantPolicyVersion);
          } finally { await control.end(); }
        }, signing.privateKey, async () => {
          const context = reviewer.context;
          const transactions = reviewer.broker.transactions;
          const { grantId, revision: grantRevision, revokeEpoch } = callerGrants['goal.control.owner']!;
          const policy = { gate: new PolicyGate(reviewer.broker), grant: () => Promise.resolve({ grantId, revision: grantRevision, revokeEpoch }) };
          const target = { scope: path.scope, goalId: path.goalId };
          const expectedRevision = revision.parse(Number((await query('SELECT revision FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)',
            [key, path.goalId])).rows[0]?.revision));
          return new Commands(transactions, policy, emptyGoalIntake).execute(context, {
            path: target, expectedRevision, commandId: 'cancel-before-next-resume', eventId: 'cancel-before-next-resume',
            correlationId: 'cancel-before-next-resume', kind: 'goal_control',
            control: { kind: 'cancel', confirmed: true, reason: evidence },
          }, config.environmentId);
        }, admission === 'close-unadmitted' ? async (approvalId, digest, state, projectApproval) => {
          const connection = Connection.lazy({ address: temporal.frontendAddress });
          const client = new Client({ connection, namespace });
          const goalKey = workflowKey(config.environmentId, goalPath);
          const handle = client.workflow.getHandle(opaqueWorkflowId(goalKey));
          const history = async () => (await handle.fetchHistory()).events ?? [];
          const admissionActivities = async () => closeAdmissionState(await history()).admissions;
          const claimArgs = [path.goalId, digest, String(reviewer.context.scopeEpoch), 'close-unadmitted-poll'];
          // Stop the await-claim worker only while the workflow waits on its authorization timer. A worker stopped
          // with recoveryAdmit open leaves an activity that Temporal times out and the workflow schedules again.
          const admissionReady = async () => {
            const { rows } = await query(`SELECT 1 FROM v2.goal_heads
              WHERE (scope_id,goal_id)=($1,$2) AND sequence=workflow_sequence`, keys.slice(0, 2));
            if (rows.length !== 1) return false;
            const { admissions, parked } = closeAdmissionState(await history());
            return admissions > 0 && parked;
          };
          try {
            // run-card wakes the workflow and can schedule recoveryAdmit after projecting approval.
            assert.equal(await admissionActivities(), 0);
            const fault = closeExitProbe(t, 72, 'S509_PRERECOVERY');
            const faultEnv = await closeRecoveryFaultEnv();
            const awaitAdmission = (probe?: typeof fault) => waitForCloseRecoveryAdmission(t.signal, signal => {
              if (probe) return invokeObserved(signal, [], faultEnv, probe.observe, 'await-claim', ...claimArgs);
              let stopped: Promise<void> | undefined;
              return invokeObserved(signal, [], {}, child => { stopped = childClosed(child, signal); }, 'await-claim', ...claimArgs)
                .finally(() => stopped);
            }, admissionReady);
            await fault.rejects(awaitAdmission(fault));
            assert.equal(await admissionActivities(), 0);
            await projectApproval();
            // The worker process has closed when awaitAdmission settles. If it left the timer first, the next worker
            // settles that work. A wait that expires while Temporal or the workflow is still retrying an activity also
            // goes to the next worker: the retry ends within two waits (see closeAdmissionWaitMs).
            for (let waits = 1; ; waits++) {
              const expired = await awaitAdmission().then(() => undefined, (error: unknown) => {
                if (!(error instanceof CloseAdmissionTimeout)) throw error;
                return error;
              });
              const stopped = closeAdmissionState(await history());
              if (!expired && stopped.settled) break;
              if (expired && !stopped.retrying) throw expired;
              assert.ok(waits < closeAdmissionWaits, `#509 await-claim stopped ${waits} times with Goal work open: ${stopped.tail}`);
            }
            const { rows: [row] } = await query(`SELECT revision,scope_epoch,workflow_sequence,workflow_token,workflow_lineage,recovery_generation,
              (SELECT token FROM v2.workflow_steps WHERE (scope_id,goal_id,sequence)=($1,$2,1)) AS created_token
              FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, keys.slice(0, 2));
            assert.ok(row);
            const lineage = z.uuid().parse(row.workflow_lineage);
            const base = { version: 1 as const, environmentId: config.environmentId, path: goalPath, owner: owner.subject,
              workflowKey: goalKey, lineage, generation: Number(row.recovery_generation), reason: evidence, evidence };
            const preplan = { ...base, action: 'close-preplan-goal' as const,
              createCursor: { sequence: 1 as const, token: String(row.created_token) } };
            const legacy = await files.file('legacy-close.json', JSON.stringify({ claims: preplan,
              signature: sign(null, preplanGoalCloseBytes(preplan), files.ownerKey.privateKey).toString('base64url') }));
            await assert.rejects(cli('close-preplan-goal', path.goalId, legacy), /BLOCKED preplan_close_baseline/u);
            assert.equal((await handle.describe()).status.name, 'RUNNING');
            assert.partialDeepStrictEqual(await state(), { workflow_phase: 'awaiting_approval', claims: 0, admission_open: false });
            t.diagnostic('FAIL-before witness: close-preplan-goal denies the approved Goal and its Temporal lineage remains RUNNING');
            const expired = new Date(Date.now() - 1_000).toISOString();
            await query(`UPDATE v2.grants SET expires_at=$3::timestamptz,
              body=jsonb_set(body,'{expiresAt}',to_jsonb($3::text)) WHERE (scope_id,grant_id)=($1,$2)`,
            [key, callerGrants['goal.control.owner']!.grantId, expired]);
            if (process.env.V2_P497_BASELINE === '1') {
              assert.equal((await query("SELECT to_regclass('v2.stopped_claim_releases') AS migration", [])).rows[0]?.migration, null);
              return;
            }

            const claims = { ...base, action: 'close-unadmitted-goal', planId: path.planId, planDigest: digest, approvalId,
              policyDigest: config.policyDigest, scopeEpoch: Number(row.scope_epoch), revision: Number(row.revision),
              cursor: { sequence: Number(row.workflow_sequence), token: row.workflow_token },
              expiresAt: new Date(Date.now() + 180_000).toISOString() };
            const signature = sign(null, Buffer.from(canonicalize(1, claims)), files.ownerKey.privateKey).toString('base64url');
            const wrong = await files.file('close-unadmitted-tampered.json',
              JSON.stringify({ claims: { ...claims, approvalId: 'other-approval' }, signature }));
            await assert.rejects(cli('close-unadmitted-goal', path.goalId, wrong), /BLOCKED owner_recovery_signature/u);
            assert.equal((await handle.describe()).status.name, 'RUNNING');
            const proof = await files.file('close-unadmitted.json', JSON.stringify({ claims, signature }));
            const close = () => cli('close-unadmitted-goal', path.goalId, proof);
            const interruptClose = async (kind: 'cancel' | 'finish_cancel') => {
              const marker = join(hostRoot, 'close-stopped-at-' + kind);
              const child = exec(process.execPath, ['--import', 'tsx', '--import', productionPreload,
                '--import', './test/integration/fixtures/g5-close-caller-barrier.ts',
                'test/integration/g5-pilot-cli.ts', files.testPinPath, 'close-unadmitted-goal', configPath, path.goalId, proof],
              { env: { ...env, G5_TEST_CLOSE_KIND: kind, G5_TEST_CLOSE_BARRIER: marker }, signal: t.signal });
              void child.catch(() => undefined);
              try {
                await waitForMarker(AbortSignal.any([t.signal, AbortSignal.timeout(25_000)]), marker, value => value === kind, child);
              } finally {
                child.child.kill('SIGKILL');
                await Promise.allSettled([child]);
              }
              await assert.rejects(child, { signal: 'SIGKILL' });
            };
            await interruptClose('cancel');
            assert.partialDeepStrictEqual(await state(), { workflow_phase: 'awaiting_approval', claims: 0, admission_open: false });
            await withConnection(admin, connection => transaction(connection, async sql => {
              const { rows: [saved] } = await sql.query(`UPDATE v2.preplan_close_issuances
                SET expires_at=issued_at+interval '1 millisecond' WHERE (scope_id,goal_id)=($1,$2)
                RETURNING grant_id,expires_at`, keys.slice(0, 2));
              assert.ok(saved?.expires_at instanceof Date && saved.expires_at.getTime() < Date.now());
              await sql.query(`UPDATE v2.grants SET expires_at=$3::timestamptz,
                body=jsonb_set(body,'{expiresAt}',to_jsonb($3::text)) WHERE (scope_id,grant_id)=($1,$2)`,
              [key, saved.grant_id, saved.expires_at.toISOString()]);
            }));
            // No worker has run since the admission wait, so the first worker below polls the committed cancel first.
            const beforeFinish = closeAdmissionState(await history());
            assert.ok(beforeFinish.settled, '#509 Goal work is open before finish: ' + beforeFinish.tail);
            const admissionsBeforeFinish = beforeFinish.admissions;
            const closed = await withCloseControl(async () => {
              await interruptClose('finish_cancel');
              return close();
            });
            assert.deepEqual(closed, { status: 'cancelled', sequence: claims.revision + 2, lineage });
            assert.equal((await handle.describe()).status.name, 'COMPLETED');
            const afterFinish = closeAdmissionState(await history());
            assert.equal(afterFinish.admissions, admissionsBeforeFinish, '#509 recoveryAdmit scheduled during finish: ' + afterFinish.tail);
            const completed = (await handle.fetchHistory()).events?.filter(event => event.workflowExecutionCompletedEventAttributes);
            assert.equal(completed?.length, 1);
            assert.deepEqual(await close(), closed);
            assert.partialDeepStrictEqual(await state(), { workflow_phase: 'cancelled', claims: 0, admission_open: false });
            assert.deepEqual((await query(`SELECT workflow_control->>'kind' AS kind FROM v2.outbox
              WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind' IN ('cancel','finish_cancel','admitted')
              ORDER BY sequence`, keys.slice(0, 2))).rows, [{ kind: 'cancel' }, { kind: 'finish_cancel' }]);
          } finally { await connection.close(); }
        } : undefined, authority, admission === 'same-deployment-reissue' ? async (request, approvalId, exactPlanDigest, logicalRunId) => {
          const { exerciseSameDeploymentCallerReissue } = await import('./g5-caller-grant-reissue.ts');
          const recovery = postgresPool(await dsn(config.database.recovery!), 1);
          const connection = Connection.lazy({ address: temporal.frontendAddress });
          try {
            const handle = new Client({ connection, namespace }).workflow.getHandle(logicalRunId);
            const before = await handle.describe();
            await exerciseSameDeploymentCallerReissue(t, {
              config, request, path, approvalId, exactPlanDigest, logicalRunId, query, cli, file: files.file,
              baseCli: (release, verb, ...args) => releaseCli(release, configPath, verb, ...args),
              restoreFixture: restoreTurnFixture,
              ownerKey: files.ownerKey, approvalGrantId: approval.grantId,
              pin: grants => approveCustody(approval, path, { ...callerGrants, ...grants }, undefined, undefined,
                config.policyDigest, 'caller-reissue-from.json'),
              useCustody(custodyPath, checksum) {
                env.G5_APPROVED_CUSTODY_PLAN = custodyPath;
                env.G5_APPROVED_CUSTODY_DIGEST = checksum;
              },
              revoke: targetId => new Recovery(recovery, journal).apply({
                kind: 'revoke_grant', scope: path.scope, targetId, commandId: 'revoke-reissued-caller',
              }),
            });
            assert.equal((await handle.describe()).runId, before.runId);
          } finally { await Promise.all([connection.close(), recovery.end()]); }
        } : undefined, withRenewalGateClosed);
        return;
      }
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
      if (planner) {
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
              const reply = JSON.stringify({ id: 'pilot-planner-receipt',
                model: planner === 'wrong-model' ? 'openai/gpt-6.2-sol' : 'openai/gpt-6.2-astra',
                usage: { prompt_tokens: 123, completion_tokens: 45, cost: 0.001 },
                choices: [{ message: { content: JSON.stringify(draft) } }] });
              if (critic?.[0] === 'concurrent') {
                // Hold the turn open until the waiter has met it twice: once before and once after its own
                // clock passed the former 35-second wait.
                void waitForCondition(AbortSignal.any([t.signal, AbortSignal.timeout(90_000)]),
                  async () => (await readWaiterClock()).length >= 2, 100)
                  .then(() => response.end(reply), () => response.destroy());
              } else response.end(reply);
            } catch { response.writeHead(400).end(); }
          });
        });
        server.listen(0, '127.0.0.1');
        await once(server, 'listening');
        t.after(() => { server.close(); });
        const address = server.address();
        assert.ok(address && typeof address !== 'string');
        const keyFile = await files.file('openrouter.key', canary);
        const routeFixture = routeSwitch ? await import('./g5-pilot-role-routes.ts') : undefined;
        const settings = { ...(routeFixture && { V2_REASONING_ROUTE_REGISTRY: JSON.stringify(routeFixture.fixtureRouteRegistry()) }),
          ...(routeSwitch === 'approved' && { G5_TEST_PILOT_CRITIC_ROUTE_REVISION: '1' }),
          G5_TEST_PLANNER_ROUTE: 'http://127.0.0.1:' + address.port + '/api/v1/chat/completions',
          G5_TEST_PLANNER_KEY_FILE: keyFile, G5_TEST_PLANNER_CONFIG: configPath,
          ...(critic && { G5_TEST_PILOT_CRITIC: critic[0], G5_TEST_PILOT_CRITIC_DSN: await dsn(config.database.bootstrap!),
            G5_TEST_PILOT_CRITIC_TRACE: join(tenantRoot, 'critic-starts.jsonl') }) };
        const prepare = (override: NodeJS.ProcessEnv = {}) => invoke([], { ...settings, ...override }, 'prepare').catch((error: unknown) => error);
        const waiterClock = join(tenantRoot, 'waiter-clock.jsonl');
        const readWaiterClock = async () => {
          const lines = await readFile(waiterClock, 'utf8').catch((error: NodeJS.ErrnoException) => {
            if (error.code !== 'ENOENT') throw error;
            return '';
          });
          // Ignore a line that is still being appended.
          return lines.slice(0, lines.lastIndexOf('\n') + 1).split('\n').filter(Boolean).map(line => z.object({ retryAfterMs: z.number(), now: z.number(),
            monotonic: z.number() }).parse(JSON.parse(line)));
        };
        if (routeFixture && routeSwitch) {
          assert.match(String(await prepare({ G5_TEST_PLANNER_CLOSED: '1' })), /BLOCKED pilot_planning_disabled/u);
          assert.equal((await counts())?.goals, 1);
          assert.equal(requests.length, 0);
          await routeFixture.exerciseRoleChanges({
            mode: routeSwitch, path, runId, environmentId: config.environmentId, ownerKey: files.ownerKey.privateKey,
            file: files.file, cli: filename => invoke([], settings, 'route-change', filename),
            query: (statement, args = []) => query(statement, args),
          });
          assert.equal(requests.length, 0);
          if (routeSwitch === 'rejected') {
            assert.equal((await query('SELECT 1 FROM v2.usage_reservations WHERE scope_id=$1', [key])).rowCount, 0);
            return;
          }
        }
        if (planner === 'preflight') {
          const badKey = join(dirname(keyFile), 'openrouter-link');
          await symlink(keyFile, badKey);
          assert.match(String(await prepare({ G5_TEST_PLANNER_KEY_FILE: badKey })), /BLOCKED (planner_credential|pilot_planner)/u);
          await chmod(keyFile, 0o644);
          assert.match(String(await prepare()), /BLOCKED planner_credential/u);
          await chmod(keyFile, 0o600);
          assert.match(String(await prepare({ G5_TEST_PLANNER_CLOSED: '1' })), /BLOCKED pilot_planning_disabled/u);
          const tool = launcherTool('openrouter', runWindow);
          const toolKey = [key, tool.manifestId, tool.manifestVersion];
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
        if (planner === 'old-goal') {
          assert.match(String(await prepare({ G5_TEST_PLANNER_CLOSED: '1' })), /BLOCKED pilot_planning_disabled/u);
          assert.equal(requests.length, 0);
          // Age the create receipt in PostgreSQL instead of sleeping. The former deadline was anchored on its occurredAt.
          const aged = `jsonb_set(body, '{occurredAt}', to_jsonb(to_char(((body->>'occurredAt')::timestamptz
            - interval '181 seconds') AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')))`;
          assert.equal((await query(`UPDATE v2.inbox SET body=${aged}
            WHERE (scope_id,goal_id)=($1,$2) AND body->>'sequence'='1'`, keys.slice(0, 2))).rowCount, 1);
          assert.equal((await query(`UPDATE v2.outbox SET body=${aged}
            WHERE (scope_id,goal_id,sequence)=($1,$2,1)`, keys.slice(0, 2))).rowCount, 1);
          const creation = z.object({ inbox: z.number(), outbox: z.number() }).parse((await query(`SELECT
            (SELECT extract(epoch FROM (clock_timestamp() - (body->>'occurredAt')::timestamptz))::float8 FROM v2.inbox
              WHERE (scope_id,goal_id)=($1,$2) AND body->>'sequence'='1') AS inbox,
            (SELECT extract(epoch FROM (clock_timestamp() - (body->>'occurredAt')::timestamptz))::float8 FROM v2.outbox
              WHERE (scope_id,goal_id,sequence)=($1,$2,1)) AS outbox`, keys.slice(0, 2))).rows[0]);
          assert.ok(creation.inbox > 180 && creation.outbox > 180);
        }
        if (planner === 'resume') {
          const turns = async () => (await query(`SELECT invocation_id,dispatch_state,author FROM v2.pilot_planner_turns
            WHERE (scope_id,goal_id)=($1,$2) ORDER BY attempt`, keys.slice(0, 2))).rows;
          const settled = async () => (await query(`SELECT slot,c.invocation_id FROM v2.pilot_critic_turns c
            JOIN v2.usage_ledger u USING (scope_id,invocation_id)
            WHERE c.scope_id=$1 AND u.kind='settlement' ORDER BY c.started_at`, [key])).rows;
          const crash = async (stage: string) => {
            await assert.rejects(invoke([], { ...settings, G5_TEST_PLANNING_CRASH: stage }, 'prepare'), { signal: 'SIGKILL' });
          };
          await crash('pending');
          assert.equal(requests.length, 0);
          const [pending] = await turns();
          assert.ok(pending);
          assert.equal(pending.dispatch_state, 'pending');
          await restoreTurnFixture(`UPDATE v2.pilot_planner_turns
            SET granted_at=granted_at-interval '181 seconds', started_at=started_at-interval '181 seconds',
              lease_expires_at=lease_expires_at-interval '181 seconds'
            WHERE (scope_id,goal_id,invocation_id)=($1,$2,$3)`, [...keys.slice(0, 2), pending.invocation_id]);
          const workflow = async () => (await query(`SELECT workflow_key,workflow_lineage FROM v2.goal_heads
            WHERE (scope_id,goal_id)=($1,$2)`, keys.slice(0, 2))).rows;
          const originalWorkflow = await workflow();
          await Promise.all([crash('author'), crash('author')]);
          assert.equal(requests.length, 1);
          const [absent, author] = await turns();
          assert.equal(absent?.invocation_id, pending?.invocation_id);
          assert.equal(absent?.dispatch_state, 'absent');
          assert.notEqual(author?.invocation_id, pending.invocation_id);
          assert.deepEqual((await query(`SELECT r.invocation_id, r.window_id, u.body->>'outcome' AS outcome
            FROM v2.g3_reservations r JOIN v2.usage_ledger u USING (scope_id,invocation_id)
            WHERE r.scope_id=$1 AND u.kind='settlement' ORDER BY r.invocation_id`, [key])).rows,
          [absent, author].map((turn, index) => ({
            invocation_id: turn?.invocation_id, window_id: runWindow, outcome: index === 0 ? 'failed' : 'succeeded',
          })).sort((a, b) => String(a.invocation_id).localeCompare(String(b.invocation_id))));
          const { planDigest } = z.object({ planDigest: digest }).parse(author?.author);
          assert.equal((await settled()).length, 0);
          const { readRunCheckpoint, commitRunCheckpoint } = await import('../../src/persistence/run-checkpoint.ts');
          const { grantId, revision, revokeEpoch } = callerGrants['goal.status']!;
          const checkpointPolicy = { gate: new PolicyGate(reviewer.broker), grant: () => Promise.resolve({ grantId, revision, revokeEpoch }) };
          const checkpointArgs = [reviewer.broker.transactions, checkpointPolicy, reviewer.context, config.environmentId, runId] as const;
          const saved = await readRunCheckpoint(...checkpointArgs);
          assert.equal(saved.manifest.planDigest, planDigest);
          await commitRunCheckpoint(...checkpointArgs, { manifest: saved.manifest, digest: saved.digest });
          const plannerKey = [...keys.slice(0, 2), author?.invocation_id];
          const removed = (await query(`DELETE FROM v2.pilot_planner_turns WHERE (scope_id,goal_id,invocation_id)=($1,$2,$3)
            RETURNING to_jsonb(pilot_planner_turns) AS row`, plannerKey)).rows[0]?.row;
          assert.ok(removed);
          try {
            assert.match(String(await prepare()), /BLOCKED run_checkpoint_source_mismatch/u);
            assert.equal(requests.length, 1);
            assert.equal((await turns()).length, 1);
          } finally {
            await restoreTurnFixture(`INSERT INTO v2.pilot_planner_turns
              SELECT (jsonb_populate_record(NULL::v2.pilot_planner_turns,$1::jsonb)).*`, [removed]);
          }
          await crash('first-critic');
          const first = await settled();
          assert.deepEqual(first.map(row => row.slot), ['ba']);
          await crash('last-critic');
          const all = await settled();
          assert.deepEqual(all.map(row => row.slot), ['ba', 'architecture', 'qa', 'security']);
          assert.deepEqual(all[0], first[0]);
          assert.equal((await counts())?.plans, 0);
          const receipts = await Promise.all([prepare(), prepare()]);
          for (const result of receipts) assert.partialDeepStrictEqual(receipt.parse(result), { planDigest });
          assert.deepEqual(requestIdentity.parse(receipts[0]), requestIdentity.parse(receipts[1]));
          assert.deepEqual(await settled(), all);
          assert.deepEqual(await workflow(), originalWorkflow);
          assert.equal(requests.length, 1);
          assert.equal(await readFile(settings.G5_TEST_PILOT_CRITIC_TRACE!, 'utf8'), 'ba\narchitecture\nqa\nsecurity\n');
          assert.deepEqual((await query(`SELECT kind,count(*)::int FROM v2.usage_ledger
            WHERE scope_id=$1 GROUP BY kind ORDER BY kind`, [key])).rows,
          [{ kind: 'reservation', count: 6 }, { kind: 'settlement', count: 6 }]);
          assert.equal((await counts())?.plans, 1);
          assert.equal((await query(`SELECT 1 FROM v2.inbox WHERE (scope_id,goal_id)=($1,$2) AND body->>'sequence'='2'`,
            keys.slice(0, 2))).rowCount, 1);
          const connection = await Connection.connect({ address: temporal.frontendAddress });
          try {
            const history = await new Client({ connection, namespace }).workflow
              .getHandle(opaqueWorkflowId(workflowKey(config.environmentId, goalPath))).fetchHistory();
            assert.ok(history.events?.some(event => event.workflowExecutionStartedEventAttributes));
            assert.ok(history.events?.some(event => event.workflowTaskCompletedEventAttributes));
          } finally { await connection.close(); }
          return;
        }
        if (critic?.[0] === 'window-expired') {
          // The window end is part of the approved budget digest, so it is set before prepare reads it.
          assert.equal((await query(`UPDATE v2.reasoning_windows SET ends_at=clock_timestamp()+interval '15 seconds'
            WHERE scope_id=$1 AND lane='g3'`, [key])).rowCount, 1);
        }
        const firstPrepare = prepare(critic?.[0] === 'relay' ? { G5_OWNER_NOTICE_INBOX: join(tenantRoot, 'missing-inbox') } : {});
        let concurrent: Promise<unknown[]> | undefined;
        if (critic?.[0] === 'concurrent') {
          await waitForCondition(t.signal, () => Promise.resolve(requests.length === 1), 100);
          // The waiter advances its own clock by 36 seconds when it first meets the open turn.
          const plannerWaiter = prepare({ G5_TEST_WAITER_CLOCK: waiterClock });
          await waitForCondition(t.signal, () => readFile(settings.G5_TEST_PILOT_CRITIC_TRACE!, 'utf8')
            .then(trace => trace.includes('ba\n'), () => false), 100);
          concurrent = Promise.all([plannerWaiter, prepare()]);
        }
        let result = await firstPrepare;
        if (concurrent) {
          if (result instanceof Error) throw result;
          const prepareReceipt = receipt.extend(requestIdentity.shape);
          const winner = prepareReceipt.parse(result);
          for (const value of await concurrent) {
            if (value instanceof Error) throw value;
            assert.deepEqual(prepareReceipt.parse(value), winner);
          }
          // The waiter met the live lease again after more than 35 seconds on its own clock, and did not give up.
          const [first, later] = await readWaiterClock();
          assert.ok(first && later && first.retryAfterMs > 0 && later.retryAfterMs > 0);
          assert.ok(later.now - first.now > 35_000 && later.monotonic - first.monotonic > 35_000);
        }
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
        assert.deepEqual(await counts(), { goals: 1, plans: critic?.[1] === '' ? 1 : 0, approvals: 0, claims: 0, builder_grants: 2 },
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
        const turn = (await query('SELECT * FROM v2.pilot_planner_turns WHERE scope_id=$1 AND goal_id=$2', keys.slice(0, 2))).rows[0]!;
        assert.equal(typeof turn.invocation_id, 'string');
        if (planner === 'old-goal') {
          assert.ok(turn.granted_at instanceof Date && turn.lease_expires_at instanceof Date);
          const leaseMs = turn.lease_expires_at.getTime() - turn.granted_at.getTime();
          assert.ok(leaseMs > 0 && leaseMs <= 180_000);
          assert.equal(turn.dispatch_state, 'dispatched');
        }
        const readLedger = async () => (await query(`SELECT kind,body FROM v2.usage_ledger
          WHERE scope_id=$1 AND invocation_id=$2 ORDER BY kind`, [key, turn.invocation_id])).rows;
        const ledger = await readLedger();
        assert.deepEqual((await query(`SELECT micros FROM v2.g3_reservations WHERE scope_id=$1 AND invocation_id=$2`,
          [key, turn.invocation_id])).rows, [{ micros: 425984 }]);
        const assertTurnFenced = async (table: 'pilot_planner_turns' | 'pilot_critic_turns', inherited: boolean,
          state: 'pending' | 'dispatched' = 'dispatched') => {
          const worker = await resolve('worker');
          const select = () => query(`SELECT invocation_id,dispatch_state,observation,
              lease_expires_at>clock_timestamp() AS lease_live
            FROM v2.${table} WHERE (scope_id,goal_id)=($1,$2) ORDER BY attempt,started_at`, keys.slice(0, 2));
          const before = (await select()).rows;
          const slot = before.at(-1);
          assert.equal(slot?.dispatch_state, state);
          if (finding === 'A-01') assert.equal(slot?.lease_live, true);
          const broker = new ConnectionBroker(app, journal, !inherited, config);
          await assert.rejects(broker.run(worker.context, { purpose: 'reason', action: 'read' }, async sql => {
            const { rows: [binding] } = await sql.query(`SELECT session_user AS login,current_user AS role,
              v2.setting('actor') AS actor,v2.selected_scope() AS scope`);
            assert.deepEqual(binding, { login: 'g5_exec_app', role: inherited ? 'g5_exec_app' : 'v2_app',
              actor: worker.context.principal.subject.actorId, scope: key });
            t.diagnostic(JSON.stringify({ table, ...binding }));
            await sql.query(`UPDATE v2.${table} SET dispatch_state='absent'
              WHERE (scope_id,invocation_id)=($1,$2)`, [key, slot?.invocation_id]);
          }), { code: '23514' });
          assert.deepEqual((await select()).rows, before);
        };
        if (finding === 'A-01') {
          const table = planner === 'lost' ? 'pilot_planner_turns' : 'pilot_critic_turns';
          if (table === 'pilot_planner_turns') assert.equal(turn.observation, null);
          else assert.equal((await query('SELECT observation FROM v2.pilot_critic_turns WHERE scope_id=$1', [key])).rows[0]?.observation, null);
          await assertTurnFenced(table, true);
          await assertTurnFenced(table, false);
        }
        if (finding === 'A-04' && planner === 'critic-final-evidence') {
          // The architecture turn failed its final start fence. A failed settlement alone cannot retire it.
          await assertTurnFenced('pilot_critic_turns', false, 'pending');
        }
        if (planner === 'lost') {
          assert.equal(turn.observation, null);
          assert.equal(turn.author, null);
          assert.deepEqual(ledger.map(row => row.kind), ['reservation']);
          await restoreTurnFixture(`UPDATE v2.pilot_planner_turns SET granted_at=granted_at-interval '181 seconds',
            started_at=started_at-interval '181 seconds', lease_expires_at=lease_expires_at-interval '181 seconds'
            WHERE (scope_id,goal_id)=($1,$2)`, keys.slice(0, 2));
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
          // A later process waits out a live critic lease. Age the lease in PostgreSQL instead of sleeping through it.
          const expireCriticLease = async () => {
            const aged = await restoreTurnFixture(`UPDATE v2.pilot_critic_turns SET granted_at=granted_at-interval '46 seconds',
              started_at=started_at-interval '46 seconds', lease_expires_at=lease_expires_at-interval '46 seconds'
              WHERE scope_id=$1 AND NOT lease_closed`, [key]);
            assert.equal(aged.rowCount, 1);
          };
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
          let effects = await readEffects();
          const turns = mode === 'final-grant' || mode === 'final-evidence' ? 2 : mode === 'prestart-retry' ? 1 : starts;
          assert.deepEqual(effects.rows, [{ turns, charges, verdicts, notices, reservations: turns }], String(result));
          assert.deepEqual(effects.trace.trim().split('\n').filter(Boolean), ['ba', 'architecture', 'qa', 'security'].slice(0, starts));
          if (mode === 'long-run') {
            // Each later slot aged the earlier turns and the run. The last turn still got its own lease.
            assert.deepEqual((await query(`SELECT
              (SELECT extract(epoch FROM (max(started_at) - min(started_at))) > 120 FROM v2.pilot_critic_turns
                WHERE scope_id=$1) AS spans,
              (SELECT deadline < clock_timestamp() FROM v2.pilot_critique_runs WHERE scope_id=$1) AS past`, [key])).rows,
            [{ spans: true, past: true }]);
          }
          if (mode === 'prestart-retry') {
            const readAttempts = async () => (await query(`SELECT c.slot,c.attempt,c.invocation_id,c.dispatch_state,
              u.body->>'outcome' AS outcome FROM v2.pilot_critic_turns c JOIN v2.usage_ledger u USING (scope_id,invocation_id)
              WHERE c.scope_id=$1 AND u.kind='settlement' ORDER BY c.started_at`, [key])).rows;
            const [absent] = await readAttempts();
            assert.partialDeepStrictEqual(absent, { slot: 'ba', dispatch_state: 'absent', outcome: 'failed' });
            result = await prepare({ G5_TEST_PILOT_CRITIC: 'prestart-fence-retry' });
            assert.equal(receipt.parse(result).planDigest,
              z.object({ planDigest: digest }).parse(turn.author).planDigest);
            effects = await readEffects();
            assert.deepEqual(effects, { rows: [{ turns: 5, charges: 5, verdicts: 4, notices: 1, reservations: 5 }],
              trace: 'ba\narchitecture\nqa\nsecurity\n' });
            assert.deepEqual(await prepare(), result);
            const attempts = await readAttempts();
            assert.deepEqual(attempts[0], absent);
            assert.deepEqual(attempts.slice(1).map(row => [row.slot, Number(row.attempt), row.outcome]), [
              ['ba', 2, 'succeeded'], ['architecture', 1, 'succeeded'], ['qa', 1, 'succeeded'], ['security', 1, 'succeeded'],
            ]);
            assert.equal(new Set(attempts.map(row => row.invocation_id)).size, 5);
            assert.equal(requests.length, 1);
          } else if (['pass', 'deadline', 'long-run', 'concurrent'].includes(mode)) {
            assert.deepEqual(await prepare(), result);
            const head = (await query('SELECT workflow_phase,admission_open FROM v2.goal_heads WHERE scope_id=$1', [key])).rows;
            assert.deepEqual(head, [{ workflow_phase: 'awaiting_approval', admission_open: false }]);
            const turns = (await query(`SELECT slot,invocation_id,session_id,request_digest,observation FROM v2.pilot_critic_turns
              WHERE scope_id=$1 ORDER BY started_at`, [key])).rows;
            assert.equal(new Set(turns.map(item => item.invocation_id)).size, 4);
            assert.equal(new Set(turns.map(item => item.session_id)).size, 4);
            for (const item of turns) z.strictObject({ keyId: id, digest, ciphertext: z.base64() }).parse(item.observation);
            if (planner === 'critic-pass') {
              const model = routeSwitch ? 'claude-opus-5-5' : 'claude-fable-5-2';
              const plan = PlanVersionSchema.parse((await query('SELECT body FROM v2.plan_versions WHERE scope_id=$1', [key])).rows[0]?.body);
              assert.ok(plan.pinnedModels.some(pin => pin.provider === 'claude' && pin.model === model && pin.family === 'claude'));
              const { rows } = await query(`SELECT kind, body->'invocation'->'requested'->>'model' AS requested,
                body->'served'->>'model' AS served FROM v2.usage_ledger
                WHERE scope_id=$1 AND body->'invocation'->>'phase'='critique' ORDER BY kind`, [key]);
              assert.deepEqual(rows, [
                ...Array.from({ length: 4 }, () => ({ kind: 'reservation', requested: model, served: null })),
                ...Array.from({ length: 4 }, () => ({ kind: 'settlement', requested: model, served: model })),
              ]);
            }
          } else if (mode === 'kill') {
            const identity = async () => (await query(`SELECT b.goal_id,b.request_id,i.body AS create_receipt,h.workflow_lineage
              FROM v2.request_bindings b JOIN v2.goal_heads h USING (scope_id,goal_id)
              JOIN v2.inbox i ON (i.scope_id,i.goal_id,i.command_id)=(b.scope_id,b.goal_id,b.create_command_id)
              WHERE b.environment_id=$1 AND b.scope_id=$2 AND b.request_namespace='g5-pilot'`, [config.environmentId, key])).rows;
            const original = await identity();
            assert.equal(original.length, 1);
            assert.partialDeepStrictEqual(original[0], { goal_id: path.goalId, request_id: runId,
              create_receipt: { path: goalPath, sequence: 1 } });
            z.uuid().parse(original[0]?.workflow_lineage);
            assert.match(String(await prepare()), /BLOCKED pilot_planning_disabled/u);
            assert.deepEqual(await identity(), original);
          } else if (mode === 'busy') {
            const retries = await Promise.all([prepare(), prepare()]);
            assertBusyCriticRetries(retries);
          } else if (mode === 'lost') {
            await query('DROP TRIGGER test_fail_critic_readback ON v2.pilot_critic_turns', []);
            await expireCriticLease();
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
            await expireCriticLease();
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
            if (mode === 'window-expired') {
              // Only the window reservation produces this reason. A fixture or provider error reads provider_unavailable.
              assert.deepEqual(events.map(event => event.reason), ['budget_exhausted']);
              assert.deepEqual((await query(`SELECT ends_at < clock_timestamp() AS ended FROM v2.reasoning_windows
                WHERE scope_id=$1 AND lane='g3'`, [key])).rows, [{ ended: true }]);
            }
          }
          assert.deepEqual(await readEffects(), effects);
          assert.equal(requests.length, 1);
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
      }
      let critiquedDigest: string | undefined;
      if (production) {
        await assert.rejects(invoke([], { G5_TEST_CRASH_BEFORE_PUBLISH: '1' }, 'prepare'), { signal: 'SIGKILL' });
        assert.partialDeepStrictEqual(await counts(), { goals: 1, plans: 0 });
        critiquedDigest = planDigest(PlanVersionSchema.parse(await readJson(candidateFile)));
      }
      const logicalRunId = opaqueWorkflowId(workflowKey(config.environmentId, goalPath));
      let baseline: z.infer<typeof requestIdentity> | undefined;
      const pilotStatus = async (started = true) => {
        const connection = Connection.lazy({ address: temporal.frontendAddress });
        try {
          const client = new Client({ connection, namespace });
          const { grantId, revision, revokeEpoch } = callerGrants['goal.status']!;
          const policy = { gate: new PolicyGate(reviewer.broker), grant: () => Promise.resolve({ grantId, revision, revokeEpoch }) };
          const broker = reviewer.broker.transactions;
          const ingress = new GoalIngress(broker, new Commands(broker, policy, emptyGoalIntake), client, config.environmentId, policy);
          return { status: await ingress.status(reviewer.context, goalPath),
            temporalRunId: started ? (await client.workflow.getHandle(logicalRunId).describe()).runId : null };
        } finally {
          await connection.close();
        }
      };
      if (legacyRequest) {
        assert.equal(path.goalId, 'g5-' + canonicalDigest({ scope: config.scope, runId }));
        assert.deepEqual({ environmentId: config.environmentId, runId, scope: config.scope }, legacyPilotVector.input);
        assert.equal(path.goalId, legacyPilotVector.goalId);
        const seeded = await seedLegacyPilotGoal(reviewer, config, path, settings.createdAt, callerGrants['goal.create']!);
        const createEvents = (await query(`SELECT body FROM v2.inbox
          WHERE (scope_id,goal_id)=($1,$2) AND body->>'sequence'='1'`, keys.slice(0, 2))).rows;
        assert.equal(createEvents.length, 1);
        baseline = requestIdentity.parse({ goalId: legacyPilotVector.goalId, logicalRunId: legacyPilotVector.workflowId,
          legacyPilotRunId: runId, createReceipt: createEvents[0]?.body });
        assert.deepEqual(baseline.createReceipt, seeded);
        // The pre-upgrade Goal has its create receipt and workflow key, but no alias, plan or Temporal execution.
        assert.deepEqual((await query(`SELECT h.revision::int,h.sequence::int,h.plan_id,h.workflow_key,h.workflow_lineage,
          (SELECT count(*)::int FROM v2.request_bindings b WHERE b.scope_id=h.scope_id) AS bindings,
          (SELECT count(*)::int FROM v2.request_revisions r WHERE r.scope_id=h.scope_id) AS revisions
          FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id)=($1,$2)`, keys.slice(0, 2))).rows,
        [{ revision: 1, sequence: 1, plan_id: null, workflow_key: workflowKey(config.environmentId, goalPath), workflow_lineage: null,
          bindings: 0, revisions: 0 }]);
        assert.deepEqual(await counts(), { goals: 1, plans: 0, approvals: 0, claims: 0, builder_grants: 0 });
        const legacyStatus = await pilotStatus(false);
        assert.partialDeepStrictEqual(legacyStatus.status, { goalId: path.goalId, logicalRunId: legacyPilotVector.workflowId, legacyPilotRunId: null,
          temporalRunId: null, claimRequestId: null, attemptId: null, planId: null, phase: 'intake', commandRevision: 1 });
      }
      const firstPrepare = await invoke([], production ? { G5_TEST_PREPARE_RETRY: '1' } : {}, 'prepare');
      const prepared = receipt.parse(firstPrepare);
      // Status before the first claim; the lost-push-ack replay compares against it (non-Telegram profile only).
      let beforeClaim: Awaited<ReturnType<typeof pilotStatus>> | undefined;
      if (feedback) {
        // telegram-v3 permits goal.read for owner-review only. Observe the prepared run independently.
        await assert.rejects(pilotStatus(), { code: 'role_not_allowed' });
        const connection = Connection.lazy({ address: temporal.frontendAddress });
        try {
          const workflow = await new Client({ connection, namespace }).workflow.getHandle(logicalRunId).describe();
          assert.equal(workflow.workflowId, logicalRunId);
          const state = await query(`SELECT b.goal_id,b.request_id,h.workflow_key,h.workflow_lineage,
            (SELECT count(*)::int FROM v2.scheduler_claims c WHERE (c.scope_id,c.goal_id)=(h.scope_id,h.goal_id)) AS claims
            FROM v2.request_bindings b JOIN v2.goal_heads h USING (scope_id,goal_id)
            WHERE (b.environment_id,b.scope_id,b.request_namespace,b.request_id)=($1,$2,$3,$4)`,
          [config.environmentId, key, pilotRequestNamespace, settings.runId]);
          assert.deepEqual(state.rows, [{ goal_id: path.goalId, request_id: settings.runId,
            workflow_key: workflowKey(config.environmentId, goalPath), workflow_lineage: workflow.runId, claims: 0 }]);
        } finally {
          await connection.close();
        }
      } else {
        beforeClaim = await pilotStatus();
        assert.partialDeepStrictEqual(beforeClaim.status, { goalId: goalPath.goalId, logicalRunId, legacyPilotRunId: settings.runId,
          temporalRunId: beforeClaim.temporalRunId, claimRequestId: null, attemptId: null });
        if (baseline) {
          assert.partialDeepStrictEqual(beforeClaim.status, { logicalRunId: legacyPilotVector.workflowId,
            planId: path.planId, phase: 'awaiting_approval' });
        }
      }
      if (production) assert.equal(prepared.planDigest, critiquedDigest);
      await writeFile(preparedFile, JSON.stringify(prepared), { mode: 0o600 });
      const retryPrepare = await cli('prepare');
      assert.deepEqual(receipt.parse(retryPrepare), prepared);
      if (baseline) {
        assert.deepEqual(prepared.taskPath, { ...path, taskId: 'g5-proof' });
        assert.deepEqual(requestIdentity.parse(firstPrepare), baseline);
        assert.deepEqual(requestIdentity.parse(retryPrepare), baseline);
        const bindings = await query(`SELECT goal_id,request_id,create_command_id FROM v2.request_bindings
          WHERE (environment_id,scope_id,request_namespace)=($1,$2,'g5-pilot')`, [config.environmentId, key]);
        assert.deepEqual(bindings.rows, [{ goal_id: baseline.goalId, request_id: baseline.legacyPilotRunId,
          create_command_id: baseline.createReceipt.commandId }]);
      }
      assert.deepEqual(await counts(), { goals: 1, plans: 1, approvals: 0, claims: 0, builder_grants: 2 });
      assert.deepEqual((await query(`SELECT count(*)::int AS n FROM v2.policy_decisions
        WHERE scope_id=$1 AND operation='grant.issue_root' AND outcome='allow'`, [key])).rows, [{ n: 2 }]);

      const card = z.object({ reviewId: z.uuid(), planDigest: digest, task: z.object({ path: TaskPathSchema }) })
        .parse(await cli('review', path.goalId));
      const approvalArgs = (digest: string, key = files.ownerKey.privateKey) => {
        const expiresAt = new Date(Date.now() + 4 * 60_000).toISOString();
        const claims = { goalId: path.goalId, reviewId: card.reviewId, planDigest: digest, expiresAt };
        return [claims.goalId, claims.reviewId, digest, expiresAt,
          sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), key).toString('base64url')];
      };
      assert.equal(card.planDigest, prepared.planDigest);
      assert.deepEqual(card.task.path, prepared.taskPath);
      if (telegramRace || feedback) {
        const route = { botId: '1001', chatId: '-2001', topicId: '301', ownerUserId: '4001' };
        const configFor = (name: string, dispatch: typeof settings, telegram: typeof route, ownerOverride = owner) =>
          files.file(name + '.json', JSON.stringify({ ...config, dispatch: { ...dispatch, telegram },
            identities: { ...config.identities, owner: ownerOverride },
          }));
        const telegramCustody = async (name: string, dispatch: typeof settings, telegram: typeof route) => {
          const proposal = { environmentId: config.environmentId, policyDigest: config.policyDigest,
            path: pilotPlanPath(config, dispatch.runId), memberships: [], grants: {},
            telegram: { ...telegram, createdAt: dispatch.createdAt, grantExpiresAt: dispatch.grantExpiresAt } };
          const checksum = canonicalDigest(proposal);
          return { G5_APPROVED_CUSTODY_PLAN: await files.file(name + '-custody.json',
            JSON.stringify({ ...proposal, planDigest: checksum })), G5_APPROVED_CUSTODY_DIGEST: checksum };
        };
        const call = async (file: string, verb: string, args: string[], extraEnv: NodeJS.ProcessEnv = {}) => {
          const result = await exec(process.execPath, ['--import', 'tsx', '--import', './' + preload,
            'test/integration/g5-pilot-cli.ts', files.testPinPath, verb, file, ...args],
          { env: { ...env, ...extraEnv }, signal: t.signal });
          return JSON.parse(result.stdout) as unknown;
        };
        const preparedArgs = [path.goalId, card.reviewId, prepared.planDigest];
        const primary = await configFor('telegram-primary', settings, route);
        const otherSettings = { ...settings, runId: 'second-dispatch-rehearsal' };
        const otherPath = pilotPlanPath(config, otherSettings.runId);
        const primaryCustody = await telegramCustody('telegram-primary', settings, route);
        if (feedback) {
          const { telegramReviewFeedbackCase } = await import('./telegram-review-feedback.ts');
          const bound = await call(primary, 'bind-telegram', preparedArgs, primaryCustody);
          await telegramReviewFeedbackCase(t, feedback, {
            config, openApp: () => postgresPool(appDsn, 2, { connectionTimeoutMillis: 4_000 }),
            admin, journal, route, target: goalPath, planDigest: card.planDigest, reviewRef: card.reviewId, bound,
            async supersede() {
              await cli('prepare');
              const next = z.object({ reviewId: z.uuid() }).parse(await cli('review', path.goalId));
              assert.notEqual(next.reviewId, card.reviewId);
              return next.reviewId;
            },
          });
          return;
        }
        const secondRoute = telegramRace === 'run' ? { ...route, botId: '1002', topicId: '302', ownerUserId: '4002' } : route;
        const secondSettings = telegramRace === 'run' ? settings : otherSettings;
        const second = await configFor('telegram-second', secondSettings, secondRoute);
        const secondCustody = await telegramCustody('telegram-second', secondSettings, secondRoute);
        const broker = new PrincipalBroker(app, journal, config, (credential: {
          channel: 'gogo_telegram' | 'worker'; externalId: string;
          telegram?: { botId: string; chatId: string; topicId: string; userId: string };
        }) => Promise.resolve({ ...credential, sessionId: 'telegram-binding-fixture' }), path.scope);
        const addressFor = ({ botId, chatId, topicId, ownerUserId }: typeof route) => ({ botId, chatId, topicId, userId: ownerUserId });
        const ownerAt = (telegram: ReturnType<typeof addressFor>, scope = path.scope) =>
          broker.resolve({ channel: 'gogo_telegram', externalId: telegram.userId, telegram }, scope);
        const pollExternalIdFor = (botId: string) => 'telegram-poll-' + canonicalDigest({
          environmentId: config.environmentId, scope: key, botId,
        });
        const pollAt = (botId: string) => broker.resolve({ channel: 'worker', externalId: pollExternalIdFor(botId) }, path.scope);
        await assert.rejects(ownerAt(addressFor(route)), PrincipalBindingMissing);
        await assert.rejects(pollAt(route.botId), PrincipalBindingMissing);
        await assert.rejects(call(primary, 'bind-telegram', [otherPath.goalId, ...preparedArgs.slice(1)], primaryCustody),
          /BLOCKED pilot_goal/u);
        const wrongOwner = await configFor('telegram-wrong-owner', settings, route, {
          ...owner, subject: { actorId: 'another-owner', principalId: 'another-owner' },
        });
        await assert.rejects(call(wrongOwner, 'bind-telegram', preparedArgs, primaryCustody), /BLOCKED owner_credential/u);

        let secondArgs = preparedArgs;
        if (telegramRace === 'topic') {
          const retarget = (grant: DirectGrant): DirectGrant => {
            const resource = grant.capability.resource;
            const next = resource.kind === 'approval' ? { ...resource, ...otherPath, resourceId: otherPath.planId }
              : { ...resource, resourceId: resource.kind === 'plan' ? otherPath.planId : otherPath.goalId };
            return { ...grant, grantId: grant.grantId + '-second', capability: { ...grant.capability, resource: next } };
          };
          const secondGrants = Object.fromEntries(Object.entries(callerGrants).map(([op, grant]) => [op, retarget(grant)]));
          const secondApproval = retarget(approval);
          await provision(admin, async sql => {
            for (const grant of [secondApproval, ...Object.values(secondGrants)]) await storeGrant(sql, grant, reviewer.context);
          });
          const secondFixture = await files.file('telegram-second-ports.json', JSON.stringify({
            ...fixtureFiles.parse(await readJson(fixture)), configPath: second, callerGrants: secondGrants,
            approvalFile: await files.file('telegram-second-approval.json', JSON.stringify(secondApproval)),
            candidateFile: join(tenantRoot, 'telegram-second-plan.json'),
          }));
          const secondEnv = { G5_TEST_DISPATCH_FIXTURE: secondFixture };
          const secondPrepared = receipt.parse(await call(second, 'prepare', [], secondEnv));
          const secondReview = z.object({ reviewId: z.uuid(), planDigest: digest }).parse(
            await call(second, 'review', [otherPath.goalId], secondEnv));
          assert.equal(secondReview.planDigest, secondPrepared.planDigest);
          secondArgs = [otherPath.goalId, secondReview.reviewId, secondPrepared.planDigest];
        }
        const readback = postgresPool(await dsn(config.database.bootstrap!), 1);
        try {
          const provisionCounts = z.object({ bindings: z.number(), identities: z.number(), members: z.number(),
            grants: z.number(), epochs: z.number() });
          const observed = () => withConnection(readback, async sql => provisionCounts.parse((await sql.query(`SELECT
            (SELECT count(*)::int FROM v2.telegram_bindings) AS bindings,
            (SELECT count(*)::int FROM v2.identity_bindings) AS identities,
            (SELECT count(*)::int FROM v2.memberships) AS members,
            (SELECT count(*)::int FROM v2.grants) AS grants,
            (SELECT count(*)::int FROM v2.grant_epochs) AS epochs`)).rows[0]));
          const before = await observed();
          for (const [field, wrongId] of Object.entries({ botId: '1003', chatId: '-2003', topicId: '303', ownerUserId: '4003' })) {
            const mismatch = await configFor('telegram-wrong-' + field, settings, { ...route, [field]: wrongId });
            await assert.rejects(call(mismatch, 'bind-telegram', preparedArgs, primaryCustody), /BLOCKED telegram_custody/u);
          }
          await assert.rejects(call(primary, 'bind-telegram', preparedArgs,
            { ...primaryCustody, G5_APPROVED_CUSTODY_DIGEST: '0'.repeat(64) }), /BLOCKED telegram_custody/u);
          assert.deepEqual(await observed(), before);
          const outcomes = await Promise.allSettled([
            call(primary, 'bind-telegram', preparedArgs, primaryCustody),
            call(second, 'bind-telegram', secondArgs, secondCustody),
          ]);
          const winner = outcomes.findIndex(outcome => outcome.status === 'fulfilled');
          assert.ok(winner >= 0, outcomes.map(outcome => outcome.status === 'rejected' ? String(outcome.reason) : '').join('\n'));
          assert.equal(outcomes.filter(outcome => outcome.status === 'fulfilled').length, 1);
          const loser = outcomes[1 - winner];
          assert.ok(loser?.status === 'rejected' && /BLOCKED telegram_binding_conflict/u.test(String(loser.reason)));
          const picked = outcomes[winner];
          assert.ok(picked?.status === 'fulfilled');
          const bound = z.object({ bindingId: id, reviewRef: z.uuid(), pollExternalId: id,
            grants: z.array(z.object({ action: z.enum(['read', 'question']), grantId: id, revision, revokeEpoch: revision })),
          }).parse(picked.value);
          const winningRoute = winner === 0 ? route : secondRoute;
          const winningArgs = winner === 0 ? preparedArgs : secondArgs;
          const winningConfig = winner === 0 ? primary : second;
          const winningSettings = winner === 0 ? settings : secondSettings;
          const winningCustody = winner === 0 ? primaryCustody : secondCustody;
          const target = { scope: path.scope, goalId: winningArgs[0]! };
          const address = addressFor(winningRoute);
          assert.equal(bound.reviewRef, winningArgs[1]);
          assert.equal(bound.pollExternalId, pollExternalIdFor(address.botId));
          const committed = await observed();
          assert.deepEqual(committed, { bindings: before.bindings + 1, identities: before.identities + 2,
            members: before.members + 1, grants: before.grants + 1, epochs: before.epochs + 1 });
          assert.equal(bound.grants.find(grant => grant.action === 'read')?.grantId, winner === 1 && telegramRace === 'topic'
            ? 'pilot-read-second' : 'pilot-read');
          assert.deepEqual(await call(winningConfig, 'bind-telegram', winningArgs, winningCustody), picked.value);
          for (const field of ['createdAt', 'grantExpiresAt'] as const) {
            const amended = { ...winningSettings, [field]: new Date(Date.parse(winningSettings[field])
              + (field === 'createdAt' ? 30_000 : -60_000)).toISOString() };
            const name = 'telegram-amended-' + field;
            const amendedConfig = await configFor(name, amended, winningRoute);
            const amendedCustody = await telegramCustody(name, amended, winningRoute);
            await assert.rejects(call(amendedConfig, 'bind-telegram', winningArgs, amendedCustody),
              /BLOCKED telegram_grant_mismatch/u);
          }
          assert.deepEqual(await observed(), committed);
          const principal = await ownerAt(address);
          assert.deepEqual(principal.principal.subject, owner.subject);
          assert.equal(principal.scopeEpoch, owner.epoch);
          const operator = await pollAt(address.botId);
          const poll = new TelegramPoll(app, broker.transactions, operator, address.botId);
          const lookup = (requested: typeof address, scope = path.scope) =>
            poll.withBot(sql => resolveTelegramBinding(sql, config.environmentId, scope, requested));
          assert.deepEqual(await lookup(address), { bindingId: bound.bindingId, path: target, reviewRef: bound.reviewRef });
          const wrongSender = { ...address, userId: '4999' };
          await assert.rejects(ownerAt(wrongSender), PrincipalBindingMissing);
          await assert.rejects(ownerAt(address, productB), PrincipalBindingMissing);
          assert.equal(await lookup(wrongSender), null);
          assert.equal(await lookup({ ...address, topicId: '399' }), null);
          assert.equal(await lookup(address, productB), null);
          const gate = new PolicyGate(broker);
          const policy = { gate, grant: (_context: unknown, request: { operation: string }) => {
            const grant = bound.grants.find(grant => grant.action === (request.operation.endsWith('goal-question') ? 'question' : 'read'));
            return Promise.resolve(grant && { grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });
          } };
          const authorizeRead = async (context: typeof principal) => gate.authorize(context,
            await ingressRequest(policy, context, 'goal.read', goalResource(target), 'owner-review'),
            { kind: 'read' }, () => Promise.resolve(true));
          assert.equal(await authorizeRead(principal), true);
          for (const operation of ['telegram.command.goal-status', 'telegram.command.goal-question'] as const) {
            await gate.authorize(principal, await ingressRequest(policy, principal, operation, goalResource(target), 'owner-review'),
              { kind: 'read' }, () => Promise.resolve(true), {
                load: async sql => {
                  const { rows } = await sql.query('SELECT owner_actor,owner_id FROM v2.goals WHERE (scope_id,goal_id)=($1,$2)',
                    [key, target.goalId]);
                  return { goalOwner: SubjectSchema.parse({ actorId: rows[0]?.owner_actor, principalId: rows[0]?.owner_id }) };
                },
              });
          }
          await assert.rejects(authorizeRead(operator), PolicyDenied);
          if (telegramRace === 'run') {
            // Prepare restarts the worker and waits for the first review event to be projected.
            assert.deepEqual(receipt.parse(await cli('prepare')), prepared);
            const next = z.object({ reviewId: z.uuid() }).parse(await cli('review', path.goalId));
            assert.notEqual(next.reviewId, card.reviewId);
            await assert.rejects(call(winningConfig, 'bind-telegram', winningArgs, winningCustody), /BLOCKED telegram_review_stale/u);
            assert.deepEqual(await observed(), committed);
            await query('UPDATE v2.telegram_bindings SET active=false WHERE binding_id=$1', [bound.bindingId]);
            await assert.rejects(call(winningConfig, 'bind-telegram', winningArgs, winningCustody), /BLOCKED telegram_binding_conflict/u);
            assert.equal(await lookup(address), null);
          }
        } finally { await readback.end(); }
        return;
      }
      await assert.rejects(cli('approve', ...approvalArgs(card.planDigest, signing.privateKey)), /BLOCKED owner_approval_signature/u);
      assert.equal((await counts())?.approvals, 0);
      const candidate = PlanVersionSchema.parse(await readJson(candidateFile));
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
      const signedApproval = approvalArgs(card.planDigest);
      const approved = z.object({ event: z.object({ sequence: revision, reference: z.object({ evidenceId: id }) }) })
        .parse(await cli('approve', ...signedApproval));
      await assert.rejects(cli('approve', ...signedApproval), /denied [a-f0-9]{64}|owner_review_unavailable_or_consumed/u);
      const approvalId = approved.event.reference.evidenceId;
      const decision = ApprovalSchema.parse((await query('SELECT body FROM v2.approvals WHERE (scope_id,goal_id,plan_id) = ($1,$2,$3)', keys)).rows[0]?.body);
      assert.deepEqual([decision.approvalId, decision.planDigest, decision.authorization.grantId],
        [approvalId, card.planDigest, restored.grantId]);
      const service = await resolve('worker');
      if (revisionCase) {
        const runKeys = keys.slice(0, 2);
        const head = async () => z.object({ revision: z.number(), plan_id: id, scope_epoch: z.number(), admission_open: z.boolean() })
          .parse((await query(`SELECT revision::int,plan_id,scope_epoch::int,admission_open FROM v2.goal_heads
            WHERE (scope_id,goal_id)=($1,$2)`, runKeys)).rows[0]);
        const history = async () => {
          const connection = Connection.lazy({ address: temporal.frontendAddress });
          try {
            const client = new Client({ connection, namespace });
            const run = client.workflow.getHandle(logicalRunId);
            return { runId: (await run.describe()).runId, events: (await run.fetchHistory()).events ?? [] };
          } finally { await connection.close(); }
        };
        const revisions = async () => (await query(`SELECT plan_id,digest,body FROM v2.plan_versions
          WHERE (scope_id,goal_id)=($1,$2) ORDER BY (body->>'revision')::bigint`, runKeys)).rows;
        const usage = async () => (await query(`SELECT l.body FROM v2.usage_ledger l JOIN v2.usage_reservations r
          USING (scope_id,invocation_id) WHERE (r.scope_id,r.goal_id)=($1,$2) ORDER BY l.record_id`, runKeys)).rows;
        const commandsFor = (commandId: string, expectedRevision: number) => ({ path: goalPath, commandId, eventId: commandId,
          correlationId: commandId, expectedRevision });
        const commandFile = (name: string, command: unknown) => files.file(name + '.json', JSON.stringify(CommandSchema.parse(command)));
        const claimArgs = (plan: PlanVersion, requestId: string) => [path.goalId, planDigest(plan), String(plan.scopeEpoch), requestId];
        const decisions: unknown[] = [];
        const applyGrants = async (parent: PlanVersion, next?: PlanVersion) => {
          const resource = { kind: 'plan', scope: path.scope, resourceId: parent.path.planId } as const;
          const grants = {
            ['replan.record_evidence/' + parent.path.planId]: makeGrant('record-' + parent.path.planId, worker.subject, 'record', 'planning', resource),
            ['replan.apply/' + parent.path.planId]: makeGrant('apply-' + parent.path.planId, worker.subject, 'apply_replan', 'planning', resource),
          };
          if (next) {
            const { approval, callerGrants: scoped } = goalGrants(next.path, '-' + next.path.planId);
            grants['approvalGrant/' + next.path.planId] = approval;
            for (const operation of ['owner_review.open', 'owner_review.respond'] as const) {
              grants[operation + '/' + next.path.planId] = scoped[operation]!;
            }
          }
          await provision(admin, async sql => {
            for (const grant of Object.values(grants)) await storeGrant(sql, grant, reviewer.context);
          });
          Object.assign(callerGrants, grants);
        };
        const reviewAndApprove = async (plan: PlanVersion) => {
          const review = z.object({ reviewId: z.uuid(), planDigest: digest }).parse(await cli('review', path.goalId));
          assert.equal(review.planDigest, planDigest(plan));
          const claims = { goalId: path.goalId, reviewId: review.reviewId, planDigest: review.planDigest,
            expiresAt: new Date(Date.now() + 120_000).toISOString() };
          const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), files.ownerKey.privateKey).toString('base64url');
          const args = [claims.goalId, claims.reviewId, claims.planDigest, claims.expiresAt, signature];
          const result = z.object({ event: EventSchema }).parse(await cli('approve', ...args));
          return { approvalId: result.event.reference.evidenceId, args };
        };
        await cli('await-claim', ...claimArgs(candidate, 'initial-pilot-claim'));
        const baseline = await history();

        if (revisionCase === 'neutral' || revisionCase === 'forged') {
          const before = await head();
          const unchanged = { plans: await revisions(), counts: await counts(), usage: await usage(), critique: await query(
            'SELECT count(*)::int AS n FROM v2.plan_critique_entries WHERE (scope_id,goal_id)=($1,$2)', runKeys) };
          const attemptArgs = claimArgs(candidate, 'initial-pilot-claim');
          const attestAttempt = async (expectedBase: string) => {
            const exported = z.object({ manifestFile: z.string(), requestFile: z.string(), worktree: z.string() })
              .parse(await cli('export', ...attemptArgs));
            const manifest = G5ManifestSchema.parse(await readJson(exported.manifestFile));
            assert.equal(manifest.request.planDigest, planDigest(candidate));
            assert.equal(manifest.request.write?.baseSha, expectedBase);
            assert.equal(manifest.workspace.baseOid, expectedBase);
            const reviewFile = join(handoff, manifest.request.attemptId + '-review.json');
            const expiry = new Date(Date.now() + 540_000).toISOString();
            await cli('attest-export', ...attemptArgs, expiry, '--out', reviewFile);
            const { claims } = G5AttemptReviewSchema.parse(await readJson(reviewFile));
            const response = await files.file('g5-attestation-handoff/' + manifest.request.attemptId + '-signature.json', JSON.stringify({
              claims, signature: sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), signing.privateKey).toString('base64url'),
            }));
            await cli('attest-import', ...attemptArgs, '--in', response);
            const { proofFile } = z.object({ proofFile: z.string() }).parse(await cli('attest', ...attemptArgs, expiry));
            const hostEnv = await executionHost(exported.worktree, exported.requestFile, exported.manifestFile, proofFile);
            const run = () => exec(process.execPath, ['--import', 'tsx', '--import', './test/integration/fixtures/g5-preload-driver.ts',
              '--import', './src/entry/g5-host-preload.ts', 'src/entry/execution.ts', exported.requestFile],
            { env: { ...process.env, ...hostEnv }, signal: t.signal });
            return { run, effects: hostEnv.G5_TEST_EFFECTS, request: manifest.request };
          };
          await writeFile(join(repository, 'README.md'), 'Sandbox notes\n');
          git('add', 'README.md');
          const target = git('commit-tree', git('write-tree'), '-p', baseSha, '-m', 'Update sandbox notes');
          git('update-ref', 'refs/heads/main', target, baseSha);
          git('diff', '--check', baseSha, target, '--');
          const reviewerKey = generateKeyPairSync('ed25519');
          const subject = { actorId: 'base-reviewer', principalId: 'base-reviewer' };
          // One exact, independently reviewed movement of the base outside the task's paths.
          const refresh = (from: string, to: string, file: string, evidenceId: string, decisionId: string, expectedRevision: number) => {
            const baseBindings = { repositoryId: candidate.tasks[0]!.repositoryId, from, to, changed: [file] };
            const checkReceipt = canonicalDigest({ ...baseBindings, check: 'git diff --check', result: 'pass' });
            const review = { ...baseBindings, checkReceipt, planDigest: planDigest(candidate), reviewer: subject };
            const baseReviewSignature = sign(null, Buffer.from(canonicalDigest(review), 'ascii'), reviewerKey.privateKey).toString('base64url');
            const reuseProof = { revision: to, checkReceipt,
              independentReviewReceipt: canonicalDigest({ review, signature: baseReviewSignature }) };
            const source = { evidenceId, revision: 1, digest: canonicalDigest(reuseProof) };
            const trigger: ReplanEvidence = { kind: 'base_movement', path, planDigest: planDigest(candidate), source,
              taskIds: [candidate.tasks[0]!.path.taskId], repositoryId: candidate.tasks[0]!.repositoryId,
              from, to, unrelated: true, reuseProof };
            const decision = { version: 1, path, decisionId, beforeDigest: planDigest(candidate),
              scopeEpoch: candidate.scopeEpoch, expectedRevision, affectedTaskIds: trigger.taskIds,
              evidence: [source], previousApprovalId: approvalId, findingIds: [], impact: 'neutral',
              reason: 'outside_paths_and_contracts', refreshedRevision: to };
            return { source, trigger, decision, baseReviewSignature };
          };
          const baseReviewer = { subject, publicKey: reviewerKey.publicKey.export({ format: 'pem', type: 'spki' }).toString() };
          const { source, trigger, decision, baseReviewSignature } = refresh(baseSha, target, 'README.md',
            'outside-paths', 'reuse-exact-base', before.revision + 1);
          await applyGrants(candidate);
          await approveCustody(restored, path, callerGrants, [{ decision, evidence: [trigger], baseReviewSignature }], baseReviewer);
          // The execution login holds the worker's `command` membership, yet it cannot record a decision.
          const forge = (sql: Sql, decisionId: string) => sql.query(`INSERT INTO v2.replan_decisions
            (scope_id,goal_id,plan_id,previous_approval_id,decision_id,body,g5_control_recorded) VALUES ($1,$2,$3,$4,$5,$6,true)`,
          [...runKeys, path.planId, approvalId, decisionId, { ...decision, decisionId, triggerDigests: [source.digest], replacementDigest: null }]);
          const decisionSources = async () => (await query(`SELECT decision_id,g5_control_recorded FROM v2.replan_decisions
            WHERE (scope_id,goal_id)=($1,$2) ORDER BY decision_id`, runKeys)).rows;
          await assert.rejects(service.broker.transactions.run(service.context, { purpose: 'command', action: 'read' },
            sql => forge(sql, 'worker-forged-base')), { code: '42501' });
          assert.deepEqual(await decisionSources(), []);
          const publishRows = async () => (await query(`SELECT
            (SELECT count(*)::int FROM v2.g5_logical_publish_effects WHERE (scope_id,goal_id)=($1,$2)) AS logical,
            (SELECT count(*)::int FROM v2.g5_publish_effect_deliveries WHERE (scope_id,goal_id)=($1,$2)) AS deliveries,
            (SELECT count(*)::int FROM v2.g5_publish_effect_dispatches WHERE (scope_id,goal_id)=($1,$2)) AS dispatches`, runKeys)).rows;
          const entryDenied = (reason: string, status: 'blocked' | 'denied') =>
            (error: { code?: number; stdout?: string }) => {
              assert.equal(error.code, 1);
              assert.deepEqual(JSON.parse(error.stdout ?? ''), { status, reason });
              return true;
            };
          if (revisionCase === 'forged') {
            await withConnection(admin, sql => forge(sql, 'forged-base'));
            assert.deepEqual(await decisionSources(), [{ decision_id: 'forged-base', g5_control_recorded: false }]);
            const [exported] = await Promise.allSettled([cli('export', ...attemptArgs)]);
            if (exported.status === 'fulfilled') {
              // A successful export on the old code occupies this claim's manifest and worktree.
              const { manifestFile, requestFile, worktree } = z.object({
                manifestFile: z.string(), requestFile: z.string(), worktree: z.string(),
              }).parse(exported.value);
              git('worktree', 'remove', worktree);
              await Promise.all([rm(manifestFile), rm(requestFile)]);
            }
            // Issue a real proof while the ref is at the approved base, then move it before worker entry.
            git('update-ref', 'refs/heads/main', baseSha, target);
            const stale = await attestAttempt(baseSha);
            git('update-ref', 'refs/heads/main', target, baseSha);
            const [entry] = await Promise.allSettled([stale.run()]);
            const [effects, rows] = await Promise.all([readJson(stale.effects), publishRows()]);
            const counters = z.object({ launches: z.number(), pushes: z.number(), pulls: z.number() }).parse(effects);
            const worker = entry.status === 'rejected' ? entry.reason as { code?: number; stdout?: string }
              : { code: 0, stdout: entry.value.stdout };
            const exportDenial = exported.status === 'rejected' ? String(exported.reason).match(/BLOCKED \S+/u)?.[0] : undefined;
            t.diagnostic(JSON.stringify({ export: { status: exported.status, denial: exportDenial },
              entry: { status: entry.status, code: worker.code, stdout: worker.stdout?.trim() }, counters, rows }));
            assert.equal(exported.status, 'rejected', 'export accepted an unverified base refresh');
            assert.match(String(exported.reason), /BLOCKED g5_unverified_base_refresh/u);
            assert.equal(entry.status, 'rejected', 'execution accepted an unverified base refresh');
            entryDenied('g5_unverified_base_refresh', 'denied')(worker);
            assert.deepEqual(counters, { launches: 0, pushes: 0, pulls: 0 });
            assert.deepEqual(rows, [{ logical: 0, deliveries: 0, dispatches: 0 }]);
            // A reviewed refresh that starts at the unmarked base is refused by the control session too. The approved
            // base never moved to it, so marking its successor would approve a segment nobody verified.
            await writeFile(join(repository, 'NOTES.md'), 'More sandbox notes\n');
            git('add', 'NOTES.md');
            const next = git('commit-tree', git('write-tree'), '-p', target, '-m', 'Add sandbox notes');
            git('update-ref', 'refs/heads/main', next, target);
            git('diff', '--check', target, next, '--');
            const { revision } = await head();
            const onForged = refresh(target, next, 'NOTES.md', 'outside-paths-after-forged', 'reuse-after-forged', revision + 1);
            await approveCustody(restored, path, callerGrants, [{ decision: onForged.decision, evidence: [onForged.trigger],
              baseReviewSignature: onForged.baseReviewSignature }], baseReviewer);
            const recordOnForged = await commandFile('record-after-forged', { ...commandsFor('record-after-forged', revision),
              kind: 'record_replan_evidence', source: onForged.source });
            await assert.rejects(cli('replan', path.goalId, recordOnForged), /base_refresh_binding_mismatch/u);
            assert.deepEqual((await query('SELECT count(*)::int AS n FROM v2.replan_triggers WHERE (scope_id,goal_id)=($1,$2)', runKeys)).rows,
              [{ n: 0 }]);
            assert.deepEqual(await decisionSources(), [{ decision_id: 'forged-base', g5_control_recorded: false }]);
            return;
          }
          const record = await commandFile('record-base', { ...commandsFor('record-base', before.revision), kind: 'record_replan_evidence', source });
          const apply = await commandFile('reuse-exact-base', { ...commandsFor(decision.decisionId, decision.expectedRevision),
            kind: 'apply_replan', decision, replacement: null });
          await cli('replan', path.goalId, record);
          const result = z.object({ event: EventSchema }).parse(await cli('replan', path.goalId, apply));
          assert.deepEqual(z.object({ event: EventSchema }).parse(await cli('replan', path.goalId, apply)).event, result.event);
          assert.deepEqual(await head(), { ...before, revision: result.event.sequence });
          assert.deepEqual(await revisions(), unchanged.plans);
          assert.deepEqual(await counts(), unchanged.counts);
          assert.deepEqual(await usage(), unchanged.usage);
          assert.deepEqual((await query('SELECT count(*)::int AS n FROM v2.plan_critique_entries WHERE (scope_id,goal_id)=($1,$2)',
            runKeys)).rows, unchanged.critique.rows);
          assert.deepEqual((await query('SELECT body FROM v2.replan_triggers WHERE (scope_id,goal_id)=($1,$2)', runKeys)).rows,
            [{ body: trigger }]);
          assert.partialDeepStrictEqual((await query('SELECT body FROM v2.replan_decisions WHERE (scope_id,goal_id)=($1,$2)', runKeys)).rows,
            [{ body: { reason: 'outside_paths_and_contracts', previousApprovalId: approvalId, refreshedRevision: target } }]);
          // The control session recorded this decision for the command that verified the evidence.
          assert.deepEqual(await decisionSources(), [{ decision_id: decision.decisionId, g5_control_recorded: true }]);
          // A signed neutral refresh retires the original base even if the workspace ref moves back.
          git('update-ref', 'refs/heads/main', baseSha, target);
          await assert.rejects(cli('export', ...attemptArgs), /BLOCKED g5_unverified_base_refresh/u);
          git('update-ref', 'refs/heads/main', target, baseSha);
          // Replan receipts commit before Temporal projects them. Wait on the original claim before export.
          assert.deepEqual(await cli('await-claim', ...attemptArgs),
            { path: candidate.tasks[0]!.path, approvalId, planDigest: planDigest(candidate), requestId: 'initial-pilot-claim',
              scopeEpoch: candidate.scopeEpoch, admitted: true });
          const budgetStart = await dbTime();
          assert.equal((await query(`SELECT 1 FROM v2.budget_window_bindings
            WHERE (scope_id,goal_id,lane)=($1,$2,'g3')`, runKeys)).rowCount, 0);
          const ownerPrivate = join(ownerDirectory, 'pilot-grant-owner.key');
          await writeFile(ownerPrivate, files.ownerKey.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
          const ownerPublic = files.config.identities.owner.publicKeyFile;
          const signArtifact = pilotArtifactSigner(hostRoot, ownerPrivate, ownerPublic, t.signal);
          const issue = (proof: string) => cli('issue-grant', path.goalId, proof);
          const issueTwice = async (claims: z.infer<typeof pilotGrantClaims>) => {
            const proof = await signArtifact('grant', claims.kind, claims);
            const issued = z.object({ grant: direct, ref: GrantRefSchema, usageBinding: BuilderUsageBindingSchema.optional() })
              .parse(await issue(proof));
            assert.deepEqual(await issue(proof), issued);
            assert.deepEqual(issued.ref, { grantId: claims.grantId, revision: 1, revokeEpoch: 0 });
            return { ...issued, proof };
          };
          const grantClaims = { version: 1, action: 'issue-grant', environmentId: config.environmentId,
            policyDigest: config.policyDigest, path: goalPath, issuedAt: new Date(budgetStart).toISOString() } as const;
          const financeClaims = { ...grantClaims, kind: 'builder-usage', grantId: usageGrant.grantId, grantee: worker.subject, costCenterId } as const;
          const finance = await issueTwice(financeClaims);
          assert.equal(Date.parse(finance.grant.expiresAt) - Date.parse(finance.grant.issuedAt), 86_400_000);
          assert.deepEqual(finance.grant.capability.resource, builderUsageResource(goalPath, 'pilot', costCenterId));
          assert.ok(finance.usageBinding);
          assert.deepEqual(finance.usageBinding, { path: goalPath, billingAccountId: 'pilot', costCenterId, grant: finance.ref });
          usageBinding = finance.usageBinding;
          const signedFinance = signedPilotGrant.parse(await readJson(finance.proof));
          for (const [label, claims, reason] of [
            ['grantee', { ...financeClaims, grantee: owner.subject }, 'pilot_grant_binding'],
            ['cost-center', { ...financeClaims, costCenterId: 'other-cost-center' }, 'pilot_grant_signature'],
          ] as const) {
            const file = await files.file('tampered-' + label + '.json', JSON.stringify({ ...signedFinance, claims }));
            await assert.rejects(issue(file), new RegExp('BLOCKED ' + reason, 'u'));
          }
          await assert.rejects(issue(await signArtifact('grant', 'wrong-cost-center',
            { ...financeClaims, costCenterId: 'other-cost-center' })), /BLOCKED pilot_grant_cost_center/u);
          await assert.rejects(issue(await signArtifact('grant', 'conflicting-id',
            { ...financeClaims, issuedAt: new Date(budgetStart - 1).toISOString() })), /BLOCKED grant.issue_root/u);
          const { run, effects, request } = await attestAttempt(target);
          const builderRows = async () => (await query(`SELECT body FROM v2.usage_ledger
            WHERE (scope_id,invocation_id)=($1,$2) ORDER BY kind`, [key, request.invocationId])).rows
            .map(row => UsageLedgerRecordSchema.parse(row.body));
          assert.deepEqual(await builderRows(), []);
          const blocked = async () => {
            await assert.rejects(run(), entryDenied('g5_publish_verification_required', 'blocked'));
            assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 0, pulls: 0 });
            assert.deepEqual(await publishRows(), [{ logical: 2, deliveries: 2, dispatches: 0 }]);
          };
          await blocked();
          const metering = await builderRows();
          assert.deepEqual(metering.map(row => row.kind), ['reservation', 'settlement']);
          for (const row of metering) assert.partialDeepStrictEqual(row.invocation, {
            invocationId: request.invocationId, billingAccountId: 'pilot', costCenterId,
            agentRole: 'builder', phase: 'execute', route: 'codex_cli',
          });
          const ledger = new DatabaseSync(attempt.ledgerPath, { readOnly: true });
          const prepared = z.object({ sha: z.string() }).parse(ledger.prepare(
            "SELECT json_extract(prepared,'$.sha') AS sha FROM g5_publish").get());
          ledger.close();
          assert.equal(git('show', '-s', '--format=%P', prepared.sha), target);
          assert.equal(git('diff-tree', '--no-commit-id', '--name-only', '-r', prepared.sha), request.write?.file);
          assert.equal(git('show', prepared.sha + ':' + request.write!.file), runId);
          const task = candidate.tasks[0]!;
          const verificationStart = await dbTime();
          const verification = { ...grantClaims, issuedAt: new Date(verificationStart).toISOString(),
            kind: 'verification', grantId: 'verify-prepared-publish',
            grantee: owner.subject, planId: candidate.path.planId, taskId: task.path.taskId,
            expiresAt: new Date(verificationStart + (verifierLoss === 'expiry' ? 45_000 : 600_000)).toISOString() } as const;
          const verificationProof = async (executionRunId: string, exactRevision: string, verificationCheckId: string, grant: DirectGrant) => {
            const checkPath = { ...request.path, executionRunId };
            const digest = canonicalDigest({ checkPath, verificationCheckId, exactRevision, grant });
            const check = { path: checkPath, verificationCheckId, exactRevision, result: 'pass',
              evidence: { evidenceId: digest, revision: 1, digest }, verifiedBy: owner.subject, grant };
            const proof = await signArtifact('verification', 'verification-' + digest,
              { action: 'record-verification', environmentId: config.environmentId, check });
            return { proof, result: { path: checkPath, verificationCheckId, exactRevision } };
          };
          const noGrant = { ...makeGrant(verification.grantId, owner.subject, 'verify', 'verify',
            { scope: path.scope, kind: 'task', resourceId: task.path.taskId }, 'g5-pilot-' + canonicalDigest(verification)),
          issuedAt: verification.issuedAt, expiresAt: verification.expiresAt };
          const checkIds = [...new Set(task.dod.map(check => check.verificationCheckId))];
          assert.ok(checkIds.length > 0);
          const absent = await verificationProof(request.path.executionRunId, prepared.sha, checkIds[0]!, noGrant);
          await assert.rejects(cli('record-verification', path.goalId, absent.proof), /g5_pilot_failed/u);
          assert.equal((await query(`SELECT 1 FROM v2.g5_verification_receipts WHERE (scope_id,goal_id)=($1,$2)`, runKeys)).rowCount, 0);
          assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 0 });
          const { grant: verifier } = await issueTwice(verification);
          assert.deepEqual(verifier, noGrant);
          assert.equal(verifier.expiresAt, verification.expiresAt);
          assert.equal(verifier.delegationAllowed, false);
          const recordVerification = async (executionRunId: string, exactRevision: string, grant = verifier) => {
            for (const verificationCheckId of checkIds) {
              const { proof, result } = await verificationProof(executionRunId, exactRevision, verificationCheckId, grant);
              assert.deepEqual(await cli('record-verification', path.goalId, proof), result);
              assert.deepEqual(await cli('record-verification', path.goalId, proof), result);
            }
          };
          if (!verifierLoss) {
            const otherRun = 'other-verified-execution';
            assert.equal((await query(`INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body)
              SELECT scope_id,goal_id,plan_id,task_id,$6::text,jsonb_set(body,'{path,executionRunId}',to_jsonb($6::text))
              FROM v2.executions WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5)`,
            [...runKeys, request.path.planId, request.path.taskId, request.path.executionRunId, otherRun])).rowCount, 1);
            await recordVerification(otherRun, prepared.sha);
            await blocked();
            await recordVerification(request.path.executionRunId, target);
            await blocked();
          }
          await recordVerification(request.path.executionRunId, prepared.sha);
          if (verifierLoss) {
            if (verifierLoss === 'revoke') {
              const control = postgresPool(await dsn(config.database.control!), 1);
              const recovery = postgresPool(await dsn(config.database.recovery!), 1);
              try {
                await new PolicyAdmin(reviewer.broker, control, new Recovery(recovery, journal))
                  .revoke(reviewer.context, { grant: { grantId: verifier.grantId, revision: verifier.revision, revokeEpoch: verifier.revokeEpoch }, resource: verifier.capability.resource }, 'a443-verifier-revoke');
              } finally {
                await Promise.all([control.end(), recovery.end()]);
              }
            } else {
              await waitForCondition(t.signal, async () => await dbTime() >= Date.parse(verifier.expiresAt), 250);
            }
            await blocked();
            const replacementStart = await dbTime();
            const { grant: replacement } = await issueTwice({ ...verification, grantId: 'verify-prepared-replacement',
              issuedAt: new Date(replacementStart).toISOString(), expiresAt: new Date(replacementStart + 600_000).toISOString() });
            await blocked();
            await recordVerification(request.path.executionRunId, prepared.sha, replacement);
            assert.partialDeepStrictEqual(JSON.parse((await run()).stdout), { status: 'published', sha: prepared.sha });
            assert.partialDeepStrictEqual(JSON.parse((await run()).stdout), { status: 'published', sha: prepared.sha });
            assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 1, pulls: 1 });
            assert.deepEqual(await publishRows(), [{ logical: 2, deliveries: 2, dispatches: 2 }]);
            const history = await query(`SELECT count(*)::int AS n, count(DISTINCT grant_key)::int AS grants
              FROM v2.g5_verification_receipts WHERE (scope_id,goal_id,plan_id,task_id,run_id,exact_revision)=($1,$2,$3,$4,$5,$6)`,
            [...runKeys, request.path.planId, request.path.taskId, request.path.executionRunId, prepared.sha]);
            assert.deepEqual(history.rows, [{ n: checkIds.length * 2, grants: 2 }]);
            return;
          }
          assert.partialDeepStrictEqual(JSON.parse((await run()).stdout), { status: 'published', sha: prepared.sha });
          assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 1, pulls: 1 });
          const receipts = (await query(`SELECT run_id,check_id,exact_revision,body#>>'{evidence,evidenceId}' AS receipt_id
            FROM v2.g5_verification_receipts WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)
            ORDER BY run_id,check_id,exact_revision`, [...runKeys, request.path.planId, request.path.taskId])).rows;
          assert.equal(receipts.length, checkIds.length * 3);
          assert.deepEqual(await builderRows(), metering);
          const mutations = (await query(`SELECT correlation_id, count(*)::int AS count FROM v2.policy_decisions
            WHERE scope_id=$1 AND operation='grant.issue_root' AND outcome='allow' AND correlation_id=ANY($2::text[])
            GROUP BY correlation_id ORDER BY correlation_id`, [key, [financeClaims.grantId, verification.grantId]])).rows;
          assert.deepEqual(mutations, [financeClaims.grantId, verification.grantId].sort().map(correlation_id => ({ correlation_id, count: 1 })));
          t.diagnostic(JSON.stringify({ base: target, head: prepared.sha, receipts, mutations,
            invocationId: request.invocationId, metering: metering.map(row => row.kind), launches: 1, pushes: 1, pulls: 1 }));
          assert.deepEqual((await query(`SELECT effect_kind FROM v2.g5_publish_effect_dispatches
            WHERE (scope_id,goal_id,plan_id)=($1,$2,$3) ORDER BY effect_kind`, [...runKeys, candidate.path.planId])).rows,
          [{ effect_kind: 'pull' }, { effect_kind: 'push' }]);
          const after = await history();
          assert.equal(after.runId, baseline.runId);
          assert.ok(after.events.length > baseline.events.length);
          return;
        }

        const successor = (parent: PlanVersion, currentRevision: number, label: string, tasks: PlanTask[]): PlanVersion => {
          const nextPath = { ...path, planId: label };
          const planning = { ...parent.planning };
          delete planning.replan;
          return PlanVersionSchema.parse({ ...parent, path: nextPath, revision: currentRevision + 2, scopeEpoch: parent.scopeEpoch + 1,
            tasks: tasks.map(task => ({ ...task, path: { ...nextPath, taskId: task.path.taskId } })),
            planning: { ...planning, parent: { planId: parent.path.planId, revision: parent.revision, digest: planDigest(parent) },
              checks: tasks.map(task => ({ taskId: task.path.taskId, bindings: [{ ...planning.checks[0]!.bindings[0],
                acceptance: task.path.taskId === 'g5-proof' ? candidate.planning.checks[0]!.bindings[0]!.acceptance : [] }] })) } });
        };
        const taskFor = (taskId: string, file: string, dependencies: string[]): PlanTask => {
          const template = candidate.tasks[0]!;
          const write = { key: canonicalDigest({ goal: goalPath, taskId, file }), baseSha, baseRef: 'refs/heads/main', file };
          return { ...template, path: { ...template.path, taskId }, title: 'Write ' + file, dependencies, allowedPaths: [file],
            commands: template.commands.map(command => ({ ...command, argv: pilotProofArgv(file, settings.runId) })),
            allowedActions: template.allowedActions.map(action => ({ ...action, argumentsDigest: action.capability.action === 'dispatch'
              ? sandboxPublishArguments(write, pilotTarget.repositoryId) : canonicalDigest({ write, agentId: settings.agentId }) })) };
        };
        const stage = async (parent: PlanVersion, next: PlanVersion, priorApprovalId: string, affectedTaskIds: string[], completions: unknown[] = []) => {
          const { revision } = await head();
          const source = { evidenceId: next.path.planId + '-failed-check', revision: 1,
            digest: canonicalDigest({ prior: planDigest(parent), replacement: planDigest(next) }) };
          const trigger = { kind: 'failed_verification', path: parent.path, planDigest: planDigest(parent), source, taskIds: affectedTaskIds };
          const decision = { version: 1, path: parent.path, decisionId: next.path.planId + '-apply', beforeDigest: planDigest(parent),
            scopeEpoch: parent.scopeEpoch, expectedRevision: revision + 1, affectedTaskIds, evidence: [source],
            previousApprovalId: priorApprovalId, findingIds: [], impact: 'material', reason: 'paths', replacementPlanId: next.path.planId };
          decisions.push({ decision, evidence: [trigger], candidate: next, completions });
          await applyGrants(parent, next);
          await approveCustody(restored, path, callerGrants, decisions);
          const record = await commandFile(source.evidenceId, { ...commandsFor(source.evidenceId, revision), kind: 'record_replan_evidence', source });
          await cli('replan', path.goalId, record);
          const input = await commandFile(next.path.planId + '-draft', { ...commandsFor(decision.decisionId, revision + 1),
            kind: 'apply_replan', decision, replacement: next });
          const apply = async () => {
            const prepared = CommandSchema.parse(await cli('prepare-replan', path.goalId, input));
            assert.ok(prepared.kind === 'apply_replan' && prepared.replacement);
            const applied = await commandFile(decision.decisionId, prepared);
            const result = z.object({ event: EventSchema }).parse(await cli('replan', path.goalId, applied));
            assert.deepEqual(z.object({ event: EventSchema }).parse(await cli('replan', path.goalId, applied)).event, result.event);
            return prepared.replacement;
          };
          return { input, apply };
        };
        await query(`UPDATE v2.memberships SET privileges=privileges || ARRAY['finance']::v2.id[]
          WHERE scope_id=$1 AND actor_id=$2`, [key, worker.subject.actorId]);
        await query(`INSERT INTO v2.reasoning_windows
          (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
          VALUES ($1,$2,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes',8,0,'g3')`,
        [key, runWindow]);
        const b = taskFor('proof-b', 'g5-proof-b.txt', []);
        const c = taskFor('proof-c', 'g5-proof-c.txt', ['proof-b']);
        const dag = successor(candidate, (await head()).revision, 'pilot-dag', [b, c, candidate.tasks[0]!]);
        const parent = await (await stage(candidate, dag, approvalId, ['g5-proof'])).apply();
        const parentApproval = await reviewAndApprove(parent);
        await cli('await-claim', ...claimArgs(parent, 'revision-parent-b'));
        await cli('await-claim', ...claimArgs(parent, 'revision-parent-a'));
        const completed = parent.tasks.find(task => task.path.taskId === 'g5-proof')!;
        const pending = parent.tasks.find(task => task.path.taskId === 'proof-b')!;
        const sample = effectAuthority({ ...planAuthority(), plan: parent }, null);
        // The shared fixture isolates in its own scope. A stored execution must isolate in the scope of its run.
        const isolation = { ...sample.execution.isolation, scope: path.scope };
        const completedRun = { ...completed.path, executionRunId: 'completed-a' };
        const pendingRun = { ...pending.path, executionRunId: 'pending-b' };
        const pendingLease = { ...sample.lease, path: pendingRun, scopeEpoch: parent.scopeEpoch,
          expiresAt: new Date(Date.now() + 300_000).toISOString() };
        const pendingKeys = [...runKeys, pending.path.planId, pending.path.taskId, pendingRun.executionRunId];
        const completedReceipt = { evidenceId: 'completed-a-check', revision: 1, digest: canonicalDigest(completedRun) };
        const verifierClaims = { version: 1, action: 'issue-grant', kind: 'verification', environmentId: config.environmentId,
          policyDigest: config.policyDigest, path: goalPath, grantId: 'verify-completed-a', grantee: owner.subject,
          issuedAt: settings.createdAt, expiresAt: settings.grantExpiresAt, planId: parent.path.planId, taskId: completed.path.taskId };
        const verifier = makeGrant(verifierClaims.grantId, owner.subject, 'verify', 'verify',
          { scope: path.scope, kind: 'task', resourceId: completed.path.taskId }, 'g5-pilot-' + canonicalDigest(verifierClaims));
        await withConnection(admin, client => transaction(client, async sql => {
          await storeGrant(sql, verifier, reviewer.context);
          await sql.query('UPDATE v2.grants SET issued_policy_digest=$3 WHERE (scope_id,grant_id)=($1,$2)',
            [key, verifier.grantId, config.policyDigest]);
        }));
        const authorUsage = fixtureAuthor(parent).usage;
        await withConnection(admin, sql => transaction(sql, async tx => {
          await tx.query(`INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body,exit_receipt)
            VALUES ($1,$2,$3,$4,$5,$6,$7),($1,$2,$3,$8,$9,$10,NULL)`,
          [...runKeys, parent.path.planId, completed.path.taskId, completedRun.executionRunId,
            { ...sample.execution, path: completedRun, isolation, state: 'succeeded', scopeEpoch: parent.scopeEpoch }, completedReceipt,
            pending.path.taskId, pendingRun.executionRunId, { ...sample.execution, path: pendingRun, isolation, scopeEpoch: parent.scopeEpoch }]);
          await appendUsage(tx, { version: 1, kind: 'reservation', recordId: 'parent-reservation',
            invocation: authorUsage.invocation, recordedAt: authorUsage.recordedAt });
          await appendUsage(tx, authorUsage);
          const invocationId = authorUsage.invocation.invocationId;
          await tx.query(`INSERT INTO v2.action_intents VALUES ($1,$2,$3,$4,$5,'pending-action',$6,$7)`,
            [...pendingKeys, invocationId, { ...sample.recordedIntent, path: pendingRun, logicalActionId: 'pending-action' }]);
          await tx.query(`INSERT INTO v2.leases (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,scope_epoch,state,expires_at,body)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
          [...pendingKeys, pendingLease.worktreeId, pendingLease.leaseId, pendingLease.epoch, pendingLease.scopeEpoch,
            pendingLease.state, pendingLease.expiresAt, pendingLease]);
        }));
        const priorUsage = await usage();
        assert.equal(priorUsage.length, 10);
        const proof = { path: completedRun, planDigest: planDigest(parent), inputDigest: taskInputDigest(parent, completed),
          exactRevision: baseSha, checks: [{ dodId: completed.dod[0]!.dodId, evidence: completedReceipt }] };
        const changed = taskFor('proof-b', 'g5-proof-b-revised.txt', []);
        changed.dod = changed.dod.map(dod => ({ ...dod, assertion: 'Verify the revised B proof' }));
        const next = successor(parent, (await head()).revision, 'pilot-dag-revised', [changed, c, completed]);
        const checkReceipt = { path: completedRun, verificationCheckId: completed.dod[0]!.verificationCheckId,
          exactRevision: baseSha, evidence: completedReceipt, result: 'pass', verifiedBy: verifier.grantee, grant: verifier };
        const staged = await stage(parent, next, parentApproval.approvalId, ['proof-b'],
          [{ proof, receipt: completedReceipt, readback: { revision: baseSha, checks: [checkReceipt] } }]);
        assert.equal((await head()).admission_open, false);
        const appendEffect = (sequence: number, status: string) => query(`INSERT INTO v2.effect_receipts
          (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_id,evidence_revision,evidence_digest)
          VALUES ($1,$2,$3,$4,$5,'pending-action','pending-attempt',$6,$7,'pending-readback',$6,$8)`,
        [...pendingKeys, sequence, status, canonicalDigest({ sequence, status })]);
        await assert.rejects(cli('prepare-replan', path.goalId, staged.input), /replan_effect_reconciliation_required/u);
        await query(`UPDATE v2.leases SET state='released', body=body || '{"state":"released"}'::jsonb
          WHERE (scope_id,lease_id)=($1,$2)`, [key, pendingLease.leaseId]);
        await query(`INSERT INTO v2.delivery_attempts (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,invocation_id,body)
          VALUES ($1,$2,$3,$4,$5,'pending-action','pending-attempt',1,$6,$7)`,
        [...pendingKeys, authorUsage.invocation.invocationId, { phase: 'dispatched' }]);
        await assert.rejects(cli('prepare-replan', path.goalId, staged.input), /replan_effect_reconciliation_required/u);
        await appendEffect(1, 'unknown');
        await assert.rejects(cli('prepare-replan', path.goalId, staged.input), /replan_effect_reconciliation_required/u);
        await assert.rejects(cli('export', ...claimArgs(parent, 'revision-parent-b')), /scheduler_admit|pilot_queue_binding/u);
        await appendEffect(2, 'absent');
        await assert.rejects(cli('prepare-replan', path.goalId, staged.input), /replan_completion_revision_unverified/u);
        const claims = { action: 'record-verification', environmentId: config.environmentId, check: checkReceipt };
        const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), files.ownerKey.privateKey).toString('base64url');
        const signedCheck = await files.file('signed-verification.json', JSON.stringify({ claims, signature }));
        const recorded = await cli('record-verification', path.goalId, signedCheck);
        assert.deepEqual(await cli('record-verification', path.goalId, signedCheck), recorded);
        const budget = async () => (await query(`SELECT calls::int,
          (SELECT count(*)::int FROM v2.g3_reservations WHERE (scope_id,window_id)=($1,$2)) AS reservations
          FROM v2.reasoning_windows WHERE (scope_id,window_id)=($1,$2)`, [key, runWindow])).rows;
        await query(`UPDATE v2.reasoning_windows SET max_calls=calls WHERE (scope_id,window_id)=($1,$2)`, [key, runWindow]);
        await assert.rejects(cli('prepare-replan', path.goalId, staged.input), /g3_window_exhausted/u);
        assert.deepEqual(await budget(), [{ calls: 4, reservations: 4 }]);
        assert.deepEqual(await usage(), priorUsage);
        await query(`UPDATE v2.reasoning_windows SET max_calls=8 WHERE (scope_id,window_id)=($1,$2)`, [key, runWindow]);
        const applied = await staged.apply();
        assert.deepEqual(applied.planning.replan?.affected, ['proof-b', 'proof-c']);
        assert.deepEqual(applied.planning.replan?.carried, [proof]);
        assert.equal(applied.scopeEpoch, parent.scopeEpoch + 1);
        assert.equal(applied.planning.replan?.diff.scope[0]?.after?.allowedPaths[0], 'g5-proof-b-revised.txt');
        assert.deepEqual((await query(`SELECT task_id FROM v2.task_fences WHERE (scope_id,goal_id,plan_id)=($1,$2,$3) ORDER BY task_id`,
          [...runKeys, parent.path.planId])).rows, [{ task_id: 'proof-b' }, { task_id: 'proof-c' }]);
        assert.deepEqual((await revisions()).map(row => row.digest), [planDigest(candidate), planDigest(parent), planDigest(applied)]);
        assert.equal((await head()).admission_open, false);
        await assert.rejects(cli('approve', ...parentApproval.args), /denied|owner_review|pilot_review/u);
        await assert.rejects(cli('export', ...claimArgs(parent, 'revision-parent-b')), /pilot_queue_binding/u);
        const { approvalId: freshApproval } = await reviewAndApprove(applied);
        assert.notEqual(freshApproval, parentApproval.approvalId);
        const nextClaim = await cli('await-claim', ...claimArgs(applied, 'revision-successor-b'));
        assert.partialDeepStrictEqual(nextClaim, { path: { taskId: 'proof-b' }, approvalId: freshApproval });
        await assert.rejects(cli('await-claim', ...claimArgs(applied, 'revision-successor-c')), /scheduler_claim/u);
        const exported = z.object({ manifestFile: z.string() }).parse(await cli('export', ...claimArgs(applied, 'revision-successor-b')));
        const manifest = G5ManifestSchema.parse(await readJson(exported.manifestFile));
        assert.equal(manifest.request.write?.file, 'g5-proof-b-revised.txt');
        const { request } = manifest;
        const requestDigest = canonicalDigest(request);
        const action = canonicalDigest({ requestDigest, file: request.write?.file });
        const receiptDigest = canonicalDigest({ run: request.path, result: 'pass' });
        const readbackDigest = canonicalDigest({ action, receiptDigest });
        const bReceipt = { evidenceId: request.attemptId, revision: 1, digest: receiptDigest };
        const completion = { environment: config.environmentId, request: requestDigest, attempt: request.attemptId,
          action, receipt: receiptDigest, readback: readbackDigest };
        // Install the B completion readback at the execution boundary to check C's scheduler dependency.
        await withConnection(admin, sql => transaction(sql, async tx => {
          await tx.query(`INSERT INTO v2.executions (scope_id,goal_id,plan_id,task_id,run_id,body,exit_receipt)
            VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...runKeys, applied.path.planId, request.path.taskId, request.path.executionRunId,
            { ...sample.execution, path: request.path, planDigest: request.planDigest, scopeEpoch: request.scopeEpoch,
              leaseEpoch: request.leaseEpoch, state: 'succeeded', sessionId: request.sessionId, isolation: isolationFor(manifest) }, bReceipt]);
          // The claim binds its lease by foreign key. Export alone records no lease, so store the released one.
          const bLease = { ...sample.lease, path: request.path, leaseId: request.leaseId, worktreeId: request.worktreeId,
            epoch: request.leaseEpoch, scopeEpoch: request.scopeEpoch, state: 'released',
            expiresAt: new Date(Date.now() + 300_000).toISOString() };
          await tx.query(`INSERT INTO v2.leases (scope_id,goal_id,plan_id,task_id,run_id,worktree_id,lease_id,epoch,scope_epoch,state,expires_at,body)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
          [...runKeys, applied.path.planId, request.path.taskId, request.path.executionRunId, bLease.worktreeId, bLease.leaseId,
            bLease.epoch, bLease.scopeEpoch, bLease.state, bLease.expiresAt, bLease]);
          assert.equal((await tx.query(`UPDATE v2.scheduler_claims SET disposition='succeeded',run_id=$3,attempt_id=$4,session_id=$5,
            lease_id=$6,lease_epoch=$7,worktree_id=$8,request_digest=$9,verified_stop_digest=$10,completion=$11
            WHERE (scope_id,request_id)=($1,$2)`, [key, request.claimRequestId, request.path.executionRunId, request.attemptId,
            request.sessionId, request.leaseId, request.leaseEpoch, request.worktreeId, requestDigest, receiptDigest, completion])).rowCount, 1);
          await tx.query(`INSERT INTO v2.g5_readback_attestations VALUES (1,$1,$2,$3,$4,$5,$6,$7,$8)`,
            [config.environmentId, key, request.claimRequestId, requestDigest, request.attemptId, action, receiptDigest, readbackDigest]);
        }));
        assert.partialDeepStrictEqual(await cli('await-claim', ...claimArgs(applied, 'revision-successor-c')),
          { path: { taskId: 'proof-c' }, approvalId: freshApproval });
        assert.deepEqual((await query(`SELECT task_id FROM v2.scheduler_claims WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`,
          [...runKeys, applied.path.planId])).rows.map(row => row.task_id).sort(), ['proof-b', 'proof-c']);
        assert.deepEqual((await query(`SELECT exit_receipt FROM v2.executions WHERE (scope_id,goal_id,task_id)=($1,$2,'g5-proof')`,
          runKeys)).rows, [{ exit_receipt: completedReceipt }]);
        const records = (await usage()).map(({ body }) => UsageLedgerRecordSchema.parse(body));
        const successorRecords = records.filter(({ invocation }) =>
          invocation.work.kind === 'planning' && invocation.work.planningWorkId === applied.path.planId);
        assert.deepEqual(records.filter(record => !successorRecords.includes(record)), priorUsage.map(({ body }) => body));
        const charges = successorRecords.filter(record => record.kind === 'settlement');
        const reservations = successorRecords.filter(record => record.kind === 'reservation');
        assert.equal(charges.length, 4);
        assert.equal(reservations.length, 4);
        assert.equal(new Set(charges.map(({ invocation }) => invocation.invocationId)).size, 4);
        for (const charge of charges) {
          assert.equal(charge.outcome, 'succeeded');
          assert.equal(charge.invocation.phase, 'critique');
          assert.ok(reservations.some(reservation => canonicalDigest(reservation.invocation) === canonicalDigest(charge.invocation)));
        }
        assert.deepEqual(await budget(), [{ calls: 8, reservations: 8 }]);
        const after = await history();
        assert.equal(after.runId, baseline.runId);
        assert.ok(after.events.length > baseline.events.length);
        return;
      }
      if (production) {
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
      assert.deepEqual(await counts(), { goals: 1, plans: 1, approvals: 1, claims: 0, builder_grants: 2 });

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
      await writeFile(workspaceFile, JSON.stringify(spec), { mode: 0o600 });
      const requestFile = await files.file('execution-request.json', JSON.stringify(request));
      const awaitClaim = (attempt = requestId) => cli('await-claim', path.goalId, card.planDigest, String(prepared.scopeEpoch), attempt);
      let latestAttempt = requestId;
      let pending: Promise<unknown> | undefined;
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
      const expected = { ...queue, path: prepared.taskPath, requestId, approvalId, admitted: true };
      assert.deepEqual(await pending, expected);
      assert.deepEqual(await awaitClaim(), expected);
      assert.deepEqual((await query(`SELECT task_id,plan_digest,scope_epoch::int,approval_id,request_id FROM v2.scheduler_claims
        WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, keys)).rows, [{ task_id: prepared.taskPath.taskId,
        plan_digest: card.planDigest, scope_epoch: prepared.scopeEpoch, approval_id: approvalId, request_id: requestId }]);
      const sha = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
      t.diagnostic(JSON.stringify({ sha, command: 'npm run test:temporal-pilot:it', verdict: '#245 dispatch passed',
        staleDigest: { previousDigest, rejection }, beforeOrderedAdmission: null,
        beforeClaim: { leaseGateRows: 0, leases: 0, launches: 0 }, receipt: expected }));
      await t.test(unsafeDiff ? 'F-06 execution denies a path outside the exported manifest'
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
        const otherIssuer = generateKeyPairSync('ed25519');
        const otherPublicKey = otherIssuer.publicKey.export({ type: 'spki', format: 'pem' });
        const otherPublicKeyFile = await files.file('other-attempt-issuer.pub', otherPublicKey);
        const otherSigningKey = await files.file('other-attempt-issuer.key',
          otherIssuer.privateKey.export({ type: 'pkcs8', format: 'pem' }));
        const otherProof = (claims: z.infer<typeof G5WorkerProofSchema>['claims']) => JSON.stringify({
          claims, signature: sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), otherIssuer.privateKey).toString('base64url'),
        });
        if (!missingPin) await subtest.test('attest rejects an unpinned issuer before signing or replay', async issuerTest => {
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
          ({ proofFile } = z.object({ proofFile: z.string() }).parse(await cli('attest', ...args, expiry)));
          assert.deepEqual(await cli('attest', ...args, expiry), { proofFile });
        }
        const hostEnv = await executionHost(worktree, exportedRequest, manifestFile, proofFile);
        const effects = hostEnv.G5_TEST_EFFECTS;
        const save = saveHostFile;
        const driver = './test/integration/fixtures/g5-preload-driver.ts';
        const assertRedacted = (output: string) => {
          assert.equal(output.includes(fixtureToken) || output.includes(fixtureBasic), false, 'installation credential leaked');
        };
        const startEntry = (overrides: NodeJS.ProcessEnv = {}, requestPath = exportedRequest, signal = subtest.signal) => {
          const execution = exec(process.execPath, ['--import', 'tsx', '--import', driver,
            '--import', './src/entry/g5-host-preload.ts', ...(overrides.G5_TEST_CONTENDER_GATE ? ['--import', contenderPreload] : []),
            'src/entry/execution.ts', requestPath],
          { env: { ...process.env, ...hostEnv, ...overrides }, signal, ...(lostAckWatch && { killSignal: 'SIGKILL' as const }) });
          lostAckWatch?.track(execution.child);
          const outcome = execution.then(({ stdout, stderr }) => {
            assertRedacted(stdout + stderr);
            return JSON.parse(stdout) as unknown;
          }, (error: Error & { stdout?: string; stderr?: string }) => {
            assertRedacted((error.stdout ?? '') + (error.stderr ?? '') + error.message);
            throw error;
          });
          return { process: execution.child, outcome };
        };
        const runEntry = (...args: Parameters<typeof startEntry>) => startEntry(...args).outcome;
        const denied = (reason: string) => (error: Error & { stdout?: string; code?: number }) => {
          assert.equal(error.code, 1);
          assert.deepEqual(JSON.parse(error.stdout ?? ''), { status: 'denied', reason });
          return true;
        };
        const { claims } = G5WorkerProofSchema.parse(await readJson(proofFile));
        const usageRows = async () => (await query(`SELECT kind, body FROM v2.usage_ledger
          WHERE (scope_id,invocation_id)=($1,$2) ORDER BY kind`, [key, exported.invocationId])).rows.map(row => ({
          kind: row.kind, body: UsageLedgerRecordSchema.parse(row.body),
        }));
        const usageAllows = async () => (await query(`SELECT correlation_id FROM v2.policy_decisions
          WHERE (scope_id,invocation_id)=($1,$2) AND operation='usage.append' AND outcome='allow' AND binding_kind='invocation'
          ORDER BY correlation_id`, [key, exported.invocationId])).rows.map(row => row.correlation_id);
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
        if (qualification) {
          const approved = prepared.write;
          assert.equal(approved.baseSha, baseSha);
          const { taskId, executionRunId } = exported.path;
          const runKeys = [...keys, taskId, executionRunId];
          const actionId = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: approved.key });
          const intents = async () => (await query(`SELECT action_id, body->>'sha' AS sha FROM v2.action_intents
            WHERE (scope_id,goal_id,plan_id,task_id,run_id)=($1,$2,$3,$4,$5) AND body->>'kind'='g5_publish'`, runKeys)).rows;
          const logicalEffects = async () => (await query(`SELECT DISTINCT logical_run_id FROM v2.g5_publish_effect_deliveries
            WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id)=($1,$2,$3,$4,$5,$6)`, [...runKeys, actionId])).rows;
          const remoteLog = join(hostRoot, 'qualification-remote.jsonl');
          assert.deepEqual(await intents(), []);
          if (qualification !== 'qualification-positive') {
            const outcome = qualification === 'qualification-empty-diff'
              ? { status: 'blocked', reason: 'publish_diff_denied' }
              : { status: 'denied', reason: 'workspace_path_denied' };
            await assert.rejects(runEntry({ G5_TEST_REMOTE_LOG: remoteLog,
              G5_TEST_EMPTY_DIFF: qualification === 'qualification-empty-diff' ? '1' : '0',
              G5_TEST_UNSAFE_DIFF: qualification === 'qualification-outside-path' ? '1' : '0',
            }), (error: Error & { code?: number; stdout?: string }) => {
              assert.equal(error.code, 1);
              assert.deepEqual(JSON.parse(error.stdout ?? ''), outcome);
              return true;
            });
            assert.deepEqual(await intents(), []);
            assert.deepEqual(await logicalEffects(), []);
            assert.deepEqual((await query(`SELECT l.state, c.verified_stop_digest IS NOT NULL AS verified
              FROM v2.scheduler_claims c JOIN v2.leases l USING (scope_id,lease_id)
              WHERE (c.scope_id,c.goal_id,c.request_id)=($1,$2,$3)`, [key, path.goalId, requestId])).rows,
            [{ state: 'released', verified: true }]);
            assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 0, pulls: 0 });
            await assert.rejects(access(remoteLog), { code: 'ENOENT' });
            subtest.diagnostic(JSON.stringify({ ...outcome, logicalRunId, executionRunId, actionId,
              stop: 'verified_stopped', intents: 0, pushes: 0, prs: 0 }));
            return;
          }

          const barrier = join(hostRoot, 'qualification-before-push');
          const child = startEntry({ G5_TEST_REMOTE_LOG: remoteLog, G5_TEST_PUBLISH_STAGE: 'before-push',
            G5_TEST_PUBLISH_BARRIER: barrier });
          try {
            await waitForMarker(subtest.signal, barrier + '.entered', stage => stage === 'before-push', child.outcome);
            const ledger = new DatabaseSync(attempt.ledgerPath, { readOnly: true });
            let preparation: z.infer<typeof PreparedPublishSchema>;
            try {
              const row = ledger.prepare('SELECT prepared, push_dispatched, pull_dispatched FROM g5_publish WHERE key=?').get(actionId);
              assert.ok(row, 'publisher must have prepared the approved action');
              assert.equal(row.push_dispatched, 0);
              assert.equal(row.pull_dispatched, 0);
              preparation = PreparedPublishSchema.parse(JSON.parse(String(row.prepared)));
            } finally { ledger.close(); }
            const { stop, sha: commit, root } = preparation;
            assert.equal(root, worktree);
            assert.ok(stop.outcome === 'verified_stopped');
            assert.equal(stop.observation.hostProcesses, 0);
            assert.equal(stop.identity.attemptId, exported.attemptId);
            const { workspace } = manifest;
            const registry = new TrustedWorkspaceRegistry([workspace]);
            const stops = new InventoryStopAuthority(new ExecutionInventory(attempt.inventoryRoot));
            const store = new SavedWorkStore(hostEnv.G5_ARTIFACT_ROOT, exported.path.scope, registry, stops);
            const binding = { version: 1 as const, path: exported.path, repositoryId: workspace.repositoryId,
              canonicalRef: workspace.canonicalRef, baseOid: workspace.baseOid, queueId: manifest.queueId,
              worktreeId: workspace.worktreeId, sessionId: exported.sessionId, credentialRef: workspace.credentialRef,
              leaseId: exported.leaseId, leaseEpoch: exported.leaseEpoch, allowedPathsDigest: workspace.allowedPathsDigest };
            const saved = store.read(binding, exported.attemptId);
            store.assertEvidence(binding, saved.evidenceRef, stop);
            const manifestFile = join(hostEnv.G5_ARTIFACT_ROOT, saved.evidenceRef.evidenceId.slice('saved-work:'.length) + '.json');
            const directory = await mkdtemp(join(tmpdir(), 'gogo-504-evidence-'));
            const expected = phasePins({ sourceSha: sha, release: 'gogo-agentic-v2:' + sha, scenarioId: 'g5-p06-p07',
              qualificationRunId: randomUUID(), logicalRunId, scopeDigest: canonicalDigest(exported.path.scope), environment: config.environmentId,
              schemaVersion: 1, contractVersion: 1, fixtureProvenance: 'g5-builder-github-fixtures',
              evidenceClass: 'synthetic' }, approved.file);
            const intent = { action_id: actionId, sha: commit };
            assert.deepEqual(await intents(), [intent]);
            assert.deepEqual(await logicalEffects(), [{ logical_run_id: logicalRunId }]);
            assert.throws(() => assertQualificationHandoff(directory, expected), {
              code: 'ERR_ASSERTION', message: 'missing P06 qualification packet after publisher prepared its commit',
            });
            subtest.diagnostic(`P06 packet missing after publisher prepared ${commit}`);
            writeQualificationHandoff(directory, expected, { root, commit, manifestFile, approved, expectedBytes: Buffer.from(runId + '\n') });
            const records = assertQualificationHandoff(directory, expected);
            assertQualificationDenials(directory, expected);
            assert.deepEqual(await intents(), [intent]);
            await assert.rejects(access(remoteLog), { code: 'ENOENT' });
            await writeFile(barrier + '.release', '');
            assert.partialDeepStrictEqual(await child.outcome, { status: 'published', sha: commit });
            assert.deepEqual(await intents(), [intent]);
            assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 1, pulls: 1, sha: commit });
            subtest.diagnostic(JSON.stringify({ directory, commit, baseSha, executionRunId, actionId, intents: 1, pushes: 1, prs: 1,
              records, artifactsBase64: qualificationEvidenceFiles(directory) }));
          } finally {
            if (child.process.exitCode === null) child.process.kill();
            await child.outcome.catch(() => undefined);
          }
          return;
        }
        if (publication === 'usage-crash') {
          const barrier = join(hostRoot, 'usage-launch');
          const remote = { G5_TEST_REMOTE_LOG: join(hostRoot, 'usage-remote.jsonl') };
          const recordId = (kind: 'reservation' | 'settlement') => canonicalDigest({ scope: path.scope, invocationId: exported.invocationId, kind });
          assert.deepEqual(await usageRows(), []);
          const { process: workerProcess, outcome: first } = startEntry({ ...remote, G5_TEST_USAGE_LAUNCH_BARRIER: barrier });
          let reservation;
          try {
            await waitForMarker(subtest.signal, barrier + '.entered', value => value === '', first);
            const rows = await usageRows();
            assert.deepEqual(rows.map(row => [row.kind, row.body.recordId]), [['reservation', recordId('reservation')]]);
            reservation = rows[0]!;
            assert.partialDeepStrictEqual(reservation.body.invocation, { invocationId: exported.invocationId, scope: path.scope,
              billingAccountId, costCenterId, agentRole: 'builder', phase: 'execute', route: 'codex_cli',
              work: { kind: 'execution', run: exported.path, deliveryAttemptId: exported.attemptId } });
            assert.partialDeepStrictEqual(await readJson(effects), { launches: 0, pushes: 0, pulls: 0 });
            await withConnection(admin, conn => transaction(conn, async sql => {
              // Readers continue. The worker can finish the turn but cannot commit its settlement.
              await sql.query('LOCK TABLE v2.usage_ledger IN SHARE MODE');
              await writeFile(barrier + '.release', '');
              await waitForCondition(subtest.signal, async () => (await sql.query(`SELECT 1 FROM pg_locks waiting
                WHERE waiting.relation='v2.usage_ledger'::regclass AND NOT waiting.granted
                  AND waiting.mode='RowExclusiveLock' AND pg_backend_pid()=ANY(pg_blocking_pids(waiting.pid))`)).rowCount === 1,
              15, first.then(() => assert.fail('worker exited before settlement')));
              assert.ok(workerProcess.kill('SIGKILL'));
              await assert.rejects(first, { signal: 'SIGKILL' });
            }));
          } finally {
            await writeFile(barrier + '.release', '');
            await first.catch(() => undefined);
          }
          assert.deepEqual(await usageRows(), [reservation]);
          assert.deepEqual(await usageAllows(), [recordId('reservation')]);
          assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 0, pulls: 0 });
          const published = await runEntry(remote);
          assert.partialDeepStrictEqual(published, { status: 'published', number: 7 });
          const raw = [{ source: 'codex_turn_completed' as const, eventId: exported.invocationId,
            usage: { input_tokens: 100, cached_input_tokens: 25, output_tokens: 20, reasoning_output_tokens: 5 } }];
          const ledger = await usageRows();
          assert.deepEqual(ledger.map(row => row.kind), ['reservation', 'settlement']);
          assert.deepEqual(ledger[0], reservation);
          assert.partialDeepStrictEqual(ledger[1]?.body, { recordId: recordId('settlement'), invocation: reservation.body.invocation,
            outcome: 'succeeded', raw, units: normalizeCliUsage(raw), cost: { kind: 'cli_without_bill' } });
          assert.deepEqual(await runEntry(remote), published);
          assert.partialDeepStrictEqual(await invoke(['--import', driver], { ...hostEnv, ...remote }, 'reconcile', ...args), { published });
          assert.partialDeepStrictEqual(await cli('finalize', path.goalId, exported.planDigest, String(exported.scopeEpoch)), { status: 'completed' });
          assert.deepEqual(await usageRows(), ledger);
          assert.deepEqual(await usageAllows(), ledger.map(row => row.body.recordId).sort());
          assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 1, pulls: 1 });
          return;
        }
        if (publication === 'lost-pull-ack') assert.deepEqual(await usageRows(), []);
        if (publication) {
          const launchBarrier = join(hostRoot, 'usage-launch');
          const barrier = join(hostRoot, 'publish-barrier');
          const remoteLog = join(hostRoot, 'publish-remote.jsonl');
          const hide = join(hostRoot, 'publish-hidden');
          const guarded = publication.startsWith('cancel-before-') || publication.startsWith('revoke-before-');
          const controlDuringPull = publication === 'cancel-during-pull' || publication === 'revoke-during-pull';
          const stage = guarded ? publication.slice(publication.indexOf('-') + 1)
            : publication === 'two-workers' || publication.startsWith('lost-push-ack') ? 'push' : controlDuringPull || publication === 'lost-pull-ack' ? 'pull' : publication;
          const gone = { status: 'blocked', reason: 'publish_recovery_required' };
          const env = { G5_TEST_REMOTE_LOG: remoteLog, ...(!guarded && { G5_TEST_HIDE_READBACK: hide }) };
          const identity = {
            sha, goalId: path.goalId, workflowId: opaqueWorkflowId(workflowKey(config.environmentId, goalPath)),
            runId: exported.path.executionRunId, requestId, attemptId: exported.attemptId, invocationId: exported.invocationId,
            temporalRunId: undefined as string | undefined,
          };
          const watch = publication === 'lost-pull-ack' ? watchLostAck(subtest, identity, {
            dsn: await dsn(config.database.bootstrap!), scopeId: key, address: temporal.frontendAddress, namespace,
          }) : undefined;
          lostAckWatch = watch;
          const signal = watch?.signal ?? subtest.signal;
          const step = <T>(name: string, work: () => Promise<T>) => watch ? watch.run(name, work) : work();
          const workerOutcome = (overrides: NodeJS.ProcessEnv = {}, name = 'workerOutcome') => step(name,
            () => runEntry({ ...env, ...overrides, ...(watch && { PGAPPNAME: 'g5-lost-ack:' + name }) }, exportedRequest, signal)
            .catch((error: Error & { stdout?: string; code?: number }) => {
              if (signal.aborted) throw error;
              assert.equal(error.code, 1);
              return JSON.parse(error.stdout ?? '') as unknown;
            }));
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
          let failed = false;
          try {
            if (contender) await waitForMarker(subtest.signal, gate + '.ready', value => value === '', contender);
            first = workerOutcome({ G5_TEST_PUBLISH_STAGE: stage, G5_TEST_PUBLISH_BARRIER: barrier,
              ...(watch && { G5_TEST_USAGE_LAUNCH_BARRIER: launchBarrier }) }, 'workerOutcome.original');
            if (watch) void first.catch(() => undefined);
            let launchUsage: Awaited<ReturnType<typeof usageRows>> | undefined;
            if (publication === 'lost-pull-ack') {
              await step('barrier.launch.entered', () => waitForMarker(signal, launchBarrier + '.entered', value => value === '', first!));
              launchUsage = await usageRows(); // The worker is paused before creating the workload.
              assert.deepEqual(launchUsage.map(row => row.kind), ['reservation']);
              assert.deepEqual(await usageAllows(), [launchUsage[0]?.body.recordId]);
              const meteringWorker = await resolve('worker');
              const settlementId = canonicalDigest({ scope: path.scope, invocationId: exported.invocationId, kind: 'settlement' });
              await assert.rejects(new PolicyGate(meteringWorker.broker).authorize(meteringWorker.context, {
                version: 1, operation: 'usage.append', purpose: 'metering', resource: usageGrant.capability.resource,
                grant: usageBinding.grant, correlationId: settlementId,
              }, { kind: 'invocation', invocationId: exported.invocationId }, () => Promise.resolve()),
              { code: '23503', constraint: 'builder_usage_record_link' });
              assert.deepEqual(await usageAllows(), [launchUsage[0]?.body.recordId]);
              assert.partialDeepStrictEqual(launchUsage[0]?.body, { invocation: {
                invocationId: exported.invocationId, scope: path.scope, billingAccountId, costCenterId,
                requested: { provider: 'codex', family: 'gpt', model: 'gpt-6.2-sol' },
                work: { kind: 'execution', run: exported.path, deliveryAttemptId: exported.attemptId },
                phase: 'execute', agentRole: 'builder', route: 'codex_cli',
              } });
              await step('barrier.launch.release', () => writeFile(launchBarrier + '.release', ''));
            }
            await step('barrier.publish.entered', () => waitForMarker(signal, barrier + '.entered', value => value === stage, first!));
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
              if (publication === 'revoke-before-pull') {
                // The effect has an unknown receipt. Resume must require reconciliation even with a stale checkpoint.
                assert.deepEqual(await cli('resume-claim', path.goalId, exported.planDigest, String(exported.scopeEpoch),
                  requestId, canonicalDigest(exported), '0', 'resume-after-unknown-effect'), { status: 'reconcile_required' });
                assert.equal((await query('SELECT 1 FROM v2.scheduler_claim_successions WHERE scope_id=$1', [key])).rowCount, 0);
                assert.deepEqual(await claimDisposition(), [{ disposition: 'leased' }]);
              }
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
              if (publication !== 'lost-push-ack') {
                assert.deepEqual(await workerOutcome({}, 'workerOutcome.hiddenReplay'), gone);
                assert.deepEqual(await readCalls(), calls);
              }
              assert.deepEqual(await statuses(), []);
              assert.deepEqual(calls.map(call => call.kind), stage === 'pull' ? ['push', 'pull'] : ['push']);
              if (publication === 'lost-push-ack') {
                const push = z.object({ kind: z.literal('push'), ref: z.string().startsWith('refs/heads/g5/'),
                  sha: z.string().regex(/^[a-f0-9]{40}$/u) }).parse(calls[0]);
                // Each invocation uses the control caller's independent reader and the same exported attempt.
                const recover = () => invokeWithSignal(signal, ['--import', driver], { ...hostEnv, ...env }, 'reconcile', ...args);
                const finalize = () => invokeWithSignal(signal, [], {}, 'finalize', ...args.slice(0, 3));
                const snapshot = async () => {
                  assert(beforeClaim, 'lost-push-ack replay needs the pre-claim status');
                  const { status, temporalRunId } = await pilotStatus();
                  assert.partialDeepStrictEqual(status, { goalId: path.goalId, logicalRunId: beforeClaim.status.logicalRunId,
                    planId: exported.path.planId, claimRequestId: requestId, attemptId: exported.attemptId });
                  assert.equal(temporalRunId, beforeClaim.temporalRunId);
                  // Read the whole Goal to catch a successor with a different request, attempt or run ID.
                  const { rows: [durable] } = await query(`SELECT
                    to_jsonb(ARRAY(SELECT jsonb_build_object('requestId',request_id,'attemptId',attempt_id,
                      'executionRunId',run_id,'leaseId',lease_id,'leaseEpoch',lease_epoch,'approvalId',approval_id,
                      'planDigest',plan_digest,'scopeEpoch',scope_epoch)
                      FROM v2.scheduler_claims WHERE (scope_id,goal_id)=($1,$2) ORDER BY request_id)) AS claims,
                    to_jsonb(ARRAY(SELECT jsonb_build_object('id',lease_id,'epoch',epoch,'launchIntent',launch_intent)
                      FROM v2.leases WHERE (scope_id,goal_id)=($1,$2) ORDER BY lease_id)) AS leases,
                    ARRAY(SELECT state FROM v2.leases WHERE (scope_id,goal_id)=($1,$2) ORDER BY lease_id) AS lease_states,
                    ARRAY(SELECT run_id::text FROM v2.executions WHERE (scope_id,goal_id)=($1,$2) ORDER BY run_id) AS executions,
                    ARRAY(SELECT successor_request_id::text FROM v2.scheduler_claim_successions WHERE (scope_id,goal_id)=($1,$2)
                      ORDER BY successor_request_id) AS successions,
                    ARRAY(SELECT digest::text FROM v2.plan_versions WHERE (scope_id,goal_id)=($1,$2) ORDER BY plan_id) AS plans,
                    ARRAY(SELECT approval_id::text FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2) ORDER BY approval_id) AS approvals,
                    ARRAY(SELECT invocation_id::text FROM v2.pilot_planner_turns WHERE (scope_id,goal_id)=($1,$2)
                      ORDER BY invocation_id) AS planner_turns,
                    ARRAY(SELECT invocation_id::text FROM v2.pilot_critic_turns WHERE (scope_id,goal_id)=($1,$2)
                      ORDER BY invocation_id) AS critic_turns,
                    ARRAY(SELECT record_id::text FROM v2.usage_ledger JOIN v2.usage_reservations USING (scope_id,invocation_id,account_id)
                      WHERE (usage_reservations.scope_id,usage_reservations.goal_id)=($1,$2) AND kind='settlement'
                      ORDER BY record_id) AS settlements,
                    ARRAY(SELECT command_id::text FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)
                      AND workflow_control->>'kind' IN ('verify','complete') ORDER BY sequence) AS terminal_commands,
                    ARRAY(SELECT head_sha FROM v2.g5_publish_push_readbacks WHERE (scope_id,goal_id)=($1,$2)
                      ORDER BY attempt_id) AS push_readbacks`, keys.slice(0, 2));
                  assert.ok(durable);
                  return { status, temporalRunId, durable, claims: await claimDisposition(), receipts: await statuses(),
                    calls: await readCalls(), effects: z.object({ launches: z.number(), pushes: z.number(), pulls: z.number() })
                      .parse(await readJson(effects)) };
                };
                const hidden = await snapshot();
                const binding = { requestId, attemptId: exported.attemptId, executionRunId: exported.path.executionRunId,
                  approvalId, leaseId: exported.leaseId, leaseEpoch: exported.leaseEpoch,
                  planDigest: exported.planDigest, scopeEpoch: exported.scopeEpoch };
                subtest.diagnostic(JSON.stringify({ sha, phase: 'hidden.before', binding, worker: gone, snapshot: hidden }));
                const usage = await usageRows();
                assert.deepEqual(usage.map(row => row.kind), ['reservation', 'settlement']);
                assert.deepEqual(hidden.durable, {
                  ...hidden.durable,
                  claims: [binding], leases: [{ id: binding.leaseId, epoch: binding.leaseEpoch, launchIntent: binding.attemptId }],
                  lease_states: ['held'], executions: [binding.executionRunId], successions: [], plans: [binding.planDigest],
                  approvals: [approvalId], settlements: [usage[1]?.body.recordId], terminal_commands: [], push_readbacks: [],
                });
                assert.deepEqual(hidden.claims, [{ disposition: 'leased' }]);
                assert.deepEqual(hidden.receipts, []);
                assert.deepEqual(hidden.calls, [push]);
                assert.deepEqual(hidden.effects, { launches: 1, pushes: 1, pulls: 0 });
                assert.equal((await query(`SELECT 1 FROM v2.leases l JOIN v2.approvals a USING (scope_id,goal_id,plan_id)
                  JOIN v2.grants g ON g.scope_id=a.scope_id AND g.grant_id=a.body#>>'{authorization,grantId}'
                    AND g.revision=(a.body#>>'{authorization,revision}')::bigint
                    AND g.revoke_epoch=(a.body#>>'{authorization,revokeEpoch}')::bigint
                  JOIN v2.grant_epochs e ON (e.scope_id,e.grant_id,e.revision,e.revoke_epoch,e.policy_version)
                    =(g.scope_id,g.grant_id,g.revision,g.revoke_epoch,g.policy_version)
                  WHERE (l.scope_id,l.lease_id,a.approval_id)=($1,$2,$3) AND l.state='held'
                    AND l.expires_at>statement_timestamp() AND g.expires_at>statement_timestamp()`,
                  [key, binding.leaseId, approvalId])).rowCount, 1);
                for (const replay of [1, 2]) {
                  await assert.rejects(recover(), (error: Error & { code?: number; stderr?: string }) => {
                    const verdict = error.stderr?.trim().split(/\r?\n/u).at(-1);
                    assert.equal(error.code, 1);
                    assert.equal(verdict, 'BLOCKED remote_receipt_binding');
                    subtest.diagnostic(JSON.stringify({ sha, phase: 'hidden.reconcile', replay, exit: error.code, verdict }));
                    return true;
                  });
                  const after = await snapshot();
                  subtest.diagnostic(JSON.stringify({ sha, phase: 'hidden.afterReconcile', replay, snapshot: after }));
                  assert.deepEqual(after, hidden);
                  const finalization = await finalize();
                  assert.deepEqual(finalization, { status: 'reconciliation_required' });
                  subtest.diagnostic(JSON.stringify({ sha, phase: 'hidden.finalize', replay, finalization }));
                  assert.deepEqual(await snapshot(), hidden);
                }
                assert.deepEqual(await workerOutcome({}, 'workerOutcome.hiddenReplay'), gone);
                assert.deepEqual(await snapshot(), hidden);

                await rm(hide);
                assert.deepEqual(await workerOutcome(), gone);
                assert.deepEqual(await snapshot(), hidden);
                const pending = await recover();
                assert.deepEqual(pending, { status: 'pull_pending', attemptId: binding.attemptId, ref: push.ref, preparedSha: push.sha });
                const pendingSnapshot = await snapshot();
                assert.deepEqual(pendingSnapshot, { ...hidden, durable: { ...hidden.durable, push_readbacks: [push.sha] } });
                const published = { status: 'published', sha: push.sha, number: 7 };
                const publishedOutcome = await runEntry(env);
                assert.partialDeepStrictEqual(publishedOutcome, published);
                const receipt = await recover();
                assert.partialDeepStrictEqual(receipt, { attemptId: binding.attemptId, ref: push.ref, published });
                const visible = await snapshot();
                assert.deepEqual(visible.durable, { ...pendingSnapshot.durable, lease_states: ['released'] });
                assert.deepEqual(visible.calls, [push, { kind: 'pull', head: push.ref.slice('refs/heads/'.length), base: 'main' }]);
                assert.deepEqual(visible.effects, { launches: 1, pushes: 1, pulls: 1 });
                assert.deepEqual(visible.claims, [{ disposition: 'succeeded' }]);
                assert.deepEqual(visible.receipts, ['confirmed']);
                assert.deepEqual(await runEntry(env), publishedOutcome);
                const afterWorkerReplay = await snapshot();
                assert.deepEqual(afterWorkerReplay, visible);
                assert.deepEqual(await recover(), receipt);
                const afterReplay = await snapshot();
                assert.deepEqual(afterReplay, visible);
                subtest.diagnostic(JSON.stringify({ sha, phase: 'visible', binding, pending, receipt,
                  beforeReplay: visible, afterWorkerReplay, afterReplay, pendingSnapshot }));
              }
              if (publication === 'lost-pull-ack') {
                assert.ok(watch);
                // The fixture commits the remote POST before withholding its acknowledgement.
                // The recovery process has its own GitHub reader and never runs the writer entry.
                const recover = (name: string) => step(name, () => invokeWithSignal(signal, ['--import', driver],
                  { ...hostEnv, ...env, PGAPPNAME: 'g5-lost-ack:' + name }, 'reconcile', ...args));
                await assert.rejects(recover('recover.hidden'), /BLOCKED remote_receipt_binding/u);
                assert.deepEqual(await claimDisposition(), [{ disposition: 'leased' }]);
                assert.deepEqual(await statuses(), []);
                const finalizeArgs = [path.goalId, exported.planDigest, String(exported.scopeEpoch)];
                const finalize = (name: string) => step(name, () => invokeWithSignal(signal, [],
                  { PGAPPNAME: 'g5-lost-ack:' + name }, 'finalize', ...finalizeArgs));
                assert.deepEqual(await finalize('finalize.hidden'), { status: 'reconciliation_required' });
                await step('barrier.readback.visible', () => rm(hide));
                if (finding === 'A-02') {
                  const reader = (verb: string, ...extra: string[]) => invoke(['--import', driver],
                    { ...hostEnv, ...env }, verb, ...extra);
                  await assert.rejects(invoke(['--import', driver], { ...hostEnv, ...env, G5_TEST_CONFLICTING_CONTENT: '1' },
                    'reconcile', ...args), /BLOCKED remote_receipt_binding/u);
                  assert.deepEqual(await statuses(), ['quarantined']);
                  const { rows: [quarantine] } = await query(`SELECT evidence_digest FROM v2.g5_publish_quarantines
                    WHERE (scope_id,goal_id)=($1,$2)`, keys.slice(0, 2));
                  const evidenceDigest = digest.parse(quarantine?.evidence_digest);
                  const proof = z.object({ taskId: id, actionId: id, readbackDigest: digest, receiptDigest: digest })
                    .parse(await reader('adopt-readback', ...args));
                  assert.deepEqual(await reader('adopt-readback', ...args), proof);
                  const command = { goal: [key, path.goalId] as const, evidenceDigest, disposition: 'adopt' as const,
                    commandId: 'adopt-verified-pull', reason: 'Independent readback verified the published pull request.' };
                  const controlPool = postgresPool(await dsn(config.database.control!), 1);
                  try {
                    const control = new ConnectionBroker(controlPool, journal, true, config);
                    for (const unproven of [undefined, { ...proof, receiptDigest: canonicalDigest('Different receipt') },
                      { ...proof, readbackDigest: canonicalDigest('Different readback') },
                      { ...proof, actionId: canonicalDigest('Different publication action') }]) {
                      await assert.rejects(control.run(reviewer.context, { purpose: 'execution', action: 'read' },
                        sql => resolvePublishQuarantine(sql, reviewer.context, command, callerGrants['goal.control.owner']!, unproven)),
                      { message: 'quarantine_adopt_unproven' });
                    }
                  } finally { await controlPool.end(); }
                  assert.equal((await query('SELECT 1 FROM v2.g5_publish_quarantine_resolutions WHERE (scope_id,goal_id)=($1,$2)',
                    keys.slice(0, 2))).rowCount, 0);
                  const adopt = () => reader('quarantine-adopt', ...args.slice(0, 3), evidenceDigest, command.commandId, command.reason, requestId);
                  const adopted = await adopt();
                  assert.partialDeepStrictEqual(adopted, { status: 'adopted', ...proof });
                  assert.deepEqual(await adopt(), adopted);
                  assert.deepEqual((await statuses()).filter(status => status !== 'unknown'), ['quarantined', 'confirmed']);
                  assert.deepEqual(await claimDisposition(), [{ disposition: 'succeeded' }]);
                  assert.deepEqual(await readCalls(), calls);
                  return;
                }
                const [firstReadback, replay] = await Promise.all([recover('recover.visible.1'), recover('recover.visible.2')]);
                assert.deepEqual(replay, firstReadback);
                assert.partialDeepStrictEqual(firstReadback, { attemptId: exported.attemptId,
                  published: { status: 'published', number: 7, sha: calls[0]?.sha } });
                assert.partialDeepStrictEqual(await cli('receipt', ...args), { attemptId: exported.attemptId,
                  published: { status: 'published', number: 7, sha: calls[0]?.sha } });
                assert.deepEqual(await statuses(), ['unknown', 'confirmed']);
                assert.deepEqual(await claimDisposition(), [{ disposition: 'succeeded' }]);
                assert.deepEqual((await query(`SELECT e.body->>'state' AS execution, l.state AS lease, c.verified_stop_digest
                  FROM v2.scheduler_claims c JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
                  JOIN v2.leases l USING (scope_id,goal_id,plan_id,task_id,run_id)
                  WHERE (c.scope_id,c.request_id)=($1,$2)`, [key, requestId])).rows.map(row =>
                  ({ execution: row.execution, lease: row.lease, verified: typeof row.verified_stop_digest === 'string' })),
                [{ execution: 'succeeded', lease: 'released', verified: true }]);
                assert.equal((await query('SELECT 1 FROM v2.g5_readback_attestations WHERE scope_id=$1 AND request_id=$2',
                  [key, requestId])).rowCount, 1);
                assert.equal((await query('SELECT 1 FROM v2.g5_publish_pull_readbacks WHERE scope_id=$1 AND attempt_id=$2',
                  [key, exported.attemptId])).rowCount, 1);
                assert.deepEqual((await query(`SELECT effect_kind FROM v2.g5_publish_effect_dispatches
                  WHERE scope_id=$1 AND attempt_id=$2 ORDER BY effect_kind`, [key, exported.attemptId])).rows,
                [{ effect_kind: 'pull' }, { effect_kind: 'push' }]);
                const raw = [{ source: 'codex_turn_completed' as const, eventId: exported.invocationId,
                  usage: { input_tokens: 100, cached_input_tokens: 25, output_tokens: 20, reasoning_output_tokens: 5 } }];
                const ledger = await usageRows();
                assert.deepEqual(ledger.map(row => row.kind), ['reservation', 'settlement']);
                assert.deepEqual(ledger[0], launchUsage?.[0]);
                assert.partialDeepStrictEqual(ledger[1]?.body, {
                  outcome: 'succeeded', served: null, raw, units: normalizeCliUsage(raw), cost: { kind: 'cli_without_bill' },
                });
                assert.deepEqual(ledger[1]?.body.invocation, ledger[0]?.body.invocation);
                assert.deepEqual(await usageAllows(), ledger.map(row => row.body.recordId).sort());
                const mismatchedBinding = await save('other-usage.json', JSON.stringify({
                  ...usageBinding, costCenterId: 'fixture-other-cost-center',
                }));
                await assert.rejects(step('workerOutcome.usageBindingDenied',
                  () => runEntry({ G5_USAGE_BINDING_PATH: mismatchedBinding }, exportedRequest, signal)), denied('approval_required'));
                assert.deepEqual(await usageRows(), ledger);
                const temporalConnection = Connection.lazy({ address: temporal.frontendAddress });
                try {
                  const temporalClient = new Client({ connection: temporalConnection, namespace });
                  const rpc = <T>(name: string, work: () => Promise<T>) =>
                    step(name, () => temporalConnection.withAbortSignal(signal, work));
                  const current = await rpc('goal.describe', () => temporalClient.workflow.getHandle(identity.workflowId).describe());
                  identity.temporalRunId = current.runId;
                  const handle = temporalClient.workflow.getHandle(identity.workflowId, current.runId, { followRuns: false });
                  const crashFinalizer = async (boundary: 'before' | 'after') => {
                    const name = 'finalize.crash.' + boundary;
                    const marker = join(hostRoot, 'terminal-' + boundary + '-projection');
                    const terminalAbort = new AbortController();
                    const interrupted = step(name, () => invokeWithSignal(AbortSignal.any([signal, terminalAbort.signal]),
                      ['--import', './test/integration/fixtures/g5-terminal-before-projection.ts'], {
                        G5_TEST_TERMINAL_BARRIER: marker, G5_TEST_TERMINAL_AFTER_PROJECTION: boundary === 'after' ? '1' : '0',
                        PGAPPNAME: 'g5-lost-ack:' + name,
                      }, 'finalize', ...finalizeArgs));
                    void interrupted.catch(() => undefined);
                    try {
                      await step('barrier.terminal.' + boundary, () => waitForMarker(signal, marker, value => /^\d+$/u.test(value), interrupted));
                    } finally {
                      await step(name + '.abort', async () => {
                        terminalAbort.abort();
                        await Promise.allSettled([interrupted]);
                        await watch.drain(name + '.abort');
                      });
                    }
                    await assert.rejects(interrupted, { name: 'AbortError' });
                  };
                  await crashFinalizer('before');
                  assert.equal((await step('pg.terminalCommand', () => query(`SELECT 1 FROM v2.outbox WHERE (scope_id,goal_id)=($1,$2)
                    AND workflow_control->>'kind'='complete'`, keys.slice(0, 2)))).rowCount, 1);
                  // The terminal command is durable and unprojected: readback still replays the original receipt.
                  assert.deepEqual(await recover('readbackReplay.beforeProjection'), firstReadback);
                  await crashFinalizer('after');
                  assert.equal((await step('pg.terminalProjection', () => query(`SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)
                    AND workflow_phase='completed' AND workflow_sequence=sequence`, keys.slice(0, 2)))).rowCount, 1);
                  const stranded = await rpc('goal.describe.afterCrash', () => handle.describe());
                  assert.equal(stranded.status.name, 'RUNNING');
                  assert.ok(stranded.raw.pendingActivities?.some(activity => activity.activityType?.name === 'commit'));
                  await watch.snapshot('finalize.crash.after');
                  const [terminal, duplicate, workerReplay, readbackReplay] = await Promise.all([
                    finalize('finalize.replay.1'), finalize('finalize.replay.2'),
                    workerOutcome({}, 'workerOutcome.terminalReplay'), recover('readbackReplay'),
                  ]);
                  assert.partialDeepStrictEqual(workerReplay, { status: 'published', number: 7, sha: calls[0]?.sha });
                  assert.deepEqual(await usageRows(), ledger);
                  assert.deepEqual(await usageAllows(), ledger.map(row => row.body.recordId).sort());
                  assert.partialDeepStrictEqual(terminal, { status: 'completed' });
                  assert.deepEqual(duplicate, terminal);
                  // The projection was committed before these replays started, so readback reports the terminal Goal.
                  assert.deepEqual(readbackReplay, terminal);
                  const afterReplay = await rpc('goal.describe.afterFinalizers', () => handle.describe());
                  if (afterReplay.status.name !== 'COMPLETED') await watch.snapshot('goal.describe.afterFinalizers');
                  await rpc('goal.result', () => handle.result());
                  assert.equal(afterReplay.status.name, 'COMPLETED', 'finalizers exited before the original run closed');
                  assert.deepEqual(await finalize('finalize.closedReplay'), terminal);
                  const terminalSteps = await query(`SELECT phase,count(*)::int AS count FROM v2.workflow_steps
                    WHERE (scope_id,goal_id)=($1,$2) AND phase IN ('verifying','completed') GROUP BY phase ORDER BY phase`, keys.slice(0, 2));
                  assert.deepEqual(terminalSteps.rows, [{ phase: 'completed', count: 1 }, { phase: 'verifying', count: 1 }]);
                  const history = await rpc('goal.history', () => handle.fetchHistory());
                  assert.equal(history.events?.filter(event => event.workflowExecutionCompletedEventAttributes).length, 1);
                } finally {
                  watch.trace('goal.rpc.close', 'start');
                  await temporalConnection.close();
                  watch.trace('goal.rpc.close', 'end');
                }
                assert.deepEqual(await readCalls(), calls);
                assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 1, pulls: 1 });
                const claims = await step('pg.originalClaim', () => query(`SELECT request_id,run_id,disposition FROM v2.scheduler_claims
                  WHERE (scope_id,goal_id)=($1,$2)`, keys.slice(0, 2)));
                assert.deepEqual(claims.rows, [{ request_id: requestId, run_id: exported.path.executionRunId, disposition: 'succeeded' }]);
                watch.trace('lost-pull-ack', 'PASS-after', { status: 'completed', published: { number: 7, sha: calls[0]?.sha },
                  launches: 1, pushes: 1, pulls: 1, temporalCompletions: 1 });
              }
              subtest.diagnostic(JSON.stringify({ calls, outcome: gone, receipts: await statuses() }));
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
          } catch (error) {
            failed = true;
            throw error;
          } finally {
            if (watch) {
              try {
                await watch.close(() => Promise.all([writeFile(barrier + '.release', ''), writeFile(launchBarrier + '.release', '')]));
              } catch (error) {
                watch.trace('teardown', 'failed', { error: error instanceof Error ? error.name : 'unknown' });
                if (!failed) throw error;
              } finally { lostAckWatch = undefined; }
            } else {
              await writeFile(barrier + '.release', '');
              if (contender) await writeFile(gate + '.stop', '');
              await Promise.allSettled([first, contender]);
            }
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
          if (cancellation === 'release-stopped' || prePublishRelease) {
            const reason = cancellation === 'release-empty-diff' ? 'publish_diff_denied'
              : cancellation === 'release-outside-path' ? 'workspace_path_denied' : 'execution_failed';
            const status = cancellation === 'release-outside-path' ? 'denied' : 'blocked';
            const failed = (error: Error & { stdout?: string }) => {
              assert.partialDeepStrictEqual(JSON.parse(error.stdout ?? ''), { status, reason });
              return true;
            };
            await assert.rejects(runEntry(prePublishRelease ? {
              G5_TEST_EMPTY_DIFF: cancellation === 'release-empty-diff' ? '1' : '0',
              G5_TEST_UNSAFE_DIFF: cancellation === 'release-outside-path' ? '1' : '0', G5_TEST_DIAGNOSTIC: '1',
            } : { G5_TEST_EXECUTION_FAILED: '1' }), failed);
            assert.deepEqual(await claimEvidence(), [{ disposition: 'leased', verified: true }]);
            const { rows: [stopped] } = await query(`SELECT c.verified_stop_digest,l.state FROM v2.scheduler_claims c
              JOIN v2.leases l USING (scope_id,lease_id) WHERE (c.scope_id,c.request_id)=($1,$2)`, [key, requestId]);
            assert.equal(stopped?.state, 'released');
            const expired = new Date(Date.now() - 1_000).toISOString();
            await query(`UPDATE v2.grants SET expires_at=$3::timestamptz,
              body=jsonb_set(body,'{expiresAt}',to_jsonb($3::text)) WHERE (scope_id,grant_id)=($1,$2)`,
            [key, callerGrants['goal.control.owner']!.grantId, expired]);
            await refuse(command, 'grant_invalid_or_expired');
            assert.deepEqual(await claimEvidence(), [{ disposition: 'leased', verified: true }]);
            assert.ok(releasePeerGrants);
            const peerConfig = await files.file('release-peer-config.json', JSON.stringify({ ...config,
              dispatch: { ...settings, runId: nextRunId } }));
            const peerApprovalGrant = await files.file('release-peer-approval.json', JSON.stringify(releasePeerGrants.approval));
            const peerFixture = await files.file('release-peer-ports.json', JSON.stringify({
              ...fixtureFiles.parse(await readJson(fixture)), configPath: peerConfig,
              callerGrants: releasePeerGrants.callerGrants, approvalFile: peerApprovalGrant,
              candidateFile: join(tenantRoot, 'release-peer-plan.json'), observeExecutionRoute: true,
            }));
            const peer = (verb: string, ...args: string[]) => invoke([], {
              G5_TEST_DISPATCH_CONFIG: peerConfig, G5_TEST_DISPATCH_FIXTURE: peerFixture,
            }, verb, ...args);
            const cardSchema = z.object({ reviewId: z.uuid(), planDigest: digest });
            const signReview = (card: z.infer<typeof cardSchema>, run: boolean) => {
              const claims = { goalId: nextPath.goalId, ...card, expiresAt: new Date(Date.now() + 180_000).toISOString(),
                ...(run && { action: 'run' }) };
              return [claims.goalId, claims.reviewId, claims.planDigest, claims.expiresAt,
                sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), files.ownerKey.privateKey).toString('base64url')];
            };
            await peer('prepare');
            const peerCard = cardSchema.parse(await peer('review', nextPath.goalId));
            const peerApproved = z.object({ event: EventSchema }).parse(await peer('approve', ...signReview(peerCard, false)));
            const approvalId = peerApproved.event.reference.evidenceId;
            const runCard = () => peer('run-card', nextPath.goalId, approvalId);
            assert.deepEqual(await runCard(), { status: 'queued', reason: 'route_busy', approvalId, planDigest: peerCard.planDigest });
            t.diagnostic('FAIL-before witness: expired caller grant denies cancel-attempt after verified stop and lease release');
            if (process.env.V2_P497_BASELINE === '1') {
              assert.equal((await query("SELECT to_regclass('v2.stopped_claim_releases') AS migration", [])).rows[0]?.migration, null);
              return;
            }

            const denialDirectory = join(stateRoot, 'artifacts');
            let publicationProofDigest: string | undefined;
            let prePublishConfig: string | undefined;
            if (prePublishRelease) {
              const denialName = (await readdir(denialDirectory)).find(name => name.endsWith('.denied.json'));
              assert.ok(denialName);
              const denialFile = join(denialDirectory, denialName);
              const original = await readFile(denialFile, 'utf8');
              const artifact = z.object({ diagnostic: z.strictObject({
                finalAssistantMessage: z.string(), lastFailedToolError: z.literal('fixture final tool error'),
              }) }).parse(JSON.parse(original));
              assert.equal(artifact.diagnostic.finalAssistantMessage,
                'fixture final [redacted] ' + 'é'.repeat(499));
              assert.ok(!/p499sentinel|fixture-private-output|command_execution|\u001b/u.test(original));
              await assert.rejects(runEntry(), failed);
              assert.equal(await readFile(denialFile, 'utf8'), original);
              assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 0, pulls: 0 });

              const snapshotArgs = [dirname(manifestFile), attempt.inventoryRoot, denialDirectory, attempt.ledgerPath] as const;
              await assert.rejects(lstat(attempt.ledgerPath), { code: 'ENOENT' });
              const snapshotSource = () => exec(process.execPath, ['--import', 'tsx', 'tools/g5-stopped-snapshot.ts',
                ...snapshotArgs], { signal: subtest.signal });
              const provenance = join(stateRoot, '.publish-ledger.json');
              await rename(provenance, provenance + '.offline');
              try {
                await assert.rejects(snapshotSource(), /release_stopped_publication/u);
                assert.deepEqual(await claimEvidence(), [{ disposition: 'leased', verified: true }]);
              } finally { await rename(provenance + '.offline', provenance); }

              const { stdout } = await snapshotSource();
              const snapshot = z.object({ directory: z.string(), requestDigest: digest, evidenceDigest: digest,
                publicationProofDigest: digest }).parse(JSON.parse(stdout));
              assert.equal(snapshot.requestDigest, canonicalDigest(exported));
              await assert.rejects(lstat(attempt.ledgerPath), { code: 'ENOENT' });
              subtest.after(() => rm(snapshot.directory, { recursive: true, force: true }));
              assert.equal(snapshot.evidenceDigest, stopped?.verified_stop_digest);
              publicationProofDigest = snapshot.publicationProofDigest;
              const runtimeRoot = await mkdtemp(join(hostRoot, 'runtime-custody-'));
              const runtimeInventory = join(runtimeRoot, 'inventory');
              const runtimeArtifacts = join(runtimeRoot, 'artifacts');
              await Promise.all([
                cp(join(snapshot.directory, 'inventory'), runtimeInventory, { recursive: true }),
                cp(join(snapshot.directory, 'artifacts'), runtimeArtifacts, { recursive: true }),
              ]);
              prePublishConfig = await files.file('release-runtime-custody.json', JSON.stringify({ ...config,
                dispatch: { ...settings, attempt: { ...attempt, inventoryRoot: runtimeInventory, artifactRoot: runtimeArtifacts } },
              }));

              // Run the commands from the exported manifest in a disposable linked worktree.
              const promptTree = join(tenantRoot, 'prompt-worktree');
              execFileSync('git', ['-C', worktree, 'worktree', 'add', '--detach', promptTree, exported.write.baseSha]);
              try {
                const git = (...args: string[]) => execFileSync('git', args, { cwd: promptTree, encoding: 'utf8' });
                const head = git('rev-parse', 'HEAD');
                const index = git('ls-files', '--stage');
                const commands = manifest.prompt.split('\n').filter(line => line.startsWith('printf '));
                assert.equal(commands.length, 2);
                assert.match(commands[1]!, /\| cmp -s - g5-proof\.txt$/u);
                assert.match(manifest.prompt, /uncommitted/u);
                execFileSync('/bin/sh', ['-ec', commands.join('\n')], { cwd: promptTree });
                assert.equal(await readFile(join(promptTree, 'g5-proof.txt'), 'utf8'), runId + '\n');
                assert.equal(git('status', '--porcelain'), '?? g5-proof.txt\n');
                assert.equal(git('rev-parse', 'HEAD'), head);
                assert.equal(git('ls-files', '--stage'), index);
              } finally { execFileSync('git', ['-C', worktree, 'worktree', 'remove', '--force', promptTree]); }
            }

            const claims = { version: 1, action: 'release-stopped-claim', path: exported.path, owner: owner.subject,
              environmentId: config.environmentId, policyDigest: config.policyDigest, scopeEpoch: exported.scopeEpoch,
              attemptId: exported.attemptId, requestId, requestDigest: canonicalDigest(exported),
              leaseId: exported.leaseId, leaseEpoch: exported.leaseEpoch, evidenceDigest: digest.parse(stopped?.verified_stop_digest),
              ...(publicationProofDigest && { publicationProofDigest }),
              expiresAt: new Date(Date.now() + 180_000).toISOString() };
            const proofFile = async (name: string, input: typeof claims) => files.file(name, JSON.stringify({
              claims: input, signature: sign(null, Buffer.from(canonicalize(1, input)), files.ownerKey.privateKey).toString('base64url'),
            }));
            const file = await proofFile('release-stopped.json', claims);
            if (prePublishRelease) {
              const releaseRuntime = (proof = file) => invoke([], { G5_TEST_DISPATCH_CONFIG: prePublishConfig },
                'release-stopped-claim', path.goalId, proof);
              const wrong = await proofFile('release-wrong-publication.json', { ...claims, publicationProofDigest: '0'.repeat(64) });
              await assert.rejects(releaseRuntime(wrong), /BLOCKED release_stopped_publication/u);

              const action = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: exported.write?.key });
              const effect = [key, path.goalId, exported.path.planId, exported.path.taskId, exported.path.executionRunId, action];
              const intent = { version: 1, kind: 'g5_publish', intent: canonicalDigest(effect), sha: exported.write?.baseSha };
              await restoreTurnFixture(`INSERT INTO v2.action_intents (scope_id,goal_id,plan_id,task_id,run_id,action_id,body)
                VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...effect, { ...intent, path: exported.path, logicalActionId: action, state: 'recorded' }]);
              await restoreTurnFixture(`INSERT INTO v2.delivery_attempts
                (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,body,lease_id,lease_epoch,g5_publish_fenced)
                VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10,true)`, [...effect, exported.attemptId, intent, exported.leaseId, exported.leaseEpoch]);
              await restoreTurnFixture(`INSERT INTO v2.effect_receipts
                (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_id,evidence_revision,evidence_digest)
                VALUES ($1,$2,$3,$4,$5,$6,$7,1,'absent',$7,1,$8)`, [...effect, exported.attemptId, canonicalDigest(intent)]);
              try {
                await assert.rejects(releaseRuntime(), /BLOCKED release_stopped_ineligible/u);
                assert.deepEqual(await claimEvidence(), [{ disposition: 'leased', verified: true }]);
                assert.equal((await query('SELECT 1 FROM v2.stopped_claim_releases WHERE scope_id=$1', [key])).rowCount, 0);
              } finally {
                for (const table of ['effect_receipts', 'delivery_attempts', 'action_intents']) {
                  await restoreTurnFixture(`DELETE FROM v2.${table} WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id)=($1,$2,$3,$4,$5,$6)`, effect);
                }
              }
              const receipt = await releaseRuntime();
              assert.partialDeepStrictEqual(receipt, { action: claims.action, evidenceDigest: claims.evidenceDigest,
                attemptId: claims.attemptId, from: 'leased', to: 'cancelled' });
              assert.deepEqual(await releaseRuntime(), receipt);
              assert.deepEqual((await query('SELECT receipt FROM v2.stopped_claim_releases WHERE scope_id=$1', [key])).rows,
                [{ receipt }]);
              assert.partialDeepStrictEqual(await readJson(effects), { launches: 1, pushes: 0, pulls: 0 });
              await assert.rejects(lstat(attempt.ledgerPath), { code: 'ENOENT' });
              assert.deepEqual(await claimEvidence(), [{ disposition: 'cancelled', verified: true }]);
              assert.partialDeepStrictEqual(await runCard(), { status: 'signature_required', approvalId });
              const { rows: [oldGoal] } = await query('SELECT admission_open,workflow_phase FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2',
                [key, path.goalId]);
              assert.deepEqual(oldGoal, { admission_open: true, workflow_phase: 'executing' });
              return;
            }
            const wrong = await proofFile('release-stopped-mismatched.json', { ...claims, evidenceDigest: '0'.repeat(64) });
            await assert.rejects(cli('release-stopped-claim', path.goalId, wrong), /BLOCKED release_stopped_evidence/u);
            const wrongScope = await proofFile('release-stopped-foreign.json', { ...claims,
              path: { ...claims.path, scope: { ...claims.path.scope, productId: 'foreign-product' } } });
            await assert.rejects(cli('release-stopped-claim', path.goalId, wrongScope), /BLOCKED owner_recovery_binding/u);
            const denialName = (await readdir(denialDirectory)).find(name => name.endsWith('.denied.json'));
            assert.ok(denialName);
            const denialPath = join(denialDirectory, denialName);
            const denialBytes = await readFile(denialPath);
            const denialArtifact = z.looseObject({ reason: z.literal('execution_failed') }).parse(JSON.parse(denialBytes.toString()));
            try {
              await writeFile(denialPath, JSON.stringify({ ...denialArtifact, reason: 'approval_required' }));
              await assert.rejects(cli('release-stopped-claim', path.goalId, file), /BLOCKED release_stopped_evidence/u);
            } finally { await writeFile(denialPath, denialBytes); }
            const inventoryName = (await readdir(attempt.inventoryRoot)).find(name => /^[a-f0-9-]{36}\.json$/u.test(name));
            assert.ok(inventoryName);
            const inventoryPath = join(attempt.inventoryRoot, inventoryName);
            await rename(inventoryPath, inventoryPath + '.offline');
            try { await assert.rejects(cli('release-stopped-claim', path.goalId, file), /BLOCKED inventory_stop_receipt/u); }
            finally { await rename(inventoryPath + '.offline', inventoryPath); }
            const sessions = new ConnectionBroker(app, journal, false, config);
            await sessions.run(reviewer.context, { purpose: 'execution', action: 'read' }, async sql => {
              assert.equal((await sql.query(`SELECT session_user AS login`)).rows[0]?.login, 'g5_exec_app');
              const { rows } = await sql.query('SELECT v2.release_stopped_claim($1,$2,$3,$4) AS result',
                [key, { claims, ownerSession: reviewer.context.sessionId }, canonicalDigest(claims), '0'.repeat(64)]);
              assert.equal(rows[0]?.result, null);
            });
            await assert.rejects(sessions.run(reviewer.context, { purpose: 'execution', action: 'read' },
              sql => sql.query("UPDATE v2.scheduler_claims SET disposition='cancelled' WHERE scope_id=$1 AND request_id=$2", [key, requestId])),
            { code: '42501' });
            assert.deepEqual(await claimEvidence(), [{ disposition: 'leased', verified: true }]);
            const release = () => cli('release-stopped-claim', path.goalId, file);
            const payload = { claims, ownerSession: reviewer.context.sessionId, ownerKeyDigest: g5OwnerSpkiDigest(files.ownerKey.publicKey),
              holder: worker.subject,
              workerSession: exported.sessionId, worktreeId: exported.worktreeId, planDigest: exported.planDigest,
              approvalId: exported.approvalId };
            const control = postgresPool(await dsn(config.database.control!), 1);
            try {
              const broker = new ConnectionBroker(control, journal, true, config);
              await broker.run(reviewer.context, { purpose: 'execution', action: 'read' }, async sql => {
                const { rows } = await sql.query('SELECT v2.release_stopped_claim($1,$2,$3,$4) AS result',
                  [key, payload, canonicalDigest(claims), '0'.repeat(64)]);
                assert.equal(rows[0]?.result, null);
              });
            } finally { await control.end(); }
            const setLeaseState = (state: 'stop_unconfirmed' | 'released') => query(`UPDATE v2.leases SET state=$3,
              body=jsonb_set(body,'{state}',to_jsonb($3::text)) WHERE (scope_id,lease_id)=($1,$2)`,
            [key, exported.leaseId, state]);
            await setLeaseState('stop_unconfirmed');
            try { await assert.rejects(release(), /BLOCKED release_stopped_ineligible/u); }
            finally { await setLeaseState('released'); }
            const action = canonicalDigest({ repositoryId: pilotTarget.repositoryId, key: exported.write?.key });
            const quarantine = [key, path.goalId, exported.path.taskId, action, canonicalDigest({ action, requestId })];
            const appName = 'p497-release-waits-for-effect-writer';
            await subtest.test('release waits for the quarantine writer and observes its commit', async () => {
              let contender: Promise<unknown> | undefined;
              await withConnection(admin, connection => transaction(connection, async tx => {
                await tx.query('SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE', keys.slice(0, 2));
                await tx.query('INSERT INTO v2.g5_publish_quarantines VALUES ($1,$2,$3,$4,$5)', quarantine);
                contender = invoke([], { PGAPPNAME: appName }, 'release-stopped-claim', path.goalId, file);
                await waitForCondition(AbortSignal.any([subtest.signal, AbortSignal.timeout(15_000)]), async () => {
                  // The writer holds the only admin connection. Refresh its view of the contender on every poll.
                  await tx.query('SELECT pg_stat_clear_snapshot()');
                  return (await tx.query(`SELECT 1 FROM pg_stat_activity WHERE application_name=$1
                    AND query LIKE '%release_stopped_claim%' AND wait_event_type='Lock'
                    AND pg_backend_pid()=ANY(pg_blocking_pids(pid))`, [appName])).rowCount === 1;
                }, 100, contender.then(() => assert.fail('release finished before the quarantine writer committed')));
              }));
              await assert.rejects(contender!, /BLOCKED release_stopped_ineligible/u);
              assert.deepEqual(await claimEvidence(), [{ disposition: 'leased', verified: true }]);
              assert.equal((await query('SELECT 1 FROM v2.stopped_claim_releases WHERE scope_id=$1', [key])).rowCount, 0);
            });
            // Isolate the next condition after exercising the no-delivery quarantine.
            await query(`DELETE FROM v2.g5_publish_quarantines
              WHERE (scope_id,goal_id,task_id,action_id,evidence_digest)=($1,$2,$3,$4,$5)`, quarantine);
            const delivery = [key, path.goalId, exported.path.planId, exported.path.taskId, exported.path.executionRunId,
              action, exported.attemptId];
            const publish = { version: 1, kind: 'g5_publish', intent: canonicalDigest(delivery), sha: exported.write?.baseSha };
            await query(`INSERT INTO v2.action_intents (scope_id,goal_id,plan_id,task_id,run_id,action_id,body)
              VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...delivery.slice(0, 6), { ...publish, path: exported.path, logicalActionId: action, state: 'recorded' }]);
            await query(`INSERT INTO v2.delivery_attempts
              (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,body,lease_id,lease_epoch,g5_publish_fenced)
              VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10,true)`, [...delivery, publish, exported.leaseId, exported.leaseEpoch]);
            await assert.rejects(release(), /BLOCKED release_stopped_ineligible/u);
            await query(`INSERT INTO v2.effect_receipts
              (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_id,evidence_revision,evidence_digest)
              VALUES ($1,$2,$3,$4,$5,$6,$7,1,'absent',$7,1,$8)`, [...delivery, canonicalDigest({ delivery, status: 'absent' })]);
            const predecessor = 'release-predecessor';
            const predecessorRun = 'release-predecessor-run';
            const predecessorAttempt = canonicalDigest({ predecessor });
            const predecessorFileDigest = canonicalDigest({ predecessor, kind: 'request' });
            const priorDelivery = [...delivery.slice(0, 4), predecessorRun, action, predecessorAttempt];
            // Restore the already-consumed predecessor at the recovery boundary.
            await restoreTurnFixture(`INSERT INTO v2.scheduler_claims
              (scope_id,goal_id,plan_id,task_id,request_id,run_id,attempt_id,request_digest,plan_digest,
               scope_epoch,approval_id,session_id,lease_id,lease_epoch,worktree_id,verified_stop_digest,disposition)
              SELECT scope_id,goal_id,plan_id,task_id,$3,$4,$5,$6,plan_digest,
                scope_epoch,approval_id,session_id,lease_id,lease_epoch,worktree_id,verified_stop_digest,'stopped_for_successor'
              FROM v2.scheduler_claims WHERE (scope_id,request_id)=($1,$2)`,
            [key, requestId, predecessor, predecessorRun, predecessorAttempt, predecessorFileDigest]);
            await restoreTurnFixture(`INSERT INTO v2.action_intents (scope_id,goal_id,plan_id,task_id,run_id,action_id,body)
              VALUES ($1,$2,$3,$4,$5,$6,$7)`, [...priorDelivery.slice(0, 6),
              { ...publish, path: { ...exported.path, executionRunId: predecessorRun }, logicalActionId: action, state: 'recorded' }]);
            await restoreTurnFixture(`INSERT INTO v2.delivery_attempts
              (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,body,lease_id,lease_epoch,g5_publish_fenced)
              VALUES ($1,$2,$3,$4,$5,$6,$7,1,$8,$9,$10,true)`, [...priorDelivery, publish, exported.leaseId, exported.leaseEpoch]);
            await restoreTurnFixture(`INSERT INTO v2.effect_receipts
              (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence,status,evidence_id,evidence_revision,evidence_digest)
              VALUES ($1,$2,$3,$4,$5,$6,$7,1,'unknown',$7,1,$8)`, [...priorDelivery, canonicalDigest(priorDelivery)]);
            await assert.rejects(release(), /BLOCKED release_stopped_ineligible/u);
            await restoreTurnFixture(`INSERT INTO v2.g5_publish_pull_successors
              (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,request_id,request_digest,logical_intent,head_sha)
              VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, [...priorDelivery, predecessor, predecessorFileDigest,
              publish.intent, exported.write.baseSha]);
            await restoreTurnFixture(`INSERT INTO v2.g5_publish_effect_dispatches VALUES ($1,$2,$3,$4,$5,$6,$7,'pull')`, priorDelivery);
            await assert.rejects(release(), /BLOCKED release_stopped_ineligible/u);
            await restoreTurnFixture(`DELETE FROM v2.g5_publish_effect_dispatches
              WHERE (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)=($1,$2,$3,$4,$5,$6,$7)`, priorDelivery);
            const snapshot = await snapshotStoppedClaim(dirname(manifestFile), attempt.inventoryRoot, denialDirectory);
            subtest.after(() => rm(snapshot.directory, { recursive: true, force: true }));
            assert.equal(snapshot.evidenceDigest, claims.evidenceDigest);
            const runtimeConfig = await files.file('release-runtime-custody.json', JSON.stringify({ ...config,
              dispatch: { ...settings, attempt: { ...attempt, inventoryRoot: join(snapshot.directory, 'inventory') } },
            }));
            const releaseRuntime = () => invoke([], { G5_TEST_DISPATCH_CONFIG: runtimeConfig }, 'release-stopped-claim', path.goalId, file);
            const [first, second] = await Promise.all([releaseRuntime(), releaseRuntime()]);
            assert.deepEqual(first, second);
            await rename(snapshot.directory, snapshot.directory + '-retired');
            try { assert.deepEqual(first, await releaseRuntime()); }
            finally { await rename(snapshot.directory + '-retired', snapshot.directory); }
            assert.partialDeepStrictEqual(first, { action: claims.action, evidenceDigest: claims.evidenceDigest,
              attemptId: claims.attemptId, from: 'leased', to: 'cancelled' });
            assert.deepEqual(await claimEvidence(), [{ disposition: 'cancelled', verified: true }]);
            const ready = await runCard();
            assert.partialDeepStrictEqual(ready, { status: 'signature_required', approvalId });
            const run = z.object({ card: cardSchema }).parse(ready).card;

            assert.deepEqual((await query('SELECT receipt FROM v2.stopped_claim_releases WHERE scope_id=$1', [key])).rows,
              [{ receipt: first }]);
            const conflict = await proofFile('release-stopped-conflict.json', { ...claims,
              expiresAt: new Date(Date.now() + 200_000).toISOString() });
            await assert.rejects(cli('release-stopped-claim', path.goalId, conflict), /BLOCKED release_stopped_conflict/u);
            const peerKeys = [key, nextPath.goalId];
            const phase = async (goalId: string) => (await query(`SELECT revision,scope_epoch,workflow_key,workflow_lineage,
              workflow_sequence,workflow_token,recovery_generation,sequence,workflow_phase,admission_open
              FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)`, [key, goalId])).rows[0]!;
            const makeClose = async (target: PlanPath, approval: string, planDigest: string) => {
              const row = await phase(target.goalId);
              const payload = { version: 1, action: 'close-unadmitted-goal', environmentId: config.environmentId,
                policyDigest: config.policyDigest, owner: owner.subject, path: { scope: target.scope, goalId: target.goalId },
                planId: target.planId, planDigest, approvalId: approval, scopeEpoch: Number(row.scope_epoch),
                workflowKey: row.workflow_key, lineage: row.workflow_lineage, generation: Number(row.recovery_generation),
                revision: Number(row.revision), cursor: { sequence: Number(row.workflow_sequence), token: row.workflow_token },
                reason: evidence, evidence, expiresAt: new Date(Date.now() + 180_000).toISOString() };
              const signature = sign(null, Buffer.from(canonicalize(1, payload)), files.ownerKey.privateKey).toString('base64url');
              return files.file(target.goalId + '-close-proof.json', JSON.stringify({ claims: payload, signature }));
            };
            const admitted = await makeClose(path, exported.approvalId, exported.planDigest);
            await assert.rejects(cli('close-unadmitted-goal', path.goalId, admitted), /BLOCKED close_unadmitted_ineligible/u);
            assert.partialDeepStrictEqual(await phase(path.goalId), { admission_open: true, workflow_phase: 'executing' });

            const catchUp = new AbortController();
            const makeCurrent = invokeWithSignal(AbortSignal.any([t.signal, catchUp.signal]), [], {
              G5_TEST_DISPATCH_CONFIG: peerConfig, G5_TEST_DISPATCH_FIXTURE: peerFixture,
            }, 'await-claim', nextPath.goalId, run.planDigest, String(exported.scopeEpoch), 'peer-projection-only');
            void makeCurrent.catch(() => undefined);
            try {
              await waitForCondition(AbortSignal.any([t.signal, AbortSignal.timeout(24_000)]), async () => {
                const row = await phase(nextPath.goalId);
                return row.workflow_sequence === row.sequence;
              }, 100);
            } finally {
              catchUp.abort();
              await Promise.allSettled([makeCurrent]);
            }
            const peerProof = await makeClose(nextPath, approvalId, run.planDigest);
            const closing = peer('close-unadmitted-goal', nextPath.goalId, peerProof);
            void closing.catch(() => undefined);
            const [confirmed] = await Promise.allSettled([peer('run', ...signReview(run, true))]);
            const [closed] = await Promise.allSettled([confirmed.status === 'fulfilled' ? closing : withCloseControl(() => closing)]);
            assert.notEqual(closed.status, confirmed.status, JSON.stringify({ closed, confirmed }));
            if (closed.status === 'fulfilled') {
              assert.partialDeepStrictEqual(closed.value, { status: 'cancelled' });
              assert.partialDeepStrictEqual(await phase(nextPath.goalId), { admission_open: false, workflow_phase: 'cancelled' });
            } else {
              assert.match(String(closed.reason), /BLOCKED close_unadmitted_ineligible/u);
              assert.partialDeepStrictEqual(await peer('await-claim', nextPath.goalId, run.planDigest,
                String(exported.scopeEpoch), 'peer-run-won'), { admitted: true });
              assert.partialDeepStrictEqual(await phase(nextPath.goalId), { admission_open: true, workflow_phase: 'executing' });
            }
            const peerEvents = (await query(`SELECT workflow_control->>'kind' AS kind FROM v2.outbox
              WHERE (scope_id,goal_id)=($1,$2) AND workflow_control->>'kind' IN ('cancel','finish_cancel','admitted') ORDER BY sequence`,
            peerKeys)).rows;
            assert.deepEqual(peerEvents, closed.status === 'fulfilled' ? [{ kind: 'cancel' }, { kind: 'finish_cancel' }] : [{ kind: 'admitted' }]);

            return;
          }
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
          const gate = join(tenantRoot, 'cancel-contender');
          const children = new AbortController();
          const signal = AbortSignal.any([subtest.signal, children.signal]);
          const ownerCancel = running ? invokeWithSignal(signal, ['--import', contenderPreload],
            { G5_TEST_CONTENDER_GATE: gate }, 'cancel-attempt', ...command) : undefined;
          let execution: Promise<void> | undefined;
          try {
            if (ownerCancel) {
              // Warm up the Owner CLI before the workload starts consuming its run budget.
              await waitForMarker(signal, gate + '.ready', value => value === '', ownerCancel);
              execution = assert.rejects(runEntry({ G5_TEST_RELEASE_FILE: releaseFile,
                ...(uncertain && { G5_TEST_PROBE_LOST: '1' }) }, exportedRequest, signal), blocked(reason));
              await waitForMarker(signal, releaseFile, value => value.length > 0, Promise.race([ownerCancel, execution]));
              await writeFile(gate + '.go', '', { signal });
            }
            const decision = await (ownerCancel ?? cli('cancel-attempt', ...command));
            assert.partialDeepStrictEqual(decision, { status: 'cancelled', path: exported.path, attemptId: exported.attemptId,
              leaseId: exported.leaseId, leaseEpoch: exported.leaseEpoch, sessionId: exported.sessionId,
              correlationId: command[3], claimRequestId: requestId });
            assert.deepEqual(await cli('cancel-attempt', ...command), decision);
            assert.equal((await cancelRows()).rowCount, 1);
            // Worker exit follows stop verification and durable recording of the outcome.
            await execution;
          } finally {
            children.abort();
            await Promise.allSettled([ownerCancel, execution]);
          }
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
        seedEmptyPublishLedger(attempt.ledgerPath);
        assert.equal((await query(`UPDATE v2.scheduler_claims SET expires_at=clock_timestamp()-interval '1 second'
          WHERE (scope_id,request_id)=($1,$2)`, [key, requestId])).rowCount, 1);
        await assert.rejects(awaitClaim('pilot-dispatch-reassignment'), /BLOCKED scheduler_claim/u);
        const saved = z.object({ digest, manifest: z.object({ stepCursor: z.literal('planner') }),
          projection: z.object({ resumeFrom: z.literal('claim_successor'), expectedGeneration: revision }),
        }).parse(await cli('resume-checkpoint', path.goalId));
        // This legacy fixture has an approved plan but no metered planner receipts.
        assert.deepEqual(await cli('resume-claim', ...args, saved.digest, String(saved.projection.expectedGeneration),
          'resume-legacy-claim'), { status: 'stale_checkpoint' });
        assert.deepEqual((await query('SELECT request_id,disposition FROM v2.scheduler_claims WHERE scope_id=$1', [key])).rows,
          [{ request_id: requestId, disposition: 'active' }]);
        // Exercise export and execution of a replacement already allocated by the legacy scheduler.
        latestAttempt = 'pilot-dispatch-reassignment';
        const allocated = await new Scheduler(service.broker.transactions).claim(service.context, { queues: [queue] }, latestAttempt);
        const replacement = { ...expected, requestId: latestAttempt };
        assert.deepEqual(allocated, { ...queue, path: prepared.taskPath, approvalId, requestId: latestAttempt });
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
        const afterClaim = await pilotStatus();
        assert.partialDeepStrictEqual(afterClaim.status, { goalId: goalPath.goalId, logicalRunId, legacyPilotRunId: settings.runId,
          temporalRunId: afterClaim.temporalRunId, claimRequestId: requestB.claimRequestId, attemptId: requestB.attemptId });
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
      if (qualification) return;
      const revoked = { path, revoked: prepared.builderGrants };
      assert.deepEqual(await cli('revoke', path.goalId, prepared.repositoryId), revoked);
      assert.deepEqual(await cli('revoke', path.goalId, prepared.repositoryId), revoked);
      const grantIds = prepared.builderGrants.map(grant => grant.grantId).sort();
      assert.deepEqual((await query(`SELECT kind, target_id FROM v2.denials
        WHERE scope_id=$1 AND kind='revoke_grant' AND target_id=ANY($2::text[]) ORDER BY target_id`, [key, grantIds])).rows,
      grantIds.map(target_id => ({ kind: 'revoke_grant', target_id })));
      const claimWrites = async () => (await query(`SELECT
        (SELECT count(*)::int FROM v2.scheduler_claims WHERE (scope_id,goal_id)=($1,$2)) AS claims,
        (SELECT count(*)::int FROM v2.leases WHERE (scope_id,goal_id)=($1,$2)) AS leases,
        (SELECT count(*)::int FROM v2.executions WHERE (scope_id,goal_id)=($1,$2)) AS executions`, [key, path.goalId])).rows;
      const beforeRefusal = await claimWrites();
      // A terminal Goal refuses the claim before any grant check.
      await assert.rejects(awaitClaim(latestAttempt), publication === 'lost-pull-ack' && finding !== 'A-02' || publication === 'usage-crash'
        ? /BLOCKED goal_terminal/u : /BLOCKED dispatch\/repository/u);
      assert.deepEqual(await claimWrites(), beforeRefusal);
      t.diagnostic(JSON.stringify({ sha: process.env.CANDIDATE_SHA ?? null, baseSha,
        command: 'npm run test:temporal-pilot:it', verdict: 'PASS-after',
        staleDigest: { previousDigest, rejection }, beforeOrderedAdmission: null,
        beforeClaim: { leaseGateRows: 0, leases: 0, launches: 0 }, receipt: expected }));
    } finally { if (!sourcePoolsClosed) await Promise.all([app.end(), observer.end()]); }
  }, production ? g5PilotEnvironment : undefined, policy);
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

interface CloseHistoryEvent {
  eventId?: unknown;
  timerStartedEventAttributes?: object | null;
  timerFiredEventAttributes?: object | null;
  activityTaskScheduledEventAttributes?: { activityType?: { name?: string | null } | null } | null;
  activityTaskCompletedEventAttributes?: { scheduledEventId?: unknown } | null;
  activityTaskFailedEventAttributes?: { scheduledEventId?: unknown } | null;
  activityTaskTimedOutEventAttributes?: { scheduledEventId?: unknown } | null;
  activityTaskCanceledEventAttributes?: { scheduledEventId?: unknown } | null;
}

/**
 * #509: where the Goal workflow stands on admission, read from its history.
 * settled: every activity is closed and the last closed one is a completed recoveryAdmit. No worker has anything
 * left to retry, so the next activity can only be a poll.
 * parked: settled, and the workflow has started the timer of its authorization wait.
 * retrying: an activity is open, or the last closed one failed or timed out and the workflow will run it again.
 */
export function closeAdmissionState(events: readonly CloseHistoryEvent[]) {
  const name = (event: CloseHistoryEvent | undefined) => event?.activityTaskScheduledEventAttributes?.activityType?.name;
  const scheduled = new Map(events.filter(event => event.activityTaskScheduledEventAttributes)
    .map(event => [Number(event.eventId), event]));
  const closures = events.flatMap(event => {
    const completed = event.activityTaskCompletedEventAttributes;
    const closed = completed ?? event.activityTaskFailedEventAttributes ?? event.activityTaskTimedOutEventAttributes
      ?? event.activityTaskCanceledEventAttributes;
    return closed ? [{ scheduled: Number(closed.scheduledEventId), completed: Boolean(completed) }] : [];
  });
  const open = new Set(scheduled.keys());
  for (const closure of closures) open.delete(closure.scheduled);
  const last = closures.at(-1);
  const settled = open.size === 0 && last?.completed === true && name(scheduled.get(last.scheduled)) === 'recoveryAdmit';
  const tail = events.slice(-12).map(event => {
    const kind = Object.entries(event).find(([key, value]) => key.endsWith('EventAttributes') && value != null)?.[0]
      .replace(/EventAttributes$/u, '') ?? 'event';
    return Number(event.eventId) + ':' + kind + (name(event) ? '(' + name(event) + ')' : '');
  }).join(' ');
  return { admissions: [...scheduled.values()].filter(event => name(event) === 'recoveryAdmit').length,
    settled, parked: settled && Boolean(events.at(-1)?.timerStartedEventAttributes),
    retrying: open.size > 0 || last?.completed === false, tail };
}

/**
 * #509: settles when the child process has closed. An aborted execFile rejects as soon as SIGTERM is sent, while the
 * Temporal worker still drains accepted tasks (shutdownForceTime 30 s). The force time starts when `stop` aborts,
 * which is when execFile sends SIGTERM. A child still open after it is killed.
 */
export function childClosed(child: ChildProcess, stop: AbortSignal, forceMs = 35_000): Promise<void> {
  return new Promise(resolve => {
    let force: NodeJS.Timeout | undefined;
    const arm = () => { force = setTimeout(() => child.kill('SIGKILL'), forceMs); };
    if (stop.aborted) arm();
    else stop.addEventListener('abort', arm, { once: true });
    child.once('close', () => {
      stop.removeEventListener('abort', arm);
      clearTimeout(force);
      resolve();
    });
  });
}

/**
 * #509: one admission wait, and how many the close test allows. An activity left open by a stopped worker closes
 * within scheduleToCloseTimeout (45 s). The workflow then retries it after at most transitionRetry.maxDelayMs (4 s),
 * and that attempt ends within startToCloseTimeout (10 s). 59 s fits in the two waits after the first.
 */
export const closeAdmissionWaitMs = 32_000;
export const closeAdmissionWaits = 3;
export class CloseAdmissionTimeout extends Error {
  constructor(cause: unknown) { super(`#509 admission was not ready after ${closeAdmissionWaitMs} ms`, { cause }); }
}

export async function waitForCloseRecoveryAdmission(signal: AbortSignal, startPolling: (signal: AbortSignal) => Promise<unknown>,
  admissionReady: () => Promise<boolean>) {
  const pollAbort = new AbortController();
  const polling = startPolling(AbortSignal.any([signal, pollAbort.signal]));
  void polling.catch(() => undefined);
  const bound = AbortSignal.timeout(closeAdmissionWaitMs);
  try {
    await waitForCondition(AbortSignal.any([signal, bound]), admissionReady, 100,
      polling.then(() => assert.fail('await-claim exited before recoveryAdmit')));
  } catch (error) {
    // Only the bound itself is a timeout. A caller abort or an early child exit keeps its own error.
    if (!bound.aborted || signal.aborted || error instanceof assert.AssertionError) throw error;
    throw new CloseAdmissionTimeout(error);
  } finally {
    pollAbort.abort();
    await Promise.allSettled([polling]);
  }
}

async function waitForCondition(signal: AbortSignal, check: () => Promise<boolean>, interval: number, earlyExit?: Promise<never>) {
  const polling = new AbortController();
  const pollSignal = AbortSignal.any([polling.signal, signal]);
  const observe = async () => {
    pollSignal.throwIfAborted();
    while (!await check()) await delay(interval, undefined, { signal: pollSignal });
    pollSignal.throwIfAborted();
  };
  try {
    if (earlyExit) await Promise.race([observe(), earlyExit]);
    else await observe();
  } finally {
    polling.abort();
  }
}

export async function g5BudgetContinuityCase(t: TestContext, testCase: 'C07' | 'C21') {
  const { withPilotTopology } = await import('./temporal-topology.ts');
  const { readPilotSecret } = await import('../../tools/g5-pilot.ts');
  const { fixtureBroker, resolveFixtureIdentity, seedFixtureIdentity } = await import('./pg-fixture.ts');
  const { authenticate, gogo, productB } = await import('../contracts/fixtures.ts');
  const { genesis } = await import('../../src/persistence/journal.ts');
  const { apiReserveMicros, reserveG3, BenchmarkLedger } = await import('../../src/persistence/benchmark.ts');
  const { canonicalize } = await import('../../src/contracts/digests.ts');
  const { appendUsage } = await import('../../src/persistence/usage.ts');
  const { composePilotPlanning } = await import('../../src/entry/g5-pilot-planning.ts');
  const { ToolManifestSchema } = await import('../../src/contracts/expansion.ts');
  const { grant } = await import('../contracts/fixtures.ts');
  const { pilotBudgetDigest } = await import('../../src/reasoning/routes.ts');
  return withPilotTopology(t, async ({ files, temporal, admin }) => {
    await files.run('commission', temporal);
    const pool = postgresPool((await readPilotSecret(files.config.database.app)).toString().trim(), 2);
    try {
      if (testCase === 'C21') {
        await withConnection(pool, async sql => {
          const { rows: [privileges] } = await sql.query(`SELECT
            has_function_privilege(current_user, 'v2.g3_budget_usage(text,text,text)', 'EXECUTE') AS usage,
            has_function_privilege(current_user, 'v2.has_g3_budget_history(text,text)', 'EXECUTE') AS history`);
          assert.deepEqual(privileges, { usage: false, history: false });
        });
      }
      const query = (statement: string, args: unknown[] = []) => withConnection(admin, sql => sql.query(statement, args));
      const dbTime = async () => z.date().parse((await query('SELECT clock_timestamp() AS now')).rows[0]?.now).getTime();
      const config = { ...files.config, temporal };
      const { environmentId } = config;
      const accountId = 'shared-account';
      const costCenterId = 'pilot';
      const account = { accountId, costCenterId, accountMaxCalls: 20,
        accountCapMicros: testCase === 'C07' ? 1_000_000 : 675_984 };
      const pathFor = (scope: PlanPath['scope'], runId: string) => pilotPlanPath({ scope }, runId);
      const branchA = pathFor(gogo, 'pilot-budget-a');
      const branchB = pathFor(productB, 'pilot-budget-b');
      const sameScopeB = pathFor(gogo, 'pilot-budget-b');
      const provisionWindow = async (path: PlanPath, runId: string, approved: unknown) => {
        const name = canonicalDigest({ path, approved });
        const launchConfig = await files.file(name + '-config.json', JSON.stringify({
          ...config, scope: path.scope, dispatch: { ...config.dispatch, runId },
        }));
        const input = await files.file(name + '-window.json', JSON.stringify(approved));
        const { stdout } = await exec(process.execPath, ['--import', 'tsx', 'test/integration/g5-pilot-cli.ts',
          files.testPinPath, 'provision-planning-window', launchConfig, input], { signal: t.signal });
        return z.object({ window: id }).parse(JSON.parse(stdout)).window;
      };
      const contexts = [authenticate('owner'), authenticate('b')];
      for (const context of contexts) {
        const scope = context.principal.scope;
        assert.ok(scope.kind === 'organization' && 'productId' in scope);
        for (const [workspace, product] of [['', ''], [scope.workspaceId, ''], [scope.workspaceId, scope.productId]]) {
          await query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING',
            [scope.kind, scope.organizationId, workspace, product]);
        }
        const { subject } = context.principal;
        await query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
          VALUES ($1,$2,$3,'owner',$4,ARRAY['command']::v2.id[],ARRAY['command','finance','read','dispatch'])`,
        [scopeKey(scope), subject.principalId, subject.actorId, context.scopeEpoch]);
        await withConnection(admin, sql => seedFixtureIdentity(sql, context));
      }
      const [callerA, callerB] = await Promise.all(contexts.map(context => resolveFixtureIdentity(pool, context)));
      assert.ok(callerA && callerB);
      const broker = fixtureBroker(pool, { head: () => Promise.resolve(genesis) });
      const seedRun = async (path: PlanPath, runId: string, context: typeof callerA) => {
        const { subject } = context.principal;
        const scope = scopeKey(path.scope);
        const workflow = workflowKey(environmentId, { scope: path.scope, goalId: path.goalId });
        const create = 'create-' + path.goalId;
        await query('INSERT INTO v2.goals VALUES ($1,$2,$3,$4,$5)',
          [scope, path.goalId, subject.principalId, subject.actorId, { environmentId, owner: subject, path }]);
        await query(`INSERT INTO v2.goal_heads (scope_id,goal_id,scope_epoch,workflow_key) VALUES ($1,$2,$3,$4)`,
          [scope, path.goalId, context.scopeEpoch, workflow]);
        await query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
          [scope, path.goalId, create, subject.actorId, subject.principalId, hash, { sequence: 1 }]);
        await query('INSERT INTO v2.request_bindings VALUES ($1,$2,$3,$4,$5,$6)',
          [environmentId, scope, 'g5-pilot', runId, path.goalId, create]);
        return opaqueWorkflowId(workflow);
      };
      const logicalRunId = await seedRun(branchA, 'pilot-budget-a', callerA);
      const logicalRunB = await seedRun(branchB, 'pilot-budget-b', callerB);
      await seedRun(sameScopeB, 'pilot-budget-b', callerA);
      const invocation = (path: PlanPath, invocationId: string) => ({
        version: 1, invocationId, scope: path.scope, costCenterId, brainId: null,
        work: { kind: 'planning', planningWorkId: path.planId, goalId: path.goalId }, issueId: '380',
        agentRole: 'benchmark-judge', phase: 'evaluate', traceId: invocationId, correlationId: invocationId,
        requested: { provider: 'openrouter', model: 'fixture/judge', family: 'fixture' },
        route: 'api', billingAccountId: accountId, reservedAt: new Date().toISOString(),
      } as const);
      const ledger = (window: string, context = callerA) => new BenchmarkLedger(broker, context, window);
      const booked = (window: string, call: ReturnType<typeof invocation>) => ledger(window).reserve(call);
      const stamp = (time: number) => new Date(time).toISOString();
      const terms = (start: number, end: number) => ({
        startsAt: stamp(start), endsAt: stamp(end), maxCalls: 7, openRouterCapMicros: 675_984,
        openRouterSecretRef: '/fixtures/openrouter', claudeSecretRef: '/fixtures/claude',
      });
      const settle = (call: import('../../src/contracts/usage.ts').UsageInvocation, amount?: string) => {
        const raw = [{ source: 'unavailable' as const, reason: 'not_reported' as const }];
        const unit = { status: 'unknown', reason: 'not_reported' } as const;
        return {

          version: 1, kind: 'settlement', invocation: call, recordId: call.invocationId + '-settled',
          recordedAt: stamp(Date.now()), outcome: 'succeeded', served: null,
          providerRequestId: amount === undefined ? null : call.invocationId + '-receipt',
          raw, units: { inputTokens: unit, outputTokens: unit, cacheReadTokens: unit, cacheWriteTokens: unit,
            reasoningTokens: unit, cliMilliseconds: unit, inputAccounting: 'unknown', outputAccounting: 'unknown' },
          cost: amount === undefined ? { kind: 'cli_without_bill' }
            : { kind: 'provider_billed', amount, currency: 'USD', sourceId: 'provider', sourceVersion: 'v1', billingPeriod: 'fixture' },
        } satisfies import('../../src/contracts/usage.ts').UsageSettlement;
      };
      const settleCall = (call: import('../../src/contracts/usage.ts').UsageInvocation, amount?: string) =>
        ledger('unused').settle(settle(call, amount));
      const key = scopeKey(branchA.scope);
      const history = async (window: string) => {
        const keys = [key, window];
        return {
          window: (await query('SELECT * FROM v2.reasoning_windows WHERE (scope_id,window_id)=($1,$2)', keys)).rows,
          calls: (await query(`SELECT r.*,u.body FROM v2.g3_reservations r JOIN v2.usage_reservations u USING(scope_id,invocation_id)
            WHERE (r.scope_id,r.window_id)=($1,$2) ORDER BY invocation_id`, keys)).rows,
          ledger: (await query(`SELECT l.* FROM v2.g3_reservations r JOIN v2.usage_ledger l USING(scope_id,invocation_id)
            WHERE (r.scope_id,r.window_id)=($1,$2) ORDER BY invocation_id,record_id`, keys)).rows,
          manifests: (await query(`SELECT * FROM v2.tool_manifests WHERE scope_id=$1 AND body->>'budgetScopeId'=$2 ORDER BY manifest_id`,
            keys)).rows,
          approvals: (await query('SELECT * FROM v2.approvals WHERE (scope_id,goal_id)=($1,$2) ORDER BY decision_sequence',
            [key, branchA.goalId])).rows,
          audit: (await query('SELECT * FROM v2.audit WHERE (scope_id,goal_id)=($1,$2) ORDER BY sequence',
            [key, branchA.goalId])).rows,
        };
      };
      const { goalId, planId } = branchA;
      const subject = callerA.principal.subject;
      const decision = 'approval-fixture';
      const approvedDigest = (windowId: string, approved: ReturnType<typeof terms>) => pilotBudgetDigest({
        window_id: windowId, starts_at: new Date(approved.startsAt), ends_at: new Date(approved.endsAt),
        max_calls: approved.maxCalls, openrouter_cap_micros: approved.openRouterCapMicros, lane: 'g3',
      }, accountId, costCenterId);
      const seedDecision = (budgetLimitRef: string) => withConnection(admin, client => transaction(client, async sql => {
        const sample = planAuthority().plan;
        const tasks = sample.tasks.map(task => ({ ...task, path: { ...branchA, taskId: task.path.taskId } }));
        const plan = PlanVersionSchema.parse({ ...sample, path: branchA, requestedBy: subject, revision: 2, tasks,
          budgetPolicyDigest: budgetLimitRef, planning: planningMetadata({ requestedBy: subject, tasks, evidence: sample.evidence }),
          pinnedModels: [model, { provider: 'claude', family: 'claude', model: 'claude-fable-5-2' }] });
        const approvedPlanDigest = planDigest(plan);
        await sql.query('INSERT INTO v2.plan_versions VALUES ($1,$2,$3,2,$4,$5,$6)',
          [key, goalId, planId, approvedPlanDigest, plan, planBytes(plan)]);
        await sql.query('UPDATE v2.goal_heads SET plan_id=$3 WHERE (scope_id,goal_id)=($1,$2)', [key, goalId, planId]);
        await sql.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
          [key, goalId, decision, subject.actorId, subject.principalId, hash, {}]);
        await sql.query('INSERT INTO v2.outbox(scope_id,goal_id,sequence,command_id,event_id,body) VALUES ($1,$2,2,$3,$3,$4)',
          [key, goalId, decision, { path: branchA, eventId: decision, commandId: decision, sequence: 2 }]);
        await sql.query(`INSERT INTO v2.approvals VALUES ($1,$2,$3,NULL,$4,$4,$4,$5,2,$6)`, [key, goalId, planId, decision, approvedPlanDigest,
          { path: branchA, approvalId: decision, commandId: decision, planDigest: approvedPlanDigest, decision: 'approve' }]);
        await sql.query(`INSERT INTO v2.audit(scope_id,goal_id,sequence,command_id,actor_id,principal_id,purpose,correlation_id,event_kind,reference_digest)
          VALUES ($1,$2,2,$3,$4,$5,'owner-review',$3,'approval',$6)`, [key, goalId, decision, subject.actorId, subject.principalId, approvedPlanDigest]);
        return approvedPlanDigest;
      }));
      const now = await dbTime();
      if (testCase === 'C21') {
        const approved = { ...terms(now - 5_000, now + 90_000), authority: account };
        await query(`INSERT INTO v2.reasoning_windows
          (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
          VALUES ($1,'g2-overlap',$2,$3,1,0,'g2')`, [key, approved.startsAt, approved.endsAt]);
        const root = await provisionWindow(branchA, 'pilot-budget-a', approved);
        const initial = invocation(branchA, 'initial-a');
        assert.equal(await booked(root, initial), true);
        await settleCall(initial, '0.175984');
        await seedDecision(approvedDigest(root, approved));
        const baseline = await history(root);
        assert.equal(await booked(root, invocation(sameScopeB, 'wrong-window')), false);
        await assert.rejects(provisionWindow(sameScopeB, 'pilot-budget-b', approved), /planning_window_conflict/u);
        assert.deepEqual(await history(root), baseline);
        const other = await provisionWindow(branchB, 'pilot-budget-b', approved);
        assert.equal(await ledger(root, callerB).reserve(invocation(branchB, 'wrong-scope-window')), false);
        await provisionWindow(sameScopeB, 'pilot-budget-b',
          { ...terms(now + 90_000, now + 180_000), authority: account });
        // Each request sees one unit of account capacity after the first winner.
        const pending = invocation(branchB, 'pending-b');
        assert.equal(await ledger(other, callerB).reserve(pending), true);
        assert.deepEqual(await history(root), baseline);
        const results = await Promise.all([
          booked(root, invocation(branchA, 'race-a')),
          ledger(other, callerB).reserve(invocation(branchB, 'race-b')),
        ]);
        assert.equal(results.filter(Boolean).length, 1);
        const after = await history(root);
        const originalCalls = baseline.calls.map(row => row.invocation_id);
        assert.deepEqual(after.calls.filter(row => originalCalls.includes(row.invocation_id)), baseline.calls);
        assert.deepEqual(after.ledger.filter(row => originalCalls.includes(row.invocation_id)), baseline.ledger);
        assert.deepEqual([after.manifests, after.approvals, after.audit], [baseline.manifests, baseline.approvals, baseline.audit]);
        return;
      }

      const earlyAccount = { ...account, accountId: 'two-hour-account' };
      const twoHour = { ...terms(now - 10 * 60_000, now + 110 * 60_000), maxCalls: 1, authority: earlyAccount };
      const earlyRoot = await provisionWindow(branchB, 'pilot-budget-b', twoHour);
      const earlyCall = { ...invocation(branchB, 'two-hour-call'), billingAccountId: earlyAccount.accountId };
      assert.equal(await ledger(earlyRoot, callerB).reserve(earlyCall), true);
      assert.equal(await ledger(earlyRoot, callerB).reserve({ ...earlyCall, invocationId: 'two-hour-exhausted' }), false);
      const earlyRef = pilotBudgetDigest({
        window_id: earlyRoot, starts_at: new Date(twoHour.startsAt), ends_at: new Date(twoHour.endsAt),
        max_calls: twoHour.maxCalls, openrouter_cap_micros: twoHour.openRouterCapMicros, lane: 'g3',
      }, earlyAccount.accountId, costCenterId);
      const signIncrement = (claims: unknown) => ({
        claims,
        signature: sign(null, Buffer.from(canonicalize(1, { command: 'IncreaseBudgetLimit', claims })),
          files.ownerKey.privateKey).toString('base64url'),
      });
      const earlyIncrease = signIncrement({
        version: 1, environmentId, scopeId: scopeKey(branchB.scope), logicalRunId: logicalRunB,
        lane: 'g3', accountId: earlyAccount.accountId, budgetLimitRef: earlyRef, predecessorWindowId: earlyRoot,
        addCalls: 1, addMicros: 0, nonce: 'early-increment', notBefore: stamp(now - 1000), expiresAt: stamp(now + 180_000),
      });
      await assert.rejects(provisionWindow(branchB, 'pilot-budget-b', {
        ...terms(now + 110 * 60_000, now + 120 * 60_000), maxCalls: 2,
        authority: { ...earlyAccount, budgetLimitRef: earlyRef, predecessorWindowId: earlyRoot, increase: earlyIncrease },
      }), /planning_window_predecessor_active/u);

      const cutover = await dbTime() + 20_000;
      const approved = { ...terms(now - 600_000, cutover), authority: account };
      const root = 'g5-pilot';
      const synthesis = { ...invocation(branchA, 'settled-api'), phase: 'plan', agentRole: 'synthesis',
        requested: { provider: ROUTES.synthesis.provider, model: ROUTES.synthesis.model, family: ROUTES.synthesis.family } } as const;
      const reserve = (window: string, call: import('../../src/contracts/usage.ts').UsageInvocation, ceiling: number) =>
        broker.run(callerA, { purpose: 'command', action: 'read' }, sql => reserveG3(sql, window, call, ceiling));
      // Replay the deployed RUN 1 layout and its first historical reservation.
      const ceiling = apiReserveMicros(synthesis) ?? assert.fail('missing ceiling');
      await withConnection(admin, client => transaction(client, async sql => {
        await sql.query(`INSERT INTO v2.reasoning_windows
          (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane,calls,reserved_micros)
          VALUES ($1,$2,$3,$4,$5,$6,'g3',1,$7)`,
        [key, root, approved.startsAt, approved.endsAt, approved.maxCalls, approved.openRouterCapMicros, ceiling]);
        for (const provider of ['openrouter', 'claude'] as const) {
          const { manifestId, manifestVersion, argumentSchemaVersion, capabilityId, destination } = launcherTool(provider);
          const manifest = ToolManifestSchema.parse({
            version: 1, manifestId, manifestVersion, argumentSchemaVersion, destination,
            secretRef: provider === 'openrouter' ? approved.openRouterSecretRef : approved.claudeSecretRef,
            workspace: branchA.scope, enabled: true, approvalClass: 'read_only', rateScopeId: root, budgetScopeId: root,
            capability: { version: 1, capabilityId, purpose: 'reason', action: 'read', exportAllowed: true,
              resource: { kind: 'tool', scope: branchA.scope, resourceId: manifestId } },
          });
          await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5)',
            [key, manifestId, manifestVersion, canonicalDigest(manifest), manifest]);
          await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true)', [key, manifestId, manifestVersion]);
        }
        await appendUsage(sql, { version: 1, kind: 'reservation', invocation: synthesis,
          recordId: 'original-reservation', recordedAt: synthesis.reservedAt });
        await sql.query('INSERT INTO v2.g3_reservations VALUES ($1,$2,$3,$4)', [key, synthesis.invocationId, root, ceiling]);
      }));
      await settleCall(synthesis, '0.175984');
      for (const slot of ['ba', 'architecture', 'qa', 'security']) {
        const critic = { ...invocation(branchA, 'critical-' + slot), phase: 'critique', route: 'claude_cli',
          agentRole: 'challenger', requested: { provider: 'claude', model: 'fixture/critic', family: 'fixture' } } as const;
        assert.equal(await reserve(root, critic, 0), true);
        await settleCall(critic);
      }
      const unknown = invocation(branchA, 'unknown-api');
      assert.equal(await booked(root, unknown), true);
      const budgetLimitRef = approvedDigest(root, approved);
      const approvedPlanDigest = await seedDecision(budgetLimitRef);
      const renewal = 'committed-renewal-fixture';
      await withConnection(admin, client => transaction(client, async sql => {
        await sql.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
          [key, goalId, renewal, subject.actorId, subject.principalId, hash, {}]);
        const claims = RenewRunAuthorizationSchema.parse({
          version: 1, environmentId, scopeId: key, logicalRunId, requestRevision: 1, planDigest: approvedPlanDigest, approvalId: decision,
          predecessorGrantRef: { grantId: 'predecessor', revision: 1, revokeEpoch: 0 },
          successorGrantRef: { grantId: 'successor', revision: 1, revokeEpoch: 0 },
          grantee: subject, capabilityDigest: hash, allowedActionsDigest: hash, resourceDigest: hash, policyVersion: 'fixture',
          scopeEpoch: callerA.scopeEpoch, denyWatermark: 0, budgetLimitRef, notBefore: stamp(now - 1000),
          expiresAt: stamp(now + 180_000), nonce: 'renewal-nonce', commandId: renewal, expectedGeneration: 0,
        });
        const proof = { claims, signature: sign(null, runRenewalBytes(claims), files.ownerKey.privateKey).toString('base64url') };
        for (const grantRef of [claims.predecessorGrantRef, claims.successorGrantRef]) {
          await sql.query('INSERT INTO v2.grant_epochs VALUES ($1,$2,1,0,$3)', [key, grantRef.grantId, claims.policyVersion]);
          await sql.query(`INSERT INTO v2.grants (scope_id,grant_id,revision,revoke_epoch,policy_version,grantor_scope,grantor_actor,
            grantor_principal,grantee_scope,grantee_actor,grantee_principal,capability_id,resource_kind,resource_id,action,purpose,
            export_allowed,delegation_allowed,issued_at,expires_at,body)
            VALUES ($1,$2,1,0,$3,$1,$4,$5,$1,$4,$5,'fixture','agent','fixture','use','execution',false,false,$6,$7,$8)`,
          [key, grantRef.grantId, claims.policyVersion, subject.actorId, subject.principalId, claims.notBefore, claims.expiresAt, {}]);
        }
        await sql.query(`INSERT INTO v2.run_renewals VALUES
          ($1,$2,$3,$4,$5,$6,$7,'predecessor',1,0,'successor',1,0,$4,$8)`,
        [environmentId, key, goalId, approvedPlanDigest, decision, renewal, claims.nonce, proof]);
      }));
      const grants = (resource: 'tool' | 'brain' | 'agent', resourceId: string, purpose: string, action: string) => {
        const fixtureGrant = grant(subject, {
          version: 1, capabilityId: resourceId, resource: { kind: resource, scope: branchA.scope, resourceId },
          purpose, action, exportAllowed: true,
        }, resourceId + '-' + action);
        assert.equal(fixtureGrant.kind, 'direct');
        return fixtureGrant;
      };
      const reader = composePilotPlanning({
        scope: branchA.scope, environmentId, plan: branchA,
        brief: { runId: 'pilot-budget-a', content: 'pilot-budget-a\n', file: 'g5-proof.txt',
          baseSha: 'a'.repeat(40), repositoryId: 'fixture', createdAt: stamp(now), expiresAt: stamp(now + 60_000), owner: subject },
        builderGrants: [grants('agent', 'builder', 'execution', 'use')],
        plannerGrants: {
          'effect.preplan_read': grants('tool', 'reasoning-launcher-openrouter', 'reason', 'read'),
          'evidence.read': grants('brain', 'g5-pilot-planning', 'reason', 'read'),
          'evidence.export': grants('brain', 'g5-pilot-planning', 'verify', 'export'),
        },
        briefCurrent: () => Promise.resolve(true), approvalCurrent: () => Promise.resolve(true),
        grant: () => assert.fail('historical read needs no grant resolution'),
        principal: () => ({ broker, gate: {} as ReturnType<PilotPlanningHost['principal']>['gate'] }),
      }, {
        artifactPool: pool, encryption: new ArtifactEncryption(() => assert.fail('historical read needs no artifact')),
        keyId: 'pilot-key', billingAccountId: accountId, costCenterId, skillDigest: hash,
        enabled: () => Promise.resolve(true), effectiveConfig: selected => Promise.resolve({ selected }),
      }, () => assert.fail('historical read needs no provider'));
      const readHistory = () => reader.authority.resolveRenewalDigests!(callerA, branchA);
      const before = await readHistory();
      assert.equal(before.budgetPolicyDigest, budgetLimitRef);
      const baseline = await history(root);
      assert.equal(baseline.manifests.length, 2);
      assert.ok(baseline.manifests.every(row => row.manifest_version === 'launcher-v1'));
      assert.equal(baseline.ledger.filter(row => row.kind === 'settlement').length, 5);
      const next = { ...terms(cutover, cutover + 60_000),
        authority: { ...account, budgetLimitRef, predecessorWindowId: root } };
      const increment = {
        version: 1, environmentId, scopeId: key, logicalRunId, lane: 'g3', accountId,
        budgetLimitRef, predecessorWindowId: root, addCalls: 1, addMicros: 0,
        nonce: 'increment-nonce', notBefore: stamp(now - 1000), expiresAt: stamp(now + 180_000),
      };
      const signed = signIncrement(increment);
      await assert.rejects(provisionWindow(branchA, 'pilot-budget-a',
        { ...next, authority: { ...next.authority, increase: signed } }), /planning_window_predecessor_active/u);
      await delay(Math.max(0, cutover - await dbTime()) + 50, undefined, { signal: t.signal });
      await assert.rejects(provisionWindow(branchA, 'pilot-budget-a', terms(cutover, cutover + 60_000)),
        /planning_window_cap/u);
      await assert.rejects(provisionWindow(branchA, 'pilot-budget-a', { ...next, authority: {
        ...next.authority, increase: { ...signed, claims: { ...increment, addCalls: 2 } },
      } }), /planning_increment_signature/u);
      const authorized = { ...next, authority: { ...next.authority, increase: signed } };
      const provisionNext = () => provisionWindow(branchA, 'pilot-budget-a', authorized);
      const successors = await Promise.all([provisionNext(), provisionNext()]);
      const successor = successors[0];
      assert.ok(successor);
      assert.deepEqual(successors, [successor, successor]);
      assert.notEqual(successor, root);
      await assert.rejects(provisionWindow(branchA, 'pilot-budget-a', { ...authorized, maxCalls: 2 }), /planning_window_conflict/u);
      await assert.rejects(provisionWindow(branchA, 'pilot-budget-a',
        { ...next, authority: { ...next.authority, budgetLimitRef: 'b'.repeat(64) } }), /planning_window_cap/u);
      await assert.rejects(provisionWindow(branchB, 'pilot-budget-b', next), /planning_window_predecessor/u);
      await assert.rejects(reserve(successor, { ...synthesis, invocationId: 'over-residual' }, apiReserveMicros(synthesis)!),
        /g3_window_exhausted/u);
      assert.equal(await booked(successor, invocation(branchA, 'last-residual')), true);
      assert.equal(await reserve(successor, { ...invocation(branchA, 'signed-extra-call'), route: 'claude_cli' }, 0), true);
      await assert.rejects(reserve(successor, { ...invocation(branchA, 'extra-call'), route: 'claude_cli' }, 0), /g3_window_exhausted/u);
      assert.equal(await provisionNext(), successor);
      assert.deepEqual(await history(root), baseline);
      assert.deepEqual(await readHistory(), before);
      const late = settle(unknown, '0.000050');
      await ledger('unused').settle(late);
      await ledger('unused').settle(late);
      const reconciled = await history(root);
      assert.deepEqual({ ...reconciled, ledger: reconciled.ledger.filter(row => row.record_id !== 'unknown-api-settled') }, baseline);
      assert.equal(reconciled.ledger.length, baseline.ledger.length + 1);
    } finally {
      await pool.end();
    }
  });
}

export function g5PilotTelegramBindingCase(t: TestContext, conflict: 'run' | 'topic') {
  return g5PilotDispatchCase(t, false, false, undefined, undefined, false, false, undefined, false,
    undefined, undefined, undefined, undefined, undefined, conflict);
}

export function g5PilotTelegramFeedbackCase(t: TestContext, feedback: FeedbackCase) {
  return g5PilotDispatchCase(t, false, false, undefined, undefined, false, false, undefined, false,
    undefined, undefined, undefined, undefined, undefined, undefined, feedback);
}
