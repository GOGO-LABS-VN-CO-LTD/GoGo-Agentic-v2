import { readdir, readFile } from 'node:fs/promises';
import { InventoryRecordSchema } from '../../src/execution/internal/inventory.ts';
import type { ExecutionRequest } from '../../src/contracts/execution.ts';
import type { ReplanDecision } from '../../src/contracts/domain.ts';
import type { ReplanEvidence } from '../../src/contracts/replan.ts';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { execFileSync, fork, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import type { TestContext } from 'node:test';
import { canonicalDigest, planBytes, planDigest } from '../../src/contracts/digests.ts';
import { sandboxPublishArguments } from '../../src/contracts/execution.ts';
import { AgentExecutionSchema, ApprovalSchema, EventSchema, LeaseSchema } from '../../src/contracts/domain.ts';
import { transitionExecution } from '../../src/contracts/transitions.ts';
import { builderUsageResource, configureExecution, createExecutionBinding } from '../../src/execution/adapter.ts';
import type { ExecutionDeployment } from '../../src/execution/adapter.ts';
import { submitExecution } from '../../src/execution/index.ts';
import { ProcessLifecycle } from '../../src/execution/internal/process-lifecycle.ts';
import type { Pull } from '../../src/execution/internal/publisher.ts';
import { createLinkedWorktree, workspaceEntry } from '../../src/execution/internal/worktrees.ts';
import { WorkspaceLeaseCoordinator } from '../../src/execution/internal/workspace-leases.ts';
import { ExecutionInventory } from '../../src/execution/internal/inventory.ts';
import { InventoryStopAuthority } from '../../src/execution/internal/saved-work.ts';
import { DockerLauncher } from '../../src/launcher/docker.ts';
import { ProviderSlots } from '../../src/launcher/slots.ts';
import { Commands, workflowKey } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { g5WorkerSpkiDigest, requireG5WorkerKeyPin } from '../../src/persistence/g5-owner-key.ts';
import { requireReplanReconciliation } from '../../src/persistence/replan.ts';
import { FileDenialJournal, genesis } from '../../src/persistence/journal.ts';
import { PolicyGate, PolicyProofDenied, PrincipalBroker } from '../../src/persistence/policy.ts';
import { ConnectionBroker, migrate, migrationsFrom, postgresPool, scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { Scheduler } from '../../src/scheduler/claim.ts';
import { authenticate, gogo, grant, grantAuthority, grantRef, hash, model, organization, owner, ownerGrant, planAuthority, productB, run as fixtureRun, start, task, worker, workspace } from '../contracts/fixtures.ts';
import { bootId, daemon, image, limits } from '../execution/fake-daemon.ts';
import { executionRequest } from '../execution/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { fixtureReview, seedPlanCritique } from '../fixtures/critique.ts';
import { LegacyCommandsFixture } from '../fixtures/legacy-ingress.ts';
import { restoreEmptyFixture } from './brain-inventory-fixture.ts';
import { seedPublishVerification } from './fixtures/g5-publish-verification.ts';
import { applyHistoricalMigrations, bootstrap, fixtureDeployment, provision, resolveFixtureIdentity, seedFixtureIdentity, startPostgres, storeGrant } from './pg-fixture.ts';
import { assertVerifyBlocksScheduler, blockedSessions, recordCompletedTask, verifyWithLag } from './scheduler-claim.ts';
import { attemptIds, readReceipt, reconcileAttempt } from '../../tools/g5-pilot-attempt.ts';
import { fields } from './temporal-fixture.ts';
import { pilotPlanPath, pilotTarget } from '../../tools/g5-pilot-dispatch.ts';
import { g5CliReadback, prepareG5CliCustody } from './fixtures/g5-entry-readback.ts';
import { fixtureBasic, fixtureInstallation, fixtureToken } from './fixtures/g5-token.ts';
import type { G5EntryInput } from './fixtures/g5-entry-worker.ts';

const claimUpgradeDispositions = {
  leased_claim_upgrade: 'leased', cancelled_claim_upgrade: 'cancelled', released_claim_upgrade: 'released',
} as const;
const claimUpgradeVariants = Object.keys(claimUpgradeDispositions) as (keyof typeof claimUpgradeDispositions)[];

const schedulerGateVariants = ['verify_before_lease', 'verify_before_launch', 'verify_before_publish',
  'dependency_before_lease', 'verify_at_lease_transaction', 'verify_at_release', 'completed_before_lease',
  'usage_before_publish', 'usage_before_release', 'abandoned_before_lease', 'dependency_after_reassignment',
  'completion_dependency', 'completion_readback_upgrade', 'completion_cancelled', 'completion_released', 'completion_superseded',
  'legacy_claim_upgrade', 'abandoned_claim_upgrade', 'concurrent_claim_submissions', 'stop_authority_mismatch',
  'successor_approval_before_lease', 'lease_before_material_replan', ...claimUpgradeVariants] as const;

export async function assertG5CancellationStop(inventory: string, request: ExecutionRequest, uncertain: boolean) {
  const files = (await readdir(inventory)).filter(file => file.endsWith('.json'));
  assert.equal(files.length, 1);
  const record = InventoryRecordSchema.parse(JSON.parse(await readFile(join(inventory, files[0]!), 'utf8')));
  assert.equal(record.attemptId, request.attemptId);
  assert.equal(record.sessionId, request.sessionId);
  assert.deepEqual(record.path, request.path);
  assert.ok(record.identity);
  if (uncertain) {
    assert.equal(record.phase, 'quarantined');
    assert.partialDeepStrictEqual(record.stop, { outcome: 'stop_unconfirmed', identity: record.identity });
  } else {
    assert.equal(record.phase, 'released');
    assert.partialDeepStrictEqual(record.stop, { outcome: 'verified_stopped', identity: record.identity,
      observation: { hostProcesses: 0, exited: true, removed: true } });
  }
}

export const g5EntryVariants = ['host_preload', 'host_preload_unsafe_diff', 'host_preload_probe_lost', 'host_preload_descendant', 'publish', 'revoked', 'unsafe_diff', 'unconfirmed_stop', 'credential_cleanup',
  'provider_busy', 'moved_head', 'interrupted_cleanup', 'revoked_at_claim', 'expired_publish', 'interrupted_claim',
  'bad_mount', 'bad_identity', 'expired_before_push', 'expired_before_pull', 'interrupted_claim_successor', 'prepared_only',
  ...schedulerGateVariants] as const;
const entryFaults = {
  inventory: { code: 'G5_UNCLASSIFIED', at: 'inventory.write' },
  busy: { code: 'G5_SLOT_BUSY', at: 'slots.claim' },
  cantopen: { code: 'G5_SLOT_CANTOPEN', at: 'slots.claim' },
  snapshot: { code: 'G5_SLOT_BUSY', at: 'slots.claim' },
  lookalike: { code: 'G5_UNCLASSIFIED', at: 'slots.claim' },
  unstarted: { code: 'G5_SLOT_BUSY', at: 'slots.recordUnstarted' },
  launch: { code: 'G5_UNCLASSIFIED', at: 'launch.start' },
} as const;
type EntryFault = keyof typeof entryFaults;
const p08ReadbackVariants = ['p08_lost_pull_ack', 'p08_wrong_readback'] as const;
export type G5EntryVariant = typeof g5EntryVariants[number] | 'host_preload_diagnostics' | typeof p08ReadbackVariants[number];

export function assertMigrationUpgrade(before: readonly Record<string, unknown>[], upgraded: readonly Record<string, unknown>[],
  expected: readonly string[]) {
  assert.deepEqual(upgraded.slice(0, before.length), before);
  assert.deepEqual(upgraded.slice(before.length).map(row => row.name), expected);
}

export function g5EntryMigrationCut(variant: G5EntryVariant) {
  if (['publish', 'interrupted_cleanup', 'expired_publish'].includes(variant)) return '0069_scheduler_claim_successions.sql';
  if (variant === 'completion_readback_upgrade') return '0059_scheduler_claim_completion.sql';
  if (variant === 'legacy_claim_upgrade') return '0054_g5_worker_key_pin.sql';
  if (variant === 'abandoned_claim_upgrade' || Object.hasOwn(claimUpgradeDispositions, variant)) {
    return '0057_scheduler_claim_lifecycle.sql';
  }
}

export async function g5EntryDiagnosticCase(t: TestContext) {
  const pg = await startPostgres();
  const templateUri = new URL(pg.getConnectionUri());
  const controlUri = new URL(templateUri);
  controlUri.pathname = '/postgres';
  const databases = postgresPool(controlUri.href, 1);
  t.after(async () => {
    try { await databases.end(); }
    finally { await pg.stop(); }
  });
  const template = postgresPool(templateUri.href, 1);
  const password = randomBytes(24).toString('hex');
  try {
    // Migration 0054 grants the worker pin columns only to an existing pilot login.
    await withConnection(template, sql => sql.query(`CREATE ROLE g5_exec_app LOGIN PASSWORD '${password}'`));
    await bootstrap(template);
    await withConnection(template, sql => sql.query('GRANT v2_app TO g5_exec_app'));
  } finally { await template.end(); }
  const faults = Object.keys(entryFaults) as EntryFault[];
  for (const [index, fault] of faults.entries()) {
    await t.test(fault, async child => {
      // Each start owns a real lease. Clone the migrated fixture before changing any state.
      const database = `g5_entry_fault_${index}`;
      await withConnection(databases, sql => sql.query(`CREATE DATABASE ${database} TEMPLATE test`));
      const adminUri = new URL(templateUri);
      adminUri.pathname = '/' + database;
      const appUri = new URL(adminUri);
      appUri.username = 'g5_exec_app';
      appUri.password = password;
      const admin = postgresPool(adminUri.href, 1);
      const app = postgresPool(appUri.href, 2);
      try {
        await g5EntryCase(child, admin, app, { entryFault: fault }, appUri.href, adminUri.href);
      } finally {
        await Promise.all([admin.end(), app.end()]);
        await withConnection(databases, sql => sql.query(`DROP DATABASE ${database}`));
      }
    });
  }
}

export async function g5P08ReadbackCase(t: TestContext) {
  const pg = await startPostgres();
  try {
    const template = postgresPool(pg.getConnectionUri(), 1);
    const appPassword = randomBytes(24).toString('hex');
    const controlPassword = randomBytes(24).toString('hex');
    const doctorPassword = randomBytes(24).toString('hex');
    try {
      await withConnection(template, sql => sql.query(`
        CREATE ROLE g5_exec_app LOGIN PASSWORD '${appPassword}';
        CREATE ROLE g5_control LOGIN NOINHERIT PASSWORD '${controlPassword}';
        CREATE ROLE g5_doctor LOGIN PASSWORD '${doctorPassword}'
      `));
      await bootstrap(template);
      await withConnection(template, sql => sql.query(`
        GRANT v2_app TO g5_exec_app;
        GRANT v2_app,v2_runtime_admin TO g5_control;
        GRANT USAGE ON SCHEMA v2 TO g5_doctor;
        GRANT SELECT (singleton,is_open,watermark,head,pending,restore_required,
          brain_inventory_proof_id,registry_incarnation) ON v2.recovery_gate TO g5_doctor
      `));
    } finally { await template.end(); }
    const coordinator = new URL(pg.getConnectionUri());
    coordinator.pathname = '/postgres';
    const databases = postgresPool(coordinator.href, 1);
    try {
      for (const variant of p08ReadbackVariants) {
        await t.test(variant, async child => {
          await withConnection(databases, sql => sql.query(`CREATE DATABASE ${variant} TEMPLATE test`));
          const admin = new URL(pg.getConnectionUri());
          admin.pathname = '/' + variant;
          const login = (user: string, secret: string) => {
            const url = new URL(admin);
            url.username = user;
            url.password = secret;
            return url.href;
          };
          const worker = fork(new URL('./fixtures/g5-entry-worker.ts', import.meta.url), {
            execArgv: ['--import', 'tsx'], env: { ...process.env, NODE_TEST_CONTEXT: '' },
            stdio: ['ignore', 'pipe', 'inherit', 'ipc'], signal: child.signal,
          });
          let output = '';
          worker.stdout?.setEncoding('utf8').on('data', (chunk: string) => { output += chunk; });
          const exited = once(worker, 'close');
          try {
            worker.send({ variant, admin: admin.href, app: login('g5_exec_app', appPassword),
              control: login('g5_control', controlPassword), doctor: login('g5_doctor', doctorPassword), restore: {
                recovery: login('v2_recovery_fixture', 'v2-recovery-fixture'),
                verifier: login('v2_brain_inventory_verifier_fixture', 'v2-brain_inventory_verifier-fixture'),
              } } satisfies G5EntryInput);
            assert.deepEqual(await exited, [0, null], output);
            for (const line of output.split('\n')) {
              const diagnostic = /^\s*# (P08 .+)$/u.exec(line)?.[1];
              if (diagnostic) child.diagnostic(diagnostic);
            }
          } finally {
            if (worker.exitCode === null && worker.signalCode === null) worker.kill();
            await withConnection(databases, sql => sql.query(`DROP DATABASE ${variant} WITH (FORCE)`));
          }
        });
      }
    } finally { await databases.end(); }
  } finally { await pg.stop(); }
}

export async function g5EntryCase(t: TestContext, admin: ConnectionPool, app: ConnectionPool,
  scenario: G5EntryVariant | { entryFault: EntryFault } = 'publish', appUri?: string, adminUri?: string,
  controlConnection?: string | ConnectionPool, restore?: { recovery: ConnectionPool; verifier: ConnectionPool }, doctorUri?: string) {
  const variant = typeof scenario === 'string' ? scenario : 'host_preload_diagnostics';
  const entryFault = typeof scenario === 'object' ? scenario.entryFault : undefined;
  const subprocess = variant.startsWith('host_preload');
  const interruptedClaim = variant === 'interrupted_claim' || variant === 'interrupted_claim_successor';
  const concurrentSubmissions = variant === 'concurrent_claim_submissions';
  const replanBeforeLease = variant === 'successor_approval_before_lease';
  const leaseBeforeReplan = variant === 'lease_before_material_replan';
  const upgradeVariant = claimUpgradeVariants.find(candidate => candidate === variant);
  const stopAuthorityKey = randomBytes(32);
  const verifierCredentials = { privateKey: generateKeyPairSync('ed25519').privateKey,
    policyVersion: fixtureDeployment.rolePolicy.policyId };
  const p08 = p08ReadbackVariants.some(candidate => candidate === variant);
  const schedulerGate = p08 || schedulerGateVariants.some(candidate => candidate === variant);
  const dependency = variant === 'dependency_before_lease';
  const readbackUpgrade = variant === 'completion_readback_upgrade';
  const cliReadback = variant === 'completion_dependency' || p08;
  const readbackDependency = variant === 'completion_dependency' || readbackUpgrade;
  const terminalRace = variant.startsWith('completion_') && !readbackDependency ? variant.slice('completion_'.length) : null;
  const reassignedDependency = variant === 'dependency_after_reassignment' || variant.startsWith('completion_');
  const usageBeforePublish = variant === 'usage_before_publish';
  const usageBeforeRelease = variant === 'usage_before_release';
  const usageLag = usageBeforePublish || usageBeforeRelease;
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'g5-entry-fixture-')));
  const slots = new ProviderSlots(join(root, 'slots.sqlite'));
  t.after(() => { slots.close(); rmSync(root, { recursive: true, force: true }); });
  const repository = join(root, 'repo');
  const runId = cliReadback ? 'control-readback-regression' : 'Approved README change';
  const baseBranch = cliReadback ? 'main' : 'sandbox-base';
  const file = subprocess || cliReadback ? 'g5-proof.txt' : 'README.md';
  execFileSync('git', ['init', '--quiet', '-b', baseBranch, '--template=', repository]);
  execFileSync('git', ['-C', repository, 'config', 'user.name', 'G5 Fixture']);
  execFileSync('git', ['-C', repository, 'config', 'user.email', 'g5@example.test']);
  writeFileSync(join(repository, file), 'G5 fixture baseline\n');
  writeFileSync(join(repository, 'package.json'), '{"name":"g5-entry-fixture","private":true}\n');
  execFileSync('git', ['-C', repository, 'add', '--', file, 'package.json']);
  execFileSync('git', ['-C', repository, 'commit', '--quiet', '-m', 'fixture']);
  const tenantRoot = subprocess ? root : join(root, 'tenant');
  const treeParent = subprocess ? join(root, 'work', 'tenant') : tenantRoot;
  mkdirSync(treeParent, { recursive: true });
  const workspaceSpec = workspaceEntry({ scope: gogo, repository, ref: baseBranch, tenantRoot,
    worktreeRoot: join(treeParent, 'trees'), credentialRef: subprocess ? 'g5-sandbox-app' : 'gogo-credential', allowedPaths: [file] });
  const { repositoryId, baseOid: baseSha, canonicalRef: baseRef, worktreeId } = workspaceSpec;
  const claimRequestId = 'g5-schedule';
  const pilotPath = pilotPlanPath({ scope: gogo }, runId);
  const { executionRunId, ...pilotIdentifiers } = attemptIds({ scope: gogo, requestId: claimRequestId });
  const run = cliReadback ? { ...pilotPath, taskId: 'g5-proof', executionRunId } : fixtureRun;
  const write = { key: cliReadback ? run.goalId : 'update-readme', baseSha, baseRef, file };
  const target = subprocess || cliReadback
    ? pilotTarget
    : { repositoryId: 123, installationId: 42, owner: 'gogo-fixture', repo: 'sandbox' };
  const publishGrant = grant(worker, { version: 1, capabilityId: 'g5-publish', purpose: 'execution', action: 'dispatch',
    exportAllowed: false, resource: { scope: gogo, kind: 'repository', resourceId: repositoryId } }, 'g5-repository-grant');
  const publishAction = { capability: publishGrant.capability, argumentsDigest: sandboxPublishArguments(write, target.repositoryId),
    grant: { grantId: publishGrant.grantId, revision: publishGrant.revision, revokeEpoch: publishGrant.revokeEpoch }, tool: null };
  const otherRef = 'sandbox-contender';
  const otherWrite = { ...write, baseRef: 'refs/heads/' + otherRef,
    ...(readbackDependency && { key: 'update-successor' }) };
  const otherAction = { ...publishAction, argumentsDigest: sandboxPublishArguments(otherWrite, target.repositoryId) };
  const allowedActions = concurrentSubmissions
    ? [publishAction, otherAction]
    : [publishAction];
  const writeTask = { ...task, path: cliReadback ? { ...pilotPath, taskId: run.taskId } : task.path,
    repositoryId, baseRevision: baseSha, allowedPaths: [file], allowedActions };
  const prerequisite = { ...writeTask, path: { ...task.path, taskId: 'prerequisite' }, allowedActions: [] };
  const plan = planAuthority(dependency
    ? [prerequisite, { ...writeTask, dependencies: [prerequisite.path.taskId] }]
    : (reassignedDependency || interruptedClaim || variant === 'legacy_claim_upgrade') ? [writeTask, { ...writeTask, path: { ...writeTask.path, taskId: 'successor' },
      dependencies: [writeTask.path.taskId], ...(readbackDependency && { allowedActions: [otherAction] }) }] : [writeTask]).plan;
  if (cliReadback) plan.path = pilotPath;
  plan.planning.repositories[0]!.installationId = String(target.installationId);
  const digest = planDigest(plan);
  const approval = ApprovalSchema.parse({ version: 1, canonicalizationVersion: 1, approvalId: 'approval-1',
    path: plan.path, taskId: null, owner, authorization: { grantId: ownerGrant.grantId, revision: ownerGrant.revision, revokeEpoch: ownerGrant.revokeEpoch },
    decision: 'approve', planDigest: digest, effectiveConfigDigest: hash, grantSnapshotDigest: hash,
    scopeEpoch: 3, planRevision: 1, decidedAt: start, commandId: 'approve-g5' });
  const event = EventSchema.parse({ version: 1, path: { scope: gogo, goalId: run.goalId }, kind: 'approval',
    eventId: approval.commandId, commandId: approval.commandId, correlationId: approval.commandId, sequence: 1,
    scopeEpoch: 3, occurredAt: start, reference: { evidenceId: approval.approvalId, revision: 1, digest: canonicalDigest(approval) } });
  const request = executionRequest({ planDigest: digest, repositoryId, worktreeId, write,
    ...(cliReadback && { path: run, ...pilotIdentifiers }),
    ...(variant === 'legacy_claim_upgrade' && { leaseEpoch: 2 }),
    claimRequestId: dependency ? 'g5-after-prerequisite-succeeds' : claimRequestId });
  const agentGrant = grant(worker, { version: 1, capabilityId: 'g5-codex', purpose: 'execution', action: 'use', exportAllowed: false,
    resource: { scope: gogo, kind: 'agent', resourceId: 'g5-codex' } },
  cliReadback ? canonicalDigest({ path: pilotPath, action: 'use', kind: 'agent' }) : 'g5-codex-grant');
  if (cliReadback) {
    // reconcile reconstructs the pilot's initial grant reference when it verifies the manifest.
    agentGrant.revision = 1;
    agentGrant.revokeEpoch = 0;
  }
  const controlGrant = grant(owner, { version: 1, capabilityId: 'g5-goal-control', purpose: 'execution', action: 'control',
    exportAllowed: false, resource: { scope: gogo, kind: 'goal', resourceId: run.goalId } }, 'g5-control-grant');
  const usageGrant = grant(worker, { version: 1, capabilityId: 'g5-goal-usage', purpose: 'metering', action: 'append',
    exportAllowed: false, resource: { scope: gogo, kind: 'usage', resourceId: run.goalId } }, 'g5-usage-grant');
  const usagePath = { scope: run.scope, goalId: run.goalId };
  const usageBinding = { path: usagePath, billingAccountId: 'fixture-codex', costCenterId: 'fixture-builder',
    grant: grantRef('g5-builder-usage-grant') };
  const builderUsageGrant = grant(worker, { version: 1, capabilityId: 'g5-builder-usage', purpose: 'metering', action: 'append',
    exportAllowed: false, resource: builderUsageResource(usagePath, usageBinding.billingAccountId, usageBinding.costCenterId) },
  usageBinding.grant.grantId);
  const policyVersion = cliReadback ? fixtureDeployment.rolePolicy.policyId : ownerGrant.policyVersion;
  const seedWorker = authenticate('worker');
  const seedOwner = authenticate('owner');
  const scope = scopeKey(gogo);
  const history = () => withConnection(admin, sql => sql.query('SELECT ordinal,name,digest FROM public.v2_migration_history ORDER BY ordinal'));
  // These upgrade cases need the historical publication/readback schema and the real current
  // builder writer. Install only its independent DDL. Keep its constraints active while the
  // normal migrator later installs the canonical objects and records their migration history.
  const legacyPublish = g5EntryMigrationCut(variant) === '0069_scheduler_claim_successions.sql';
  if (legacyPublish || readbackUpgrade) {
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_owner');
      for (const file of ['0075_builder_usage_receipts.sql', '0076_builder_usage_record_link.sql']) {
        await sql.query(await readFile(new URL('../../migrations/' + file, import.meta.url), 'utf8'));
      }
      await sql.query(await readFile(new URL('../../migrations/0079_g5_verification_receipts.sql', import.meta.url), 'utf8'));
      const verification = await readFile(new URL('../../migrations/0081_g5_publish_verification.sql', import.meta.url), 'utf8');
      await sql.query(verification.split('CREATE OR REPLACE FUNCTION v2.write_g5_publish_effect')[0]!);
      await sql.query(`ALTER INDEX v2.one_policy_allow_per_usage_record RENAME TO fixture_usage_record_allow;
        ALTER TABLE v2.policy_decisions RENAME COLUMN usage_record_id TO fixture_usage_record_id;
        ALTER TABLE v2.policy_decisions RENAME CONSTRAINT builder_usage_record_link TO fixture_usage_record_link`);
    }));
  }
  const upgradeMeteredFixture = async () => {
    const usage = () => withConnection(admin, sql => sql.query(`SELECT kind,body FROM v2.usage_ledger
      WHERE scope_id=$1 AND invocation_id=$2 ORDER BY kind`, [scope, request.invocationId]));
    const before = (await usage()).rows;
    assert.deepEqual(before.map(row => row.kind), ['reservation', 'settlement']);
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_owner');
      await sql.query(`DROP FUNCTION v2.g5_publish_verified(text,v2.id,v2.id,v2.id,v2.id,v2.digest,text);
        DROP TABLE v2.g5_verification_receipts`);
    }));
    await migrate(admin);
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL ROLE v2_owner');
      await sql.query(`DROP INDEX v2.fixture_usage_record_allow;
        ALTER TABLE v2.policy_decisions DROP COLUMN fixture_usage_record_id`);
    }));
    assert.deepEqual((await usage()).rows, before);
  };
  const savedClaims = () => withConnection(admin, sql => sql.query(
    'SELECT * FROM v2.scheduler_claims WHERE scope_id=$1 ORDER BY request_id', [scope]));
  async function verifyClaimUpgrade(dispositions: string[]) {
    const before = (await history()).rows;
    const claims = (await savedClaims()).rows;
    assert.equal(before.at(-1)?.name, '0057_scheduler_claim_lifecycle.sql');
    assert.deepEqual(claims.map(row => row.disposition).sort(), dispositions);
    await migrate(admin, undefined, 'recovery/058');
    const upgraded = (await history()).rows;
    assert.deepEqual(upgraded.slice(0, -1), before);
    assert.equal(upgraded.at(-1)?.name, '0058_scheduler_claim_supersession.sql');
    assert.deepEqual((await savedClaims()).rows, claims);
    await migrate(admin, undefined, 'recovery/059');
    const current = (await history()).rows;
    assert.deepEqual(current.slice(0, -1), upgraded);
    assert.equal(current.at(-1)?.name, '0059_scheduler_claim_completion.sql');
    await migrate(admin, undefined, 'recovery/059');
    assert.deepEqual((await history()).rows, current);
    await migrate(admin, undefined, 'recovery/060');
    const attested = (await history()).rows;
    assert.deepEqual(attested.slice(0, -1), current);
    assert.equal(attested.at(-1)?.name, '0060_g5_readback_authority.sql');
    await migrate(admin, undefined, 'recovery/060');
    await migrate(admin, undefined, 'recovery/061');
    const planned = (await history()).rows;
    assert.deepEqual(planned.slice(0, -1), attested);
    assert.equal(planned.at(-1)?.name, '0061_pilot_planner_turns.sql');
    await migrate(admin, undefined, 'recovery/062');
    const latest = (await history()).rows;
    assert.deepEqual(latest.slice(0, -1), planned);
    assert.equal(latest.at(-1)?.name, '0062_pilot_critic_turns.sql');
    await migrate(admin, undefined, 'recovery/062');
    await migrate(admin, undefined, 'recovery/063');
    const currentHead = (await history()).rows;
    assert.deepEqual(currentHead.slice(0, -1), latest);
    assert.equal(currentHead.at(-1)?.name, '0063_g5_planning_window_readback.sql');
    await migrate(admin, undefined, 'recovery/063');
    assert.deepEqual((await history()).rows, currentHead);
    await migrate(admin, undefined, 'recovery/064');
    const withRequestIdentity = (await history()).rows;
    assert.deepEqual(withRequestIdentity.slice(0, -1), currentHead);
    assert.equal(withRequestIdentity.at(-1)?.name, '0064_request_identity.sql');
    await migrate(admin, undefined, 'recovery/064');
    assert.deepEqual((await history()).rows, withRequestIdentity);
    await migrate(admin);
    const currentHistory = (await history()).rows;
    assertMigrationUpgrade(withRequestIdentity, currentHistory, migrationsFrom('0065_run_checkpoints.sql'));
    assert.deepEqual(currentHistory.slice(-17).map(row => row.name),
      ['0091_pilot_telegram_binding.sql', '0092_telegram_transition_checkpoint.sql', '0093_g5_owner_recovery.sql',
        '0094_g5_pre_publish_release.sql', '0095_g5_same_deployment_caller_reissue.sql', '0096_telegram_review_feedback.sql',
        '0097_telegram_catalog_read.sql', '0098_telegram_outbox.sql', '0099_telegram_intake_route.sql',
        '0100_telegram_intake_goal.sql', '0101_telegram_owner_callback.sql', '0102_delegation_envelope.sql',
        '0103_telegram_goal_status_usage.sql', '0107_critique_attestation.sql',
        '0108_delegation_verification.sql', '0110_telegram_bound_reply.sql', '0113_telegram_intake_read_fence.sql']);
    assert.deepEqual((await withConnection(admin, sql => sql.query(`SELECT pg_get_userbyid(proowner) AS owner,
      has_schema_privilege('v2_policy','v2','CREATE') AS can_create FROM pg_proc
      WHERE oid='v2.release_stopped_claim(text,jsonb,v2.digest,v2.digest)'::regprocedure`))).rows,
    [{ owner: 'v2_policy', can_create: false }]);
    await migrate(admin);
    assert.deepEqual((await history()).rows, currentHistory);
    assert.deepEqual((await savedClaims()).rows, claims.map(row => ({ ...row, completion: null })));
    assert.deepEqual((await withConnection(admin, sql => sql.query('SELECT is_open FROM v2.recovery_gate'))).rows,
      [{ is_open: false }]);
  }
  if (leaseBeforeReplan) {
    assert.deepEqual((await history()).rows.slice(-migrationsFrom('0059_scheduler_claim_completion.sql').length).map(row => row.name),
      [...migrationsFrom('0059_scheduler_claim_completion.sql')]);
  }
  const keys = [scope, run.goalId, run.planId];
  const lineage = 'e4afe06a-cc55-4edb-9a74-908bf1eab890';
  const order = { lineage, sequence: 1, token: canonicalDigest('g5-executing') };
  const cliCustody = cliReadback ? await prepareG5CliCustody(root) : undefined;
  if (cliCustody) {
    assert.ok(restore);
    await restoreEmptyFixture(restore.recovery, restore.verifier, cliCustody.journal);
  }
  const journal = cliCustody?.journal ?? { head: () => Promise.resolve(genesis) };
  const verify = ({ externalId, sessionId }: { externalId: string; sessionId: string }) =>
    Promise.resolve({ externalId, channel: 'worker' as const, sessionId });
  const principals = new PrincipalBroker(app, journal, fixtureDeployment, verify);
  const binding = { version: 1, scope: gogo, queueId: 'queue-1', credentialId: workspaceSpec.credentialRef,
    repositoryId, worktreeId: request.worktreeId, leaseId: request.leaseId };
  await withConnection(admin, client => transaction(client, async sql => {
    for (const parent of [organization, workspace, gogo]) {
      await sql.query('INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4)', scopeParts(parent));
    }
    for (const [subject, role, purposes] of [[owner, 'owner', ['owner-review', 'command', 'execution']],
      [worker, 'service', ['command', 'dispatch', 'execution']]] as const) {
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,$4,3,$5,$6)`, [scope, subject.principalId, subject.actorId, role,
        role === 'service' ? [...purposes, 'metering', ...(replanBeforeLease || leaseBeforeReplan ? ['planning'] : []),
          ...(cliReadback ? ['jobs'] : [])] : purposes,
        role === 'service' ? ['command', 'dispatch', 'finance', ...(cliReadback ? ['jobs'] : [])] : ['command', 'dispatch']]);
    }
    await sql.query('UPDATE v2.recovery_gate SET is_open=true, watermark=$1, head=$2', [genesis.sequence, genesis.hash]);
    await sql.query('INSERT INTO v2.goals(scope_id,goal_id,owner_id,owner_actor,body) VALUES ($1,$2,$3,$4,$5)',
      [scope, run.goalId, owner.principalId, owner.actorId, { version: 1, path: { scope: gogo, goalId: run.goalId },
        owner, environmentId: fixtureDeployment.environmentId, phase: 'executing', workflowSequence: 1,
        projectionLag: 0, objective: 'Edit the approved file', createdAt: start }]);
    await sql.query(`INSERT INTO v2.plan_versions(scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
      VALUES ($1,$2,$3,1,$4,$5,$6)`, [...keys, digest, plan, planBytes(plan)]);
    for (const { path } of plan.tasks) {
      await sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', [...keys, path.taskId]);
    }
    await sql.query(`INSERT INTO v2.goal_heads(scope_id,goal_id,plan_id,scope_epoch,revision,sequence,workflow_key,
      workflow_lineage,workflow_sequence,workflow_token,workflow_phase,workflow_approval_requested)
      VALUES ($1,$2,$3,3,1,1,$4,$5,1,$6,'executing',true)`,
    [...keys, workflowKey(fixtureDeployment.environmentId, event.path), order.lineage, order.token]);
    await sql.query('INSERT INTO v2.inbox VALUES ($1,$2,$3,$3,$4,$5,$6,$7)',
      [scope, run.goalId, approval.commandId, owner.actorId, owner.principalId, canonicalDigest(approval), event]);
    await sql.query('INSERT INTO v2.outbox(scope_id,goal_id,sequence,command_id,event_id,body) VALUES ($1,$2,1,$3,$3,$4)',
      [scope, run.goalId, approval.commandId, event]);
    await sql.query(`INSERT INTO v2.approvals
      (scope_id,goal_id,plan_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
      VALUES ($1,$2,$3,$4,$4,$5,$6,1,$7)`, [...keys, approval.approvalId, approval.commandId, digest, approval]);
  }));
  await provision(admin, async sql => {
    if (variant !== 'legacy_claim_upgrade') {
      await sql.query('INSERT INTO v2.g5_stop_authority(environment_id,secret) VALUES ($1,$2)',
        [fixtureDeployment.environmentId, stopAuthorityKey]);
    }
    await seedFixtureIdentity(sql, { ...seedWorker, channel: 'worker' });
    await seedFixtureIdentity(sql, seedOwner);
    await storeGrant(sql, { ...ownerGrant, policyVersion, ...(cliReadback && ownerGrant.kind === 'direct' && {
      capability: { ...ownerGrant.capability, resource: { ...ownerGrant.capability.resource, ...pilotPath, resourceId: pilotPath.planId } },
    }), issuedAt: start, expiresAt: '2999-01-01T00:00:00Z' } as Extract<typeof ownerGrant, { kind: 'direct' }>,
      seedOwner);
    assert.ok(publishGrant.kind === 'direct');
    await storeGrant(sql, { ...publishGrant, issuedAt: start, expiresAt: '2999-01-01T00:00:00Z' }, seedOwner);
    assert.ok(agentGrant.kind === 'direct');
    await storeGrant(sql, { ...agentGrant, issuedAt: start, expiresAt: '2999-01-01T00:00:00Z' }, seedOwner);
    if ((schedulerGate && !dependency) || variant === 'interrupted_claim') {
      assert.ok(controlGrant.kind === 'direct');
      await storeGrant(sql, { ...controlGrant, expiresAt: '2999-01-01T00:00:00Z' }, seedOwner);
    }
    assert.equal(builderUsageGrant.kind, 'direct');
    await storeGrant(sql, { ...builderUsageGrant, policyVersion, expiresAt: '2999-01-01T00:00:00Z' }, seedOwner);
    if (usageLag) {
      assert.ok(usageGrant.kind === 'direct');
      await storeGrant(sql, { ...usageGrant, expiresAt: '2999-01-01T00:00:00Z' }, seedOwner);
    }
    await sql.query(`INSERT INTO v2.execution_bindings(scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body)
      VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scope, binding.queueId, binding.credentialId, repositoryId, request.worktreeId, request.leaseId, binding]);
  });
  const credentials = { externalId: worker.principalId, sessionId: request.sessionId };
  const context = await principals.resolve(credentials, gogo);
  assert.deepEqual(context.principal.subject, worker);
  const persisted = await withConnection(admin, sql => sql.query('SELECT body FROM v2.approvals WHERE approval_id=$1', [request.approvalId]));
  assert.deepEqual(persisted.rows[0]?.body, approval);
  await principals.transactions.run(context, { purpose: 'command', action: 'read', order }, async sql => {
    assert.equal((await sql.query('UPDATE v2.goal_heads SET admission_open=true WHERE scope_id=$1 AND goal_id=$2', keys.slice(0, 2))).rowCount, 1);
  });
  const scheduler = new Scheduler(principals.transactions);
  const queue = { path: plan.path, planDigest: digest, scopeEpoch: plan.scopeEpoch };
  const claim = (requestId: string) => scheduler.claim(context, { queues: [queue] }, requestId);
  const expireClaim = (requestId: string) => withConnection(admin, sql => sql.query(
    "UPDATE v2.scheduler_claims SET expires_at=clock_timestamp()-interval '1 second' WHERE (scope_id,request_id)=($1,$2)",
    [scope, requestId]));
  const expire = (at = new Date(Date.now() - 1000).toISOString(), leaseId = request.leaseId) => withConnection(admin,
    sql => sql.query(`UPDATE v2.leases SET expires_at=$2::text::timestamptz,
      body=jsonb_set(jsonb_set(body,'{expiresAt}',to_jsonb($2::text)), '{acquiredAt}', to_jsonb($3::text))
      WHERE lease_id=$1`, [leaseId, at, new Date(Date.parse(at) - 60_000).toISOString()]));
  const schedule = async () => {
    const scheduled = await claim('g5-schedule');
    assert.ok(scheduled);
    const { scope, goalId, planId, taskId } = request.path;
    assert.deepEqual(scheduled, { path: dependency ? prerequisite.path : { scope, goalId, planId, taskId },
      planDigest: request.planDigest, scopeEpoch: request.scopeEpoch,
      approvalId: request.approvalId, requestId: 'g5-schedule' });
    assert.equal(await scheduler.admit(context, scheduled), true);
    return scheduled;
  };
  const commitUsage = async () => {
    const commands = new Commands(principals.transactions, {
      gate: new PolicyGate(principals), grant: () => Promise.resolve(grantRef(usageGrant.grantId)),
    }, emptyGoalIntake);
    const usage = await commands.execute(context, {
      ...fields(event.path, 'g5-usage', 1), kind: 'append_usage',
      record: { version: 1, kind: 'reservation', recordId: 'g5-usage', recordedAt: start,
        invocation: { version: 1, scope: gogo, invocationId: 'g5-usage-invocation', costCenterId: 'fixture',
          brainId: null, work: { kind: 'planning', goalId: run.goalId, planningWorkId: 'g5-planning' },
          issueId: '233', agentRole: 'planner', phase: 'plan', traceId: 'g5-usage', correlationId: 'g5-usage',
          requested: model, route: 'local', billingAccountId: 'fixture-account', reservedAt: start } },
    });
    assert.equal(usage.sequence, 2);
  };

  async function taskWrites(pool = admin) {
    const { rows: [counts] } = await withConnection(pool, sql => sql.query(`SELECT
      (SELECT count(*)::int FROM v2.executions WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)) AS executions,
      (SELECT count(*)::int FROM v2.leases WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)) AS leases,
      (SELECT count(*)::int FROM v2.leases WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)
        AND launch_intent IS NOT NULL) AS launch_intents`, [...keys, run.taskId]));
    return counts;
  }

  const tree = createLinkedWorktree(repository, workspaceSpec, { version: 1, path: run, repositoryId,
    canonicalRef: baseRef, baseOid: baseSha, queueId: binding.queueId, credentialRef: binding.credentialId,
    worktreeId, sessionId: request.sessionId, leaseId: request.leaseId, leaseEpoch: request.leaseEpoch,
    allowedPathsDigest: workspaceSpec.allowedPathsDigest });
  if (subprocess) {
    assert.ok(appUri && adminUri);
    const state = join(root, 'private');
    const save = (name: string, data: string | Buffer) => {
      const path = join(state, name);
      writeFileSync(path, data, { mode: 0o600 });
      return path;
    };
    const folder = (path: string) => {
      mkdirSync(path, { recursive: true, mode: 0o700 });
      return path;
    };
    folder(state);
    folder(join(root, '.codex'));
    writeFileSync(join(root, '.codex', 'auth.json'), '{"fixture":"codex-auth"}', { mode: 0o600 });
    const installation = fixtureInstallation();
    const { privateKey: signingKey, publicKey } = generateKeyPairSync('ed25519');
    await provision(admin, async sql => {
      await sql.query('INSERT INTO v2.g5_worker_key_pin (environment_id,spki_digest,spki) VALUES ($1,$2,$3)',
        [fixtureDeployment.environmentId, g5WorkerSpkiDigest(publicKey), publicKey.export({ format: 'der', type: 'spki' })]);
    });
    const input = save('request.json', JSON.stringify(request));
    const effects = join(root, 'effects.json');
    const manifest = { request, workspace: workspaceSpec, subject: worker,
      agentId: 'g5-codex', queueId: binding.queueId, agentGrant: { grantId: agentGrant.grantId, revision: agentGrant.revision,
        revokeEpoch: agentGrant.revokeEpoch }, approvalGrantPolicyVersion: ownerGrant.policyVersion,
      prompt: 'Write the approved run ID to g5-proof.txt.', timeoutMs: 60_000 };
    const claims = { channel: 'worker', ...credentials, subject: worker, requestDigest: canonicalDigest(request),
      expiresAt: new Date(Date.now() + 10 * 60_000).toISOString() };
    const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), signingKey).toString('base64url');
    const journalKey = randomBytes(32);
    const journalRoot = folder(join(state, 'journal'));
    const journalWitness = join(folder(join(state, 'witness')), 'head.json');
    await new FileDenialJournal(journalRoot, journalWitness, journalKey).initialize();
    const ledgerPath = join(state, 'publish.sqlite');
    const inventoryRoot = folder(join(state, 'inventory'));
    const env = { G5_TEST_ROOT: root, G5_TEST_TREE: tree, G5_TEST_EFFECTS: effects, G5_TEST_REQUEST: input,
      G5_TEST_VERIFICATION_DB_FILE: save('fixture-verification.dsn', adminUri),
      G5_TEST_VERIFICATION_CREDENTIALS: save('fixture-verification.json', JSON.stringify({
        ...verifierCredentials, privateKey: verifierCredentials.privateKey.export({ type: 'pkcs8', format: 'pem' }),
      })),
      G5_TEST_UNSAFE_DIFF: variant === 'host_preload_unsafe_diff' ? '1' : '',
      G5_TEST_PROBE_UNAVAILABLE: '',
      G5_TEST_PROBE_LOST: variant === 'host_preload_probe_lost' ? '1' : '',
      G5_TEST_DESCENDANT: variant === 'host_preload_descendant' ? '1' : '',
      G5_MANIFEST_PATH: save('approved.json', JSON.stringify(manifest)),
      G5_POLICY_PATH: save('policy.json', JSON.stringify(fixtureDeployment)),
      G5_PG_CONFIG_PATH: save('pg.json', JSON.stringify({ url: appUri })),
      G5_JOURNAL_ROOT: journalRoot, G5_JOURNAL_WITNESS: journalWitness, G5_JOURNAL_KEY: save('journal.key', journalKey),
      G5_STOP_AUTHORITY_KEY: save('stop-authority.key', stopAuthorityKey),
      G5_USAGE_BINDING_PATH: save('usage.json', JSON.stringify(usageBinding)),
      G5_WORKER_PROOF: save('worker.json', JSON.stringify({ claims, signature })),
      G5_WORKER_PUBLIC_KEY: save('worker.pub', publicKey.export({ format: 'pem', type: 'spki' })),
      G5_INVENTORY_ROOT: inventoryRoot, G5_ARTIFACT_ROOT: folder(join(state, 'artifacts')),
      G5_SLOT_PATH: join(state, 'slots.sqlite'), G5_LEDGER_PATH: ledgerPath,
      G5_CREDENTIAL_STATE: folder(join(state, 'credentials')), G5_CREDENTIAL_REF: binding.credentialId,
      G5_CREDENTIAL_TENANT: canonicalDigest(request.path.scope),
      G5_DOCKER_BINARY: join(root, 'fixture-docker'), G5_COLIMA_BINARY: join(root, 'fixture-colima'),
      G5_DAEMON_ID: 'daemon-1', G5_BOOT_ID: bootId, G5_HOST_ID: 'g5-fixture', G5_EGRESS_PREFIX: 'g5-fixture',
      G5_WORKLOAD_IMAGE: image, G5_EGRESS_IMAGE: `sha256:${'b'.repeat(64)}`,
      G5_GITHUB_TOKEN_PATH: save('installation.json', installation.bundle()),
      G5_GITHUB_RECEIPT_PUBLIC_KEY: save('installation.pub', installation.pin),
      G5_GITHUB_APP_ID: '5992876', G5_GITHUB_INSTALLATION_ID: '187497840',
      G5_GITHUB_REPOSITORY_ID: '1476144936', G5_DOCKER_SOCKET: 'unix:///Users/gogo-exec/.colima/g5/docker.sock',
    };
    const preload = './src/entry/g5-host-preload.ts';
    const invoke = (overrides: Record<string, string> = {}, requestPath = input, diagnostic?: { code: string; at: string }, canary?: string) => {
      const argv = ['--disable-warning=ExperimentalWarning', '--import', 'tsx', '--import', './test/integration/fixtures/g5-preload-driver.ts',
        ...(existsSync(preload) ? ['--import', preload] : []), 'src/entry/execution.ts', requestPath];
      const childEnv = { PATH: process.env.PATH, NODE_OPTIONS: process.env.NODE_OPTIONS, ...env, ...overrides };
      const secret = /PRIVATE KEY|fixture-installation-token|codex-auth/u;
      assert.doesNotMatch(JSON.stringify([argv, childEnv]), secret);
      const child = spawnSync(process.execPath, argv, { encoding: 'utf8', timeout: 25_000, env: childEnv });
      assert.ifError(child.error);
      assert.doesNotMatch(child.stdout + child.stderr, secret);
      if (diagnostic) {
        assert.equal(child.stdout, '{"status":"blocked","reason":"execution_entry_failed"}\n');
        assert.equal(child.stderr, JSON.stringify(diagnostic) + '\n');
      }
      if (canary) assert.equal((child.stdout + child.stderr).includes(canary), false);
      const recorded = readFileSync(effects, 'utf8');
      assert.doesNotMatch(recorded, secret);
      const journalData = readFileSync(join(journalRoot, 'denials.jsonl'), 'utf8') + readFileSync(journalWitness, 'utf8');
      for (const output of [child.stdout + child.stderr, recorded, journalData, JSON.stringify([argv, childEnv])]) {
        assert.equal(output.includes(fixtureToken) || output.includes(fixtureBasic), false, 'installation credential leaked');
      }
      const { launches, pushes, pulls, sha, probeCounts, workload, workloadMounts } = JSON.parse(recorded) as {
        launches: number; pushes: number; pulls: number; sha: string; probeCounts: number;
        workload: string[]; workloadMounts: { Type: string; Source: string; Destination: string; RW: boolean }[];
      };
      assert.ok(child.stdout, JSON.stringify({ status: child.status, stderr: child.stderr, recorded }));
      const receipt = JSON.parse(child.stdout) as { status: string; reason?: string; sha?: string };
      return { status: child.status, receipt, launches, pushes, pulls, sha, probeCounts, workload, workloadMounts };
    };
    const expectedDenial = (result: ReturnType<typeof invoke>, reason: string) => {
      assert.deepEqual(result.receipt, { status: 'denied', reason });
      assert.deepEqual([result.status, result.launches, result.pushes, result.pulls], [1, 0, 0, 0]);
    };
    if (variant === 'host_preload' && existsSync(preload)) {
      await withConnection(admin, async sql => {
        assert.equal((await sql.query('DELETE FROM v2.approvals WHERE approval_id=$1', [request.approvalId])).rowCount, 1);
      });
      try { expectedDenial(invoke(), 'approval_required'); }
      finally {
        await withConnection(admin, sql => sql.query(`INSERT INTO v2.approvals
          (scope_id,goal_id,plan_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
          VALUES ($1,$2,$3,$4,$4,$5,$6,1,$7)`, [...keys, approval.approvalId, approval.commandId, digest, approval]));
      }
      const otherRequest = save('other.json', JSON.stringify({ ...request, repositoryId: 'f'.repeat(64) }));
      expectedDenial(invoke({}, otherRequest), 'approval_required');
      const tampered = save('tampered.json', JSON.stringify({ ...manifest, request: { ...request, sessionId: 'other-session' } }));
      expectedDenial(invoke({ G5_MANIFEST_PATH: tampered }), 'policy_unavailable');
      for (const name of Object.keys(env).filter(name => /^G5_(?!TEST_)/u.test(name))) {
        const result = invoke({ [name]: '' });
        assert.equal(result.receipt.reason, 'policy_unavailable', name);
        expectedDenial(result, 'policy_unavailable');
      }
      for (const [name, value] of Object.entries({ G5_GITHUB_APP_ID: '5992877', G5_GITHUB_INSTALLATION_ID: '187497841',
        G5_GITHUB_REPOSITORY_ID: '1476144937', G5_WORKLOAD_IMAGE: 'g5:latest', G5_EGRESS_IMAGE: 'g5-egress:latest',
        G5_DAEMON_ID: 'daemon-other', G5_DOCKER_SOCKET: 'unix:///fixture/docker.sock', G5_CREDENTIAL_REF: 'other',
        G5_CREDENTIAL_TENANT: canonicalDigest(productB),
        G5_PG_CONFIG_PATH: save('bad-pg.json', JSON.stringify({ url: appUri.replace('g5_exec_app', 'v2_provision') })),
        G5_GITHUB_TOKEN_PATH: save('bad-token.json', '{}'), G5_TEST_PROBE_UNAVAILABLE: '1', G5_TEST_SHARE_HOME: '1',
        G5_POLICY_PATH: save('wrong-policy.json', JSON.stringify({ ...fixtureDeployment, environmentId: 'other-environment' })) })) {
        expectedDenial(invoke({ [name]: value }), 'policy_unavailable');
      }
      t.diagnostic('configuration matrix, missing approval and different repository: zero launch/push/PR');
    }
    // Scheduler claims reference the approval row, so claim only after the denial matrix restores it.
    await schedule();
    if (entryFault) {
      const expectFailure = (diagnostic: { code: string; at: string }, canary: string, overrides: Record<string, string> = {}) => {
        const result = invoke(overrides, input, diagnostic, canary);
        assert.deepEqual([result.status, result.launches, result.pushes, result.pulls], [1, 0, 0, 0]);
      };
      if (entryFault === 'inventory') {
        await t.test('diagnostic worker login can read the provisioned key pin', () =>
          withConnection(app, sql => requireG5WorkerKeyPin(sql, fixtureDeployment.environmentId, publicKey)));
        await t.test('publication reconciliation retains its PostgreSQL failure boundary', async () => {
          await withConnection(admin, sql => sql.query('REVOKE SELECT ON v2.g5_publish_pull_successors FROM v2_app'));
          try { expectFailure({ code: 'G5_UNCLASSIFIED', at: 'publish.reconcile' }, 'g5_publish_pull_successors'); }
          finally { await withConnection(admin, sql => sql.query('GRANT SELECT ON v2.g5_publish_pull_successors TO v2_app')); }
        });
        await t.test('claim reads the provisioned binding through its own boundary', async () => {
          await withConnection(admin, sql => sql.query('REVOKE SELECT ON v2.execution_bindings FROM v2_app'));
          try { expectFailure({ code: 'G5_UNCLASSIFIED', at: 'lease.binding' }, 'execution_bindings'); }
          finally { await withConnection(admin, sql => sql.query('GRANT SELECT ON v2.execution_bindings TO v2_app')); }
        });
        await t.test('Git failure in beforeClaim preserves the worktree stage', async () => {
          const link = join(tree, '.git');
          const valid = readFileSync(link);
          const canary = 'private-gitdir-canary';
          writeFileSync(link, 'gitdir: ' + join(root, canary) + '\n');
          try { expectFailure({ code: 'G5_UNCLASSIFIED', at: 'lease.worktree' }, canary); }
          finally { writeFileSync(link, valid); }
          assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.leases'))).rowCount, 0);
          assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.executions'))).rowCount, 0);
        });
      } else if (entryFault === 'unstarted') {
        const held = new ProviderSlots(env.G5_SLOT_PATH);
        try { assert.ok(held.claim('codex', canonicalDigest(productB), 'maintenance', randomUUID())); }
        finally { held.close(); }
      }
      const canary = 'private-execution-entry-canary';
      expectFailure(entryFaults[entryFault], canary, { G5_TEST_ENTRY_FAULT: entryFault, G5_TEST_ENTRY_CANARY: canary });
      if (entryFault === 'inventory') {
        const db = new DatabaseSync(env.G5_SLOT_PATH, { readOnly: true });
        try {
          assert.equal(db.prepare('SELECT 1 FROM slots').get(), undefined);
          assert.equal(db.prepare('SELECT 1 FROM execution_attempts').get(), undefined);
        } finally { db.close(); }
        assert.deepEqual(readdirSync(inventoryRoot), []);
      }
      return;
    }
    if (variant === 'host_preload' && existsSync(preload)) {
      const staleApproval = { ...approval, scopeEpoch: request.scopeEpoch - 1 };
      const update = (body: unknown) => withConnection(admin, sql => sql.query(
        'UPDATE v2.approvals SET body=$2 WHERE approval_id=$1', [request.approvalId, body]));
      await update(staleApproval);
      try {
        const result = invoke();
        const { status, receipt, launches, pushes, pulls } = result;
        t.diagnostic(JSON.stringify({ scenario: 'stale approval after scheduler admission', status, receipt, launches, pushes, pulls }));
        expectedDenial(result, 'approval_required');
      } finally { await update(approval); }
    }
    const result = invoke();
    t.diagnostic(JSON.stringify({ status: result.status, receipt: result.receipt, launches: result.launches,
      pushes: result.pushes, pulls: result.pulls, probeCounts: result.probeCounts }));
    assert.equal(result.launches, 1, 'production execution entry must launch once');
    assert.ok(result.workload.includes(image));
    assert.deepEqual(result.workloadMounts.filter(mount => mount.Type === 'bind'),
      [{ Type: 'bind', Source: tree, Destination: '/repo', RW: true, Propagation: 'rprivate' }]);
    assert.deepEqual(result.workloadMounts.filter(mount => mount.Type === 'volume').map(mount => mount.Destination),
      ['/run/egress', '/run/turn-login']);
    for (const mount of result.workloadMounts) assert.doesNotMatch(mount.Source + mount.Destination, /docker\.sock|installation\.(json|pub)/u);
    if (variant !== 'host_preload') {
      assert.deepEqual(result.receipt, variant === 'host_preload_unsafe_diff' ? { status: 'denied', reason: 'workspace_path_denied' }
        : { status: 'blocked', reason: 'stop_unconfirmed' });
      assert.deepEqual([result.status, result.pushes, result.pulls], [1, 0, 0]);
      const leases = await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases'));
      assert.deepEqual(leases.rows, [{ state: variant === 'host_preload_unsafe_diff' ? 'released' : 'stop_unconfirmed' }]);
      if (variant === 'host_preload_descendant') {
        assert.equal(result.probeCounts, 1);
        const [record] = new ExecutionInventory(inventoryRoot).list();
        assert.equal(record?.phase, 'quarantined');
        assert.ok(record.stop?.outcome === 'stop_unconfirmed' && record.stop.reason === 'descendants_remaining');
        const providerSlots = new ProviderSlots(env.G5_SLOT_PATH);
        try { assert.equal(providerSlots.read('codex')?.state, 'quarantined'); }
        finally { providerSlots.close(); }
      }
      return;
    }
    assert.deepEqual([result.status, result.pushes, result.pulls, result.probeCounts], [0, 1, 1, 1]);
    assert.equal(result.receipt.status, 'published');
    const inventory = new ExecutionInventory(inventoryRoot).list();
    assert.equal(inventory.length, 1);
    assert.equal(inventory[0]?.stop?.outcome, 'verified_stopped');
    assert.equal(inventory[0]?.stop?.observation.hostProcesses, 0);
    const db = new DatabaseSync(ledgerPath, { readOnly: true });
    try {
      const stored = db.prepare('SELECT prepared FROM g5_publish').get();
      const prepared: unknown = JSON.parse(String(stored?.prepared));
      assert.ok(prepared && typeof prepared === 'object' && 'sha' in prepared);
      assert.equal(prepared.sha, result.sha);
      assert.equal(result.receipt.sha, result.sha);
    } finally { db.close(); }
    assert.equal(execFileSync('git', ['-C', tree, 'diff-tree', '--no-commit-id', '-r', '--name-only', result.sha], { encoding: 'utf8' }), file + '\n');
    const replay = invoke();
    assert.deepEqual(replay.receipt, result.receipt);
    assert.deepEqual([replay.status, replay.launches, replay.pushes, replay.pulls], [0, 1, 1, 1]);
    t.diagnostic('new subprocess replay: same PR/SHA, cumulative launch/push/PR 1/1/1');
    return;
  }
  if (reassignedDependency) {
    const original = await claim('g5-lost-worker');
    assert.equal(original?.path.taskId, writeTask.path.taskId);
    await expireClaim('g5-lost-worker');
  }
  async function upgradeLegacyClaim() {
    const legacy = { ...queue, path: writeTask.path, approvalId: request.approvalId, requestId: request.claimRequestId };
    const dispatch = { purpose: 'dispatch', action: 'read' } as const;
    const fields = [...keys, legacy.path.taskId, legacy.planDigest, legacy.scopeEpoch, legacy.approvalId, legacy.requestId];
    const { rows: before } = await history();
    assert.equal(before.length, 52);
    assert.equal(before.at(-1)?.name, '0054_g5_worker_key_pin.sql');
    await principals.transactions.run(context, dispatch, sql => sql.query(`INSERT INTO v2.scheduler_claims
      (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,request_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, fields));
    const { rows: original } = await savedClaims();
    assert.equal(original.length, 1);

    await applyHistoricalMigrations(admin, '0055_g5_attempt_cancellation.sql');
    const cancel = (taskId: string, claimRequestId: string, commandId: string) => withConnection(admin, sql =>
      sql.query(`INSERT INTO v2.g5_attempt_cancellations
        (scope_id,goal_id,plan_id,task_id,run_id,attempt_id,claim_request_id,request_digest,
         session_id,lease_id,lease_epoch,command_id,disposition,grant_id,grant_revision,grant_epoch)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,1,$6,'cancelled',$11,1,1) RETURNING *`,
      [...keys, taskId, request.path.executionRunId, commandId, claimRequestId, canonicalDigest(request),
        request.sessionId, request.leaseId, controlGrant.grantId]));
    const cancellation = await cancel(legacy.path.taskId, legacy.requestId, 'legacy-cancel');
    const otherTask = 'other-task';
    await withConnection(admin, sql => sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', [...keys, otherTask]));
    const insertClaim = (taskId: string, requestId: string) => withConnection(admin, sql => sql.query(`INSERT INTO v2.scheduler_claims
      (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,request_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [...keys, taskId, legacy.planDigest, legacy.scopeEpoch, legacy.approvalId, requestId]));
    // 0055's two independent FKs admit this crossed identity for a privileged writer.
    await insertClaim(otherTask, 'other-request');
    await cancel(legacy.path.taskId, 'other-request', 'crossed-legacy');
    const history055 = (await history()).rows;
    await assert.rejects(migrate(admin), { code: '23503', constraint: 'g5_cancellation_claim_fkey' });
    assert.deepEqual((await history()).rows, history055);
    await withConnection(admin, sql => sql.query("DELETE FROM v2.g5_attempt_cancellations WHERE command_id='crossed-legacy'"));
    await withConnection(admin, sql => sql.query("DELETE FROM v2.scheduler_claims WHERE request_id='other-request'"));
    await applyHistoricalMigrations(admin, '0056_scheduler_claim_expiry.sql');
    const leasedPath = { ...request.path, taskId: 'successor' };
    const leasedRequestId = 'legacy-leased-request';
    await insertClaim(leasedPath.taskId, leasedRequestId);
    const legacyLeaseId = 'legacy-lease-id';
    const legacyBinding = { ...binding, leaseId: legacyLeaseId };
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.execution_bindings(scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scope, binding.queueId, binding.credentialId, repositoryId, worktreeId, legacyLeaseId, legacyBinding]);
    });
    const leasedWorkspace = { version: 1 as const, path: leasedPath, worktreeId, repositoryId,
      canonicalRef: baseRef, baseOid: baseSha, allowedPathsDigest: workspaceSpec.allowedPathsDigest,
      credentialRef: binding.credentialId, queueId: binding.queueId, sessionId: request.sessionId,
      leaseId: legacyLeaseId, leaseEpoch: 1 };
    const legacyLeases = new WorkspaceLeaseCoordinator(principals.transactions, context,
      { assertCurrent: () => assert.fail('unstarted lease requires no stop receipt') },
      { assertEvidence: () => assert.fail('unstarted lease requires no saved work') });
    assert.deepEqual(await legacyLeases.claim({ binding: leasedWorkspace, execution: {
      version: 1, path: leasedPath, agentId: 'g5-codex', planDigest: legacy.planDigest, scopeEpoch: legacy.scopeEpoch,
      state: 'running', leaseEpoch: 1, sessionId: request.sessionId, isolation: { ...legacyBinding, version: 1 },
      invocationId: request.invocationId, fixRoundId: null, requestedModel: model, servedModel: null,
    }, lease: {
      version: 1, path: leasedPath, leaseId: legacyLeaseId, holder: worker, worktreeId, epoch: 1,
      scopeEpoch: legacy.scopeEpoch, state: 'held', acquiredAt: start, expiresAt: new Date(Date.now() + 60_000).toISOString(),
    } }, undefined, request.attemptId), { kind: 'claimed', epoch: 1 });
    await expire(undefined, legacyLeaseId);
    await legacyLeases.releaseExpiredUnstarted(leasedWorkspace, request.attemptId);
    await expireClaim(leasedRequestId);
    const storedLegacyLease = () => withConnection(admin, sql => sql.query(
      'SELECT * FROM v2.leases WHERE (scope_id,lease_id)=($1,$2)', [scope, legacyLeaseId]));
    const { rows: leaseBefore } = await storedLegacyLease();
    assert.equal(leaseBefore[0]?.state, 'released');
    await applyHistoricalMigrations(admin, '0057_scheduler_claim_lifecycle.sql');
    const { rows: history057 } = await history();
    assert.deepEqual(history057.slice(0, -3), before);
    assert.equal(history057.length, 55);
    assert.equal(history057.at(-3)?.name, '0055_g5_attempt_cancellation.sql');
    assert.equal(history057.at(-2)?.name, '0056_scheduler_claim_expiry.sql');
    assert.equal(history057.at(-1)?.name, '0057_scheduler_claim_lifecycle.sql');
    const { rows: claims057 } = await savedClaims();
    await migrate(admin);
    const { rows: upgraded } = await history();
    assertMigrationUpgrade(history057, upgraded, migrationsFrom('0058_scheduler_claim_supersession.sql'));
    assert.deepEqual((await savedClaims()).rows, claims057.map(row => ({ ...row, completion: null })));
    await migrate(admin);
    assert.deepEqual((await history()).rows, upgraded);

    assert.equal(await claim(legacy.requestId), null, 'legacy claim must not replay');
    assert.equal(await scheduler.admit(context, legacy), false);
    assert.equal(await claim('g5-legacy-replacement'), null, 'legacy claim must still fence its task');
    const { rows } = await principals.transactions.run(context, dispatch, sql =>
      sql.query('SELECT v2.reassign_scheduler_claim($1,$2,$3,$4,$5,$6,$7,$8,$9) AS replaced', [...fields, 'g5-legacy-replacement']));
    assert.deepEqual(rows, [{ replaced: false }]);
    assert.deepEqual((await storedLegacyLease()).rows, leaseBefore);
    assert.equal(await claim(leasedRequestId), null);
    assert.equal(await scheduler.admit(context, { ...legacy, path: {
      scope: leasedPath.scope, goalId: leasedPath.goalId, planId: leasedPath.planId, taskId: leasedPath.taskId,
    }, requestId: leasedRequestId }), false);
    const { rows: legacyFence } = await principals.transactions.run(context, dispatch, sql =>
      sql.query('SELECT v2.reassign_scheduler_claim($1,$2,$3,$4,$5,$6,$7,$8,$9) AS replaced',
        [...keys, leasedPath.taskId, legacy.planDigest, legacy.scopeEpoch, legacy.approvalId, leasedRequestId, 'cannot-replace']));
    assert.deepEqual(legacyFence, [{ replaced: false }]);
    const { scope: leaseScope, goalId, planId, taskId } = leasedPath;
    assert.deepEqual(await scheduler.resume(context, {
      path: { scope: leaseScope, goalId, planId, taskId }, planDigest: legacy.planDigest, scopeEpoch: legacy.scopeEpoch,
      predecessorRequestId: leasedRequestId, checkpointDigest: canonicalDigest(legacy),
      expectedGeneration: 0, commandId: 'resume-after-released-lease',
    }), { status: 'reconcile_required' });
    assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.scheduler_claim_successions WHERE scope_id=$1',
      [scope]))).rowCount, 0);
    assert.deepEqual((await savedClaims()).rows.filter(row => row.request_id === legacy.requestId),
      original.map(row => ({ ...row, expires_at: null, disposition: 'active',
      run_id: null, attempt_id: null, session_id: null, lease_id: null, lease_epoch: null, worktree_id: null,
      request_digest: null, verified_stop_digest: null, completion: null })));
    assert.deepEqual((await withConnection(admin, sql => sql.query('SELECT * FROM v2.g5_attempt_cancellations'))).rows,
      cancellation.rows);
    await assert.rejects(insertClaim(otherTask, legacy.requestId), { code: '23505', constraint: 'scheduler_claims_scope_id_request_id_key' });
    await assert.rejects(insertClaim(legacy.path.taskId, 'duplicate-active'), { code: '23505', constraint: 'scheduler_claims_active_task' });
    await insertClaim(otherTask, 'other-request');
    await assert.rejects(cancel(legacy.path.taskId, 'other-request', 'wrong-claim'), { code: '23503', constraint: 'g5_cancellation_claim_fkey' });
    const otherCancel = await cancel(otherTask, 'other-request', 'other-cancel');
    await expireClaim('other-request');
    const replacement = await principals.transactions.run(context, dispatch, sql =>
      sql.query('SELECT v2.reassign_scheduler_claim($1,$2,$3,$4,$5,$6,$7,$8,$9) AS replaced',
        [...keys, otherTask, legacy.planDigest, legacy.scopeEpoch, legacy.approvalId, 'other-request', 'next-request']));
    assert.deepEqual(replacement.rows, [{ replaced: true }]);
    const claims = await withConnection(admin, sql => sql.query(`SELECT request_id,disposition FROM v2.scheduler_claims
      WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4) ORDER BY request_id`, [...keys, otherTask]));
    assert.deepEqual(claims.rows, [{ request_id: 'next-request', disposition: 'active' },
      { request_id: 'other-request', disposition: 'abandoned' }]);
    assert.deepEqual((await withConnection(admin, sql => sql.query(
      'SELECT * FROM v2.g5_attempt_cancellations WHERE command_id=$1', ['other-cancel']))).rows, otherCancel.rows);
    return legacy;
  }
  const scheduled = await (variant === 'legacy_claim_upgrade' ? upgradeLegacyClaim() : schedule());
  const claimDisposition = async () => (await withConnection(admin, sql => sql.query(
    'SELECT disposition FROM v2.scheduler_claims WHERE (scope_id,request_id)=($1,$2)', [scope, request.claimRequestId]))).rows;
  async function prepareMaterialReplan() {
    const path = { ...plan.path, planId: 'g5-material-successor' };
    const ownerContext = await resolveFixtureIdentity(app, seedOwner, journal);
    const planningGrant = (action: 'record' | 'apply_replan') => ({
      ...grant(worker, { version: 1, capabilityId: 'g5-replan-' + action, purpose: 'planning', action,
        exportAllowed: false, resource: { scope: gogo, kind: 'plan', resourceId: plan.path.planId } }, 'g5-replan-' + action),
      kind: 'direct' as const, expiresAt: '2999-01-01T00:00:00Z',
    });
    const recordGrant = planningGrant('record');
    const replanGrant = planningGrant('apply_replan');
    const approvalGrant = { ...ownerGrant, kind: 'direct' as const, grantId: 'g5-successor-approval-grant', expiresAt: recordGrant.expiresAt,
      capability: { ...ownerGrant.capability, resource: { ...path, kind: 'approval' as const, resourceId: path.planId, taskId: null } } };
    await provision(admin, async sql => {
      for (const grant of [recordGrant, replanGrant, approvalGrant]) await storeGrant(sql, grant, ownerContext);
    });
    const trigger: ReplanEvidence = { kind: 'failed_verification', path: plan.path, planDigest: digest,
      taskIds: [run.taskId], source: { evidenceId: 'g5-material-evidence', revision: 1, digest: canonicalDigest('g5 failed verification') } };
    const decision: ReplanDecision = { version: 1, impact: 'material', reason: 'dod', path: plan.path,
      beforeDigest: digest, scopeEpoch: plan.scopeEpoch, expectedRevision: 2, decisionId: 'g5-material-replan',
      replacementPlanId: path.planId, affectedTaskIds: [run.taskId], evidence: [trigger.source],
      previousApprovalId: approval.approvalId, findingIds: [] };
    const policy: CommandAuthority = {
      resolvePlanDigests: (_context, path) => Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash,
        budgetPolicyDigest: hash, review: fixtureReview(path)! }),
      readReplanEvidence: () => Promise.resolve(trigger),
      validateReplanEvidence: () => Promise.resolve(),
      resolveReplan: (_context, _id, live) => Promise.resolve({ version: 1, live, trustedDecision: decision,
        priorApproval: approval, findings: [], provenEquivalent: [], grants: grantAuthority([replanGrant]),
        authorization: { capability: replanGrant.capability, grant: grantRef(replanGrant.grantId) } }),
      resolveDecision: (_context, callbackId, live) => Promise.resolve({ version: 1, live,
        expected: { version: 1, path, taskId: null, executionRunId: null, callbackId, subject: owner,
          sessionId: ownerContext.sessionId, expiresAt: approvalGrant.expiresAt, action: 'approve',
          planDigest: planDigest(live.plan), scopeEpoch: live.scopeEpoch, expectedRevision: live.revision },
        approvalId: callbackId, commandId: callbackId, grants: grantAuthority([approvalGrant]),
        authorization: { capability: approvalGrant.capability, grant: grantRef(approvalGrant.grantId) } }),
      reviewExecution: () => Promise.resolve('eligible'),
    };
    const commands = new Commands(principals.transactions, { gate: new PolicyGate(principals),
      grant: (_context, { operation }) => Promise.resolve(grantRef(operation === 'replan.record_evidence' ? recordGrant.grantId : replanGrant.grantId)),
    }, emptyGoalIntake, policy);
    await seedPlanCritique(admin, ownerContext, plan);
    await commands.execute(context, { ...fields(event.path, trigger.source.evidenceId, 1), kind: 'record_replan_evidence', source: trigger.source });
    const apply = { ...fields(event.path, decision.decisionId, 2), kind: 'apply_replan', decision,
      replacement: { ...plan, path, revision: 3, scopeEpoch: plan.scopeEpoch + 1,
        tasks: plan.tasks.map(task => ({ ...task, path: { ...path, taskId: task.path.taskId } })),
        planning: { ...plan.planning, parent: { planId: plan.path.planId, revision: plan.revision, digest } } } };
    const replacement = await commands.prepareReplan(context, apply);
    await seedPlanCritique(admin, ownerContext, replacement);
    const callbackId = 'g5-approve-material-successor';
    return { apply: () => commands.execute(context, { ...apply, replacement }), approve: async () => {
      const { expected } = await policy.resolveDecision(ownerContext, callbackId, { ...planAuthority(), plan: replacement,
        scopeEpoch: replacement.scopeEpoch, revision: 3 });
      await new LegacyCommandsFixture(principals.transactions, policy).execute(ownerContext,
        { ...fields(event.path, callbackId, 3), kind: 'record_decision', callback: expected });
    } };
  }
  if (reassignedDependency) {
    assert.equal(await claim('g5-lost-worker'), null);
    assert.equal(await claim('g5-before-replacement-lease'), null);
  }
  const commitVerify = async () => {
    const ownerContext = await resolveFixtureIdentity(app, seedOwner, journal);
    await verifyWithLag(principals, ownerContext, context, event.path, controlGrant.grantId);
    await assertVerifyBlocksScheduler(scheduler, context, scheduled);
  };
  let entered!: () => void;
  const stageEntered = new Promise<void>(resolve => { entered = resolve; });
  let resume!: () => void;
  const freeStage = new Promise<void>(resolve => { resume = resolve; });
  let removeEntered!: () => void;
  const removePending = new Promise<void>(resolve => { removeEntered = resolve; });
  let resumeRemove!: () => void;
  const freeRemove = new Promise<void>(resolve => { resumeRemove = resolve; });
  let removeCalls = 0;
  const inventoryRoot = join(tenantRoot, 'inventory');
  const artifactRoot = join(tenantRoot, 'artifacts');
  let leaseExpiredAtWrite = false;
  const fake = daemon({
    ...(variant === 'bad_mount' && { inspectFault: 'mount' as const }),
    ...(variant === 'bad_identity' && { inspectFault: 'identity' as const }),
    exitAfterRelease: 0,
    onRelease: () => {
      writeFileSync(join(tree, file), runId + '\n');
      if (variant === 'unsafe_diff' || variant === 'stop_authority_mismatch') writeFileSync(join(tree, 'package.json'), '{}\n');
    },
    ...(['publish', 'interrupted_cleanup', 'expired_publish'].includes(variant) && { beforeRemove: async () => {
      if (++removeCalls !== 1) return;
      if (variant === 'interrupted_cleanup') throw new Error('caller_interrupted_before_rm');
      removeEntered();
      await freeRemove;
    } }),
  });
  const verifier = new DockerLauncher(fake.client, { image, daemonId: 'daemon-1', egressImage: image,
    credentialState: join(root, 'credentials'), operatorHome: root, egressPrefix: 'fixture' });
  let delivered = 0;
  let connections = 0;
  let policyDenials = 0;
  let pushes = 0;
  let creates = 0;
  let branch: string | null = null;
  let pull: Pull | undefined;
  const mutations: ({ kind: 'push'; ref: string; sha: string } | { kind: 'pull'; head: string; base: string; pull: Pull })[] = [];
  let readbackUnavailable = false;
  let headReadsAfterPush = 0;
  const revoke = () => withConnection(admin, sql => sql.query(
    'UPDATE v2.grant_epochs SET revoke_epoch=revoke_epoch+1 WHERE scope_id=$1 AND grant_id=$2',
    [scope, ownerGrant.grantId]));
  let revokedAfterAdmission = false;
  let verifiedAtLeaseBoundary = false;
  let checkedReplanLease = false;
  let verifyCommittedBeforePublish = false;
  let verifyCommittedBeforeLaunch = false;
  let checkedReleaseApproval = false;
  let leaseClaimRows: number | null = null;
  let goalLockedAtRecheck: boolean | undefined;
  let goalLockedAtRelease: boolean | undefined;
  let releaseRaceVerifyCommitted = false;
  let releaseClaimBarrier!: () => void;
  const claimBarrier = new Promise<void>(resolve => { releaseClaimBarrier = resolve; });
  const submittingRuns = new Map<unknown, unknown>();
  const goalWriteBlocked = async () => {
    try {
      await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.goal_heads WHERE scope_id=$1 AND goal_id=$2 FOR UPDATE NOWAIT',
        keys.slice(0, 2)));
      return false;
    } catch (error) {
      if (error instanceof Error && 'code' in error && error.code === '55P03') return true;
      throw error;
    }
  };
  const executionPool = {
    end: () => app.end(),
    connect: async () => {
      const client = await app.connect();
      let checkedOwnerApproval = false;
      let preparedDelivery = false;
      const query: typeof client.query = async (statement, params) => {
        if (replanBeforeLease && statement.includes('SELECT COALESCE(MAX(epoch),0)')) checkedReplanLease = true;
        if (concurrentSubmissions && appUri && statement.includes('v2.bind_scheduler_claim(')) {
          const { rows: [session] } = await client.query('SELECT pg_backend_pid() AS pid');
          submittingRuns.set(params?.[6], session?.pid);
          if (submittingRuns.size === 2) releaseClaimBarrier();
          const timer = new AbortController();
          try {
            await Promise.race([claimBarrier, delay(5_000, undefined, { signal: timer.signal })
              .then(() => assert.fail('both submissions must reach scheduler claim binding'))]);
          } finally {
            timer.abort();
          }
        }
        if (statement.includes('v2.record_policy_denial')) policyDenials++;
        if (variant === 'legacy_claim_upgrade' && statement.includes('FROM v2.scheduler_claims')) {
          const result = await client.query(statement, params);
          assert.deepEqual(params, [...keys, run.taskId, request.planDigest, request.scopeEpoch, request.approvalId, request.claimRequestId]);
          leaseClaimRows = result.rowCount;
          return result;
        }
        if (variant === 'verify_at_release') {
          if (checkedReleaseApproval && goalLockedAtRecheck === undefined && statement.includes('SELECT body, state, expires_at')) {
            // Probe the Owner's lock at the boundary between the final approval and lease checks.
            goalLockedAtRecheck = await goalWriteBlocked();
            if (!goalLockedAtRecheck) {
              await commitVerify();
              releaseRaceVerifyCommitted = true;
            }
          }
          const result = await client.query(statement, params);
          if (statement.includes('v2.control_grant') && params?.[1] === ownerGrant.grantId
              && result.rows[0]?.allowed === true && fake.calls.some(call => call[0] === 'exec' && call.includes('state'))) {
            checkedReleaseApproval = true;
          }
          return result;
        }
        if (variant === 'prepared_only') {
          if (preparedDelivery && statement === 'COMMIT') throw new Error('caller_interrupted_before_delivery_commit');
          const result = await client.query(statement, params);
          if (statement.includes('INSERT INTO v2.delivery_attempts')) preparedDelivery = true;
          return result;
        }
        if ((variant === 'revoked_at_claim' && !revokedAfterAdmission)
            || (replanBeforeLease && !verifiedAtLeaseBoundary)
            || (variant === 'verify_at_lease_transaction' && !verifiedAtLeaseBoundary)) {
          const result = await client.query(statement, params);
          if (statement.includes('v2.control_grant') && params?.[1] === ownerGrant.grantId) {
            checkedOwnerApproval = result.rows[0]?.allowed === true;
          }
          if (checkedOwnerApproval && statement === 'COMMIT') {
            // The admission client stays checked out after COMMIT. The Owner command
            // uses another connection and commits before G5 can enter the lease transaction.
            if (variant === 'verify_at_lease_transaction' || replanBeforeLease) {
              if (replanBeforeLease) {
                const replan = await prepareMaterialReplan();
                await replan.apply();
                assert.deepEqual(await claimDisposition(), [{ disposition: 'active' }]);
                assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
                await replan.approve();
              } else await commitVerify();
              verifiedAtLeaseBoundary = true;
            } else {
              await revoke();
              revokedAfterAdmission = true;
            }
          }
          return result;
        }
        return client.query(leaseExpiredAtWrite
          ? statement.replace('expires_at <= clock_timestamp() AS expired', "expires_at <= 'infinity'::timestamptz AS expired")
          : statement, params);
      };
      return { query, release: () => client.release() };
    },
  };
  const executionDeployment: ExecutionDeployment = { pool: executionPool, policy: fixtureDeployment, journal, credentials, verify, subject: worker,
    request, workspace: workspaceSpec, queueId: binding.queueId, agentId: 'g5-codex', agentGrant: {
      grantId: agentGrant.grantId, revision: agentGrant.revision, revokeEpoch: agentGrant.revokeEpoch },
    approvalGrantPolicyVersion: policyVersion, usageBinding,
    prompt: cliReadback ? 'Write exactly ' + JSON.stringify(runId) + ' followed by a newline to g5-proof.txt. Do not modify other files.'
      : 'Update the approved README.md', timeoutMs: 60_000,
    inventoryRoot, artifactRoot, stopAuthorityKey: variant === 'stop_authority_mismatch' ? randomBytes(32) : stopAuthorityKey,
    ledgerPath: join(tenantRoot, 'publish.sqlite'), target,
    createLifecycle: inventory => {
      const lifecycle = new ProcessLifecycle(async (argv, options) => {
        if (variant === 'verify_at_release' && argv[0] === 'exec' && argv.includes('release')) {
          goalLockedAtRelease = await goalWriteBlocked();
        }
        return fake.client(argv, options);
      }, slots, inventory, { image, hostId: 'g5-fixture', bootId,
      daemonId: 'daemon-1', limits, processProbe: () => variant === 'unconfirmed_stop' ? 1 : 0, workspaceLauncher: {
        stageG5: async () => {
          delivered++;
          entered();
          if (variant !== 'revoked_at_claim' && !schedulerGate) await freeStage;
          return { args: [], mounts: [], cleanup: () => Promise.resolve(variant !== 'credential_cleanup') };
        },
        recoverG5Credentials: () => Promise.resolve(true),
        verifyG5Container: async expected => {
          const verified = await verifier.verifyG5Container(expected);
          if (verified && expected.running && usageBeforeRelease) await commitUsage();
          return verified;
        },
      } });
      return {
        start: async (...args) => {
          if (interruptedClaim || concurrentSubmissions || leaseBeforeReplan || upgradeVariant) {
            throw new Error('caller_interrupted_after_claim');
          }
          if (variant === 'verify_before_launch') {
            const lease = await withConnection(admin, sql => sql.query(
              'SELECT state,launch_started FROM v2.leases WHERE lease_id=$1', [request.leaseId]));
            assert.deepEqual(lease.rows, [{ state: 'held', launch_started: false }]);
            await commitVerify();
            verifyCommittedBeforeLaunch = true;
          }
          return lifecycle.start(...args);
        },
        supervise: async (...args) => {
          if (variant === 'verify_at_release' && !releaseRaceVerifyCommitted) {
            await commitVerify();
            releaseRaceVerifyCommitted = true;
          }
          if (usageBeforePublish) {
            assert.equal(inventory.read(args[0].identity.slotNonce)?.phase, 'running');
            await commitUsage();
          }
          const stopped = await lifecycle.supervise(...args);
          if (variant === 'verify_before_publish') {
            assert.ok(!('trigger' in stopped));
            assert.equal(stopped.result.outcome, 'verified_stopped');
            assert.equal(stopped.result.requestedSignal, 'none');
            assert.deepEqual({ connections, pushes, creates }, { connections: 0, pushes: 0, creates: 0 });
            await commitVerify();
            verifyCommittedBeforePublish = true;
          }
          return stopped;
        },
        reconcileFinished: lifecycle.reconcileFinished.bind(lifecycle),
      };
    },
    connect: connection => {
      assert.deepEqual(connection, target);
      connections++;
      return Promise.resolve({
        readRef: ref => {
          if (ref === baseRef) {
            if (variant === 'expired_before_push' || variant === 'expired_before_pull' && pushes === 1) {
              leaseExpiredAtWrite = true;
            }
            return seedPublishVerification(admin, request, verifierCredentials).then(() => baseSha);
          }
          if (branch && variant === 'moved_head' && ++headReadsAfterPush > 1) return Promise.resolve('e'.repeat(40));
          return Promise.resolve(branch);
        },
        findPulls: () => {
          if (readbackUnavailable) {
            readbackUnavailable = false;
            return Promise.reject(new Error('readback_unavailable'));
          }
          return Promise.resolve(pull ? [pull] : []);
        },
        push: (root, ref, expectedOld, sha) => {
          assert.equal(root, tree);
          assert.match(ref, /^refs\/heads\/g5\/[a-f0-9]{64}$/u);
          assert.equal(expectedOld, null);
          assert.equal(branch, null);
          branches(root, sha);
          if (usageBeforePublish) {
            assert.equal(execFileSync('git', ['-C', root, 'show', `${sha}:${file}`], { encoding: 'utf8' }),
              'Approved README change\n');
          }
          pushes++;
          branch = sha;
          if (p08) mutations.push({ kind: 'push', ref, sha });
          if (variant === 'p08_lost_pull_ack') {
            readbackUnavailable = true;
            return Promise.reject(new Error('push_response_lost'));
          }
          return schedulerGate ? Promise.resolve() : Promise.reject(new Error('push_response_lost'));
        },
        createPull: (head, base) => {
          assert.ok(branch);
          assert.match(head, /^g5\/[a-f0-9]{64}$/u);
          assert.equal(base, baseBranch);
          creates++;
          readbackUnavailable = p08 || !schedulerGate;
          pull = { number: 7, url: `https://github.com/${target.owner}/${target.repo}/pull/7`, sha: branch };
          if (p08) mutations.push({ kind: 'pull', head, base, pull });
          return schedulerGate && !p08 ? Promise.resolve() : Promise.reject(new Error('pull_response_lost'));
        },
      });
    },
  };
  configureExecution(executionDeployment);
  const branches = (root: string, sha: string) => {
    const diff = execFileSync('git', ['-C', root, 'diff-tree', '--no-commit-id', '-r', '--name-only', sha], { encoding: 'utf8' });
    assert.equal(diff, file + '\n');
    assert.equal(execFileSync('git', ['-C', root, 'rev-parse', sha + '^'], { encoding: 'utf8' }).trim(), baseSha);
  };
  for (const invalid of [{ ...request, path: { ...request.path, scope: productB } }, { ...request, scopeEpoch: 2 }, { ...request, planDigest: hash },
    { ...request, repositoryId: 'different-repository' }, { ...request, write: { ...request.write!, baseSha: 'b'.repeat(40) } }]) {
    assert.deepEqual(await submitExecution(invalid), { status: 'denied', reason: 'approval_required' });
  }
  if (upgradeVariant) {
    await assert.rejects(submitExecution(request), /caller_interrupted_after_claim/);
    assert.deepEqual(await claimDisposition(), [{ disposition: 'leased' }]);
    const disposition = claimUpgradeDispositions[upgradeVariant];
    if (disposition !== 'leased') {
      // Seed a pre-upgrade terminal snapshot using the actual 0057 lease binding.
      await withConnection(admin, client => transaction(client, async sql => {
        await sql.query(`UPDATE v2.leases SET state='released',body=jsonb_set(body,'{state}','"released"')
          WHERE (scope_id,lease_id)=($1,$2)`, [scope, request.leaseId]);
        await sql.query(`UPDATE v2.scheduler_claims SET disposition=$3,verified_stop_digest=$4
          WHERE (scope_id,request_id)=($1,$2)`, [scope, request.claimRequestId, disposition, hash]);
      }));
    }
    await verifyClaimUpgrade([disposition]);
    assert.deepEqual(fake.calls, []);
    return;
  }
  if (replanBeforeLease || leaseBeforeReplan) {
    if (replanBeforeLease) {
      assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
      assert.equal(verifiedAtLeaseBoundary, true);
      assert.equal(checkedReplanLease, true);
      assert.deepEqual(await claimDisposition(), [{ disposition: 'superseded' }]);
      assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
      assert.deepEqual(await taskWrites(), { executions: 0, leases: 0, launch_intents: 0 });
    } else {
      await assert.rejects(submitExecution(request), /caller_interrupted_after_claim/);
      const replan = await prepareMaterialReplan();
      await assert.rejects(replan.apply(), /replan_effect_reconciliation_required/);
      assert.deepEqual(await claimDisposition(), [{ disposition: 'leased' }]);
      assert.deepEqual((await withConnection(admin, sql => sql.query(
        'SELECT plan_id,admission_open FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', keys.slice(0, 2)))).rows,
      [{ plan_id: plan.path.planId, admission_open: false }]);
      assert.deepEqual(await taskWrites(), { executions: 1, leases: 1, launch_intents: 1 });
    }
    assert.deepEqual(fake.calls, []);
    t.diagnostic(JSON.stringify({ disposition: (await claimDisposition())[0]?.disposition,
      ...(await taskWrites()), launches: fake.calls.length }));
    return;
  }
  assert.equal(delivered, 0);
  assert.equal(fake.calls.length, 0);
  if (concurrentSubmissions) {
    execFileSync('git', ['-C', repository, 'branch', otherRef, baseSha]);
    const workspace = workspaceEntry({ scope: gogo, repository, ref: otherRef, tenantRoot,
      worktreeRoot: workspaceSpec.worktreeRoot, credentialRef: binding.credentialId, allowedPaths: [file] });
    const competitor = { ...request, path: { ...request.path, executionRunId: 'g5-competing-run' },
      worktreeId: workspace.worktreeId, leaseId: 'g5-competing-lease', attemptId: 'g5-competing-attempt',
      invocationId: 'g5-competing-invocation', write: otherWrite };
    assert.notEqual(competitor.worktreeId, request.worktreeId);
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.execution_bindings(scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scope, binding.queueId, binding.credentialId, repositoryId, competitor.worktreeId,
        competitor.leaseId, { ...binding, worktreeId: competitor.worktreeId, leaseId: competitor.leaseId }]);
    });
    createLinkedWorktree(repository, workspace, { version: 1, path: competitor.path, repositoryId,
      canonicalRef: workspace.canonicalRef, baseOid: baseSha, queueId: binding.queueId, credentialRef: binding.credentialId,
      worktreeId: competitor.worktreeId, sessionId: competitor.sessionId, leaseId: competitor.leaseId,
      leaseEpoch: competitor.leaseEpoch, allowedPathsDigest: workspace.allowedPathsDigest });
    const other = createExecutionBinding({ ...executionDeployment, request: competitor, workspace });
    const submitSecond = () => other.submitExecution(competitor);
    const interrupted = async (result: Promise<unknown>) => {
      try { return await result; }
      catch (error) {
        if (error instanceof PolicyProofDenied && error.message === 'current_owner_approval_required') return 'lost_at_binding';
        assert.match(String(error), /caller_interrupted_after_claim/u);
        return 'committed';
      }
    };
    let outcomes: unknown[];
    if (appUri) {
      outcomes = await Promise.all([interrupted(submitExecution(request)), interrupted(submitSecond())]);
    } else {
      outcomes = [await interrupted(submitExecution(request)), await interrupted(submitSecond())];
      t.diagnostic('Sequential readback only. The claim binding barrier requires two PostgreSQL sessions.');
    }
    const readback = adminUri ? postgresPool(adminUri, 1) : admin;
    try {
      assert.deepEqual(await taskWrites(readback), { executions: 1, leases: 1, launch_intents: 1 });
    } finally {
      if (adminUri) await readback.end();
    }
    if (appUri) {
      assert.deepEqual(new Set(submittingRuns.keys()), new Set([run.executionRunId, competitor.path.executionRunId]));
      assert.equal(new Set(submittingRuns.values()).size, 2);
    }
    assert.equal(outcomes.filter(result => result === 'committed').length, 1);
    assert.deepEqual(outcomes.filter(result => result !== 'committed'),
      appUri ? ['lost_at_binding'] : [{ status: 'denied', reason: 'approval_required' }]);
    assert.deepEqual(fake.calls, []);
    return;
  }
  if (variant === 'stop_authority_mismatch') {
    await assert.rejects(submitExecution(request), /scheduler_stop_evidence_denied/u);
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT c.disposition, c.verified_stop_digest, l.state
      FROM v2.scheduler_claims c JOIN v2.leases l USING (scope_id,goal_id,plan_id,task_id,run_id,lease_id)
      WHERE (c.scope_id,c.request_id)=($1,$2)`, [scope, request.claimRequestId]));
    assert.deepEqual(rows, [{ disposition: 'leased', verified_stop_digest: null, state: 'held' }]);
    assert.deepEqual({ connections, pushes, creates }, { connections: 0, pushes: 0, creates: 0 });
    return;
  }
  if (variant === 'legacy_claim_upgrade') {
    assert.equal(leaseClaimRows, null, 'invalid requests must stop before the lease gate');
    assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
    assert.equal(leaseClaimRows, 0, 'the lease gate must reject the matching legacy row');
    assert.deepEqual(await taskWrites(), { executions: 0, leases: 0, launch_intents: 0 });
    assert.deepEqual(fake.calls, []);
    return;
  }
  if (variant === 'abandoned_before_lease' || variant === 'abandoned_claim_upgrade') {
    await expireClaim(scheduled.requestId);
    const replacement = await claim('g5-replacement');
    assert.deepEqual(replacement, { ...scheduled, requestId: 'g5-replacement' });
    if (variant === 'abandoned_claim_upgrade') {
      await verifyClaimUpgrade(['abandoned', 'active']);
      return;
    }
    const result = await submitExecution(request);
    const writes = await taskWrites();
    t.diagnostic(JSON.stringify({ original: scheduled.requestId, replacement: replacement?.requestId, result, writes }));
    assert.deepEqual(writes, { executions: 0, leases: 0, launch_intents: 0 },
      'abandoned worker must not acquire the replacement worker\'s lease');
    assert.deepEqual(result, { status: 'denied', reason: 'approval_required' });
    return;
  }
  if (variant === 'completed_before_lease') {
    await assert.rejects(principals.transactions.run(context, { purpose: 'command', action: 'read' }, sql =>
      recordCompletedTask(sql, writeTask.path, queue)), { code: '42501' });
    assert.deepEqual(await taskWrites(), { executions: 0, leases: 0, launch_intents: 0 });
    assert.equal(await scheduler.admit(context, scheduled), true);
    return;
  }
  if (usageLag) {
    assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'workflow_projection_lag' });
    if (usageBeforePublish) {
      assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'workflow_projection_lag' });
    }
    assert.equal(policyDenials, 0);
    assert.deepEqual({ connections, pushes, creates }, { connections: 0, pushes: 0, creates: 0 });
    const artifacts = readdirSync(artifactRoot);
    assert.ok(artifacts.some(name => name.endsWith('.json')));
    assert.ok(artifacts.every(name => !name.endsWith('.denied.json')));
    assert.deepEqual((await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases'))).rows,
      [{ state: usageBeforeRelease ? 'released' : 'held' }]);
    const head = await withConnection(admin, sql => sql.query(`UPDATE v2.goal_heads
      SET workflow_sequence=sequence, workflow_token=$3 WHERE (scope_id,goal_id)=($1,$2)
        AND sequence=2 AND workflow_sequence=1`, [...keys.slice(0, 2), canonicalDigest('g5-usage-projected')]));
    assert.equal(head.rowCount, 1);
    if (usageBeforeRelease) {
      assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'execution_attempt_finished' });
      assert.equal(fake.calls.filter(call => call[0] === 'exec' && call.includes('release')).length, 0);
      assert.deepEqual({ delivered, pushes, creates }, { delivered: 1, pushes: 0, creates: 0 });
    } else {
      assert.equal((await submitExecution(request)).status, 'published');
      assert.deepEqual({ delivered, pushes, creates }, { delivered: 1, pushes: 1, creates: 1 });
    }
    return;
  }
  if (variant === 'verify_before_lease' || variant === 'verify_at_lease_transaction' || dependency) {
    if (variant === 'verify_before_lease') await commitVerify();
    if (dependency) assert.equal(await claim('g5-before-prerequisite-succeeds'), null);
    const result = await submitExecution(request);
    if (variant === 'verify_at_lease_transaction') assert.equal(verifiedAtLeaseBoundary, true);
    assert.deepEqual(await taskWrites(), { executions: 0, leases: 0, launch_intents: 0 }, dependency
      ? 'F-02: G5 granted B a lease before the scheduler claimed B'
      : 'F-01: G5 granted a lease after Owner verify committed');
    assert.deepEqual(result, { status: 'denied', reason: 'approval_required' });
    assert.equal(fake.calls.length, 0);
    if (!dependency) return;

    await assert.rejects(principals.transactions.run(context, { purpose: 'command', action: 'read' }, sql =>
      recordCompletedTask(sql, prerequisite.path, queue)), { code: '42501' });
    assert.equal(await claim('g5-after-unverified-prerequisite'), null);
    // A claim admitted before upgrade must pass the current dependency check at lease time.
    await withConnection(admin, sql => sql.query(`INSERT INTO v2.scheduler_claims
      (scope_id,goal_id,plan_id,task_id,plan_digest,scope_epoch,approval_id,request_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [...keys, run.taskId, digest, request.scopeEpoch, request.approvalId, request.claimRequestId]));
    assert.equal(await claim(request.claimRequestId), null);
    assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
    assert.deepEqual(await taskWrites(), { executions: 0, leases: 0, launch_intents: 0 });
    return;
  }
  if (variant === 'verify_at_release') {
    const result = await submitExecution(request);
    assert.equal(goalLockedAtRecheck, true, 'Owner can write the Goal between the final approval and lease checks');
    assert.equal(goalLockedAtRelease, true, 'Owner can write the Goal while the workload gate opens');
    assert.equal(releaseRaceVerifyCommitted, true);
    assert.equal(fake.calls.filter(call => call[0] === 'exec' && call.includes('release')).length, 1);
    assert.deepEqual(result, { status: 'blocked', reason: 'approval_required' });
    assert.deepEqual({ pushes, creates }, { pushes: 0, creates: 0 });
    return;
  }
  if (variant === 'verify_before_launch' || variant === 'verify_before_publish') {
    const result = await submitExecution(request);
    if (variant === 'verify_before_launch') {
      assert.equal(verifyCommittedBeforeLaunch, true);
      assert.deepEqual(fake.calls.map(([command]) => command).filter(command => command === 'create' || command === 'start'), [],
        'F-01: G5 launched after Owner verify committed');
      assert.deepEqual(result, { status: 'blocked', reason: 'never_started' });
    } else {
      assert.equal(verifyCommittedBeforePublish, true);
      assert.deepEqual({ pushes, creates }, { pushes: 0, creates: 0 },
        'F-01: G5 pushed or created a PR after Owner verify committed');
      assert.deepEqual(result, { status: 'blocked', reason: 'approval_required' });
      assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.delivery_attempts'))).rowCount, 0);
    }
    return;
  }
  if (variant === 'publish') {
    const setIntakeDigest = (digest: string | null) => withConnection(admin, sql => sql.query(
      'UPDATE v2.goal_heads SET intake_digest=$3 WHERE scope_id=$1 AND goal_id=$2', [...keys.slice(0, 2), digest]));
    await setIntakeDigest(canonicalDigest('g5-pending-intake'));
    assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
    assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.leases'))).rowCount, 0);
    assert.equal(delivered, 0);
    assert.deepEqual(fake.calls, []);
    await setIntakeDigest(null);
  }
  if (variant === 'revoked' || variant === 'revoked_at_claim') {
    if (variant === 'revoked') await revoke();
    assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
    if (variant === 'revoked_at_claim') assert.equal(revokedAfterAdmission, true);
    assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.leases'))).rowCount, 0);
    assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.executions'))).rowCount, 0);
    assert.equal(fake.calls.length, 0);
    assert.deepEqual({ delivered, pushes, creates }, { delivered: 0, pushes: 0, creates: 0 });
    return;
  }
  assert.equal((await withConnection(admin, sql => sql.query('SELECT 1 FROM v2.leases'))).rowCount, 0);
  if (interruptedClaim) {
    await assert.rejects(submitExecution(request), /caller_interrupted_after_claim/);
    const { rows: committedClaim } = await withConnection(admin, sql => sql.query(
      'SELECT disposition FROM v2.scheduler_claims WHERE (scope_id,request_id)=($1,$2)',
      [scope, request.claimRequestId]));
    assert.deepEqual(committedClaim, [{ disposition: 'leased' }], 'lease commit must consume the scheduler claim');
    const { rows: exact } = await withConnection(admin, sql => sql.query(`SELECT run_id,attempt_id,session_id,lease_id,
      lease_epoch::text,worktree_id,request_digest FROM v2.scheduler_claims WHERE (scope_id,request_id)=($1,$2)`,
    [scope, request.claimRequestId]));
    assert.deepEqual(exact, [{ run_id: request.path.executionRunId, attempt_id: request.attemptId, session_id: request.sessionId,
      lease_id: request.leaseId, lease_epoch: String(request.leaseEpoch), worktree_id: request.worktreeId,
      request_digest: canonicalDigest(request) }]);
    assert.equal(await scheduler.admit(context, scheduled), false);
    await expireClaim(scheduled.requestId);
    const contenders: ReturnType<typeof claim>[] = [];
    if (appUri) {
      try {
        await withConnection(admin, client => transaction(client, async sql => {
          await sql.query('SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE', keys.slice(0, 2));
          contenders.push(claim('g5-contender-b'), claim('g5-contender-c'));
          await blockedSessions(sql, 2);
        }));
      } finally {
        await Promise.allSettled(contenders);
      }
    } else {
      contenders.push(Promise.resolve(await claim('g5-contender-b')), claim('g5-contender-c'));
    }
    assert.deepEqual(await Promise.all(contenders), [null, null]);
    assert.equal(await claim(request.claimRequestId), null);
    const counts = await taskWrites();
    assert.deepEqual(counts, { executions: 1, leases: 1, launch_intents: 1 });
    t.diagnostic(JSON.stringify({ claim: committedClaim[0], ...counts, launches: fake.calls.length,
      contenders: appUri ? 'two blocked sessions' : 'sequential' }));
    const inventory = new ExecutionInventory(inventoryRoot);
    assert.deepEqual(inventory.list(), []);
    assert.deepEqual(fake.calls, []);
    assert.deepEqual(await submitExecution(request), { status: 'busy', holder: run.executionRunId, epoch: request.leaseEpoch });
    if (variant === 'interrupted_claim') {
      await commitVerify();
      assert.deepEqual(await submitExecution(request), { status: 'denied', reason: 'approval_required' });
    }
    await expire();
    if (variant === 'interrupted_claim') {
      assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'never_started' });
      const lease = await withConnection(admin, sql => sql.query(
        'SELECT state,launch_started FROM v2.leases WHERE lease_id=$1', [request.leaseId]));
      assert.deepEqual(lease.rows, [{ state: 'released', launch_started: false }]);
      assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'never_started' });
      const execution = { purpose: 'execution', action: 'read' } as const;
      const reconcile = (sql: Sql, fields: unknown[]) =>
        sql.query('SELECT v2.reconcile_scheduler_claim($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) AS reconciled', fields);
      const identity = [...keys, run.taskId, request.claimRequestId, canonicalDigest(request), run.executionRunId,
        request.attemptId, request.leaseId, request.leaseEpoch, request.worktreeId];
      for (const [field, wrong] of [[4, 'other-request'], [9, request.leaseEpoch + 1]] as const) {
        const mismatched = identity.map((value, index) => index === field ? wrong : value);
        const { rows } = await principals.transactions.run(context, execution, sql => reconcile(sql, mismatched));
        assert.deepEqual(rows, [{ reconciled: false }]);
      }
      for (const [setting, wrong] of [['channel', 'cli'], ['role', 'owner']] as const) {
        await assert.rejects(principals.transactions.run(context, execution, async sql => {
          await sql.query('SELECT set_config($1,$2,true)', ['v2.' + setting, wrong]);
          await reconcile(sql, identity);
        }), { code: '42501' });
      }
      await assert.rejects(principals.transactions.run(context, execution, sql =>
        reconcile(sql, [scopeKey(productB), ...identity.slice(1)])), { code: '42501' });
    }
    assert.deepEqual(fake.calls, []);

    const { rows: [previous] } = await withConnection(admin, sql => sql.query(
      'SELECT e.body AS execution,l.body AS lease FROM v2.executions e JOIN v2.leases l USING (scope_id,goal_id,plan_id,task_id,run_id)'));
    const leaseId = 'g5-next-lease';
    const execution = AgentExecutionSchema.parse(previous?.execution);
    const successor = { ...run, taskId: 'successor', executionRunId: 'g5-next-run' };
    await provision(admin, async sql => {
      await sql.query(`INSERT INTO v2.execution_bindings(scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scope, binding.queueId, binding.credentialId, repositoryId, worktreeId, leaseId, { ...binding, leaseId }]);
    });
    const leases = new WorkspaceLeaseCoordinator(principals.transactions, context, new InventoryStopAuthority(inventory),
      { assertEvidence: () => assert.fail('never_started requires no saved work') });
    assert.deepEqual(await leases.claim({
      binding: { version: 1, path: successor, worktreeId, repositoryId, canonicalRef: baseRef, baseOid: baseSha,
        allowedPathsDigest: workspaceSpec.allowedPathsDigest, credentialRef: binding.credentialId,
        queueId: binding.queueId, sessionId: request.sessionId,
        leaseId, leaseEpoch: request.leaseEpoch + 1 },
      execution: { ...execution, path: successor, leaseEpoch: request.leaseEpoch + 1,
        invocationId: 'g5-next-invocation', isolation: { ...execution.isolation, leaseId } },
      lease: { ...LeaseSchema.parse(previous?.lease), path: successor, leaseId, epoch: request.leaseEpoch + 1,
        state: 'held', expiresAt: new Date(Date.now() + 60_000).toISOString() },
    }), { kind: 'claimed', epoch: request.leaseEpoch + 1 });
    assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'never_started' });
    assert.deepEqual(fake.calls, []);
    const states = await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases ORDER BY epoch'));
    assert.deepEqual(states.rows, [{ state: 'released' }, { state: 'held' }]);
    assert.deepEqual(await taskWrites(), { executions: 1, leases: 1, launch_intents: 1 });
    assert.deepEqual((await withConnection(admin, sql => sql.query(
      'SELECT disposition,verified_stop_digest FROM v2.scheduler_claims WHERE (scope_id,request_id)=($1,$2)',
      [scope, request.claimRequestId]))).rows, [{ disposition: 'leased', verified_stop_digest: null }]);
    return;
  }
  if (variant === 'provider_busy') {
    const other = slots.claim('codex', canonicalDigest(gogo), 'other-invocation', randomUUID());
    assert.ok(other);
    assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'never_started' });
    assert.equal(slots.read('codex')?.nonce, other.nonce);
    const leases = await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases WHERE lease_id=$1', [request.leaseId]));
    assert.deepEqual(leases.rows, [{ state: 'released' }]);
    assert.equal(fake.calls.length, 0);
    return;
  }
  const attempt = { inventoryRoot, ledgerPath: executionDeployment.ledgerPath, hostId: 'g5-fixture', bootId, daemonId: 'daemon-1' };
  const service = { purpose: 'execution', action: 'read' } as const;
  const snapshotRemote = (preparedSha: string) => ({
    refSha: branch, pulls: pull ? [pull] : [],
    parents: [execFileSync('git', ['-C', tree, 'rev-parse', preparedSha + '^'], { encoding: 'utf8' }).trim()],
    content: execFileSync('git', ['-C', tree, 'show', preparedSha + ':' + file], { encoding: 'utf8' }),
  });
  const cliReader = (preparedSha: string, remote: ReturnType<typeof snapshotRemote>) => {
    assert.ok(cliCustody && appUri && doctorUri && typeof controlConnection === 'string');
    return g5CliReadback(t, { control: cliCustody, appUri, doctorUri, controlUri: controlConnection,
      manifest: { request, workspace: workspaceSpec, subject: worker, queueId: binding.queueId,
        agentId: executionDeployment.agentId, agentGrant: executionDeployment.agentGrant,
        approvalGrantPolicyVersion: policyVersion, prompt: executionDeployment.prompt, timeoutMs: 60_000 },
      attempt, runId, repository, target, remote, preparedSha });
  };
  if (p08) {
    const blocked = { status: 'blocked', reason: 'publish_recovery_required' };
    assert.deepEqual(await submitExecution(request), blocked);
    assert.ok(branch);
    const action = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
    const ref = 'refs/heads/g5/' + action;
    const correlation = { action_id: action, attempt_id: request.attemptId, run_id: request.path.executionRunId,
      logical_run_id: 'goal-' + workflowKey(fixtureDeployment.environmentId, request.path) };
    const pendingReader = variant === 'p08_lost_pull_ack' ? await cliReader(branch, snapshotRemote(branch)) : undefined;
    if (pendingReader) {
      const push = { kind: 'push', ref, sha: branch };
      assert.deepEqual(mutations, [push]);
      assert.equal(pull, undefined);
      const held = await withConnection(admin, sql => sql.query(
        "SELECT 1 FROM v2.leases WHERE lease_id=$1 AND state='held' AND expires_at>clock_timestamp()", [request.leaseId]));
      assert.equal(held.rowCount, 1);
      t.diagnostic('P08 ' + JSON.stringify({ stage: 'push ACK lost', claimRequestId: request.claimRequestId, ...correlation, mutations }));
      assert.deepEqual(await pendingReader.reconcile(),
        { status: 'pull_pending', attemptId: request.attemptId, ref, preparedSha: branch });
      assert.deepEqual(mutations, [push]);
      assert.deepEqual(await submitExecution(request), blocked);
    }
    assert.ok(pull);
    const remote = snapshotRemote(branch);
    const published = { status: 'published', ...pull };
    const baseline = structuredClone(mutations);
    assert.deepEqual(baseline, [
      { kind: 'push', ref, sha: pull.sha },
      { kind: 'pull', head: ref.slice('refs/heads/'.length), base: baseBranch, pull },
    ]);
    assert.deepEqual({ ...remote, content: Buffer.from(remote.content) },
      { refSha: pull.sha, pulls: [pull], parents: [baseSha], content: Buffer.from(runId + '\n') });
    const rows = async (statement: string) => (await withConnection(admin, sql => sql.query(statement, keys.slice(0, 2)))).rows;
    const deliveries = () => rows(`SELECT d.action_id,d.attempt_id,d.run_id,d.logical_run_id,d.effect_kind
      FROM v2.g5_publish_effect_deliveries d WHERE (scope_id,goal_id)=($1,$2) ORDER BY effect_kind`);
    const claims = () => rows(`SELECT request_id,disposition FROM v2.scheduler_claims
      WHERE (scope_id,goal_id)=($1,$2) ORDER BY request_id`);
    const receipts = () => rows(`SELECT * FROM v2.effect_receipts
      WHERE (scope_id,goal_id)=($1,$2) ORDER BY sequence`);
    const statuses = async () => (await receipts()).map(({ status }) => ({ status }));
    const attestations = () => withConnection(admin, async sql => (await sql.query(
      'SELECT * FROM v2.g5_readback_attestations WHERE scope_id=$1', [scope])).rows);
    const delivered = [{ ...correlation, effect_kind: 'pull' }, { ...correlation, effect_kind: 'push' }];
    const leased = [{ request_id: request.claimRequestId, disposition: 'leased' }];
    assert.deepEqual(await deliveries(), delivered);
    assert.deepEqual(await claims(), leased);
    assert.deepEqual(await attestations(), []);
    const pendingReceipts = await statuses();
    assert.ok(pendingReceipts.every(row => row.status === 'unknown'));
    t.diagnostic('P08 ' + JSON.stringify({ stage: 'before', claimRequestId: request.claimRequestId, ...correlation, mutations: baseline }));

    if (variant === 'p08_wrong_readback') {
      const wrong = { ...remote, content: 'Q' + remote.content.slice(1) };
      const reader = await cliReader(branch, wrong);
      await reader.rejectWrongBytes();
      const receiptRows = await statuses();
      assert.deepEqual(receiptRows, [...pendingReceipts, { status: 'quarantined' }]);
      const fences = () => rows(`SELECT q.action_id,q.evidence_digest FROM v2.g5_publish_quarantines q
        WHERE (scope_id,goal_id)=($1,$2) AND NOT EXISTS (
          SELECT 1 FROM v2.g5_publish_quarantine_resolutions r
          WHERE (r.scope_id,r.goal_id,r.task_id,r.action_id,r.evidence_digest)=
            (q.scope_id,q.goal_id,q.task_id,q.action_id,q.evidence_digest))`);
      const fenced = await fences();
      assert.equal(fenced.length, 1);
      assert.equal(fenced[0]?.action_id, action);
      reader.observe(remote);
      await reader.rejectQuarantinedReplay();
      assert.deepEqual(await fences(), fenced);
      assert.deepEqual(await claims(), leased);
      assert.deepEqual(await statuses(), receiptRows);
      assert.deepEqual(await attestations(), []);
      t.diagnostic('P08 ' + JSON.stringify({ stage: 'fenced replay', ...correlation, fence: fenced[0], mutations }));
    } else {
      const receiptDigest = canonicalDigest(published);
      const readbackDigest = canonicalDigest({ target, ref, file, baseRef, remote });
      const requestDigest = canonicalDigest(request);
      const { environmentId } = fixtureDeployment;
      await assert.rejects(principals.transactions.run(context, service, sql => sql.query(
        'SELECT v2.attest_g5_readback($1,$2,$3,$4,$5,$6,$7,$8)',
        [1, environmentId, request, requestDigest, action, receiptDigest, readbackDigest, policyVersion])), { code: '42501' });
      assert.ok(pendingReader);
      const reader = pendingReader;
      reader.observe(remote);
      await reader.rejectPublisher();
      assert.deepEqual(await claims(), leased);
      assert.deepEqual(await attestations(), []);
      assert.deepEqual(await statuses(), pendingReceipts);
      assert.deepEqual(mutations, baseline);

      const [first, second] = await reader.concurrentReconcile();
      assert.deepEqual(second, first);
      assert.partialDeepStrictEqual(first, { attemptId: request.attemptId, path: request.path, preparedSha: pull.sha, ref, published });
      assert.deepEqual({ ...await reader.receipt() as object, ref }, first);
      const proof = [{ proof_version: 1, environment_id: environmentId, scope_id: scope,
        request_id: request.claimRequestId, request_digest: requestDigest, attempt_id: request.attemptId,
        action_id: action, receipt_digest: receiptDigest, readback_digest: readbackDigest }];
      assert.deepEqual(await attestations(), proof);
      const confirmedReceipts = await receipts();
      assert.equal(confirmedReceipts.filter(row => row.status === 'confirmed').length, 1);
      assert.deepEqual(await reader.reconcile(), first);
      assert.deepEqual(await receipts(), confirmedReceipts, 'replay must preserve the full receipt history');
      assert.deepEqual({ ...await reader.receipt() as object, ref }, first);
      assert.deepEqual(await attestations(), proof);
      assert.deepEqual(await claims(), [{ ...leased[0], disposition: 'succeeded' }]);
      t.diagnostic('P08 ' + JSON.stringify({ stage: 'confirmed replay', ...correlation, claimRequestId: request.claimRequestId,
        receiptDigest, readbackDigest, mutations }));
    }
    assert.deepEqual(await deliveries(), delivered);
    assert.deepEqual(await rows('SELECT action_id,attempt_id,run_id FROM v2.delivery_attempts WHERE (scope_id,goal_id)=($1,$2)'),
      [{ action_id: action, attempt_id: request.attemptId, run_id: request.path.executionRunId }]);
    assert.deepEqual(mutations, baseline);
    assert.deepEqual(await taskWrites(), { executions: 1, leases: 1, launch_intents: 1 });
    return;
  }
  if (reassignedDependency) {
    const published = await submitExecution(request);
    assert.equal(published.status, 'published');
    assert.deepEqual(await submitExecution(request), published);
    assert.deepEqual(await taskWrites(), { executions: 1, leases: 1, launch_intents: 1 });
    const { rows } = await withConnection(admin, sql => sql.query(`SELECT state, run_id, launch_intent
      FROM v2.leases WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)`, [...keys, run.taskId]));
    assert.deepEqual(rows, [{ state: 'released', run_id: request.path.executionRunId, launch_intent: request.attemptId }]);
    await expireClaim(scheduled.requestId);
    assert.equal(await claim('g5-after-release'), null, 'lease history still fences T and release does not complete T');
    const manifest = { ...executionDeployment, request };
    const receipt = await principals.transactions.run(context, service, sql => readReceipt({ attempt }, manifest, target, sql));
    const states = () => withConnection(admin, sql => sql.query(`SELECT c.disposition,e.body->>'state' AS state
      FROM v2.scheduler_claims c JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id)
      WHERE (c.scope_id,c.request_id)=($1,$2)`, [scope, request.claimRequestId]));
    assert.deepEqual((await states()).rows, [{ disposition: 'leased', state: 'running' }]);
    assert.equal(await claim('after-local-receipt'), null);
    assert.ok(controlConnection);
    const control = typeof controlConnection === 'string' ? postgresPool(controlConnection, 2) : controlConnection;
    if (typeof controlConnection === 'string') t.after(() => control.end());
    const broker = new ConnectionBroker(control, journal, true, fixtureDeployment);
    const readback = snapshotRemote(receipt.preparedSha);
    const reconcile = (authority = broker, workerContext = context) => reconcileAttempt({ runId }, manifest, target,
      receipt, () => Promise.resolve(readback), fixtureDeployment.environmentId, work => authority.run(workerContext, service, work));
    const action = canonicalDigest({ repositoryId: target.repositoryId, key: write.key });
    const observedDigest = canonicalDigest({ target, ref: 'refs/heads/g5/' + action, file, baseRef, remote: readback });
    const publishedDigest = canonicalDigest(receipt.published);
    const completionArgs = [request, canonicalDigest(request), action, publishedDigest, observedDigest, policyVersion] as const;
    const completeSql = 'SELECT v2.complete_claim($1,$2,$3,$4,$5,$6) AS completed';
    const attestSql = 'SELECT v2.attest_g5_readback($1,$2,$3,$4,$5,$6,$7,$8) AS completed';
    const submitAttestation = (parameters: readonly unknown[]) => broker.run(context, service,
      sql => sql.query(attestSql, [...parameters]));
    if (readbackDependency) {
      const successorTask = { ...scheduled.path, taskId: 'successor' };
      const expectedSuccessor = { ...scheduled, path: successorTask, requestId: 'g5-after-remote-receipt' };
      const successorLeases = () => withConnection(admin, async sql => (await sql.query(
        `SELECT lease_id,run_id,epoch::int FROM v2.leases WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,'successor')`,
        keys)).rows);
      const attestations = () => withConnection(admin, async sql => (await sql.query(
        'SELECT * FROM v2.g5_readback_attestations WHERE (scope_id,request_id)=($1,$2)', [scope, request.claimRequestId])).rows);
      const valid = [1, fixtureDeployment.environmentId, ...completionArgs];
      const waiting = [{ disposition: 'leased', state: 'running' }];
      if (readbackUpgrade) {
        // Create genuine pre-upgrade state through the 0059 DB entry point.
        assert.deepEqual((await broker.run(context, service, sql => sql.query(completeSql, [...completionArgs]))).rows,
          [{ completed: true }]);
        const before = (await history()).rows;
        const completed = await savedClaims();
        const execution = await states();
        await migrate(admin, undefined, 'recovery/060');
        const after = (await history()).rows;
        assert.deepEqual(after.slice(0, -1), before);
        assert.equal(after.at(-1)?.name, '0060_g5_readback_authority.sql');
        await migrate(admin, undefined, 'recovery/060');
        await upgradeMeteredFixture();
        const upgraded = (await history()).rows;
        assertMigrationUpgrade(after, upgraded, migrationsFrom('0061_pilot_planner_turns.sql'));
        assert.deepEqual((await savedClaims()).rows, completed.rows);
        assert.deepEqual((await states()).rows, execution.rows);
        assert.deepEqual(execution.rows, [{ disposition: 'succeeded', state: 'succeeded' }]);
        await assert.rejects(broker.run(context, service, sql => sql.query(completeSql, [...completionArgs])),
          /denial_authority_unavailable/u);
        assert.ok(restore);
        const journalDir = join(root, 'restore-journal');
        const witnessDir = join(root, 'restore-witness');
        mkdirSync(journalDir, { mode: 0o700 });
        mkdirSync(witnessDir, { mode: 0o700 });
        const recoveryJournal = new FileDenialJournal(journalDir, join(witnessDir, 'head.json'), randomBytes(32));
        await recoveryJournal.initialize();
        await restoreEmptyFixture(restore.recovery, restore.verifier, recoveryJournal);
        assert.equal(await claim(expectedSuccessor.requestId), null, 'restore leaves Goal admission closed');
        // Re-establish the fixture's approved workflow projection after restore
        // so the dependency assertion isolates the missing readback.
        assert.equal((await principals.transactions.run(context, { purpose: 'command', action: 'read', order },
          sql => sql.query(`UPDATE v2.goal_heads
          SET admission_open=true, workflow_needs_reconciliation=false
          WHERE (scope_id,goal_id)=($1,$2) AND NOT admission_open AND workflow_needs_reconciliation`,
          keys.slice(0, 2)))).rowCount, 1);
        assert.deepEqual((await broker.run(context, service, sql => sql.query(completeSql, [...completionArgs]))).rows,
          [{ completed: false }], '0059 replay must not bypass the authority check');
        assert.deepEqual((await submitAttestation(valid.with(6, canonicalDigest('wrong-legacy-readback')))).rows,
          [{ completed: false }]);
        assert.deepEqual(await attestations(), []);
        assert.equal(await claim(expectedSuccessor.requestId), null);
        assert.equal(await scheduler.admit(context, expectedSuccessor), false);
        assert.deepEqual(await successorLeases(), []);
      } else {
        const { rows } = await broker.run(context, service, sql => sql.query(completeSql,
          [...completionArgs.slice(0, 4), canonicalDigest('unattested-readback'), policyVersion]));
        const observed = { completed: rows[0]?.completed, states: (await states()).rows, leases: await successorLeases() };
        t.diagnostic(JSON.stringify(observed));
        assert.deepEqual(observed, { completed: false, states: waiting, leases: [] });
        await assert.rejects(principals.transactions.run(context, service, sql => sql.query(attestSql, valid)), { code: '42501' });
        await assert.rejects(principals.transactions.run(context, service, sql =>
          sql.query("INSERT INTO v2.g5_readback_attestations (proof_version) VALUES (1)")), { code: '42501' });
      }

      const assertDeniedAttestations = async () => {
        const mismatches = [[0, 2], [1, 'wrong-environment'],
          [2, { ...request, path: { ...request.path, scope: productB } }],
          [2, { ...request, claimRequestId: 'wrong-request' }], [3, canonicalDigest('wrong-request')],
          [2, { ...request, attemptId: 'wrong-attempt' }], [4, canonicalDigest('wrong-action')],
          [5, canonicalDigest('wrong-receipt')]] as const;
        for (const [field, value] of mismatches) {
          assert.deepEqual((await submitAttestation(valid.with(field, value))).rows, [{ completed: false }]);
          assert.deepEqual((await states()).rows, waiting);
          assert.deepEqual(await attestations(), []);
          assert.equal(await claim(expectedSuccessor.requestId), null);
          assert.deepEqual(await successorLeases(), []);
        }
      };
      if (!readbackUpgrade) await assertDeniedAttestations();
      assert.equal(await scheduler.admit(context, expectedSuccessor), false);
      assert.deepEqual(await successorLeases(), []);

      execFileSync('git', ['-C', repository, 'branch', otherRef, baseSha]);
      const workspace = workspaceEntry({ scope: gogo, repository, ref: otherRef, tenantRoot,
        worktreeRoot: workspaceSpec.worktreeRoot, credentialRef: binding.credentialId, allowedPaths: [file] });
      const nextRequest = { ...request, path: { ...successorTask, executionRunId: 'g5-successor-run' },
        worktreeId: workspace.worktreeId, leaseId: 'g5-successor-lease', attemptId: 'g5-successor-attempt',
        invocationId: 'g5-successor-invocation', claimRequestId: expectedSuccessor.requestId, write: otherWrite };
      await provision(admin, async sql => {
        await sql.query(`INSERT INTO v2.execution_bindings(scope_id,queue_id,credential_id,repository_id,worktree_id,lease_id,body)
          VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scope, binding.queueId, binding.credentialId, repositoryId, nextRequest.worktreeId,
          nextRequest.leaseId, { ...binding, worktreeId: nextRequest.worktreeId, leaseId: nextRequest.leaseId }]);
      });
      createLinkedWorktree(repository, workspace, { version: 1, path: nextRequest.path, repositoryId,
        canonicalRef: otherWrite.baseRef, baseOid: baseSha, queueId: binding.queueId, credentialRef: binding.credentialId,
        worktreeId: nextRequest.worktreeId, sessionId: nextRequest.sessionId, leaseId: nextRequest.leaseId,
        leaseEpoch: nextRequest.leaseEpoch, allowedPathsDigest: workspaceSpec.allowedPathsDigest });
      const successor = createExecutionBinding({ ...executionDeployment, request: nextRequest, workspace,
        createLifecycle: () => ({
          start: () => { throw new Error('successor_lease_observed'); },
          supervise: () => assert.fail('successor launch is outside this test'),
          reconcileFinished: () => assert.fail('successor must have no prior launch'),
        }),
      });
      assert.deepEqual(await successor.submitExecution(nextRequest), { status: 'denied', reason: 'approval_required' });
      assert.deepEqual(await successorLeases(), []);

      const complete = cliReadback ? (await cliReader(receipt.preparedSha, readback)).reconcile : reconcile;
      const first = await complete();
      assert.deepEqual(first, { ...receipt, ref: 'refs/heads/g5/' + action });
      const succeeded = [{ disposition: 'succeeded', state: 'succeeded' }];
      assert.deepEqual((await states()).rows, succeeded);
      const proof = [{ proof_version: 1, environment_id: fixtureDeployment.environmentId, scope_id: scope,
        request_id: request.claimRequestId, request_digest: canonicalDigest(request), attempt_id: request.attemptId,
        action_id: action, receipt_digest: publishedDigest, readback_digest: observedDigest }];
      assert.deepEqual(await attestations(), proof);
      assert.deepEqual((await submitAttestation(valid.with(6, canonicalDigest('wrong-readback')))).rows, [{ completed: false }]);
      assert.deepEqual(await attestations(), proof);
      assert.deepEqual(await complete(), first);
      assert.deepEqual(await attestations(), proof);
      assert.deepEqual(await successorLeases(), []);

      assert.deepEqual(await claim(expectedSuccessor.requestId), expectedSuccessor);
      assert.equal(await scheduler.admit(context, expectedSuccessor), true);
      assert.equal(await scheduler.admit(context, scheduled), false);
      await assert.rejects(successor.submitExecution(nextRequest), /successor_lease_observed/u);
      const leases = [{ lease_id: nextRequest.leaseId, run_id: nextRequest.path.executionRunId, epoch: nextRequest.leaseEpoch }];
      assert.deepEqual(await successorLeases(), leases);
      assert.deepEqual(await complete(), first);
      assert.deepEqual(await successorLeases(), leases);
      assert.deepEqual(await attestations(), proof);
      return;
    }
    await assert.rejects(reconcile(principals.transactions), { code: '42501' });
    await assert.rejects(principals.transactions.run(context, service, sql =>
      sql.query(`UPDATE v2.executions SET body=jsonb_set(body,'{state}','"succeeded"')`)), { code: '42501' });
    const goalLock = 'SELECT 1 FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE';
    if (terminalRace) {
      // Reproduce a persisted terminal snapshot becoming visible while the writer waits for the Goal.
      let denied!: Promise<void>;
      await withConnection(admin, client => transaction(client, async sql => {
        await sql.query(goalLock, keys.slice(0, 2));
        denied = assert.rejects(reconcile(), /claim_completion_denied/u);
        await blockedSessions(sql, 1);
        if (terminalRace === 'superseded') {
          await sql.query(`UPDATE v2.scheduler_claims SET disposition='superseded',run_id=NULL,attempt_id=NULL,
            session_id=NULL,lease_id=NULL,lease_epoch=NULL,worktree_id=NULL,request_digest=NULL,verified_stop_digest=NULL
            WHERE (scope_id,request_id)=($1,$2)`, [scope, request.claimRequestId]);
        } else {
          await sql.query('UPDATE v2.scheduler_claims SET disposition=$3 WHERE (scope_id,request_id)=($1,$2)',
            [scope, request.claimRequestId, terminalRace]);
        }
      }));
      await denied;
      assert.deepEqual((await states()).rows, [{ disposition: terminalRace, state: 'running' }]);
      assert.equal(await claim('after-terminal-race'), null);
      return;
    }

    const stillWaiting = async () => {
      await assert.rejects(reconcile(), /claim_completion_denied/u);
      assert.deepEqual((await states()).rows, [{ disposition: 'leased', state: 'running' }]);
      assert.equal(await claim('after-rejected-proof'), null);
    };
    const otherSession = await principals.resolve({ ...credentials, sessionId: 'another-session' }, gogo);
    await assert.rejects(reconcile(broker, otherSession), /claim_completion_denied/u);
    const submitProof = (binding: ExecutionRequest, readbackDigest: string | null,
      proofDigest = publishedDigest, policyVersion: string | null = ownerGrant.policyVersion) =>
      submitAttestation([1, fixtureDeployment.environmentId, binding, canonicalDigest(request), action,
        proofDigest, readbackDigest, policyVersion]);
    assert.deepEqual((await submitProof(request, null)).rows, [{ completed: false }]);
    assert.deepEqual((await submitProof({ ...request, scopeEpoch: request.scopeEpoch - 1 }, observedDigest)).rows,
      [{ completed: false }]);
    await assert.rejects(broker.run(context, service, sql => sql.query(completeSql,
      [{ ...request, path: { ...request.path, scope: productB } }, ...completionArgs.slice(1)])), { code: '42501' });
    const delivery = [...keys, run.taskId, run.executionRunId, action, request.attemptId];
    const deliveryKey = '(scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)';
    const match = deliveryKey + '=($1,$2,$3,$4,$5,$6,$7)';
    const completionRows = () => withConnection(admin, async sql => (await sql.query(`SELECT
      c.xmin::text AS claim_version, e.xmin::text AS execution_version, c.completion, e.exit_receipt
      FROM v2.scheduler_claims c JOIN v2.executions e USING (scope_id,goal_id,plan_id,task_id,run_id)
      WHERE (c.scope_id,c.request_id)=($1,$2)`, [scope, request.claimRequestId])).rows);
    const countPublishes = () => withConnection(admin, async sql => (await sql.query(`SELECT count(*)::int AS count
      FROM v2.g5_publish_dispatches WHERE (scope_id,goal_id,plan_id,task_id)=($1,$2,$3,$4)`, delivery.slice(0, 4))).rows);
    const beforeCompletion = await completionRows();
    const assertNoCompletion = async () => {
      assert.deepEqual((await states()).rows, [{ disposition: 'leased', state: 'running' }]);
      assert.deepEqual(await completionRows(), beforeCompletion);
      assert.deepEqual(await taskWrites(), { executions: 1, leases: 1, launch_intents: 1 });
      assert.deepEqual(await countPublishes(), [{ count: 1 }]);
    };
    assert.deepEqual((await submitProof(request, observedDigest, canonicalDigest('wrong-receipt'))).rows, [{ completed: false }]);
    await assertNoCompletion();
    assert.deepEqual((await submitProof(request, observedDigest, publishedDigest, 'wrong-policy')).rows, [{ completed: false }]);
    await assertNoCompletion();
    assert.deepEqual((await submitProof(request, observedDigest, publishedDigest, null)).rows, [{ completed: false }]);
    await assertNoCompletion();
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query(`INSERT INTO v2.replan_decisions (scope_id,goal_id,plan_id,previous_approval_id,decision_id,body)
        VALUES ($1,$2,$3,$4,'completion-fence','{}')`, [...keys, request.approvalId]);
      await sql.query("INSERT INTO v2.task_fences VALUES ($1,$2,$3,$4,'completion-fence')", delivery.slice(0, 4));
    }));
    assert.deepEqual((await submitProof(request, observedDigest)).rows, [{ completed: false }]);
    await assertNoCompletion();
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query("DELETE FROM v2.task_fences WHERE decision_id='completion-fence'");
      await sql.query("DELETE FROM v2.replan_decisions WHERE decision_id='completion-fence'");
      await sql.query(`INSERT INTO v2.g5_attempt_cancellations
        (scope_id,goal_id,plan_id,task_id,run_id,attempt_id,claim_request_id,request_digest,
         session_id,lease_id,lease_epoch,command_id,disposition,grant_id,grant_revision,grant_epoch)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'completion-cancel','cancelled',$12,$13,$14)`,
      [...delivery.slice(0, 5), request.attemptId, request.claimRequestId, canonicalDigest(request), request.sessionId,
        request.leaseId, request.leaseEpoch, controlGrant.grantId, controlGrant.revision, controlGrant.revokeEpoch]);
    }));
    assert.deepEqual((await submitProof(request, observedDigest)).rows, [{ completed: false }]);
    await assertNoCompletion();
    await withConnection(admin, sql => sql.query("DELETE FROM v2.g5_attempt_cancellations WHERE command_id='completion-cancel'"));
    await withConnection(admin, sql => sql.query('DELETE FROM v2.g5_publish_dispatches WHERE ' + match, delivery));
    await stillWaiting();
    await withConnection(admin, sql => sql.query('INSERT INTO v2.g5_publish_dispatches ' + deliveryKey
      + ' VALUES ($1,$2,$3,$4,$5,$6,$7)', delivery));
    for (const status of ['unknown','absent']) {
      await withConnection(admin, sql => sql.query(`INSERT INTO v2.effect_receipts
        SELECT scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence+1,$8,evidence_id,
          evidence_revision,evidence_digest,recorded_at FROM v2.effect_receipts WHERE ` + match
          + ' ORDER BY sequence DESC LIMIT 1', [...delivery, status]));
      await stillWaiting();
      await withConnection(admin, sql => sql.query('DELETE FROM v2.effect_receipts WHERE ' + match
        + ' AND sequence=(SELECT max(sequence) FROM v2.effect_receipts WHERE ' + match + ')', delivery));
    }
    await withConnection(admin, sql => sql.query(`CREATE TABLE public.completion_steps (
      ordinal integer GENERATED ALWAYS AS IDENTITY, prior text, next text, receipt jsonb);
      CREATE FUNCTION public.record_completion_step() RETURNS trigger
      LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
      BEGIN
        INSERT INTO public.completion_steps(prior,next,receipt)
          VALUES (OLD.body->>'state',NEW.body->>'state',NEW.exit_receipt);
        RETURN NEW;
      END $$;
      CREATE TRIGGER record_completion_step AFTER UPDATE ON v2.executions
        FOR EACH ROW EXECUTE FUNCTION public.record_completion_step()`));
    const executionSteps = () => withConnection(admin, async sql => (await sql.query(
      'SELECT prior,next,receipt FROM public.completion_steps ORDER BY ordinal')).rows);
    let attempts!: Promise<Awaited<ReturnType<typeof reconcile>>[]>;
    await withConnection(admin, client => transaction(client, async sql => {
      await sql.query(goalLock, keys.slice(0, 2));
      attempts = Promise.all([reconcile(), reconcile()]);
      await blockedSessions(sql, 2);
    }));
    const [first, raced] = await attempts;
    assert.deepEqual(raced, first);
    assert.deepEqual((await states()).rows, [{ disposition: 'succeeded', state: 'succeeded' }]);
    const { rows: [exitReceipt] } = await withConnection(admin, sql => sql.query(`SELECT evidence_id AS "evidenceId",
      evidence_revision::int AS revision,evidence_digest AS digest FROM v2.effect_receipts WHERE ` + match
      + ' ORDER BY sequence DESC LIMIT 1', delivery));
    assert.ok(exitReceipt);
    assert.equal(exitReceipt.digest, publishedDigest);
    const steps = [
      { prior: 'running', next: 'verifying', receipt: null },
      { prior: 'verifying', next: 'succeeded', receipt: exitReceipt },
    ];
    assert.deepEqual(await executionSteps(), steps);
    for (const { prior, next, receipt: evidence } of steps) {
      assert.equal(transitionExecution(prior, next, evidence), next);
    }
    const completed = await completionRows();
    assert.deepEqual(completed[0]?.exit_receipt, exitReceipt);
    assert.deepEqual(await reconcile(), first);
    assert.deepEqual(await submitExecution(request), published);
    assert.deepEqual((await states()).rows, [{ disposition: 'succeeded', state: 'succeeded' }]);
    assert.deepEqual((await submitProof(request, canonicalDigest('different-readback'))).rows, [{ completed: false }]);
    await withConnection(admin, sql => sql.query(`INSERT INTO v2.effect_receipts
      SELECT scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id,sequence+1,'unknown',evidence_id,
        evidence_revision,evidence_digest,recorded_at FROM v2.effect_receipts WHERE ` + match
      + ' ORDER BY sequence DESC LIMIT 1', delivery));
    assert.deepEqual((await broker.run(context, service, sql => sql.query(completeSql, [...completionArgs]))).rows,
      [{ completed: false }]);
    assert.deepEqual(await completionRows(), completed);
    await withConnection(admin, sql => sql.query('DELETE FROM v2.effect_receipts WHERE ' + match
      + ' AND sequence=(SELECT max(sequence) FROM v2.effect_receipts WHERE ' + match + ')', delivery));
    assert.deepEqual(await taskWrites(), { executions: 1, leases: 1, launch_intents: 1 });
    assert.deepEqual(await countPublishes(), [{ count: 1 }]);
    assert.deepEqual({ delivered, pushes, creates }, { delivered: 1, pushes: 1, creates: 1 });
    const ready = await claim('g5-after-exact-success');
    assert.equal(ready?.path.taskId, 'successor');
    assert.deepEqual(await claim('g5-after-exact-success'), ready);
    assert.equal(await claim('g5-different-success-request'), null);
    const setWorkflowPhase = (phase: 'paused' | 'executing') => withConnection(admin, sql => sql.query(
      'UPDATE v2.goal_heads SET workflow_phase=$3 WHERE (scope_id,goal_id)=($1,$2)', [...keys.slice(0, 2), phase]));
    await setWorkflowPhase('paused');
    assert.deepEqual(await reconcile(), first);
    await setWorkflowPhase('executing');
    await revoke();
    assert.deepEqual(await reconcile(), first);
    assert.deepEqual(await completionRows(), completed);
    assert.deepEqual(await executionSteps(), steps);
    assert.deepEqual(await taskWrites(), { executions: 1, leases: 1, launch_intents: 1 });
    assert.deepEqual(await countPublishes(), [{ count: 1 }]);
    return;
  }
  const first = submitExecution(request);
  await Promise.race([stageEntered, first.then(result => assert.fail('caller finished before staging: ' + JSON.stringify(result)))]);
  try {
    assert.deepEqual(await submitExecution(request), { status: 'busy', holder: run.executionRunId, epoch: request.leaseEpoch });
    assert.equal(delivered, 1);
    assert.equal(fake.calls.filter(call => call[0] === 'create').length, 0);
  } finally { resume(); }
  if (variant === 'bad_mount' || variant === 'bad_identity') {
    const outcome = await first.catch(error => error as unknown);
    assert.equal(fake.calls.filter(call => call[0] === 'exec' && call.includes('release')).length, 0);
    assert.deepEqual(outcome, { status: 'blocked',
      reason: variant === 'bad_mount' ? 'execution_failed' : 'stop_unconfirmed' });
    assert.deepEqual({ pushes, creates }, { pushes: 0, creates: 0 });
    return;
  }
  if (variant === 'expired_before_push' || variant === 'expired_before_pull') {
    await assert.rejects(first, /lease_expired/);
    await expire();
    if (variant === 'expired_before_push') {
      for (let retry = 0; retry < 2; retry++) {
        assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'execution_attempt_finished' });
      }
      await withConnection(admin, sql => requireReplanReconciliation(sql, run));
    } else {
      branch = null; // Missing remote state cannot disprove a dispatched push.
      await assert.rejects(submitExecution(request), /lease_expired/);
    }
    const receipts = await withConnection(admin, sql => sql.query('SELECT status FROM v2.effect_receipts'));
    assert.deepEqual(receipts.rows, variant === 'expired_before_push' ? [{ status: 'absent' }] : []);
    assert.deepEqual({ pushes, creates }, { pushes: variant === 'expired_before_push' ? 0 : 1, creates: 0 });
    return;
  }
  if (variant === 'unsafe_diff') {
    const denied = { status: 'denied', reason: 'workspace_path_denied' };
    assert.deepEqual(await first, denied);
    execFileSync('git', ['-C', tree, 'restore', 'package.json']);
    assert.deepEqual(await submitExecution(request), denied);
    const state = await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases WHERE lease_id=$1', [request.leaseId]));
    assert.deepEqual(state.rows, [{ state: 'released' }]);
    await withConnection(admin, sql => requireReplanReconciliation(sql, run));
    assert.deepEqual({ delivered, connections, pushes, creates }, { delivered: 1, connections: 0, pushes: 0, creates: 0 });
    return;
  }
  if (variant === 'prepared_only') {
    await assert.rejects(first, /caller_interrupted_before_delivery_commit/);
    await expire();
    const finished = { status: 'blocked', reason: 'execution_attempt_finished' };
    assert.deepEqual(await submitExecution(request), finished);
    assert.deepEqual(await submitExecution(request), finished);
    const state = await withConnection(admin, sql => sql.query(`SELECT state,
      (SELECT count(*)::int FROM v2.delivery_attempts) AS deliveries,
      (SELECT count(*)::int FROM v2.effect_receipts) AS receipts FROM v2.leases WHERE lease_id=$1`, [request.leaseId]));
    assert.deepEqual(state.rows, [{ state: 'released', deliveries: 0, receipts: 0 }]);
    await withConnection(admin, sql => requireReplanReconciliation(sql, run));
    assert.deepEqual({ delivered, connections, pushes, creates }, { delivered: 1, connections: 1, pushes: 0, creates: 0 });
    return;
  }
  if (variant === 'unconfirmed_stop' || variant === 'credential_cleanup') {
    assert.deepEqual(await first, { status: 'blocked', reason: 'stop_unconfirmed' });
    assert.deepEqual(await submitExecution(request), { status: 'busy', holder: run.executionRunId, epoch: request.leaseEpoch });
    const held = await withConnection(admin, sql => sql.query('SELECT state FROM v2.leases WHERE lease_id=$1', [request.leaseId]));
    assert.deepEqual(held.rows, [{ state: 'stop_unconfirmed' }]);
    assert.deepEqual({ delivered, pushes, creates }, { delivered: 1, pushes: 0, creates: 0 });
    return;
  }
  if (variant === 'moved_head') {
    await assert.rejects(first, /publish_readback_conflict/);
    // A non-Goal write key still binds both deliveries to the Goal workflow before remote readback.
    assert.notEqual(write.key, run.goalId);
    const deliveries = await withConnection(admin, sql => sql.query(`SELECT d.effect_kind,
      d.logical_run_id = 'goal-' || h.workflow_key AS goal_bound
      FROM v2.g5_publish_effect_deliveries d JOIN v2.goal_heads h USING (scope_id,goal_id)
      WHERE d.scope_id=$1 AND d.attempt_id=$2 ORDER BY d.effect_kind`, [scope, request.attemptId]));
    assert.deepEqual(deliveries.rows, [{ effect_kind: 'pull', goal_bound: true }, { effect_kind: 'push', goal_bound: true }]);
    assert.deepEqual({ delivered, pushes, creates }, { delivered: 1, pushes: 1, creates: 0 });
    return;
  }
  if (variant === 'interrupted_cleanup') {
    await assert.rejects(first, /caller_interrupted_before_rm/);
    assert.deepEqual(await submitExecution(request), { status: 'blocked', reason: 'publish_recovery_required' });
  } else {
    await Promise.race([removePending, first.then(() => assert.fail('caller finished before removal'))]);
    try {
      assert.deepEqual(await submitExecution(request), { status: 'busy', holder: run.executionRunId, epoch: request.leaseEpoch });
      assert.equal(removeCalls, 1);
    } finally { resumeRemove(); }
    assert.deepEqual(await first, { status: 'blocked', reason: 'publish_recovery_required' });
  }

  // Replay the committed legacy dispatch with the current schema and no logical effect marker.
  await upgradeMeteredFixture();
  if (variant === 'expired_publish') await expire();
  const result = await submitExecution(request);
  if (variant === 'expired_publish') {
    assert.deepEqual(result, { status: 'published', ...pull });
    const deliveries = await withConnection(admin, sql => sql.query(`SELECT a.body->>'sha' AS sha, r.status
      FROM v2.delivery_attempts a JOIN v2.effect_receipts r USING (scope_id,goal_id,plan_id,task_id,run_id,action_id,attempt_id)
      WHERE a.lease_id=$1 AND a.attempt_id=$2`, [request.leaseId, request.attemptId]));
    assert.deepEqual(deliveries.rows, [{ sha: pull?.sha, status: 'confirmed' }]);
  }
  t.diagnostic(JSON.stringify(result));
  assert.equal(result.status, 'published');
  assert.deepEqual(await submitExecution(request), result);
  const realHead = branch;
  branch = 'e'.repeat(40);
  await assert.rejects(submitExecution(request), /publish_readback_conflict/);
  branch = realHead;
  assert.deepEqual({ delivered, pushes, creates }, { delivered: 1, pushes: 1, creates: 1 });
  assert.ok(fake.calls.some(call => call[0] === 'create' && call.includes('workspace-write') && call.includes('--read-only')
    && call.includes(`type=bind,src=${tree},dst=/repo`)));
  const state = await withConnection(admin, sql => sql.query(`SELECT l.state,l.epoch::text,c.verified_stop_digest IS NOT NULL AS verified
    FROM v2.leases l JOIN v2.scheduler_claims c USING (scope_id,goal_id,plan_id,task_id,run_id,lease_id)
    WHERE l.lease_id=$1`, [request.leaseId]));
  assert.deepEqual(state.rows, [{ state: 'released', epoch: String(request.leaseEpoch), verified: true }]);
}
