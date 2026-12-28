import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHmac, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after } from 'node:test';
import type { TestContext } from 'node:test';
import { Connection, WorkflowClient } from '@temporalio/client';
import { NativeConnection, Worker } from '@temporalio/worker';
import pg from 'pg';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext } from '../../src/contracts/identity.ts';
import { pilotOwnerRecoveryBytes } from '../../src/contracts/pilot-owner-recovery.ts';
import type { PilotOwnerRecoveryClaims } from '../../src/contracts/pilot-owner-recovery.ts';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { sandboxPublishArguments } from '../../src/contracts/execution.ts';
import { g5PilotEnvironment } from '../../src/entry/g5-attempt-contracts.ts';
import type { PilotDispatchPorts } from '../../src/entry/g5-pilot-dispatch-config.ts';
import { pilotBriefEvidence, pilotProofAcceptance, pilotProofArgv, pilotProofAssertion } from '../../src/entry/g5-pilot-planning.ts';
import type { Grant } from '../../src/contracts/expansion.ts';
import { runRenewalBytes, RenewRunAuthorizationSchema } from '../../src/contracts/run-renewal.ts';
import type { z } from 'zod';
import { OPERATION_REGISTRY, rolePolicyDigest, RolePolicySchema } from '../../src/contracts/policy.ts';
import type { PolicyAuthority } from '../../src/contracts/policy.ts';
import type { Approval, Event, PlanVersion } from '../../src/contracts/domain.ts';
import type { ExecutionIsolation } from '../../src/contracts/scope.ts';
import { CommandSchema, Commands, workflowKey } from '../../src/persistence/commands.ts';
import type { ResolvePlanDigests } from '../../src/persistence/commands.ts';
import { FileDenialJournal, genesis } from '../../src/persistence/journal.ts';
import { PolicyGate } from '../../src/persistence/policy.ts';
import { PrincipalBroker, receipt } from '../../src/persistence/principal-broker.ts';
import { Scheduler } from '../../src/scheduler/claim.ts';
import { ConnectionBroker, scopeKey } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { project } from '../../src/temporal/wire.ts';
import { readAttestationSignature } from '../../tools/g5-pilot-attempt.ts';
import { pilotMain, runPilotCli } from '../../tools/g5-pilot.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';
import { epoch, gogo, now, owner, planAuthority, planningMetadata, session, start, task, worker } from '../contracts/fixtures.ts';
import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { pilotFiles } from '../integration/g5-pilot.ts';
import { ownerContext, workerContext } from '../integration/temporal-fixture.ts';
import { workspaceEntry } from '../../src/execution/internal/worktrees.ts';
import { configurePilotDispatch, PilotBlocked, pilotPlanPath, pilotTarget, runPilotDispatch, runPilotOwnerRecovery } from '../../tools/g5-pilot-dispatch.ts';

// Keep the real metering methods available while the other pilot operations use the fixture.
const checkIn = Reflect.get(PolicyGate.prototype, 'checkIn');
const authorizeIn = Reflect.get(PolicyGate.prototype, 'authorizeIn');

const root = realpathSync(mkdtempSync(join(tmpdir(), 'g5-dispatch-')));
after(() => rmSync(root, { recursive: true, force: true }));
const repository = join(root, 'repo');
execFileSync('git', ['init', '--quiet', '--initial-branch=main', '--object-format=sha1', repository]);
execFileSync('git', ['-C', repository, '-c', 'user.name=Pilot fixture', '-c', 'user.email=fixture@example.invalid',
  'commit', '--quiet', '--allow-empty', '--no-gpg-sign', '-m', 'Fixture sandbox base']);
const baseSha = execFileSync('git', ['-C', repository, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();

function identity(subject: typeof owner) {
  return { subject, externalId: subject.actorId, epoch, proofFile: 'unused', publicKeyFile: 'unused' };
}
const dispatch = { runId: 'pilot-fixture', createdAt: start, grantExpiresAt: now, namespace: 'pilot',
  agentId: 'pilot-agent', approvalCapabilityId: 'pilot-approval', repository, tenantRoot: root,
  worktreeRoot: join(root, 'worktrees'), credentialRef: 'pilot-credential', baseSha };
const rolePolicy = RolePolicySchema.parse({ version: 1, policyId: 'pilot-policy', operations: OPERATION_REGISTRY });
const store = { version: '1.0', passwordFile: 'unused' };
const config: PilotConfig = {
  environmentId: g5PilotEnvironment, scope: gogo, rolePolicy, policyDigest: rolePolicyDigest(rolePolicy),
  identities: { owner: identity(owner), worker: identity(worker) }, database: { app: 'unused', doctor: 'unused', recovery: 'unused' },
  custody: { directory: root, witness: 'unused', keyFile: 'unused' }, inventory: { artifact: 'unused', signature: 'unused' },
  temporal: { frontendAddress: '127.0.0.1:7233', configFile: 'unused', serverDbHost: 'pg', serverDbPort: 5432,
    probeDbHost: '127.0.0.1', probeDbPort: 5432, persistence: store, visibility: store },
  dispatch,
};
const path = pilotPlanPath(config, dispatch.runId);
const taskPath = { ...path, taskId: 'g5-proof' };
const write = { key: path.goalId, baseSha, baseRef: 'refs/heads/main', file: 'g5-proof.txt' };
const { repositoryId } = workspaceEntry({ ...dispatch, scope: gogo, ref: write.baseRef, allowedPaths: [write.file] });
function direct(action: string, kind: 'repository' | 'agent', resourceId: string): Extract<Grant, { kind: 'direct' }> {
  return { version: 1, kind: 'direct', grantId: canonicalDigest({ path, action, kind }), revision: 1, revokeEpoch: 0,
    policyVersion: rolePolicy.policyId, grantor: owner, grantee: worker, granteeScope: gogo, issuedAt: start,
    expiresAt: dispatch.grantExpiresAt, delegationAllowed: false,
    capability: { version: 1, capabilityId: 'g5-' + action + '-' + kind, purpose: 'execution', action,
      exportAllowed: false, resource: { scope: gogo, kind, resourceId } } };
}
const agent = direct('use', 'agent', dispatch.agentId);
const repo = direct('dispatch', 'repository', repositoryId);
const approvalGrant = { ...repo, grantId: 'pilot-approval-grant', grantee: owner,
  capability: { ...repo.capability, capabilityId: dispatch.approvalCapabilityId, action: 'approve', purpose: 'owner-review',
    resource: { ...path, kind: 'approval' as const, taskId: null, resourceId: path.planId } } };
const controlGrant = { ...approvalGrant, grantId: 'pilot-control', capability: {
  ...approvalGrant.capability, capabilityId: 'pilot-control', purpose: 'execution', action: 'control',
  resource: { scope: gogo, kind: 'goal' as const, resourceId: path.goalId },
} };
const ref = ({ grantId, revision, revokeEpoch }: Grant) => ({ grantId, revision, revokeEpoch });
const proof = pilotBriefEvidence(path, {
  runId: dispatch.runId, content: dispatch.runId + '\n', baseSha, repositoryId, file: 'g5-proof.txt',
  createdAt: dispatch.createdAt, expiresAt: dispatch.grantExpiresAt, owner,
}).evidence.ref;
const proofTask = { ...task, path: taskPath, baseRevision: baseSha, repositoryId, allowedPaths: [write.file], evidence: [proof],
  commands: [{ commandId: 'verify-file', argv: pilotProofArgv(write.file, dispatch.runId) }],
  dod: [{ ...task.dod[0]!, dodId: 'proof-file', assertion: pilotProofAssertion(dispatch.runId + '\n'), verificationCheckId: 'verify-file' }],
  allowedActions: [agent, repo].map(grant => ({ capability: grant.capability, grant: ref(grant), tool: null,
    argumentsDigest: grant === repo ? sandboxPublishArguments(write, pilotTarget.repositoryId)
      : canonicalDigest({ write, agentId: dispatch.agentId }) })) };
const basePlan = { ...planAuthority().plan, path, requestedBy: worker, tasks: [proofTask], evidence: [proof],
  approvalCapabilityId: dispatch.approvalCapabilityId };
const plan = { ...basePlan, planning: { ...planningMetadata(basePlan),
  checks: [{ taskId: taskPath.taskId, bindings: [{ dodId: 'proof-file', commandId: 'verify-file',
    owner, environmentId: config.environmentId, acceptance: [{ assertionId: pilotProofAcceptance, evidence: proof }] }] }],
  repositories: [{ repositoryId, installationId: String(pilotTarget.installationId) }] } };
const goal = { version: 1, path: { scope: gogo, goalId: path.goalId }, owner, environmentId: config.environmentId,
  phase: 'intake', workflowSequence: 0, projectionLag: 0, objective: 'Write one G5 proof file', createdAt: start };
const approval: Approval = { version: 1, canonicalizationVersion: 1, path, taskId: null, approvalId: 'pilot-approved',
  commandId: 'pilot-approve', decidedAt: now, authorization: ref(approvalGrant), owner, decision: 'approve',
  planDigest: planDigest(plan), planRevision: plan.revision, scopeEpoch: epoch,
  effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest };
const queue = { path, planDigest: approval.planDigest, scopeEpoch: epoch };
const legacyRequestId = canonicalDigest({ queue, taskPath });
const issuer = generateKeyPairSync('ed25519');
export const stopAuthorityKey = Buffer.alloc(32, 1);
const workerProofPublicKey = join(root, 'worker.pub');
writeFileSync(workerProofPublicKey, issuer.publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });
const attempt = { queueId: 'pilot-execution', leaseEpoch: 1, workerProofPublicKey,
  inventoryRoot: join(root, 'inventory'), ledgerPath: join(root, 'publish.sqlite'),
  hostId: 'pilot-host', bootId: '0d4f7a9e-1111-4c2b-9a3e-5f6a7b8c9d0e', daemonId: 'daemon-1' };
let isolation: ExecutionIsolation | undefined;
let signatures = 0;
let importedIssuer = false;
const ownerKey = generateKeyPairSync('ed25519');
const reviewId = randomUUID();
const button = { kind: 'approve' as const, token: 'a'.repeat(22) };
// #569: the Owner approval window is 60 s and the verifier reads the wall clock, so every fixture mints its own
// decision and ticket when it is built. One module-level decision expired once the file had run for a minute.
type OwnerDecision = { goalId: string; reviewId: string; planDigest: string; expiresAt: string };
function ownerDecision(id = reviewId) {
  const decision: OwnerDecision = { goalId: path.goalId, reviewId: id, planDigest: approval.planDigest,
    expiresAt: new Date(Date.now() + 60_000).toISOString() };
  const ticket = { reviewId: id, owner, sessionId: ownerContext.sessionId, membershipEpoch: epoch,
    scopeEpoch: epoch, commandRevision: 3, telegram: null, expiresAt: decision.expiresAt, question: null, runApprovalId: null,
    plan: { path, digest: approval.planDigest, confirmationDigest: approval.planDigest, taskId: null,
      manifestDigest: canonicalDigest('manifest'), revision: plan.revision }, buttons: [button] };
  return { decision, ticket };
}
const signed = (claims: OwnerDecision & { action?: 'run' }, key = ownerKey.privateKey) =>
  sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), key).toString('base64url');

let fixtureSuccessorPlan: ((target: typeof path) => PlanVersion | undefined) | undefined;
let planningAvailable = true;
const defaultRenewalDigests: ResolvePlanDigests = () => assert.fail('unexpected renewal binding');
let remoteState: 'published' | 'push' | 'absent' | 'conflict' | 'offline' = 'published';
const ports: PilotDispatchPorts = {
  grant: (_context, request) => Promise.resolve(request.operation === 'goal.control.owner' ? ref(controlGrant) : undefined), intake: emptyGoalIntake,
  authority: { approvalGrant: () => Promise.resolve(approvalGrant), reviewExecution: () => Promise.resolve('eligible'),
    resolvePlanDigests: () => assert.fail('unexpected plan construction'),
    resolveRenewalDigests: defaultRenewalDigests },
  planCandidate: () => assert.fail('unexpected plan construction'),
  validateCandidate: () => assert.fail('unexpected plan validation'), attestPlan: () => assert.fail('unexpected plan write'),
  notifyWorkflow: () => assert.fail('unexpected workflow notification'),
  attempt: {
    provision: (binding: ExecutionIsolation) => { isolation = binding; return Promise.resolve(); },
    sign: (claims, manifest) => {
      if (importedIssuer) return readAttestationSignature({ ...dispatch, attempt }, claims, manifest);
      signatures++;
      return Promise.resolve(sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), issuer.privateKey).toString('base64url'));
    },
    readRemote: (_target, _ref, _file, sha) => remoteState === 'offline' ? Promise.reject(new Error('offline')) : Promise.resolve({
      refSha: remoteState === 'absent' ? null : remoteState === 'conflict' ? 'f'.repeat(40) : sha,
      pulls: remoteState === 'published' ? [{ number: 1, url: 'https://example.invalid/pull/1', sha }] : [],
      parents: [baseSha], content: dispatch.runId + '\n',
    }),
  },
};
configurePilotDispatch({
  dispatch() {
    if (!planningAvailable) return Promise.reject(new PilotBlocked('planning_services'));
    return Promise.resolve({ ...ports, ...(fixtureSuccessorPlan && { successorPlan: fixtureSuccessorPlan }) });
  },
  cancelGrant: () => Promise.resolve(ports.grant),
});

function fixture(t: TestContext, setup: 'ordered' | 'retry' | 'empty' | 'review' | 'run' | 'missing-acceptance' | 'prepare',
  policy = rolePolicy, pinKey = ownerKey.publicKey, attemptSettings = attempt) {
  let verifiedRevisionMarked = true;
  let verifiedRevision: string | undefined;
  let currentPlan: PlanVersion = plan;
  let currentApproval = approval;
  let goalEpoch = epoch;
  let approvalExpired = false;
  let renewed = false;
  let builderExpired = false;
  let builderRenewed = false;
  let authorizationFenced = false;
  let terminalPhase: 'completed' | 'cancelled' | 'abandoned' | undefined;
  let terminalLineage: string | undefined;
  let revokedGrantId: string | undefined;
  let mutationLocked = false;
  // One recorded command of the scope: the ledger row is scope-wide, the inbox row is visible to its recorder only.
  let recordedCommand: { commandId: string; subject: { actorId: string; principalId: string } } | undefined;
  const renewalInbox = new Map<unknown, Record<string, unknown>>();
  let sequence = 3;
  let workflowSequence = 3;
  let ledgerLookups = 0;
  let authorizations = 0;
  const renewalSuccessors = new Map<string, { grantId: string; revision: number; revokeEpoch: number }[]>();
  let revokeAfterClaim = false;
  let competingClaim = false;
  let turnLocked = false;
  const noGoal = setup === 'empty' || setup === 'missing-acceptance' || setup === 'prepare';
  let goals = noGoal ? 0 : 1;
  let saved: Record<string, unknown> | undefined;
  // #587 F-05: real claims of other Goals in the same scope, keyed by request ID.
  const foreignClaims = new Map<string, Record<string, unknown>>();
  const abandoned: Record<string, unknown>[] = [];
  const successions: Record<string, unknown>[] = [];
  const goalPath = { scope: path.scope, goalId: path.goalId };
  let published: PlanVersion | undefined;
  const created: Event = { version: 1, eventId: 'create', path: goalPath, kind: 'goal_phase', commandId: 'create', sequence: 1,
    correlationId: 'create', scopeEpoch: epoch, occurredAt: start, reference: proof };
  const workflowRef = { goal: workflowKey(config.environmentId, goalPath), lineage: '11111111-1111-4111-8111-111111111111' };
  const createToken = canonicalDigest({ ref: workflowRef, before: { sequence: 0, token: null },
    pending: project(created, { kind: 'create' }), phase: 'intake', wait: null, admission: false });
  const checkpointSources = () => [
    { source: 'goal_heads', key: [path.goalId], row: { goal_id: path.goalId, sequence: 3 } },
    { source: 'plan_versions', key: [currentPlan.path.planId], row: { plan_id: currentPlan.path.planId, body: currentPlan } },
    { source: 'approvals', key: [currentApproval.approvalId], row: { approval_id: currentApproval.approvalId, body: currentApproval } },
    { source: 'scheduler_claims', key: [String(saved?.request_id)], row: saved! },
  ];
  const checkpoint = () => {
    const state = { goalPath, logicalRunId: 'goal-' + workflowKey(config.environmentId, goalPath), requestRevision: 1,
      planDigest: currentApproval.planDigest, approvalId: currentApproval.approvalId, claimRequestId: saved?.request_id, stepCursor: null,
      refs: checkpointSources().map(({ source, key, row }) => ({
        scope: path.scope, version: 1, source, key, digest: canonicalDigest(row),
        provenance: canonicalDigest({ environmentId: config.environmentId, goalPath, source, key }),
      })) };
    const manifest = { ...state, schemaVersion: 1, sequence: 1, parentDigest: null, cutoff: canonicalDigest(state) };
    return { manifest, digest: canonicalDigest(manifest) };
  };
  let committedCheckpoint: ReturnType<typeof checkpoint> | undefined;
  const receiptRows = new Map<string, Record<string, unknown>>();
  const evidenceWrites: unknown[][] = [];
  let workerSession = workerContext;
  let ownerSession = ownerContext;
  let ownerUnavailable = false;
  let missingCancelBinding: 'goal' | 'claim' | 'execution' | undefined;
  const denials: (ReturnType<typeof receipt> & { code: string; operation: string | null })[] = [];
  let responses = 0;
  const { decision, ticket } = ownerDecision();
  const { decision: runDecision, ticket: runCard } = ownerDecision(randomUUID());
  const runTicket = { ...runCard, runApprovalId: approval.approvalId, buttons: [{ ...button, kind: 'run' }] };
  let cancellation: Record<string, unknown> | undefined;
  let publishDisposition: 'unknown' | 'confirmed' | undefined;
  let lease: Record<string, unknown> | undefined;
  let execution: Record<string, unknown> | undefined;
  const create = new Error('Goal intake reached');
  const sqlLog: string[] = [];
  const cliStatements: string[] = [];
  const sql: Sql = {
    query(statement, parameters) {
      sqlLog.push(statement);
      const rows = (): Record<string, unknown>[] => {
        if (['g5_publish_absences', 'g5_publish_quarantines'].some(table => statement.includes('FROM v2.' + table))) return [];
        if (statement.includes('AS needs_reconcile')) return [{ needs_reconcile: !!lease || !!execution || !!publishDisposition }];
        if (statement.includes('SELECT v2.claim_successor_dispatch')) return [{ allowed: true }];
        if (statement.includes('FROM v2.run_checkpoints c JOIN v2.run_checkpoint_outbox')) {
          return parameters?.[2] === committedCheckpoint?.digest && committedCheckpoint
            ? [{ manifest: committedCheckpoint.manifest, source_cutoff: committedCheckpoint.manifest.cutoff,
              environment: config.environmentId }] : [];
        }
        if (setup === 'prepare' && statement.includes('SELECT v2.run_checkpoint_owner')) return [{ allowed: true }];
        if (setup === 'prepare' && statement.includes('FROM v2.run_checkpoints c LEFT JOIN v2.run_checkpoint_outbox')) return [];
        if (statement.startsWith('WITH binding AS (')) return checkpointSources();
        if (statement.includes('set_config(\'v2.checkpoint_goal\'') || statement === "SET LOCAL timezone = 'UTC'") return [];
        if (statement === 'SELECT pg_export_snapshot() AS id') return [{ id: probeSnapshot }];
        if (statement.includes('SELECT predecessor_request_id,successor_request_id')) {
          const side = statement.includes(',predecessor_request_id)=') ? 'predecessor_request_id' : 'successor_request_id';
          return successions.filter(receipt => receipt[side] === parameters?.[4]);
        }
        if (statement.startsWith("SELECT to_jsonb(s)->>'successor_lease_epoch'")) {
          if (missingCancelBinding === 'claim') return [];
          return [saved, ...abandoned].filter(claim => claim?.request_id === parameters?.[7])
            .map(claim => ({
              successor_lease_epoch: successions.find(succession => succession.successor_request_id === claim?.request_id)
                ?.successor_lease_epoch ?? null,
            }));
        }
        if (statement.startsWith('SELECT approval_id FROM v2.scheduler_claims')) {
          return [saved, ...abandoned].filter(claim => claim?.request_id === parameters?.[4])
            .map(claim => ({ approval_id: claim?.approval_id }));
        }
        if (statement.includes("AND disposition='active' AND expires_at > clock_timestamp()")) {
          assert.equal(parameters?.[0], scopeKey(gogo));
          return saved?.request_id === parameters?.[1] && saved?.disposition === 'active' && saved.unexpired === true
            ? [{ '?column?': 1 }] : [];
        }
        if (statement === "SELECT v2.setting('watermark') AS watermark, v2.setting('head') AS hash") {
          return [{ watermark: String(genesis.sequence), hash: genesis.hash }];
        }
        if (statement.startsWith('SELECT 1 FROM v2.scheduler_claim_successions')) return [];
        if (statement.includes('INSERT INTO v2.scheduler_claim_successions')) {
          const [, , , , predecessor_request_id, successor_request_id, checkpoint_digest, generation,
            command_id, logical_run_id, request_revision, , , successor_lease_epoch] = parameters!;
          successions.push({ predecessor_request_id, successor_request_id, checkpoint_digest, generation,
            command_id, logical_run_id, request_revision, ...(successor_lease_epoch !== undefined && { successor_lease_epoch }) });
          return [];
        }
        if (statement.includes('v2.reassign_stopped_claim')) {
          assert.equal(turnLocked, true);
          assert.equal(saved?.disposition, 'leased');
          assert.equal(parameters?.[7], saved?.request_id);
          abandoned.push({ ...saved, disposition: 'stopped_for_successor' });
          saved = { ...saved, request_id: parameters?.[8], disposition: 'active', unexpired: true };
          return [{ lease_epoch: 2 }];
        }
        if (statement.includes('v2.reassign_scheduler_claim')) {
          assert.equal(turnLocked, true);
          assert.equal(parameters?.[7], saved?.request_id);
          abandoned.push({ ...saved, disposition: 'abandoned' });
          saved = { ...saved, request_id: parameters?.[8], unexpired: true };
          return [{ replaced: true }];
        }
        for (const [table, row] of receiptRows) if (statement.includes('FROM v2.' + table)) return [row];
        if (statement.includes('v2.append_g5_publish_evidence')) {
          evidenceWrites.push(parameters ?? []);
          return [{}];
        }
        if (statement.includes('FROM v2.g5_publish_adopted_receipts')) return [];
        if (statement.includes('FROM v2.g5_publish_quarantine_resolutions')) return [];
        if (statement.includes('INSERT INTO v2.g5_attempt_cancellations')) {
          cancellation = { claim_request_id: parameters?.[10], command_id: parameters?.[11], disposition: parameters?.[12] };
          return [cancellation];
        }
        if (statement.includes('FROM v2.g5_attempt_cancellations')) return cancellation ? [cancellation] : [];
        if (statement.includes('FROM v2.effect_receipts')) return [];
        if (/^SET LOCAL ROLE (?:NONE|v2_app)$/u.test(statement)) return [];
        if (statement.startsWith('INSERT INTO v2.inbox')) {
          const [, , commandId, , actor_id, principal_id, request_hash, body] = parameters!;
          assert.ok(!renewalInbox.has(commandId));
          renewalInbox.set(commandId, { actor_id, principal_id, request_hash, body });
          return [];
        }
        if (statement.includes('FROM v2.inbox')) {
          // inbox_read (0003): the caller's own receipts only.
          const { subject } = ownerSession.principal;
          const receipt = renewalInbox.get(parameters?.[1]);
          if (receipt) return [receipt];
          return recordedCommand && parameters?.[1] === recordedCommand.commandId
            && recordedCommand.subject.actorId === subject.actorId && recordedCommand.subject.principalId === subject.principalId
            ? [{ request_hash: '0'.repeat(64), body: null, actor_id: subject.actorId, principal_id: subject.principalId }] : [];
        }
        if (statement.includes('FROM v2.outbox WHERE (scope_id,command_id)=($1,$2)')) {
          ledgerLookups++;
          return [{ used: Boolean(recordedCommand && parameters?.[1] === recordedCommand.commandId) }];
        }
        if (statement.includes("AND body->>'environmentId'=$3")) return [{ matched: true }];
        if (statement.includes('FROM v2.outbox') && statement.includes('event_id=$3')) {
          return [{ body: { version: 1, path: goal.path, eventId: 'blocked', commandId: 'blocked', kind: 'goal_phase',
            sequence: 3, scopeEpoch: epoch, correlationId: 'blocked', occurredAt: now, reference: proof } }];
        }
        if (statement.includes('SELECT clock_timestamp()')) return [{ now: new Date() }];
        if (statement.startsWith('SELECT v2.record_run_renewal(') || statement.startsWith('INSERT INTO v2.outbox')
          || statement.startsWith('INSERT INTO v2.audit')) return [];
        if (statement.startsWith('UPDATE v2.goal_heads SET revision=')) {
          assert.equal(parameters?.[3], sequence + 1);
          sequence++;
          return [{}];
        }
        if (statement.includes('pg_advisory_xact_lock')) return [];
        if (statement.includes('MAX(epoch)')) return [{ epoch: lease?.epoch ?? 0 }];
        if (statement.includes('NOT launch_started AND')) {
          const body = lease?.body as { leaseId: string; worktreeId: string; epoch: number } | undefined;
          return lease && body && parameters?.[5] === body.worktreeId && parameters[6] === body.leaseId
            && parameters[7] === body.epoch && parameters[8] === lease.launch_intent && lease.launch_started === false
            && (lease.state === 'released' || lease.state === 'held' && lease.expired) ? [lease] : [];
        }
        if (statement.includes("UPDATE v2.leases SET state='released'")) {
          assert.ok(lease);
          Object.assign(lease, { state: 'released', body: parameters?.[3] });
          return [lease];
        }
        if (statement.includes('INSERT INTO v2.leases')) {
          lease = { body: parameters?.[11], state: 'held', epoch: parameters?.[7], launch_intent: parameters?.[12], launch_started: false };
          return [];
        }
        if (statement.includes('UPDATE v2.leases SET launch_started')) {
          assert.ok(lease);
          lease.launch_started = true;
          return [lease];
        }
        if (statement.includes('UPDATE v2.leases SET state=$5')) {
          assert.ok(lease);
          Object.assign(lease, { state: parameters?.[4], body: parameters?.[5] });
          return [lease];
        }
        if (statement.includes('v2.bind_scheduler_claim(')) {
          if (!saved || saved.request_id !== parameters?.[4] || saved.disposition !== 'active' || !lease) return [{ bound: false }];
          saved.disposition = 'leased';
          return [{ bound: true }];
        }
        if (statement.includes('v2.reconcile_scheduler_claim(')) {
          if (parameters?.[11] == null) return [{ reconciled: false }];
          const message = ['g5-scheduler-stop-v1', config.environmentId, parameters[5], parameters[11]].join(':');
          assert.equal(parameters[12], createHmac('sha256', stopAuthorityKey).update(message).digest('hex'));
          return [{ reconciled: true }];
        }
        if (statement.includes('AS pre_lease')) {
          const claim = (parameters?.[0] === scopeKey(gogo) ? foreignClaims.get(String(parameters[1])) : undefined)
            ?? [saved, ...abandoned].find(claim => claim?.request_id === parameters?.[1]);
          return claim ? [{ ...claim, pre_lease: claim.disposition === 'active' && claim.unexpired === true && !lease,
            expired: claim.unexpired === false }] : [];
        }
        if (statement.includes('FROM v2.leases')) return lease ? [lease] : [];
        if (statement.includes('INSERT INTO v2.executions')) {
          execution = { body: parameters?.[5] };
          return [];
        }
        if (statement.includes('FROM v2.executions') && execution) return [execution];
        if (statement.includes("to_regclass('v2.g5_logical_publish_effects')")) return [{ ready: true }];
        if (statement.startsWith('SELECT s.successor_lease_epoch')) return [];
        if (statement.includes('INSERT INTO v2.g5_logical_publish_effects')
          || statement.includes('INSERT INTO v2.g5_publish_effect_deliveries')) return [];
        if (statement.includes('FROM v2.g5_logical_publish_effects')
          || statement.includes('INSERT INTO v2.g5_publish_effect_dispatches')) return [{ '?column?': 1 }];
        if (statement.includes('INSERT INTO v2.action_intents') || statement.includes('INSERT INTO v2.delivery_attempts')) return [];
        if (statement.includes('FROM v2.delivery_attempts')) {
          return publishDisposition && statement.includes('v2.g5_publish_dispatches')
            ? [{ status: publishDisposition, g5_publish_fenced: true, dispatched: true }] : [];
        }
        if (statement.includes('v2.g5_owner_key_pin')) {
          assert.deepEqual(parameters, [config.environmentId]);
          const spki = pinKey.export({ format: 'der', type: 'spki' });
          return [{ spki, spki_digest: sha256(spki) }];
        }
        if (statement.includes('v2.g5_worker_key_pin')) {
          assert.deepEqual(parameters, [config.environmentId]);
          return [{ spki_digest: sha256(issuer.publicKey.export({ format: 'der', type: 'spki' })) }];
        }
        if (statement.includes('pg_try_advisory_lock')) return [{ locked: !mutationLocked }];
        if (statement.includes('pg_advisory_unlock')) return [];
        if (statement.includes('v2.run_renewal_tip') || statement.includes('v2.approval_renewal_tip')) {
          const grant = [approvalGrant, agent, repo].find(grant => grant.grantId === parameters?.[4]);
          return grant ? [{ body: grant === approvalGrant
            ? { ...grant, expiresAt: new Date(Date.parse(approval.decidedAt) + 1000).toISOString() } : grant }] : [];
        }
        if (statement.includes('v2.run_renewal_successors')) {
          assert.deepEqual(parameters?.slice(0, 2), [scopeKey(gogo), path.goalId]);
          return (renewalSuccessors.get(String(parameters?.[2])) ?? []).map(ref => ({ ref }));
        }
        if (statement.includes('max(request_revision)')) return [{ revision: '1' }];
        if (statement === "SELECT v2.setting('watermark') AS watermark") return [{ watermark: '0' }];
        if (statement.includes('v2.covered_approval_grant')) return [{ allowed: renewed && revokedGrantId !== approval.authorization.grantId
          && parameters?.includes(approval.approvalId) && parameters.includes(approval.planDigest)
          && parameters.includes(approval.authorization.grantId) }];
        if (statement.includes('v2.covered_builder_grant')) return [{ body: builderRenewed
          && [agent, repo].some(grant => parameters?.[5] === grant.grantId && revokedGrantId !== grant.grantId)
          && parameters?.[3] === approval.approvalId ? { grantId: 'builder-successor', revision: 1, revokeEpoch: 0 } : null }];
        if (statement.includes('v2.control_grant')) return [{ allowed: parameters?.[1] !== revokedGrantId
          && !(approvalExpired && parameters?.[1] === approval.authorization.grantId)
          && !(builderExpired && [agent.grantId, repo.grantId].includes(String(parameters?.[1]))) }];
        if (statement.includes('v2.policy_caller_grants')) {
          const grant = [agent, repo].find(grant => grant.grantId === parameters?.[1]);
          return grant && grant.grantId !== revokedGrantId ? [{ body: grant }] : [];
        }
        if (statement.includes('v2.owner_reviews')) {
          const current = setup === 'run' ? runTicket : ticket;
          return parameters?.[2] === current.reviewId ? [{ body: current, consumed: responses > 0 ? current.reviewId : null }] : [];
        }
        if (statement.startsWith('SELECT g.body, b.request_id, b.request_namespace FROM v2.goals g')
            && statement.includes('LEFT JOIN v2.request_bindings b USING (scope_id,goal_id)')) {
          assert.deepEqual(parameters, [scopeKey(gogo), path.goalId]);
          return goals > 0 ? [{ body: goal, request_id: null, request_namespace: null }] : [];
        }
        if (statement === 'SELECT body FROM v2.goals WHERE scope_id=$1 AND goal_id=$2') {
          assert.deepEqual(parameters, [scopeKey(gogo), path.goalId]);
          return goals > 0 ? [{ body: goal }] : [];
        }
        if (setup === 'prepare' && statement.includes('v2.goal_heads')) {
          if (goals === 0) return [];
          const cursor = published ? 2 : 1;
          return [{ revision: cursor, sequence: cursor, workflow_sequence: cursor, scope_epoch: epoch, admission_open: false,
            plan_id: published?.path.planId ?? null, workflow_phase: published ? 'awaiting_approval' : 'intake',
            workflow_key: workflowRef.goal, workflow_lineage: workflowRef.lineage, workflow_token: createToken }];
        }
        if (statement.includes('v2.goal_heads')) return noGoal
          || (missingCancelBinding === 'goal' && statement.includes('FOR UPDATE')) ? [] : [{ revision: terminalPhase ? 4 : sequence, sequence: terminalPhase ? 4 : sequence,
          scope_epoch: goalEpoch, plan_id: currentPlan.path.planId, admission_open: setup === 'ordered' && !authorizationFenced && !terminalPhase, workflow_sequence: terminalPhase ? 4 : workflowSequence,
          workflow_phase: terminalPhase ?? (setup === 'ordered' ? 'executing' : 'awaiting_approval'),
          ...(terminalLineage && { workflow_lineage: terminalLineage,
            workflow_key: workflowKey(config.environmentId, goalPath) }),
          ...(authorizationFenced && { workflow_fenced: true, workflow_block: {
            id: '11111111-1111-4111-8111-111111111111', reason: 'GOAL_AUTHORIZATION_EXPIRED',
          } }) }];
        if (statement.includes('FROM v2.replan_decisions')) {
          return verifiedRevision && (verifiedRevisionMarked || !statement.includes("->>'g5_control_recorded'='true'"))
            ? [{ revision: verifiedRevision }] : [];
        }
        if (statement.includes('v2.plan_versions')) return [{ plan: currentPlan, goal, digest: planDigest(currentPlan), canonical_bytes: planBytes(currentPlan) }];
        if (statement.includes('FROM v2.approvals')) return [{ body: currentApproval }];
        if (statement.includes('FROM v2.owner_run_requirements')) {
          assert.deepEqual(parameters, [scopeKey(gogo), path.goalId, approval.approvalId]);
          return [{ kind: 'approval', required: 'true' }, ...(responses ? [{ kind: 'run' }] : [])];
        }
        if (statement.includes('INSERT INTO v2.scheduler_claims')) {
          const [, goal_id, plan_id, task_id, plan_digest, scope_epoch, approval_id, request_id] = parameters!;
          saved = { goal_id, plan_id, task_id, plan_digest, scope_epoch, approval_id, request_id, disposition: 'active', unexpired: true };
          return [];
        }
        if (statement.includes('AS busy WHERE v2.binding')) {
          assert.equal(turnLocked, true);
          assert.deepEqual(parameters, [scopeKey(gogo), path.goalId, config.environmentId]);
          return [{ busy: competingClaim }];
        }
        if (statement.includes('SELECT 1 FROM v2.scheduler_claims')) {
          assert.deepEqual(parameters, [scopeKey(gogo), path.goalId, path.planId, taskPath.taskId,
            approval.planDigest, epoch, approval.approvalId, saved?.request_id]);
          return saved && missingCancelBinding !== 'claim' ? [saved] : [];
        }
        if (statement.includes('FROM v2.scheduler_claims')) return saved?.request_id === parameters?.[1] && saved ? [saved] : [];
        if (statement.includes('FROM v2.task_fences')) return [];
        if (statement.startsWith("SELECT task->>'baseRevision' AS base")) {
          // The approved publish input is read from the exact approved plan, not from the exported write.
          const approved = [plan, currentPlan].find(candidate => planDigest(candidate) === parameters?.[3]
            && candidate.path.planId === parameters[2]);
          assert.deepEqual(parameters?.slice(0, 2), [scopeKey(gogo), path.goalId]);
          return (approved?.tasks ?? []).filter(task => task.path.taskId === parameters?.[4])
            .map(task => ({ base: task.baseRevision }));
        }
        if (statement.includes('FROM v2.execution_bindings')) {
          return missingCancelBinding !== 'execution' && isolation?.leaseId === parameters?.[2] ? [{ body: isolation }] : [];
        }
        if (statement.includes('SELECT last_goal_id')) {
          assert.match(statement, /FOR UPDATE/u);
          turnLocked = true;
          return [{ last_goal_id: null }];
        }
        if (statement === "SELECT to_regclass('v2.g5_readback_attestations') IS NOT NULL AS ready") return [{ ready: true }];
        if (statement.includes('v2.scheduler_turns') || statement.includes('FROM v2.executions')) return [];
        return assert.fail('Unexpected SQL: ' + statement);
      };
      const result = rows();
      return Promise.resolve({ rows: result, rowCount: result.length });
    },
  };
  const pool: ConnectionPool = { connect: () => Promise.resolve({ ...sql, release() {} }), end: () => Promise.resolve() };
  const head = genesis;
  const journal = new FileDenialJournal(root, 'unused', Buffer.alloc(32));
  t.mock.method(journal, 'head', () => Promise.resolve(head));
  const transactions = new ConnectionBroker(pool, { head: () => Promise.resolve(head) });
  const transactionRequests: unknown[] = [];
  t.mock.method(transactions, 'run', async (_context: unknown, request: unknown, work: (sql: Sql) => Promise<unknown>) => {
    transactionRequests.push(request);
    const prior = saved;
    try {
      const result = await work(sql);
      if (revokeAfterClaim && !prior && saved) revokedGrantId = repo.grantId;
      return result;
    } finally {
      turnLocked = false;
    }
  });
  t.mock.method(Connection.prototype, 'ensureConnected', () => Promise.resolve());
  t.mock.method(GoalIngress.prototype, 'wake', () => Promise.resolve('sent'));
  if (setup === 'retry') t.mock.method(Commands.prototype, 'bindLegacyPilotRequest',
    (context: unknown, target: unknown, environmentId: unknown, runId: unknown) => {
      assert.equal(context, ownerSession);
      assert.deepEqual(target, goal.path);
      assert.equal(environmentId, config.environmentId);
      assert.equal(runId, dispatch.runId);
      return Promise.reject(create);
    });
  t.mock.method(GoalIngress.prototype, 'submit', (_context: unknown, command: unknown) => {
    assert.notEqual(setup, 'retry', 'retry must bind the existing Goal');
    if (setup === 'prepare') {
      const parsed = CommandSchema.parse(command);
      if (parsed.kind === 'publish_plan') {
        currentPlan = published = parsed.plan;
        return Promise.resolve({ event: { ...created, sequence: 2 } });
      }
      assert.equal(parsed.kind, 'create_goal');
      goals++;
      return Promise.resolve({ event: created });
    }
    if (setup === 'review' || setup === 'run') {
      assert.ok(command && typeof command === 'object');
      assert.partialDeepStrictEqual(command, { kind: 'respond_owner_review', reviewId: setup === 'run' ? runDecision.reviewId : reviewId,
        planDigest: approval.planDigest, response: { kind: setup === 'run' ? 'run' : 'approve' } });
      responses++;
      return Promise.resolve({ event: { kind: 'approval' } });
    }
    goals++;
    if (setup === 'missing-acceptance') return Promise.resolve({ event: {
      version: 1, eventId: 'create', path: goal.path, kind: 'goal_phase', commandId: 'create', sequence: 1,
      correlationId: 'create', scopeEpoch: epoch, occurredAt: new Date().toISOString(), reference: proof,
    } });
    throw create;
  });
  if (setup === 'prepare' || setup === 'missing-acceptance') t.mock.method(ports.authority, 'resolvePlanDigests', () => Promise.resolve({
    effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest, budgetPolicyDigest: plan.budgetPolicyDigest,
    review: { requirements: { acceptance: setup === 'prepare' ? [pilotProofAcceptance] : [], contracts: [] }, ownerQuestions: [],
      readEvidence: () => assert.fail('unexpected review readback') },
  }));
  if (setup === 'prepare') {
    t.mock.method(Commands.prototype, 'bindLegacyPilotRequest', () => Promise.resolve(created));
    t.mock.method(NativeConnection, 'connect', () => Promise.resolve({ close: () => Promise.resolve() }));
    t.mock.method(Worker, 'create', () => Promise.resolve({ runUntil: <T>(work: () => Promise<T>) => work() }));
    t.mock.method(WorkflowClient.prototype, 'getHandle', () => ({
      query: () => Promise.resolve({ ...workflowRef, reasoningQueue: 'pilot-reasoning', cursor: { sequence: 1, token: createToken },
        phase: 'intake', wait: null, admission: false, reasoning: false, pausedFrom: null, fence: false, pending: null, wake: 0 }),
    }));
    t.mock.method(ports, 'planCandidate', (_context: TenantContext, { envelope }: Parameters<PilotDispatchPorts['planCandidate']>[1]) => {
      const candidate = { ...plan, ...envelope.plan, tasks: [envelope.task],
        planning: { ...plan.planning, checks: envelope.checks } };
      return Promise.resolve({ plan: candidate, canonicalBytes: planBytes(candidate), digest: planDigest(candidate) });
    });
    t.mock.method(ports, 'validateCandidate', () => Promise.resolve());
    t.mock.method(ports, 'attestPlan', () => Promise.resolve());
  }
  t.mock.method(PolicyGate.prototype, 'checkIn', function (this: PolicyGate, ...args: Parameters<PolicyGate['checkIn']>) {
    return (args[2] as { operation?: string })?.operation === 'usage.append' ? checkIn.apply(this, args) : Promise.resolve();
  });
  t.mock.method(PolicyGate.prototype, 'authorizeIn', function (this: PolicyGate, ...args: Parameters<PolicyGate['authorizeIn']>) {
    if ((args[2] as { operation?: string })?.operation === 'usage.append') return authorizeIn.apply(this, args);
    authorizations++;
    return Promise.resolve();
  });
  t.mock.method(ports.authority, 'approvalGrant', (target: typeof path) => Promise.resolve({
    ...approvalGrant, capability: { ...approvalGrant.capability,
      resource: { ...target, kind: 'approval' as const, taskId: null, resourceId: target.planId } },
  }));
  const deployment: PilotConfig = { ...config, rolePolicy: policy, policyDigest: rolePolicyDigest(policy) };
  const host: Parameters<typeof runPilotDispatch>[1] = {
    recovery: () => Promise.resolve(pool), journal, observer: pool, control: () => Promise.resolve(pool),
    resolve(role) {
      if (role === 'owner' && ownerUnavailable) return Promise.reject(new Error('credential unavailable'));
      const context = role === 'owner' ? ownerSession : workerSession;
      return Promise.resolve({ context, broker: { transactions, environmentId: config.environmentId, policyDigest: deployment.policyDigest,
        head: () => Promise.resolve(head), join: () => assert.fail('unexpected policy transaction'),
        bind: () => assert.fail('unexpected settings bind'),
        recordDenial(caller, journalHead, decision, correlationId) {
          assert.equal(caller, context);
          assert.deepEqual(journalHead, head);
          assert.equal(decision.outcome, 'deny');
          assert.equal(decision.operation, 'goal.control.owner', 'unexpected policy receipt');
          denials.push({ ...receipt(decision, correlationId), code: decision.code, operation: decision.operation });
          return Promise.resolve();
        },
        authority(_sql, _context, _head, registryRow): Promise<PolicyAuthority> {
          return Promise.resolve({ version: 1, now, channel: context.channel, environmentId: config.environmentId,
            epoch: { version: 1, scopeEpoch: epoch, denyWatermark: 0, denyHead: head.hash,
              environmentId: config.environmentId, rolePolicyDigest: deployment.policyDigest },
            membership: { principal: context.principal, active: true, scopeEpoch: epoch, purposes: [
              'access-control', 'command', 'planning', 'owner-review', 'execution', 'dispatch', 'jobs',
            ], privileges: ['command', 'goal_read', 'dispatch', 'jobs'] },
            rolePolicy: policy, registryRow, grants: { version: 1, now, policyVersion: policy.policyId, denyWatermark: 0,
              replayedDenyWatermark: 0, grants: [], revokedGrantIds: [] } });
        } } });
    },
  };
  const attemptFor = (requestId: string, verb: string, ...args: string[]) =>
    runPilotDispatch({ ...deployment, dispatch: { ...dispatch, attempt: attemptSettings } }, host,
      [verb, path.goalId, approval.planDigest, String(epoch), requestId, ...args]);
  // Use the real command path. `recordedBy` puts the proof's command ID in the ledger first.
  let planningReads: { mock: { callCount(): number } } | undefined;
  // The renewal resolver returns the committed plan's pinned digests. Without it, renewal must fail closed.
  function useRenewalAuthority(present: boolean) {
    const saved = defaultRenewalDigests;
    if (present) ports.authority.resolveRenewalDigests = () => Promise.resolve({
      effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
      budgetPolicyDigest: plan.budgetPolicyDigest,
    });
    else delete ports.authority.resolveRenewalDigests;
    t.after(() => { ports.authority.resolveRenewalDigests = saved; });
  }
  function signedLedgerRenewal(claims: z.infer<typeof RenewRunAuthorizationSchema>,
    options: { recordedBy?: { actorId: string; principalId: string }; key?: typeof ownerKey.privateKey; fenced?: boolean;
      withoutRenewalAuthority?: boolean } = {}) {
    if (options.recordedBy) recordedCommand = { commandId: claims.commandId, subject: options.recordedBy };
    authorizationFenced = options.fenced === true;
    // A planning read would succeed here; renewal must not fall back to it.
    planningReads = t.mock.method(ports.authority, 'resolvePlanDigests', () => Promise.resolve({
      effectiveConfigDigest: plan.effectiveConfigDigest, grantSnapshotDigest: plan.grantSnapshotDigest,
      budgetPolicyDigest: plan.budgetPolicyDigest,
      review: { requirements: { acceptance: [], contracts: [] }, ownerQuestions: [],
        readEvidence: () => assert.fail('unexpected review readback') },
    }));
    useRenewalAuthority(!options.withoutRenewalAuthority);
    t.mock.method(ConnectionBroker.prototype, 'run', (_context: unknown, _request: unknown, work: (sql: Sql) => Promise<unknown>) =>
      work(sql));
    const proofFile = join(root, 'ledger-renewal-' + randomUUID() + '.json');
    const signature = sign(null, runRenewalBytes(claims), options.key ?? ownerKey.privateKey).toString('base64url');
    writeFileSync(proofFile, JSON.stringify({ claims, signature }), { mode: 0o600 });
    return () => runPilotDispatch(deployment, host, ['renew', path.goalId, proofFile]);
  }
  const probeRequests: unknown[] = [];
  let probeBroker: unknown;
  // Install a test's renewal resolver and planning gate reader on the dispatch ports; the result restores them.
  function useProbe(options: ProbeOptions) {
    const saved = { resolve: ports.authority.resolveRenewalDigests, gate: ports.authority.planningGate };
    const apply = (resolve: typeof saved.resolve, gate: typeof saved.gate) => {
      if (resolve) ports.authority.resolveRenewalDigests = resolve;
      else delete ports.authority.resolveRenewalDigests;
      if (gate) ports.authority.planningGate = gate;
      else delete ports.authority.planningGate;
    };
    apply(options.resolve, options.gate);
    authorizationFenced = options.fenced === true;
    return () => {
      apply(saved.resolve, saved.gate);
      authorizationFenced = false;
    };
  }
  async function cliSetup(withAttempt = false) {
      const files = await pilotFiles(t, 'postgresql://fixture:fixture@localhost/runtime', config.environmentId);
      const claims = { channel: 'cli', subject: owner, externalId: config.identities.owner.externalId,
        scope: gogo, environmentId: config.environmentId, policyDigest: deployment.policyDigest,
        sessionId: ownerContext.sessionId, expiresAt: runDecision.expiresAt };
      const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), ownerKey.privateKey).toString('base64url');
      const proofFile = await files.file('dispatch-owner.json', JSON.stringify({ claims, signature }));
      const workerClaims = { ...claims, channel: 'worker', subject: worker, externalId: config.identities.worker.externalId,
        sessionId: workerContext.sessionId };
      const workerProof = await files.file('dispatch-worker.json', JSON.stringify({ claims: workerClaims,
        signature: sign(null, Buffer.from(canonicalDigest(workerClaims), 'ascii'), files.workerKey.privateKey).toString('base64url'),
      }));
      const { database, custody, inventory } = files.config;
      const file = await files.file('dispatch-config.json', JSON.stringify({ ...deployment, database, custody, inventory,
        ...(withAttempt && { dispatch: { ...dispatch, attempt } }),
        identities: { owner: { ...deployment.identities.owner, proofFile },
          worker: { ...deployment.identities.worker, proofFile: workerProof, publicKeyFile: files.config.identities.worker.publicKeyFile } } }));
      await new FileDenialJournal(custody.directory, custody.witness, await readFile(custody.keyFile)).initialize();
      t.mock.method(pg.Pool.prototype, 'connect', () => {
        let actor = owner;
        return Promise.resolve(Object.assign(new EventEmitter(), {
          release() {},
          query(statement: string, args?: unknown[]) {
            cliStatements.push(statement);
            if (statement.includes('v2.resolve_principal(')) actor = args?.[0] === 'worker' ? worker : owner;
            if (statement.startsWith("SELECT set_config('v2.actor'")) actor = args?.[0] === worker.actorId ? worker : owner;
            const member = { scope_id: scopeKey(gogo), actor_id: actor.actorId, principal_id: actor.principalId,
              role: actor === worker ? 'service' : 'owner', epoch, active: true,
              purposes: actor === worker ? ['command', 'execution', 'dispatch', 'jobs'] : ['command', 'owner-review'],
              privileges: actor === worker ? ['command', 'dispatch', 'jobs'] : ['command', 'goal_read'],
              environment_id: config.environmentId, policy_digest: deployment.policyDigest, now: new Date() };
            const rows = statement.includes(' AS app_only') ? [{ app_only: true }]
              : statement.includes('registry_incarnation') ? [{ is_open: true, sequence: genesis.sequence, hash: genesis.hash,
                pending: false, restore_required: false, proof: randomUUID(), incarnation: '1' }]
              : statement.includes('v2.lock_open_gate(') || statement.includes("v2.binding('command')")
                || statement.includes("v2.binding('dispatch')") ? [{ ready: true }]
              : statement.startsWith('SET TRANSACTION SNAPSHOT ') ? []
              : statement.includes('v2.resolve_principal(') || statement.includes('v2.policy_facts()') ? [member]
              : /^(?:BEGIN|COMMIT|ROLLBACK|SET LOCAL ROLE|SELECT set_config)/u.test(statement) ? [] : undefined;
            return rows ? Promise.resolve({ rows, rowCount: rows.length }) : sql.query(statement, args);
          },
        }));
      });
    return { file, files };
  }
  return {
    // #584: the read-only renewal probe with the renewal resolver and planning gate reader a test supplies.
    async probeRenewal(options: ProbeOptions = {}) {
      const restore = useProbe(options);
      // As for renew: the control session's transactions run on this fixture's SQL. Record each broker request.
      // Mock once per test: a second mock of the mock would outlive the test's restore.
      if (!probeBroker) probeBroker = t.mock.method(ConnectionBroker.prototype, 'run',
        (_context: unknown, request: unknown, work: (sql: Sql) => Promise<unknown>) => {
          probeRequests.push(request);
          return work(sql);
        });
      sqlLog.length = 0;
      probeRequests.length = 0;
      try { return await runPilotDispatch(deployment, host, ['renew-probe', path.goalId]); }
      finally { restore(); }
    },
    probeRequests: () => [...probeRequests],
    // #584: the probe through the CLI entry, the real brokers and the pg driver: stdout, stderr, exit code, statements.
    async probeCli(options: ProbeOptions = {}) {
      const { file, files } = await cliSetup();
      const restore = useProbe(options);
      const out: string[] = [];
      const err: string[] = [];
      const exitCode = process.exitCode;
      cliStatements.length = 0;
      const stdout = t.mock.method(process.stdout, 'write', (chunk: unknown) => { out.push(String(chunk)); return true; });
      const stderr = t.mock.method(process.stderr, 'write', (chunk: unknown) => { err.push(String(chunk)); return true; });
      try {
        process.exitCode = undefined;
        await pilotMain(['renew-probe', file, path.goalId], files.testPinPath);
        return { exitCode: process.exitCode ?? 0, stdout: out.join(''), stderr: err.join(''), statements: [...cliStatements] };
      } finally {
        stdout.mock.restore();
        stderr.mock.restore();
        process.exitCode = exitCode;
        restore();
      }
    },
    // #587 F-05: a real claim of another Goal (same scope, plan digest and epoch) under its own request ID.
    seedForeignClaim(requestId: string, goalId: string) {
      assert.ok(saved, 'claim first');
      foreignClaims.set(requestId, { ...saved, goal_id: goalId, request_id: requestId });
    },
    // #587: any dispatch verb through the CLI entry, the real brokers and the pg driver: stdout, stderr, exit code.
    async cliRun(args: string[]) {
      const { file, files } = await cliSetup(true);
      const out: string[] = [];
      const err: string[] = [];
      const exitCode = process.exitCode;
      const stdout = t.mock.method(process.stdout, 'write', (chunk: unknown) => { out.push(String(chunk)); return true; });
      const stderr = t.mock.method(process.stderr, 'write', (chunk: unknown) => { err.push(String(chunk)); return true; });
      try {
        process.exitCode = undefined;
        await pilotMain([args[0]!, file, ...args.slice(1)], files.testPinPath);
        return { exitCode: process.exitCode ?? 0, stdout: out.join(''), stderr: err.join('') };
      } finally {
        stdout.mock.restore();
        stderr.mock.restore();
        process.exitCode = exitCode;
      }
    },
    sqlLog: () => [...sqlLog],
    grantCommand(verb: 'issue-grant' | 'record-verification', file: string) {
      const verificationHost = {
        ...host, verification: () => Promise.resolve(pool),
        async resolve(role: 'owner' | 'worker') {
          const identity = await host.resolve(role);
          if (verb !== 'record-verification' || role !== 'worker') return identity;
          const resolver = new PrincipalBroker(pool, journal, deployment, () => Promise.resolve({
            channel: 'worker' as const, externalId: 'fixture-worker', sessionId: identity.context.sessionId,
          }));
          return { ...identity, context: await resolver.resolve(undefined, path.scope) };
        },
      };
      return runPilotDispatch(deployment, verificationHost, [verb, path.goalId, file]);
    },
    verifyBase: (revision: string, marked = true) => { verifiedRevision = revision; verifiedRevisionMarked = marked; },
    setSuccessor: (selected: PlanVersion, pinned: PlanVersion, requestId: string) => {
      currentPlan = selected;
      goalEpoch = selected.scopeEpoch;
      fixtureSuccessorPlan = target => target.planId === pinned.path.planId ? pinned : undefined;
      t.after(() => { fixtureSuccessorPlan = undefined; });
      currentApproval = { ...currentApproval, path: selected.path, planDigest: planDigest(selected),
        planRevision: selected.revision, scopeEpoch: selected.scopeEpoch };
      saved = { goal_id: selected.path.goalId, plan_id: selected.path.planId, task_id: selected.tasks[0]!.path.taskId,
        plan_digest: currentApproval.planDigest, scope_epoch: selected.scopeEpoch, approval_id: currentApproval.approvalId,
        request_id: requestId, disposition: 'active', unexpired: false };
    },
    moveGoalEpoch: () => { goalEpoch++; },
    resumeSuccessor: (selected: PlanVersion, requestId: string, checkpoint: string) =>
      runPilotDispatch({ ...deployment, dispatch: { ...dispatch, attempt } }, host,
        ['resume-claim', path.goalId, planDigest(selected), String(selected.scopeEpoch), requestId, checkpoint, '0', 'resume-command']),
    draftRenewal: (kind: 'approval' | 'agent' | 'repository') => runPilotDispatch(deployment, host,
      ['renew-export', path.goalId, kind, 'new-grant', 'renew-command', 'renew-nonce', '1200']),
    async renewWhileFenced(claims: z.infer<typeof RenewRunAuthorizationSchema>) {
      authorizationFenced = true;
      useRenewalAuthority(true);
      t.mock.method(ConnectionBroker.prototype, 'run', (_context: unknown, _request: unknown, work: (sql: Sql) => Promise<unknown>) =>
        work(sql));
      const proofFile = join(root, 'fenced-renewal.json');
      const signature = sign(null, runRenewalBytes(claims), ownerKey.privateKey).toString('base64url');
      writeFileSync(proofFile, JSON.stringify({ claims, signature }), { mode: 0o600 });
      return runPilotDispatch(deployment, host, ['renew', path.goalId, proofFile]);
    },
    signedLedgerRenewal,
    renewAgainstLedger: (...args: Parameters<typeof signedLedgerRenewal>) => signedLedgerRenewal(...args)(),
    ledgerLookups: () => ledgerLookups,
    planningReads: () => planningReads?.mock.callCount() ?? 0,
    renewalHead: () => ({ sequence, workflowSequence }),
    projectRenewals() { workflowSequence = sequence; },
    authorizations: () => authorizations,
    renewWhileLocked(claims: z.infer<typeof RenewRunAuthorizationSchema>) {
      mutationLocked = true;
      const proofFile = join(root, 'locked-renewal.json');
      const signature = sign(null, runRenewalBytes(claims), ownerKey.privateKey).toString('base64url');
      writeFileSync(proofFile, JSON.stringify({ claims, signature }), { mode: 0o600 });
      return runPilotDispatch(deployment, host, ['renew', path.goalId, proofFile]);
    },
    prepare: (settings = dispatch) => runPilotDispatch({ ...deployment, dispatch: settings }, host, ['prepare']),
    seedPublishedPlan: (existing: PlanVersion) => {
      goals = 1;
      currentPlan = published = existing;
    },
    publishedPlan: () => {
      assert.ok(published);
      return planBytes(published);
    },
    bindLegacy: () => runPilotDispatch(deployment, host, ['prepare', '--bind-legacy']),
    mintSuccessor: (rootId: string, grantId: string) => {
      renewalSuccessors.set(rootId, [...renewalSuccessors.get(rootId) ?? [], { grantId, revision: 1, revokeEpoch: 0 }]);
    },
    claim: (requestId = 'pilot-dispatch-attempt') =>
      runPilotDispatch(deployment, host, ['await-claim', path.goalId, approval.planDigest, String(epoch), requestId]),
    resume: (checkpointDigest: string) => attemptFor('pilot-dispatch-attempt', 'resume-claim', checkpointDigest, '0', 'resume-command'),
    // #587: the read-only resume classification, same arguments as resume-claim. Records the worker's broker requests.
    probeResume(checkpointDigest: string, commandId = 'resume-command') {
      sqlLog.length = 0;
      transactionRequests.length = 0;
      return attemptFor('pilot-dispatch-attempt', 'resume-probe', checkpointDigest, '0', commandId);
    },
    transactionRequests: () => [...transactionRequests],
    persistResumeCheckpoint: () => (committedCheckpoint = checkpoint()).digest,
    async initializeJournal() {
      const directory = mkdtempSync(join(root, 'journal-'));
      host.journal = new FileDenialJournal(directory, join(directory, 'head.json'), Buffer.alloc(32));
      await host.journal.initialize();
    },
    setCompetingClaim: (busy: boolean) => { competingClaim = busy; },
    useImportedIssuer: () => {
      importedIssuer = true;
      t.after(() => { importedIssuer = false; });
    },
    losePlanning: () => {
      planningAvailable = false;
      t.after(() => { planningAvailable = true; });
    },
    attempt: (verb: string, ...args: string[]) => attemptFor('pilot-dispatch-attempt', verb, ...args),
    attemptFor, scheduler: new Scheduler(transactions), receiptRows, evidenceWrites,
    pinLegacyDeploymentReceipt(value: string) { deployment.legacyDeploymentReceiptDigest = value; },
    useControlFixture() {
      t.mock.method(ConnectionBroker.prototype, 'run', (_context: unknown, _request: unknown, work: (sql: Sql) => Promise<unknown>) =>
        work(sql));
    },
    stopClaim(verifiedStopDigest: string) {
      assert.ok(saved);
      saved = { ...saved, disposition: 'leased', verified_stop_digest: verifiedStopDigest };
    },
    expireClaim: () => { saved!.unexpired = false; },
    fenceGoal: () => { authorizationFenced = true; },
    abandonDuringProofRead() {
      t.mock.method(ConnectionBroker.prototype, 'run', (context: unknown, request: { snapshot?: boolean }, work: (sql: Sql) => Promise<unknown>) => {
        assert.equal(context, workerSession);
        assert.equal(request.snapshot, true);
        terminalPhase = 'abandoned';
        return work(sql);
      });
      return runPilotDispatch(deployment, host, ['abandon', path.goalId, approval.planDigest, String(epoch), 'Owner ended the pilot.']);
    },
    finishGoal: (phase: 'completed' | 'cancelled' | 'abandoned', lineage?: string) => {
      terminalPhase = phase;
      terminalLineage = lineage;
    },
    mockFinalizeControl() {
      t.mock.method(ConnectionBroker.prototype, 'run', (context: unknown, request: unknown, work: (sql: Sql) => Promise<unknown>) => {
        assert.equal(context, ownerSession);
        assert.deepEqual(request, { purpose: 'command', action: 'read' });
        return work(sql);
      });
    },
    abandonPlan: (selected: PlanVersion, confirmation: string) =>
      runPilotDispatch(deployment, host, ['abandon', path.goalId, planDigest(selected), confirmation, 'Owner ended the pilot.']),
    finalizePlan: (selected: PlanVersion, confirmation: string) =>
      runPilotDispatch(deployment, host, ['finalize', path.goalId, planDigest(selected), confirmation]),
    abandon: () => runPilotDispatch(deployment, host, ['abandon', path.goalId, approval.planDigest, String(epoch), 'Owner ended the pilot.']),
    restoreLegacyClaim: () => {
      saved = { goal_id: path.goalId, plan_id: path.planId, task_id: taskPath.taskId, plan_digest: approval.planDigest,
        scope_epoch: epoch, approval_id: approval.approvalId, request_id: legacyRequestId, disposition: 'active', unexpired: false };
    },
    refreshOwner: () => {
      ownerSession = createTrustedAdapter(() => ({ ...session(owner, gogo, 'owner'),
        scopeEpoch: epoch + 1, sessionId: 'refreshed-owner' }))(null);
    },
    expireLease: () => {
      assert.ok(lease);
      lease.expired = true;
    },
    useWorkerProof: () => { ownerSession = workerContext; },
    loseOwnerProof: () => { ownerUnavailable = true; },
    setMissingCancelBinding: (binding?: typeof missingCancelBinding) => { missingCancelBinding = binding; },
    denials,
    remoteState(value: typeof remoteState) {
      remoteState = value;
      t.after(() => { remoteState = 'published'; });
    },
    observePublish: (status: typeof publishDisposition) => { publishDisposition = status; },
    ownerRecovery(claims: PilotOwnerRecoveryClaims) {
      const signature = sign(null, pilotOwnerRecoveryBytes(claims), ownerKey.privateKey).toString('base64url');
      return runPilotOwnerRecovery({ ...deployment, dispatch: { ...dispatch, attempt } }, host, claims.action,
        claims.path.goalId, { claims, signature });
    },
    sql, pool, journal, leaseState: () => lease?.state,
    cancel: (command: string[]) => runPilotDispatch({ ...deployment, dispatch: { ...dispatch, attempt } }, host, command),
    changeSession: () => { workerSession = { ...workerContext, sessionId: 'different-worker-session' }; },
    review: () => runPilotDispatch(deployment, host, ['review', path.goalId]),
    replan: (file: string) => runPilotDispatch(deployment, host, ['replan', path.goalId, file]),
    approve: (claims = decision, signature?: string) => runPilotDispatch(deployment, host,
      ['approve', claims.goalId, claims.reviewId, claims.planDigest, claims.expiresAt, ...(signature === undefined ? [] : [signature])]),
    decision, runDecision,
    signed: (claims: OwnerDecision & { action?: 'run' } = decision, key = ownerKey.privateKey) => signed(claims, key),
    commitRunApproval() { sequence++; },
    async runCli() {
      const { file, files } = await cliSetup();
      return Object.assign((signature: string) => runPilotCli(
        ['run', file, runDecision.goalId, runDecision.reviewId, runDecision.planDigest, runDecision.expiresAt, signature],
        files.testPinPath), {
        card: (approvalId = approval.approvalId) => runPilotCli(['run-card', file, path.goalId, approvalId], files.testPinPath),
      });
    },
    endPilot: () => runPilotDispatch(deployment, host, ['revoke', path.goalId, repositoryId]),
    expireApproval: () => { approvalExpired = true; },
    renewApproval: () => { renewed = true; },
    expireBuilders: () => { builderExpired = true; },
    renewBuilders: () => { builderRenewed = true; },
    revoke: (grantId = repo.grantId) => { revokedGrantId = grantId; }, revokeOnClaim: () => { revokeAfterClaim = true; },
    goals: () => goals, claimCount: () => Number(Boolean(saved)), responses: () => responses, create,
  };
}

export { taskPath, queue, legacyRequestId, agent, approval, attempt, baseSha, button, config, dispatch, fixture, issuer, path, plan, ref, repo, repository,
  repositoryId, reviewId, rolePolicy, root, signed, workerProofPublicKey, write };
export const signatureCount = () => signatures;
export const probeSnapshot = '00000003-0000001B-1';
type ProbeOptions = { resolve?: PilotDispatchPorts['authority']['resolveRenewalDigests'];
  gate?: PilotDispatchPorts['authority']['planningGate']; fenced?: boolean };
