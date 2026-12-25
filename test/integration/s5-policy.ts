import { emptyGoalIntake } from '../fixtures/goal-artifacts.ts';
import { brainRlsCase } from './brain-rls.ts';
import { restoreEmptyFixture } from './brain-inventory-fixture.ts';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import type { Client } from '@temporalio/client';
import { ArtifactEvidenceReader, bindExistingGoalArtifact, goalArtifactCollector, registerGoalArtifact } from '../../src/context/artifacts.ts';
import { ContextCollector, registeredEvidence } from '../../src/context/collection.ts';
import type { DenialReceipt, EvidenceBinding } from '../../src/context/collection.ts';
import { canonicalDigest, planBytes, planDigest, sha256 } from '../../src/contracts/digests.ts';
import { ApprovalSchema } from '../../src/contracts/domain.ts';
import type { ActionIntent, Approval, Callback, Goal, PlanVersion, ReplanDecision } from '../../src/contracts/domain.ts';
import type { ReplanEvidence } from '../../src/contracts/replan.ts';
import type { Brain, Document, Grant, GrantRef, MemoryRecord, Resource, Source, ToolManifest } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TelegramAddress, TenantContext, VerifiedSession } from '../../src/contracts/identity.ts';
import type { GoalPath, Scope } from '../../src/contracts/scope.ts';
import { ArtifactEncryption, BrainQueries } from '../../src/persistence/brain.ts';
import { Commands, workflowKey } from '../../src/persistence/commands.ts';
import type { CommandAuthority } from '../../src/persistence/commands.ts';
import { goalResource } from '../../src/persistence/ingress-policy.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { Effects, reconcileTaskResource } from '../../src/persistence/effects.ts';
import type { EffectsPolicy, ResolveEffect } from '../../src/persistence/effects.ts';
import { appendUsage } from '../../src/persistence/usage.ts';
import { FileDenialJournal, Recovery } from '../../src/persistence/journal.ts';
import { PolicyAdmin, PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { bindTenantSettings, scopeKey, scopeParts, tenantBinding, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { OwnerReview, telegramReview } from '../../src/planning/review-ingress.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { opaqueWorkflowId } from '../../src/temporal/wire.ts';
import { reduce, REDRIVE_SIGNAL } from '../../src/temporal/workflows/protocol.ts';
import type { Snapshot } from '../../src/temporal/workflows/protocol.ts';
import { GoalOrder } from '../../src/temporal/store.ts';
import { OPERATION_REGISTRY } from '../../src/contracts/policy.ts';
import type { OperationId } from '../../src/contracts/policy.ts';
import { args, gogo, hash, isolation, model, organization, personal, planAuthority, planningMetadata, productB, tool } from '../contracts/fixtures.ts';
import { parkedIncident, parkedSnapshot } from '../fixtures/parked-snapshot.ts';
import { fixtureReview, seedPlanCritique } from '../fixtures/critique.ts';
import { ALL, criticTables, logicalPublishTables, S5_COLUMN_GRANTS, S5_TABLE_RULES } from './s5-table-rules.ts';
import type { Cell, Op, Privilege, Role } from './s5-table-rules.ts';
import { fixtureBroker, fixtureDeployment, fixtureDispatchCheck, provision, resolveFixtureIdentity, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';

// V2-014 S5: RLS matrix, B-principal denials, escalation write-sets, settings switch, cache revocation and the gate boundary.
// The cases run on their own database and their own denial journal, so a revocation here never moves the main suite's head.
export type S5Database = { admin: ConnectionPool; app: ConnectionPool; single: ConnectionPool; recovery: ConnectionPool; inventoryVerifier: ConnectionPool;
  runtimeAdmin: ConnectionPool };

const epoch = 1;
const early = '2020-01-01T00:00:00Z';
const future = '2999-01-01T00:00:00Z';
const PURPOSES = ['command', 'planning', 'execution', 'knowledge', 'verify', 'reason', 'metering', 'owner-review'];
type Seat = { scope: Scope; role: Role; privileges: readonly Privilege[]; channel: 'api' | 'cli' | 'worker' };

// I-MTX-1 principals (design 5.2). GoGo and B Owners also seed Goals; they are matrix rows like the others.
export const S5_PRINCIPALS = {
  personalOwner: { scope: personal, role: 'owner', privileges: ALL, channel: 'api' },
  companyOwner: { scope: organization, role: 'owner', privileges: ALL, channel: 'api' },
  companyAdmin: { scope: organization, role: 'admin', privileges: ['read', 'export', 'goal_read', 'command', 'jobs'], channel: 'api' },
  gogoOwner: { scope: gogo, role: 'owner', privileges: ALL, channel: 'cli' },
  gogoEmployee: { scope: gogo, role: 'employee', privileges: ['read', 'goal_read', 'command'], channel: 'api' },
  bOwner: { scope: productB, role: 'owner', privileges: ALL, channel: 'cli' },
  bEmployee: { scope: productB, role: 'employee', privileges: ['read', 'goal_read', 'command'], channel: 'api' },
  developer: { scope: gogo, role: 'specialist', privileges: ['read', 'dispatch'], channel: 'worker' },
  reviewer: { scope: gogo, role: 'specialist', privileges: ['read'], channel: 'worker' },
  service: { scope: gogo, role: 'service', privileges: ['read', 'goal_read', 'command', 'dispatch', 'finance', 'jobs'], channel: 'worker' },
  externalAgent: { scope: gogo, role: 'external_agent', privileges: ['read'], channel: 'worker' },
} as const satisfies Record<string, Seat>;
type Name = keyof typeof S5_PRINCIPALS;
const NAMES = Object.keys(S5_PRINCIPALS) as Name[];
const principalId = (name: Name) => 's5-' + name;

function authenticate(name: Name): TenantContext {
  const seat: Seat = S5_PRINCIPALS[name];
  const subject = { actorId: principalId(name), principalId: principalId(name) };
  return createTrustedAdapter(() => ({
    version: 1, channel: seat.channel, scopeEpoch: epoch, sessionId: 's5-session-' + name, boundScope: seat.scope,
    authenticatedActorId: subject.actorId, selectedPrincipal: { version: 1, scope: seat.scope, role: seat.role, subject },
  } satisfies VerifiedSession))(null);
}

const keys = new Map(['s5-gogo-key', 's5-b-key', 's5-personal-key', 's5-company-key'].map(key => [key, randomBytes(32)]));
const encryption = new ArtifactEncryption(keyId => Promise.resolve(keys.get(keyId)));
const bytes = Buffer.from('s5 synthetic artifact');
const artifact = { evidenceId: 's5-artifact', revision: 1, digest: sha256(bytes) };
const BRAINS = [
  { scope: gogo, owner: 'gogoOwner', keyId: 's5-gogo-key', kind: 'product', readers: [] },
  { scope: productB, owner: 'bOwner', keyId: 's5-b-key', kind: 'product', readers: [] },
  { scope: personal, owner: 'personalOwner', keyId: 's5-personal-key', kind: 'personal', readers: [] },
  { scope: organization, owner: 'companyOwner', keyId: 's5-company-key', kind: 'company', readers: ['gogoEmployee'] },
] as const satisfies readonly { scope: Scope; owner: Name; keyId: string; kind: Brain['kind']; readers: readonly Name[] }[];
const brainId = 's5-brain';
const documentId = 's5-document';

async function seedBrain(sql: Sql, brain: typeof BRAINS[number]) {
  const owner = principalId(brain.owner);
  const body = { version: 1, kind: brain.kind, scope: brain.scope, brainId, ownerPrincipalId: owner, keyId: brain.keyId } as Brain;
  const prefix = [scopeKey(brain.scope), brainId];
  const source: Source = { version: 1, scope: brain.scope, brainId, sourceId: 's5-source', sourceRevision: 'rev-1', aclRevision: 1,
    collectorPrincipalId: owner, digest: artifact.digest, observedAt: early };
  const doc: Document = { version: 1, scope: brain.scope, brainId, documentId, source, digest: artifact.digest,
    classification: 'private', freshUntil: future };
  const memory: MemoryRecord = { version: 1, brain: body, memoryId: 's5-memory', revision: 1, ownerPrincipalId: owner,
    authorPrincipalId: owner, kind: 'semantic', classification: 'private', verification: { status: 'unverified' },
    document: doc, lineage: [artifact], contentRef: artifact, recordedAt: early, freshUntil: future, expiresAt: future,
    retentionPolicyId: 's5-retention', denyWatermark: 0 };
  await sql.query('INSERT INTO v2.brains (scope_id,brain_id,owner_id,key_id,body) VALUES ($1,$2,$3,$4,$5)',
    [...prefix, owner, brain.keyId, body]);
  await sql.query('INSERT INTO v2.sources VALUES ($1,$2,$3,$4,1,$5)', [...prefix, 's5-source', 'rev-1', source]);
  await sql.query(`INSERT INTO v2.documents
    (scope_id,brain_id,document_id,source_id,source_revision,source_acl_revision,acl_revision,expires_at,body,document_revision)
    VALUES ($1,$2,$3,'s5-source','rev-1',1,1,$4,$5,1)`, [...prefix, documentId, future, doc]);
  for (const reader of [brain.owner, ...brain.readers] as Name[]) {
    const seat: Seat = S5_PRINCIPALS[reader];
    const key = [scopeKey(seat.scope), principalId(reader), principalId(reader)];
    await sql.query('INSERT INTO v2.source_acl VALUES ($1,$2,$3,$4,$5,$6,1,true)', [...prefix, 's5-source', ...key]);
    await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$3,$4,$5,$6,1,true)', [...prefix, documentId, ...key]);
  }
  await sql.query('INSERT INTO v2.memory_identities(scope_id,brain_id,memory_id) VALUES ($1,$2,$3)', [...prefix, 's5-memory']);
  await sql.query(`INSERT INTO v2.memory_versions
    (scope_id,brain_id,memory_id,revision,document_id,expires_at,tombstoned,body,document_revision)
    VALUES ($1,$2,'s5-memory',1,$3,$4,false,$5,1)`, [...prefix, documentId, future, memory]);
  await sql.query(`INSERT INTO v2.chunks VALUES ($1,$2,$3,1,$4,0,$4,to_tsvector('simple','fixture'),'[1,0]')`,
    [...prefix, documentId, doc.digest]);
  await sql.query("INSERT INTO v2.artifacts VALUES ($1,$2,'s5-artifact',1,$3,$4,$5)", [...prefix, artifact.digest,
    await encryption.seal(brain.keyId, bytes, { scope: brain.scope, brainId, reference: artifact }), brain.keyId]);
  await sql.query("INSERT INTO v2.artifact_documents VALUES ($1,$2,'s5-artifact',1,$1,$2,$3,'rev-1',$4,1)",
    [...prefix, documentId, doc.digest]);
}

function directGrant(grantId: string, grantor: TenantContext, grantee: TenantContext, capability: Grant['capability'],
  revokeEpoch = 1): Extract<Grant, { kind: 'direct' }> {
  return { version: 1, kind: 'direct', grantId, grantor: grantor.principal.subject, grantee: grantee.principal.subject,
    granteeScope: grantee.principal.scope, capability, issuedAt: early, expiresAt: future, revision: 1, revokeEpoch,
    policyVersion: 's5-policy', delegationAllowed: false };
}
const refOf = (grant: Grant): GrantRef => ({ grantId: grant.grantId, revision: grant.revision, revokeEpoch: grant.revokeEpoch });
const gateGrantKey = (principal: string, operation: string, resource: unknown, purpose: string) =>
  canonicalDigest({ principal, operation, resource, purpose });

function goalFor(owner: TenantContext, path: GoalPath): Goal {
  return { version: 1, path, environmentId: fixtureDeployment.environmentId, owner: owner.principal.subject, phase: 'intake',
    workflowSequence: 0, projectionLag: 0, objective: 'S5 synthetic Goal', createdAt: early };
}

// Every v2 table, one digest per table: the write-set is empty when this value is unchanged.
export async function writeSet(admin: ConnectionPool, except: readonly string[] = []) {
  return withConnection(admin, async sql => {
    const { rows } = await sql.query(`SELECT tablename FROM pg_tables WHERE schemaname='v2' ORDER BY tablename`);
    const state: Record<string, string> = {};
    for (const { tablename } of rows as { tablename: string }[]) {
      if (except.includes(tablename)) continue;
      const result = await sql.query(`SELECT count(*)::int AS n, md5(coalesce(string_agg(to_jsonb(entry)::text, '|'
        ORDER BY to_jsonb(entry)::text), '')) AS body FROM v2.${tablename} AS entry`);
      state[tablename] = String(result.rows[0]?.n) + ':' + String(result.rows[0]?.body);
    }
    return state;
  });
}

function changedTables(before: Record<string, string>, after: Record<string, string>) {
  return Object.keys({ ...before, ...after }).filter(name => before[name] !== after[name]).sort();
}

async function decisions(admin: ConnectionPool, where: string, params: unknown[]) {
  return (await withConnection(admin, sql => sql.query(`SELECT operation,outcome,code,command_id,scope_id FROM v2.policy_decisions
    WHERE ${where} ORDER BY operation,outcome,command_id`, params))).rows;
}

const pilotSubjectTables = ['pilot_planner_turns', 'pilot_planning_envelopes', ...criticTables];
// 0116: the claimed attempt's snapshot, turn, start and handoff, owned (through the attempt) by its worker.
const claimedTurnTables = ['telegram_planning_snapshots', 'telegram_planning_turns', 'telegram_planning_starts',
  'telegram_planning_handoffs'];
const actorInsertTables = ['inbox', 'audit', ...pilotSubjectTables];

// I-MTX-1 seed (G4S5-F-02): one structurally valid row per RLS table in GoGo and in Product B, so every isolation cell is
// observed against a real own row and a real foreign row. The superuser writes them with replication-role triggers off;
// the rows still satisfy every NOT NULL, CHECK and key constraint. Values follow column names so FK parents line up.
export const S5_SEEDED_TABLES = ['action_intents', 'approvals', 'benchmark_records', 'brain_turn_records',
  'brain_turn_snapshots', 'budget_window_bindings', 'checkpoints', 'delivery_attempts', 'effect_receipts', 'execution_bindings', 'executions', 'findings',
  'g3_reservations', ...logicalPublishTables, 'g5_publish_adoption_proofs', 'g5_attempt_cancellations', 'g5_publish_dispatches', 'g5_readback_attestations', 'g5_verification_receipts', 'goal_evidence_origins', 'goal_reasoning_defaults', 'goal_role_routes', 'leases',
  'owner_question_answers', 'owner_replan_requests', 'owner_review_responses', 'owner_reviews', 'owner_run_requirements',
  ...criticTables, 'pilot_planner_turns', 'pilot_planning_envelopes', 'plan_critique_drafts', 'plan_critique_entries', 'plan_tasks', 'plan_versions', 'reasoning_content', 'reasoning_notices',
  'reasoning_requests', 'reasoning_retries', 'reasoning_segments', 'reasoning_turns', 'reasoning_windows', 'replan_decisions',
  'replan_resolutions', 'replan_triggers', 'run_checkpoints', 'run_checkpoint_outbox', 'scheduler_claim_successions', 'scheduler_claims', 'scheduler_turns', 'skill_versions', 'task_fences',
  'telegram_bindings', 'telegram_intake_routes', 'telegram_intake_topics', 'telegram_planning_attempts', 'telegram_planning_attempt_grants', ...claimedTurnTables, 'telegram_polls', 'telegram_updates', 'telegram_review_feedback', 'tool_enablement', 'tool_manifests', 'usage_ledger',
  'usage_reservations', 'v1_import_history', 'workflow_steps'] as const;
const ENUMS: Record<string, string> = { 'benchmark_records.stage': 'claimed', 'reasoning_content.stage': 'observed',
  'reasoning_turns.stage': 'prepared', 'brain_turn_records.outcome': 'ok', 'effect_receipts.status': 'confirmed',
  'g5_logical_publish_effects.effect_kind': 'pull', 'g5_publish_effect_deliveries.effect_kind': 'pull',
  'g5_publish_effect_dispatches.effect_kind': 'pull', 'g5_publish_pull_successors.head_sha': 'a'.repeat(40),
  'g5_publish_push_readbacks.head_sha': 'a'.repeat(40), 'g5_publish_quarantine_resolutions.disposition': 'reject',
  'g5_attempt_cancellations.disposition': 'cancelled', 'goal_evidence_origins.origin': 'direct', 'v1_import_history.watermark': '0'.repeat(40),
  'reasoning_segments.status': 'complete', 'leases.state': 'held', 'audit.event_kind': 'action',
  'outbox.delivery_channel': 'events', 'reasoning_notices.provider': 'codex',
  'telegram_planning_attempt_grants.binding': 'publish', 'telegram_planning_turns.slot': 'synthesis',
  'telegram_planning_turns.role': 'synthesis', 'telegram_planning_starts.dispatch_state': 'pending', 'telegram_planning_attempt_grants.resource_kind': 'plan',
  'budget_window_bindings.lane': 'g3', 'reasoning_windows.lane': 'g3', 'replan_resolutions.decision': 'repair', 'usage_ledger.kind': 'reservation',
  'goal_role_routes.role': 'challenger', 'pilot_critic_turns.slot': 'ba', 'telegram_updates.disposition': 'rejected',
  'telegram_review_feedback.subtype': 'question', 'telegram_review_feedback.sender_id': '401', 'workflow_steps.phase': 'planning' };
const NULLS = new Set(['delivery_attempts.started_at', 'usage_ledger.goal_id', 'usage_ledger.plan_id', 'usage_ledger.task_id',
  'usage_ledger.adjusts_id', 'usage_ledger.provider_request_id', 'usage_reservations.plan_id', 'usage_reservations.task_id',
  'usage_reservations.run_id', 'reasoning_notices.event_id', 'replan_decisions.previous_approval_id']);
const camel = (name: string) => name.replace(/_([a-z])/g, (_match, letter: string) => letter.toUpperCase());
type Column = { name: string; type: string; notnull: boolean; hasdefault: boolean };

export function seedRow(table: string, columns: readonly Column[], scope: Scope, goalId: string, owner: string, suffix = '',
  keyColumns: ReadonlySet<string> = new Set()) {
  const row: Record<string, unknown> = {};
  for (const column of columns) {
    const key = `${table}.${column.name}`;
    const { name, type } = column;
    // Pre-lease claims use database defaults and have no lifecycle binding.
    if (table === 'scheduler_claims' && !column.notnull) continue;
    if (name === 'scope_id') row[name] = scopeKey(scope);
    else if (name === 'body' || name === 'canonical_bytes') continue;
    // usage_ledger allows one record per kind and invocation: the probe row is the settlement.
    else if (key === 'usage_ledger.kind' && suffix) row[name] = 'settlement';
    else if (ENUMS[key]) row[name] = ENUMS[key];
    // The matrix seeds metered effects, which still require an invocation even when G5 rows allow NULL.
    else if (key === 'action_intents.invocation_id' || key === 'delivery_attempts.invocation_id') row[name] = 's5-invocation_id';
    // 0100 relaxed NOT NULL for intake history; new rows still carry both (a review, a valid intake Goal).
    else if (key === 'telegram_bindings.review_ref') row[name] = `s5-review_ref${suffix}`;
    else if (key === 'telegram_intake_topics.goal_id') row[name] = 'tg-' + sha256(`${goalId}${suffix}`);
    // 0114 receipts carry DB-derived identifiers, revision 1 / epoch 0, and a TTL within 3600 s; the worker owns the row.
    else if (table === 'telegram_planning_attempts' && ['attempt_id', 'plan_id', 'grant_id'].includes(name)) {
      row[name] = `tgp-${{ attempt_id: 'attempt', plan_id: 'plan', grant_id: 'publish' }[name]}-${sha256(`${name}${scopeKey(scope)}${suffix}`)}`;
    } else if (table === 'telegram_planning_attempts' && ['plan_revision', 'grant_revision'].includes(name)) row[name] = 1;
    else if (key === 'telegram_planning_attempts.grant_revoke_epoch') row[name] = 0;
    else if (key === 'telegram_planning_attempts.issued_at') row[name] = early;
    else if (key === 'telegram_planning_attempts.expires_at') row[name] = new Date(Date.parse(early) + 1_800_000).toISOString();
    else if (key === 'telegram_planning_attempts.worker_actor' || key === 'telegram_planning_attempts.worker_principal') row[name] = owner;
    // 0115 binding rows: the seeded attempt's own publish binding (same derived attempt and grant IDs, same TTL rule).
    else if (table === 'telegram_planning_attempt_grants' && ['attempt_id', 'grant_id'].includes(name)) {
      row[name] = `tgp-${name === 'attempt_id' ? 'attempt' : 'publish'}-${sha256(`${name}${scopeKey(scope)}${suffix}`)}`;
    } else if (claimedTurnTables.includes(table) && name === 'attempt_id') {
      row[name] = `tgp-attempt-${sha256(`attempt_id${scopeKey(scope)}${suffix}`)}`;
    } else if (claimedTurnTables.includes(table) && ['turn_id', 'planner_turn_id'].includes(name)) {
      row[name] = `tgp-turn-${sha256(`turn_id${scopeKey(scope)}${suffix}`)}`;
    } else if (claimedTurnTables.includes(table) && name === 'invocation_id') {
      row[name] = `tgp-invocation-${sha256(`invocation_id${scopeKey(scope)}${suffix}`)}`;
    } else if (key === 'telegram_planning_snapshots.commit_id') row[name] = 'a'.repeat(40);
    // node-pg sends a JS array as a PostgreSQL array literal, never JSON: jsonb arrays go as JSON text.
    else if (key === 'telegram_planning_snapshots.files') row[name] = JSON.stringify([{}]);
    else if (key === 'telegram_planning_handoffs.critique_requests') row[name] = JSON.stringify([]);
    else if (key === 'telegram_planning_handoffs.candidate_revision') row[name] = 2;
    else if (key === 'telegram_planning_attempt_grants.revision') row[name] = 1;
    else if (key === 'telegram_planning_attempt_grants.revoke_epoch') row[name] = 0;
    else if (key === 'telegram_planning_attempt_grants.issued_at') row[name] = early;
    else if (key === 'telegram_planning_attempt_grants.expires_at') row[name] = new Date(Date.parse(early) + 1_800_000).toISOString();
    else if (NULLS.has(key) || (!column.notnull && !['lease_id', 'lease_epoch', 'task_id'].includes(name))) row[name] = null;
    else if (key === 'g5_attempt_cancellations.claim_request_id') row[name] = 's5-request_id';
    else if (key === 'g5_publish_dispatches.attempt_id') row[name] = 's5-publish-attempt';
    else if (key === 'v1_import_history.receipt') row[name] = { disposition: 'history_only' };
    else if (key === 'budget_window_bindings.generation') row[name] = 0;
    else if (name === 'goal_id') row[name] = goalId;
    else if (key === 'telegram_bindings.binding_id') row[name] = `${goalId}-telegram-binding${suffix}`;
    else if (['telegram_bindings', 'g5_readback_attestations'].includes(table) && name === 'environment_id') row[name] = fixtureDeployment.environmentId;
    else if (table === 'telegram_bindings' && name === 'bot_id') row[name] = goalId === 's5-gogo-goal' ? '1001' : '1002';
    else if (key === 'telegram_bindings.chat_id') row[name] = '-2001';
    else if (key === 'telegram_bindings.topic_id') row[name] = '301';
    else if (key === 'telegram_bindings.allowed_user_ids') row[name] = ['401'];
    else if (key === 'telegram_bindings.active') row[name] = true;
    else if (key === 'telegram_intake_routes.route_id') row[name] = `${goalId}-telegram-intake${suffix}`;
    else if (key === 'telegram_intake_routes.environment_id') row[name] = fixtureDeployment.environmentId;
    else if (key === 'telegram_intake_routes.bot_id') row[name] = goalId === 's5-gogo-goal' ? '1001' : '1002';
    else if (key === 'telegram_intake_routes.chat_id') row[name] = '-2001';
    else if (key === 'telegram_intake_routes.owner_user_id') row[name] = '401';
    else if (key === 'telegram_intake_routes.repository') row[name] = 'GOGO-LABS-VN-CO-LTD/s5-sandbox';
    else if (key === 'telegram_intake_routes.base_ref') row[name] = 'main';
    else if (key === 'telegram_intake_routes.allowed_paths') row[name] = ['src'];
    else if (key === 'telegram_intake_routes.active') row[name] = true;
    // A Topic claim references its Product's one active route; each probe claims its own Topic.
    else if (key === 'telegram_intake_topics.reply_state') row[name] = 'pending';
    else if (key === 'telegram_intake_topics.route_id') row[name] = `${goalId}-telegram-intake`;
    else if (key === 'telegram_intake_topics.environment_id') row[name] = fixtureDeployment.environmentId;
    else if (key === 'telegram_intake_topics.bot_id') row[name] = goalId === 's5-gogo-goal' ? '1001' : '1002';
    else if (key === 'telegram_intake_topics.chat_id') row[name] = '-2001';
    else if (key === 'telegram_intake_topics.topic_id') row[name] = suffix ? '602' : '601';
    else if (key === 'telegram_intake_topics.generation' || key === 'telegram_intake_topics.update_id') row[name] = 0;
    // Each product has its own bot; its ledger rows reference the same poll.
    else if (name === 'bot_id') row[name] = `s5-bot-${goalId}${suffix}`;
    // The Goal's own create command is the inbox/outbox parent every seeded scope already holds.
    else if (name === 'command_id' || (name === 'event_id' && type !== 'v2.digest')) row[name] = `${goalId.replace(/-goal$/, '')}-create${suffix}`;
    else if (['actor_id', 'principal_id', 'owner_id', 'owner_actor'].includes(name)) row[name] = owner;
    else if (table === 'g5_verification_receipts' && !column.notnull) continue; // Seed pre-migration history only.
    // An Owner seeds an unsealed snapshot; the worker probe must be able to seal it.
    else if (key === 'goal_reasoning_defaults.critic_sealed') row[name] = false;
    else if (column.hasdefault && !keyColumns.has(name)) continue;
    else if (name === 'verified') row[name] = true;
    else if (name === 'seal_digest') row[name] = `s5-seal-${sha256(scopeKey(scope)).slice(0, 8)}${suffix}`;
    // reasoning_windows exclude overlapping ranges across every scope: give each scope and each probe its own hour.
    else if (name === 'starts_at' || name === 'ends_at') row[name] = new Date(Date.UTC(2020, 0, suffix ? 3 : 1,
      (Number.parseInt(sha256(scopeKey(scope)).slice(0, 2), 16) % 12) * 2 + (name === 'ends_at' ? 1 : 0))).toISOString();
    else if (/^(text|v2\.id)$/.test(type)) row[name] = ['plan_id', 'task_id', 'run_id', 'action_id', 'attempt_id', 'lease_id',
      'worktree_id', 'manifest_id', 'manifest_version', 'invocation_id', 'account_id', 'brain_id', 'window_id', 'approval_id',
      'decision_id'].includes(name) ? `s5-${name}` : `s5-${name}${suffix}`;
    // Digests follow the column name, so FK pairs line up (plan_versions.digest is the plan_digest of its children).
    else if (type === 'v2.digest') row[name] = sha256(`${key === 'plan_versions.digest' ? 'plan_digest' : name}${suffix}`);
    else if (/^(v2\.counter|integer|bigint)$/.test(type)) row[name] = name === 'micros' ? 0 : suffix ? 2 : 1;
    else if (type === 'boolean') row[name] = false;
    else if (type === 'uuid') row[name] = name === 'review_id' ? '00000000-0000-4000-8000-0000000000a1'
      : `00000000-0000-4000-8000-${sha256(key + suffix).slice(0, 12)}`;
    else if (type.startsWith('timestamp')) row[name] = name.includes('expires') ? future : early;
    else if (type === 'bytea') row[name] = Buffer.from('s5');
    else if (type === 'jsonb') row[name] = name === 'served_identity' ? { provider: 'codex' } : {};
    else throw new Error(`s5 seed: no value for ${key} ${type}`);
  }
  return withBody(table, columns, scope, goalId, owner, row);
}

// body and canonical_bytes mirror the column values; derive them last.
export function withBody(table: string, columns: readonly Column[], scope: Scope, goalId: string, owner: string,
  values: Record<string, unknown>) {
  const row = { ...values };
  if (table === 'run_checkpoints') {
    row.manifest = { goalPath: { scope, goalId }, sequence: row.sequence, schemaVersion: row.schema_version,
      parentDigest: row.parent_digest };
  }
  if (columns.some(column => column.name === 'body')) {
    const fields = Object.fromEntries(Object.entries(row).filter(([name]) => name !== 'scope_id')
      .map(([name, value]) => [camel(name), typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value]));
    const path = { scope, goalId: row.goal_id ?? goalId, planId: row.plan_id ?? null, taskId: row.task_id ?? null, executionRunId: row.run_id ?? null };
    const body: Record<string, unknown> = table === 'brain_turn_snapshots'
      ? { search: { text: 's5 fixture', mode: 'citations', limit: 1 }, refs: [{ scope,
        brain: String(row.brain_id), ref: { evidenceId: `s5-evidence${String(row.brain_id)}`, revision: 1,
          digest: sha256(`s5-evidence${String(row.brain_id)}`) } }] }
      : { version: 1, ...fields, path, scope, workspace: scope,
      kind: row.kind ?? row.outcome ?? 'fixture', evidence: [], artifact: null, logicalActionId: row.action_id ?? null,
      state: row.state ?? 'recorded', decision: 'approve', expiresAt: row.expires_at ?? null, billingAccountId: row.account_id ?? null,
      owner: { actorId: row.owner_actor ?? owner, principalId: row.owner_id ?? owner } };
    if (table === 'g5_verification_receipts') body.verificationCheckId = row.check_id;
    row.body = body;
    if (columns.some(column => column.name === 'canonical_bytes')) {
      if (table === 'plan_critique_drafts') {
        row.canonical_bytes = JSON.stringify(body);
        row.plan_digest = sha256(row.canonical_bytes as string);
      } else row.canonical_bytes = null;
    }
  }
  return row;
}

async function tableColumns(sql: Sql, table: string): Promise<Column[]> {
  return (await sql.query(`SELECT a.attname AS name, CASE WHEN t.typtype='d' AND n.nspname='v2' THEN 'v2.' || t.typname
      ELSE format_type(a.atttypid, NULL) END AS type, a.attnotnull AS notnull, a.atthasdef AS hasdefault
    FROM pg_attribute a JOIN pg_type t ON t.oid=a.atttypid JOIN pg_namespace n ON n.oid=t.typnamespace
    WHERE a.attrelid=('v2.' || $1)::regclass AND a.attnum>0 AND NOT a.attisdropped AND a.attgenerated='' AND a.attidentity=''
    ORDER BY a.attnum`,
  [table])).rows as Column[];
}

export async function insertRow(sql: Sql, table: string, row: Record<string, unknown>) {
  const names = Object.keys(row).filter(name => row[name] !== undefined);
  if (!names.length) return void await sql.query(`INSERT INTO v2.${table} DEFAULT VALUES`);
  await sql.query(`INSERT INTO v2.${table} (${names.join(',')}) VALUES (${names.map((_name, i) => '$' + String(i + 1)).join(',')})`,
    names.map(name => row[name]));
}

async function seedTables(admin: ConnectionPool, owners: readonly { scope: Scope; goalId: string; owner: string }[]) {
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    await sql.query("INSERT INTO v2.budget_accounts(account_id,max_calls,cap_micros) VALUES ('s5-account_id',1,1)");
    for (const table of S5_SEEDED_TABLES) {
      const columns = await tableColumns(sql, table);
      const keys = new Set((await sql.query(`SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid=i.indrelid
        AND a.attnum = ANY(i.indkey) WHERE i.indrelid=('v2.' || $1)::regclass AND i.indisunique
        UNION SELECT a.attname FROM pg_constraint k JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum = ANY(k.conkey)
        WHERE k.conrelid=('v2.' || $1)::regclass AND k.contype='f'`, [table])).rows.map(row => String(row.attname)));
      for (const { scope, goalId, owner } of owners) {
        const subject = (pilotSubjectTables.includes(table) || table === 'telegram_planning_attempts' || claimedTurnTables.includes(table))
          && scopeKey(scope) === scopeKey(gogo)
          ? principalId('service') : owner;
        const row = seedRow(table, columns, scope, goalId, subject, '', keys);
        await insertRow(sql, table, row);
        if (table === 'delivery_attempts') {
          // Give the dispatch probe a G5 publish parent in addition to the metered attempt.
          await insertRow(sql, table, { ...row, attempt_id: 's5-publish-attempt', sequence: 2, invocation_id: null,
            g5_publish_fenced: true, body: { ...row.body as Record<string, unknown>, kind: 'g5_publish',
              attemptId: 's5-publish-attempt', sequence: 2, invocationId: null } });
        }
      }
    }
  }));
}

type Fixture = Awaited<ReturnType<typeof seedS5>>;

async function seedS5(db: S5Database) {
  const directory = await mkdtemp(join(tmpdir(), 'v2-s5-journal-'));
  await mkdir(join(directory, 'ledger'), { mode: 0o700 });
  await mkdir(join(directory, 'witness'), { mode: 0o700 });
  const journal = new FileDenialJournal(join(directory, 'ledger'), join(directory, 'witness', 'head.json'), randomBytes(32));
  await journal.initialize();
  const recovery = new Recovery(db.recovery, journal);
  await restoreEmptyFixture(db.recovery, db.inventoryVerifier, journal);
  await provision(db.admin, async sql => {
    const scopes: Scope[] = [organization, { ...organization, workspaceId: gogo.workspaceId },
      { ...organization, workspaceId: productB.workspaceId }, gogo, productB, personal];
    for (const scope of scopes) {
      await sql.query(`INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
        scopeParts(scope));
    }
    for (const name of NAMES) {
      const seat: Seat = S5_PRINCIPALS[name];
      const purposes = name === 'service' ? [...PURPOSES, 'dispatch'] : PURPOSES;
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,$3,$4,$5,$6)`, [scopeKey(seat.scope), principalId(name), seat.role, epoch, purposes, seat.privileges]);
    }
  });
  const contexts = {} as Record<Name, TenantContext>;
  for (const name of NAMES) {
    const context = authenticate(name);
    await provision(db.admin, sql => seedFixtureIdentity(sql, context));
    contexts[name] = await resolveFixtureIdentity(db.admin, context, journal);
  }
  const companyRead = directGrant('s5-company-read', contexts.companyOwner, contexts.gogoEmployee, {
    version: 1, capabilityId: 's5-company-read', action: 'read', purpose: 'verify', exportAllowed: false,
    resource: { scope: organization, kind: 'document', resourceId: documentId },
  });
  // Product B's own read grant on its Brain: the positive control for I-B-2.
  const bEvidence = directGrant('s5-b-evidence-read', contexts.bOwner, contexts.bOwner, {
    version: 1, capabilityId: 's5-b-evidence', action: 'read', purpose: 'verify', exportAllowed: false,
    resource: { scope: productB, kind: 'brain', resourceId: brainId },
  });
  // I-GATE-1 scope.read and evidence.export for Product B's Owner; I-B-2 (F-09) a live GoGo grant held by B.
  const bScope = directGrant('s5-b-scope-read', contexts.bOwner, contexts.bOwner, {
    version: 1, capabilityId: 's5-b-scope', action: 'read', purpose: 'planning', exportAllowed: false,
    resource: { scope: productB, kind: 'product', resourceId: productB.productId },
  });
  const bExport = directGrant('s5-b-export', contexts.bOwner, contexts.bOwner, {
    version: 1, capabilityId: 's5-b-export', action: 'export', purpose: 'verify', exportAllowed: true,
    resource: { scope: productB, kind: 'document', resourceId: documentId },
  });
  const bReadsGogo = directGrant('s5-b-reads-gogo', contexts.gogoOwner, contexts.bOwner, {
    version: 1, capabilityId: 's5-b-reads-gogo', action: 'read', purpose: 'verify', exportAllowed: false,
    resource: { scope: gogo, kind: 'document', resourceId: documentId },
  });
  const goalGrants = new Map<string, Extract<Grant, { kind: 'direct' }>>();
  const paths = { gogo: { scope: gogo, goalId: 's5-gogo-goal' }, b: { scope: productB, goalId: 's5-b-goal' } } as const;
  await provision(db.admin, async sql => {
    for (const brain of BRAINS) await seedBrain(sql, brain);
    await storeGrant(sql, companyRead, contexts.companyOwner);
    await storeGrant(sql, bEvidence, contexts.bOwner);
    await storeGrant(sql, bScope, contexts.bOwner);
    await storeGrant(sql, bExport, contexts.bOwner);
    await storeGrant(sql, bReadsGogo, contexts.gogoOwner);
    for (const [owner, path] of [['gogoOwner', paths.gogo], ['bOwner', paths.b]] as const) {
      for (const action of ['create', 'read', 'control']) {
        const grant = directGrant(`s5-${owner}-${action}`, contexts[owner], contexts[owner], {
          version: 1, capabilityId: `s5-${owner}-goal`, action, purpose: action === 'control' ? 'execution' : 'planning',
          exportAllowed: false, resource: { scope: path.scope, kind: 'goal', resourceId: path.goalId },
        });
        await storeGrant(sql, grant, contexts[owner]);
        goalGrants.set(`${owner}:${action}`, grant);
      }
    }
  });
  const principals = new PrincipalBroker(db.app, journal, fixtureDeployment,
    () => Promise.reject(new Error('S5 contexts are already verified')));
  // I-GATE-1 cases register the grants they store here (principal, operation, resource, purpose), so the port returns them.
  const gateGrants = new Map<string, GrantRef>();
  const policy: IngressPolicy = { gate: new PolicyGate(principals), grant: (context, request) => {
    const registered = gateGrants.get(gateGrantKey(context.principal.subject.principalId, request.operation, request.resource,
      request.purpose));
    if (registered) return Promise.resolve(registered);
    const isB = context.principal.subject.principalId === principalId('bOwner');
    for (const grant of [bScope, bExport]) {
      if (isB && canonicalDigest(request.resource) === canonicalDigest(grant.capability.resource)
        && (request.operation === 'scope.read') === (grant === bScope)) return Promise.resolve(refOf(grant));
    }
    if (request.operation === 'evidence.read') {
      return Promise.resolve(context.principal.subject.principalId === principalId('bOwner')
        && canonicalDigest(request.resource) === canonicalDigest(bEvidence.capability.resource) ? refOf(bEvidence) : undefined);
    }
    const owner = context.principal.subject.principalId === principalId('bOwner') ? 'bOwner'
      : context.principal.subject.principalId === principalId('gogoOwner') ? 'gogoOwner' : undefined;
    const action = request.operation === 'goal.create' ? 'create' : request.operation === 'goal.read' ? 'read' : 'control';
    const grant = owner && goalGrants.get(`${owner}:${action}`);
    return Promise.resolve(grant && request.resource.resourceId === grant.capability.resource.resourceId ? refOf(grant) : undefined);
  } };
  const commands = new Commands(principals.transactions, policy, emptyGoalIntake);
  const signals: string[] = [];
  const client = { connection: { withDeadline: <T>(_deadline: number, work: () => Promise<T>) => work() },
    workflow: { getHandle: () => ({ describe: () => Promise.reject(new Error('workflow not found')) }),
      signalWithStart: (name: string) => { signals.push(name); return Promise.resolve(); } } } as unknown as Client;
  const ingress = new GoalIngress(principals.transactions, commands, client, fixtureDeployment.environmentId, policy);
  const create = (owner: 'gogoOwner' | 'bOwner', path: GoalPath, commandId: string) => ({ kind: 'create_goal', commandId,
    eventId: commandId, correlationId: commandId, expectedRevision: 0, path, goal: goalFor(contexts[owner], path) });
  const request = { requestNamespace: 'cli', requestId: 's5-request', requestRevision: 1 };
  await ingress.submit(contexts.gogoOwner, { ...create('gogoOwner', paths.gogo, 's5-gogo-create'), request });
  await ingress.submit(contexts.bOwner, { ...create('bOwner', paths.b, 's5-b-create'), request });
  await provision(db.admin, async sql => {
    for (const path of Object.values(paths)) {
      await registerGoalArtifact(sql, path, { scope: path.scope, brain: brainId, ref: artifact },
        { kind: 'source', locator: 's5-fixture', sourceRevision: 'rev-1' });
    }
  });
  await seedTables(db.admin, [{ scope: gogo, goalId: paths.gogo.goalId, owner: principalId('gogoOwner') },
    { scope: productB, goalId: paths.b.goalId, owner: principalId('bOwner') }]);
  return { db, journal, recovery, contexts, principals, policy, commands, ingress, signals, paths, create, companyRead, bReadsGogo,
    gateGrants, admin: new PolicyAdmin(principals, db.runtimeAdmin, recovery),
    broker: fixtureBroker(db.app, journal), cleanup: () => rm(directory, { recursive: true, force: true }) };
}

// I-MTX-1 cell expectations: written by hand from the migrations' GRANT and POLICY text, then checked against an observed
// run (each difference was traced to its migration before it was pinned). The test never reads pg_policies back.
// Every RLS table holds one seeded row in GoGo and one in Product B (S5_SEEDED_TABLES plus the rows real commands wrote).
// 'none': v2_app holds no table privilege: 42501 permission denied for every principal.
// rows(p): SELECT/DELETE return the principal's own-scope rows iff it holds one of p (`roles`, `actor`, `acl` narrow it).
// update(using, check): rows are reachable iff using matches; the unchanged row is written back iff check matches, else RLS.
// insert(p, goalOwner): a valid payload (all constraints met, FK parents in the principal's scope) commits iff the principal
//   holds one of p, and, for goalOwner, is the Owner of that scope's Goal. The same payload in another scope, and for inbox,
//   audit and approvals the payload with only the actor or only the principal changed, is refused by RLS.

const OPS: readonly Op[] = ['select', 'insert', 'update', 'delete'];
type Observed = { code: string; own?: number; foreign?: number };
type Table = { name: string; scoped: boolean; first: string; updatable: string | null; columns: Column[];
  foreignKeys: string[]; uniques: string[][]; totalUniques: string[][]; constrained: boolean };
type Target = { scope: Scope; goalId: string; caller: string };

// A valid row for `table` in `target.scope`, written as `target.caller`: FK columns keep the seeded parent values, and
// each key gets one column changed so the row is new.
function payload(table: Table, target: Target, overrides: Record<string, unknown> = {}) {
  if (table.name === 'request_bindings' || table.name === 'request_revisions') {
    const key = { environment_id: fixtureDeployment.environmentId, scope_id: scopeKey(target.scope), request_namespace: 'cli' };
    if (table.name === 'request_bindings') {
      // The seeded Goal already has a binding. An authorized INSERT reaches its unique constraint.
      return { row: { ...key, request_id: 's5-new-request', goal_id: target.goalId,
        create_command_id: target.goalId.replace(/-goal$/, '-create') }, keyBound: true };
    }
    return { row: { ...key, request_id: 's5-request', request_revision: 2,
      input_digest: sha256('next'), parent_digest: canonicalDigest({ objective: 'S5 synthetic Goal' }), command_id: 's5-revise' }, keyBound: false };
  }
  const keys = new Set([...table.uniques.flat(), ...table.foreignKeys]);
  const base = seedRow(table.name, table.columns, target.scope, target.goalId, target.caller, '', keys);
  const fresh = { ...seedRow(table.name, table.columns, target.scope, target.goalId, target.caller, '-p', keys),
    ...Object.fromEntries(table.foreignKeys.map(name => [name, base[name]])), ...overrides };
  // The app's normal insert relies on the database deadline default.
  if (table.name === 'scheduler_claims') delete fresh.expires_at;
  // A Topic claim inserts without reply_state (INSERT grant excludes it); the column starts at its 'pending' default.
  if (table.name === 'telegram_intake_topics') delete fresh.reply_state;
  // 0100: close_result is written only by the refusal outbox (no INSERT grant); a new claim leaves it NULL.
  if (table.name === 'telegram_intake_topics') delete fresh.close_result;
  let keyBound = false;
  for (const key of table.uniques) {
    if (key.includes('attempt') && fresh.attempt === null) continue;
    if (key.some(name => canonicalDigest(fresh[name] ?? null) !== canonicalDigest(base[name] ?? null))) continue;
    const name = key.find(column => column !== 'scope_id' && !table.foreignKeys.includes(column) && !ENUMS[`${table.name}.${column}`]);
    if (!name) {
      // Only a total (non-partial) key is certain to collide with the seeded row.
      // Both scheduler claim rows in this probe are active.
      keyBound ||= table.name === 'scheduler_claims' || table.totalUniques.some(total => canonicalDigest(total) === canonicalDigest(key));
      continue;
    }
    const type = table.columns.find(column => column.name === name)?.type ?? '';
    fresh[name] = type === 'uuid' ? '00000000-0000-4000-8000-0000000000f1' : type === 'v2.digest' ? sha256(`${name}-p`)
      : typeof base[name] === 'number' ? Number(base[name]) + 100 : `${String(base[name])}-p`;
  }
  const values = Object.fromEntries(table.columns.filter(column => column.name !== 'body' && column.name !== 'canonical_bytes'
    && fresh[column.name] !== undefined).map(column => [column.name, fresh[column.name]]));
  // Readback and ACK are separate writes after the initial reservation or notice.
  if (table.name === 'pilot_critic_turns') {
    delete values.lease_closed;
    delete values.observation;
    delete values.session_id;
  }
  if (table.name === 'pilot_critique_outbox') delete values.delivered_at;
  return { row: withBody(table.name, table.columns, target.scope, target.goalId, target.caller, values), keyBound };
}

async function attempt(sql: Sql, table: string, row: Record<string, unknown>) {
  await sql.query('SAVEPOINT s5_insert');
  try {
    await insertRow(sql, table, row);
    return 'ok';
  } catch (error) {
    return errorCode(error);
  } finally {
    await sql.query('ROLLBACK TO SAVEPOINT s5_insert');
  }
}

async function probeCell(sql: Sql, table: Table, op: Op, own: Target, foreign: Target): Promise<Observed> {
  await sql.query('SAVEPOINT s5_cell');
  try {
    const target = `v2.${table.name}`;
    if (op === 'select') {
      const result = await sql.query(table.scoped
        ? `SELECT count(*)::int AS total, count(*) FILTER (WHERE scope_id = v2.selected_scope())::int AS own FROM ${target}`
        : `SELECT count(*)::int AS total, 0 AS own FROM ${target}`);
      const total = Number(result.rows[0]?.total);
      const ownRows = Number(result.rows[0]?.own);
      return { code: 'ok', own: ownRows, foreign: total - ownRows };
    }
    if (op === 'insert') {
      if (!table.scoped) return { code: await attempt(sql, table.name, {}) };
      // A table v2_app cannot write at all is probed with its scope alone: the privilege check precedes the row.
      const writable = S5_TABLE_RULES[table.name]?.insert.kind !== 'none';
      const mine = writable ? payload(table, own) : { row: { scope_id: scopeKey(own.scope) }, keyBound: false };
      const theirs = writable ? payload(table, foreign).row : { scope_id: scopeKey(foreign.scope) };
      // Every key column of a key-bound table is an FK column: the new row can only differ by orphaning its parent, so the
      // probe re-uses the parent and a unique violation (raised after RLS WITH CHECK) is the admission signal.
      const mineCode = await attempt(sql, table.name, mine.row);
      const codes = [`own:${mine.keyBound && mineCode === '23505' ? 'duplicate' : mineCode}`,
        `foreign:${await attempt(sql, table.name, theirs)}`];
      if (actorInsertTables.includes(table.name)) {
        codes.push(`actor:${await attempt(sql, table.name, { ...mine.row, actor_id: 's5-someone-else' })}`,
          `principal:${await attempt(sql, table.name, { ...mine.row, principal_id: 's5-someone-else' })}`);
      }
      if (table.name === 'approvals') {
        const body = mine.row.body as Record<string, unknown>;
        codes.push(`actor:${await attempt(sql, table.name, { ...mine.row, body: { ...body, owner: { actorId: 's5-someone-else', principalId: own.caller } } })}`,
          `principal:${await attempt(sql, table.name, { ...mine.row, body: { ...body, owner: { actorId: own.caller, principalId: 's5-someone-else' } } })}`);
      }
      return { code: codes.join(' ') };
    }
    const column = table.updatable ?? table.first;
    const value = table.name === 'goal_reasoning_defaults' ? 'true' : column;
    const returning = table.scoped ? 'scope_id' : 'NULL AS scope_id';
    const result = op === 'update'
      ? await sql.query(`UPDATE ${target} SET ${column} = ${value} RETURNING ${returning}`)
      : await sql.query(`DELETE FROM ${target} RETURNING ${returning}`);
    const changed = result.rows as { scope_id: unknown }[];
    return { code: 'ok', own: changed.filter(row => row.scope_id === scopeKey(own.scope)).length,
      foreign: changed.filter(row => row.scope_id !== scopeKey(own.scope)).length };
  } catch (error) {
    return { code: errorCode(error) };
  } finally {
    await sql.query('ROLLBACK TO SAVEPOINT s5_cell');
  }
}

function errorCode(error: unknown) {
  if (typeof error !== 'object' || error === null || !('code' in error)) return 'error';
  const code = String(error.code);
  const message = 'message' in error ? String(error.message) : '';
  if (code !== '42501') return code;
  return /row-level security/.test(message) ? 'rls' : /permission denied/.test(message) ? 'privilege' : '42501';
}

class Rollback extends Error {
  constructor(readonly value: unknown) { super('s5 rollback'); }
}

const SEEDED_SCOPES = [scopeKey(gogo), scopeKey(productB)];
const GOAL_OWNERS: readonly Name[] = ['gogoOwner', 'bOwner'];

// The cell a principal must observe for one table and operation.
function expected(cell: Cell, op: Op, name: Name, table: Table, own: Target, ownRows: number, actorRows: number,
  onAcl: boolean): Observed {
  const seat: Seat = S5_PRINCIPALS[name];
  const holds = (privileges: readonly Privilege[]) => privileges.some(value => seat.privileges.includes(value))
    && (!cell.serviceWorker || (seat.role === 'service' && seat.channel === 'worker'));
  if (cell.kind === 'none') {
    if (op !== 'insert' || !table.scoped) return { code: 'privilege' };
    const extra = (actorInsertTables.includes(table.name) || table.name === 'approvals') ? ' actor:privilege principal:privilege' : '';
    return { code: 'own:privilege foreign:privilege' + extra };
  }
  if (cell.kind === 'insert') {
    const allowed = (holds(cell.privileges) && (!cell.goalOwner || GOAL_OWNERS.includes(name)))
      || (cell.ownerCommand && seat.privileges.includes('command') && GOAL_OWNERS.includes(name));
    const seeded = SEEDED_SCOPES.includes(scopeKey(seat.scope));
    const mine = !allowed ? 'rls' : seeded ? (payload(table, own).keyBound ? 'duplicate' : 'ok') : 'admitted';
    const extra = (actorInsertTables.includes(table.name) || table.name === 'approvals') ? ' actor:rls principal:rls' : '';
    return { code: `own:${mine} foreign:rls${extra}` };
  }
  if (cell.kind === 'update') {
    if (!holds(cell.using) || (cell.goalOwner && !GOAL_OWNERS.includes(name))) return { code: 'ok', own: 0, foreign: 0 };
    return holds(cell.check) ? { code: 'ok', own: cell.actor ? actorRows : ownRows, foreign: 0 } : { code: ownRows ? 'rls' : 'ok', ...(ownRows ? {} : { own: 0, foreign: 0 }) };
  }
  const allowed = holds(cell.privileges) && (!cell.roles || cell.roles.includes(seat.role)) && (!cell.acl || onAcl)
    && (!cell.goalOwner || GOAL_OWNERS.includes(name));
  if (cell.referenced && allowed && ownRows) return { code: '23503' };
  return { code: 'ok', own: allowed ? (cell.actor ? actorRows : ownRows) : 0, foreign: 0 };
}

// Personal and Company scopes hold no Goal and are not products, so whether an admitted row there commits depends on FK
// parents and the product-scope CHECK. For those principals the own probe asserts admission only: anything but RLS/privilege.
function normalize(observed: Observed, seeded: boolean): Observed {
  return seeded ? observed : { ...observed, code: observed.code.replace(/own:(?!rls|privilege)\S+/, 'own:admitted') };
}

async function catalogTables(admin: ConnectionPool): Promise<Table[]> {
  return withConnection(admin, async sql => {
    const { rows: found } = await sql.query(`SELECT c.relname AS name,
        EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname='scope_id' AND a.attgenerated=''
          AND NOT a.attisdropped) AS scoped,
        (SELECT quote_ident(attname) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
          AND a.attgenerated='' ORDER BY attnum LIMIT 1) AS first,
        (SELECT quote_ident(min(column_name)) FROM information_schema.column_privileges p WHERE p.table_schema='v2'
          AND p.table_name=c.relname AND p.grantee='v2_app' AND p.privilege_type='UPDATE') AS updatable,
        coalesce((SELECT array_agg(DISTINCT a.attname::text) FROM pg_constraint k JOIN pg_attribute a
          ON a.attrelid=k.conrelid AND a.attnum = ANY(k.conkey) WHERE k.conrelid=c.oid AND k.contype='f'), '{}') AS foreign_keys,
        coalesce((SELECT json_agg((SELECT json_agg(a.attname ORDER BY a.attnum) FROM pg_attribute a
          WHERE a.attrelid=i.indrelid AND a.attnum = ANY(i.indkey))) FROM pg_index i
          WHERE i.indrelid=c.oid AND i.indisunique), '[]') AS uniques,
        coalesce((SELECT json_agg((SELECT json_agg(a.attname ORDER BY a.attnum) FROM pg_attribute a
          WHERE a.attrelid=i.indrelid AND a.attnum = ANY(i.indkey))) FROM pg_index i
          WHERE i.indrelid=c.oid AND i.indisunique AND i.indpred IS NULL), '[]') AS total_uniques,
        EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND ((k.contype='f' AND NOT k.condeferred)
          OR (k.contype='c' AND pg_get_constraintdef(k.oid) LIKE '%product_scope%'))) AS constrained
      FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='v2' AND c.relkind IN ('r','p') ORDER BY 1`);
    const tables: Table[] = [];
    for (const row of found as { name: string; scoped: boolean; first: string; updatable: string | null;
      foreign_keys: string[] | string; uniques: string[][]; total_uniques: string[][]; constrained: boolean }[]) {
      const foreignKeys = Array.isArray(row.foreign_keys) ? row.foreign_keys
        : String(row.foreign_keys).replace(/[{}]/g, '').split(',').filter(Boolean);
      tables.push({ name: row.name, scoped: row.scoped, first: row.first, updatable: row.updatable,
        columns: await tableColumns(sql, row.name), foreignKeys,
        uniques: row.uniques.filter(key => Array.isArray(key)), constrained: row.constrained,
        totalUniques: row.total_uniques.filter(key => Array.isArray(key)) });
    }
    return tables;
  });
}

// G4S5-F-11: the commit is the one checked out. GITHUB_SHA is not read: on a pull request it names the merge ref.
function candidateSha() {
  try {
    const head = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    const dirty = execFileSync('git', ['--no-optional-locks', 'status', '--porcelain', '--', 'src', 'test', 'migrations'],
      { encoding: 'utf8' }).trim();
    return dirty ? `${head}+dirty` : head;
  } catch {
    return 'unknown';
  }
}

// Issue #425: a table v2_app holds any privilege on is RLS-enabled with FORCE RLS; no table or column grants anything
// to PUBLIC; v2_app holds no TRUNCATE, REFERENCES, TRIGGER or MAINTAIN (outside the CRUD cells the matrix probes).
async function catalogViolations(sql: Sql) {
  const { rows } = await sql.query(`SELECT c.relname AS name,
      c.relrowsecurity AND c.relforcerowsecurity AS forced,
      has_table_privilege('v2_app', c.oid, 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
        OR has_any_column_privilege('v2_app', c.oid, 'SELECT,INSERT,UPDATE,REFERENCES') AS reachable,
      has_table_privilege('v2_app', c.oid, 'TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
        OR has_any_column_privilege('v2_app', c.oid, 'REFERENCES') AS non_crud,
      EXISTS (SELECT 1 FROM aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) x WHERE x.grantee = 0)
        OR EXISTS (SELECT 1 FROM pg_attribute a, aclexplode(a.attacl) x
          WHERE a.attrelid = c.oid AND a.attacl IS NOT NULL AND x.grantee = 0) AS public_grant
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='v2' AND c.relkind IN ('r','p') ORDER BY 1`);
  const list = rows as { name: string; forced: boolean; reachable: boolean; non_crud: boolean; public_grant: boolean }[];
  return { unforced: list.filter(row => row.reachable && !row.forced).map(row => row.name),
    publicGrants: list.filter(row => row.public_grant).map(row => row.name),
    nonCrud: list.filter(row => row.non_crud).map(row => row.name) };
}

// Columns v2_app may SELECT/INSERT/UPDATE where it holds no table-level privilege of that kind.
async function columnLimitedGrants(sql: Sql) {
  const { rows } = await sql.query(`SELECT c.relname AS table_name, p.privilege_type,
      array_agg(a.attname::text ORDER BY a.attnum) AS columns
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum > 0 AND NOT a.attisdropped
      CROSS JOIN (VALUES ('INSERT'), ('SELECT'), ('UPDATE')) p(privilege_type)
    WHERE n.nspname='v2' AND c.relkind IN ('r','p') AND NOT has_table_privilege('v2_app', c.oid, p.privilege_type)
      AND has_column_privilege('v2_app', c.oid, a.attnum, p.privilege_type)
    GROUP BY 1,2 ORDER BY 1,2`);
  return rows as { table_name: string; privilege_type: 'INSERT' | 'SELECT' | 'UPDATE'; columns: string[] }[];
}

function expectedColumnGrants() {
  return Object.entries(S5_COLUMN_GRANTS).sort(([a], [b]) => a < b ? -1 : 1).flatMap(([table, grants]) =>
    (['INSERT', 'SELECT', 'UPDATE'] as const).flatMap(privilege => {
      const columns = grants[privilege];
      return columns ? [{ table_name: table, privilege_type: privilege, columns: [...columns] }] : [];
    }));
}

async function matrixCase(f: Fixture, t: TestContext) {
  const { db } = f;
  const tables = await catalogTables(db.admin);
  // Completeness: a table without an authored expectation fails, and so does an expectation for a table that is gone.
  assert.deepEqual(tables.map(table => table.name).filter(name => !Object.hasOwn(S5_TABLE_RULES, name)), [],
    'v2 tables with no I-MTX-1 expectation');
  assert.deepEqual(Object.keys(S5_TABLE_RULES).filter(name => !tables.some(table => table.name === name)), [],
    'I-MTX-1 expectations for missing tables');
  // Issue #425 catalog invariants (additive; the cells below stay authored, never derived from these).
  assert.deepEqual(await withConnection(db.admin, catalogViolations), { unforced: [], publicGrants: [], nonCrud: [] }, 'I-MTX-1 catalog invariants');
  const columnGrants = await withConnection(db.admin, columnLimitedGrants);
  // On drift, print the whole observed set: the assertion diff is truncated, and the author reconciles it with the GRANTs.
  if (canonicalDigest(columnGrants) !== canonicalDigest(expectedColumnGrants())) {
    t.diagnostic(`S5_COLUMN_GRANTS observed ${JSON.stringify(columnGrants)}`);
  }
  assert.deepEqual(columnGrants, expectedColumnGrants(), 'v2_app column-limited SELECT/INSERT/UPDATE grants differ from S5_COLUMN_GRANTS');
  // Each invariant is shown to catch its own violation: the grants below are applied and rolled back.
  await withConnection(db.admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_owner');
    await sql.query('GRANT SELECT (goal_id) ON v2.goals TO PUBLIC');
    await sql.query('ALTER TABLE v2.scopes NO FORCE ROW LEVEL SECURITY');
    await sql.query('GRANT MAINTAIN ON v2.scopes TO v2_app');
    await sql.query('CREATE TABLE v2.s5_truncate_probe (id integer)');
    await sql.query('GRANT TRUNCATE ON v2.s5_truncate_probe TO v2_app');
    await sql.query('GRANT SELECT (privileges) ON v2.memberships TO v2_app');
    await sql.query('GRANT UPDATE (scope_id) ON v2.pilot_critique_outbox TO v2_app');
    await sql.query('RESET ROLE');
    const violated = await catalogViolations(sql);
    assert.deepEqual(violated.publicGrants, ['goals']);
    assert.deepEqual(violated.nonCrud, ['s5_truncate_probe', 'scopes']);
    assert.deepEqual(violated.unforced, ['s5_truncate_probe', 'scopes']);
    const columns = await columnLimitedGrants(sql);
    assert.deepEqual(columns.filter(row => row.table_name === 'memberships'),
      [{ table_name: 'memberships', privilege_type: 'SELECT', columns: ['privileges'] }]);
    assert.ok(columns.some(row => row.table_name === 'pilot_critique_outbox' && row.privilege_type === 'UPDATE' && row.columns.includes('scope_id')));
    throw new Rollback(undefined);
  })).catch((error: unknown) => { if (!(error instanceof Rollback)) throw error; });
  const counts = await withConnection(db.admin, async sql => {
    const result: Record<string, { scope: string; principal: string | null; n: number }[]> = {};
    for (const table of tables) {
      if (!table.scoped) continue;
      // 0114 names its owning worker worker_principal; it is the actor column of the `actor: true` rule. A 0115 binding
      // row belongs to its attempt's worker.
      const principal = table.columns.some(column => column.name === 'principal_id') ? 'principal_id'
        : table.columns.some(column => column.name === 'worker_principal') ? 'worker_principal'
          : ['telegram_planning_attempt_grants', ...claimedTurnTables].includes(table.name) ? `(SELECT a.worker_principal FROM v2.telegram_planning_attempts a
            WHERE (a.scope_id, a.attempt_id) = (t.scope_id, t.attempt_id))` : 'NULL';
      result[table.name] = (await sql.query(`SELECT t.scope_id AS scope, ${principal}::text AS principal, count(*)::int AS n
        FROM v2.${table.name} t GROUP BY 1,2`)).rows as { scope: string; principal: string | null; n: number }[];
    }
    return result;
  });
  // Every RLS-reachable table holds rows in both seeded scopes, so no isolation cell is decided by an empty table.
  const empty = tables.filter(table => table.scoped && S5_TABLE_RULES[table.name]!.select.kind !== 'none'
    && SEEDED_SCOPES.some(scope => !(counts[table.name] ?? []).some(entry => entry.scope === scope && entry.n > 0)));
  assert.deepEqual(empty.map(table => table.name), [], 'RLS tables without a GoGo and a Product B row');
  const successions = await f.broker.run(f.contexts.service, { purpose: 'dispatch', action: 'read' },
    sql => sql.query('SELECT scope_id,goal_id FROM v2.scheduler_claim_successions'));
  assert.deepEqual(successions.rows, [{ scope_id: scopeKey(gogo), goal_id: f.paths.gogo.goalId }]);
  const verification = await f.broker.run(f.contexts.service, { purpose: 'execution', action: 'read' },
    sql => sql.query('SELECT scope_id,goal_id FROM v2.g5_verification_receipts'));
  assert.deepEqual(verification.rows, [{ scope_id: scopeKey(gogo), goal_id: f.paths.gogo.goalId }]);
  const mismatches: string[] = [];
  const matrix: Record<string, Record<string, Record<Op, Observed>>> = {};
  const goalOf = (scope: Scope) => scopeKey(scope) === scopeKey(gogo) ? f.paths.gogo.goalId
    : scopeKey(scope) === scopeKey(productB) ? f.paths.b.goalId : 's5-no-goal';
  for (const name of NAMES) {
    const context = f.contexts[name];
    const ownScope = context.principal.scope;
    const foreignScope = scopeKey(ownScope) === scopeKey(gogo) ? productB : gogo;
    const caller = principalId(name);
    const own = { scope: ownScope, goalId: goalOf(ownScope), caller };
    const foreign = { scope: foreignScope, goalId: goalOf(foreignScope), caller };
    const cells = await f.broker.run(context, { purpose: 'command', action: 'read' }, async sql => {
      const observed: Record<string, Record<Op, Observed>> = {};
      for (const table of tables) {
        const row = {} as Record<Op, Observed>;
        for (const op of OPS) {
          row[op] = normalize(await probeCell(sql, table, op, own, foreign), SEEDED_SCOPES.includes(scopeKey(ownScope)));
        }
        observed[table.name] = row;
      }
      throw new Rollback(observed);
    }).then(() => assert.fail('matrix transaction committed'), (error: unknown) => {
      if (error instanceof Rollback) return error.value as Record<string, Record<Op, Observed>>;
      throw error;
    });
    matrix[name] = cells;
    // The ACL that matters for own-scope rows is the one on the principal's own scope's document.
    const onAcl = BRAINS.some(brain => scopeKey(brain.scope) === scopeKey(ownScope)
      && (brain.owner === name || (brain.readers as readonly Name[]).includes(name)));
    for (const table of tables) {
      const seeded = counts[table.name] ?? [];
      const ownRows = seeded.filter(entry => entry.scope === scopeKey(ownScope)).reduce((sum, entry) => sum + entry.n, 0);
      const actorRows = seeded.filter(entry => entry.scope === scopeKey(ownScope) && entry.principal === caller)
        .reduce((sum, entry) => sum + entry.n, 0);
      for (const op of OPS) {
        const want = expected(S5_TABLE_RULES[table.name]![op], op, name, table, own, ownRows, actorRows, onAcl);
        if (canonicalDigest(want) !== canonicalDigest(cells[table.name]![op])) {
          mismatches.push(`${table.name}.${op}.${name}: expected ${JSON.stringify(want)} observed ${JSON.stringify(cells[table.name]![op])}`);
        }
      }
    }
  }
  // G-7 artifact: the observed matrix bound to the candidate commit, in the test output and, on request, in a file.
  const commit = candidateSha();
  // CI checks out CANDIDATE_SHA: a matrix naming any other commit is refused.
  if (process.env.CANDIDATE_SHA && commit.replace(/\+dirty$/, '') !== process.env.CANDIDATE_SHA) {
    mismatches.push(`I-MTX-1 matrix commit ${commit} is not CANDIDATE_SHA ${process.env.CANDIDATE_SHA}`);
  }
  const artifact = JSON.stringify({ commit, counts, matrix });
  const diagnosticChunkChars = 12_000;
  const diagnosticChunks = Array.from({ length: Math.ceil(artifact.length / diagnosticChunkChars) }, (_, index) =>
    artifact.slice(index * diagnosticChunkChars, (index + 1) * diagnosticChunkChars));
  t.diagnostic(`I-MTX-1 matrix commit=${commit} sha256=${sha256(artifact)} cells=${NAMES.length * tables.length * OPS.length}`
    + ` bytes=${Buffer.byteLength(artifact)} chunks=${diagnosticChunks.length} emit=start`);
  for (const [index, chunk] of diagnosticChunks.entries()) {
    t.diagnostic(`I-MTX-1 matrix chunk=${index + 1}/${diagnosticChunks.length} ${chunk}`);
  }
  t.diagnostic('I-MTX-1 matrix emit=complete');
  if (process.env.V2_S5_MATRIX_OUT) await writeFile(process.env.V2_S5_MATRIX_OUT, artifact);
  return mismatches;
}

const SETTINGS = ['actor', 'principal', 'root_kind', 'root_id', 'workspace', 'product', 'purpose', 'action', 'epoch', 'role',
  'watermark', 'head', 'session', 'environment', 'policy', 'channel', 'order_lineage', 'order_sequence', 'order_token'];

type Receipt = { operation: string | null; outcome: string; code: string; scope_id: string; principal_id: string;
  command_id: string | null; attempt_id: string | null };
const receipt = (operation: string, outcome: 'allow' | 'deny', code: string, scope: Scope, name: Name,
  commandId: string | null = null, attemptId: string | null = null): Receipt =>
  receiptOf(operation, outcome, code, scope, principalId(name), commandId, attemptId);
const receiptOf = (operation: string, outcome: 'allow' | 'deny', code: string, scope: Scope, principal: string,
  commandId: string | null = null, attemptId: string | null = null): Receipt => ({ operation, outcome, code, scope_id: scopeKey(scope),
  principal_id: principal, command_id: commandId, attempt_id: attemptId });

// G4S5-F-07: compare every committed receipt the call wrote, in insertion order, across all scopes and decision IDs.
// The S5 fixture sequence tracks the serial entry path even when the database clock ties or moves backwards.
async function withReceipts<T>(f: Fixture, work: () => Promise<T>) {
  const all = () => withConnection(f.db.admin, async sql => (await sql.query(`SELECT decision_id,operation,outcome,code,scope_id,
    principal_id,command_id,attempt_id FROM v2.policy_decisions ORDER BY s5_receipt_order`)).rows as (Receipt & { decision_id: string })[]);
  const before = new Set((await all()).map(row => row.decision_id));
  const result = await work().then(value => ({ value, error: undefined }), (error: unknown) => ({ value: undefined, error }));
  const rows = (await all()).flatMap(({ decision_id: decisionId, ...row }) => before.has(decisionId) ? [] : [row]);
  return { ...result, rows };
}

// Inbox rows without the allow receipt that authorized them: a business write that skipped the gate (T-10). And, for
// PolicyAdmin (G4S5-F-12), policy-mutation allow receipts that do not name the row they authorized: the grant written by
// grant.delegate / grant.issue_root, the pending or journalled denial of grant.revoke. identity.bind has no link column; its
// case pins the request digest and reads the binding. Fixture grants and denials are seeded without receipts, so the
// opposite direction (a mutation with no receipt) is asserted per call by mutated().
async function unlinkedCommands(admin: ConnectionPool) {
  return (await withConnection(admin, sql => sql.query(`SELECT i.scope_id,i.command_id FROM v2.inbox i WHERE NOT EXISTS (
    SELECT 1 FROM v2.policy_decisions d WHERE d.scope_id=i.scope_id AND d.command_id=i.command_id AND d.outcome='allow')
    UNION ALL
    SELECT d.scope_id,d.command_id FROM v2.policy_decisions d WHERE d.outcome='allow' AND d.binding_kind='policy_mutation' AND CASE
      WHEN d.operation IN ('grant.delegate','grant.issue_root') THEN NOT EXISTS (SELECT 1 FROM v2.grants g
        WHERE (g.scope_id,g.grant_id,g.revision,g.revoke_epoch) = (d.scope_id,d.grant_id,d.grant_revision,d.grant_epoch))
      WHEN d.operation='grant.revoke' THEN NOT EXISTS (SELECT 1 FROM v2.denials n
        WHERE (n.scope_id,n.command_id,n.kind,n.target_id) = (d.scope_id,d.command_id,'revoke_grant',d.grant_id))
        AND NOT EXISTS (SELECT 1 FROM v2.recovery_gate r WHERE r.pending->>'commandId' = d.command_id)
      ELSE d.operation <> 'identity.bind' END
    ORDER BY 1,2`))).rows;
}

// I-SW-1 (T-7b): one physical connection; the read in the gap after a commit and before the next bind sees nothing,
// including the order proof the previous transaction carried (G4S5-F-08).
async function switchCase(f: Fixture) {
  const broker = fixtureBroker(f.db.single, f.journal);
  const gap = () => withConnection(f.db.single, async sql => {
    const pid = Number((await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);
    const goals = (await sql.query('SELECT scope_id FROM v2.goals')).rowCount;
    const settings = (await sql.query(`SELECT name, coalesce(current_setting('v2.' || name, true), '') AS value
      FROM unnest($1::text[]) AS name ORDER BY name`, [SETTINGS])).rows as { name: string; value: string }[];
    return { pid, goals, set: settings.filter(row => row.value !== '').map(row => row.name) };
  });
  const proof = (n: number) => ({ lineage: `00000000-0000-4000-8000-00000000005${n}`, sequence: n, token: sha256(`s5-order-${n}`) });
  const bound = (name: 'gogoOwner' | 'bOwner', order: ReturnType<typeof proof>) => broker.run(f.contexts[name],
    { purpose: 'command', action: 'read', order }, async sql => ({
      pid: Number((await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid),
      scopes: (await sql.query('SELECT scope_id FROM v2.goals ORDER BY scope_id')).rows.map(row => String(row.scope_id)),
      order: (await sql.query(`SELECT current_setting('v2.order_lineage') AS lineage, current_setting('v2.order_sequence') AS sequence,
        current_setting('v2.order_token') AS token`)).rows[0],
    }));
  const empty = { goals: 0, set: [] };
  const a = await bound('gogoOwner', proof(1));
  assert.deepEqual({ scopes: a.scopes, order: a.order }, { scopes: [scopeKey(gogo)],
    order: { lineage: proof(1).lineage, sequence: '1', token: proof(1).token } });
  const first = await gap();
  assert.equal(first.pid, a.pid, 'the gap read must run on the same backend');
  assert.deepEqual({ goals: first.goals, set: first.set }, empty);
  const b = await bound('bOwner', proof(2));
  assert.deepEqual({ pid: b.pid, scopes: b.scopes, token: (b.order as { token: string }).token },
    { pid: a.pid, scopes: [scopeKey(productB)], token: proof(2).token });
  const second = await gap();
  assert.deepEqual({ pid: second.pid, goals: second.goals, set: second.set }, { pid: a.pid, ...empty });
  const again = await bound('gogoOwner', proof(3));
  assert.deepEqual({ pid: again.pid, scopes: again.scopes, token: (again.order as { token: string }).token },
    { pid: a.pid, scopes: [scopeKey(gogo)], token: proof(3).token });
  const third = await gap();
  assert.deepEqual({ pid: third.pid, goals: third.goals, set: third.set }, { pid: a.pid, ...empty });
}

// I-B-1 (T-4a): B's denial code does not depend on whether the GoGo Goal exists.
async function crossTenantPolicyCase(f: Fixture) {
  const { admin } = f.db;
  const absent = { scope: gogo, goalId: 's5-absent-goal' };
  const before = await writeSet(admin, ['policy_decisions']);
  const signals = f.signals.length;
  for (const target of [f.paths.gogo, absent]) {
    const read = await withReceipts(f, () => f.ingress.status(f.contexts.bOwner, target));
    assert.ok(read.error instanceof PolicyDenied, String(read.error));
    assert.deepEqual(read.rows, [receipt('goal.read', 'deny', 'cross_scope_resource', productB, 'bOwner')]);
    const stop = await withReceipts(f, () => f.ingress.submit(f.contexts.bOwner, { kind: 'goal_control', control: { kind: 'stop' },
      path: target, commandId: 's5-b-stop-' + target.goalId, eventId: 's5-b-stop-' + target.goalId, correlationId: 's5-b-stop',
      expectedRevision: 1 }));
    assert.ok(stop.error instanceof PolicyDenied, String(stop.error));
    assert.deepEqual(stop.rows, [receipt('goal.control.owner', 'deny', 'cross_scope_resource', productB, 'bOwner')]);
  }
  assert.deepEqual(await writeSet(admin, ['policy_decisions']), before);
  assert.equal(f.signals.length, signals);
  // Positive control: the same B principal reads its own Goal, with its allow receipt.
  const own = await withReceipts(f, () => f.ingress.status(f.contexts.bOwner, f.paths.b));
  assert.partialDeepStrictEqual(own.value, { commandRevision: 1, temporalRunId: null });
  assert.deepEqual(own.rows, [receipt('goal.read', 'allow', 'allow', productB, 'bOwner')]);
}

type Counting = { observe: number; read: number; resolve: number };
function countingReader(counts: Counting) {
  const inner = new ArtifactEvidenceReader(encryption.open.bind(encryption));
  return {
    observe: (request: Parameters<ArtifactEvidenceReader['observe']>[0]) => { counts.observe++; return inner.observe(request); },
    read: (request: Parameters<ArtifactEvidenceReader['read']>[0]) => { counts.read++; return inner.read(request); },
  };
}

function collector(f: Fixture, path: GoalPath, entries: { scope: Scope; grant?: GrantRef }[], counts: Counting, connectorId?: string) {
  const receipts: DenialReceipt[] = [];
  const origin = { kind: 'source', locator: 's5-fixture', ...(connectorId && { connectorId }), sourceRevision: 'rev-1' } as const;
  const reader = countingReader(counts);
  const registered = entries.map(({ scope, grant }) => {
    const binding: EvidenceBinding = { path, evidence: { scope, brain: brainId, ref: artifact }, origin, adapterId: 's5-artifact',
      read: grant ? { grant, kind: 'document', resourceId: documentId } : null, export: null };
    return { binding, reader };
  });
  const resolve = registeredEvidence(registered);
  const api = new ContextCollector(f.principals.transactions, { read: 'verify', export: 'verify' },
    (...args: Parameters<typeof resolve>) => { counts.resolve++; return resolve(...args); }, receipt => receipts.push(receipt), f.policy);
  return { api, receipts };
}

// I-B-2 (T-4b): B reads none of GoGo's rows, raw under v2_app or through ContextCollection.
async function crossTenantEvidenceCase(f: Fixture, signal: AbortSignal) {
  const raw = (name: 'bOwner' | 'bEmployee', purpose: string) => f.broker.run(f.contexts[name], { purpose, action: 'read' }, async sql => {
    const result: Record<string, number> = {};
    for (const table of ['goals', 'goal_heads', 'outbox', 'audit', 'brains', 'sources', 'documents', 'chunks', 'memory_versions',
      'artifacts', 'artifact_documents']) {
      result[table] = (await sql.query(`SELECT 1 FROM v2.${table} WHERE scope_id=$1`, [scopeKey(gogo)])).rowCount ?? -1;
    }
    result.own = (await sql.query('SELECT 1 FROM v2.documents WHERE scope_id=$1', [scopeKey(productB)])).rowCount ?? -1;
    return result;
  });
  const zero = (own: number) => ({ goals: 0, goal_heads: 0, outbox: 0, audit: 0, brains: 0, sources: 0, documents: 0, chunks: 0,
    memory_versions: 0, artifacts: 0, artifact_documents: 0, own });
  assert.deepEqual(await raw('bOwner', 'command'), zero(1));
  assert.deepEqual(await raw('bOwner', 'verify'), zero(1));
  assert.deepEqual(await raw('bEmployee', 'command'), zero(0));
  const item = (scope: Scope) => ({ scope, brain: brainId, ref: artifact });
  // No grant: evidence.read is a shared read, so the scope step admits it and the missing grant refuses it (SA decision).
  const counts = { observe: 0, read: 0, resolve: 0 };
  const { api, receipts } = collector(f, f.paths.b, [{ scope: gogo }, { scope: productB }], counts);
  const denied = await withReceipts(f, () => api.use(f.contexts.bOwner, f.paths.b, [item(gogo)], 'citation', signal,
    () => assert.fail('GoGo evidence reached B')));
  assert.match(String(denied.error), /evidence_denied/);
  assert.deepEqual({ observe: counts.observe, read: counts.read }, { observe: 0, read: 0 });
  assert.deepEqual(receipts.map(entry => entry.code), ['evidence_denied']);
  assert.deepEqual(denied.rows, [receipt('evidence.read', 'deny', 'grant_invalid_or_expired', productB, 'bOwner')]);
  // G4S5-F-09: with a live GoGo grant the policy would admit, only the collector's product-scope guard refuses:
  // the resolver is never asked for the foreign binding and the reader is never called.
  const live = await f.broker.run(f.contexts.bOwner, { purpose: 'verify', action: 'read' }, async sql => (await sql.query(
    'SELECT v2.evidence_grant($1,$2,$3,$4,$5,$6) AS allowed', [scopeKey(gogo), f.bReadsGogo.grantId, f.bReadsGogo.revision,
      f.bReadsGogo.revokeEpoch, 'document', documentId])).rows[0]?.allowed);
  assert.equal(live, true, 'the GoGo grant held by B must be live for this case to isolate the collector guard');
  const granted = { observe: 0, read: 0, resolve: 0 };
  const scoped = collector(f, f.paths.b, [{ scope: gogo, grant: refOf(f.bReadsGogo) }], granted);
  const refused = await withReceipts(f, () => scoped.api.use(f.contexts.bOwner, f.paths.b, [item(gogo)], 'citation', signal,
    () => assert.fail('GoGo evidence reached B through a grant')));
  assert.match(String(refused.error), /evidence_denied/);
  assert.deepEqual(granted, { observe: 0, read: 0, resolve: 0 });
  assert.deepEqual(refused.rows.map(row => ({ operation: row.operation, outcome: row.outcome, scope_id: row.scope_id })),
    [{ operation: 'evidence.read', outcome: 'deny', scope_id: scopeKey(productB) }]);
  // Positive control: B reads its own document through the same collector.
  const own = await withReceipts(f, () => api.use(f.contexts.bOwner, f.paths.b, [item(productB)], 'citation', signal,
    items => items.map(entry => entry.bytes)));
  assert.deepEqual(own.value, [bytes]);
  assert.deepEqual({ observe: counts.observe, read: counts.read }, { observe: 2, read: 1 });
  assert.deepEqual(own.rows, [receipt('evidence.read', 'allow', 'allow', productB, 'bOwner')]);
}

// I-REV-2: revocation reaches a warm byte cache; the revoked read makes zero reader calls.
async function cacheRevocationCase(f: Fixture, signal: AbortSignal) {
  const counts = { observe: 0, read: 0, resolve: 0 };
  const grant = refOf(f.companyRead);
  const { api, receipts } = collector(f, f.paths.gogo, [{ scope: organization, grant }], counts);
  const item = [{ scope: organization, brain: brainId, ref: artifact }];
  const read = () => api.use(f.contexts.gogoEmployee, f.paths.gogo, item, 'citation', signal, items => items.map(entry => entry.bytes));
  assert.deepEqual(await read(), [bytes]);
  assert.deepEqual({ observe: counts.observe, read: counts.read }, { observe: 2, read: 1 });
  assert.deepEqual(await read(), [bytes]);
  assert.deepEqual({ observe: counts.observe, read: counts.read }, { observe: 4, read: 1 }, 'the second read is served from the warm cache');
  await f.recovery.apply({ kind: 'revoke_grant', scope: organization, targetId: grant.grantId, commandId: 's5-revoke-company-read' });
  const revoked = await withReceipts(f, read);
  assert.match(String(revoked.error), /evidence_denied/);
  assert.deepEqual({ observe: counts.observe, read: counts.read }, { observe: 4, read: 1 }, 'a revoked read must not reach the reader');
  assert.deepEqual(receipts.map(entry => entry.code), ['evidence_denied']);
  // The policy gate itself refused it: exactly one deny receipt, in the caller's scope, and nothing else.
  assert.deepEqual(revoked.rows.map(row => ({ operation: row.operation, outcome: row.outcome, scope_id: row.scope_id,
    principal_id: row.principal_id })), [{ operation: 'evidence.read', outcome: 'deny', scope_id: scopeKey(gogo),
    principal_id: principalId('gogoEmployee') }]);
}

async function companyGoalBindingCase(f: Fixture, signal: AbortSignal) {
  const context = f.contexts.gogoEmployee;
  const path = f.paths.gogo;
  const item = { scope: organization, brain: brainId, ref: artifact };
  const origin = { kind: 'source', locator: 's5-company', sourceRevision: 'rev-1' } as const;
  const resource = { scope: organization, kind: 'document', resourceId: documentId } as const;
  const grant = directGrant('s5-company-goal-document', f.contexts.companyOwner, context, {
    version: 1, capabilityId: 's5-company-goal-document', action: 'read', purpose: 'reason', exportAllowed: false, resource,
  });
  const brainResource = { scope: organization, kind: 'brain', resourceId: brainId } as const;
  const expiredBrain = { ...directGrant('s5-company-goal-brain-expired', f.contexts.companyOwner, context, {
    ...grant.capability, resource: brainResource,
  }), expiresAt: '2021-01-01T00:00:00Z' };
  await provision(f.db.admin, sql => storeGrant(sql, expiredBrain, f.contexts.companyOwner));
  const request = { purpose: 'reason', action: 'read' } as const;
  const bind = () => f.broker.run(context, request, sql => bindExistingGoalArtifact(f.db.admin, sql, path, item, origin, signal));
  let decrypts = 0;
  const collector = goalArtifactCollector(f.broker, (...args) => {
    decrypts++;
    return encryption.open(...args);
  }, { recovery: { pool: f.db.admin, origin: () => Promise.resolve(origin) }, policy: { ...f.policy, grant: (_context, request) => Promise.resolve(
    canonicalDigest(request.resource) === canonicalDigest(resource) ? refOf(grant)
      : canonicalDigest(request.resource) === canonicalDigest(brainResource) ? refOf(expiredBrain) : undefined) }, receipt: () => {},
    purposes: { read: 'reason', export: 'verify' } });
  const read = () => collector.use(context, path, [item], 'citation', signal, entries => entries.map(entry => entry.bytes));
  const visible = (purpose: string, reader = context) => f.broker.run(reader, { ...request, purpose }, async sql =>
    (await sql.query('SELECT 1 FROM v2.goal_evidence_bindings WHERE (scope_id,goal_id,artifact_scope_id)=($1,$2,$3)',
      [scopeKey(path.scope), path.goalId, scopeKey(organization)])).rowCount);
  await assert.rejects(bind(), { code: '42501' });
  await assert.rejects(read(), /evidence_denied/);
  assert.equal(decrypts, 0);
  await provision(f.db.admin, sql => storeGrant(sql, grant, f.contexts.companyOwner));
  await bind();
  assert.equal(await visible('reason'), 1);
  assert.equal(await visible('verify'), 0);
  assert.equal(await visible('reason', f.contexts.bOwner), 0);
  assert.deepEqual(await read(), [bytes]);
  assert.equal(decrypts, 1);
  const setExpiry = (expiresAt: string) => withConnection(f.db.admin, sql => sql.query(`UPDATE v2.grants
    SET expires_at=$3::text::timestamptz, body=jsonb_set(body, '{expiresAt}', to_jsonb($3::text))
    WHERE (scope_id,grant_id)=($1,$2)`, [scopeKey(organization), grant.grantId, expiresAt]));
  await setExpiry(expiredBrain.expiresAt);
  await assert.rejects(read(), /evidence_denied/);
  assert.equal(decrypts, 1);
  await setExpiry(grant.expiresAt);
  await f.recovery.apply({ kind: 'revoke_grant', scope: organization, targetId: grant.grantId, commandId: 's5-revoke-company-goal' });
  assert.equal(await visible('reason'), 0);
  await assert.rejects(read(), /evidence_denied/);
  assert.equal(decrypts, 1);
}

async function goalArtifactIntakeCases(f: Fixture, t: TestContext) {
  const context = f.contexts.gogoOwner;
  const company = f.contexts.companyOwner;
  const origin = { kind: 'source', locator: 's5-intake', sourceRevision: 'rev-1' } as const;
  const purpose = 'reason';
  const companyArtifact = { evidence: { scope: organization, brain: brainId, ref: artifact }, origin, purpose };
  const companyResource = { scope: organization, kind: 'document', resourceId: documentId } as const;
  const companyGrant = directGrant('s5-intake-company-document', company, context, {
    version: 1, capabilityId: 's5-intake-company-document', action: 'read', purpose, exportAllowed: false, resource: companyResource,
  });
  const companyPath = { scope: gogo, goalId: 's5-intake-company' };
  const retryPath = { scope: gogo, goalId: 's5-intake-retry' };
  const cancelPath = { scope: gogo, goalId: 's5-intake-cancel' };
  const local = await withConnection(f.db.admin, async sql => (await sql.query(
    'SELECT body FROM v2.documents WHERE (scope_id,brain_id,document_id)=($1,$2,$3)',
    [scopeKey(gogo), brainId, documentId])).rows[0]?.body as Document);
  await provision(f.db.admin, async sql => {
    const acl = [scopeKey(organization), brainId, scopeKey(gogo), principalId('gogoOwner')];
    await sql.query("INSERT INTO v2.source_acl VALUES ($1,$2,'s5-source',$3,$4,$4,1,false)", acl);
    await sql.query('INSERT INTO v2.document_acl VALUES ($1,$2,$5,$3,$4,$4,1,false)', [...acl, documentId]);
    for (const path of [companyPath, retryPath, cancelPath]) {
      for (const [operation, action, purpose] of [['goal.create', 'create', 'planning'], ['goal.read', 'read', 'planning'],
        ['goal.control.owner', 'control', 'execution']] as const) {
        const resource = goalResource(path);
        const grant = directGrant(path.goalId + '-' + action, context, context, {
          version: 1, capabilityId: 's5-intake-goal', action, purpose, exportAllowed: false, resource,
        });
        await storeGrant(sql, grant, context);
        f.gateGrants.set(gateGrantKey(principalId('gogoOwner'), operation, resource, purpose), refOf(grant));
      }
    }
  });
  let sealFails = true;
  let locator: string = origin.locator;
  const commands = new Commands(f.principals.transactions, f.policy, {
    pool: f.db.admin,
    encryption: { seal: (...args) => sealFails ? Promise.reject(new Error('intake_seal_failed')) : encryption.seal(...args) },
    resolve: (_context, goal) => Promise.resolve(goal.path.goalId === companyPath.goalId ? [companyArtifact] : [{
      evidence: { scope: gogo, brain: brainId, ref: { ...artifact, evidenceId: goal.path.goalId } },
      origin: { ...origin, locator }, keyId: 's5-gogo-key', bytes, documents: [{ document: local, revision: 1 }],
    }]),
  });
  const signals: string[] = [];
  const client = { connection: { withDeadline: <T>(_deadline: number, work: () => Promise<T>) => work() },
    workflow: { getHandle: () => ({ describe: () => Promise.reject(new Error('workflow not found')) }),
      signalWithStart: (_name: string, options: { workflowId: string }) => {
        signals.push(options.workflowId);
        return Promise.resolve();
      } } } as unknown as Client;
  const environment = fixtureDeployment.environmentId;
  const ingress = new GoalIngress(f.principals.transactions, commands, client, environment, f.policy);
  const create = (path: GoalPath) => f.create('gogoOwner', path, path.goalId + '-create');
  const wakes = (path: GoalPath) => signals.filter(id => id === opaqueWorkflowId(workflowKey(environment, path))).length;
  const readHead = (path: GoalPath) => withConnection(f.db.admin, async sql => (await sql.query(
    'SELECT intake_digest,workflow_terminal_pending,workflow_wake_sequence FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)',
    [scopeKey(gogo), path.goalId])).rows[0]);

  await t.test('Commands intake checks the Company grant before staging and links with the grant', async () => {
    const input = create(companyPath);
    const before = await writeSet(f.db.admin, ['policy_decisions']);
    await assert.rejects(ingress.submit(context, input), /evidence_denied/);
    assert.deepEqual(changedTables(before, await writeSet(f.db.admin, ['policy_decisions'])), []);
    assert.equal(wakes(companyPath), 0);
    await provision(f.db.admin, sql => storeGrant(sql, companyGrant, company));
    assert.equal((await ingress.submit(context, input)).delivery, 'sent');
    assert.equal((await readHead(companyPath))?.intake_digest, null);
    const binding = await f.broker.run(context, { purpose, action: 'read' }, sql => sql.query(
      `SELECT digest,origin FROM v2.goal_evidence_bindings
       WHERE (scope_id,goal_id,artifact_scope_id,brain_id,evidence_id,revision)=($1,$2,$3,$4,$5,$6)`,
      [scopeKey(gogo), companyPath.goalId, scopeKey(organization), brainId, artifact.evidenceId, artifact.revision]));
    assert.deepEqual(binding.rows, [{ digest: artifact.digest, origin }]);
    assert.equal(wakes(companyPath), 1);
  });

  await t.test('pending intake blocks wake until an exact retry finishes', async () => {
    const input = create(retryPath);
    await assert.rejects(ingress.submit(context, input), /intake_seal_failed/);
    await ingress.flush(context, gogo);
    assert.equal(await ingress.wake(context, retryPath), 'pending');
    assert.equal(wakes(retryPath), 0);
    sealFails = false;
    const completed = await ingress.submit(context, input);
    assert.equal(completed.delivery, 'sent');
    assert.deepEqual(await ingress.submit(context, input), completed);
    assert.equal(wakes(retryPath), 1);
  });

  await t.test('manifest drift leaves owner cancellation available and never wakes Temporal', async child => {
    const input = create(cancelPath);
    sealFails = true;
    await assert.rejects(ingress.submit(context, input), /intake_seal_failed/);
    const pending = await readHead(cancelPath);
    assert.equal(typeof pending?.intake_digest, 'string');

    await child.test('v2_provision can lock the visible head but RLS rejects its intake_digest update', async () => {
      await assert.rejects(f.broker.run(context, { purpose: 'command', action: 'read' }, sql => {
        const bound = tenantBinding(sql) ?? assert.fail('missing tenant binding');
        return provision(f.db.admin, async writer => {
          await bindTenantSettings(writer, bound.context, bound.request, bound.head, bound.deployment);
          const key = [scopeKey(gogo), cancelPath.goalId];
          const locked = await writer.query('SELECT goal_id FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2) FOR UPDATE', key);
          assert.equal(locked.rowCount, 1);
          await writer.query('UPDATE v2.goal_heads SET intake_digest=NULL WHERE (scope_id,goal_id)=($1,$2)', key);
        });
      }), { code: '42501', message: /row-level security/ });
      assert.deepEqual(await readHead(cancelPath), pending);
    });

    sealFails = false;
    locator = 's5-intake-changed';
    await assert.rejects(ingress.submit(context, input), /incomplete_goal_intake/);
    await ingress.flush(context, gogo);
    assert.equal(await ingress.wake(context, cancelPath), 'pending');
    const cancelId = 's5-cancel-pending-intake';
    const cancelCommand = { path: cancelPath, commandId: cancelId, eventId: cancelId, correlationId: cancelId,
      expectedRevision: 1, kind: 'goal_control', control: { kind: 'cancel', confirmed: true, reason: artifact } };
    const cancelled = await ingress.submit(context, cancelCommand);
    assert.equal(cancelled.delivery, 'closed');
    assert.deepEqual(await ingress.submit(context, cancelCommand), cancelled);
    assert.partialDeepStrictEqual(await ingress.status(context, cancelPath), { phase: 'cancelled', temporalRunId: null });
    assert.deepEqual(await readHead(cancelPath), { intake_digest: null, workflow_terminal_pending: true, workflow_wake_sequence: '0' });
    assert.equal(await withConnection(f.db.admin, async sql => (await sql.query(
      'SELECT 1 FROM v2.audit WHERE (scope_id,goal_id,command_id,sequence)=($1,$2,$3,$4)',
      [scopeKey(gogo), cancelPath.goalId, cancelCommand.commandId, cancelled.event.sequence])).rowCount), 1);
    await assert.rejects(ingress.submit(context, input), /goal_terminal/);
    await ingress.flush(context, gogo);
    assert.equal(await ingress.wake(context, cancelPath), 'closed');
    assert.equal(wakes(cancelPath), 0);
  });
}

// I-ESC-1: signing, consuming and role narrowing, each proved as an empty write-set across every v2 table.
async function escalationCase(f: Fixture) {
  const { admin } = f.db;
  const keys = [scopeKey(gogo), f.paths.gogo.goalId];
  const control = { purpose: 'command', action: 'read' } as const;
  const tables = await catalogTables(admin);
  const table = (name: string) => tables.find(entry => entry.name === name) ?? assert.fail(name);
  // Snapshot first, then run: the write-set comparison is the primary assertion, the error identifies the guard.
  const refused = async (work: () => Promise<unknown>, message: RegExp) => {
    const before = await writeSet(admin);
    const error = await work().then(() => undefined, (failure: unknown) => failure as Error & { code?: string });
    assert.deepEqual(changedTables(before, await writeSet(admin)), []);
    assert.ok(error, 'expected a refusal matching ' + String(message));
    assert.ok(message.test(error.message) && error.code === '42501', String(error));
  };
  // Commit-free success: the row is written and read back inside the transaction, which is then rolled back.
  const succeeds = async (name: Name, work: (sql: Sql) => Promise<number>) => {
    const before = await writeSet(admin);
    const written = await f.broker.run(f.contexts[name], control, async sql => { throw new Rollback(await work(sql)); })
      .then(() => assert.fail('committed'), (error: unknown) => {
        if (error instanceof Rollback) return error.value;
        throw error;
      });
    assert.deepEqual(changedTables(before, await writeSet(admin)), []);
    return written;
  };
  // T-6a (G4S5-F-04): one valid approval for GoGo's Goal and plan, signed by the Goal Owner, commits; the same business row
  // offered by a signer without the authority is refused by RLS.
  // The approval's inbox command and outbox decision event are written in the same transaction, and SET CONSTRAINTS ALL
  // IMMEDIATE runs the deferred FKs before the read-back, so the row is one that could commit.
  const owner = { scope: gogo, goalId: f.paths.gogo.goalId, caller: principalId('gogoOwner') };
  const command = { command_id: 's5-sign-command', event_id: 's5-sign-command' };
  const inbox = payload(table('inbox'), owner, command).row;
  const event = payload(table('outbox'), owner, { ...command, sequence: 50 }).row;
  const signed = payload(table('approvals'), owner, { command_id: command.command_id, decision_sequence: 50,
    approval_id: 's5-signed', callback_id: 's5-signed-callback' }).row;
  const approvalKey = [scopeKey(gogo), f.paths.gogo.goalId, signed.approval_id];
  assert.equal(await succeeds('gogoOwner', async sql => {
    await insertRow(sql, 'inbox', inbox);
    await insertRow(sql, 'outbox', event);
    await insertRow(sql, 'approvals', signed);
    await sql.query('SET CONSTRAINTS ALL IMMEDIATE');
    return (await sql.query('SELECT 1 FROM v2.approvals WHERE (scope_id,goal_id,approval_id)=($1,$2,$3)', approvalKey)).rowCount ?? 0;
  }), 1);
  for (const name of ['gogoEmployee', 'service', 'developer'] as const) {
    await refused(() => f.broker.run(f.contexts[name], control, sql => insertRow(sql, 'approvals', signed)), /row-level security/);
    const self = payload(table('approvals'), { ...owner, caller: principalId(name) }).row;
    await refused(() => f.broker.run(f.contexts[name], control, sql => insertRow(sql, 'approvals', self)), /row-level security/);
  }
  // T-6b: G-R1, G-R2(a), G-R2(b) and the current-approval rule (3.1), each refusing its own case.
  const head = payload(table('goal_heads'), { scope: gogo, goalId: 's5-open-insert', caller: principalId('service') }).row;
  await refused(() => f.broker.run(f.contexts.service, control, sql => insertRow(sql, 'goal_heads',
    { ...head, goal_id: 's5-open-insert', admission_open: true })), /admission_head_must_start_closed/);
  const open = (name: Name, order?: { lineage: string; sequence: number; token: string }) => f.broker.run(f.contexts[name],
    { ...control, ...(order && { order }) }, sql => sql.query('UPDATE v2.goal_heads SET admission_open=true WHERE (scope_id,goal_id)=($1,$2)', keys));
  await refused(() => open('gogoOwner'), /admission_worker_required/);
  await refused(() => open('service'), /workflow_order_required/);
  const order = { lineage: '00000000-0000-4000-8000-000000000015', sequence: 1, token: sha256('s5-order') };
  const asSuperuser = (statement: string, params: unknown[]) => withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SET LOCAL session_replication_role = replica');
    await sql.query(statement, params);
  }));
  await asSuperuser(`UPDATE v2.goal_heads SET workflow_lineage=$3,workflow_sequence=$4,workflow_token=$5,
    workflow_phase='planning',workflow_approval_requested=true WHERE (scope_id,goal_id)=($1,$2)`, [...keys, order.lineage, order.sequence, order.token]);
  try {
    await refused(() => open('service', order), /current_owner_approval_required/);
  } finally {
    await asSuperuser(`UPDATE v2.goal_heads SET workflow_lineage=NULL,workflow_sequence=0,workflow_token=NULL,workflow_phase=NULL,
      workflow_approval_requested=false WHERE (scope_id,goal_id)=($1,$2)`, keys);
  }
  // G-R3 (G4S5-F-05): an open head keeps its plan and scope epoch. Positive control: the same worker moves a closed head.
  const second = withBody('plan_versions', table('plan_versions').columns, gogo, f.paths.gogo.goalId, principalId('gogoOwner'), {
    ...payload(table('plan_versions'), owner).row, plan_id: 's5-plan-2', revision: 2, digest: sha256('s5-plan-2') });
  await asSuperuser(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
    VALUES ($1,$2,$3,$4,$5,$6,$7)`, [second.scope_id, second.goal_id, second.plan_id, second.revision, second.digest, second.body,
    second.canonical_bytes]);
  const rebind = (name: Name, column: 'plan_id' | 'scope_epoch', value: unknown) => (sql: Sql) => sql.query(
    `UPDATE v2.goal_heads SET ${column}=$3 WHERE (scope_id,goal_id)=($1,$2) RETURNING 1`, [...keys, value]).then(result => result.rowCount ?? 0);
  assert.equal(await succeeds('service', rebind('service', 'plan_id', 's5-plan-2')), 1);
  await asSuperuser(`UPDATE v2.goal_heads SET plan_id='s5-plan_id', admission_open=true WHERE (scope_id,goal_id)=($1,$2)`, keys);
  try {
    await refused(() => f.broker.run(f.contexts.service, control, rebind('service', 'plan_id', 's5-plan-2')), /admission_head_binding_changed/);
    await refused(() => f.broker.run(f.contexts.service, control, rebind('service', 'scope_epoch', epoch + 1)), /admission_head_binding_changed/);
  } finally {
    await asSuperuser(`UPDATE v2.goal_heads SET plan_id=NULL, admission_open=false WHERE (scope_id,goal_id)=($1,$2)`, keys);
  }
  // T-6c: the employee holds the DB privilege `command` (its own-scope outbox row commits) ...
  const task = payload(table('plan_tasks'), { scope: gogo, goalId: f.paths.gogo.goalId, caller: principalId('gogoEmployee') },
    { task_id: 's5-employee-task' }).row;
  assert.equal(await succeeds('gogoEmployee', async sql => {
    await insertRow(sql, 'plan_tasks', task);
    await sql.query('SET CONSTRAINTS ALL IMMEDIATE');
    return (await sql.query('SELECT 1 FROM v2.plan_tasks WHERE (scope_id,goal_id,task_id)=($1,$2,$3)',
      [task.scope_id, task.goal_id, task.task_id])).rowCount ?? 0;
  }), 1);
  // ... but the role policy refuses the Owner control at the real entry point, with nothing written but the deny receipt.
  const before = await writeSet(admin, ['policy_decisions']);
  const signals = f.signals.length;
  const stop = await withReceipts(f, () => f.ingress.submit(f.contexts.gogoEmployee, { kind: 'goal_control', control: { kind: 'stop' },
    path: f.paths.gogo, commandId: 's5-employee-stop', eventId: 's5-employee-stop', correlationId: 's5-employee-stop', expectedRevision: 1 }));
  assert.ok(stop.error instanceof PolicyDenied, String(stop.error));
  assert.deepEqual(stop.rows, [receipt('goal.control.owner', 'deny', 'role_not_allowed', gogo, 'gogoEmployee')]);
  assert.deepEqual(changedTables(before, await writeSet(admin, ['policy_decisions'])), []);
  assert.equal(f.signals.length, signals);
}

// I-GATE-1 at the real PostgreSQL entry points: an allowed call commits exactly one linked allow receipt, a denied call
// commits one deny receipt and nothing else; the internal workflow_block command stays unreachable from public entry points.
async function gateCase(f: Fixture) {
  const { admin } = f.db;
  // T-10 (G4S5-F-06): B's Owner submits a valid Goal of its own, but holds no create grant for it. The gate must refuse it
  // with one deny receipt; a handler that skipped the gate would commit an inbox row with no allow receipt.
  const path = { scope: productB, goalId: 's5-b-ungranted' };
  const before = await writeSet(admin, ['policy_decisions']);
  const signals = f.signals.length;
  const ungranted = await withReceipts(f, () => f.ingress.submit(f.contexts.bOwner, f.create('bOwner', path, 's5-b-ungranted')));
  assert.deepEqual({ unlinked: await unlinkedCommands(admin), changed: changedTables(before, await writeSet(admin, ['policy_decisions'])),
    signals: f.signals.length - signals }, { unlinked: [], changed: [], signals: 0 });
  assert.ok(ungranted.error instanceof PolicyDenied, String(ungranted.error));
  assert.deepEqual(ungranted.rows, [receipt('goal.create', 'deny', 'grant_invalid_or_expired', productB, 'bOwner')]);
  // An employee submitting a Goal owned by someone else is refused by the gate as well, not only by the domain check.
  const foreign = await withReceipts(f, () => f.ingress.submit(f.contexts.bEmployee, f.create('bOwner', path, 's5-b-employee-create')));
  assert.ok(foreign.error instanceof PolicyDenied, String(foreign.error));
  assert.deepEqual(foreign.rows, [receipt('goal.create', 'deny', 'grant_invalid_or_expired', productB, 'bEmployee')]);
  assert.deepEqual(await unlinkedCommands(admin), []);
  const created = await decisions(admin, 'command_id = ANY($1)', [['s5-gogo-create', 's5-b-create']]);
  assert.deepEqual(created, [
    { operation: 'goal.create', outcome: 'allow', code: 'allow', command_id: 's5-b-create', scope_id: scopeKey(productB) },
    { operation: 'goal.create', outcome: 'allow', code: 'allow', command_id: 's5-gogo-create', scope_id: scopeKey(gogo) },
  ]);
  assert.deepEqual(await unlinkedCommands(admin), []);
  // workflow_block is an internal GoalOrder command (SA decision, S4a confirm): no public entry point accepts it.
  const internal = { kind: 'workflow_block', block: { id: '00000000-0000-4000-8000-000000000016', reason: 'GOAL_WORKFLOW_CANCELLED' },
    path: f.paths.gogo, commandId: 's5-block', eventId: 's5-block', correlationId: 's5-block', expectedRevision: 1 };
  const all = await writeSet(admin);
  await assert.rejects(f.commands.execute(f.contexts.service, internal), { name: 'ZodError' });
  await assert.rejects(f.commands.ordered(f.contexts.service, internal, { lineage: internal.block.id, sequence: 1, token: sha256('x') }),
    { name: 'ZodError' });
  await assert.rejects(f.ingress.submit(f.contexts.service, internal), { name: 'ZodError' });
  await assert.rejects(f.broker.run(f.contexts.gogoOwner, { purpose: 'execution', action: 'read' }, sql =>
    f.commands.recordWorkflowBlock(sql, f.contexts.gogoOwner, f.paths.gogo, internal.block as never, 1)), /workflow_worker_required/);
  assert.deepEqual(changedTables(all, await writeSet(admin)), []);
  assert.deepEqual(await unlinkedCommands(admin), []);
}

// G4S5-F-01, SA disposition (fable-g4s5-f01-dispositions.md, owners per design Revision 3.8): every registry operation is
// exactly one GateCase. entry = an executed allow and an executed deny through the named production entry point;
// unwired = no production caller (static guard in test/persistence/s5-gate.test.ts) and a direct-gate deny on PostgreSQL;
// fail_closed = plan.answer, denied even for the granted Goal Owner. The gate subtest RUNS every function; coverage is the
// set of functions that returned with their assertions passed. A direct-gate deny never counts as an entry case.
type Run = (f: Fixture, signal: AbortSignal) => Promise<unknown>;
type GateCase = { readonly class: 'entry'; readonly allow: Run; readonly deny: Run }
  | { readonly class: 'unwired'; readonly owner: string; readonly deny: Run }
  | { readonly class: 'fail_closed'; readonly ref: string; readonly denies: Run };

// A refused call: exactly the expected ordered receipts, nothing else written in any v2 table, no signal sent.
async function denied(f: Fixture, work: () => Promise<unknown>, expected: Receipt[],
  refusal: (error: unknown) => boolean = error => error instanceof PolicyDenied) {
  const before = await writeSet(f.db.admin, ['policy_decisions']);
  const signals = f.signals.length;
  const result = await withReceipts(f, work);
  assert.ok(result.error && refusal(result.error), String(result.error));
  assert.deepEqual(result.rows, expected);
  assert.deepEqual(changedTables(before, await writeSet(f.db.admin, ['policy_decisions'])), []);
  assert.equal(f.signals.length, signals);
  deniedRows.push(result.rows);
}
// The receipts of every refused call in the running case: an entry deny must contain a deny for its own operation.
const deniedRows: Receipt[][] = [];
// An allowed call: exactly the expected ordered receipts, and every committed command is linked to its allow receipt.
async function allowed<T>(f: Fixture, work: () => Promise<T>, expected: Receipt[] | ((value: T) => Promise<Receipt[]> | Receipt[])) {
  const result = await withReceipts(f, work);
  if (result.error instanceof PolicyDenied) throw result.error;
  assert.equal(result.error, undefined, String(result.error));
  const rows = typeof expected === 'function' ? await expected(result.value as T) : expected;
  assert.deepEqual(result.rows, rows);
  assert.deepEqual(await unlinkedCommands(f.db.admin), []);
  return result.value as T;
}

function operatorIngress(f: Fixture, redrives: string[]) {
  const parked = parkedSnapshot(fixtureDeployment.environmentId, f.paths.b);
  const client = { connection: { withDeadline: (_deadline: number, work: () => Promise<void>) => work() },
    workflow: {
      getHandle: () => ({ query: () => Promise.resolve(parked), signal: (name: string) => { redrives.push(name); return Promise.resolve(); } }),
      list: () => (async function* () { /* no parked runs */ })(),
      signalWithStart: (name: string) => { f.signals.push(name); return Promise.resolve(); },
    } } as unknown as Client;
  return new GoalIngress(f.principals.transactions, f.commands, client, fixtureDeployment.environmentId, f.policy);
}
const exportAs = (f: Fixture, consent: boolean, emitted: string[]) => new BrainQueries(f.policy).export(f.contexts.bOwner, 'verify',
  productB, brainId, () => Promise.resolve(consent), document => { emitted.push(document.documentId); return Promise.resolve(); }, documentId);

// Class (b): the owning slice adds the caller (design Revision 3.8 for the three read rows).
export const S5_UNWIRED: Readonly<Record<string, { owner: string; kind: 'tool' | 'repository' | 'task' }>> = {
  'cli.read': { owner: '017 (#18) design Rev 3.8', kind: 'tool' },
  'repository.read': { owner: '018 (#19) design Rev 3.8', kind: 'repository' },
  'model.dispatch': { owner: '016 (#17), design lines 343, 525', kind: 'tool' },
  'handoff.send': { owner: '013 (#14), design line 523', kind: 'task' },
  'handoff.accept': { owner: '013 (#14), design line 523', kind: 'task' },
  'handoff.reassign': { owner: '013 (#14), design line 523', kind: 'task' },
  'handoff.complete': { owner: '013 (#14), design line 523', kind: 'task' },
  'objection.close': { owner: '013 (#14), design line 523', kind: 'task' },
};
// (b) PolicyGate.authorize with no grant on PostgreSQL: exactly one deny receipt, the work never runs, nothing else written.
const unwired = (operation: OperationId): GateCase => ({ class: 'unwired', owner: S5_UNWIRED[operation]!.owner, deny: f => {
  const row = OPERATION_REGISTRY.find(entry => entry.operationId === operation) ?? assert.fail(operation);
  const resource = { scope: gogo, kind: S5_UNWIRED[operation]!.kind, resourceId: `s5-unwired-${operation}` };
  return denied(f, () => f.policy.gate.authorize(f.contexts.service, { version: 1, operation, resource, purpose: row.purposes[0]!,
    correlationId: `s5-unwired-${operation}` }, { kind: 'read' }, () => assert.fail(`${operation} work ran`)),
  [receipt(operation, 'deny', 'grant_invalid_or_expired', gogo, 'service')]);
} });

// ---- The I-GATE-1 Goal world: built lazily inside the gate subtest, so the matrix and the earlier cases see none of it. ----
// GoGo's Owner owns every world Goal and signs on cli (and on gogo_telegram); the GoGo service worker publishes, orders and
// admits on worker. Each case drives its own Goal from create through the stage it needs, so cases never depend on order.
const WORLD_APPROVAL = 's5-world-approve';
const WORLD_TELEGRAM = { botId: '1001', chatId: '-2001', topicId: '301', userId: '401' } as const;
type Stage = 'created' | 'published' | 'approved' | 'admitted';
const STAGES: readonly Stage[] = ['created', 'published', 'approved', 'admitted'];
type DecisionAction = 'approve' | 'reject' | 'answer';
type Execution = Awaited<ReturnType<NonNullable<CommandAuthority['reviewExecution']>>>;
type SpineOptions = { questions?: PlanVersion['planning']['ownerQuestions']; risk?: 'low' | 'high'; execution?: Execution };

type WorldGoal = {
  path: GoalPath; planPath: PlanVersion['path']; plan: PlanVersion; snapshot: Snapshot; order: GoalOrder; execution: Execution;
  project(): Promise<void>; proof(): { lineage: string; sequence: number; token: string }; revision(): Promise<number>;
  approvalGrants: Map<DecisionAction, Extract<Grant, { kind: 'direct' }>>;
};

function buildWorld(f: Fixture) {
  const owner = f.contexts.gogoOwner;
  const service = f.contexts.service;
  const goals = new Map<string, WorldGoal>();
  const watermark = async () => (await f.journal.head()).sequence;
  const grantAuthority = async (grants: Grant[]) => ({ version: 1 as const, now: early, policyVersion: 's5-policy',
    denyWatermark: await watermark(), replayedDenyWatermark: await watermark(), grants, revokedGrantIds: [] });
  const planGoal = (path: GoalPath) => goals.get(path.goalId) ?? assert.fail('not a world Goal: ' + path.goalId);
  const callbackFor = (goal: WorldGoal, context: TenantContext, action: DecisionAction, revision: number, callbackId: string): Callback => ({
    version: 1, callbackId, path: goal.planPath, taskId: null, executionRunId: null, subject: context.principal.subject,
    sessionId: context.sessionId, expiresAt: future, action, planDigest: planDigest(goal.plan), scopeEpoch: epoch, expectedRevision: revision });
  const pendingAction = new Map<string, DecisionAction>();
  const evidence = new Map<string, ReplanEvidence>();
  const replans = new Map<string, { decision: ReplanDecision; grant: Extract<Grant, { kind: 'direct' }>; prior: Approval }>();
  const authority: CommandAuthority = {
    reviewTelegramProduct: gogo,
    resolvePlanDigests: (_context, path) => {
      const review = fixtureReview(path);
      return Promise.resolve({ effectiveConfigDigest: hash, grantSnapshotDigest: hash, budgetPolicyDigest: hash, ...(review && { review }) });
    },
    async resolveDecision(context, callbackId, live) {
      const goal = planGoal(live.plan.path);
      const action = pendingAction.get(callbackId) ?? 'approve';
      const grant = goal.approvalGrants.get(action) ?? assert.fail('no stored decision grant for ' + action);
      return { version: 1, live, expected: callbackFor(goal, context, action, live.revision, callbackId),
        grants: await grantAuthority([grant]), authorization: { capability: grant.capability, grant: refOf(grant) },
        approvalId: callbackId, commandId: callbackId };
    },
    async authorizeReviewDecision(_context, callback, live) {
      const grant = planGoal(live.plan.path).approvalGrants.get(callback.action as DecisionAction) ?? assert.fail('no review grant');
      return { grants: await grantAuthority([grant]), authorization: { capability: grant.capability, grant: refOf(grant) } };
    },
    authorizeAdmission: (_context, _approvalId, live) =>
      Promise.resolve(planGoal(live.plan.path).approvalGrants.get('approve') ?? assert.fail('no approval grant')),
    reviewExecution: path => Promise.resolve(planGoal(path).execution),
    reconcileAdmission: () => Promise.resolve(true),
    verifyReviewTopic: (_context, path, address) => Promise.resolve(goals.has(path.goalId)
      && canonicalDigest(address) === canonicalDigest(WORLD_TELEGRAM)),
    captureReviewInput: (_context, _path, input) => Promise.resolve({ evidenceId: input.responseId, revision: 1, digest: canonicalDigest(input) }),
    bindAnswer: () => Promise.resolve(true),
    readReplanEvidence: (_context, source) => Promise.resolve(evidence.get(source.digest) ?? null),
    validateReplanEvidence: () => Promise.resolve(),
    resolveCheckpoint: (context, checkpointId, live) => {
      const callback: Callback = { version: 1, callbackId: checkpointId, path: live.plan.path, taskId: null, executionRunId: null,
        subject: context.principal.subject, sessionId: context.sessionId, expiresAt: future, action: 'resume',
        planDigest: planDigest(live.plan), scopeEpoch: live.scopeEpoch, expectedRevision: live.revision };
      return Promise.resolve({ state: { version: 1, live, now: early, expected: callback, checkpoint: callback, authorizedEvidence: [],
        allowedArtifacts: [] }, artifactBrainId: brainId, decrypt: encryption.open.bind(encryption) });
    },
    async resolveReplan(_context, decisionId, live) {
      const replan = replans.get(decisionId) ?? assert.fail('no world replan ' + decisionId);
      return { version: 1, live, trustedDecision: replan.decision, provenEquivalent: live.plan.tasks.map(task => task.path.taskId),
        findings: [], priorApproval: replan.prior, grants: await grantAuthority([replan.grant]),
        authorization: { grant: refOf(replan.grant), capability: replan.grant.capability } };
    },
  };
  const commands = new Commands(f.principals.transactions, f.policy, emptyGoalIntake, authority, fixtureBroker(f.db.runtimeAdmin, f.journal, true));
  const client = { connection: { withDeadline: (_deadline: number, work: () => Promise<void>) => work() },
    workflow: { signalWithStart: (name: string) => { f.signals.push(name); return Promise.resolve(); } } } as unknown as Client;
  const ingress = new GoalIngress(f.principals.transactions, commands, client, fixtureDeployment.environmentId, f.policy);
  const reviews = new OwnerReview(f.principals.transactions, ingress, f.policy, authority);

  // A caller-held grant for one operation on one resource, stored by the scope Owner and registered with the grant port.
  async function grant(context: TenantContext, operation: OperationId, resource: Resource, purpose: string, label: string,
    grantor: TenantContext = owner, capabilityId = label) {
    const row = OPERATION_REGISTRY.find(entry => entry.operationId === operation) ?? assert.fail(operation);
    const stored = directGrant(label, grantor, context, { version: 1, capabilityId, action: row.action, purpose, exportAllowed: false,
      resource });
    await provision(f.db.admin, sql => storeGrant(sql, stored, grantor));
    f.gateGrants.set(gateGrantKey(context.principal.subject.principalId, operation, resource, purpose), refOf(stored));
    return stored;
  }
  const resources = (goal: Pick<WorldGoal, 'path' | 'planPath'>) => ({
    goal: goalResource(goal.path),
    plan: { scope: goal.path.scope, kind: 'plan', resourceId: goal.planPath.planId } as const,
    approval: { scope: goal.path.scope, kind: 'approval', goalId: goal.path.goalId, planId: goal.planPath.planId, taskId: null,
      resourceId: goal.planPath.planId } as const,
    usage: { scope: goal.path.scope, kind: 'usage', resourceId: goal.path.goalId } as const,
  });

  // A further synthetic principal, provisioned and bound only when a case needs it.
  const members = new Map<string, Promise<TenantContext>>();
  function member(id: string, scope: Scope, role: Role, privileges: readonly Privilege[], channel: TenantContext['channel'],
    telegram?: TelegramAddress): Promise<TenantContext> {
    const key = `${id}:${channel}`;
    const existing = members.get(key);
    if (existing) return existing;
    const created = (async () => {
      const subject = { actorId: id, principalId: id };
      const context = createTrustedAdapter(() => ({ version: 1, channel, scopeEpoch: epoch, sessionId: `s5-session-${id}-${channel}`,
        boundScope: scope, authenticatedActorId: id, selectedPrincipal: { version: 1, scope, role, subject },
        ...(telegram && { telegram }) }), 'productId' in scope ? scope : undefined)(null);
      await provision(f.db.admin, async sql => {
        await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
          VALUES ($1,$2,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, [scopeKey(scope), id, role, epoch, [...PURPOSES, 'access-control'], privileges]);
        await seedFixtureIdentity(sql, context);
      });
      return resolveFixtureIdentity(f.db.admin, context, f.journal);
    })();
    members.set(key, created);
    return created;
  }
  // GoGo's Owner on gogo_telegram (same principal as on cli), and a second GoGo Owner who owns no world Goal.
  // Both are provisioned on first use, inside the case that needs them, never concurrently with another case's snapshot.
  let telegramIdentity: Promise<TenantContext> | undefined;
  const telegramOwner = () => telegramIdentity ??= (async () => {
    const context = createTrustedAdapter(() => ({ version: 1, channel: 'gogo_telegram', authenticatedActorId: principalId('gogoOwner'),
      selectedPrincipal: owner.principal, boundScope: gogo, scopeEpoch: epoch, sessionId: 's5-session-telegram-owner',
      telegram: WORLD_TELEGRAM }), gogo)(null);
    await provision(f.db.admin, sql => seedFixtureIdentity(sql, context));
    return resolveFixtureIdentity(f.db.admin, context, f.journal);
  })();
  const stranger = () => member('s5-w-other-owner', gogo, 'owner', ALL, 'gogo_telegram', { ...WORLD_TELEGRAM, userId: '402' });

  async function spine(label: string, stage: Stage = 'created', options: SpineOptions = {}): Promise<WorldGoal> {
    const path = { scope: gogo, goalId: `s5-w-${label}` };
    const planPath = { ...path, planId: `${path.goalId}-plan` };
    const base = planAuthority().plan;
    // The task's approved action is bound to a per-Goal tool grant, stored for the dispatcher when an effect case needs it.
    const toolGrant = { grantId: `${path.goalId}-tool`, revision: 1, revokeEpoch: 1 };
    const tasks = base.tasks.map(task => ({ ...task, path: { ...planPath, taskId: task.path.taskId }, risk: options.risk ?? task.risk,
      allowedActions: task.allowedActions.map(action => ({ ...action, grant: toolGrant })) }));
    const requestedBy = service.principal.subject;
    const planning = planningMetadata({ requestedBy, tasks, evidence: base.evidence }, fixtureDeployment.environmentId);
    const plan: PlanVersion = { ...base, path: planPath, revision: 2, scopeEpoch: epoch, requestedBy, approvalCapabilityId: WORLD_APPROVAL,
      tasks, planning: { ...planning, ownerQuestions: options.questions ?? [] } };
    const snapshot: Snapshot = { goal: workflowKey(fixtureDeployment.environmentId, path), reasoningQueue: '', lineage: randomUUID(),
      cursor: { sequence: 0, token: null }, phase: 'intake', wait: null, admission: false, reasoning: false, pausedFrom: null,
      fence: false, pending: null, wake: 0 };
    const order = new GoalOrder(f.principals.transactions, service, gogo, commands);
    const anchor = () => ({ ref: { goal: snapshot.goal, lineage: snapshot.lineage ?? assert.fail('no lineage') }, cursor: snapshot.cursor });
    const goal: WorldGoal = { path, planPath, plan, snapshot, order, approvalGrants: new Map(), execution: options.execution ?? 'eligible',
      async project() {
        for (;;) {
          const pending = await order.poll(anchor());
          if (pending.kind === 'idle') return;
          if (pending.kind !== 'event') assert.fail('world Goal fenced');
          const next = reduce(snapshot, pending.control);
          const committed = await order.commit({ ref: anchor().ref, before: snapshot.cursor, pending, phase: next.phase,
            wait: next.wait, admission: next.admission });
          if (committed.kind !== 'ok') assert.fail('world Goal fenced');
          Object.assign(snapshot, next, { cursor: committed.cursor });
        }
      },
      proof: () => ({ lineage: snapshot.lineage ?? assert.fail('no lineage'), sequence: snapshot.cursor.sequence,
        token: snapshot.cursor.token ?? assert.fail('no token') }),
      revision: () => withConnection(f.db.admin, async sql => Number((await sql.query(
        'SELECT revision FROM v2.goal_heads WHERE (scope_id,goal_id)=($1,$2)', [scopeKey(gogo), path.goalId])).rows[0]?.revision)),
    };
    goals.set(path.goalId, goal);
    const r = resources(goal);
    await grant(owner, 'goal.create', r.goal, 'planning', `${path.goalId}-create`);
    // Both read paths of the Goal Owner: GoalIngress.status (planning) and OwnerReview.status (owner-review).
    await grant(owner, 'goal.read', r.goal, 'owner-review', `${path.goalId}-review-read`);
    await ingress.submit(owner, { kind: 'create_goal', ...fields(path, `${path.goalId}-create`, 0), goal: goalFor(owner, path) });
    await goal.project();
    const upTo = STAGES.indexOf(stage);
    if (upTo >= 1) {
      await grant(service, 'plan.publish', r.plan, 'planning', `${path.goalId}-publish`);
      await seedPlanCritique(f.db.admin, owner, plan);
      await commands.execute(service, { kind: 'publish_plan', ...fields(path, `${path.goalId}-publish`, 1), plan });
      await goal.project();
    }
    if (upTo >= 2) await decide(goal, 'approve');
    if (upTo >= 3) {
      assert.equal(await order.admit(anchor()), 'ok');
      await goal.project();
    }
    return goal;
  }

  // The Goal Owner's decision grant for one action, bound to the plan's approval capability.
  async function decisionGrant(goal: WorldGoal, action: DecisionAction) {
    const existing = goal.approvalGrants.get(action);
    if (existing) return existing;
    const operation = action === 'approve' ? 'plan.decide' : action === 'reject' ? 'plan.decide.reject' : 'plan.decide.answer';
    const stored = await grant(owner, operation, resources(goal).approval, 'owner-review', `${goal.path.goalId}-${action}`, owner, WORLD_APPROVAL);
    goal.approvalGrants.set(action, stored);
    return stored;
  }
  function decisionCommand(goal: WorldGoal, context: TenantContext, action: DecisionAction, revision: number, commandId: string) {
    pendingAction.set(commandId, action);
    return { kind: 'record_decision', ...fields(goal.path, commandId, revision),
      callback: callbackFor(goal, context, action, revision, commandId) } as const;
  }
  async function decide(goal: WorldGoal, action: DecisionAction, context = owner, commandId = `${goal.path.goalId}-${action}`) {
    await decisionGrant(goal, action);
    const event = await ingress.submit(context, decisionCommand(goal, context, action, await goal.revision(), commandId));
    await goal.project();
    return event;
  }
  // The Owner-review grants a card and its responses need: open/respond on the approval, and each decision the card signs.
  async function reviewGrants(goal: WorldGoal, context: TenantContext = owner) {
    const r = resources(goal);
    await grant(context, 'owner_review.open', r.approval, 'owner-review', `${goal.path.goalId}-open-${context.channel}`);
    await grant(context, 'owner_review.respond', r.approval, 'owner-review', `${goal.path.goalId}-respond-${context.channel}`);
    for (const action of ['approve', 'reject', 'answer'] as const) await decisionGrant(goal, action);
  }
  // Recorded replan evidence the trusted resolver returns for its source digest.
  function replanEvidence(goal: WorldGoal, label: string, kind: ReplanEvidence['kind'] = 'failed_verification',
    extra: Partial<Extract<ReplanEvidence, { kind: 'base_movement' }>> = {}): ReplanEvidence {
    const source = { evidenceId: `${goal.path.goalId}-${label}`, revision: 1, digest: sha256(`${goal.path.goalId}-${label}`) };
    const bound = { path: goal.planPath, planDigest: planDigest(goal.plan), source, taskIds: [] as string[] };
    const recorded = (kind === 'base_movement' ? { ...bound, kind, repositoryId: '', from: '', to: '', unrelated: true, ...extra }
      : { ...bound, kind }) as ReplanEvidence;
    evidence.set(source.digest, recorded);
    return recorded;
  }
  // Fixture state: the replan budget is exhausted and an escalated trigger is waiting for the Owner.
  async function escalate(goal: WorldGoal) {
    const trigger = replanEvidence(goal, 'exhausted');
    const sequence = await goal.revision();
    await withConnection(f.db.admin, client => transaction(client, async sql => {
      await sql.query('SET LOCAL session_replication_role = replica');
      await sql.query('INSERT INTO v2.replan_triggers VALUES ($1,$2,$3,$4,$5,true,$6)', [scopeKey(gogo), goal.path.goalId,
        goal.planPath.planId, trigger.source.digest, sequence, trigger]);
    }));
    return trigger;
  }
  // Fixture state: the Goal waits for a handoff answer from one recipient (production writes it at reasoning/activity.ts:178).
  async function handoffWait(goal: WorldGoal, recipient: TenantContext) {
    const ref = { evidenceId: `${goal.path.goalId}-handoff`, revision: 1, digest: sha256(`${goal.path.goalId}-handoff`) };
    const wait = { kind: 'handoff', epoch: 1, digest: canonicalDigest(ref), deadlineMs: Date.parse(future),
      recipientDigest: canonicalDigest(recipient.principal.subject) };
    await f.broker.run(service, { purpose: 'command', action: 'read' }, sql => sql.query(`UPDATE v2.goal_heads
      SET workflow_phase='waiting_input', workflow_wait=$3 WHERE (scope_id,goal_id)=($1,$2)`, [scopeKey(gogo), goal.path.goalId, wait]));
    return ref;
  }
  // One recorded execution run of the Goal's approved task for a dispatcher: binding, execution, lease, reservation, intent.
  const effectsPolicy: EffectsPolicy = { gate: new PolicyGate(f.principals), grant: f.policy.grant };
  async function effectRun(goal: WorldGoal, label: string, dispatcher: TenantContext,
    pre?: { plan: PlanVersion; manifest: ToolManifest; triggerRevision: number }, storeToolGrant = true) {
    const plan = pre?.plan ?? goal.plan;
    const manifest = pre?.manifest ?? tool;
    const task = plan.tasks[0] ?? assert.fail('no task');
    const action = task.allowedActions[0] ?? assert.fail('no action');
    const name = `${goal.path.goalId}-${label}`;
    const run = { ...task.path, executionRunId: `${name}-run` };
    const binding = { ...isolation, leaseId: `${name}-lease`, worktreeId: `${name}-tree` };
    const runKey = [scopeKey(gogo), run.goalId, run.planId, run.taskId, run.executionRunId];
    const toolGrant = directGrant(action.grant.grantId, owner, dispatcher, action.capability);
    const intent: ActionIntent = { version: 1, path: run, logicalActionId: `${name}-action`, fixRoundId: 'fix-1',
      subject: dispatcher.principal.subject, approvedAction: action, planDigest: planDigest(plan), scopeEpoch: epoch,
      expectedRevision: pre?.triggerRevision ?? await goal.revision(), correlationId: `${name}-correlation`, state: 'recorded', remoteObservation: null };
    const attempt = { version: 1 as const, path: run, logicalActionId: intent.logicalActionId, deliveryAttemptId: `${name}-attempt`,
      sequence: 1, recordedAt: early };
    const invocation = { version: 1 as const, invocationId: `${name}-invocation`, scope: gogo, costCenterId: gogo.productId, brainId: null,
      work: { kind: 'execution' as const, run, deliveryAttemptId: attempt.deliveryAttemptId, fixRoundId: intent.fixRoundId },
      issueId: null, agentRole: 'planner', phase: 'plan' as const, traceId: name, correlationId: name, requested: model,
      route: 'local' as const, billingAccountId: 'fixture', reservedAt: early };
    await provision(f.db.admin, async sql => {
      if (storeToolGrant) await storeGrant(sql, toolGrant, owner, true);
      const key = [scopeKey(gogo), manifest.manifestId, manifest.manifestVersion];
      await sql.query('INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING', [...key, canonicalDigest(manifest), manifest]);
      await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true) ON CONFLICT DO NOTHING', key);
      await sql.query('INSERT INTO v2.execution_bindings VALUES ($1,$2,$3,$4,$5,$6,$7)',
        [scopeKey(gogo), binding.queueId, binding.credentialId, binding.repositoryId, binding.worktreeId, binding.leaseId, binding]);
    });
    await f.broker.run(owner, { purpose: 'command', action: 'read' }, async sql => {
      const execution = { version: 1, path: run, agentId: 'agent-1', planDigest: intent.planDigest, scopeEpoch: epoch, leaseEpoch: 2,
        state: 'running', sessionId: dispatcher.sessionId, isolation: binding, invocationId: invocation.invocationId, fixRoundId: intent.fixRoundId,
        requestedModel: model, servedModel: model };
      const lease = { version: 1, path: run, leaseId: binding.leaseId, holder: dispatcher.principal.subject, worktreeId: binding.worktreeId,
        epoch: 2, scopeEpoch: epoch, state: 'held', acquiredAt: early, expiresAt: future };
      await sql.query('INSERT INTO v2.executions VALUES ($1,$2,$3,$4,$5,$6)', [...runKey, execution]);
      await sql.query('INSERT INTO v2.leases VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)',
        [...runKey, lease.worktreeId, lease.leaseId, lease.epoch, lease.scopeEpoch, lease.state, lease.expiresAt, lease]);
      await appendUsage(sql, { version: 1, kind: 'reservation', recordId: invocation.invocationId, recordedAt: early, invocation });
      await sql.query('INSERT INTO v2.action_intents VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
        [...runKey, intent.logicalActionId, invocation.invocationId, intent]);
    });
    // The reasoning turn's window is fixed for the run: every authority check of one dispatch must see the same deadline.
    const turnExpiry = new Date(Date.now() + 300_000);
    const resolveEffect: ResolveEffect = async () => ({ budgetAuthorized: true, currentRisk: 'low',
      currentRepositoryRevision: task.baseRevision,
      ...(pre && { reasoning: { triggerRevision: pre.triggerRevision, prePlan: true, expiresAt: turnExpiry } }),
      grants: await grantAuthority([toolGrant, ...goal.approvalGrants.has('approve') ? [goal.approvalGrants.get('approve')!] : []]) });
    const invoked: string[] = [];
    const effects = new Effects(f.principals.transactions, resolveEffect, authority.resolvePlanDigests, effectsPolicy,
      fixtureDispatchCheck(goal.snapshot));
    const dispatch = (context: TenantContext, observation: 'single_match' | 'response_lost' = 'single_match') =>
      effects.dispatch(context, intent, attempt, args, current => {
        invoked.push(current.deliveryAttemptId);
        return Promise.resolve(observation === 'single_match' ? { kind: 'single_match', receipt: { evidenceId: `${name}-remote`, revision: 1,
          digest: sha256(`${name}-remote`) } } : { kind: 'response_lost' });
      }, { prePlan: Boolean(pre) });
    return { run, intent, attempt, effects, dispatch, invoked, resource: action.capability.resource };
  }
  // A Goal reasoning before any plan: the Owner started reasoning, and the reasoning turn's read-only envelope plan (never
  // published) binds a per-Goal read-only tool, as the reasoning Activity records it before a pre-plan read.
  async function prePlan(label: string) {
    const goal = await spine(label);
    await grant(owner, 'goal.control.owner', goalResource(goal.path), 'execution', `${goal.path.goalId}-start`);
    await ingress.submit(owner, { kind: 'goal_control', control: { kind: 'start_reasoning', question: 'What does the proof show?' },
      ...fields(goal.path, `${goal.path.goalId}-start`, 1) });
    await goal.project();
    const manifestId = `${goal.path.goalId}-reader`;
    const resource = { scope: gogo, kind: 'tool', resourceId: manifestId } as const;
    const manifest: ToolManifest = { ...tool, manifestId, approvalClass: 'read_only', capability: { ...tool.capability, resource } };
    const envelopePath = { ...goal.path, planId: `${goal.path.goalId}-envelope` };
    const base = goal.plan.tasks[0] ?? assert.fail('no task');
    const action = { ...base.allowedActions[0]!, capability: manifest.capability, grant: { grantId: `${goal.path.goalId}-reader-grant`,
      revision: 1, revokeEpoch: 1 }, tool: { manifestId, manifestVersion: manifest.manifestVersion, manifestHash: canonicalDigest(manifest),
      destination: manifest.destination, argumentSchemaVersion: manifest.argumentSchemaVersion } };
    const tasks = [{ ...base, path: { ...envelopePath, taskId: base.path.taskId }, allowedActions: [action] }];
    const envelope: PlanVersion = { ...goal.plan, path: envelopePath, tasks, planning: { ...goal.plan.planning,
      checks: goal.plan.planning.checks } };
    await withConnection(f.db.admin, async sql => {
      await sql.query(`INSERT INTO v2.plan_versions (scope_id,goal_id,plan_id,revision,digest,body,canonical_bytes)
        VALUES ($1,$2,$3,$4,$5,$6,$7)`, [scopeKey(gogo), goal.path.goalId, envelopePath.planId, envelope.revision, planDigest(envelope),
        envelope, planBytes(envelope)]);
      await sql.query('INSERT INTO v2.plan_tasks VALUES ($1,$2,$3,$4)', [scopeKey(gogo), goal.path.goalId, envelopePath.planId, base.path.taskId]);
    });
    return { goal, pre: { plan: envelope, manifest, triggerRevision: await goal.revision() }, resource };
  }
  return { owner, service, commands, ingress, reviews, authority, spine, grant, resources, decisionGrant, decisionCommand, decide,
    reviewGrants, replanEvidence, escalate, handoffWait, member, telegramOwner, stranger, replans,
    effectRun, prePlan };
}
type GateWorld = ReturnType<typeof buildWorld>;
const worlds = new WeakMap<Fixture, GateWorld>();
function world(f: Fixture): Promise<GateWorld> {
  const built = worlds.get(f) ?? buildWorld(f);
  worlds.set(f, built);
  return Promise.resolve(built);
}
const fields = (path: GoalPath, commandId: string, expectedRevision: number) =>
  ({ path, commandId, eventId: commandId, correlationId: commandId, expectedRevision });
const stop = (path: GoalPath, commandId: string, expectedRevision = 1) =>
  ({ kind: 'goal_control', control: { kind: 'stop' }, ...fields(path, commandId, expectedRevision) });
const owned = (operation: string, outcome: 'allow' | 'deny', code: string, commandId: string | null = null) =>
  receipt(operation, outcome, code, gogo, 'gogoOwner', commandId);
const served = (operation: string, outcome: 'allow' | 'deny', code: string, commandId: string | null = null,
  attemptId: string | null = null) => receipt(operation, outcome, code, gogo, 'service', commandId, attemptId);
const byEmployee = (operation: string, code: string) => receipt(operation, 'deny', code, gogo, 'gogoEmployee');
// The command ID a call committed (OwnerReview mints random review and command IDs): read from the inbox, never assumed.
async function lastCommand(f: Fixture, path: GoalPath) {
  return String((await withConnection(f.db.admin, sql => sql.query(`SELECT i.command_id FROM v2.inbox i JOIN v2.outbox o
    USING (scope_id,goal_id,command_id) WHERE (i.scope_id,i.goal_id)=($1,$2) ORDER BY o.sequence DESC LIMIT 1`,
  [scopeKey(path.scope), path.goalId]))).rows[0]?.command_id);
}
// The telegram transport is a port: the stub hands telegramReview a verified context, the Goal and the update.
function telegram(context: TenantContext, path: GoalPath, input: unknown) {
  return { verify: () => Promise.resolve({ context, path, input }), send: () => Promise.resolve() };
}

// Telegram rows: the allow case drives the command through telegramReview for the Goal Owner; the deny case sends the same
// command as a second GoGo Owner who holds the telegram grant but owns no world Goal (signing rows: goal_owner_required;
// read and open rows: the SQL recheck of the Goal Owner).
type TelegramCommand = Extract<OperationId, `telegram.command.${string}`>;
type TelegramFixture = { goal: WorldGoal; input: unknown; expected: (f: Fixture, goal: WorldGoal) => Promise<Receipt[]> };
const telegramCase = (operation: TelegramCommand, signing: boolean,
  prepare: (w: GateWorld, tg: TenantContext) => Promise<TelegramFixture>): GateCase => ({ class: 'entry',
  allow: async f => {
    const w = await world(f);
    const tg = await w.telegramOwner();
    const { goal, input, expected } = await prepare(w, tg);
    await w.grant(w.owner, operation, goalResource(goal.path), 'owner-review', `${goal.path.goalId}-tg`);
    await allowed(f, () => telegramReview(w.reviews, telegram(tg, goal.path, input), null), async () => [
      owned(operation, 'allow', 'allow'), ...await expected(f, goal)]);
  },
  deny: async f => {
    const w = await world(f);
    const other = await w.stranger();
    const label = operation.slice('telegram.command.'.length);
    const goal = await w.spine(`tg-${label}-stranger`);
    await w.grant(other, operation, goalResource(goal.path), 'owner-review', `${goal.path.goalId}-tg-stranger`);
    const callback = `${randomUUID()}.${'A'.repeat(22)}`;
    const input = { 'goal-status': { command: '/goal-status' }, 'goal-review': { command: '/goal-review' },
      'goal-review-node': { command: '/goal-review-node', taskId: 'task-1' },
      'goal-repair': { command: '/goal-repair', triggerDigest: sha256('s5-trigger'), planDigest: sha256('s5-plan') },
      'goal-end': { command: '/goal-end', triggerDigest: sha256('s5-trigger'), planDigest: sha256('s5-plan') },
      'goal-approve': { command: '/goal-approve', callbackData: callback, response: { kind: 'approve' } },
      'goal-reject': { command: '/goal-reject', callbackData: callback, response: { kind: 'reject' } },
      'goal-request-changes': { command: '/goal-request-changes', callbackData: callback, response: { kind: 'request_changes', text: 'change' } },
      'goal-question': { command: '/goal-question', callbackData: callback, response: { kind: 'question', text: 'why' } },
      'goal-answer': { command: '/goal-answer', callbackData: callback, response: { kind: 'answer_text', text: 'yes' } },
      'goal-run': { command: '/goal-run', callbackData: callback, response: { kind: 'run' } } }[label];
    await denied(f, () => telegramReview(w.reviews, telegram(other, goal.path, input), null),
      [receiptOf(operation, 'deny', signing ? 'goal_owner_required' : 'policy_sql_recheck_denied', gogo, 's5-w-other-owner')]);
  } });
// The receipts of an Owner-review card opened through OwnerReview.open: status, the open command, status again.
const openReceipts = async (f: Fixture, goal: WorldGoal) => [owned('goal.read', 'allow', 'allow'),
  owned('owner_review.open', 'allow', 'allow', await lastCommand(f, goal.path)), owned('goal.read', 'allow', 'allow')];
const respondReceipts = async (f: Fixture, goal: WorldGoal) => [owned('owner_review.respond', 'allow', 'allow', await lastCommand(f, goal.path))];
// A published (or approved) Goal with an open card for the Telegram Owner, answered with one button.
async function cardResponse(w: GateWorld, tg: TenantContext, label: string, stage: Stage, kind: string,
  response: Record<string, unknown>, options: SpineOptions = {}) {
  const goal = await w.spine(label, stage, options);
  await w.reviewGrants(goal);
  const card = await w.reviews.open(tg, goal.path);
  const button = card.buttons.find(entry => entry.kind === kind && (!('optionId' in response) || entry.optionId === response.optionId))
    ?? assert.fail(`no ${kind} button on ${label}: ${JSON.stringify(card.buttons.map(entry => entry.kind))}`);
  return { goal, input: { command: `/goal-${kind === 'answer' || kind === 'answer_text' ? 'answer' : kind.replace('_', '-')}`,
    callbackData: button.callbackData, response }, expected: respondReceipts };
}
const QUESTION = { questionId: 's5-question', wording: 'Which option?', options: [{ optionId: 'keep', wording: 'Keep it.' },
  { optionId: 'change', wording: 'Change it.' }] };
const answerControl = (ref: { evidenceId: string; revision: number; digest: string }, label: string) => ({ kind: 'answer', wait: ref, epoch: 1,
  answer: { evidenceId: `${label}-answer`, revision: 1, digest: sha256(`${label}-answer`) } });
const usageRecord = (path: GoalPath, recordId: string) => ({ kind: 'reservation', version: 1, recordId, recordedAt: early,
  invocation: { version: 1, invocationId: recordId, scope: path.scope, costCenterId: gogo.productId, brainId: null,
    work: { kind: 'planning', goalId: path.goalId, planningWorkId: recordId }, issueId: null, agentRole: 'supervisor', phase: 'plan',
    traceId: recordId, correlationId: recordId, requested: { provider: 'codex', model: 'astra-fixture', family: 'gpt' }, route: 'codex_cli',
    billingAccountId: 'fixture', reservedAt: early } });
const checkpoint = (path: GoalPath, commandId: string, revision: number) => ({ kind: 'checkpoint', checkpointId: commandId,
  graphVersion: 'graph-1', inputDigest: sha256(commandId), servedIdentity: { provider: 'codex', model: 'astra-fixture', family: 'gpt' },
  output: { version: 1, outcome: 'abstain', evidence: [] }, ...fields(path, commandId, revision) });
const notice = (path: GoalPath, commandId: string) => ({ kind: 'reasoning_notice', sequence: 1, attempt: `${commandId}-attempt`,
  provider: 'codex', code: 's5_notice', ...fields(path, commandId, 1) });
// Admin cases run in Product B with two principals provisioned for them (their memberships carry access-control).
const adminPair = async (w: GateWorld) => ({ owner: await w.member('s5-w-b-owner', productB, 'owner', ALL, 'cli'),
  employee: await w.member('s5-w-b-employee', productB, 'employee', ['read', 'goal_read', 'command'], 'cli') });
const brainGrant = (label: string, grantor: TenantContext, grantee: TenantContext, delegationAllowed = false) =>
  ({ ...directGrant(label, grantor, grantee, { version: 1, capabilityId: label, action: 'read', purpose: 'verify', exportAllowed: false,
    resource: { scope: productB, kind: 'brain', resourceId: brainId } }), delegationAllowed });
// G4S5-F-12: a policy-mutation receipt is keyed to a digest of the request, computed here from the input of the call
// (src/persistence/policy.ts commandBinding; grant.revoke has its own formula in PolicyAdmin.revoke).
const mutationId = (context: TenantContext, operation: OperationId, resource: Resource, correlationId: string, target: unknown) =>
  canonicalDigest({ scope: resource.scope, requester: context.principal.subject, operation, correlationId, target });
const revocationId = (context: TenantContext, grant: GrantRef, resource: Resource, correlationId: string) =>
  canonicalDigest({ scope: resource.scope, grant, requester: context.principal.subject, correlationId });
// An allowed PolicyAdmin call: exactly one allow receipt under the expected digest, naming the expected grant, and the row
// the mutation wrote is there (`written` counts it). A mutation that committed without that receipt fails here.
async function mutated(f: Fixture, work: () => Promise<unknown>, operation: OperationId, principal: string, commandId: string,
  grant: GrantRef | undefined, written: string, parameters: unknown[]) {
  const count = async () => Number((await withConnection(f.db.admin, sql => sql.query(written, parameters))).rows[0]?.n);
  assert.equal(await count(), 0, 'the mutation row exists before the call');
  await allowed(f, work, [byB(operation, 'allow', 'allow', principal, commandId)]);
  assert.equal(await count(), 1, `${operation} wrote no row`);
  const { rows } = await withConnection(f.db.admin, sql => sql.query(`SELECT operation,binding_kind,grant_id,grant_revision::int AS revision,
    grant_epoch::int AS epoch FROM v2.policy_decisions WHERE scope_id=$1 AND command_id=$2`, [scopeKey(productB), commandId]));
  assert.deepEqual(rows, [{ operation, binding_kind: 'policy_mutation', grant_id: grant?.grantId ?? null, revision: grant?.revision ?? null,
    epoch: grant?.revokeEpoch ?? null }]);
}
const GRANT_ROW = 'SELECT count(*)::int AS n FROM v2.grants WHERE (scope_id,grant_id,revision,revoke_epoch) = ($1,$2,$3,$4)';
const grantRow = (grant: Grant) => [scopeKey(productB), grant.grantId, grant.revision, grant.revokeEpoch];
const byB = (operation: string, outcome: 'allow' | 'deny', code: string, principal: string, commandId: string | null = null) =>
  receiptOf(operation, outcome, code, productB, principal, commandId);
// A neutral replan over an approved plan: unrelated base movement recorded by the worker, then applied by the worker.
async function neutralReplan(f: Fixture, w: GateWorld, label: string) {
  const goal = await w.spine(label, 'approved');
  const r = w.resources(goal);
  const task = goal.plan.tasks[0] ?? assert.fail('no task');
  await w.grant(w.service, 'replan.record_evidence', r.plan, 'planning', `${goal.path.goalId}-record`);
  const moved = w.replanEvidence(goal, 'base', 'base_movement', { repositoryId: task.repositoryId, from: task.baseRevision,
    to: 's5-new-base', unrelated: true, taskIds: [task.path.taskId] });
  await w.commands.execute(w.service, { kind: 'record_replan_evidence', source: moved.source,
    ...fields(goal.path, `${goal.path.goalId}-record`, await goal.revision()) });
  await goal.project();
  const revision = await goal.revision();
  const prior = ApprovalSchema.parse((await withConnection(f.db.admin, sql => sql.query(`SELECT body FROM v2.approvals
    WHERE (scope_id,goal_id)=($1,$2)`, [scopeKey(gogo), goal.path.goalId]))).rows[0]?.body);
  const decision: ReplanDecision = { version: 1, impact: 'neutral', reason: 'outside_paths_and_contracts', refreshedRevision: 's5-new-base',
    decisionId: `${goal.path.goalId}-apply`, expectedRevision: revision, path: goal.planPath, beforeDigest: planDigest(goal.plan),
    scopeEpoch: epoch, affectedTaskIds: [task.path.taskId], previousApprovalId: prior.approvalId, evidence: [moved.source], findingIds: [] };
  const grant = await w.grant(w.service, 'replan.apply', r.plan, 'planning', `${goal.path.goalId}-apply-grant`);
  w.replans.set(decision.decisionId, { decision, grant, prior });
  return { goal, command: { kind: 'apply_replan', decision, replacement: null, ...fields(goal.path, decision.decisionId, revision) } };
}

// plan.decide / .reject / .answer: record_decision through GoalIngress.submit by the Goal Owner on cli; the employee is refused.
const decideCase = (action: DecisionAction): GateCase => {
  const operation = action === 'approve' ? 'plan.decide' : `plan.decide.${action}`;
  return { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine(`decide-${action}`, 'published');
      await w.decisionGrant(goal, action);
      await allowed(f, () => w.ingress.submit(w.owner, w.decisionCommand(goal, w.owner, action, 2, `s5-w-decide-${action}`)),
        [owned(operation, 'allow', 'allow', `s5-w-decide-${action}`)]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine(`decide-${action}-employee`, 'published');
      await w.decisionGrant(goal, action);
      await denied(f, () => w.ingress.submit(f.contexts.gogoEmployee, w.decisionCommand(goal, f.contexts.gogoEmployee, action, 2,
        `s5-w-decide-${action}-employee`)), [byEmployee(operation, 'role_not_allowed')]);
    } };
};
// /goal-repair and /goal-end resolve an exhausted replan budget through OwnerReview.resolveExhaustion.
const resolveCase = (verb: 'repair' | 'end') => telegramCase(`telegram.command.goal-${verb}`, true, async w => {
  const goal = await w.spine(`tg-${verb}`, 'published');
  const trigger = await w.escalate(goal);
  await w.grant(w.owner, 'replan.resolve_exhaustion', w.resources(goal).plan, 'owner-review', `${goal.path.goalId}-resolve`);
  return { goal, input: { command: `/goal-${verb}`, triggerDigest: trigger.source.digest, planDigest: planDigest(goal.plan) },
    expected: async (f, target) => [owned('goal.read', 'allow', 'allow'),
      owned('replan.resolve_exhaustion', 'allow', 'allow', await lastCommand(f, target.path))] };
});

export const GATE_CASES: Readonly<Record<OperationId, GateCase>> = {
  'goal.create': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const path = { scope: gogo, goalId: 's5-w-create' };
      await w.grant(w.owner, 'goal.create', goalResource(path), 'planning', 's5-w-create-grant');
      await allowed(f, () => w.ingress.submit(w.owner, { kind: 'create_goal', ...fields(path, 's5-w-create', 0), goal: goalFor(w.owner, path) }),
        [owned('goal.create', 'allow', 'allow', 's5-w-create')]);
    },
    deny: async f => {
      const w = await world(f);
      const path = { scope: gogo, goalId: 's5-w-create-ungranted' };
      await denied(f, () => w.ingress.submit(w.owner, { kind: 'create_goal', ...fields(path, 's5-w-create-ungranted', 0),
        goal: goalFor(w.owner, path) }), [owned('goal.create', 'deny', 'grant_invalid_or_expired')]);
    } },
  'goal.read': { class: 'entry',
    allow: f => allowed(f, () => f.ingress.status(f.contexts.bOwner, f.paths.b), [receipt('goal.read', 'allow', 'allow', productB, 'bOwner')]),
    deny: f => denied(f, () => f.ingress.status(f.contexts.bOwner, f.paths.gogo),
      [receipt('goal.read', 'deny', 'cross_scope_resource', productB, 'bOwner')]) },
  'goal.redrive': { class: 'entry',
    allow: async f => {
      const redrives: string[] = [];
      await allowed(f, () => operatorIngress(f, redrives).redrive(f.contexts.bOwner, f.paths.b, parkedIncident),
        [receipt('goal.redrive', 'allow', 'allow', productB, 'bOwner')]);
      assert.deepEqual(redrives, [REDRIVE_SIGNAL]);
    },
    deny: async f => {
      const redrives: string[] = [];
      await denied(f, () => operatorIngress(f, redrives).redrive(f.contexts.bEmployee, f.paths.b, parkedIncident),
        [receipt('goal.redrive', 'deny', 'channel_not_allowed', productB, 'bEmployee')]);
      assert.deepEqual(redrives, []);
    } },
  'goal.control.owner': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('owner-stop');
      await w.grant(w.owner, 'goal.control.owner', goalResource(goal.path), 'execution', 's5-w-owner-stop-grant');
      await allowed(f, () => w.ingress.submit(w.owner, stop(goal.path, 's5-w-owner-stop')),
        [owned('goal.control.owner', 'allow', 'allow', 's5-w-owner-stop')]);
    },
    deny: f => denied(f, () => f.ingress.submit(f.contexts.gogoEmployee, stop(f.paths.gogo, 's5-gate-employee-stop')),
      [byEmployee('goal.control.owner', 'role_not_allowed')]) },
  'goal.control.worker': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('worker-stall');
      await w.grant(w.service, 'goal.control.worker', goalResource(goal.path), 'execution', 's5-w-worker-stall-grant');
      await allowed(f, () => w.commands.ordered(w.service, { kind: 'goal_control', control: { kind: 'stall' },
        ...fields(goal.path, 's5-w-worker-stall', 1) }, goal.proof()), [served('goal.control.worker', 'allow', 'allow', 's5-w-worker-stall')]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('worker-unordered');
      await w.grant(w.service, 'goal.control.worker', goalResource(goal.path), 'execution', 's5-w-worker-unordered-grant');
      await denied(f, () => w.commands.execute(w.service, { kind: 'goal_control', control: { kind: 'stall' },
        ...fields(goal.path, 's5-w-worker-unordered', 1) }), [served('goal.control.worker', 'deny', 'workflow_order_required')]);
    } },
  'goal.control.handoff_answer': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('handoff');
      const ref = await w.handoffWait(goal, f.contexts.gogoEmployee);
      await allowed(f, () => w.ingress.submit(f.contexts.gogoEmployee, { kind: 'goal_control', control: answerControl(ref, 's5-w-handoff'),
        ...fields(goal.path, 's5-w-handoff', 1) }), [receipt('goal.control.handoff_answer', 'allow', 'allow', gogo, 'gogoEmployee', 's5-w-handoff')]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('handoff-other');
      const ref = await w.handoffWait(goal, f.contexts.gogoEmployee);
      await denied(f, () => w.ingress.submit(w.owner, { kind: 'goal_control', control: answerControl(ref, 's5-w-handoff-other'),
        ...fields(goal.path, 's5-w-handoff-other', 1) }), [owned('goal.control.handoff_answer', 'deny', 'stale_handoff_recipient')]);
    } },
  'plan.publish': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('publish');
      await w.grant(w.service, 'plan.publish', w.resources(goal).plan, 'planning', 's5-w-publish-grant');
      await seedPlanCritique(f.db.admin, w.owner, goal.plan);
      await allowed(f, () => w.commands.execute(w.service, { kind: 'publish_plan', ...fields(goal.path, 's5-w-publish', 1), plan: goal.plan }),
        [served('plan.publish', 'allow', 'allow', 's5-w-publish')]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('publish-human');
      await seedPlanCritique(f.db.admin, w.owner, goal.plan);
      await denied(f, () => w.commands.execute(w.owner, { kind: 'publish_plan', ...fields(goal.path, 's5-w-publish-human', 1),
        plan: goal.plan }), [owned('plan.publish', 'deny', 'channel_not_allowed')]);
    } },
  'plan.decide': decideCase('approve'),
  'plan.decide.reject': decideCase('reject'),
  'plan.decide.answer': decideCase('answer'),
  'plan.admit': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('admit', 'approved');
      await allowed(f, () => w.commands.ordered(w.service, { kind: 'admit_plan', ...fields(goal.path, 's5-w-admit', 3),
        approvalId: `${goal.path.goalId}-approve` }, goal.proof()), [served('plan.admit', 'allow', 'allow', 's5-w-admit')]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('admit-unapproved', 'published');
      await denied(f, () => w.commands.ordered(w.service, { kind: 'admit_plan', ...fields(goal.path, 's5-w-admit-unapproved', 2),
        approvalId: 's5-w-no-approval' }, goal.proof()), [served('plan.admit', 'deny', 'current_owner_approval_required')]);
    } },
  'owner_review.open': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('open', 'published');
      await w.reviewGrants(goal);
      await allowed(f, () => w.reviews.open(w.owner, goal.path), () => openReceipts(f, goal));
    },
    // SA addendum (fable-g4s5-f01-dispositions.md): OwnerReview.open reads status() first, so the cell is two keyed denials.
    deny: async f => {
      const w = await world(f);
      // 1. Wrapper: the Goal Owner holds goal.read but not the open grant -> status allowed, owner_review.open refused.
      const withheld = await w.spine('open-withheld', 'published');
      await denied(f, () => w.reviews.open(w.owner, withheld.path), [owned('goal.read', 'allow', 'allow'),
        owned('owner_review.open', 'deny', 'grant_invalid_or_expired')]);
      // 2. Direct entry (GoalIngress.submit, as R-ROLE-1): the employee is refused by role.
      const goal = await w.spine('open-employee', 'published');
      await w.reviewGrants(goal, f.contexts.gogoEmployee);
      await denied(f, () => w.ingress.submit(f.contexts.gogoEmployee, { kind: 'open_owner_review', reviewId: randomUUID(), taskId: null,
        ...fields(goal.path, 's5-w-open-employee', 2) }), [byEmployee('owner_review.open', 'role_not_allowed')]);
      // Outer layer (labelled; not the cell): through the wrapper the employee is refused on goal.read before the operation.
      await denied(f, () => w.reviews.open(f.contexts.gogoEmployee, goal.path), [byEmployee('goal.read', 'grant_invalid_or_expired')]);
    } },
  'owner_review.respond': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('respond', 'published');
      await w.reviewGrants(goal);
      const card = await w.reviews.open(w.owner, goal.path);
      await allowed(f, () => w.reviews.respond(w.owner, goal.path, card.reviewId, { kind: 'approve' },
        { kind: 'cli', digest: card.confirmationDigest, task: false }), () => respondReceipts(f, goal));
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('respond-employee', 'published');
      await w.reviewGrants(goal);
      await w.reviewGrants(goal, f.contexts.gogoEmployee);
      const card = await w.reviews.open(w.owner, goal.path);
      await denied(f, () => w.reviews.respond(f.contexts.gogoEmployee, goal.path, card.reviewId, { kind: 'approve' },
        { kind: 'cli', digest: card.confirmationDigest, task: false }), [byEmployee('owner_review.respond', 'role_not_allowed')]);
    } },
  'plan.answer': { class: 'fail_closed', ref: 'G4S4A-F-04 (review-g4-s4a-confirm.out:3323), commands.ts:631, test/persistence/s4a-ingress.test.ts:534',
    denies: async f => {
      const w = await world(f);
      const goal = await w.spine('plan-answer', 'published');
      await w.grant(w.owner, 'plan.answer', w.resources(goal).plan, 'owner-review', 's5-w-plan-answer-grant');
      const answer = (commandId: string) => ({ kind: 'answer_plan_question', reviewId: randomUUID(), planDigest: planDigest(goal.plan),
        answer: { evidenceId: `${commandId}-ref`, revision: 1, digest: sha256(commandId) }, ...fields(goal.path, commandId, 2) });
      // The Goal Owner holds a live answer grant and is still refused: if this ever allows, plan.answer moves to class (a).
      await denied(f, () => w.commands.execute(w.owner, answer('s5-w-plan-answer-owner')),
        [owned('plan.answer', 'deny', 'policy_sql_recheck_denied')]);
      await denied(f, () => w.commands.execute(w.service, answer('s5-w-plan-answer-worker')),
        [served('plan.answer', 'deny', 'channel_not_allowed')]);
    } },
  'replan.resolve_exhaustion': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('exhausted', 'published');
      const trigger = await w.escalate(goal);
      await w.grant(w.owner, 'replan.resolve_exhaustion', w.resources(goal).plan, 'owner-review', 's5-w-exhausted-grant');
      await allowed(f, () => w.reviews.resolveExhaustion(w.owner, goal.path, trigger.source.digest, planDigest(goal.plan), 'repair'),
        async () => [owned('goal.read', 'allow', 'allow'), owned('replan.resolve_exhaustion', 'allow', 'allow', await lastCommand(f, goal.path))]);
    },
    // SA addendum: resolveExhaustion reads status() first, as owner_review.open does; two keyed denials.
    deny: async f => {
      const w = await world(f);
      // 1. Wrapper: the Goal Owner holds goal.read but not the resolve grant.
      const withheld = await w.spine('exhausted-withheld', 'published');
      const held = await w.escalate(withheld);
      await denied(f, () => w.reviews.resolveExhaustion(w.owner, withheld.path, held.source.digest, planDigest(withheld.plan), 'repair'),
        [owned('goal.read', 'allow', 'allow'), owned('replan.resolve_exhaustion', 'deny', 'grant_invalid_or_expired')]);
      // 2. Direct entry (GoalIngress.submit, as R-ROLE-1): the employee is refused by role.
      const goal = await w.spine('exhausted-employee', 'published');
      const trigger = await w.escalate(goal);
      await w.grant(f.contexts.gogoEmployee, 'replan.resolve_exhaustion', w.resources(goal).plan, 'owner-review', 's5-w-exhausted-employee');
      await denied(f, () => w.ingress.submit(f.contexts.gogoEmployee, { kind: 'resolve_replan_exhaustion', triggerDigest: trigger.source.digest,
        planDigest: planDigest(goal.plan), decision: 'repair', ...fields(goal.path, 's5-w-exhausted-employee', 2) }),
      [byEmployee('replan.resolve_exhaustion', 'role_not_allowed')]);
      // Outer layer (labelled; not the cell): through the wrapper the employee is refused on goal.read before the operation.
      await denied(f, () => w.reviews.resolveExhaustion(f.contexts.gogoEmployee, goal.path, trigger.source.digest, planDigest(goal.plan),
        'repair'), [byEmployee('goal.read', 'grant_invalid_or_expired')]);
    } },
  'replan.apply': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const { command } = await neutralReplan(f, w, 'apply');
      await allowed(f, () => w.commands.execute(w.service, command), [served('replan.apply', 'allow', 'allow', command.commandId)]);
    },
    deny: async f => {
      const w = await world(f);
      const { command } = await neutralReplan(f, w, 'apply-human');
      await denied(f, () => w.commands.execute(w.owner, command), [owned('replan.apply', 'deny', 'channel_not_allowed')]);
    } },
  'replan.record_evidence': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('evidence', 'published');
      await w.grant(w.service, 'replan.record_evidence', w.resources(goal).plan, 'planning', 's5-w-evidence-grant');
      const source = w.replanEvidence(goal, 'verification').source;
      await allowed(f, () => w.commands.execute(w.service, { kind: 'record_replan_evidence', source, ...fields(goal.path, 's5-w-evidence', 2) }),
        [served('replan.record_evidence', 'allow', 'allow', 's5-w-evidence')]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('evidence-human', 'published');
      const source = w.replanEvidence(goal, 'verification').source;
      await denied(f, () => w.commands.execute(w.owner, { kind: 'record_replan_evidence', source, ...fields(goal.path, 's5-w-evidence-human', 2) }),
        [owned('replan.record_evidence', 'deny', 'channel_not_allowed')]);
    } },
  'replan.record_owner_evidence': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('owner-evidence', 'published');
      await w.grant(w.owner, 'replan.record_owner_evidence', w.resources(goal).plan, 'planning', 's5-w-owner-evidence-grant');
      const source = w.replanEvidence(goal, 'constraint', 'owner_constraint').source;
      await allowed(f, () => w.commands.execute(w.owner, { kind: 'record_replan_evidence', source, ...fields(goal.path, 's5-w-owner-evidence', 2) }),
        [owned('replan.record_owner_evidence', 'allow', 'allow', 's5-w-owner-evidence')]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('owner-evidence-employee', 'published');
      const source = w.replanEvidence(goal, 'constraint', 'owner_constraint').source;
      await denied(f, () => w.commands.execute(f.contexts.gogoEmployee, { kind: 'record_replan_evidence', source,
        ...fields(goal.path, 's5-w-owner-evidence-employee', 2) }), [byEmployee('replan.record_owner_evidence', 'role_not_allowed')]);
    } },
  'reasoning.checkpoint': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('checkpoint', 'published');
      await w.grant(w.service, 'reasoning.checkpoint', goalResource(goal.path), 'reason', 's5-w-checkpoint-grant');
      await allowed(f, () => w.commands.execute(w.service, checkpoint(goal.path, 's5-w-checkpoint', 2)),
        [served('reasoning.checkpoint', 'allow', 'allow', 's5-w-checkpoint')]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('checkpoint-human', 'published');
      await denied(f, () => w.commands.execute(w.owner, checkpoint(goal.path, 's5-w-checkpoint-human', 2)),
        [owned('reasoning.checkpoint', 'deny', 'channel_not_allowed')]);
    } },
  'reasoning.notice': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('notice');
      await w.grant(w.service, 'reasoning.notice', goalResource(goal.path), 'reason', 's5-w-notice-grant');
      await allowed(f, () => w.commands.execute(w.service, notice(goal.path, 's5-w-notice')), [served('reasoning.notice', 'allow', 'allow', 's5-w-notice')]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('notice-human');
      await denied(f, () => w.commands.execute(w.owner, notice(goal.path, 's5-w-notice-human')), [owned('reasoning.notice', 'deny', 'channel_not_allowed')]);
    } },
  'usage.append': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('usage');
      await w.grant(w.service, 'usage.append', w.resources(goal).usage, 'metering', 's5-w-usage-grant');
      await allowed(f, () => w.commands.execute(w.service, { kind: 'append_usage', record: usageRecord(goal.path, 's5-w-usage'),
        ...fields(goal.path, 's5-w-usage', 1) }), [served('usage.append', 'allow', 'allow', 's5-w-usage')]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('usage-human');
      await denied(f, () => w.commands.execute(w.owner, { kind: 'append_usage', record: usageRecord(goal.path, 's5-w-usage-human'),
        ...fields(goal.path, 's5-w-usage-human', 1) }), [owned('usage.append', 'deny', 'channel_not_allowed')]);
    } },
  'effect.dispatch': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('dispatch', 'admitted');
      const run = await w.effectRun(goal, 'dispatch', f.contexts.developer);
      await w.grant(f.contexts.developer, 'effect.dispatch', run.resource, 'verify', 's5-w-dispatch-grant');
      assert.equal(await allowed(f, () => run.dispatch(f.contexts.developer),
        [receipt('effect.dispatch', 'allow', 'allow', gogo, 'developer', null, run.attempt.deliveryAttemptId)]), 'confirmed');
      assert.deepEqual(run.invoked, [run.attempt.deliveryAttemptId]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('dispatch-unadmitted', 'approved');
      const run = await w.effectRun(goal, 'dispatch', f.contexts.developer);
      await w.grant(f.contexts.developer, 'effect.dispatch', run.resource, 'verify', 's5-w-dispatch-unadmitted-grant');
      await denied(f, () => run.dispatch(f.contexts.developer), [receipt('effect.dispatch', 'deny', 'current_owner_approval_required', gogo,
        'developer')]);
      assert.deepEqual(run.invoked, []);
    } },
  'effect.preplan_read': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const { goal, pre, resource } = await w.prePlan('preplan');
      const run = await w.effectRun(goal, 'preplan', f.contexts.developer, pre);
      await w.grant(f.contexts.developer, 'effect.preplan_read', resource, 'verify', 's5-w-preplan-grant');
      assert.equal(await allowed(f, () => run.dispatch(f.contexts.developer),
        [receipt('effect.preplan_read', 'allow', 'allow', gogo, 'developer', null, run.attempt.deliveryAttemptId)]), 'confirmed');
      assert.deepEqual(run.invoked, [run.attempt.deliveryAttemptId]);
    },
    deny: async f => {
      const w = await world(f);
      const { goal, pre } = await w.prePlan('preplan-ungranted');
      // The pre-plan read carries the approved action's grant as its caller grant; here that grant was never issued.
      const run = await w.effectRun(goal, 'preplan', f.contexts.developer, pre, false);
      await denied(f, () => run.dispatch(f.contexts.developer), [receipt('effect.preplan_read', 'deny', 'grant_invalid_or_expired', gogo,
        'developer')]);
      assert.deepEqual(run.invoked, []);
    } },
  'effect.reconcile': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const goal = await w.spine('reconcile', 'admitted');
      const run = await w.effectRun(goal, 'reconcile', f.contexts.developer);
      await w.grant(f.contexts.developer, 'effect.dispatch', run.resource, 'verify', 's5-w-reconcile-dispatch-grant');
      assert.equal(await run.dispatch(f.contexts.developer, 'response_lost'), 'unknown');
      await w.grant(w.service, 'effect.reconcile', reconcileTaskResource(run.run), 'execution', 's5-w-reconcile-grant');
      const reads: string[] = [];
      await allowed(f, () => run.effects.reconcile(w.service, run.attempt, current => {
        reads.push(current.deliveryAttemptId);
        return Promise.resolve({ kind: 'proven_absence', receipt: { evidenceId: 's5-w-reconcile-absent', revision: 1, digest: sha256('absent') } });
      }), [served('effect.reconcile', 'allow', 'allow', null, run.attempt.deliveryAttemptId)]);
      assert.deepEqual(reads, [run.attempt.deliveryAttemptId]);
    },
    deny: async f => {
      const w = await world(f);
      const goal = await w.spine('reconcile-specialist', 'admitted');
      const run = await w.effectRun(goal, 'reconcile', f.contexts.developer);
      await w.grant(f.contexts.developer, 'effect.dispatch', run.resource, 'verify', 's5-w-reconcile-specialist-dispatch');
      assert.equal(await run.dispatch(f.contexts.developer, 'response_lost'), 'unknown');
      await w.grant(f.contexts.developer, 'effect.reconcile', reconcileTaskResource(run.run), 'execution', 's5-w-reconcile-specialist');
      const reads: string[] = [];
      await denied(f, () => run.effects.reconcile(f.contexts.developer, run.attempt, current => {
        reads.push(current.deliveryAttemptId);
        return Promise.resolve({ kind: 'proven_absence', receipt: { evidenceId: 's5-w-reconcile-denied', revision: 1, digest: sha256('denied') } });
      }), [receipt('effect.reconcile', 'deny', 'role_not_allowed', gogo, 'developer')]);
      assert.deepEqual(reads, []);
    } },
  'evidence.read': { class: 'entry',
    allow: async (f, signal) => {
      const counts = { observe: 0, read: 0, resolve: 0 };
      const { api } = collector(f, f.paths.b, [{ scope: productB }], counts);
      const value = await allowed(f, () => api.use(f.contexts.bOwner, f.paths.b, [{ scope: productB, brain: brainId, ref: artifact }],
        'citation', signal, items => items.map(entry => entry.bytes)), [receipt('evidence.read', 'allow', 'allow', productB, 'bOwner')]);
      assert.deepEqual(value, [bytes]);
    },
    deny: async (f, signal) => {
      const counts = { observe: 0, read: 0, resolve: 0 };
      const { api } = collector(f, f.paths.b, [{ scope: gogo }], counts);
      await denied(f, () => api.use(f.contexts.bOwner, f.paths.b, [{ scope: gogo, brain: brainId, ref: artifact }],
        'citation', signal, () => assert.fail('GoGo evidence reached B')), [receipt('evidence.read', 'deny', 'grant_invalid_or_expired', productB, 'bOwner')],
      error => /evidence_denied/.test(String(error)));
      assert.deepEqual({ observe: counts.observe, read: counts.read }, { observe: 0, read: 0 });
    } },
  'evidence.export': { class: 'entry',
    allow: async f => {
      const emitted: string[] = [];
      await allowed(f, () => exportAs(f, true, emitted), [receipt('evidence.export', 'allow', 'allow', productB, 'bOwner')]);
      assert.deepEqual(emitted, [documentId]);
    },
    deny: async f => {
      const emitted: string[] = [];
      await denied(f, () => exportAs(f, false, emitted), [receipt('evidence.export', 'deny', 'policy_sql_recheck_denied', productB, 'bOwner')]);
      assert.deepEqual(emitted, []);
    } },
  'scope.read': { class: 'entry',
    allow: f => allowed(f, () => operatorIngress(f, []).operatorCli(f.contexts.bOwner, ['list'], () => undefined),
      [receipt('scope.read', 'allow', 'allow', productB, 'bOwner')]),
    deny: f => denied(f, () => operatorIngress(f, []).operatorCli(f.contexts.bEmployee, ['list'], () => undefined),
      [receipt('scope.read', 'deny', 'grant_invalid_or_expired', productB, 'bEmployee')]) },
  'agent.use': { class: 'entry',
    allow: async f => {
      const w = await world(f);
      const resource = { scope: gogo, kind: 'agent' as const, resourceId: 's5-g5-codex' };
      const grant = await w.grant(w.service, 'agent.use', resource, 'execution', 's5-g5-codex-grant');
      await allowed(f, () => f.policy.gate.authorize(w.service, { version: 1, operation: 'agent.use',
        resource, purpose: 'execution', grant: refOf(grant), correlationId: 's5-g5-codex-use' },
      { kind: 'read' }, () => Promise.resolve(true)), [served('agent.use', 'allow', 'allow')]);
    },
    deny: f => denied(f, () => f.policy.gate.authorize(f.contexts.service, { version: 1, operation: 'agent.use',
      resource: { scope: gogo, kind: 'agent', resourceId: 's5-g5-codex' }, purpose: 'execution',
      correlationId: 's5-g5-codex-ungranted' }, { kind: 'read' }, () => assert.fail('ungranted agent ran')),
    [served('agent.use', 'deny', 'grant_invalid_or_expired')]) },
  'connector.read': { class: 'entry',
    allow: async (f, signal) => {
      const target = { scope: productB, kind: 'tool', resourceId: 's5-connector' } as const;
      await (await world(f)).grant(f.contexts.bOwner, 'connector.read', target, 'verify', 's5-connector-read', f.contexts.bOwner);
      const { api } = collector(f, f.paths.b, [{ scope: productB }], { observe: 0, read: 0, resolve: 0 }, target.resourceId);
      const result = await allowed(f, () => api.use(f.contexts.bOwner, f.paths.b, [{ scope: productB, brain: brainId, ref: artifact }],
        'citation', signal, items => items.map(item => item.bytes)), [receipt('evidence.read', 'allow', 'allow', productB, 'bOwner'),
        receipt('connector.read', 'allow', 'allow', productB, 'bOwner')]);
      assert.deepEqual(result, [bytes]);
    },
    deny: async (f, signal) => {
      const counts = { observe: 0, read: 0, resolve: 0 };
      const { api } = collector(f, f.paths.b, [{ scope: productB }], counts, 's5-ungranted-connector');
      await denied(f, () => api.use(f.contexts.bOwner, f.paths.b, [{ scope: productB, brain: brainId, ref: artifact }],
        'citation', signal, () => assert.fail('connector bytes emitted')), [receipt('connector.read', 'deny', 'grant_invalid_or_expired',
        productB, 'bOwner')], error => /evidence_denied/.test(String(error)));
      assert.equal(counts.observe, 0);
    } },
  'cli.read': unwired('cli.read'),
  'repository.read': unwired('repository.read'), 'model.dispatch': unwired('model.dispatch'),
  'handoff.send': unwired('handoff.send'), 'handoff.accept': unwired('handoff.accept'), 'handoff.reassign': unwired('handoff.reassign'),
  'handoff.complete': unwired('handoff.complete'), 'objection.close': unwired('objection.close'),
  'grant.delegate': { class: 'entry',
    allow: async f => {
      const { owner, employee } = await adminPair(await world(f));
      const parent = brainGrant('s5-w-parent', owner, employee, true);
      await provision(f.db.admin, sql => storeGrant(sql, parent, owner));
      const child = { ...brainGrant('s5-w-child', employee, owner), capability: parent.capability, kind: 'delegated' as const, parent: refOf(parent) };
      await mutated(f, () => f.admin.delegate(employee, child, 's5-w-child'), 'grant.delegate', 's5-w-b-employee',
        mutationId(employee, 'grant.delegate', child.capability.resource, 's5-w-child', child), refOf(child), GRANT_ROW, grantRow(child));
    },
    deny: async f => {
      // A non-owner delegates from a delegable parent it does not hold (the scope Owner holds it).
      const { owner, employee } = await adminPair(await world(f));
      const parent = brainGrant('s5-w-parent-foreign', owner, owner, true);
      await provision(f.db.admin, sql => storeGrant(sql, parent, owner));
      const child = { ...brainGrant('s5-w-child-foreign', employee, employee), capability: parent.capability, kind: 'delegated' as const,
        parent: refOf(parent) };
      await denied(f, () => f.admin.delegate(employee, child, 's5-w-child-foreign'),
        [byB('grant.delegate', 'deny', 'delegation_not_attenuated', 's5-w-b-employee')]);
    } },
  'grant.revoke': { class: 'entry',
    allow: async f => {
      const { owner } = await adminPair(await world(f));
      const target = brainGrant('s5-w-revocable', owner, owner);
      await provision(f.db.admin, sql => storeGrant(sql, target, owner));
      const commandId = revocationId(owner, refOf(target), target.capability.resource, 's5-w-revoke');
      await mutated(f, () => f.admin.revoke(owner, { grant: refOf(target), resource: target.capability.resource }, 's5-w-revoke'),
        'grant.revoke', 's5-w-b-owner', commandId, refOf(target), `SELECT count(*)::int AS n FROM v2.denials
          WHERE (scope_id,command_id,kind,target_id) = ($1,$2,'revoke_grant',$3)`, [scopeKey(productB), commandId, target.grantId]);
    },
    deny: async f => {
      const { owner, employee } = await adminPair(await world(f));
      const target = brainGrant('s5-w-revocable-kept', owner, owner);
      await provision(f.db.admin, sql => storeGrant(sql, target, owner));
      await denied(f, () => f.admin.revoke(employee, { grant: refOf(target), resource: target.capability.resource }, 's5-w-revoke-employee'),
        [byB('grant.revoke', 'deny', 'revoke_not_authorized', 's5-w-b-employee')]);
    } },
  'grant.issue_root': { class: 'entry',
    allow: async f => {
      const { owner } = await adminPair(await world(f));
      const root = brainGrant('s5-w-root', owner, owner);
      await mutated(f, () => f.admin.issueRootGrant(owner, root, 's5-w-root'), 'grant.issue_root', 's5-w-b-owner',
        mutationId(owner, 'grant.issue_root', root.capability.resource, 's5-w-root', root), refOf(root), GRANT_ROW, grantRow(root));
    },
    deny: async f => {
      const { employee } = await adminPair(await world(f));
      await denied(f, () => f.admin.issueRootGrant(employee, brainGrant('s5-w-root-employee', employee, employee), 's5-w-root-employee'),
        [byB('grant.issue_root', 'deny', 'role_not_allowed', 's5-w-b-employee')]);
    } },
  'identity.bind': { class: 'entry',
    allow: async f => {
      const { owner } = await adminPair(await world(f));
      await provision(f.db.admin, sql => sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,'s5-w-b-bound','s5-w-b-bound','employee',$2,$3,ARRAY['read'])`, [scopeKey(productB), epoch, PURPOSES]).then(() => undefined));
      const identity = { version: 1 as const, channel: 'cli' as const, scope: productB, externalDigest: sha256('s5-w-b-bound'),
        actorId: 's5-w-b-bound', principalId: 's5-w-b-bound', epoch, active: true, namedBy: null };
      await mutated(f, () => f.admin.bindIdentity(owner, identity, 's5-w-bind'), 'identity.bind', 's5-w-b-owner',
        mutationId(owner, 'identity.bind', { scope: productB, kind: 'product', resourceId: productB.productId }, 's5-w-bind', identity), undefined,
        `SELECT count(*)::int AS n FROM v2.identity_bindings WHERE (channel,external_digest,scope_id,principal_id,actor_id,epoch,active)
          = ('cli',$1,$2,'s5-w-b-bound','s5-w-b-bound',$3,true) AND named_by IS NULL`, [identity.externalDigest, scopeKey(productB), epoch]);
    },
    deny: async f => {
      const { employee } = await adminPair(await world(f));
      const identity = { version: 1 as const, channel: 'cli' as const, scope: productB, externalDigest: sha256('s5-w-b-unbound'),
        actorId: 's5-w-b-employee', principalId: 's5-w-b-employee', epoch, active: true, namedBy: null };
      await denied(f, () => f.admin.bindIdentity(employee, identity, 's5-w-bind-employee'),
        [byB('identity.bind', 'deny', 'role_not_allowed', 's5-w-b-employee')]);
    } },
  'telegram.command.goal-status': telegramCase('telegram.command.goal-status', false, async w => ({
    goal: await w.spine('tg-status'), input: { command: '/goal-status' }, expected: () => Promise.resolve([owned('goal.read', 'allow', 'allow')]) })),
  'telegram.command.goal-review': telegramCase('telegram.command.goal-review', false, async w => {
    const goal = await w.spine('tg-review', 'published');
    await w.reviewGrants(goal);
    return { goal, input: { command: '/goal-review' }, expected: openReceipts };
  }),
  'telegram.command.goal-review-node': telegramCase('telegram.command.goal-review-node', false, async w => {
    const goal = await w.spine('tg-review-node', 'published', { risk: 'high' });
    await w.reviewGrants(goal);
    const taskId = goal.plan.tasks[0]!.path.taskId;
    await w.grant(w.owner, 'owner_review.open', { ...w.resources(goal).approval, taskId, resourceId: taskId }, 'owner-review',
      `${goal.path.goalId}-open-node`);
    return { goal, input: { command: '/goal-review-node', taskId: goal.plan.tasks[0]!.path.taskId }, expected: openReceipts };
  }),
  'telegram.command.goal-repair': resolveCase('repair'),
  'telegram.command.goal-end': resolveCase('end'),
  'telegram.command.goal-approve': telegramCase('telegram.command.goal-approve', true,
    (w, tg) => cardResponse(w, tg, 'tg-approve', 'published', 'approve', { kind: 'approve' })),
  'telegram.command.goal-reject': telegramCase('telegram.command.goal-reject', true,
    (w, tg) => cardResponse(w, tg, 'tg-reject', 'published', 'reject', { kind: 'reject' })),
  'telegram.command.goal-request-changes': telegramCase('telegram.command.goal-request-changes', true,
    (w, tg) => cardResponse(w, tg, 'tg-request-changes', 'published', 'request_changes', { kind: 'request_changes', text: 'Narrow it.' })),
  'telegram.command.goal-question': telegramCase('telegram.command.goal-question', false,
    (w, tg) => cardResponse(w, tg, 'tg-question', 'published', 'question', { kind: 'question', text: 'Why this order?' })),
  'telegram.command.goal-answer': telegramCase('telegram.command.goal-answer', true,
    (w, tg) => cardResponse(w, tg, 'tg-answer', 'published', 'answer', { kind: 'answer', optionId: 'keep' }, { questions: [QUESTION] })),
  'telegram.command.goal-run': telegramCase('telegram.command.goal-run', true,
    (w, tg) => cardResponse(w, tg, 'tg-run', 'approved', 'run', { kind: 'run' }, { execution: 'confirm_run' })),
};

// Runs every case. An entry deny must refuse the keyed operation itself: its receipts must include a deny for that key.
export async function registryGate(f: Fixture, signal: AbortSignal) {
  const registry = OPERATION_REGISTRY.map(row => row.operationId).sort();
  assert.deepEqual(Object.keys(GATE_CASES).sort(), registry);
  const ofClass = (kind: GateCase['class']) => Object.entries(GATE_CASES).filter(([, entry]) => entry.class === kind)
    .map(([operation]) => operation).sort();
  assert.deepEqual(ofClass('unwired'), Object.keys(S5_UNWIRED).sort());
  assert.deepEqual(ofClass('fail_closed'), ['plan.answer']);
  assert.deepEqual(ofClass('entry'), registry.filter(operation => !(operation in S5_UNWIRED) && operation !== 'plan.answer'));
  assert.equal(ofClass('entry').length, 43);
  const failures: string[] = [];
  for (const [operation, entry] of Object.entries(GATE_CASES)) {
    const runs: [string, Run][] = entry.class === 'entry' ? [['allow', entry.allow], ['deny', entry.deny]]
      : entry.class === 'unwired' ? [['deny', entry.deny]] : [['denies', entry.denies]];
    for (const [label, run] of runs) {
      try {
        deniedRows.length = 0;
        await run(f, signal);
        if (label !== 'allow' && !deniedRows.flat().some(row => row.operation === operation && row.outcome === 'deny')) {
          assert.fail(`no ${operation} deny receipt: ${JSON.stringify(deniedRows)}`);
        }
      } catch (error) {
        let detail = error instanceof Error ? error.message.split('\n').slice(0, 12).join(' | ') : String(error);
        if (error instanceof PolicyDenied) {
          const [row] = await decisions(f.db.admin, 'decision_id=$1', [error.decisionId]);
          detail += row ? ` (${String(row.operation)}: ${String(row.code)}, decision_id=${error.decisionId})`
            : ` (no receipt for decision_id=${error.decisionId})`;
        }
        failures.push(`${operation}.${label}: ${detail}`);
      }
    }
  }
  return failures;
}

export async function schedulerClaimCatalogCase(admin: ConnectionPool) {
  await withConnection(admin, sql => transaction(sql, async client => {
    const table = 'v2.scheduler_claims';
    assert.deepEqual((await client.query(`SELECT relrowsecurity, relforcerowsecurity,
      has_column_privilege('v2_app',$1,'disposition','INSERT') AS insert_disposition,
      has_column_privilege('v2_app',$1,'disposition','UPDATE') AS update_disposition,
      has_column_privilege('v2_app',$1,'expires_at','INSERT') AS insert_deadline,
      has_column_privilege('v2_app',$1,'request_id','INSERT') AS insert_request,
      has_column_privilege('v2_app',$1,'verified_stop_digest','UPDATE') AS update_stop,
      has_column_privilege('v2_app',$1,'run_id','INSERT') AS insert_run
      FROM pg_class WHERE oid=$1::regclass`, [table])).rows,
    [{ relrowsecurity: true, relforcerowsecurity: true, insert_disposition: false, update_disposition: false,
      insert_deadline: false, insert_request: true, update_stop: false, insert_run: false }]);
    assert.deepEqual((await client.query(`SELECT
      has_table_privilege('v2_app','v2.g5_stop_authority','SELECT,INSERT,UPDATE,DELETE') AS app_access,
      has_table_privilege('v2_provision','v2.g5_stop_authority','SELECT,UPDATE,DELETE') AS provision_read_or_change,
      has_table_privilege('v2_provision','v2.g5_stop_authority','INSERT') AS provision_insert`)).rows,
    [{ app_access: false, provision_read_or_change: false, provision_insert: true }]);
    assert.deepEqual((await client.query(`SELECT prosecdef, proconfig, pg_get_userbyid(proowner) AS owner,
      has_function_privilege('v2_app', oid, 'EXECUTE') AS app_execute
      FROM pg_proc WHERE oid='v2.supersede_scheduler_claims()'::regprocedure`)).rows,
    [{ prosecdef: true, proconfig: ['search_path=pg_catalog, pg_temp'], owner: 'v2_owner', app_execute: false }]);
    assert.deepEqual((await client.query(`SELECT prosecdef, proconfig, pg_get_userbyid(proowner) AS owner,
      has_function_privilege('v2_app',oid,'EXECUTE') AS app_execute,
      EXISTS (SELECT 1 FROM aclexplode(coalesce(proacl,acldefault('f',proowner))) acl
        WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE') AS public_execute,
      EXISTS (SELECT 1 FROM aclexplode(coalesce(proacl,acldefault('f',proowner))) acl
        WHERE acl.grantee NOT IN (0,proowner,'v2_app'::regrole::oid) AND acl.privilege_type='EXECUTE') AS other_execute_grants,
      has_column_privilege('v2_app','v2.scheduler_claims','completion','INSERT,UPDATE') AS direct_proof
      FROM pg_proc WHERE oid='v2.complete_claim(jsonb,v2.digest,v2.digest,v2.digest,v2.digest,v2.id)'::regprocedure`)).rows,
    [{ prosecdef: true, proconfig: ['search_path=pg_catalog, pg_temp'], owner: 'v2_owner',
      app_execute: true, public_execute: false, other_execute_grants: false, direct_proof: false }]);
    assert.deepEqual((await client.query(`SELECT c.relrowsecurity AND c.relforcerowsecurity AS forced_rls,
      has_table_privilege('v2_app', c.oid, 'SELECT') AS app_read,
      has_table_privilege('v2_app', c.oid, 'INSERT,UPDATE,DELETE,TRUNCATE') AS app_write,
      EXISTS (SELECT 1 FROM aclexplode(p.proacl) acl
        WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE') AS public_execute,
      p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AS pinned_definer
      FROM pg_class c CROSS JOIN pg_proc p
      WHERE c.oid='v2.g5_readback_attestations'::regclass
        AND p.oid='v2.attest_g5_readback(integer,v2.id,jsonb,v2.digest,v2.digest,v2.digest,v2.digest,v2.id)'::regprocedure`)).rows,
    [{ forced_rls: true, app_read: true, app_write: false, public_execute: false, pinned_definer: true }]);
    await client.query('SET LOCAL ROLE v2_app');
    await client.query('SAVEPOINT claim_write');
    await assert.rejects(client.query("INSERT INTO v2.scheduler_claims (disposition) VALUES ('abandoned')"),
      { code: '42501' });
    await client.query('ROLLBACK TO SAVEPOINT claim_write');
    await assert.rejects(client.query("UPDATE v2.scheduler_claims SET disposition='abandoned'"), { code: '42501' });
    await client.query('ROLLBACK TO SAVEPOINT claim_write');
    await assert.rejects(client.query("UPDATE v2.scheduler_claims SET disposition='superseded'"), { code: '42501' });
    await client.query('ROLLBACK TO SAVEPOINT claim_write');
  }));
}

export async function s5PolicyCases(t: TestContext, db: S5Database) {
  const f = await seedS5(db);
  try {
    await t.test('#290 scheduler claim catalog and direct disposition writes under v2_app', () =>
      schedulerClaimCatalogCase(db.admin));
    await t.test('I-MTX-1 synthetic-principal RLS matrix under v2_app', async child => {
      assert.deepEqual(await matrixCase(f, child), []);
    });
    // Instrument only the disposable S5 database, after the production-schema matrix ran.
    await withConnection(db.admin, sql => sql.query(
      'ALTER TABLE v2.policy_decisions ADD COLUMN s5_receipt_order bigint GENERATED ALWAYS AS IDENTITY'));
    t.diagnostic('S5 next=I-SW-1');
    await t.test('I-SW-1 one connection carries no tenant setting, order proof or row across a commit', () => switchCase(f));
    t.diagnostic('S5 next=I-B-1');
    await t.test('I-B-1 Product B gets cross_scope_resource for an existing and an absent GoGo Goal', () => crossTenantPolicyCase(f));
    t.diagnostic('S5 next=I-B-2');
    await t.test('I-B-2 Product B reads no GoGo row raw or through ContextCollection', child => crossTenantEvidenceCase(f, child.signal));
    t.diagnostic('S5 next=I-REV-2');
    await t.test('I-REV-2 a revoked grant empties the warm evidence cache path with zero reader calls',
      child => cacheRevocationCase(f, child.signal));
    t.diagnostic('S5 next=I-ESC-1');
    await t.test('I-ESC-1 signing, consuming and role narrowing leave every v2 table unchanged', () => escalationCase(f));
    t.diagnostic('S5 next=I-GATE-1-linked');
    await t.test('I-GATE-1 entry points write exactly one linked receipt and workflow_block stays internal', () => gateCase(f));
    t.diagnostic('S5 next=I-GATE-1-registry');
    await t.test('I-GATE-1 every registry operation runs its GATE_CASES entry, unwired or fail-closed case', async child => {
      assert.deepEqual(await registryGate(f, child.signal), []);
    });
    await t.test('four Brain domains isolate documents and revoke Company sharing under v2_app',
      child => brainRlsCase(child, db, f.journal, f.admin));
    await t.test('I-MTX-1 Company Goal binding requires the current purpose grant through the real collector',
      child => companyGoalBindingCase(f, child.signal));
    await t.test('Goal artifact intake through Commands and PostgreSQL RLS', child => goalArtifactIntakeCases(f, child));
  } finally {
    t.diagnostic('S5 cleanup=start');
    await f.cleanup();
    t.diagnostic('S5 cleanup=complete');
  }
}
