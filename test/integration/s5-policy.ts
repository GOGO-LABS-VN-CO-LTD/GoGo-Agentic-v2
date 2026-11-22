import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import type { Client } from '@temporalio/client';
import { ArtifactEvidenceReader } from '../../src/context/artifacts.ts';
import { ContextCollector, registeredEvidence } from '../../src/context/collection.ts';
import type { DenialReceipt, EvidenceBinding } from '../../src/context/collection.ts';
import { canonicalDigest, sha256 } from '../../src/contracts/digests.ts';
import type { Goal } from '../../src/contracts/domain.ts';
import type { Brain, Document, Grant, GrantRef, MemoryRecord, Source } from '../../src/contracts/expansion.ts';
import { createTrustedAdapter } from '../../src/contracts/identity.ts';
import type { TenantContext, VerifiedSession } from '../../src/contracts/identity.ts';
import type { GoalPath, Scope } from '../../src/contracts/scope.ts';
import { ArtifactEncryption, BrainQueries } from '../../src/persistence/brain.ts';
import { Commands } from '../../src/persistence/commands.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { FileDenialJournal, Recovery } from '../../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, transaction, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
import { REDRIVE_SIGNAL } from '../../src/temporal/workflows/protocol.ts';
import { OPERATION_REGISTRY } from '../../src/contracts/policy.ts';
import { gogo, organization, personal, productB } from '../contracts/fixtures.ts';
import { fixtureBroker, fixtureDeployment, provision, resolveFixtureIdentity, seedFixtureIdentity, storeGrant } from './pg-fixture.ts';

// V2-014 S5: RLS matrix, B-principal denials, escalation write-sets, settings switch, cache revocation and the gate boundary.
// The cases run on their own database and their own denial journal, so a revocation here never moves the main suite's head.
export type S5Database = { admin: ConnectionPool; app: ConnectionPool; single: ConnectionPool; recovery: ConnectionPool };

const epoch = 1;
const early = '2020-01-01T00:00:00Z';
const future = '2999-01-01T00:00:00Z';
const ALL = ['read', 'export', 'goal_read', 'command', 'jobs', 'dispatch', 'finance'] as const;
const PURPOSES = ['command', 'planning', 'execution', 'knowledge', 'verify', 'reason', 'metering', 'owner-review'];
type Privilege = typeof ALL[number];
type Role = 'owner' | 'admin' | 'employee' | 'specialist' | 'service' | 'external_agent';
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

// I-MTX-1 seed (G4S5-F-02): one structurally valid row per RLS table in GoGo and in Product B, so every isolation cell is
// observed against a real own row and a real foreign row. The superuser writes them with replication-role triggers off;
// the rows still satisfy every NOT NULL, CHECK and key constraint. Values follow column names so FK parents line up.
export const S5_SEEDED_TABLES = ['action_intents', 'approvals', 'benchmark_records', 'brain_turn_records', 'checkpoints',
  'delivery_attempts', 'effect_receipts', 'execution_bindings', 'executions', 'findings', 'g3_reservations', 'leases',
  'owner_question_answers', 'owner_replan_requests', 'owner_review_responses', 'owner_reviews', 'owner_run_requirements',
  'plan_critique_drafts', 'plan_critique_entries', 'plan_tasks', 'plan_versions', 'reasoning_content', 'reasoning_notices',
  'reasoning_requests', 'reasoning_retries', 'reasoning_segments', 'reasoning_turns', 'reasoning_windows', 'replan_decisions',
  'replan_resolutions', 'replan_triggers', 'task_fences', 'tool_enablement', 'tool_manifests', 'usage_ledger',
  'usage_reservations', 'workflow_steps'] as const;
const ENUMS: Record<string, string> = { 'benchmark_records.stage': 'claimed', 'reasoning_content.stage': 'observed',
  'reasoning_turns.stage': 'prepared', 'brain_turn_records.outcome': 'ok', 'effect_receipts.status': 'confirmed',
  'reasoning_segments.status': 'complete', 'leases.state': 'held', 'audit.event_kind': 'action',
  'outbox.delivery_channel': 'events', 'reasoning_notices.provider': 'codex',
  'reasoning_windows.lane': 'g2', 'replan_resolutions.decision': 'repair', 'usage_ledger.kind': 'reservation',
  'workflow_steps.phase': 'planning' };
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
    if (name === 'scope_id') row[name] = scopeKey(scope);
    else if (name === 'body' || name === 'canonical_bytes') continue;
    // usage_ledger allows one record per kind and invocation: the probe row is the settlement.
    else if (key === 'usage_ledger.kind' && suffix) row[name] = 'settlement';
    else if (ENUMS[key]) row[name] = ENUMS[key];
    else if (NULLS.has(key) || (!column.notnull && !['lease_id', 'lease_epoch', 'task_id'].includes(name))) row[name] = null;
    else if (name === 'goal_id') row[name] = goalId;
    // The Goal's own create command is the inbox/outbox parent every seeded scope already holds.
    else if (name === 'command_id' || name === 'event_id') row[name] = `${goalId.replace(/-goal$/, '')}-create${suffix}`;
    else if (['actor_id', 'principal_id', 'owner_id', 'owner_actor'].includes(name)) row[name] = owner;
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
  if (columns.some(column => column.name === 'body')) {
    const fields = Object.fromEntries(Object.entries(row).filter(([name]) => name !== 'scope_id')
      .map(([name, value]) => [camel(name), typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value]));
    const path = { scope, goalId: row.goal_id ?? goalId, planId: row.plan_id ?? null, taskId: row.task_id ?? null, executionRunId: row.run_id ?? null };
    const body: Record<string, unknown> = { version: 1, ...fields, path, scope, workspace: scope,
      kind: row.kind ?? row.outcome ?? 'fixture', evidence: [], artifact: null, logicalActionId: row.action_id ?? null,
      state: row.state ?? 'recorded', decision: 'approve', expiresAt: row.expires_at ?? null, billingAccountId: row.account_id ?? null,
      owner: { actorId: row.owner_actor ?? owner, principalId: row.owner_id ?? owner } };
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
    for (const table of S5_SEEDED_TABLES) {
      const columns = await tableColumns(sql, table);
      const keys = new Set((await sql.query(`SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid=i.indrelid
        AND a.attnum = ANY(i.indkey) WHERE i.indrelid=('v2.' || $1)::regclass AND i.indisunique
        UNION SELECT a.attname FROM pg_constraint k JOIN pg_attribute a ON a.attrelid=k.conrelid AND a.attnum = ANY(k.conkey)
        WHERE k.conrelid=('v2.' || $1)::regclass AND k.contype='f'`, [table])).rows.map(row => String(row.attname)));
      for (const { scope, goalId, owner } of owners) await insertRow(sql, table, seedRow(table, columns, scope, goalId, owner, '', keys));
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
  await recovery.restore(() => Promise.resolve());
  await provision(db.admin, async sql => {
    const scopes: Scope[] = [organization, { ...organization, workspaceId: gogo.workspaceId },
      { ...organization, workspaceId: productB.workspaceId }, gogo, productB, personal];
    for (const scope of scopes) {
      await sql.query(`INSERT INTO v2.scopes(root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
        scopeParts(scope));
    }
    for (const name of NAMES) {
      const seat: Seat = S5_PRINCIPALS[name];
      await sql.query(`INSERT INTO v2.memberships(scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$2,$3,$4,$5,$6)`, [scopeKey(seat.scope), principalId(name), seat.role, epoch, PURPOSES, seat.privileges]);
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
  const policy: IngressPolicy = { gate: new PolicyGate(principals), grant: (context, request) => {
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
  const commands = new Commands(principals.transactions, policy);
  const signals: string[] = [];
  const client = { connection: { withDeadline: (_deadline: number, work: () => Promise<void>) => work() },
    workflow: { signalWithStart: (name: string) => { signals.push(name); return Promise.resolve(); } } } as unknown as Client;
  const ingress = new GoalIngress(principals.transactions, commands, client, fixtureDeployment.environmentId, policy);
  const create = (owner: 'gogoOwner' | 'bOwner', path: GoalPath, commandId: string) => ({ kind: 'create_goal', commandId,
    eventId: commandId, correlationId: commandId, expectedRevision: 0, path, goal: goalFor(contexts[owner], path) });
  await ingress.submit(contexts.gogoOwner, create('gogoOwner', paths.gogo, 's5-gogo-create'));
  await ingress.submit(contexts.bOwner, create('bOwner', paths.b, 's5-b-create'));
  await seedTables(db.admin, [{ scope: gogo, goalId: paths.gogo.goalId, owner: principalId('gogoOwner') },
    { scope: productB, goalId: paths.b.goalId, owner: principalId('bOwner') }]);
  return { db, journal, recovery, contexts, principals, policy, commands, ingress, signals, paths, create, companyRead, bReadsGogo,
    covered: new Map<string, Set<string>>(),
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
type Op = 'select' | 'insert' | 'update' | 'delete';
type Rows = { readonly kind: 'rows'; readonly privileges: readonly Privilege[]; readonly roles?: readonly Role[];
  readonly actor?: true; readonly acl?: true; readonly referenced?: true };
type Cell = { readonly kind: 'none' } | Rows
  | { readonly kind: 'update'; readonly using: readonly Privilege[]; readonly check: readonly Privilege[] }
  | { readonly kind: 'insert'; readonly privileges: readonly Privilege[]; readonly goalOwner?: true };
type TableRule = Readonly<Record<Op, Cell>>;
const none: Cell = { kind: 'none' };
const rows = (privileges: readonly Privilege[], extra: Omit<Rows, 'kind' | 'privileges'> = {}): Rows => ({ kind: 'rows', privileges, ...extra });
const insert = (privileges: readonly Privilege[], goalOwner?: true): Cell => ({ kind: 'insert', privileges, ...(goalOwner && { goalOwner }) });
const update = (using: readonly Privilege[], check: readonly Privilege[] = using): Cell => ({ kind: 'update', using, check });
const rule = (select: Cell, add: Cell = none, change: Cell = none, remove: Cell = none): TableRule =>
  ({ select, insert: add, update: change, delete: remove });
const command = insert(['command']);
const ownerOnly = insert(['command'], true);
const acl = rule(rows(['read'], { acl: true }));
const goalReaders = rows(['goal_read', 'command', 'dispatch']);
const workers = rows(['command', 'dispatch']);
export const S5_TABLE_RULES: Readonly<Record<string, TableRule>> = {
  action_intents: rule(workers, command), approvals: rule(goalReaders, ownerOnly),
  artifact_documents: acl, artifacts: acl, audit: rule(rows(['goal_read', 'command']), command),
  benchmark_records: rule(rows(['command']), command), brain_turn_records: rule(rows(['command', 'goal_read']), command),
  brains: rule(rows(['read'])), checkpoints: rule(goalReaders, command), chunks: acl,
  delivery_attempts: rule(workers, insert(['dispatch']), update(['dispatch'], [])),
  denials: rule(none), deployment: rule(none), document_acl: rule(none), documents: acl,
  effect_receipts: rule(workers, insert(['dispatch'])), execution_bindings: rule(workers), executions: rule(goalReaders, command),
  findings: rule(goalReaders, command), g3_reservations: rule(workers),
  goal_heads: rule(goalReaders, command, update(['command', 'dispatch'])), goals: rule(goalReaders, command),
  grant_epochs: rule(none), grants: rule(none), identity_bindings: rule(none),
  inbox: rule(rows(['command'], { actor: true }), command), leases: rule(goalReaders, command, update(['command', 'dispatch'], ['command'])),
  memberships: rule(none), memory_identities: rule(none), memory_versions: acl,
  outbox: rule(rows(['command', 'jobs', 'dispatch']), command, update(['jobs'])),
  owner_question_answers: rule(rows(['command'])), owner_replan_requests: rule(rows(['command']), ownerOnly),
  owner_review_responses: rule(rows(['command']), ownerOnly), owner_reviews: rule(rows(['command']), ownerOnly),
  owner_run_requirements: rule(rows(['command']), ownerOnly), plan_critique_drafts: rule(workers), plan_critique_entries: rule(workers),
  plan_tasks: rule(goalReaders, command), plan_versions: rule(goalReaders, command),
  policy_decisions: rule(rows(['goal_read'], { roles: ['owner', 'admin'] })),
  // reasoning_content is readable only under a non-control purpose; the matrix binds purpose 'command'.
  reasoning_content: rule(rows([]), command), reasoning_legacy_content: rule(none),
  reasoning_notices: rule(rows(['command', 'jobs']), command, update(['command'])),
  reasoning_requests: rule(workers), reasoning_retries: rule(workers),
  // A seeded reasoning turn references the segment: the reachable DELETE is refused by that FK (23503).
  reasoning_segments: rule(workers, command, update(['command']), rows(['command'], { referenced: true })),
  reasoning_turns: rule(workers, command), reasoning_windows: rule(workers), recovery_gate: rule(none),
  replan_decisions: rule(goalReaders, command), replan_resolutions: rule(rows(['command']), ownerOnly),
  replan_triggers: rule(workers, command), scopes: rule(none), source_acl: rule(none), sources: acl,
  task_fences: rule(goalReaders, command), tool_enablement: rule(workers), tool_manifests: rule(workers),
  usage_ledger: rule(rows(['finance', 'dispatch']), insert(['finance'])),
  usage_reservations: rule(rows(['finance', 'dispatch']), insert(['finance'])), workflow_steps: rule(workers, command),
};

const OPS: readonly Op[] = ['select', 'insert', 'update', 'delete'];
type Observed = { code: string; own?: number; foreign?: number };
type Table = { name: string; scoped: boolean; first: string; updatable: string | null; columns: Column[];
  foreignKeys: string[]; uniques: string[][]; totalUniques: string[][]; constrained: boolean };
type Target = { scope: Scope; goalId: string; caller: string };

// A valid row for `table` in `target.scope`, written as `target.caller`: FK columns keep the seeded parent values, and
// each key gets one column changed so the row is new.
function payload(table: Table, target: Target, overrides: Record<string, unknown> = {}) {
  const keys = new Set([...table.uniques.flat(), ...table.foreignKeys]);
  const base = seedRow(table.name, table.columns, target.scope, target.goalId, target.caller, '', keys);
  const fresh = { ...seedRow(table.name, table.columns, target.scope, target.goalId, target.caller, '-p', keys),
    ...Object.fromEntries(table.foreignKeys.map(name => [name, base[name]])), ...overrides };
  let keyBound = false;
  for (const key of table.uniques) {
    if (key.some(name => canonicalDigest(fresh[name] ?? null) !== canonicalDigest(base[name] ?? null))) continue;
    const name = key.find(column => column !== 'scope_id' && !table.foreignKeys.includes(column) && !ENUMS[`${table.name}.${column}`]);
    if (!name) {
      // Only a total (non-partial) key is certain to collide with the seeded row.
      keyBound ||= table.totalUniques.some(total => canonicalDigest(total) === canonicalDigest(key));
      continue;
    }
    const type = table.columns.find(column => column.name === name)?.type ?? '';
    fresh[name] = type === 'uuid' ? '00000000-0000-4000-8000-0000000000f1' : type === 'v2.digest' ? sha256(`${name}-p`)
      : typeof base[name] === 'number' ? Number(base[name]) + 100 : `${String(base[name])}-p`;
  }
  const values = Object.fromEntries(table.columns.filter(column => column.name !== 'body' && column.name !== 'canonical_bytes'
    && fresh[column.name] !== undefined).map(column => [column.name, fresh[column.name]]));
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
      if (['inbox', 'audit'].includes(table.name)) {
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
    const returning = table.scoped ? 'scope_id' : 'NULL AS scope_id';
    const result = op === 'update'
      ? await sql.query(`UPDATE ${target} SET ${column} = ${column} RETURNING ${returning}`)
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
  const holds = (privileges: readonly Privilege[]) => privileges.some(value => seat.privileges.includes(value));
  if (cell.kind === 'none') {
    if (op !== 'insert' || !table.scoped) return { code: 'privilege' };
    const extra = ['inbox', 'audit', 'approvals'].includes(table.name) ? ' actor:privilege principal:privilege' : '';
    return { code: 'own:privilege foreign:privilege' + extra };
  }
  if (cell.kind === 'insert') {
    const allowed = holds(cell.privileges) && (!cell.goalOwner || GOAL_OWNERS.includes(name));
    const seeded = SEEDED_SCOPES.includes(scopeKey(seat.scope));
    const mine = !allowed ? 'rls' : seeded ? (payload(table, own).keyBound ? 'duplicate' : 'ok') : 'admitted';
    const extra = ['inbox', 'audit', 'approvals'].includes(table.name) ? ' actor:rls principal:rls' : '';
    return { code: `own:${mine} foreign:rls${extra}` };
  }
  if (cell.kind === 'update') {
    if (!holds(cell.using)) return { code: 'ok', own: 0, foreign: 0 };
    return holds(cell.check) ? { code: 'ok', own: ownRows, foreign: 0 } : { code: ownRows ? 'rls' : 'ok', ...(ownRows ? {} : { own: 0, foreign: 0 }) };
  }
  const allowed = holds(cell.privileges) && (!cell.roles || cell.roles.includes(seat.role)) && (!cell.acl || onAcl);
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

function candidateSha() {
  if (process.env.GITHUB_SHA) return process.env.GITHUB_SHA;
  try {
    const head = execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    const dirty = execFileSync('git', ['status', '--porcelain', '--', 'src', 'test', 'migrations'], { encoding: 'utf8' }).trim();
    return dirty ? `${head}+dirty` : head;
  } catch {
    return 'unknown';
  }
}

async function matrixCase(f: Fixture, t: TestContext) {
  const { db } = f;
  const tables = await catalogTables(db.admin);
  // Completeness: a table without an authored expectation fails, and so does an expectation for a table that is gone.
  assert.deepEqual(tables.map(table => table.name).filter(name => !Object.hasOwn(S5_TABLE_RULES, name)), [],
    'v2 tables with no I-MTX-1 expectation');
  assert.deepEqual(Object.keys(S5_TABLE_RULES).filter(name => !tables.some(table => table.name === name)), [],
    'I-MTX-1 expectations for missing tables');
  const counts = await withConnection(db.admin, async sql => {
    const result: Record<string, { scope: string; principal: string | null; n: number }[]> = {};
    for (const table of tables) {
      if (!table.scoped) continue;
      const principal = table.columns.some(column => column.name === 'principal_id') ? 'principal_id' : 'NULL';
      result[table.name] = (await sql.query(`SELECT scope_id AS scope, ${principal}::text AS principal, count(*)::int AS n
        FROM v2.${table.name} GROUP BY 1,2`)).rows as { scope: string; principal: string | null; n: number }[];
    }
    return result;
  });
  // Every RLS-reachable table holds rows in both seeded scopes, so no isolation cell is decided by an empty table.
  const empty = tables.filter(table => table.scoped && S5_TABLE_RULES[table.name]!.select.kind !== 'none'
    && SEEDED_SCOPES.some(scope => !(counts[table.name] ?? []).some(entry => entry.scope === scope && entry.n > 0)));
  assert.deepEqual(empty.map(table => table.name), [], 'RLS tables without a GoGo and a Product B row');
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
  const artifact = JSON.stringify({ commit: candidateSha(), counts, matrix });
  t.diagnostic(`I-MTX-1 matrix commit=${candidateSha()} sha256=${sha256(artifact)} cells=${NAMES.length * tables.length * OPS.length}`);
  t.diagnostic(`I-MTX-1 matrix ${artifact}`);
  if (process.env.V2_S5_MATRIX_OUT) await writeFile(process.env.V2_S5_MATRIX_OUT, artifact);
  return mismatches;
}

const SETTINGS = ['actor', 'principal', 'root_kind', 'root_id', 'workspace', 'product', 'purpose', 'action', 'epoch', 'role',
  'watermark', 'head', 'session', 'environment', 'policy', 'channel', 'order_lineage', 'order_sequence', 'order_token'];

type Receipt = { operation: string | null; outcome: string; code: string; scope_id: string; principal_id: string;
  command_id: string | null };
const receipt = (operation: string, outcome: 'allow' | 'deny', code: string, scope: Scope, name: Name,
  commandId: string | null = null): Receipt => ({ operation, outcome, code, scope_id: scopeKey(scope), principal_id: principalId(name),
  command_id: commandId });

// G4S5-F-07: every receipt the call wrote, in any scope and under any decision ID, compared as a whole.
async function withReceipts<T>(f: Fixture, work: () => Promise<T>) {
  const all = () => withConnection(f.db.admin, async sql => (await sql.query(`SELECT decision_id,operation,outcome,code,scope_id,
    principal_id,command_id FROM v2.policy_decisions`)).rows as (Receipt & { decision_id: string })[]);
  const before = new Set((await all()).map(row => row.decision_id));
  const result = await work().then(value => ({ value, error: undefined }), (error: unknown) => ({ value: undefined, error }));
  const rows = (await all()).filter(row => !before.has(row.decision_id))
    .map(({ decision_id: decisionId, ...row }) => decisionId ? row : row).sort((x, y) => canonicalDigest(x).localeCompare(canonicalDigest(y)));
  for (const row of rows) {
    if (!row.operation) continue;
    const seen = f.covered.get(row.operation) ?? new Set<string>();
    seen.add(row.outcome);
    f.covered.set(row.operation, seen);
  }
  return { ...result, rows };
}

// Inbox rows without the allow receipt that authorized them: a business write that skipped the gate (T-10).
async function unlinkedCommands(admin: ConnectionPool) {
  return (await withConnection(admin, sql => sql.query(`SELECT i.scope_id,i.command_id FROM v2.inbox i WHERE NOT EXISTS (
    SELECT 1 FROM v2.policy_decisions d WHERE d.scope_id=i.scope_id AND d.command_id=i.command_id AND d.outcome='allow')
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
  assert.equal(own.value?.commandRevision, 1);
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

function collector(f: Fixture, path: GoalPath, entries: { scope: Scope; grant?: GrantRef }[], counts: Counting) {
  const receipts: DenialReceipt[] = [];
  const origin = { kind: 'source', locator: 's5-fixture', sourceRevision: 'rev-1' } as const;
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
async function gateCase(f: Fixture, signal: AbortSignal) {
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
  f.covered.set('goal.create', new Set([...f.covered.get('goal.create') ?? [], 'allow']));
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
  // Executable per-operation pairs (G4S5-F-01) for the entry points this database can drive.
  const emitted: string[] = [];
  const queries = new BrainQueries(f.policy);
  const exportAs = (name: Name, consent: boolean) => withReceipts(f, () => queries.export(f.contexts[name], 'verify', productB, brainId,
    () => Promise.resolve(consent), document => { signal.throwIfAborted(); emitted.push(document.documentId); return Promise.resolve(); },
    documentId));
  const exportDenied = await exportAs('bOwner', false);
  assert.ok(exportDenied.error instanceof PolicyDenied, String(exportDenied.error));
  assert.deepEqual(exportDenied.rows.map(row => [row.operation, row.outcome]), [['evidence.export', 'deny']]);
  assert.deepEqual(emitted, []);
  const exported = await exportAs('bOwner', true);
  assert.equal(exported.error, undefined, String(exported.error));
  assert.deepEqual(exported.rows, [receipt('evidence.export', 'allow', 'allow', productB, 'bOwner')]);
  assert.deepEqual(emitted, [documentId]);
  const parked = { incidentId: 'c497a8bb-91ed-4b36-ae6c-dc0faa0e22c2', parkGeneration: 1 };
  const redrives: string[] = [];
  const operator = { connection: { withDeadline: (_deadline: number, work: () => Promise<void>) => work() },
    workflow: {
      getHandle: () => ({ query: () => Promise.resolve({ recovery: { kind: 'Parked', action: 'redrive', incident: { id: parked.incidentId },
        parkGeneration: 1 } }), signal: (name: string) => { redrives.push(name); return Promise.resolve(); } }),
      list: () => (async function* () { /* no parked runs */ })(),
    } } as unknown as Client;
  const cli = new GoalIngress(f.principals.transactions, f.commands, operator, fixtureDeployment.environmentId, f.policy);
  const lines: string[] = [];
  const listDenied = await withReceipts(f, () => cli.operatorCli(f.contexts.bEmployee, ['list'], line => lines.push(line)));
  assert.ok(listDenied.error instanceof PolicyDenied, String(listDenied.error));
  assert.deepEqual(listDenied.rows.map(row => [row.operation, row.outcome, row.scope_id]), [['scope.read', 'deny', scopeKey(productB)]]);
  const listed = await withReceipts(f, () => cli.operatorCli(f.contexts.bOwner, ['list'], line => lines.push(line)));
  assert.equal(listed.error, undefined, String(listed.error));
  assert.deepEqual(listed.rows, [receipt('scope.read', 'allow', 'allow', productB, 'bOwner')]);
  const redriveDenied = await withReceipts(f, () => cli.redrive(f.contexts.bEmployee, f.paths.b, parked));
  assert.ok(redriveDenied.error instanceof PolicyDenied, String(redriveDenied.error));
  assert.deepEqual({ rows: redriveDenied.rows.map(row => [row.operation, row.outcome]), redrives }, { rows: [['goal.redrive', 'deny']], redrives: [] });
  const redriven = await withReceipts(f, () => cli.redrive(f.contexts.bOwner, f.paths.b, parked));
  assert.equal(redriven.error, undefined, String(redriven.error));
  assert.deepEqual({ rows: redriven.rows.map(row => [row.operation, row.outcome]), redrives }, { rows: [['goal.redrive', 'allow']], redrives: [REDRIVE_SIGNAL] });
  // goal.control.owner allow: the GoGo Owner stops its own Goal (last, because it ends the Goal).
  const stopped = await withReceipts(f, () => f.ingress.submit(f.contexts.gogoOwner, { kind: 'goal_control', control: { kind: 'stop' },
    path: f.paths.gogo, commandId: 's5-owner-stop', eventId: 's5-owner-stop', correlationId: 's5-owner-stop', expectedRevision: 1 }));
  assert.equal(stopped.error, undefined, String(stopped.error));
  assert.deepEqual(stopped.rows, [receipt('goal.control.owner', 'allow', 'allow', gogo, 'gogoOwner', 's5-owner-stop')]);
  assert.deepEqual(await unlinkedCommands(admin), []);
}

// G4S5-F-01: every registry operation must have an executed allow and an executed deny at a production entry point.
// No list, title or disposition substitutes for a case; an operation without both outcomes fails here.
function registryCoverage(f: Fixture) {
  return OPERATION_REGISTRY.map(row => row.operationId)
    .filter(operation => !(f.covered.get(operation)?.has('allow') && f.covered.get(operation)?.has('deny'))).sort();
}

export async function s5PolicyCases(t: TestContext, db: S5Database) {
  const f = await seedS5(db);
  try {
    await t.test('I-MTX-1 synthetic-principal RLS matrix under v2_app', async child => {
      assert.deepEqual(await matrixCase(f, child), []);
    });
    await t.test('I-SW-1 one connection carries no tenant setting, order proof or row across a commit', () => switchCase(f));
    await t.test('I-B-1 Product B gets cross_scope_resource for an existing and an absent GoGo Goal', () => crossTenantPolicyCase(f));
    await t.test('I-B-2 Product B reads no GoGo row raw or through ContextCollection', child => crossTenantEvidenceCase(f, child.signal));
    await t.test('I-REV-2 a revoked grant empties the warm evidence cache path with zero reader calls',
      child => cacheRevocationCase(f, child.signal));
    await t.test('I-ESC-1 signing, consuming and role narrowing leave every v2 table unchanged', () => escalationCase(f));
    await t.test('I-GATE-1 entry points write exactly one linked receipt and workflow_block stays internal',
      child => gateCase(f, child.signal));
    await t.test('I-GATE-1 every registry operation has an executed allow and deny at an entry point', () => {
      assert.deepEqual(registryCoverage(f), []);
    });
  } finally {
    await f.cleanup();
  }
}
