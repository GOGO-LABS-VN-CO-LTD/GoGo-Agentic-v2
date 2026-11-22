import assert from 'node:assert/strict';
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
import { ArtifactEncryption } from '../../src/persistence/brain.ts';
import { Commands } from '../../src/persistence/commands.ts';
import type { IngressPolicy } from '../../src/persistence/ingress-policy.ts';
import { FileDenialJournal, Recovery } from '../../src/persistence/journal.ts';
import { PolicyDenied, PolicyGate, PrincipalBroker } from '../../src/persistence/policy.ts';
import { scopeKey, scopeParts, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../../src/persistence/postgres.ts';
import { GoalIngress } from '../../src/temporal/ingress.ts';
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

async function denialOf(work: Promise<unknown>): Promise<PolicyDenied> {
  const error = await work.then(() => assert.fail('expected a policy denial'), (failure: unknown) => failure);
  assert.ok(error instanceof PolicyDenied, String(error));
  return error;
}

async function receiptOf(admin: ConnectionPool, denial: PolicyDenied) {
  return (await withConnection(admin, sql => sql.query(
    'SELECT operation,outcome,code,scope_id FROM v2.policy_decisions WHERE decision_id=$1', [denial.decisionId]))).rows;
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
  const goalGrants = new Map<string, Extract<Grant, { kind: 'direct' }>>();
  const paths = { gogo: { scope: gogo, goalId: 's5-gogo-goal' }, b: { scope: productB, goalId: 's5-b-goal' } } as const;
  await provision(db.admin, async sql => {
    for (const brain of BRAINS) await seedBrain(sql, brain);
    await storeGrant(sql, companyRead, contexts.companyOwner);
    await storeGrant(sql, bEvidence, contexts.bOwner);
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
  return { db, journal, recovery, contexts, principals, policy, commands, ingress, signals, paths, create, companyRead,
    broker: fixtureBroker(db.app, journal), cleanup: () => rm(directory, { recursive: true, force: true }) };
}

// I-MTX-1 cell expectations: written by hand from the migrations' GRANT and POLICY text, then checked against one observed
// run (any difference was traced to its migration before it was pinned). The test never reads pg_policies back.
// 'none': v2_app holds no table privilege, so every principal gets 42501 permission denied.
// rows(privileges): the principal sees (or updates/deletes) its own scope's rows iff it holds one of these privileges;
//   `roles` narrows by role, `actor` to rows the principal wrote itself, `acl` to principals on the document ACL.
// insert(privileges): a scope_id-only INSERT into the principal's own scope passes RLS (fails later, 23502) iff it holds one;
//   'checked' = the WITH CHECK needs more columns than scope_id, so the probe is refused by RLS for everyone.
// 'unseeded': privileged and RLS-scoped, but S5 seeds no row, so only the empty result is asserted (listed in the artifact).
// Every principal: 0 rows of any other scope, and an INSERT into another scope is refused by RLS or privilege.
type Op = 'select' | 'insert' | 'update' | 'delete';
type Rows = { readonly kind: 'rows'; readonly privileges: readonly Privilege[]; readonly roles?: readonly Role[];
  readonly actor?: true; readonly acl?: true };
type Cell = { readonly kind: 'none' } | { readonly kind: 'unseeded' } | Rows
  | { readonly kind: 'insert'; readonly privileges: readonly Privilege[] | 'checked' };
type TableRule = Readonly<Record<Op, Cell>>;
const none: Cell = { kind: 'none' };
const unseeded: Cell = { kind: 'unseeded' };
const rows = (privileges: readonly Privilege[], extra: Omit<Rows, 'kind' | 'privileges'> = {}): Rows => ({ kind: 'rows', privileges, ...extra });
const insert = (privileges: readonly Privilege[] | 'checked'): Cell => ({ kind: 'insert', privileges });
const rule = (select: Cell, add: Cell = none, update: Cell = none, remove: Cell = none): TableRule =>
  ({ select, insert: add, update, delete: remove });
const command = insert(['command']);
const checked = insert('checked');
const acl = rule(rows(['read'], { acl: true }));
const goalReaders = rows(['goal_read', 'command', 'dispatch']);
export const S5_TABLE_RULES: Readonly<Record<string, TableRule>> = {
  action_intents: rule(unseeded, command), approvals: rule(unseeded, checked),
  artifact_documents: acl, artifacts: acl, audit: rule(rows(['goal_read', 'command']), checked),
  benchmark_records: rule(unseeded, command), brain_turn_records: rule(unseeded, command), brains: rule(rows(['read'])),
  checkpoints: rule(unseeded, command), chunks: acl, delivery_attempts: rule(unseeded, checked, unseeded),
  denials: rule(none), deployment: rule(none), document_acl: rule(none), documents: acl,
  effect_receipts: rule(unseeded, insert(['dispatch'])), execution_bindings: rule(unseeded), executions: rule(unseeded, command),
  findings: rule(unseeded, command), g3_reservations: rule(unseeded),
  goal_heads: rule(goalReaders, command, rows(['command', 'dispatch'])), goals: rule(goalReaders, command),
  grant_epochs: rule(none), grants: rule(none), identity_bindings: rule(none),
  inbox: rule(rows(['command'], { actor: true }), checked), leases: rule(unseeded, command, unseeded),
  memberships: rule(none), memory_identities: rule(none), memory_versions: acl,
  outbox: rule(rows(['command', 'jobs', 'dispatch']), command, rows(['jobs'])),
  owner_question_answers: rule(unseeded), owner_replan_requests: rule(unseeded, checked),
  owner_review_responses: rule(unseeded, checked), owner_reviews: rule(unseeded, checked),
  owner_run_requirements: rule(unseeded, checked), plan_critique_drafts: rule(unseeded), plan_critique_entries: rule(unseeded),
  plan_tasks: rule(unseeded, command), plan_versions: rule(unseeded, command),
  policy_decisions: rule(rows(['goal_read'], { roles: ['owner', 'admin'] })),
  reasoning_content: rule(unseeded, command), reasoning_legacy_content: rule(none),
  reasoning_notices: rule(unseeded, command, unseeded), reasoning_requests: rule(unseeded), reasoning_retries: rule(unseeded),
  reasoning_segments: rule(unseeded, command, unseeded, unseeded), reasoning_turns: rule(unseeded, command),
  reasoning_windows: rule(unseeded), recovery_gate: rule(none), replan_decisions: rule(unseeded, command),
  replan_resolutions: rule(unseeded, checked), replan_triggers: rule(unseeded, command), scopes: rule(none),
  source_acl: rule(none), sources: acl, task_fences: rule(unseeded, command), tool_enablement: rule(unseeded),
  tool_manifests: rule(unseeded), usage_ledger: rule(unseeded, insert(['finance'])),
  usage_reservations: rule(unseeded, insert(['finance'])), workflow_steps: rule(unseeded, command),
};

const OPS: readonly Op[] = ['select', 'insert', 'update', 'delete'];
type Observed = { code: string; own?: number; foreign?: number };
type Table = { name: string; scoped: boolean; first: string; updatable: string | null };

async function probeCell(sql: Sql, table: Table, op: Op, foreign: string, own: string): Promise<Observed> {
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
      if (!table.scoped) {
        await sql.query(`INSERT INTO ${target} DEFAULT VALUES`);
        return { code: 'ok' };
      }
      // RLS WITH CHECK runs before NOT NULL and CHECK constraints: rls = refused by policy, 23502 = policy passed.
      const codes: string[] = [];
      for (const scope of [foreign, own]) {
        await sql.query('SAVEPOINT s5_insert');
        try {
          await sql.query(`INSERT INTO ${target} (scope_id) VALUES ($1)`, [scope]);
          codes.push('ok');
        } catch (error) {
          codes.push(errorCode(error));
        } finally {
          await sql.query('ROLLBACK TO SAVEPOINT s5_insert');
        }
      }
      return { code: codes.join('/') };
    }
    const column = table.updatable ?? table.first;
    const returning = table.scoped ? 'scope_id' : 'NULL AS scope_id';
    const result = op === 'update'
      ? await sql.query(`UPDATE ${target} SET ${column} = ${column} RETURNING ${returning}`)
      : await sql.query(`DELETE FROM ${target} RETURNING ${returning}`);
    const changed = result.rows as { scope_id: unknown }[];
    return { code: 'ok', own: changed.filter(row => row.scope_id === own).length,
      foreign: changed.filter(row => row.scope_id !== own).length };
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

// The cell a principal must observe for one table and operation.
function expected(cell: Cell, op: Op, name: Name, scoped: boolean, ownRows: number, actorRows: number, onAcl: boolean): Observed {
  const seat: Seat = S5_PRINCIPALS[name];
  if (cell.kind === 'none') return { code: op === 'insert' && scoped ? 'privilege/privilege' : 'privilege' };
  if (cell.kind === 'insert') {
    const passes = cell.privileges !== 'checked' && cell.privileges.some(value => seat.privileges.includes(value));
    return { code: passes ? 'rls/23502' : 'rls/rls' };
  }
  if (cell.kind === 'unseeded') return { code: 'ok', own: 0, foreign: 0 };
  const allowed = cell.privileges.some(value => seat.privileges.includes(value))
    && (!cell.roles || cell.roles.includes(seat.role)) && (!cell.acl || onAcl);
  return { code: 'ok', own: allowed ? (cell.actor ? actorRows : ownRows) : 0, foreign: 0 };
}

async function matrixCase(f: Fixture) {
  const { db } = f;
  const catalog = await withConnection(db.admin, sql => sql.query(`SELECT c.relname AS name,
      EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname='scope_id' AND a.attgenerated=''
        AND NOT a.attisdropped) AS scoped,
      (SELECT quote_ident(attname) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
        AND a.attgenerated='' ORDER BY attnum LIMIT 1) AS first,
      (SELECT quote_ident(min(column_name)) FROM information_schema.column_privileges p WHERE p.table_schema='v2'
        AND p.table_name=c.relname AND p.grantee='v2_app' AND p.privilege_type='UPDATE') AS updatable
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='v2' AND c.relkind IN ('r','p') ORDER BY 1`));
  const tables = catalog.rows as Table[];
  // Completeness: a table without an authored expectation fails, and so does an expectation for a table that is gone.
  assert.deepEqual(tables.map(table => table.name).filter(name => !Object.hasOwn(S5_TABLE_RULES, name)), [],
    'v2 tables with no I-MTX-1 expectation');
  assert.deepEqual(Object.keys(S5_TABLE_RULES).filter(name => !tables.some(table => table.name === name)), [],
    'I-MTX-1 expectations for missing tables');
  const counts = await withConnection(db.admin, async sql => {
    const result: Record<string, { scope: string; principal: string | null; n: number }[]> = {};
    for (const table of tables) {
      if (!table.scoped) continue;
      const principal = (await sql.query(`SELECT 1 FROM pg_attribute WHERE attrelid=$1::regclass AND attname='principal_id'`,
        [`v2.${table.name}`])).rowCount ? 'principal_id' : 'NULL';
      result[table.name] = (await sql.query(`SELECT scope_id AS scope, ${principal}::text AS principal, count(*)::int AS n
        FROM v2.${table.name} GROUP BY 1,2`)).rows as { scope: string; principal: string | null; n: number }[];
    }
    return result;
  });
  const mismatches: string[] = [];
  const matrix: Record<string, Record<string, Record<Op, Observed>>> = {};
  for (const name of NAMES) {
    const context = f.contexts[name];
    const own = scopeKey(context.principal.scope);
    const foreign = scopeKey(own === scopeKey(gogo) ? productB : gogo);
    const cells = await f.broker.run(context, { purpose: 'command', action: 'read' }, async sql => {
      const observed: Record<string, Record<Op, Observed>> = {};
      for (const table of tables) {
        const row = {} as Record<Op, Observed>;
        for (const op of OPS) row[op] = await probeCell(sql, table, op, foreign, own);
        observed[table.name] = row;
      }
      throw new Rollback(observed);
    }).then(() => assert.fail('matrix transaction committed'), (error: unknown) => {
      if (error instanceof Rollback) return error.value as Record<string, Record<Op, Observed>>;
      throw error;
    });
    matrix[name] = cells;
    // The ACL that matters for own-scope rows is the one on the principal's own scope's document.
    const onAcl = BRAINS.some(brain => scopeKey(brain.scope) === own
      && (brain.owner === name || (brain.readers as readonly Name[]).includes(name)));
    for (const table of tables) {
      const seeded = counts[table.name] ?? [];
      const ownRows = seeded.filter(entry => entry.scope === own).reduce((sum, entry) => sum + entry.n, 0);
      const actorRows = seeded.filter(entry => entry.scope === own && entry.principal === principalId(name))
        .reduce((sum, entry) => sum + entry.n, 0);
      for (const op of OPS) {
        const cell = S5_TABLE_RULES[table.name]![op];
        const want = expected(cell, op, name, table.scoped, ownRows, actorRows, onAcl);
        if (canonicalDigest(want) !== canonicalDigest(cells[table.name]![op])) {
          mismatches.push(`${table.name}.${op}.${name}: expected ${JSON.stringify(want)} observed ${JSON.stringify(cells[table.name]![op])}`);
        }
      }
    }
  }
  // An 'unseeded' cell claims nothing about isolation: it must stay unseeded, or it needs a real expectation.
  for (const [table, rule] of Object.entries(S5_TABLE_RULES)) {
    if (OPS.some(op => rule[op].kind === 'unseeded') && (counts[table] ?? []).length) mismatches.push(`${table}: seeded but marked unseeded`);
  }
  if (process.env.V2_S5_MATRIX_OUT) {
    await writeFile(process.env.V2_S5_MATRIX_OUT, JSON.stringify({ commit: process.env.GITHUB_SHA ?? 'local',
      unseeded: Object.keys(S5_TABLE_RULES).filter(table => OPS.some(op => S5_TABLE_RULES[table]![op].kind === 'unseeded')),
      counts, matrix }, null, 1));
  }
  return mismatches;
}

const SETTINGS = ['actor', 'principal', 'root_kind', 'root_id', 'workspace', 'product', 'purpose', 'action', 'epoch', 'role',
  'watermark', 'head', 'session', 'environment', 'policy', 'channel', 'order_lineage', 'order_sequence', 'order_token'];

// I-SW-1 (T-7b): one physical connection; the read in the gap after a commit and before the next bind sees nothing.
async function switchCase(f: Fixture) {
  const broker = fixtureBroker(f.db.single, f.journal);
  const gap = () => withConnection(f.db.single, async sql => {
    const pid = Number((await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid);
    const goals = (await sql.query('SELECT scope_id FROM v2.goals')).rowCount;
    const settings = (await sql.query(`SELECT name, coalesce(current_setting('v2.' || name, true), '') AS value
      FROM unnest($1::text[]) AS name ORDER BY name`, [SETTINGS])).rows as { name: string; value: string }[];
    return { pid, goals, set: settings.filter(row => row.value !== '').map(row => row.name) };
  });
  const bound = (name: 'gogoOwner' | 'bOwner') => broker.run(f.contexts[name], { purpose: 'command', action: 'read' }, async sql => ({
    pid: Number((await sql.query('SELECT pg_backend_pid() AS pid')).rows[0]?.pid),
    scopes: (await sql.query('SELECT scope_id FROM v2.goals ORDER BY scope_id')).rows.map(row => String(row.scope_id)),
  }));
  const a = await bound('gogoOwner');
  assert.deepEqual(a.scopes, [scopeKey(gogo)]);
  const first = await gap();
  assert.equal(first.pid, a.pid, 'the gap read must run on the same backend');
  assert.deepEqual({ goals: first.goals, set: first.set }, { goals: 0, set: [] });
  const b = await bound('bOwner');
  assert.equal(b.pid, a.pid);
  assert.deepEqual(b.scopes, [scopeKey(productB)]);
  assert.deepEqual((({ goals, set }) => ({ goals, set }))(await gap()), { goals: 0, set: [] });
  assert.deepEqual((await bound('gogoOwner')).scopes, [scopeKey(gogo)]);
}

// I-B-1 (T-4a): B's denial code does not depend on whether the GoGo Goal exists.
async function crossTenantPolicyCase(f: Fixture) {
  const { admin } = f.db;
  const absent = { scope: gogo, goalId: 's5-absent-goal' };
  const before = await writeSet(admin, ['policy_decisions']);
  const signals = f.signals.length;
  const codes = [];
  for (const target of [f.paths.gogo, absent]) {
    for (const attempt of [() => f.ingress.status(f.contexts.bOwner, target),
      () => f.ingress.submit(f.contexts.bOwner, { kind: 'goal_control', control: { kind: 'stop' }, path: target,
        commandId: 's5-b-stop-' + target.goalId, eventId: 's5-b-stop-' + target.goalId, correlationId: 's5-b-stop', expectedRevision: 1 })]) {
      codes.push(await receiptOf(admin, await denialOf(attempt())));
    }
  }
  const deny = (operation: string) => ({ operation, outcome: 'deny', code: 'cross_scope_resource', scope_id: scopeKey(productB) });
  assert.deepEqual(codes, [[deny('goal.read')], [deny('goal.control.owner')], [deny('goal.read')], [deny('goal.control.owner')]]);
  assert.deepEqual(await writeSet(admin, ['policy_decisions']), before);
  assert.equal(f.signals.length, signals);
  // Positive control: the same B principal reads its own Goal.
  assert.equal((await f.ingress.status(f.contexts.bOwner, f.paths.b)).commandRevision, 1);
}

type Counting = { observe: number; read: number };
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
  const api = new ContextCollector(f.principals.transactions, { read: 'verify', export: 'verify' }, registeredEvidence(registered),
    receipt => receipts.push(receipt), f.policy);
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
  const counts = { observe: 0, read: 0 };
  const { api, receipts } = collector(f, f.paths.b, [{ scope: gogo }, { scope: productB }], counts);
  const item = (scope: Scope) => ({ scope, brain: brainId, ref: artifact });
  await assert.rejects(api.use(f.contexts.bOwner, f.paths.b, [item(gogo)], 'citation', signal,
    () => assert.fail('GoGo evidence reached B')), /evidence_denied/);
  assert.deepEqual(counts, { observe: 0, read: 0 });
  assert.deepEqual(receipts.map(receipt => receipt.code), ['evidence_denied']);
  // evidence.read is a shared read, so the scope step admits it and the missing grant refuses it; the receipt stays in B's scope.
  const denied = await decisions(f.db.admin, `operation='evidence.read' AND principal_id=$1`, [principalId('bOwner')]);
  assert.deepEqual(denied, [{ operation: 'evidence.read', outcome: 'deny', code: 'grant_invalid_or_expired', command_id: null,
    scope_id: scopeKey(productB) }]);
  // Positive control: B reads its own document through the same collector.
  const own = await api.use(f.contexts.bOwner, f.paths.b, [item(productB)], 'citation', signal, items => items.map(entry => entry.bytes));
  assert.deepEqual(own, [bytes]);
  assert.ok(counts.read === 1 && counts.observe === 2);
}

// I-REV-2: revocation reaches a warm byte cache; the revoked read makes zero reader calls.
async function cacheRevocationCase(f: Fixture, signal: AbortSignal) {
  const counts = { observe: 0, read: 0 };
  const grant = refOf(f.companyRead);
  const { api, receipts } = collector(f, f.paths.gogo, [{ scope: organization, grant }], counts);
  const item = [{ scope: organization, brain: brainId, ref: artifact }];
  const read = () => api.use(f.contexts.gogoEmployee, f.paths.gogo, item, 'citation', signal, items => items.map(entry => entry.bytes));
  assert.deepEqual(await read(), [bytes]);
  assert.deepEqual(counts, { observe: 2, read: 1 });
  assert.deepEqual(await read(), [bytes]);
  assert.deepEqual(counts, { observe: 4, read: 1 }, 'the second read is served from the warm cache');
  const receiptsOf = () => decisions(f.db.admin, `operation='evidence.read' AND principal_id=$1 AND outcome='deny'`,
    [principalId('gogoEmployee')]);
  assert.deepEqual(await receiptsOf(), []);
  await f.recovery.apply({ kind: 'revoke_grant', scope: organization, targetId: grant.grantId, commandId: 's5-revoke-company-read' });
  await assert.rejects(read(), /evidence_denied/);
  assert.deepEqual(counts, { observe: 4, read: 1 }, 'a revoked read must not reach the reader');
  assert.deepEqual(receipts.map(receipt => receipt.code), ['evidence_denied']);
  // The policy gate itself refused it: one deny receipt, in the caller's scope.
  assert.deepEqual((await receiptsOf()).map(row => ({ outcome: row.outcome, scope_id: row.scope_id })),
    [{ outcome: 'deny', scope_id: scopeKey(gogo) }]);
}

// I-ESC-1: signing, consuming and role narrowing, each proved as an empty write-set across every v2 table.
async function escalationCase(f: Fixture) {
  const { admin } = f.db;
  const keys = [scopeKey(gogo), f.paths.gogo.goalId];
  const control = { purpose: 'command', action: 'read' } as const;
  const sign = (name: Name) => f.broker.run(f.contexts[name], control, sql => sql.query(`INSERT INTO v2.approvals
      (scope_id,goal_id,plan_id,task_id,approval_id,callback_id,command_id,plan_digest,decision_sequence,body)
      VALUES ($1,$2,'s5-plan',NULL,$3,$3,$3,$4,1,$5)`, [...keys, 's5-sign-' + name, sha256('s5-plan'),
    { owner: f.contexts[name].principal.subject, approvalId: 's5-sign-' + name }]));
  // Snapshot first, then run: the write-set comparison is the primary assertion, the error code identifies the guard.
  const refused = async (work: () => Promise<unknown>, message: RegExp) => {
    const before = await writeSet(admin);
    const error = await work().then(() => undefined, (failure: unknown) => failure as Error & { code?: string });
    assert.deepEqual(changedTables(before, await writeSet(admin)), []);
    assert.ok(error, 'expected a refusal matching ' + String(message));
    assert.ok(message.test(error.message) && error.code === '42501', String(error));
  };
  // T-6a: only the Goal Owner passes the signing policy; everyone else is refused by RLS before any constraint.
  for (const name of ['gogoEmployee', 'service', 'developer'] as const) await refused(() => sign(name), /row-level security/);
  await assert.rejects(sign('gogoOwner'), (error: Error & { code?: string }) => error.code !== '42501');
  // T-6b: the four admission guards, each refusing its own case.
  await refused(() => f.broker.run(f.contexts.service, control, sql => sql.query(
    `INSERT INTO v2.goal_heads (scope_id,goal_id,admission_open) VALUES ($1,'s5-open-insert',true)`, [scopeKey(gogo)])),
  /admission_head_must_start_closed/);
  const open = (name: Name, order?: { lineage: string; sequence: number; token: string }) => f.broker.run(f.contexts[name],
    { ...control, ...(order && { order }) }, sql => sql.query(
      'UPDATE v2.goal_heads SET admission_open=true WHERE (scope_id,goal_id)=($1,$2)', keys));
  await refused(() => open('gogoOwner'), /admission_worker_required/);
  await refused(() => open('service'), /workflow_order_required/);
  const order = { lineage: '00000000-0000-4000-8000-000000000015', sequence: 1, token: sha256('s5-order') };
  await withConnection(admin, sql => sql.query(`UPDATE v2.goal_heads SET workflow_lineage=$3,workflow_sequence=$4,workflow_token=$5,
    workflow_phase='planning',workflow_approval_requested=true WHERE (scope_id,goal_id)=($1,$2)`,
  [...keys, order.lineage, order.sequence, order.token]));
  try {
    await refused(() => open('service', order), /current_owner_approval_required/);
  } finally {
    await withConnection(admin, sql => sql.query(`UPDATE v2.goal_heads SET workflow_lineage=NULL,workflow_sequence=0,
      workflow_token=NULL,workflow_phase=NULL,workflow_approval_requested=false WHERE (scope_id,goal_id)=($1,$2)`, keys));
  }
  // T-6c: the employee holds the DB privilege `command` (its own-scope outbox INSERT passes RLS) ...
  await assert.rejects(f.broker.run(f.contexts.gogoEmployee, control, sql => sql.query(
    'INSERT INTO v2.outbox (scope_id) VALUES ($1)', [scopeKey(gogo)])), { code: '23502' });
  // ... but the role policy refuses the Owner control at the real entry point, with nothing written but the deny receipt.
  const before = await writeSet(admin, ['policy_decisions']);
  const signals = f.signals.length;
  const denial = await denialOf(f.ingress.submit(f.contexts.gogoEmployee, { kind: 'goal_control', control: { kind: 'stop' },
    path: f.paths.gogo, commandId: 's5-employee-stop', eventId: 's5-employee-stop', correlationId: 's5-employee-stop', expectedRevision: 1 }));
  assert.deepEqual(await receiptOf(admin, denial), [{ operation: 'goal.control.owner', outcome: 'deny', code: 'role_not_allowed',
    scope_id: scopeKey(gogo) }]);
  assert.deepEqual(changedTables(before, await writeSet(admin, ['policy_decisions'])), []);
  assert.equal(f.signals.length, signals);
}

// I-GATE-1 at the real PostgreSQL entry points: an allowed call commits exactly one linked allow receipt, a denied call
// commits one deny receipt and nothing else; the internal workflow_block command stays unreachable from public entry points.
async function gateCase(f: Fixture) {
  const { admin } = f.db;
  const created = await decisions(admin, 'command_id = ANY($1)', [['s5-gogo-create', 's5-b-create']]);
  assert.deepEqual(created, [
    { operation: 'goal.create', outcome: 'allow', code: 'allow', command_id: 's5-b-create', scope_id: scopeKey(productB) },
    { operation: 'goal.create', outcome: 'allow', code: 'allow', command_id: 's5-gogo-create', scope_id: scopeKey(gogo) },
  ]);
  const inbox = await withConnection(admin, sql => sql.query(`SELECT scope_id,command_id FROM v2.inbox
    WHERE command_id = ANY($1) ORDER BY command_id`, [['s5-gogo-create', 's5-b-create']]));
  assert.deepEqual(inbox.rows, [{ scope_id: scopeKey(productB), command_id: 's5-b-create' },
    { scope_id: scopeKey(gogo), command_id: 's5-gogo-create' }]);
  const path = { scope: productB, goalId: 's5-b-gate' };
  const before = await writeSet(admin, ['policy_decisions']);
  const signals = f.signals.length;
  const denial = await denialOf(f.ingress.submit(f.contexts.bEmployee, f.create('bOwner', path, 's5-b-gate-employee')));
  assert.deepEqual(await receiptOf(admin, denial), [{ operation: 'goal.create', outcome: 'deny', code: 'grant_invalid_or_expired',
    scope_id: scopeKey(productB) }]);
  assert.deepEqual(changedTables(before, await writeSet(admin, ['policy_decisions'])), []);
  assert.equal(f.signals.length, signals);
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
}

export async function s5PolicyCases(t: TestContext, db: S5Database) {
  const f = await seedS5(db);
  try {
    await t.test('I-MTX-1 synthetic-principal RLS matrix under v2_app', async () => {
      assert.deepEqual(await matrixCase(f), []);
    });
    await t.test('I-SW-1 one connection carries no tenant setting or row across a commit', () => switchCase(f));
    await t.test('I-B-1 Product B gets cross_scope_resource for an existing and an absent GoGo Goal', () => crossTenantPolicyCase(f));
    await t.test('I-B-2 Product B reads no GoGo row raw or through ContextCollection', child => crossTenantEvidenceCase(f, child.signal));
    await t.test('I-REV-2 a revoked grant empties the warm evidence cache path with zero reader calls',
      child => cacheRevocationCase(f, child.signal));
    await t.test('I-ESC-1 signing, consuming and role narrowing leave every v2 table unchanged', () => escalationCase(f));
    await t.test('I-GATE-1 entry points write exactly one linked receipt and workflow_block stays internal', () => gateCase(f));
  } finally {
    await f.cleanup();
  }
}

