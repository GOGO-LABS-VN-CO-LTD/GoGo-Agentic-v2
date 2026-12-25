import { execFileSync } from 'node:child_process';
import { createHash, createHmac, createPublicKey, pbkdf2Sync, randomBytes, verify } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, mkdtemp, open, readFile, realpath, rename, rm, symlink } from 'node:fs/promises';
import { userInfo } from 'node:os';
import type { UserInfo } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { z } from 'zod';
import { SignedDeploymentTransitionSchema, SignedTelegramTransitionSchema } from '../src/contracts/deployment-transition.ts';
import { canonicalDigest, canonicalize, sha256 } from '../src/contracts/digests.ts';
import { pilotEnvironmentId } from '../src/contracts/g5-pilot-policy.ts';
import { ToolManifestSchema } from '../src/contracts/expansion.ts';
import { rolePolicyDigest, RolePolicySchema } from '../src/contracts/policy.ts';
import { digest, DomainDenial, id, ProductSchema, revision, sameScope, sameSubject, SubjectSchema } from '../src/contracts/scope.ts';
import { assertPilotWindowHint, pilotPlanningWindow } from '../src/entry/g5-pilot-dispatch-config.ts';
import { pilotOwnerGateOpen } from '../src/entry/g5-pilot-planning.ts';
import { requireG5AppLogin } from '../src/entry/g5-app-login.ts';
import { sandboxGitHubReadback } from '../src/execution/internal/github-publish.ts';
import { readBrainInventoryPin } from '../src/persistence/brain-inventory-pin.ts';
import { DeploymentTransitionDenied, readTelegramBaseline, readTelegramTransitionReceipt, requireTelegramPolicyPair,
  transitionDeployment, transitionMigrationDigest, transitionTelegramPolicy } from '../src/persistence/deployment-transition.ts';
import { pilotRequestNamespace, workflowKey } from '../src/persistence/commands.ts';
import { opaqueWorkflowId } from '../src/temporal/wire.ts';
import { loadBrainFirstInventory, verifyBrainInventory } from '../src/persistence/brain-inventory-verifier.ts';
import { g5OwnerSpkiDigest, g5WorkerSpkiDigest, parseG5WorkerPublicKey, readG5OwnerKey, verifyG5RunRenewalSignature,
  requireG5OwnerKeyPin, requireG5WorkerKeyPin } from '../src/persistence/g5-owner-key.ts';
import { FileDenialJournal, genesis, Recovery } from '../src/persistence/journal.ts';
import { PolicyDenied } from '../src/persistence/policy.ts';
import { PrincipalBroker, requirePrincipalOrigin } from '../src/persistence/principal-broker.ts';
import { checkDefaultMigrationHistory, JournalHeadSchema, migrate, postgresPool, requireTransaction, scopeKey, scopeParts, transaction,
  withConnection } from '../src/persistence/postgres.ts';
import type { ConnectionPool, Sql } from '../src/persistence/postgres.ts';
import { launcherTool, pilotBudgetDigest, PilotBudgetWindowSchema, loadRouteRegistry } from '../src/reasoning/routes.ts';
import { parsePilotDsn } from './g5-loopback.ts';
import { readTemporal, renderTemporalConfig, temporalSchema } from './g5-pilot-temporal.ts';
import { permitted, pilotDispatchSchema, pilotPlanPath, PilotBlocked, runPilotDispatch } from './g5-pilot-dispatch.ts';

const bindingSchema = z.strictObject({
  subject: SubjectSchema, externalId: z.string().min(1).max(512), epoch: revision,
  proofFile: z.string().min(1), publicKeyFile: z.string().min(1),
});
const proofClaims = z.strictObject({
  channel: z.enum(['cli', 'worker']), externalId: bindingSchema.shape.externalId,
  sessionId: id, subject: SubjectSchema, scope: ProductSchema, environmentId: id,
  policyDigest: digest, expiresAt: z.iso.datetime(),
});
const proofSchema = z.strictObject({ claims: proofClaims, signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/u) });
export const configSchema = z.strictObject({
  environmentId: id, rolePolicy: RolePolicySchema, policyDigest: digest, scope: ProductSchema,
  identities: z.strictObject({ owner: bindingSchema.partial({ publicKeyFile: true }), worker: bindingSchema }),
  database: z.strictObject({
    bootstrap: z.string().min(1).optional(), migrator: z.string().min(1).optional(),
    provision: z.string().min(1).optional(), control: z.string().min(1).optional(),
    app: z.string().min(1), recovery: z.string().min(1).optional(), verifier: z.string().min(1).optional(),
    verification: z.string().min(1).optional(), doctor: z.string().min(1),
    // #246: optional opt-in. The custody file holds the g5_delegation_issuer DSN; commission creates and checks the login.
    delegationAttestor: z.string().min(1).optional(),
    delegationIssuer: z.string().min(1).optional(),
  }),
  custody: z.strictObject({ directory: z.string().min(1), witness: z.string().min(1), keyFile: z.string().min(1) }),
  legacyDeploymentReceiptDigest: digest.optional(),
  inventory: z.strictObject({ artifact: z.string().min(1), signature: z.string().min(1) }),
  temporal: temporalSchema,
  dispatch: pilotDispatchSchema.optional(),
  githubReadbackApiOrigin: z.url().optional(),
  githubReadbackTokenFile: z.string().refine(isAbsolute).optional(),
});
export type PilotConfig = z.infer<typeof configSchema>;
const loginNames = {
  migrator: 'g5_migrate', provision: 'g5_provision', control: 'g5_control',
  app: 'g5_exec_app', recovery: 'g5_recovery', verifier: 'g5_inventory_verifier', verification: 'g5_check_ingest', doctor: 'g5_doctor',
  delegationAttestor: 'g5_delegation_attestor',
  delegationIssuer: 'g5_delegation_issuer',
} as const;
const purpose = 'g5-readiness';
const dispatchLengths = { renew: 4, 'renew-export': 8, prepare: 2, review: 3, approve: 7, 'run-card': 4, run: 7, 'await-claim': 6, revoke: 4, export: 6,
  'resume-checkpoint': 3, 'resume-claim': 9, handover: 7, status: 6,
  attest: 7, 'attest-export': 9, 'attest-import': 8, receipt: 6, reconcile: 6, 'adopt-readback': 6, finalize: 5, abandon: 6, quarantines: 5,
  'quarantine-reject': 8, 'quarantine-adopt': 9, 'cancel-attempt': 6, 'release-stopped-claim': 4, 'close-unadmitted-goal': 4, 'relay-notices': 2,
  'bind-telegram': 5, 'bind-telegram-intake': 2, 'reissue-caller-grants': 4, 'issue-grant': 4, 'record-verification': 4, replan: 4, 'prepare-replan': 4, 'replan-owner-evidence': 4 };

class PilotFailure extends Error {}
function requireCheck(condition: unknown, check: string): asserts condition {
  if (!condition) throw new PilotFailure(check);
}
async function check<T>(name: string, work: () => Promise<T>): Promise<T> {
  try { return await work(); }
  catch (error) {
    if (error instanceof PilotFailure || error instanceof PilotBlocked) throw error;
    throw new PilotFailure(name);
  }
}

export async function readPilotSecret(path: string): Promise<Buffer> {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.uid !== process.getuid?.() || ![0o400, 0o600].includes(info.mode & 0o7777)) {
      throw new Error('private_file');
    }
    return await file.readFile();
  } finally { await file.close(); }
}

async function workerIssuer(config: PilotConfig): Promise<KeyObject> {
  const path = config.dispatch?.attempt?.workerProofPublicKey;
  requireCheck(path, 'worker_key_pin');
  return parseG5WorkerPublicKey(await readPilotSecret(path));
}

export async function verifiedIdentity(config: PilotConfig, role: 'owner' | 'worker', pinnedKey?: KeyObject) {
  const binding = config.identities[role];
  async function readCommissionKey() {
    requireCheck(binding.publicKeyFile, role + '_credential');
    const pem = (await readPilotSecret(binding.publicKeyFile)).toString('utf8');
    requireCheck(pem.startsWith('-----BEGIN PUBLIC KEY-----'), role + '_credential');
    return createPublicKey(pem);
  }
  const key = pinnedKey ?? await readCommissionKey();
  const proof = proofSchema.parse(JSON.parse((await readPilotSecret(binding.proofFile)).toString('utf8')));
  const { claims } = proof;
  const channel: 'cli' | 'worker' = role === 'owner' ? 'cli' : 'worker';
  const valid = () => {
    const ttl = Date.parse(claims.expiresAt) - Date.now();
    return key.asymmetricKeyType === 'ed25519' && ttl > 0 && ttl <= 30 * 60_000
      && claims.channel === channel && claims.externalId === binding.externalId
      && sameSubject(claims.subject, binding.subject) && sameScope(claims.scope, config.scope)
      && claims.environmentId === config.environmentId && claims.policyDigest === config.policyDigest
      && verify(null, Buffer.from(canonicalDigest(claims), 'ascii'), key, Buffer.from(proof.signature, 'base64url'));
  };
  requireCheck(valid(), role + '_credential');
  return { key, proof, verify: (credential: typeof proof) => {
    requireCheck(credential === proof && valid(), role + '_credential');
    return Promise.resolve({ channel, externalId: claims.externalId, sessionId: claims.sessionId });
  } };
}

function scramVerifier(password: string): string {
  // Apply the same SASLprep mappings as the pinned node-postgres SCRAM client.
  const spaces = /[\u00A0\u1680\u2000-\u200B\u202F\u205F\u3000]/gu;
  const mappedToNothing = /[\u00AD\u034F\u1806\u180B-\u180D\u200C\u200D\u2060\uFE00-\uFE0F\uFEFF]/gu;
  const prepared = password.replace(spaces, ' ').replace(mappedToNothing, '').normalize('NFKC');
  const salt = randomBytes(16);
  const iterations = 4096;
  const salted = pbkdf2Sync(prepared, salt, iterations, 32, 'sha256');
  const clientKey = createHmac('sha256', salted).update('Client Key').digest();
  const storedKey = createHash('sha256').update(clientKey).digest('base64');
  const serverKey = createHmac('sha256', salted).update('Server Key').digest('base64');
  return `SCRAM-SHA-256$${iterations}:${salt.toString('base64')}$${storedKey}:${serverKey}`;
}

export async function bootstrapPilot(admin: ConnectionPool, passwords: Record<string, string>) {
  const setup = await readFile(new URL('../deploy/g5/bootstrap.sql', import.meta.url), 'utf8');
  const verifiers = Object.fromEntries(Object.entries(passwords).map(([login, password]) => [login, scramVerifier(password)]));
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SELECT pg_advisory_xact_lock(171, 1)');
    await checkDefaultMigrationHistory(sql);
    await sql.query("SELECT set_config('g5.bootstrap_verifiers', $1, true)", [JSON.stringify(verifiers)]);
    await sql.query(setup);
  }));
}

/**
 * #246: the reader prepares context and the proof attestor can commit. Neither can enroll/revoke,
 * no table write, no runtime group, no BYPASSRLS. Commission runs this after migration and bootstrap grants.
 */
export async function requireDelegationIssuerLogin(issuer: ConnectionPool, attestor = false) {
  const { rows: [row] } = await withConnection(issuer, sql => sql.query(`SELECT session_user::text AS login,
    has_function_privilege('v2.reserve_delegation(jsonb,jsonb)', 'EXECUTE') AS reserve,
    has_function_privilege('v2.delegation_issue_context(jsonb)', 'EXECUTE') AS context,
    has_function_privilege('v2.issue_delegated_leaves(jsonb,text,jsonb,jsonb)', 'EXECUTE') AS issue,
    has_function_privilege('v2.enroll_delegation_envelope(jsonb,text,v2.digest)', 'EXECUTE')
      OR has_function_privilege('v2.revoke_delegation_envelope(jsonb,text,v2.digest)', 'EXECUTE') AS authority,
    has_table_privilege('v2.delegation_reservations', 'INSERT') OR has_table_privilege('v2.delegation_issuances', 'INSERT')
      OR has_table_privilege('v2.grants', 'INSERT') AS writes,
    EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member WHERE r.rolname = session_user) AS grouped,
    (SELECT rolbypassrls OR rolsuper FROM pg_roles WHERE rolname = session_user) AS bypass`));
  requireCheck(row?.login === (attestor ? loginNames.delegationAttestor : loginNames.delegationIssuer)
    && row.reserve === attestor && row.context === !attestor && row.issue === attestor
    && row.authority === false && row.writes === false && row.grouped === false && row.bypass === false, 'delegation_issuer_login');
}

export async function provisionPilot(pool: ConnectionPool, config: PilotConfig, ownerKey: KeyObject, workerKey: KeyObject) {
  const scope = scopeKey(config.scope);
  await withConnection(pool, client => transaction(client, async sql => {
    const ownerDigest = await check('owner_key_pin', () => Promise.resolve(g5OwnerSpkiDigest(ownerKey)));
    const workerDigest = await check('worker_key_pin', () => {
      requireCheck(workerKey, 'worker_key_pin');
      const workerSpkiDigest = g5WorkerSpkiDigest(workerKey);
      requireCheck(workerSpkiDigest !== ownerDigest, 'worker_key_pin');
      return Promise.resolve(workerSpkiDigest);
    });
    await sql.query('SET LOCAL ROLE v2_provision');
    await sql.query('INSERT INTO v2.deployment (environment_id,policy_digest) VALUES ($1,$2) ON CONFLICT DO NOTHING',
      [config.environmentId, config.policyDigest]);
    const deployment = await sql.query('SELECT environment_id, policy_digest FROM v2.deployment WHERE singleton');
    requireCheck(deployment.rows[0]?.environment_id === config.environmentId
      && deployment.rows[0].policy_digest === config.policyDigest, 'deployment_binding');
    await check('owner_key_pin', async () => {
      const pin = [config.environmentId, ownerDigest, ownerKey.export({ format: 'der', type: 'spki' })];
      await sql.query(`INSERT INTO v2.g5_owner_key_pin (environment_id,spki_digest,spki) VALUES ($1,$2,$3)
        ON CONFLICT DO NOTHING`, pin);
      await sql.query(`UPDATE v2.g5_owner_key_pin SET spki=$3
        WHERE singleton AND spki IS NULL AND environment_id=$1 AND spki_digest=$2`, pin);
      await requireG5OwnerKeyPin(sql, config.environmentId, ownerKey);
    });
    await check('worker_key_pin', async () => {
      await sql.query(`INSERT INTO v2.g5_worker_key_pin (environment_id,spki_digest,spki) VALUES ($1,$2,$3)
        ON CONFLICT (singleton) DO UPDATE SET spki=EXCLUDED.spki
        WHERE g5_worker_key_pin.spki IS NULL AND g5_worker_key_pin.environment_id=EXCLUDED.environment_id
          AND g5_worker_key_pin.spki_digest=EXCLUDED.spki_digest`,
      [config.environmentId, workerDigest, workerKey.export({ format: 'der', type: 'spki' })]);
      await requireG5WorkerKeyPin(sql, config.environmentId, workerKey);
    });

    const [kind, root, workspace, product] = scopeParts(config.scope);
    for (const [w, p] of [['', ''], [workspace, ''], [workspace, product]]) {
      await sql.query('INSERT INTO v2.scopes (root_kind,root_id,workspace,product) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING',
        [kind, root, w, p]);
    }
    for (const [name, binding] of Object.entries(config.identities)) {
      const { subject, epoch } = binding;
      const owner = name === 'owner';
      const channel = owner ? 'cli' : 'worker';
      const role = owner ? 'owner' : 'service';
      const externalDigest = sha256(binding.externalId);
      // Preserve existing memberships on recommission. Only the policy's bound metering worker gains finance.
      const metering = !owner && config.rolePolicy.policyId === 'g5-macmini-pilot' && config.rolePolicy.operations.some(row => row.operationId === 'usage.append'
        && row.channels.includes('worker') && row.roles.includes('service') && row.resourceKinds.includes('usage')
        && row.purposes.includes('metering') && row.privilege === 'finance');
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,$4,$5,ARRAY[$6]::v2.id[],$7) ON CONFLICT DO NOTHING`,
      [scope, subject.principalId, subject.actorId, role, epoch, purpose, owner ? ['goal_read'] : []]);
      if (metering) await sql.query(`UPDATE v2.memberships SET
        purposes=CASE WHEN 'metering'=ANY(purposes) THEN purposes ELSE purposes || ARRAY['metering']::v2.id[] END,
        privileges=CASE WHEN 'finance'=ANY(privileges) THEN privileges ELSE privileges || ARRAY['finance']::v2.id[] END
        WHERE (scope_id,principal_id,actor_id,role,epoch)=($1,$2,$3,$4,$5) AND active
          AND (NOT 'metering'=ANY(purposes) OR NOT 'finance'=ANY(privileges))`,
      [scope, subject.principalId, subject.actorId, role, epoch]);
      const member = await sql.query(`SELECT 1 FROM v2.memberships WHERE scope_id=$1 AND principal_id=$2 AND actor_id=$3
        AND role=$4 AND epoch=$5 AND active AND $6=ANY(purposes) AND (NOT $7 OR 'goal_read'=ANY(privileges))`,
      [scope, subject.principalId, subject.actorId, role, epoch, purpose, owner]);
      requireCheck(member.rows.length === 1, name + '_membership');
      await sql.query(`INSERT INTO v2.identity_bindings (scope_id,principal_id,actor_id,channel,external_digest,epoch,active)
        VALUES ($1,$2,$3,$4,$5,$6,true) ON CONFLICT DO NOTHING`,
      [scope, subject.principalId, subject.actorId, channel, externalDigest, epoch]);
      const identity = await sql.query(`SELECT 1 FROM v2.identity_bindings WHERE scope_id=$1 AND principal_id=$2
        AND actor_id=$3 AND channel=$4 AND external_digest=$5 AND epoch=$6 AND active AND named_by IS NULL`,
      [scope, subject.principalId, subject.actorId, channel, externalDigest, epoch]);
      requireCheck(identity.rows.length === 1, name + '_binding');
    }
  }));
}

const incrementClaims = z.strictObject({
  version: z.literal(1), environmentId: id, scopeId: z.string(), logicalRunId: id,
  lane: z.literal('g3'), accountId: id, budgetLimitRef: digest, predecessorWindowId: id,
  addCalls: z.int().nonnegative().max(1_000_000), addMicros: z.int().nonnegative().max(1_000_000_000),
  nonce: id, notBefore: z.iso.datetime(), expiresAt: z.iso.datetime(),
}).refine(value => value.addCalls > 0 || value.addMicros > 0);

const windowAuthority = z.strictObject({
  accountId: id, costCenterId: id,
  accountMaxCalls: z.int().min(1).max(1_000_000), accountCapMicros: z.int().nonnegative().max(1_000_000_000),
  predecessorWindowId: id.optional(),
  budgetLimitRef: digest.optional(),
  increase: z.strictObject({ claims: incrementClaims, signature: z.string().regex(/^[A-Za-z0-9_-]{85}[AQgw]$/u) }).optional(),
}).refine(value => Boolean(value.predecessorWindowId) === Boolean(value.budgetLimitRef)
  && (!value.increase || value.predecessorWindowId !== undefined));

const planningWindowSchema = z.strictObject({
  window: id.optional(),
  authority: windowAuthority.optional(),
  startsAt: z.iso.datetime({ offset: true }),
  endsAt: z.iso.datetime({ offset: true }),
  maxCalls: z.int().min(1).max(20),
  openRouterCapMicros: z.int().min(0).max(5_000_000),
  openRouterSecretRef: ToolManifestSchema.shape.secretRef,
  claudeSecretRef: ToolManifestSchema.shape.secretRef,
});

async function bindPlanningWindow(sql: Sql, environmentId: string, scope: string,
  path: ReturnType<typeof pilotPlanPath>, runId: string, rootWindow: string,
  window: z.infer<typeof planningWindowSchema>, authority: z.infer<typeof windowAuthority>) {
  const { goalId } = path;
  const { accountId, costCenterId, accountMaxCalls, accountCapMicros, predecessorWindowId, budgetLimitRef, increase } = authority;
  await sql.query('SELECT v2.lock_budget($1,$2,$3)', [accountId, scope, goalId]);
  const expectedWorkflow = workflowKey(environmentId, { scope: path.scope, goalId });
  const { rows: [request] } = await sql.query(`SELECT h.workflow_key,h.plan_id FROM v2.request_bindings r
    JOIN v2.goals g USING (scope_id,goal_id) JOIN v2.goal_heads h USING (scope_id,goal_id)
    WHERE (r.environment_id,r.scope_id,r.request_namespace,r.request_id,r.goal_id)=($1,$2,$3,$4,$5)
      AND g.body->>'environmentId'=$1`, [environmentId, scope, pilotRequestNamespace, runId, goalId]);
  requireCheck(request?.workflow_key === expectedWorkflow, 'planning_window_run_binding');
  const logicalRunId = opaqueWorkflowId(expectedWorkflow);
  await sql.query(`INSERT INTO v2.budget_accounts VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
    [accountId, accountMaxCalls, accountCapMicros]);
  const { rows: [account] } = await sql.query('SELECT * FROM v2.budget_accounts WHERE account_id=$1', [accountId]);
  requireCheck(account?.max_calls === accountMaxCalls && Number(account.cap_micros) === accountCapMicros,
    'planning_account_conflict');
  const { rows: chain } = await sql.query(`SELECT b.*,w.ends_at FROM v2.budget_window_bindings b
    JOIN v2.reasoning_windows w USING (scope_id,window_id)
    WHERE (b.scope_id,b.goal_id,b.lane)=($1,$2,'g3') ORDER BY b.generation DESC`, [scope, goalId]);
  const { rows: [clock] } = await sql.query('SELECT clock_timestamp() AS now');
  const now = z.date().parse(clock?.now).getTime();
  const rootTerms = {
    window_id: rootWindow, starts_at: new Date(window.startsAt), ends_at: new Date(window.endsAt),
    max_calls: window.maxCalls, openrouter_cap_micros: window.openRouterCapMicros, lane: 'g3' as const,
  };
  let capRef = pilotBudgetDigest(rootTerms, accountId, costCenterId);
  let maxCalls = window.maxCalls;
  let capMicros = window.openRouterCapMicros;
  let generation = 0;
  const record = async (windowId: string, predecessor: string | null, proof: typeof increase) => {
    const values = [scope, windowId, goalId, logicalRunId, generation, predecessor, capRef,
      accountId, maxCalls, capMicros, proof?.claims.nonce ?? null, proof ?? null, costCenterId];
    await sql.query(`INSERT INTO v2.budget_window_bindings
      (scope_id,window_id,lane,goal_id,logical_run_id,generation,predecessor_window_id,authorized_cap_ref,
        account_id,max_calls,cap_micros,increase_nonce,increase_proof,cost_center_id)
      VALUES ($1,$2,'g3',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) ON CONFLICT DO NOTHING`, values);
    const saved = (await sql.query(`SELECT 1 FROM v2.budget_window_bindings
      WHERE (scope_id,window_id,goal_id,logical_run_id,generation,authorized_cap_ref,account_id,max_calls,cap_micros)=
        ($1,$2,$3,$4,$5,$7,$8,$9,$10) AND predecessor_window_id IS NOT DISTINCT FROM $6
        AND increase_nonce IS NOT DISTINCT FROM $11 AND increase_proof IS NOT DISTINCT FROM $12::jsonb
        AND cost_center_id=$13`, values)).rowCount;
    requireCheck(saved === 1, 'planning_window_conflict');
  };
  const requireResidual = async () => {
    const { rows: [usage] } = await sql.query('SELECT * FROM v2.g3_budget_usage($1,$2,$3)', [accountId, scope, goalId]);
    requireCheck(usage && Number(usage.run_calls) < maxCalls && Number(usage.run_micros) <= capMicros
      && Number(usage.account_calls) < accountMaxCalls && Number(usage.account_micros) <= accountCapMicros,
    'planning_window_cap');
  };
  if (!predecessorWindowId) {
    requireCheck(window.maxCalls <= accountMaxCalls && window.openRouterCapMicros <= accountCapMicros, 'planning_window_cap');
    if (request.plan_id && !chain.length) {
      const { rows: [plan] } = await sql.query(`SELECT body->>'budgetPolicyDigest' AS cap_ref
        FROM v2.plan_versions WHERE (scope_id,goal_id,plan_id)=($1,$2,$3)`, [scope, goalId, request.plan_id]);
      requireCheck(plan?.cap_ref === capRef, 'planning_window_cap');
    }
    if (!chain.length) await requireResidual();
    return { windowId: rootWindow, record: () => record(rootWindow, null, undefined) };
  }

  // Exact replay survives subsequent successors and proof expiry. Every term is
  // checked again against the immutable window, binding and manifest rows.
  const existing = chain.find(row => row.predecessor_window_id === predecessorWindowId);
  let previous = chain.find(row => row.window_id === predecessorWindowId);
  if (!previous) {
    requireCheck(chain.length === 0 && [rootWindow, 'g5-pilot'].includes(predecessorWindowId), 'planning_window_predecessor');
    const { rows: [stored] } = await sql.query(`SELECT window_id,starts_at,ends_at,lane,max_calls,openrouter_cap_micros
      FROM v2.reasoning_windows WHERE (scope_id,window_id,lane)=($1,$2,'g3')`, [scope, predecessorWindowId]);
    if (predecessorWindowId === 'g5-pilot') {
      const { rows: [legacy] } = await sql.query('SELECT v2.owns_legacy_pilot_window($1,$2,$3) AS allowed',
        [scope, goalId, accountId]);
      requireCheck(legacy?.allowed === true, 'planning_window_run_binding');
    }
    const historical = PilotBudgetWindowSchema.safeParse(stored).data;
    requireCheck(historical && pilotBudgetDigest(historical, accountId, costCenterId) === budgetLimitRef,
      'planning_window_cap');
    previous = { ...historical, generation: 0, cap_micros: historical.openrouter_cap_micros,
      account_id: accountId, cost_center_id: costCenterId, authorized_cap_ref: budgetLimitRef };
  }
  requireCheck(previous.authorized_cap_ref === budgetLimitRef && previous.account_id === accountId
    && previous.cost_center_id === costCenterId, 'planning_window_cap');
  capRef = digest.parse(budgetLimitRef);
  if (!existing) {
    requireCheck(!chain.length || chain[0]?.window_id === predecessorWindowId, 'planning_window_predecessor');
    const predecessorEnd = z.date().parse(previous.ends_at).getTime();
    requireCheck(now >= predecessorEnd && Date.parse(window.startsAt) >= predecessorEnd
      && Date.parse(window.endsAt) > now, 'planning_window_predecessor_active');
    const { rows: proofs } = await sql.query(`SELECT r.proof,r.plan_digest,r.approval_id FROM v2.run_renewals r
      JOIN v2.plan_versions p ON (p.scope_id,p.goal_id,p.digest)=(r.scope_id,r.goal_id,r.plan_digest)
      JOIN v2.approvals a ON (a.scope_id,a.goal_id,a.plan_id,a.approval_id,a.plan_digest)=
        (p.scope_id,p.goal_id,p.plan_id,r.approval_id,p.digest)
      WHERE (r.environment_id,r.scope_id,r.goal_id,p.plan_id)=($1,$2,$3,$4)
      AND p.body->>'budgetPolicyDigest'=$5 AND r.proof#>>'{claims,budgetLimitRef}'=$5
      AND a.task_id IS NULL AND a.body->>'decision'='approve'
      AND NOT EXISTS (SELECT 1 FROM v2.approvals later
        WHERE (later.scope_id,later.goal_id,later.plan_id)=(a.scope_id,a.goal_id,a.plan_id)
          AND later.task_id IS NULL AND later.decision_sequence>a.decision_sequence
          AND later.body->>'decision' IN ('approve','reject'))
      AND (r.proof#>>'{claims,notBefore}')::timestamptz <= $6
      AND (r.proof#>>'{claims,expiresAt}')::timestamptz > $6
      ORDER BY r.successor_revision DESC,r.command_id LIMIT 1`,
    [environmentId, scope, goalId, request.plan_id, capRef, new Date(now)]);
    requireCheck(proofs.length === 1, 'planning_window_cap');
    const claims = await verifyG5RunRenewalSignature(sql, environmentId, proofs[0]?.proof);
    requireCheck(claims.scopeId === scope && claims.logicalRunId === logicalRunId
      && claims.planDigest === proofs[0]?.plan_digest && claims.approvalId === proofs[0].approval_id
      && Date.parse(claims.notBefore) <= now && now < Date.parse(claims.expiresAt), 'planning_window_cap');
    if (!chain.length) {
      maxCalls = Number(previous.max_calls);
      capMicros = Number(previous.cap_micros);
      await record(predecessorWindowId, null, undefined);
    }
  }
  generation = Number(previous.generation) + 1;
  maxCalls = Number(previous.max_calls);
  capMicros = Number(previous.cap_micros);
  if (increase) {
    const { claims, signature } = increase;
    requireCheck(claims.environmentId === environmentId && claims.scopeId === scope && claims.logicalRunId === logicalRunId
      && claims.accountId === accountId && claims.budgetLimitRef === capRef && claims.predecessorWindowId === predecessorWindowId,
    'planning_increment_binding');
    if (!existing) {
      requireCheck(Date.parse(claims.notBefore) <= now && now < Date.parse(claims.expiresAt)
        && Date.parse(claims.expiresAt) - Date.parse(claims.notBefore) <= 30 * 60_000, 'planning_increment_time');
      const key = await readG5OwnerKey(sql, environmentId);
      const bytes = Buffer.from(canonicalize(1, { command: 'IncreaseBudgetLimit', claims }), 'utf8');
      requireCheck(verify(null, bytes, key, Buffer.from(signature, 'base64url')), 'planning_increment_signature');
    }
    maxCalls += claims.addCalls;
    capMicros += claims.addMicros;
  }
  requireCheck(maxCalls <= accountMaxCalls && capMicros <= accountCapMicros
    && window.maxCalls <= maxCalls && window.openRouterCapMicros <= capMicros, 'planning_window_cap');
  if (!existing) await requireResidual();
  const windowId = 'bw-' + canonicalDigest({ scope, logicalRunId, lane: 'g3', generation });
  return { windowId, record: () => record(windowId, predecessorWindowId, increase) };
}

export async function provisionPilotPlanningWindow(db: ConnectionPool | Sql,
  config: Pick<PilotConfig, 'scope' | 'environmentId' | 'policyDigest' | 'dispatch'>, input: unknown) {
  const window = planningWindowSchema.parse(input);
  const runId = config.dispatch?.runId;
  const rootWindow = pilotPlanningWindow(runId);
  const path = pilotPlanPath(config, runId!);
  const scopeAssertions = [window.window, process.env.G5_PILOT_WINDOW];
  let windowId = rootWindow;
  if (!window.authority?.predecessorWindowId) pilotPlanningWindow(runId, ...scopeAssertions);
  const scope = scopeKey(config.scope);
  const launchers = [
    ['openrouter', window.openRouterSecretRef],
    ['claude', window.claudeSecretRef],
  ] as const;
  const provision = async (sql: Sql) => {
    requireTransaction(sql);
    await sql.query('SET LOCAL ROLE v2_provision');
    const deployment = (await sql.query('SELECT environment_id,policy_digest FROM v2.deployment WHERE singleton')).rows[0];
    requireCheck(deployment?.environment_id === config.environmentId && deployment.policy_digest === config.policyDigest,
      'deployment_binding');
    const binding = window.authority && await bindPlanningWindow(sql, config.environmentId, scope, path,
      runId!, rootWindow, window, window.authority);
    if (binding) {
      windowId = binding.windowId;
      requireCheck(scopeAssertions.every(value => value === undefined || value === windowId), 'pilot_window_binding');
    }
    const terms = [scope, windowId, window.startsAt, window.endsAt, window.maxCalls, window.openRouterCapMicros];
    const inserted = await sql.query(`INSERT INTO v2.reasoning_windows
      (scope_id,window_id,starts_at,ends_at,max_calls,openrouter_cap_micros,lane)
      VALUES ($1,$2,$3,$4,$5,$6,'g3') ON CONFLICT DO NOTHING`, terms);
    if (inserted.rowCount === 1 && !window.authority?.predecessorWindowId) {
      const { rows: [state] } = await sql.query(`SELECT v2.has_g3_budget_history($1,$2)
        OR EXISTS (SELECT 1 FROM v2.goal_heads h WHERE (h.scope_id,h.goal_id)=($1,$2) AND h.plan_id IS NOT NULL) AS used`,
      [scope, path.goalId]);
      requireCheck(state?.used === false, 'planning_window_cap');
    }
    if (inserted.rowCount !== 1) {
      const existing = await sql.query(`SELECT 1 FROM v2.reasoning_windows WHERE scope_id=$1 AND window_id=$2
        AND starts_at=$3 AND ends_at=$4 AND max_calls=$5 AND openrouter_cap_micros=$6 AND lane='g3'`, terms);
      requireCheck(existing.rowCount === 1, 'planning_window_conflict');
    }
    await sql.query(`INSERT INTO v2.pilot_window_owners (scope_id,window_id,goal_id)
      VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, [scope, windowId, path.goalId]);
    const owner = await sql.query(`SELECT 1 FROM v2.pilot_window_owners WHERE (scope_id,window_id,goal_id)=($1,$2,$3)`,
      [scope, windowId, path.goalId]);
    requireCheck(owner.rowCount === 1, 'planning_window_run_binding');
    if (binding) await binding.record();
    for (const [provider, secretRef] of launchers) {
      const { manifestId, manifestVersion, argumentSchemaVersion, capabilityId, destination } =
        launcherTool(provider, windowId);
      const manifest = ToolManifestSchema.parse({
        version: 1, manifestId, manifestVersion, argumentSchemaVersion, destination, secretRef,
        workspace: config.scope, enabled: true, approvalClass: 'read_only',
        rateScopeId: windowId, budgetScopeId: windowId,
        capability: { version: 1, capabilityId, purpose: 'reason', action: 'read', exportAllowed: true,
          resource: { kind: 'tool', scope: config.scope, resourceId: manifestId } },
      });
      const key = [scope, manifestId, manifestVersion];
      const hash = canonicalDigest(manifest);
      await sql.query(`INSERT INTO v2.tool_manifests VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING`,
        [...key, hash, manifest]);
      await sql.query('INSERT INTO v2.tool_enablement VALUES ($1,$2,$3,true) ON CONFLICT DO NOTHING', key);
      const stored = (await sql.query(`SELECT t.body,t.digest,e.enabled FROM v2.tool_manifests t JOIN v2.tool_enablement e
        USING (scope_id,manifest_id,manifest_version) WHERE (scope_id,manifest_id,manifest_version)=($1,$2,$3)`, key)).rows[0];
      requireCheck(stored?.digest === hash && canonicalDigest(stored.body) === hash && stored.enabled === true,
        'planning_manifest_conflict');
    }
  };
  if ('connect' in db) await withConnection(db, client => transaction(client, provision));
  else await provision(db);
  return { scope: config.scope, window: windowId };
}

export async function requirePilotCustody(custody: PilotConfig['custody'] | { controlSecret: string }, account = userInfo(),
  resolveRealPath: (path: string) => Promise<string> = realpath, extraRoots: readonly string[] = []) {
  const executionWork = '/Users/gogo-exec/work';
  const home = await resolveRealPath(account.homedir);
  const workRoots = [join(account.homedir, 'work'), join(home, 'work'), executionWork, ...extraRoots];
  const workTargets = await Promise.all(workRoots.map(work => resolvePath(work)));
  async function resolvePath(path: string): Promise<string> {
    try { return await resolveRealPath(path); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT' || dirname(path) === path) throw error;
      return join(await resolvePath(dirname(path)), basename(path));
    }
  }
  function insideWork(path: string, root: string) {
    const fromWork = relative(root.toLowerCase(), path.toLowerCase());
    return fromWork === '' || (fromWork !== '..' && !fromWork.startsWith('..' + sep) && !isAbsolute(fromWork));
  }
  for (const path of Object.values(custody)) {
    requireCheck(isAbsolute(path) && workRoots.every(root => !insideWork(resolve(path), root)), 'custody_path');
    const parent = await resolveRealPath(dirname(path));
    const target = await resolveRealPath(path).catch((error: NodeJS.ErrnoException) => {
      if ('witness' in custody && path === custody.witness && error.code === 'ENOENT') return join(parent, basename(path));
      throw error;
    });
    requireCheck([parent, target].every(location => [...workRoots, ...workTargets].every(root => !insideWork(location, root))),
      'custody_path');
  }
}

async function readGitHubReadbackToken(path: string, account: UserInfo<string>, roots: readonly string[]) {
  requireCheck(isAbsolute(path) && resolve(path) === path, 'custody_path');
  const parents: string[] = [];
  for (let parent = dirname(path); parent !== sep; parent = dirname(parent)) parents.unshift(parent);
  requireCheck(parents.every(parent => !['g5-attempts', 'handoff', 'handoffs'].includes(basename(parent).toLowerCase())),
    'custody_path');
  await requirePilotCustody({ controlSecret: path }, account, realpath, roots);
  const flags = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
  const directories: { path: string; handle: Awaited<ReturnType<typeof open>> }[] = [];
  try {
    for (const parent of parents) {
      requireCheck(await realpath(parent) === parent, 'custody_path');
      directories.push({ path: parent, handle: await open(parent, flags | constants.O_DIRECTORY) });
    }
    const file = await open(path, flags);
    try {
      async function validate() {
        const [held, current] = await Promise.all([file.stat(), lstat(path)]);
        requireCheck(await realpath(path) === path && current.isFile() && current.dev === held.dev && current.ino === held.ino
          && held.isFile() && held.uid === process.getuid?.() && (held.mode & 0o7777) === 0o600 && held.nlink === 1,
        'private_file');
        for (const directory of directories) {
          const [opened, named, git] = await Promise.all([directory.handle.stat(), lstat(directory.path),
            lstat(join(directory.path, '.git')).catch((error: NodeJS.ErrnoException) => {
              if (error.code !== 'ENOENT') throw error;
            })]);
          requireCheck(!git && named.isDirectory() && named.dev === opened.dev && named.ino === opened.ino
            && await realpath(directory.path) === directory.path, 'custody_path');
        }
      }
      await validate();
      const token = (await file.readFile()).toString('utf8').trim();
      await validate();
      requireCheck(/^\S+$/u.test(token), 'remote_readback_unavailable');
      return token;
    } finally { await file.close(); }
  } finally { await Promise.all(directories.map(directory => directory.handle.close())); }
}

export function pilotGitHubReadback(config: Pick<PilotConfig, 'githubReadbackTokenFile' | 'dispatch'>,
  account: UserInfo<string>, transport?: Parameters<typeof sandboxGitHubReadback>[1]) {
  const readRemote = sandboxGitHubReadback({ forRepository: async () => {
    const path = config.githubReadbackTokenFile;
    requireCheck(path, 'remote_readback_unavailable');
    const roots = config.dispatch ? [config.dispatch.repository, config.dispatch.worktreeRoot] : [];
    return readGitHubReadbackToken(path, account, roots);
  } }, transport);
  return (...args: Parameters<typeof readRemote>) => permitted('remote_readback', () => readRemote(...args));
}

async function gateState(pool: ConnectionPool) {
  const { rows } = await withConnection(pool, sql => sql.query(`SELECT is_open, watermark AS sequence, head AS hash,
    pending IS NOT NULL AS pending, restore_required, brain_inventory_proof_id AS proof,
    registry_incarnation::text AS incarnation FROM v2.recovery_gate WHERE singleton`));
  const row = z.strictObject({ is_open: z.boolean(), sequence: z.coerce.number().pipe(revision), hash: digest,
    pending: z.boolean(), restore_required: z.boolean(), proof: z.uuid().nullable(), incarnation: z.string() }).parse(rows[0]);
  return { ...row, head: JournalHeadSchema.parse({ sequence: row.sequence, hash: row.hash }) };
}

function matchesHead(a: typeof genesis, b: typeof genesis) {
  return a.sequence === b.sequence && a.hash === b.hash;
}

async function journalFor(config: PilotConfig) {
  const { directory, keyFile, witness } = config.custody;
  const dir = await lstat(directory);
  requireCheck(dir.isDirectory() && dir.uid === process.getuid?.() && (dir.mode & 0o077) === 0, 'custody_directory');
  return new FileDenialJournal(directory, witness, await readPilotSecret(keyFile));
}

async function filePresent(path: string) {
  try {
    const item = await lstat(path);
    requireCheck(item.isFile() && item.uid === process.getuid?.() && (item.mode & 0o077) === 0, 'custody_file');
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return false;
    throw error;
  }
}

async function custodyPresent(config: PilotConfig) {
  const [log, witness] = await Promise.all([
    filePresent(join(config.custody.directory, 'denials.jsonl')), filePresent(config.custody.witness),
  ]);
  requireCheck(log === witness, 'custody_incomplete');
  return log;
}

async function requireCommittedInventoryPin(admin: ConnectionPool, state: Awaited<ReturnType<typeof gateState>>,
  pin: Awaited<ReturnType<typeof readBrainInventoryPin>>) {
  const { rows } = await withConnection(admin, sql => sql.query(`SELECT 1 FROM v2.brain_inventory_receipts
    WHERE proof_id=$1 AND environment_id=$2 AND inventory_digest=$3 AND key_id=$4
      AND incarnation=$5 AND verifier_login=$6`,
  [state.proof, pin.environmentId, pin.inventoryDigest, pin.keyId, state.incarnation, loginNames.verifier]));
  requireCheck(!state.restore_required && rows.length === 1, 'inventory_committed_pin');
}

export async function recoverPilot(config: PilotConfig, admin: ConnectionPool, recoveryPool: ConnectionPool,
  verifier: ConnectionPool, testInventoryPinPath?: string) {
  const options = testInventoryPinPath === undefined ? undefined : { testInventoryPinPath };
  const [pin, state, journal, initialized] = await Promise.all([
    readBrainInventoryPin(testInventoryPinPath), gateState(recoveryPool), journalFor(config), custodyPresent(config),
  ]);
  requireCheck(pin.environmentId === config.environmentId, 'inventory_environment');
  verifyBrainInventory(await readFile(config.inventory.artifact), await readFile(config.inventory.signature), pin);
  if (!initialized) {
    requireCheck(!state.is_open && !state.restore_required && !state.pending && state.proof === null
      && state.incarnation === '1' && matchesHead(state.head, genesis), 'custody_missing');
    await journal.initialize();
  }
  const head = await journal.head();
  requireCheck(!state.pending, 'recovery_head');

  if (state.is_open) {
    requireCheck(matchesHead(state.head, head), 'recovery_head');
    await requireCommittedInventoryPin(admin, state, pin);
  } else {
    const recovery = new Recovery(recoveryPool, journal, options);
    const receipt = await recovery.restore(request => loadBrainFirstInventory(verifier, request, {
      ...config.inventory, ...(testInventoryPinPath !== undefined && { testPinPath: testInventoryPinPath }),
    }));
    const staged = await gateState(recoveryPool);
    requireCheck(!staged.is_open && staged.proof === receipt.proofId && matchesHead(staged.head, receipt.head), 'recovery_stage');
    await recovery.confirmRestore(receipt);
  }
  const open = await gateState(recoveryPool);
  requireCheck(open.is_open && !open.restore_required && matchesHead(open.head, await journal.head()), 'recovery_gate');
  return open.head;
}

async function readyCustody(config: PilotConfig, app: ConnectionPool, observer: ConnectionPool) {
  await check('app_login', () => requireG5AppLogin(app));
  const journal = await check('custody', () => journalFor(config));
  const head = await check('signed_witness', async () => {
    requireCheck(await filePresent(config.custody.witness)
      && await filePresent(join(config.custody.directory, 'denials.jsonl')), 'signed_witness');
    return journal.head();
  });
  await check('recovery_gate', async () => {
    const state = await gateState(observer);
    requireCheck(state.is_open && !state.pending && !state.restore_required && state.proof && matchesHead(state.head, head),
      'recovery_gate');
  });
  return { journal, head };
}

export function identityResolver(config: PilotConfig, app: ConnectionPool, journal: FileDenialJournal, observer: ConnectionPool,
  useDoctorKeyFile = false, legacyPreplanClose = false) {
  return async (role: 'owner' | 'worker') => check(role + '_principal', async () => {
    const verifyDoctorKeyFile = role === 'owner' && useDoctorKeyFile && config.identities.owner.publicKeyFile !== undefined;
    const key = role === 'owner' && !verifyDoctorKeyFile ? await check('owner_key_pin', () =>
      withConnection(observer, sql => readG5OwnerKey(sql, config.environmentId))) : undefined;
    const auth = await verifiedIdentity(config, role, key);
    if (verifyDoctorKeyFile) await check('owner_key_pin', () =>
      withConnection(observer, sql => requireG5OwnerKeyPin(sql, config.environmentId, auth.key)));
    const broker = new PrincipalBroker(app, journal, {
      ...config, ...(legacyPreplanClose && { legacyPreplanClose: true }),
    }, auth.verify);
    const context = await broker.resolve(auth.proof, config.scope);
    const binding = config.identities[role];
    requirePrincipalOrigin(context, { environmentId: config.environmentId, policyDigest: config.policyDigest });
    requireCheck(context.principal.role === (role === 'owner' ? 'owner' : 'service')
      && sameSubject(context.principal.subject, binding.subject) && sameScope(context.principal.scope, config.scope)
      && context.scopeEpoch === binding.epoch, role + '_binding');
    return { broker, context };
  });
}

export async function readPilotReadiness(config: PilotConfig, app: ConnectionPool, observer: ConnectionPool) {
  const { journal, head } = await readyCustody(config, app, observer);
  await check('worker_key_pin', async () => {
    const key = await workerIssuer(config);
    await withConnection(observer, sql => requireG5WorkerKeyPin(sql, config.environmentId, key));
  });
  const resolve = identityResolver(config, app, journal, observer, true);
  const owner = await resolve('owner');
  const worker = await resolve('worker');
  await check('migration', () => withConnection(observer, sql => checkDefaultMigrationHistory(sql, true)));
  const receiptCount = await check('receipt_reader', () => owner.broker.transactions.run(owner.context,
    { purpose, action: 'read' }, async sql => {
      const { rows } = await sql.query(`SELECT v2.owned($1,'goal_read') AS allowed, count(*)::text AS count,
        coalesce(bool_and(scope_id=$1),true) AS isolated FROM v2.policy_decisions`, [scopeKey(config.scope)]);
      requireCheck(rows[0]?.allowed === true && rows[0].isolated === true, 'receipt_reader');
      return z.string().regex(/^\d+$/u).parse(rows[0].count);
    }));
  return { environmentId: config.environmentId, policyDigest: config.policyDigest, scope: config.scope, head, receiptCount,
    owner: owner.context.principal.subject, worker: worker.context.principal.subject };
}

export function pilotDispatchPools(open: (dsn: string, max: number) => ConnectionPool) {
  const pools = new Map<string, ConnectionPool>();
  return (dsn: string, max: number) => {
    const key = JSON.stringify([dsn, max]);
    const existing = pools.get(key);
    if (existing) return existing;
    const pool = open(dsn, max);
    pools.set(key, pool);
    return pool;
  };
}

function pilotReleaseSha(productionUser: boolean) {
  return check('transition_release', () => {
    const cwd = fileURLToPath(new URL('..', import.meta.url));
    const env = { ...Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('GIT_'))),
      GIT_OPTIONAL_LOCKS: '0' };
    // TA mounts the measured checkout read-only under supervisor ownership.
    const fixtureOptions = !productionUser
      ? ['-c', 'safe.directory=' + resolve(cwd)] : [];
    const git = (...parameters: string[]) => execFileSync('/usr/bin/git', [...fixtureOptions, ...parameters], {
      cwd, env, encoding: 'utf8', timeout: 3_000, maxBuffer: 256 * 1024, stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    requireCheck(!productionUser || git('status', '--porcelain', '--untracked-files=no') === '', 'transition_release');
    return Promise.resolve(git('rev-parse', '--verify', 'HEAD'));
  });
}

async function transitionJournalHead(config: PilotConfig) {
  const journal = await journalFor(config);
  requireCheck(await custodyPresent(config), 'signed_witness');
  return journal.head();
}

const telegramBundleNames = ['commission.json', 'doctor.json', 'pilot.json',
  'owner-claims.json', 'worker-claims.json', 'inventory.bin'] as const;

async function privatePilotDirectory(path: string) {
  requireCheck(isAbsolute(path) && await realpath(path) === path, 'transition_bundle_path');
  const stat = await lstat(path);
  requireCheck(stat.isDirectory() && stat.uid === process.getuid?.() && (stat.mode & 0o022) === 0,
    'transition_bundle_path');
}

async function activeTelegramDirectory(active: string) {
  return check('transition_active_bundle', async () => {
    requireCheck(isAbsolute(active) && resolve(active) === active, 'transition_active_bundle');
    await privatePilotDirectory(dirname(active));
    const stat = await lstat(active);
    requireCheck(stat.isSymbolicLink() && stat.uid === process.getuid?.(), 'transition_active_bundle');
    return realpath(active);
  });
}

async function readTelegramBundle(directory: string) {
  return check('transition_bundle', async () => {
    await privatePilotDirectory(directory);
    const files = await Promise.all(telegramBundleNames.map(async name => readPilotSecret(join(directory, name))));
    const [commission, doctor, pilot] = files.slice(0, 3)
      .map(file => configSchema.parse(JSON.parse(file.toString()))) as [PilotConfig, PilotConfig, PilotConfig];
    const authority = ({ environmentId, policyDigest, scope, identities, custody }: PilotConfig) =>
      canonicalDigest({ environmentId, policyDigest, scope, identities, custody });
    requireCheck([commission, doctor, pilot].every(config => authority(config) === authority(pilot)
      && config.policyDigest === rolePolicyDigest(config.rolePolicy)
      && config.database.app === pilot.database.app && config.database.doctor === pilot.database.doctor
      && config.dispatch?.attempt?.workerProofPublicKey === pilot.dispatch?.attempt?.workerProofPublicKey),
    'transition_bundle_config');
    return { pilot, doctor, digest: canonicalDigest(files.map(sha256)) };
  });
}

function closedTelegramGates(planning: string, telegram: string, productionUser: boolean) {
  return () => check('transition_operating_gates', async () => {
    requireCheck(planning !== telegram && [planning, telegram].every(path => isAbsolute(path) && resolve(path) === path),
      'transition_operating_gates');
    for (const path of [planning, telegram]) {
      const closed = productionUser ? await pilotOwnerGateOpen(path, [], 'closed')
        : (await readPilotSecret(path)).toString().trim() === 'closed';
      requireCheck(closed, 'transition_operating_gates');
    }
  });
}

async function readTelegramProof(directory: string) {
  return check('transition_proof', async () => SignedTelegramTransitionSchema.parse(JSON.parse(
    (await readPilotSecret(join(directory, 'transition-proof.json'))).toString())));
}

async function runTelegramTransition(args: string[], productionUser: boolean, afterCommit?: () => Promise<void>) {
  const [command] = args;
  const measure = command === 'telegram-transition-baseline';
  requireCheck(args.length === (measure ? 6 : 4), 'usage');
  const active = args[1]!;
  const [sourceDir, targetDir] = args.slice(2, 4) as [string, string];
  const [source, target, releaseSha] = await Promise.all([
    readTelegramBundle(sourceDir), readTelegramBundle(targetDir), pilotReleaseSha(productionUser),
  ]);
  const previous = source.pilot;
  const config = target.pilot;
  await check('custody', () => requirePilotCustody(config.custody));
  const binding = ({ subject, epoch, externalId }: PilotConfig['identities']['owner']) => ({ subject, epoch, externalId });
  requireCheck(config.environmentId === pilotEnvironmentId && previous.environmentId === config.environmentId
    && sameScope(previous.scope, config.scope) && canonicalDigest(previous.custody) === canonicalDigest(config.custody)
    && (['owner', 'worker'] as const).every(role =>
      canonicalDigest(binding(previous.identities[role])) === canonicalDigest(binding(config.identities[role]))),
  'transition_environment_scope');
  requireTelegramPolicyPair(previous.rolePolicy, config.rolePolicy);
  const input = {
    environmentId: config.environmentId, releaseSha, bundleDigest: target.digest, activePath: active,
    fromPolicyDigest: previous.policyDigest, toPolicyDigest: config.policyDigest,
  };
  const proof = measure ? undefined : await readTelegramProof(targetDir);
  if (proof) {
    requireCheck(Object.entries(input).every(([name, value]) => proof.claims[name as keyof typeof input] === value),
      'transition_claims');
  }
  const gates = proof?.claims.gates ?? { planning: args[4]!, telegram: args[5]! };
  const requireClosed = closedTelegramGates(gates.planning, gates.telegram, productionUser);
  await requireClosed();

  async function activeDirectory() {
    const target = await activeTelegramDirectory(active);
    requireCheck(target === sourceDir || (!measure && target === targetDir),
      'transition_active_bundle');
    return target;
  }
  await activeDirectory();

  const login = (name: 'provision' | 'app' | 'doctor') => check(name + '_dsn', async () => {
    const path = config.database[name];
    const oldPath = previous.database[name];
    requireCheck(path && oldPath, name + '_dsn');
    const [targetDsn, sourceDsn] = await Promise.all([readPilotSecret(path), readPilotSecret(oldPath)]);
    requireCheck(targetDsn.equals(sourceDsn), 'database_target');
    return parsePilotDsn(targetDsn.toString(), loginNames[name]);
  });
  const [provision, app, doctor] = await Promise.all([login('provision'), login('app'), login('doctor')]);
  requireCheck([provision, doctor].every(url => url.host === app.host && url.pathname === app.pathname), 'database_target');
  const [workerKey, sourceWorkerKey] = await Promise.all([workerIssuer(config), workerIssuer(previous)]);
  requireCheck(g5WorkerSpkiDigest(workerKey) === g5WorkerSpkiDigest(sourceWorkerKey), 'worker_key_pin');
  const custody = { environmentId: config.environmentId, scopeId: scopeKey(config.scope), workerKey,
    identities: config.identities, journalHead: () => transitionJournalHead(config), requireClosed };
  const connect = (url: URL) => postgresPool(url.href, 1, { connectionTimeoutMillis: 4_000 });
  const provisionPool = connect(provision);
  const appPool = connect(app);
  const observer = connect(doctor);
  try {
    await check('app_login', () => requireG5AppLogin(appPool));
    if (!proof) {
      // Require the installed bundle's identities and scoped reader to be usable before measuring.
      await readPilotReadiness(source.doctor, appPool, observer);
      return { ...input, gates, baseline: await readTelegramBaseline(provisionPool, custody, previous.policyDigest) };
    }

    async function checkStagedCredentials() {
      requireCheck((await readTelegramBundle(targetDir)).digest === input.bundleDigest
        && canonicalDigest(await readTelegramProof(targetDir)) === canonicalDigest(proof), 'transition_bundle_changed');
      const key = await check('owner_key_pin', () => withConnection(observer, sql => readG5OwnerKey(sql, config.environmentId)));
      await check('owner_credential', async () => {
        const owner = await verifiedIdentity(config, 'owner');
        requireCheck(g5OwnerSpkiDigest(owner.key) === g5OwnerSpkiDigest(key), 'owner_credential');
      });
      await check('worker_credential', async () => {
        const credential = await verifiedIdentity(config, 'worker');
        const previousCredential = parseG5WorkerPublicKey(await readPilotSecret(previous.identities.worker.publicKeyFile));
        requireCheck(g5WorkerSpkiDigest(credential.key) === g5WorkerSpkiDigest(previousCredential), 'worker_credential');
      });
    }
    await checkStagedCredentials();
    await transitionTelegramPolicy(provisionPool, custody, proof, { beforeCommit: async () => {
      requireCheck(await activeDirectory() === sourceDir, 'transition_active_bundle');
    } });
    await afterCommit?.();
    return await transitionTelegramPolicy(provisionPool, custody, proof, { activate: async () => {
      await checkStagedCredentials();
      if (await activeDirectory() === targetDir) return;
      const staging = await mkdtemp(join(dirname(active), '.telegram-active-'));
      try {
        const next = join(staging, 'next');
        await symlink(targetDir, next);
        await requireClosed();
        await rename(next, active);
      } finally { await rm(staging, { recursive: true, force: true }); }
    } });
  } finally { await Promise.all([provisionPool.end(), appPool.end(), observer.end()]); }
}

async function doctorTelegramCheckpoint(configPath: string, config: PilotConfig, state: Awaited<ReturnType<typeof readPilotReadiness>>,
  observer: ConnectionPool, productionUser: boolean) {
  const active = dirname(configPath);
  const directory = await activeTelegramDirectory(active);
  const bundle = await readTelegramBundle(directory);
  const proof = await readTelegramProof(directory);
  const { claims } = proof;
  requireCheck(claims.activePath === active, 'transition_active_bundle');
  requireCheck(config.environmentId === claims.environmentId && config.policyDigest === claims.toPolicyDigest
    && canonicalDigest(config) === canonicalDigest(bundle.doctor) && bundle.digest === claims.bundleDigest
    && basename(configPath) === 'doctor.json', 'transition_bundle');
  const requireClosed = closedTelegramGates(claims.gates.planning, claims.gates.telegram, productionUser);
  await requireClosed();
  return withConnection(observer, async sql => {
    const receipt = await readTelegramTransitionReceipt(sql, proof);
    const owner = await readG5OwnerKey(sql, config.environmentId);
    const worker = await workerIssuer(config);
    await requireG5WorkerKeyPin(sql, config.environmentId, worker);
    const actual = {
      scopeId: scopeKey(config.scope), ownerKeyDigest: g5OwnerSpkiDigest(owner), workerKeyDigest: g5WorkerSpkiDigest(worker),
      migrationDigest: await transitionMigrationDigest(sql), receiptCount: state.receiptCount, journal: state.head,
    };
    requireCheck(canonicalDigest(actual) === canonicalDigest(claims.baseline), 'transition_baseline_drift');
    await requireClosed();
    requireCheck(await activeTelegramDirectory(active) === directory, 'transition_active_bundle');
    return { receipt, baseline: actual };
  });
}

export async function runPilotCli(args: string[], testInventoryPinPath?: string, afterTelegramCommit?: () => Promise<void>) {
  const loopbackReadback = args[0] === '--test-loopback-readback';
  if (loopbackReadback) args = args.slice(1);
  const [command, configPath] = args;
  if (!loopbackReadback && command === 'execution-preflight') {
    requireCheck(args.length === 1, 'usage');
    const { preflightPilotExecution } = await import('../src/entry/g5-pilot-execution-probe.ts');
    return preflightPilotExecution(process.env);
  }
  const lengths: Readonly<Record<string, number>> = {
    commission: 2, doctor: 2, 'provision-planning-window': 3, 'transition-deployment': 4, 'close-preplan-goal': 4, 'route-change': 3, ...dispatchLengths,
  };
  const account = userInfo();
  const productionUser = account.username === 'gogo-runtime';
  if (!loopbackReadback && (command === 'transition-telegram-policy' || command === 'telegram-transition-baseline')) {
    requireCheck(testInventoryPinPath !== undefined || productionUser, 'runtime_user');
    return check('transition_failed', async () => {
      try { return await runTelegramTransition(args, productionUser, testInventoryPinPath ? afterTelegramCommit : undefined); }
      catch (error) {
        if (error instanceof DeploymentTransitionDenied) throw new PilotFailure(error.message);
        throw error;
      }
    });
  }
  const telegramDoctor = command === 'doctor' && args.length === 3 && args[2] === '--telegram-checkpoint';
  const bindLegacy = command === 'prepare' && args.length === 3 && args[2] === '--bind-legacy';
  const legacyResume = command === 'resume-claim' && args.length === 11 && args[9] === '--legacy-proof' && args[10];
  requireCheck(command && Object.hasOwn(lengths, command)
    && (args.length === lengths[command] || bindLegacy || telegramDoctor || legacyResume) && configPath, 'usage');
  if (loopbackReadback) requireCheck(!productionUser && command === 'reconcile', 'test_loopback_readback');
  else requireCheck(testInventoryPinPath !== undefined || productionUser, 'runtime_user');
  if (telegramDoctor) await activeTelegramDirectory(dirname(configPath));
  const config = await check('config', async () => configSchema.parse(JSON.parse((await readPilotSecret(configPath)).toString())));
  if (process.env.G5_PILOT_WINDOW !== undefined && Object.hasOwn(dispatchLengths, command)) {
    assertPilotWindowHint(config.dispatch?.runId, process.env.G5_PILOT_WINDOW);
  }
  const readbackOrigin = config.githubReadbackApiOrigin ?? 'https://api.github.com';
  requireCheck(loopbackReadback ? /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/u.test(readbackOrigin)
    : readbackOrigin === 'https://api.github.com', 'github_readback_api_origin');
  await check('custody', () => requirePilotCustody(config.custody, account));
  const legacyPreplanClose = command === 'close-preplan-goal' && config.rolePolicy.policyId === 'g5-macmini-pilot'
    && config.policyDigest === rolePolicyDigest(config.rolePolicy, true);
  requireCheck(legacyPreplanClose || rolePolicyDigest(config.rolePolicy) === config.policyDigest, 'policy_digest');
  requireCheck(config.identities.owner.subject.actorId !== config.identities.worker.subject.actorId
    && config.identities.owner.subject.principalId !== config.identities.worker.subject.principalId
    && config.identities.owner.externalId !== config.identities.worker.externalId, 'distinct_identities');
  const pools: ConnectionPool[] = [];
  function pool(url: string, max = 1) {
    const connection = postgresPool(url, max, { connectionTimeoutMillis: 4_000 });
    pools.push(connection);
    return connection;
  }
  async function dsn(name: keyof PilotConfig['database']) {
    const path = config.database[name];
    requireCheck(path, name + '_dsn');
    return parsePilotDsn((await readPilotSecret(path)).toString(), name === 'bootstrap' ? undefined : loginNames[name]);
  }
  try {
    const appUrl = await check('app_dsn', () => dsn('app'));
    const doctorUrl = await check('doctor_dsn', () => dsn('doctor'));
    requireCheck(appUrl.host === doctorUrl.host && appUrl.pathname === doctorUrl.pathname, 'database_target');
    if (command === 'transition-deployment') {
      const provisionUrl = await check('provision_dsn', () => dsn('provision'));
      requireCheck(provisionUrl.host === appUrl.host && provisionUrl.pathname === appUrl.pathname, 'database_target');
      const sourcePolicy = await check('transition_source_policy', async () =>
        RolePolicySchema.parse(JSON.parse((await readPilotSecret(args[2]!)).toString())));
      const proof = await check('transition_proof', async () =>
        SignedDeploymentTransitionSchema.parse(JSON.parse((await readPilotSecret(args[3]!)).toString())));
      const releaseSha = await pilotReleaseSha(productionUser);
      requireCheck(proof.claims.releaseSha === releaseSha, 'transition_release');
      const runId = config.dispatch?.runId;
      requireCheck(runId, 'transition_run');
      const workerKey = await check('worker_key_pin', () => workerIssuer(config));
      await check('app_login', () => requireG5AppLogin(pool(appUrl.href)));
      try {
        return await transitionDeployment(pool(provisionUrl.href), {
          environmentId: config.environmentId, path: pilotPlanPath(config, runId), runId,
          releaseSha, sourcePolicy, targetPolicy: config.rolePolicy, identities: config.identities,
          workerKey, journalHead: () => transitionJournalHead(config),
        }, proof);
      } catch (error) {
        throw new PilotFailure(error instanceof DeploymentTransitionDenied ? error.message : 'transition_failed');
      }
    }
    if (command === 'provision-planning-window') {
      const provisionUrl = await check('provision_dsn', () => dsn('provision'));
      requireCheck(provisionUrl.host === appUrl.host && provisionUrl.pathname === appUrl.pathname, 'database_target');
      const approved = await check('planning_window_input', async () =>
        planningWindowSchema.parse(JSON.parse((await readPilotSecret(args[2]!)).toString())));
      return await check('planning_window_provision', () => provisionPilotPlanningWindow(pool(provisionUrl.href), config, approved));
    }
    const app = pool(appUrl.href, command === 'prepare' ? 3 : command === 'doctor' || command === 'commission' ? 1 : 2);
    if (command === 'doctor') {
      const observer = pool(doctorUrl.href);
      const readiness = await readPilotReadiness(config, app, observer);
      const checkpoint = telegramDoctor ? await check('transition_checkpoint', async () => {
        try { return await doctorTelegramCheckpoint(configPath, config, readiness, observer, productionUser); }
        catch (error) {
          if (error instanceof DeploymentTransitionDenied) throw new PilotFailure(error.message);
          throw error;
        }
      }) : undefined;
      const temporal = await readTemporal(config.temporal, pool, readPilotSecret, check);
      return { ...readiness, temporal, ...(checkpoint && { checkpoint }) };
    }
    if (command !== 'commission') {
      const observer = pool(doctorUrl.href);
      const { journal, head } = await readyCustody(config, app, observer);
      const dispatchPool = command === 'prepare' ? pilotDispatchPools(pool) : pool;
      const privilegedPool = (name: 'control' | 'recovery' | 'provision' | 'verification', max: number) => check(name + '_dsn', async () => {
        if (name === 'control' || name === 'verification') {
          const secret = config.database[name];
          requireCheck(secret, name + '_dsn');
          await requirePilotCustody({ controlSecret: secret }, account);
        }
        const url = await dsn(name);
        requireCheck(url.host === appUrl.host && url.pathname === appUrl.pathname, 'database_target');
        return dispatchPool(url.href, max);
      });
      const host = {
        resolve: identityResolver(config, app, journal, observer, false, legacyPreplanClose), journal, observer,
        recovery: () => privilegedPool('recovery', 1),
        control: () => privilegedPool('control', 2),
        provision: () => privilegedPool('provision', 1),
        verification: () => privilegedPool('verification', 1),
        ...(loopbackReadback || config.githubReadbackTokenFile ? {
          readRemote: pilotGitHubReadback(config, account,
            loopbackReadback ? (path, options) => fetch(readbackOrigin + path, options) : undefined),
        } : {}),
      };
      if (command === 'bind-telegram') {
        const { bindPilotTelegram } = await import('./g5-pilot-telegram-binding.ts');
        const owner = await host.resolve('owner');
        return await permitted('telegram_provision', () =>
          bindPilotTelegram(config, head, owner, args.slice(2), host.provision));
      }
      if (command === 'bind-telegram-intake') {
        const { bindPilotTelegramIntake } = await import('./g5-pilot-telegram-binding.ts');
        const owner = await host.resolve('owner');
        return await permitted('telegram_provision', () => bindPilotTelegramIntake(config, head, owner, host.provision));
      }
      if (command === 'route-change') {
        const { changeRoleRoute } = await import('../src/persistence/role-route-change.ts');
        const runId = config.dispatch?.runId;
        requireCheck(runId, 'route_change_run');
        const registry = loadRouteRegistry();
        const proof = await check('route_change_proof', async () => JSON.parse((await readPilotSecret(args[2]!)).toString()) as unknown);
        const { broker, context } = await host.resolve('owner');
        const key = await withConnection(observer, sql => readG5OwnerKey(sql, config.environmentId));
        return await permitted('route_change', async () => {
          try {
            return await changeRoleRoute(broker.transactions, context, {
              path: pilotPlanPath(config, runId), runId, environmentId: config.environmentId, key,
            }, registry, proof);
          } catch (error) {
            if (error instanceof DomainDenial) throw new PilotBlocked(error.message);
            throw error;
          }
        });
      }
      if (command === 'release-stopped-claim' || command === 'close-unadmitted-goal') {
        const proof = await check('owner_recovery_proof', async () =>
          JSON.parse((await readPilotSecret(args[3]!)).toString()) as unknown);
        const { runPilotOwnerRecovery } = await import('./g5-pilot-dispatch.ts');
        return await runPilotOwnerRecovery(config, host, command, args[2]!, proof);
      }
      if (command === 'close-preplan-goal') {
        const { closePreplanGoal } = await import('./g5-pilot-preplan-close.ts');
        const proof = await check('preplan_close_proof', async () => JSON.parse((await readPilotSecret(args[3]!)).toString()) as unknown);
        return await closePreplanGoal(config, host, args[2]!, proof, legacyPreplanClose);
      }
      if (command === 'reissue-caller-grants') {
        const { reissuePilotCallerGrants } = await import('./g5-pilot-caller-reissue.ts');
        const proof = await check('caller_reissue_proof', async () => JSON.parse((await readPilotSecret(args[3]!)).toString()) as unknown);
        return await reissuePilotCallerGrants(config, host, args[2]!, proof);
      }
      return await runPilotDispatch(config, host, [command, ...args.slice(2)]);
    }

    const ownerKey = await check('identity_credentials', async () => {
      const { key } = await verifiedIdentity(config, 'owner');
      await verifiedIdentity(config, 'worker');
      return key;
    });
    const workerKey = await check('worker_key_pin', () => workerIssuer(config));
    const pin = await check('inventory_pin', async () => {
      const pin = await readBrainInventoryPin(testInventoryPinPath);
      requireCheck(pin.environmentId === config.environmentId, 'inventory_environment');
      verifyBrainInventory(await readFile(config.inventory.artifact), await readFile(config.inventory.signature), pin);
      return pin;
    });
    const [adminUrl, migrateUrl, provisionUrl, controlUrl, verifierUrl, recoveryUrl] =
      await check('commission_dsns', () => Promise.all([
        dsn('bootstrap'), dsn('migrator'), dsn('provision'), dsn('control'), dsn('verifier'), dsn('recovery'),
      ]));
    const verificationUrl = config.database.verification ? await dsn('verification') : undefined;
    const attestorUrl = config.database.delegationAttestor ? await dsn('delegationAttestor') : undefined;
    const delegationIssuerUrl = config.database.delegationIssuer ? await dsn('delegationIssuer') : undefined;
    requireCheck(Boolean(attestorUrl) === Boolean(delegationIssuerUrl), 'delegation_dsn_pair');
    const urls = [migrateUrl, provisionUrl, controlUrl, appUrl, recoveryUrl, verifierUrl, doctorUrl,
      ...(verificationUrl ? [verificationUrl] : []), ...(delegationIssuerUrl ? [delegationIssuerUrl] : []), ...(attestorUrl ? [attestorUrl] : [])];
    requireCheck(urls.every(url => url.host === adminUrl.host && url.pathname === adminUrl.pathname), 'database_target');
    const recovery = pool(recoveryUrl.href);
    const admin = pool(adminUrl.href);
    const lockPool = pool(adminUrl.href);
    return await check('commission_lock', () => withConnection(lockPool, async lock => {
      await lock.query('SELECT pg_advisory_lock(171, 3)');
      try {
        await check('custody', async () => {
          const journal = await journalFor(config);
          if (await custodyPresent(config)) await journal.head();
        });
        await check('postgres_bootstrap', () => bootstrapPilot(admin,
          Object.fromEntries(urls.map(url => [url.username, decodeURIComponent(url.password)]))));
        await check('database_logins', async () => {
          for (const url of urls) {
            const connection = pool(url.href);
            try {
              const { rows } = await withConnection(connection, sql => sql.query('SELECT session_user AS login'));
              requireCheck(rows[0]?.login === url.username, 'database_login');
            } finally { await connection.end(); }
          }
        });
        await check('migration', () => migrate(pool(migrateUrl.href), undefined, undefined,
          { delegationOptIn: Boolean(attestorUrl && delegationIssuerUrl) }));
        await check('doctor_grants', () => withConnection(admin, sql => sql.query(`
          GRANT USAGE ON SCHEMA v2 TO g5_doctor;
          GRANT SELECT (ordinal, name, digest) ON public.v2_migration_history TO g5_doctor;
          GRANT SELECT (singleton, is_open, watermark, head, pending, restore_required, brain_inventory_proof_id,
            registry_incarnation) ON v2.recovery_gate TO g5_doctor;
          GRANT SELECT (singleton, environment_id, spki_digest, spki) ON v2.g5_owner_key_pin TO g5_doctor;
          GRANT SELECT (singleton, environment_id, spki_digest) ON v2.g5_worker_key_pin TO g5_doctor, g5_exec_app;
          GRANT SELECT ON v2.deployment, v2.deployment_transition_receipts TO g5_doctor
        `)));
        await check('app_login', () => requireG5AppLogin(app));
        if (attestorUrl) await check('delegation_attestor_login', () => requireDelegationIssuerLogin(pool(attestorUrl.href), true));
        if (delegationIssuerUrl) await check('delegation_issuer_login', () => requireDelegationIssuerLogin(pool(delegationIssuerUrl.href)));
        await check('recovery_commission', async () => {
          const state = await gateState(recovery);
          if (state.is_open) await requireCommittedInventoryPin(admin, state, pin);
        });
        await check('provision', () => provisionPilot(pool(provisionUrl.href), config, ownerKey, workerKey));
        await check('temporal_config', () => renderTemporalConfig(config.temporal, readPilotSecret));
        const head = await check('recovery_commission', () =>
          recoverPilot(config, admin, recovery, pool(verifierUrl.href), testInventoryPinPath));
        return { environmentId: config.environmentId, policyDigest: config.policyDigest, scope: config.scope, head };
      } finally { await lock.query('SELECT pg_advisory_unlock(171, 3)'); }
    }));
  } finally { await Promise.all(pools.map(connection => connection.end())); }
}

export async function pilotMain(args: string[], testInventoryPinPath?: string, afterTelegramCommit?: () => Promise<void>) {
  try {
    const result = await runPilotCli(args, testInventoryPinPath, afterTelegramCommit);
    process.stdout.write(JSON.stringify(result) + '\n');
    if ('status' in result && result.status === 'denied') process.exitCode = 1;
  }
  catch (error) {
    if (testInventoryPinPath && error instanceof PilotBlocked && error.message === 'preplan_close_query') {
      for (let cause = error.cause; cause instanceof Error; cause = cause.cause) {
        process.stderr.write('goalState RPC ' + JSON.stringify({
          name: cause.name, message: cause.message, code: 'code' in cause ? cause.code : undefined,
          details: 'details' in cause ? cause.details : undefined,
        }) + '\n');
      }
    }
    const dispatch = Object.hasOwn(dispatchLengths, (args[0] === '--test-loopback-readback' ? args[1] : args[0]) ?? '');
    process.stderr.write((error instanceof PilotBlocked ? 'BLOCKED ' + error.message
      : error instanceof PolicyDenied ? 'denied ' + error.decisionId
      : error instanceof PilotFailure ? (dispatch && error.message !== 'usage' ? 'BLOCKED ' : '') + error.message
        : 'g5_pilot_failed') + '\n');
    process.exitCode = 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  await pilotMain(process.argv.slice(2));
}
