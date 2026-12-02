import { createPublicKey, verify } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import { canonicalDigest, sha256 } from '../src/contracts/digests.ts';
import { rolePolicyDigest, RolePolicySchema } from '../src/contracts/policy.ts';
import { digest, id, ProductSchema, revision, sameScope, sameSubject, SubjectSchema } from '../src/contracts/scope.ts';
import { requireG5AppLogin } from '../src/entry/g5-app-login.ts';
import { readBrainInventoryPin } from '../src/persistence/brain-inventory-pin.ts';
import { loadBrainFirstInventory, verifyBrainInventory } from '../src/persistence/brain-inventory-verifier.ts';
import { FileDenialJournal, genesis, Recovery } from '../src/persistence/journal.ts';
import { PolicyDenied } from '../src/persistence/policy.ts';
import { PrincipalBroker, requirePrincipalOrigin } from '../src/persistence/principal-broker.ts';
import { checkDefaultMigrationHistory, JournalHeadSchema, migrate, postgresPool, scopeKey, scopeParts, transaction,
  withConnection } from '../src/persistence/postgres.ts';
import type { ConnectionPool } from '../src/persistence/postgres.ts';
import { readTemporal, renderTemporalConfig, temporalSchema } from './g5-pilot-temporal.ts';
import { pilotDispatchSchema, PilotBlocked, runPilotDispatch } from './g5-pilot-dispatch.ts';
import { readOwnerApprovalKey } from './g5-owner-approval.ts';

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
const configSchema = z.strictObject({
  environmentId: id, rolePolicy: RolePolicySchema, policyDigest: digest, scope: ProductSchema,
  identities: z.strictObject({ owner: bindingSchema, worker: bindingSchema }),
  database: z.strictObject({
    bootstrap: z.string().min(1).optional(), migrator: z.string().min(1).optional(),
    provision: z.string().min(1).optional(), control: z.string().min(1).optional(),
    app: z.string().min(1), recovery: z.string().min(1), verifier: z.string().min(1).optional(),
  }),
  custody: z.strictObject({ directory: z.string().min(1), witness: z.string().min(1), keyFile: z.string().min(1) }),
  inventory: z.strictObject({ artifact: z.string().min(1), signature: z.string().min(1) }),
  temporal: temporalSchema,
  ownerApprovalKeyId: digest.optional(),
  dispatch: pilotDispatchSchema.optional(),
});
export type PilotConfig = z.infer<typeof configSchema>;
const loginNames = {
  migrator: 'g5_migrate', provision: 'g5_provision', control: 'g5_control',
  app: 'g5_exec_app', recovery: 'g5_recovery', verifier: 'g5_inventory_verifier',
} as const;
const purpose = 'g5-readiness';

class PilotFailure extends Error {}
function requireCheck(condition: unknown, check: string): asserts condition {
  if (!condition) throw new PilotFailure(check);
}
async function check<T>(name: string, work: () => Promise<T>): Promise<T> {
  try { return await work(); }
  catch (error) {
    if (error instanceof PilotFailure) throw error;
    throw new PilotFailure(name);
  }
}

export async function readPilotSecret(path: string): Promise<Buffer> {
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0) {
      throw new Error('private_file');
    }
    return await file.readFile();
  } finally { await file.close(); }
}

export async function verifiedIdentity(config: PilotConfig, role: 'owner' | 'worker') {
  const binding = config.identities[role];
  const key = createPublicKey(await readFile(binding.publicKeyFile));
  const proof = proofSchema.parse(JSON.parse((await readPilotSecret(binding.proofFile)).toString('utf8')));
  const { claims } = proof;
  const channel: 'cli' | 'worker' = role === 'owner' ? 'cli' : 'worker';
  const valid = () => key.asymmetricKeyType === 'ed25519' && Date.parse(claims.expiresAt) > Date.now()
    && claims.channel === channel && claims.externalId === binding.externalId
    && sameSubject(claims.subject, binding.subject) && sameScope(claims.scope, config.scope)
    && claims.environmentId === config.environmentId && claims.policyDigest === config.policyDigest
    && verify(null, Buffer.from(canonicalDigest(claims), 'ascii'), key, Buffer.from(proof.signature, 'base64url'));
  requireCheck(valid(), role + '_credential');
  return { proof, verify: (credential: typeof proof) => {
    requireCheck(credential === proof && valid(), role + '_credential');
    return Promise.resolve({ channel, externalId: claims.externalId, sessionId: claims.sessionId });
  } };
}

export async function bootstrapPilot(admin: ConnectionPool, passwords: Record<string, string>) {
  const setup = await readFile(new URL('../deploy/g5/bootstrap.sql', import.meta.url), 'utf8');
  await withConnection(admin, client => transaction(client, async sql => {
    await sql.query('SELECT pg_advisory_xact_lock(171, 1)');
    await checkDefaultMigrationHistory(sql);
    await sql.query("SELECT set_config('g5.bootstrap_passwords', $1, true)", [JSON.stringify(passwords)]);
    await sql.query(setup);
  }));
}

export async function provisionPilot(pool: ConnectionPool, config: PilotConfig) {
  const scope = scopeKey(config.scope);
  await withConnection(pool, client => transaction(client, async sql => {
    await sql.query('SET LOCAL ROLE v2_provision');
    await sql.query('INSERT INTO v2.deployment (environment_id,policy_digest) VALUES ($1,$2) ON CONFLICT DO NOTHING',
      [config.environmentId, config.policyDigest]);
    const deployment = await sql.query('SELECT environment_id, policy_digest FROM v2.deployment WHERE singleton');
    requireCheck(deployment.rows[0]?.environment_id === config.environmentId
      && deployment.rows[0].policy_digest === config.policyDigest, 'deployment_binding');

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
      await sql.query(`INSERT INTO v2.memberships (scope_id,principal_id,actor_id,role,epoch,purposes,privileges)
        VALUES ($1,$2,$3,$4,$5,ARRAY[$6]::v2.id[],$7) ON CONFLICT DO NOTHING`,
      [scope, subject.principalId, subject.actorId, role, epoch, purpose, owner ? ['goal_read'] : []]);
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

async function readyCustody(config: PilotConfig, app: ConnectionPool, recovery: ConnectionPool) {
  await check('app_login', () => requireG5AppLogin(app));
  const journal = await check('custody', () => journalFor(config));
  const head = await check('signed_witness', async () => {
    requireCheck(await filePresent(config.custody.witness)
      && await filePresent(join(config.custody.directory, 'denials.jsonl')), 'signed_witness');
    return journal.head();
  });
  await check('recovery_gate', async () => {
    const state = await gateState(recovery);
    requireCheck(state.is_open && !state.pending && !state.restore_required && state.proof && matchesHead(state.head, head),
      'recovery_gate');
  });
  return { journal, head };
}

export function identityResolver(config: PilotConfig, app: ConnectionPool, journal: FileDenialJournal) {
  return async (role: 'owner' | 'worker') => check(role + '_principal', async () => {
    const auth = await verifiedIdentity(config, role);
    const broker = new PrincipalBroker(app, journal, config, auth.verify);
    const context = await broker.resolve(auth.proof, config.scope);
    const binding = config.identities[role];
    requirePrincipalOrigin(context, { environmentId: config.environmentId, policyDigest: config.policyDigest });
    requireCheck(context.principal.role === (role === 'owner' ? 'owner' : 'service')
      && sameSubject(context.principal.subject, binding.subject) && sameScope(context.principal.scope, config.scope)
      && context.scopeEpoch === binding.epoch, role + '_binding');
    return { broker, context };
  });
}

export async function readPilotReadiness(config: PilotConfig, app: ConnectionPool, recovery: ConnectionPool) {
  const { journal, head } = await readyCustody(config, app, recovery);
  const resolve = identityResolver(config, app, journal);
  const owner = await resolve('owner');
  const worker = await resolve('worker');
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

export async function runPilotCli(args: string[], testInventoryPinPath?: string, testOwnerApprovalPinPath?: string) {
  const [command, configPath] = args;
  const lengths: Readonly<Record<string, number>> = {
    commission: 2, doctor: 2, prepare: 2, review: 3, approve: 7, 'await-claim': 5, revoke: 4,
  };
  requireCheck(command && Object.hasOwn(lengths, command) && args.length === lengths[command] && configPath, 'usage');
  const config = await check('config', async () => configSchema.parse(JSON.parse((await readPilotSecret(configPath)).toString())));
  const ownerApprovalKey = () => check('owner_approval_pin', () =>
    readOwnerApprovalKey(config.ownerApprovalKeyId, testOwnerApprovalPinPath));
  if ((command === 'commission' || command === 'doctor') && (config.dispatch || config.ownerApprovalKeyId)) {
    await ownerApprovalKey();
  }
  requireCheck(rolePolicyDigest(config.rolePolicy) === config.policyDigest, 'policy_digest');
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
    const url = new URL((await readPilotSecret(path)).toString().trim());
    requireCheck(['postgres:', 'postgresql:'].includes(url.protocol), name + '_dsn');
    if (name !== 'bootstrap') requireCheck(url.username === loginNames[name], name + '_login');
    return url;
  }
  try {
    const appUrl = await check('app_dsn', () => dsn('app'));
    const recoveryUrl = await check('recovery_dsn', () => dsn('recovery'));
    requireCheck(appUrl.host === recoveryUrl.host && appUrl.pathname === recoveryUrl.pathname
      && appUrl.search === recoveryUrl.search, 'database_target');
    const app = pool(appUrl.href);
    const recovery = pool(recoveryUrl.href);
    if (command === 'doctor') {
      const readiness = await readPilotReadiness(config, app, recovery);
      const temporal = await readTemporal(config.temporal, pool, readPilotSecret, check);
      return { ...readiness, temporal };
    }
    if (command !== 'commission') {
      const { journal } = await readyCustody(config, app, recovery);
      return await runPilotDispatch(config, {
        resolve: identityResolver(config, app, journal), journal, recovery, ownerApprovalKey,
        control: () => check('control_dsn', async () => {
          const url = await dsn('control');
          requireCheck(url.host === appUrl.host && url.pathname === appUrl.pathname && url.search === appUrl.search, 'database_target');
          return pool(url.href, 2);
        }),
      }, [command, ...args.slice(2)]);
    }

    await check('identity_credentials', async () => {
      await verifiedIdentity(config, 'owner');
      await verifiedIdentity(config, 'worker');
    });
    const pin = await check('inventory_pin', async () => {
      const pin = await readBrainInventoryPin(testInventoryPinPath);
      requireCheck(pin.environmentId === config.environmentId, 'inventory_environment');
      verifyBrainInventory(await readFile(config.inventory.artifact), await readFile(config.inventory.signature), pin);
      return pin;
    });
    const [adminUrl, migrateUrl, provisionUrl, controlUrl, verifierUrl] =
      await check('commission_dsns', () => Promise.all([
        dsn('bootstrap'), dsn('migrator'), dsn('provision'), dsn('control'), dsn('verifier'),
      ]));
    const urls = [migrateUrl, provisionUrl, controlUrl, appUrl, recoveryUrl, verifierUrl];
    requireCheck(urls.every(url => url.host === adminUrl.host && url.pathname === adminUrl.pathname
      && url.search === adminUrl.search && url.hash === ''), 'database_target');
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
        await check('migration', () => migrate(pool(migrateUrl.href)));
        await check('app_login', () => requireG5AppLogin(app));
        await check('recovery_commission', async () => {
          const state = await gateState(recovery);
          if (state.is_open) await requireCommittedInventoryPin(admin, state, pin);
        });
        await check('provision', () => provisionPilot(pool(provisionUrl.href), config));
        await check('temporal_config', () => renderTemporalConfig(config.temporal, readPilotSecret));
        const head = await check('recovery_commission', () =>
          recoverPilot(config, admin, recovery, pool(verifierUrl.href), testInventoryPinPath));
        return { environmentId: config.environmentId, policyDigest: config.policyDigest, scope: config.scope, head };
      } finally { await lock.query('SELECT pg_advisory_unlock(171, 3)'); }
    }));
  } finally { await Promise.all(pools.map(connection => connection.end())); }
}

export async function pilotMain(args: string[], testInventoryPinPath?: string, testOwnerApprovalPinPath?: string) {
  try { process.stdout.write(JSON.stringify(await runPilotCli(args, testInventoryPinPath, testOwnerApprovalPinPath)) + '\n'); }
  catch (error) {
    const dispatch = ['prepare', 'review', 'approve', 'await-claim', 'revoke'].includes(args[0] ?? '');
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
