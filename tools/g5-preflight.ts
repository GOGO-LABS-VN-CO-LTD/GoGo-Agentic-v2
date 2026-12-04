import type { Stats } from 'node:fs';
import { lstat, readdir, realpath, stat } from 'node:fs/promises';
import { userInfo } from 'node:os';
import type { UserInfo } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import { rolePolicyDigest, RolePolicySchema } from '../src/contracts/policy.ts';
import { digest, id, ProductSchema, revision, sameScope, sameSubject, SubjectSchema } from '../src/contracts/scope.ts';
import { g5WorkerSpkiDigest, parseG5WorkerPublicKey } from '../src/persistence/g5-owner-key.ts';
import { postgresPool, withConnection } from '../src/persistence/postgres.ts';
import type { ConnectionPool } from '../src/persistence/postgres.ts';
import { loopbackAddressHost, parsePilotDsn } from './g5-loopback.ts';
import { pilotDispatchSchema } from './g5-pilot-dispatch.ts';
import { readPilotSecret, requirePilotCustody } from './g5-pilot.ts';
import type { PilotConfig } from './g5-pilot.ts';
import { temporalSchema } from './g5-pilot-temporal.ts';

const pathField = z.string().min(1);
const binding = z.strictObject({
  subject: SubjectSchema, externalId: z.string().min(1).max(512), epoch: revision,
  proofFile: pathField, publicKeyFile: pathField,
});
const logins = {
  bootstrap: undefined, migrator: 'g5_migrate', provision: 'g5_provision', control: 'g5_control',
  app: 'g5_exec_app', recovery: 'g5_recovery', verifier: 'g5_inventory_verifier', doctor: 'g5_doctor',
} as const;
type DsnName = keyof typeof logins;
const dsnNames = Object.keys(logins) as DsnName[];
const stores = ['persistence', 'visibility'] as const;

// The pilot's top-level schema is private. Reuse its exported sub-schemas.
const configSchema = z.strictObject({
  environmentId: id, rolePolicy: RolePolicySchema, policyDigest: digest, scope: ProductSchema,
  identities: z.strictObject({ owner: binding.partial({ publicKeyFile: true }), worker: binding }),
  database: z.strictObject({
    bootstrap: pathField.optional(), migrator: pathField.optional(), provision: pathField.optional(), control: pathField.optional(),
    app: pathField, recovery: pathField.optional(), verifier: pathField.optional(), doctor: pathField,
  }),
  custody: z.strictObject({ directory: pathField, witness: pathField, keyFile: pathField }),
  inventory: z.strictObject({ artifact: pathField, signature: pathField }),
  temporal: z.unknown(),
  dispatch: pilotDispatchSchema,
});

type Status = 'PASS' | 'FAIL' | 'BLOCKED';
type Result = { status: Status; name: string; reason: string };
const pass = (name: string, reason = 'valid'): Result => ({ status: 'PASS', name, reason });
const fail = (name: string, reason: string): Result => ({ status: 'FAIL', name, reason });
const blocked = (name: string, reason: string): Result => ({ status: 'BLOCKED', name, reason });

function requireValid(condition: unknown): asserts condition {
  if (!condition) throw new Error('invalid_preflight_input');
}

function requireAbsolute(path: string) {
  requireValid(isAbsolute(path) && !path.includes('\0'));
}

async function checkFile(path: string, uid: number) {
  requireAbsolute(path);
  const info = await lstat(path);
  requireValid(info.isFile() && info.uid === uid && [0o400, 0o600].includes(info.mode & 0o7777));
  return info;
}

async function privateDirectory(path: string, uid: number) {
  requireAbsolute(path);
  const info = await lstat(path);
  requireValid(info.isDirectory() && info.uid === uid && (info.mode & 0o7777) === 0o700);
}

async function entry(path: string): Promise<Stats | undefined> {
  return lstat(path).catch((error: NodeJS.ErrnoException) => {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  });
}

function contains(root: string, path: string) {
  const fromRoot = relative(root.toLowerCase(), path.toLowerCase());
  return fromRoot !== '..' && !fromRoot.startsWith('..' + sep) && !isAbsolute(fromRoot);
}

async function custodyPaths(custody: PilotConfig['custody'], diskRoots: readonly string[], account: UserInfo<string>) {
  const denials = join(custody.directory, 'denials.jsonl');
  await requirePilotCustody(custody, account);
  await requirePilotCustody({ ...custody, witness: denials }, account);
  const locations = new Map<string, string>();
  for (const path of [...Object.values(custody), denials]) {
    const parent = await realpath(dirname(path));
    const target = await entry(path) ? await realpath(path) : join(parent, basename(path));
    requireValid(diskRoots.every(root => [resolve(path), dirname(resolve(path)), parent, target]
      .every(location => !contains(root, location))));
    locations.set(path, target);
  }
  requireValid(!contains(resolve(custody.directory), resolve(custody.witness))
    && !contains(locations.get(custody.directory)!, locations.get(custody.witness)!));
}

async function readConfig(path: string, uid: number) {
  await checkFile(path, uid);
  return configSchema.parse(JSON.parse((await readPilotSecret(path)).toString('utf8')));
}

async function checkInputs(config: PilotConfig, mode: 'commission' | 'doctor', uid: number) {
  const { identities, inventory, temporal, dispatch } = config;
  const attempt = dispatch?.attempt;
  requireValid(dispatch && attempt && (mode === 'doctor' || identities.owner.publicKeyFile));
  for (const path of [dispatch.tenantRoot, dispatch.worktreeRoot, attempt.inventoryRoot, attempt.ledgerPath]) {
    requireAbsolute(path);
  }
  const passwordField = mode === 'commission' ? 'passwordFile' : 'probePasswordFile';
  for (const store of stores) requireValid(temporal[store][passwordField]);
  const paths = [identities.owner.proofFile, identities.worker.proofFile, identities.owner.publicKeyFile,
    identities.worker.publicKeyFile, attempt.workerProofPublicKey, inventory.artifact, inventory.signature,
    ...Object.values(config.database), ...stores.flatMap(store =>
      [temporal[store].passwordFile, temporal[store].probePasswordFile])];
  for (const path of paths) {
    if (path !== undefined) await checkFile(path, uid);
  }
  // The Temporal config is rendered by commission. Only its parent is required on the first run.
  requireAbsolute(temporal.configFile);
  await privateDirectory(dirname(temporal.configFile), uid);
  if (await entry(temporal.configFile)) await checkFile(temporal.configFile, uid);
}

async function parseDsn(path: string, name: DsnName) {
  const value = (await readPilotSecret(path)).toString('utf8').replace(/\r?\n$/u, '');
  requireValid(!/[\r\n]/u.test(value));
  const url = parsePilotDsn(value, logins[name]);
  requireValid(Number(url.port) > 0);
  // Reject malformed escapes before passing the URL to the driver.
  for (const part of [url.username, url.password, url.pathname]) decodeURIComponent(part);
  return url;
}

async function checkDsns(config: PilotConfig, required: readonly DsnName[]) {
  const urls = new Map<DsnName, URL>();
  for (const name of dsnNames) {
    const path = config.database[name];
    requireValid(path || !required.includes(name));
    if (path) urls.set(name, await parseDsn(path, name));
  }
  return urls;
}

async function keyDigest(path: string) {
  return g5WorkerSpkiDigest(parseG5WorkerPublicKey(await readPilotSecret(path)));
}

async function checkKeys(commission: PilotConfig, doctor: PilotConfig) {
  const owner = await keyDigest(commission.identities.owner.publicKeyFile!);
  const worker = await keyDigest(commission.identities.worker.publicKeyFile);
  const issuer = await keyDigest(commission.dispatch!.attempt!.workerProofPublicKey);
  requireValid(await keyDigest(doctor.identities.worker.publicKeyFile) === worker
    && await keyDigest(doctor.dispatch!.attempt!.workerProofPublicKey) === issuer
    && (!doctor.identities.owner.publicKeyFile || await keyDigest(doctor.identities.owner.publicKeyFile) === owner));
  return [
    owner === worker ? fail('owner_worker_keys', 'duplicate_spki') : pass('owner_worker_keys'),
    owner === issuer ? fail('owner_issuer_keys', 'duplicate_spki') : pass('owner_issuer_keys'),
    worker === issuer ? fail('worker_issuer_keys', 'duplicate_spki') : pass('worker_issuer_keys'),
  ];
}

export async function probePostgres(url: URL,
  openPool: (dsn: string) => ConnectionPool = dsn => postgresPool(dsn, 1, { connectionTimeoutMillis: 4_000 })) {
  const name = 'postgres';
  try {
    const pool = openPool(url.href);
    try {
      // PUBLIC is ACL grantee 0. A null datacl represents the default grants.
      const { rows } = await withConnection(pool, sql => sql.query(`SELECT
        current_setting('server_version_num')::int AS version,
        EXISTS (SELECT 1 FROM pg_catalog.pg_available_extensions WHERE name = 'vector') AS vector_available,
        ARRAY(
          SELECT EXISTS (
            SELECT 1
            FROM pg_catalog.aclexplode(COALESCE(db.datacl, pg_catalog.acldefault('d', db.datdba))) AS acl
            WHERE acl.grantee = 0 AND acl.privilege_type IN ('CONNECT', 'TEMPORARY')
          )
          FROM pg_catalog.pg_database AS db
          WHERE db.datname IN ('temporal_persistence', 'temporal_visibility')
        ) AS temporal_public_access`),
      AbortSignal.timeout(5_000));
      const row = rows[0];
      if (rows.length !== 1 || typeof row?.version !== 'number' || !Number.isInteger(row.version)
        || typeof row.vector_available !== 'boolean') return blocked(name, 'evidence_unavailable');
      if (row.version < 170000 || row.version >= 180000) return fail(name, 'requires_pg17');
      if (!row.vector_available) return fail(name, 'vector_unavailable');
      const access: unknown = row.temporal_public_access;
      if (!Array.isArray(access) || access.some(value => typeof value !== 'boolean')) {
        return blocked(name, 'evidence_unavailable');
      }
      if (access.includes(true)) return fail(name, 'temporal_public_access');
      if (access.length !== 2) return blocked(name, 'temporal_databases_unavailable');
      return pass(name, 'pg17_vector_available');
    } finally { await pool.end(); }
  } catch { return blocked(name, 'evidence_unavailable'); }
}

async function vmDiskRoots(path: string) {
  requireAbsolute(path);
  const target = await realpath(path);
  requireValid((await stat(target)).isDirectory());
  return [resolve(path), target] as const;
}

async function workRootTarget(path: string): Promise<string> {
  try { return await realpath(path); }
  catch (error) {
    const parent = dirname(path);
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT' || parent === path) throw error;
    return join(await workRootTarget(parent), basename(path));
  }
}

export async function preflight(args: string[], probe = probePostgres): Promise<Result[]> {
  const [commissionPath, doctorPath, vmDiskPath] = args;
  if (!commissionPath || !doctorPath || args.length > 3) return [fail('usage', 'expected_commission_doctor_host_pgdata')];

  const account = userInfo();
  if (account.username !== 'gogo-runtime' || account.uid !== process.getuid?.()) {
    return [fail('runtime_user', 'requires_gogo_runtime')];
  }
  const results = [pass('runtime_user')];
  async function check<T>(name: string, reason: string, run: () => T | Promise<T>): Promise<T | undefined> {
    try {
      const value = await run();
      results.push(pass(name));
      return value;
    } catch {
      results.push(fail(name, reason));
      return undefined;
    }
  }

  const configs = await check('config', 'invalid_config_or_permissions', () =>
    Promise.all([readConfig(commissionPath, account.uid), readConfig(doctorPath, account.uid)]));
  if (!configs) return results;
  const [commissionInput, doctorInput] = configs;
  const temporal = await check('temporal', 'invalid_temporal_settings', () =>
    [temporalSchema.parse(commissionInput.temporal), temporalSchema.parse(doctorInput.temporal)] as const);
  if (!temporal) return results;
  const [a, b] = temporal;
  const commission = { ...commissionInput, temporal: a };
  const doctor = { ...doctorInput, temporal: b };

  await check('deployment', 'deployment_mismatch', () => {
    requireValid(commission.environmentId === doctor.environmentId && sameScope(commission.scope, doctor.scope)
      && commission.policyDigest === doctor.policyDigest && configs.every(config =>
        rolePolicyDigest(config.rolePolicy) === config.policyDigest));
    for (const config of configs) {
      const { owner, worker } = config.identities;
      requireValid(owner.subject.actorId !== worker.subject.actorId && owner.subject.principalId !== worker.subject.principalId
        && owner.externalId !== worker.externalId);
    }
    for (const role of ['owner', 'worker'] as const) {
      const first = commission.identities[role];
      const second = doctor.identities[role];
      requireValid(sameSubject(first.subject, second.subject) && first.externalId === second.externalId && first.epoch === second.epoch);
    }
    requireValid(a.serverDbHost === b.serverDbHost && a.serverDbPort === b.serverDbPort
      && loopbackAddressHost(a.probeDbHost) === loopbackAddressHost(b.probeDbHost) && a.probeDbPort === b.probeDbPort
      && a.frontendAddress.replace(/^localhost:/u, '127.0.0.1:') === b.frontendAddress.replace(/^localhost:/u, '127.0.0.1:')
      && resolve(a.configFile) === resolve(b.configFile) && stores.every(store => a[store].version === b[store].version));
  });

  // Colima keeps Docker volumes on the attached data disk, alongside the separate OS disk.
  const colimaHome = join(account.homedir, '.colima');
  const lima = join(colimaHome, '_lima');
  const disks = join(lima, '_disks');
  const instance = join(lima, 'colima-g5rt');
  const dataDisk = join(disks, 'colima-g5rt');
  const expectedDisk = await vmDiskRoots(dataDisk).catch(() => undefined);
  const instanceDisk = await vmDiskRoots(instance).catch(() => undefined);
  const verifiedDisk = await (async () => {
    requireValid(expectedDisk?.[1] === dataDisk && instanceDisk?.[1] === instance);
    for (const path of [colimaHome, lima, disks, instance, dataDisk]) await privateDirectory(path, account.uid);
    requireValid((await lstat(join(dataDisk, 'datadisk'))).isFile());
    const attachment = join(dataDisk, 'in_use_by');
    requireValid((await lstat(attachment)).isSymbolicLink() && await realpath(attachment) === instance);
    return expectedDisk;
  })().catch(() => undefined);
  const suppliedDisk = vmDiskPath ? await vmDiskRoots(vmDiskPath).catch(() => undefined) : undefined;
  const matchedDisk = verifiedDisk && suppliedDisk?.[1] === verifiedDisk[1] ? suppliedDisk : undefined;
  const diskRoots = [...(matchedDisk ?? expectedDisk ?? [dataDisk]), ...(instanceDisk ?? [instance]), dataDisk];
  if (matchedDisk) {
    await check('host_pgdata', 'vm_disk_overlaps_work_or_invalid_work_root', async () => {
      const work = [join(account.homedir, 'work'), '/Users/gogo-exec/work'];
      for (const config of configs) {
        if (config.dispatch) work.push(config.dispatch.worktreeRoot);
      }
      for (const path of work) requireAbsolute(path);
      const roots = [...work.map(path => resolve(path)), ...await Promise.all(work.map(workRootTarget))];
      requireValid(diskRoots.every(disk => roots.every(workRoot =>
        !contains(workRoot, disk) && !contains(disk, workRoot))));
    });
  } else if (verifiedDisk && suppliedDisk) {
    results.push(fail('host_pgdata', 'vm_disk_profile_mismatch'));
  } else {
    results.push(blocked('host_pgdata', 'host_vm_disk_unavailable'));
  }
  await check('custody', 'unsafe_or_initialized_custody', async () => {
    const { custody } = commission;
    for (const path of Object.values(custody)) requireAbsolute(path);
    for (const key of ['directory', 'witness', 'keyFile'] as const) requireValid(custody[key] === doctor.custody[key]);
    await privateDirectory(custody.directory, account.uid);
    await privateDirectory(dirname(custody.witness), account.uid);
    requireValid(await entry(custody.witness) === undefined && (await readdir(custody.directory)).length === 0);
    requireValid((await checkFile(custody.keyFile, account.uid)).size >= 32);
    await custodyPaths(custody, diskRoots, account);
  });

  const inputs = await check('input_paths', 'invalid_path_or_permissions', async () => {
    await checkInputs(commission, 'commission', account.uid);
    await checkInputs(doctor, 'doctor', account.uid);
    return true;
  });
  if (inputs) {
    const pairs = await check('public_keys', 'invalid_or_mismatched_ed25519_keys', () => checkKeys(commission, doctor));
    if (pairs) results.push(...pairs);
    const target = await check('runtime_dsn', 'invalid_dsn_or_target_mismatch', async () => {
      const first = await checkDsns(commission, dsnNames);
      const second = await checkDsns(doctor, ['app', 'doctor']);
      const admin = first.get('bootstrap')!;
      requireValid([...first.values(), ...second.values()].every(url =>
        url.host === admin.host && url.pathname === admin.pathname));
      requireValid(admin.hostname === loopbackAddressHost(a.probeDbHost) && Number(admin.port) === a.probeDbPort);
      return admin;
    });
    if (target && results.every(result => result.status === 'PASS')) results.push(await probe(target));
  }
  return results;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const results = await preflight(process.argv.slice(2)).catch(() => [fail('preflight', 'unexpected_error')]);
  for (const { status, name, reason } of results) process.stdout.write(`${status} ${name} ${reason}\n`);
  process.exitCode = results.some(result => result.status === 'FAIL') ? 1
    : results.some(result => result.status === 'BLOCKED') ? 2 : 0;
}
