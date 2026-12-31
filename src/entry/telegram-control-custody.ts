import { ArtifactEncryption } from '../persistence/artifact-encryption.ts';
import type { ArtifactBinding } from '../persistence/artifact-encryption.ts';
import { postgresPool, withConnection } from '../persistence/postgres.ts';
import type { Connection, ConnectionPool } from '../persistence/postgres.ts';
import { readHostCredential } from './g5-host-files.ts';
import type { TelegramControlCommission, TelegramProductionConfig } from './telegram-production-config.ts';
import { commissionedDatabase, decodeCommissionedArtifactKey } from './telegram-reasoning-custody.ts';

// I6d 5c-2 (#574, tgp1b-i6d5c-shape.md "5c-2" rows 1-3): the control process's custody reader. It resolves only the three
// references of the commissioned `control` section (the worker proof, the intake provisioning DSN and the intake key),
// each a 0600 file owned by this process's UID in its own 0700 directory, one hard link, no symlink, not under a forbidden
// root (readHostCredential, review A2). Nothing is read when a port is built: every use reads its file again, so a proof
// renewed or a key replaced after startup takes effect at the next use, and a file changed to another owner, mode, link
// or content refuses at that use. Refusals carry a code only: no path, DSN, proof or key text.
export const telegramControlCustodyCode = 'telegram_control_custody';
export const telegramControlIntakeKeyCode = 'telegram_control_intake_key';
export const telegramControlDatabaseCode = 'telegram_control_database_binding';
export const telegramControlCustodyCodes = [telegramControlCustodyCode, telegramControlIntakeKeyCode, telegramControlDatabaseCode] as const;

function refuse(code: string): never {
  throw new Error(code);
}

function commission(config: TelegramProductionConfig): TelegramControlCommission {
  return config.control ?? refuse('telegram_production_config');
}

const read = (config: TelegramProductionConfig, path: string) =>
  readHostCredential(path, config.forbiddenRoots, telegramControlCustodyCode).catch(() => refuse(telegramControlCustodyCode));

async function text(config: TelegramProductionConfig, path: string) {
  const bytes = await read(config, path);
  try { return bytes.toString('utf8').trim(); } finally { bytes.fill(0); }
}

// The worker proof, read from custody on every call: the runtime and the doctor each read it just before they resolve.
export function controlWorkerCredential(config: TelegramProductionConfig): () => Promise<string> {
  const file = commission(config).worker.credentialFile;
  return async () => {
    const credential = await text(config, file);
    return credential || refuse(telegramControlCustodyCode);
  };
}

// The intake key's one capability: seal, under the commissioned key ID only. Each seal re-reads and decodes the key file
// (canonical base64 of exactly 32 bytes); another key ID finds no key. There is no `open`.
export function controlIntakeSeal(config: TelegramProductionConfig): Readonly<{ keyId: string; seal: ArtifactEncryption['seal'] }> {
  const ref = commission(config).intakeKey;
  const encryption = new ArtifactEncryption(async keyId => keyId === ref.keyId
    ? decodeCommissionedArtifactKey(await read(config, ref.file), ref.encoding, telegramControlIntakeKeyCode) : undefined);
  return Object.freeze({ keyId: ref.keyId,
    seal: (keyId: string, plaintext: Uint8Array, binding: ArtifactBinding) => encryption.seal(keyId, plaintext, binding) });
}

type OpenPool = (connectionString: string) => ConnectionPool;
const identityRow = (row: Record<string, unknown> | undefined) => row ?? {};

// The intake provisioning pool, from the control custody's own DSN (never the app login's): opened on first use, from the
// exact URL that was checked against the commissioned login and database on loopback, and kept only after its first
// session proved it is that login, in that database, and a member of v2_provision. Any mismatch ends the pool and
// refuses before a provisioning statement runs; the next use reads the file again. `close` ends it, opened or not.
export function controlProvisionPool(config: TelegramProductionConfig,
  open: OpenPool = url => postgresPool(url, 1, { connectionTimeoutMillis: 4_000 })): ConnectionPool & { close(): Promise<void> } {
  const { intakeProvision } = commission(config);
  const database = { login: intakeProvision.login, name: config.database.name };
  let opening: Promise<ConnectionPool> | undefined;
  let closed = false;
  const verified = async () => {
    const dsn = await text(config, intakeProvision.dsnFile);
    if (!commissionedDatabase(dsn, database)) refuse(telegramControlDatabaseCode);
    const pool = open(dsn);
    try {
      const row = identityRow((await withConnection(pool, sql => sql.query(`SELECT current_user AS login, current_database() AS name,
        pg_has_role(current_user, 'v2_provision', 'MEMBER') AS provision`))).rows[0]);
      if (row.login !== database.login || row.name !== database.name || row.provision !== true) refuse(telegramControlDatabaseCode);
    } catch (error) {
      await pool.end().catch(() => undefined);
      throw error instanceof Error && error.message === telegramControlDatabaseCode ? error : new Error(telegramControlDatabaseCode);
    }
    return pool;
  };
  const ready = () => {
    if (closed) return Promise.reject(new Error(telegramControlDatabaseCode));
    opening ??= verified().catch((error: unknown) => {
      opening = undefined;
      throw error;
    });
    return opening;
  };
  const close = async () => {
    closed = true;
    const pool = await opening?.catch(() => undefined);
    opening = undefined;
    await pool?.end();
  };
  return Object.freeze({
    connect: async (): Promise<Connection> => (await ready()).connect(),
    end: close,
    close,
  });
}
