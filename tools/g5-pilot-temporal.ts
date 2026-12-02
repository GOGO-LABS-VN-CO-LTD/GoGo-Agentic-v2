import { randomUUID } from 'node:crypto';
import { link, readFile, unlink, writeFile } from 'node:fs/promises';
import { Connection } from '@temporalio/client';
import { z } from 'zod';
import { withConnection } from '../src/persistence/postgres.ts';
import type { ConnectionPool } from '../src/persistence/postgres.ts';
import { PERSISTENCE_DB, VISIBILITY_DB } from '../src/temporal/topology.ts';
import { isLoopbackHost, loopbackAddressHost } from './g5-loopback.ts';

const host = z.string().regex(/^[a-z0-9][a-z0-9.-]*$/iu);
const port = z.int().min(1).max(65535);
const store = z.strictObject({ version: z.string().regex(/^[1-9]\d*\.\d+$/u),
  passwordFile: z.string().min(1).optional(), probePasswordFile: z.string().min(1).optional() });
const frontendAddress = z.string().regex(/^(?:localhost|127\.0\.0\.1|\[::1\]):[1-9]\d{0,4}$/u)
  .refine(address => port.safeParse(Number(address.slice(address.lastIndexOf(':') + 1))).success);
export const temporalSchema = z.strictObject({
  serverDbHost: host, serverDbPort: port, probeDbHost: z.string().refine(isLoopbackHost), probeDbPort: port,
  frontendAddress, configFile: z.string().min(1),
  persistence: store, visibility: store,
});
type TemporalConfig = z.infer<typeof temporalSchema>;
type ReadSecret = (path: string) => Promise<Buffer>;

async function password(path: string | undefined, read: ReadSecret) {
  if (path === undefined) throw new Error('temporal_password_file_required');
  const value = (await read(path)).toString('utf8').replace(/\r?\n$/u, '');
  if (!value || /[\r\n\0]/u.test(value)) throw new Error('temporal_password_invalid');
  return value;
}

export async function temporalProbeDsn(config: TemporalConfig, name: typeof PERSISTENCE_DB | typeof VISIBILITY_DB,
  read: ReadSecret) {
  const settings = name === PERSISTENCE_DB ? config.persistence : config.visibility;
  const url = new URL('postgresql://' + loopbackAddressHost(config.probeDbHost) + ':' + config.probeDbPort + '/' + name);
  url.username = name + '_probe';
  url.password = encodeURIComponent(await password(settings.probePasswordFile, read));
  return url.href;
}

export async function renderTemporalConfig(config: TemporalConfig, read: ReadSecret) {
  const [template, persistence, visibility] = await Promise.all([
    readFile(new URL('../deploy/g5/temporal/production.yaml.tmpl', import.meta.url), 'utf8'),
    password(config.persistence.passwordFile, read), password(config.visibility.passwordFile, read),
  ]);
  const values: Record<string, string> = {
    DB_ADDRESS: config.serverDbHost + ':' + config.serverDbPort,
    PERSISTENCE_PASSWORD: persistence, VISIBILITY_PASSWORD: visibility,
  };
  const rendered = template.replace(/@([A-Z_]+)@/gu, (_match, name: string) => {
    const value = values[name];
    if (value === undefined) throw new Error('temporal_template_placeholder');
    return JSON.stringify(value);
  });
  const temp = config.configFile + '.' + randomUUID();
  await writeFile(temp, rendered, { flag: 'wx', mode: 0o600 });
  try {
    await link(temp, config.configFile).catch(async (error: NodeJS.ErrnoException) => {
      if (error.code !== 'EEXIST' || !(await read(config.configFile)).equals(Buffer.from(rendered))) throw error;
    });
  } finally { await unlink(temp); }
}

export async function readTemporal(config: TemporalConfig, pool: (url: string) => ConnectionPool,
  read: ReadSecret, check: <T>(name: string, work: () => Promise<T>) => Promise<T>) {
  const versions: Record<string, string> = {};
  for (const [name, settings] of [[PERSISTENCE_DB, config.persistence], [VISIBILITY_DB, config.visibility]] as const) {
    versions[name] = await check(name + '_schema', async () => {
      const connection = pool(await temporalProbeDsn(config, name, read));
      const { rows } = await withConnection(connection, sql => sql.query(`SELECT curr_version, min_compatible_version
        FROM public.schema_version WHERE db_name=current_database()`));
      if (rows.length !== 1 || rows[0]?.curr_version !== settings.version
        || typeof rows[0].min_compatible_version !== 'string'
        || !/^\d+\.\d+$/u.test(rows[0].min_compatible_version)) throw new Error('temporal_schema_version');
      return settings.version;
    });
  }
  await check('temporal_frontend', async () => {
    const address = config.frontendAddress.replace(/^localhost:/u, '127.0.0.1:');
    const connection = Connection.lazy({ address, connectTimeout: '4 seconds' });
    try {
      await connection.ensureConnected();
      const health = await connection.withDeadline(Date.now() + 4_000, () =>
        connection.healthService.check({}));
      // gRPC health ServingStatus.SERVING.
      if (Number(health.status) !== 1) throw new Error('temporal_not_serving');
    } finally { await connection.close(); }
  });
  return { versions, frontend: 'serving' };
}
