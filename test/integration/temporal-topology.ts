import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { PassThrough, Readable } from 'node:stream';
import { text } from 'node:stream/consumers';
import { setTimeout as delay } from 'node:timers/promises';
import { status as grpcStatus } from '@grpc/grpc-js';
import { PostgreSqlContainer } from '@testcontainers/postgresql';
import { GenericContainer, getContainerRuntimeClient, Network, Wait } from 'testcontainers';
import type { WaitStrategy } from 'testcontainers';
import { Connection, isGrpcServiceError } from '@temporalio/client';
import type { TLSConfig } from '@temporalio/client';
import { msToTs } from '@temporalio/common/time';
import { postgresPool, withConnection } from '../../src/persistence/postgres.ts';
import { PERSISTENCE_DB, TEMPORAL_SCHEMA_IMAGE, TEMPORAL_SERVER_IMAGE, VISIBILITY_DB } from '../../src/temporal/topology.ts';
import { bootstrap, CONTAINER_QUOTA, PGVECTOR_IMAGE } from './pg-fixture.ts';

import { namespace } from './temporal-fixture.ts';
import { pilotFiles } from './g5-pilot.ts';
import { readPilotSecret } from '../../tools/g5-pilot.ts';
import { renderTemporalConfig } from '../../tools/g5-pilot-temporal.ts';
import type { PilotConfig } from '../../tools/g5-pilot.ts';

function withStartupLogTail(wait: WaitStrategy, onWaitStart?: () => void): WaitStrategy {
  const waitUntilReady = wait.waitUntilReady.bind(wait);
  wait.waitUntilReady = async (container, ports, startTime) => {
    onWaitStart?.();
    try {
      await waitUntilReady(container, ports, startTime);
    } catch (cause) {
      // Testcontainers removes the container when this readiness check throws.
      let tail: string;
      try {
        const logs = await container.logs({
          stdout: true, stderr: true, follow: false, tail: 80, abortSignal: AbortSignal.timeout(5_000),
        });
        const { container: docker } = await getContainerRuntimeClient();
        const input = Readable.from([logs]);
        const output = new PassThrough();
        input.once('end', () => output.end());
        docker.dockerode.modem.demuxStream(input, output, output);
        tail = (await text(output)).trimEnd() || '(no container output)';
      } catch (error) {
        tail = '(container logs unavailable: ' + String(error) + ')';
      }
      throw new Error(`Container ${container.id} failed to become ready: ${String(cause)}\nContainer log tail:\n${tail}`, { cause });
    }
  };
  return wait;
}

class LoopbackPostgres extends PostgreSqlContainer {
  constructor() {
    super(PGVECTOR_IMAGE);
    this.hostConfig.PortBindings = { '5432/tcp': [{ HostIp: '127.0.0.1', HostPort: '' }] };
  }
}

class LoopbackTemporal extends GenericContainer {
  constructor() {
    super(TEMPORAL_SERVER_IMAGE);
    this.withExposedPorts(7233);
    this.hostConfig.PortBindings = { '7233/tcp': [{ HostIp: '127.0.0.1', HostPort: '' }] };
  }
}

const dbHost = 'v2-pg';
const serverStartupTimeout = 120_000;
const credentials = [
  { database: PERSISTENCE_DB, user: 'temporal_data', password: 'data-fixture', schema: 'temporal' },
  { database: VISIBILITY_DB, user: 'temporal_vis', password: 'visibility-fixture', schema: 'visibility' },
];

function store(i: number) {
  const c = credentials[i] ?? assert.fail('missing test datastore');
  return `      sql:
        pluginName: postgres12
        databaseName: ${c.database}
        connectAddr: '${dbHost}:5432'
        connectProtocol: tcp
        user: ${c.user}
        password: ${c.password}
        maxConns: 4
        maxIdleConns: 2`;
}

interface FrontendTLS {
  ca: Buffer;
  server: { crt: Buffer; key: Buffer };
  system: { crt: Buffer; key: Buffer };
  control: TLSConfig;
}

function tlsConfig(tls: FrontendTLS | undefined) {
  if (!tls) return '';
  return `  tls:
    frontend:
      server:
        certData: ${tls.server.crt.toString('base64')}
        keyData: ${tls.server.key.toString('base64')}
        requireClientAuth: true
        clientCaData: [${tls.ca.toString('base64')}]
      client:
        serverName: localhost
        rootCaData: [${tls.ca.toString('base64')}]
    systemWorker:
      certData: ${tls.system.crt.toString('base64')}
      keyData: ${tls.system.key.toString('base64')}
      client:
        serverName: localhost
        rootCaData: [${tls.ca.toString('base64')}]
`;
}

export function serverConfig(tls?: FrontendTLS) {
  return `log:
  level: warn
persistence:
  defaultStore: primary
  visibilityStore: visibility
  numHistoryShards: 1
  datastores:
    primary:
${store(0)}
    visibility:
${store(1)}
global:
${tlsConfig(tls)}  membership:
    broadcastAddress: '127.0.0.1'
    maxJoinDuration: 30s
  metrics:
    tags:
      type: fixture
services:
  frontend:
    rpc:
      grpcPort: 7233
      membershipPort: 6933
      bindOnIP: '0.0.0.0'
  history:
    rpc:
      grpcPort: 7234
      membershipPort: 6934
      bindOnIP: '0.0.0.0'
  matching:
    rpc:
      grpcPort: 7235
      membershipPort: 6935
      bindOnIP: '0.0.0.0'
  worker:
    rpc:
      grpcPort: 7239
      membershipPort: 6939
      bindOnIP: '0.0.0.0'
clusterMetadata:
  enableGlobalNamespace: false
  failoverVersionIncrement: 10
  masterClusterName: active
  currentClusterName: active
  clusterInformation:
    active:
      enabled: true
      initialFailoverVersion: 1
      rpcName: frontend
      rpcAddress: '127.0.0.1:7233'
dcRedirectionPolicy:
  policy: noop
publicClient:
  hostPort: '127.0.0.1:7233'
dynamicConfigClient:
  filepath: /etc/temporal/config/v2-dynamic.yaml
  pollInterval: 30s
`;
}

export function buildTopologyPostgres() {
  return new LoopbackPostgres().withDatabase('test').withNetworkAliases(dbHost).withResourcesQuota(CONTAINER_QUOTA);
}

export function buildSchemaTools(container = new GenericContainer(TEMPORAL_SCHEMA_IMAGE)) {
  return container.withResourcesQuota(CONTAINER_QUOTA)
    .withEntrypoint(['/bin/sh', '-c']).withCommand(['echo schema-tool-ready; sleep 120'])
    .withWaitStrategy(withStartupLogTail(Wait.forLogMessage('schema-tool-ready')));
}

export function buildTemporalServer(tls?: FrontendTLS, production?: string, onWaitStart?: () => void) {
  const environment = production ? 'production' : 'v2';
  return new LoopbackTemporal().withResourcesQuota(CONTAINER_QUOTA)
    .withEnvironment({ GOMEMLIMIT: '750MiB', GOMAXPROCS: '1' })
    .withCopyContentToContainer([
      { target: '/etc/temporal/config/' + environment + '.yaml', content: production ?? serverConfig(tls) },
      { target: '/etc/temporal/config/' + environment + '-dynamic.yaml', content: '{}\n' },
    ])
    .withEntrypoint(['temporal-server']).withCommand(['--root', '/etc/temporal', '--env', environment, 'start'])
    .withWaitStrategy(withStartupLogTail(Wait.forListeningPorts(), onWaitStart)).withStartupTimeout(serverStartupTimeout);
}

type Close = [resource: string, close: () => Promise<unknown>];
export type TemporalTopology = Awaited<ReturnType<typeof startTopology>>;

export function withTopology(use: (topology: TemporalTopology) => Promise<void>, tls?: FrontendTLS) {
  return withShutdown(async shutdown => use(await startTopology(shutdown, tls)));
}

async function withShutdown(use: (shutdown: Close[]) => Promise<void>) {
  const shutdown: Close[] = [];
  const primary: unknown[] = [];
  try {
    await use(shutdown);
  } catch (error) {
    primary.push(error);
  }
  const failures: unknown[] = [];
  const details: string[] = [];
  for (const [resource, close] of shutdown.reverse()) {
    try { await close(); }
    catch (error) {
      failures.push(error);
      details.push(resource + ': ' + String(error));
    }
  }
  if (failures.length) {
    const heading = primary.length ? 'Temporal test topology failed: ' + String(primary[0]) + '\n' : '';
    throw new AggregateError([...primary, ...failures],
      heading + 'Temporal test topology teardown failed\n' + details.join('\n'), { cause: primary[0] });
  }
  if (primary.length) throw primary[0];
}

async function startTopology(shutdown: Close[], tls?: FrontendTLS) {
  const network = await new Network().start();
  shutdown.push(['Docker network', () => network.stop()]);
  const pg = await buildTopologyPostgres().withNetwork(network).start();
  shutdown.push(['PostgreSQL container', () => pg.stop()]);
  const admin = postgresPool(pg.getConnectionUri(), 1);
  shutdown.push(['PostgreSQL admin pool', () => admin.end()]);
  await bootstrap(admin);
  await withConnection(admin, async sql => {
    await sql.query('UPDATE v2.recovery_gate SET is_open=true WHERE singleton');
  });
  for (const c of credentials) {
    await withConnection(admin, async sql => {
      await sql.query(`CREATE ROLE ${c.user} LOGIN PASSWORD '${c.password}'`);
      await sql.query(`CREATE DATABASE ${c.database} OWNER ${c.user}`);
    });
  }
  await withConnection(admin, async sql => {
    await sql.query("CREATE ROLE v2_entry_provision LOGIN NOINHERIT IN ROLE v2_provision PASSWORD 'entry-provision'");
    await sql.query('ALTER ROLE v2_app_fixture CONNECTION LIMIT 16');
  });

  const tools = await buildSchemaTools().withNetwork(network).start();
  try {
    const { container: docker } = await getContainerRuntimeClient();
    const { HostConfig } = await docker.inspect(docker.getById(tools.getId()));
    assert.partialDeepStrictEqual(HostConfig, { NanoCpus: 1_000_000_000, Memory: 1_073_741_824 },
      'Temporal admin-tools Docker quota');
    for (const c of credentials) {
      const command = ['temporal-sql-tool', '--ep', dbHost, '-p', '5432', '--plugin', 'postgres12',
        '-u', c.user, '--pw', c.password, '--db', c.database];
      for (const args of [['setup-schema', '-v', '0.0'],
        ['update-schema', '-d', `/etc/temporal/schema/postgresql/v12/${c.schema}/versioned`]]) {
        const result = await tools.exec([...command, ...args]);
        assert.equal(result.exitCode, 0, result.output);
      }
    }
  } finally { await tools.stop(); }

  let stopServer: (() => Promise<unknown>) | undefined;
  async function startServer() {
    const server = await buildTemporalServer(tls).withNetwork(network).start();
    // Testcontainers makes repeated calls to this container's stop idempotent.
    stopServer = () => server.stop();
    shutdown.push(['Temporal server container', stopServer]);
    const address = `${server.getHost()}:${server.getMappedPort(7233)}`;
    const connection = Connection.lazy({ address, ...(tls && { tls: tls.control }), connectTimeout: '20 seconds' });
    shutdown.push(['Temporal client connection', () => connection.close()]);
    await connection.ensureConnected();
    return { address, connection };
  }
  const first = await startServer();
  await first.connection.withDeadline(Date.now() + 20_000, () =>
    first.connection.workflowService.registerNamespace({ namespace, workflowExecutionRetentionPeriod: msToTs('1 day') }));
  const app = new URL(pg.getConnectionUri());
  app.username = 'v2_app_fixture';
  app.password = 'v2-app-fixture';
  const provision = new URL(app);
  provision.username = 'v2_entry_provision';
  provision.password = 'entry-provision';
  function openDatabase(database: typeof PERSISTENCE_DB | typeof VISIBILITY_DB) {
    const url = new URL(pg.getConnectionUri());
    url.pathname = '/' + database;
    return postgresPool(url.toString(), 1);
  }
  return { admin, adminUri: pg.getConnectionUri(), provision: provision.toString(), app: app.toString(), openDatabase, first, stopServer: async () => stopServer?.(), startServer };
}

type PilotTopology = Awaited<ReturnType<typeof startPilotTopology>>;

export function withPilotTopology(t: TestContext, use: (topology: PilotTopology) => Promise<void>, environmentId?: string) {
  return withShutdown(async shutdown => use(await startPilotTopology(t, shutdown, environmentId)));
}

export async function waitForPilotFrontend(
  connection: Pick<Connection, 'healthService' | 'withAbortSignal' | 'withDeadline'>,
  deadline: number, signal: AbortSignal,
) {
  let lastError: unknown;
  while (Date.now() < deadline) {
    signal.throwIfAborted();
    try {
      const health = await connection.withAbortSignal(signal, () =>
        connection.withDeadline(Math.min(deadline, Date.now() + 4_000), () =>
          connection.healthService.check({ service: 'temporal.api.workflowservice.v1.WorkflowService' })));
      signal.throwIfAborted();
      // gRPC health ServingStatus.SERVING.
      if (Number(health.status) === 1) return;
    } catch (error) {
      signal.throwIfAborted();
      if (!isGrpcServiceError(error)
        || (error.code !== grpcStatus.UNAVAILABLE && error.code !== grpcStatus.DEADLINE_EXCEEDED)) throw error;
      lastError = error;
    }
    await delay(Math.min(100, Math.max(0, deadline - Date.now())), undefined, { signal });
  }
  signal.throwIfAborted();
  throw new Error('Timed out waiting for Temporal pilot frontend to report SERVING', { cause: lastError });
}

async function startPilotTopology(t: TestContext, shutdown: Close[], environmentId?: string) {
  const network = await new Network().start();
  shutdown.push(['Docker network', () => network.stop()]);
  const pg = await buildTopologyPostgres().withNetwork(network).start();
  shutdown.push(['PostgreSQL container', () => pg.stop()]);
  const url = pg.getConnectionUri();
  const admin = postgresPool(url, 1);
  shutdown.push(['PostgreSQL admin pool', () => admin.end()]);

  const passwords = {
    [PERSISTENCE_DB]: 'persistence-fixture',
    [VISIBILITY_DB]: 'visibility-fixture',
  };
  await withConnection(admin, async sql => {
    for (const [database, password] of Object.entries(passwords)) {
      await sql.query(`CREATE ROLE ${database} LOGIN PASSWORD '${password}'`);
      await sql.query(`CREATE ROLE ${database}_probe LOGIN PASSWORD '${password}-probe'`);
      await sql.query(`CREATE DATABASE ${database} OWNER ${database}`);
      await sql.query(`REVOKE CONNECT, TEMPORARY ON DATABASE ${database} FROM PUBLIC`);
      await sql.query(`GRANT CONNECT ON DATABASE ${database} TO ${database}_probe`);
    }
  });
  const script = await readFile(new URL('../../deploy/g5/temporal-schema.sh', import.meta.url), 'utf8');
  const schemaImage = await GenericContainer.fromDockerfile(
    fileURLToPath(new URL('../../deploy/g5/temporal/', import.meta.url)), 'schema-tools.Dockerfile',
  ).build();
  const tools = await buildSchemaTools(schemaImage).withNetwork(network).withEnvironment({ G5_TEMPORAL_DB_HOST: dbHost })
    .withCopyContentToContainer([
      { target: '/tmp/temporal-schema.sh', content: script },
      ...Object.entries(passwords).map(([database, content]) => ({ target: '/tmp/' + database + '.password', content })),
    ]).start();
  let schemaOutput: string;
  try {
    const persistence = await tools.exec(['/bin/sh', '/tmp/temporal-schema.sh', '/tmp', PERSISTENCE_DB]);
    assert.equal(persistence.exitCode, 0, persistence.output);
    const visibilityUrl = new URL(url);
    visibilityUrl.pathname = '/' + VISIBILITY_DB;
    const visibility = postgresPool(visibilityUrl.href, 1);
    try {
      await assert.rejects(withConnection(visibility, sql =>
        sql.query('SELECT curr_version FROM public.schema_version')), /relation "public.schema_version" does not exist/u);
    } finally { await visibility.end(); }
    t.diagnostic('Temporal FAIL-before resume: visibility has no public.schema_version while persistence is initialized');
    const resumed = await tools.exec(['/bin/sh', '/tmp/temporal-schema.sh', '/tmp']);
    assert.equal(resumed.exitCode, 0, resumed.output);
    assert.match(resumed.output, /temporal_persistence before=\d+\.\d+/u);
    assert.match(resumed.output, /temporal_visibility before=absent/u);
    schemaOutput = resumed.output;
  } finally { await tools.stop(); }

  const files = await pilotFiles(t, url, environmentId);
  async function storeConfig(database: keyof typeof passwords) {
    const db = new URL(url);
    db.pathname = '/' + database;
    const admin = postgresPool(db.href, 1);
    try {
      await withConnection(admin, sql => sql.query(`GRANT USAGE ON SCHEMA public TO ${database}_probe;
        GRANT SELECT ON public.schema_version TO ${database}_probe`));
    } finally { await admin.end(); }
    db.username = database + '_probe';
    db.password = passwords[database] + '-probe';
    const probe = postgresPool(db.href, 1);
    try {
      await withConnection(probe, async sql => {
        assert.equal((await sql.query('SELECT curr_version FROM public.schema_version')).rows.length, 1);
        await assert.rejects(sql.query('UPDATE public.schema_version SET curr_version=curr_version'), /permission denied/u);
      });
    } finally { await probe.end(); }
    const version = schemaOutput.match(new RegExp('^' + database + '=(\\d+\\.\\d+)$', 'mu'))?.[1];
    assert.ok(version);
    return { version, passwordFile: await files.file(database + '.password', passwords[database]),
      probePasswordFile: await files.file(database + '.probe-password', passwords[database] + '-probe') };
  }
  const temporal: PilotConfig['temporal'] = {
    serverDbHost: dbHost, serverDbPort: 5432, probeDbHost: pg.getHost(), probeDbPort: pg.getMappedPort(5432),
    frontendAddress: '127.0.0.1:7233', configFile: join(files.directory, 'production.yaml'),
    persistence: await storeConfig(PERSISTENCE_DB), visibility: await storeConfig(VISIBILITY_DB),
  };
  await renderTemporalConfig(temporal, readPilotSecret);
  const config = await readFile(temporal.configFile, 'utf8');
  // The TCP and gRPC checks share the startup budget, starting at the port wait.
  let startupDeadline = 0;
  const server = await buildTemporalServer(undefined, config, () => {
    startupDeadline = Date.now() + serverStartupTimeout;
  }).withNetwork(network).start();
  const stopServer = () => server.stop();
  shutdown.push(['Temporal server container', stopServer]);
  temporal.frontendAddress = server.getHost() + ':' + server.getMappedPort(7233);
  const connection = Connection.lazy({ address: temporal.frontendAddress, interceptors: [] });
  try { await waitForPilotFrontend(connection, startupDeadline, t.signal); }
  finally { await connection.close(); }
  return { admin, files, temporal, stopServer };
}
