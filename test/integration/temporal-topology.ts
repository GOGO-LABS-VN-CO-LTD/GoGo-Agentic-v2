import assert from 'node:assert/strict';
import { PassThrough, Readable } from 'node:stream';
import { text } from 'node:stream/consumers';
import { PostgreSqlContainer } from '@testcontainers/postgresql';
import { GenericContainer, getContainerRuntimeClient, Network, Wait } from 'testcontainers';
import type { WaitStrategy } from 'testcontainers';
import { Connection } from '@temporalio/client';
import type { TLSConfig } from '@temporalio/client';
import { msToTs } from '@temporalio/common/time';
import { postgresPool, withConnection } from '../../src/persistence/postgres.ts';
import { PERSISTENCE_DB, TEMPORAL_SCHEMA_IMAGE, TEMPORAL_SERVER_IMAGE, VISIBILITY_DB } from '../../src/temporal/topology.ts';
import { bootstrap, CONTAINER_QUOTA, PGVECTOR_IMAGE } from './pg-fixture.ts';

import { namespace } from './temporal-fixture.ts';

function withStartupLogTail(wait: WaitStrategy): WaitStrategy {
  const waitUntilReady = wait.waitUntilReady.bind(wait);
  wait.waitUntilReady = async (container, ports, startTime) => {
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

export function buildSchemaTools() {
  return new GenericContainer(TEMPORAL_SCHEMA_IMAGE).withResourcesQuota(CONTAINER_QUOTA)
    .withEntrypoint(['/bin/sh', '-c']).withCommand(['echo schema-tool-ready; sleep 120'])
    .withWaitStrategy(withStartupLogTail(Wait.forLogMessage('schema-tool-ready')));
}

export function buildTemporalServer(tls?: FrontendTLS) {
  return new LoopbackTemporal().withResourcesQuota(CONTAINER_QUOTA)
    .withEnvironment({ GOMEMLIMIT: '750MiB', GOMAXPROCS: '1' })
    .withCopyContentToContainer([
      { target: '/etc/temporal/config/v2.yaml', content: serverConfig(tls) },
      { target: '/etc/temporal/config/v2-dynamic.yaml', content: '{}\n' },
    ])
    .withEntrypoint(['temporal-server']).withCommand(['--root', '/etc/temporal', '--env', 'v2', 'start'])
    .withWaitStrategy(withStartupLogTail(Wait.forListeningPorts())).withStartupTimeout(120_000);
}

type Close = () => Promise<unknown>;
export type TemporalTopology = Awaited<ReturnType<typeof startTopology>>;

export async function withTopology(use: (topology: TemporalTopology) => Promise<void>, tls?: FrontendTLS) {
  const shutdown: Close[] = [];
  try {
    await use(await startTopology(shutdown, tls));
  } finally {
    const failures: unknown[] = [];
    for (const close of shutdown.reverse()) {
      try { await close(); }
      catch (error) { failures.push(error); }
    }
    if (failures.length) throw new AggregateError(failures, 'Temporal test topology teardown failed');
  }
}

async function startTopology(shutdown: Close[], tls?: FrontendTLS) {
  const network = await new Network().start();
  shutdown.push(() => network.stop());
  const pg = await buildTopologyPostgres().withNetwork(network).start();
  shutdown.push(() => pg.stop());
  const admin = postgresPool(pg.getConnectionUri(), 1);
  shutdown.push(() => admin.end());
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

  let stopServer: Close | undefined;
  async function startServer() {
    const server = await buildTemporalServer(tls).withNetwork(network).start();
    // Testcontainers makes repeated calls to this container's stop idempotent.
    stopServer = () => server.stop();
    shutdown.push(stopServer);
    const address = `${server.getHost()}:${server.getMappedPort(7233)}`;
    const connection = Connection.lazy({ address, ...(tls && { tls: tls.control }), connectTimeout: '20 seconds' });
    shutdown.push(() => connection.close());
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
