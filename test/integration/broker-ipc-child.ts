import https from 'node:https';
import { listenBrainCredentialBroker } from '../../src/brain/broker-ipc-server.ts';
import type { BrainBrokerListenerPin } from '../../src/brain/broker-ipc-server.ts';
import type { BrainNativeAuthPin } from '../../src/brain/broker-native-auth.ts';
import { postgresPool } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, JournalHead } from '../../src/persistence/postgres.ts';
import { BrainIssuanceFailure } from '../../src/brain/issuance-outcome.ts';
import { brokerWarningStatus } from './broker-ipc-status.ts';

export type BrokerFixtureConfig = {
  pin: BrainBrokerListenerPin;
  endpoint: BrainNativeAuthPin;
  inventoryDigest: string;
  head: JournalHead;
  postgresUri: string;
  loseAck?: number;
};

const send = (value: string) => { if (process.connected) process.send?.(value); };
process.on('warning', warning => send(brokerWarningStatus(warning)));

// Exercise proxy bypass in node:https without enabling Undici's startup proxy.
const proxyOptions = { keepAlive: true, proxyEnv: process.env };
https.globalAgent = new https.Agent(proxyOptions);

const listenErrors = ['EACCES', 'EADDRINUSE', 'EINVAL', 'ENAMETOOLONG', 'ENOENT', 'EPERM'] as const;
const failures = ['failed:pool', 'failed:pin', 'failed:listener', 'failed:shutdown',
  ...listenErrors.map(code => 'failed:socket:' + code)];
function fail(reason: string) {
  send(failures.includes(reason) ? reason : 'failed:listener');
  process.exitCode = 1;
  if (process.connected) process.disconnect();
}

process.once('message', (config: BrokerFixtureConfig) => {
  void run(config).catch(() => fail('failed:pool'));
});

async function run(config: BrokerFixtureConfig) {
  const pg = postgresPool(config.postgresUri, 1);
  let commits = 0;
  const pool: ConnectionPool = {
    async connect() {
      const client = await pg.connect();
      let broken = false;
      return {
        ...client,
        async query(sql, params) {
          if (broken) throw new Error('fixture_commit_ack_lost');
          if (sql.includes('consume_brain_read_ticket_v2')) send('consume');
          if (sql.includes('commit_brain_jwt_issue')) send('issue');
          const result = await client.query(sql, params);
          if (sql === 'COMMIT' && ++commits === config.loseAck) {
            broken = true;
            throw new Error('fixture_commit_ack_lost');
          }
          return result;
        },
      };
    },
    end: () => pg.end(),
  };
  try {
    const listener = await listenBrainCredentialBroker({ pin: config.pin, endpoints: [config.endpoint], pool,
      denials: { head: () => Promise.resolve(config.head) }, inventoryDigest: config.inventoryDigest });
    const shutdown = () => {
      process.off('disconnect', shutdown);
      process.off('message', stop);
      void listener.close().finally(() => pool.end()).then(() => {
        if (process.connected) process.disconnect();
      }).catch(() => fail('failed:shutdown'));
    };
    const stop = (message: unknown) => { if (message === 'shutdown') shutdown(); };
    process.on('message', stop);
    process.once('disconnect', shutdown);
    send('ready');
  } catch (error) {
    const cause = error instanceof BrainIssuanceFailure ? error.cause : error;
    const socketCode = listenErrors.find(code => typeof cause === 'object' && cause !== null && 'code' in cause
      && cause.code === code);
    fail(socketCode ? 'failed:socket:' + socketCode
      : error instanceof BrainIssuanceFailure && error.kind === 'denied' ? 'failed:pin' : 'failed:listener');
    await pool.end();
  }
}
