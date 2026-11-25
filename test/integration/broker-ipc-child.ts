import { listenBrainCredentialBroker } from '../../src/brain/broker-ipc-server.ts';
import type { BrainBrokerListenerPin } from '../../src/brain/broker-ipc-server.ts';
import type { BrainNativeAuthPin } from '../../src/brain/broker-native-auth.ts';
import { postgresPool } from '../../src/persistence/postgres.ts';
import type { ConnectionPool, JournalHead } from '../../src/persistence/postgres.ts';

export type BrokerFixtureConfig = {
  pin: BrainBrokerListenerPin;
  endpoint: BrainNativeAuthPin;
  inventoryDigest: string;
  head: JournalHead;
  postgresUri: string;
  loseAck?: number;
};

const send = (value: 'ready' | 'failed' | 'consume' | 'issue') => process.send?.(value);
process.once('message', (config: BrokerFixtureConfig) => {
  void run(config).catch(() => {
    send('failed');
    process.exitCode = 1;
    process.disconnect();
  });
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
          if (sql.includes('consume_brain_read_ticket')) send('consume');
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
    process.once('disconnect', () => {
      void listener.close().then(() => pool.end()).catch(() => { process.exitCode = 1; });
    });
    send('ready');
  } catch (error) {
    await pool.end();
    throw error;
  }
}
