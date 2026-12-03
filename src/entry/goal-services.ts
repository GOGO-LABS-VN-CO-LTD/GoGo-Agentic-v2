import { Client, Connection } from '@temporalio/client';
import { deny } from '../contracts/scope.ts';
import { postgresPool } from '../persistence/postgres.ts';
import type { GoalCliDeployment } from './goal-config.ts';

export type GoalHostBinding = Omit<GoalCliDeployment, 'pool' | 'client'> & {
  postgresUri: string;
  temporal: { address: string; namespace: string };
};

export async function openGoalDeployment(binding: GoalHostBinding): Promise<GoalCliDeployment> {
  const { postgresUri, temporal, close, ...bindings } = binding;
  let pool: ReturnType<typeof postgresPool> | undefined;
  let connection: Connection | undefined;
  const shutdown = async () => {
    await Promise.all([pool?.end(), connection?.close(), close?.()]);
  };
  try {
    if (!postgresUri || !temporal?.address || !temporal.namespace) return deny('goal_cli_host_unavailable');
    pool = postgresPool(postgresUri, 1, { connectionTimeoutMillis: 4_000 });
    connection = Connection.lazy({ address: temporal.address, connectTimeout: '1 second' });
    return { ...bindings, pool, client: new Client({ connection, namespace: temporal.namespace }), close: shutdown };
  } catch (error) {
    await shutdown();
    throw error;
  }
}
