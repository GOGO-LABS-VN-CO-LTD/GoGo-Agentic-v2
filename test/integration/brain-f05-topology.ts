// #576 B1 F-05 4b: the supervised Temporal topology and the persistent Workflow worker, in their own process (forked by
// brain-f05-temporal.ts). The F-05 parent already holds its whole 16-connection pool budget on the compose PostgreSQL,
// and withTopology opens one more on its own PostgreSQL, so it runs here. Protocol over IPC: `ready` with the frontend
// address once the namespace exists and the Workflow worker polls; on `stop` (or a lost parent) the worker drains and
// withTopology tears down in reverse order; the last message is `stopped` with the teardown outcome, and the exit code
// is 0 only when every close succeeded.
import { fileURLToPath } from 'node:url';
import { namespace } from './temporal-fixture.ts';
import { withTopology } from './temporal-topology.ts';
import { f05ControlQueue, f05WorkflowIdentity } from './brain-f05-worker-wire.ts';
const workflowsPath = fileURLToPath(new URL('./brain-f05-workflow.ts', import.meta.url));

export type TopologyMessage = { kind: 'ready'; address: string } | { kind: 'stopped'; ok: boolean; error?: string };

function send(message: TopologyMessage) {
  return new Promise<void>(resolve => {
    if (!process.connected || !process.send) return resolve();
    process.send(message, () => resolve());
  });
}

async function main() {
  const stop = new Promise<void>(resolve => {
    process.once('message', () => resolve());
    process.once('disconnect', () => resolve());
  });
  await withTopology(async topology => {
    const { NativeConnection, Worker } = await import('@temporalio/worker');
    const connection = await NativeConnection.connect({ address: topology.first.address });
    try {
      const worker = await Worker.create({ connection, namespace, taskQueue: f05ControlQueue, workflowsPath,
        identity: f05WorkflowIdentity, shutdownGraceTime: '5 seconds', shutdownForceTime: '10 seconds' });
      const running = worker.run();
      await send({ kind: 'ready', address: topology.first.address });
      await Promise.race([stop, running]);
      if (worker.getState() === 'RUNNING') worker.shutdown();
      await running;
    } finally {
      await connection.close();
    }
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  try {
    await main();
    await send({ kind: 'stopped', ok: true });
    process.exit(0);
  } catch (error) {
    const message = error instanceof AggregateError
      ? `${error.message}: ${error.errors.map(item => item instanceof Error ? item.message : String(item)).join('; ')}`
      : error instanceof Error ? error.stack ?? error.message : String(error);
    process.stderr.write(`f05 topology: ${message}\n`);
    await send({ kind: 'stopped', ok: false, error: message });
    process.exit(1);
  }
}
