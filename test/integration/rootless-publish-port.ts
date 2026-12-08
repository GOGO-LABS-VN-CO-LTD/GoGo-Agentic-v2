import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import type { TestContext } from 'node:test';
import { PostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';
import { getContainerRuntimeClient } from 'testcontainers';
import { PGVECTOR_IMAGE, startPostgres } from './pg-fixture.ts';

const holdClientPort = String.raw`
import socket
import struct
import sys

port = int(sys.argv[1])
with socket.socket() as client, socket.socket() as listener:
    # Linux 6.3+ IP_LOCAL_PORT_RANGE clamps this socket's auto-bind to one port.
    client.setsockopt(socket.IPPROTO_IP, 51, struct.pack("=I", port | (port << 16)))
    client.bind(("127.0.0.1", 0))
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    client.connect(listener.getsockname())
    accepted, _ = listener.accept()
    with accepted:
        print(client.getsockname()[1], flush=True)
        sys.stdin.read()
`;

export async function rootlessPublishPortCase(t: TestContext) {
  const range = (await readFile('/proc/sys/net/ipv4/ip_local_port_range', 'utf8')).trim();
  const [low, high] = range.split(/\s+/).map(Number);
  assert.ok(low && high && low <= high, `Invalid client port range: ${range}`);
  const { container: docker } = await getContainerRuntimeClient();

  // Slot A has a fresh daemon. Moby's first dynamic publish starts at the
  // bridge range's lower bound. On the base image both lower bounds are 32768.
  // Clamp only the client socket, leaving Docker's dynamic selection intact.
  const holder = spawn('python3', ['-c', holdClientPort, String(low)], { stdio: ['pipe', 'pipe', 'inherit'] });
  const closed = new Promise<void>(resolve => { holder.once('close', () => resolve()); });
  t.after(async () => {
    holder.stdin.end();
    await closed;
  });
  const lines = createInterface({ input: holder.stdout });
  const output = lines[Symbol.asyncIterator]();
  await once(holder, 'spawn');
  const observed = await output.next();
  lines.close();
  assert.ok(!observed.done, 'Client exited before reporting its local port');
  assert.equal(observed.value, String(low), 'Expected an automatically assigned client port');
  t.diagnostic(`image=${PGVECTOR_IMAGE} client_range=${low}-${high} held_port=${low}`);

  class PortProbeContainer extends PostgreSqlContainer {
    protected override containerCreated(id: string) {
      // The created container also needs removal when Docker rejects start.
      t.after(async () => {
        await docker.dockerode.getContainer(id).remove({ force: true, v: true });
      });
      return Promise.resolve();
    }
  }

  const probe = new PortProbeContainer(PGVECTOR_IMAGE);
  const container = await startPostgres(probe).catch((error: unknown) => {
    assert.ok(error instanceof Error && 'statusCode' in error && error.statusCode === 500, String(error));
    assert.match(error.message, /RootlessKit PortManager\.AddPort\(\)/);
    assert.ok(error.message.includes(`:${low}: bind: address already in use`), error.message);
    throw error;
  });
  const uri = container.getConnectionUri();
  const published = Number(new URL(uri).port);
  t.diagnostic(`published_port=${published}`);
  assert.ok(published >= 32768 && published <= 60999 && (published < low || published > high),
    `Published port ${published} overlaps client range ${low}-${high} or is outside the allocator range`);
  const client = new pg.Client({ connectionString: uri });
  try {
    await client.connect();
    assert.deepEqual((await client.query('SELECT 1 AS ready')).rows, [{ ready: 1 }]);
  } finally {
    await client.end();
  }
}
