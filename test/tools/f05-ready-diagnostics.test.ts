import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:net';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { waitF05Ready } from '../integration/brain-f05-stack.ts';
import type { F05Stack } from '../integration/brain-f05-stack.ts';

// #576: the qualification guest relays only the TAP stream, so a gate that never answers must explain itself in the
// suite failure: the last client error, whether the compose PostgreSQL publish answers, and the stack's own state.

function pem(t: TestContext) {
  const directory = mkdtempSync(join(tmpdir(), 'f05-ready-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  execFileSync('openssl', ['req', '-x509', '-sha256', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-pkeyopt', 'ec_param_enc:named_curve', '-nodes', '-days', '1', '-subj', '/CN=f05-ready',
    '-keyout', 'leaf.key', '-out', 'leaf.crt'], { cwd: directory, stdio: 'ignore' });
  return { cert: readFileSync(join(directory, 'leaf.crt')), key: readFileSync(join(directory, 'leaf.key')) };
}

async function freePort() {
  const server = createServer();
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address() as AddressInfo;
  server.close();
  await once(server, 'close');
  return port;
}

async function listening(t: TestContext) {
  const server = createServer(socket => socket.destroy());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  return (server.address() as AddressInfo).port;
}

function stackFor(t: TestContext, adminPort: number, pgPort: number): F05Stack {
  const leaf = pem(t);
  return {
    runDir: '/nonexistent/f05-run', runId: 'r', gateIdentity: 'cognee-gate.f05.internal', issuer: 'i', kid: 'k',
    audience: 'a', frontOrigin: 'https://127.0.0.1:1', adminOrigin: `https://127.0.0.1:${adminPort}`, pgPort,
    gateCa: leaf.cert, gateCaFingerprint: '', receivers: [leaf, leaf], broker: leaf, operator: leaf,
    unpinnedReceiver: leaf, unpinnedBroker: leaf, admissionKey: leaf.key, frontAttempts: '', collectorLog: '',
  };
}

void test('#576 F-05 readiness timeout reports the last error, the PostgreSQL publish probe and the stack state', async t => {
  const stack = stackFor(t, await freePort(), await listening(t));
  const seen: F05Stack[] = [];
  const error = await waitF05Ready(stack, 0, value => {
    seen.push(value);
    return 'F05 diag: cognee-gate status=exited exit=137 oom_killed=true';
  }).then(() => undefined, (failure: unknown) => failure);
  assert.ok(error instanceof Error);
  const lines = error.message.split('\n');
  assert.equal(lines[0], 'f05: gate not ready (last status 0)');
  assert.match(lines[1]!, /^f05: waited_ms=\d+ attempts=1 last_error=ECONNREFUSED: /);
  assert.equal(lines[2], 'f05: outcomes ECONNREFUSED=1');
  assert.equal(lines[3], `f05: admin=${stack.adminOrigin} pg_port_probe=open`);
  assert.equal(lines[4], 'F05 diag: cognee-gate status=exited exit=137 oom_killed=true');
  assert.deepEqual(seen, [stack]);
});

void test('#576 F-05 readiness timeout bounds the report and survives a failing diagnose', async t => {
  const closed = await freePort();
  const stack = stackFor(t, closed, closed);
  const huge = await waitF05Ready(stack, 0, () => 'F05 diag: ' + 'x'.repeat(200_000)).then(() => undefined, (e: unknown) => e);
  assert.ok(huge instanceof Error);
  assert.ok(huge.message.length < 49 * 1024, String(huge.message.length));
  assert.match(huge.message, /pg_port_probe=ECONNREFUSED: /);
  const thrown = await waitF05Ready(stack, 0, () => { throw new Error('docker\nmissing'); }).then(() => undefined, (e: unknown) => e);
  assert.ok(thrown instanceof Error);
  assert.match(thrown.message, /^f05: gate not ready \(last status 0\)\n/);
  assert.match(thrown.message, /\nF05 diag: diagnose failed \(Error: docker missing\)$/);
});
