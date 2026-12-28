// #576 B1 F-05 oracle stack access (oracle design decisions 1, 5 and 6). Host side of the compose stack that
// `deploy/cognee/f05/run-oracle.sh pki|up` brings up: the per-run PKI and ports, the seeding operator on the admin
// listener (separate CA), and the registration export that turns Cognee's persisted chunks into D2 registration
// overrides. Nothing here talks to the gate listener's search route; the oracle does that through the real chain.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes, X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { connect } from 'node:net';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from '../../src/contracts/digests.ts';
import { postgresPool, withConnection } from '../../src/persistence/postgres.ts';
import type { ConnectionPool } from '../../src/persistence/postgres.ts';
import { bootstrap, fixtureDeployment } from './pg-fixture.ts';

// Reserved, non-deliverable (RFC 2606 example.org; no MX for the subdomain). Cognee validates registration with
// pydantic EmailStr / email-validator, which refuses special-use names such as `.invalid` or `.test` outright.
/**
 * compose.yml JWT_LIFETIME_SECONDS for the gate's Cognee. The credential broker refuses a native JWT that lives more
 * than 60 s (credential-broker.ts jwtClaims, D2 0035); 50 s keeps a margin under it and below every ticket.
 */
export const f05NativeJwtLifetimeSeconds = 50;
export const f05NativeEmail = 'brain-native@f05.example.org';
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const maxAdminResponse = 8 * 1024 * 1024;

type Pem = Readonly<{ cert: Buffer; key: Buffer }>;
export type F05Stack = Readonly<{
  runDir: string; runId: string; gateIdentity: string; issuer: string; kid: string; audience: string;
  frontOrigin: string; adminOrigin: string; pgPort: number;
  gateCa: Buffer; gateCaFingerprint: string;
  receivers: readonly [Pem, Pem]; broker: Pem; operator: Pem; unpinnedReceiver: Pem; unpinnedBroker: Pem;
  admissionKey: Buffer; frontAttempts: string; collectorLog: string;
}>;

function envFile(path: string) {
  const values = new Map<string, string>();
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    const match = /^([A-Z0-9_]+)=(.*)$/.exec(line);
    if (match) values.set(match[1]!, match[2]!);
  }
  return (name: string) => {
    const value = values.get(name);
    assert.ok(value, `${path}: missing ${name}`);
    return value;
  };
}

/** Reads a run directory made by `run-oracle.sh pki` + `up`. Any missing piece fails setup, never skips. */
export function loadF05Stack(runDir: string): F05Stack {
  const stack = envFile(join(runDir, 'stack.env'));
  const ports = envFile(join(runDir, 'ports.env'));
  const host = (name: string) => readFileSync(join(runDir, 'host', name));
  const pem = (name: string): Pem => ({ cert: host(name + '.crt'), key: host(name + '.key') });
  const gateCa = host('gate-ca.crt');
  const runId = stack('F05_RUN_ID');
  return {
    runDir, runId, gateIdentity: stack('F05_GATE_IDENTITY'), issuer: stack('F05_ADMISSION_ISSUER'),
    kid: stack('F05_ADMISSION_KID'), audience: stack('F05_ADMISSION_AUDIENCE'),
    frontOrigin: 'https://127.0.0.1:' + ports('F05_FRONT_PORT'), adminOrigin: 'https://127.0.0.1:' + ports('F05_ADMIN_PORT'),
    pgPort: Number(ports('F05_PG_PORT')),
    gateCa, gateCaFingerprint: new X509Certificate(gateCa).fingerprint256.replaceAll(':', '').toLowerCase(),
    receivers: [pem('receiver-a'), pem('receiver-b')], broker: pem('broker'), operator: pem('operator'),
    unpinnedReceiver: pem('receiver-unpinned'), unpinnedBroker: pem('broker-unpinned'),
    admissionKey: host('admission.key'), frontAttempts: join(runDir, 'front', 'attempts.log'),
    collectorLog: join(runDir, 'collector', `events-${runId}.jsonl`),
  };
}

export type F05Response = Readonly<{ status: number; body: Buffer }>;

/** One HTTPS exchange with the gate (through the front or on the admin listener). SNI and SAN from the pin. */
export function f05Call(stack: F05Stack, origin: string, path: string, options: Readonly<{
  method?: string; body?: Buffer; headers?: Record<string, string>; client?: Pem | null; servername?: string;
  signal?: AbortSignal;
}> = {}): Promise<F05Response> {
  const servername = options.servername ?? stack.gateIdentity;
  return new Promise((resolve, reject) => {
    const req = request(new URL(path, origin), {
      method: options.method ?? 'GET', agent: false, ca: stack.gateCa, servername, minVersion: 'TLSv1.3',
      signal: options.signal ?? AbortSignal.timeout(120_000),
      ...(options.client ? { cert: options.client.cert, key: options.client.key } : {}),
      headers: { ...options.headers, ...(options.body ? { 'content-length': String(options.body.length) } : {}) },
      checkServerIdentity: (_host, cert) => new X509Certificate(cert.raw)
        .checkHost(stack.gateIdentity, { subject: 'never', wildcards: false }) ? undefined : new Error('f05: gate identity'),
    }, response => {
      const chunks: Buffer[] = [];
      let size = 0;
      response.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > maxAdminResponse) response.destroy(new Error('f05: response too large'));
        else chunks.push(chunk);
      });
      response.once('error', reject);
      response.once('end', () => resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks) }));
    });
    req.once('error', reject);
    req.end(options.body);
  });
}

function json(response: F05Response, label: string): Record<string, unknown> {
  assert.equal(response.status, 200, `${label}: HTTP ${response.status}`);
  const value: unknown = JSON.parse(response.body.toString('utf8'));
  assert.ok(value && typeof value === 'object' && !Array.isArray(value), label);
  return value as Record<string, unknown>;
}

const pause = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

const oracleScript = fileURLToPath(new URL('../../deploy/cognee/f05/run-oracle.sh', import.meta.url));
const maxDiagnostics = 48 * 1024;
/** One line, printable, bounded: an error code and message, never a stack or argument list. */
function describeError(error: unknown) {
  const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : undefined;
  const name = error instanceof Error ? error.name : typeof error;
  const message = error instanceof Error ? error.message : String(error);
  return `${code ?? name}: ${message}`.replace(/[\p{Cc}\p{Cf}]+/gu, ' ').slice(0, 300);
}

/** Whether anything accepts a TCP connection on a loopback port (the compose PostgreSQL publish, for comparison). */
export function probeLoopback(port: number, timeoutMs = 3_000): Promise<string> {
  return new Promise(resolve => {
    const socket = connect({ host: '127.0.0.1', port });
    const done = (result: string) => { socket.destroy(); resolve(result); };
    socket.setTimeout(timeoutMs, () => done('timeout'));
    socket.once('connect', () => done('open'));
    socket.once('error', error => done(describeError(error)));
  });
}

/** `run-oracle.sh diagnose`: service state, exit facts and log tails, redacted and bounded by the script. */
export function f05Diagnose(stack: F05Stack): string {
  const result = spawnSync('bash', [oracleScript, 'diagnose', stack.runDir], {
    encoding: 'utf8', timeout: 60_000, maxBuffer: 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'], env: process.env,
  });
  if (result.error) return `F05 diag: diagnose did not run (${describeError(result.error)})`;
  const lines = result.stdout.split('\n').filter(line => line.startsWith('F05 diag: '));
  if (result.status !== 0) lines.push(`F05 diag: diagnose exit ${result.status}`);
  return lines.join('\n');
}

/**
 * The gate image has no healthcheck: poll the admin listener (never the front, whose attempts log is evidence).
 * On timeout the failure carries the last client error, a loopback probe of the PostgreSQL publish and the stack's
 * own state (#576: the offline guest relays only the TAP stream, so stderr log dumps never reach the run log).
 */
export async function waitF05Ready(stack: F05Stack, timeoutMs = 300_000, diagnose: (stack: F05Stack) => string = f05Diagnose) {
  const started = Date.now();
  const deadline = started + timeoutMs;
  // Outcome per attempt (HTTP status or error code): whether the listener ever changed behaviour while starting.
  const outcomes = new Map<string, number>();
  let attempts = 0;
  for (;;) {
    attempts += 1;
    let lastError = 'none';
    const status = await f05Call(stack, stack.adminOrigin, '/openapi.json', { client: stack.operator,
      signal: AbortSignal.timeout(10_000) }).then(response => response.status, (error: unknown) => {
      lastError = describeError(error);
      return 0;
    });
    const outcome = status === 0 ? lastError.slice(0, lastError.indexOf(':')) : `http-${status}`;
    outcomes.set(outcome, (outcomes.get(outcome) ?? 0) + 1);
    if (status === 200) return;
    if (Date.now() >= deadline) {
      const pg = await probeLoopback(stack.pgPort);
      let report: string;
      try { report = diagnose(stack); } catch (error) { report = `F05 diag: diagnose failed (${describeError(error)})`; }
      throw new Error([
        `f05: gate not ready (last status ${status})`,
        `f05: waited_ms=${Date.now() - started} attempts=${attempts} last_error=${lastError}`,
        `f05: outcomes ${[...outcomes].map(([key, count]) => `${key}=${count}`).join(' ').slice(0, 300)}`,
        `f05: admin=${stack.adminOrigin} pg_port_probe=${pg}`,
        report.slice(0, maxDiagnostics),
      ].join('\n'));
    }
    await pause(2_000);
  }
}

/** nginx writes an attempt line when the session ends, after the client already has its response: poll for it. */
export async function waitForLines(file: string, patterns: readonly RegExp[], timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    let text = '';
    try { text = readFileSync(file, 'utf8'); } catch { /* not written yet */ }
    if (patterns.every(pattern => pattern.test(text))) return text;
    if (Date.now() >= deadline) throw new Error(`f05: ${file} lacks ${patterns.filter(p => !p.test(text)).join(', ')}`);
    await pause(250);
  }
}

export type SeedDocument = Readonly<{ name: string; text: string }>;
export type NativeSeed = Readonly<{
  nativeId: string; datasetId: string; credentialFile: string; documents: readonly SeedDocument[];
  /** Operator-side, in memory, never written or logged: a fresh native login on the admin listener: the native JWT lives at most f05NativeJwtLifetimeSeconds. */
  token: () => Promise<string>;
}>;

/**
 * Decision 6: one fixed reserved email in this run's fresh Cognee volume, random password, registered once through
 * the admin listener; an existing account (a reused volume) fails setup. The native ID comes from `/users/me`.
 * Decision 5 (first half): the dataset, owned by the native user, gets the seed documents and a foreground cognify.
 */
export async function seedF05Native(stack: F05Stack, datasetName: string, documents: readonly SeedDocument[]): Promise<NativeSeed> {
  const password = randomBytes(24).toString('base64url');
  const admin = (path: string, options: Parameters<typeof f05Call>[3] = {}) =>
    f05Call(stack, stack.adminOrigin, path, { client: stack.operator, ...options });
  const register = await admin('/api/v1/auth/register', { method: 'POST', headers: { 'content-type': 'application/json' },
    body: Buffer.from(JSON.stringify({ email: f05NativeEmail, password })) });
  assert.equal(register.status, 201, `native registration must create the account in a fresh volume (HTTP ${register.status})`);
  const form = Buffer.from(new URLSearchParams({ username: f05NativeEmail, password }).toString());
  const freshToken = async () => {
    const login = json(await admin('/api/v1/auth/login', { method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: form }), 'native login');
    const value = login.access_token;
    assert.ok(typeof value === 'string' && value.length > 0, 'native login token');
    return value;
  };
  const bearer = { authorization: 'Bearer ' + await freshToken() };
  const me = json(await admin('/api/v1/users/me', { headers: bearer }), 'native /users/me');
  assert.ok(typeof me.id === 'string' && uuidPattern.test(me.id), 'native id');
  assert.equal(me.email, f05NativeEmail);
  assert.equal(me.is_active, true);
  assert.equal(me.is_superuser, false);
  const dataset = json(await admin('/api/v1/datasets', { method: 'POST', headers: { ...bearer, 'content-type': 'application/json' },
    body: Buffer.from(JSON.stringify({ name: datasetName })) }), 'dataset');
  assert.ok(typeof dataset.id === 'string' && uuidPattern.test(dataset.id), 'dataset id');
  for (const document of documents) {
    const boundary = 'f05' + randomBytes(12).toString('hex');
    const part = (headers: string, value: string) => `--${boundary}\r\n${headers}\r\n\r\n${value}\r\n`;
    const body = Buffer.from(part(`Content-Disposition: form-data; name="data"; filename="${document.name}"\r\n`
      + 'Content-Type: text/plain', document.text) + part('Content-Disposition: form-data; name="datasetId"', dataset.id)
      + `--${boundary}--\r\n`);
    const added = await admin('/api/v1/add', { method: 'POST', body,
      headers: { ...bearer, 'content-type': `multipart/form-data; boundary=${boundary}` } });
    assert.equal(added.status, 200, `add ${document.name}: HTTP ${added.status}`);
  }
  const cognified = await admin('/api/v1/cognify', { method: 'POST', headers: { ...bearer, 'content-type': 'application/json' },
    body: Buffer.from(JSON.stringify({ datasetIds: [dataset.id], runInBackground: false })),
    signal: AbortSignal.timeout(600_000) });
  assert.equal(cognified.status, 200, `cognify: HTTP ${cognified.status}`);
  // The broker reads its credential from a 0400 file (broker-native-auth.ts readCredentials). Never logged.
  const credentialFile = join(stack.runDir, 'host', 'native-credential.json');
  writeFileSync(credentialFile, JSON.stringify({ username: f05NativeEmail, password }), { mode: 0o400, flag: 'wx' });
  return { nativeId: me.id, datasetId: dataset.id, credentialFile, documents, token: freshToken };
}

/** One additional native reader (4b, night/brainb1-4b-design-r2.md "Four native users total"). */
export type F05Reader = Readonly<{ label: string; nativeId: string; credentialFile: string }>;

/**
 * 4b: three more distinct, active, non-superuser Cognee accounts, so that each later independent revoke (cases 5, 6 and
 * 7) ends its own D1 credential and native subject (0035 native_subject_digest is unique per inventory row). Each one
 * is registered through the admin listener with a reserved address of its own, its UUID read back through login and
 * `/users/me`, given native `read` on the seed dataset by the dataset owner (Cognee's permissions route) and checked to
 * see that dataset in its own dataset list. Each credential goes to its own 0400 file; none is logged.
 */
export async function seedF05Readers(stack: F05Stack, seed: NativeSeed, labels: readonly string[]): Promise<F05Reader[]> {
  const admin = (path: string, options: Parameters<typeof f05Call>[3] = {}) =>
    f05Call(stack, stack.adminOrigin, path, { client: stack.operator, ...options });
  const ownerBearer = { authorization: 'Bearer ' + await seed.token() };
  const readers: F05Reader[] = [];
  for (const label of labels) {
    assert.match(label, /^[a-z0-9]{1,8}$/, 'reader label');
    const email = `brain-reader-${label}@f05.example.org`;
    const password = randomBytes(24).toString('base64url');
    const register = await admin('/api/v1/auth/register', { method: 'POST', headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify({ email, password })) });
    assert.equal(register.status, 201, `reader ${label}: registration must create the account in a fresh volume (HTTP ${register.status})`);
    const login = json(await admin('/api/v1/auth/login', { method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: Buffer.from(new URLSearchParams({ username: email, password }).toString()) }), `reader ${label} login`);
    assert.ok(typeof login.access_token === 'string' && login.access_token.length > 0, `reader ${label} login token`);
    const bearer = { authorization: 'Bearer ' + login.access_token };
    const me = json(await admin('/api/v1/users/me', { headers: bearer }), `reader ${label} /users/me`);
    assert.ok(typeof me.id === 'string' && uuidPattern.test(me.id), `reader ${label} native id`);
    assert.notEqual(me.id, seed.nativeId, `reader ${label} is a distinct native user`);
    assert.ok(readers.every(reader => reader.nativeId !== me.id), `reader ${label} is a distinct native user`);
    assert.equal(me.email, email);
    assert.equal(me.is_active, true, `reader ${label} is active`);
    assert.equal(me.is_superuser, false, `reader ${label} is not a superuser`);
    const granted = await admin(`/api/v1/permissions/datasets/${me.id}?permission_name=read`, { method: 'POST',
      headers: { ...ownerBearer, 'content-type': 'application/json' }, body: Buffer.from(JSON.stringify([seed.datasetId])) });
    assert.equal(granted.status, 200, `reader ${label}: the dataset owner grants native read on the seed dataset (HTTP ${granted.status})`);
    const datasets = await admin('/api/v1/datasets', { headers: bearer });
    assert.equal(datasets.status, 200, `reader ${label}: dataset list (HTTP ${datasets.status})`);
    const listed: unknown = JSON.parse(datasets.body.toString('utf8'));
    assert.ok(Array.isArray(listed) && listed.some((entry: unknown) => typeof entry === 'object' && entry !== null && 'id' in entry
      && entry.id === seed.datasetId), `reader ${label}: native read on the seed dataset is visible to the reader`);
    const credentialFile = join(stack.runDir, 'host', `native-credential-${label}.json`);
    writeFileSync(credentialFile, JSON.stringify({ username: email, password }), { mode: 0o400, flag: 'wx' });
    readers.push({ label, nativeId: me.id, credentialFile });
  }
  return readers;
}

export type F05Registration = Readonly<{
  chunkId: string; providerDocumentId: string; chunkIndex: number; passageDigest: string;
  spanStart: number; spanEnd: number; sourceName: string;
}>;

/**
 * Decision 5 (second half), pure: Cognee's persisted DocumentChunk nodes for the seed dataset, as returned by the
 * admin graph export (`GET /api/v1/datasets/{id}/graph`: id, type, properties.{text, chunk_index, document_id}),
 * become D2 registration overrides. `passageDigest` is SHA-256 of the exact UTF-8 `hit.text` the adapter will digest;
 * the span is the UTF-8 byte range of that text in the one seed source that contains it exactly once. A missing
 * field, a chunk found in no source or more than once, or a duplicated chunk id fails setup.
 */
export function f05RegistrationsFromGraph(graph: unknown, documents: readonly SeedDocument[]): F05Registration[] {
  const nodes = (graph as { nodes?: unknown } | null)?.nodes;
  if (!Array.isArray(nodes)) throw new Error('f05 registration: graph export has no nodes');
  const seen = new Set<string>();
  const registrations: F05Registration[] = [];
  for (const node of nodes as unknown[]) {
    if (!node || typeof node !== 'object' || (node as { type?: unknown }).type !== 'DocumentChunk') continue;
    const { id, properties } = node as { id?: unknown; properties?: Record<string, unknown> };
    const text = properties?.text;
    const chunkIndex = properties?.chunk_index;
    const documentId = properties?.document_id;
    if (typeof id !== 'string' || !uuidPattern.test(id) || typeof text !== 'string' || !text
      || !Number.isSafeInteger(chunkIndex) || (chunkIndex as number) < 0
      || typeof documentId !== 'string' || !uuidPattern.test(documentId)) {
      throw new Error('f05 registration: chunk node lacks id, text, chunk_index or document_id');
    }
    if (seen.has(id)) throw new Error('f05 registration: duplicate chunk id');
    seen.add(id);
    const passage = Buffer.from(text, 'utf8');
    const hits = documents.flatMap(document => {
      const source = Buffer.from(document.text, 'utf8');
      const first = source.indexOf(passage);
      if (first < 0) return [];
      if (source.indexOf(passage, first + 1) >= 0) throw new Error('f05 registration: passage repeats inside a source');
      return [{ document, first }];
    });
    const hit = hits[0];
    if (!hit || hits.length !== 1) throw new Error('f05 registration: chunk maps to no seed source or to several');
    registrations.push({ chunkId: id, providerDocumentId: documentId, chunkIndex: chunkIndex as number,
      passageDigest: sha256(passage), spanStart: hit.first, spanEnd: hit.first + passage.length, sourceName: hit.document.name });
  }
  if (registrations.length === 0) throw new Error('f05 registration: no persisted chunks');
  for (const document of documents) {
    if (!registrations.some(entry => entry.sourceName === document.name)) {
      throw new Error('f05 registration: a seed source produced no chunk');
    }
  }
  return registrations;
}

/** Export after cognify, before any measured search, with ingestion stopped (the suite runs no add/cognify after). */
export async function exportF05Registrations(stack: F05Stack, seed: NativeSeed) {
  const graph = await f05Call(stack, stack.adminOrigin, `/api/v1/datasets/${seed.datasetId}/graph`,
    { client: stack.operator, headers: { authorization: 'Bearer ' + await seed.token() } });
  return f05RegistrationsFromGraph(json(graph, 'graph export'), seed.documents);
}

/** 4b: the compose PostgreSQL URIs a reasoning-worker process opens its own pools on (superuser and fixture logins). */
export function f05PostgresUri(stack: F05Stack, login: 'admin' | 'app') {
  if (login === 'app') return `postgres://v2_app_fixture:v2-app-fixture@127.0.0.1:${stack.pgPort}/test`;
  const password = readFileSync(join(stack.runDir, 'secrets', 'pg-admin-password'), 'utf8').trim();
  return `postgres://postgres:${password}@127.0.0.1:${stack.pgPort}/test`;
}

/**
 * The compose PostgreSQL the gate's DSN points at, migrated and provisioned exactly like PG-A (pg-fixture bootstrap:
 * roles, migrations, fixture logins incl. v2_brain_gate_fixture). Waits, bounded, for the server to accept logins.
 */
export async function bootstrapF05Postgres(stack: F05Stack, timeoutMs = 60_000): Promise<ConnectionPool> {
  const password = readFileSync(join(stack.runDir, 'secrets', 'pg-admin-password'), 'utf8').trim();
  const admin = postgresPool(`postgres://postgres:${password}@127.0.0.1:${stack.pgPort}/test`, 1,
    { connectionTimeoutMillis: 5_000 });
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const ready = await withConnection(admin, client => client.query('SELECT 1')).then(() => true, () => false);
    if (ready) break;
    if (Date.now() >= deadline) {
      await admin.end();
      throw new Error('f05: compose PostgreSQL not ready');
    }
    await pause(1_000);
  }
  // bootstrap() migrates and seeds the deployment row itself (probe 5: a second seedDeployment hit 23505).
  // A fresh compose volume holds no v2 roles yet; any other state is refused rather than re-seeded.
  const { rows } = await withConnection(admin, client => client.query(
    "SELECT count(*)::int AS roles FROM pg_roles WHERE rolname = 'v2_owner'"));
  assert.equal(rows[0]?.roles, 0, 'f05: compose PostgreSQL must be fresh');
  await bootstrap(admin);
  const deployment = await withConnection(admin, client => client.query(
    'SELECT environment_id FROM v2.deployment'));
  assert.deepEqual(deployment.rows, [{ environment_id: fixtureDeployment.environmentId }]);
  return admin;
}

// Worker ops that read dataset storage; mirrors collector.py READ_OPS (pinned in entrypoints.json).
const readOps: Readonly<Record<string, readonly number[]>> = {
  KuzuSubprocessSession: [12], LanceDBSubprocessSession: [110, 112, 120, 121, 126, 130, 131],
};
export type CollectorEvent = Readonly<{
  kind: string; request?: string | null; dispatch?: string | null; listener?: string; path?: string; status?: number | null;
  session?: string; op?: number; signal?: string | null; incarnation?: string; seq?: number; t_wall_ns?: number;
}>;

/** The deployment's mode -> backend operation binding the receiver pins (F-03; entrypoints.json backend_operation). */
export const f05Operations = (() => {
  const entrypoints = JSON.parse(readFileSync(new URL('../../deploy/cognee/f05/entrypoints.json', import.meta.url), 'utf8')) as {
    modes: Record<'CHUNKS' | 'CHUNKS_LEXICAL', { backend_operation: string }> };
  return Object.freeze({ CHUNKS: entrypoints.modes.CHUNKS.backend_operation,
    CHUNKS_LEXICAL: entrypoints.modes.CHUNKS_LEXICAL.backend_operation });
})();

/** Classify confirmed reads independently of the gate's signature table. */
export function classifyWorkerReplies(reads: readonly CollectorEvent[]): string {
  const [first, ...rest] = reads;
  const graph = (event?: CollectorEvent) => event?.session === 'KuzuSubprocessSession' && event.op === 12;
  if (!graph(first)) return 'unmatched';
  if (rest.some(event => event.session === 'LanceDBSubprocessSession' && event.op === 131)) return f05Operations.CHUNKS;
  return rest.some(event => graph(event) && event.signal === 'document_chunk_nodes')
    ? f05Operations.CHUNKS_LEXICAL : 'unmatched';
}

/** Every protected attempt and reply in the window must belong to this dispatch. */
export function observedReads(window: ReturnType<typeof collectorWindow>, dispatchId: string,
  mode: 'CHUNKS' | 'CHUNKS_LEXICAL', label: string): string {
  assert.ok(window.reads.length > 0, `${label}: the protected read ran`);
  assert.deepEqual([...window.reads, ...window.replies].filter(event => event.dispatch !== dispatchId)
    .map(event => ({ session: event.session, op: event.op, dispatch: event.dispatch ?? null })), [],
  `${label}: every protected read belongs to dispatch ${dispatchId}`);
  const seen = classifyWorkerReplies(window.replies);
  assert.equal(seen, f05Operations[mode], `${label}: the recorder saw the ${mode} operation `
    + JSON.stringify(window.reads.map(event => `${event.session ?? '?'}:${event.op ?? '?'}`)));
  return seen;
}
export type CollectorRecord = Readonly<{ collectorSeq: number; kind: string; event?: CollectorEvent }>;

export function collectorRecords(stack: F05Stack): CollectorRecord[] {
  let text = '';
  try { text = readFileSync(stack.collectorLog, 'utf8'); } catch { return []; }
  return text.split('\n').filter(Boolean).map(line => {
    const record = JSON.parse(line) as { collector_seq?: unknown; kind?: unknown; event?: CollectorEvent };
    assert.ok(typeof record.collector_seq === 'number' && typeof record.kind === 'string', 'collector record shape');
    return { collectorSeq: record.collector_seq, kind: record.kind, ...(record.event ? { event: record.event } : {}) };
  });
}

/**
 * An acknowledged sequence boundary. The recorder emits a request's `exit` only after the collector fsynced and
 * acknowledged every earlier event of that process, so once the exit of a marker request (admin listener,
 * `/openapi.json`, nothing else in flight) is in the log, every read before the marker sits below its sequence.
 * Measured windows start after it; setup reads (seed, cognify, export) can never be counted in them.
 */
export async function collectorBoundary(stack: F05Stack, timeoutMs = 15_000): Promise<number> {
  const before = collectorRecords(stack).at(-1)?.collectorSeq ?? 0;
  const marker = await f05Call(stack, stack.adminOrigin, '/openapi.json', { client: stack.operator });
  assert.equal(marker.status, 200, 'collector marker request');
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const records = collectorRecords(stack).filter(record => record.collectorSeq > before);
    const entry = records.find(record => record.event?.kind === 'entry' && record.event.listener === 'admin'
      && record.event.path === '/openapi.json');
    const exit = entry && records.find(record => record.event?.kind === 'exit' && record.event.request === entry.event?.request);
    if (exit) return exit.collectorSeq;
    if (Date.now() >= deadline) throw new Error('f05: collector boundary not acknowledged');
    await pause(250);
  }
}

/** Events after a boundary: gate-listener entries, read-op backend events, and any gap/restart that voids the window. */
export function collectorWindow(stack: F05Stack, after: number) {
  const records = collectorRecords(stack);
  const window = records.filter(record => record.collectorSeq > after);
  const sequence = records.every((record, index) => record.collectorSeq === index + 1);
  const voided = window.some(record => record.kind === 'gap' || record.kind === 'collector_start');
  const events = window.flatMap(record => record.kind === 'event' && record.event ? [record.event] : []);
  const readEvents = events.filter(event => (readOps[event.session ?? ''] ?? []).includes(event.op ?? -1));
  return {
    complete: sequence && !voided,
    entries: events.filter(event => event.kind === 'entry'),
    reads: readEvents.filter(event => event.kind === 'backend'),
    replies: readEvents.filter(event => event.kind === 'backend_reply'),
  };
}

/** Front attempt lines (one per connection); `waitForLines` covers the session-end write delay. */
export function frontAttempts(stack: F05Stack): string[] {
  try { return readFileSync(stack.frontAttempts, 'utf8').split('\n').filter(Boolean); } catch { return []; }
}
