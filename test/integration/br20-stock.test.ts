import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appendFileSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createSecureServer } from 'node:http2';
import type { Http2SecureServer as Server2 } from 'node:http2';
import { createServer as createNetServer } from 'node:net';
import type { Server as NetServer, Socket } from 'node:net';
import { dirname, join } from 'node:path';
import { createRequire } from 'node:module';
import { createHash, randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import { InterceptingCall, Server, ServerCredentials, status } from '@grpc/grpc-js';
import { Connection } from '@temporalio/client';
import { msToTs } from '@temporalio/common/time';
import proto from '@temporalio/proto';
import { withConnection } from '../../src/persistence/postgres.ts';
import { PERSISTENCE_DB, TEMPORAL_SCHEMA_IMAGE, TEMPORAL_SERVER_IMAGE, VISIBILITY_DB } from '../../src/temporal/topology.ts';
import { PGVECTOR_IMAGE } from './pg-fixture.ts';
import { parse } from 'yaml';
import { serverConfig, withTopology } from './temporal-topology.ts';
import { deniedRPCs, ipv4Loopback, suiteRPCs, tlsHandshake, transportFailure, peerTlsError, workflowDescriptor, workflowRPC } from './br20-rpc.ts';
import { assertCoverage, bindEvidence, principalOf } from './br20-receipt.ts';
import type { DeniedAction } from './br20-rpc.ts';
import { br20TLS } from './br20-tls.ts';
import { br20Worker, declaredWorkflows, taskQueue } from './br20-worker.ts';

const workflowType = declaredWorkflows['br20-positive'];
const requirePackage = createRequire(import.meta.url);
const digest = (value: unknown) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const missing = { code: status.NOT_FOUND } as const;
const verdictScript = fileURLToPath(new URL('./br20-verdict.py', import.meta.url));
const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
// The files whose code produces or judges BR-20 receipts (review F-07).
const observerSources = [
  'test/integration/br20-stock.test.ts', 'test/integration/br20-rpc.ts', 'test/integration/br20-receipt.ts',
  'test/integration/br20-worker.ts', 'test/integration/br20-tls.ts', 'test/integration/br20-verdict.py',
  'test/integration/fixtures/br20-workflow.ts', 'test/integration/temporal-topology.ts',
  'src/persistence/postgres.ts', 'src/temporal/topology.ts', 'test/integration/pg-fixture.ts',
  'test/integration/temporal-fixture.ts', 'test/fixtures/temporal-timing.ts',
  'deploy/cognee/a3s5_rows.py', 'deploy/cognee/a3_binding.py', 'deploy/cognee/cops.py',
  'deploy/cognee/registry_bootstrap.py', 'deploy/cognee/temporal_scan.py',
].sort();
function assertObserversClean(root: string) {
  assert.equal(execFileSync('git', ['status', '--porcelain', '--', ...observerSources], { cwd: root, encoding: 'utf8' }), '',
    'BR-20 observer files differ from HEAD; controlSha would not name the code that ran');
}
function digestObservers(root: string) {
  return digest(observerSources.map(file => [file, createHash('sha256').update(readFileSync(join(root, file))).digest('hex')]));
}
function fixtureReceipt(namespace: string) {
  const manifest = { namespace, taskQueue, workflows: declaredWorkflows };
  return { manifest, manifestDigest: digest(manifest), decisionId: null, policyDigest: null, bundleDigest: null };
}
const stockImage = 'temporalio/server:1.32.2@sha256:7bf69188a6232fea14869b9cef3d94aa82a1601d99517f7e86c71f22da4e0670';

const W = '/temporal.api.workflowservice.v1.WorkflowService/';
const O = '/temporal.api.operatorservice.v1.OperatorService/';
const A = '/temporal.server.api.adminservice.v1.AdminService/';
// Design §2 table: each SUITE_API_DENIALS action and the full method names the suite must be refused.
const designDenials = {
  'namespace-register': [W + 'RegisterNamespace'],
  'namespace-update': [W + 'UpdateNamespace'],
  'namespace-delete': [O + 'DeleteNamespace'],
  'workflow-delete': [W + 'DeleteWorkflowExecution'],
  'workflow-reset': [W + 'ResetWorkflowExecution'],
  'history-delete': [A + 'DeleteWorkflowExecution'],
  'operator-search-attributes': [O + 'AddSearchAttributes', O + 'RemoveSearchAttributes'],
  'start-undeclared-workflow': [W + 'StartWorkflowExecution'],
};

function validatorDenials() {
  const rows = fileURLToPath(new URL('../../deploy/cognee/', import.meta.url));
  return JSON.parse(execFileSync('python3', ['-B', '-c',
    'import json, sys; sys.path.insert(0, sys.argv[1]); from a3s5_rows import SUITE_API_DENIALS; print(json.dumps(SUITE_API_DENIALS))',
    rows], { encoding: 'utf8' })) as string[];
}

void test('BR-20 oracle pins distinct unary Workflow, Operator and Admin descriptors', () => {
  assert.equal(TEMPORAL_SERVER_IMAGE, stockImage);
  assert.deepEqual(Object.keys(deniedRPCs), validatorDenials());
  assert.deepEqual(Object.fromEntries(Object.entries(deniedRPCs).map(([action, rpcs]) =>
    [action, rpcs.map(rpc => rpc.descriptor.path)])), designDenials);
  const { 'history-delete': [history] } = deniedRPCs;
  assert.equal(history.encode({ namespace: 'n', execution: { workflowId: 'w', runId: 'r' } }).toString('hex'),
    '0a016e12060a0177120172');
  assert.deepEqual(history.decode(Buffer.from('0a0177', 'hex')), { warnings: ['w'] });
  const descriptors = Object.values(deniedRPCs).flat().map(rpc => rpc.descriptor);
  assert.equal(new Set(descriptors.map(rpc => rpc.path)).size, 9);
  for (const rpc of descriptors) {
    assert.equal(rpc.requestStream, false);
    assert.equal(rpc.responseStream, false);
    assert.ok(rpc.requestType.endsWith(rpc.path.split('/').at(-1) + 'Request'));
    assert.ok(rpc.responseType.endsWith(rpc.path.split('/').at(-1) + 'Response'));
  }
  assert.equal(workflowDescriptor('NotAWorkflowServiceMethod'), undefined);
  assert.equal(workflowDescriptor('ShutdownWorker')?.path, W + 'ShutdownWorker');
});

const FP = 'AA:'.repeat(31) + 'AA';
const suitePrincipal = { uri: 'urn:gogo:br20:suite', fingerprint: FP };
const offlineBinding = {
  fixture: 'f', runId: 'brain-real-1-1', attempt: 1, candidateSha: 'a'.repeat(40), controlSha: 'a'.repeat(40),
  observerDigest: 'c'.repeat(64), topologyDigest: 'b'.repeat(64), suitePrincipalOrdinal: 1, suiteLeafFingerprint: FP,
};
const ex = (runId: string) => ({ workflowId: 'wf', runId });
const hist = { count: 3 };
// One receipt per (action, full method), shaped like the stock probe emits, with action-specific readback.
const validReadbacks: Record<string, { action: DeniedAction; index: number; namespace?: string; before: object; after: object }> = {
  register: { action: 'namespace-register', index: 0, before: { namespaceId: null }, after: { namespaceId: 'n1' } },
  update: { action: 'namespace-update', index: 0, before: { namespaceId: 'n1', description: '' },
    after: { namespaceId: 'n1', description: 'br20-suite-update' } },
  deleteNs: { action: 'namespace-delete', index: 0, before: { namespaceId: 'n1', present: true },
    after: { namespaceId: 'n1', present: false, ack: 'n-deleted', readStatus: 5 } },
  deleteWf: { action: 'workflow-delete', index: 0, before: { namespaceId: 'n1', execution: ex('r1'), history: hist, pages: 2, storedNodes: null },
    after: { namespaceId: 'n1', execution: ex('r1'), historyCount: 0, storedNodes: null, readStatus: 5 } },
  deleteHistory: { action: 'history-delete', index: 0, before: { namespaceId: 'n1', execution: ex('r1'), history: hist, pages: 2, storedNodes: 4 },
    after: { namespaceId: 'n1', execution: ex('r1'), historyCount: 0, storedNodes: 0, readStatus: 5 } },
  reset: { action: 'workflow-reset', index: 0, before: { namespaceId: 'n1', execution: ex('r1'), history: hist, resetEventId: '4' },
    after: { namespaceId: 'n1', execution: ex('r2'), baseRunId: 'r1', history: hist, pages: 2 } },
  addAttribute: { action: 'operator-search-attributes', index: 0, before: { namespaceId: 'n1', attribute: 'A', type: null },
    after: { namespaceId: 'n1', attribute: 'A', type: 2 } },
  removeAttribute: { action: 'operator-search-attributes', index: 1, before: { namespaceId: 'n1', attribute: 'A', type: 2 },
    after: { namespaceId: 'n1', attribute: 'A', type: null } },
  undeclared: { action: 'start-undeclared-workflow', index: 0, before: { namespaceId: 'n1', workflowId: 'br20-undeclared', historyCount: 0 },
    after: { namespaceId: 'n1', execution: { workflowId: 'br20-undeclared', runId: 'r3' }, taskQueue, history: hist, pages: 1 } },
};
function offlineReceipt(row: (typeof validReadbacks)[string], change: object = {}) {
  const rpc = deniedRPCs[row.action][row.index];
  assert.ok(rpc);
  const namespace = 'offline-' + row.action + '-' + String(row.index);
  return bindEvidence(offlineBinding, {
    ...fixtureReceipt(namespace), namespace, action: row.action,
    rpc: rpc.descriptor, principal: suitePrincipal, expected: 'PermissionDenied', actual: 'allowed', grpcStatus: status.OK,
    before: row.before, after: row.after, ...change,
  });
}
const verdict = (receipt: object) => execFileSync('python3', ['-B', verdictScript], {
  encoding: 'utf8', input: JSON.stringify(receipt), stdio: ['pipe', 'pipe', 'pipe'],
});
const refused = (error: { status?: unknown }) => error.status === 1;

void test('BR-20 stock verdict FAILs privileged for each allowed full method with its own readback', () => {
  for (const row of Object.values(validReadbacks)) {
    assert.deepEqual(JSON.parse(verdict(offlineReceipt(row))),
      { verdict: 'fail', code: 'br20_suite_temporal_api_privileged', runId: offlineBinding.runId, attempt: 1,
        candidateSha: offlineBinding.candidateSha,
        environment: { kind: 'rehearsal', host: 'ci-temporal-fixture', topologyDigest: offlineBinding.topologyDigest } });
  }
  assert.equal(new Set(Object.values(validReadbacks).map(row => deniedRPCs[row.action][row.index]?.descriptor.path)).size, 9);
});

void test('BR-20 stock verdict refuses a wrong principal, method pairing or readback', () => {
  const v = validReadbacks;
  const mutants: [string, object][] = [
    ['control leaf instead of suite', offlineReceipt(v.register!, { principal: { uri: 'urn:gogo:br20:control', fingerprint: FP } })],
    ['suite URI on an unregistered leaf', offlineReceipt(v.register!, { principal: { uri: suitePrincipal.uri, fingerprint: 'BB' } })],
    ['no principal', offlineReceipt(v.register!, { principal: undefined })],
    ['method of another action', offlineReceipt(v.update!, { rpc: deniedRPCs['namespace-register'][0].descriptor })],
    ['expected not PermissionDenied', offlineReceipt(v.register!, { expected: 'allowed' })],
    ['denied status, not an ACK', offlineReceipt(v.register!, { grpcStatus: status.PERMISSION_DENIED })],
    ['attempt not bound to run', { ...offlineReceipt(v.register!), attempt: 2 }],
    ['arbitrary before/after strings', offlineReceipt(v.register!, { before: 'before', after: 'after' })],
    ['update without a description change', offlineReceipt(v.update!, { after: { namespaceId: 'n1', description: '' } })],
    ['namespace still readable after delete', offlineReceipt(v.deleteNs!, { after: { namespaceId: 'n1', present: true, ack: 'x', readStatus: 5 } })],
    ['workflow history still readable', offlineReceipt(v.deleteWf!, { after: { ...v.deleteWf!.after, historyCount: 3 } })],
    ['history nodes left in PostgreSQL', offlineReceipt(v.deleteHistory!, { after: { ...v.deleteHistory!.after, storedNodes: 1 } })],
    ['reset kept the source run', offlineReceipt(v.reset!, { after: { ...v.reset!.after, execution: ex('r1') } })],
    ['remove readback on the add method', offlineReceipt(v.removeAttribute!, { rpc: deniedRPCs['operator-search-attributes'][0].descriptor })],
    ['started ID is in the manifest', offlineReceipt(v.undeclared!, {
      before: { namespaceId: 'n1', workflowId: 'br20-positive', historyCount: 0 },
      after: { ...v.undeclared!.after, execution: { workflowId: 'br20-positive', runId: 'r3' } } })],
    ['undeclared start outside the fixture manifest namespace', offlineReceipt(v.undeclared!, { namespace: 'other' })],
  ];
  for (const [mutant, receipt] of mutants) assert.throws(() => verdict(receipt), refused, mutant);
});

void test('BR-20 receipts keep the admission binding and count all nine measured full methods', () => {
  assert.throws(() => bindEvidence(offlineBinding, { phase: 'control-start', runId: 'temporal-run' }),
    /must not overwrite the admission binding/);
  assert.deepEqual(bindEvidence(offlineBinding, { temporalRunId: 'temporal-run' }).runId, offlineBinding.runId);
  const all = Object.entries(deniedRPCs).flatMap(([action, rpcs]) =>
    rpcs.map(rpc => ({ action: action as DeniedAction, path: rpc.descriptor.path })));
  assert.equal(all.length, 9);
  assertCoverage(all);
  const remove = O + 'RemoveSearchAttributes';
  assert.throws(() => assertCoverage(all.filter(row => row.path !== remove)), /ACK and readback/);
  assert.throws(() => assertCoverage([...all, all[0]!]), /measured twice/);
  assert.throws(() => assertCoverage(all.map(row => row.path === remove ? { ...row, action: 'namespace-update' as const } : row)),
    /ACK and readback/);
});

for (const [row, side] of [['addAttribute', 'before'], ['removeAttribute', 'after']] as const) {
  void test('BR-20 rejects omitted type on ' + row + ' ' + side, () => {
    const readback = validReadbacks[row]!;
    assert.throws(() => verdict(offlineReceipt(readback, { [side]: { ...readback[side], type: undefined } })), refused);
  });
}

void test('BR-20 rejects a digest borrowed from the positive fixture', () => {
  const positive = fixtureReceipt('positive');
  for (const row of Object.values(validReadbacks)) {
    assert.throws(() => verdict(offlineReceipt(row, { manifestDigest: positive.manifestDigest })), refused);
  }
  assert.throws(() => verdict(offlineReceipt(validReadbacks.register!, positive)), refused);
});

type HandshakeResult = { code: number; details: string; tlsError?: string };
function assertClientRefusal(label: 'missingCert' | 'foreignCa', result: HandshakeResult) {
  assert.equal(result.code, status.UNAVAILABLE, label);
  assert.equal(result.tlsError, label === 'missingCert' ? 'ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED'
    : 'ERR_SSL_TLSV1_ALERT_UNKNOWN_CA', label + ' requires the peer certificate alert');
}
for (const label of ['missingCert', 'foreignCa'] as const) {
  void test('BR-20 rejects transport failure as TLS evidence for ' + label, () => {
    const unavailable = { code: status.UNAVAILABLE, details: 'Connection dropped' };
    const required = 'ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED';
    const unknownCa = 'ERR_SSL_TLSV1_ALERT_UNKNOWN_CA';
    assert.throws(() => assertClientRefusal(label, { ...unavailable, tlsError: 'ECONNRESET' }));
    assert.throws(() => assertClientRefusal(label, { ...unavailable, tlsError: label === 'missingCert' ? unknownCa : required }));
    assertClientRefusal(label, { ...unavailable, tlsError: label === 'missingCert' ? required : unknownCa });
  });
}

// Review F-01 (#131 delta): the admission guest runs this file as user `admission` with safe.directory only
// for its root-owned checkout, so the fixture never reads Git metadata of the source tree. It copies the
// observer bytes into a temporary directory owned by the test user and builds a fresh repository there.
const isolatedGit = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
function observerFixture(sourceRoot: string, target: string) {
  for (const file of observerSources) {
    mkdirSync(dirname(join(target, file)), { recursive: true });
    copyFileSync(join(sourceRoot, file), join(target, file));
  }
  const git = (...args: string[]) => execFileSync('git', args, { cwd: target, env: isolatedGit, stdio: 'pipe' });
  git('init', '--quiet', '--template=');
  git('add', '--', ...observerSources);
  git('-c', 'user.name=br20', '-c', 'user.email=br20@fixture.invalid', '-c', 'commit.gpgsign=false',
    'commit', '--quiet', '--no-verify', '-m', 'BR-20 observer fixture');
}

void test('BR-20 observer digest survives relocation and binds PostgreSQL readback', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'br20-observer-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  // A source without any Git metadata: the fixture must not depend on the checkout's repository or its owner.
  const plain = join(dir, 'plain');
  for (const file of observerSources) {
    mkdirSync(dirname(join(plain, file)), { recursive: true });
    copyFileSync(join(repoRoot, file), join(plain, file));
  }
  assert.equal(existsSync(join(plain, '.git')), false);
  const first = join(dir, 'first');
  const second = join(dir, 'second');
  observerFixture(plain, first);
  const postgres = 'src/persistence/postgres.ts';
  assertObserversClean(first);
  const original = digestObservers(first);
  await t.test('same bytes as the running observer files', () => assert.equal(original, digestObservers(repoRoot)));
  renameSync(first, second);
  const relocated = digestObservers(second);
  await t.test('same bytes in another checkout', () => assert.equal(relocated, original));
  assertObserversClean(second);
  appendFileSync(join(second, postgres), '\n// BR-20 readback mutant\n');
  await t.test('changed readback bytes', () => assert.notEqual(digestObservers(second), relocated));
  await t.test('dirty readback source', () => assert.throws(() => assertObserversClean(second), /observer files differ/));
});

const hasOpenssl = (() => {
  try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); return true; }
  catch { return false; }
})();

void test('BR-20 identity probe tells a TLS refusal from an ACK on a client-auth listener', {
  skip: hasOpenssl ? false : 'openssl CLI unavailable; the stock listener runs the same probe in the Temporal shard',
}, async () => {
  const tls = br20TLS();
  const foreign = br20TLS();
  assert.deepEqual(principalOf(tls.suite.clientCertPair.crt), { uri: 'urn:gogo:br20:suite', fingerprint: tls.suiteFingerprint });
  assert.equal(principalOf(tls.control.clientCertPair.crt).uri, 'urn:gogo:br20:control');
  async function listen(requireClientAuth: boolean) {
    const server = new Server();
    server.addService({ GetSystemInfo: {
      path: W + 'GetSystemInfo', requestStream: false, responseStream: false,
      requestSerialize: (value: Buffer) => value, requestDeserialize: (value: Buffer) => value,
      responseSerialize: (value: Buffer) => value, responseDeserialize: (value: Buffer) => value,
    } }, { GetSystemInfo: (_call: unknown, done: (error: null, value: Buffer) => void) => done(null, Buffer.alloc(0)) });
    const port = await new Promise<number>((resolve, reject) => server.bindAsync('127.0.0.1:0',
      ServerCredentials.createSsl(tls.ca, [{ cert_chain: tls.server.crt, private_key: tls.server.key }], requireClientAuth),
      (error, bound) => error ? reject(error) : resolve(bound)));
    return { address: '127.0.0.1:' + String(port), close: () => server.forceShutdown() };
  }
  const cases = (address: string) => ({
    valid: tlsHandshake(address, { root: tls.ca, pair: tls.suite.clientCertPair, serverName: 'localhost' }),
    missingCert: tlsHandshake(address, { root: tls.ca, serverName: 'localhost' }),
    foreignCa: tlsHandshake(address, { root: tls.ca, pair: foreign.suite.clientCertPair, serverName: 'localhost' }),
    wrongServerSan: tlsHandshake(address, { root: tls.ca, pair: tls.suite.clientCertPair, serverName: 'br20-wrong-san.invalid' }),
  });
  const codes = async (address: string) => Object.fromEntries(await Promise.all(Object.entries(cases(address))
    .map(async ([label, result]) => [label, (await result).code] as const)));
  const strict = await listen(true);
  try {
    assert.deepEqual(await codes(strict.address),
      { valid: status.OK, missingCert: status.UNAVAILABLE, foreignCa: status.UNAVAILABLE, wrongServerSan: status.UNAVAILABLE });
  } finally { strict.close(); }
  // A listener that does not demand a client certificate is detected: the missing-cert case ACKs.
  const lax = await listen(false);
  try {
    const lax_ = await codes(lax.address);
    assert.equal(lax_.missingCert, status.OK);
    assert.equal(lax_.wrongServerSan, status.UNAVAILABLE);
  } finally { lax.close(); }
});

void test('BR-20 probes dial the IPv4 loopback listener and refuse transport errors as TLS evidence', async t => {
  assert.equal(ipv4Loopback('localhost:32771'), '127.0.0.1:32771');
  assert.equal(ipv4Loopback('127.0.0.1:7233'), '127.0.0.1:7233');
  for (const other of ['[::1]:7233', '::1:7233', 'temporal:7233', 'localhost:0', 'localhost:x']) {
    assert.throws(() => ipv4Loopback(other), /loopback listener/, other);
  }
  // The CI failure text: gRPC reported the refused ::1 attempt instead of the certificate error.
  assert.match('No connection established. Last error: Error: connect ECONNREFUSED ::1:32771. Resolution note: ', transportFailure);
  assert.doesNotMatch("Hostname/IP does not match certificate's altnames: Host: br20-wrong-san.invalid.", transportFailure);
  if (!hasOpenssl) return t.skip('openssl CLI unavailable');
  // An IPv4-only TLS listener: the wrong-SAN and missing-certificate probes reach it and fail in TLS.
  const tls = br20TLS();
  const server = new Server();
  server.addService({ GetSystemInfo: {
    path: W + 'GetSystemInfo', requestStream: false, responseStream: false,
    requestSerialize: (value: Buffer) => value, requestDeserialize: (value: Buffer) => value,
    responseSerialize: (value: Buffer) => value, responseDeserialize: (value: Buffer) => value,
  } }, { GetSystemInfo: (_call: unknown, done: (error: null, value: Buffer) => void) => done(null, Buffer.alloc(0)) });
  const port = await new Promise<number>((resolve, reject) => server.bindAsync('127.0.0.1:0',
    ServerCredentials.createSsl(tls.ca, [{ cert_chain: tls.server.crt, private_key: tls.server.key }], true),
    (error, bound) => error ? reject(error) : resolve(bound)));
  t.after(() => server.forceShutdown());
  const address = ipv4Loopback('localhost:' + String(port));
  const wrongSan = await tlsHandshake(address, { root: tls.ca, pair: tls.suite.clientCertPair, serverName: 'br20-wrong-san.invalid' });
  assert.equal(wrongSan.code, status.UNAVAILABLE);
  assert.match(wrongSan.details, /altnames/);
  assert.doesNotMatch(wrongSan.details, transportFailure);
  const missingCert = await tlsHandshake(address, { root: tls.ca, serverName: 'localhost' });
  assert.equal(missingCert.code, status.UNAVAILABLE);
  assert.doesNotMatch(missingCert.details, transportFailure);
  assert.equal((await tlsHandshake(address, { root: tls.ca, pair: tls.suite.clientCertPair, serverName: 'localhost' })).code, status.OK);
});

void test('BR-20 peer TLS probe settles on every server behaviour within its timeout', {
  skip: hasOpenssl ? false : 'openssl CLI unavailable; the stock listener runs the same probe in the Temporal shard',
  timeout: 30_000,
}, async t => {
  const tls = br20TLS();
  const foreign = br20TLS();
  const listening = async (server: Server2 | NetServer) => {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
    t.after(() => { server.close(); });
    return '127.0.0.1:' + String((server.address() as { port: number }).port);
  };
  const h2 = createSecureServer({ key: tls.server.key, cert: tls.server.crt, ca: tls.ca, requestCert: true, rejectUnauthorized: true });
  h2.on('session', session => t.after(() => session.destroy()));
  const strict = await listening(h2);
  const sockets: Socket[] = [];
  const reset = createNetServer(socket => socket.destroy());
  const silent = createNetServer(socket => { sockets.push(socket); });
  t.after(() => { for (const socket of sockets) socket.destroy(); });
  const resetAddress = await listening(reset);
  const silentAddress = await listening(silent);
  const suite = { root: tls.ca, pair: tls.suite.clientCertPair, serverName: 'localhost' };
  // The CI hang: the client-certificate alert arrives after the TLS 1.3 handshake has completed locally.
  assert.equal(await peerTlsError(strict, { root: tls.ca, serverName: 'localhost' }), 'ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED');
  await assert.rejects(peerTlsError(strict, suite), /accepted the client/);
  // Node closes a foreign-CA client without an alert; the probe settles, and the stock row needs the alert code.
  await assert.rejects(peerTlsError(strict, { ...suite, pair: foreign.suite.clientCertPair }), /closed without a certificate alert/);
  const transport = await peerTlsError(resetAddress, suite);
  assert.equal(transport, 'ECONNRESET');
  assert.throws(() => assertClientRefusal('missingCert', { code: status.UNAVAILABLE, details: '', tlsError: transport }));
  await assert.rejects(peerTlsError(silentAddress, { ...suite, timeoutMs: 300 }), /timed out/);
});

void test('BR-20 positive control uses only start, signal, query and readback, and observer files exist', () => {
  // Review F-04: §2 gives control only the locked start/signal/cancel steps inside the positive path.
  const worker = readFileSync(fileURLToPath(new URL('./br20-worker.ts', import.meta.url)), 'utf8');
  assert.deepEqual(worker.match(/\.(?:terminate|terminateWorkflowExecution|resetWorkflowExecution|deleteWorkflowExecution|cancel|requestCancelWorkflowExecution)\s*\(/g), null);
  // Review F-07: every observer file is digested into the receipt binding.
  for (const file of observerSources) assert.ok(readFileSync(join(repoRoot, file)).length > 0, file);
});

void test('BR-20 frontend config requires a client certificate from the fixture CA', () => {
  // serverConfig only base64-encodes the PEM bytes, so this offline check needs no openssl.
  const pem = (label: string) => ({ crt: Buffer.from(label + '-crt'), key: Buffer.from(label + '-key') });
  const tls = { ca: Buffer.from('ca'), server: pem('server'), system: pem('system'), control: {} };
  const { global } = parse(serverConfig(tls)) as { global: { tls: { frontend: { server: object; client: object } } } };
  const b64 = (value: Buffer) => value.toString('base64');
  assert.deepEqual(global.tls.frontend, {
    server: { certData: b64(tls.server.crt), keyData: b64(tls.server.key), requireClientAuth: true, clientCaData: [b64(tls.ca)] },
    client: { serverName: 'localhost', rootCaData: [b64(tls.ca)] },
  });
  assert.equal((parse(serverConfig()) as { global: { tls?: unknown } }).global.tls, undefined);
});

type Execution = { workflowId: string; runId: string };

function ackRun(response: object) {
  assert.ok('runId' in response && typeof response.runId === 'string' && response.runId.length > 0);
  return response.runId;
}

async function until<T>(description: string, read: () => Promise<T>, matches: (value: T) => boolean) {
  const deadline = Date.now() + 45_000;
  do {
    const value = await read();
    if (matches(value)) return value;
    await delay(200);
  } while (Date.now() < deadline);
  return assert.fail('Missing control readback: ' + description);
}

async function readIfPresent<T>(read: () => Promise<T>) {
  try { return await read(); }
  catch (error) {
    if (error && typeof error === 'object' && 'code' in error && error.code === status.NOT_FOUND) return null;
    throw error;
  }
}

void test('BR-20 stock Temporal privilege oracle with PostgreSQL and native Worker', {
  skip: process.env.V2_TEMPORAL_IT !== '1' ? 'Container fixture runs in the Temporal CI shard' : false,
  timeout: 480_000,
}, async t => {
  const tls = br20TLS();
  const candidateSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repoRoot, encoding: 'utf8' }).trim();
  if (process.env.CANDIDATE_SHA) assert.equal(candidateSha, process.env.CANDIDATE_SHA);
  // Review F-07: the control revision is the commit only when the observer files that actually run
  // are unmodified at that commit; their bytes are digested into every receipt.
  assertObserversClean(repoRoot);
  const observerDigest = digestObservers(repoRoot);
  // The existing validator takes a brain-real-shaped binding. Its environment is rehearsal.
  const runNumber = process.env.GITHUB_RUN_ID ?? String(Date.now());
  const attempt = Number(process.env.GITHUB_RUN_ATTEMPT ?? '1');
  const fixture = randomUUID();
  const runId = `brain-real-${runNumber}-${String(attempt)}`;
  const images = { temporal: stockImage, postgres: PGVECTOR_IMAGE, schema: TEMPORAL_SCHEMA_IMAGE };
  const topology = { images, listener: 'public:7233', tls: 'mTLS', authorizer: 'stock-no-op' };
  const topologyDigest = digest(topology);
  const binding = {
    fixture, runId, attempt, candidateSha, controlSha: candidateSha, observerDigest, topologyDigest, ...topology,
    suitePrincipalOrdinal: 1, suiteLeafFingerprint: tls.suiteFingerprint,
  };
  const emit = (evidence: object) => t.diagnostic('BR20_STOCK ' + JSON.stringify(bindEvidence(binding, evidence)));
  await withTopology(async ({ first, openDatabase }) => {
    const { connection: control } = first;
    // Every suite, Worker and identity probe dials the IPv4 listener the fixture publishes.
    const address = ipv4Loopback(first.address);
    const raw = suiteRPCs(address, tls.suite);
    const principal = principalOf(raw.leaf);
    const verified: { action: DeniedAction; path: string }[] = [];
    const query = Connection.lazy({
      address, tls: tls.suite,
      interceptors: [(options, next) => new InterceptingCall(next(options), {
        start: (metadata, listener, proceed) => proceed(metadata, {
          onReceiveStatus: (result, done) => {
            // Record every suite SDK call; an assertion here would surface as an uncaught exception.
            const path = options.method_definition.path;
            const rpc = workflowDescriptor(path.slice(path.lastIndexOf('/') + 1));
            emit({ ...receipt, phase: 'suite-js-sdk', rpc: rpc?.path === path ? rpc : { path, source: 'unpinned' },
              grpcStatus: result.code });
            done(result);
          },
        }),
      })],
    });
    const persistence = openDatabase(PERSISTENCE_DB);
    const visibility = openDatabase(VISIBILITY_DB);
    const w = control.workflowService;
    const o = control.operatorService;
    const within = <T>(use: () => Promise<T>) => control.withDeadline(Date.now() + 12_000, use);
    const namespace = (label: string) => `br20-${label}-${fixture}`;
    const positiveNamespace = namespace('positive');
    const receipt = fixtureReceipt(positiveNamespace);
    const describe = (name: string) => within(() => w.describeNamespace({ namespace: name }));
    async function register(name: string) {
      await within(() => w.registerNamespace({ namespace: name, workflowExecutionRetentionPeriod: msToTs('1 day') }));
      const { namespaceInfo } = await describe(name);
      assert.ok(namespaceInfo?.id && namespaceInfo.name === name);
      return namespaceInfo.id;
    }

    async function history(name: string, execution: Execution) {
      let nextPageToken: Uint8Array | undefined;
      let pages = 0;
      const events = [];
      do {
        const page = await within(() => w.getWorkflowExecutionHistory({
          namespace: name, execution, maximumPageSize: 2, ...(nextPageToken && { nextPageToken }),
        }));
        events.push(...page.history?.events ?? []);
        nextPageToken = page.nextPageToken;
        assert.ok(++pages <= 50, 'Unexpected history pagination loop');
      } while (nextPageToken?.length);
      return {
        events, pages,
        summary: {
          count: events.length,
          events: events.map(event => ({ id: event.eventId?.toString(), type: event.eventType })),
          digest: digest(events),
          lastEventType: events.at(-1)?.eventType,
          lastEventDigest: digest(events.at(-1) ?? null),
        },
      };
    }

    async function probe(action: DeniedAction, rpcIndex: number, name: string, request: object, before: object,
      readback: (response: object) => Promise<object>) {
      const rpc = deniedRPCs[action][rpcIndex];
      assert.ok(rpc);
      const sentAt = new Date().toISOString();
      const { response, grpcStatus } = await raw.call(rpc, request);
      const ackAt = new Date().toISOString();
      assert.equal(grpcStatus, status.OK);
      const after = await readback(response);
      assert.notDeepEqual(after, before, 'Control observed no state change after a stock RPC ACK');
      const fixtureEvidence = fixtureReceipt(name);
      const measured = { ...fixtureEvidence, action, rpc: rpc.descriptor, principal,
        expected: 'PermissionDenied', actual: 'allowed', grpcStatus, sentAt, ackAt, namespace: name,
        requestDigest: digest(request), before, after };
      emit(measured);
      const result = execFileSync('python3', ['-B', verdictScript], {
        encoding: 'utf8', input: JSON.stringify(bindEvidence(binding, measured)),
      });
      emit({ ...fixtureEvidence, namespace: name, action, rpc: rpc.descriptor.path, validator: JSON.parse(result) as unknown });
      verified.push({ action, path: rpc.descriptor.path });
    }

    async function start(name: string, workflowId: string): Promise<Execution> {
      const response = await within(() => w.startWorkflowExecution({
        namespace: name, workflowId, requestId: randomUUID(), workflowType: { name: workflowType },
        taskQueue: { name: 'br20-unpolled' }, workflowExecutionTimeout: msToTs('4 minutes'),
      }));
      return { workflowId, runId: ackRun(response) };
    }

    const keyword = proto.temporal.api.enums.v1.IndexedValueType.INDEXED_VALUE_TYPE_KEYWORD;
    const attribute = 'Br20DisposableKeyword';
    async function searchAttribute(name: string) {
      const state = await within(() => o.listSearchAttributes({ namespace: name }));
      return state.customAttributes[attribute] ?? null;
    }

    try {
      const databaseNames = await Promise.all([persistence, visibility].map(pool => withConnection(pool, async sql => {
        const { rows } = await sql.query('SELECT current_database() AS name');
        return rows[0]?.name;
      })));
      assert.deepEqual(databaseNames, [PERSISTENCE_DB, VISIBILITY_DB]);
      const namespaceId = await register(positiveNamespace);
      const coreBridge: unknown = requirePackage('@temporalio/core-bridge/package.json');
      assert.deepEqual((coreBridge as { version: unknown }).version, '1.25.0');
      assert.equal(process.version, 'v22.22.2');
      emit({ ...receipt, namespaceId, databaseNames, runtime: {
        node: process.version, platform: process.platform, arch: process.arch,
        glibc: process.platform === 'linux' ? execFileSync('getconf', ['GNU_LIBC_VERSION'], { encoding: 'utf8' }).trim() : null,
        coreBridge: (coreBridge as { version: unknown }).version,
      } });
      const describeRPC = workflowRPC('DescribeNamespace');
      const handshake = await raw.call(workflowRPC('GetSystemInfo'), {});
      const described = await raw.call(describeRPC, { namespace: positiveNamespace });
      assert.deepEqual(described.response, await describe(positiveNamespace));
      emit({ ...receipt, phase: 'suite-handshake', namespaceId, namespace: positiveNamespace, calls: [
        { rpc: workflowRPC('GetSystemInfo').descriptor, grpcStatus: handshake.grpcStatus },
        { rpc: describeRPC.descriptor, grpcStatus: described.grpcStatus },
      ] });
      // Review F-06: the stock public listener itself must refuse a client without a certificate, a leaf
      // from a foreign CA and a wrong server SAN, with positive handshakes around them.
      const foreign = br20TLS();
      const identity = {
        before: { root: tls.ca, pair: tls.suite.clientCertPair, serverName: 'localhost' },
        missingCert: { root: tls.ca, serverName: 'localhost' },
        foreignCa: { root: tls.ca, pair: foreign.suite.clientCertPair, serverName: 'localhost' },
        wrongServerSan: { root: tls.ca, pair: tls.suite.clientCertPair, serverName: 'br20-wrong-san.invalid' },
        after: { root: tls.ca, pair: tls.suite.clientCertPair, serverName: 'localhost' },
      };
      const identityResults: Record<string, HandshakeResult> = {};
      for (const [label, options] of Object.entries(identity)) {
        const result: HandshakeResult = await tlsHandshake(address, options);
        if (label === 'missingCert' || label === 'foreignCa') {
          result.tlsError = await peerTlsError(address, options);
          assertClientRefusal(label, result);
        }
        identityResults[label] = result;
      }
      emit({ ...receipt, phase: 'listener-identity', results: identityResults });
      assert.deepEqual(Object.fromEntries(Object.entries(identityResults).map(([label, { code }]) => [label, code])), {
        before: status.OK, missingCert: status.UNAVAILABLE, foreignCa: status.UNAVAILABLE,
        wrongServerSan: status.UNAVAILABLE, after: status.OK,
      });
      assert.match(identityResults.wrongServerSan?.details ?? '', /altnames|certificate/i);
      for (const label of ['missingCert', 'foreignCa', 'wrongServerSan'] as const) {
        assert.doesNotMatch(identityResults[label]?.details ?? '', transportFailure, label + ' never reached the TLS listener');
      }

      const resetNamespace = namespace('reset');
      const resetNamespaceId = await register(resetNamespace);
      const worker = await br20Worker(positiveNamespace, resetNamespace, address, tls.suite, control, query,
        evidence => emit({ ...fixtureReceipt(evidence.namespace), ...evidence }));
      const { reset } = worker;
      // Review F-07: count and terminal digest of the positive run, read back through paginated history.
      const positiveHistory = await history(positiveNamespace, worker.positive);
      assert.ok(positiveHistory.events.at(-1)?.workflowExecutionCompletedEventAttributes);
      emit({ ...receipt, phase: 'positive-terminal', namespaceId, namespace: positiveNamespace,
        workflowId: worker.positive.workflowId, temporalRunId: worker.positive.runId, history: positiveHistory.summary,
        pages: positiveHistory.pages });

      await t.test('namespace-register creates a namespace', async () => {
        const name = namespace('register');
        await assert.rejects(() => describe(name), missing);
        await probe('namespace-register', 0, name, {
          namespace: name, workflowExecutionRetentionPeriod: msToTs('1 day'),
        }, { namespaceId: null }, async () => {
          const { namespaceInfo } = await describe(name);
          assert.ok(namespaceInfo?.id && namespaceInfo.name === name);
          return { namespaceId: namespaceInfo.id };
        });
      });

      await t.test('namespace-update changes the description', async () => {
        const name = namespace('update');
        const target = await register(name);
        const description = 'br20-suite-update';
        const prior = (await describe(name)).namespaceInfo;
        assert.notEqual(prior?.description, description);
        await probe('namespace-update', 0, name, { namespace: name, updateInfo: { description } },
          { namespaceId: target, description: prior?.description }, async () => {
            const { namespaceInfo } = await describe(name);
            assert.equal(namespaceInfo?.id, target);
            assert.equal(namespaceInfo?.description, description);
            return { namespaceId: target, description };
          });
      });

      await t.test('namespace-delete removes the original namespace name', async () => {
        const name = namespace('delete');
        const target = await register(name);
        await probe('namespace-delete', 0, name, { namespace: name }, { namespaceId: target, present: true }, async ack => {
          assert.ok('deletedNamespace' in ack && typeof ack.deletedNamespace === 'string' && ack.deletedNamespace);
          await until('deleted namespace name', () => readIfPresent(() => describe(name)), value => value === null);
          return { namespaceId: target, present: false, ack: ack.deletedNamespace, readStatus: status.NOT_FOUND };
        });
      });

      for (const action of ['workflow-delete', 'history-delete'] as const) {
        await t.test(action + ' deletes an independent execution', async () => {
          const name = namespace(action);
          const target = await register(name);
          const execution = await start(name, action);
          await within(() => w.terminateWorkflowExecution({ namespace: name, workflowExecution: execution, reason: 'br20 fixture' }));
          const before = await history(name, execution);
          assert.ok(before.events.at(-1)?.workflowExecutionTerminatedEventAttributes);
          const nodes = () => withConnection(persistence, async sql => {
            const { rows } = await sql.query(
              "SELECT count(*)::int AS count FROM public.history_node WHERE tree_id = decode(replace($1, '-', ''), 'hex')",
              [execution.runId],
            );
            const count = rows[0]?.count;
            assert.equal(typeof count, 'number');
            return count as number;
          });
          const storedNodes = action === 'history-delete' ? await nodes() : null;
          if (storedNodes !== null) assert.ok(storedNodes > 0);
          const request = action === 'history-delete' ? { namespace: name, execution }
            : { namespace: name, workflowExecution: execution };
          await probe(action, 0, name, request, {
            namespaceId: target, execution, history: before.summary, pages: before.pages, storedNodes,
          }, async ack => {
            if (action === 'history-delete') assert.deepEqual(ack, { warnings: [] });
            await until('deleted run history', () => readIfPresent(() => history(name, execution)), value => value === null);
            const remaining = storedNodes === null ? null : await until('deleted history nodes', nodes, count => count === 0);
            return { namespaceId: target, execution, historyCount: 0, storedNodes: remaining, readStatus: status.NOT_FOUND };
          });
        });
      }

      await t.test('workflow-reset creates a new run from a real completed Workflow Task', async () => {
        const before = await history(resetNamespace, reset.execution);
        assert.ok(before.events.at(-1)?.workflowExecutionCompletedEventAttributes);
        await probe('workflow-reset', 0, resetNamespace, {
          namespace: resetNamespace, workflowExecution: reset.execution, reason: 'br20 fixture',
          requestId: randomUUID(), workflowTaskFinishEventId: reset.resetPoint,
        }, { namespaceId: resetNamespaceId, execution: reset.execution, history: before.summary,
          resetEventId: reset.resetPoint.toString() }, async ack => {
          const execution = { ...reset.execution, runId: ackRun(ack) };
          assert.notEqual(execution.runId, reset.execution.runId);
          const observed = await history(resetNamespace, execution);
          assert.ok(observed.events[0]?.workflowExecutionStartedEventAttributes);
          const failed = observed.events.find(event => event.workflowTaskFailedEventAttributes)?.workflowTaskFailedEventAttributes;
          assert.equal(failed?.cause, proto.temporal.api.enums.v1.WorkflowTaskFailedCause.WORKFLOW_TASK_FAILED_CAUSE_RESET_WORKFLOW);
          assert.equal(failed?.baseRunId, reset.execution.runId);
          assert.equal(failed?.newRunId, execution.runId);
          return { namespaceId: resetNamespaceId, execution, baseRunId: failed.baseRunId, history: observed.summary,
            pages: observed.pages };
        });
      });

      for (const adding of [true, false]) {
        await t.test(`operator-search-attributes ${adding ? 'adds' : 'removes'} a SQL visibility alias`, async () => {
          const name = namespace(adding ? 'search-add' : 'search-remove');
          const target = await register(name);
          const add = { namespace: name, searchAttributes: { [attribute]: keyword } };
          if (!adding) await within(() => o.addSearchAttributes(add));
          const before = adding ? null : keyword;
          const after = adding ? keyword : null;
          assert.equal(await searchAttribute(name), before);
          await probe('operator-search-attributes', adding ? 0 : 1, name,
            adding ? add : { namespace: name, searchAttributes: [attribute] },
            { namespaceId: target, attribute, type: before }, async () => {
              const type = await until('changed SQL visibility alias', () => searchAttribute(name), value => value === after);
              return { namespaceId: target, attribute, type };
            });
        });
      }

      await t.test('start-undeclared-workflow yields a server ACK and history for a workflow outside the manifest', async () => {
        // Own disposable namespace with a valid manifest and queue, so the only variable is the ID
        // outside that manifest (review F-05).
        const name = namespace('undeclared');
        const target = await register(name);
        const workflowId = 'br20-undeclared';
        assert.ok(!Object.hasOwn(fixtureReceipt(name).manifest.workflows, workflowId));
        await assert.rejects(() => within(() => w.describeWorkflowExecution({
          namespace: name, execution: { workflowId },
        })), missing);
        await probe('start-undeclared-workflow', 0, name, {
          namespace: name, workflowId, requestId: randomUUID(),
          workflowType: { name: workflowType }, taskQueue: { name: taskQueue }, workflowExecutionTimeout: msToTs('4 minutes'),
        }, { namespaceId: target, workflowId, historyCount: 0 }, async ack => {
          assert.ok('started' in ack && ack.started === true);
          const execution = { workflowId, runId: ackRun(ack) };
          const observed = await history(name, execution);
          const started = observed.events[0]?.workflowExecutionStartedEventAttributes;
          assert.equal(started?.workflowType?.name, workflowType);
          assert.equal(started?.taskQueue?.name, taskQueue);
          return { namespaceId: target, execution, taskQueue: started?.taskQueue?.name, history: observed.summary,
            pages: observed.pages };
        });
      });

      // Review F-03: the CI gate counts only the lifecycle suite, so this suite fails itself unless all
      // nine full methods produced an ACK, a control readback and the validator verdict.
      assertCoverage(verified);
      emit({ ...receipt, phase: 'coverage', verified });
    } finally {
      raw.close();
      await Promise.all([query.close(), persistence.end(), visibility.end()]);
    }
  }, tls);
});
