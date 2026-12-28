import assert from 'node:assert/strict';
import { execFileSync, fork } from 'node:child_process';
import { createHmac, randomBytes, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer as httpsServer } from 'node:https';
import { join } from 'node:path';
import { connect, createServer as tlsServer } from 'node:tls';
import type { TestContext } from 'node:test';
import { untilAborted } from '../../src/persistence/postgres.ts';
import { createBrainBrokerClient } from '../../src/brain/broker-ipc-client.ts';
import { frame, frameBody } from '../../src/brain/broker-ipc-wire.ts';
import type { BrokerFixtureConfig } from './broker-ipc-child.ts';
import { warningStatus } from './broker-ipc-status.ts';

const brokerUri = 'urn:gogo:broker';
const workerUri = 'urn:gogo:worker';
export const f05GateIdentity = 'cognee-gate.f05.internal';
const wrongEnvironmentUri = 'urn:gogo:other-environment';
const wrongWorkloadUri = 'urn:gogo:other-workload';
const wrongSan = 'urn:gogo:unprovisioned';

export function forkBrokerFixtureChild() {
  return fork(new URL('./broker-ipc-child.ts', import.meta.url), [], {
    serialization: 'advanced', execArgv: ['--import', 'tsx'], stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    env: { ...process.env, NODE_OPTIONS: '', NODE_USE_ENV_PROXY: '0', NODE_TLS_REJECT_UNAUTHORIZED: '1',
      HTTPS_PROXY: 'http://127.0.0.1:1', https_proxy: 'http://127.0.0.1:1', NO_PROXY: '', no_proxy: '' },
  });
}

export function brokerFixtureCertificates(directory: string) {
  const openssl = (...args: string[]) => execFileSync('openssl', args, { cwd: directory, stdio: 'ignore' });
  const createCA = (name: string) => {
    // LibreSSL (macOS pool) defaults to SHA-1 signatures and explicit EC parameters; Node refuses both
    // (`ca md too weak`, `Certificate public key has explicit ECC parameters`).
    openssl('req', '-x509', '-sha256', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-pkeyopt', 'ec_param_enc:named_curve', '-nodes', '-days', '1',
      '-subj', '/CN=' + name, '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', name + '.key', '-out', name + '.crt');
    const ca = readFileSync(join(directory, name + '.crt'));
    return { ca, caFingerprint: new X509Certificate(ca).fingerprint256.replaceAll(':', '').toLowerCase() };
  };
  function issue(name: string, san: string, use: string, issuer = 'ca') {
    openssl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-pkeyopt', 'ec_param_enc:named_curve', '-nodes',
      '-subj', '/CN=' + name, '-keyout', name + '.key', '-out', name + '.csr');
    writeFileSync(join(directory, name + '.ext'), 'basicConstraints=critical,CA:FALSE\nsubjectAltName=' + san
      + (use ? '\nextendedKeyUsage=' + use : '') + '\n', { mode: 0o600 });
    openssl('x509', '-req', '-sha256', '-in', name + '.csr', '-CA', issuer + '.crt', '-CAkey', issuer + '.key',
      '-CAcreateserial', '-days', '1', '-extfile', name + '.ext', '-out', name + '.crt');
    return { cert: readFileSync(join(directory, name + '.crt')), key: readFileSync(join(directory, name + '.key')) };
  }
  const trust = createCA('ca');
  const otherTrust = createCA('other-ca');
  const worker = (name: string, uri: string, issuer?: string) => issue(name, 'URI:' + uri, 'clientAuth', issuer);
  return {
    trust, otherTrust, broker: issue('broker', 'URI:' + brokerUri, 'serverAuth'),
    wrongBroker: issue('wrong-broker', 'URI:urn:gogo:ingress', 'serverAuth'),
    noServerUsage: issue('no-server-usage', 'URI:' + brokerUri, ''),
    wrongBrokerCa: issue('foreign-broker', 'URI:' + brokerUri, 'serverAuth', 'other-ca'),
    upstream: issue('provider', 'IP:127.0.0.1', 'serverAuth'),
    // #576 B1 SNI: the F-05 gate's DNS identity behind the front, and a same-CA certificate for another name.
    gate: issue('f05-gate', 'DNS:' + f05GateIdentity, 'serverAuth'),
    otherGate: issue('f05-other-gate', 'DNS:other.f05.internal', 'serverAuth'),
    worker: worker('worker', workerUri), wrongCa: worker('foreign-worker', workerUri, 'other-ca'),
    wrongSan: worker('unknown-worker', wrongSan), multiSan: worker('multiple', workerUri + ',URI:' + wrongSan),
    noClientUsage: issue('no-client-usage', 'URI:' + workerUri, ''),
    wrongEnvironment: worker('other-environment', wrongEnvironmentUri), wrongWorkload: worker('other-workload', wrongWorkloadUri),
  };
}

type Mode = 'ok' | 'alg' | 'sub' | 'aud' | 'multi-aud' | 'expired' | 'long-lived' | 'admin' | 'inactive' | 'self-id'
  | 'login-redirect' | 'self-redirect' | 'at-cap' | 'large-login' | 'large-self' | 'stall';
type Phase = { raw: Buffer; hash: string };
type Fixture = {
  environment: string;
  workerLogin: string;
  subject: string;
  providerInstance: string;
  endpointId: string;
  inventoryDigest: string;
  head: BrokerFixtureConfig['head'];
  postgresUri: string;
  roster: BrokerFixtureConfig['pin']['provisionedLogins'];
  presentPositive(phase: Phase, client: ReturnType<typeof createBrainBrokerClient>, signal: AbortSignal):
    Promise<{ jwt: string; handle: Buffer }>;
  ticket(label: string, raw: Buffer, expires?: Date): Promise<string>;
  rebindTicket(raw: Buffer): Promise<string>;
  restoreRoster(): Promise<void>;
  claimRebound?(phase: Phase, material: { jwt: string; handle: Buffer },
    pki: ReturnType<typeof brokerFixtureCertificates>): Promise<void>;
  claimTwice(phase: Phase, material: { jwt: string; handle: Buffer }): Promise<void>;
  issueCounts(phase: Phase): Promise<{ consumed: number; issued: number }>;
};

export async function brokerRpcCases(t: TestContext, fixture: Fixture) {
  // Keep the real UDS path below the sockaddr_un limit on Linux and macOS.
  const dir = mkdtempSync('/tmp/v2-broker-');
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'rpc.sock');
  // The CA builder and worker client share the parent UID in CI. This fixture
  // proves mTLS behavior only. D4 must probe broker key access from the deployed
  // worker UID and verify the broker-only tmpfs mount, owner UID and 0400 mode.
  const certs = brokerFixtureCertificates(dir);
  const secretPath = join(dir, 'credential.json');
  const username = 'fixture+broker@example.invalid';
  const password = randomBytes(24).toString('base64url') + ' &+=';
  writeFileSync(secretPath, JSON.stringify({ username, password }), { mode: 0o400 });
  const signingKey = randomBytes(32);
  t.after(() => signingKey.fill(0));
  let requests: string[] = [];
  let formsValid = true;
  let bearerValid = true;
  let mode: Mode = 'ok';
  let token = '';
  let receivedStall: (() => void) | undefined;
  let closedStall: (() => void) | undefined;
  const atSize = (body: object, size: number) => {
    const json = JSON.stringify({ ...body, padding: '' });
    return json.slice(0, -2) + 'x'.repeat(size - Buffer.byteLength(json)) + json.slice(-2);
  };
  const native = httpsServer(certs.upstream, (req, res) => {
    const route = req.url;
    if (req.method === 'POST' && route === '/api/v1/auth/login') {
      requests.push('login');
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const body = Buffer.concat(chunks);
        try {
          const form = new URLSearchParams(body.toString('utf8'));
          formsValid &&= req.headers['content-type'] === 'application/x-www-form-urlencoded'
            && [...form.keys()].join(',') === 'username,password'
            && form.get('username') === username && form.get('password') === password;
        } finally {
          body.fill(0);
          for (const chunk of chunks) chunk.fill(0);
        }
        if (mode === 'login-redirect') {
          res.writeHead(302, { Location: '/redirect-target' }).end();
          return;
        }
        if (mode === 'stall') {
          res.on('close', () => closedStall?.());
          receivedStall?.();
          res.writeHead(200).write('{');
          return;
        }
        const encode = (item: unknown) => Buffer.from(JSON.stringify(item)).toString('base64url');
        const seconds = Math.floor(Date.now() / 1000);
        const input = encode({ alg: mode === 'alg' ? 'HS512' : 'HS256' }) + '.' + encode({
          sub: mode === 'sub' ? '4d654d78-4265-4dc9-8d86-95ae02b271c0' : fixture.subject,
          aud: mode === 'aud' ? 'other' : mode === 'multi-aud' ? ['d2b-fixture', 'other'] : ['d2b-fixture'],
          exp: seconds + (mode === 'expired' ? -1 : mode === 'long-lived' ? 120 : 40),
        });
        token = input + '.' + createHmac('sha256', signingKey).update(input).digest('base64url');
        const reply = { access_token: token };
        res.end(mode === 'at-cap' || mode === 'large-login'
          ? atSize(reply, 32 * 1024 + Number(mode === 'large-login')) : JSON.stringify(reply));
      });
    } else if (req.method === 'GET' && route === '/api/v1/users/me') {
      requests.push('self');
      bearerValid &&= req.headers.authorization === 'Bearer ' + token;
      if (mode === 'self-redirect') {
        res.writeHead(307, { Location: '/redirect-target' }).end();
        return;
      }
      const body = { id: mode === 'self-id' ? '4d654d78-4265-4dc9-8d86-95ae02b271c0' : fixture.subject,
        is_active: mode !== 'inactive', is_superuser: mode === 'admin' };
      res.end(mode === 'at-cap' || mode === 'large-self'
        ? atSize(body, 32 * 1024 + Number(mode === 'large-self')) : JSON.stringify(body));
    } else {
      requests.push('unexpected');
      res.writeHead(400).end();
    }
  });
  native.listen(0, '127.0.0.1');
  await once(native, 'listening');
  t.after(async () => {
    token = '';
    native.closeAllConnections();
    await new Promise<void>(resolve => native.close(() => resolve()));
  });
  const address = native.address();
  assert.ok(address && typeof address !== 'string');
  const login = { environment: fixture.environment, workerLogin: fixture.workerLogin, workloadId: 'd2-worker-workload' };
  const otherWorkload = { ...login, workerLogin: 'v2_d2b_other_fixture', workloadId: 'other-workload' };
  const pin: BrokerFixtureConfig['pin'] = {
    ...certs.trust, ...certs.broker, path, environment: fixture.environment, provisionedLogins: fixture.roster,
    workers: [
      { ...login, uri: workerUri, caFingerprint: certs.trust.caFingerprint },
      { ...login, uri: wrongEnvironmentUri, environment: 'other-env', caFingerprint: certs.trust.caFingerprint },
      { ...otherWorkload, uri: wrongWorkloadUri, caFingerprint: certs.trust.caFingerprint },
    ],
  };
  const endpoint: BrokerFixtureConfig['endpoint'] = {
    ...certs.trust, origin: 'https://127.0.0.1:' + address.port, serverIdentity: '127.0.0.1',
    providerInstance: fixture.providerInstance, endpointId: fixture.endpointId, audience: 'd2b-fixture',
    imageDigest: '1'.repeat(64), servedOpenApi: { paths: { '/api/v1/users/me': { get: {} } } },
    credentialMounts: new Map([['credref:d2-fixture', secretPath]]),
  };
  const signal = () => AbortSignal.timeout(8_000);
  const issue = (certificate = certs.worker) => createBrainBrokerClient({ ...certs.trust, ...certificate, brokerUri, path });
  let sqlCalls: string[] = [];
  async function broker<T>(run: () => Promise<T>, overrides: Partial<BrokerFixtureConfig> = {}) {
    const child = forkBrokerFixtureChild();
    let outputBytes = 0;
    let loaderFailure = '';
    let failure = '';
    let warning = '';
    let ready = false;
    let failed = false;
    for (const stream of [child.stdout, child.stderr]) stream?.on('data', (chunk: Buffer) => {
      outputBytes += chunk.length;
      chunk.fill(0);
    });
    child.stderr?.prependListener('data', (chunk: Buffer) => {
      if (chunk.includes('ERR_MODULE_NOT_FOUND')) loaderFailure = 'ERR_MODULE_NOT_FOUND';
      else if (chunk.includes('ERR_UNKNOWN_FILE_EXTENSION')) loaderFailure = 'ERR_UNKNOWN_FILE_EXTENSION';
      else if (chunk.includes('not allowed in NODE_OPTIONS')) loaderFailure = 'invalid NODE_OPTIONS';
    });
    const firstMessage = new Promise<unknown>(resolve => {
      child.on('message', (message: unknown) => {
        if (typeof message === 'string' && warningStatus.test(message)) {
          warning ||= message;
          return;
        }
        if (message === 'consume' || message === 'issue') sqlCalls.push(message);
        if (typeof message === 'string'
            && /^failed:(pool|pin|listener|shutdown|socket:(EACCES|EADDRINUSE|EINVAL|ENAMETOOLONG|ENOENT|EPERM))$/.test(message)) {
          failure = message;
        }
        resolve(message);
      });
    });
    const warningDetail = () => warning ? `, ${warning}` : '';
    const closed = new Promise<number | null>(resolve => child.once('close', code => resolve(code)));
    const spawnFailed = new Promise<never>((_resolve, reject) => {
      child.once('error', () => reject(new Error('broker child process error')));
    });
    try {
      const exitedBeforeReady = closed.then(() => undefined);
      const sent = new Promise<never>((_resolve, reject) => {
        child.send({ pin, endpoint, inventoryDigest: fixture.inventoryDigest, head: fixture.head,
          postgresUri: fixture.postgresUri, ...overrides } satisfies BrokerFixtureConfig, error => {
          if (error) reject(new Error('broker child could not receive startup config'));
        });
      });
      const startup = await untilAborted(Promise.race([firstMessage, exitedBeforeReady, spawnFailed, sent]), signal())
        .catch((error: unknown) => {
          if (error instanceof Error && error.name === 'TimeoutError') throw new Error('broker child ready timed out');
          if (error instanceof Error && error.message === 'broker child process error') throw error;
          throw new Error('broker child could not receive startup config');
        });
      if (startup !== 'ready') {
        const status = failure || loaderFailure || 'no startup status';
        const exit = child.exitCode ?? child.signalCode ?? 'pending';
        throw new Error(`broker child failed before ready (${status}, exit=${exit}, outputBytes=${outputBytes}${warningDetail()})`);
      }
      ready = true;
      assert.equal(statSync(path).mode & 0o777, 0o660);
      return await run();
    } catch (error) {
      failed = true;
      throw error;
    } finally {
      if (ready && child.connected) {
        // Let the child close its own IPC channel so Node counts EOF toward 'close'.
        child.send('shutdown', error => { if (error) child.kill('SIGKILL'); });
      } else if (!ready && !failure && child.connected) child.kill('SIGKILL');
      const code = await untilAborted(closed, signal()).catch(() => {
        child.kill('SIGKILL');
        return undefined;
      });
      const teardown = code === undefined ? `broker child close timed out during teardown${warningDetail()}`
        : `broker child teardown failed (${failure || 'no failure status'}, exit=${code ?? child.signalCode}, outputBytes=${outputBytes}${warningDetail()})`;
      if (ready && (code !== 0 || outputBytes !== 0 || failure || warning)) {
        if (!failed) throw new Error(teardown);
        t.diagnostic(teardown);
      }
    }
  }
  const ticket = async (label: string, expires?: Date): Promise<Phase> => {
    const raw = randomBytes(32);
    try {
      return { raw, hash: await fixture.ticket(label, raw, expires) };
    } catch (error) {
      raw.fill(0);
      throw error;
    }
  };
  async function rejectIssue(label: string, client = issue()) {
    const { raw, hash } = await ticket(label);
    try {
      await assert.rejects(client(raw, hash, signal()), { name: 'Error', message: /^brain_read_(denied|unavailable|timeout)$/ });
    } finally {
      raw.fill(0);
    }
  }

  await t.test('authenticated broker issues once and replay yields zero new material', () => broker(async () => {
    const phase = { raw: Buffer.alloc(32), hash: '' };
    let handle: Buffer | undefined;
    try {
      const material = await fixture.presentPositive(phase, issue(), signal());
      handle = material.handle;
      assert.equal(material.jwt === token, true, 'exact native JWT');
      assert.equal(material.handle.byteLength, 32);
      assert.deepEqual(requests, ['login', 'self']);
      assert.equal(formsValid && bearerValid, true);
      assert.deepEqual(await fixture.issueCounts(phase), { consumed: 1, issued: 1 });
      await fixture.claimTwice(phase, material);
      await assert.rejects(issue()(phase.raw, phase.hash, signal()), { message: 'brain_read_denied' });
      assert.deepEqual(requests, ['login', 'self']);
    } finally {
      phase.raw.fill(0);
      handle?.fill(0);
      token = '';
    }
  }));

  await t.test('F-01 stale worker pin yields zero login after roster reassignment', async () => {
    const phase = { raw: randomBytes(32), hash: '' };
    try {
      await broker(async () => {
        phase.hash = await fixture.rebindTicket(phase.raw);
        requests = [];
        const [outcome] = await Promise.allSettled([issue()(phase.raw, phase.hash, signal())]);
        if (outcome?.status === 'fulfilled') outcome.value.handle.fill(0);
        assert.deepEqual(requests, [], 'zero native login/self for the stale worker pin');
        assert.deepEqual(await fixture.issueCounts(phase), { consumed: 0, issued: 0 });
        assert.equal(outcome?.status, 'rejected');
        assert.match(String(outcome.reason), /^Error: brain_read_denied$/);
      });
      const rebound = { ...login, workerLogin: otherWorkload.workerLogin };
      await broker(async () => {
        const client = issue(certs.wrongWorkload);
        const material = await client(phase.raw, phase.hash, signal());
        try {
          assert.equal(material.jwt === token, true);
          assert.equal(material.handle.byteLength, 32);
          await fixture.claimRebound?.(phase, material, certs);
          assert.deepEqual(requests, ['login', 'self']);
          assert.deepEqual(await fixture.issueCounts(phase), { consumed: 1, issued: 1 });
          await assert.rejects(client(phase.raw, phase.hash, signal()), { message: 'brain_read_denied' });
          assert.deepEqual(requests, ['login', 'self'], 'zero new native calls on replay');
          assert.deepEqual(await fixture.issueCounts(phase), { consumed: 1, issued: 1 });
        } finally {
          material.handle.fill(0);
        }
      }, {
        pin: { ...pin, provisionedLogins: [rebound],
          workers: [{ ...rebound, uri: wrongWorkloadUri, caFingerprint: certs.trust.caFingerprint }] },
      });
    } finally {
      phase.raw.fill(0);
      token = '';
      await fixture.restoreRoster();
    }
  });

  await t.test('wrong CA, SAN, EKU, environment and workload yield zero login', () => broker(async () => {
    requests = [];
    sqlCalls = [];
    for (const [label, certificate] of [
      ['ca', certs.wrongCa], ['san', certs.wrongSan], ['multiple', certs.multiSan], ['client-eku', certs.noClientUsage],
      ['environment', certs.wrongEnvironment],
    ] as const) await rejectIssue(label, issue(certificate));
    assert.deepEqual(sqlCalls, []);
    await rejectIssue('workload', issue(certs.wrongWorkload));
    assert.deepEqual(requests, []);
  }));

  await t.test('worker verifies broker CA, serverAuth and URI SAN before sending ticket bytes', async () => {
    for (const [label, identity] of [
      ['server-san', certs.wrongBroker], ['server-eku', certs.noServerUsage], ['server-ca', certs.wrongBrokerCa],
    ] as const) {
      let receivedBytes = 0;
      const probe = tlsServer({ ...identity, ca: certs.trust.ca, requestCert: true, rejectUnauthorized: true,
        minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' }, peer => {
        peer.on('error', () => peer.destroy());
        peer.on('data', (chunk: Buffer) => { receivedBytes += chunk.length; chunk.fill(0); peer.destroy(); });
      });
      probe.listen(path);
      await once(probe, 'listening');
      try {
        await rejectIssue(label);
      } finally {
        await new Promise<void>(resolve => probe.close(() => resolve()));
      }
      assert.equal(receivedBytes, 0, label);
    }
  });

  await t.test('framing rejects wrong version, extra fields, oversized and batched requests', () => broker(async () => {
    requests = [];
    sqlCalls = [];
    const badVersion = frame(64);
    badVersion[0] = 2;
    const oversized = frame(64);
    oversized.writeUInt32BE(0xffffffff, 1);
    for (const invalid of [badVersion, frame(65), oversized, Buffer.concat([frame(64), frame(64)])]) {
      const socket = connect({ ...certs.worker, ca: certs.trust.ca, path, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
        checkServerIdentity: () => undefined });
      socket.on('error', () => socket.destroy());
      await once(socket, 'secureConnect', { signal: signal() });
      const closed = new Promise<void>(resolve => socket.once('close', () => resolve()));
      socket.write(invalid);
      await untilAborted(closed, signal());
    }
    assert.deepEqual(sqlCalls, []);
    assert.deepEqual(requests, []);
  }));

  await t.test('an authenticated partial frame closes at the frame deadline', () => broker(async () => {
    sqlCalls = [];
    requests = [];
    const socket = connect({ ...certs.worker, ca: certs.trust.ca, path, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
      checkServerIdentity: () => undefined });
    try {
      await once(socket, 'secureConnect', { signal: signal() });
      const closed = once(socket, 'close', { signal: signal() });
      const enteredAt = performance.now();
      socket.write(Buffer.from([1]));
      await closed;
      const elapsed = performance.now() - enteredAt;
      assert.ok(elapsed >= 4_500 && elapsed < 7_000, 'partial frame closes at about 5 s');
      assert.deepEqual(sqlCalls, []);
      assert.deepEqual(requests, []);
    } finally {
      socket.destroy();
    }
  }));

  await t.test('JWT and self verifier reject invalid identity, expiry and elevated or inactive users', () => broker(async () => {
    sqlCalls = [];
    for (const invalid of ['alg', 'aud', 'multi-aud', 'sub', 'expired', 'long-lived', 'admin', 'inactive', 'self-id'] as const) {
      requests = [];
      mode = invalid;
      await rejectIssue(invalid);
      assert.deepEqual(requests, ['admin', 'inactive', 'self-id'].includes(invalid) ? ['login', 'self'] : ['login']);
    }
    assert.equal(sqlCalls.includes('issue'), false);
  }));

  await t.test('native auth rejects redirects and oversized bodies', () => broker(async () => {
    mode = 'at-cap';
    requests = [];
    const phase = await ticket('native-body-at-cap');
    try {
      const material = await issue()(phase.raw, phase.hash, signal());
      try {
        assert.equal(material.jwt === token, true, 'exact native JWT at the body cap');
        assert.deepEqual(requests, ['login', 'self']);
      } finally {
        material.handle.fill(0);
      }
      assert.deepEqual(await fixture.issueCounts(phase), { consumed: 1, issued: 1 });
    } finally {
      token = '';
      phase.raw.fill(0);
    }
    for (const invalid of ['login-redirect', 'self-redirect', 'large-login', 'large-self'] as const) {
      requests = [];
      mode = invalid;
      await rejectIssue(invalid);
      assert.deepEqual(requests, invalid === 'self-redirect' || invalid === 'large-self' ? ['login', 'self'] : ['login']);
    }
  }));

  await t.test('unavailable pins or secret mount yield zero login', async () => {
    requests = [];
    mode = 'ok';
    for (const [label, unavailable] of [
      ['audience', { ...endpoint, audience: null }], ['image', { ...endpoint, imageDigest: null }],
      ['self-route', { ...endpoint, servedOpenApi: {} }], ['secret', { ...endpoint, credentialMounts: new Map() }],
      ['native-ca', { ...endpoint, ...certs.otherTrust }],
    ] as const) await broker(() => rejectIssue(label), { endpoint: unavailable });
    native.setSecureContext(certs.wrongBroker);
    try {
      await broker(() => rejectIssue('native-server-identity'));
    } finally {
      native.setSecureContext(certs.upstream);
    }
    assert.deepEqual(requests, []);
  });

  await t.test('disconnect cancels in-flight native response before self and issuance', () => broker(async () => {
    mode = 'stall';
    requests = [];
    sqlCalls = [];
    const phase = await ticket('disconnect');
    const socket = connect({ ...certs.worker, ca: certs.trust.ca, path, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3',
      checkServerIdentity: () => undefined });
    socket.on('error', () => socket.destroy());
    const reached = new Promise<void>(resolve => { receivedStall = resolve; });
    const closed = new Promise<void>(resolve => { closedStall = resolve; });
    const request = frame(64);
    try {
      await once(socket, 'secureConnect', { signal: signal() });
      const body = frameBody(request);
      body.set(phase.raw);
      body.write(phase.hash, 32, 32, 'hex');
      socket.write(request);
      await untilAborted(reached, signal());
      socket.destroy();
      await untilAborted(closed, signal());
      assert.deepEqual(requests, ['login']);
      assert.equal(sqlCalls.includes('issue'), false);
    } finally {
      socket.destroy();
      phase.raw.fill(0);
      request.fill(0);
    }
  }));

  await t.test('native response body obeys the shorter HTTP and ticket deadlines', () => broker(async () => {
    mode = 'stall';
    for (const [label, budget] of [['http-timeout', undefined], ['ticket-timeout', 2_000]] as const) {
      requests = [];
      const phase = await ticket(label, budget ? new Date(Date.now() + budget) : undefined);
      const closed = new Promise<void>(resolve => { closedStall = resolve; });
      try {
        const enteredAt = performance.now();
        await assert.rejects(issue()(phase.raw, phase.hash, signal()), { message: 'brain_read_timeout' });
        await untilAborted(closed, signal());
        const elapsed = performance.now() - enteredAt;
        if (budget) assert.ok(elapsed < 3_500, 'ticket timeout closes HTTPS before the 5 s HTTP timeout');
        else assert.ok(elapsed >= 4_500 && elapsed < 7_000, 'HTTP timeout closes HTTPS at about 5 s');
        assert.deepEqual(requests, ['login']);
        assert.deepEqual(await fixture.issueCounts(phase), { consumed: 1, issued: 0 });
      } finally {
        phase.raw.fill(0);
      }
    }
  }));

  await t.test('lost consume or issuance COMMIT ACK returns zero material, replay cannot log in', async () => {
    mode = 'ok';
    for (const loseAck of [1, 2]) {
      requests = [];
      const phase = await ticket('ack-' + loseAck);
      try {
        await broker(async () => {
          await assert.rejects(issue()(phase.raw, phase.hash, signal()), { message: 'brain_read_unavailable' });
          await assert.rejects(issue()(phase.raw, phase.hash, signal()), { message: 'brain_read_denied' });
        }, { loseAck });
        assert.deepEqual(requests, loseAck === 1 ? [] : ['login', 'self']);
        assert.deepEqual(await fixture.issueCounts(phase), { consumed: 1, issued: loseAck - 1 });
      } finally {
        phase.raw.fill(0);
        token = '';
      }
    }
  });
}
