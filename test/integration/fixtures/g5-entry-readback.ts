import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { promisify } from 'node:util';
import doctorTemplate from '../../../deploy/g5/templates/doctor.json' with { type: 'json' };
import { canonicalDigest } from '../../../src/contracts/digests.ts';
import type { G5Manifest } from '../../../src/entry/g5-attempt-contracts.ts';
import type { PublishTarget } from '../../../src/execution/internal/publisher.ts';
import { FileDenialJournal } from '../../../src/persistence/journal.ts';
import { configSchema } from '../../../tools/g5-pilot.ts';
import type { ControlReadback } from '../../../tools/g5-pilot-attempt.ts';
import { gogo, owner, worker } from '../../contracts/fixtures.ts';
import { fixtureToken, githubReadbackRoutes } from './g5-token.ts';
import { fixtureDeployment, fixturePolicyDigest } from '../pg-fixture.ts';

const exec = promisify(execFile);

export async function prepareG5CliCustody(root: string) {
  const directory = join(root, 'control');
  const journalDir = join(directory, 'journal');
  await mkdir(journalDir, { recursive: true, mode: 0o700 });
  async function save(name: string, content: string | Buffer) {
    const path = join(directory, name);
    await writeFile(path, content, { mode: 0o600, flag: 'wx' });
    return path;
  }
  const key = randomBytes(32);
  const custody = { directory: journalDir, witness: join(directory, 'witness.json'), keyFile: await save('journal.key', key) };
  const journal = new FileDenialJournal(custody.directory, custody.witness, key);
  await journal.initialize();
  return { custody, journal, save };
}

export async function g5CliReadback(t: TestContext, input: {
  control: Awaited<ReturnType<typeof prepareG5CliCustody>>;
  appUri: string;
  doctorUri: string;
  controlUri: string;
  manifest: G5Manifest;
  attempt: { inventoryRoot: string; ledgerPath: string; hostId: string; bootId: string; daemonId: string };
  runId: string;
  repository: string;
  target: PublishTarget;
  remote: Awaited<ReturnType<ControlReadback>>;
  preparedSha: string;
}) {
  const { control: { custody, save }, appUri, doctorUri, controlUri, manifest, attempt, runId,
    repository, target, remote, preparedSha } = input;
  const { request, workspace } = manifest;
  assert.ok(request.write);
  const { baseSha } = request.write;
  const write = request.write;
  let routes = githubReadbackRoutes(write, target, remote, preparedSha);
  const token = randomBytes(32).toString('hex');
  const githubReadbackTokenFile = await save('github-readback.token', token + '\n');
  const observed: { path: string; method: string | undefined; accepted: boolean }[] = [];
  const firstReadPath = '/installation/repositories?per_page=2';
  let concurrentStarts: (() => void)[] | undefined;
  // The Mac mini acceptance run measures real GitHub readback. This loopback
  // server serves the sandbox snapshot over HTTP and requires the control token.
  const server = createServer((req, res) => {
    const path = req.url ?? '';
    const body = routes.get(path);
    const accepted = req.headers.authorization === 'Bearer ' + token;
    observed.push({ path, method: req.method, accepted });
    if (!accepted) {
      res.writeHead(401).end();
    } else if (req.method !== 'GET' || !body) {
      res.writeHead(404).end();
    } else {
      const reply = () => res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(body));
      if (concurrentStarts && path === firstReadPath) {
        // Each CLI awaits this GET before proceeding to readback and attestation.
        concurrentStarts.push(reply);
        if (concurrentStarts.length === 2) concurrentStarts.forEach(send => send());
      } else {
        reply();
      }
    }
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  t.after(() => new Promise<void>((resolve, reject) => {
    server.close(error => error ? reject(error) : resolve());
    server.closeAllConnections();
  }));
  const address = server.address();
  assert.ok(address && typeof address !== 'string');

  const proof = generateKeyPairSync('ed25519');
  const publicKeyFile = await save('worker.pub', proof.publicKey.export({ format: 'pem', type: 'spki' }));
  const claims = { channel: 'worker', subject: worker, externalId: worker.principalId,
    sessionId: request.sessionId, scope: gogo, environmentId: fixtureDeployment.environmentId,
    policyDigest: fixturePolicyDigest, expiresAt: new Date(Date.now() + 10 * 60_000).toISOString() };
  const signature = sign(null, Buffer.from(canonicalDigest(claims), 'ascii'), proof.privateKey).toString('base64url');
  const proofFile = await save('worker-proof.json', JSON.stringify({ claims, signature }));
  const config = configSchema.parse({
    ...doctorTemplate, ...fixtureDeployment, policyDigest: fixturePolicyDigest, scope: gogo, custody,
    identities: {
      owner: { subject: owner, externalId: owner.principalId, epoch: request.scopeEpoch, proofFile: join(custody.directory, 'unused') },
      worker: { subject: worker, externalId: worker.principalId, epoch: request.scopeEpoch, proofFile, publicKeyFile },
    },
    database: { app: await save('app.dsn', appUri), doctor: await save('doctor.dsn', doctorUri),
      control: await save('control.dsn', controlUri) },
    githubReadbackTokenFile, githubReadbackApiOrigin: 'http://127.0.0.1:' + address.port,
    dispatch: { runId, createdAt: '2026-01-01T00:00:00Z', grantExpiresAt: '2026-01-02T00:00:00Z',
      namespace: 'fixture', agentId: manifest.agentId, approvalCapabilityId: 'fixture-approval',
      repository, tenantRoot: workspace.tenantRoot, worktreeRoot: workspace.worktreeRoot,
      credentialRef: workspace.credentialRef, baseSha,
      attempt: { ...attempt, queueId: manifest.queueId, leaseEpoch: request.leaseEpoch, workerProofPublicKey: publicKeyFile },
    },
  });
  const configPath = await save('pilot.json', JSON.stringify(config));
  const receiptConfig = await save('pilot-receipt.json',
    JSON.stringify({ ...config, githubReadbackApiOrigin: undefined, githubReadbackTokenFile: undefined }));
  const attempts = join(workspace.tenantRoot, 'g5-attempts');
  const directory = join(attempts, request.attemptId);
  await mkdir(attempts, { mode: 0o700 });
  await mkdir(directory, { mode: 0o700 });
  await writeFile(join(directory, 'manifest.json'), JSON.stringify(manifest), { mode: 0o600 });
  await writeFile(join(directory, 'request.json'), JSON.stringify(request), { mode: 0o600 });

  const invoke = async (args: string[], path: string) => {
    const { stdout } = await exec(process.execPath, ['--import', 'tsx', '--import', './test/integration/fixtures/g5-entry-readback-preload.ts',
      ...args, path, request.path.goalId,
      request.planDigest, String(request.scopeEpoch), request.claimRequestId],
    { env: { PATH: process.env.PATH }, signal: t.signal, timeout: 12_000 });
    return JSON.parse(stdout) as unknown;
  };
  const reconcile = (path = configPath) => invoke(['tools/g5-pilot.ts', '--test-loopback-readback', 'reconcile'], path);
  const expected = [...routes.keys()].map(path => ({ path, method: 'GET', accepted: true }));
  const compareReads = (from: number, reads: typeof expected) => {
    assert.deepEqual(observed.slice(from).sort((a, b) => a.path.localeCompare(b.path)),
      reads.toSorted((a, b) => a.path.localeCompare(b.path)));
  };
  return {
    observe(next: Awaited<ReturnType<ControlReadback>>) {
      routes = githubReadbackRoutes(write, target, next, preparedSha);
    },
    async reconcile(this: void) {
      const from = observed.length;
      const result = await reconcile();
      compareReads(from, expected);
      return result;
    },
    async concurrentReconcile() {
      const from = observed.length;
      concurrentStarts = [];
      try {
        const results = await Promise.all([reconcile(), reconcile()]);
        compareReads(from, [...expected, ...expected]);
        return results;
      } finally {
        concurrentStarts = undefined;
      }
    },
    async receipt() {
      const from = observed.length;
      const result = await invoke(['test/integration/g5-pilot-cli.ts', receiptConfig, 'receipt'], receiptConfig);
      compareReads(from, []);
      return result;
    },
    async rejectPublisher() {
      const publisherTokenFile = await save('github-publisher.token', fixtureToken + '\n');
      const publisherConfig = await save('pilot-publisher.json',
        JSON.stringify({ ...config, githubReadbackTokenFile: publisherTokenFile }));
      const from = observed.length;
      await assert.rejects(reconcile(publisherConfig), /BLOCKED remote_readback(?:\r?\n|$)/u);
      compareReads(from, [{ path: firstReadPath, method: 'GET', accepted: false }]);
    },
    async rejectWrongBytes() {
      const from = observed.length;
      await assert.rejects(reconcile(), /BLOCKED remote_receipt_binding/u);
      compareReads(from, expected);
    },
    async rejectQuarantinedReplay() {
      const from = observed.length;
      await assert.rejects(reconcile(), /BLOCKED publish_dispatch_binding/u);
      compareReads(from, []);
    },
  };
}
