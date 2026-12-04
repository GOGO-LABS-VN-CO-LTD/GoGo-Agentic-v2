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
  const { file, baseRef, baseSha, key } = request.write;
  const ref = 'refs/heads/g5/' + canonicalDigest({ repositoryId: target.repositoryId, key });
  const head = ref.slice('refs/heads/'.length);
  const base = baseRef.slice('refs/heads/'.length);
  const repo = { id: target.repositoryId, full_name: target.owner + '/' + target.repo };
  const path = '/repos/' + repo.full_name;
  const [pull] = remote.pulls;
  assert.ok(pull);
  const blob = Buffer.from(remote.content);
  const routes = new Map<string, unknown>([
    ['/installation/repositories?per_page=2', { total_count: 1, repositories: [repo] }],
    [path, repo],
    [path + '/git/ref/' + ref.slice('refs/'.length), { ref, object: { type: 'commit', sha: remote.refSha } }],
    [path + '/pulls?' + new URLSearchParams({ head: target.owner + ':' + head, base, state: 'all', per_page: '2' }).toString(), [{
      number: pull.number, html_url: pull.url, head: { ref: head, sha: pull.sha, repo }, base: { ref: base, sha: baseSha, repo },
    }]],
    [path + '/commits/' + preparedSha, { sha: preparedSha, parents: remote.parents.map(sha => ({ sha })), files: [{ filename: file }] }],
    [path + '/contents/' + file + '?ref=' + preparedSha, {
      type: 'file', path: file, encoding: 'base64', content: blob.toString('base64'), size: blob.length,
    }],
  ]);
  const token = randomBytes(32).toString('hex');
  const githubReadbackTokenFile = await save('github-readback.token', token + '\n');
  const observed: string[] = [];
  // The Mac mini acceptance run measures real GitHub readback. This loopback
  // server serves the sandbox snapshot over HTTP and requires the control token.
  const server = createServer((req, res) => {
    const body = routes.get(req.url ?? '');
    if (req.headers.authorization !== 'Bearer ' + token) {
      res.writeHead(401).end();
    } else if (req.method !== 'GET' || !body) {
      res.writeHead(404).end();
    } else {
      observed.push(req.url!);
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(body));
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
  const attempts = join(workspace.tenantRoot, 'g5-attempts');
  const directory = join(attempts, request.attemptId);
  await mkdir(attempts, { mode: 0o700 });
  await mkdir(directory, { mode: 0o700 });
  await writeFile(join(directory, 'manifest.json'), JSON.stringify(manifest), { mode: 0o600 });
  await writeFile(join(directory, 'request.json'), JSON.stringify(request), { mode: 0o600 });

  return async () => {
    observed.length = 0;
    const { stdout } = await exec(process.execPath, ['--import', 'tsx', '--import', './test/integration/fixtures/g5-entry-readback-preload.ts',
      'tools/g5-pilot.ts', '--test-loopback-readback', 'reconcile', configPath, request.path.goalId,
      request.planDigest, String(request.scopeEpoch), request.claimRequestId],
    { env: { PATH: process.env.PATH }, signal: t.signal, timeout: 12_000 });
    assert.deepEqual(observed.toSorted(), [...routes.keys()].sort());
    return JSON.parse(stdout) as unknown;
  };
}
