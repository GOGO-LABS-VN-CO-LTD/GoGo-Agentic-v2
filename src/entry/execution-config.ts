import { execFile } from 'node:child_process';
import { constants } from 'node:fs';
import { access, lstat, open, realpath } from 'node:fs/promises';
import { userInfo } from 'node:os';
import { dirname, isAbsolute, normalize, relative, sep } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { daemonIdSchema, imageIdSchema } from '../contracts/execution.ts';
import { configureSandboxExecution, matchesExecutionDaemon, verifyG5Installation } from '../execution/adapter.ts';
import { g5AppId, g5CredentialRef, g5Target } from '../execution/g5-installation.ts';

type SandboxDeployment = Parameters<typeof configureSandboxExecution>[0];
export type ExecutionHostDeployment = Omit<SandboxDeployment, 'docker' | 'github' | 'target'> & {
  dockerBinary: string;
};

const uid = 502;
const socket = 'unix:///Users/gogo-exec/.colima/g5/docker.sock';

let host: ExecutionHostDeployment | undefined;

export function configureExecutionDeployment(deployment: ExecutionHostDeployment): void {
  if (host) throw new Error('execution_host_already_configured');
  host = deployment;
}

export function g5HostHome(): string {
  const operator = userInfo();
  if (operator.username !== 'gogo-exec' || operator.uid !== uid || process.getuid?.() !== uid
      || !isAbsolute(operator.homedir)) throw new Error('g5_operator_required');
  return operator.homedir;
}

export function g5PilotRuntimeHome(): string {
  const operator = userInfo();
  if (operator.username !== 'gogo-runtime' || operator.uid !== process.getuid?.() || !isAbsolute(operator.homedir)) {
    throw new Error('pilot_critic_runtime');
  }
  return operator.homedir;
}

function within(root: string, path: string): boolean {
  const delta = relative(root, path);
  return delta === '' || !isAbsolute(delta) && delta !== '..' && !delta.startsWith('..' + sep);
}

const readOnlyAclRights = new Set([
  'list', 'search', 'read', 'execute', 'readattr', 'readextattr', 'readsecurity', 'synchronize',
  'file_inherit', 'directory_inherit', 'limit_inherit', 'only_inherit',
]);

async function requireCustodyAcl(path: string): Promise<void> {
  const listing = await new Promise<string>((resolve, reject) => {
    execFile('/bin/ls', ['-dlenq', path], { env: { LC_ALL: 'C' }, timeout: 2_000 }, (error, stdout, stderr) => {
      if (error || stderr) reject(new Error('g5_path_custody_required'));
      else resolve(stdout);
    });
  });
  const [header, ...entries] = listing.trimEnd().split('\n');
  const mode = /^d[rwxstST-]{9}([ +@]) +\d+ +0 +\d+ +/u.exec(header ?? '');
  // An xattr marker can hide the ACL marker. Require ACL rows whenever the header is ambiguous.
  if (!mode || (mode[1] === ' ') !== (entries.length === 0)) throw new Error('g5_path_custody_required');
  for (const [index, entry] of entries.entries()) {
    const acl = /^ +(\d+): \S+(?: inherited)? (allow|deny) ([a-z_,]+)$/u.exec(entry);
    if (!acl || Number(acl[1]) !== index
        || (acl[2] === 'allow' && !acl[3]!.split(',').every(right => readOnlyAclRights.has(right)))) {
      throw new Error('g5_path_custody_required');
    }
  }
}

async function requireHomeCustody(home: string): Promise<void> {
  if (await realpath(home) !== home) throw new Error('g5_path_custody_required');
  const chain = [home];
  for (let current = home; current !== sep;) {
    current = dirname(current);
    chain.unshift(current);
  }
  for (const path of chain) {
    const stat = await lstat(path);
    if (!stat.isDirectory() || stat.uid !== 0 || (stat.mode & 0o022) !== 0) throw new Error('g5_path_custody_required');
    const writable = await access(path, constants.W_OK).then(() => true, (error: NodeJS.ErrnoException) => {
      if (error.code !== 'EACCES') throw error;
      return false;
    });
    if (writable) throw new Error('g5_path_custody_required');
    await requireCustodyAcl(path);
  }
}

// All private state lives under the operator home, outside its sole Colima share.
export async function privatePath(path: string, home: string, mayCreate = false): Promise<string> {
  if (!isAbsolute(path) || normalize(path) !== path || path === home
      || !within(home, path) || within(home + '/work', path)) throw new Error('g5_private_path_required');
  await requireHomeCustody(home);
  let current = path;
  while (current !== home) {
    try {
      const stat = await lstat(current);
      if (await realpath(current) !== current || stat.uid !== uid || (stat.mode & 0o022) !== 0
          || current !== path && !stat.isDirectory()) throw new Error('g5_path_custody_required');
    } catch (error) {
      if (!mayCreate || current !== path || (error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
    current = dirname(current);
  }
  return path;
}

export async function readPrivateFile(path: string, home: string): Promise<Buffer> {
  await privatePath(path, home);
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.uid !== uid || (stat.mode & 0o7777) !== 0o600 || stat.nlink !== 1
        || stat.size > 256 * 1024) throw new Error('g5_private_file_required');
    return await file.readFile();
  } finally { await file.close(); }
}

const hostConfig = z.object({
  G5_GITHUB_APP_ID: z.literal(String(g5AppId)),
  G5_GITHUB_INSTALLATION_ID: z.literal(String(g5Target.installationId)),
  G5_GITHUB_REPOSITORY_ID: z.literal(String(g5Target.repositoryId)),
  G5_GITHUB_TOKEN_PATH: z.string().refine(isAbsolute),
  G5_GITHUB_RECEIPT_PUBLIC_KEY: z.string().refine(isAbsolute),
  G5_DOCKER_SOCKET: z.literal(socket),
});

export async function composeExecutionDeployment(): Promise<void> {
  if (!host || process.env.G5_GITHUB_PRIVATE_KEY_PATH !== undefined) return;
  try {
    const env = hostConfig.parse(process.env);
    const home = g5HostHome();
    const { dockerBinary, ...deployment } = host;
    const { runtime, launcher, workspace, request } = deployment;
    const credential = launcher.g5Credential;
    const probe = runtime.processProbe;
    if (typeof deployment.pool?.connect !== 'function' || typeof deployment.journal?.head !== 'function'
        || typeof deployment.verify !== 'function' || !deployment.policy || !probe || typeof probe === 'function'
        || !credential || launcher.operatorHome !== home
        || credential.operatorHome !== home || credential.tenant !== canonicalDigest(request.path.scope)
        || credential.credentialRef !== g5CredentialRef || workspace.credentialRef !== g5CredentialRef
        || launcher.daemonId !== daemonIdSchema.parse(runtime.daemonId)
        || launcher.image !== imageIdSchema.parse(runtime.image) || !imageIdSchema.safeParse(launcher.egressImage).success
        || await realpath(workspace.tenantRoot) !== workspace.tenantRoot
        || !within(home, workspace.tenantRoot) || !within(workspace.tenantRoot, deployment.artifactRoot)
        || await realpath(workspace.worktreeRoot) !== workspace.worktreeRoot
        || !within(home + '/work', workspace.worktreeRoot) || workspace.worktreeRoot === home + '/work') return;
    const directories = [deployment.inventoryRoot, deployment.artifactRoot, launcher.credentialState];
    const databases = [deployment.slotPath, deployment.ledgerPath];
    const sidecars = ['', '-wal', '-shm', '-journal'];
    const writable = [...directories, ...databases];
    const secrets = [env.G5_GITHUB_TOKEN_PATH, env.G5_GITHUB_RECEIPT_PUBLIC_KEY];
    const journalState = [process.env.G5_JOURNAL_ROOT, process.env.G5_JOURNAL_WITNESS];
    const loginPath = home + '/.codex/auth.json';
    const overlaps = (path: string, other: string) => within(path, other) || within(other, path);
    if (writable.some((path, index) => writable.slice(index + 1).some(other => overlaps(path, other)))
        || secrets.some(path => [...directories, ...databases.flatMap(db => sidecars.map(suffix => db + suffix)),
          ...journalState].some(other => other !== undefined && overlaps(path, other)))
        || overlaps(env.G5_GITHUB_TOKEN_PATH, loginPath)
        || overlaps(env.G5_GITHUB_TOKEN_PATH, env.G5_GITHUB_RECEIPT_PUBLIC_KEY)) return;
    for (const directory of directories) {
      const stat = await lstat(await privatePath(directory, home));
      if (!stat.isDirectory() || (stat.mode & 0o7777) !== 0o700) return;
    }
    for (const path of databases) {
      await privatePath(path, home, true);
      if (!(await lstat(dirname(path))).isDirectory()) return;
      for (const suffix of sidecars) {
        const stat = await lstat(path + suffix).catch((error: NodeJS.ErrnoException) => {
          if (error.code !== 'ENOENT') throw error;
        });
        if (stat && (!stat.isFile() || stat.uid !== uid || stat.nlink !== 1 || (stat.mode & 0o022) !== 0)) return;
      }
    }
    const login = await lstat(await privatePath(loginPath, home));
    if (!login.isFile() || (login.mode & 0o7777) !== 0o600 || login.nlink !== 1 || login.size === 0) return;
    const timeoutMs = z.int().min(1_000).max(3_600_000).parse(deployment.timeoutMs);
    if (!await matchesExecutionDaemon(dockerBinary, socket, runtime.daemonId) || !probe.ready()) return;
    const pin = await readPrivateFile(env.G5_GITHUB_RECEIPT_PUBLIC_KEY, home);
    const tokenFile = await readPrivateFile(env.G5_GITHUB_TOKEN_PATH, home);
    const github = await verifyG5Installation(tokenFile, pin, timeoutMs).finally(() => tokenFile.fill(0));
    configureSandboxExecution({
      ...deployment,
      docker: { binary: dockerBinary, socket },
      github,
      target: g5Target,
    });
  } catch { /* Keep the default denial active on any incomplete host binding. */ }
}
