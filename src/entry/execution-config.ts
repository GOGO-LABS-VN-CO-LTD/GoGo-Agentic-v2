import { createPrivateKey } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, realpath } from 'node:fs/promises';
import { userInfo } from 'node:os';
import { dirname, isAbsolute, normalize, relative, sep } from 'node:path';
import { z } from 'zod';
import { canonicalDigest } from '../contracts/digests.ts';
import { daemonIdSchema, imageIdSchema } from '../contracts/execution.ts';
import { configureSandboxExecution, matchesExecutionDaemon } from '../execution/adapter.ts';

type SandboxDeployment = Parameters<typeof configureSandboxExecution>[0];
export type ExecutionHostDeployment = Omit<SandboxDeployment, 'docker' | 'github' | 'target'> & {
  dockerBinary: string;
};

const uid = 502;
const socket = 'unix:///Users/gogo-exec/.colima/g5/docker.sock';
const target = { repositoryId: 1476144936, installationId: 187497840,
  owner: 'GOGO-LABS-VN-CO-LTD', repo: 'GoGo-Agentic-v2-sandbox' } as const;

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

function within(root: string, path: string): boolean {
  const delta = relative(root, path);
  return delta === '' || !isAbsolute(delta) && delta !== '..' && !delta.startsWith('..' + sep);
}

// All private state lives under the operator home, outside its sole Colima share.
export async function privatePath(path: string, home: string, mayCreate = false): Promise<string> {
  if (!isAbsolute(path) || normalize(path) !== path || path === home
      || !within(home, path) || within(home + '/work', path)) throw new Error('g5_private_path_required');
  let current = path;
  for (;;) {
    try {
      const stat = await lstat(current);
      if (await realpath(current) !== current || stat.uid !== uid || (stat.mode & 0o022) !== 0
          || current !== path && !stat.isDirectory()) throw new Error('g5_path_custody_required');
    } catch (error) {
      if (!mayCreate || current !== path || (error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
    if (current === home) return path;
    current = dirname(current);
  }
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
  G5_GITHUB_APP_ID: z.literal('5992876'),
  G5_GITHUB_INSTALLATION_ID: z.literal(String(target.installationId)),
  G5_GITHUB_REPOSITORY_ID: z.literal(String(target.repositoryId)),
  G5_GITHUB_PRIVATE_KEY_PATH: z.string().refine(isAbsolute),
  G5_DOCKER_SOCKET: z.literal(socket),
});

export async function composeExecutionDeployment(): Promise<void> {
  if (!host) return;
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
        || credential.credentialRef !== workspace.credentialRef || launcher.daemonId !== daemonIdSchema.parse(runtime.daemonId)
        || launcher.image !== imageIdSchema.parse(runtime.image) || !imageIdSchema.safeParse(launcher.egressImage).success
        || await realpath(workspace.tenantRoot) !== workspace.tenantRoot
        || !within(home, workspace.tenantRoot) || !within(workspace.tenantRoot, deployment.artifactRoot)
        || await realpath(workspace.worktreeRoot) !== workspace.worktreeRoot
        || !within(home + '/work', workspace.worktreeRoot) || workspace.worktreeRoot === home + '/work') return;
    const directories = [deployment.inventoryRoot, deployment.artifactRoot, launcher.credentialState];
    const databases = [deployment.slotPath, deployment.ledgerPath];
    const writable = [...directories, ...databases];
    const pemPath = env.G5_GITHUB_PRIVATE_KEY_PATH;
    if (writable.some((path, index) => [...writable.slice(index + 1), pemPath].some(other =>
      within(path, other) || within(other, path)))) return;
    for (const directory of directories) {
      const stat = await lstat(await privatePath(directory, home));
      if (!stat.isDirectory() || (stat.mode & 0o7777) !== 0o700) return;
    }
    for (const path of databases) {
      await privatePath(path, home, true);
      if (!(await lstat(dirname(path))).isDirectory()) return;
      for (const suffix of ['', '-wal', '-shm', '-journal']) {
        const stat = await lstat(path + suffix).catch((error: NodeJS.ErrnoException) => {
          if (error.code !== 'ENOENT') throw error;
        });
        if (stat && (!stat.isFile() || stat.uid !== uid || stat.nlink !== 1 || (stat.mode & 0o022) !== 0)) return;
      }
    }
    const login = await lstat(await privatePath(home + '/.codex/auth.json', home));
    if (!login.isFile() || (login.mode & 0o7777) !== 0o600 || login.nlink !== 1 || login.size === 0) return;
    await privatePath(pemPath, home);
    if (!await matchesExecutionDaemon(dockerBinary, socket, runtime.daemonId) || !probe.ready()) return;
    // Only the host publisher opens the PEM. Validate it before admitting a launch.
    const privateKey = async () => {
      const pem = (await readPrivateFile(pemPath, home)).toString('utf8');
      if (createPrivateKey(pem).asymmetricKeyType !== 'rsa') throw new Error('g5_rsa_key_required');
      return pem;
    };
    await privateKey();
    configureSandboxExecution({
      ...deployment,
      docker: { binary: dockerBinary, socket },
      github: { appId: env.G5_GITHUB_APP_ID, privateKey },
      target,
    });
  } catch { /* Keep the default denial active on any incomplete host binding. */ }
}
