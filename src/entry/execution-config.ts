import { createPrivateKey } from 'node:crypto';
import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import { z } from 'zod';
import { configureSandboxExecution } from '../execution/adapter.ts';

type SandboxDeployment = Parameters<typeof configureSandboxExecution>[0];
export type ExecutionHostDeployment = Omit<SandboxDeployment, 'docker' | 'github' | 'target'> & {
  dockerBinary: string;
};

let host: ExecutionHostDeployment | undefined;

// The operator's trusted Node preload supplies the authority and runtime for one approved request.
export function configureExecutionDeployment(deployment: ExecutionHostDeployment): void {
  if (host) throw new Error('execution_host_already_configured');
  host = deployment;
}

const numericId = z.string().regex(/^[1-9][0-9]*$/u).transform(Number).pipe(z.int().positive());
const hostConfig = z.object({
  G5_GITHUB_APP_ID: numericId,
  G5_GITHUB_INSTALLATION_ID: numericId,
  G5_GITHUB_REPOSITORY_ID: numericId,
  G5_GITHUB_PRIVATE_KEY_PATH: z.string().refine(isAbsolute),
  G5_DOCKER_SOCKET: z.string().startsWith('unix:///'),
});

async function readPrivateKey(path: string): Promise<string | undefined> {
  try {
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const stat = await file.stat();
      if (!stat.isFile() || (stat.mode & 0o077) !== 0 || stat.size > 64 * 1024) return;
      const pem = await file.readFile('utf8');
      if (createPrivateKey(pem).asymmetricKeyType === 'rsa') return pem;
    } finally {
      await file.close();
    }
  } catch { /* Missing, unreadable or invalid credentials leave the default deny binding active. */ }
}

export async function composeExecutionDeployment(): Promise<void> {
  if (!host) return;
  const config = hostConfig.safeParse(process.env);
  if (!config.success) return;
  const env = config.data;
  const pem = await readPrivateKey(env.G5_GITHUB_PRIVATE_KEY_PATH);
  if (!pem) return;
  const { dockerBinary, ...deployment } = host;
  configureSandboxExecution({
    ...deployment,
    docker: { binary: dockerBinary, socket: env.G5_DOCKER_SOCKET },
    github: { appId: String(env.G5_GITHUB_APP_ID), privateKey: () => Promise.resolve(pem) },
    target: { repositoryId: env.G5_GITHUB_REPOSITORY_ID, installationId: env.G5_GITHUB_INSTALLATION_ID,
      owner: 'GOGO-LABS-VN-CO-LTD', repo: 'GoGo-Agentic-v2-sandbox' },
  });
}
