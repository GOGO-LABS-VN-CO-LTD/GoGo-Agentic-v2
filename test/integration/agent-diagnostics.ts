import { redactGithubTokens } from '../../src/contracts/github.ts';
import { LauncherError } from '../../src/launcher/docker.ts';
import type { DockerClient } from '../../src/launcher/docker.ts';
import type { CredentialInventoryRecord } from '../../src/launcher/credential-inventory.ts';

// GOGO-82: what a failed agent turn may put into TAP. The stub agent's stderr can carry file contents (an
// AssertionError echoes `actual`, e.g. what /provider-auth held), so raw stderr is never reported. Only the
// first Node error's code, errno and syscall, and its path when it is one of the agent's known mount paths.
const agentPaths = new Set(['/run/turn-login/provider-auth', '/run/turn-login/provider-token',
  '/repo', '/repo/proof.txt', '/repo/gogo-only.txt', '/repo/change',
  '/scratch', '/scratch/session-state', '/scratch/term-ready', '/run/egress', '/var/run/docker.sock', '/tmp']);

export interface AgentErrorFields { exit: number | null; code?: string; errno?: number; syscall?: string; path?: string }

const secretPatterns = [
  /\bBearer\s+(?:[A-Za-z0-9._~+/-]|\[redacted\])+=*/gi,
  /\bsk-(?:ant-)?[A-Za-z0-9_-]{8,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}/g,
  /\b[A-Za-z0-9_.:-]*canary[A-Za-z0-9_.:=+/-]*\b/gi,
];

function scrubSecrets(value: string) {
  return secretPatterns.reduce((safe, pattern) => safe.replace(pattern, '[redacted]'), redactGithubTokens(value))
    .replace(/^\s*(?:actual|expected):.*$/gim, '[redacted]')
    .replace(/(['"`])[^\n'"`]{1,240}\1/g, '[redacted]')
    .replace(/[^A-Za-z0-9 .,:;_/@%+=?()[\]{}'"^$*|<>!\-\n]/g, '?');
}

export function safeDockerStderr(stderr: string) {
  return scrubSecrets(stderr).slice(0, 400);
}

export function lastBuildStep(progress: string) {
  const names = new Map<string, string>();
  let last: { vertex: string; step: string; status: string } | 'unobserved' = 'unobserved';
  for (const line of progress.split(/\r?\n/)) {
    const match = /^(#\d+) (.+)$/.exec(line);
    if (!match) continue;
    const [, vertex = '', detail = ''] = match;
    if (vertex === '#0' && detail.startsWith('building with ')) continue;
    if (/^(?:\[|exporting |importing |resolving |building )/.test(detail)) {
      names.set(vertex, detail.replace(/[^ -~]/g, '?').slice(0, 160));
    }
    const step = names.get(vertex);
    if (step) {
      const status = /^(DONE|CACHED|ERROR|CANCELED)(?:[: ]|$)/.exec(detail)?.[1] ?? 'in_progress';
      last = { vertex, step, status };
    }
  }
  return last;
}

function safeMount(value: string) {
  return value.split(',').map(field => {
    const [key, ...rest] = field.split('=');
    const content = rest.join('=');
    if ((key === 'src' || key === 'source') && content.startsWith('/')) return `${key}=[path]`;
    return scrubSecrets(field).slice(0, 200);
  }).join(',');
}

function safeDockerArg(value: string, previous?: string) {
  if (previous === '--mount') return safeMount(value);
  if (previous === '--env' || previous === '-e' || previous === '--env-file') return '[redacted]';
  if (value.startsWith('/') && !/^\/(?:bin\/true|opt\/agent\/container-entry\.ts|repo|run\/egress|run\/turn-login|scratch|tmp)(?:\/|$)/.test(value)) {
    return '[path]';
  }
  if (/^[{"].*[}"]$/.test(value) || value.length > 240) return '[redacted]';
  return scrubSecrets(value).slice(0, 240);
}

type DockerCommandDiagnostic = {
  argv: string[];
  exit: number | null;
  interrupted: boolean;
  timedOut: boolean;
  stderr: string;
};

type LauncherDiagnostic = { stage: string; reason: string };

// Test-only recorder. It never records Docker stdin: helper stdin is the credential source and agent stdin is the prompt.
export function recordLauncherDiagnostics(docker: DockerClient) {
  const commands: DockerCommandDiagnostic[] = [];
  const launcher: LauncherDiagnostic[] = [];
  const client: DockerClient = async (args, options) => {
    const argv = args.map((value, index) => safeDockerArg(value, args[index - 1]));
    const safeError = (code: number | null, stderr: string) => args[0] === 'start' && args.includes('--attach')
      ? JSON.stringify(agentErrorFields(code, stderr)) : safeDockerStderr(stderr);
    try {
      const result = await docker(args, options);
      commands.push({ argv, exit: result.code, interrupted: result.interrupted,
        timedOut: result.timedOut === true, stderr: safeError(result.code, result.stderr ?? '') });
      return result;
    } catch (error) {
      commands.push({ argv, exit: null, interrupted: options?.signal?.aborted === true,
        timedOut: false, stderr: safeError(null, error instanceof Error ? error.message : String(error)) });
      if (args[0] === 'start' && args.includes('--attach')) throw new Error('docker_attach_failed');
      throw error;
    }
  };
  const error = (stage: string, value: unknown) => {
    const reason = value instanceof LauncherError
      ? `${safeDockerStderr(value.message)}:${value.failure.class}:${value.failure.exitCode ?? 'null'}:${value.failure.stderrTail}`
      : value instanceof Error ? `${value.name}:${safeDockerStderr(value.message)}` : safeDockerStderr(String(value));
    launcher.push({ stage, reason });
  };
  const event = (stage: string, reason: string) => launcher.push({ stage, reason: safeDockerStderr(reason) });
  const report = (records: readonly CredentialInventoryRecord[]) => JSON.stringify({
    inventory: records.map(record => ({ slotNonce: record.slotNonce, phase: record.phase,
      dispatched: record.dispatched, verifiedRemoval: record.verifiedRemoval })),
    launcher,
    docker: commands,
  });
  return { client, error, event, report };
}

export function agentErrorFields(exit: number | null, stderr: string): AgentErrorFields {
  const code = /^\s*code: '([A-Z][A-Z0-9_]{1,40})',?$/m.exec(stderr)?.[1];
  const errno = /^\s*errno: (-?\d{1,4}),?$/m.exec(stderr)?.[1];
  const syscall = /^\s*syscall: '([a-z][a-z0-9_]{1,30})',?$/m.exec(stderr)?.[1];
  const path = /^\s*path: '([^'\n]{1,200})',?$/m.exec(stderr)?.[1];
  const knownCode = code && ['EACCES', 'EPERM', 'EROFS', 'ENOENT', 'EIO', 'ERR_ASSERTION'].includes(code);
  const knownSyscall = syscall && ['open', 'read', 'write', 'stat', 'connect'].includes(syscall);
  return {
    exit, ...(knownCode ? { code } : {}), ...(errno ? { errno: Number(errno) } : {}), ...(knownSyscall ? { syscall } : {}),
    ...(path === undefined ? {} : { path: agentPaths.has(path) ? path : 'other' }),
  };
}

// Wraps the Docker client without creating any diagnostic container. A second container mounting a turn credential
// would be outside the launcher's inventory and could outlive cleanup.
export function recordAgentRun(docker: DockerClient) {
  let record: { agent: string; context: string } | undefined;
  let agentId: string | undefined;
  const client: DockerClient = async (args, options) => {
    const result = await docker(args, options);
    if (args[0] === 'create' && !args.includes('credential-write') && result.code === 0) agentId = result.output.trim();
    if (args[0] === 'start' && agentId !== undefined && args.at(-1) === agentId) {
      record = { agent: JSON.stringify(agentErrorFields(result.code, result.stderr ?? '')),
        context: result.code === 0 ? 'agent exit 0' : 'credential-safe diagnostic: no secondary container' };
    }
    return result;
  };
  return { client, last: () => record };
}
