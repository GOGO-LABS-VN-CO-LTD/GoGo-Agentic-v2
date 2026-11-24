import type { DockerClient } from '../../src/launcher/docker.ts';

// GOGO-82: what a failed agent turn may put into TAP. The stub agent's stderr can carry file contents (an
// AssertionError echoes `actual`, e.g. what /provider-auth held), so raw stderr is never reported. Only the
// first Node error's code, errno and syscall, and its path when it is one of the agent's known mount paths.
const agentPaths = new Set(['/run/turn-login/provider-auth', '/run/turn-login/provider-token',
  '/repo', '/repo/proof.txt', '/repo/gogo-only.txt', '/repo/change',
  '/scratch', '/scratch/session-state', '/scratch/term-ready', '/run/egress', '/var/run/docker.sock', '/tmp']);

export interface AgentErrorFields { exit: number | null; code?: string; errno?: number; syscall?: string; path?: string }

export function agentErrorFields(exit: number | null, stderr: string): AgentErrorFields {
  const code = /^\s*code: '([A-Z][A-Z0-9_]{1,40})',?$/m.exec(stderr)?.[1];
  const errno = /^\s*errno: (-?\d{1,4}),?$/m.exec(stderr)?.[1];
  const syscall = /^\s*syscall: '([a-z][a-z0-9_]{1,30})',?$/m.exec(stderr)?.[1];
  const path = /^\s*path: '([^'\n]{1,200})',?$/m.exec(stderr)?.[1];
  return {
    exit, ...(code ? { code } : {}), ...(errno ? { errno: Number(errno) } : {}), ...(syscall ? { syscall } : {}),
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
