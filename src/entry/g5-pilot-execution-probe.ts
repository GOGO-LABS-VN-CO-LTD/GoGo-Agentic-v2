import { execFile } from 'node:child_process';
import { realpath } from 'node:fs/promises';
import { g5ExecutionSocket, g5PilotRuntimeHome } from './execution-config.ts';
import { permitted, requirePilot } from './g5-pilot-dispatch-config.ts';

export function readPilotExecutionDaemon(dockerBinary: string) {
  return new Promise<string | undefined>(resolve => {
    // The host permits only this fixed readback as gogo-exec.
    execFile('/usr/bin/sudo', ['-n', '-H', '-u', 'gogo-exec', '--', dockerBinary,
      '--host', g5ExecutionSocket, 'info', '--format', '{{.ID}}'], {
      env: { PATH: '/usr/bin:/bin' }, encoding: 'utf8', timeout: 1_000, maxBuffer: 4_096,
    }, (error, output) => resolve(error ? undefined : output.trim()));
  });
}

export async function preflightPilotExecution(env: NodeJS.ProcessEnv) {
  await permitted('pilot_execution_runtime', () => Promise.resolve(g5PilotRuntimeHome()));
  const { G5_PILOT_DOCKER_BINARY: binary, G5_DAEMON_ID: expected } = env;
  requirePilot(binary && expected && expected.trim() === expected, 'pilot_execution_config');
  const docker = await permitted('pilot_execution_binary', () => realpath(binary));
  const daemonId = await permitted('pilot_execution_probe', () => readPilotExecutionDaemon(docker));
  requirePilot(daemonId, 'pilot_execution_probe');
  requirePilot(daemonId === expected, 'pilot_execution_daemon');
  return { daemonId };
}
