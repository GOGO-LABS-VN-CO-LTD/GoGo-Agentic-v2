import { spawn } from 'node:child_process';
import { stat } from 'node:fs/promises';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { launchFailure } from '../contracts/cli.ts';
import type { LaunchFailure } from '../contracts/cli.ts';
import { cliArgs, LAUNCH_MS, MAX_OUTPUT_BYTES, MAX_PROMPT_BYTES, CLI_ROUTES } from '../reasoning/routes.ts';
import type { Role } from '../reasoning/routes.ts';
import type { EffectFenceToken } from '../persistence/effects.ts';
import { PRE_TURN_AUTH_EXIT, PRE_TURN_AUTH_LABEL } from './pins.ts';
import { CLAUDE_TOKEN_MOUNT, isClaudeTokenFile } from './claude-token.ts';
import { exactPath } from './snapshot.ts';
import type { Turn } from './slots.ts';

type Result = { code: number | null; output: string; interrupted: boolean; stderr?: string; timedOut?: boolean };
export type DockerClient = (argv: readonly string[], options?: {
  input?: string; signal?: AbortSignal; timeout?: number;
}) => Promise<Result>;

export function dockerClient(binary: string, socket: string): DockerClient {
  if (!binary.startsWith('/') || !socket.startsWith('unix:///')) throw new Error('invalid_local_docker_endpoint');
  return (argv, options = {}) => new Promise((resolve, reject) => {
    const timer = AbortSignal.timeout(options.timeout ?? 3500);
    const signal = options.signal ? AbortSignal.any([timer, options.signal]) : timer;
    signal.throwIfAborted();
    const child = spawn(binary, [...argv], { env: { PATH: '/usr/bin:/bin', DOCKER_HOST: socket },
      stdio: ['pipe', 'pipe', 'pipe'] });
    const chunks: Buffer[] = [];
    const stderr: Buffer[] = [];
    let size = 0;
    let interrupted = false;
    const stop = () => {
      interrupted = true;
      // Use the child handle. Docker teardown separately verifies the container identity.
      child.kill('SIGKILL');
    };
    signal.addEventListener('abort', stop, { once: true });
    if (signal.aborted) stop();
    child.once('error', reject);
    child.stdin.on('error', () => {});
    const read = (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_OUTPUT_BYTES) stop();
    };
    child.stderr.on('data', (chunk: Buffer) => {
      read(chunk);
      if (!interrupted) stderr.push(chunk);
    });
    child.stdout.on('data', (chunk: Buffer) => {
      read(chunk);
      if (!interrupted) chunks.push(chunk);
    });
    child.once('close', code => {
      signal.removeEventListener('abort', stop);
      resolve({ code, interrupted, stderr: Buffer.concat(stderr).toString('utf8'),
        timedOut: timer.aborted || (signal.reason instanceof Error && signal.reason.message === 'effect_invoke_timeout'),
        output: Buffer.concat(chunks).toString('utf8') });
    });
    child.stdin.end(options.input);
  });
}

const imageId = z.string().regex(/^sha256:[a-f0-9]{64}$/);
const containerId = z.string().regex(/^[a-f0-9]{64}$/);
const configuredImage = z.union([imageId, z.string().regex(/^[\w./:-]+:[\w.-]+@sha256:[a-f0-9]{64}$/)]);
export const controls = ['--read-only', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--cpus=1',
  '--pids-limit=64', '--ulimit=nofile=256:256', '--log-driver=none', '--pull=never'];
const entry = '/opt/agent/container-entry.ts';
const BIND_PROBE_MS = 6_000;
const BIND_PROBE_ATTEMPTS = 10;
const BIND_RETRY_MS = 500;
const inspectSchema = z.array(z.object({
  Id: containerId, Image: imageId, Name: z.string(), Config: z.object({ Labels: z.record(z.string(), z.string()).nullable(), Cmd: z.array(z.string()).nullable() }),
  Mounts: z.array(z.object({ Type: z.string(), Destination: z.string(), Name: z.string().optional(), RW: z.boolean() })),
  State: z.object({ Running: z.boolean(), ExitCode: z.int(), OOMKilled: z.boolean() }),
})).length(1);

export class LauncherError extends Error {
  constructor(message: string, readonly failure: LaunchFailure) { super(message); }
}

export class PreStartLauncherError extends LauncherError {}

function failed(message: string, result?: Result, kind?: LaunchFailure['class']) {
  return new LauncherError(message, launchFailure(result?.code ?? null, result?.stderr,
    result?.timedOut ? 'timeout' : kind));
}

function mountRejected(result: Result) {
  return result.code === 125 && !result.interrupted && !result.timedOut && result.output === ''
    && /^docker: Error response from daemon: invalid mount config for type "bind": /m.test(result.stderr ?? '');
}

function successful(result: Result) {
  if (result.code !== 0 || result.interrupted) throw failed('docker_unavailable', result);
  return result.output.trim();
}

async function providerLogin(operatorHome: string, provider: Turn['provider'], claudeTokenFile?: string) {
  try {
    const useToken = provider === 'claude' && claudeTokenFile !== undefined;
    const file = await exactPath(useToken ? claudeTokenFile
      : join(await exactPath(operatorHome), provider === 'codex' ? '.codex/auth.json' : '.claude/.credentials.json'));
    const auth = await stat(file);
    if (useToken ? isClaudeTokenFile(auth, process.getuid?.())
      : auth.isFile() && auth.uid !== 0 && !(auth.mode & 0o077) && auth.size > 0) {
      return { file, auth, destination: useToken ? CLAUDE_TOKEN_MOUNT : '/provider-auth' };
    }
  } catch { /* Discard credential paths and filesystem diagnostics. */ }
  throw failed('unsafe_provider_login', undefined, 'auth');
}

export type PreparedLaunch = {
  start(token: EffectFenceToken, signal: AbortSignal): Promise<{ code: number; output: string; model: string; stderr: string; preTurnRefusal?: 'auth' }>;
  cleanup(): Promise<boolean>;
  didStart(): boolean;
};

export class DockerLauncher {
  constructor(private readonly docker: DockerClient, private readonly config: {
    image: string; egressImage: string; operatorHome: string; daemonId: string;
    egressPrefix: string; claudeTokenFile?: string;
  }) {}

  async #daemon(signal?: AbortSignal) {
    const result = await this.docker(['info', '--format', '{{.ID}}'], signal ? { signal } : undefined);
    if (successful(result) !== this.config.daemonId || !this.config.daemonId) {
      throw failed('unexpected_docker_daemon', undefined, 'identity_unverified');
    }
  }

  async #image(ref: string) {
    return imageId.parse(successful(await this.docker(['image', 'inspect', '--format', '{{.Id}}', configuredImage.parse(ref)])));
  }

  async #inspect(reference: string) {
    const json = successful(await this.docker(['container', 'inspect', reference]));
    return inspectSchema.parse(JSON.parse(json))[0];
  }

  async #probeBinds(image: string, binds: readonly string[], parent?: AbortSignal) {
    const timeout = AbortSignal.timeout(BIND_PROBE_MS);
    const signal = parent ? AbortSignal.any([timeout, parent]) : timeout;
    const argv = ['run', '--rm', ...controls, '--network=none', ...binds, '--entrypoint', '/bin/true', image];
    let result: Result | undefined;
    try {
      for (let i = 0; i < BIND_PROBE_ATTEMPTS; ++i) {
        if (i > 0) await delay(BIND_RETRY_MS, undefined, { signal });
        signal.throwIfAborted();
        result = await this.docker(argv, { signal });
        signal.throwIfAborted();
        if (result.code === 0 && !result.interrupted) return;
        if (!mountRejected(result) || !result.stderr?.includes('bind source path does not exist:')) break;
      }
    } catch {
      parent?.throwIfAborted();
    }
    throw new PreStartLauncherError('docker_bind_probe_failed',
      launchFailure(result?.code ?? null, result?.stderr, timeout.aborted || result?.timedOut ? 'timeout' : 'cli_error'));
  }

  async #noTurnContainer(name: string, signal: AbortSignal) {
    try {
      await this.#daemon(signal);
      const listed = await this.docker(['container', 'ls', '-aq', '--no-trunc', '--filter', `name=^/?${name}$`], { signal });
      return !signal.aborted && !listed.timedOut && successful(listed) === '';
    } catch {
      return false;
    }
  }

  async prepare(turn: Turn, role: Role, treeInput: string, prompt: string, signal?: AbortSignal): Promise<PreparedLaunch> {
    signal?.throwIfAborted();
    const { provider } = CLI_ROUTES[role];
    if (turn.provider !== provider || Buffer.byteLength(prompt) > MAX_PROMPT_BYTES) throw new Error('invalid_agent_input');
    const name = `v2-node-${z.uuid().parse(turn.nonce)}`;
    const sidecar = `${z.string().regex(/^[a-z][a-z0-9-]{2,40}$/).parse(this.config.egressPrefix)}-${provider}`;
    const tree = await exactPath(treeInput);
    const { file, auth, destination } = await providerLogin(this.config.operatorHome, provider, this.config.claudeTokenFile);
    await this.#daemon(signal);
    const [image, proxyImage, proxy] = await Promise.all([this.#image(this.config.image), this.#image(this.config.egressImage),
      this.#inspect(sidecar)]);
    if (proxy?.Image !== proxyImage || !proxy.State.Running || proxy.Config.Labels?.['gogo.v2.egress'] !== provider
        || proxy.Config.Cmd?.join(' ') !== 'proxy ' + provider || proxy.Mounts.length !== 1
        || !proxy.Mounts.some(mount => mount.Type === 'volume' && mount.Destination === '/run/egress'
          && mount.Name === sidecar && mount.RW)) {
      throw failed('unverified_provider_egress', undefined, 'egress');
    }
    successful(await this.docker(['exec', proxy.Id, 'node', '--experimental-strip-types', entry, 'probe'],
      signal ? { signal } : undefined));
    const binds = ['--mount', `type=bind,src=${tree},dst=/repo,readonly`,
      '--mount', `type=bind,src=${file},dst=${destination},readonly`];
    await this.#probeBinds(image, binds, signal);
    const scratch = `rw,nosuid,nodev,noexec,uid=${auth.uid},gid=${auth.gid},mode=0700,size=256m`;
    const command = [provider, ...cliArgs(role)];
    const argv = ['run', '--interactive', '--name', name, '--label', `gogo.v2.turn=${turn.nonce}`,
      ...controls, '--memory=512m', '--network=none', '--user', `${auth.uid}:${auth.gid}`, '--workdir=/repo',
      '--tmpfs', `/scratch:${scratch}`, '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=16m',
      ...binds,
      '--mount', `type=volume,src=${sidecar},dst=/run/egress,readonly,volume-nocopy`,
      image, ...command];
    let invoked = false;
    let started = false;
    let identity: string | undefined;
    let clean = false;
    let uncertain = false;
    const confirmRemoval = async (id: string) => {
      await this.#daemon();
      successful(await this.docker(['container', 'rm', '--force', id]));
      return successful(await this.docker(['container', 'ls', '-aq', '--no-trunc', '--filter', `id=${id}`])) === '';
    };
    return {
      start: (token, signal) => {
        if (invoked) throw new Error('agent_already_started');
        signal.throwIfAborted();
        invoked = true;
        const args = [...argv.slice(0, 6), '--label', `gogo.v2.attempt=${token.attemptId}`, ...argv.slice(6)];
        const run = () => {
          signal.throwIfAborted();
          started = true;
          return this.docker(args, { input: prompt, signal, timeout: LAUNCH_MS });
        };
        const client = run();
        return (async () => {
          let result = await client;
          // Only a daemon create rejection plus an empty lookup can rule out a late create.
          if (mountRejected(result) && await this.#noTurnContainer(name, signal)) {
            try {
              await delay(BIND_RETRY_MS, undefined, { signal });
              signal.throwIfAborted();
            } catch (error) {
              started = false;
              throw error;
            }
            result = await run();
            if (mountRejected(result) && await this.#noTurnContainer(name, signal)) {
              started = false;
              throw new PreStartLauncherError('docker_mount_rejected', launchFailure(result.code, result.stderr, 'cli_error'));
            }
          }
          if (result.interrupted || result.code === null || [125, 126, 127].includes(result.code)) {
            uncertain = true;
            throw failed('docker_client_lost', result);
          }
          await this.#daemon();
          const observed = await this.#inspect(name);
          if (!observed || observed.Name !== '/' + name || observed.Image !== image
              || observed.Config.Labels?.['gogo.v2.turn'] !== turn.nonce
              || observed.Config.Labels?.['gogo.v2.attempt'] !== token.attemptId
              || JSON.stringify(observed.Config.Cmd) !== JSON.stringify(command)
              || observed.State.Running || observed.State.ExitCode !== result.code) {
            throw failed('unverified_container_identity', result, 'identity_unverified');
          }
          identity = observed.Id;
          clean = await confirmRemoval(identity);
          if (observed.State.OOMKilled || result.code >= 124) {
            uncertain = true;
            throw failed('agent_watchdog_or_removal', result);
          }
          if (!clean) throw failed('agent_watchdog_or_removal', result);
          return { code: result.code, output: result.output, model: CLI_ROUTES[role].model, stderr: result.stderr ?? '',
            ...(observed.Config.Labels?.[PRE_TURN_AUTH_LABEL] === 'v1' && result.code === PRE_TURN_AUTH_EXIT
              && result.output === '' && { preTurnRefusal: 'auth' as const }) };
        })();
      },
      didStart: () => started,
      cleanup: async () => {
        if (!started) return true;
        if (uncertain) return false;
        if (clean) return true;
        // On lost transport the daemon may finish a delayed create after an empty lookup.
        // Only an exact verified identity from the completed attach can release this turn.
        if (!identity) return false;
        try { return await confirmRemoval(identity); }
        catch { return false; }
      },
    };
  }
}

export function egressArguments(name: string, provider: 'codex' | 'claude', image: string) {
  if (!/^[a-z][a-z0-9-]{2,40}-(codex|claude)$/.test(name) || !name.endsWith('-' + provider)) throw new Error('invalid_egress_name');
  return ['run', '--detach', '--name', name, ...controls, '--memory=512m', '--label', `gogo.v2.egress=${provider}`,
    '--mount', `type=volume,src=${name},dst=/run/egress`, configuredImage.parse(image), 'proxy', provider];
}
